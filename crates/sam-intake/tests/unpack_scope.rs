//! Review S5-1, build gap 2: `systemd-run` can exist and still make no
//! scope (no user service manager, no bus). It then exits 1 before the
//! program starts, and SAM would read that 1 as a failed unpacking tool,
//! try the next one, and end at the self-unpack question. SAM therefore
//! asks a probe first. Here a stand-in `systemd-run`, first on `PATH`,
//! fails as it does without a manager: the probe finds no cgroup, and the
//! unpacking runs without `systemd-run` and succeeds with the first tool.
//!
//! Needs a working Bubblewrap; with SAM_REQUIRE_SANDBOX=1 (CI) a missing one
//! fails the test instead of skipping it. One test in this file: it sets
//! `PATH` for the stand-ins.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sam_core::AppImageType;
use sam_detect::appimage::{AppImageInfo, PayloadFormat};
use sam_intake::extract::{extract, ExtractRequest, Isolation};
use sam_intake::normalize::Limits;

fn bwrap_works() -> Option<PathBuf> {
    let bwrap = sam_core::util::which("bwrap")?;
    Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "true"])
        .status()
        .ok()?
        .success()
        .then_some(bwrap)
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_systemd_run_that_cannot_make_a_scope_is_not_a_failed_tool() {
    let Some(bwrap) = bwrap_works() else {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but Bubblewrap does not work here"
        );
        eprintln!("skipped: Bubblewrap does not work here");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let bin = d.join("bin");
    fs::create_dir(&bin).unwrap();
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-ins belong to the user: SAM runs them only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);
    // As systemd-run answers without a user service manager.
    script(
        &bin.join("systemd-run"),
        "echo 'Failed to connect to bus: No medium found' >&2\nexit 1",
    );
    // The next tool, which must not be needed.
    script(&bin.join("unsquashfs"), "exit 1");
    // SAM's own reader, the first tool: it unpacks a minimal app.
    let reader = bin.join("reader");
    script(
        &reader,
        "dst=$5\nmkdir -p \"$dst\" && printf '#!/bin/sh\\n' > \"$dst/AppRun\" && chmod 755 \"$dst/AppRun\"",
    );

    let source = d.join("App.AppImage");
    fs::write(&source, vec![0u8; 4096]).unwrap();
    let info = AppImageInfo {
        path: source.clone(),
        size: 4096,
        is_elf: true,
        magic: true,
        kind: AppImageType::Type2,
        payload: PayloadFormat::Squashfs,
        payload_offset: Some(0),
        payload_size: None,
        compression: None,
        arch: Some("x86_64".into()),
        notes: vec![],
    };
    let iso = Isolation {
        bwrap,
        self_exe: reader,
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    let mut log = Vec::new();
    let r = extract(
        &ExtractRequest {
            source: &source,
            info: &info,
            root: &d.join("extracted"),
            limits: Limits {
                max_files: 100,
                max_bytes: 8 * 1024 * 1024,
                max_seconds: 120,
                max_memory: 128 * 1024 * 1024,
            },
            allow_fallback: false,
            isolation: Some(iso),
        },
        &mut log,
    );
    let log = String::from_utf8_lossy(&log);
    let out = r.unwrap_or_else(|e| panic!("{e:#}\n{log}"));
    assert_eq!(out.method, "builtin-squashfs", "{log}");
    assert!(out.appdir.join("AppRun").is_file(), "{log}");
    assert!(!log.contains("trying unsquashfs"), "{log}");
    assert!(log.contains("no cgroup"), "{log}");
}
