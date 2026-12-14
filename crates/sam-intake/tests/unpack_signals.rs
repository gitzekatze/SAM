//! Regression (review S5-1): an unpacking program ended by a signal was a
//! plain failure, unless it was SAM's own reader saying it ran out of
//! memory. The memory cgroup's limit ends a program with SIGKILL, and a
//! C++ tool (`dwarfsextract`) whose memory runs out ends with SIGABRT and
//! no Rust message; SAM then handed the same image to the next tool, or to
//! the AppImage's own unpacker. Here stand-ins end themselves that way
//! inside the real unpack sandbox: each stops the unpacking like a limit.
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
use sam_intake::extract::{extract, ExtractRequest, Isolation, NeedsFallbackConsent};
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

/// Finds the folder `unsquashfs` is told to write (`-d DIR`).
const DEST: &str =
    "while [ $# -gt 0 ]; do [ \"$1\" = -d ] && dst=$2; shift; done\nmkdir -p \"$dst\"";

#[test]
fn an_unpacking_tool_ended_by_a_signal_stops_the_unpacking() {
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
    let tool = bin.join("unsquashfs");
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-ins belong to the user: SAM runs them only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);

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
    let reader = bin.join("reader");
    let iso = Isolation {
        bwrap,
        self_exe: reader.clone(),
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    let limits = Limits {
        max_files: 100,
        max_bytes: 8 * 1024 * 1024,
        max_seconds: 120,
        max_memory: 64 * 1024 * 1024,
    };
    let mut n = 0;
    let mut unpack = |allow_fallback: bool| {
        n += 1;
        let root = d.join("extracted").join(format!("app-{n}"));
        let mut log = Vec::new();
        let r = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &root,
                limits,
                allow_fallback,
                isolation: Some(iso.clone()),
            },
            &mut log,
        );
        (r, String::from_utf8_lossy(&log).into_owned())
    };

    for signal in ["KILL", "ABRT"] {
        // 1. SAM's own reader ends by the signal, with no word of why: the
        //    next tool never runs.
        script(&reader, &format!("kill -{signal} $$"));
        script(&tool, &format!("{DEST}\nexit 0"));
        let (r, log) = unpack(false);
        let e = r.unwrap_err();
        let text = format!("{e:#}");
        assert!(
            text.contains("SAM stopped unpacking this AppImage") && text.contains("signal"),
            "{signal}, SAM's reader: {text}\n{log}"
        );
        // SAM cannot tell the memory cgroup's kill from a crash or a program
        // that ended itself, so it names no limit and gives no advice to
        // raise one (review of #226, S2).
        assert!(
            !text.contains("limit") && !text.contains("max_memory_mb"),
            "{signal}: an end by a signal was called a limit: {text}"
        );
        assert!(!log.contains("trying unsquashfs"), "{signal}: {log}");

        // 2. The last tool ends by the signal: no self-unpack question
        //    follows, and with consent given the AppImage's own unpacker
        //    still does not run.
        script(&reader, "exit 1");
        script(&tool, &format!("{DEST}\nkill -{signal} $$"));
        let (r, log) = unpack(false);
        let e = r.unwrap_err();
        assert!(
            e.downcast_ref::<NeedsFallbackConsent>().is_none(),
            "{signal}: the self-unpack question came after the tool's end: {e:#}\n{log}"
        );
        assert!(
            format!("{e:#}").contains("SAM stopped unpacking this AppImage"),
            "{signal}, unsquashfs: {e:#}\n{log}"
        );
        let (r, log) = unpack(true);
        assert!(r.is_err(), "{signal}: {log}");
        assert!(!log.contains("--appimage-extract"), "{signal}: {log}");

        // 3. The AppImage's own unpacker ends itself by the signal: the
        //    unpacking stops, and SAM's words name no limit.
        script(&tool, "exit 1");
        fs::write(&source, format!("#!/bin/sh\nkill -{signal} $$\n")).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let (r, log) = unpack(true);
        let text = format!("{:#}", r.unwrap_err());
        assert!(
            log.contains("trying sandboxed --appimage-extract"),
            "{signal}: the AppImage's own unpacker did not run: {log}"
        );
        assert!(
            text.contains("SAM stopped unpacking this AppImage")
                && text.contains("signal")
                && !text.contains("limit")
                && !text.contains("max_memory_mb"),
            "{signal}, the AppImage's own unpacker: {text}\n{log}"
        );
        fs::write(&source, vec![0u8; 4096]).unwrap();
    }
}
