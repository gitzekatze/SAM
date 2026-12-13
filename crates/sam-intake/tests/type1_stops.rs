//! Review of the type 1 change (M1): SAM writes a type 1 AppImage's image
//! into `bsdtar`'s standard input on a thread of its own, and `sam-jail`
//! keeps SIGPIPE at its default action. A write into the pipe after `bsdtar`
//! had gone therefore ended the whole program whenever `bsdtar` stopped
//! before the end of the image: at SAM's file, size or time limit, at the
//! kernel's file-size limit, when Bubblewrap could not start it, or when it
//! could not open the archive. There was no message, and the partial output
//! stayed. The other tests unpack inside the test process, where Rust
//! ignores SIGPIPE, so none of them saw it. Here each of those stops runs in
//! a process with SIGPIPE at its default, with an image far larger than a
//! pipe holds, and each keeps its promise.
//!
//! Needs a working Bubblewrap; with SAM_REQUIRE_SANDBOX=1 (CI) a missing one
//! fails the test instead of skipping it. One test in this file: it runs
//! itself again in a child process, and the child sets `PATH` for the
//! stand-ins.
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

/// The ISO 9660 system area: logical sectors 0 to 15 of 2048 bytes
/// (ECMA-119, section 6.2.1), where a type 1 AppImage keeps its runtime.
const SYSTEM_AREA: usize = 16 * 2048;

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

/// Finds the folder `bsdtar` is told to write (`-C DIR`) and reads the
/// first 64 KiB of the image, as a tool does before it stops.
const DEST: &str = "while [ $# -gt 0 ]; do [ \"$1\" = -C ] && dst=$2; shift; done\nmkdir -p \"$dst\"\nhead -c 65536 > /dev/null";

/// Every way `bsdtar` stops before it has read a type 1 image to its end
/// keeps its promise, also in a process with SIGPIPE at its default action
/// (as `sam-jail` has it): SAM's limits and the kernel's file-size limit end
/// unpacking with the limit's message, a tool that cannot open the archive
/// or never starts is a failed way of unpacking, the log names it, and no
/// partial output stays. Checked in a child process: this test runs itself
/// again.
#[test]
fn every_early_stop_of_bsdtar_keeps_its_promise() {
    const NAME: &str = "every_early_stop_of_bsdtar_keeps_its_promise";
    if std::env::var_os("SAM_TEST_SIGPIPE_CHILD").is_some() {
        // SAFETY: sets one signal's handling to its default, as sam-jail's
        // main does.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        stops();
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
        .env("SAM_TEST_SIGPIPE_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "the child process: {:?}\n{stdout}\n{stderr}",
        out.status
    );
    eprint!("{stderr}");
}

fn stops() {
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
    let tool = bin.join("bsdtar");
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-ins belong to the user: SAM runs them only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);

    // A type 1 AppImage of 4 MiB, far more than a pipe holds (64 KiB): SAM
    // is still writing when the tool stops.
    let mut image = vec![1u8; 4 * 1024 * 1024];
    image[..4].copy_from_slice(b"\x7fELF");
    image[8..11].copy_from_slice(b"AI\x01");
    image[SYSTEM_AREA..SYSTEM_AREA + 6].copy_from_slice(b"\x01CD001");
    let source = d.join("Old-1.0-x86_64.AppImage");
    fs::write(&source, &image).unwrap();
    let info = AppImageInfo {
        path: source.clone(),
        size: image.len() as u64,
        is_elf: true,
        magic: true,
        kind: AppImageType::Type1,
        payload: PayloadFormat::Iso9660,
        payload_offset: Some(0),
        payload_size: None,
        compression: None,
        arch: Some("x86_64".into()),
        notes: vec![],
    };
    let reader = bin.join("reader");
    script(&reader, "exit 1");
    let iso = Isolation {
        bwrap,
        self_exe: reader,
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    // Bubblewrap that fails before it starts the tool.
    let broken = bin.join("bwrap-that-fails");
    script(
        &broken,
        "echo 'bwrap: Creating new namespace failed' >&2\nexit 1",
    );
    let no_start = Isolation {
        bwrap: broken,
        ..iso.clone()
    };
    let limits = Limits {
        max_files: 100,
        max_bytes: 8 * 1024 * 1024,
        // Far longer than any of the other stops needs.
        max_seconds: 120,
        max_memory: 3 * 1024 * 1024 * 1024,
    };

    let cases = [
        (
            "SAM's file limit",
            format!(
                "{DEST}\ni=0; while [ $i -lt 5000 ]; do : > \"$dst/f$i\"; i=$((i+1)); done\nsleep 600"
            ),
            &iso,
            limits,
            "more than 100 files",
        ),
        (
            "SAM's size limit",
            format!(
                "{DEST}\ni=0; while [ $i -lt 40 ]; do head -c 1048576 /dev/zero > \"$dst/part$i\"; i=$((i+1)); done\nsleep 600"
            ),
            &iso,
            limits,
            "more than 8.0 MiB unpacked",
        ),
        (
            "SAM's time limit",
            format!("{DEST}\nsleep 600"),
            &iso,
            Limits {
                max_seconds: 2,
                ..limits
            },
            "longer than 2 seconds",
        ),
        (
            "the kernel's file-size limit",
            format!("{DEST}\nexec head -c 9437184 /dev/zero > \"$dst/big\""),
            &iso,
            limits,
            "more than 8.0 MiB unpacked",
        ),
        (
            "an archive bsdtar cannot open",
            "echo 'bsdtar: Error opening archive: Unrecognized archive format' >&2\nexit 1"
                .to_string(),
            &iso,
            limits,
            "bsdtar: exited with",
        ),
        (
            "Bubblewrap failing to start bsdtar",
            format!("{DEST}\nexit 0"),
            &no_start,
            limits,
            "bsdtar: exited with",
        ),
    ];
    let mut wrong = Vec::new();
    for (n, (stop, body, iso, limits, want)) in cases.into_iter().enumerate() {
        script(&tool, &body);
        let root = d.join("extracted").join(format!("app-{n}"));
        let mut log = Vec::new();
        let r = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &root,
                limits,
                allow_fallback: false,
                isolation: Some(iso.clone()),
            },
            &mut log,
        );
        let log = String::from_utf8_lossy(&log);
        match r {
            Ok(_) => wrong.push(format!("{stop}: unpacked\n{log}")),
            Err(e) => {
                let e = format!("{e:#}");
                if !e.contains(want) {
                    wrong.push(format!("{stop}: {e:?} does not say {want:?}\n{log}"));
                }
            }
        }
        if !log.contains("[extract] bsdtar failed") {
            wrong.push(format!("{stop}: the log does not name the failure\n{log}"));
        }
        let left: Vec<_> = fs::read_dir(&root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().contains(".unpack-"))
            .collect();
        if !left.is_empty() {
            wrong.push(format!("{stop}: left behind {left:?}"));
        }
        eprintln!("{stop}: checked");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
