//! Regression (review S5-1): the unpack sandboxes had a writable `/tmp`
//! in memory, and a writable `/dev` with `/dev/shm`. Files written there
//! count against no per-process limit, so a crafted image could make an
//! unpacking tool, or the AppImage's own unpacker, fill the computer's
//! memory through them, from several processes at once. Here a stand-in
//! does that in both sandboxes: three processes each write twice the
//! memory limit, into `/tmp`, `/dev/shm` and the unpacking's own folder.
//! Before, it tries every place in memory it could write (the root, `/tmp`,
//! `/dev`, `/dev/shm` and every other tmpfs mount it sees). None takes a
//! byte, and the unpacking stops as a limit.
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

/// The memory limit of this test.
const LIMIT: u64 = 64 * 1024 * 1024;

/// First, every place in memory the program could write is tried, and each
/// that takes a file is said on the error output: `/tmp` (made, where the
/// sandbox has none), a file at `/`, in `/tmp`, `/dev` and `/dev/shm`, and
/// in every other tmpfs mount the sandbox shows (`/proc/self/mountinfo`),
/// except the one that holds the unpacking's own folder. In the
/// self-unpack sandbox there is no `/tmp`, so only the root shows whether
/// it is read-only (review of #226, M3).
///
/// Then three processes at once each write twice the memory limit: into
/// `/tmp`, into `/dev/shm`, and into the folder the tool unpacks to
/// (`$dst`, or the working folder for the AppImage's own unpacker). The
/// program's end is that of the third writer, which the size limit stops.
fn filler() -> String {
    let twice = 2 * LIMIT;
    format!(
        "while [ $# -gt 0 ]; do [ \"$1\" = -d ] && dst=$2; shift; done\n\
         dst=${{dst:-$PWD}}; mkdir -p \"$dst\"\n\
         took() {{ echo \"memory folder took a file: $1\" >&2; }}\n\
         if [ ! -d /tmp ] && mkdir /tmp 2>/dev/null; then took '/tmp (made)'; fi\n\
         for t in / /tmp /dev /dev/shm; do if ( : > \"$t/sam-fill\" ) 2>/dev/null; then took \"$t\"; fi; done\n\
         while read -r _ _ _ _ mp _ rest; do\n\
           fs=${{rest#*- }}; fs=${{fs%% *}}\n\
           [ \"$fs\" = tmpfs ] || continue\n\
           case \"$dst/\" in \"$mp\"/*) continue ;; esac\n\
           if ( : > \"$mp/sam-fill\" ) 2>/dev/null; then took \"$mp\"; fi\n\
         done < /proc/self/mountinfo\n\
         head -c {twice} /dev/zero > /tmp/sam-fill 2>/dev/null &\n\
         head -c {twice} /dev/zero > /dev/shm/sam-fill 2>/dev/null &\n\
         head -c {twice} /dev/zero > \"$dst/sam-fill\" &\n\
         box=$!\n\
         wait $box"
    )
}

#[test]
fn an_unpacking_tool_cannot_fill_memory_through_tmp() {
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

    // The AppImage is the stand-in for its own unpacker.
    let source = d.join("App.AppImage");
    script(&source, &filler());
    let size = fs::metadata(&source).unwrap().len();
    let info = AppImageInfo {
        path: source.clone(),
        size,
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
    script(&reader, "exit 1");
    let iso = Isolation {
        bwrap,
        self_exe: reader,
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    let limits = Limits {
        max_files: 100,
        // The unpacking's own folder takes no more than the memory limit
        // in one file: the size limit stops the third writer there.
        max_bytes: LIMIT,
        max_seconds: 120,
        max_memory: LIMIT,
    };
    for (who, tool_body, allow_fallback) in [
        ("an unpacking tool", filler(), false),
        ("the AppImage's own unpacker", "exit 1".to_string(), true),
    ] {
        script(&tool, &tool_body);
        let root = d
            .join("extracted")
            .join(if allow_fallback { "own" } else { "tool" });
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
        let log = String::from_utf8_lossy(&log);
        if allow_fallback {
            assert!(
                log.contains("trying sandboxed --appimage-extract"),
                "{who} did not run: {log}"
            );
        }
        assert!(
            !log.contains("memory folder took a file"),
            "{who}: a folder in memory was writable:\n{log}"
        );
        let e = format!("{:#}", r.unwrap_err());
        assert!(
            e.contains("SAM stopped unpacking this AppImage"),
            "{who}: {e}\n{log}"
        );
    }
}
