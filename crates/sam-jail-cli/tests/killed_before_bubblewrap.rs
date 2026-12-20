//! A SAM killed before Bubblewrap starts takes its unpacking with it (review
//! M2 of REC R4). Where the memory cgroup holds, SAM starts each unpacking
//! program through `systemd-run --user --scope`, which sets up the scope
//! and only then starts Bubblewrap; Bubblewrap's own `--die-with-parent`
//! holds only from then on. Here a stand-in for `systemd-run` answers SAM's
//! probe as a working memory cgroup does and pauses before it starts
//! Bubblewrap. The test ends `sam-jail add` with SIGKILL while it pauses and
//! then lets it go on: every process the run left must end by SIGKILL, and
//! nothing may be unpacked after the kill. Without the death signal SAM
//! gives the program it starts first (`die_with_sam` in
//! `crates/sam-intake/src/extract.rs`), the stand-in goes on, Bubblewrap
//! unpacks the app to its end, and the test fails.
//!
//! How the test ends only its own child and sees what outlived it:
//! `kill_at_a_pause/mod.rs`. This file holds this one test only, so every
//! child of the test process is this test's own; the test checks that
//! first.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

mod kill_at_a_pause;
mod person_terminal;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use kill_at_a_pause::{
    adopt_leftovers, all_ended_by_the_kill, bwrap_works, command, describe, reap_after_kill,
    release, sam, stand_in, Paused,
};
use person_terminal::Deadline;
use sam_core::Paths;

/// The time the whole test may take.
const LIMIT: Duration = Duration::from_secs(60);

/// The stand-in for `systemd-run`. It writes its own process number and
/// the program it is to start into the file `@PAUSED@`, then the line
/// `paused`, and waits until the test writes into the named pipe `@GO@`,
/// which it holds open from before it writes that line. It keeps the pipe
/// on its standard input only for that wait, so every descriptor SAM gave
/// it reaches Bubblewrap unchanged: SAM hands Bubblewrap its syscall
/// filter as an open descriptor.
const SYSTEMD_RUN: &str = r#"#!/bin/sh
# A stand-in for systemd-run: it answers SAM's probe as a working memory
# cgroup does, and pauses every other start before it starts its program,
# until the test lets it go on.
probe=no
limit=
for a in "$@"; do
    case $a in
        --unit=sam-unpack-probe-*) probe=yes ;;
        MemoryMax=*) limit=${a#MemoryMax=} ;;
    esac
done
if [ "$probe" = yes ]; then
    printf '%s\n0\n' "$limit"
    exit 0
fi
while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
mkfifo '@GO@'
{
    printf '%s\n%s\npaused\n' "$$" "$1" > '@PAUSED@'
    read -r go
} <> '@GO@'
exec "$@"
"#;

/// `sam-jail add` ended by SIGKILL while `systemd-run`, the program SAM
/// starts first for the unpacking, has not started Bubblewrap yet leaves
/// nothing running: every process the run left ends by SIGKILL, and
/// nothing is unpacked after the kill.
#[test]
fn a_killed_sam_takes_its_unpacking_with_it_before_bubblewrap_starts() {
    // The test reaps every child of the test process, so a second test in
    // this program, running beside it, would lose its children to it.
    assert_eq!(
        include_str!("killed_before_bubblewrap.rs")
            .matches(concat!("#[", "test]"))
            .count(),
        1,
        "killed_before_bubblewrap.rs must hold this one test only"
    );
    for (name, text) in [
        ("kill_at_a_pause", include_str!("kill_at_a_pause/mod.rs")),
        ("person_terminal", include_str!("person_terminal/mod.rs")),
    ] {
        assert!(
            !text.contains(concat!("#[", "test]")),
            "the module {name} that killed_before_bubblewrap.rs uses must hold no test"
        );
    }
    if !sam_runner::contracts::isolated_only("ending sam-jail with SIGKILL while it unpacks") {
        return;
    }
    let end = Deadline::after(LIMIT);
    if !bwrap_works(&end) {
        sam_runner::contracts::skip("bubblewrap cannot run here (SAM unpacks inside a sandbox)")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let bin = root.join("bin");
    for d in ["bin", "config", "home", "images"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let img = root.join("images/Tool-1.0-x86_64.AppImage");
    let fixture = [
        "dev",
        "make-fixture",
        "--name",
        "Tool",
        img.to_str().unwrap(),
    ];
    sam(root, &bin, &fixture, &end);
    let (go, paused) = (root.join("go"), root.join("paused"));
    let script = SYSTEMD_RUN
        .replace("@GO@", go.to_str().unwrap())
        .replace("@PAUSED@", paused.to_str().unwrap());
    stand_in(&bin, "systemd-run", &script);

    adopt_leftovers();
    let add = ["add", img.to_str().unwrap(), "--no-launcher", "--accept"];
    let mut run = Paused::start(command(root, &bin, &add), |_| go.clone());
    let said = run.wait_for_pause(&paused, &end);
    let [stand_in_pid, program] = &said[..] else {
        panic!("the stand-in for systemd-run wrote {said:?}");
    };
    let program = Path::new(program);
    assert_eq!(
        program.file_name().and_then(|n| n.to_str()),
        Some("bwrap"),
        "the stand-in for systemd-run paused before {program:?}, not before Bubblewrap"
    );
    // Whether SAM's Bubblewrap is setuid or carries file capabilities, as
    // context for the other paths: the kernel clears the death signal when
    // it starts such a program (review M2, trap 2). This test's verdict does
    // not depend on it, because the kill comes before Bubblewrap starts.
    let mode = fs::metadata(program).unwrap().permissions().mode();
    sam_core::errln!(
        "SAM's Bubblewrap {}: mode {:o}, {}, {}",
        program.display(),
        mode & 0o7777,
        if mode & 0o6000 == 0 {
            "neither setuid nor setgid"
        } else {
            "setuid or setgid"
        },
        if has_file_capabilities(program) {
            "with file capabilities"
        } else {
            "no file capabilities"
        }
    );
    let sha = sam_intake::fingerprint::sha256_file(&img).unwrap();
    let unpacked = Paths::rooted(root)
        .default_extracted_dir()
        .join(format!(".incoming-{}", &sha[..12]))
        .join(format!(".unpack-{}", run.pid()))
        .join("out/AppRun");
    // The folder the unpacking unpacks into is there while it pauses, so
    // the check that nothing was unpacked cannot pass for a moved unpack
    // folder. It binds only that folder: a renamed `out/` below it would
    // still pass.
    let unpack_box = unpacked.parent().and_then(Path::parent).unwrap();
    assert!(
        unpack_box.is_dir(),
        "the unpacking's folder {} is not there while it pauses, so the check that nothing was unpacked would look at the wrong place",
        unpack_box.display()
    );

    let before = run.reap_ended_before_kill();
    run.kill();
    release(&go);
    let after = reap_after_kill();
    let what = format!(
        "after the kill ({} processes of the run had ended before it: {}; the app {} unpacked after it, {})",
        before.len(),
        describe(&before),
        if unpacked.exists() { "was" } else { "was not" },
        unpacked.display()
    );
    all_ended_by_the_kill(&what, &after);
    assert!(
        after.iter().any(|e| e.pid.to_string() == *stand_in_pid),
        "{what}: the stand-in for systemd-run, process {stand_in_pid}, was not among the processes the killed sam-jail left: {}",
        describe(&after)
    );
    assert!(!unpacked.exists(), "{what}");
}

/// Whether `program` carries file capabilities (its `security.capability`
/// attribute).
fn has_file_capabilities(program: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(program.as_os_str().as_bytes()).unwrap();
    // SAFETY: both names are C strings that live across the call; with no
    // buffer and a size of 0, getxattr only returns the value's size, or -1
    // where there is none.
    let size = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    size >= 0
}
