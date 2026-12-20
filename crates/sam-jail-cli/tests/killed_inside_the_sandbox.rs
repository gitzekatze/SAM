//! A SAM killed while an unpacking tool runs in the unpack sandbox takes
//! the tool with it (review M2 of REC R4): Bubblewrap's `--die-with-parent`
//! ends every process of the sandbox when Bubblewrap's parent ends. Here an
//! AppImage with a DwarFS image makes SAM pick `dwarfsextract`, and a
//! stand-in for it pauses inside the sandbox, with no memory cgroup
//! (`max_memory_mb = 0`), so Bubblewrap is the program SAM starts first.
//! The test ends `sam-jail add` with SIGKILL while the tool pauses and then
//! lets it go on: every process the run left must end by SIGKILL, and the
//! tool must not finish. Without `--die-with-parent` the sandbox's first
//! process stays, the tool unpacks to its end, and the test fails.
//!
//! How the test ends only its own child and sees what outlived it:
//! `kill_at_a_pause/mod.rs`. This file holds this one test only, so every
//! child of the test process is this test's own; the test checks that
//! first.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

mod kill_at_a_pause;
mod person_terminal;

use std::fs;
use std::time::Duration;

use kill_at_a_pause::{
    adopt_leftovers, all_ended_by_the_kill, bwrap_works, command, describe, reap_after_kill,
    release, stand_in, Paused,
};
use person_terminal::Deadline;
use sam_core::Paths;

/// The time the whole test may take.
const LIMIT: Duration = Duration::from_secs(60);

/// The stand-in for `dwarfsextract`, run inside the unpack sandbox, which
/// lets it write only into its box, the folder above the one it unpacks
/// to. There it writes the file `paused`, whether it sees `@OUTSIDE@` (a
/// file of the test that the sandbox hides) and then the line `paused`, and
/// waits until the test writes into the named pipe `go`, which it holds
/// open from before it writes that line. Let go on, it unpacks a small app
/// and writes the file `finished`.
const DWARFSEXTRACT: &str = r#"#!/bin/sh
# A stand-in for dwarfsextract: it pauses until the test lets it go on,
# then unpacks a small app.
while [ $# -gt 0 ]; do
    case $1 in -o) dst=$2 ;; esac
    shift
done
box=${dst%/*}
mkfifo "$box/go"
if [ -e '@OUTSIDE@' ]; then seen=outside; else seen=sandboxed; fi
{
    printf '%s\npaused\n' "$seen" > "$box/paused"
    read -r go
} <> "$box/go"
mkdir -p "$dst"
printf '#!/bin/sh\n' > "$dst/AppRun"
chmod 755 "$dst/AppRun"
printf '[Desktop Entry]\nType=Application\nName=Tool\nExec=AppRun\n' > "$dst/tool.desktop"
: > "$box/finished"
"#;

/// An AppImage with a DwarFS image (only its header): a 64-byte ELF header
/// with the AppImage marker that ends right there, as in
/// `crates/sam-runner/tests/swap_during_unpack.rs`. SAM unpacks such an
/// image with `dwarfsextract` alone.
fn dwarfs_appimage() -> Vec<u8> {
    let mut d = vec![0u8; 64];
    d[..4].copy_from_slice(b"\x7fELF");
    d[4] = 2; // 64-bit
    d[5] = 1; // little-endian
    d[6] = 1;
    d[8..11].copy_from_slice(b"AI\x02");
    d[16] = 2; // an executable
    let machine: u16 = match std::env::consts::ARCH {
        "aarch64" => 0xB7,
        _ => 0x3E,
    };
    d[18..20].copy_from_slice(&machine.to_le_bytes());
    d[0x28..0x30].copy_from_slice(&64u64.to_le_bytes()); // no section headers after it
    d.extend(b"DWARFS\x02\x05");
    d.extend(b"payload: a small app\n");
    d
}

/// `sam-jail add` ended by SIGKILL while its unpacking tool runs inside the
/// unpack sandbox leaves nothing running: every process the run left ends
/// by SIGKILL, and the tool does not finish.
#[test]
fn a_killed_sam_takes_its_unpacking_tool_in_the_sandbox_with_it() {
    // The test reaps every child of the test process, so a second test in
    // this program, running beside it, would lose its children to it.
    assert_eq!(
        include_str!("killed_inside_the_sandbox.rs")
            .matches(concat!("#[", "test]"))
            .count(),
        1,
        "killed_inside_the_sandbox.rs must hold this one test only"
    );
    for (name, text) in [
        ("kill_at_a_pause", include_str!("kill_at_a_pause/mod.rs")),
        ("person_terminal", include_str!("person_terminal/mod.rs")),
    ] {
        assert!(
            !text.contains(concat!("#[", "test]")),
            "the module {name} that killed_inside_the_sandbox.rs uses must hold no test"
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
    // No memory cgroup: Bubblewrap is the program SAM starts first.
    fs::write(
        root.join("config/config.toml"),
        "[extraction]\nmax_memory_mb = 0\n",
    )
    .unwrap();
    let img = root.join("images/Tool-1.0-x86_64.AppImage");
    fs::write(&img, dwarfs_appimage()).unwrap();
    let outside = root.join("outside");
    fs::write(&outside, "a file of the test\n").unwrap();
    let script = DWARFSEXTRACT.replace("@OUTSIDE@", outside.to_str().unwrap());
    stand_in(&bin, "dwarfsextract", &script);

    adopt_leftovers();
    let sha = sam_intake::fingerprint::sha256_file(&img).unwrap();
    let add = ["add", img.to_str().unwrap(), "--no-launcher", "--accept"];
    let cmd = command(root, &bin, &add);
    // The tool's box: the folder SAM unpacks into, named after `sam-jail`'s
    // process number (`crates/sam-intake/src/extract.rs`, `unpack_box`).
    let incoming = Paths::rooted(root)
        .default_extracted_dir()
        .join(format!(".incoming-{}", &sha[..12]));
    let mut run = Paused::start(cmd, |pid| {
        incoming.join(format!(".unpack-{pid}")).join("go")
    });
    let tool_box = incoming.join(format!(".unpack-{}", run.pid()));
    let said = run.wait_for_pause(&tool_box.join("paused"), &end);
    assert_eq!(
        said,
        ["sandboxed"],
        "the stand-in for dwarfsextract did not run inside the unpack sandbox"
    );

    let before = run.reap_ended_before_kill();
    run.kill();
    release(run.go());
    let after = reap_after_kill();
    let finished = tool_box.join("finished").exists();
    let what = format!(
        "after the kill ({} processes of the run had ended before it: {}; the unpacking tool {} after it)",
        before.len(),
        describe(&before),
        if finished {
            "finished its unpacking"
        } else {
            "did not finish"
        }
    );
    all_ended_by_the_kill(&what, &after);
    assert!(!finished, "{what}");
}
