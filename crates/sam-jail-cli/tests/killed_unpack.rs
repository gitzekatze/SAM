//! *Unpack Again* ended hard at any moment (plan decision 10, the records
//! spec's crash test C2). The test starts `sam-jail reextract` as its own
//! child and ends it with SIGKILL, through the child's own handle, at ten
//! moments spread over the time one whole run of `sam-jail reextract`
//! takes. It never looks for other processes and never signals any other
//! process. The sandboxed unpack runs with `--die-with-parent`. This test
//! process adopts whatever the `sam-jail` runs leave running
//! (`PR_SET_CHILD_SUBREAPER`) and waits for it to end before it looks at
//! the record; one still running after ten seconds fails the test. This
//! file holds this one test only, so every child of the test process is
//! this test's own; the test checks that first.
//!
//! After each kill the record parses, its checksum matches, the app is
//! Ready, the mark set before the kill (a change outside SAM) is still set,
//! the unpacked copy holds content the record names unless the record asks
//! to look at the app first, and *Unpack Again* run once more succeeds.
//! A kill leaves the files exactly as they were at that moment, so readers
//! in the test process look at the record and the unpacked copy all the
//! time and check the same of every state they see: also those between
//! the ten moments.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

mod person_terminal;

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use person_terminal::{output_within, Deadline};
use sam_core::{AppEntry, AppState, Paths};
use sam_storage::Registry;
use sha2::{Digest, Sha256};

/// How many runs of *Unpack Again* are ended by a kill.
const KILLS: usize = 10;
/// How many runs before them measure how long one unpacking takes.
const MEASURED: usize = 2;
/// How many readers look at the record and the unpacked copy meanwhile.
const READERS: usize = 3;
/// The time the whole test may take: it took 2 s in the test VM, so this
/// leaves room for a slower machine.
const LIMIT: Duration = Duration::from_secs(60);
/// The time one run of `sam-jail` may take.
const STEP: Duration = Duration::from_secs(60);
/// How long the test waits for what the `sam-jail` runs left running to
/// end; one still running then fails the test. The test does not show
/// that the sandboxed unpack ends with a killed `sam-jail`
/// (`--die-with-parent`): `killed_before_bubblewrap.rs` and
/// `killed_inside_the_sandbox.rs` show that, each at a fixed point.
const GRACE: Duration = Duration::from_secs(10);
/// The line in the entry point of each content.
const MARK: &str = "sam-c2-content-";
const CONTENTS: [&str; 2] = ["A", "B"];

fn command(root: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("PATH", "/usr/bin:/bin")
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

/// `sam-jail` run to its end; it must succeed.
fn sam(root: &Path, args: &[&str], end: &Deadline) -> Output {
    let o = output_within(command(root, args), end.step(STEP)).unwrap();
    assert!(
        o.status.success(),
        "sam-jail {args:?}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

fn bwrap_works(end: &Deadline) -> bool {
    let mut c = Command::new("bwrap");
    c.args([
        "--ro-bind",
        "/",
        "/",
        "--unshare-user",
        "--unshare-pid",
        "true",
    ])
    .stdin(Stdio::null());
    output_within(c, end.step(STEP)).is_ok_and(|o| o.status.success())
}

/// A test AppImage whose entry point names `content`.
fn fixture(root: &Path, content: &str, end: &Deadline) -> PathBuf {
    let script = root.join(format!("apprun-{content}"));
    fs::write(&script, format!("#!/bin/sh\necho {MARK}{content}\n")).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root
        .join("images")
        .join(format!("content-{content}.AppImage"));
    sam(
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            "Tool",
            "--apprun",
            script.to_str().unwrap(),
            img.to_str().unwrap(),
        ],
        end,
    );
    img
}

fn sha256(file: &Path) -> String {
    Sha256::digest(fs::read(file).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Puts a copy of `content` at `file` in one step, as another app swaps it.
fn swap_in(content: &Path, file: &Path) {
    let next = file.with_extension("next");
    fs::copy(content, &next).unwrap();
    fs::rename(&next, file).unwrap();
}

/// Which content the unpacked copy's entry point is, if it can be read.
fn content_in(apprun: &Path) -> Option<usize> {
    let text = fs::read_to_string(apprun).ok()?;
    CONTENTS
        .iter()
        .position(|c| text.contains(&format!("{MARK}{c}")))
}

/// Which content the record names as unpacked.
fn content_named(e: &AppEntry, shas: &[String; 2]) -> Option<usize> {
    let sha = &e.extraction.as_ref()?.source.sha256;
    shas.iter().position(|s| s == sha)
}

fn name(content: Option<usize>) -> &'static str {
    content.map_or("none", |c| CONTENTS[c])
}

fn read_from_start(f: &mut fs::File) -> Vec<u8> {
    let mut all = Vec::new();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_end(&mut all).unwrap();
    all
}

/// Makes this test process adopt what the programs it starts leave running
/// when they end (`PR_SET_CHILD_SUBREAPER`): a process of a killed unpack
/// becomes its child, which `waitpid` then sees, without looking at any
/// other process.
fn adopt_leftovers() {
    let on: libc::c_ulong = 1;
    let none: libc::c_ulong = 0;
    // SAFETY: PR_SET_CHILD_SUBREAPER reads one integer argument and changes
    // only an attribute of this process; the other arguments are unused.
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, on, none, none, none) };
    assert_eq!(
        r,
        0,
        "PR_SET_CHILD_SUBREAPER: {}",
        std::io::Error::last_os_error()
    );
}

/// Waits, at most [`GRACE`], until every process the `sam-jail` runs left
/// running has ended; they are this process's children now
/// ([`adopt_leftovers`]). Ends none of them: one still running then fails
/// the test.
fn leftovers_end(kill: usize) {
    let until = Instant::now() + GRACE;
    loop {
        let mut status = 0;
        // SAFETY: waitpid writes the status into the int it is given, which
        // lives across the call; WNOHANG makes it return at once.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            continue;
        }
        if pid < 0 {
            let e = std::io::Error::last_os_error();
            assert_eq!(
                e.raw_os_error(),
                Some(libc::ECHILD),
                "kill {kill}: waitpid: {e}"
            );
            return;
        }
        assert!(
            Instant::now() < until,
            "kill {kill}: a process a sam-jail run started still runs {} s after the killed sam-jail ended",
            GRACE.as_secs()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Starts *Unpack Again* of `id` and ends it with SIGKILL after `delay`,
/// through the child's own handle. Whether the kill ended it: it may have
/// finished first, which it must then have done without an error.
fn killed_after(root: &Path, id: &str, delay: Duration, kill: usize) -> bool {
    let mut errors = tempfile::tempfile().unwrap();
    let mut c = command(root, &["reextract", id]);
    c.stdout(Stdio::null()).stderr(errors.try_clone().unwrap());
    let mut child = c.spawn().unwrap();
    std::thread::sleep(delay);
    // Only this child, through its handle: it was not waited for yet, so
    // its process number still names it.
    let _ = child.kill();
    let status = child.wait().unwrap();
    if status.signal() == Some(libc::SIGKILL) {
        return true;
    }
    assert!(
        status.success(),
        "kill {kill}: sam-jail ended before the kill, with an error ({status}): {}",
        String::from_utf8_lossy(&read_from_start(&mut errors))
    );
    false
}
