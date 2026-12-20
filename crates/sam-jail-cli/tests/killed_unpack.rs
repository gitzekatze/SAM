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

/// What the readers share with the test.
struct Watch {
    stop: AtomicBool,
    /// The round the test is in: a reader judges only what it read within
    /// one round, in which the unpacked copy changes at most once.
    round: AtomicUsize,
    trouble: Mutex<Vec<String>>,
    /// How many states the readers judged.
    judged: AtomicUsize,
}

impl Watch {
    fn note(&self, what: String) {
        let mut t = self.trouble.lock().unwrap();
        if t.len() < 10 && !t.contains(&what) {
            t.push(what);
        }
    }

    fn found(&self, when: &str) {
        let t = self.trouble.lock().unwrap();
        assert!(t.is_empty(), "{when}, the readers found:\n{}", t.join("\n"));
    }
}

/// Ends the readers when the test ends, also by a failure.
struct StopsReaders<'a>(&'a AtomicBool);

impl Drop for StopsReaders<'_> {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}

/// A reader: every record it reads is whole and SAM's, no record is
/// rewritten in place under it, and the unpacked copy holds content the
/// record names unless the record asks to look at the app first.
fn watch(w: &Watch, record: &Path, apprun: &Path, shas: &[String; 2]) {
    let mut last = Vec::new();
    let mut held: Option<(fs::File, Vec<u8>)> = None;
    let mut parsed: Option<AppEntry> = None;
    while !w.stop.load(SeqCst) {
        let before = w.round.load(SeqCst);
        let first = content_in(apprun);
        let bytes = match fs::read(record) {
            Ok(b) => b,
            Err(e) => {
                w.note(format!("the record could not be read for a moment: {e}"));
                continue;
            }
        };
        let second = content_in(apprun);
        let after = w.round.load(SeqCst);
        if bytes != last {
            // A save replaces the file in one step, so a file opened before
            // still holds the record it held: one that changes was written
            // in place, which passes through a cut-short file that a reader
            // or a hard stop can find.
            if let Some((mut f, seen)) = held.take() {
                if read_from_start(&mut f) != seen {
                    w.note("the record was rewritten in place: a reader, or a hard stop, can find it half written".into());
                }
            }
            held = fs::File::open(record).ok().map(|mut f| {
                let seen = read_from_start(&mut f);
                (f, seen)
            });
            parsed = match serde_json::from_slice::<AppEntry>(&bytes) {
                Ok(e) => Some(e),
                Err(e) => {
                    w.note(format!(
                        "a reader found the record cut short or damaged ({e}, {} bytes)",
                        bytes.len()
                    ));
                    None
                }
            };
            last = bytes;
        }
        if let (Some(e), Some(seen)) = (&parsed, first) {
            if before == after && first == second {
                w.judged.fetch_add(1, SeqCst);
                let named = content_named(e, shas);
                if named != Some(seen) && !e.content_changed_outside {
                    w.note(format!(
                        "the unpacked copy holds content {} while the record names {} and does not ask to look at the app first",
                        CONTENTS[seen],
                        name(named)
                    ));
                }
            }
        }
    }
}

/// The record as saved: whole, SAM's own (its checksum matches), Ready,
/// with the mark of the change outside SAM; and when the unpacked copy is
/// not the content the record names, or the record names the new content,
/// it asks to look at the app first.
fn check_record(when: &str, record: &Path, apprun: &Path, shas: &[String; 2], new: usize) {
    let bytes = fs::read(record).unwrap();
    let raw: serde_json::Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|err| panic!("{when}: the record does not parse: {err}"));
    // The test compares the checksum on the file's own JSON, before the
    // record is read as this SAM's type, so a key this SAM's types drop is
    // not missed.
    let checksum = sam_storage::integrity_of_json(raw.clone()).unwrap();
    assert_eq!(
        raw["integrity"].as_str(),
        Some(checksum.as_str()),
        "{when}: the record's checksum does not match"
    );
    let e: AppEntry = serde_json::from_value(raw)
        .unwrap_or_else(|err| panic!("{when}: the record does not parse as an app record: {err}"));
    assert_eq!(e.state(), AppState::Ready, "{when}: the app's state");
    assert!(
        e.changed_outside,
        "{when}: the mark set before (a change outside SAM) was cleared"
    );
    let (named, unpacked) = (content_named(&e, shas), content_in(apprun));
    assert!(named.is_some(), "{when}: the record names neither content");
    if named != unpacked || named == Some(new) {
        assert!(
            e.content_changed_outside,
            "{when}: the record names content {}, the unpacked copy is {}, and the record does not ask to look at the app first",
            name(named),
            name(unpacked)
        );
    }
}

/// *Unpack Again* ended by SIGKILL at ten moments spread over one whole
/// run of `sam-jail reextract` leaves a record that parses, whose checksum
/// matches, of a Ready app, with the mark set before the kill and, once the
/// new content may be unpacked, the mark that asks to look at it first;
/// *Unpack Again* run once more succeeds. Readers check the same of the
/// states they see in between.
#[test]
fn an_unpack_again_ended_by_a_kill_leaves_a_whole_record_with_its_marks() {
    // The test reaps every child of the test process, so a second test in
    // this program, running beside it, would lose its children to it.
    assert_eq!(
        include_str!("killed_unpack.rs")
            .matches(concat!("#[", "test]"))
            .count(),
        1,
        "killed_unpack.rs must hold this one test only"
    );
    assert!(
        !include_str!("person_terminal/mod.rs").contains(concat!("#[", "test]")),
        "the module killed_unpack.rs uses must hold no test"
    );
    if !sam_runner::contracts::isolated_only("ending sam-jail with SIGKILL while it unpacks") {
        return;
    }
    let begun = Instant::now();
    let end = Deadline::after(LIMIT);
    if !bwrap_works(&end) {
        sam_runner::contracts::skip("bubblewrap cannot run here (SAM unpacks inside a sandbox)")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    adopt_leftovers();
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    for d in ["config", "home", "images"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let contents = CONTENTS.map(|c| fixture(root, c, &end));
    let shas = [sha256(&contents[0]), sha256(&contents[1])];
    let img = root.join("images/Tool-1.0-x86_64.AppImage");
    fs::copy(&contents[0], &img).unwrap();
    let added = sam(
        root,
        &[
            "--json",
            "add",
            img.to_str().unwrap(),
            "--no-launcher",
            "--accept",
        ],
        &end,
    );
    let line = added.stdout.split(|b| *b == b'\n').rfind(|l| !l.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(line.unwrap()).unwrap();
    let id = envelope["data"]["app"]["id"].as_str().unwrap().to_string();
    let paths = Paths::rooted(root);
    let reg = Registry::new(&paths);
    let record = paths.app_file(&id);
    let apprun = paths
        .default_extracted_dir()
        .join(&id)
        .join("AppDir/AppRun");
    assert_eq!(
        content_in(&apprun),
        Some(0),
        "the add did not unpack content A"
    );
    // The mark set before every kill: the record changed outside SAM,
    // which SAM's next save marks.
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    raw["name"] = "Tool, renamed outside SAM".into();
    fs::write(&record, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
    assert!(reg.update(&id, |_| {}).unwrap().unwrap().changed_outside);

    let w = Watch {
        stop: AtomicBool::new(false),
        round: AtomicUsize::new(0),
        trouble: Mutex::new(Vec::new()),
        judged: AtomicUsize::new(0),
    };
    let (mut took, mut killed) = (Vec::new(), 0);
    std::thread::scope(|s| {
        let _stops = StopsReaders(&w.stop);
        for _ in 0..READERS {
            s.spawn(|| watch(&w, &record, &apprun, &shas));
        }
        let mut now = 0;
        for round in 0..MEASURED + KILLS {
            w.round.fetch_add(1, SeqCst);
            // The person looked at the content unpacked last: only that
            // mark is cleared; the mark of the change outside SAM stays.
            reg.update_confirmed(&id, |f| {
                f.content_changed_outside = false;
                Ok(())
            })
            .unwrap();
            let new = 1 - now;
            swap_in(&contents[new], &img);
            if round < MEASURED {
                let started = Instant::now();
                sam(root, &["reextract", &id], &end);
                took.push(started.elapsed());
            } else {
                let kill = round - MEASURED;
                let one = *took.iter().min().unwrap();
                let delay =
                    one * u32::try_from(2 * kill + 1).unwrap() / u32::try_from(2 * KILLS).unwrap();
                killed += usize::from(killed_after(root, &id, delay, kill));
                leftovers_end(kill);
                let when = format!("after kill {kill} ({} ms in)", delay.as_millis());
                check_record(&when, &record, &apprun, &shas, new);
                w.found(&when);
                sam(root, &["reextract", &id], &end);
            }
            let when = format!("after round {round}");
            check_record(&when, &record, &apprun, &shas, new);
            let e = reg.get(&id).unwrap().unwrap();
            assert_eq!(
                (content_named(&e, &shas), content_in(&apprun)),
                (Some(new), Some(new)),
                "{when}: Unpack Again did not unpack the new content"
            );
            w.found(&when);
            now = new;
        }
    });
    w.found("at the end");
    assert!(
        killed >= 3,
        "only {killed} of {KILLS} runs were ended by the kill (one unpacking took {took:?}): the kills tested little"
    );
    assert!(w.judged.load(SeqCst) > 0, "the readers judged nothing");
    assert!(
        begun.elapsed() < LIMIT,
        "the test took longer than {} s",
        LIMIT.as_secs()
    );
    sam_core::errln!(
        "{killed} of {KILLS} runs ended by the kill; one unpacking took {took:?}; the readers judged {} states; {} s in all",
        w.judged.load(SeqCst),
        begun.elapsed().as_secs()
    );
}
