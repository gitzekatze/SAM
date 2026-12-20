//! Many writers on one app record at once (plan decision 10, the records
//! spec's stress test S1). *Unpack Again*, the change check, the end of a
//! start, two settings changes and the hiding and putting back of menu
//! entries each run in a thread of their own, for a fixed number of
//! rounds, on one app. Each writer owns its switches, folders, names and
//! entries, so what the record must hold at the end follows from each
//! writer's own sequence, whatever order the record lock gives them: the
//! test asserts nothing about that order. The jobs that hand in facts note
//! each hand-in under the record lock, so their order is known exactly.
//!
//! Test hooks hold *Unpack Again* between its read of the record and its
//! hand-in until every other writer has saved again, so every one of their
//! saves lands in that window; the other writers pause between their own
//! read and save. A writer that copied the record at its start and saved
//! that copy back would undo what the others saved meanwhile.
//!
//! Two saves come after the last hand-in: the start and the first settings
//! writer read the record once more while the last *Unpack Again* waits
//! before its hand-in, and save after it. The test confirms only the mark
//! of the new content while that unpacking runs, as C2 does, so the mark of
//! the change outside SAM stays for its own check. The start's copy holds
//! neither that unpacking's facts nor the mark of its new content; the
//! settings writer's copy is its settings only. A save that wrote facts or
//! marks from the start's copy would undo what the last hand-in saved.

use super::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::facts::tests::{at_hand_in, bwrap_works, hand_in_came, note_every_hand_in};

/// How often *Unpack Again* runs; each run holds one window open.
const UNPACKS: usize = 3;
/// How many rounds each other writer makes in each window.
const PER_WINDOW: usize = 2;
/// How many rounds each other writer makes in the windows.
const ROUNDS: usize = UNPACKS * PER_WINDOW;
/// How many of its latest folders a settings writer keeps; it takes out
/// each older one.
const KEPT_FOLDERS: usize = 2;
/// The time the whole test may take: it took under 1 s in the test VM, so
/// this leaves room for a slower machine.
const LIMIT: Duration = Duration::from_secs(60);
/// When the first start of the test began (any fixed time).
const FIRST_START: i64 = 1_800_000_000;

/// The writers other than *Unpack Again*, by their place in
/// [`Board::done`].
const CHANGE_CHECK: usize = 0;
const START: usize = 1;
const SETTINGS: [usize; 2] = [2, 3];
const MENU: usize = 4;
const OTHERS: usize = 5;
/// The settings writer that saves once more after the last hand-in, beside
/// the start: its round [`ROUNDS`], after the windows.
const CLOSING_SETTINGS: usize = 0;
/// How many writers save after the last hand-in: the start and
/// [`CLOSING_SETTINGS`].
const CLOSERS: usize = 2;

/// The fields of a record that only the long jobs' facts set
/// ([`super::facts`]), by their names in the saved record. The test requires
/// every field that a hand-in of facts changes to be named here or in
/// [`HANDED_IN_TOO`], so a fact field added later that a hand-in in this test
/// changes fails the test until it is named, instead of going uncompared.
const FACTS: &[&str] = &[
    "name",
    "source_path",
    "source",
    "source_missing",
    "unpack_failed",
    "appimage_type",
    "extraction",
    "metadata",
    "signature",
    "signing_key_changed",
    "detection",
    "recommended",
    "category",
    "recommendation_notes",
    "desktop_entry",
    "last_error",
];

/// The fields a hand-in of facts changes besides [`FACTS`], which are no
/// facts: the mark of new content, which the test checks on its own, and the
/// note of new needs and the settings (their `user_modified`), which the
/// settings writers change too.
const HANDED_IN_TOO: &[&str] = &["content_changed_outside", "pending_changes", "profile"];

/// One hand-in of facts: which writer handed in, the record as its facts
/// left it, and the fields of the record it changed.
struct HandIn {
    by: &'static str,
    record: AppEntry,
    changed: BTreeSet<String>,
}

/// Every hand-in of facts, in the order the record was saved.
type Log = Arc<Mutex<Vec<HandIn>>>;

/// What the writers share: how many windows *Unpack Again* has opened and
/// how many of its runs have ended, how many rounds each other writer has
/// finished, how many closing writers hold their copy, and whether a
/// writer failed.
struct Board {
    windows: AtomicUsize,
    unpacked: AtomicUsize,
    done: [AtomicUsize; OTHERS],
    closing: AtomicUsize,
    failed: AtomicBool,
    end: Instant,
}

impl Board {
    /// Waits until `ready`; fails when another writer failed or the test's
    /// time is up. Polls: nothing here depends on how long a wait takes.
    fn wait_for(&self, what: &str, ready: impl Fn() -> bool) {
        while !ready() {
            assert!(!self.failed.load(SeqCst), "{what}: another writer failed");
            assert!(
                Instant::now() < self.end,
                "{what}: not within the test's {} s",
                LIMIT.as_secs()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until *Unpack Again* holds open the window of `round`.
    fn window_for(&self, writer: &str, round: usize) {
        self.wait_for(&format!("{writer}, round {round}"), || {
            self.windows.load(SeqCst) > round / PER_WINDOW
        });
    }

    fn finished(&self, writer: usize, round: usize) {
        self.done[writer].store(round + 1, SeqCst);
    }

    /// A closing writer's copy, read with `read` once the change check has
    /// saved for the last time, while the last *Unpack Again* waits for it
    /// before its hand-in. Returns once that run has ended, so what the
    /// writer saves next lands after the last hand-in, from a copy read
    /// before it.
    fn closing<T>(&self, writer: &str, read: impl FnOnce() -> T) -> T {
        let what = format!("{writer}, closing");
        self.wait_for(&what, || self.done[CHANGE_CHECK].load(SeqCst) >= ROUNDS);
        let copy = read();
        self.closing.fetch_add(1, SeqCst);
        self.wait_for(&what, || self.unpacked.load(SeqCst) >= UNPACKS);
        copy
    }
}

/// Marks the board failed when its writer's thread ends by a panic, so the
/// other writers stop waiting for it.
struct FailsBoard<'a>(&'a Board);

impl Drop for FailsBoard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.failed.store(true, SeqCst);
        }
    }
}

/// Widens a writer's window between its read and its save. Nothing depends
/// on its length.
fn pause() {
    std::thread::sleep(Duration::from_millis(3));
}

/// Notes each hand-in on this thread in `log`, under the record lock, with
/// the fields it changed: those in which the record as the facts left it
/// differs from the record's file `record`, which the record lock keeps as it
/// was read for the hand-in until the hand-in saves.
fn noting(log: &Log, writer: &'static str, record: PathBuf) -> impl FnMut(&AppEntry) + 'static {
    let log = Arc::clone(log);
    move |e| {
        let read: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        let set = serde_json::to_value(e).unwrap();
        let (read, set) = (read.as_object().unwrap(), set.as_object().unwrap());
        let changed = read
            .keys()
            .chain(set.keys())
            .filter(|k| read.get(*k) != set.get(*k))
            .cloned()
            .collect();
        log.lock().unwrap().push(HandIn {
            by: writer,
            record: e.clone(),
            changed,
        });
    }
}

/// The record's facts as saved.
fn facts_of(e: &AppEntry) -> serde_json::Value {
    let all = serde_json::to_value(e).unwrap();
    FACTS
        .iter()
        .map(|k| (k.to_string(), all.get(*k).cloned().unwrap_or_default()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The app's state as the records spec derives it from the facts alone
/// (4.3): no file, Missing; nothing unpacked or the unpacking failed,
/// Broken; the file seen is not the one unpacked, Stale; unsafe to sandbox,
/// Unsafe; otherwise Ready.
fn derived(facts: &serde_json::Value) -> AppState {
    let set = |k: &str| facts[k].as_bool().unwrap_or(false);
    if set("source_missing") {
        AppState::Missing
    } else if facts["extraction"].is_null() || set("unpack_failed") {
        AppState::Broken
    } else if facts["extraction"]["source"]["sha256"] != facts["source"]["sha256"] {
        AppState::Stale
    } else if facts["detection"]["verdict"] == "unsafe-to-sandbox" {
        AppState::Unsafe
    } else {
        AppState::Ready
    }
}

fn folder(which: usize, round: usize) -> String {
    format!("~/many-writers-{which}-{round}")
}

fn variable(which: usize) -> String {
    format!("MANY_WRITERS_{which}")
}

/// The last round of a settings writer: the closing one for
/// [`CLOSING_SETTINGS`].
fn last_round(which: usize) -> usize {
    if which == CLOSING_SETTINGS {
        ROUNDS
    } else {
        ROUNDS - 1
    }
}

/// The value a settings writer gives its switch in `round`: on in its last
/// round and in every second round before, so its last value is not the
/// one the switch has at the start (off), and a lost last save shows.
fn on(which: usize, round: usize) -> bool {
    (last_round(which) - round).is_multiple_of(2)
}

fn switch(p: &mut PermissionSet, which: usize) -> &mut bool {
    if which == 0 {
        &mut p.devices.webcam
    } else {
        &mut p.devices.gamepads
    }
}

fn learned(round: usize) -> String {
    format!("org.example.ManyWriters.Round{round}")
}

fn started(round: usize) -> i64 {
    FIRST_START + i64::try_from(round).unwrap()
}

/// Sets the file's time of change, as a copy tool that keeps the content.
fn touch(file: &Path, round: usize) {
    let f = fs::File::options().write(true).open(file).unwrap();
    let secs = 1_700_000_000 + u64::try_from(round).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

/// Puts a copy of `content` at `file` in one step, as another app swaps it.
fn swap_in(content: &Path, file: &Path) {
    let next = file.with_extension("next");
    fs::copy(content, &next).unwrap();
    fs::rename(&next, file).unwrap();
}

/// An app of two contents, A and B, added from A and looked at, whose
/// record was then changed outside SAM; its ID, the AppImage's file and the
/// two contents.
fn app(dir: &Path, paths: &Paths) -> (String, PathBuf, [PathBuf; 2]) {
    let contents = ["A", "B"].map(|c| {
        let p = dir.join(format!("content-{c}.AppImage"));
        let mut spec = sam_intake::testkit::FixtureSpec::hello("Tool");
        spec.apprun.push_str(&format!("# content {c}\n"));
        sam_intake::testkit::build(&p, &spec).unwrap();
        p
    });
    let img = dir.join("Tool.AppImage");
    fs::copy(&contents[0], &img).unwrap();
    let sam = Sam::with_paths(paths.clone()).unwrap();
    let id = sam
        .add(
            &img,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    sam.mark_reviewed(&id).unwrap();
    // A change outside SAM, which SAM marks at its next save: no writer
    // may clear the mark.
    let file = paths.app_file(&id);
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    raw["name"] = "Tool, renamed outside SAM".into();
    fs::write(&file, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
    let marked = sam.registry().update(&id, |_| {}).unwrap().unwrap();
    assert!(
        marked.changed_outside,
        "the change outside SAM is not marked"
    );
    (id, marked.source_path, contents)
}
