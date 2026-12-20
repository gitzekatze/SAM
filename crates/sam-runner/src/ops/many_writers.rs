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

/// *Unpack Again*, once per window: its hand-in waits until every other
/// writer has finished its rounds of the window, and the last one also
/// until the closing writers hold their copies. While the last one runs,
/// before its window opens, the test confirms only the mark of the new
/// content, as C2 does, so the mark of the change outside SAM stays for its
/// own check; that run's hand-in sets the mark of new content again.
fn unpacking(paths: &Paths, id: &str, board: &Arc<Board>, log: &Log) {
    let _fails = FailsBoard(board);
    let sam = Sam::with_paths(paths.clone()).unwrap();
    note_every_hand_in(noting(log, "unpack", paths.app_file(id)));
    for window in 1..=UNPACKS {
        let b = Arc::clone(board);
        let (paths, app) = (paths.clone(), id.to_string());
        at_hand_in(move || {
            if window == UNPACKS {
                Registry::new(&paths)
                    .update_confirmed(&app, |f| {
                        f.content_changed_outside = false;
                        Ok(())
                    })
                    .unwrap();
            }
            b.windows.store(window, SeqCst);
            b.wait_for(&format!("unpack {window}"), || {
                b.done.iter().all(|d| d.load(SeqCst) >= window * PER_WINDOW)
                    && (window < UNPACKS || b.closing.load(SeqCst) >= CLOSERS)
            });
        });
        sam.reextract(id, false)
            .unwrap_or_else(|e| panic!("unpack {window}: {e:#}"));
        assert!(hand_in_came(), "unpack {window} handed in nothing");
        board.unpacked.store(window, SeqCst);
    }
}

/// The change check after the file is touched, swapped for the other
/// content and swapped back; at the end of each window the file is left
/// with the other content, so the next unpacking reads new content. Each
/// check saves what it found.
fn change_check(
    paths: &Paths,
    id: &str,
    img: &Path,
    contents: &[PathBuf; 2],
    board: &Board,
    log: &Log,
) {
    let _fails = FailsBoard(board);
    let sam = Sam::with_paths(paths.clone()).unwrap();
    note_every_hand_in(noting(log, "change check", paths.app_file(id)));
    let check = |after: &str| {
        at_hand_in(pause);
        let items = sam.refresh(Some(id), false).unwrap();
        assert_eq!(
            items.len(),
            1,
            "the change check after {after} checked no app"
        );
        assert!(
            ["unchanged", "touched", "stale"].contains(&items[0].status.as_str()),
            "the change check after {after} saved no file it checked ({}): {:?}",
            items[0].status,
            items[0].reasons
        );
    };
    for round in 0..ROUNDS {
        board.window_for("change check", round);
        let window = round / PER_WINDOW + 1;
        let (base, other) = (&contents[(window - 1) % 2], &contents[window % 2]);
        touch(img, round);
        check("touching the file");
        swap_in(other, img);
        check("swapping the file");
        swap_in(base, img);
        check("swapping it back");
        if (round + 1).is_multiple_of(PER_WINDOW) {
            swap_in(other, img);
            check("swapping it for the next unpacking");
        }
        board.finished(CHANGE_CHECK, round);
    }
}

/// The end of a start, saved from a copy read before: each start learned a
/// bus name of its own. After the windows, one more start, whose copy is
/// read before the last hand-in and whose end is saved after it. That
/// copy, as it was read.
fn starts(paths: &Paths, id: &str, board: &Board) -> AppEntry {
    let _fails = FailsBoard(board);
    let sam = Sam::with_paths(paths.clone()).unwrap();
    let start = |round: usize, mut copy: AppEntry| {
        let at = started(round);
        let rec = LaunchRecord {
            started_at: at,
            finished_at: at,
            success: true,
            learned_names: vec![learned(round)],
            summary: "the app ended".into(),
            ..Default::default()
        };
        crate::launch::save_launch(&mut copy, &rec, &sam.paths, true)
            .unwrap_or_else(|e| panic!("start {round}: {e:#}"));
    };
    for round in 0..ROUNDS {
        board.window_for("start", round);
        let copy = sam.resolve(id).unwrap();
        pause();
        start(round, copy);
        board.finished(START, round);
    }
    let read = board.closing("start", || sam.resolve(id).unwrap());
    start(ROUNDS, read.clone());
    read
}

/// Settings changes worked out from the settings read before: the
/// writer's own switch, its own variable and its own folders, one added
/// and an older one taken out. After the windows, [`CLOSING_SETTINGS`]
/// makes one more, from settings read before the last hand-in, saved after
/// it.
fn settings(paths: &Paths, id: &str, board: &Board, which: usize) {
    let _fails = FailsBoard(board);
    let sam = Sam::with_paths(paths.clone()).unwrap();
    let change = |round: usize, from: PermissionSet| {
        let mut to = from.clone();
        *switch(&mut to, which) = on(which, round);
        to.environment
            .set
            .insert(variable(which), round.to_string());
        to.filesystem.custom_read.push(folder(which, round));
        if let Some(older) = round.checked_sub(KEPT_FOLDERS) {
            to.filesystem
                .custom_read
                .retain(|f| *f != folder(which, older));
        }
        sam.change_permissions(id, &from, &to)
            .unwrap_or_else(|e| panic!("settings {which}, round {round}: {e:#}"));
    };
    for round in 0..ROUNDS {
        board.window_for(&format!("settings {which}"), round);
        let from = sam.resolve(id).unwrap().profile.permissions;
        pause();
        change(round, from);
        board.finished(SETTINGS[which], round);
    }
    if which == CLOSING_SETTINGS {
        let from = board.closing(&format!("settings {which}"), || {
            sam.resolve(id).unwrap().profile.permissions
        });
        change(ROUNDS, from);
    }
}

/// A menu entry of its own each round, hidden with the ones put back
/// before; every second round they are all put back, except at the end.
/// The entries hidden at the end.
fn menu_entries(paths: &Paths, id: &str, img: &Path, board: &Board) -> BTreeSet<PathBuf> {
    let _fails = FailsBoard(board);
    let sam = Sam::with_paths(paths.clone()).unwrap();
    let (mut made, mut hidden) = (BTreeSet::new(), BTreeSet::new());
    for round in 0..ROUNDS {
        board.window_for("menu", round);
        let file = paths
            .applications_dir
            .join(format!("many-writers-{round}.desktop"));
        fs::write(
            &file,
            format!(
                "[Desktop Entry]\nType=Application\nName=Tool {round}\nExec=\"{}\" %U\n",
                img.display()
            ),
        )
        .unwrap();
        made.insert(file);
        super::overview::menu_entry_tests::meanwhile(pause);
        sam.hide_duplicates(id)
            .unwrap_or_else(|e| panic!("hiding, round {round}: {e:#}"));
        hidden.clone_from(&made);
        if !round.is_multiple_of(2) && round + 1 < ROUNDS {
            sam.restore_menu_entries(id)
                .unwrap_or_else(|e| panic!("putting back, round {round}: {e:#}"));
            hidden.clear();
        }
        board.finished(MENU, round);
    }
    hidden
}

/// Five kinds of writers save one app's record at once, each from a copy
/// it read before, while *Unpack Again* holds its own copy from its start
/// to its hand-in; after the last hand-in, the start and a settings writer
/// save once more, from copies read before it. At the end, whatever order
/// the record lock gave them: every item a writer added and did not take
/// out is there (and none it took out is back), each switch has its
/// owner's last value, the facts are those of the last hand-in (and every
/// field a hand-in changed is one the test names), the state is the one
/// those facts give, and no mark was cleared without a confirmation. A
/// whole copy saved back by one writer loses the others'
/// saves; facts or marks saved from a copy read before the last hand-in
/// undo what it handed in.
#[test]
fn many_writers_at_once_each_keep_what_they_saved() {
    if !bwrap_works() {
        return;
    }
    let begun = Instant::now();
    let t = tempfile::tempdir().unwrap();
    let paths = Paths::rooted(&t.path().join("sam"));
    fs::create_dir_all(&paths.applications_dir).unwrap();
    let (id, img, contents) = app(t.path(), &paths);
    let mut first = Sam::with_paths(paths.clone())
        .unwrap()
        .resolve(&id)
        .unwrap()
        .profile
        .permissions;
    for which in 0..2 {
        assert!(
            !*switch(&mut first, which),
            "settings {which}: its switch is on from the start, so its last value would not show"
        );
    }
    let board = Arc::new(Board {
        windows: AtomicUsize::new(0),
        unpacked: AtomicUsize::new(0),
        done: Default::default(),
        closing: AtomicUsize::new(0),
        failed: AtomicBool::new(false),
        end: begun + LIMIT,
    });
    let log: Log = Arc::default();
    let (hidden, closing_copy) = std::thread::scope(|s| {
        let (paths, id, img, contents, board, log) = (&paths, &id, &img, &contents, &board, &log);
        s.spawn(move || unpacking(paths, id, board, log));
        s.spawn(move || change_check(paths, id, img, contents, board, log));
        let start_writer = s.spawn(move || starts(paths, id, board));
        for which in 0..2 {
            s.spawn(move || settings(paths, id, board, which));
        }
        let hidden = s
            .spawn(move || menu_entries(paths, id, img, board))
            .join()
            .unwrap();
        (hidden, start_writer.join().unwrap())
    });

    let raw: serde_json::Value =
        serde_json::from_slice(&fs::read(paths.app_file(&id)).unwrap()).unwrap();
    assert!(
        raw.get("state").is_none(),
        "the record stores a state: {}",
        raw["state"]
    );
    // The test compares the checksum on the file's own JSON, before the
    // record is read as this SAM's type, so a key this SAM's types drop is
    // not missed.
    let checksum = sam_storage::integrity_of_json(raw.clone()).unwrap();
    assert_eq!(
        raw["integrity"].as_str(),
        Some(checksum.as_str()),
        "the record's checksum does not match: SAM did not save it last"
    );
    let end: AppEntry = serde_json::from_value(raw).unwrap();
    let p = &end.profile.permissions;

    // Every item added and not taken out is there; none taken out is back.
    for which in 0..2 {
        let last = last_round(which);
        for round in 0..=last {
            let kept = round + KEPT_FOLDERS > last;
            assert_eq!(
                p.filesystem.custom_read.contains(&folder(which, round)),
                kept,
                "settings {which}: the folder of round {round} {}: {:?}",
                if kept { "is lost" } else { "came back" },
                p.filesystem.custom_read
            );
        }
    }
    for round in 0..=ROUNDS {
        assert!(
            p.dbus.session.own.contains(&learned(round)),
            "the bus name the start of round {round} learned is lost: {:?}",
            p.dbus.session.own
        );
    }
    let listed: BTreeSet<PathBuf> = end
        .hidden_entries
        .iter()
        .map(|h| h.modified.clone())
        .collect();
    assert_eq!(
        listed, hidden,
        "the menu entries the record lists as hidden"
    );
    for f in &hidden {
        assert!(
            fs::read_to_string(f)
                .unwrap()
                .contains(&format!("X-SAM-HiddenBy={id}")),
            "{} is not hidden",
            f.display()
        );
    }

    // Each switch has its owner's last value.
    let mut switches = p.clone();
    for which in 0..2 {
        let last = last_round(which);
        assert_eq!(
            *switch(&mut switches, which),
            on(which, last),
            "settings {which}: its switch"
        );
        assert_eq!(
            p.environment.set.get(&variable(which)),
            Some(&last.to_string()),
            "settings {which}: its variable"
        );
    }
    assert_eq!(
        end.last_launch.as_ref().map(|l| l.started_at),
        Some(started(ROUNDS)),
        "the last start's end"
    );
    assert_eq!(end.last_launched, Some(started(ROUNDS)));

    // The facts are those of the last hand-in, by the order of the saves,
    // though two saves came after it from copies read before it.
    let log = log.lock().unwrap();
    assert_eq!(
        log.iter().filter(|h| h.by == "unpack").count(),
        UNPACKS,
        "not every unpacking handed in its facts"
    );
    // Every field a hand-in changed is named as a fact, or as one of the
    // other fields a hand-in changes: a fact field added later that a
    // hand-in in this test changes fails here until it is named, instead of
    // going uncompared below.
    let changed: BTreeSet<&str> = log
        .iter()
        .flat_map(|h| h.changed.iter().map(String::as_str))
        .collect();
    assert!(
        changed.contains("extraction"),
        "no hand-in changed the unpacked copy, so the fields the hand-ins changed were not seen: {changed:?}"
    );
    for field in &changed {
        assert!(
            FACTS.contains(field) || HANDED_IN_TOO.contains(field),
            "a hand-in changed `{field}`, which neither FACTS nor HANDED_IN_TOO names: name it in FACTS when only the long jobs' facts set it"
        );
    }
    let HandIn {
        by,
        record: last_handed_in,
        ..
    } = log.last().expect("nothing was handed in");
    assert_eq!(
        *by, "unpack",
        "the last hand-in is not the last unpacking's"
    );
    assert_ne!(
        facts_of(&closing_copy),
        facts_of(last_handed_in),
        "the closing start read the facts of the last hand-in, so a save of facts from its copy would not show"
    );
    assert_eq!(
        facts_of(&end),
        facts_of(last_handed_in),
        "the facts are not those of the last hand-in: a save after it wrote facts from an older copy"
    );

    // The state is the one the facts give.
    assert_eq!(end.state(), derived(&facts_of(&end)));

    // No mark was cleared without a confirmation.
    assert!(
        end.changed_outside,
        "the mark of the change outside SAM was cleared"
    );
    assert!(
        last_handed_in.content_changed_outside && !closing_copy.content_changed_outside,
        "the last unpacking did not mark its new content after the test confirmed that mark, or the closing start's copy holds that mark: the mark was not tested"
    );
    assert!(
        end.content_changed_outside,
        "the mark for the new content was cleared without a confirmation"
    );
    assert!(
        begun.elapsed() < LIMIT,
        "the test took longer than {} s",
        LIMIT.as_secs()
    );
}
