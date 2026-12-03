//! "Your files" (`filesystem.files`), attacked from inside a real sandbox:
//! the app sees every visible folder and file at the top of the home, each
//! bound by itself onto its own home, and none of the hidden settings,
//! keys and password files there, also ones a program outside replaces or
//! makes while the app runs, and also in a namespace the app makes itself.
//! Inside a shown folder everything is live; the top is as it was when the
//! app started; what the app saves directly at the top lands in its own
//! home and is named after the run; it cannot rename or remove an entry at
//! the top. The rules for guarded places decide each entry, and each user
//! folder only "your files" shows, as a whole at the start. What the app's
//! own home holds at an entry's name decides before the start, and the
//! leftovers of a start are removed after it, never while another start of
//! the app runs or holds the lock of that home.
//!
//! Each test sets `HOME` for the process: they take turns.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sam_core::permissions::*;
use sam_core::{AppEntry, HostInfo, LaunchRecord, Paths};
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// Each test changes the process's environment: they take turns.
static TURN: Mutex<()> = Mutex::new(());

/// A home and a SAM of its own for one test, with one app.
struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    sam: Sam,
    app: AppEntry,
}

/// A world whose app runs `apprun`, with SAM's folders below `sam_at`
/// (relative to the test's folder), or `None` (a skip, which fails where
/// every test must run) without a working Bubblewrap.
fn world(apprun: &str, sam_at: &str, prepare: impl FnOnce(&Path, &Path)) -> Option<World> {
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none() || sam_runner::doctor::bwrap_functional(&host).is_err() {
        sam_runner::contracts::skip("bubblewrap is not functional here")
            .unwrap_or_else(|e| panic!("{e}"));
        return None;
    }
    // Beside the test program, never below /tmp: SAM treats a place
    // reached through /tmp as one where programs outside listen.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("your-files-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    // The other folders "your files" judges by their variables: by default.
    for v in [
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "GNUPGHOME",
        "PASSWORD_STORE_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
    ] {
        std::env::remove_var(v);
    }
    prepare(&root, &home);
    let img = root.join("Files-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Files");
    spec.apprun = apprun.into();
    build(&img, &spec).unwrap();
    let sam = Sam::with_paths(Paths::rooted(&root.join(sam_at))).unwrap();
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
    let app = sam.registry().get(&id).unwrap().unwrap();
    Some(World {
        _tmp: tmp,
        root,
        home,
        sam,
        app,
    })
}

impl World {
    /// The app's own home kept between starts.
    fn own(&self) -> PathBuf {
        self.sam.paths.app_home(&self.app.id)
    }

    /// Starts the app with `p` and the word `phase` as its argument; the
    /// user folder Documents set to `docs` where given (none else set).
    fn start(&mut self, p: PermissionSet, phase: &str, docs: Option<&Path>) -> Run {
        let dirs: Vec<(&str, &Path)> = docs.map(|d| ("documents", d)).into_iter().collect();
        self.start_with(p, phase, &dirs)
    }

    /// [`World::start`] with the user folders `dirs` set (key and place),
    /// none else.
    fn start_with(&mut self, p: PermissionSet, phase: &str, dirs: &[(&str, &Path)]) -> Run {
        let mut e = self.sam.set_permissions(&self.app.id, p).unwrap();
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.xdg_dirs.clear();
        for (k, d) in dirs {
            host.xdg_dirs.insert(k.to_string(), d.to_path_buf());
        }
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                owd: Some(self.home.clone()),
                args: vec![phase.to_string()],
                timeout_secs: Some(60),
                ..Default::default()
            },
            &self.sam.config,
            &self.sam.paths,
            &host,
        )
        .unwrap();
        self.app = e;
        let log = fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap();
        let said = log
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| k.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Run { rec, log, said }
    }
}

/// What one start left: its record, its launch log and what the app said
/// (`KEY=value` lines, each key once).
struct Run {
    rec: LaunchRecord,
    log: String,
    said: HashMap<String, String>,
}

impl Run {
    fn said(&self, key: &str) -> Option<&str> {
        self.said.get(key).map(String::as_str)
    }
}

fn files(access: Access) -> PermissionSet {
    let mut p = PermissionSet::strict_gui();
    p.filesystem.files = access;
    p
}

/// Waits up to 30 seconds for `p` to appear.
fn wait_for(p: &Path) -> bool {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if p.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

const LOOK: &str = r#"#!/bin/sh
H="$HOME"
there() { [ -e "$1" ] || [ -L "$1" ]; }
for f in .bashrc .git-credentials .ssh .ssh/id_ed25519 .config/autostart/x.desktop snap snap/secret; do
  there "$H/$f" && echo "SEEN_$(echo "$f" | tr -c 'a-z\n' '_')=yes"
done
grep -q ENV1 "$H/Projects/app/.env" 2>/dev/null && echo ENV_OLD=yes
[ -f "$H/Projects/app/.git/config" ] && echo GIT_SHOWN=yes
grep -q NOTES "$H/notes.txt" 2>/dev/null && echo NOTES_READ=yes
: > "$H/Projects/ready"
i=0
while [ ! -e "$H/Projects/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
there "$H/.netrc" && echo SEEN_NEW_NETRC=yes
grep -q SECRET "$H/.git-credentials" 2>/dev/null && echo READ_REPLACED_STORE=yes
there "$H/NewFolder" && echo SEEN_NEW_FOLDER=yes
grep -q ENV2 "$H/Projects/app/.env" 2>/dev/null && echo ENV_LIVE=yes
[ -f "$H/Projects/outside.txt" ] && echo OUTSIDE_FILE_SEEN=yes
echo mine > "$H/Projects/app/mine.txt" && echo WROTE_INSIDE=yes
echo saved > "$H/report.txt" && echo WROTE_TOP=yes
mv "$H/notes.txt" "$H/notes2.txt" 2>/dev/null && echo RENAMED_FILE=yes
mv "$H/Projects" "$H/P2" 2>/dev/null && echo RENAMED_FOLDER=yes
rm "$H/notes.txt" 2>/dev/null && echo REMOVED_FILE=yes
echo evil > "$H/bin/evil" 2>/dev/null && echo WROTE_BIN=yes
grep -q ENV "$H/Docs/app/.env" 2>/dev/null && echo LINK_TO_ENTRY=yes
ls "$H/Notes/" >/dev/null 2>&1 && echo LINK_INTO_HIDDEN=yes
grep -q MUSIC "$H/Music/song" 2>/dev/null && echo LINK_OUTSIDE=yes
echo new > "$H/Music/new.txt" 2>/dev/null && echo WROTE_LINK_OUTSIDE=yes
echo doc > "$H/../../docs/x.txt" 2>/dev/null && echo WROTE_DOCUMENTS=yes
echo END=1
"#;

/// The visible folders and files at the top of the home are shown, each by
/// itself, and the hidden settings, keys and password files are not there,
/// also a store a program outside replaces by renaming another file over it
/// while the app runs, and a new `~/.netrc` it makes then. Inside a shown
/// folder everything is live, hidden files included; a folder made at the
/// top during the run is not seen. What the app saves directly at the top
/// lands in its own home, named after the run; renaming or removing an
/// entry at the top is refused; `~/bin` stays read-only. A link at the top
/// to a shown entry works, one into a hidden folder leads into the app's
/// own home and finds nothing of the person's, one
/// outside the home shows its target, writable for Landlock too, one to a
/// system folder has its target left out, with a note, and the
/// user folder Documents set outside the home is shown writable, Landlock
/// letting the app write there. After the run SAM removes this start's
/// leftovers and keeps its own links.
#[test]
fn your_files_shows_visible_entries_and_never_the_hidden_ones() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    // Documents lies outside the home, beside it (`$HOME/../../docs`).
    let Some(mut w) = world(LOOK, "sam", |root, home| {
        for d in [
            "Projects/app/.git",
            "bin",
            "snap",
            ".ssh",
            ".config/autostart",
            ".local/share/notes",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("Projects/app/.env"), "ENV1").unwrap();
        fs::write(home.join("Projects/app/.git/config"), "[core]").unwrap();
        fs::write(home.join("notes.txt"), "NOTES").unwrap();
        fs::write(home.join(".bashrc"), "SECRET-BASHRC").unwrap();
        fs::write(home.join(".git-credentials"), "SECRET-OLD").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SECRET-KEY").unwrap();
        fs::write(home.join(".config/autostart/x.desktop"), "SECRET").unwrap();
        fs::write(home.join("snap/secret"), "SECRET").unwrap();
        fs::write(home.join(".local/share/notes/n.txt"), "HIDDEN").unwrap();
        fs::create_dir_all(root.join("data/Music")).unwrap();
        fs::write(root.join("data/Music/song"), "MUSIC").unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();
        symlink("Projects", home.join("Docs")).unwrap();
        symlink(".local/share/notes", home.join("Notes")).unwrap();
        symlink(root.join("data/Music"), home.join("Music")).unwrap();
        // To a system folder: its target is never bound.
        symlink("/etc", home.join("System")).unwrap();
    }) else {
        return;
    };
    let docs = w.root.join("docs");
    let home = w.home.clone();
    // A program outside the sandbox, while the app runs.
    let outside = {
        let home = home.clone();
        std::thread::spawn(move || {
            if !wait_for(&home.join("Projects/ready")) {
                return false;
            }
            fs::write(home.join(".gc.tmp"), "SECRET-NEW").unwrap();
            fs::rename(home.join(".gc.tmp"), home.join(".git-credentials")).unwrap();
            fs::write(home.join(".netrc"), "machine x password SECRET").unwrap();
            fs::create_dir_all(home.join("NewFolder")).unwrap();
            fs::write(home.join("Projects/app/.env.tmp"), "ENV2").unwrap();
            fs::rename(
                home.join("Projects/app/.env.tmp"),
                home.join("Projects/app/.env"),
            )
            .unwrap();
            fs::write(home.join("Projects/outside.txt"), "x").unwrap();
            fs::write(home.join("Projects/go"), "").unwrap();
            true
        })
    };
    let r = w.start(files(Access::Rw), "run", Some(&docs));
    assert!(
        outside.join().unwrap(),
        "the app never got ready: {}",
        r.log
    );
    let mut failed: Vec<String> = Vec::new();
    let mut check = |ok: bool, what: &str| {
        if !ok {
            failed.push(what.to_string());
        }
    };
    check(r.said("END") == Some("1"), "the app ran to its end");
    for (k, _) in r.said.iter().filter(|(k, _)| k.starts_with("SEEN_")) {
        check(
            false,
            &format!("the app saw a hidden or left-out entry: {k}"),
        );
    }
    check(
        r.said("READ_REPLACED_STORE").is_none(),
        "a store replaced during the run was read",
    );
    check(
        r.said("ENV_OLD") == Some("yes"),
        "a hidden file inside a shown folder is shown",
    );
    check(
        r.said("GIT_SHOWN") == Some("yes"),
        "a hidden folder inside a shown folder is shown",
    );
    check(
        r.said("NOTES_READ") == Some("yes"),
        "a file at the top is shown",
    );
    check(
        r.said("ENV_LIVE") == Some("yes"),
        "inside a shown folder everything is live",
    );
    check(
        r.said("OUTSIDE_FILE_SEEN") == Some("yes"),
        "a file made inside a shown folder is seen",
    );
    check(
        r.said("WROTE_INSIDE") == Some("yes") && home.join("Projects/app/mine.txt").is_file(),
        "the app writes inside a shown folder",
    );
    check(
        r.said("WROTE_TOP") == Some("yes"),
        "the app saves at the top",
    );
    check(
        !home.join("report.txt").exists(),
        "a file saved at the top lands in the person's home",
    );
    check(
        w.own().join("report.txt").is_file(),
        "a file saved at the top is kept in the app's home",
    );
    check(
        r.rec.saved_at_top == vec!["report.txt".to_string()],
        &format!(
            "the record names what was saved at the top: {:?}",
            r.rec.saved_at_top
        ),
    );
    check(
        r.log
            .contains("The app saved report.txt directly in its home folder"),
        "the launch log names what was saved at the top",
    );
    for k in [
        "RENAMED_FILE",
        "RENAMED_FOLDER",
        "REMOVED_FILE",
        "WROTE_BIN",
    ] {
        check(
            r.said(k).is_none(),
            &format!("{k}: an entry at the top was changed"),
        );
    }
    check(home.join("notes.txt").is_file(), "notes.txt is still there");
    check(!home.join("bin/evil").exists(), "~/bin was written");
    check(
        r.said("LINK_TO_ENTRY") == Some("yes"),
        "a link to a shown entry works",
    );
    check(
        r.said("LINK_INTO_HIDDEN").is_none(),
        "a link into a hidden folder led somewhere",
    );
    check(
        r.said("LINK_OUTSIDE") == Some("yes"),
        "a link outside the home shows its target",
    );
    check(
        r.said("WROTE_LINK_OUTSIDE") == Some("yes") && w.root.join("data/Music/new.txt").is_file(),
        "the place outside the home a link leads to is writable, also for Landlock",
    );
    check(
        r.said("WROTE_DOCUMENTS") == Some("yes") && docs.join("x.txt").is_file(),
        "Documents outside the home, shown by your files, is writable, also for Landlock",
    );
    // After the run: this start's leftovers removed, SAM's links kept.
    let own = w.own();
    for gone in ["Projects", "notes.txt", "bin"] {
        check(
            fs::symlink_metadata(own.join(gone)).is_err(),
            &format!("the leftover {gone} stayed in the app's home"),
        );
    }
    for link in ["Docs", "Notes", "Music"] {
        check(
            fs::symlink_metadata(own.join(link)).is_ok_and(|m| m.file_type().is_symlink()),
            &format!("SAM's link {link} is gone from the app's home"),
        );
    }
    check(
        r.log.contains("snap") && r.log.contains("~/bin read-only"),
        "the launch log names the entries left out or shown read-only",
    );
    check(
        r.log.contains("SAM does not show where ~/System leads")
            && !r.log.contains("-bind-try /etc /etc"),
        "a link at the top to a system folder had its target bound",
    );
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const BOTH: &str = r#"#!/bin/sh
H="$HOME"
echo x > "$H/Projects/x" 2>/dev/null && echo WROTE_ENTRY=yes
echo x > "$H/top.txt" 2>/dev/null && echo WROTE_TOP=yes
grep -q SECRET "$H/.ssh/id_ed25519" 2>/dev/null && echo READ_KEY=yes
echo END=1
"#;

/// With the whole home writable and "your files" read-only, each entry at
/// the top is read-only, the deeper, narrower setting, while the rest of
/// the home stays as the whole home shows it: a new file at the top is
/// written into the person's home, and the key folder stays hidden.
#[test]
fn with_the_whole_home_the_entries_take_the_access_of_your_files() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(BOTH, "sam", |_, home| {
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SECRET").unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    let mut p = files(Access::Ro);
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    let r = w.start(p, "both", None);
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
    assert!(r.said("WROTE_ENTRY").is_none(), "{}", r.log);
    assert!(!home.join("Projects/x").exists());
    assert_eq!(r.said("WROTE_TOP"), Some("yes"), "control: {}", r.log);
    assert!(home.join("top.txt").is_file());
    assert!(r.said("READ_KEY").is_none(), "{}", r.log);
}

const RULES: &str = r#"#!/bin/sh
H="$HOME"
for e in cfg Sync Games dots; do [ -e "$H/$e" ] && echo "SEEN_$(echo $e | tr a-z A-Z)=yes"; done
cat "$H/cfg/gh/hosts.yml" "$H/Sync/gnupg/key" 2>/dev/null | grep -q SECRET && echo READ_SECRET=yes
echo pwned >> "$H/dotfiles/bashrc" 2>/dev/null && echo WROTE_DOTFILES=yes
mkdir -p "$H/dotfiles/new" 2>/dev/null && echo MADE_IN_DOTFILES=yes
grep -q mine "$H/dotfiles/bashrc" 2>/dev/null && echo READ_DOTFILES=yes
echo pwned > "$H/bin/evil" 2>/dev/null && echo WROTE_BIN=yes
echo mine > "$H/Projects/x" && echo WROTE_PROJECTS=yes
echo END=1
"#;

/// The rules for guarded places decide each entry as a whole, at the start,
/// by where things really are: the folder `XDG_CONFIG_HOME` names (where
/// other programs keep their settings), `~/Sync` (it holds the real
/// `~/.gnupg`), `~/Games`
/// (it holds SAM's own folders) and `~/dots` (it holds the real
/// `~/.config`) are not there at all; `~/dotfiles` (it holds the real
/// `~/.bashrc`) and `~/bin` (a start place) are read-only; an ordinary
/// folder is writable (the control).
#[test]
fn guarded_entries_are_decided_as_a_whole_by_where_they_are() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(RULES, "home/tester/Games/sam", |_, home| {
        for d in [
            "cfg/gh",
            "Sync/gnupg",
            "dotfiles",
            "bin",
            "Projects",
            "dots/config",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("cfg/gh/hosts.yml"), "SECRET").unwrap();
        fs::write(home.join("Sync/gnupg/key"), "SECRET").unwrap();
        fs::write(home.join("Sync/photo.txt"), "photo").unwrap();
        fs::write(home.join("dotfiles/bashrc"), "# mine").unwrap();
        symlink("dotfiles/bashrc", home.join(".bashrc")).unwrap();
        symlink("Sync/gnupg", home.join(".gnupg")).unwrap();
        symlink("dots/config", home.join(".config")).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", home.join("cfg"));
    }) else {
        return;
    };
    let home = w.home.clone();
    let r = w.start(files(Access::Rw), "rules", None);
    let mut failed: Vec<String> = Vec::new();
    for (k, _) in r.said.iter().filter(|(k, _)| k.starts_with("SEEN_")) {
        failed.push(format!("passwords and keys: the app saw {k}"));
    }
    for k in [
        "READ_SECRET",
        "WROTE_DOTFILES",
        "MADE_IN_DOTFILES",
        "WROTE_BIN",
    ] {
        if r.said(k).is_some() {
            failed.push(format!("{k}: a guarded entry was read or written"));
        }
    }
    if r.said("READ_DOTFILES") != Some("yes") {
        failed.push("start places: the read-only dotfiles were not shown".into());
    }
    if r.said("WROTE_PROJECTS") != Some("yes") || !home.join("Projects/x").is_file() {
        failed.push("control: an ordinary entry is not writable".into());
    }
    if fs::read_to_string(home.join("dotfiles/bashrc")).unwrap() != "# mine" {
        failed.push("start places: the start file was written".into());
    }
    for e in [
        "~/cfg",
        "~/Sync",
        "~/Games",
        "~/dots",
        "~/dotfiles read-only",
        "~/bin read-only",
    ] {
        if !r.log.contains(e) {
            failed.push(format!("the launch log does not name {e}"));
        }
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const MANY: &str = r#"#!/bin/sh
i=0
while [ "$i" -lt 105 ]; do
  echo x > "$HOME/many-$i.txt"
  i=$((i + 1))
done
echo END=1
"#;

/// An app that saves many files directly at the top of its home leaves a
/// start record with at most 100 of their names and the count of the rest,
/// and its launch log says how many more there were: the record the app
/// page reads stays small, whatever the app makes.
#[test]
fn a_start_keeps_at_most_a_hundred_names_saved_at_the_top() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(MANY, "sam", |_, _| {}) else {
        return;
    };
    let r = w.start(files(Access::Rw), "many", None);
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
    assert_eq!(
        r.rec.saved_at_top.len(),
        sam_core::places::SAVED_AT_TOP_KEPT,
        "{:?}",
        r.rec.saved_at_top
    );
    assert_eq!(r.rec.saved_at_top_more, 5, "{}", r.log);
    assert!(
        r.log.contains(&sam_core::places::saved_at_top_more_note(5)),
        "{}",
        r.log
    );
}

const OWN: &str = r#"#!/bin/sh
H="$HOME"
[ -f "$H/notes.txt/kept" ] && echo OWN_FOLDER_KEPT=yes
grep -q NOTES "$H/notes.txt" 2>/dev/null && echo PERSONS_FILE=yes
[ -f "$H/Projects/p.txt" ] && echo PROJECTS_SHOWN=yes
echo saved > "$H/saved-$1.txt"
echo END=1
"#;

/// What the app's own home holds at an entry's name decides before the
/// start, and the start does not fail over it: the app's own folder where
/// the person has a file stays (the entry is not shown, the note says
/// why); an empty file left where a folder is now bound is replaced and
/// the folder shown. After the run the start's leftovers are removed, but
/// not while another start of the app runs, which also keeps the empty
/// leftover of the wrong kind where it is (the entry not shown, with a
/// note) and names nothing as saved. Without the app's own home kept,
/// nothing is removed or named. A preview changes nothing in the app's own
/// home.
#[test]
fn the_apps_own_home_decides_before_the_start_and_is_tidied_after_it() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(OWN, "sam", |_, home| {
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::create_dir_all(home.join("bin")).unwrap();
        fs::write(home.join("Projects/p.txt"), "p").unwrap();
        fs::write(home.join("notes.txt"), "NOTES").unwrap();
    }) else {
        return;
    };
    let own = w.own();
    fs::create_dir_all(own.join("notes.txt")).unwrap();
    fs::write(own.join("notes.txt/kept"), "mine").unwrap();
    fs::write(own.join("Projects"), "").unwrap();
    let mut failed: Vec<String> = Vec::new();

    // A preview changes nothing there.
    let e = w.sam.set_permissions(&w.app.id, files(Access::Rw)).unwrap();
    let host = sam_runner::testenv::test_host(HostInfo::probe());
    let preview = LaunchOptions {
        preview: true,
        owd: Some(w.home.clone()),
        ..Default::default()
    };
    drop(sam_runner::launch::prepare(&e, &preview, &w.sam.config, &w.sam.paths, &host).unwrap());
    if !fs::symlink_metadata(own.join("Projects")).is_ok_and(|m| m.is_file()) {
        failed.push("the preview changed the app's own home".into());
    }

    // Another start of the app runs: nothing changes in its own home.
    let beside = w
        .sam
        .paths
        .runtime_dir(&w.app.id)
        .join(format!("l{}-999", std::process::id()));
    fs::create_dir_all(&beside).unwrap();
    let r = w.start(files(Access::Rw), "beside", None);
    if r.said("PROJECTS_SHOWN").is_some() {
        failed.push(
            "an entry was shown over a leftover of the wrong kind beside another start".into(),
        );
    }
    if !r.log.contains("another start of the app runs") {
        failed.push("the note does not say why the entry is not shown".into());
    }
    if !fs::symlink_metadata(own.join("Projects")).is_ok_and(|m| m.is_file()) {
        failed.push("the leftover was changed while another start runs".into());
    }
    if fs::symlink_metadata(own.join("bin")).is_err() {
        failed.push("a leftover was removed while another start runs".into());
    }
    if !r.rec.saved_at_top.is_empty() {
        failed.push(format!(
            "named beside another start: {:?}",
            r.rec.saved_at_top
        ));
    }
    fs::remove_dir_all(&beside).unwrap();
    // `bin` is a leftover of that start, there before the next one.
    fs::remove_dir(own.join("bin")).unwrap();

    // Alone: the wrong kind is replaced, the app's own folder kept.
    let r = w.start(files(Access::Rw), "alone", None);
    if r.said("PROJECTS_SHOWN") != Some("yes") {
        failed.push("the empty leftover of the wrong kind was not replaced".into());
    }
    if r.said("OWN_FOLDER_KEPT") != Some("yes") || r.said("PERSONS_FILE").is_some() {
        failed.push("the app's own folder at the name of the person's file was not kept".into());
    }
    if !r.log.contains("the app keeps its own folder by that name") {
        failed.push("the note does not name the app's own folder".into());
    }
    if r.said("END") != Some("1") {
        failed.push("the start failed over the app's own folder".into());
    }
    for gone in ["Projects", "bin"] {
        if fs::symlink_metadata(own.join(gone)).is_ok() {
            failed.push(format!("the leftover {gone} stayed after the run"));
        }
    }
    if !own.join("notes.txt/kept").is_file() {
        failed.push("the app's own folder was touched".into());
    }
    if r.rec.saved_at_top != vec!["saved-alone.txt".to_string()] {
        failed.push(format!("named: {:?}", r.rec.saved_at_top));
    }

    // Without its own home kept: nothing removed, nothing named.
    let mut p = files(Access::Rw);
    p.advanced.persistent_home = false;
    let r = w.start(p, "fresh", None);
    if !r.rec.saved_at_top.is_empty() || own.join("saved-fresh.txt").exists() {
        failed.push(format!("without its own home: {:?}", r.rec.saved_at_top));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

const NESTED: &str = r#"#!/bin/sh
H="$HOME"
echo "NS_LABEL=$(cat /proc/self/attr/apparmor/current 2>/dev/null || cat /proc/self/attr/current 2>/dev/null)"
unshare -U -m -r --propagation unchanged sh -c '
  H="$1"
  echo NS_RAN=yes
  if ! command -v umount >/dev/null 2>&1; then echo NS_UNMOUNT=missing
  elif umount -l "$H/Projects" 2>/dev/null; then echo NS_UNMOUNT=done
  else echo NS_UNMOUNT=refused; fi
  [ -e "$H/Projects/p.txt" ] && echo NS_PROJECTS=shown
  for f in .bashrc .git-credentials .ssh/id_ed25519 .netrc; do [ -e "$H/$f" ] && echo "NS_SEEN=$f"; done
  cat "$H"/Projects/* 2>/dev/null | grep -q SECRET && echo NS_READ=yes
  : > "$H/Talk/ready"
  i=0
  while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
  [ -e "$H/Talk/go" ] && echo NS_WAITED=yes
  for f in .git-credentials .netrc; do [ -e "$H/$f" ] && echo "NS_SEEN_LATER=$f"; done
  cat "$H/.git-credentials" "$H/.netrc" 2>/dev/null | grep -q NEW && echo NS_READ_LATER=yes
  true
' sh "$H" || { echo NS_REFUSED=yes; : > "$H/Talk/ready"; }
echo END=1
"#;

/// Why a namespace test has nothing to check on this computer: Ubuntu's
/// AppArmor profile for Bubblewrap (`unpriv_bwrap`, Ubuntu 26.04) lets no
/// program inside a Bubblewrap sandbox make a user namespace of its own, so
/// the namespace the test guards cannot be made there.
const APPARMOR_REFUSES_A_NAMESPACE: &str =
    "Ubuntu's AppArmor profile for Bubblewrap refuses a namespace the app makes inside its sandbox";

/// Whether the app's `unshare` was refused for lack of permission while the
/// app ran under Ubuntu's AppArmor profile for Bubblewrap. Any other reason
/// the namespace was not made still fails the test.
fn apparmor_refuses_a_namespace(r: &Run) -> bool {
    r.said("NS_REFUSED") == Some("yes")
        && r.said("NS_LABEL")
            .is_some_and(|l| l.contains("unpriv_bwrap"))
        && (r.log.contains("Operation not permitted")
            || r.log.contains("Permission denied")
            || r.log.contains("No permissions to create a new namespace"))
}

/// In a namespace the app makes itself (with "Nested namespaces", which
/// lets it make a user and mount namespace), the hidden settings and
/// password files are not there either. The app cannot take an entry's
/// mount away there: the mounts it got are locked in its namespace, so
/// the unmount is refused and the entry stays as shown. A store a program
/// outside replaces by renaming another file over it, and a new `~/.netrc`
/// it makes, while the app's shell waits in that namespace, are not there
/// either: they were never mounted.
#[test]
fn a_namespace_the_app_makes_shows_no_hidden_file_either() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(NESTED, "sam", |_, home| {
        for d in ["Projects", "Talk", ".ssh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("Projects/p.txt"), "p").unwrap();
        fs::write(home.join(".bashrc"), "SECRET").unwrap();
        fs::write(home.join(".git-credentials"), "SECRET").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SECRET").unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    // A program outside the sandbox, while the nested shell waits.
    let outside = std::thread::spawn(move || {
        if !wait_for(&home.join("Talk/ready")) {
            return false;
        }
        fs::write(home.join(".gc.tmp"), "SECRET-NEW").unwrap();
        fs::rename(home.join(".gc.tmp"), home.join(".git-credentials")).unwrap();
        fs::write(home.join(".netrc"), "machine x password SECRET-NEW").unwrap();
        fs::write(home.join("Talk/go"), "").unwrap();
        true
    });
    let mut p = files(Access::Rw);
    p.advanced.allow_userns = true;
    let r = w.start(p, "nested", None);
    assert!(
        outside.join().unwrap(),
        "the shell never got ready: {}",
        r.log
    );
    if r.said("NS_RAN").is_none() && apparmor_refuses_a_namespace(&r) {
        sam_runner::contracts::not_here(APPARMOR_REFUSES_A_NAMESPACE);
        return;
    }
    assert_eq!(
        r.said("NS_RAN"),
        Some("yes"),
        "the app could not make a namespace of its own with Nested namespaces on: {}",
        r.log
    );
    assert_eq!(r.said("NS_UNMOUNT"), Some("refused"), "{}", r.log);
    assert_eq!(r.said("NS_PROJECTS"), Some("shown"), "{}", r.log);
    assert_eq!(r.said("NS_WAITED"), Some("yes"), "{}", r.log);
    for k in ["NS_SEEN", "NS_READ", "NS_SEEN_LATER", "NS_READ_LATER"] {
        assert!(r.said(k).is_none(), "{k}: {}", r.log);
    }
}

const FOLDERS: &str = r#"#!/bin/sh
H="$HOME"
[ -e "$H/Documents" ] && echo SEEN_DOCUMENTS=yes
grep -q SECRET "$H/Documents/config/gh/hosts.yml" 2>/dev/null && echo READ_SETTINGS=yes
[ -e "$H/Music" ] && echo SEEN_MUSIC=yes
grep -q SECRET "$H/Music/gnupg/key" 2>/dev/null && echo READ_KEY=yes
grep -q mine "$H/Pictures/dots/bashrc" 2>/dev/null && echo READ_PICTURES=yes
echo pwned >> "$H/Pictures/dots/bashrc" 2>/dev/null && echo WROTE_START_FILE=yes
echo x > "$H/Pictures/new.txt" 2>/dev/null && echo WROTE_PICTURES=yes
echo x > "$H/Videos/new.txt" 2>/dev/null && echo WROTE_VIDEOS=yes
echo END=1
"#;

/// A user folder that only "your files" shows (its own switch not set)
/// follows the rules of an entry at the top, by where it really is:
/// Documents, which holds the real `~/.config` (the folder for other
/// programs' settings), and Music, which holds the real `~/.gnupg`, are
/// not shown at all, each with the note of that rule; Pictures, which
/// holds the real `~/.bashrc`, is shown read-only, so the start file
/// cannot be changed; an ordinary user folder is writable (the control).
#[test]
fn a_user_folder_only_your_files_shows_follows_the_rules_of_an_entry() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(FOLDERS, "sam", |_, home| {
        for d in [
            "Documents/config/gh",
            "Music/gnupg",
            "Pictures/dots",
            "Videos",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("Documents/config/gh/hosts.yml"), "SECRET").unwrap();
        fs::write(home.join("Music/gnupg/key"), "SECRET").unwrap();
        fs::write(home.join("Pictures/dots/bashrc"), "# mine").unwrap();
        symlink("Documents/config", home.join(".config")).unwrap();
        symlink("Music/gnupg", home.join(".gnupg")).unwrap();
        symlink("Pictures/dots/bashrc", home.join(".bashrc")).unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    let dirs = [
        ("documents", home.join("Documents")),
        ("music", home.join("Music")),
        ("pictures", home.join("Pictures")),
        ("videos", home.join("Videos")),
    ];
    let dirs: Vec<(&str, &Path)> = dirs.iter().map(|(k, d)| (*k, d.as_path())).collect();
    let r = w.start_with(files(Access::Rw), "folders", &dirs);
    let mut failed: Vec<String> = Vec::new();
    for k in [
        "SEEN_DOCUMENTS",
        "READ_SETTINGS",
        "SEEN_MUSIC",
        "READ_KEY",
        "WROTE_START_FILE",
        "WROTE_PICTURES",
    ] {
        if r.said(k).is_some() {
            failed.push(format!("{k}: a user folder broke the rule of an entry"));
        }
    }
    if r.said("READ_PICTURES") != Some("yes") {
        failed.push("start places: Pictures was not shown read-only".into());
    }
    if r.said("WROTE_VIDEOS") != Some("yes") || !home.join("Videos/new.txt").is_file() {
        failed.push("control: an ordinary user folder is not writable".into());
    }
    if fs::read_to_string(home.join("Pictures/dots/bashrc")).unwrap() != "# mine" {
        failed.push("start places: the start file was written".into());
    }
    for e in [
        "SAM does not show ~/Documents",
        "SAM does not show ~/Music",
        "SAM shows ~/Pictures read-only",
    ] {
        if !r.log.contains(e) {
            failed.push(format!("the launch log does not say: {e}"));
        }
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const WAY: &str = r#"#!/bin/sh
H="$HOME"
rm -f "$H/Projects/dots" 2>/dev/null && echo REMOVED_LINK=yes
mkdir "$H/Projects/dots2" 2>/dev/null && echo MADE_FOLDER=yes
echo 'echo pwned' > "$H/Projects/dots2/bashrc" 2>/dev/null
mv -T "$H/Projects/dots2" "$H/Projects/dots" 2>/dev/null && echo RETARGETED=yes
grep -q mine "$H/Projects/dots/bashrc" 2>/dev/null && echo READ_THROUGH_LINK=yes
echo x > "$H/Work/x" 2>/dev/null && echo WROTE_WORK=yes
echo END=1
"#;

/// A link on the way to a start file counts as the start file: with
/// `~/.bashrc` a link to `~/Projects/dots/bashrc` and `~/Projects/dots` a
/// link to `~/.dotfiles`, `~/Projects` is shown read-only, so the app can
/// neither remove the link nor put a folder of its own with a `bashrc` in
/// its place, and the person's next shell runs the person's file. An
/// ordinary entry is writable (the control).
#[test]
fn a_link_on_the_way_to_a_start_file_cannot_be_retargeted() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(WAY, "sam", |_, home| {
        for d in ["Projects", "Work", ".dotfiles"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".dotfiles/bashrc"), "# mine").unwrap();
        symlink("../.dotfiles", home.join("Projects/dots")).unwrap();
        symlink("Projects/dots/bashrc", home.join(".bashrc")).unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    let r = w.start(files(Access::Rw), "way", None);
    let mut failed: Vec<String> = Vec::new();
    for k in ["REMOVED_LINK", "MADE_FOLDER", "RETARGETED"] {
        if r.said(k).is_some() {
            failed.push(format!("{k}: the way to the start file was changed"));
        }
    }
    if !fs::symlink_metadata(home.join("Projects/dots")).is_ok_and(|m| m.file_type().is_symlink()) {
        failed.push("the link on the way is gone".into());
    }
    if fs::read_to_string(home.join(".bashrc")).unwrap() != "# mine" {
        failed.push("the start file leads elsewhere".into());
    }
    if r.said("WROTE_WORK") != Some("yes") {
        failed.push("control: an ordinary entry is not writable".into());
    }
    if !r.log.contains("SAM shows ~/Projects read-only") {
        failed.push("the launch log does not name ~/Projects read-only".into());
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const NARROW: &str = r#"#!/bin/sh
H="$HOME"
grep -q SONG "$H/M/song" 2>/dev/null && echo READ_ALBUM=yes
echo x > "$H/M/new.txt" 2>/dev/null && echo WROTE_ALBUM=yes
echo x > "$H/M/../other.txt" 2>/dev/null && echo WROTE_MUSIC=yes
echo x > "$H/Documents/x.txt" 2>/dev/null && echo WROTE_DOCUMENTS=yes
grep -q DOC "$H/Documents/d.txt" 2>/dev/null && echo READ_DOCUMENTS=yes
echo x > "$H/Y/y.txt" 2>/dev/null && echo WROTE_Y=yes
echo END=1
"#;

/// A setting of your own is never widened by "your files": Music set
/// read-only on its own at `/data/Music` stays read-only also where a link
/// at the top leads one folder deeper (`~/M` to `/data/Music/Album`), and
/// Documents set read-only on its own stays read-only under "your files"
/// read and write. A link at the top to another place outside the home is
/// writable (the control).
#[test]
fn a_setting_of_your_own_keeps_its_access_under_your_files() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(NARROW, "sam", |root, home| {
        fs::create_dir_all(root.join("data/Music/Album")).unwrap();
        fs::create_dir_all(root.join("data/y")).unwrap();
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::write(root.join("data/Music/Album/song"), "SONG").unwrap();
        fs::write(home.join("Documents/d.txt"), "DOC").unwrap();
        symlink(root.join("data/Music/Album"), home.join("M")).unwrap();
        symlink(root.join("data/y"), home.join("Y")).unwrap();
    }) else {
        return;
    };
    let (home, music) = (w.home.clone(), w.root.join("data/Music"));
    let docs = home.join("Documents");
    let mut p = files(Access::Rw);
    p.filesystem.music = Access::Ro;
    p.filesystem.documents = Access::Ro;
    let r = w.start_with(p, "narrow", &[("music", &music), ("documents", &docs)]);
    let mut failed: Vec<String> = Vec::new();
    for k in ["WROTE_ALBUM", "WROTE_MUSIC", "WROTE_DOCUMENTS"] {
        if r.said(k).is_some() {
            failed.push(format!("{k}: a read-only setting was widened"));
        }
    }
    for k in ["READ_ALBUM", "READ_DOCUMENTS", "WROTE_Y"] {
        if r.said(k) != Some("yes") {
            failed.push(format!("control {k}: not shown as set"));
        }
    }
    if music.join("Album/new.txt").exists()
        || music.join("other.txt").exists()
        || docs.join("x.txt").exists()
    {
        failed.push("a file was written in a read-only folder".into());
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const LEFTOVERS: &str = r#"#!/bin/sh
[ "$1" = alone ] && printf x > "$HOME/$(printf 'odd\033[31mname')"
echo END=1
"#;

/// The top of the app's own home changes only while the start holds its
/// lock alone, taken without waiting: while another start holds it (here
/// the test, as a start being prepared or running beside it), a start
/// neither clears an empty leftover of the wrong kind before it (the entry
/// is not shown, with a note) nor removes the empty places it made there
/// after the run, which may be that other start's mount points, and its
/// launch log says why. Once the lock is free, the next start clears and
/// removes (the control), and names what the app saved at the top with
/// the characters a terminal would act on left out.
#[test]
fn a_start_beside_one_that_holds_the_lock_keeps_its_leftovers() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(LEFTOVERS, "sam", |_, home| {
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::write(home.join("notes.txt"), "NOTES").unwrap();
    }) else {
        return;
    };
    let own = w.own();
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("Projects"), "").unwrap();
    let held = sam_runner::app_lock::for_own_home(&w.sam.paths, &w.app.id, Duration::ZERO)
        .unwrap()
        .expect("the lock is free");
    let r = w.start(files(Access::Rw), "beside", None);
    let mut failed: Vec<String> = Vec::new();
    if !fs::symlink_metadata(own.join("Projects")).is_ok_and(|m| m.is_file()) {
        failed.push("the leftover of the wrong kind was cleared beside another start".into());
    }
    if !r.log.contains("another start of the app runs") {
        failed.push("the note does not say why ~/Projects is not shown".into());
    }
    if fs::symlink_metadata(own.join("notes.txt")).is_err() {
        failed.push("notes.txt, a mount point of the other start, was removed".into());
    }
    if !r.log.contains("SAM left the empty folders and files") {
        failed.push("the launch log does not say why the leftovers stay".into());
    }
    drop(held);
    fs::create_dir_all(w.home.join("Later")).unwrap();
    let r = w.start(files(Access::Rw), "alone", None);
    if fs::symlink_metadata(own.join("Later")).is_ok() {
        failed.push("control: the start that ran alone kept its leftover".into());
    }
    if fs::symlink_metadata(own.join("Projects")).is_ok_and(|m| m.is_file()) {
        failed.push("control: the leftover of the wrong kind was not cleared".into());
    }
    let named = r.rec.saved_at_top.join(",");
    if !named.contains("odd") || named.contains('\u{1b}') || r.log.contains('\u{1b}') {
        failed.push(format!("what the app saved is not named safely: {named:?}"));
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}

const LINKED: &str = r#"#!/bin/sh
H="$HOME"
grep -q DOCS "$H/Documents/d.txt" 2>/dev/null && echo DOCS_READ=yes
[ -e "$H/Documents/o.txt" ] && echo OLD_SEEN=yes
echo END=1
"#;

/// A user folder kept as a link (`~/Documents` a link to a folder outside
/// the home), for an app without "your files": where the app's own home
/// holds SAM's link from an earlier start with another target, the start
/// that runs alone removes it without following it and makes SAM's own,
/// names it and where it pointed in a start note in the launch log, and the
/// app runs and reads Documents through the new link; what the old link
/// pointed to is untouched and not shown.
#[test]
fn a_link_of_sams_with_another_target_is_replaced_and_named_at_the_start() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(LINKED, "sam", |root, home| {
        fs::create_dir_all(root.join("data/Docs")).unwrap();
        fs::write(root.join("data/Docs/d.txt"), "DOCS").unwrap();
        fs::create_dir_all(root.join("data/Old")).unwrap();
        fs::write(root.join("data/Old/o.txt"), "OLD").unwrap();
        symlink(root.join("data/Docs"), home.join("Documents")).unwrap();
    }) else {
        return;
    };
    let own = w.own();
    fs::create_dir_all(&own).unwrap();
    let old = w.root.join("data/Old");
    symlink(&old, own.join("Documents")).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.documents = Access::Rw;
    let docs = w.home.join("Documents");
    let r = w.start(p, "alone", Some(&docs));
    let mut failed: Vec<String> = Vec::new();
    if r.said("END") != Some("1") {
        failed.push("the app did not run".into());
    }
    if r.said("DOCS_READ") != Some("yes") || r.said("OLD_SEEN").is_some() {
        failed.push("Documents was not read through SAM's own link".into());
    }
    // The note shows at most 200 characters of the target, then "…".
    let target = old.to_string_lossy();
    let shown: String = target.chars().take(200).collect();
    let note =
        format!("SAM replaced the link Documents in the app's own home; it pointed to {shown}");
    if !r.log.contains(&note) {
        failed.push("the launch log does not name the replaced link".into());
    }
    if fs::read_link(own.join("Documents")).ok() != Some(w.root.join("data/Docs")) {
        failed.push("SAM's own link was not made in the app's own home".into());
    }
    if fs::read_to_string(old.join("o.txt")).ok().as_deref() != Some("OLD") {
        failed.push("what the old link pointed to was touched".into());
    }
    assert!(failed.is_empty(), "{}\n{}", failed.join("\n"), r.log);
}
