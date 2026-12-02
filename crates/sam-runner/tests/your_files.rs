//! "Your files" (`filesystem.files`), attacked from inside a real sandbox:
//! the app sees every visible folder and file at the top of the home, each
//! bound by itself onto its own home, and none of the hidden settings,
//! keys and password files there, also ones a program outside replaces or
//! makes while the app runs, and also in a namespace the app makes itself.
//! Inside a shown folder everything is live; the top is as it was when the
//! app started; what the app saves directly at the top lands in its own
//! home and is named after the run; it cannot rename or remove an entry at
//! the top. Rules R1 to R3 decide guarded entries as a whole at the start.
//! What the app's own home holds at an entry's name decides before the
//! start, and the leftovers of a start are removed after it, never while
//! another start of the app runs.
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
        let mut e = self.sam.set_permissions(&self.app.id, p).unwrap();
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.xdg_dirs.clear();
        if let Some(d) = docs {
            host.xdg_dirs.insert("documents".into(), d.to_path_buf());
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
/// to a shown entry works, one into a hidden folder leads nowhere, one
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

/// Rules R1 to R3 decide guarded entries as a whole, at the start, by
/// where things really are: the folder `XDG_CONFIG_HOME` names (it holds
/// password stores), `~/Sync` (it holds the real `~/.gnupg`), `~/Games`
/// (it holds SAM's own folders) and `~/dots` (it holds the real
/// `~/.config`) are not there at all; `~/dotfiles` (it holds the real
/// `~/.bashrc`) and `~/bin` (a start place) are read-only; an ordinary
/// folder is writable (the control).
#[test]
fn rules_r1_to_r3_decide_guarded_entries_as_a_whole() {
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
        failed.push(format!("R1: the app saw {k}"));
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
        failed.push("R3: the read-only dotfiles were not shown".into());
    }
    if r.said("WROTE_PROJECTS") != Some("yes") || !home.join("Projects/x").is_file() {
        failed.push("control: an ordinary entry is not writable".into());
    }
    if fs::read_to_string(home.join("dotfiles/bashrc")).unwrap() != "# mine" {
        failed.push("R3: the start file was written".into());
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

const OWN: &str = r#"#!/bin/sh
H="$HOME"
[ -f "$H/notes.txt/kept" ] && echo OWN_FOLDER_KEPT=yes
grep -q NOTES "$H/notes.txt" 2>/dev/null && echo PERSONS_FILE=yes
[ -f "$H/Projects/p.txt" ] && echo PROJECTS_SHOWN=yes
echo saved > "$H/saved-$1.txt"
echo END=1
"#;

/// What the app's own home holds at an entry's name decides before the
/// start, and the start never fails over it: the app's own folder where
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
unshare -U -m -r --propagation unchanged sh -c '
  H="$1"
  echo NS_RAN=yes
  umount -l "$H/Projects" 2>/dev/null && echo NS_UNMOUNTED=yes
  for f in .bashrc .git-credentials .ssh/id_ed25519 .netrc; do [ -e "$H/$f" ] && echo "NS_SEEN=$f"; done
  cat "$H"/Projects/* 2>/dev/null | grep -q SECRET && echo NS_READ=yes
' sh "$H"
echo END=1
"#;

/// In a namespace the app makes itself (with "Nested namespaces", which
/// lets it make a user and mount namespace), the hidden settings and
/// password files are not there either, also where it tries to take an
/// entry's mount away: they were never mounted.
#[test]
fn a_namespace_the_app_makes_shows_no_hidden_file_either() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(NESTED, "sam", |_, home| {
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join("Projects/p.txt"), "p").unwrap();
        fs::write(home.join(".bashrc"), "SECRET").unwrap();
        fs::write(home.join(".git-credentials"), "SECRET").unwrap();
        fs::write(home.join(".netrc"), "SECRET").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SECRET").unwrap();
    }) else {
        return;
    };
    let mut p = files(Access::Rw);
    p.advanced.allow_userns = true;
    let r = w.start(p, "nested", None);
    assert_eq!(
        r.said("NS_RAN"),
        Some("yes"),
        "the app could not make a namespace of its own with Nested namespaces on: {}",
        r.log
    );
    assert!(r.said("NS_SEEN").is_none(), "{}", r.log);
    assert!(r.said("NS_READ").is_none(), "{}", r.log);
}
