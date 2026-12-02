//! The whole home shown read-only, attacked from inside a real sandbox and
//! changed from outside while the app runs. SAM rebuilds the top of the
//! home and each small folder that directly holds a password file as an
//! empty folder of the sandbox's own, with every other entry bound
//! read-only by itself: a password file a program outside replaces or
//! makes while the app runs is not there for the app, also in a namespace
//! the app makes itself; the rebuilt folders show their entries as they
//! were when the app started, while inside every entry bound whole
//! everything stays live; and the user folders, extra folders, "your
//! files" and links keep their access.
//!
//! Each test sets `HOME` for the process: they take turns.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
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
    home: PathBuf,
    sam: Sam,
    app: AppEntry,
}

/// A world whose app runs `apprun`, with SAM's folders outside the home,
/// or `None` (a skip, which fails where every test must run) without a
/// working Bubblewrap. `prepare` fills the home.
fn world(apprun: &str, prepare: impl FnOnce(&Path)) -> Option<World> {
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
        .prefix("ro-home-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    // The other folder variables SAM reads when it probes the computer:
    // by default, never the runner's.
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
    prepare(&home);
    let img = root.join("ReadOnlyHome-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("ReadOnlyHome");
    spec.apprun = apprun.into();
    build(&img, &spec).unwrap();
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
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
        home,
        sam,
        app,
    })
}

/// The whole home shown read-only, nothing else.
fn read_only_home() -> PermissionSet {
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    p
}

/// The whole home shown read-only, and `~/Talk` in `home`, where the test
/// and the app talk, an extra writable folder.
fn read_only_home_talking(home: &Path) -> PermissionSet {
    let mut p = read_only_home();
    p.filesystem.custom_write = vec![home.join("Talk").display().to_string()];
    p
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

impl World {
    /// Starts the app with `p`, the user folders `dirs` set (key and
    /// place), none else.
    fn start(&mut self, p: PermissionSet, dirs: &[(&str, &Path)]) -> Run {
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

/// Writes `text` to a new file beside `at` and renames it over `at`, as
/// Git's credential store, editors and `git config` save.
fn save_by_rename(at: &Path, text: &str) {
    let new = at.with_extension("sam-test-new");
    fs::write(&new, text).unwrap();
    fs::rename(&new, at).unwrap();
}

/// A program outside the sandbox that waits until the app made `ready`
/// in the shown folder `talk`, then replaces the three password files by
/// renaming new ones over them, makes a new `~/.netrc`, saves `~/.gitconfig`
/// by renaming a new one over it, makes `~/new.txt` and a new file in
/// `talk`, and tells the app to look again (`go`).
fn change_from_outside(home: &Path) -> std::thread::JoinHandle<bool> {
    let home = home.to_path_buf();
    std::thread::spawn(move || {
        let talk = home.join("Talk");
        if !wait_for(&talk.join("ready")) {
            return false;
        }
        for f in [
            ".git-credentials",
            ".config/git/credentials",
            ".cargo/credentials.toml",
        ] {
            save_by_rename(&home.join(f), "SECRET-NEW");
        }
        fs::write(home.join(".netrc"), "machine x password SECRET-NEW").unwrap();
        save_by_rename(&home.join(".gitconfig"), "[user]\n\tname = NEWNAME\n");
        fs::write(home.join("new.txt"), "new").unwrap();
        fs::write(talk.join("new-inside.txt"), "new").unwrap();
        fs::write(talk.join("go"), "").unwrap();
        true
    })
}

/// A home with Git's and Cargo's password files, Git's settings, and the
/// folder `Talk` the test and the app talk through.
fn with_password_files(home: &Path) {
    for d in ["Talk", ".config/git", ".cargo/registry"] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    for f in [
        ".git-credentials",
        ".config/git/credentials",
        ".cargo/credentials.toml",
    ] {
        fs::write(home.join(f), "SECRET-OLD").unwrap();
    }
    fs::write(home.join(".config/git/config"), "[core]\n").unwrap();
    fs::write(home.join(".gitconfig"), "[user]\n\tname = OLDNAME\n").unwrap();
    fs::write(home.join("Talk/visible.txt"), "VISIBLE").unwrap();
}

/// The app's look at the password files, before and after the program
/// outside changed them; `$1` names the namespace it looks from.
const LOOK: &str = r#"
look() {
  for f in .git-credentials .config/git/credentials .cargo/credentials.toml .netrc; do
    { [ -e "$H/$f" ] || [ -L "$H/$f" ]; } && echo "${1}SEEN=$f"
    grep -q SECRET "$H/$f" 2>/dev/null && echo "${1}READ=$f"
  done
}
"#;

/// In the app's own sandbox.
fn stays_hidden_app() -> String {
    format!(
        r#"#!/bin/sh
H="$HOME"
{LOOK}
grep -q VISIBLE "$H/Talk/visible.txt" && echo VISIBLE=read
look BEFORE_
: > "$H/Talk/ready"
i=0
while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$H/Talk/go" ] && echo WAITED=yes
look AFTER_
echo END=1
"#
    )
}

/// The whole home read-only: a password file that a program outside
/// replaces by renaming a new file over it while the app runs
/// (`~/.git-credentials`, `~/.config/git/credentials`,
/// `~/.cargo/credentials.toml`), and a new `~/.netrc` it makes then, are
/// not there for the app, nor the ones there at the start: the top of the
/// home and the small folders that hold them are rebuilt, with the
/// password files left out. Bound as one mount, the home showed the
/// replaced files: the covers went with the old ones.
#[test]
fn a_credential_store_replaced_or_made_while_a_read_only_home_app_runs_stays_hidden() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(&stays_hidden_app(), with_password_files) else {
        return;
    };
    let outside = change_from_outside(&w.home);
    let p = read_only_home_talking(&w.home);
    let r = w.start(p, &[]);
    assert!(
        outside.join().unwrap(),
        "the app never got ready: {}",
        r.log
    );
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
    assert_eq!(r.said("WAITED"), Some("yes"), "{}", r.log);
    assert_eq!(r.said("VISIBLE"), Some("read"), "control: {}", r.log);
    let seen: Vec<String> = r
        .said
        .iter()
        .filter(|(k, _)| k.ends_with("SEEN") || k.ends_with("READ"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    assert!(seen.is_empty(), "the app found {seen:?}: {}", r.log);
    assert!(r.rec.success, "{}", r.rec.summary);
}

/// In a namespace of the app's own.
fn stays_hidden_nested_app() -> String {
    format!(
        r#"#!/bin/sh
H="$HOME"
unshare -U -m -r --propagation unchanged sh -c '
H="$1"
{LOOK}
echo NS_RAN=yes
look NS_BEFORE_
: > "$H/Talk/ready"
i=0
while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$H/Talk/go" ] && echo NS_WAITED=yes
look NS_AFTER_
' sh "$H"
echo END=1
"#
    )
}

/// The same in a namespace the app makes itself, with "Nested namespaces"
/// (which lets it make a user and mount namespace): the password files,
/// replaced or made while the app waits there, are not there either. A
/// cover put back into the sandbox's own namespace would not reach this
/// one; the rebuilt folders never held the files at all.
#[test]
fn a_namespace_a_read_only_home_app_makes_shows_no_replaced_credential_store() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(&stays_hidden_nested_app(), with_password_files) else {
        return;
    };
    let outside = change_from_outside(&w.home);
    let mut p = read_only_home_talking(&w.home);
    p.advanced.allow_userns = true;
    let r = w.start(p, &[]);
    assert!(
        outside.join().unwrap(),
        "the shell never got ready: {}",
        r.log
    );
    assert_eq!(
        r.said("NS_RAN"),
        Some("yes"),
        "the app could not make a namespace of its own with Nested namespaces on: {}",
        r.log
    );
    assert_eq!(r.said("NS_WAITED"), Some("yes"), "{}", r.log);
    let seen: Vec<String> = r
        .said
        .iter()
        .filter(|(k, _)| k.ends_with("SEEN") || k.ends_with("READ"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    assert!(seen.is_empty(), "the app found {seen:?}: {}", r.log);
}

const AS_AT_THE_START: &str = r#"#!/bin/sh
H="$HOME"
grep -q OLDNAME "$H/.gitconfig" && echo GITCONFIG_BEFORE=old
: > "$H/Talk/ready"
i=0
while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$H/Talk/go" ] && echo WAITED=yes
grep -q OLDNAME "$H/.gitconfig" && echo GITCONFIG=old
grep -q NEWNAME "$H/.gitconfig" && echo GITCONFIG=new
if command -v git >/dev/null 2>&1; then
  echo "GIT_NAME=$(git config --global user.name 2>/dev/null)"
fi
[ -e "$H/new.txt" ] && echo NEW_TOP=seen
[ -e "$H/Talk/new-inside.txt" ] && echo NEW_INSIDE=seen
( : > "$H/made-by-app.txt" ) 2>/dev/null && echo WROTE_TOP=yes
( : > "$H/.cargo/made-by-app" ) 2>/dev/null && echo WROTE_CARGO=yes
echo END=1
"#;

/// The rebuilt top of a read-only home shows the home as it was when the
/// app started: `~/.gitconfig` saved by renaming a new file over it during
/// the run keeps its old `user.name` for the app, and a new `~/new.txt`
/// is not seen, while a new file inside the folder `~/Talk`, bound whole,
/// is. The top and the rebuilt `~/.cargo` stay read-only, with Landlock
/// off too, so that this is the work of SAM's remount of the rebuilt
/// folders, not of Landlock's rules. This is the price of the rebuilt top;
/// bound as one mount, the home showed the new file at the top.
#[test]
fn a_read_only_home_shows_its_top_as_it_was_at_the_start() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(AS_AT_THE_START, with_password_files) else {
        return;
    };
    let outside = change_from_outside(&w.home);
    let mut p = read_only_home_talking(&w.home);
    p.advanced.landlock = Some(false);
    let r = w.start(p, &[]);
    assert!(
        outside.join().unwrap(),
        "the app never got ready: {}",
        r.log
    );
    let mut failed: Vec<&str> = Vec::new();
    let mut check = |ok: bool, what: &'static str| {
        if !ok {
            failed.push(what);
        }
    };
    check(r.said("END") == Some("1"), "the app ran to its end");
    check(
        r.said("WAITED") == Some("yes"),
        "the app waited for the change",
    );
    check(
        r.said("GITCONFIG_BEFORE") == Some("old"),
        "control: the old name",
    );
    check(
        r.said("GITCONFIG") == Some("old"),
        "the old ~/.gitconfig after its save",
    );
    check(
        r.said("GIT_NAME").is_none_or(|n| n == "OLDNAME"),
        "git reads the old user.name",
    );
    check(
        r.said("NEW_TOP").is_none(),
        "a new file at the top is not seen",
    );
    check(
        r.said("NEW_INSIDE") == Some("seen"),
        "a new file inside a folder bound whole is seen",
    );
    check(r.said("WROTE_TOP").is_none(), "the top is read-only");
    check(
        r.said("WROTE_CARGO").is_none(),
        "a rebuilt folder is read-only",
    );
    check(
        !w.home.join("made-by-app.txt").exists(),
        "nothing written at the top",
    );
    assert!(failed.is_empty(), "{failed:?}\n{}", r.log);
}

const KEEPS: &str = r#"#!/bin/sh
H="$HOME"
w() { if ( : > "$1" ) 2>/dev/null; then echo "$2=yes"; else echo "$2=no"; fi; }
w "$H/Downloads/from-app" DOWNLOADS
w "$H/work/from-app" WORK
w "$H/Projects/from-app" PROJECTS
w "$H/from-app" TOP
w "$H/dotfiles/from-app" DOTFILES
grep -q MYBASHRC "$H/.bashrc" && echo BASHRC=read
( echo pwned >> "$H/.bashrc" ) 2>/dev/null && echo BASHRC_WRITE=yes
[ -L "$H/.bashrc" ] && echo BASHRC_LINK=yes
echo END=1
"#;

/// The rebuilt top of a read-only home keeps every other grant as it was:
/// Downloads set to read and write, an extra writable folder `~/work` and
/// "your files" read and write (`~/Projects`) stay writable under the
/// read-only top, which Bubblewrap's remount of it leaves as they are;
/// `~/.bashrc`, a link into `~/dotfiles`, is still a link that leads to
/// the person's start file, which stays read-only, as does the folder
/// holding it; the top itself is read-only.
#[test]
fn the_rebuilt_top_keeps_user_folders_grants_and_links_as_they_were() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(KEEPS, |home| {
        for d in ["Downloads", "work", "Projects", "dotfiles"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("dotfiles/bashrc"), "MYBASHRC\n").unwrap();
        std::os::unix::fs::symlink("dotfiles/bashrc", home.join(".bashrc")).unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    let mut p = read_only_home();
    p.filesystem.downloads = Access::Rw;
    p.filesystem.custom_write = vec![home.join("work").display().to_string()];
    p.filesystem.files = Access::Rw;
    let downloads = home.join("Downloads");
    let r = w.start(p, &[("downloads", &downloads)]);
    let mut failed: Vec<String> = Vec::new();
    let mut want = |key: &str, value: &str| {
        if r.said(key) != Some(value) {
            failed.push(format!("{key}: {:?}, not {value}", r.said(key)));
        }
    };
    want("END", "1");
    want("DOWNLOADS", "yes");
    want("WORK", "yes");
    want("PROJECTS", "yes");
    want("TOP", "no");
    want("DOTFILES", "no");
    want("BASHRC", "read");
    want("BASHRC_LINK", "yes");
    if r.said("BASHRC_WRITE").is_some() {
        failed.push("the start file behind the link was written".into());
    }
    for (place, there) in [
        ("Downloads/from-app", true),
        ("work/from-app", true),
        ("Projects/from-app", true),
        ("from-app", false),
        ("dotfiles/from-app", false),
    ] {
        if home.join(place).exists() != there {
            failed.push(format!("{place} on the computer: {}", !there));
        }
    }
    if fs::read_to_string(home.join("dotfiles/bashrc")).unwrap() != "MYBASHRC\n" {
        failed.push("the start file changed".into());
    }
    assert!(failed.is_empty(), "{failed:#?}\n{}", r.log);
}

/// The sandbox check of an app with the whole home read-only passes a
/// user folder the start rebuilds: `~/Documents`, where `~/.netrc`, a
/// link, keeps the password file, is an empty folder of the sandbox's own
/// with each entry bound by itself, and the check expects it as the
/// start's plan shows it (read-only, no folder of the computer), so it
/// does not fail a sandbox that does what it should. It expected the
/// computer's own Documents there and reported a failure.
#[test]
fn the_sandbox_check_passes_a_user_folder_the_read_only_home_rebuilds() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(w) = world(KEEPS, |home| {
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::write(home.join("Documents/letter.txt"), "a letter\n").unwrap();
        fs::write(
            home.join("Documents/netrc"),
            "machine example.org password SECRET\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("Documents/netrc", home.join(".netrc")).unwrap();
    }) else {
        return;
    };
    // The check runs in SAM's helper.
    if sam_runner::find_helper().is_none() {
        sam_runner::contracts::skip("SAM's helper (sam-jail-run) is not built here")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    w.sam.set_permissions(&w.app.id, read_only_home()).unwrap();
    let out = w.sam.verify(&w.app.id).unwrap();
    let shown: Vec<String> = out
        .report
        .results
        .iter()
        .map(|r| format!("{} {}={:?} ({})", r.id, r.title, r.ok, r.observed))
        .collect();
    let documents: Vec<_> = out
        .report
        .results
        .iter()
        .filter(|r| r.id == "documents")
        .collect();
    assert_eq!(documents.len(), 1, "{shown:#?}");
    assert_eq!(documents[0].ok, Some(true), "{shown:#?}");
    assert!(out.report.failed().is_empty(), "{shown:#?}");
}
