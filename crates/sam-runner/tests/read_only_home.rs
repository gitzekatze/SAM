//! The whole home shown read-only, attacked from inside a real sandbox and
//! changed from outside while the app runs. SAM rebuilds the top of the
//! home and each small folder that directly holds a password file as an
//! empty folder of the sandbox's own, with every other entry bound
//! read-only by itself: a password file a program outside replaces or
//! makes while the app runs is not there for the app, also in a namespace
//! the app makes itself; the rebuilt folders show their entries as they
//! were when the app started, while inside every entry bound whole
//! everything stays live; and the user folders, extra folders, "your
//! files" and links keep their access. A start the rebuild cannot serve (a
//! grant of the home or a folder above it) shows the home as one mount
//! with its covers, as before; a top with more entries than the open-file
//! limit still starts; and the sandbox check passes a folder SAM rebuilds.
//!
//! Each test sets `HOME` for the process: they take turns. Inside, the
//! apps reach the home by its own path, which `$OWD` names (every start
//! here starts in the home): with the whole home read-only, `HOME` names
//! the app's own home at `/run/sam/home` (the whole home's reading kind).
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
    _tmp: Option<tempfile::TempDir>,
    home: PathBuf,
    sam: Sam,
    app: AppEntry,
}

/// A folder of its own for one test, beside the test program, never below
/// /tmp: SAM treats a place reached through /tmp as one where programs
/// outside listen.
fn test_folder() -> (tempfile::TempDir, PathBuf) {
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("ro-home-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    (tmp, root)
}

/// A world whose app runs `apprun`, with SAM's folders outside the home,
/// or `None` (a skip, which fails where every test must run) without a
/// working Bubblewrap. `prepare` fills the home.
fn world(apprun: &str, prepare: impl FnOnce(&Path)) -> Option<World> {
    world_at(None, apprun, prepare)
}

/// [`world`] in the folder `root` the caller made ([`test_folder`]), or in
/// a new one.
fn world_at(root: Option<PathBuf>, apprun: &str, prepare: impl FnOnce(&Path)) -> Option<World> {
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none() || sam_runner::doctor::bwrap_functional(&host).is_err() {
        sam_runner::contracts::skip("bubblewrap is not functional here")
            .unwrap_or_else(|e| panic!("{e}"));
        return None;
    }
    let (tmp, root) = match root {
        Some(root) => (None, root),
        None => {
            let (tmp, root) = test_folder();
            (Some(tmp), root)
        }
    };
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
/// `~/Documents`, an ordinary entry at the top, and tells the app to look
/// again (`go`).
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
        fs::write(home.join("Documents/new-inside.txt"), "new").unwrap();
        fs::write(talk.join("go"), "").unwrap();
        true
    })
}

/// A home with Git's and Cargo's password files, Git's settings, the
/// ordinary folder `Documents`, and the folder `Talk` the test and the app
/// talk through.
fn with_password_files(home: &Path) {
    for d in ["Talk", "Documents", ".config/git", ".cargo/registry"] {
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
/// outside changed them, one key per file (`AFTER_NEW_NETRC`): whether
/// it reads the new content, the old one, or finds the name at all; `$1`
/// names the namespace it looks from.
const LOOK: &str = r#"
look() {
  for f in .git-credentials .config/git/credentials .cargo/credentials.toml .netrc; do
    k=$(echo "$f" | tr -c "A-Za-z\n" "_" | tr a-z A-Z)
    grep -q SECRET-NEW "$H/$f" 2>/dev/null && echo "${1}NEW${k}=read"
    grep -q SECRET-OLD "$H/$f" 2>/dev/null && echo "${1}OLD${k}=read"
    { [ -e "$H/$f" ] || [ -L "$H/$f" ]; } && echo "${1}SEEN${k}=yes"
  done
}
"#;

/// What the app said it found of the guarded files: first each new
/// content it read after the change (what a cover left behind on the old
/// file let through), then each old content and each name it found. Each
/// entry is the name of one of the script's checks and the word it printed
/// (`read`, `yes`), never a file's content, so a failure message shows
/// nothing that the files hold.
fn what_the_app_found(r: &Run) -> (Vec<String>, Vec<String>) {
    let mut new: Vec<String> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    for (k, v) in &r.said {
        if k.contains("NEW_") {
            new.push(format!("{k}={v}"));
        } else if k.contains("OLD_") || k.contains("SEEN_") {
            other.push(format!("{k}={v}"));
        }
    }
    new.sort();
    other.sort();
    (new, other)
}

/// In the app's own sandbox.
fn stays_hidden_app() -> String {
    format!(
        r#"#!/bin/sh
H="$OWD"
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
/// password files left out. Bound as one mount, the home let the app read
/// the replaced and the new files: the covers went with the old ones.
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
    let (new, other) = what_the_app_found(&r);
    assert!(
        new.is_empty(),
        "the app read password files replaced or made while it ran: {new:?}: {}",
        r.log
    );
    assert!(other.is_empty(), "the app found {other:?}: {}", r.log);
    assert!(r.rec.success, "{}", r.rec.summary);
}

/// In a namespace of the app's own.
fn stays_hidden_nested_app() -> String {
    format!(
        r#"#!/bin/sh
H="$OWD"
echo "NS_LABEL=$(cat /proc/self/attr/apparmor/current 2>/dev/null || cat /proc/self/attr/current 2>/dev/null)"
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
true
' sh "$H" || {{ echo NS_REFUSED=yes; : > "$H/Talk/ready"; }}
echo END=1
"#
    )
}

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
    assert_eq!(r.said("NS_WAITED"), Some("yes"), "{}", r.log);
    let (new, other) = what_the_app_found(&r);
    assert!(
        new.is_empty(),
        "the app's namespace read password files replaced or made while it ran: {new:?}: {}",
        r.log
    );
    assert!(other.is_empty(), "the app found {other:?}: {}", r.log);
}

const AS_AT_THE_START: &str = r#"#!/bin/sh
H="$OWD"
grep -q OLDNAME "$H/.gitconfig" && echo GITCONFIG_BEFORE=old
: > "$H/Talk/ready"
i=0
while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$H/Talk/go" ] && echo WAITED=yes
grep -q OLDNAME "$H/.gitconfig" && echo GITCONFIG=old
grep -q NEWNAME "$H/.gitconfig" && echo GITCONFIG=new
if command -v git >/dev/null 2>&1; then
  # HOME names the app's own home: git reads the home's own settings
  # where HOME names the home.
  echo "GIT_NAME=$(HOME="$H" git config --global user.name 2>/dev/null)"
fi
[ -e "$H/new.txt" ] && echo NEW_TOP=seen
[ -e "$H/Documents/new-inside.txt" ] && echo NEW_INSIDE=seen
( : > "$H/made-by-app.txt" ) 2>/dev/null && echo WROTE_TOP=yes
( : > "$H/.cargo/made-by-app" ) 2>/dev/null && echo WROTE_CARGO=yes
echo END=1
"#;

/// The rebuilt top of a read-only home shows the home as it was when the
/// app started: `~/.gitconfig` saved by renaming a new file over it during
/// the run keeps its old `user.name` for the app, and a new `~/new.txt`
/// is not seen, while a new file inside `~/Documents`, an ordinary entry
/// bound whole, is. The top and the rebuilt `~/.cargo` stay read-only, with Landlock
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
    // Where this computer has Git, the app has it too.
    check(
        if sam_core::util::which("git").is_some() {
            r.said("GIT_NAME") == Some("OLDNAME")
        } else {
            r.said("GIT_NAME").is_none()
        },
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
H="$OWD"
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
    // The next start finds this result still valid: the check recorded the
    // key that the check before each start and the app list compute, also
    // where the start rebuilds the folder it probes. A key of its own made
    // the next start run the whole check again, and the app showed as not
    // checked.
    let e = w.sam.resolve(&w.app.id).unwrap();
    let recorded = e.last_check.as_ref().map(|c| c.key.clone());
    let now = sam_runner::verify::check_key(&e, &w.sam.config, &w.sam.paths, &w.sam.host());
    assert_eq!(recorded, Some(now), "the recorded key");
}

const MADE_BEHIND_A_LINK: &str = r#"#!/bin/sh
H="$OWD"
grep -q VIMRC "$H/dots/vimrc" && echo VIMRC=read
: > "$H/Talk/ready"
i=0
while [ ! -e "$H/Talk/go" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$H/Talk/go" ] && echo WAITED=yes
grep -q SECRET-NEW "$H/.git-credentials" 2>/dev/null && echo LINK_READ=yes
grep -q SECRET-NEW "$H/dots/git-credentials" 2>/dev/null && echo FILE_READ=yes
echo END=1
"#;

/// A password file kept as a link whose file is not there when the app
/// starts (`~/.git-credentials` a link to `dots/git-credentials`, as before
/// a first `git push`), made by a program outside while the app runs: the
/// app reads it neither through the link nor where it lies, while the other
/// file in `~/dots` is read. `~/dots`, where it would lie, is rebuilt; bound
/// whole, it showed the new file.
#[test]
fn a_password_file_made_behind_a_link_while_a_read_only_home_app_runs_stays_hidden() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(MADE_BEHIND_A_LINK, |home| {
        for d in ["Talk", "dots"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("dots/vimrc"), "VIMRC").unwrap();
        std::os::unix::fs::symlink("dots/git-credentials", home.join(".git-credentials")).unwrap();
    }) else {
        return;
    };
    let home = w.home.clone();
    let outside = std::thread::spawn(move || {
        let talk = home.join("Talk");
        if !wait_for(&talk.join("ready")) {
            return false;
        }
        fs::write(
            home.join("dots/git-credentials"),
            "https://user:SECRET-NEW@example.org\n",
        )
        .unwrap();
        fs::write(talk.join("go"), "").unwrap();
        true
    });
    let r = w.start(read_only_home_talking(&w.home), &[]);
    assert!(
        outside.join().unwrap(),
        "the app never got ready: {}",
        r.log
    );
    assert_eq!(r.said("WAITED"), Some("yes"), "{}", r.log);
    assert_eq!(r.said("VIMRC"), Some("read"), "control: {}", r.log);
    assert_eq!(r.said("FILE_READ"), None, "{}", r.log);
    assert_eq!(r.said("LINK_READ"), None, "{}", r.log);
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
}

const READS_KEYS: &str = r#"#!/bin/sh
H="$OWD"
grep -q PLAN "$H/Projects/plan.txt" && echo PROJECTS=read
grep -rqs SECRET "$H/.ssh" && echo SSH=read
grep -qs SECRET "$H/.netrc" && echo NETRC=read
echo END=1
"#;

/// With the whole home read-only, a grant whose place is the home itself
/// or a folder above it: an extra folder at the home, read-only or read
/// and write, or the folder that holds the home (as `/home` does). Such a
/// start keeps the home as one read-only mount, as before: the key folder
/// and the password file stay covered after every grant, and the start
/// says why. With the top rebuilt, an extra folder at the home was bound
/// after it and showed both; the folder above the home was not (the
/// rebuilt top lay over it), so its case shows the note and the covers.
#[test]
fn a_grant_of_the_home_or_above_it_keeps_the_keys_and_password_files_covered() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(READS_KEYS, |home| {
        for d in [".ssh", "Projects"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".ssh/id_test"), "SECRET").unwrap();
        fs::write(home.join(".netrc"), "machine x password SECRET").unwrap();
        fs::write(home.join("Projects/plan.txt"), "PLAN").unwrap();
    }) else {
        return;
    };
    let home = w.home.display().to_string();
    let above = w.home.parent().unwrap().display().to_string();
    let mut failed: Vec<String> = Vec::new();
    for (read, write) in [
        (vec![home.clone()], vec![]),
        (vec![], vec![home.clone()]),
        (vec![above.clone()], vec![]),
    ] {
        let mut p = read_only_home();
        p.filesystem.custom_read = read.clone();
        p.filesystem.custom_write = write.clone();
        let r = w.start(p, &[]);
        let ok = r.said("END") == Some("1")
            && r.said("PROJECTS") == Some("read")
            && r.said("SSH").is_none()
            && r.said("NETRC").is_none()
            && r.log.contains("as before");
        if !ok {
            failed.push(format!("read {read:?}, write {write:?}:\n{}", r.log));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

const SEES_THE_LAST: &str = r#"#!/bin/sh
[ -d "$OWD/entry-299" ] && echo LAST=seen
echo END=1
"#;

/// Puts back the open-file limit a test lowered.
struct FileLimitBack(libc::rlimit);

impl Drop for FileLimitBack {
    fn drop(&mut self) {
        // SAFETY: setrlimit reads the struct given.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
    }
}

/// A top of the home with more entries (300) than the open-file limit the
/// launcher starts with (128): SAM holds one handle per entry, raises its
/// own limit for them, and the start runs; the app sees the last entry.
#[test]
fn a_read_only_home_with_more_entries_than_the_open_file_limit_still_starts() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world(SEES_THE_LAST, |home| {
        for i in 0..300 {
            fs::create_dir_all(home.join(format!("entry-{i:03}"))).unwrap();
        }
    }) else {
        return;
    };
    // SAFETY: an all-zero rlimit is a valid value of plain integers.
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit writes the struct given.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
    let _back = FileLimitBack(lim);
    let low = libc::rlimit {
        rlim_cur: 128,
        rlim_max: lim.rlim_max,
    };
    // SAFETY: setrlimit reads the struct given.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);
    let r = w.start(read_only_home(), &[]);
    assert_eq!(r.said("LAST"), Some("seen"), "{}", r.log);
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
}

const SEES_THE_MOUNT: &str = r#"#!/bin/sh
H="$OWD"
grep -q NAS "$H/nas/inside.txt" && echo NAS=read
grep -q PLAN "$H/Projects/plan.txt" && echo PROJECTS=read
grep -qs SECRET "$H/.netrc" && echo NETRC=read
echo END=1
"#;

/// Where the test that mounts at the top of the home runs again inside
/// the namespace that holds the mount: its folder.
const MOUNT_TEST_ROOT: &str = "SAM_TEST_MOUNT_AT_THE_TOP_ROOT";

/// Something really mounted at the top of a read-only home (a tmpfs at
/// `~/nas`, in a user and mount namespace the test makes, in which it then
/// runs the start), as the launcher's own mount table shows it: the start
/// keeps the home as one read-only mount, as before, and says why, so SAM
/// never opens the mounted place by itself; the app reads the mount and
/// the home through that one mount, and the password file stays covered.
#[test]
fn a_mount_at_the_top_of_a_read_only_home_keeps_the_home_as_one_mount() {
    if let Some(root) = std::env::var_os(MOUNT_TEST_ROOT) {
        mount_at_the_top_inside(PathBuf::from(root));
        return;
    }
    use std::io::Read;
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    for tool in ["unshare", "setpriv", "mount"] {
        if sam_core::util::which(tool).is_none() {
            sam_runner::contracts::skip(&format!(
                "{tool} is not installed here, or only where SAM does not run it"
            ))
            .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
    }
    let (_tmp, root) = test_folder();
    let nas = root.join("home/tester/nas");
    fs::create_dir_all(&nas).unwrap();
    let exe = std::env::current_exe().unwrap();
    // The mount needs the namespace's capabilities, which the test program
    // then gives up before it starts anything (Bubblewrap refuses to run
    // with capabilities it was not installed with).
    #[expect(
        clippy::disallowed_methods,
        reason = "a test: unshare makes the namespace with the mount"
    )]
    let mut cmd = std::process::Command::new("unshare");
    let child = cmd
        .args([
            "--user",
            "--map-current-user",
            "--mount",
            "--keep-caps",
            "sh",
            "-c",
        ])
        .arg(
            "mount -t tmpfs sam-test \"$1\" && exec setpriv --inh-caps=-all --ambient-caps=-all \
             \"$2\" --exact a_mount_at_the_top_of_a_read_only_home_keeps_the_home_as_one_mount \
             --nocapture --test-threads=1",
        )
        .arg("sh")
        .arg(&nas)
        .arg(&exe)
        .env(MOUNT_TEST_ROOT, &root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            sam_runner::contracts::skip(&format!("unshare cannot run here: {e}"))
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
    };
    let reader = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = pipe.read_to_string(&mut s);
            s
        })
    };
    let out_t = reader(Box::new(child.stdout.take().unwrap()));
    let err_t = reader(Box::new(child.stderr.take().unwrap()));
    // The world and the start in the namespace, within a deadline: one
    // that hangs fails here, never holds up the run.
    let until = Instant::now() + Duration::from_secs(180);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > until {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "the start in the namespace with the mount at {} did not end within 180 seconds",
                nas.display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let said = format!(
        "{}\n{}",
        out_t.join().unwrap_or_default(),
        err_t.join().unwrap_or_default()
    );
    if !said.contains("running 1 test") {
        sam_runner::contracts::skip(&format!(
            "this computer lets no test mount in a namespace of its own: {said}"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    assert!(
        status.success() && said.contains("test result: ok. 1 passed"),
        "{said}"
    );
}

/// The part of [`a_mount_at_the_top_of_a_read_only_home_keeps_the_home_as_one_mount`]
/// that runs in the namespace with the mount, in its folder `root`.
fn mount_at_the_top_inside(root: PathBuf) {
    let Some(mut w) = world_at(Some(root), SEES_THE_MOUNT, |home| {
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::write(home.join("Projects/plan.txt"), "PLAN").unwrap();
        fs::write(home.join("nas/inside.txt"), "NAS").unwrap();
        fs::write(home.join(".netrc"), "machine x password SECRET").unwrap();
    }) else {
        return;
    };
    let r = w.start(read_only_home(), &[]);
    assert_eq!(r.said("END"), Some("1"), "{}", r.log);
    assert_eq!(r.said("PROJECTS"), Some("read"), "{}", r.log);
    assert_eq!(r.said("NAS"), Some("read"), "{}", r.log);
    assert_eq!(r.said("NETRC"), None, "{}", r.log);
    assert!(r.log.contains("something is mounted at"), "{}", r.log);
}
