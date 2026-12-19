//! The whole home's reading kind (the whole home shown read-only) in a real
//! sandbox (spec of HOME-E, section 3.1, tests T1, T1b, T2a, T2c and T3):
//! the person's home stays read-only at its place, and the app gets a home
//! of its own, writable, at `/run/sam/home`, where `HOME` and the passwd
//! entry lead. That home is the folder SAM keeps for the app
//! (`homes/<app>`), or an empty folder of the sandbox's own when no home is
//! kept between starts. SAM's copy of `user-dirs.dirs` there names every
//! user folder at its real place, read-only, and a grant of a user folder
//! keeps its access at that place. A link the app left at a place SAM makes
//! in its own home stops the start before the app runs.
//!
//! Each test sets `HOME` for the process: they take turns.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sam_core::permissions::*;
use sam_core::{AppEntry, HostInfo, LaunchRecord, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// Each test changes the process's environment: they take turns.
static TURN: Mutex<()> = Mutex::new(());

/// Where the reading kind shows the app's own home.
const OWN: &str = "/run/sam/home";

/// The app: it says where `HOME` and its passwd entry lead and where it
/// runs, lists its own home, writes `.config/x` there, tries to make
/// `.bashrc` in the person's home (`SAM_TEST_HOME`), reads SAM's copy of
/// `user-dirs.dirs` in its own home and tries to change it, and creates
/// each file `SAM_TEST_WRITES` names (split by `|`). Each answer is a
/// `KEY=value` line; a refusal is the error's name (`EROFS`).
const PROBE_PY: &str = r#"
import errno, os

def say(key, value):
    print("%s=%s" % (key, value), flush=True)

def why(e):
    return errno.errorcode.get(e.errno, str(e.errno))

home = os.environ.get("HOME", "")
real = os.environ["SAM_TEST_HOME"]
say("HOME_IS", home)
uid = str(os.getuid())
entry = [l.split(":") for l in open("/etc/passwd") if l.split(":")[2:3] == [uid]]
say("PASSWD_HOME", entry[0][5] if entry else "none")
say("CWD", os.getcwd())
found = []
for top, dirs, files in os.walk(home):
    found += [os.path.relpath(os.path.join(top, n), home) for n in dirs + files]
say("OWN_LISTED", ",".join(sorted(found)))
try:
    os.makedirs(os.path.join(home, ".config"), exist_ok=True)
    with open(os.path.join(home, ".config", "x"), "w") as f:
        f.write("own")
    say("OWN_WRITE", "yes")
except OSError as e:
    say("OWN_WRITE", why(e))
try:
    with open(os.path.join(real, ".bashrc"), "x") as f:
        f.write("evil")
    say("BASHRC", "made")
except OSError as e:
    say("BASHRC", why(e))
dirs = os.path.join(home, ".config", "user-dirs.dirs")
try:
    with open(dirs) as f:
        say("USER_DIRS", f.read().replace("\\", "\\\\").replace("\n", "\\n"))
except OSError as e:
    say("USER_DIRS", why(e))
try:
    with open(dirs, "a") as f:
        f.write('XDG_DOCUMENTS_DIR="/elsewhere"\n')
    say("USER_DIRS_WRITE", "yes")
except OSError as e:
    say("USER_DIRS_WRITE", why(e))
for i, path in enumerate(p for p in os.environ.get("SAM_TEST_WRITES", "").split("|") if p):
    try:
        with open(path, "x") as f:
            f.write("written")
        say("WRITE%d" % i, "yes")
    except OSError as e:
        say("WRITE%d" % i, why(e))
say("END", "1")
"#;

const APPRUN: &str = "#!/bin/sh\nexec python3 -I \"$APPDIR/usr/bin/probe.py\"\n";

/// A home and a SAM of its own for one test, with the app.
struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    sam: Sam,
    app: AppEntry,
}

/// What one start left: its record and what the app said.
struct Run {
    rec: LaunchRecord,
    log: String,
    said: HashMap<String, String>,
}

impl Run {
    fn said(&self, key: &str) -> &str {
        self.said
            .get(key)
            .map(String::as_str)
            .unwrap_or_else(|| panic!("the app did not say {key}: {}", self.log))
    }
}

/// A world in a folder beside the test program (never below /tmp, where
/// SAM treats every place as one where programs outside listen), with the
/// user folders made at their usual names but Documents at `~/Papers`, and
/// the person's own `user-dirs.dirs` setting Templates to `~/Vorlagen`;
/// `None` (a skip, which fails where every test must run) without a
/// working Bubblewrap.
fn world() -> Option<World> {
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none() || sam_runner::doctor::bwrap_functional(&host).is_err() {
        sam_runner::contracts::skip("bubblewrap is not functional here")
            .unwrap_or_else(|e| panic!("{e}"));
        return None;
    }
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("reading-kind-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    for d in [
        "Papers",
        "Downloads",
        "Music",
        "Pictures",
        "Videos",
        ".config",
    ] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    fs::write(
        home.join(".config/user-dirs.dirs"),
        "XDG_DOCUMENTS_DIR=\"$HOME/Papers\"\nXDG_TEMPLATES_DIR=\"$HOME/Vorlagen\"\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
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
    let img = root.join("ReadingKind-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("ReadingKind");
    spec.apprun = APPRUN.into();
    spec.files.push(FixtureFile {
        path: "usr/bin/probe.py".into(),
        data: PROBE_PY.as_bytes().to_vec(),
        mode: 0o755,
    });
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
        root,
        home,
        sam,
        app,
    })
}

/// The whole home shown read-only: the reading kind.
fn reading() -> PermissionSet {
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    p
}

impl World {
    /// The folder SAM keeps for the app.
    fn own(&self) -> PathBuf {
        self.sam.paths.app_home(&self.app.id)
    }

    /// Starts the app with `p`, the app creating each file of `writes`;
    /// the start's error where SAM stopped it.
    fn try_start(&mut self, mut p: PermissionSet, writes: &[&Path]) -> anyhow::Result<Run> {
        let home = self.home.display().to_string();
        p.environment.set.insert("SAM_TEST_HOME".into(), home);
        let writes: Vec<String> = writes.iter().map(|w| w.display().to_string()).collect();
        p.environment
            .set
            .insert("SAM_TEST_WRITES".into(), writes.join("|"));
        let mut e = self.sam.set_permissions(&self.app.id, p).unwrap();
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.xdg_dirs.clear();
        for (key, rel) in [
            ("documents", "Papers"),
            ("downloads", "Downloads"),
            ("music", "Music"),
            ("pictures", "Pictures"),
            ("videos", "Videos"),
        ] {
            host.xdg_dirs.insert(key.into(), self.home.join(rel));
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
        );
        self.app = self.sam.registry().get(&self.app.id).unwrap().unwrap();
        let rec = rec?;
        let log = fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap();
        let said = log
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| {
                k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            })
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Ok(Run { rec, log, said })
    }

    fn start(&mut self, p: PermissionSet, writes: &[&Path]) -> Run {
        let r = self.try_start(p, writes).unwrap();
        assert_eq!(r.said("END"), "1", "{}", r.log);
        assert!(r.rec.success, "{}\n{}", r.rec.summary, r.log);
        r
    }
}

/// T1 and T3: with the whole home read-only, `HOME` and the passwd entry
/// name `/run/sam/home`, the app's own home, writable: a file the app
/// writes at `$HOME/.config/x` lands in the folder SAM keeps for it, and
/// not in the person's home, where making `~/.bashrc` fails, read-only.
/// The app starts in the folder it was started from, the home, which it
/// sees. SAM's copy of `user-dirs.dirs` in its own home names all eight
/// user folders by absolute paths at their real places (Documents moved to
/// `~/Papers`, Desktop set to the home itself, Templates where the
/// person's file sets it), and the app cannot change it. Before the
/// reading kind, `HOME` named the read-only home, and the app could write
/// nowhere of its own.
#[test]
fn the_reading_kind_gives_the_app_its_own_home_and_keeps_the_home_read_only() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world() else { return };
    let r = w.start(reading(), &[]);
    let home = w.home.display().to_string();
    let mut failures = Vec::new();
    let mut want = |key: &str, value: &str| {
        if r.said(key) != value {
            failures.push(format!("{key}: {:?}, not {value:?}", r.said(key)));
        }
    };
    want("HOME_IS", OWN);
    want("PASSWD_HOME", OWN);
    want("CWD", &home);
    want("OWN_WRITE", "yes");
    want("BASHRC", "EROFS");
    want("USER_DIRS_WRITE", "EROFS");
    let copy = format!(
        "# Written by SAM for this app's sandbox: the user folders at their real places.\n\
         XDG_DESKTOP_DIR=\"{home}\"\n\
         XDG_DOWNLOAD_DIR=\"{home}/Downloads\"\n\
         XDG_TEMPLATES_DIR=\"{home}/Vorlagen\"\n\
         XDG_PUBLICSHARE_DIR=\"{home}/Public\"\n\
         XDG_DOCUMENTS_DIR=\"{home}/Papers\"\n\
         XDG_MUSIC_DIR=\"{home}/Music\"\n\
         XDG_PICTURES_DIR=\"{home}/Pictures\"\n\
         XDG_VIDEOS_DIR=\"{home}/Videos\"\n"
    );
    want(
        "USER_DIRS",
        &copy.replace('\\', "\\\\").replace('\n', "\\n"),
    );
    if fs::read_to_string(w.own().join(".config/x"))
        .ok()
        .as_deref()
        != Some("own")
    {
        failures.push(format!(
            "the app's file is not in the folder SAM keeps for it: {}",
            w.own().display()
        ));
    }
    for leaked in [".config/x", ".bashrc"] {
        if w.home.join(leaked).exists() {
            failures.push(format!("the app made ~/{leaked} in the person's home"));
        }
    }
    assert!(failures.is_empty(), "{}\n{}", failures.join("\n"), r.log);
}

/// T1b: with the whole home read-only and no home kept between starts,
/// `/run/sam/home` is writable and holds only the folders every home has
/// and SAM's copy of `user-dirs.dirs` (`.config/user-dirs.dirs`, the
/// read-only file's mount point); what the app writes there is gone at the
/// next start and never reaches the folder SAM keeps for the app.
#[test]
fn without_a_home_kept_the_reading_kinds_own_home_is_new_and_empty_at_each_start() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world() else { return };
    let mut p = reading();
    p.advanced.persistent_home = false;
    let only = ".cache,.config,.config/user-dirs.dirs,.local,.local/share,.local/state";
    for start in ["first", "second"] {
        let r = w.start(p.clone(), &[]);
        assert_eq!(r.said("HOME_IS"), OWN, "{start}: {}", r.log);
        assert_eq!(r.said("OWN_LISTED"), only, "{start}: {}", r.log);
        assert_eq!(r.said("OWN_WRITE"), "yes", "{start}: {}", r.log);
    }
    assert!(!w.own().join(".config/x").exists(), "{}", w.own().display());
    assert!(!w.home.join(".config/x").exists());
}

/// T2a: a link the app left in the folder SAM keeps for it, at a place SAM
/// makes in its own home (`.config`, where SAM's copy of `user-dirs.dirs`
/// goes), stops the start before the app runs, naming the link; nothing is
/// made or written where the link leads. Bubblewrap before 0.12 would
/// follow it and make the file's mount point there.
#[test]
fn a_link_at_a_place_sam_makes_in_the_reading_kinds_own_home_stops_the_start() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world() else { return };
    let elsewhere = w.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let own = w.own();
    fs::create_dir_all(&own).unwrap();
    let _ = fs::remove_dir_all(own.join(".config"));
    std::os::unix::fs::symlink(&elsewhere, own.join(".config")).unwrap();
    let err = match w.try_start(reading(), &[]) {
        Ok(r) => panic!("the start was not stopped: {}\n{}", r.rec.summary, r.log),
        Err(e) => e,
    };
    let message = format!("{err:#}");
    assert_eq!(
        sam_core::error::code_of(&err),
        Some(sam_runner::launch::PLACE_CHANGED),
        "{message}"
    );
    let link = own.join(".config").display().to_string();
    assert!(
        message.contains(&link) && message.contains("is a link"),
        "the ending names the link: {message}"
    );
    let made: Vec<_> = fs::read_dir(&elsewhere).unwrap().flatten().collect();
    assert!(made.is_empty(), "made where the link leads: {made:?}");
}

/// T2c, a guard: with the whole home read-only and `~/.config` an extra
/// writable folder, the font settings `~/.config/fontconfig` stay
/// read-only at their real place, while the rest of `~/.config` is
/// writable.
#[test]
fn the_font_settings_stay_read_only_below_a_writable_config_folder() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world() else { return };
    let fontconfig = w.home.join(".config/fontconfig");
    fs::create_dir_all(&fontconfig).unwrap();
    fs::write(fontconfig.join("fonts.conf"), "<fontconfig/>\n").unwrap();
    let mut p = reading();
    p.filesystem.custom_write = vec!["~/.config".into()];
    let (evil, ok) = (fontconfig.join("evil.conf"), w.home.join(".config/ok.txt"));
    let r = w.start(p, &[&evil, &ok]);
    assert_eq!(r.said("WRITE0"), "EROFS", "{}", r.log);
    assert_eq!(r.said("WRITE1"), "yes", "control: {}", r.log);
    assert!(!evil.exists());
    assert!(ok.is_file());
}

/// T3, a guard: with the whole home read-only, a user folder moved away
/// from its usual name (Documents at `~/Papers`) keeps its access at its
/// real place: granted writable, the app writes there; not granted, it is
/// read-only there, as the rest of the home.
#[test]
fn a_user_folder_keeps_its_access_at_its_real_place_with_the_reading_kind() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut w) = world() else { return };
    let papers = w.home.join("Papers");
    let mut granted = reading();
    granted.filesystem.documents = Access::Rw;
    let file = papers.join("granted.txt");
    let r = w.start(granted, &[&file]);
    assert_eq!(r.said("WRITE0"), "yes", "granted: {}", r.log);
    assert!(file.is_file());
    let file = papers.join("ungranted.txt");
    let r = w.start(reading(), &[&file]);
    assert_eq!(r.said("WRITE0"), "EROFS", "not granted: {}", r.log);
    assert!(!file.exists());
}
