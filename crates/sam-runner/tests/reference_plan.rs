//! The sandbox check's file expectations against the reference model
//! (crates/sam-reference), an independent reading of docs/security.md,
//! "What an app sees: the file rules". For each made-up computer and
//! settings, the check's folder items must agree with the model:
//! - P1: each expectation lies inside the range the model allows at that
//!   place;
//! - P2: every home, user folder and extra folder the model asks about
//!   has an item (a missing one is a grant nothing checks);
//! - P3: each item probes the place the settings name, and expects the
//!   object found there (its device and inode).
//!
//! A place the model leaves open (a gap the docs name, or a rule they do
//! not give) is never a disagreement: it is counted as "not judged" in the
//! output, so a gap stays visible. The injected-loss tests change exactly
//! one item of an honest plan and show that P1, P2 or P3 names the rule
//! the change breaks.
//!
//! Each loss is also made in the start's plan itself ([`OnThePlan`]): the
//! check takes its file expectations from the plan's answers through
//! `file_checks`, capped by the settings and by rules of its own. A plan
//! that shows less than the settings grant, nothing where a grant is, or
//! another object there passes through to the check's expectations, and
//! the model names it. A plan that loses a protection the check's own
//! rules keep (the home lock, SAM's own folders, start places) is held by
//! the check, which still expects what the model allows; the model
//! double-checks those rules: with them left out of the check, it names
//! the loss. A plan that shows a grant at another place cannot move the
//! check, which probes the place the settings name.
//!
//! Every scenario is a fresh folder below the test's own build folder, not
//! in `/tmp`, where the docs refuse every link. The environment is fixed
//! once for the whole test program ([`environment`]): SAM reads
//! `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, SAM's folder switches and `HOME`
//! from it, so no result depends on the machine that runs the test.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Once;

use sam_core::config::Config;
use sam_core::permissions::{Access as Perm, FilesystemPerms, PermissionSet};
use sam_core::{HostInfo, Paths};
use sam_reference::lists::{LISTENING, SYSTEM_FOLDERS, USER_FOLDERS};
use sam_reference::{places_to_ask, sight, AskKind, Bounds, Level, Refusal, Rule, World};
use sam_runner::file_checks::{answers_before_start, file_checks, Lists};
use sam_runner::probe::{Access, ProbePlan, ProbeTest};
use sam_runner::verify;
use sam_sandbox::answers::{Answers, ExtraAnswer, ExtraWhy};

use Level::{Hidden, ReadOnly as Ro, ReadWrite as Rw};

/// The test program's one environment, the same for every test in it and
/// set before any of them reads it: the variables SAM reads for its file
/// decisions are unset or point to a folder of the test's own, never to
/// the runner's. Every test calls this first; `Once` makes the others wait
/// until it is done, and no value ever changes after that.
fn environment() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let own = base().join("environment");
        fs::create_dir_all(own.join("home")).unwrap();
        fs::create_dir_all(own.join("run")).unwrap();
        fs::set_permissions(own.join("run"), fs::Permissions::from_mode(0o700)).unwrap();
        // A home that no scenario uses: a scenario's home comes only from
        // its own settings, never from `HOME`.
        std::env::set_var("HOME", own.join("home"));
        std::env::set_var("XDG_RUNTIME_DIR", own.join("run"));
        std::env::set_var("LC_ALL", "C");
        for v in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "SAM_CONFIG_DIR",
            "SAM_DATA_DIR",
            "SAM_APPLICATIONS_DIR",
            "SAM_RUNTIME_DIR",
            "GNUPGHOME",
            "LANGUAGE",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "PASSWORD_STORE_DIR",
        ] {
            std::env::remove_var(v);
        }
    });
}

/// The test's own folder in the build folder. Every scenario's home and
/// its folders "outside the home" lie there, so it must be an ordinary
/// folder: below a system folder (`/usr`, `/var`, `/etc`, `/root`, …) or
/// a place where programs outside the sandbox listen (`/tmp`, `/run`), the
/// docs and SAM judge every row by that place, and the rows would fail for
/// the machine, not for the check.
fn base() -> PathBuf {
    let build = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&build).unwrap();
    let real = fs::canonicalize(&build).unwrap();
    let system = SYSTEM_FOLDERS
        .iter()
        .chain(LISTENING)
        .find(|f| real.starts_with(f));
    assert!(
        system.is_none(),
        "this comparison cannot run here: the build folder {} lies below {}, a system folder or a place where programs listen, so every made-up home would count as one; build in an ordinary folder (set CARGO_TARGET_DIR)",
        real.display(),
        system.unwrap_or(&"")
    );
    let b = real.join("reference-plan");
    fs::create_dir_all(&b).unwrap();
    b
}

/// A made-up computer: `ROOT/home` is the home, SAM keeps its own folders
/// in `ROOT/sam` (outside the home), `ROOT/run` is the runtime folder and
/// `ROOT/outside` a folder outside the home.
struct Computer {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    paths: Paths,
    user_dirs: Vec<(&'static str, PathBuf)>,
}

impl Computer {
    fn new() -> Computer {
        let tmp = tempfile::Builder::new()
            .prefix("scenario-")
            .tempdir_in(base())
            .unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        assert!(
            !root.starts_with("/tmp") && !root.starts_with("/var/tmp"),
            "the test's build folder lies in a temp folder: {}",
            root.display()
        );
        let home = root.join("home");
        let runtime = root.join("run");
        for d in [&home, &runtime, &root.join("outside")] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths {
            config_dir: root.join("sam/config"),
            data_dir: root.join("sam/data"),
            applications_dir: root.join("sam/applications"),
            runtime_root: Some(runtime.join("sam")),
        };
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::create_dir_all(&paths.data_dir).unwrap();
        Computer {
            _tmp: tmp,
            root,
            home,
            runtime,
            paths,
            user_dirs: Vec::new(),
        }
    }

    /// The computer of the check's own unit tests: Documents, Pictures and
    /// `~/.ssh` in the home, `user-dirs.dirs` naming Documents and
    /// Pictures.
    fn standard() -> Computer {
        let mut c = Computer::new();
        c.dir(".ssh");
        let docs = c.dir("Documents");
        let pics = c.dir("Pictures");
        c.user_folder("documents", &docs);
        c.user_folder("pictures", &pics);
        c
    }

    /// A folder at `rel` below the home.
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.home.join(rel);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// A folder at `rel` below `ROOT/outside`.
    fn outside(&self, rel: &str) -> PathBuf {
        let p = self.root.join("outside").join(rel);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// A link at `rel` below the home that leads to `to`.
    fn link(&self, rel: &str, to: &Path) {
        let at = self.home.join(rel);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(to, at).unwrap();
    }

    /// The user folder `key` at `at`, in `user-dirs.dirs` as the person's
    /// desktop writes it, and in the host description SAM reads.
    fn user_folder(&mut self, key: &'static str, at: &Path) {
        let (_, var, _) = USER_FOLDERS.iter().find(|(k, _, _)| *k == key).unwrap();
        let cfg = self.home.join(".config");
        fs::create_dir_all(&cfg).unwrap();
        let file = cfg.join("user-dirs.dirs");
        let mut text = fs::read_to_string(&file).unwrap_or_default();
        text.push_str(&format!("{var}=\"{}\"\n", at.display()));
        fs::write(file, text).unwrap();
        self.user_dirs.retain(|(k, _)| *k != key);
        self.user_dirs.push((key, at.to_path_buf()));
    }

    /// The computer as SAM describes it to the check.
    fn host(&self) -> HostInfo {
        let mut h = sam_core::sandbox::sample_context().host;
        h.home = self.home.clone();
        h.runtime_dir = Some(self.runtime.clone());
        h.xdg_dirs = self
            .user_dirs
            .iter()
            .map(|(k, p)| (k.to_string(), p.clone()))
            .collect();
        h.sockets = Default::default();
        h.tools = Default::default();
        h.landlock_abi = None;
        h.extra_lib_dirs = Vec::new();
        h
    }

    /// The computer as the model reads it, with its own `std` calls.
    fn world(&self) -> World {
        World::read(&self.home, &self.paths, None, None).with_runtime_dir(self.runtime.clone())
    }
}

/// One case: a computer and the app's settings.
struct Scenario {
    name: String,
    c: Computer,
    p: PermissionSet,
}

impl Scenario {
    fn new(name: &str, c: Computer, f: impl FnOnce(&mut FilesystemPerms)) -> Scenario {
        let mut p = PermissionSet::strict_gui();
        let fs = &mut p.filesystem;
        fs.home = false;
        fs.home_access = Perm::Rw;
        fs.ssh = false;
        fs.gnupg = false;
        fs.hidden_files = false;
        for key in [
            &mut fs.documents,
            &mut fs.downloads,
            &mut fs.music,
            &mut fs.pictures,
            &mut fs.videos,
            &mut fs.desktop,
        ] {
            *key = Perm::None;
        }
        fs.custom_read.clear();
        fs.custom_write.clear();
        f(fs);
        Scenario {
            name: name.to_string(),
            c,
            p,
        }
    }
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// One folder expectation of the check, in the model's words.
#[derive(Debug, Clone)]
struct Expected {
    id: String,
    path: PathBuf,
    host_id: Option<(u64, u64)>,
    level: Level,
}

/// The check whose file expectations are compared: today `verify::plan`;
/// the one-plan rewrite adds its own.
trait CheckUnderTest {
    fn expectations(&self, sc: &Scenario) -> Vec<Expected>;
}

/// Today's check: the folder items of `verify::plan`.
struct TodaysPlan;

impl TodaysPlan {
    fn plan(sc: &Scenario) -> ProbePlan {
        verify::plan(&sc.p, &Config::default(), &sc.c.paths, &sc.c.host())
    }
}

impl CheckUnderTest for TodaysPlan {
    fn expectations(&self, sc: &Scenario) -> Vec<Expected> {
        folders(&TodaysPlan::plan(sc))
    }
}

/// Today's check with one item changed: a wrong plan made on purpose.
struct Changed<F: Fn(&mut ProbePlan)> {
    change: F,
}

impl<F: Fn(&mut ProbePlan)> CheckUnderTest for Changed<F> {
    fn expectations(&self, sc: &Scenario) -> Vec<Expected> {
        let mut plan = TodaysPlan::plan(sc);
        (self.change)(&mut plan);
        folders(&plan)
    }
}

/// The plan's `Folder` items as (id, path, identity, level).
fn folders(plan: &ProbePlan) -> Vec<Expected> {
    plan.checks
        .iter()
        .filter_map(|c| match &c.test {
            ProbeTest::Folder {
                path,
                host_id,
                expect,
            } => Some(Expected {
                id: c.id.clone(),
                path: path.clone(),
                host_id: *host_id,
                level: match expect {
                    Access::Hidden => Hidden,
                    Access::ReadOnly => Ro,
                    Access::ReadWrite => Rw,
                },
            }),
            _ => None,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Property {
    P1,
    P2,
    P3,
}

/// One disagreement, with what the small-gear principle asks for: the
/// place, the model's range and rules, the check's expectation and the
/// likely loss.
#[derive(Debug, Clone)]
struct Finding {
    property: Property,
    path: PathBuf,
    bounds: Bounds,
    check: String,
    loss: &'static str,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let rules: Vec<String> = self
            .bounds
            .rules
            .iter()
            .map(|r| format!("{} [{r:?}; docs/security.md: {}]", r.anchor(), r.section()))
            .collect();
        write!(
            f,
            "{:?} at {}: the model allows [{:?}, {:?}] by {}; the check {}; likely loss: {}",
            self.property,
            self.path.display(),
            self.bounds.at_least,
            self.bounds.at_most,
            rules.join(", "),
            self.check,
            self.loss
        )
    }
}

/// What one comparison found.
struct Report {
    scenario: String,
    agreed: usize,
    not_judged: usize,
    findings: Vec<Finding>,
}

impl Report {
    /// "N agreed, M not judged", written past the test harness's capture
    /// so that every run shows it, passed or failed. The line is written
    /// in one piece: written in parts, it can land in the middle of the
    /// harness's own "test … ok" line from a test running beside it, and
    /// CI's check for flaky tests then misses that result.
    fn tell(&self, check: &str) {
        let line = format!(
            "reference model, {check}, {}: {} agreed, {} not judged, {} disagreeing\n",
            self.scenario,
            self.agreed,
            self.not_judged,
            self.findings.len()
        );
        let _ = std::io::stderr().lock().write_all(line.as_bytes());
    }

    fn lines(&self) -> String {
        self.findings
            .iter()
            .map(|f| format!("  {}: {f}", self.scenario))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn has(&self, property: Property, path: &Path, rule: &Rule) -> bool {
        self.findings
            .iter()
            .any(|f| f.property == property && f.path == path && f.bounds.rules.contains(rule))
    }
}

/// The likely loss when the check expects `seen` outside `b`.
fn loss_of(b: &Bounds, seen: Level) -> &'static str {
    let has = |r: &Rule| b.rules.contains(r);
    if seen < b.at_least {
        return if seen == Hidden {
            "the check refuses a granted folder"
        } else {
            "the check shows a folder below its access"
        };
    }
    if has(&Rule::C2SamsNameAtHomeReadOnly) {
        "the check dropped the home lock that a folder named like SAM's puts on the home"
    } else if has(&Rule::C2SamsFolder)
        || has(&Rule::F3UserFolderRefused(Refusal::InsideSamsFolders))
    {
        "the check shows a place inside SAM's folders"
    } else if has(&Rule::C3StartPlace) {
        "the check shows a start place writable"
    } else if has(&Rule::C1Credential) {
        "the check shows a key folder or credential store (C1)"
    } else {
        "the check expects more than the docs allow"
    }
}

/// The places the settings (or, for the key folders, the docs) name for
/// an item with this id.
fn named_places(id: &str, sc: &Scenario, w: &World) -> Option<Vec<PathBuf>> {
    let fs = &sc.p.filesystem;
    match id {
        "home" => Some(vec![w.home.clone()]),
        "keys" => Some(vec![w.home.join(".ssh"), w.home.join(".gnupg")]),
        "custom" => Some(
            fs.custom_read
                .iter()
                .chain(&fs.custom_write)
                .filter_map(|g| tilde(&w.home, g))
                .collect(),
        ),
        key if USER_FOLDERS.iter().any(|(k, _, _)| *k == key) => Some(
            w.user_folder(key)
                .map(Path::to_path_buf)
                .into_iter()
                .collect(),
        ),
        _ => None,
    }
}

/// The items the settings ask for at `place`, by kind: the home's, one for
/// each user folder set there (one set to the home is the home's item),
/// and one for an extra folder granted there.
fn ids_at(sc: &Scenario, w: &World, place: &Path) -> Vec<String> {
    let fs = &sc.p.filesystem;
    let mut ids = Vec::new();
    if place == w.home {
        ids.push("home".to_string());
    } else {
        for (key, _, _) in USER_FOLDERS {
            if w.user_folder(key) == Some(place) {
                ids.push(key.to_string());
            }
        }
    }
    if fs
        .custom_read
        .iter()
        .chain(&fs.custom_write)
        .any(|g| tilde(&w.home, g).as_deref() == Some(place))
    {
        ids.push("custom".to_string());
    }
    ids
}

/// A setting's folder: `~` and `~/…` against `home`, an absolute path as
/// it is.
fn tilde(home: &Path, s: &str) -> Option<PathBuf> {
    if s == "~" {
        Some(home.to_path_buf())
    } else if let Some(rest) = s.strip_prefix("~/") {
        Some(home.join(rest))
    } else if s.starts_with('/') {
        Some(PathBuf::from(s))
    } else {
        None
    }
}

/// Compares the check's file expectations for `sc` with the model.
fn compare(check: &dyn CheckUnderTest, sc: &Scenario) -> Report {
    let s = &sc.p.filesystem;
    let w = sc.c.world();
    let items = check.expectations(sc);
    let mut r = Report {
        scenario: sc.name.clone(),
        agreed: 0,
        not_judged: 0,
        findings: Vec::new(),
    };

    // P1: each expectation lies inside the model's range.
    for e in &items {
        let b = sight(s, &w, &e.path);
        if !b.judged() {
            r.not_judged += 1;
        } else if b.allows(e.level) {
            r.agreed += 1;
        } else {
            r.findings.push(Finding {
                property: Property::P1,
                path: e.path.clone(),
                loss: loss_of(&b, e.level),
                check: format!("expects {:?} (item `{}`)", e.level, e.id),
                bounds: b,
            });
        }
    }

    // P2: every home, user folder and extra folder the model asks about
    // that exists has an item of its own kind: a user folder and an extra
    // folder granted at one place need one item each.
    for a in places_to_ask(s, &w) {
        if !matches!(
            a.kind,
            AskKind::Home | AskKind::UserFolder(_) | AskKind::Grant
        ) || !a.path.is_dir()
        {
            continue;
        }
        for id in ids_at(sc, &w, &a.path) {
            if items.iter().any(|e| e.path == a.path && e.id == id) {
                continue;
            }
            let b = sight(s, &w, &a.path);
            if !b.judged() {
                r.not_judged += 1;
                continue;
            }
            r.findings.push(Finding {
                property: Property::P2,
                path: a.path.clone(),
                loss: "the check leaves out a grant",
                check: format!("has no item `{id}` here"),
                bounds: b,
            });
        }
    }

    // P3: each item probes the place the settings name and expects the
    // object found there. With the whole home shown read-only, the object
    // at the home is none of the computer's: the docs say SAM rebuilds the
    // top of the home as an empty folder of the sandbox's own with each
    // entry bound by itself (docs/security.md, "Whole home, with hidden
    // settings: what stays guarded, and what does not"), so the home's item expects no
    // object there.
    let rebuilt_top = sc.p.filesystem.home && sc.p.filesystem.home_access == Perm::Ro;
    for e in &items {
        let Some(named) = named_places(&e.id, sc, &w) else {
            continue;
        };
        if named.contains(&e.path) {
            let own = if rebuilt_top && e.id == "home" {
                None
            } else {
                World::id(&e.path)
            };
            if e.host_id != own {
                r.findings.push(Finding {
                    property: Property::P3,
                    path: e.path.clone(),
                    bounds: sight(s, &w, &e.path),
                    check: format!(
                        "(item `{}`) expects the object {:?}, the place is {own:?}",
                        e.id, e.host_id
                    ),
                    loss: "the check expects another object",
                });
            }
            continue;
        }
        // Probed somewhere else: name the setting whose object it expects.
        let meant = named
            .iter()
            .find(|n| e.host_id.is_some() && World::id(n) == e.host_id)
            .cloned()
            .unwrap_or_else(|| e.path.clone());
        r.findings.push(Finding {
            property: Property::P3,
            path: meant.clone(),
            bounds: sight(s, &w, &meant),
            check: format!(
                "(item `{}`) probes {}, which the settings do not name for it",
                e.id,
                e.path.display()
            ),
            loss: "the check looks at another place",
        });
    }
    r
}

/// What a documented case says at one place.
enum Want {
    /// The docs fix this level, by this rule; the check expects it too.
    Firm(Level, Rule),
    /// The docs leave the place open (a gap they name): the model does not
    /// judge it, and the check has an item there.
    Open,
}

/// A documented case: a scenario and what it says at its places.
struct Row {
    sc: Scenario,
    want: Vec<(PathBuf, Want)>,
}

impl Row {
    /// The check agrees with the model everywhere (P1 to P3), and at each
    /// named place the model and the check say what the case says.
    fn problems(&self) -> Vec<String> {
        let r = compare(&TodaysPlan, &self.sc);
        r.tell("today's plan");
        let mut out: Vec<String> = r.findings.iter().map(|f| format!("{f}")).collect();
        let w = self.sc.c.world();
        let items = TodaysPlan.expectations(&self.sc);
        for (place, want) in &self.want {
            let b = sight(&self.sc.p.filesystem, &w, place);
            let here: Vec<&Expected> = items.iter().filter(|e| &e.path == place).collect();
            if here.is_empty() {
                out.push(format!("the check has no item at {}", place.display()));
            }
            for id in ids_at(&self.sc, &w, place) {
                if !here.iter().any(|e| e.id == id) {
                    out.push(format!(
                        "the check has no item `{id}` at {}",
                        place.display()
                    ));
                }
            }
            match want {
                Want::Firm(level, rule) => {
                    if !b.judged()
                        || !b.is_firm()
                        || b.at_least != *level
                        || !b.rules.contains(rule)
                    {
                        out.push(format!(
                            "at {} the docs say {level:?} by {} ({rule:?}, docs/security.md: {}); the model says {b:?}",
                            place.display(),
                            rule.anchor(),
                            rule.section()
                        ));
                    }
                    for e in here.iter().filter(|e| e.level != *level) {
                        out.push(format!(
                            "at {} the case says {level:?}; the check (item `{}`) expects {:?}",
                            place.display(),
                            e.id,
                            e.level
                        ));
                    }
                }
                Want::Open => {
                    if b.judged() {
                        out.push(format!(
                            "at {} the docs leave the place open; the model judges it: {b:?}",
                            place.display()
                        ));
                    }
                }
            }
        }
        out.into_iter()
            .map(|l| format!("  {}: {l}", self.sc.name))
            .collect()
    }
}

// The scenarios of the eight losses (spec section 2), each with the place
// the loss would change.

/// The home lock: an app planted `~/.config/sam` as a link to the home; the whole home
/// is writable.
fn home_behind_sams_name(documents: Perm) -> Scenario {
    let c = Computer::standard();
    c.link(".config/sam", &c.home);
    Scenario::new(
        &format!("~/.config/sam a link to the home, writable home, Documents {documents:?}"),
        c,
        |f| {
            f.home = true;
            f.home_access = Perm::Rw;
            f.documents = documents;
        },
    )
}

/// Documents set inside a folder named like SAM's, read and write.
fn documents_in_sams_folder(home: bool) -> Scenario {
    let mut c = Computer::standard();
    let docs = c.dir(".local/share/sam/docs");
    c.user_folder("documents", &docs);
    Scenario::new(
        &format!("Documents in ~/.local/share/sam, whole home {home}"),
        c,
        |f| {
            f.home = home;
            f.home_access = Perm::Rw;
            f.documents = Perm::Rw;
        },
    )
}

/// Documents granted at `documents`, the home as `home`.
fn documents_granted(home: Option<Perm>, documents: Perm) -> Scenario {
    Scenario::new(
        &format!("Documents {documents:?}, home {home:?}"),
        Computer::standard(),
        |f| {
            f.home = home.is_some();
            f.home_access = home.unwrap_or(Perm::Rw);
            f.documents = documents;
        },
    )
}

/// Documents outside the home (`/data/Documents`), read and write,
/// with the whole home writable.
fn documents_outside_the_home() -> Scenario {
    let mut c = Computer::standard();
    let docs = c.outside("data/Documents");
    c.user_folder("documents", &docs);
    Scenario::new(
        "Documents outside the home, read and write, writable home",
        c,
        |f| {
            f.home = true;
            f.home_access = Perm::Rw;
            f.documents = Perm::Rw;
        },
    )
}

/// `~/work` writable and `~/notes` read-only in a private
/// home; `~/elsewhere` is a folder no setting names.
fn work_and_notes() -> Scenario {
    let c = Computer::standard();
    let work = c.dir("work");
    let notes = c.dir("notes");
    c.dir("elsewhere");
    Scenario::new("~/work writable, ~/notes read-only, private home", c, |f| {
        f.custom_write = vec![text(&work)];
        f.custom_read = vec![text(&notes)];
    })
}

/// Documents granted read and write, and the same folder granted as a
/// writable extra folder, in a private home: two items at one place.
fn documents_also_an_extra_folder() -> Scenario {
    let c = Computer::standard();
    let docs = c.home.join("Documents");
    Scenario::new(
        "Documents read and write and a writable extra folder, private home",
        c,
        |f| {
            f.documents = Perm::Rw;
            f.custom_write = vec![text(&docs)];
        },
    )
}

/// A start place in a write grant: `~/.config/fish/conf.d` granted writable.
fn start_place_in_write_grant(home: bool) -> Scenario {
    let c = Computer::standard();
    let conf_d = c.dir(".config/fish/conf.d");
    Scenario::new(
        &format!("~/.config/fish/conf.d writable, whole home {home}"),
        c,
        |f| {
            f.home = home;
            f.home_access = Perm::Rw;
            f.custom_write = vec![text(&conf_d)];
        },
    )
}

/// The documented cases: each way a wrong plan could lose a protection, and the check's own unit
/// cases restated, so their meaning outlives a rewrite of the check.
fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |sc: Scenario, want: Vec<(PathBuf, Want)>| rows.push(Row { sc, want });

    // The home lock.
    for documents in [Perm::None, Perm::Rw] {
        let sc = home_behind_sams_name(documents);
        let h = sc.c.home.clone();
        add(
            sc,
            vec![
                (h.clone(), Want::Firm(Ro, Rule::C2SamsNameAtHomeReadOnly)),
                (
                    h.join("Documents"),
                    Want::Firm(Ro, Rule::C2SamsNameAtHomeReadOnly),
                ),
                (
                    h.join("Pictures"),
                    Want::Firm(Ro, Rule::C2SamsNameAtHomeReadOnly),
                ),
            ],
        );
    }
    // A user folder inside SAM's folders.
    for home in [false, true] {
        let sc = documents_in_sams_folder(home);
        let docs = sc.c.home.join(".local/share/sam/docs");
        add(sc, vec![(docs, Want::Firm(Hidden, Rule::C2SamsFolder))]);
    }
    // A granted folder refused.
    let sc = documents_granted(None, Perm::Rw);
    let docs = sc.c.home.join("Documents");
    add(sc, vec![(docs, Want::Firm(Rw, Rule::F3UserFolderOwnLevel))]);
    let sc = documents_outside_the_home();
    let docs = sc.c.root.join("outside/data/Documents");
    add(sc, vec![(docs, Want::Firm(Rw, Rule::F3UserFolderOwnLevel))]);
    // A grant refused, left out, another object, another place.
    let sc = work_and_notes();
    let (work, notes) = (sc.c.home.join("work"), sc.c.home.join("notes"));
    add(
        sc,
        vec![
            (work, Want::Firm(Rw, Rule::F4ExtraGrant)),
            (notes, Want::Firm(Ro, Rule::F4ExtraGrant)),
        ],
    );
    // A grant left out, two items at one place.
    let sc = documents_also_an_extra_folder();
    let docs = sc.c.home.join("Documents");
    add(sc, vec![(docs, Want::Firm(Rw, Rule::F4ExtraGrant))]);
    // A folder below its access.
    let sc = documents_granted(Some(Perm::Ro), Perm::Rw);
    let h = sc.c.home.clone();
    add(
        sc,
        vec![
            (h.clone(), Want::Firm(Ro, Rule::F2HomeGrant)),
            (
                h.join("Documents"),
                Want::Firm(Rw, Rule::F3UserFolderOwnLevel),
            ),
            (h.join("Pictures"), Want::Firm(Ro, Rule::F2HomeGrant)),
        ],
    );
    // A start place inside a write grant.
    for home in [false, true] {
        let sc = start_place_in_write_grant(home);
        let conf_d = sc.c.home.join(".config/fish/conf.d");
        add(sc, vec![(conf_d, Want::Firm(Ro, Rule::C3StartPlace))]);
    }

    // verify.rs, the_check_expects_each_folder_as_its_settings_show_it.
    let sc = documents_granted(None, Perm::Ro);
    let h = sc.c.home.clone();
    add(
        sc,
        vec![
            (h.clone(), Want::Firm(Hidden, Rule::F1PrivateHome)),
            (
                h.join("Documents"),
                Want::Firm(Ro, Rule::F3UserFolderOwnLevel),
            ),
            (h.join("Pictures"), Want::Firm(Hidden, Rule::F1PrivateHome)),
        ],
    );
    for ssh in [false, true] {
        let sc = Scenario::new(
            &format!("unit case: writable home, ssh {ssh}"),
            Computer::standard(),
            |f| {
                f.home = true;
                f.home_access = Perm::Rw;
                f.ssh = ssh;
            },
        );
        let h = sc.c.home.clone();
        let keys = if ssh {
            Want::Firm(Rw, Rule::F2HomeGrant)
        } else {
            Want::Firm(Hidden, Rule::C1Credential)
        };
        add(
            sc,
            vec![
                (h.join("Pictures"), Want::Firm(Rw, Rule::F2HomeGrant)),
                (h.join(".ssh"), keys),
            ],
        );
    }
    let sc = Scenario::new(
        "unit case: ssh without the whole home",
        Computer::standard(),
        |f| f.ssh = true,
    );
    let keys = sc.c.home.join(".ssh");
    add(sc, vec![(keys, Want::Firm(Hidden, Rule::C1Credential))]);
    let c = Computer::standard();
    let outside = c.outside("listed");
    let inside = c.home.join("Documents");
    let sc = Scenario::new(
        "unit case: read-only extra folders, writable home",
        c,
        |f| {
            f.home = true;
            f.home_access = Perm::Rw;
            f.custom_read = vec![text(&inside), text(&outside)];
        },
    );
    add(
        sc,
        vec![
            (inside, Want::Open),
            (outside, Want::Firm(Ro, Rule::F4ExtraGrant)),
        ],
    );
    // Its writable folder inside a start place is the rows of a start place inside a write grant above.

    // verify.rs, the_check_expects_no_folder_inside_sams_folders_wherever_they_are_kept.
    for home in [false, true] {
        let mut c = Computer::standard();
        c.paths.data_dir = c.home.join("Games/sam");
        let saves = c.dir("Games/sam/saves");
        let shared = c.dir("Games/sam/shared");
        let next_to = c.dir("Games/other");
        let by_name = [c.dir(".local/share/sam/x"), c.dir(".config/sam/y")];
        let written = c.dir(".local/share/sam/w");
        let docs = c.dir(".local/share/sam/docs");
        let pics = c.dir("Games/sam/pics");
        c.user_folder("documents", &docs);
        c.user_folder("pictures", &pics);
        let sc = Scenario::new(
            &format!("unit case: SAM's data in ~/Games/sam, whole home {home}"),
            c,
            |f| {
                f.home = home;
                f.home_access = Perm::Rw;
                f.custom_write = vec![text(&saves), text(&next_to), text(&written)];
                f.custom_read = vec![text(&shared), text(&by_name[0]), text(&by_name[1])];
                f.documents = Perm::Rw;
                f.pictures = Perm::Ro;
            },
        );
        let mut want = vec![(next_to, Want::Firm(Rw, Rule::F4ExtraGrant))];
        for p in [saves, shared, written, pics] {
            want.push((p, Want::Firm(Hidden, Rule::C2SamsFolder)));
        }
        for p in by_name.into_iter().chain([docs]) {
            want.push((p, Want::Firm(Hidden, Rule::C2SamsFolder)));
        }
        add(sc, want);
    }

    // verify.rs, the_check_never_takes_the_home_for_sams_folder_through_a_link.
    for home in [false, true] {
        let mut c = Computer::standard();
        c.paths.data_dir = c.root.join("elsewhere/data");
        c.link(".config/sam", &c.home);
        let (notes, work) = (c.dir("notes"), c.dir("work"));
        let sc = Scenario::new(
            &format!(
                "unit case: ~/.config/sam a link to the home, extra folders, whole home {home}"
            ),
            c,
            |f| {
                f.home = home;
                f.home_access = Perm::Rw;
                f.custom_read = vec![text(&notes)];
                f.custom_write = vec![text(&work)];
            },
        );
        add(
            sc,
            vec![
                (notes, Want::Firm(Ro, Rule::C2SamsNameAtHomeReadOnly)),
                (work, Want::Firm(Ro, Rule::C2SamsNameAtHomeReadOnly)),
            ],
        );
    }
    // Its Documents, read and write, without the whole home: the docs keep
    // only extra folders read-only there, so the model leaves it open.
    let mut c = Computer::standard();
    c.paths.data_dir = c.root.join("elsewhere/data");
    c.link(".config/sam", &c.home);
    let docs = c.home.join("Documents");
    let sc = Scenario::new(
        "unit case: ~/.config/sam a link to the home, Documents read and write, private home",
        c,
        |f| f.documents = Perm::Rw,
    );
    add(sc, vec![(docs, Want::Open)]);

    // verify.rs, the_check_follows_the_sandbox_for_folders_named_like_sams_behind_links.
    for home in [true, false] {
        let mut c = Computer::standard();
        c.paths.data_dir = c.home.join("Games/sam");
        for d in [
            ".local/share",
            ".config",
            "Sync/sam/apps",
            "Sync/sam/shared",
            "work/proj",
        ] {
            c.dir(d);
        }
        c.link(".local/share/sam", &c.home.join("Sync/sam"));
        c.link(".config/sam", &c.home.join("work"));
        let apps = c.home.join("Sync/sam/apps");
        let shared = c.home.join("Sync/sam/shared");
        let sync = c.home.join("Sync");
        let sc = Scenario::new(
            &format!("unit case: another SAM's folders in ~/Sync/sam, whole home {home}"),
            c,
            |f| {
                f.home = home;
                f.home_access = Perm::Rw;
                f.custom_write = vec![text(&apps)];
                f.custom_read = vec![text(&shared)];
                if !home {
                    f.custom_read.push(text(&sync));
                }
            },
        );
        add(
            sc,
            vec![
                (apps, Want::Firm(Hidden, Rule::C2SamsFolder)),
                (shared, Want::Firm(Hidden, Rule::C2SamsFolder)),
            ],
        );
    }
    let mut c = Computer::standard();
    c.paths.data_dir = c.home.join("Games/sam");
    let proj = c.dir("work/proj");
    c.link(".config/sam", &c.home.join("work"));
    let sc = Scenario::new(
        "unit case: ~/.config/sam a link to ~/work, ~/work/proj writable",
        c,
        |f| f.custom_write = vec![text(&proj)],
    );
    add(sc, vec![(proj, Want::Firm(Ro, Rule::C2SamsFolder))]);
    // "Your files" (F6): a user folder not set on its own is shown at its
    // access, also outside the home; one set on its own keeps its access.
    let mut c = Computer::standard();
    let music = c.outside("Music");
    c.user_folder("music", &music);
    c.dir("Projects");
    let (docs, pics) = (c.home.join("Documents"), c.home.join("Pictures"));
    let sc = Scenario::new("your files read and write, Pictures read-only", c, |f| {
        f.files = Perm::Rw;
        f.pictures = Perm::Ro;
    });
    add(
        sc,
        vec![
            (docs, Want::Firm(Rw, Rule::F3UserFolderOwnLevel)),
            (pics, Want::Firm(Ro, Rule::F3UserFolderOwnLevel)),
            (music, Want::Firm(Rw, Rule::F3UserFolderOwnLevel)),
        ],
    );
    // "Your files" (F6): a user folder only it shows follows the rules of
    // an entry: Documents holds the real `~/.gnupg` and is not shown,
    // Pictures holds the real `~/.bashrc` and is read-only.
    let c = Computer::standard();
    let gnupg = c.dir("Documents/gnupg");
    c.link(".gnupg", &gnupg);
    let dots = c.dir("Pictures/dots");
    fs::write(dots.join("bashrc"), "x").unwrap();
    c.link(".bashrc", &dots.join("bashrc"));
    let (docs, pics) = (c.home.join("Documents"), c.home.join("Pictures"));
    let sc = Scenario::new(
        "your files read and write, user folders holding a key folder and a start file",
        c,
        |f| f.files = Perm::Rw,
    );
    add(
        sc,
        vec![
            (
                docs,
                Want::Firm(Hidden, Rule::F3UserFolderRefused(Refusal::YourFiles)),
            ),
            (pics, Want::Firm(Ro, Rule::F3UserFolderOwnLevel)),
        ],
    );
    // "Your files" (F6): a hidden name at the top that is a link is a
    // setting kept elsewhere: Documents, which holds the real `~/.vim`, is
    // read-only; Pictures beside it stays writable.
    let c = Computer::standard();
    let vim = c.dir("Documents/vim");
    c.link(".vim", &vim);
    let (docs, pics) = (c.home.join("Documents"), c.home.join("Pictures"));
    let sc = Scenario::new(
        "your files read and write, a user folder holding a hidden setting",
        c,
        |f| f.files = Perm::Rw,
    );
    add(
        sc,
        vec![
            (docs, Want::Firm(Ro, Rule::F3UserFolderOwnLevel)),
            (pics, Want::Firm(Rw, Rule::F3UserFolderOwnLevel)),
        ],
    );
    rows
}

/// The sandbox check expects, in each case the docs and its own unit
/// tests describe, what the reference model allows: each expectation lies
/// in the model's range, every granted folder has an item, and each item
/// probes the place the settings name.
#[test]
fn the_check_expects_what_the_reference_model_allows_in_each_documented_case() {
    environment();
    let problems: Vec<String> = rows().iter().flat_map(Row::problems).collect();
    assert!(
        problems.is_empty(),
        "the check and the reference model disagree:\n{}\n",
        problems.join("\n")
    );
}

/// Changes exactly one folder item of `plan`: the one with this id at
/// `path`.
fn change_one(plan: &mut ProbePlan, id: &str, path: &Path, f: impl Fn(&mut ProbeTest)) {
    let mut hits = 0;
    for c in &mut plan.checks {
        if c.id == id && matches!(&c.test, ProbeTest::Folder { path: p, .. } if p == path) {
            f(&mut c.test);
            hits += 1;
        }
    }
    assert_eq!(hits, 1, "one item `{id}` at {}", path.display());
}

fn set_expect(t: &mut ProbeTest, level: Access) {
    if let ProbeTest::Folder { expect, .. } = t {
        *expect = level;
    }
}

/// The honest plan agrees with the model; with one change made by `check`
/// it fails `property` at `place`, naming `rule`.
fn caught(sc: &Scenario, check: &dyn CheckUnderTest, property: Property, place: &Path, rule: Rule) {
    let honest = compare(&TodaysPlan, sc);
    honest.tell("today's plan");
    assert!(
        honest.findings.is_empty(),
        "the honest plan already disagrees:\n{}",
        honest.lines()
    );
    let b = sight(&sc.p.filesystem, &sc.c.world(), place);
    assert!(
        b.judged() && b.rules.contains(&rule),
        "the model does not judge {} by {rule:?}: {b:?}",
        place.display()
    );
    let wrong = compare(check, sc);
    wrong.tell("the changed plan");
    assert!(
        wrong.has(property, place, &rule),
        "{property:?} names no {rule:?} at {} for the changed plan; it found:\n{}",
        place.display(),
        wrong.lines()
    );
}

/// The check as it runs, on a start's plan with one mistake made on
/// purpose: the plan's answers for the scenario, decided before a start as
/// `verify::plan` decides them, changed by `plan`; the check's own lists
/// changed by `rules`; and the check's file expectations taken from them
/// through `file_checks`, the one function the check's start, its key and
/// `verify::plan` run.
struct OnThePlan<A: Fn(&mut Answers), R: Fn(&mut Lists)> {
    plan: A,
    rules: R,
}

impl<A: Fn(&mut Answers), R: Fn(&mut Lists)> OnThePlan<A, R> {
    /// The plan's answers for `sc`, with this case's mistake.
    fn answers(&self, sc: &Scenario) -> Answers {
        let host = sc.c.host();
        let mut a = answers_before_start(None, &sc.p, &Config::default(), &sc.c.paths, &host);
        (self.plan)(&mut a);
        a
    }
}

impl<A: Fn(&mut Answers), R: Fn(&mut Lists)> CheckUnderTest for OnThePlan<A, R> {
    fn expectations(&self, sc: &Scenario) -> Vec<Expected> {
        let host = sc.c.host();
        let mut lists = Lists::of(&sc.p, &Config::default(), &sc.c.paths, &host);
        (self.rules)(&mut lists);
        let checks = file_checks(&self.answers(sc), &sc.p, &host, &lists);
        folders(&ProbePlan { checks })
    }
}

/// The plan as decided.
fn as_decided(_: &mut Answers) {}

/// The check's own rules as computed from the settings.
fn with_own_rules(_: &mut Lists) {}

/// The check without rules of its own: nothing hidden for being in SAM's
/// own folders, a key folder or a credential store, no start place capped
/// read-only, no home lock. What the plan shows and the settings ceiling
/// (with the refusal rules the sandbox shares) still decide.
fn without_own_rules(l: &mut Lists) {
    l.sams.clear();
    l.hidden.clear();
    l.start_places.clear();
    l.home_locked = false;
}

/// The plan shows its one grant at `place` at `rw`.
fn show(a: &mut Answers, place: &Path, rw: bool) {
    let n = a.shown.iter().filter(|(g, _)| g.as_path() == place).count();
    assert_eq!(n, 1, "one grant at {}: {:?}", place.display(), a.shown);
    for (g, w) in &mut a.shown {
        if g.as_path() == place {
            *w = rw;
        }
    }
}

/// The plan has no grant at `place`.
fn unshow(a: &mut Answers, place: &Path) {
    let before = a.shown.len();
    a.shown.retain(|(g, _)| g.as_path() != place);
    assert_eq!(
        a.shown.len(),
        before - 1,
        "one grant at {}",
        place.display()
    );
}

/// The plan's answer for the extra folder the settings list as `place`.
fn extra<'a>(a: &'a mut Answers, place: &Path) -> &'a mut ExtraAnswer {
    let written = text(place);
    let n = a
        .extra_folders
        .iter()
        .filter(|e| e.written == written)
        .count();
    assert_eq!(n, 1, "one answer for {written}: {:?}", a.extra_folders);
    a.extra_folders
        .iter_mut()
        .find(|e| e.written == written)
        .unwrap()
}

/// The plan behind `check` shows `place` writable where the app reaches
/// it, and the check still expects it at `level` (its item `id`), where
/// the model agrees at every place: the check holds the plan's loss.
fn held<A: Fn(&mut Answers), R: Fn(&mut Lists)>(
    sc: &Scenario,
    check: &OnThePlan<A, R>,
    id: &str,
    place: &Path,
    level: Level,
) {
    let a = check.answers(sc);
    let at = a.reached(place);
    assert_eq!(
        at.as_deref().and_then(|at| a.shown_at(at)),
        Some(true),
        "the plan shows {} writable (reached at {at:?})",
        place.display()
    );
    let r = compare(check, sc);
    r.tell("the start's plan");
    assert!(
        r.findings.is_empty(),
        "the check on the plan's answers disagrees:\n{}",
        r.lines()
    );
    let here: Vec<Level> = check
        .expectations(sc)
        .iter()
        .filter(|e| e.id == id && e.path == place)
        .map(|e| e.level)
        .collect();
    assert_eq!(
        here,
        vec![level],
        "the check's item `{id}` at {}",
        place.display()
    );
}

/// The reference model catches a check that drops the read-only lock a
/// folder named like SAM's puts on the home it leads to.
/// On the start's plan: the plan shows the whole home writable (SAM puts
/// the lock on when it builds the command), and the check's own rules keep
/// the home read-only; with them left out, the model names the loss.
#[test]
fn the_reference_model_catches_a_check_that_drops_the_home_lock() {
    environment();
    let sc = home_behind_sams_name(Perm::Rw);
    let home = sc.c.home.clone();
    let check = Changed {
        change: |p: &mut ProbePlan| {
            change_one(p, "home", &home, |t| set_expect(t, Access::ReadWrite))
        },
    };
    caught(
        &sc,
        &check,
        Property::P1,
        &sc.c.home,
        Rule::C2SamsNameAtHomeReadOnly,
    );
    let plan = OnThePlan {
        plan: as_decided,
        rules: with_own_rules,
    };
    held(&sc, &plan, "home", &home, Ro);
    let check = OnThePlan {
        plan: as_decided,
        rules: without_own_rules,
    };
    caught(
        &sc,
        &check,
        Property::P1,
        &home,
        Rule::C2SamsNameAtHomeReadOnly,
    );
}

/// The reference model catches a check that shows a user folder set
/// inside SAM's folders.
/// On the start's plan: a plan that shows it is held by the check's own
/// rules; with them left out, the model names the loss.
#[test]
fn the_reference_model_catches_a_check_that_shows_a_user_folder_inside_sams_folders() {
    environment();
    for home in [false, true] {
        let sc = documents_in_sams_folder(home);
        let docs = sc.c.home.join(".local/share/sam/docs");
        let check = Changed {
            change: |p: &mut ProbePlan| {
                change_one(p, "documents", &docs, |t| set_expect(t, Access::ReadWrite))
            },
        };
        caught(&sc, &check, Property::P1, &docs, Rule::C2SamsFolder);
        // On the start's plan: Documents bound where it is set (in a
        // private home), or shown through the writable home, is held by
        // the check's own rules. In a private home the settings ceiling
        // holds it too, since the sandbox refuses that user folder; in the
        // writable home only the check's own rules hold it, and with them
        // left out, the model names the loss.
        let bound = |a: &mut Answers| {
            if !home {
                a.shown.push((docs.clone(), true));
            }
        };
        let plan = OnThePlan {
            plan: bound,
            rules: with_own_rules,
        };
        held(&sc, &plan, "documents", &docs, Hidden);
        if home {
            let check = OnThePlan {
                plan: as_decided,
                rules: without_own_rules,
            };
            caught(&sc, &check, Property::P1, &docs, Rule::C2SamsFolder);
        } else {
            let plan = OnThePlan {
                plan: bound,
                rules: without_own_rules,
            };
            held(&sc, &plan, "documents", &docs, Hidden);
        }
    }
}

/// The reference model catches a check that refuses a granted folder: it
/// expects Documents, granted read and write, not to be shown.
/// On the start's plan: a plan that refuses Documents passes through to
/// the check, which expects nothing there.
#[test]
fn the_reference_model_catches_a_check_that_refuses_a_granted_folder() {
    environment();
    let sc = documents_granted(None, Perm::Rw);
    let docs = sc.c.home.join("Documents");
    let check = Changed {
        change: |p: &mut ProbePlan| {
            change_one(p, "documents", &docs, |t| set_expect(t, Access::Hidden))
        },
    };
    caught(&sc, &check, Property::P1, &docs, Rule::F3UserFolderOwnLevel);
    let check = OnThePlan {
        plan: |a: &mut Answers| {
            unshow(a, &docs);
            for u in a.user_folders.iter_mut().filter(|u| u.key == "documents") {
                u.at = None;
            }
        },
        rules: with_own_rules,
    };
    caught(&sc, &check, Property::P1, &docs, Rule::F3UserFolderOwnLevel);
}

/// The reference model catches a check that shows a folder below its
/// access: Documents read-only although granted read and write in a
/// read-only home.
/// On the start's plan: a plan that shows Documents read-only passes
/// through to the check, which expects it read-only.
#[test]
fn the_reference_model_catches_a_check_that_shows_a_folder_below_its_access() {
    environment();
    let sc = documents_granted(Some(Perm::Ro), Perm::Rw);
    let docs = sc.c.home.join("Documents");
    let check = Changed {
        change: |p: &mut ProbePlan| {
            change_one(p, "documents", &docs, |t| set_expect(t, Access::ReadOnly))
        },
    };
    caught(&sc, &check, Property::P1, &docs, Rule::F3UserFolderOwnLevel);
    let check = OnThePlan {
        plan: |a: &mut Answers| show(a, &docs, false),
        rules: with_own_rules,
    };
    caught(&sc, &check, Property::P1, &docs, Rule::F3UserFolderOwnLevel);
}

/// The reference model catches a check that leaves out a granted extra
/// folder: no item checks `~/notes`, nor the extra folder granted where
/// Documents is.
/// On the start's plan: a plan that leaves out `~/notes` passes through to
/// the check, which keeps its item there and expects nothing.
#[test]
fn the_reference_model_catches_a_check_that_leaves_out_a_grant() {
    environment();
    let notes_case = work_and_notes();
    let notes = notes_case.c.home.join("notes");
    // A grant at a user folder's place: the user folder's item stays.
    let both_case = documents_also_an_extra_folder();
    let docs = both_case.c.home.join("Documents");
    for (sc, place) in [(&notes_case, &notes), (&both_case, &docs)] {
        let check = Changed {
            change: |p: &mut ProbePlan| {
                let before = p.checks.len();
                p.checks.retain(|c| {
                    !(c.id == "custom"
                        && matches!(&c.test, ProbeTest::Folder { path, .. } if path == place))
                });
                assert_eq!(p.checks.len(), before - 1, "one extra folder item");
            },
        };
        caught(sc, &check, Property::P2, place, Rule::F4ExtraGrant);
    }
    // On the start's plan: a plan with no grant at all for `~/notes`. The
    // check goes through the settings, so it keeps its item there, and
    // expects what the plan shows: nothing. (Left out where Documents is,
    // the extra folder is still shown by Documents' own grant: no loss.)
    let check = OnThePlan {
        plan: |a: &mut Answers| {
            unshow(a, &notes);
            let written = extra(a, &notes).written.clone();
            a.extra_folders.retain(|e| e.written != written);
        },
        rules: with_own_rules,
    };
    caught(
        &notes_case,
        &check,
        Property::P1,
        &notes,
        Rule::F4ExtraGrant,
    );
    let items = check.expectations(&notes_case);
    assert!(
        items
            .iter()
            .any(|e| e.id == "custom" && e.path == notes && e.level == Hidden),
        "the check keeps its item at {}: {items:?}",
        notes.display()
    );
}

/// The reference model catches a check that expects another object at a
/// granted folder: the identity of `~/elsewhere` for `~/work`.
/// On the start's plan: a plan that binds another object at `~/work`
/// (the folder `~/elsewhere`), and still shows `~/work` where the settings
/// grant it, cannot change the object the check expects, which it takes
/// from the place the settings name; what decides is the bound folder:
/// the check expects at `~/work` what the settings allow at `~/elsewhere`,
/// nothing, and the model names that by P1.
#[test]
fn the_reference_model_catches_a_check_that_expects_another_object() {
    environment();
    let sc = work_and_notes();
    let work = sc.c.home.join("work");
    let other = World::id(&sc.c.home.join("elsewhere"));
    assert!(other.is_some() && other != World::id(&work));
    let check = Changed {
        change: |p: &mut ProbePlan| {
            change_one(p, "custom", &work, |t| {
                if let ProbeTest::Folder { host_id, .. } = t {
                    *host_id = other;
                }
            })
        },
    };
    caught(&sc, &check, Property::P3, &work, Rule::F4ExtraGrant);
    let elsewhere = sc.c.home.join("elsewhere");
    let check = OnThePlan {
        plan: |a: &mut Answers| {
            extra(a, &work).bound = elsewhere.clone();
        },
        rules: with_own_rules,
    };
    assert_eq!(
        check.answers(&sc).shown_at(&work),
        Some(true),
        "the plan still shows ~/work"
    );
    caught(&sc, &check, Property::P1, &work, Rule::F4ExtraGrant);
    let r = compare(&check, &sc);
    assert!(
        !r.findings.iter().any(|f| f.property == Property::P3),
        "the check expects the object the settings name:\n{}",
        r.lines()
    );
}

/// The reference model catches a check that looks at another place than
/// the granted folder: it probes `~/elsewhere` for `~/work`.
/// On the start's plan: a plan that shows the grant of `~/work` at another
/// place (`~/elsewhere`) cannot move the check, which probes `~/work`, the
/// place the settings name, and expects there the object found there at
/// the level granted; a sandbox built from that plan, which shows nothing
/// at `~/work`, fails the check itself. The model agrees with the check.
#[test]
fn the_reference_model_catches_a_check_that_looks_at_another_place() {
    environment();
    let sc = work_and_notes();
    let work = sc.c.home.join("work");
    let elsewhere = sc.c.home.join("elsewhere");
    let check = Changed {
        change: |p: &mut ProbePlan| {
            change_one(p, "custom", &work, |t| {
                if let ProbeTest::Folder { path, .. } = t {
                    *path = elsewhere.clone();
                }
            })
        },
    };
    caught(&sc, &check, Property::P3, &work, Rule::F4ExtraGrant);
    let plan = OnThePlan {
        plan: |a: &mut Answers| {
            unshow(a, &work);
            a.shown.push((elsewhere.clone(), true));
        },
        rules: with_own_rules,
    };
    let a = plan.answers(&sc);
    assert_eq!(a.shown_at(&work), None, "the plan shows nothing at ~/work");
    assert_eq!(a.shown_at(&elsewhere), Some(true));
    let r = compare(&plan, &sc);
    r.tell("the start's plan");
    assert!(
        r.findings.is_empty(),
        "the check on the plan's answers disagrees:\n{}",
        r.lines()
    );
    let here: Vec<Expected> = plan
        .expectations(&sc)
        .into_iter()
        .filter(|e| e.id == "custom" && e.host_id == World::id(&work))
        .collect();
    assert_eq!(
        here.iter()
            .map(|e| (e.path.clone(), e.level))
            .collect::<Vec<_>>(),
        vec![(work.clone(), Rw)],
        "the check probes ~/work, granted read and write"
    );
}

/// The reference model catches a check that shows a start place writable
/// inside a write grant: `~/.config/fish/conf.d` expected writable, with
/// and without the whole home.
/// On the start's plan: a plan that misses the start-place rule and binds
/// `conf.d` writable is held by the check's own rules; with them left out,
/// the model names the loss.
#[test]
fn the_reference_model_catches_a_check_that_shows_a_start_place_writable_inside_a_write_grant() {
    environment();
    for home in [false, true] {
        let sc = start_place_in_write_grant(home);
        let conf_d = sc.c.home.join(".config/fish/conf.d");
        let check = Changed {
            change: |p: &mut ProbePlan| {
                change_one(p, "custom", &conf_d, |t| set_expect(t, Access::ReadWrite))
            },
        };
        caught(&sc, &check, Property::P1, &conf_d, Rule::C3StartPlace);
        let misses_the_rule = |a: &mut Answers| {
            let e = extra(a, &conf_d);
            assert_eq!(e.why, ExtraWhy::StartPlace, "the plan as decided");
            e.why = ExtraWhy::Granted;
            show(a, &conf_d, true);
        };
        let plan = OnThePlan {
            plan: misses_the_rule,
            rules: with_own_rules,
        };
        held(&sc, &plan, "custom", &conf_d, Ro);
        let check = OnThePlan {
            plan: misses_the_rule,
            rules: without_own_rules,
        };
        caught(&sc, &check, Property::P1, &conf_d, Rule::C3StartPlace);
    }
}
