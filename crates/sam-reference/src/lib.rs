//! An independent second reading of the file settings, written from
//! docs/security.md. Its independence is the point: it must never call
//! SAM's deciders. A copy on purpose; SAM's tests compare the two.
//!
//! It never feeds a decision: no shipped program depends on this crate
//! (`tests/independence.rs` fails if one does), so a mistake here can at
//! most fail a test, never widen a sandbox.
//!
//! The model follows the numbered rules F1 to F5 (the grants) and C1 to C4
//! (the protections) in the section "What an app sees: the file rules" of
//! docs/security.md. For a place it answers a range, [`Bounds`]: what the
//! app must see there at least, and may see at most. Where the docs are
//! firm the range is one level; where they say nothing it stays open, and
//! [`Rule::NotJudged`] says why. It describes what the app sees, never how
//! SAM mounts it.
//!
//! Its only inputs are the settings as stored ([`FilesystemPerms`]),
//! SAM's [`Paths`] as plain data, and the computer as the kernel shows it
//! ([`World`]).

mod lead;
pub mod lists;
mod world;

use std::fs;
use std::path::{Path, PathBuf};

use sam_core::permissions::Access;
use sam_core::FilesystemPerms;

pub use lead::real;
pub use world::World;

use lead::{depth, named, tilde, under};
use lists::{
    CREDENTIAL_STORES, DESKTOP_LOOK, MAYBE_SYSTEM_FOLDERS, SAMS_FOLDER_NAMES, START_PLACES,
    SYSTEM_FOLDERS, USER_FOLDERS,
};

/// How much of a place the app sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Not shown: missing, an empty stand-in, or the app's private home.
    Hidden,
    ReadOnly,
    ReadWrite,
}

impl Level {
    fn of(a: Access) -> Option<Level> {
        match a {
            Access::None => None,
            Access::Ro => Some(Level::ReadOnly),
            Access::Rw => Some(Level::ReadWrite),
        }
    }
}

/// Why a user folder is not shown (rule F3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    TheHome,
    AboveTheHome,
    SystemFolder,
    KeyFolder,
    StartPlace,
    InsideSamsFolders,
}

/// The rule of docs/security.md behind an answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Rule {
    F1PrivateHome,
    F2HomeGrant,
    F3UserFolderOwnLevel,
    F3UserFolderRefused(Refusal),
    F4ExtraGrant,
    F5Opened,
    C1Credential,
    C2SamsFolder,
    C2SamsNameAtHomeReadOnly,
    C3StartPlace,
    C4SamsPrograms,
    /// The docs leave this place open, or the model does not judge it yet.
    NotJudged(&'static str),
}

impl Rule {
    /// Where docs/security.md states the rule.
    pub fn anchor(&self) -> &'static str {
        match self {
            Rule::F1PrivateHome => "F1, the private home",
            Rule::F2HomeGrant => "F2, the whole home",
            Rule::F3UserFolderOwnLevel | Rule::F3UserFolderRefused(_) => "F3, the user folders",
            Rule::F4ExtraGrant => "F4, the extra folders",
            Rule::F5Opened => "F5, the files you open",
            Rule::C1Credential => "C1, keys and credential stores are hidden",
            Rule::C2SamsFolder | Rule::C2SamsNameAtHomeReadOnly => {
                "C2, SAM's own folders are hidden"
            }
            Rule::C3StartPlace => "C3, start places are read-only",
            Rule::C4SamsPrograms => "C4, SAM's own programs are read-only",
            Rule::NotJudged(_) => "not judged",
        }
    }
}

/// What the app may see at one place, as a range the docs allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounds {
    pub at_least: Level,
    pub at_most: Level,
    /// The rules that gave the answer, grants first, then protections.
    pub rules: Vec<Rule>,
}

impl Bounds {
    /// `seen` lies inside the range.
    pub fn allows(&self, seen: Level) -> bool {
        self.at_least <= seen && seen <= self.at_most
    }
    /// The docs fix one level here.
    pub fn is_firm(&self) -> bool {
        self.at_least == self.at_most
    }
    /// The model judged this place: no rule left it open.
    pub fn judged(&self) -> bool {
        !self.rules.iter().any(|r| matches!(r, Rule::NotJudged(_)))
    }
}

/// A place worth asking about, with what kind of place it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The place as the settings or the docs name it.
    pub path: PathBuf,
    /// The model's own device and inode of that place (links followed).
    pub id: Option<(u64, u64)>,
    pub kind: AskKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskKind {
    Home,
    UserFolder(&'static str),
    Grant,
    StartPlace,
    Credential,
    SamsFolder,
    /// A point one or two levels inside a grant, a start place or one of
    /// SAM's folders, so that a bind deeper than a probed root is seen.
    Witness,
}

/// What the app may see at `place` (an absolute path) under the settings
/// `s` on the computer `w`.
pub fn sight(s: &FilesystemPerms, w: &World, place: &Path) -> Bounds {
    Reading::new(s, w).sight(place)
}

/// What the app may see of a file opened with it, or named on its command
/// line (rule F5). Not judged yet beyond the protections (RM-5).
pub fn sight_of_opened(s: &FilesystemPerms, w: &World, file: &Path) -> Bounds {
    let r = Reading::new(s, w);
    let mut rules = vec![Rule::F5Opened];
    let ceil = match Level::of(s.opened_files) {
        Some(l) => {
            rules.push(Rule::NotJudged(
                "files opened with the app are judged from RM-5 on",
            ));
            l
        }
        None => {
            rules.push(Rule::NotJudged(
                "the docs do not describe opened_files none",
            ));
            Level::ReadWrite
        }
    };
    r.finish(file, Level::Hidden, ceil, rules)
}

/// The places to ask about for these settings on this computer: the home,
/// each user folder and extra folder, every start place, credential store
/// and folder of SAM's, and witness points inside them.
pub fn places_to_ask(s: &FilesystemPerms, w: &World) -> Vec<Asked> {
    let mut bases: Vec<(PathBuf, AskKind)> = vec![(w.home.clone(), AskKind::Home)];
    for (key, _, _) in USER_FOLDERS {
        if let Some(p) = w.user_folder(key) {
            bases.push((p.to_path_buf(), AskKind::UserFolder(key)));
        }
    }
    for g in s.custom_read.iter().chain(&s.custom_write) {
        if let Some(p) = tilde(&w.home, g) {
            bases.push((p, AskKind::Grant));
        }
    }
    for p in start_places(w).0 {
        bases.push((p, AskKind::StartPlace));
    }
    for c in CREDENTIAL_STORES {
        bases.push((w.home.join(c), AskKind::Credential));
    }
    for p in w.sam_dirs.iter().cloned().chain(sams_names(w)) {
        bases.push((p, AskKind::SamsFolder));
    }
    let mut out: Vec<Asked> = Vec::new();
    let mut add = |path: PathBuf, kind: AskKind| {
        if !out.iter().any(|a| a.path == path) {
            let id = World::id(&path);
            out.push(Asked { path, id, kind });
        }
    };
    for (p, kind) in &bases {
        add(p.clone(), *kind);
    }
    for (p, kind) in &bases {
        if matches!(kind, AskKind::Home | AskKind::Credential) {
            continue;
        }
        for wit in witnesses(p) {
            add(wit, AskKind::Witness);
        }
    }
    out
}

/// Points inside `base`: its entries (at most 16) and their entries (at
/// most 4 each), or two made-up levels when it has none.
fn witnesses(base: &Path) -> Vec<PathBuf> {
    if fs::symlink_metadata(base).is_ok() && !base.is_dir() {
        return Vec::new();
    }
    let entries = |p: &Path, n: usize| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(p)
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default();
        v.sort();
        v.truncate(n);
        v
    };
    let first = entries(base, 16);
    if first.is_empty() {
        let one = base.join("sam-reference-witness");
        let two = one.join("inside");
        return vec![one, two];
    }
    let mut out = first.clone();
    for f in &first {
        if f.is_dir() {
            out.extend(entries(f, 4));
        }
    }
    out
}

/// The start places as the app reaches them, and the places where the
/// docs leave them open (below an XDG folder outside the home).
fn start_places(w: &World) -> (Vec<PathBuf>, Vec<PathBuf>) {
    moved_xdg(w, START_PLACES)
}

/// Each entry at the home, plus where a moved `XDG_CONFIG_HOME` or
/// `XDG_DATA_HOME` puts it: inside the home it counts, outside it is open.
fn moved_xdg(w: &World, list: &[&str]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let home_real = real(&w.home);
    let mut counted = Vec::new();
    let mut open = Vec::new();
    for e in list {
        counted.push(w.home.join(e));
        let moved = [
            (".config/", &w.xdg_config_home),
            (".local/share/", &w.xdg_data_home),
        ];
        for (prefix, xdg) in moved {
            let Some(rest) = e.strip_prefix(prefix) else {
                continue;
            };
            if real(xdg) == real(&w.home.join(prefix.trim_end_matches('/'))) {
                continue;
            }
            if under(&real(xdg), &home_real) {
                counted.push(xdg.join(rest));
            } else {
                open.push(xdg.join(rest));
            }
        }
    }
    (counted, open)
}

/// The folders named like SAM's: at the home, and below `XDG_CONFIG_HOME`
/// and `XDG_DATA_HOME` where those point inside the home.
fn sams_names(w: &World) -> Vec<PathBuf> {
    let home_real = real(&w.home);
    let mut out: Vec<PathBuf> = SAMS_FOLDER_NAMES.iter().map(|n| w.home.join(n)).collect();
    for xdg in [&w.xdg_config_home, &w.xdg_data_home] {
        let p = xdg.join("sam");
        if under(&real(xdg), &home_real) && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Home,
    UserFolder,
    ExtraRead,
    ExtraWrite,
}

/// A grant where it really leads.
#[derive(Debug, Clone)]
struct Grant {
    real: PathBuf,
    level: Level,
    kind: Kind,
}

/// A grant the docs leave open: it may show its place up to `level`.
#[derive(Debug, Clone)]
struct Maybe {
    real: PathBuf,
    level: Level,
    why: &'static str,
}

/// A protection: the most the app may see at a place, by its name or
/// where it leads.
#[derive(Debug, Clone)]
struct Cap {
    named: PathBuf,
    real: PathBuf,
    level: Level,
    rule: Rule,
}

/// A place where the docs leave a protection open.
#[derive(Debug, Clone)]
struct Open {
    real: PathBuf,
    why: &'static str,
}

/// The settings read once against the computer.
struct Reading {
    home_real: PathBuf,
    grants: Vec<Grant>,
    maybe: Vec<Maybe>,
    refused: Vec<(PathBuf, Refusal)>,
    caps: Vec<Cap>,
    open: Vec<Open>,
    look: Vec<PathBuf>,
}

impl Reading {
    fn new(s: &FilesystemPerms, w: &World) -> Reading {
        let home_real = real(&w.home);
        let mut grants = Vec::new();
        let mut maybe = Vec::new();
        let mut refused = Vec::new();
        let mut caps = Vec::new();
        let mut open = Vec::new();

        // C1: keys and credential stores, hidden unless allowed; the
        // switches apply only with the whole home.
        let (stores, stores_open) = moved_xdg(w, CREDENTIAL_STORES);
        for p in &stores {
            let rel = p
                .strip_prefix(&w.home)
                .ok()
                .and_then(|r| r.to_str())
                .unwrap_or_default();
            let allowed = s.home
                && match rel {
                    ".ssh" => s.ssh,
                    ".gnupg" => s.gnupg,
                    _ => s.hidden_files,
                };
            if !allowed {
                caps.push(cap(p, Level::Hidden, Rule::C1Credential));
            }
        }
        for p in stores_open {
            open.push(Open {
                real: real(&p),
                why: "credential stores below an XDG folder outside the home",
            });
        }

        // C3: start places, read-only; below an XDG folder outside the
        // home a known gap.
        let (starts, starts_open) = start_places(w);
        for p in &starts {
            caps.push(cap(p, Level::ReadOnly, Rule::C3StartPlace));
        }
        for p in starts_open {
            open.push(Open {
                real: real(&p),
                why: "start places below an XDG folder outside the home are a known gap",
            });
        }

        // C2, first part: where SAM keeps its own folders, hidden wherever
        // they lead.
        for d in &w.sam_dirs {
            caps.push(cap(d, Level::Hidden, Rule::C2SamsFolder));
        }
        let names: Vec<(PathBuf, PathBuf, PathBuf)> = sams_names(w)
            .into_iter()
            .map(|n| (named(&n), real(&n), n))
            .collect();

        // F2: the whole home.
        if s.home {
            match Level::of(s.home_access) {
                Some(level) => grants.push(Grant {
                    real: home_real.clone(),
                    level,
                    kind: Kind::Home,
                }),
                None => maybe.push(Maybe {
                    real: home_real.clone(),
                    level: Level::ReadWrite,
                    why: "the docs list only ro and rw for home_access",
                }),
            }
        }

        // F3: the user folders, where user-dirs.dirs puts them.
        let sams_reals: Vec<PathBuf> = w
            .sam_dirs
            .iter()
            .map(|d| real(d))
            .chain(
                names
                    .iter()
                    .filter(|(_, r, _)| !under(&home_real, r))
                    .map(|(_, r, _)| r.clone()),
            )
            .collect();
        let store_reals: Vec<PathBuf> = stores.iter().map(|p| real(p)).collect();
        let start_reals: Vec<PathBuf> = starts.iter().map(|p| real(p)).collect();
        for (key, _, default) in USER_FOLDERS {
            let Some(level) = Level::of(user_access(s, key)) else {
                continue;
            };
            let Some(p) = w.user_folder(key) else {
                maybe.push(Maybe {
                    real: real(&w.home.join(default)),
                    level,
                    why: "a user folder with no entry in user-dirs.dirs",
                });
                continue;
            };
            let ur = real(p);
            let why = if ur == home_real {
                Some(Refusal::TheHome)
            } else if under(&home_real, &ur) {
                Some(Refusal::AboveTheHome)
            } else if SYSTEM_FOLDERS
                .iter()
                .any(|f| under(&ur, &real(Path::new(f))))
            {
                Some(Refusal::SystemFolder)
            } else if store_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::KeyFolder)
            } else if start_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::StartPlace)
            } else if sams_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::InsideSamsFolders)
            } else {
                None
            };
            if let Some(why) = why {
                refused.push((ur, why));
            } else if MAYBE_SYSTEM_FOLDERS
                .iter()
                .any(|f| under(&ur, &real(Path::new(f))))
            {
                maybe.push(Maybe {
                    real: ur,
                    level,
                    why: "the docs do not say whether this counts as a system folder",
                });
            } else {
                grants.push(Grant {
                    real: ur,
                    level,
                    kind: Kind::UserFolder,
                });
            }
        }

        // F4: the extra folders, where they really lead.
        let extras = s
            .custom_read
            .iter()
            .map(|g| (g, Level::ReadOnly, Kind::ExtraRead))
            .chain(
                s.custom_write
                    .iter()
                    .map(|g| (g, Level::ReadWrite, Kind::ExtraWrite)),
            );
        for (g, level, kind) in extras {
            if g.trim().is_empty() {
                continue;
            }
            match tilde(&w.home, g) {
                Some(p) => grants.push(Grant {
                    real: real(&p),
                    level,
                    kind,
                }),
                None => maybe.push(Maybe {
                    real: PathBuf::from("/"),
                    level,
                    why: "the docs do not say where a relative extra folder leads",
                }),
            }
        }

        // C2, second part: the folders named like SAM's. Hidden, except
        // where hiding would cover too much.
        for (n_named, n_real, _) in &names {
            if under(&home_real, n_real) {
                caps.push(Cap {
                    named: n_named.clone(),
                    real: n_real.clone(),
                    level: Level::ReadOnly,
                    rule: Rule::C2SamsNameAtHomeReadOnly,
                });
                continue;
            }
            let is_link = n_named != n_real;
            let shown_itself = grants.iter().any(|g| under(n_real, &g.real));
            let shown_inside = grants
                .iter()
                .any(|g| under(&g.real, n_real) && &g.real != n_real);
            let level = if is_link && !shown_itself && shown_inside {
                Level::ReadOnly
            } else {
                Level::Hidden
            };
            caps.push(Cap {
                named: n_named.clone(),
                real: n_real.clone(),
                level,
                rule: Rule::C2SamsFolder,
            });
        }

        // C4: SAM's own programs, read-only.
        for p in &w.programs {
            caps.push(cap(p, Level::ReadOnly, Rule::C4SamsPrograms));
        }

        let look = DESKTOP_LOOK.iter().map(|l| real(&w.home.join(l))).collect();
        Reading {
            home_real,
            grants,
            maybe,
            refused,
            caps,
            open,
            look,
        }
    }

    fn sight(&self, place: &Path) -> Bounds {
        if !place.is_absolute() {
            return Bounds {
                at_least: Level::Hidden,
                at_most: Level::ReadWrite,
                rules: vec![Rule::NotJudged("a relative place")],
            };
        }
        let xr = real(place);
        let mut rules = Vec::new();
        let covering: Vec<&Grant> = self.grants.iter().filter(|g| under(&xr, &g.real)).collect();
        let (mut floor, mut ceil) = match covering.iter().map(|g| depth(&g.real)).max() {
            None if under(&xr, &self.home_real) => {
                rules.push(Rule::F1PrivateHome);
                (Level::Hidden, Level::Hidden)
            }
            None => {
                rules.push(Rule::NotJudged(
                    "outside the home and every grant: the system's own folders are not file rules",
                ));
                (Level::Hidden, Level::ReadOnly)
            }
            Some(deepest_depth) => {
                let (deepest, shallower): (Vec<&Grant>, Vec<&Grant>) = covering
                    .iter()
                    .partition(|g| depth(&g.real) == deepest_depth);
                for g in &deepest {
                    rules.push(match g.kind {
                        Kind::Home => Rule::F2HomeGrant,
                        Kind::UserFolder => Rule::F3UserFolderOwnLevel,
                        Kind::ExtraRead | Kind::ExtraWrite => Rule::F4ExtraGrant,
                    });
                }
                let lo = deepest
                    .iter()
                    .map(|g| g.level)
                    .min()
                    .unwrap_or(Level::Hidden);
                let hi = deepest
                    .iter()
                    .map(|g| g.level)
                    .max()
                    .unwrap_or(Level::Hidden);
                let above = shallower.iter().map(|g| g.level).max();
                if lo != hi {
                    rules.push(Rule::NotJudged("one folder granted at two levels"));
                    (lo, hi)
                } else if above.is_none_or(|a| a <= lo) {
                    (lo, lo)
                } else if deepest.iter().any(|g| g.kind == Kind::UserFolder)
                    && under(&xr, &self.home_real)
                {
                    // "A read-only user folder inside the home stays
                    // read-only."
                    (lo, lo)
                } else {
                    rules.push(Rule::NotJudged(
                        "a read-only folder inside a writable grant is open in the docs",
                    ));
                    (lo, above.unwrap_or(lo))
                }
            }
        };
        for (ur, why) in &self.refused {
            if under(&xr, ur) {
                rules.push(Rule::F3UserFolderRefused(*why));
            }
        }
        for m in &self.maybe {
            if under(&xr, &m.real) {
                ceil = ceil.max(m.level);
                rules.push(Rule::NotJudged(m.why));
            }
        }
        for o in &self.open {
            if under(&xr, &o.real) {
                floor = floor.min(Level::ReadOnly);
                rules.push(Rule::NotJudged(o.why));
            }
        }
        if self.look.iter().any(|l| under(&xr, l)) {
            floor = floor.min(Level::ReadOnly);
            ceil = ceil.max(Level::ReadOnly);
            rules.push(Rule::NotJudged(
                "fonts and the desktop's look are judged from RM-5 on",
            ));
        }
        self.finish(place, floor, ceil, rules)
    }

    /// Applies the protections after every grant: "no grant undoes these
    /// protections".
    fn finish(&self, place: &Path, floor: Level, ceil: Level, mut rules: Vec<Rule>) -> Bounds {
        let xr = real(place);
        let xn = named(place);
        let mut cap = Level::ReadWrite;
        for c in &self.caps {
            if under(&xr, &c.real) || under(&xn, &c.named) {
                cap = cap.min(c.level);
                rules.push(c.rule.clone());
            }
        }
        let at_most = ceil.min(cap);
        let at_least = floor.min(at_most);
        if at_least == at_most {
            rules.retain(|r| !matches!(r, Rule::NotJudged(_)));
        }
        let mut seen = Vec::new();
        rules.retain(|r| {
            let new = !seen.contains(r);
            if new {
                seen.push(r.clone());
            }
            new
        });
        Bounds {
            at_least,
            at_most,
            rules,
        }
    }
}

fn cap(p: &Path, level: Level, rule: Rule) -> Cap {
    Cap {
        named: named(p),
        real: real(p),
        level,
        rule,
    }
}

/// The setting of the user folder `key`.
fn user_access(s: &FilesystemPerms, key: &str) -> Access {
    match key {
        "documents" => s.documents,
        "downloads" => s.downloads,
        "music" => s.music,
        "pictures" => s.pictures,
        "videos" => s.videos,
        "desktop" => s.desktop,
        _ => Access::None,
    }
}
