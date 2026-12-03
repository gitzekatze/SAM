//! An independent second reading of the file settings, written from
//! docs/security.md. Its independence is the point: it must never call
//! SAM's deciders. A copy on purpose; SAM's tests compare the two.
//!
//! It never feeds a decision: no shipped program depends on this crate
//! (`tests/independence.rs` fails if one does), so a mistake here can at
//! most fail a test, never widen a sandbox.
//!
//! The model follows the numbered rules F1 to F6 (the grants) and C1 to C4
//! (the protections) in the section "What an app sees: the file rules" of
//! docs/security.md. For a place it answers a range, [`Bounds`]: what the
//! app must see there at least, and may see at most. Where the docs are
//! firm the range is one level; where they say nothing, or name a gap
//! under *Not given yet*, it stays open, and [`Rule::NotJudged`] says why.
//! It describes what the app sees, never how SAM mounts it.
//!
//! What it does not judge, and answers with an open range: files opened
//! with the app (F5, beyond the value `none`), fonts and theme files (F1,
//! F2), a home kept behind a link (F3, F6), where a link at the top of the
//! home leads under "your files" (F6), every gap the rules list under *Not
//! given yet*, and anything that depends on a program running beside the
//! app. It judges one start that opens no file and holds no writable bind
//! of SAM's own; the docs count those as folders the app can change, and
//! the model cannot see them.
//!
//! Its only inputs are the settings as stored ([`FilesystemPerms`]),
//! SAM's [`Paths`] as plain data, and the computer as the kernel shows it
//! ([`World`]).
//!
//! [`Paths`]: sam_core::Paths

mod lead;
pub mod lists;
mod world;

use std::fs;
use std::path::{Path, PathBuf};

use sam_core::permissions::Access;
use sam_core::FilesystemPerms;

pub use lead::{real, walk, Link};
pub use world::World;

use lead::{depth, named, tilde, under};
use lists::{
    CREATED_EMPTY, CREDENTIAL_STORES, DESKTOP_LOOK, LISTENING, MAYBE_SYSTEM_FOLDERS,
    NOT_LOCKED_YET, NOT_SYSTEM, PROGRAM_NAMES, SAMS_FOLDER_NAMES, SHOWN_IN_TMP,
    SOCKET_FOLDERS_IN_TMP, START_PLACES, START_PLACES_BEYOND_DOCS, SYSTEM_FOLDERS, USER_FOLDERS,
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

/// Why a user folder gets no place of its own (rule F3, *User folders are
/// only what they are*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    TheHome,
    AboveTheHome,
    SystemFolder,
    KeyFolder,
    StartPlace,
    InsideSamsFolders,
    /// `/tmp`, a socket folder the docs name, or a link to where programs
    /// outside the sandbox listen.
    ListeningPlace,
    /// A link on its way lies in a folder the app can change in this start:
    /// the app could have made it.
    PlantedLink,
    /// Only "your files" shows it, and it is, holds or lies in a place rule
    /// F6 keeps out, or holds a link on the way to one (rule F6).
    YourFiles,
}

/// The rule of docs/security.md behind an answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Rule {
    F1PrivateHome,
    F2HomeGrant,
    F3UserFolderOwnLevel,
    F3UserFolderRefused(Refusal),
    F4ExtraGrant,
    /// An extra folder whose link leads to where programs outside the
    /// sandbox listen: SAM leaves it out.
    F4ExtraLeftOut,
    F5Opened,
    /// An entry at the top of the home that "your files" shows by itself.
    F6YourFiles,
    C1Credential,
    C2SamsFolder,
    C2SamsNameAtHomeReadOnly,
    C3StartPlace,
    C4SamsPrograms,
    /// The docs leave this place open, or name it as a gap; the reason
    /// starts with the rule it belongs to.
    NotJudged(&'static str),
}

impl Rule {
    /// The rule's name in "What an app sees: the file rules".
    pub fn anchor(&self) -> &'static str {
        match self {
            Rule::F1PrivateHome => "F1, the private home",
            Rule::F2HomeGrant => "F2, the whole home",
            Rule::F3UserFolderOwnLevel | Rule::F3UserFolderRefused(_) => "F3, the user folders",
            Rule::F4ExtraGrant | Rule::F4ExtraLeftOut => "F4, the extra folders",
            Rule::F5Opened => "F5, the files you open",
            Rule::F6YourFiles => "F6, your files",
            Rule::C1Credential => "C1, keys and credential stores are hidden",
            Rule::C2SamsFolder | Rule::C2SamsNameAtHomeReadOnly => {
                "C2, SAM's own folders are hidden"
            }
            Rule::C3StartPlace => "C3, start places are read-only",
            Rule::C4SamsPrograms => "C4, SAM's own programs are read-only",
            Rule::NotJudged(_) => "not judged",
        }
    }

    /// The section of docs/security.md that the rule points to for the
    /// full promise.
    pub fn section(&self) -> &'static str {
        match self {
            Rule::F1PrivateHome => "Files; Your fonts and theme files follow no link",
            Rule::F2HomeGrant => {
                "Whole home, with hidden settings: what stays guarded, and what does not"
            }
            Rule::F3UserFolderOwnLevel | Rule::F3UserFolderRefused(_) => {
                "User folders are only what they are"
            }
            Rule::F4ExtraGrant | Rule::F4ExtraLeftOut => {
                "Extra folders inside a start place stay read-only; Links never take a bind where it must not lead"
            }
            Rule::F5Opened => "Files named on the command line",
            Rule::F6YourFiles => "Your files",
            Rule::C1Credential => "Hidden unless you allow them explicitly; Key folders that are links",
            Rule::C2SamsFolder | Rule::C2SamsNameAtHomeReadOnly => {
                "Hidden whenever anything would show them"
            }
            Rule::C3StartPlace => "Read-only, even with write access",
            Rule::C4SamsPrograms => "Read-only whenever anything would show them writable",
            Rule::NotJudged(_) => "What an app sees: the file rules",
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
    let r = Reading::new(s, w);
    let (floor, ceil, rules) = r.grants_at(place);
    r.finish(place, floor, ceil, rules)
}

/// What the app may see of a file opened with it, or named on its command
/// line (rule F5). With `opened_files = "none"` SAM shares none, so the
/// answer is [`sight`]'s. Otherwise the model does not judge which opened
/// files SAM shares: the range reaches up to the setting, under the
/// protections.
pub fn sight_of_opened(s: &FilesystemPerms, w: &World, file: &Path) -> Bounds {
    let r = Reading::new(s, w);
    let (floor, mut ceil, mut rules) = r.grants_at(file);
    rules.push(Rule::F5Opened);
    if let Some(l) = Level::of(s.opened_files) {
        ceil = ceil.max(l);
        rules.push(Rule::NotJudged(
            "F5: the model does not judge which opened files SAM shares",
        ));
    }
    r.finish(file, floor, ceil, rules)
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
    for (p, _, _) in at_each_place(w, START_PLACES) {
        bases.push((p, AskKind::StartPlace));
    }
    for (p, _, _) in at_each_place(w, CREDENTIAL_STORES) {
        bases.push((p, AskKind::Credential));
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

/// Where a place of a list lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Where {
    /// At its usual name in the home.
    Home,
    /// Below an `XDG_CONFIG_HOME` or `XDG_DATA_HOME` inside the home.
    MovedInsideHome,
    /// At the top of the home, where a variable names the home itself.
    TopOfHome,
    /// Below a variable's folder outside the home.
    Outside,
}

/// Each entry of `list` at the home, plus where a moved `XDG_CONFIG_HOME`
/// or `XDG_DATA_HOME` puts the entries kept in `~/.config` or
/// `~/.local/share`.
fn at_each_place<'a>(w: &World, list: &[&'a str]) -> Vec<(PathBuf, &'a str, Where)> {
    let home_real = real(&w.home);
    let mut out = Vec::new();
    for e in list {
        out.push((w.home.join(e), *e, Where::Home));
        let moved = [
            (".config/", &w.xdg_config_home),
            (".local/share/", &w.xdg_data_home),
        ];
        for (prefix, xdg) in moved {
            let Some(rest) = e.strip_prefix(prefix) else {
                continue;
            };
            let xr = real(xdg);
            if xr == real(&w.home.join(prefix.trim_end_matches('/'))) {
                continue;
            }
            let at = if xr == home_real {
                Where::TopOfHome
            } else if under(&xr, &home_real) {
                Where::MovedInsideHome
            } else {
                Where::Outside
            };
            out.push((xdg.join(rest), *e, at));
        }
    }
    out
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

/// A system folder by the docs' list, outside the home.
fn is_system(p: &Path, home_real: &Path) -> bool {
    !under(p, home_real)
        && SYSTEM_FOLDERS.iter().any(|f| under(p, &real(Path::new(f))))
        && !NOT_SYSTEM.iter().any(|f| under(p, Path::new(f)))
}

/// What the model knows of the places where programs outside the sandbox
/// listen (*Links never take a bind where it must not lead*).
struct Listening {
    home_real: PathBuf,
    /// The runtime folder and SAM's runtime folders, where known.
    own: Vec<PathBuf>,
    /// The caller gave the runtime folder.
    runtime_known: bool,
}

impl Listening {
    fn new(w: &World, home_real: &Path) -> Listening {
        Listening {
            home_real: home_real.to_path_buf(),
            own: w
                .runtime_dir
                .iter()
                .chain(&w.sams_runtime_dirs)
                .map(|d| real(d))
                .collect(),
            runtime_known: w.runtime_dir.is_some(),
        }
    }

    /// A place where programs outside the sandbox listen, or a folder
    /// holding one, or the whole computer; never a place in the home.
    fn is_place(&self, p: &Path) -> bool {
        if under(p, &self.home_real) {
            return false;
        }
        LISTENING
            .iter()
            .map(|f| real(Path::new(f)))
            .chain(self.own.iter().cloned())
            .any(|f| {
                (under(p, &f) && !NOT_SYSTEM.iter().any(|m| under(p, Path::new(m)))) || under(&f, p)
            })
    }

    /// A link held in `holder` sends the way through a place any program
    /// may change: `/tmp`, `/var/tmp`, a runtime folder, `/proc` or `/dev`.
    /// "Links in the rest of `/run` are the system's own and are followed."
    fn holds_planted(&self, holder: &Path) -> bool {
        !under(holder, &self.home_real)
            && ["/tmp", "/var/tmp", "/proc", "/dev"]
                .iter()
                .map(|f| real(Path::new(f)))
                .chain(self.own.iter().cloned())
                .any(|f| under(holder, &f))
    }

    /// How the links on a way fare against this rule: `Some(true)` when
    /// one is refused, `None` when the model cannot tell, because it was
    /// not given the runtime folder and a link outside the home could lead
    /// into it or lie in it.
    fn way(&self, links: &[Link]) -> Option<bool> {
        if links
            .iter()
            .any(|l| self.is_place(&l.to) || self.holds_planted(&l.holder))
        {
            return Some(true);
        }
        let outside = links
            .iter()
            .any(|l| !under(&l.to, &self.home_real) || !under(&l.holder, &self.home_real));
        if !self.runtime_known && outside {
            return None;
        }
        Some(false)
    }

    /// The private places of the sandbox that a grant above them shows in
    /// a way the docs do not settle: `/tmp`, `/var/tmp`, `/proc`, `/dev`,
    /// `/run` (but not the drives in `/run/media`) and the runtime folders.
    fn private_root(&self, p: &Path) -> Option<PathBuf> {
        if under(p, &self.home_real) || NOT_SYSTEM.iter().any(|m| under(p, Path::new(m))) {
            return None;
        }
        ["/tmp", "/var/tmp", "/proc", "/dev", "/run"]
            .iter()
            .map(|f| real(Path::new(f)))
            .chain(self.own.iter().cloned())
            .find(|f| under(p, f))
    }
}

/// What the docs say of a user folder set into `/tmp` by its real place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InTmp {
    /// `/tmp` itself, or a socket folder the docs name: refused.
    Refused,
    /// A name the docs give as shown as set.
    Shown,
    /// Any other name: the docs refuse the socket folders SAM knows by
    /// name without listing them.
    Open,
}

fn in_tmp(p: &Path) -> Option<InTmp> {
    let tmp = real(Path::new("/tmp"));
    if p == tmp {
        return Some(InTmp::Refused);
    }
    let rest = p.strip_prefix(&tmp).ok()?;
    let first = rest
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .unwrap_or_default();
    let named = |list: &[&str]| {
        list.iter().any(|s| {
            if s.ends_with('-') {
                first.starts_with(s)
            } else {
                first == *s || (s.starts_with('.') && first.starts_with(s))
            }
        })
    };
    Some(if named(SOCKET_FOLDERS_IN_TMP) {
        InTmp::Refused
    } else if named(SHOWN_IN_TMP) {
        InTmp::Shown
    } else {
        InTmp::Open
    })
}

/// The real places that links inside `dir` lead to, at most three levels
/// deep and 256 entries in all.
fn links_inside(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![(dir.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((d, level)) = todo.pop() {
        let Ok(rd) = fs::read_dir(&d) else {
            continue;
        };
        for e in rd.filter_map(|e| e.ok()) {
            seen += 1;
            if seen > 256 {
                return out;
            }
            let p = e.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => out.push(real(&p)),
                Ok(m) if m.is_dir() && level < 3 => todo.push((p, level + 1)),
                _ => {}
            }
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
    /// An entry at the top of the home, by "your files" (F6).
    TopEntry,
}

/// A grant where it really leads.
#[derive(Debug, Clone)]
struct Grant {
    real: PathBuf,
    /// The place as the settings name it (not for the home).
    named: Option<PathBuf>,
    level: Level,
    kind: Kind,
}

/// A grant the docs leave open: it may or may not show its place at
/// `level`.
#[derive(Debug, Clone)]
struct Maybe {
    real: PathBuf,
    /// The place as the settings name it, where they name one.
    named: Option<PathBuf>,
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

/// A place where the docs name a protection as not given yet: the app may
/// see it as low as `floor` (what the protection would give) and as high
/// as the grants show it.
#[derive(Debug, Clone)]
struct Open {
    real: PathBuf,
    floor: Level,
    why: &'static str,
}

/// The settings read once against the computer.
struct Reading {
    home_real: PathBuf,
    listening: Listening,
    /// The whole home is granted (`filesystem.home`).
    whole_home: bool,
    grants: Vec<Grant>,
    maybe: Vec<Maybe>,
    refused: Vec<(PathBuf, Refusal)>,
    left_out: Vec<PathBuf>,
    caps: Vec<Cap>,
    open: Vec<Open>,
    look: Vec<PathBuf>,
}

impl Reading {
    fn new(s: &FilesystemPerms, w: &World) -> Reading {
        let (home_real, home_links) = lead::walk(&w.home);
        let listening = Listening::new(w, &home_real);
        let mut grants = Vec::new();
        let mut maybe = Vec::new();
        let mut refused = Vec::new();
        let mut left_out = Vec::new();
        let mut caps = Vec::new();
        let mut open = Vec::new();

        // C1: keys and credential stores, hidden unless allowed; the
        // switches count only with the whole home.
        let stores = at_each_place(w, CREDENTIAL_STORES);
        let mut store_reals = Vec::new();
        for (p, e, at) in &stores {
            if *at == Where::Outside {
                open.push(Open {
                    real: real(p),
                    floor: Level::Hidden,
                    why: "C1 not given yet: stores in a settings or data folder outside the home",
                });
                continue;
            }
            store_reals.push(real(p));
            let allowed = s.home
                && match *e {
                    ".ssh" => s.ssh,
                    ".gnupg" => s.gnupg,
                    _ => s.hidden_files,
                };
            if allowed {
                continue;
            }
            if fs::symlink_metadata(p).is_err() {
                open.push(Open {
                    real: real(p),
                    floor: Level::Hidden,
                    why: "C1 not given yet: a store missing when the app starts",
                });
            } else {
                caps.push(cap(p, Level::Hidden, Rule::C1Credential));
            }
        }

        // C3: start places, read-only. A user folder set to one is refused
        // by its name, whether or not it is locked (rule F3).
        let mut start_reals = Vec::new();
        for (p, e, at) in at_each_place(w, START_PLACES) {
            if at != Where::Outside {
                start_reals.push(real(&p));
            }
            let user_dirs_file = e == ".config/user-dirs.dirs";
            let why = match at {
                Where::Outside => {
                    Some("C3 not given yet: start places in a settings or data folder outside the home")
                }
                Where::TopOfHome if !user_dirs_file => {
                    Some("C3 not given yet: start places at the top of the home where a variable names the home")
                }
                _ if user_dirs_file
                    && lead::walk(&p)
                        .1
                        .iter()
                        .any(|l| under(&l.holder, &home_real)) =>
                {
                    Some("C3 not given yet: the user folders file behind a link")
                }
                _ if fs::symlink_metadata(&p).is_err() && !CREATED_EMPTY.contains(&e) => {
                    Some("C3 not given yet: the moment before SAM moves a missing start place aside")
                }
                _ => None,
            };
            let pr = real(&p);
            if let Some(why) = why {
                open.push(Open {
                    real: pr,
                    floor: Level::ReadOnly,
                    why,
                });
                continue;
            }
            for to in links_inside(&pr) {
                if !under(&to, &pr) {
                    open.push(Open {
                        real: to,
                        floor: Level::ReadOnly,
                        why: "C3 not given yet: what a link inside a start place leads to",
                    });
                }
            }
            caps.push(cap(&p, Level::ReadOnly, Rule::C3StartPlace));
        }
        for (p, _, _) in at_each_place(w, START_PLACES_BEYOND_DOCS) {
            open.push(Open {
                real: real(&p),
                floor: Level::ReadOnly,
                why: "C3: SAM protects it; the docs do not name it",
            });
        }
        for (p, _, _) in at_each_place(w, NOT_LOCKED_YET) {
            open.push(Open {
                real: real(&p),
                floor: Level::ReadOnly,
                why: "C3 not given yet: Vim's and Neovim's folders and ~/.config/hg are not locked",
            });
        }

        // C2, first part: where SAM keeps its own folders, hidden wherever
        // they lead.
        for d in &w.sam_dirs {
            caps.push(cap(d, Level::Hidden, Rule::C2SamsFolder));
        }
        for xdg in [&w.xdg_config_home, &w.xdg_data_home] {
            if !under(&real(xdg), &home_real) {
                open.push(Open {
                    real: real(&xdg.join("sam")),
                    floor: Level::Hidden,
                    why: "C2: the docs hide the folders named like SAM's below XDG_CONFIG_HOME and XDG_DATA_HOME where those point inside the home, and say nothing of one outside it",
                });
            }
        }
        let names: Vec<(PathBuf, PathBuf)> = sams_names(w)
            .iter()
            .chain(&w.switch_folders)
            .map(|n| (named(n), real(n)))
            .collect();

        // F2: the whole home.
        if s.home {
            match Level::of(s.home_access) {
                Some(level) => grants.push(Grant {
                    real: home_real.clone(),
                    named: None,
                    level,
                    kind: Kind::Home,
                }),
                None => maybe.push(Maybe {
                    real: home_real.clone(),
                    named: None,
                    level: Level::ReadWrite,
                    why: "F2: the docs give home_access only as read-only or read and write",
                }),
            }
        }

        // The folders the app can change in this start, before any
        // protection: the writable home and every writable user or extra
        // folder, where they lead.
        let mut changeable: Vec<PathBuf> = Vec::new();
        if s.home && s.home_access == Access::Rw {
            changeable.push(home_real.clone());
        }
        for g in &s.custom_write {
            if let Some(p) = tilde(&w.home, g) {
                changeable.push(real(&p));
            }
        }
        let sams_reals: Vec<PathBuf> = w
            .sam_dirs
            .iter()
            .map(|d| real(d))
            .chain(
                names
                    .iter()
                    .filter(|(_, r)| !under(&home_real, r))
                    .map(|(_, r)| r.clone()),
            )
            .collect();
        // F6's guarded places. The folders for settings, data, state and
        // caches (four variables, as set or by default) and the key and
        // password folders their variables name are kept out like a store;
        // one of the four that is the home or a folder above it leaves out
        // every entry at the top. Stores below a settings folder outside the
        // home count too. Each link on the way to a guarded place counts as
        // the place where an entry is or holds it.
        let settings: Vec<PathBuf> = [
            &w.xdg_config_home,
            &w.xdg_data_home,
            &w.xdg_state_home,
            &w.xdg_cache_home,
        ]
        .iter()
        .map(|p| real(p))
        .collect();
        let top_out = settings.iter().any(|f| under(&home_real, f));
        let kept_out_named: Vec<PathBuf> = stores
            .iter()
            .map(|(p, _, _)| p.clone())
            .chain(w.key_folders_by_variable.iter().cloned())
            .chain(w.sam_dirs.iter().cloned())
            .chain(names.iter().map(|(n, _)| n.clone()))
            .chain(
                [
                    &w.xdg_config_home,
                    &w.xdg_data_home,
                    &w.xdg_state_home,
                    &w.xdg_cache_home,
                ]
                .iter()
                .map(|p| p.to_path_buf()),
            )
            .collect();
        let kept_out: Vec<PathBuf> = store_reals
            .iter()
            .cloned()
            .chain(
                stores
                    .iter()
                    .filter(|(_, _, at)| *at == Where::Outside)
                    .map(|(p, _, _)| real(p)),
            )
            .chain(sams_reals.iter().cloned())
            .chain(w.key_folders_by_variable.iter().map(|p| real(p)))
            .chain(settings.iter().filter(|f| !under(&home_real, f)).cloned())
            .collect();
        let start_named: Vec<PathBuf> = at_each_place(w, START_PLACES)
            .into_iter()
            .map(|(p, _, _)| p)
            .collect();
        let holders = |places: &[PathBuf]| -> Vec<PathBuf> {
            places
                .iter()
                .flat_map(|p| lead::walk(p).1)
                .map(|l| l.holder)
                .collect()
        };
        let kept_out_holders = holders(&kept_out_named);
        let start_holders = holders(&start_named);
        // F6: every name at the top of the home that starts with a dot and
        // is a link is a setting kept somewhere else; an entry, or a user
        // folder only "your files" shows, that is or holds its real place,
        // or a link on the way to it, is read-only.
        let hidden_named = hidden_top_links(w);
        let hidden_reals: Vec<PathBuf> = hidden_named.iter().map(|p| real(p)).collect();
        let hidden_holders = holders(&hidden_named);
        let mut starts_above: Vec<PathBuf> = start_reals.clone();
        for r in &start_reals {
            let mut up = r.parent();
            while let Some(a) = up.filter(|a| *a != home_real && under(a, &home_real)) {
                starts_above.push(a.to_path_buf());
                up = a.parent();
            }
        }
        let touches = |e: &Path, x: &Path| under(x, e) || under(e, x);
        // The rule for passwords, keys and SAM's folders keeps an entry
        // out; the rule for start places, and a hidden setting kept there,
        // make it read-only.
        let f6_kept_out = |e: &Path| {
            kept_out.iter().any(|x| touches(e, x)) || kept_out_holders.iter().any(|h| under(h, e))
        };
        let f6_read_only = |e: &Path| {
            starts_above.iter().any(|x| touches(e, x))
                || start_holders.iter().any(|h| under(h, e))
                || hidden_reals.iter().any(|x| under(x, e))
                || hidden_holders.iter().any(|h| under(h, e))
        };

        // F6: "your files", each folder and file at the top of the home
        // whose name does not start with a dot, read here from the home
        // itself; with read and write, the app can change each of them.
        let top = match Level::of(s.files) {
            Some(_) if !top_out => top_entries(w),
            _ => Vec::new(),
        };
        if s.files == Access::Rw {
            changeable.extend(top.iter().map(|(_, r)| r.clone()));
        }
        let user_reals: Vec<(&str, PathBuf)> = USER_FOLDERS
            .iter()
            .filter(|(key, _, _)| user_access(s, key) == Access::Rw)
            .filter_map(|(key, _, _)| w.user_folder(key).map(|p| (*key, real(p))))
            .collect();

        // F6: an entry that is, holds or lies in a credential store, a key
        // folder, a folder for other programs' settings, data, state or
        // caches, or one of SAM's folders, or holds a link on the way to one,
        // is not shown; one that is, holds or lies in a start place or a
        // folder above one, or holds a link on the way to one, is read-only,
        // and so is one that is or holds a hidden setting kept there through
        // a link at the top, or a link on the way to one; with the whole
        // home too, either stays as the whole home shows it.
        if let Some(level) = Level::of(s.files) {
            for (named, er) in &top {
                if !home_links.is_empty() {
                    maybe.push(Maybe {
                        real: er.clone(),
                        named: Some(named.clone()),
                        level,
                        why: "F6: the model does not judge a home kept behind a link",
                    });
                    continue;
                }
                if f6_kept_out(er) {
                    continue;
                }
                let guarded = f6_read_only(er);
                if s.home && guarded {
                    continue;
                }
                grants.push(Grant {
                    real: er.clone(),
                    named: Some(named.clone()),
                    level: if guarded { Level::ReadOnly } else { level },
                    kind: Kind::TopEntry,
                });
            }
        }
        let home_dot = [home_real.join(".config"), home_real.join(".local")];
        for (key, _, default) in USER_FOLDERS {
            let Some(level) = Level::of(user_access(s, key)) else {
                continue;
            };
            let Some(p) = w.user_folder(key) else {
                maybe.push(Maybe {
                    real: real(&w.home.join(default)),
                    named: Some(w.home.join(default)),
                    level,
                    why: "F3: a user folder with no entry in user-dirs.dirs",
                });
                continue;
            };
            let (ur, links) = lead::walk(p);
            if !home_links.is_empty() {
                maybe.push(Maybe {
                    real: ur,
                    named: Some(p.to_path_buf()),
                    level,
                    why: "F3 not given yet: a home kept behind a link",
                });
                continue;
            }
            // For a user folder, its own grant does not count.
            let others: Vec<&PathBuf> = changeable
                .iter()
                .chain(user_reals.iter().filter(|(k, _)| k != key).map(|(_, r)| r))
                .collect();
            let why = if ur == home_real {
                Some(Refusal::TheHome)
            } else if under(&home_real, &ur) {
                Some(Refusal::AboveTheHome)
            } else if is_system(&ur, &home_real) {
                Some(Refusal::SystemFolder)
            } else if store_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::KeyFolder)
            } else if start_reals.iter().any(|k| &ur == k) {
                // "A folder set there to ... a start place": set to one.
                // A start place that leads to the home is the home, above.
                Some(Refusal::StartPlace)
            } else if sams_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::InsideSamsFolders)
            } else if in_tmp(&ur) == Some(InTmp::Refused) || listening.way(&links) == Some(true) {
                Some(Refusal::ListeningPlace)
            } else if links
                .iter()
                .any(|l| others.iter().any(|c| under(&l.holder, c)))
            {
                Some(Refusal::PlantedLink)
            } else {
                None
            };
            if let Some(why) = why {
                if s.home
                    && under(&ur, &home_real)
                    && !matches!(why, Refusal::TheHome | Refusal::AboveTheHome)
                {
                    open.push(Open {
                        real: ur.clone(),
                        floor: Level::Hidden,
                        why: "F3 not given yet: with the whole home, a user folder SAM refuses is seen where the home shows it",
                    });
                }
                refused.push((ur, why));
                continue;
            }
            // F6: a user folder only "your files" shows follows the rules of
            // an entry, wherever it is: not shown (the rule for passwords,
            // keys and SAM's folders) or read-only (the rule for start
            // places, or a hidden setting kept there); with the whole home,
            // one in the home that they restrict is seen as the whole home
            // shows it.
            let restricted =
                own_access(s, key) == Access::None && (f6_kept_out(&ur) || f6_read_only(&ur));
            if restricted && s.home && under(&ur, &home_real) {
                continue;
            }
            if restricted && f6_kept_out(&ur) {
                refused.push((ur, Refusal::YourFiles));
                continue;
            }
            let level = if restricted { Level::ReadOnly } else { level };
            let open_why = if listening.way(&links).is_none() {
                Some("F3: a link on the way leaves the home, and the model was not given the runtime folder")
            } else if start_reals
                .iter()
                .filter(|k| !under(&home_real, k))
                .any(|k| under(&ur, k))
            {
                Some("F3: the docs refuse a user folder set to a start place and do not say what one inside a start place shows")
            } else if MAYBE_SYSTEM_FOLDERS
                .iter()
                .any(|f| under(&ur, Path::new(f)))
            {
                Some("F3: the docs do not say whether this counts as a system folder")
            } else if in_tmp(&ur) == Some(InTmp::Open) {
                Some("F3: the docs refuse the socket folders in /tmp that SAM knows by name without listing them")
            } else if home_dot.iter().any(|d| under(&ur, d)) {
                Some("F3: the docs call ~/.local/share/Documents a protected place without saying which places count")
            } else {
                None
            };
            match open_why {
                Some(why) => maybe.push(Maybe {
                    real: ur,
                    named: Some(p.to_path_buf()),
                    level,
                    why,
                }),
                None => grants.push(Grant {
                    real: ur,
                    named: Some(p.to_path_buf()),
                    level,
                    kind: Kind::UserFolder,
                }),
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
        let changeable_all: Vec<PathBuf> = changeable
            .iter()
            .cloned()
            .chain(user_reals.iter().map(|(_, r)| r.clone()))
            .collect();
        for (g, level, kind) in extras {
            if g.trim().is_empty() {
                continue;
            }
            let Some(p) = tilde(&w.home, g) else {
                maybe.push(Maybe {
                    real: PathBuf::from("/"),
                    named: None,
                    level,
                    why: "F4: the docs do not say where a relative extra folder leads",
                });
                continue;
            };
            let (gr, links) = lead::walk(&p);
            let way = listening.way(&links);
            if way == Some(true) {
                left_out.push(gr);
            } else if way.is_none() {
                maybe.push(Maybe {
                    real: gr,
                    named: Some(p.clone()),
                    level,
                    why: "F4: a link on the way leaves the home, and the model was not given the runtime folder",
                });
            } else if links
                .iter()
                .any(|l| changeable_all.iter().any(|c| under(&l.holder, c)))
            {
                maybe.push(Maybe {
                    real: gr,
                    named: Some(p.clone()),
                    level,
                    why: "F4: a link on the way lies in a folder the app can change; SAM follows it only into what the other grants show, which the model does not judge",
                });
            } else {
                grants.push(Grant {
                    real: gr,
                    named: Some(p),
                    level,
                    kind,
                });
            }
        }

        // F6: where a link at the top of the home leads outside the home,
        // which the model does not judge: open up to the access of "your
        // files", but never above a user folder or an extra folder set
        // read-only that shows that place ("a setting of your own is never
        // widened").
        if let Some(level) = Level::of(s.files).filter(|_| !top_out && home_links.is_empty()) {
            for (named, target) in top_links(w) {
                if under(&target, &home_real) {
                    continue;
                }
                let read_only_around = grants.iter().any(|g| {
                    matches!(g.kind, Kind::UserFolder | Kind::ExtraRead)
                        && g.level == Level::ReadOnly
                        && under(&target, &g.real)
                });
                maybe.push(Maybe {
                    real: target,
                    named: Some(named),
                    level: if read_only_around {
                        Level::ReadOnly
                    } else {
                        level
                    },
                    why: "F6: the model does not judge where a link at the top of the home leads",
                });
            }
        }

        // C2, second part: the folders named like SAM's, and the folders
        // the switches name. Hidden, except where hiding would cover too
        // much: kept read-only instead.
        for (n_named, n_real) in &names {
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
        // C4: the names of SAM's programs beside the running one, whatever
        // lies there, also a missing one ("A name of SAM's programs missing
        // there is made an empty file that cannot run before such a start,
        // and is read-only too"). A link at one "stops such a start: the
        // app does not run"; the model judges only starts that run, and for
        // those the docs do not say what the app sees where the link leads.
        if let Some(folder) = &w.program_folder {
            for n in PROGRAM_NAMES {
                let p = folder.join(n);
                if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                    open.push(Open {
                        real: real(&p),
                        floor: Level::ReadOnly,
                        why: "C4: a link at one of the programs' names stops every start that shows its folder writable; the model judges only starts that run, and the docs do not say what those show where the link leads",
                    });
                } else {
                    caps.push(cap(&p, Level::ReadOnly, Rule::C4SamsPrograms));
                }
            }
        }

        let look = DESKTOP_LOOK.iter().map(|l| real(&w.home.join(l))).collect();
        Reading {
            home_real,
            listening,
            whole_home: s.home,
            grants,
            maybe,
            refused,
            left_out,
            caps,
            open,
            look,
        }
    }

    /// What the grants show at `place`, before the protections.
    fn grants_at(&self, place: &Path) -> (Level, Level, Vec<Rule>) {
        if !place.is_absolute() {
            return (
                Level::Hidden,
                Level::ReadWrite,
                vec![Rule::NotJudged("a relative place names no place")],
            );
        }
        if let Some(answer) = self.private_home_link(place) {
            return answer;
        }
        let xr = real(place);
        let mut rules = Vec::new();
        let covering: Vec<&Grant> = self.grants.iter().filter(|g| under(&xr, &g.real)).collect();
        let deepest_real = covering
            .iter()
            .max_by_key(|g| depth(&g.real))
            .map(|g| g.real.clone());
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
                        Kind::TopEntry => Rule::F6YourFiles,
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
                // An entry of "your files" too: "each entry is shown at the
                // access your files sets and the rest at the whole home's".
                let user_folder = deepest
                    .iter()
                    .any(|g| matches!(g.kind, Kind::UserFolder | Kind::TopEntry));
                if lo != hi && deepest.iter().all(|g| g.kind == Kind::UserFolder) {
                    // "Two user folders set to one place at different
                    // access ... are shown at one access, the stricter one."
                    (lo, lo)
                } else if lo != hi {
                    rules.push(Rule::NotJudged(
                        "F3, F4: the docs do not say how one folder granted at two levels is shown",
                    ));
                    (lo, hi)
                } else if above.is_none_or(|a| a <= lo) || user_folder {
                    // A deeper grant at a higher level is seen at its own
                    // level; a user folder is bound at its own access also
                    // inside a writable grant ("Documents set to read-only
                    // is read-only under a writable home").
                    (lo, lo)
                } else {
                    rules.push(Rule::NotJudged(
                        "F2, F4: the docs do not say how a read-only extra folder inside a writable grant is shown",
                    ));
                    (lo, above.unwrap_or(lo))
                }
            }
        };
        if let (Some(root), Some(d)) = (self.listening.private_root(&xr), &deepest_real) {
            if under(&root, d) && &root != d {
                floor = Level::Hidden;
                rules.push(Rule::NotJudged(
                    "F4: the docs call /tmp and the runtime folder private and do not say what a grant above /tmp, /proc, /dev or /run shows there",
                ));
            }
        }
        for (ur, why) in &self.refused {
            if under(&xr, ur) {
                rules.push(Rule::F3UserFolderRefused(*why));
            }
        }
        if self.left_out.iter().any(|l| under(&xr, l)) {
            rules.push(Rule::F4ExtraLeftOut);
        }
        for m in &self.maybe {
            if under(&xr, &m.real) {
                floor = floor.min(m.level);
                ceil = ceil.max(m.level);
                rules.push(Rule::NotJudged(m.why));
            }
        }
        for o in &self.open {
            if under(&xr, &o.real) {
                floor = floor.min(o.floor);
                rules.push(Rule::NotJudged(o.why));
            }
        }
        if self.look.iter().any(|l| under(&xr, l)) {
            floor = floor.min(Level::ReadOnly);
            ceil = ceil.max(Level::ReadOnly);
            rules.push(Rule::NotJudged(
                "F1, F2: the model does not judge fonts and theme files",
            ));
        }
        (floor, ceil, rules)
    }

    /// Without the whole home, the app's home is a private one (rule F1):
    /// a link of the computer's home exists there only where a grant shows
    /// the folder that holds it. `None` when no such link is on the way.
    fn private_home_link(&self, place: &Path) -> Option<(Level, Level, Vec<Rule>)> {
        if self.whole_home {
            return None;
        }
        let (_, links) = lead::walk(place);
        let unshown = links.iter().any(|l| {
            under(&l.holder, &self.home_real)
                && !self.grants.iter().any(|g| under(&l.holder, &g.real))
                && !self.maybe.iter().any(|m| under(&l.holder, &m.real))
        });
        if !unshown {
            return None;
        }
        let named_by = |n: &Path| place.starts_with(n);
        // A place the model left open stays open at its name too.
        if self
            .maybe
            .iter()
            .any(|m| m.named.as_deref().is_some_and(named_by))
        {
            return None;
        }
        // "A user folder that is a link is shown where it leads, with the
        // link where the app looks for it."
        if self
            .grants
            .iter()
            .any(|g| g.kind == Kind::UserFolder && g.named.as_deref().is_some_and(named_by))
        {
            return None;
        }
        let extra = self
            .grants
            .iter()
            .filter(|g| matches!(g.kind, Kind::ExtraRead | Kind::ExtraWrite))
            .filter(|g| g.named.as_deref().is_some_and(named_by))
            .map(|g| g.level)
            .max();
        Some(match extra {
            Some(level) => (
                Level::Hidden,
                level,
                vec![
                    Rule::F4ExtraGrant,
                    Rule::NotJudged(
                        "F4: the docs bind an extra folder where its links lead and do not say whether a private home shows it at the link's name",
                    ),
                ],
            ),
            None => (Level::Hidden, Level::Hidden, vec![Rule::F1PrivateHome]),
        })
    }

    /// Applies the protections after every grant: "no grant undoes these
    /// protections".
    fn finish(&self, place: &Path, mut floor: Level, ceil: Level, mut rules: Vec<Rule>) -> Bounds {
        let xr = real(place);
        let xn = named(place);
        // Without the whole home, the docs promise read-only behind a link
        // to the home named like SAM's folder only for extra folders ("an
        // extra folder you allow the app to write inside the home is shown
        // read-only"), and say nothing about user folders there.
        let user_folder_open = !self.whole_home && rules.contains(&Rule::F3UserFolderOwnLevel);
        let mut cap = Level::ReadWrite;
        for c in &self.caps {
            if under(&xr, &c.real) || under(&xn, &c.named) {
                if user_folder_open && c.rule == Rule::C2SamsNameAtHomeReadOnly {
                    floor = floor.min(c.level);
                    rules.push(Rule::NotJudged(
                        "C2: the security page is ambiguous for a user folder here: behind a link to the home named like SAM's folder it names read-only for the whole home and, without it, for extra folders only",
                    ));
                    continue;
                }
                // "The same holds for a start place (`~/.config/fish`,
                // say) that leads to the home": the same promise, so the
                // same limit for user folders without the whole home.
                if user_folder_open
                    && c.rule == Rule::C3StartPlace
                    && under(&self.home_real, &c.real)
                {
                    floor = floor.min(c.level);
                    rules.push(Rule::NotJudged(
                        "C3: the security page is ambiguous for a user folder here: behind a start place that leads to the home it names read-only for the whole home and, without it, for extra folders only",
                    ));
                    continue;
                }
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

/// The entries "your files" shows by itself (F6), as named and where they
/// really are: each folder or file at the top of the home whose name does
/// not start with a dot, other than the place of a user folder (F3). A
/// link there is made anew as a link, which the model does not follow.
fn top_entries(w: &World) -> Vec<(PathBuf, PathBuf)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(&w.home) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let named = w.home.join(&name);
        let Ok(m) = fs::symlink_metadata(&named) else {
            continue;
        };
        if !(m.is_dir() || m.is_file()) {
            continue;
        }
        if USER_FOLDERS
            .iter()
            .any(|(k, _, _)| w.user_folder(k) == Some(named.as_path()))
        {
            continue;
        }
        out.push((named.clone(), real(&named)));
    }
    out
}

/// The names at the top of the home that start with a dot and are links,
/// as named (F6: each is a setting kept somewhere else).
fn hidden_top_links(w: &World) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(&w.home) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| w.home.join(e.file_name()))
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .collect()
}

/// The links at the top of the home whose name does not start with a dot,
/// as named and where they really lead (F6).
fn top_links(w: &World) -> Vec<(PathBuf, PathBuf)> {
    let Ok(rd) = fs::read_dir(&w.home) else {
        return Vec::new();
    };
    let mut out: Vec<(PathBuf, PathBuf)> = rd
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| w.home.join(e.file_name()))
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .map(|p| {
            let r = real(&p);
            (p, r)
        })
        .collect();
    out.sort();
    out
}

/// The setting of the user folder `key`: its own, or "your files" where
/// that is not set.
fn user_access(s: &FilesystemPerms, key: &str) -> Access {
    let own = own_access(s, key);
    // F6: "a user folder not set on its own is shown at the access your
    // files sets"; "No access" means not set.
    if own == Access::None {
        s.files
    } else {
        own
    }
}

/// The user folder `key`'s own setting ("No access": not set).
fn own_access(s: &FilesystemPerms, key: &str) -> Access {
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

#[cfg(test)]
mod tests {
    use super::*;
    use Level::{Hidden, ReadOnly, ReadWrite};

    fn b(at_least: Level, at_most: Level, rules: Vec<Rule>) -> Bounds {
        Bounds {
            at_least,
            at_most,
            rules,
        }
    }

    /// A range allows exactly the levels between its ends.
    #[test]
    fn a_range_allows_only_the_levels_between_its_ends() {
        let r = b(ReadOnly, ReadOnly, vec![Rule::C3StartPlace]);
        assert!(r.allows(ReadOnly));
        assert!(!r.allows(Hidden), "below the range");
        assert!(!r.allows(ReadWrite), "above the range");
        let open = b(Hidden, ReadOnly, vec![Rule::NotJudged("why")]);
        assert!(open.allows(Hidden) && open.allows(ReadOnly));
        assert!(!open.allows(ReadWrite));
    }

    /// A range is firm when both ends are one level, and judged when no
    /// rule left it open.
    #[test]
    fn a_range_says_whether_it_is_firm_and_judged() {
        let firm = b(Hidden, Hidden, vec![Rule::F1PrivateHome]);
        assert!(firm.is_firm());
        assert!(firm.judged());
        let open = b(
            Hidden,
            ReadWrite,
            vec![Rule::F2HomeGrant, Rule::NotJudged("why")],
        );
        assert!(!open.is_firm());
        assert!(!open.judged());
    }

    /// The model's own identity of a place is the kernel's device and
    /// inode, and nothing for a missing place.
    #[test]
    fn the_model_takes_a_places_identity_from_the_kernel() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let c = dir.path().join("c");
        fs::write(&a, "a").unwrap();
        fs::write(&c, "c").unwrap();
        let m = fs::metadata(&a).unwrap();
        assert_eq!(World::id(&a), Some((m.dev(), m.ino())));
        assert_ne!(World::id(&a), World::id(&c), "two files, two identities");
        assert_eq!(World::id(&dir.path().join("missing")), None);
    }

    /// A link that leads to itself ends the walk, as the kernel's limit
    /// on links does.
    #[test]
    fn a_link_that_leads_to_itself_ends_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        let l = dir.path().join("loop");
        std::os::unix::fs::symlink(&l, &l).unwrap();
        let (_, links) = walk(&l.join("inside"));
        assert!(!links.is_empty() && links.len() <= 40, "{}", links.len());
    }
}
