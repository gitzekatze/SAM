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
//! firm the range is one level; where they say nothing, or name a gap
//! under *Not given yet*, it stays open, and [`Rule::NotJudged`] says why.
//! It describes what the app sees, never how SAM mounts it.
//!
//! What it does not judge, and answers with an open range: files opened
//! with the app (F5, beyond the value `none`), fonts and theme files (F1,
//! F2), a home kept behind a link (F3), every gap the rules list under *Not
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
    NOT_LOCKED_YET, NOT_SYSTEM, SAMS_FOLDER_NAMES, SOCKET_FOLDERS_IN_TMP, START_PLACES,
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
            Rule::F2HomeGrant => "Full home access: what stays guarded, and what does not",
            Rule::F3UserFolderOwnLevel | Rule::F3UserFolderRefused(_) => {
                "User folders are only what they are"
            }
            Rule::F4ExtraGrant | Rule::F4ExtraLeftOut => {
                "Extra folders inside a start place stay read-only; Links never take a bind where it must not lead"
            }
            Rule::F5Opened => "Files named on the command line",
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

/// A place where programs outside the sandbox listen, or a folder holding
/// one, or the whole computer; never a place in the home.
fn is_listening(p: &Path, home_real: &Path, runtime: Option<&Path>) -> bool {
    if under(p, home_real) {
        return false;
    }
    LISTENING
        .iter()
        .map(|f| real(Path::new(f)))
        .chain(runtime.map(real))
        .any(|f| {
            (under(p, &f) && !NOT_SYSTEM.iter().any(|m| under(p, Path::new(m)))) || under(&f, p)
        })
}

/// Whether a link held in `holder` sends the way through a place any
/// program may change: `/tmp`, `/var/tmp`, the runtime folder, `/proc` or
/// `/dev`. "Links in the rest of `/run` are the system's own and are
/// followed", so without the runtime folder a link held in `/run` cannot be
/// judged: `None`.
fn in_listening_area(holder: &Path, home_real: &Path, runtime: Option<&Path>) -> Option<bool> {
    if under(holder, home_real) {
        return Some(false);
    }
    let fixed = ["/tmp", "/var/tmp", "/proc", "/dev"]
        .iter()
        .any(|f| under(holder, &real(Path::new(f))));
    match runtime {
        _ if fixed => Some(true),
        Some(r) => Some(under(holder, &real(r))),
        None if under(holder, &real(Path::new("/run")))
            && !NOT_SYSTEM.iter().any(|m| under(holder, Path::new(m))) =>
        {
            None
        }
        None => Some(false),
    }
}

/// How the links on a way fare against the rule for places where programs
/// outside the sandbox listen: `Some(true)` when one is refused, `None`
/// when one cannot be judged.
fn way_to_listening(links: &[Link], home_real: &Path, runtime: Option<&Path>) -> Option<bool> {
    let mut known = true;
    for l in links {
        if is_listening(&l.to, home_real, runtime) {
            return Some(true);
        }
        match in_listening_area(&l.holder, home_real, runtime) {
            Some(true) => return Some(true),
            None => known = false,
            Some(false) => {}
        }
    }
    known.then_some(false)
}

/// A user folder set directly to `/tmp` or into a socket folder there that
/// the docs name.
fn is_tmp_socket_folder(p: &Path) -> bool {
    let tmp = real(Path::new("/tmp"));
    if p == tmp {
        return true;
    }
    let Ok(rest) = p.strip_prefix(&tmp) else {
        return false;
    };
    let first = rest
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .unwrap_or_default();
    SOCKET_FOLDERS_IN_TMP.iter().any(|s| first.starts_with(s))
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
}

/// A grant where it really leads.
#[derive(Debug, Clone)]
struct Grant {
    real: PathBuf,
    level: Level,
    kind: Kind,
}

/// A grant the docs leave open: it may or may not show its place at
/// `level`.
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
        let runtime = w.runtime_dir.as_deref();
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
                    level,
                    kind: Kind::Home,
                }),
                None => maybe.push(Maybe {
                    real: home_real.clone(),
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
        let user_reals: Vec<(&str, PathBuf)> = USER_FOLDERS
            .iter()
            .filter(|(key, _, _)| user_access(s, key) == Access::Rw)
            .filter_map(|(key, _, _)| w.user_folder(key).map(|p| (*key, real(p))))
            .collect();

        // F3: the user folders, where user-dirs.dirs puts them.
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
        let home_dot = [home_real.join(".config"), home_real.join(".local")];
        for (key, _, default) in USER_FOLDERS {
            let Some(level) = Level::of(user_access(s, key)) else {
                continue;
            };
            let Some(p) = w.user_folder(key) else {
                maybe.push(Maybe {
                    real: real(&w.home.join(default)),
                    level,
                    why: "F3: a user folder with no entry in user-dirs.dirs",
                });
                continue;
            };
            let (ur, links) = lead::walk(p);
            if !home_links.is_empty() {
                maybe.push(Maybe {
                    real: ur,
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
            } else if start_reals
                .iter()
                // A start place that leads to the home or above it locks
                // the home read-only (rule C3); the docs do not make it
                // refuse every user folder in the home.
                .filter(|k| !under(&home_real, k))
                .any(|k| under(&ur, k))
            {
                Some(Refusal::StartPlace)
            } else if sams_reals.iter().any(|k| under(&ur, k)) {
                Some(Refusal::InsideSamsFolders)
            } else if is_tmp_socket_folder(&ur)
                || way_to_listening(&links, &home_real, runtime) == Some(true)
            {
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
            let open_why = if way_to_listening(&links, &home_real, runtime).is_none() {
                Some("F3: a link on the way lies in /run, and the model was not given the runtime folder")
            } else if MAYBE_SYSTEM_FOLDERS
                .iter()
                .any(|f| under(&ur, Path::new(f)))
            {
                Some("F3: the docs do not say whether this counts as a system folder")
            } else if under(&ur, &real(Path::new("/tmp")))
                && ur
                    .strip_prefix(real(Path::new("/tmp")))
                    .ok()
                    .and_then(|r| r.to_str())
                    .is_some_and(|r| r.starts_with('.'))
            {
                Some("F3: the docs name only some of the socket folders in /tmp that SAM refuses")
            } else if home_dot.iter().any(|d| under(&ur, d)) {
                Some("F3: the docs call ~/.local/share/Documents a protected place without saying which places count")
            } else {
                None
            };
            match open_why {
                Some(why) => maybe.push(Maybe {
                    real: ur,
                    level,
                    why,
                }),
                None => grants.push(Grant {
                    real: ur,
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
                    level,
                    why: "F4: the docs do not say where a relative extra folder leads",
                });
                continue;
            };
            let (gr, links) = lead::walk(&p);
            let listening = way_to_listening(&links, &home_real, runtime);
            if listening == Some(true) {
                left_out.push(gr);
            } else if listening.is_none() {
                maybe.push(Maybe {
                    real: gr,
                    level,
                    why: "F4: a link on the way lies in /run, and the model was not given the runtime folder",
                });
            } else if links
                .iter()
                .any(|l| changeable_all.iter().any(|c| under(&l.holder, c)))
            {
                maybe.push(Maybe {
                    real: gr,
                    level,
                    why: "F4: a link on the way lies in a folder the app can change; SAM follows it only into what the other grants show, which the model does not judge",
                });
            } else {
                grants.push(Grant {
                    real: gr,
                    level,
                    kind,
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

        let look = DESKTOP_LOOK.iter().map(|l| real(&w.home.join(l))).collect();
        Reading {
            home_real,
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
                let user_folder = deepest.iter().any(|g| g.kind == Kind::UserFolder);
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
                        "C2: without the whole home, the docs promise read-only behind a link to the home named like SAM's folder for extra folders only, not for user folders",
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
                        "C3: without the whole home, the docs promise read-only behind a start place that leads to the home for extra folders only, not for user folders",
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
