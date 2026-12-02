//! One plan per start: what a start shows the app of the computer's files,
//! decided once ([`StartPlan`]).
//!
//! The launcher decides the plan right after it prepared the app's own
//! folders, before it counts the places SAM's helper checks, and every
//! part of the start reads it instead of deciding again: the count of the
//! places, the preparation of the home (`prepare_home_protection_alongside`),
//! the home watch (`HomeWatch::before_alongside`) and the Bubblewrap command
//! (`Bubblewrap::build_from`). Asked again by each part, the same decision
//! read the disk six to nine times per start, and a folder another program
//! changed in between got a different answer from each.
//!
//! The plan holds the grant decisions only: the home, the user folders,
//! the extra folders, the files and folders opened with the app and SAM's
//! own binds. The protections (pins, locks, covers, SAM's program locks,
//! the theme files' masks, the fonts and theme folders shown on their own)
//! are worked out when the command is built, from the plan's views, after
//! the start's preparation made the missing start places: on a fresh home
//! `~/.config` exists only once SAM made `~/.config/autostart`, and decided
//! before, its pin would be missing.

use std::path::PathBuf;

use sam_core::permissions::{Access, XDG_DIR_KEYS};
use sam_core::places::{
    linked_place_left_out, resolve, start_place_of_bound_write_grant, user_folder_access,
    write_grant_in_sams_folders, LeftOut, StartPlaceGrant, ThisStart,
};
use sam_core::sandbox::HeldPlaces;
use sam_core::util::expand_home;
use sam_core::LaunchContext;

use crate::{NotShown, Views};

// How often a plan was decided in this thread, for the tests that show a
// start decides once.
#[cfg(test)]
thread_local! {
    pub(crate) static DECIDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How a start uses its plan ([`StartPlan::mode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Only shown, never started: `sam-jail command`, which the app page
    /// runs each time it is opened. The places are opened only to count
    /// and record them, then given back. Nothing is made, moved, settled
    /// or registered in the home outside SAM's own folders: no start
    /// place, no empty file at a name of SAM's programs
    /// (`prepare_home_protection_alongside`), and the launcher keeps no
    /// record of the home, takes no watch and settles nothing. The looks
    /// that only read still stop it: a link at a name of SAM's programs,
    /// and a link the app planted where Bubblewrap makes a place. In the
    /// app's own home kept between starts, which lies in SAM's own
    /// folders, the build still makes a missing folder that holds a cover,
    /// as the next start makes it, so that the cover's folder is recorded
    /// as for a start.
    Look,
    /// A start, or the sandbox check: the missing start places and names
    /// of SAM's programs are made and locked, and, where SAM's helper
    /// checks the start, the launcher has the plan hold each grant it binds
    /// from right after any wait for the records of the running apps until
    /// the command is built ([`StartPlan::hold`]).
    Hold,
}

/// Where a grant of a start comes from ([`Grant::origin`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The whole home.
    Home,
    /// The home SAM keeps for the app between starts, shown at the home.
    OwnHome,
    /// A user folder (Documents, Downloads, …), by its key.
    UserFolder(&'static str),
    /// An extra read-only folder (`filesystem.custom_read`).
    ExtraRead,
    /// An extra writable folder (`filesystem.custom_write`).
    ExtraWrite,
    /// A file or folder named on the command line.
    Opened,
    /// A bind of SAM's own ([`LaunchContext::extra_binds`]).
    SamBind,
}

/// What the plan decided about a grant ([`Grant::why`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Why {
    /// Bound as granted.
    Granted,
    /// An extra writable folder that is a start place, inside one or where
    /// one really is: bound read-only where it leads, with or without the
    /// whole home, also below a folder the app can change (owner decision
    /// 9 of 2026-11-23). Left out there, a start place kept through a link
    /// in it (`conf.d` a link to `~/work/fishconf`, `~/work` granted)
    /// stayed writable. The folders above it are pinned, so renaming one
    /// cannot carry the read-only mount away.
    StartPlace(StartPlaceGrant),
    /// An extra writable folder below this folder, which the app can
    /// already change (a writable grant, a writable opened folder, a
    /// writable bind of SAM's): not bound at all. That folder shows it
    /// already, and the app could swap a part of the way for a link before
    /// Bubblewrap follows it.
    Below(PathBuf),
    /// An extra writable folder in SAM's own folders, which the app never
    /// sees: not bound.
    InsideSam,
    /// An extra folder reached through a link the app could have planted,
    /// out of what it is shown, or through a link to where programs outside
    /// the sandbox listen ([`sam_core::places::linked_place_left_out`]):
    /// not bound.
    LeftOut(LeftOut),
    /// A user folder the start does not show, and why: its note says so.
    NotShown(NotShown),
}

/// A place of the computer that a start's settings grant, as the plan
/// decided it, once.
#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub(crate) origin: Origin,
    /// As the person wrote it (the extra folders), for the notes.
    pub(crate) written: String,
    /// The computer's place, as the decision found it: for a granted
    /// folder, `~` expanded and the links on its way resolved, once.
    pub(crate) source: PathBuf,
    /// Where the person names it, before SAM followed the links on its
    /// way: an extra folder as written with `~` expanded, a user folder
    /// where `user-dirs.dirs` says; the place itself for the others.
    pub(crate) named: PathBuf,
    /// Where the app sees it.
    pub(crate) dest: PathBuf,
    /// Below this place, the links that hold it count as its real place
    /// when the place is opened ([`crate::judged_place`]): the home, the
    /// home SAM keeps for the app, or SAM's own folder of a bind.
    pub(crate) accepted: PathBuf,
    /// A user folder kept as a link where the app looks for it: SAM makes
    /// that link in the sandbox too, leading to the folder.
    pub(crate) link_at: Option<PathBuf>,
    /// Shown writable. For a user folder the start does not show: set to
    /// read and write, which its note says.
    pub(crate) writable: bool,
    pub(crate) why: Why,
    /// Its handle among the plan's held handles, once the plan holds it
    /// ([`StartPlan::hold`]).
    handle: Option<usize>,
    /// Why the plan could not hold it although it is there: SAM may open
    /// no more files (`EMFILE`, `ENFILE`). The start stops at it.
    unheld: Option<i32>,
}

/// `ENFILE` and `EMFILE`: the system's or SAM's own limit of open files,
/// the same numbers on every processor SAM is built for.
const ENFILE: i32 = 23;
const EMFILE: i32 = 24;

impl Grant {
    fn new(origin: Origin, written: &str, source: PathBuf, accepted: &std::path::Path) -> Grant {
        Grant {
            origin,
            written: written.to_string(),
            dest: source.clone(),
            named: source.clone(),
            source,
            accepted: accepted.to_path_buf(),
            link_at: None,
            writable: false,
            why: Why::Granted,
            handle: None,
            unheld: None,
        }
    }

    /// Why the plan could not hold its place although it is there
    /// ([`Grant::unheld`]), as the error the start stops with.
    pub(crate) fn unheld(&self) -> Option<std::io::Error> {
        self.unheld.map(std::io::Error::from_raw_os_error)
    }

    /// Whether the start binds it.
    pub(crate) fn bound(&self) -> bool {
        matches!(self.why, Why::Granted | Why::StartPlace(_))
    }

    /// Whether the plan holds its place ([`StartPlan::hold`]).
    pub(crate) fn held(&self) -> bool {
        self.handle.is_some()
    }

    /// The Bubblewrap option that binds it: the home, the home SAM keeps
    /// for the app and SAM's own binds the sandbox cannot do without; every
    /// other grant may be left out (`-try`).
    pub(crate) fn op(&self) -> &'static str {
        let required = matches!(
            self.origin,
            Origin::Home | Origin::OwnHome | Origin::SamBind
        );
        match (required, self.writable) {
            (true, true) => "--bind",
            (true, false) => "--ro-bind",
            (false, true) => "--bind-try",
            (false, false) => "--ro-bind-try",
        }
    }
}

/// What a start's settings show the app of the computer's files, decided
/// once per start ([`StartPlan::decide`]), and, while the start is
/// prepared, SAM's open handle of each place it binds
/// ([`StartPlan::hold`]).
#[derive(Debug)]
pub struct StartPlan {
    mode: Mode,
    /// SAM's own folders in this start ([`crate::sams_folders`]), once:
    /// both hidings of SAM's folders read this one list.
    pub(crate) sams: Vec<PathBuf>,
    /// What this start adds to its permissions for the binds SAM makes
    /// where their links lead ([`crate::this_start_with`]), once.
    pub(crate) this_start: ThisStart,
    /// Each granted user folder, by its key: its access in this start
    /// ([`sam_core::places::user_folder_access`]) and where it is shown
    /// or why not ([`crate::user_dir_in`]), in the order of the keys.
    pub(crate) user_folders: Vec<(&'static str, Access, Result<PathBuf, NotShown>)>,
    /// The grants, by kind in the order the command binds them: the home
    /// or the home SAM keeps for the app, the user folders, the extra
    /// read-only folders, the extra writable folders, the files and folders
    /// opened with the app, SAM's own binds.
    pub(crate) grants: Vec<Grant>,
    /// The files and folders named on the command line that are shared,
    /// each writable or not ([`crate::opened_paths`]).
    pub(crate) opened: Vec<(PathBuf, bool)>,
    /// Those named but not shared, because files opened with the app are
    /// set to "No access" ([`crate::withheld_opened_paths`]).
    pub(crate) withheld: Vec<PathBuf>,
    /// Where the sandbox shows the computer's files by the permissions
    /// alone: the home, the user folders and the extra folders, each as
    /// decided. What the files opened with the app are judged against.
    pub(crate) base: Views,
    /// [`StartPlan::base`] with the files opened with the app and SAM's
    /// own binds: every grant, as the command mounts it.
    pub(crate) views: Views,
    /// Whether this start shows a start place writable
    /// ([`StartPlan::writes_start_places`]).
    writes_start_places: bool,
    /// SAM's handles of the grants it holds ([`StartPlan::hold`]).
    held: HeldPlaces,
}

impl StartPlan {
    /// Decides what the start of `ctx` shows of the computer's files, once:
    /// SAM's own folders, the user folders, the extra folders, the files
    /// and folders opened with the app (judged against no grant, against
    /// the grants without the extra writable folders, and against every
    /// grant, as three named steps, so that each keeps the answer it gave),
    /// SAM's own binds, and whether the start shows a start place writable.
    /// Nothing is opened, made or held here ([`StartPlan::hold`]).
    pub fn decide(ctx: &LaunchContext, mode: Mode) -> StartPlan {
        #[cfg(test)]
        DECIDED.with(|n| n.set(n.get() + 1));
        let p = &ctx.permissions;
        let h = &ctx.host;
        let fsp = &p.filesystem;
        let home = &h.home;
        let sams = crate::sams_folders(ctx);
        let this = crate::this_start_with(ctx, &sams);
        let user_folders: Vec<(&'static str, Access, Result<PathBuf, NotShown>)> = XDG_DIR_KEYS
            .iter()
            .filter(|k| fsp.xdg_access(k).is_granted())
            .map(|k| {
                (
                    *k,
                    user_folder_access(p, h, k),
                    crate::user_dir_in(ctx, k, &sams, &this),
                )
            })
            .collect();
        let reads: Vec<Grant> = fsp
            .custom_read
            .iter()
            .map(|c| {
                let mut g = Grant::new(Origin::ExtraRead, c, crate::grant_path(c), home);
                g.named = expand_home(c);
                if let Some(why) = crate::read_grant_left_out_with(ctx, c, &this) {
                    g.why = Why::LeftOut(why);
                }
                g
            })
            .collect();
        // The home, the user folders and the extra read-only folders. Each
        // user folder at the access the start shows it at: two set to one
        // place at different access are both read-only, as mounted. Never
        // an extra folder SAM leaves out: its place is not shown.
        let mut without_writes = Views { grants: Vec::new() };
        if fsp.home {
            without_writes
                .grants
                .push((home.clone(), fsp.home_access == Access::Rw));
        }
        for (_, acc, shown) in &user_folders {
            if let Ok(d) = shown {
                without_writes.grants.push((d.clone(), *acc == Access::Rw));
            }
        }
        for g in reads.iter().filter(|g| g.bound()) {
            without_writes.grants.push((g.source.clone(), false));
        }
        let writes = extra_writes(ctx, &without_writes, &sams, &this);
        // The views of the permissions, with the extra writable folders as
        // decided: one in a start place counts read-only, and one below a
        // folder the app can already change not at all, exactly as mounted.
        let mut base = without_writes;
        for g in &writes {
            match g.why {
                Why::Granted => base.grants.push((g.source.clone(), true)),
                Why::StartPlace(_) => base.grants.push((g.source.clone(), false)),
                _ => {}
            }
        }
        let opened = crate::opened_paths_in(ctx, &base, &sams);
        let withheld = crate::withheld_opened_paths_in(ctx, &base, &sams);
        let mut views = base.clone();
        views.grants.extend(opened.iter().cloned());
        for (_, sb, rw) in &ctx.extra_binds {
            views.grants.push((sb.clone(), *rw));
        }
        let writes_start_places = crate::watched_places(p, home)
            .iter()
            .any(|rel| crate::shown_writable(&base, &home.join(rel)));
        let mut grants = Vec::new();
        if fsp.home {
            let mut g = Grant::new(Origin::Home, "", home.clone(), home);
            g.writable = fsp.home_access == Access::Rw;
            grants.push(g);
            grants.extend(user_folders_in_the_home(ctx, &user_folders, &views));
        } else {
            if p.advanced.persistent_home {
                let own = &ctx.private_home;
                let mut g = Grant::new(Origin::OwnHome, "", own.clone(), own);
                g.dest = home.clone();
                g.writable = true;
                grants.push(g);
            }
            grants.extend(user_folders_alone(ctx, &user_folders));
        }
        grants.extend(reads);
        grants.extend(writes);
        for (o, rw) in &opened {
            let mut g = Grant::new(Origin::Opened, "", o.clone(), home);
            g.writable = *rw;
            grants.push(g);
        }
        for (host_p, sb, rw) in &ctx.extra_binds {
            let mut g = Grant::new(Origin::SamBind, "", host_p.clone(), host_p);
            g.dest = sb.clone();
            g.writable = *rw;
            grants.push(g);
        }
        StartPlan {
            mode,
            sams,
            this_start: this,
            user_folders,
            grants,
            opened,
            withheld,
            base,
            views,
            writes_start_places,
            held: HeldPlaces::default(),
        }
    }

    /// Whether the start only shows its command ([`Mode::Look`]) or runs
    /// ([`Mode::Hold`]).
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether this start shows a place that makes the computer run
    /// something (a start file, a menu entry, the folders above them, a
    /// key folder the app was not given) writable, through any grant: the
    /// whole home, a user folder, an extra folder, or a link to one of
    /// them. The one answer to "can this start write the home's start
    /// places", for making the missing ones before the start, for the
    /// shared record of the home and for looking again after it (audit
    /// D-M3: only grants of the whole home counted, so a writable
    /// `~/.config` let an app create `~/.config/autostart` and nobody
    /// looked). Decided once: asked again by each part, a link changed in
    /// between gave a watch without a shared record.
    pub fn writes_start_places(&self) -> bool {
        self.writes_start_places
    }

    /// Opens each place the start binds that is there now, as its decision
    /// accepted it (below the home, the home SAM keeps for the app or
    /// SAM's own folder of a bind, the links that hold that place count as
    /// its real place, and below that real place no link at all), and
    /// keeps the handle until the start's command is built
    /// ([`StartPlan::release`]). The build binds the place from a copy of
    /// that handle and never walks its path again, so SAM's helper checks
    /// the very file or folder opened here, as the decision judged it: one
    /// swapped for another after that, also for a real folder of the same
    /// name, ends the start. A place that cannot be opened now (not there yet, a link
    /// on its way) keeps the rule of the binds SAM checks: the build looks
    /// for it when it binds it, since the start's preparation may make it
    /// (an extra writable `~/.config` on a fresh home), and a link there
    /// then stops the start. One SAM cannot open because it may open no
    /// more files stops the start when the command is built, rather than
    /// being bound without its hold: the launcher makes room for the places
    /// of the start before the plan holds them (`places_to_check`). Only
    /// for a start ([`Mode::Hold`]); a look holds nothing. Asked again, it
    /// holds nothing more.
    pub fn hold(&mut self) {
        if self.mode != Mode::Hold || !self.held.is_empty() {
            return;
        }
        let mut handles = Vec::new();
        for g in &mut self.grants {
            if !g.bound() || g.source.to_str().is_none() || g.dest.to_str().is_none() {
                continue;
            }
            match crate::open_judged(&crate::judged_place(&g.source, &g.accepted)) {
                Ok(h) => {
                    g.handle = Some(handles.len());
                    handles.push(h);
                }
                Err(e) if matches!(e.raw_os_error(), Some(EMFILE | ENFILE)) => {
                    g.unheld = e.raw_os_error();
                }
                Err(_) => {}
            }
        }
        self.held = HeldPlaces::new(handles);
    }

    /// Gives the handles back once the start's command is built: the
    /// command holds its own copy of each place SAM's helper checks, which
    /// the launcher gives back after the helper's report or at the start.
    pub fn release(&mut self) {
        self.held = HeldPlaces::default();
        for g in &mut self.grants {
            g.handle = None;
            g.unheld = None;
        }
    }

    /// How many places the plan holds now.
    pub fn holds(&self) -> usize {
        self.held.len()
    }

    /// A copy of the plan's own handle of the grant `g`, where the plan
    /// holds one ([`StartPlan::hold`]).
    pub(crate) fn handle_of(&self, g: &Grant) -> Option<std::io::Result<std::os::fd::OwnedFd>> {
        let i = g.handle?;
        Some(
            self.held
                .get(i)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
                .and_then(|fd| fd.try_clone_to_owned()),
        )
    }

    /// The grants from `origin`, in their order.
    pub(crate) fn grants_from(&self, origin: Origin) -> impl Iterator<Item = &Grant> {
        self.grants.iter().filter(move |g| g.origin == origin)
    }

    /// The user folders the plan binds or names, in the order of the keys.
    pub(crate) fn user_folder_grants(&self) -> impl Iterator<Item = (&'static str, &Grant)> {
        self.grants.iter().filter_map(|g| match g.origin {
            Origin::UserFolder(key) => Some((key, g)),
            _ => None,
        })
    }
}

/// The extra writable folders of a start (`filesystem.custom_write`), each
/// decided once, on the path it binds: the views and the mounts take this
/// one answer. Resolved again for each, an app running alongside could
/// turn the folder into a link to a start place in between, so the check
/// saw an ordinary folder and Bubblewrap bound the start place writable
/// (independent review of decision 9). `without_writes`: the home, the
/// user folders and the extra read-only folders as decided.
fn extra_writes(
    ctx: &LaunchContext,
    without_writes: &Views,
    sams: &[PathBuf],
    this: &ThisStart,
) -> Vec<Grant> {
    let p = &ctx.permissions;
    let home = &ctx.host.home;
    let found: Vec<(String, PathBuf, Option<StartPlaceGrant>)> = p
        .filesystem
        .custom_write
        .iter()
        .map(|c| {
            let written = expand_home(c);
            let bound = resolve(&written);
            let place = start_place_of_bound_write_grant(&written, &bound, home);
            (c.clone(), bound, place)
        })
        .collect();
    // What the app can change: every grant, a write grant left out below
    // too (what lies below it lies below the writable folder above it as
    // well), and the folders named on the command line, worked out
    // without the extra writable folders (independent review of decision
    // 9: `app ~/work` with writable opened files and a grant of
    // `~/work/a/proj` was missed).
    let all = {
        let mut v = without_writes.clone();
        let opened = crate::opened_paths_in(ctx, &v, sams);
        for (_, bound, place) in &found {
            v.grants.push((bound.clone(), place.is_none()));
        }
        v.grants.extend(opened);
        v
    };
    let app_can_change = |d: &std::path::Path| {
        crate::shown_writable(&all, d)
            || sam_core::places::inside_sams_folders(d, sams)
            || ctx
                .extra_binds
                .iter()
                .any(|(h, _, rw)| *rw && d.starts_with(resolve(h)))
    };
    found
        .into_iter()
        .map(|(written, bound, place)| {
            // One answer for the sandbox and its check (independent review
            // of decision 9: the check missed SAM's folders kept elsewhere).
            let why = if let Some(why) =
                linked_place_left_out(p, &ctx.host, &expand_home(&written), true, this)
            {
                Why::LeftOut(why)
            } else if write_grant_in_sams_folders(&bound, place.as_ref(), sams, home) {
                Why::InsideSam
            } else if let Some(place) = place {
                Why::StartPlace(place)
            } else if let Some(folder) = bound.parent().filter(|a| app_can_change(a)) {
                // Judged on the folder right above it, as the deepest grant
                // there shows it: below a read-only grant inside a writable
                // one (`~/Documents/proj` with Documents read-only under the
                // writable home), the app cannot change the way: the
                // read-only grant is a mount of its own it cannot rename,
                // and the folders above it that the app can change are
                // pinned (`Section::home`), so the folder is bound writable
                // after it. Judged on any folder above, it was left out,
                // read-only under that grant, while the start said the app
                // could already change it and the sandbox check expected
                // it writable.
                Why::Below(folder.to_path_buf())
            } else {
                Why::Granted
            };
            let mut g = Grant::new(Origin::ExtraWrite, &written, bound, home);
            g.named = expand_home(&written);
            g.writable = why == Why::Granted;
            g.why = why;
            g
        })
        .collect()
}

/// The user folders a start with the whole home binds or names, in the
/// order of the keys: each granted one at its own access, as the switch
/// says and as the views record it, wherever the home does not already
/// show it at exactly that access: writable in a read-only home
/// (regression: it stayed read-only), read-only in a writable home
/// (finding R63: a start file kept as a link into a "read-only" Documents
/// stayed writable through the home, and no lock reached it), and outside
/// the home at all (`XDG_DOCUMENTS_DIR=/data/Documents` was not shown).
/// One that is missing, or that would show more than a user folder, is
/// seen through the home where it lies in it, at the home's access, as
/// before, without a note; one refused for another reason is named.
fn user_folders_in_the_home(
    ctx: &LaunchContext,
    user_folders: &[(&'static str, Access, Result<PathBuf, NotShown>)],
    views: &Views,
) -> Vec<Grant> {
    let h = &ctx.host;
    let home = &h.home;
    let fsp = &ctx.permissions.filesystem;
    let mut out = Vec::new();
    for (i, (key, acc, shown)) in user_folders.iter().enumerate() {
        let real = match shown {
            Ok(real) => real,
            Err(NotShown::Missing | NotShown::Refused(_)) => continue,
            Err(why) => {
                let mut g = Grant::new(Origin::UserFolder(key), "", PathBuf::new(), home);
                g.writable = fsp.xdg_access(key) == Access::Rw;
                g.why = Why::NotShown(why.clone());
                out.push(g);
                continue;
            }
        };
        // Two user folders at one place (Music read and write, Pictures
        // read-only, both `~/Media`) take the stricter access, as the views
        // record it and the sandbox check expects it
        // ([`sam_core::places::user_folder_access`]), and are mounted once,
        // for the last of them. Judged one by one against the home, the
        // read-only one was mounted and the writable one left to the home,
        // so the folder was read-only while the views said writable.
        if user_folders[i + 1..]
            .iter()
            .any(|(_, _, later)| later.as_ref() == Ok(real))
        {
            continue;
        }
        let rw = *acc == Access::Rw;
        if crate::home_shows_exactly(views, home, real, rw) {
            continue;
        }
        let mut g = Grant::new(Origin::UserFolder(key), "", real.clone(), home);
        g.writable = rw;
        // A link where the app looks for it when that is a link outside
        // the home; one in the home is shown with it.
        g.link_at = h
            .xdg_dir(key)
            .filter(|d| *d != real.as_path() && !d.starts_with(home))
            .map(std::path::Path::to_path_buf);
        if let Some(d) = h.xdg_dir(key) {
            g.named = d.to_path_buf();
        }
        out.push(g);
    }
    out
}

/// The user folders a start without the whole home binds or names, in the
/// order of the keys: each granted one that is there, at its real place
/// and at its access (two at one place both at the stricter one), and a
/// link where the app looks for it when that is a link on the computer;
/// each other one named.
fn user_folders_alone(
    ctx: &LaunchContext,
    user_folders: &[(&'static str, Access, Result<PathBuf, NotShown>)],
) -> Vec<Grant> {
    let h = &ctx.host;
    let fsp = &ctx.permissions.filesystem;
    let mut out = Vec::new();
    for (key, acc, shown) in user_folders {
        let there = shown.clone().and_then(|r| {
            if r.exists() {
                Ok(r)
            } else {
                Err(NotShown::Missing)
            }
        });
        let mut g = Grant::new(Origin::UserFolder(key), "", PathBuf::new(), &h.home);
        match there {
            Ok(real) => {
                g.writable = *acc == Access::Rw;
                g.link_at = h
                    .xdg_dir(key)
                    .filter(|d| *d != real.as_path())
                    .map(std::path::Path::to_path_buf);
                g.named = h
                    .xdg_dir(key)
                    .map_or_else(|| real.clone(), std::path::Path::to_path_buf);
                g.dest = real.clone();
                g.source = real;
            }
            Err(why) => {
                g.writable = fsp.xdg_access(key) == Access::Rw;
                g.why = Why::NotShown(why);
            }
        }
        out.push(g);
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
    use super::*;
    use crate::{Bubblewrap, HomeWatch};
    use sam_core::permissions::PermissionSet;
    use sam_core::place_check::{Expect, Mismatch};
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    /// A scratch folder beside the test program, outside `/tmp`, where a
    /// grant would count as a place programs outside the sandbox listen.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("plan-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = fs::canonicalize(t.path()).unwrap();
        assert!(!real.starts_with("/tmp"), "{}", real.display());
        (t, real)
    }

    /// A start with `home` as the home and no user folders, the AppImage
    /// file or the app's own home kept between starts.
    fn start_in(home: &Path) -> LaunchContext {
        let mut c = sam_core::sandbox::sample_context();
        c.host.home = home.to_path_buf();
        c.host.xdg_dirs.clear();
        c.owd = home.to_path_buf();
        c.private_home = home.with_file_name("own-home-not-made");
        c.appimage = None;
        c.permissions = PermissionSet::strict_gui();
        c
    }

    /// The device and inode of `p`, without following a link there.
    fn id(p: &Path) -> (u64, u64) {
        let m = fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    /// How many plans this thread decided since `start`.
    fn decided_since(start: usize) -> usize {
        DECIDED.with(|n| n.get()) - start
    }

    /// A start's command takes each grant as the plan decided it and holds
    /// it, never deciding or walking its path again. Decided, the grant's
    /// folder is swapped for another real folder of the same name before
    /// the command is built: the record SAM's helper checks names the folder
    /// the decision judged, so the helper finds another folder there and the
    /// start ends, and no second plan was decided. Built from a plan that
    /// does not hold the place (a preview), the record takes what is there
    /// when the command is built, as every place the preparation may make.
    #[test]
    fn build_takes_the_plans_ids_and_never_decides_again() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let proj = root.join("work/proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_write = vec![proj.to_string_lossy().into_owned()];
        let first = DECIDED.with(|n| n.get());
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        assert!(plan.holds() >= 1, "the grant is held");
        let judged = id(&proj);
        // A second program swaps the folder for another one of that name.
        fs::rename(&proj, root.join("work/proj.away")).unwrap();
        fs::create_dir(&proj).unwrap();
        assert_ne!(id(&proj), judged);
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert_eq!(decided_since(first), 1, "the build decided nothing again");
        let p = proj.to_string_lossy().into_owned();
        assert!(
            cmd.args.windows(3).any(|w| w == ["--bind-try", &p, &p]),
            "{:?}",
            cmd.args
        );
        let rec = cmd.checked_places.iter().find(|r| r.at == proj).unwrap();
        assert_eq!(
            rec.expect,
            Expect::MountOf {
                dev: judged.0,
                ino: judged.1
            },
            "the record carries the identity SAM took at its decision"
        );
        match sam_core::place_check::check(&proj, &rec.expect) {
            Err(Mismatch::Other { dev, ino }) => assert_eq!((dev, ino), id(&proj)),
            other => panic!("SAM's helper must find another folder there: {other:?}"),
        }
        plan.release();
        assert_eq!(plan.holds(), 0);
        // A plan that holds nothing: the place as the build finds it.
        let look = StartPlan::decide(&c, Mode::Look);
        let cmd = Bubblewrap.build_from(&c, &look).unwrap();
        let rec = cmd.checked_places.iter().find(|r| r.at == proj).unwrap();
        let now = id(&proj);
        assert_eq!(
            rec.expect,
            Expect::MountOf {
                dev: now.0,
                ino: now.1
            }
        );
    }

    /// One decision serves every step of a start: the count before the
    /// preparation, the preparation of the home, the home watch, the count
    /// after it and the command all read the one plan, and none decides
    /// again. The preparation still makes the missing start places of a
    /// start that shows them writable, and the watch is taken.
    #[test]
    fn one_decision_serves_every_step_of_a_start() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Rw;
        let first = DECIDED.with(|n| n.get());
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        let before = crate::places_to_check(&c, &plan);
        plan.hold();
        crate::prepare_home_protection_alongside(&c, &plan, &[]).unwrap();
        let watch = HomeWatch::before_alongside(&c, &plan, &[]);
        let after = crate::places_to_check(&c, &plan);
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert_eq!(decided_since(first), 1, "decided once");
        assert!(plan.writes_start_places());
        assert!(home.join(".config/autostart").is_dir(), "made and locked");
        assert!(watch.is_some(), "the home is watched");
        assert!(
            after > before,
            "{after} after the preparation, {before} before"
        );
        assert!(!cmd.checked_places.is_empty());
    }

    /// A plan that only looks (`sam-jail command`, the app page) makes
    /// nothing in the home: no start place, no start file and no empty file
    /// at a name of SAM's programs beside the running one, where a start
    /// with the same settings makes them. It still stops at a link at a name
    /// of SAM's programs, which it only reads, and makes nothing then
    /// either.
    #[test]
    fn a_look_plan_makes_nothing_in_the_home() {
        let (_t, root) = scratch();
        let files = |dir: &Path| -> Vec<PathBuf> {
            let mut out = Vec::new();
            let mut todo = vec![dir.to_path_buf()];
            while let Some(d) = todo.pop() {
                for e in fs::read_dir(&d).unwrap().flatten() {
                    if e.file_type().unwrap().is_dir() {
                        todo.push(e.path());
                    }
                    out.push(e.path());
                }
            }
            out.sort();
            out
        };
        let start = |home: &Path| {
            fs::create_dir_all(home.join("bin")).unwrap();
            let mut c = start_in(home);
            c.permissions.filesystem.home = true;
            c.permissions.filesystem.home_access = Access::Rw;
            c.sam_program_folder = Some(home.join("bin"));
            c
        };
        let home = root.join("home");
        let c = start(&home);
        let made_before = files(&home);
        let look = StartPlan::decide(&c, Mode::Look);
        assert!(look.writes_start_places(), "the start would make them");
        crate::prepare_home_protection_alongside(&c, &look, &[]).unwrap();
        assert_eq!(files(&home), made_before, "nothing made by a look");
        // A start with the same settings makes them.
        crate::prepare_home_protection_alongside(&c, &StartPlan::decide(&c, Mode::Hold), &[])
            .unwrap();
        assert!(home.join(".config/autostart").is_dir());
        assert!(home.join(".bashrc").is_file());
        let name = sam_core::util::own_program_names()[1];
        assert!(home.join("bin").join(name).is_file());
        // A link at a name of SAM's programs stops a look as a start.
        let other = root.join("other");
        let c = start(&other);
        std::os::unix::fs::symlink("elsewhere", other.join("bin").join(name)).unwrap();
        let made_before = files(&other);
        let stop =
            crate::prepare_home_protection_alongside(&c, &StartPlan::decide(&c, Mode::Look), &[])
                .unwrap_err();
        let changed = stop
            .downcast_ref::<sam_core::error::ChangedPlace>()
            .unwrap();
        assert!(changed.program_name, "{stop:#}");
        assert_eq!(changed.place, other.join("bin").join(name));
        assert_eq!(files(&other), made_before, "nothing made by a look");
    }

    /// A place the plan could not hold although it was there, because SAM
    /// could open no more files, is never bound without its hold: the
    /// build stops, naming it and the reason, where another place SAM
    /// holds is bound.
    #[test]
    fn a_place_the_plan_could_not_hold_stops_the_build() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let proj = root.join("work/proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_write = vec![proj.to_string_lossy().into_owned()];
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        assert!(
            Bubblewrap.build_from(&c, &plan).is_ok(),
            "held, it is bound"
        );
        let g = plan.grants.iter_mut().find(|g| g.source == proj).unwrap();
        g.handle = None;
        g.unheld = Some(EMFILE);
        let why = format!("{:#}", Bubblewrap.build_from(&c, &plan).unwrap_err());
        assert!(why.contains("proj"), "{why}");
        assert!(
            why.contains(&std::io::Error::from_raw_os_error(EMFILE).to_string()),
            "{why}"
        );
    }

    /// A grant the plan holds that has no name left by the time the command
    /// is built (deleted since SAM decided) is not bound, and the start
    /// names it as one that was not there; a plan that only looks holds
    /// nothing.
    #[test]
    fn a_grant_gone_since_the_decision_is_not_bound_and_named() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let proj = root.join("work/proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();
        let mut c = start_in(&home);
        let written = proj.to_string_lossy().into_owned();
        c.permissions.filesystem.custom_write = vec![written.clone()];
        let mut look = StartPlan::decide(&c, Mode::Look);
        look.hold();
        assert_eq!(look.holds(), 0, "a look holds nothing");
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        fs::remove_dir(&proj).unwrap();
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert!(!cmd.args.contains(&written), "{:?}", cmd.args);
        assert!(!cmd.checked_places.iter().any(|r| r.at == proj));
        assert!(
            cmd.notes.contains(&crate::not_there_note(&written)),
            "{:?}",
            cmd.notes
        );
    }

    /// A place the plan holds that another program removes and makes again
    /// at its name after SAM decided is a place that changed: the start
    /// stops, naming it, and offers only to try again. Left out instead, a
    /// read-only Documents in a writable home lost its read-only bind, and
    /// the app wrote the new folder through the home.
    #[test]
    fn a_grant_removed_and_made_again_after_the_decision_stops_the_start() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let docs = home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        let mut c = start_in(&home);
        c.host.xdg_dirs.insert("documents".into(), docs.clone());
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Rw;
        c.permissions.filesystem.documents = Access::Ro;
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        // The control: as decided, it is bound read-only.
        let d = docs.to_string_lossy().into_owned();
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert!(
            cmd.args.windows(3).any(|w| w == ["--ro-bind-try", &d, &d]),
            "{:?}",
            cmd.args
        );
        // Removed and made again.
        fs::remove_dir(&docs).unwrap();
        fs::create_dir(&docs).unwrap();
        let e = Bubblewrap.build_from(&c, &plan).unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, docs);
        assert!(stop.message.contains("Try again"), "{}", stop.message);
        assert!(stop.own_link.is_none());
    }

    /// A grant the sandbox cannot do without (here the whole home), held by
    /// the plan and removed and made again at its name after SAM opened it,
    /// stops the start before the sandbox is built, naming it, as an
    /// optional grant does. Bound by its path instead, only SAM's helper
    /// would have stopped the start, inside the finished sandbox.
    #[test]
    fn a_required_grant_removed_and_made_again_stops_the_start() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Rw;
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        // The control: as decided, it is bound.
        let h = home.to_string_lossy().into_owned();
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert!(
            cmd.args.windows(3).any(|w| w == ["--bind", &h, &h]),
            "{:?}",
            cmd.args
        );
        // Removed and made again.
        fs::remove_dir_all(&home).unwrap();
        fs::create_dir(&home).unwrap();
        let e = Bubblewrap.build_from(&c, &plan).unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, home);
        assert!(stop.message.contains("Try again"), "{}", stop.message);
    }

    /// On a file system that counts no links for a live place (some FUSE
    /// file systems may), a place still at its name is bound and recorded
    /// as any other, read-only where granted read-only, whether the plan
    /// holds it or SAM opens it when it binds it, with no note that it was
    /// not there; only another folder at that name stops the start. Taken
    /// for a swap by its link count alone, every start there stopped; left
    /// out, a read-only Documents in a writable home was writable there.
    #[test]
    fn a_place_still_at_its_name_is_bound_where_no_links_are_counted() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let docs = home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        let mut c = start_in(&home);
        c.host.xdg_dirs.insert("documents".into(), docs.clone());
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Rw;
        c.permissions.filesystem.documents = Access::Ro;
        let mut held = StartPlan::decide(&c, Mode::Hold);
        held.hold();
        assert!(
            held.user_folder_grants().any(|(_, g)| g.held()),
            "the plan holds Documents"
        );
        let unheld = StartPlan::decide(&c, Mode::Hold);
        crate::LINKS_REPORTED.with(|n| n.set(Some(0)));
        let built = [
            Bubblewrap.build_from(&c, &held),
            Bubblewrap.build_from(&c, &unheld),
        ];
        fs::remove_dir(&docs).unwrap();
        fs::create_dir(&docs).unwrap();
        let other = Bubblewrap.build_from(&c, &held);
        crate::LINKS_REPORTED.with(|n| n.set(None));
        let d = docs.to_string_lossy().into_owned();
        for cmd in built {
            let cmd = cmd.unwrap_or_else(|e| panic!("the same folder stopped the start: {e:#}"));
            assert!(
                cmd.args.windows(3).any(|w| w == ["--ro-bind-try", &d, &d]),
                "{:?}",
                cmd.args
            );
            assert!(cmd.checked_places.iter().any(|r| r.at == docs));
            assert!(!cmd.notes.contains(&crate::not_there_note(&d)));
        }
        let e = other.unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, docs);
    }
}
