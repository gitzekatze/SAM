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

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use sam_core::permissions::{Access, XDG_DIR_KEYS};
use sam_core::places::{
    linked_place_left_out, moved_folder, real_place, resolve, start_place_of_bound_write_grant,
    user_folder_access, write_grant_in_sams_folders, LeftOut, RealPlace, StartPlaceGrant,
    ThisStart,
};
use sam_core::sandbox::HeldPlaces;
use sam_core::util::expand_home;
use sam_core::LaunchContext;

use crate::{NotShown, Views, ESTALE};

// How often a plan was decided in this thread, for the tests that show a
// start decides once.
#[cfg(test)]
thread_local! {
    pub(crate) static DECIDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How often the top of the home was listed for "your files".
    pub(crate) static TOP_LISTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The mount table a test gives the plan in place of the launcher's
    /// own ([`mount_table_bytes`]), `Some(None)` for one that cannot be
    /// read: a test cannot mount anything.
    pub(crate) static MOUNT_TABLE: std::cell::RefCell<Option<Option<Vec<u8>>>> =
        const { std::cell::RefCell::new(None) };
}

/// The most entries a small folder may hold for SAM to rebuild it
/// ([`rebuilt_home`]); one with more keeps its covers. Each entry is one
/// more mount and one more held place: with Bubblewrap alone, to a shell's
/// first answer, 31 entries took 8 ms against 3 ms for one mount, 106
/// took 30 ms and 206 took 81 ms, so this keeps a rebuilt folder below
/// about a tenth of a second.
pub(crate) const REBUILT_FOLDER_LIMIT: usize = 200;

/// The mount points of the launcher's mount table
/// (`/proc/self/mountinfo`), read at most once per start and only from
/// that table: a place where something is mounted (a second drive, a
/// network folder, an automount point) is never opened or looked at here,
/// so that one whose server no longer answers cannot hold up the start.
/// Read as bytes: a mount point whose name is not valid text is a mount
/// point all the same.
struct MountTable {
    /// `None` where the table could not be read or understood.
    points: std::cell::OnceCell<Option<Vec<PathBuf>>>,
}

impl MountTable {
    fn new() -> MountTable {
        MountTable {
            points: std::cell::OnceCell::new(),
        }
    }

    /// The names in the folder `folder` (as named, or where it really is)
    /// at which something is mounted; `None` where the mount table could
    /// not be read or understood, so that SAM cannot tell: the caller then
    /// never takes that for "nothing is mounted there".
    fn names_in(&self, folder: &Path) -> Option<Vec<OsString>> {
        let real = resolve(folder);
        let points = self
            .points
            .get_or_init(|| mount_table_bytes().and_then(|t| mount_points_of(&t)))
            .as_ref()?;
        Some(
            points
                .iter()
                .filter(|p| p.parent().is_some_and(|d| d == folder || d == real))
                .filter_map(|p| p.file_name().map(OsString::from))
                .collect(),
        )
    }
}

/// The launcher's mount table as bytes, or the one a test gives
/// ([`MOUNT_TABLE`]); `None` where it cannot be read.
fn mount_table_bytes() -> Option<Vec<u8>> {
    #[cfg(test)]
    if let Some(t) = MOUNT_TABLE.with(|m| m.borrow().clone()) {
        return t;
    }
    fs::read("/proc/self/mountinfo").ok()
}

/// The mount points a mount table `table` lists (the fifth field of each
/// line, with the kernel's octal escapes for space, tab, new line and
/// backslash undone, whatever bytes the name holds); `None` where a line
/// has no fifth field or no line names a mount point, which no table of
/// the kernel does.
fn mount_points_of(table: &[u8]) -> Option<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStringExt;
    let mut points = Vec::new();
    for line in table.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
        let b = line.split(|c| *c == b' ').nth(4)?;
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let octal = b
                .get(i + 1..i + 4)
                .filter(|d| b[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
            match octal {
                Some(d) => {
                    let v = d.iter().fold(0u32, |n, c| n * 8 + u32::from(c - b'0'));
                    out.push(u8::try_from(v).unwrap_or(b'?'));
                    i += 4;
                }
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        points.push(PathBuf::from(OsString::from_vec(out)));
    }
    (!points.is_empty()).then_some(points)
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
    /// The home SAM keeps for the app between starts, shown at the home,
    /// or with the whole home's reading kind at its own place apart from
    /// the home ([`crate::reading_kind`]).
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
    /// A file SAM writes for the start into its runtime folder before the
    /// command is built ([`crate::write_identity_files`]), bound read-only
    /// as one of SAM's own binds and checked by SAM's helper: the copy of
    /// `user-dirs.dirs` in the app's own home with the whole home's
    /// reading kind ([`crate::reading_kind::user_dirs_text`]).
    SamFile,
    /// An entry at the top of the home that "your files"
    /// (`filesystem.files`) binds by itself, by its name: a folder or a
    /// file ([`top_of_the_home`]).
    Entry,
    /// The place outside the home where a link at the top of the home
    /// leads, which "your files" binds at its own place.
    EntryTarget,
    /// A file or folder of a folder SAM rebuilds for the whole home shown
    /// read-only (the top of the home, and each small folder that directly
    /// holds a place the start hides), bound read-only by itself, by its
    /// name ([`rebuilt_home`]).
    Rebuilt,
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
    /// An extra folder that leads somewhere else than where it led when
    /// the person granted it, or, where SAM had not remembered that, than
    /// where it is written (decision 7 of 2026-11-23): not bound, not held,
    /// whatever a later answer would have said, and the start stops before
    /// anything happens to the home ([`StartPlan::moved_folders`]).
    Moved(sam_core::model::MovedFolder),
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
    /// no more files (`EMFILE`, `ENFILE`), or an entry of "your files" is
    /// no folder or file now (`ESTALE`). The start stops at it.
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
    /// for the app and SAM's own binds and files the sandbox cannot do
    /// without; every other grant may be left out (`-try`).
    pub(crate) fn op(&self) -> &'static str {
        let required = matches!(
            self.origin,
            Origin::Home | Origin::OwnHome | Origin::SamBind | Origin::SamFile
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
    /// The home, as the app sees it.
    pub(crate) home: PathBuf,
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
    /// What "your files" shows at the top of the home besides its grants
    /// ([`top_of_the_home`]).
    pub(crate) top: Top,
    /// The whole home shown read-only, rebuilt ([`rebuilt_home`]); `None`
    /// for every other start.
    pub(crate) rebuilt: Option<Rebuilt>,
    /// Where the start shows the app's own home apart from the home: with
    /// the whole home's reading kind, `/run/sam/home`
    /// ([`crate::reading_kind::own_home_apart`]); `None` for every other
    /// start.
    pub(crate) own_home_at: Option<PathBuf>,
    /// SAM's handles of the grants it holds ([`StartPlan::hold`]).
    held: HeldPlaces,
}

/// What the whole home shown read-only shows besides its grants
/// ([`rebuilt_home`]), decided once with the plan.
#[derive(Debug, Default, Clone)]
pub(crate) struct Rebuilt {
    /// Each folder SAM rebuilds as an empty folder of the sandbox's own,
    /// made read-only after every mount below it: the home first, then the
    /// small folders by depth.
    pub(crate) folders: Vec<PathBuf>,
    /// Each link in a rebuilt folder, made anew as a link (`--symlink`):
    /// where, and its target as the link holds it.
    pub(crate) links: Vec<(PathBuf, PathBuf)>,
    /// The places this start hides that the rebuild leaves out, where no
    /// other grant shows anything at or below them: they are not there,
    /// so no cover goes over them.
    pub(crate) left_out: Vec<PathBuf>,
    /// What the start says: an entry it cannot show (a name that is not
    /// valid text).
    pub(crate) notes: Vec<String>,
}

/// The names at the top of the home, read once per start, the first time a
/// part of the plan asks ("your files", the rebuilt read-only home).
struct TopListing<'a> {
    /// Where the home really is read: on Fedora Atomic `/home` is a link to
    /// `/var/home`, and the names stay below the home as the app sees it.
    home: &'a Path,
    names: std::cell::OnceCell<Vec<OsString>>,
}

impl TopListing<'_> {
    /// Every name at the top of the home, sorted, also the hidden ones.
    fn names(&self) -> &[OsString] {
        self.names.get_or_init(|| {
            top_listed();
            let mut names: Vec<OsString> = fs::read_dir(self.home)
                .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
                .unwrap_or_default();
            names.sort();
            names
        })
    }
}

/// What "your files" (`filesystem.files`) does at the top of the home in a
/// start besides its grants, decided once with the plan
/// ([`top_of_the_home`]).
#[derive(Debug, Default, Clone)]
pub(crate) struct Top {
    /// Each link at the top made anew as a link in the sandbox's home
    /// (`--symlink`): where, and its target as the link holds it.
    pub(crate) links: Vec<(PathBuf, PathBuf)>,
    /// What the start says about the top: an entry left out or shown
    /// read-only and why, one the app's own home keeps from being shown,
    /// a link that leads to a place not shown.
    pub(crate) notes: Vec<String>,
    /// What the launcher clears in the app's own home before the start, so
    /// that the entry or the link can be made there: each name and what
    /// SAM found there ([`StartPlan::own_home_to_clear`]).
    pub(crate) clear: Vec<(OsString, OwnFound)>,
    /// The entries whose place Bubblewrap makes in the app's own home in
    /// this start because nothing of their kind was there: SAM removes each
    /// after the run where it is still empty ([`StartPlan::own_home_leftovers`]).
    pub(crate) made: Vec<OsString>,
    /// The visible names at the top of the app's own home before the start.
    pub(crate) own_before: Vec<OsString>,
    /// No entry at the top is shown: a folder for other programs'
    /// settings, data, state or caches is the home itself or a folder above
    /// it ([`sam_core::places::TopRules::top_left_out`]).
    pub(crate) none_shown: bool,
    /// The hidden names at the top that are links, from the one listing of
    /// the top ([`sam_core::places::hidden_links_among`]).
    pub(crate) hidden_links: Vec<PathBuf>,
    /// Each note about a link at the top into the home that leads to a
    /// place no entry or user folder shows: where it stands in `notes`, and
    /// that place. The plan keeps it only where no other grant of the start
    /// shows the place either ([`StartPlan::decide`]).
    pub(crate) link_notes: Vec<(usize, PathBuf)>,
}

/// What SAM found in the app's own home, at the name of an entry or a link
/// "your files" shows, that the launcher clears before the start
/// ([`StartPlan::own_home_to_clear`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnFound {
    /// An empty folder where a file or a link is to be made: a leftover.
    EmptyFolder,
    /// An empty file where a folder or a link is to be made: a leftover.
    EmptyFile,
    /// A link with this target where SAM makes a link with another one: its
    /// own from an earlier start, whose target the person changed since.
    Link(PathBuf),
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
        let mut this = crate::this_start_with(ctx, &sams);
        // The top of the home, listed here once for every part of the plan
        // that reads it ("your files", the rebuilt read-only home).
        let listing = TopListing {
            home,
            names: std::cell::OnceCell::new(),
        };
        // What is mounted where, from the mount table alone, read at most
        // once ("your files", the rebuilt read-only home).
        let mounts = MountTable::new();
        // "Your files": the top of the home, judged here once. The places
        // outside the home it shows writable where a link at the top leads
        // count as folders the app can change for every bind decided after
        // it.
        let (entries, mut top) = top_of_the_home(ctx, mode, &sams, &this, &listing, &mounts);
        this.writable.extend(
            entries
                .iter()
                .filter(|g| g.origin == Origin::EntryTarget && g.writable)
                .map(|g| g.source.clone()),
        );
        // The hidden settings kept elsewhere, from the one listing of the
        // top, for every rule of "your files" in this start.
        this.hidden_links = top.hidden_links.clone();
        // Each user folder set on its own, or shown by "your files" where it
        // is not ([`sam_core::permissions::FilesystemPerms::user_folder`]).
        let user_folders: Vec<(&'static str, Access, Result<PathBuf, NotShown>)> = XDG_DIR_KEYS
            .iter()
            .filter(|k| fsp.user_folder(k).is_granted())
            .map(|k| {
                (
                    *k,
                    user_folder_access(p, h, k, &this),
                    crate::user_dir_in(ctx, k, &sams, &this),
                )
            })
            .collect();
        // A user folder only "your files" grants that it shows read-only by
        // its rule (a start place or a hidden setting kept there) is named
        // as such an entry is, unless the whole home shows it as it is.
        let rules = sam_core::places::files_user_folder_rules(p, h, &this);
        for (k, acc, shown) in &user_folders {
            let Some((_, rule)) = rules.iter().find(|(r, _)| r == k) else {
                continue;
            };
            let dir = h.xdg_dir(k).unwrap_or(home.as_path());
            let as_the_home = fsp.home && {
                let real = resolve(dir);
                real.starts_with(home) || real.starts_with(resolve(home))
            };
            let read_only = matches!(
                rule,
                sam_core::places::TopEntry::ReadOnly { .. }
                    | sam_core::places::TopEntry::Setting { .. }
            );
            if read_only && shown.is_ok() && *acc == Access::Ro && !as_the_home {
                top.notes
                    .extend(sam_core::places::top_entry_note(dir, rule));
            }
        }
        // Each extra read-only folder on the place it binds, from one look
        // that also says whether it was found ([`real_place`]). Right after
        // a link the start leaves out (which keeps its note), a folder that
        // leads elsewhere than where it led when the person granted it is
        // not bound (decision 7 of 2026-11-23), compared on that very
        // place: no second look at the link can see another one.
        let reads: Vec<Grant> = fsp
            .custom_read
            .iter()
            .map(|c| {
                let named = expand_home(c);
                let place = real_place(&named);
                let mut g = Grant::new(Origin::ExtraRead, c, place.resolved.clone(), home);
                if let Some(why) = crate::read_grant_left_out_with(ctx, c, &this) {
                    g.why = Why::LeftOut(why);
                } else if let Some(m) = moved_folder(
                    c,
                    &named,
                    false,
                    &place,
                    ctx.folder_places.get(c).map(String::as_str),
                    home,
                ) {
                    g.why = Why::Moved(m);
                }
                g.named = named;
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
        // The entries of "your files" at their access, before the extra
        // writable folders are decided: one below a writable entry is
        // already shown writable (`Why::Below`), and the pins, the locks,
        // SAM's program locks and whether the start shows a start place
        // writable all read them from the views.
        for g in &entries {
            without_writes.grants.push((g.source.clone(), g.writable));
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
        // A link at the top into a hidden place that another grant of this
        // start shows (an extra folder, SAM's own font and theme binds)
        // leads there: no note says the place is not shown.
        let own_places = sam_core::places::own_home_places(p);
        let real_home = resolve(home);
        let shown_elsewhere = |leads: &Path| {
            views.visible(leads)
                || own_places.iter().any(|rel| {
                    leads.starts_with(home.join(rel)) || leads.starts_with(real_home.join(rel))
                })
        };
        for (i, leads) in top.link_notes.iter().rev() {
            if shown_elsewhere(leads) && *i < top.notes.len() {
                top.notes.remove(*i);
            }
        }
        let writes_start_places = crate::watched_places(p, home)
            .iter()
            .any(|rel| crate::shown_writable(&base, &home.join(rel)));
        let in_the_home = if fsp.home {
            user_folders_in_the_home(ctx, &user_folders, &views)
        } else {
            Vec::new()
        };
        // The whole home shown read-only: its top, and each small folder
        // that directly holds a place this start hides, rebuilt from their
        // entries one by one, judged against every place another grant
        // mounts (where one does, it shows that place as it decided). A
        // start the rebuild cannot serve shows the home as one read-only
        // mount, as before, with its covers, and says why.
        let rebuilt = (fsp.home && fsp.home_access == Access::Ro).then(|| {
            let mounted: Vec<PathBuf> = entries
                .iter()
                .chain(&in_the_home)
                .chain(&reads)
                .chain(&writes)
                .filter(|g| g.bound())
                .map(|g| g.dest.clone())
                .chain(opened.iter().map(|(o, _)| o.clone()))
                .chain(ctx.extra_binds.iter().map(|(_, sb, _)| sb.clone()))
                .collect();
            rebuilt_home(ctx, &listing, &mounts, &views, &sams, &mounted)
        });
        let mut grants = Vec::new();
        let mut rebuilt_plan = None;
        let own_home_at = crate::reading_kind::own_home_apart(p);
        if fsp.home {
            match rebuilt {
                // Never the home as one mount: each entry by itself.
                Some(Ok((own, r))) => {
                    grants.extend(own);
                    rebuilt_plan = Some(r);
                }
                Some(Err(why)) => {
                    top.notes.push(why);
                    let mut g = Grant::new(Origin::Home, "", home.clone(), home);
                    g.writable = false;
                    grants.push(g);
                }
                None => {
                    let mut g = Grant::new(Origin::Home, "", home.clone(), home);
                    g.writable = fsp.home_access == Access::Rw;
                    grants.push(g);
                }
            }
            // The whole home's reading kind: the home SAM keeps for the app
            // at its own place apart from the home, writable, where `HOME`
            // leads ([`crate::reading_kind`]); without a home kept between
            // starts, an empty folder of the sandbox's own there instead.
            if let (Some(at), true) = (&own_home_at, p.advanced.persistent_home) {
                let own = &ctx.private_home;
                let mut g = Grant::new(Origin::OwnHome, "", own.clone(), own);
                g.dest = at.clone();
                g.writable = true;
                grants.push(g);
            }
            grants.extend(entries);
            grants.extend(in_the_home);
        } else {
            if p.advanced.persistent_home {
                let own = &ctx.private_home;
                let mut g = Grant::new(Origin::OwnHome, "", own.clone(), own);
                g.dest = home.clone();
                g.writable = true;
                grants.push(g);
            }
            // After the home SAM keeps for the app and before the user
            // folders: each user folder, extra folder or opened file at an
            // entry's place is bound after it and wins.
            grants.extend(entries);
            let folders = user_folders_alone(ctx, &user_folders);
            links_of_user_folders(ctx, mode, &folders, &mut top);
            grants.extend(folders);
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
        // SAM's copy of `user-dirs.dirs` in the app's own home of the
        // reading kind, read-only, written into the start's runtime folder
        // before the command is built ([`crate::write_identity_files`]).
        if let Some(at) = &own_home_at {
            let run = &ctx.runtime_dir;
            let mut g = Grant::new(
                Origin::SamFile,
                "",
                run.join(crate::reading_kind::USER_DIRS_FILE),
                run,
            );
            g.dest = crate::reading_kind::user_dirs_inside(at);
            grants.push(g);
        }
        StartPlan {
            mode,
            home: home.clone(),
            sams,
            this_start: this,
            user_folders,
            grants,
            opened,
            withheld,
            base,
            views,
            writes_start_places,
            top,
            rebuilt: rebuilt_plan,
            own_home_at,
            held: HeldPlaces::default(),
        }
    }

    /// The folders this start rebuilds for the whole home shown read-only
    /// ([`rebuilt_home`]), the home first: each an empty folder of the
    /// sandbox's own with its entries bound one by one, which the command
    /// makes read-only after every mount below it. None for every other
    /// start.
    pub fn rebuilt_folders(&self) -> &[PathBuf] {
        self.rebuilt.as_ref().map_or(&[], |r| r.folders.as_slice())
    }

    /// The places this start hides that its rebuilt read-only home leaves
    /// out and no other grant shows anything at or below: no cover goes
    /// there, since nothing is there.
    pub(crate) fn rebuilt_left_out(&self) -> &[PathBuf] {
        self.rebuilt.as_ref().map_or(&[], |r| r.left_out.as_slice())
    }

    /// What the launcher clears in the app's own home before a start that
    /// may change it ([`LaunchContext::only_start`]), each name at the top
    /// of that home with what SAM found there: an empty leftover of another
    /// kind where an entry of "your files" or a link is made, or a link of
    /// SAM's from an earlier start with another target. The launcher
    /// removes each below a handle of that home, never following a link,
    /// only while it is still exactly that; Bubblewrap then makes the
    /// right one. Empty for a plan that only looks.
    pub fn own_home_to_clear(&self) -> &[(OsString, OwnFound)] {
        match self.mode {
            Mode::Look => &[],
            Mode::Hold => &self.top.clear,
        }
    }

    /// The names of the entries of "your files" whose place Bubblewrap
    /// makes in the app's own home kept between starts in this start, where
    /// nothing of their kind was before it: after the run, the launcher
    /// removes each that is still an empty folder or an empty file, when
    /// no other start of the app runs.
    pub fn own_home_leftovers(&self) -> &[OsString] {
        &self.top.made
    }

    /// Whether "your files", where it is granted, shows the entries at the
    /// top of the home in this start: not where a folder for other
    /// programs' settings, data, state or caches is the home itself or a
    /// folder above it.
    pub fn shows_the_top(&self) -> bool {
        !self.top.none_shown
    }

    /// The visible names at the top of the app's own home before the start
    /// ("your files" with the home SAM keeps for the app between starts).
    pub fn own_home_before(&self) -> &[OsString] {
        &self.top.own_before
    }

    /// The names at the top of the home that this start mounts or makes a
    /// link at, as the app sees the home: what lies at them in the app's
    /// own home after the run comes from SAM, not from the app.
    pub fn places_made_at_the_top(&self) -> Vec<OsString> {
        let home = &self.home;
        let first = |p: &std::path::Path| match p.strip_prefix(home).ok()?.components().next() {
            Some(std::path::Component::Normal(n)) => Some(n.to_os_string()),
            _ => None,
        };
        let mut out: Vec<OsString> = Vec::new();
        let places = self
            .grants
            .iter()
            .filter(|g| g.origin != Origin::OwnHome)
            .flat_map(|g| [Some(g.dest.clone()), g.link_at.clone()])
            .flatten()
            .chain(self.top.links.iter().map(|(at, _)| at.clone()));
        for p in places {
            if let Some(n) = first(&p) {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        }
        out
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

    /// The extra folders this start found leading somewhere else than
    /// where they led when the person granted them (decision 7 of
    /// 2026-11-23), the read-only ones first, in the order of the
    /// settings: none of them is bound, and a start stops on them before
    /// anything happens to the home.
    pub fn moved_folders(&self) -> Vec<sam_core::model::MovedFolder> {
        self.grants
            .iter()
            .filter_map(|g| match &g.why {
                Why::Moved(m) => Some(m.clone()),
                _ => None,
            })
            .collect()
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
                // An entry of "your files", or where a link at the top leads,
                // was a folder or a file when the plan looked: anything else
                // held now (a named pipe or a socket another program put
                // there since) is never bound, and the start stops at it as
                // at a place that changed.
                Ok(h)
                    if matches!(g.origin, Origin::Entry | Origin::EntryTarget)
                        && !sam_core::place_check::metadata(&h)
                            .is_ok_and(|m| m.is_dir() || m.is_file()) =>
                {
                    g.unheld = Some(ESTALE);
                }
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

    /// Where the start shows the app's own home: apart from the home with
    /// the whole home's reading kind ([`StartPlan::own_home_at`]), else at
    /// the home itself. Where SAM's look at the places Bubblewrap makes in
    /// that home stops the start at a link (sam-runner's
    /// `refuse_planted_links`), for [`crate::reached_without_link`].
    pub(crate) fn own_home_place(&self) -> &std::path::Path {
        self.own_home_at.as_deref().unwrap_or(&self.home)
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
    // Each on the place it binds, from one look that also says whether it
    // was found ([`real_place`]), for the comparison with where it led when
    // the person granted it (decision 7 of 2026-11-23).
    let found: Vec<(String, PathBuf, Option<StartPlaceGrant>, RealPlace)> = p
        .filesystem
        .custom_write
        .iter()
        .map(|c| {
            let written = expand_home(c);
            let real = real_place(&written);
            let bound = real.resolved.clone();
            let place = start_place_of_bound_write_grant(&written, &bound, home);
            (c.clone(), bound, place, real)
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
        for (_, bound, place, _) in &found {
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
        .map(|(written, bound, place, real)| {
            // One answer for the sandbox and its check (independent review
            // of decision 9: the check missed SAM's folders kept elsewhere).
            // A folder that leads elsewhere than where it led when the
            // person granted it comes right after a link the start leaves
            // out and before every other answer: never shown read-only at
            // a start place it moved to, never bound (decision 7 of
            // 2026-11-23).
            let named = expand_home(&written);
            let why = if let Some(why) = linked_place_left_out(p, &ctx.host, &named, true, this) {
                Why::LeftOut(why)
            } else if let Some(m) = moved_folder(
                &written,
                &named,
                true,
                &real,
                ctx.folder_places.get(&written).map(String::as_str),
                home,
            ) {
                Why::Moved(m)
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
                g.writable = fsp.user_folder(key) == Access::Rw;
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
                g.writable = fsp.user_folder(key) == Access::Rw;
                g.why = Why::NotShown(why);
            }
        }
        out.push(g);
    }
    out
}

/// What lies in the app's own home kept between starts at a name where a
/// start makes a folder, a file or a link ([`own_at`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Own {
    /// Nothing: Bubblewrap makes it.
    Nothing,
    /// A folder or a file of the kind needed; `empty`: a leftover.
    Same { empty: bool },
    /// A link where a link is needed, with this target.
    Link(PathBuf),
    /// Something SAM may clear when no other start runs
    /// ([`StartPlan::own_home_to_clear`]).
    Clear(OwnFound),
    /// A link where a folder or a file is needed: the app's own, which SAM
    /// never binds anything at, since a bind there would follow the app's
    /// link.
    LinkOfTheApp,
    /// A folder (`true`) or a file of the app's own of the other kind, not
    /// empty, or anything else: kept as it is.
    Other(bool),
}

/// What is needed at a name in the app's own home ([`own_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    Folder,
    File,
    Link,
}

/// What the app's own home `own` holds at `name`, read without following a
/// link and without changing anything, for a start that makes a `want`
/// there (spec of "your files", the place check and a clash of kinds).
fn own_at(own: &Path, name: &std::ffi::OsStr, want: Want) -> Own {
    let at = own.join(name);
    let Ok(m) = fs::symlink_metadata(&at) else {
        return Own::Nothing;
    };
    let ft = m.file_type();
    let empty_folder = || ft.is_dir() && fs::read_dir(&at).is_ok_and(|mut d| d.next().is_none());
    let empty_file = || ft.is_file() && m.len() == 0;
    match want {
        Want::Folder if ft.is_dir() => Own::Same {
            empty: empty_folder(),
        },
        Want::File if ft.is_file() => Own::Same {
            empty: empty_file(),
        },
        Want::Link if ft.is_symlink() => match fs::read_link(&at) {
            Ok(t) => Own::Link(t),
            Err(_) => Own::Other(false),
        },
        _ if ft.is_symlink() => Own::LinkOfTheApp,
        _ if empty_folder() => Own::Clear(OwnFound::EmptyFolder),
        _ if empty_file() => Own::Clear(OwnFound::EmptyFile),
        _ => Own::Other(ft.is_dir()),
    }
}

/// The visible names at the top of the folder `dir`.
fn visible_names(dir: &Path) -> Vec<OsString> {
    let mut out: Vec<OsString> = fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    out.retain(|n| !n.to_string_lossy().starts_with('.'));
    out.sort();
    out
}

/// What "your files" (`filesystem.files`) shows at the top of the home in
/// the start of `ctx`, decided once per start: the top of the home is
/// listed once per start (`listing`, which the rebuilt read-only home
/// reads too; read where the home really is, each entry named under
/// the home as the app sees it: on Fedora Atomic `/home` is a link to
/// `/var/home`), and each name is judged by the one rule for an entry
/// ([`sam_core::places::TopRules`], with SAM's folders `sams`):
/// - a name that starts with a dot is never shown, nor anything else at
///   the top;
/// - the place of a user folder is left to the user folder's own code,
///   refusals included;
/// - a folder or a file is a grant of its own ([`Origin::Entry`]), at the
///   access "your files" sets, read-only where it is, holds or lies in a
///   start place or a folder above one, or holds a link on the way to one
///   (the rule for start places), or where it is or holds a hidden setting
///   kept there through a link at the top, and left out, with a note,
///   where it is, holds or lies in a password file or folder, a key
///   folder, a folder for other programs' settings, data, state or caches,
///   or SAM's folders, or holds a link on the way to one (the rule for
///   passwords, keys and SAM's folders);
/// - where such a settings folder is the home or a folder above it, no
///   entry and no link at the top is shown, with one note;
/// - a link is made anew as a link (`--symlink`), so it shows only what
///   the rule of where it leads shows; where it leads outside the home,
///   that place is a grant at its own place ([`Origin::EntryTarget`])
///   under the rules of an extra folder reached through a link
///   ([`sam_core::places::linked_place_left_out`]), the places such links
///   lead that this rule shows counting as writable for each other, at the
///   strictest
///   access of a user folder or extra folder set read-only there, and
///   never a system folder, the home or a folder above it, nor a place
///   that is, holds or lies in a guarded one;
/// - anything else (a socket, a named pipe, a device) is left out, with a
///   note.
///
/// With the whole home too, each entry is shown at the access "your files"
/// sets and the rest at the home's: an entry gets a grant only where its
/// access differs from the home's, and "your files" never adds access to an
/// entry the rules restrict, which stays as the whole home shows it, with
/// its covers and locks.
///
/// In the app's own home kept between starts, SAM first reads what lies at
/// each name, never following a link ([`own_at`]): an empty leftover of
/// another kind, or a link of SAM's own with another target, is cleared by
/// the launcher when this start holds the lock of that home alone and no
/// other start of the app runs ([`LaunchContext::only_start`]; a plan that
/// only looks changes nothing and shows the entry as such a start would);
/// anything else stays where it is, that entry is not shown, and the start
/// says why. The start fails over it only where that name changed after
/// this look and before the launcher cleared it.
fn top_of_the_home(
    ctx: &LaunchContext,
    mode: Mode,
    sams: &[PathBuf],
    this: &ThisStart,
    listing: &TopListing<'_>,
    mounts: &MountTable,
) -> (Vec<Grant>, Top) {
    use sam_core::places::{TopEntry, TopRules};
    let p = &ctx.permissions;
    let h = &ctx.host;
    let fsp = &p.filesystem;
    let home = &h.home;
    let mut grants: Vec<Grant> = Vec::new();
    let mut top = Top::default();
    if !fsp.files.is_granted() {
        return (grants, top);
    }
    let rw = fsp.files == Access::Rw;
    let whole = fsp.home;
    let home_rw = fsp.home_access == Access::Rw;
    let own = (!whole && p.advanced.persistent_home).then_some(&ctx.private_home);
    let may_change = mode == Mode::Look || ctx.only_start;
    // The one listing of the top of the home, which the rebuilt read-only
    // home reads too. A name where something is mounted (a second drive, a
    // network folder) is never opened or looked at: one whose server no
    // longer answers would hold up the start. Such an entry is not shown
    // by "your files"; the start says so below. No link is a mount point.
    // Where the mount table cannot be read, the entries are shown as
    // before, and the start says that SAM could not tell.
    let mounted = mounts.names_in(home).unwrap_or_else(|| {
        top.notes.push(sam_core::i18n::tr(
            "SAM could not read the system's mount table, so it cannot tell whether a drive or a network folder is mounted at the top of your home; it shows the entries there all the same, and one that does not answer can hold up the start.",
        ));
        Vec::new()
    });
    let (at_mounts, names): (Vec<OsString>, Vec<OsString>) = listing
        .names()
        .iter()
        .cloned()
        .partition(|n| mounted.contains(n));
    // Every hidden name at the top that is a link is a setting kept
    // somewhere else: an entry or a user folder that holds it is shown
    // read-only. From this one listing, for the whole start.
    let hidden = sam_core::places::hidden_links_among(home, &names);
    let rules = TopRules::for_host(h, sams).with_hidden_links(&hidden);
    top.hidden_links = hidden.clone();
    let real_home = resolve(home);
    let user_places: Vec<PathBuf> = XDG_DIR_KEYS
        .iter()
        .filter_map(|k| h.xdg_dir(k))
        .map(Path::to_path_buf)
        .collect();
    if let Some(own) = own {
        top.own_before = visible_names(own);
    }
    // A folder for other programs' settings, data, state or caches is the
    // home itself or a folder above it (`XDG_CONFIG_HOME=$HOME`): every
    // entry at the top may be another program's, so none is shown, nor
    // where a link there leads. The user folders keep their own rules.
    if let Some((var, at)) = rules.top_left_out() {
        if !whole {
            top.notes.push(sam_core::places::top_left_out_note(var, at));
        }
        top.none_shown = true;
        return (grants, top);
    }
    // Each place outside the home where a link at the top leads counts as
    // one the app can change for every other such link when "your files"
    // is read and write: with `~/A` a link to `/data/a` and `~/B` one to
    // `/data/a/sub`, the app could make `/data/a/sub` a link of its own
    // through `~/A`, and judged alone, `~/B` followed it. Only a place the
    // first pass shows counts: a refused one (`~/root` a link to `/`)
    // would count every folder as one the app can change.
    let mut this_all = this.clone();
    this_all.hidden_links = hidden;
    if rw {
        for name in names
            .iter()
            .filter(|n| !n.to_string_lossy().starts_with('.'))
        {
            let at = home.join(name);
            if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
                let leads = sam_core::places::follow(&at).leads;
                let outside = !(leads.starts_with(home) || leads.starts_with(&real_home));
                let shown = !sam_core::places::top_link_refused(&leads, home, &rules, sams);
                if outside && shown {
                    this_all.writable.push(leads);
                }
            }
        }
    }
    let this = &this_all;
    let read_only = if rw {
        read_only_grants(ctx, this)
    } else {
        Vec::new()
    };
    for name in at_mounts {
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let at = home.join(&name);
        if user_places
            .iter()
            .any(|d| *d == at || *d == real_home.join(&name))
        {
            continue;
        }
        // With the whole home, said only where "your files" would have
        // shown it at another access.
        if whole && rw == home_rw {
            continue;
        }
        let entry = tildify(&at);
        top.notes.push(if whole {
            sam_core::i18n::trf(
                "SAM shows {entry} only as your whole home shows it: something is mounted there (a drive or a network folder), and SAM does not open such a place by itself, so that one that does not answer cannot hold up the start.",
                &[("entry", &entry)],
            )
        } else {
            sam_core::i18n::trf(
                "SAM does not show {entry}: something is mounted there (a drive or a network folder), and SAM does not open such a place by itself, so that one that does not answer cannot hold up the start. Grant it as an extra folder if the app needs it.",
                &[("entry", &entry)],
            )
        });
    }
    for name in names {
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let at = home.join(&name);
        if user_places
            .iter()
            .any(|d| *d == at || *d == real_home.join(&name))
        {
            continue;
        }
        // Gone since the listing: nothing to show.
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        let entry = tildify(&at);
        if at.to_str().is_none() {
            if !whole {
                top.notes.push(sam_core::i18n::trf(
                    "SAM does not show {entry}: its name is not valid text, and the sandbox builder takes only text.",
                    &[("entry", &entry)],
                ));
            }
            continue;
        }
        let kind = meta.file_type();
        if kind.is_symlink() {
            top_link(
                ctx,
                mode,
                &at,
                &rules,
                sams,
                this,
                &read_only,
                own,
                &mut grants,
                &mut top,
            );
            continue;
        }
        if !(kind.is_dir() || kind.is_file()) {
            if !whole {
                top.notes.push(sam_core::i18n::trf(
                    "SAM does not show {entry}: it is not a folder, a file or a link.",
                    &[("entry", &entry)],
                ));
            }
            continue;
        }
        let rule = rules.entry(&name);
        let writable = match &rule {
            TopEntry::Shown => rw,
            // With the whole home, as the home shows it, with its covers
            // and locks.
            _ if whole => continue,
            TopEntry::ReadOnly { .. } | TopEntry::Setting { .. } => false,
            TopEntry::LeftOut { .. } => {
                top.notes
                    .extend(sam_core::places::top_entry_note(&at, &rule));
                continue;
            }
        };
        // The whole home shows it at exactly this access already.
        if whole && writable == home_rw {
            continue;
        }
        if let Some(own) = own {
            let want = if kind.is_dir() {
                Want::Folder
            } else {
                Want::File
            };
            match own_at(own, &name, want) {
                Own::Nothing => top.made.push(name.clone()),
                Own::Same { empty: true } => {}
                Own::Same { empty: false } => top.notes.push(sam_core::i18n::trf(
                    "The app's own {entry} in its home folder is covered by yours while it runs; what it holds is kept.",
                    &[("entry", &entry)],
                )),
                Own::Clear(found) if may_change => {
                    top.clear.push((name.clone(), found));
                    top.made.push(name.clone());
                }
                other => {
                    top.notes.push(not_shown_for_own(&entry, &other));
                    continue;
                }
            }
        }
        top.notes
            .extend(sam_core::places::top_entry_note(&at, &rule));
        let mut g = Grant::new(Origin::Entry, &entry, at, home);
        g.writable = writable;
        grants.push(g);
    }
    (grants, top)
}

/// Counts a listing of the top of the home, for the tests that show a
/// start lists it once ([`TOP_LISTED`]); nothing outside the tests.
#[cfg(test)]
fn top_listed() {
    TOP_LISTED.with(|n| n.set(n.get() + 1));
}

/// [`top_listed`] outside the tests.
#[cfg(not(test))]
fn top_listed() {}

/// What the start says about the entry `entry` that what the app's own
/// home holds at its name keeps from being shown ([`own_at`]).
fn not_shown_for_own(entry: &str, own: &Own) -> String {
    match own {
        Own::LinkOfTheApp => sam_core::i18n::trf(
            "{entry} is not shown: the app keeps a link of its own by that name.",
            &[("entry", &entry)],
        ),
        Own::Other(true) => sam_core::i18n::trf(
            "{entry} is not shown: the app keeps its own folder by that name.",
            &[("entry", &entry)],
        ),
        Own::Clear(_) | Own::Link(_) => sam_core::i18n::trf(
            "{entry} is not shown in this start: another start of the app runs, and SAM changes nothing in the app's own home folder while it does.",
            &[("entry", &entry)],
        ),
        _ => sam_core::i18n::trf(
            "{entry} is not shown: the app keeps its own file by that name.",
            &[("entry", &entry)],
        ),
    }
}

/// What the start says about a link SAM replaces in the app's own home:
/// its name and where it pointed, each safe to show, since the app may
/// have made that link ([`sam_core::util::display_safe`]). Only a start
/// that changes that home says it ([`Mode::Hold`]).
fn replaced_link_note(name: &std::ffi::OsStr, pointed: &Path) -> String {
    sam_core::i18n::trf(
        "SAM replaced the link {name} in the app's own home; it pointed to {target}.",
        &[
            (
                "name",
                &sam_core::util::display_safe(&name.to_string_lossy(), 80),
            ),
            (
                "target",
                &sam_core::util::display_safe(&pointed.to_string_lossy(), 200),
            ),
        ],
    )
}

/// A link at the top of the home (`at`) under "your files"
/// ([`top_of_the_home`]): made anew as a link in a home of the app's own,
/// with what the app's own home `own` holds at its name read first; where
/// it leads outside the home, that place bound at its own place under the
/// rules of an extra folder reached through a link, unless it is a system
/// folder, the home or a folder above it, or is, holds or lies in a
/// guarded place.
#[allow(clippy::too_many_arguments)]
fn top_link(
    ctx: &LaunchContext,
    mode: Mode,
    at: &Path,
    rules: &sam_core::places::TopRules,
    sams: &[PathBuf],
    this: &ThisStart,
    read_only: &[PathBuf],
    own: Option<&PathBuf>,
    grants: &mut Vec<Grant>,
    top: &mut Top,
) {
    use sam_core::places::{TopEntry, TopLinkTarget};
    let p = &ctx.permissions;
    let h = &ctx.host;
    let home = &h.home;
    let real_home = resolve(home);
    let whole = p.filesystem.home;
    let rw = p.filesystem.files == Access::Rw;
    let may_change = mode == Mode::Look || ctx.only_start;
    let entry = tildify(at);
    let Ok(target) = fs::read_link(at) else {
        return;
    };
    let leads = sam_core::places::follow(at).leads;
    let in_home = leads.starts_with(home) || leads.starts_with(&real_home);
    if !whole {
        if let (Some(own), Some(name)) = (own, at.file_name()) {
            match own_at(own, name, Want::Link) {
                Own::Nothing => {}
                Own::Link(t) if t == target => {}
                Own::Link(t) if may_change => {
                    if mode == Mode::Hold {
                        top.notes.push(replaced_link_note(name, &t));
                    }
                    top.clear.push((name.to_os_string(), OwnFound::Link(t)))
                }
                Own::Clear(found) if may_change => top.clear.push((name.to_os_string(), found)),
                other => {
                    top.notes.push(not_shown_for_own(&entry, &other));
                    return;
                }
            }
        }
        top.links.push((at.to_path_buf(), target));
        // Into the home: it shows what the entry or user folder it leads
        // into shows; into anything else, nothing.
        let shown_there = sam_core::places::visible_top_entry(h, &leads).is_some_and(|e| {
            e.file_name()
                .is_some_and(|n| !matches!(rules.entry(n), TopEntry::LeftOut { .. }))
        }) || XDG_DIR_KEYS.iter().any(|k| {
            h.xdg_dir(k)
                .is_some_and(|d| leads.starts_with(d) || leads.starts_with(resolve(d)))
        });
        // Kept only where no other grant of the start shows that place
        // either (an extra folder, SAM's font and theme binds): the plan
        // asks its views once they are decided.
        if in_home && !shown_there {
            top.link_notes.push((top.notes.len(), leads.clone()));
            top.notes.push(sam_core::i18n::trf(
                "{entry} leads to {place}, which SAM does not show this app. Grant that place as an extra folder if the app needs it.",
                &[("entry", &entry), ("place", &tildify(&leads))],
            ));
        }
    }
    // Where it leads, judged by the one rule the sandbox check reads too.
    match sam_core::places::top_link_target(p, h, at, &leads, rules, sams, this) {
        TopLinkTarget::Shown => {}
        TopLinkTarget::InHome | TopLinkTarget::Missing => return,
        TopLinkTarget::LeftOut(why) => {
            top.notes.push(sam_core::places::left_out_note(
                &entry,
                &why,
                sam_core::places::LeftOutPlace::Extra,
                rw,
            ));
            return;
        }
        TopLinkTarget::Refused => {
            top.notes.push(sam_core::i18n::trf(
                "SAM does not show where {entry} leads, {place}: it would show more than your files, or passwords, keys, start files or SAM's own folders.",
                &[("entry", &entry), ("place", &tildify(&leads))],
            ));
            return;
        }
    }
    // The strictest access of every grant that shows that place: a user
    // folder or an extra folder set read-only keeps it read-only, also one
    // folder deeper (Music read-only at `/data/Music` and `~/M` a link to
    // `/data/Music/Album` would otherwise bind the album writable, inside
    // the read-only Music).
    let read_only_around = rw && read_only.iter().any(|g| leads.starts_with(g));
    let mut g = Grant::new(Origin::EntryTarget, &entry, leads, home);
    g.named = at.to_path_buf();
    g.writable = rw && !read_only_around;
    grants.push(g);
}

/// The places the settings of `ctx` show read-only on their own, each where
/// it really is: each user folder shown read-only
/// ([`sam_core::places::user_folder_access`], with SAM's folders `sams`)
/// and each extra read-only folder. Judged from the settings, whether the
/// start binds them or not: a target of a link at the top that lies in one
/// is shown read-only ([`top_link`]), which never shows more.
fn read_only_grants(ctx: &LaunchContext, this: &ThisStart) -> Vec<PathBuf> {
    let p = &ctx.permissions;
    let h = &ctx.host;
    let mut out: Vec<PathBuf> = sam_core::places::user_folder_accesses(p, h, this)
        .into_iter()
        .filter(|(_, a)| *a == Access::Ro)
        .filter_map(|(k, _)| h.xdg_dir(k))
        .flat_map(|d| [d.to_path_buf(), resolve(d)])
        .collect();
    for c in &p.filesystem.custom_read {
        let named = expand_home(c);
        out.push(resolve(&named));
        out.push(named);
    }
    out
}

/// The whole home shown read-only, rebuilt (owner decision of 2026-12-01
/// on "your files": the read-only whole home gets the rebuilt top), as the
/// start of `ctx` shows it, decided once: the grants of its entries and
/// what the command makes besides them. Its places are judged against the
/// views `views`, SAM's folders `sams` and the places `mounted` that
/// another grant of the start mounts (a user folder, an extra folder, an
/// entry of "your files", a file opened with the app, a bind of SAM's).
///
/// Bound as one read-only mount, the home kept SAM's covers on the names
/// of the person's own folders, and a program outside the sandbox that
/// put a new file in place of a password file there (Git's credential
/// store saves `~/.git-credentials` by renaming a new file over it) took
/// the cover away with the old one until the app ended. Rebuilt, the names
/// lie in a folder of the sandbox's own that no program outside reaches:
/// - the top of the home becomes an empty folder of the sandbox's own,
///   with every entry of the real home's top bound read-only by itself
///   (a grant of its own, held and checked as every grant,
///   [`Origin::Rebuilt`]) and each link made anew as a link (`--symlink`);
/// - so does each small folder that directly holds a place this start
///   hides, by this rule: the folder that holds such a place where the app
///   reaches it (the place a link to it leads to, also a password file's
///   place by its name where nothing is there yet, so one made during the
///   run stays absent: `~/.cargo`, `~/.gem`, `~/.terraform.d`, `~/.var`,
///   `~/.config/git`, the folder a password file kept as a link really
///   lies in, also where the file the link names is not there yet, so one
///   Git's credential store makes there during the run stays absent),
///   unless that folder is the home's `.config` or `.local/share` or the
///   folder `XDG_CONFIG_HOME` or `XDG_DATA_HOME` names (hundreds of
///   entries each; they keep their covers), lies in a place this start
///   hides, is no folder now, lies at or below a place another grant
///   mounts (that grant shows it as it decided, and the rebuilt folder
///   would be made read-only over it), holds more than
///   [`REBUILT_FOLDER_LIMIT`] entries, or holds a place where something is
///   mounted (such a folder keeps its covers, as before);
/// - the places this start hides ([`crate::hidden_places`]: what its
///   covers hide today, and each password file and key folder by its
///   name) are left out of the rebuilt folders: they are not there, also
///   when a program outside replaces one or makes one while the app runs,
///   and in a namespace the app makes itself;
/// - every other place stays as before: the grants that win at their
///   place (user folders at their own access, extra folders, files opened
///   with the app, "your files"), the fonts and themes, the covers left in
///   `.config` and `.local/share`.
///
/// The cost: the rebuilt folders show their entries as they were when the
/// app started (a file saved there by renaming a new one over it keeps its
/// old content for the app, a new entry stays unseen until the next
/// start), and each entry is one more mount and one more held place.
/// Inside every other entry bound whole, everything stays live. Nothing is
/// made or changed here: the plan only reads (also for a plan that only
/// looks).
///
/// `Err` with what the start says where the rebuild cannot serve the
/// start, which then shows the home as one read-only mount with every
/// cover after every grant, as before:
/// - a grant of the start whose place is the home itself, or the folder a
///   link at the home's name leads to, or a folder above either (an extra
///   folder `~`, `/var/home` with `/home` a link there, `/home`, the home
///   opened with the app): one at the home's own depth is bound after the
///   rebuilt top and would show the real home with the left-out places
///   uncovered, so no such grant leaves it to the order of the mounts;
/// - an entry at the top where something is mounted (a second drive, a
///   network folder, a tmpfs, read from the mount table, [`MountTable`]):
///   it would have to be opened by itself, which the single mount never
///   did, so one whose server no longer answers could hold up the start;
/// - a mount table SAM cannot read or understand, which cannot tell.
fn rebuilt_home(
    ctx: &LaunchContext,
    listing: &TopListing<'_>,
    mounts: &MountTable,
    views: &Views,
    sams: &[PathBuf],
    mounted: &[PathBuf],
) -> Result<(Vec<Grant>, Rebuilt), String> {
    let home = &ctx.host.home;
    let real_home = resolve(home);
    let fsp = &ctx.permissions.filesystem;
    // What a start shown as before cannot keep out.
    let as_before = || {
        sam_core::i18n::tr(
            "A password file that a program outside the sandbox replaces or makes while the app runs can be read until the next start.",
        )
    };
    if let Some(g) = mounted
        .iter()
        .find(|g| home.starts_with(g) || real_home.starts_with(resolve(g)))
    {
        return Err(format!(
            "{} {}",
            sam_core::i18n::trf(
                "SAM shows your home as one read-only folder in this start, as before, because {place} shows your home or a folder above it.",
                &[("place", &tildify(g))],
            ),
            as_before(),
        ));
    }
    // A mount table SAM cannot read or understand tells nothing: such a
    // start never opens the entries one by one.
    let Some(top_mounts) = mounts.names_in(home) else {
        return Err(format!(
            "{} {}",
            sam_core::i18n::tr(
                "SAM shows your home as one read-only folder in this start, as before, because it could not read the system's mount table, which tells it where a drive or a network folder is mounted.",
            ),
            as_before(),
        ));
    };
    let hidden = crate::hidden_places(home, fsp, views, sams);
    // Each password file and key folder this start hides, by its name.
    let by_name: Vec<PathBuf> = crate::masked_places(home, fsp)
        .iter()
        .map(|m| home.join(m))
        .collect();
    // An entry at the top where something is mounted, other than a place
    // this start hides (left out, never opened).
    if let Some(n) = listing.names().iter().find(|n| {
        let at = home.join(n);
        top_mounts.contains(n) && !hidden.contains(&at) && !by_name.contains(&at)
    }) {
        return Err(format!(
            "{} {}",
            sam_core::i18n::trf(
                "SAM shows your home as one read-only folder in this start, as before, because something is mounted at {entry} (a drive or a network folder), and SAM does not open such a place by itself, so that one that does not answer cannot hold up the start.",
                &[("entry", &tildify(&home.join(n)))],
            ),
            as_before(),
        ));
    }
    let settings = settings_folders(home);
    let mut candidates: Vec<PathBuf> = hidden
        .iter()
        .filter_map(|c| c.parent().map(Path::to_path_buf))
        .collect();
    // Where a password file kept as a link would lie when the file it
    // names is not there yet: the folder it would lie in is rebuilt like
    // the one that holds it, so a file Git's credential store makes there
    // during the run stays absent, and that place is left out like it.
    let mut not_yet: Vec<PathBuf> = Vec::new();
    for n in &by_name {
        if let Some(folder) = n.parent() {
            candidates.extend(views.mount_points(folder));
        }
        let is_link = fs::symlink_metadata(n).is_ok_and(|m| m.file_type().is_symlink());
        if !is_link || fs::metadata(n).is_ok() {
            continue;
        }
        let way = sam_core::places::follow(n);
        let (Some(folder), Some(name)) = (way.leads.parent(), way.leads.file_name()) else {
            continue;
        };
        if way.stuck || !fs::metadata(folder).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        for m in views.mount_points(folder) {
            not_yet.push(m.join(name));
            candidates.push(m);
        }
    }
    let mut folders = vec![home.clone()];
    // The entries of each small folder rebuilt, listed once.
    let mut listed: Vec<(PathBuf, Vec<OsString>)> = Vec::new();
    for f in candidates {
        let real = resolve(&f);
        let rebuilt = f != *home
            && f.starts_with(home)
            && f.to_str().is_some()
            && !folders.contains(&f)
            && !settings.iter().any(|s| *s == f || resolve(s) == real)
            && !hidden.iter().any(|c| f.starts_with(c))
            && !mounted.iter().any(|g| f.starts_with(g))
            && fs::symlink_metadata(&f).is_ok_and(|m| m.is_dir());
        if !rebuilt {
            continue;
        }
        let Ok(rd) = fs::read_dir(&f) else {
            continue;
        };
        let mut names: Vec<OsString> = rd.flatten().map(|e| e.file_name()).collect();
        names.sort();
        // Too big to rebuild without slowing the start, or holding a place
        // where something is mounted, or with a table that tells nothing:
        // its covers stay.
        let Some(at_mounts) = mounts.names_in(&f) else {
            continue;
        };
        if names.len() > REBUILT_FOLDER_LIMIT || names.iter().any(|n| at_mounts.contains(n)) {
            continue;
        }
        folders.push(f.clone());
        listed.push((f, names));
    }
    // The home first, then by depth: each folder's own empty folder before
    // anything in it.
    folders.sort_by_key(|f| f.components().count());
    let mut grants = Vec::new();
    let mut r = Rebuilt::default();
    for folder in &folders {
        let names: Vec<OsString> = if folder == home {
            listing.names().to_vec()
        } else {
            listed
                .iter()
                .find(|(f, _)| f == folder)
                .map(|(_, n)| n.clone())
                .unwrap_or_default()
        };
        for name in names {
            let at = folder.join(&name);
            // Rebuilt on its own.
            if folders.contains(&at) {
                continue;
            }
            if hidden.contains(&at) || by_name.contains(&at) || not_yet.contains(&at) {
                // A grant at or below it mounts there all the same: its cover
                // stays, as before.
                if !mounted.iter().any(|g| g.starts_with(&at)) {
                    r.left_out.push(at);
                }
                continue;
            }
            // Gone since the listing: nothing to show.
            let Ok(meta) = fs::symlink_metadata(&at) else {
                continue;
            };
            let entry = tildify(&at);
            let target = meta
                .file_type()
                .is_symlink()
                .then(|| fs::read_link(&at).ok())
                .flatten();
            if at.to_str().is_none() || target.as_ref().is_some_and(|t| t.to_str().is_none()) {
                r.notes.push(sam_core::i18n::trf(
                    "SAM does not show {entry}: its name is not valid text, and the sandbox builder takes only text.",
                    &[("entry", &entry)],
                ));
                continue;
            }
            match target {
                Some(t) => r.links.push((at, t)),
                None if meta.file_type().is_symlink() => {}
                None => grants.push(Grant::new(Origin::Rebuilt, &entry, at, home)),
            }
        }
    }
    r.folders = folders;
    Ok((grants, r))
}

/// The folders that hold other programs' settings and data where the
/// stores this start hides follow them ([`sam_core::places::sensitive_places`]):
/// the home's `.config` and `.local/share`, and the folders
/// `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name. Each holds hundreds of
/// entries (rebuilt, a start took half a second), so [`rebuilt_home`]
/// leaves each as it is, with its covers. A variable that names no absolute
/// path counts as not set, as everywhere SAM reads them.
fn settings_folders(home: &Path) -> Vec<PathBuf> {
    let var = |v: &str| {
        std::env::var_os(v)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    [
        Some(home.join(".config")),
        Some(home.join(".local/share")),
        var("XDG_CONFIG_HOME"),
        var("XDG_DATA_HOME"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// A user folder kept as a link in a home of the app's own ([`Grant::link_at`],
/// in the home): what the app's own home holds at its name is read first,
/// by the rule for the links of "your files" ([`top_link`]). A link of
/// SAM's from an earlier start with another target, or an empty leftover,
/// is cleared by the launcher when no other start of the app runs, never
/// followed, and a start note names such a link and where it pointed
/// ([`replaced_link_note`]); while another runs, it stays, and the start
/// stops at it as before (`refuse_planted_links` in the launcher).
fn links_of_user_folders(ctx: &LaunchContext, mode: Mode, folders: &[Grant], top: &mut Top) {
    let home = &ctx.host.home;
    let may_change = mode == Mode::Look || ctx.only_start;
    if !ctx.permissions.advanced.persistent_home || !may_change {
        return;
    }
    for g in folders.iter().filter(|g| g.bound()) {
        let Some(link) = &g.link_at else {
            continue;
        };
        let Ok(rel) = link.strip_prefix(home) else {
            continue;
        };
        let mut parts = rel.components();
        let (Some(std::path::Component::Normal(name)), None) = (parts.next(), parts.next()) else {
            continue;
        };
        if top.clear.iter().any(|(n, _)| n == name) {
            continue;
        }
        let target = g.source.clone();
        match own_at(&ctx.private_home, name, Want::Link) {
            Own::Link(t) if t != target => {
                if mode == Mode::Hold {
                    top.notes.push(replaced_link_note(name, &t));
                }
                top.clear.push((name.to_os_string(), OwnFound::Link(t)))
            }
            Own::Clear(found) => top.clear.push((name.to_os_string(), found)),
            _ => {}
        }
    }
}

/// `p` with the home written as `~`, for the start's notes.
fn tildify(p: &Path) -> String {
    sam_core::util::tildify(p)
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

    /// A home for "your files": visible folders and files, hidden settings
    /// and password files, `~/bin` and `~/snap`, a link to a visible entry,
    /// one into a hidden folder and one outside the home, and the app's
    /// own home kept between starts, empty. Returns the start and the root.
    fn your_files_start(root: &Path, access: Access) -> LaunchContext {
        use std::os::unix::fs::symlink;
        let home = root.join("home");
        for d in [
            "Projects/app",
            "bin",
            "snap/app",
            ".ssh",
            ".config/autostart",
            ".local/share/notes",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("notes.txt"), "notes").unwrap();
        fs::write(home.join(".bashrc"), "# mine").unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SECRET").unwrap();
        fs::create_dir_all(root.join("data/Music")).unwrap();
        symlink("Projects", home.join("Docs")).unwrap();
        symlink(".local/share/notes", home.join("Notes")).unwrap();
        symlink(root.join("data/Music"), home.join("Music")).unwrap();
        fs::create_dir_all(root.join("own")).unwrap();
        let mut c = start_in(&home);
        c.private_home = root.join("own");
        c.permissions.filesystem.files = access;
        c.only_start = true;
        c
    }

    /// Whether `args` hold the three arguments `op`, `a`, `b` in a row.
    fn has(args: &[String], op: &str, a: &Path, b: &Path) -> bool {
        let (a, b) = (a.to_string_lossy(), b.to_string_lossy());
        args.windows(3)
            .any(|w| w[0] == op && w[1] == a && w[2] == b)
    }

    /// "Your files" binds each visible folder and file at the top of the
    /// home by itself, at its access, onto the app's own home, and never a
    /// hidden one: `~/.bashrc` and `~/.ssh` are not mounted at all. `~/bin`
    /// is shown read-only (a start place), `~/snap` not at all (a password
    /// store), each with a note. A link at the top is made anew as a link;
    /// one leading outside the home has its target bound at its own place,
    /// and one into a hidden folder leads into the app's own home, with a
    /// note. Each entry
    /// is checked by SAM's helper. Read-only, every entry is read-only.
    #[test]
    fn your_files_binds_each_visible_entry_by_itself_and_never_a_hidden_one() {
        for access in [Access::Rw, Access::Ro] {
            let (_t, root) = scratch();
            let c = your_files_start(&root, access);
            let home = c.host.home.clone();
            let plan = StartPlan::decide(&c, Mode::Hold);
            let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
            let a = &cmd.args;
            let shown = if access == Access::Rw {
                "--bind-try"
            } else {
                "--ro-bind-try"
            };
            for e in ["Projects", "notes.txt"] {
                let at = home.join(e);
                assert!(has(a, shown, &at, &at), "{access:?} {e}: {a:?}");
                assert!(cmd.checked_places.iter().any(|r| r.at == at), "{e} checked");
            }
            let bin = home.join("bin");
            assert!(has(a, "--ro-bind-try", &bin, &bin), "{a:?}");
            for hidden in [
                ".bashrc",
                ".ssh",
                ".ssh/id_ed25519",
                "snap",
                ".local/share/notes",
            ] {
                let at = home.join(hidden).to_string_lossy().into_owned();
                assert!(!a.contains(&at), "{hidden} mounted: {a:?}");
            }
            assert!(
                has(a, "--symlink", Path::new("Projects"), &home.join("Docs")),
                "{a:?}"
            );
            let music = root.join("data/Music");
            assert!(has(a, shown, &music, &music), "{a:?}");
            assert!(has(a, "--symlink", &music, &home.join("Music")), "{a:?}");
            let notes = cmd.notes.join("\n");
            for want in ["snap", "bin", "Notes"] {
                assert!(notes.contains(want), "{want} not named: {notes}");
            }
        }
    }

    /// The top of the home is listed and judged once per start: the count,
    /// the hold and the command all read the one plan.
    #[test]
    fn the_top_of_the_home_is_listed_once_per_start() {
        let (_t, root) = scratch();
        let c = your_files_start(&root, Access::Rw);
        let listed = TOP_LISTED.with(|n| n.get());
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        let _ = crate::places_to_check(&c, &plan);
        plan.hold();
        let _ = Bubblewrap.build_from(&c, &plan).unwrap();
        assert_eq!(TOP_LISTED.with(|n| n.get()) - listed, 1);
        assert!(plan.grants_from(Origin::Entry).any(|g| g.held()));
    }

    /// What the app's own home holds at an entry's name decides before the
    /// start, never Bubblewrap's refusal: an empty leftover of another kind
    /// is cleared by the start that runs alone and the entry shown; while
    /// another start runs, nothing changes and the entry is not shown, with
    /// a note; a preview changes nothing and shows it as such a start would.
    /// Anything else stays where it is, that entry is not shown, and the
    /// note says why: the app's own folder where a file is bound, or a link
    /// of the app's. The app's own folder of the same kind is covered,
    /// named in a note. A link of SAM's from an earlier start with another
    /// target is cleared as a leftover is.
    #[test]
    fn what_the_apps_own_home_holds_at_a_name_decides_before_the_start() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        fs::create_dir_all(home.join("Work")).unwrap();
        fs::create_dir_all(home.join("Games")).unwrap();
        let own = c.private_home.clone();
        fs::write(own.join("Projects"), "").unwrap();
        fs::create_dir_all(own.join("notes.txt/kept")).unwrap();
        symlink("/elsewhere", own.join("Games")).unwrap();
        fs::create_dir_all(own.join("Work/mine")).unwrap();
        symlink("Old", own.join("Docs")).unwrap();
        let entry = |plan: &StartPlan, n: &str| {
            plan.grants_from(Origin::Entry)
                .any(|g| g.source == home.join(n))
        };
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(entry(&plan, "Projects") && entry(&plan, "Work"));
        assert!(!entry(&plan, "notes.txt") && !entry(&plan, "Games"));
        assert_eq!(
            plan.own_home_to_clear(),
            &[
                (OsString::from("Docs"), OwnFound::Link("Old".into())),
                (OsString::from("Projects"), OwnFound::EmptyFile),
            ]
        );
        assert!(plan
            .own_home_leftovers()
            .contains(&OsString::from("Projects")));
        let notes = plan.top.notes.join("\n");
        assert!(notes.contains("its own folder by that name"), "{notes}");
        assert!(notes.contains("a link of its own"), "{notes}");
        assert!(notes.contains("covered by yours"), "{notes}");
        // Another start runs: nothing is cleared, the entry not shown.
        c.only_start = false;
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(!entry(&plan, "Projects"));
        assert!(plan.own_home_to_clear().is_empty());
        assert!(plan
            .top
            .links
            .iter()
            .all(|(at, _)| *at != home.join("Docs")));
        assert!(plan
            .top
            .notes
            .join("\n")
            .contains("another start of the app runs"));
        // A preview: shown, nothing to clear.
        let look = StartPlan::decide(&c, Mode::Look);
        assert!(entry(&look, "Projects"));
        assert!(look.own_home_to_clear().is_empty());
    }

    /// A link of SAM's in the app's own home with another target is replaced
    /// by a start that runs alone, never followed, and a start note names it
    /// and where it pointed, safe to show (a line break the app put in the
    /// target does not reach the launch log): for a user folder kept as a
    /// link, for every app, and for a link at the top with "your files".
    /// Beside another start nothing is replaced and no such note is made (the
    /// user folder's link then stops the start in the launcher, as before);
    /// a preview replaces nothing and says nothing was replaced.
    #[test]
    fn a_link_of_sams_with_another_target_is_replaced_with_a_note() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::None);
        let home = c.host.home.clone();
        let own = c.private_home.clone();
        c.host.xdg_dirs.insert("music".into(), home.join("Music"));
        c.permissions.filesystem.music = Access::Rw;
        let forged = "/old/place\n# note: forged";
        symlink(forged, own.join("Music")).unwrap();
        let replaced = |plan: &StartPlan| -> Vec<String> {
            plan.top
                .notes
                .iter()
                .filter(|n| n.starts_with("SAM replaced the link"))
                .cloned()
                .collect()
        };
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert_eq!(
            plan.own_home_to_clear(),
            &[(OsString::from("Music"), OwnFound::Link(forged.into()))]
        );
        assert_eq!(
            replaced(&plan),
            vec![
                "SAM replaced the link Music in the app's own home; it pointed to /old/place# note: forged."
                    .to_string()
            ]
        );
        // Beside another start: nothing replaced, no such note.
        c.only_start = false;
        let beside = StartPlan::decide(&c, Mode::Hold);
        assert!(beside.own_home_to_clear().is_empty());
        assert!(replaced(&beside).is_empty());
        // A preview: nothing to clear, nothing said replaced.
        c.only_start = true;
        let look = StartPlan::decide(&c, Mode::Look);
        assert!(look.own_home_to_clear().is_empty());
        assert!(replaced(&look).is_empty());
        // "Your files": the link at the top `~/Docs`, SAM's with the target
        // `Old` in the app's own home, is replaced and named the same way.
        fs::remove_file(own.join("Music")).unwrap();
        c.permissions.filesystem.music = Access::None;
        c.permissions.filesystem.files = Access::Rw;
        symlink("Old", own.join("Docs")).unwrap();
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan
            .own_home_to_clear()
            .contains(&(OsString::from("Docs"), OwnFound::Link("Old".into()))));
        assert_eq!(
            replaced(&plan),
            vec![
                "SAM replaced the link Docs in the app's own home; it pointed to Old.".to_string()
            ]
        );
        // A preview of that start: nothing said replaced.
        assert!(replaced(&StartPlan::decide(&c, Mode::Look)).is_empty());
        c.only_start = false;
        assert!(replaced(&StartPlan::decide(&c, Mode::Hold)).is_empty());
    }

    /// The entries of "your files" are in the plan's views at their access
    /// before the extra writable folders are decided: one below a writable
    /// entry is not bound a second time, one below a read-only entry is.
    /// An entry holding a start file's real place is read-only, so the
    /// start shows no start place writable (no home watch, nothing made in
    /// the home), where the whole home writable does (the control). An
    /// extra folder at an entry's place is bound after the entry and wins.
    #[test]
    fn the_entries_are_grants_every_rule_of_the_plan_sees() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        fs::create_dir_all(home.join("dotfiles")).unwrap();
        fs::remove_file(home.join(".bashrc")).unwrap();
        fs::write(home.join("dotfiles/bashrc"), "# mine").unwrap();
        symlink("dotfiles/bashrc", home.join(".bashrc")).unwrap();
        let sub = home.join("Projects/app");
        c.permissions.filesystem.custom_write = vec![sub.to_string_lossy().into_owned()];
        c.permissions.filesystem.custom_read =
            vec![home.join("notes.txt").to_string_lossy().into_owned()];
        let plan = StartPlan::decide(&c, Mode::Hold);
        let w = plan.grants_from(Origin::ExtraWrite).next().unwrap();
        assert_eq!(w.why, Why::Below(home.join("Projects")));
        assert!(!plan.writes_start_places(), "dotfiles is read-only");
        let dots = plan
            .grants_from(Origin::Entry)
            .find(|g| g.source == home.join("dotfiles"));
        assert!(dots.is_some_and(|g| !g.writable));
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let notes_txt = home.join("notes.txt");
        let pos = |op: &str| {
            cmd.args
                .windows(3)
                .position(|w| w[0] == op && w[1] == notes_txt.to_string_lossy() && w[2] == w[1])
                .unwrap()
        };
        assert!(
            pos("--bind-try") < pos("--ro-bind-try"),
            "the extra folder wins"
        );
        c.permissions.filesystem.files = Access::Ro;
        let plan = StartPlan::decide(&c, Mode::Hold);
        let w = plan.grants_from(Origin::ExtraWrite).next().unwrap();
        assert_eq!(w.why, Why::Granted, "below a read-only entry");
        let mut whole = c.clone();
        whole.permissions.filesystem.files = Access::None;
        whole.permissions.filesystem.home = true;
        assert!(StartPlan::decide(&whole, Mode::Hold).writes_start_places());
    }

    /// With the whole home too, each entry shows at the access "your files"
    /// sets and the rest at the home's: an entry gets a bind of its own
    /// only where its access differs from the home's, and never one where a
    /// rule restricts it (`~/bin`, `~/snap`), which the home shows with its
    /// locks and covers.
    #[test]
    fn with_the_whole_home_an_entry_is_bound_only_where_its_access_differs() {
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Ro);
        let home = c.host.home.clone();
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Rw;
        let plan = StartPlan::decide(&c, Mode::Hold);
        let entries: Vec<PathBuf> = plan
            .grants_from(Origin::Entry)
            .map(|g| g.source.clone())
            .collect();
        assert!(entries.contains(&home.join("Projects")), "{entries:?}");
        for not in ["bin", "snap", "Docs"] {
            assert!(!entries.contains(&home.join(not)), "{not}: {entries:?}");
        }
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let p = home.join("Projects");
        assert!(has(&cmd.args, "--ro-bind-try", &p, &p), "{:?}", cmd.args);
        c.permissions.filesystem.files = Access::Rw;
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan.grants_from(Origin::Entry).next().is_none());
    }

    /// A home kept behind a link (Fedora Atomic's `/home` a link to
    /// `/var/home`): the top is listed where the home really is, each entry
    /// is named and bound under the home as the app sees it, and the rules
    /// judge it under both names (`~/bin` read-only, `~/snap` left out).
    #[test]
    fn a_home_behind_a_link_shows_each_entry_under_its_name() {
        let (_t, root) = scratch();
        let c = your_files_start(&root, Access::Rw);
        let real = c.host.home.clone();
        let named = root.join("linked-home");
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let mut c = c;
        c.host.home = named.clone();
        let plan = StartPlan::decide(&c, Mode::Hold);
        let entries: Vec<(PathBuf, bool)> = plan
            .grants_from(Origin::Entry)
            .map(|g| (g.dest.clone(), g.writable))
            .collect();
        assert!(
            entries.contains(&(named.join("Projects"), true)),
            "{entries:?}"
        );
        assert!(entries.contains(&(named.join("bin"), false)), "{entries:?}");
        assert!(
            !entries.iter().any(|(d, _)| d.ends_with("snap")),
            "{entries:?}"
        );
        assert!(
            entries.iter().all(|(d, _)| d.starts_with(&named)),
            "{entries:?}"
        );
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let p = named.join("Projects");
        assert!(has(&cmd.args, "--bind-try", &p, &p), "{:?}", cmd.args);
    }

    /// The places outside the home where links at the top lead count as
    /// writable for each other: with `~/A` a link to `/data/a` and `~/B` a
    /// link to `/data/a/sub`, where the app made `sub` a link to a backup
    /// drive through `~/A` in an earlier start, `~/B`'s way holds a link in
    /// a folder the app can change, so its target is left out, with a
    /// note, while `/data/a` is shown writable. Read-only, nothing is
    /// writable and the way is followed as the person made it.
    #[test]
    fn the_targets_of_links_at_the_top_count_each_other_as_writable() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        let (a, backup) = (root.join("data/a"), root.join("backup"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&backup).unwrap();
        symlink(&backup, a.join("sub")).unwrap();
        symlink(&a, home.join("A")).unwrap();
        symlink(a.join("sub"), home.join("B")).unwrap();
        let targets = |plan: &StartPlan| -> Vec<(PathBuf, bool)> {
            plan.grants_from(Origin::EntryTarget)
                .map(|g| (g.source.clone(), g.writable))
                .collect()
        };
        let plan = StartPlan::decide(&c, Mode::Hold);
        let t = targets(&plan);
        assert!(t.contains(&(a.clone(), true)), "{t:?}");
        assert!(!t.iter().any(|(s, _)| *s == backup), "{t:?}");
        assert!(
            plan.top
                .notes
                .iter()
                .any(|n| n.contains("~/B") || n.contains("/B")),
            "{:?}",
            plan.top.notes
        );
        c.permissions.filesystem.files = Access::Ro;
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(targets(&plan).contains(&(backup.clone(), false)));
    }

    /// The place outside the home where a link at the top leads takes the
    /// strictest access of every grant that shows it: Music set read-only
    /// at `/data/Music` keeps `/data/Music/Album` read-only, also where
    /// "your files" read and write leads there through `~/M`, and an extra
    /// read-only folder keeps what lies in it read-only too. A target no
    /// other grant shows is writable (the control).
    #[test]
    fn a_link_at_the_top_never_widens_a_read_only_grant() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        let music = root.join("data/Music");
        let x = root.join("data/x");
        let y = root.join("data/y");
        for d in [music.join("Album"), x.join("sub"), y.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        symlink(music.join("Album"), home.join("M")).unwrap();
        symlink(x.join("sub"), home.join("X")).unwrap();
        symlink(&y, home.join("Y")).unwrap();
        c.host.xdg_dirs.insert("music".into(), music.clone());
        c.permissions.filesystem.music = Access::Ro;
        c.permissions.filesystem.custom_read = vec![x.to_string_lossy().into_owned()];
        let plan = StartPlan::decide(&c, Mode::Hold);
        let target = |p: &Path| {
            plan.grants_from(Origin::EntryTarget)
                .find(|g| g.source == p)
                .map(|g| g.writable)
        };
        assert_eq!(target(&music.join("Album")), Some(false));
        assert_eq!(target(&x.join("sub")), Some(false));
        assert_eq!(target(&y), Some(true));
        let w = crate::writable_this_start(&plan);
        assert!(!w.contains(&music.join("Album")), "{w:?}");
        assert!(w.contains(&y), "{w:?}");
    }

    /// A user folder only "your files" grants follows the rules of an
    /// entry: Documents, which holds the real `~/.gnupg`, is not shown and
    /// named with the rule's note; Pictures, which holds the real
    /// `~/.bashrc`, is shown read-only and named; Videos is shown at the
    /// access of "your files". Set on its own, Documents keeps its own
    /// rules and access. Landlock reads the plan's answer.
    #[test]
    fn a_user_folder_only_your_files_grants_is_judged_as_an_entry() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        for d in ["Documents/gnupg", "Pictures/dots", "Videos"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::remove_file(home.join(".bashrc")).unwrap();
        fs::write(home.join("Pictures/dots/bashrc"), "# mine").unwrap();
        symlink("Documents/gnupg", home.join(".gnupg")).unwrap();
        symlink("Pictures/dots/bashrc", home.join(".bashrc")).unwrap();
        for (k, d) in [
            ("documents", "Documents"),
            ("pictures", "Pictures"),
            ("videos", "Videos"),
        ] {
            c.host.xdg_dirs.insert(k.into(), home.join(d));
        }
        let plan = StartPlan::decide(&c, Mode::Hold);
        let folder = |k: &str| {
            plan.user_folders
                .iter()
                .find(|(key, _, _)| *key == k)
                .map(|(_, a, s)| (*a, s.is_ok()))
        };
        assert_eq!(folder("documents").map(|(_, s)| s), Some(false));
        assert_eq!(folder("pictures"), Some((Access::Ro, true)));
        assert_eq!(folder("videos"), Some((Access::Rw, true)));
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let notes = cmd.notes.join("\n");
        assert!(
            notes.contains("Documents") && notes.contains(".gnupg"),
            "{notes}"
        );
        assert!(
            notes.contains("Pictures") && notes.contains("read-only"),
            "{notes}"
        );
        let docs = home.join("Documents");
        assert!(
            !cmd.args.contains(&docs.to_string_lossy().into_owned()),
            "{:?}",
            cmd.args
        );
        assert!(!plan.writes_start_places(), "Pictures is read-only");
        let w = crate::writable_user_folders(&c, &plan);
        assert!(w.contains(&home.join("Videos")) && !w.contains(&home.join("Pictures")));
        // Set on its own: its own rules, as before.
        c.permissions.filesystem.documents = Access::Rw;
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan
            .user_folders
            .iter()
            .any(|(k, a, s)| *k == "documents" && *a == Access::Rw && s.is_ok()));
    }

    /// A user folder only "your files" grants that is set to the home itself
    /// (`XDG_DESKTOP_DIR=$HOME`, where no Desktop folder exists) is refused
    /// without a word, as before the rules of "your files" judged user
    /// folders: no note at the start, no warning on the app page.
    #[test]
    fn a_user_folder_set_to_the_home_is_refused_without_a_note() {
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        c.host.xdg_dirs.insert("desktop".into(), home.clone());
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan
            .user_folders
            .iter()
            .any(|(k, _, s)| *k == "desktop" && matches!(s, Err(NotShown::Refused(_)))));
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let named = cmd
            .notes
            .iter()
            .find(|n| n.contains("Desktop") || n.contains(&format!("show {}:", home.display())));
        assert!(named.is_none(), "{named:?}");
        let this = sam_core::places::ThisStart {
            sams: plan.sams.clone(),
            ..Default::default()
        };
        assert_eq!(
            sam_core::places::user_folder_refused(&c.permissions, &c.host, "desktop", &this),
            None
        );
    }

    /// Only a place outside the home that the first pass shows counts as
    /// writable for the other links at the top: `~/root`, a link to `/`,
    /// is refused, and so it does not make `~/B` refused, whose way passes
    /// a link the person made in a folder no grant shows.
    #[test]
    fn a_refused_target_at_the_top_counts_for_no_other_link() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        let (b, real) = (root.join("data/b"), root.join("data/c"));
        fs::create_dir_all(&real).unwrap();
        symlink(&real, &b).unwrap();
        symlink("/", home.join("root")).unwrap();
        symlink(&b, home.join("B")).unwrap();
        let plan = StartPlan::decide(&c, Mode::Hold);
        let targets: Vec<PathBuf> = plan
            .grants_from(Origin::EntryTarget)
            .map(|g| g.source.clone())
            .collect();
        assert!(targets.contains(&real), "{targets:?}");
        assert!(!targets.contains(&PathBuf::from("/")), "{targets:?}");
    }

    /// A grant you set at the very place of an entry of "your files" is
    /// bound after the entry, at the same depth, so its access wins: the
    /// extra read-only folders `~/notes.txt` and `~/Projects` stay
    /// read-only although "your files" is read and write, with the whole
    /// home or without it.
    #[test]
    fn a_grant_at_an_entrys_place_is_bound_after_the_entry() {
        for whole in [false, true] {
            let (_t, root) = scratch();
            let mut c = your_files_start(&root, Access::Rw);
            let home = c.host.home.clone();
            c.permissions.filesystem.home = whole;
            c.permissions.filesystem.home_access = Access::Ro;
            let places = [home.join("notes.txt"), home.join("Projects")];
            c.permissions.filesystem.custom_read = places
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let plan = StartPlan::decide(&c, Mode::Hold);
            let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
            for p in &places {
                let s = p.to_string_lossy();
                let pos = |op: &str| {
                    cmd.args
                        .windows(3)
                        .rposition(|w| w[0] == op && w[1] == s && w[2] == s)
                        .unwrap_or_else(|| panic!("{op} {s}: {:?}", cmd.args))
                };
                assert!(
                    pos("--bind-try") < pos("--ro-bind-try"),
                    "whole home {whole}, {s}: the entry was bound last"
                );
            }
        }
    }

    /// An entry of "your files" that another program turned into a named
    /// pipe after the plan looked is never held or bound: the start stops
    /// at it as at a place that changed. (A named pipe, not a socket: a
    /// socket's path may have at most 107 bytes, wherever the build folder
    /// lies.)
    #[test]
    fn an_entry_that_is_no_folder_or_file_when_held_stops_the_start() {
        let (_t, root) = scratch();
        let c = your_files_start(&root, Access::Rw);
        let notes = c.host.home.join("notes.txt");
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        fs::remove_file(&notes).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&notes)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        plan.hold();
        let g = plan
            .grants_from(Origin::Entry)
            .find(|g| g.source == notes)
            .unwrap();
        assert!(!g.held() && g.unheld().is_some());
        let e = Bubblewrap.build_from(&c, &plan).unwrap_err();
        let stop = e
            .downcast_ref::<sam_core::error::ChangedPlace>()
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, notes);
    }

    /// A start of the whole home read-only in `home`.
    fn read_only_home(home: &Path) -> LaunchContext {
        let mut c = start_in(home);
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Ro;
        c
    }

    /// Where the words `seq` stand in `args`, each time.
    fn at_seq(args: &[String], seq: &[&str]) -> Vec<usize> {
        args.windows(seq.len())
            .enumerate()
            .filter(|(_, w)| w.iter().zip(seq).all(|(a, b)| a == b))
            .map(|(i, _)| i)
            .collect()
    }

    /// `p` as text.
    fn st(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// Every file and folder below `dir`, links not followed.
    fn listing(dir: &Path) -> Vec<PathBuf> {
        let mut out = vec![dir.to_path_buf()];
        let mut i = 0;
        while i < out.len() {
            let d = out[i].clone();
            i += 1;
            if fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
                let mut more: Vec<PathBuf> = fs::read_dir(&d)
                    .unwrap()
                    .flatten()
                    .map(|e| e.path())
                    .collect();
                more.sort();
                out.extend(more);
            }
        }
        out
    }

    /// The whole home read-only is rebuilt: an empty folder of the
    /// sandbox's own at the home, each entry of the home's top bound
    /// read-only by itself (a folder, a file, a named pipe, a hidden file
    /// or folder), each held and recorded for SAM's helper and counted
    /// before the plan holds it, and a link made anew as a link. The places
    /// the start hides are left out, with no cover over them: the key
    /// folder `~/.ssh`, the password file `~/.netrc` and folder `~/.aws`, the
    /// store `~/snap`. A key folder given and the password files shown (the
    /// switches) are bound as any other entry. The top is made read-only
    /// after every mount, right before the root. A plan that only looks
    /// makes nothing.
    #[test]
    fn a_read_only_home_is_rebuilt_from_its_entries_one_by_one() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in ["Projects", ".config/app", ".ssh", ".aws", "snap"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in ["notes.txt", ".bashrc", ".netrc"] {
            fs::write(home.join(f), "x").unwrap();
        }
        let made = std::process::Command::new("mkfifo")
            .arg(home.join("pipe"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        std::os::unix::fs::symlink("Projects", home.join("Docs")).unwrap();
        let c = read_only_home(&home);
        let before = listing(&root);
        let look = StartPlan::decide(&c, Mode::Look);
        let counted = crate::places_to_check(&c, &look);
        let _ = Bubblewrap.build_from(&c, &look).unwrap();
        assert_eq!(listing(&root), before, "a look makes nothing");
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        let shown = ["Projects", ".config", "notes.txt", ".bashrc", "pipe"];
        assert_eq!(plan.holds(), shown.len());
        // Each entry, and the top's empty folder, checked as a cover is.
        assert_eq!(counted, shown.len() + 1, "counted before the hold");
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let a = &cmd.args;
        let h = st(&home);
        let top = at_seq(a, &["--tmpfs", &h]);
        assert_eq!(top.len(), 1, "{a:?}");
        for e in shown {
            let p = st(&home.join(e));
            let bound = at_seq(a, &["--ro-bind-try", &p, &p]);
            assert!(bound.len() == 1 && bound[0] > top[0], "{e}: {a:?}");
            assert!(
                cmd.checked_places.iter().any(|c| c.at == home.join(e)),
                "{e} recorded: {:?}",
                cmd.checked_places
            );
        }
        assert!(!at_seq(a, &["--symlink", "Projects", &st(&home.join("Docs"))]).is_empty());
        for hidden in [".ssh", ".netrc", ".aws", "snap"] {
            let p = st(&home.join(hidden));
            assert!(!a.contains(&p), "{hidden} left out: {a:?}");
        }
        // The top: no object of the computer, an empty folder of the
        // sandbox's own, reached without a link, checked as a cover is.
        let top_record: Vec<&Expect> = cmd
            .checked_places
            .iter()
            .filter(|c| c.at == home)
            .map(|c| &c.expect)
            .collect();
        assert!(
            matches!(
                top_record[..],
                [Expect::CoveredIn {
                    parent: None,
                    cover: sam_core::place_check::Cover::Tmpfs
                }]
            ),
            "{top_record:?}"
        );
        let last_mount = a
            .iter()
            .rposition(|x| x.starts_with(&h) && *x != h)
            .unwrap();
        let read_only = at_seq(a, &["--remount-ro", &h]);
        assert_eq!(read_only.len(), 1, "{a:?}");
        assert!(
            read_only[0] > last_mount,
            "read-only after every mount: {a:?}"
        );
        assert_eq!(
            &a[read_only[0] + 2..read_only[0] + 4],
            ["--remount-ro", "/"]
        );
        drop(plan);
        // A key folder given, the password files shown.
        let mut c = read_only_home(&home);
        c.permissions.filesystem.ssh = true;
        c.permissions.filesystem.hidden_files = true;
        let a = Bubblewrap.build(&c).unwrap().args;
        for e in [".ssh", ".netrc", ".aws", "snap"] {
            let p = st(&home.join(e));
            assert_eq!(
                at_seq(&a, &["--ro-bind-try", &p, &p]).len(),
                1,
                "{e}: {a:?}"
            );
        }
    }

    /// The small folders that directly hold a place the start hides are
    /// rebuilt the same way, by one rule: `~/.cargo` (also while its
    /// password file is not there yet, so one made during the run stays
    /// absent), `~/.gem`, `~/.terraform.d`, `~/.var` (it holds the apps'
    /// data `~/.var/app`), `~/.config/git`, and `~/dots`, where the password
    /// file `~/.git-credentials` kept as a link really lies. Their other
    /// entries are bound read-only by themselves, the places hidden are
    /// left out, and each is made read-only after every mount, the deepest
    /// first, the home last. Never `~/.config` and `~/.local/share`
    /// themselves, which keep their covers (`~/.config/hub`,
    /// `~/.local/share/keyrings`), nor a folder in a writable user folder
    /// or an extra folder, which shows it as decided, its cover kept.
    #[test]
    fn the_small_folders_that_directly_hold_a_hidden_place_are_rebuilt() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in [
            ".cargo/registry",
            ".gem",
            ".terraform.d",
            ".var/app/org.example.App",
            ".config/git",
            ".local/share/keyrings",
            "dots",
            "Downloads/dots",
            "work",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            ".gem/credentials",
            ".terraform.d/plugins.txt",
            ".config/git/config",
            ".config/git/credentials",
            ".config/hub",
            "dots/git-credentials",
            "dots/vimrc",
            "Downloads/dots/netrc",
            "work/pypirc",
        ] {
            fs::write(home.join(f), "x").unwrap();
        }
        std::os::unix::fs::symlink("dots/git-credentials", home.join(".git-credentials")).unwrap();
        std::os::unix::fs::symlink("Downloads/dots/netrc", home.join(".netrc")).unwrap();
        std::os::unix::fs::symlink("work/pypirc", home.join(".pypirc")).unwrap();
        let mut c = read_only_home(&home);
        c.host
            .xdg_dirs
            .insert("downloads".into(), home.join("Downloads"));
        c.permissions.filesystem.downloads = Access::Rw;
        c.permissions.filesystem.custom_write = vec![st(&home.join("work"))];
        let plan = StartPlan::decide(&c, Mode::Look);
        let mut rebuilt: Vec<PathBuf> = plan.rebuilt_folders().to_vec();
        assert_eq!(rebuilt[0], home, "the home first");
        rebuilt.sort();
        let mut want: Vec<PathBuf> = [
            "",
            ".cargo",
            ".config/git",
            ".gem",
            ".terraform.d",
            ".var",
            "dots",
        ]
        .iter()
        .map(|r| {
            if r.is_empty() {
                home.clone()
            } else {
                home.join(r)
            }
        })
        .collect();
        want.sort();
        assert_eq!(rebuilt, want);
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let a = &cmd.args;
        // Each empty folder checked as a cover is: `~/.config/git`, below
        // the entry `~/.config` bound whole, in the folder SAM judged.
        let recorded = |r: &str| {
            cmd.checked_places
                .iter()
                .find(|p| p.at == home.join(r))
                .map(|p| p.expect)
        };
        assert_eq!(
            recorded(".config/git"),
            Some(Expect::CoveredIn {
                parent: Some(id(&home.join(".config"))),
                cover: sam_core::place_check::Cover::Tmpfs,
            })
        );
        assert_eq!(
            recorded(".cargo"),
            Some(Expect::CoveredIn {
                parent: None,
                cover: sam_core::place_check::Cover::Tmpfs,
            })
        );
        let bound = |r: &str| {
            let p = st(&home.join(r));
            at_seq(a, &["--ro-bind-try", &p, &p]).len() == 1
        };
        for r in [
            ".cargo/registry",
            ".config/git/config",
            "dots/vimrc",
            ".terraform.d/plugins.txt",
        ] {
            assert!(bound(r), "{r}: {a:?}");
        }
        for r in [
            ".config/git/credentials",
            "dots/git-credentials",
            ".gem/credentials",
            ".var/app",
            ".git-credentials",
        ] {
            assert!(!a.contains(&st(&home.join(r))), "{r} left out: {a:?}");
        }
        // Kept covers: in the settings folders, and in folders a writable
        // grant shows.
        let cover = |r: &str, words: &[&str]| {
            let p = st(&home.join(r));
            let mut w: Vec<&str> = words.to_vec();
            w.push(&p);
            !at_seq(a, &w).is_empty()
        };
        assert!(cover(".config/hub", &["--ro-bind", "/dev/null"]), "{a:?}");
        assert!(cover(".local/share/keyrings", &["--tmpfs"]), "{a:?}");
        assert!(
            cover("Downloads/dots/netrc", &["--ro-bind", "/dev/null"]),
            "{a:?}"
        );
        assert!(cover("work/pypirc", &["--ro-bind", "/dev/null"]), "{a:?}");
        // Made read-only after every mount, the deepest first, the home last.
        let remounts: Vec<String> = a
            .windows(2)
            .filter(|w| w[0] == "--remount-ro" && w[1] != "/")
            .map(|w| w[1].clone())
            .collect();
        let mut by_depth: Vec<String> =
            plan.rebuilt_folders().iter().rev().map(|f| st(f)).collect();
        by_depth.dedup();
        assert_eq!(remounts, by_depth);
        let first_remount = at_seq(a, &["--remount-ro", &remounts[0]])[0];
        assert!(
            !a[first_remount..]
                .windows(1)
                .any(|w| w[0].contains("bind") || w[0] == "--tmpfs"),
            "a mount after the read-only remounts: {a:?}"
        );
    }

    /// Each entry of the rebuilt read-only home is held by the plan from
    /// its decision on: one that another program removes and makes again
    /// at its name after SAM opened it is a place that changed, and the
    /// start stops, naming it. Bound by its path instead, the new folder
    /// was bound and checked as if it were the one SAM decided on.
    #[test]
    fn an_entry_of_the_rebuilt_home_removed_and_made_again_stops_the_start() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let projects = home.join("Projects");
        fs::create_dir_all(&projects).unwrap();
        let c = read_only_home(&home);
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        assert!(plan
            .grants_from(Origin::Rebuilt)
            .any(|g| g.source == projects && g.held()));
        let p = st(&projects);
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        assert!(!at_seq(&cmd.args, &["--ro-bind-try", &p, &p]).is_empty());
        fs::remove_dir(&projects).unwrap();
        fs::create_dir(&projects).unwrap();
        let e = Bubblewrap.build_from(&c, &plan).unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, projects);
        assert!(stop.message.contains("Try again"), "{}", stop.message);
    }

    /// Every grant that wins at its place is bound after the rebuilt entry
    /// there, and the rebuilt folders are made read-only after them: a
    /// writable Documents and an extra writable `~/work` at the top, an
    /// extra writable folder in the rebuilt `~/.cargo`, a file opened with
    /// the app writable, an entry "your files" shows writable. A place the
    /// rebuilt home leaves out that a grant shows something in keeps its
    /// cover after that grant (an extra read-only folder in `~/.aws`).
    #[test]
    fn the_grants_of_a_rebuilt_home_are_bound_after_its_entries() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in [
            "Documents",
            "work",
            "Projects",
            ".cargo/registry",
            ".aws/conf",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("notes.txt"), "x").unwrap();
        let mut c = read_only_home(&home);
        c.host
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let fsp = &mut c.permissions.filesystem;
        fsp.documents = Access::Rw;
        fsp.files = Access::Rw;
        fsp.opened_files = Access::Rw;
        fsp.custom_write = vec![st(&home.join("work")), st(&home.join(".cargo/registry"))];
        fsp.custom_read = vec![st(&home.join(".aws/conf"))];
        c.args = vec![st(&home.join("notes.txt"))];
        let a = Bubblewrap.build(&c).unwrap().args;
        let first = |seq: &[&str]| at_seq(&a, seq).first().copied();
        let h = st(&home);
        let top_read_only = first(&["--remount-ro", &h]).expect("the top read-only");
        for (r, op) in [
            ("Documents", "--bind-try"),
            ("work", "--bind-try"),
            ("Projects", "--bind-try"),
            ("notes.txt", "--bind-try"),
            (".cargo/registry", "--bind-try"),
        ] {
            let p = st(&home.join(r));
            let entry = first(&["--ro-bind-try", &p, &p]).unwrap_or_else(|| panic!("{r}: {a:?}"));
            let grant = at_seq(&a, &[op, &p, &p])
                .last()
                .copied()
                .unwrap_or_else(|| panic!("{r} granted: {a:?}"));
            assert!(entry < grant && grant < top_read_only, "{r}: {a:?}");
        }
        let cargo = st(&home.join(".cargo"));
        assert!(first(&["--tmpfs", &cargo]).is_some(), "{a:?}");
        assert!(first(&["--remount-ro", &cargo]).is_some_and(|i| i < top_read_only));
        let aws = st(&home.join(".aws"));
        let conf = st(&home.join(".aws/conf"));
        let shown = first(&["--ro-bind-try", &conf, &conf]).expect("the extra folder");
        let hidden = at_seq(&a, &["--tmpfs", &aws]);
        assert!(hidden.iter().any(|i| *i > shown), "the cover stays: {a:?}");
    }

    /// The top of the home is listed once per start also where "your
    /// files" and the rebuilt read-only home both read it.
    #[test]
    fn the_top_of_a_rebuilt_home_with_your_files_is_listed_once() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join("Projects")).unwrap();
        let mut c = read_only_home(&home);
        c.permissions.filesystem.files = Access::Rw;
        let listed = TOP_LISTED.with(|n| n.get());
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        let _ = crate::places_to_check(&c, &plan);
        plan.hold();
        let _ = Bubblewrap.build_from(&c, &plan).unwrap();
        assert_eq!(TOP_LISTED.with(|n| n.get()) - listed, 1);
        assert!(plan.grants_from(Origin::Rebuilt).any(|g| g.held()));
        assert!(plan.grants_from(Origin::Entry).any(|g| g.held()));
    }

    /// Each place `argv` binds onto itself, by where it stands.
    fn binds_of(a: &[String], p: &Path) -> Vec<usize> {
        let p = st(p);
        a.windows(3)
            .enumerate()
            .filter(|(_, w)| w[0].contains("bind") && w[1] == p && w[2] == p)
            .map(|(i, _)| i)
            .collect()
    }

    /// A grant whose place is the home itself or a folder above it (an
    /// extra folder at the home, read-only or read and write, or the folder
    /// that holds the home, as `/home` does) would lie over the rebuilt top
    /// and show the real home with the left-out keys and password files
    /// uncovered. Such a start shows the home as one read-only mount, as
    /// before, with every cover after every grant (`~/.ssh`, `~/.netrc`),
    /// and says why; the extra folder is bound as decided.
    #[test]
    fn a_grant_of_the_home_or_a_folder_above_it_keeps_the_home_as_one_mount_with_its_covers() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::write(home.join(".netrc"), "x").unwrap();
        for (read, write, place) in [
            (vec![st(&home)], vec![], &home),
            (vec![], vec![st(&home)], &home),
            (vec![st(&root)], vec![], &root),
        ] {
            let mut c = read_only_home(&home);
            c.permissions.filesystem.custom_read = read;
            c.permissions.filesystem.custom_write = write;
            let plan = StartPlan::decide(&c, Mode::Look);
            assert!(plan.rebuilt_folders().is_empty(), "{place:?}");
            let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
            let a = &cmd.args;
            assert!(at_seq(a, &["--tmpfs", &st(&home)]).is_empty(), "{a:?}");
            let last_grant = binds_of(a, &home)
                .into_iter()
                .chain(binds_of(a, &root))
                .max()
                .unwrap_or_else(|| panic!("the home is bound: {a:?}"));
            let ssh = at_seq(a, &["--tmpfs", &st(&home.join(".ssh"))]);
            let netrc = at_seq(a, &["--ro-bind", "/dev/null", &st(&home.join(".netrc"))]);
            assert!(
                ssh.iter().any(|i| *i > last_grant) && netrc.iter().any(|i| *i > last_grant),
                "every cover after every grant of {place:?}: {a:?}"
            );
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| n.contains("as before") && n.contains(&tildify(place))),
                "{:?}",
                cmd.notes
            );
        }
    }

    /// The mount table's mount points, with the kernel's octal escapes for
    /// a space and a backslash undone, and a name that is not valid text
    /// kept as the bytes it is; the kernel's own table names its root and
    /// `/proc` this way. A table with a line of fewer than five fields, or
    /// with no line, tells nothing (`None`), never "nothing is mounted".
    #[test]
    fn the_mount_table_names_its_mount_points() {
        use std::os::unix::ffi::OsStrExt;
        let real = mount_points_of(&fs::read("/proc/self/mountinfo").unwrap()).unwrap();
        for p in ["/", "/proc"] {
            assert!(real.contains(&PathBuf::from(p)), "{p} in {real:?}");
        }
        let table = b"22 1 0:21 / /proc rw - proc proc rw\n\
                      90 30 0:50 / /home/u/my\\040nas rw - fuse.sshfs nas rw\n\
                      91 30 0:51 / /home/u/back\\134slash rw - tmpfs t rw\n\
                      92 30 0:52 / /home/u/disk\xff rw - ext4 /dev/sdb1 rw\n";
        assert_eq!(
            mount_points_of(table),
            Some(vec![
                PathBuf::from("/proc"),
                PathBuf::from("/home/u/my nas"),
                PathBuf::from("/home/u/back\\slash"),
                PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/u/disk\xff")),
            ])
        );
        assert_eq!(
            mount_points_of(b"22 1 0:21 / /proc rw - proc proc rw\n23 1 0:22 /\n"),
            None
        );
        assert_eq!(mount_points_of(b""), None);
    }

    /// A mount table that SAM cannot read, or a mount point at the top
    /// whose name is not valid text: with the whole home read-only, that
    /// start shows the home as one read-only mount with its covers, as
    /// before, and says why, so the protection against a mount whose
    /// server no longer answers never switches itself off. Read as text,
    /// such a table read as empty and every entry was opened by itself.
    /// "Your files" says that SAM could not tell and shows its entries.
    #[test]
    fn a_mount_table_that_tells_nothing_keeps_the_home_as_one_mount() {
        use std::os::unix::ffi::OsStrExt;
        let (_t, root) = scratch();
        let home = root.join("home");
        let odd = std::ffi::OsStr::from_bytes(b"disk\xff");
        for d in [Path::new("Projects"), Path::new(".ssh"), Path::new(odd)] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".netrc"), "x").unwrap();
        let c = read_only_home(&home);
        let covered = |c: &LaunchContext, plan: &StartPlan| {
            let a = Bubblewrap.build_from(c, plan).unwrap().args;
            assert!(at_seq(&a, &["--tmpfs", &st(&home)]).is_empty(), "{a:?}");
            assert!(!binds_of(&a, &home).is_empty(), "{a:?}");
            assert!(!at_seq(&a, &["--tmpfs", &st(&home.join(".ssh"))]).is_empty());
            let netrc = st(&home.join(".netrc"));
            assert!(!at_seq(&a, &["--ro-bind", "/dev/null", &netrc]).is_empty());
        };
        // Not readable.
        MOUNT_TABLE.with(|m| *m.borrow_mut() = Some(None));
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.rebuilt_folders().is_empty());
        assert!(
            plan.top.notes.iter().any(|n| n.contains("mount table")),
            "{:?}",
            plan.top.notes
        );
        covered(&c, &plan);
        let mut files = start_in(&home);
        files.permissions.filesystem.files = Access::Ro;
        let plan = StartPlan::decide(&files, Mode::Look);
        assert!(plan.top.notes.iter().any(|n| n.contains("mount table")));
        assert!(plan
            .grants
            .iter()
            .any(|g| g.source == home.join("Projects")));
        // A mount point whose name is not valid text.
        let mut line = b"90 30 0:50 / ".to_vec();
        line.extend_from_slice(home.join(odd).as_os_str().as_bytes());
        line.extend_from_slice(b" rw - ext4 /dev/sdb1 rw\n");
        MOUNT_TABLE.with(|m| *m.borrow_mut() = Some(Some(line)));
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.rebuilt_folders().is_empty());
        assert!(
            plan.top
                .notes
                .iter()
                .any(|n| n.contains("something is mounted at")),
            "{:?}",
            plan.top.notes
        );
        covered(&c, &plan);
        MOUNT_TABLE.with(|m| *m.borrow_mut() = None);
    }

    /// The home kept behind a link (`~` a link to `/var/home/u`, as on
    /// Fedora Atomic): a grant of the home's real place, or of the folder
    /// above it, keeps the home as one read-only mount with its covers, as
    /// a grant of the home by its name does.
    #[test]
    fn a_grant_of_the_real_place_of_a_home_behind_a_link_keeps_the_home_as_one_mount() {
        let (_t, root) = scratch();
        let real = root.join("var/home/u");
        fs::create_dir_all(real.join(".ssh")).unwrap();
        fs::create_dir_all(real.join("Projects")).unwrap();
        fs::write(real.join(".netrc"), "x").unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        let home = root.join("home/u");
        std::os::unix::fs::symlink(&real, &home).unwrap();
        for place in [real.clone(), root.join("var/home")] {
            let mut c = read_only_home(&home);
            c.permissions.filesystem.custom_read = vec![st(&place)];
            let plan = StartPlan::decide(&c, Mode::Look);
            assert!(plan.rebuilt_folders().is_empty(), "{place:?}");
            assert!(
                plan.top.notes.iter().any(|n| n.contains("as before")),
                "{place:?}: {:?}",
                plan.top.notes
            );
        }
        // The control: a grant beside the home rebuilds it.
        let mut c = read_only_home(&home);
        fs::create_dir_all(root.join("var/data")).unwrap();
        c.permissions.filesystem.custom_read = vec![st(&root.join("var/data"))];
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.rebuilt_folders().contains(&home));
    }

    /// Something mounted at an entry of the top of the home (a second
    /// drive, a network folder), as the mount table names it: SAM never
    /// opens such a place by itself, since one whose server no longer
    /// answers would hold up the start, which the single mount of the home
    /// never did. With the whole home read-only, that start shows the home
    /// as one read-only mount with its covers, as before, and says why; a
    /// small folder that holds a mount point (`~/.cargo/registry`) keeps
    /// its covers and is bound whole; and "your files" does not show such
    /// an entry, says why, and shows the others.
    #[test]
    fn a_mount_at_the_top_of_the_home_is_never_opened_by_itself() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in ["nas", "Projects", ".ssh", ".cargo/registry"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".netrc"), "x").unwrap();
        fs::write(home.join(".cargo/credentials.toml"), "x").unwrap();
        let table = |at: &str| {
            let line = format!(
                "90 30 0:50 / {} rw - fuse.sshfs nas rw\n",
                st(&home.join(at))
            );
            MOUNT_TABLE.with(|m| *m.borrow_mut() = Some(Some(line.into_bytes())));
        };
        // At the top.
        table("nas");
        let c = read_only_home(&home);
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan.rebuilt_folders().is_empty());
        plan.hold();
        assert_eq!(plan.grants_from(Origin::Rebuilt).count(), 0);
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let a = &cmd.args;
        assert!(at_seq(a, &["--tmpfs", &st(&home)]).is_empty(), "{a:?}");
        assert!(!binds_of(a, &home).is_empty(), "{a:?}");
        assert!(!at_seq(a, &["--tmpfs", &st(&home.join(".ssh"))]).is_empty());
        assert!(!at_seq(a, &["--ro-bind", "/dev/null", &st(&home.join(".netrc"))]).is_empty());
        assert!(!a.contains(&st(&home.join("nas"))), "{a:?}");
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains("something is mounted at") && n.contains("nas")),
            "{:?}",
            cmd.notes
        );
        drop(plan);
        // In a small folder.
        table(".cargo/registry");
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.rebuilt_folders().contains(&home));
        assert!(!plan.rebuilt_folders().contains(&home.join(".cargo")));
        let a = Bubblewrap.build_from(&c, &plan).unwrap().args;
        assert!(!binds_of(&a, &home.join(".cargo")).is_empty(), "{a:?}");
        let creds = st(&home.join(".cargo/credentials.toml"));
        assert!(
            !at_seq(&a, &["--ro-bind", "/dev/null", &creds]).is_empty(),
            "{a:?}"
        );
        // "Your files".
        table("nas");
        let mut c = start_in(&home);
        c.permissions.filesystem.files = Access::Ro;
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.grants.iter().all(|g| g.source != home.join("nas")));
        assert!(plan
            .grants
            .iter()
            .any(|g| g.source == home.join("Projects")));
        assert!(
            plan.top
                .notes
                .iter()
                .any(|n| n.contains("SAM does not show") && n.contains("nas")),
            "{:?}",
            plan.top.notes
        );
        MOUNT_TABLE.with(|m| *m.borrow_mut() = None);
    }

    /// A password file kept as a link whose file is not there yet
    /// (`~/.git-credentials` a link to `dots/git-credentials`): the folder
    /// it would lie in, `~/dots`, is rebuilt like one that holds it, so a
    /// file Git's credential store makes there while the app runs stays
    /// absent; its other entries are bound by themselves.
    #[test]
    fn the_folder_a_missing_password_file_kept_as_a_link_would_lie_in_is_rebuilt() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join("dots")).unwrap();
        fs::write(home.join("dots/vimrc"), "x").unwrap();
        std::os::unix::fs::symlink("dots/git-credentials", home.join(".git-credentials")).unwrap();
        let c = read_only_home(&home);
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(
            plan.rebuilt_folders().contains(&home.join("dots")),
            "{:?}",
            plan.rebuilt_folders()
        );
        assert!(plan
            .grants_from(Origin::Rebuilt)
            .any(|g| g.source == home.join("dots/vimrc")));
    }

    /// A small folder with more entries than [`REBUILT_FOLDER_LIMIT`] is
    /// not rebuilt, so the start stays quick: it is bound whole with the
    /// cover over its password file, as before. One with exactly that many
    /// entries is rebuilt.
    #[test]
    fn a_small_folder_too_big_to_rebuild_keeps_its_covers() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let cargo = home.join(".cargo");
        fs::create_dir_all(&cargo).unwrap();
        fs::write(cargo.join("credentials.toml"), "x").unwrap();
        for i in 0..REBUILT_FOLDER_LIMIT {
            fs::write(cargo.join(format!("crate-{i}")), "x").unwrap();
        }
        let c = read_only_home(&home);
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(!plan.rebuilt_folders().contains(&cargo));
        let a = Bubblewrap.build_from(&c, &plan).unwrap().args;
        assert!(!binds_of(&a, &cargo).is_empty(), "{a:?}");
        let creds = st(&cargo.join("credentials.toml"));
        assert!(
            !at_seq(&a, &["--ro-bind", "/dev/null", &creds]).is_empty(),
            "{a:?}"
        );
        fs::remove_file(cargo.join("crate-0")).unwrap();
        let plan = StartPlan::decide(&c, Mode::Look);
        assert!(plan.rebuilt_folders().contains(&cargo));
    }

    /// A hidden setting kept as a link into a visible folder makes that
    /// folder read-only in the start, from the one listing of the top: the
    /// entry `~/dotfiles` (where `~/.vim` leads) and the user folder
    /// Documents only "your files" grants (where `~/.emacs.d` leads), each
    /// named; an ordinary entry stays writable.
    #[test]
    fn a_hidden_setting_kept_in_a_visible_folder_is_shown_read_only() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        for d in ["dotfiles/vim", "Documents/emacs"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        symlink("dotfiles/vim", home.join(".vim")).unwrap();
        symlink("Documents/emacs", home.join(".emacs.d")).unwrap();
        c.host
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let listed = TOP_LISTED.with(|n| n.get());
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert_eq!(TOP_LISTED.with(|n| n.get()) - listed, 1, "one listing");
        let entry = |n: &str| {
            plan.grants_from(Origin::Entry)
                .find(|g| g.source == home.join(n))
                .map(|g| g.writable)
        };
        assert_eq!(entry("dotfiles"), Some(false));
        assert_eq!(entry("Projects"), Some(true));
        assert!(plan
            .user_folders
            .iter()
            .any(|(k, a, s)| *k == "documents" && *a == Access::Ro && s.is_ok()));
        let notes = plan.top.notes.join("\n");
        assert!(
            notes.contains(".vim") && notes.contains(".emacs.d"),
            "{notes}"
        );
    }

    /// The note that a link at the top leads to a place SAM does not show
    /// asks the plan: none where an extra folder shows that place
    /// (`~/Git` a link to `~/.config/git`, granted read-only) or SAM's own
    /// font binds do (`~/Fonts` a link to `~/.local/share/fonts`); one where
    /// nothing does (`~/Notes`).
    #[test]
    fn a_link_into_a_place_another_grant_shows_gets_no_not_shown_note() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let mut c = your_files_start(&root, Access::Rw);
        let home = c.host.home.clone();
        for d in [".config/git", ".local/share/fonts"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        symlink(".config/git", home.join("Git")).unwrap();
        symlink(".local/share/fonts", home.join("Fonts")).unwrap();
        c.permissions.filesystem.custom_read =
            vec![home.join(".config/git").to_string_lossy().into_owned()];
        let plan = StartPlan::decide(&c, Mode::Hold);
        let said = |name: &str| {
            plan.top
                .notes
                .iter()
                .any(|n| n.contains(&format!("{name} leads to")))
        };
        assert!(!said("Git"), "{:?}", plan.top.notes);
        assert!(!said("Fonts"), "{:?}", plan.top.notes);
        assert!(said("Notes"), "{:?}", plan.top.notes);
    }

    /// A stand-in for decision 7 of 2026-11-23: a home with `Music`, a
    /// link to `data/music`, granted as an extra folder (writable or
    /// read-only) where it led to `data/music` when it was granted; the
    /// folder `data/docs` another program may point it to.
    fn music_granted(root: &Path, write: bool) -> (LaunchContext, PathBuf, String) {
        use std::os::unix::fs::symlink;
        let home = root.join("home");
        for d in ["data/music", "data/docs", "home/.config"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        symlink(root.join("data/music"), home.join("Music")).unwrap();
        let mut c = start_in(&home);
        let written = home.join("Music").to_string_lossy().into_owned();
        if write {
            c.permissions.filesystem.custom_write = vec![written.clone()];
        } else {
            c.permissions.filesystem.custom_read = vec![written.clone()];
        }
        c.folder_places.insert(
            written.clone(),
            root.join("data/music").to_string_lossy().into_owned(),
        );
        (c, home.join("Music"), written)
    }

    /// Points the link `link` to `to`.
    fn repoint(link: &Path, to: &Path) {
        fs::remove_file(link).unwrap();
        std::os::unix::fs::symlink(to, link).unwrap();
    }

    /// An extra folder whose link leads elsewhere than where it led when
    /// the person granted it is a moved folder, read-only or writable: not
    /// bound, not held, named with both places, and the start's plan says
    /// so; where it still leads to the remembered place it is bound as
    /// granted. Nothing binds the new place.
    #[test]
    fn a_moved_extra_folder_is_neither_bound_nor_held() {
        for write in [true, false] {
            let (_t, root) = scratch();
            let (c, link, written) = music_granted(&root, write);
            let origin = if write {
                Origin::ExtraWrite
            } else {
                Origin::ExtraRead
            };
            let mut plan = StartPlan::decide(&c, Mode::Hold);
            let g = plan.grants_from(origin).next().unwrap();
            assert_eq!(g.why, Why::Granted, "{g:?}");
            assert!(plan.moved_folders().is_empty());
            plan.hold();
            assert_eq!(plan.holds(), 1);
            repoint(&link, &root.join("data/docs"));
            let mut plan = StartPlan::decide(&c, Mode::Hold);
            let g = plan.grants_from(origin).next().unwrap();
            let moved = sam_core::model::MovedFolder {
                folder: written.clone(),
                write,
                was: Some(root.join("data/music").to_string_lossy().into_owned()),
                now: Some(root.join("data/docs").to_string_lossy().into_owned()),
            };
            assert_eq!(g.why, Why::Moved(moved.clone()), "{g:?}");
            assert!(!g.bound());
            assert_eq!(plan.moved_folders(), [moved]);
            plan.hold();
            assert_eq!(plan.holds(), 0, "a moved folder is not held");
            let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
            let docs = root.join("data/docs").to_string_lossy().into_owned();
            assert!(
                !cmd.args.iter().any(|a| a.starts_with(&docs)),
                "{:?}",
                cmd.args
            );
            assert!(!crate::shown_extra_folders_of(&plan).contains(&written));
        }
    }

    /// The comparison comes right after a link the start leaves out, which
    /// keeps its answer and its note (a link into `/tmp`, writable or
    /// read-only), and before every other answer: a writable folder whose
    /// link now leads to a start place (`~/.config/autostart`) is moved,
    /// never shown read-only there; confirmed there, it is a start place
    /// again.
    #[test]
    fn a_moved_folder_comes_after_a_left_out_link_and_before_a_start_place() {
        let (_t, root) = scratch();
        let (c, link, written) = music_granted(&root, true);
        let home = c.host.home.clone();
        let autostart = home.join(".config/autostart");
        fs::create_dir_all(&autostart).unwrap();
        repoint(&link, &autostart);
        let plan = StartPlan::decide(&c, Mode::Hold);
        let g = plan.grants_from(Origin::ExtraWrite).next().unwrap();
        assert!(matches!(g.why, Why::Moved(_)), "{g:?}");
        let mut confirmed = c.clone();
        confirmed
            .folder_places
            .insert(written, autostart.to_string_lossy().into_owned());
        let plan = StartPlan::decide(&confirmed, Mode::Hold);
        let g = plan.grants_from(Origin::ExtraWrite).next().unwrap();
        assert!(matches!(g.why, Why::StartPlace(_)), "{g:?}");
        // Into /tmp, where programs outside the sandbox listen: left out.
        let tmp = tempfile::tempdir().unwrap();
        repoint(&link, tmp.path());
        let plan = StartPlan::decide(&c, Mode::Hold);
        let g = plan.grants_from(Origin::ExtraWrite).next().unwrap();
        assert!(matches!(g.why, Why::LeftOut(_)), "{g:?}");
        assert!(plan.moved_folders().is_empty());
        // The same for a read-only folder.
        let (_t, root) = scratch();
        let (c, link, _) = music_granted(&root, false);
        repoint(&link, tmp.path());
        let plan = StartPlan::decide(&c, Mode::Hold);
        let g = plan.grants_from(Origin::ExtraRead).next().unwrap();
        assert!(matches!(g.why, Why::LeftOut(_)), "{g:?}");
        assert!(plan.moved_folders().is_empty());
    }

    /// A place the plan's one look did not find is not compared at that
    /// start (owner decision B of 2026-12-09), and nothing is bound there.
    /// Made there after the look (the new place renamed away around the
    /// plan's look and back), the link on the way stops the start: the new
    /// place is never bound. The first start that finds it compares it.
    #[test]
    fn a_place_not_found_is_not_compared_and_never_bound_later() {
        let (_t, root) = scratch();
        let (c, link, _) = music_granted(&root, true);
        fs::rename(root.join("data/docs"), root.join("data/away")).unwrap();
        repoint(&link, &root.join("data/docs"));
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan.moved_folders().is_empty());
        plan.hold();
        fs::rename(root.join("data/away"), root.join("data/docs")).unwrap();
        let docs = root.join("data/docs").to_string_lossy().into_owned();
        match Bubblewrap.build_from(&c, &plan) {
            Ok(cmd) => assert!(
                !cmd.args.iter().any(|a| a.starts_with(&docs)),
                "{:?}",
                cmd.args
            ),
            Err(e) => assert!(sam_core::error::changed_place_of(&e).is_some(), "{e:#}"),
        }
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert_eq!(plan.moved_folders().len(), 1);
    }

    /// The link re-pointed after the plan's look: the plan binds the place
    /// it found, which is where the person granted it, and never the new
    /// one.
    #[test]
    fn a_link_repointed_after_the_plan_is_never_followed_to_the_new_place() {
        let (_t, root) = scratch();
        let (c, link, _) = music_granted(&root, true);
        let mut plan = StartPlan::decide(&c, Mode::Hold);
        plan.hold();
        repoint(&link, &root.join("data/docs"));
        let cmd = Bubblewrap.build_from(&c, &plan).unwrap();
        let docs = root.join("data/docs").to_string_lossy().into_owned();
        assert!(
            !cmd.args.iter().any(|a| a.starts_with(&docs)),
            "{:?}",
            cmd.args
        );
        let music = root.join("data/music").to_string_lossy().into_owned();
        assert!(cmd.args.contains(&music), "{:?}", cmd.args);
    }

    /// With nothing remembered (a record from before decision 7), an own
    /// link is compared with where it is written: a plain folder, written
    /// with `/` at the end or `/./`, and a home behind a link raise no
    /// alarm; a folder that is now a link does.
    #[test]
    fn with_nothing_remembered_a_folder_is_compared_with_where_it_is_written() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        fs::create_dir_all(root.join("var/home/u/work")).unwrap();
        fs::create_dir_all(root.join("data/other")).unwrap();
        symlink(root.join("var/home"), root.join("home")).unwrap();
        let home = root.join("home/u");
        let mut c = start_in(&home);
        let at = |rest: &str| format!("{}/{rest}", home.display());
        c.permissions.filesystem.custom_write = vec![at("work/"), at("./work")];
        c.permissions.filesystem.custom_read = vec![at("work")];
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert!(plan.moved_folders().is_empty(), "{:?}", plan.grants);
        // The plain folder replaced by a link to another place.
        let real = root.join("var/home/u/work");
        fs::remove_dir(&real).unwrap();
        symlink(root.join("data/other"), &real).unwrap();
        let plan = StartPlan::decide(&c, Mode::Hold);
        assert_eq!(plan.moved_folders().len(), 3, "{:?}", plan.grants);
    }
}
