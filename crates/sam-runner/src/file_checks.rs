// SPDX-License-Identifier: GPL-3.0-or-later
//! The sandbox check's file checks: what it expects at the home, at each
//! user folder and at each extra folder, taken from the start's own plan
//! ([`sam_sandbox::answers::Answers`]) and capped by rules of the check's
//! own, computed from the settings ([`file_checks`]). One function for the
//! check's start, for the key that says whether an app's check is current,
//! and for the tests.
//!
//! At each place a probe goes, the check expects the lowest of four:
//! - what the plan shows where the probe goes (the plan is never worked
//!   out again here);
//! - the most that any setting grants there, where a grant the shared
//!   refusal rules refuse grants nothing (the settings ceiling);
//! - its own rules: nothing inside SAM's own folders, no key folder or
//!   credential store the settings do not give, and start places at most
//!   read-only, wherever the app reaches them, and the home at most
//!   read-only where a start place or a folder named like SAM's leads to
//!   the whole writable home;
//! - what the person may do there outside the sandbox: at most read-only
//!   where the computer itself refuses them writing (a read-only drive, a
//!   file of another user), judged where SAM plans the check
//!   ([`probe::person_can_write`]; the owner's decision on review O1 of
//!   PR 213). It only lowers an expectation: the probe still fails such a
//!   place where the app can write it.
//!
//! A plan that shows less than the settings is expected as it shows. One
//! that shows more than the settings or SAM's rules allow fails the check,
//! since the sandbox shows what the plan says. Which of two grants wins
//! at one place is the plan's answer: the reference model double-checks
//! it in SAM's tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sam_core::config::Config;
use sam_core::i18n::n_;
use sam_core::permissions::{Access as Perm, HostRuntime, PermissionSet, XDG_DIR_KEYS};
use sam_core::places::{resolve, ThisStart, TopRules};
use sam_core::{AppEntry, HostInfo, LaunchContext, Paths};
use sam_sandbox::answers::{Answers, ExtraWhy, Lookup};
use sam_sandbox::plan::{Mode, StartPlan};

use crate::probe::{self, Access, ProbeCheck, ProbeTest};

/// The ids of the checks [`file_checks`] makes: the home, the app's own
/// home apart from it, that it is not the home, and `HOME` naming it
/// ([`own_home_checks`]), each user folder by its key, and the extra
/// folders.
pub(crate) const FILE_IDS: &[&str] = &[
    "home",
    OWN_HOME_ID,
    OWN_HOME_NOT_HOME_ID,
    "own-home-variable",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "desktop",
    "custom",
];

/// The id of the check of the app's own home apart from the home
/// ([`own_home_checks`]).
pub(crate) const OWN_HOME_ID: &str = "own-home";

/// The id of the check that the app's own home apart from the home is not
/// the person's home itself ([`own_home_checks`]).
pub(crate) const OWN_HOME_NOT_HOME_ID: &str = "own-home-not-home";

/// The app id of the check's plan for settings that belong to no app yet:
/// no app's own folders are named by it.
const NO_APP: &str = ".no-app";

/// What a start would show of the computer's files, decided before the
/// start as a preview decides it ([`sam_sandbox::plan::Mode::Look`]:
/// nothing is made, moved, held or registered), for the app `app` with the
/// permissions `p` on `host`, with SAM's folders from `paths` and `cfg`:
/// the app's own home where SAM keeps it, its arguments and where each
/// extra folder led when the person granted it, as the check's start has
/// them (decision 7 of 2026-11-23). For settings of no app (`None`: SAM's
/// tests and records), a private home SAM never makes and each extra
/// folder where it leads now, so that none reads as moved. The check's
/// start takes its own plan instead ([`crate::verify::at_the_start`]);
/// both decide on the same context, so they answer alike unless the
/// computer changed in between.
pub fn answers_before_start(
    app: Option<&AppEntry>,
    p: &PermissionSet,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> Answers {
    let ctx = look_context(app, p, cfg, paths, host);
    StartPlan::decide(&ctx, Mode::Look).answers()
}

/// The start's context of [`answers_before_start`], as `prepare` makes it
/// for the check's start, without what only a start makes (its start
/// folder, its sockets, SAM's helper).
fn look_context(
    app: Option<&AppEntry>,
    p: &PermissionSet,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> LaunchContext {
    let id = app.map_or(NO_APP, |a| a.id.as_str());
    let extraction = app.and_then(|a| a.extraction.as_ref());
    let folder_places = match app {
        Some(a) => a.folder_places.clone(),
        None => {
            let mut places = BTreeMap::new();
            sam_core::places::remember_new_folders(None, p, &mut places);
            places
        }
    };
    LaunchContext {
        app_id: id.to_string(),
        app_name: app
            .map(|a| a.display_name().to_string())
            .unwrap_or_default(),
        appdir: extraction.map(|x| x.appdir.clone()).unwrap_or_default(),
        sandbox_appdir: PathBuf::from("/opt/app"),
        entry: extraction.map(|x| x.entry.clone()).unwrap_or_default(),
        appimage: None,
        // As `prepare` takes it for the check's start, which names none.
        owd: std::env::current_dir().unwrap_or_else(|_| host.home.clone()),
        args: app.map(|a| a.profile.args.clone()).unwrap_or_default(),
        permissions: p.clone(),
        host: host.clone(),
        private_home: paths.app_home(id),
        runtime_dir: paths.runtime_dir(id).join("look"),
        app_env: Vec::new(),
        dbus_proxy_socket: None,
        sound_socket: None,
        wayland_socket: None,
        helper: None,
        own_terminal: false,
        tracer: None,
        extra_binds: Vec::new(),
        appdir_overlay: None,
        sam_dirs: paths.sam_dirs(&cfg.extraction.location),
        sam_programs: sam_core::util::own_programs(),
        sam_program_folder: std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf)),
        room_socket: None,
        only_start: false,
        folder_places,
    }
}

/// The user folders the check probes, by key, with their titles.
const USER_FOLDERS: [(&str, &str); 6] = [
    ("documents", n_("Documents")),
    ("downloads", n_("Downloads")),
    ("pictures", n_("Pictures")),
    ("music", n_("Music")),
    ("videos", n_("Videos")),
    ("desktop", n_("Desktop folder")),
];

/// The lists the check keeps of its own, computed from the settings and
/// this computer, never read from the plan.
#[derive(Debug, Clone, Default)]
pub struct Lists {
    /// What the check's start adds to its permissions: SAM's runtime
    /// folders, SAM's own folders and the hidden links at the top of the
    /// home (it opens no folder and has no bind of SAM's).
    pub this: ThisStart,
    /// SAM's own folders in this start ([`sam_core::places::sams_folders`]).
    pub sams: Vec<PathBuf>,
    /// The start places, as named ([`sam_core::places::protected_places`],
    /// which holds SAM's folder names too).
    pub start_places: Vec<PathBuf>,
    /// The key folders and credential stores the settings do not give, as
    /// named.
    pub hidden: Vec<PathBuf>,
    /// The whole home is writable and a start place or a folder named like
    /// SAM's that SAM does not hide leads to it: the home and everything
    /// shown through it are read-only.
    pub home_locked: bool,
    /// The host folders the sandbox shows by itself (bound whole, bound
    /// inside a folder it makes itself, or the fonts and theme files a
    /// private home binds on its own): no probe at a place in them.
    pub on_its_own: Vec<PathBuf>,
    /// The folders the sandbox makes itself (`/etc`, `/run`, `/proc`,
    /// `/dev`, `/sys`, and `/usr` with `/usr/share` where only part of
    /// `/usr` is shown): at a place in one of them nothing of the computer
    /// is shown, apart from what `on_its_own` lists deeper.
    pub made: Vec<PathBuf>,
    /// Where each link at the top of the home leads that "your files"
    /// makes anew, and whether it shows that place writable.
    pub files_links: Vec<(PathBuf, bool)>,
}

impl Lists {
    /// The lists for an app with the permissions `p` on `host`, with SAM's
    /// folders from `paths` and `cfg`.
    pub fn of(p: &PermissionSet, cfg: &Config, paths: &Paths, host: &HostInfo) -> Lists {
        let fs = &p.filesystem;
        let home = &host.home;
        // SAM's own folders, the list the sandbox hides: also the folders
        // named like them while SAM keeps its own elsewhere, decided for
        // what this start shows as the sandbox decides it. The check's
        // start has no extra binds of SAM's.
        let sams = sam_core::places::sams_folders(
            home,
            &paths.sam_dirs(&cfg.extraction.location),
            &sam_core::places::shown_folders(p, host),
        );
        let this = ThisStart {
            writable: Vec::new(),
            sam_runtime: crate::launch::sam_runtime_folders(paths),
            sams: sams.clone(),
            hidden_links: match fs.files.is_granted() {
                true => sam_core::places::hidden_links_at_top(home),
                false => Vec::new(),
            },
        };
        let start_places = sam_core::places::protected_places(home)
            .iter()
            .map(|rel| home.join(rel))
            .collect();
        let mut hidden: Vec<PathBuf> = Vec::new();
        if !fs.ssh_given() {
            hidden.push(home.join(".ssh"));
        }
        if !fs.gnupg_given() {
            hidden.push(home.join(".gnupg"));
        }
        if !fs.hidden_files_given() {
            hidden.extend(
                sam_core::places::sensitive_places(home)
                    .iter()
                    .map(|rel| home.join(rel)),
            );
        }
        let home_locked = fs.home
            && fs.home_access == Perm::Rw
            && sam_core::places::protected_place_at_home(home, &sams).is_some();
        // The fonts and theme files a private home binds on its own: only
        // those with no link on their way in the home, judged as the
        // sandbox judges them.
        let own: Vec<PathBuf> = if fs.home {
            Vec::new()
        } else {
            sam_core::places::own_places_from_settings(p, host, &sams, &this)
                .into_iter()
                .filter(|(_, d)| *d == sam_core::places::OwnBind::Bind)
                .map(|(rel, _)| home.join(rel))
                .collect()
        };
        // The host folders bound whole, `/usr` only where it is shown
        // whole, and the places the sandbox binds inside the folders it
        // makes itself (its parts of `/etc`, the name service's folder, the
        // processor and device trees, the device folders), from the lists
        // the sandbox binds them from.
        let minimal = p.advanced.host_runtime == HostRuntime::Minimal;
        let on_its_own = ["/bin", "/sbin", "/lib", "/lib32", "/lib64"]
            .iter()
            .chain((!minimal).then_some(&"/usr"))
            .chain(&["/var/cache/fontconfig"])
            .map(PathBuf::from)
            .chain(sam_sandbox::system_places(p))
            .chain(host.extra_lib_dirs.iter().cloned())
            .chain(own.iter().flat_map(|o| [o.clone(), resolve(o)]))
            .collect();
        let mut made: Vec<PathBuf> = ["/etc", "/run", "/proc", "/dev", "/sys"]
            .iter()
            .map(PathBuf::from)
            .collect();
        if minimal {
            made.push(PathBuf::from("/usr"));
            made.push(PathBuf::from("/usr/share"));
        }
        let files_links = files_links(p, host, &this);
        Lists {
            this,
            sams,
            start_places,
            hidden,
            home_locked,
            on_its_own,
            made,
            files_links,
        }
    }
}

/// Where each link at the top of the home leads that "your files" makes
/// anew (a name that does not start with a dot, not a user folder's
/// place), and whether it shows that place writable: only a place the
/// start binds for it, judged by the start's own rule
/// ([`sam_core::places::top_link_target`]: outside the home, not left out,
/// not a system folder, the home or a folder above it, nor SAM's folders,
/// keys, credential stores or start places), never by the link's name; none
/// where "your files" is not granted or shows nothing at the top.
fn files_links(p: &PermissionSet, host: &HostInfo, this: &ThisStart) -> Vec<(PathBuf, bool)> {
    use sam_core::places::{follow, top_link_refused, top_link_target, TopLinkTarget};
    let fs = &p.filesystem;
    if !fs.files.is_granted() {
        return Vec::new();
    }
    let rules = sam_core::places::TopRules::for_start(host, this);
    if rules.top_left_out().is_some() {
        return Vec::new();
    }
    let home = &host.home;
    let real_home = resolve(home);
    let Ok(rd) = std::fs::read_dir(home) else {
        return Vec::new();
    };
    let links: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_symlink()))
        .map(|e| home.join(e.file_name()))
        .collect();
    let rw = fs.files == Perm::Rw;
    // As the start counts them: each place outside the home that another
    // such link shows is one the app can change when "your files" is read
    // and write.
    let mut this = this.clone();
    if rw {
        for at in &links {
            let leads = follow(at).leads;
            let outside = !(leads.starts_with(home) || leads.starts_with(&real_home));
            if outside && !top_link_refused(&leads, home, &rules, &this.sams) {
                this.writable.push(leads);
            }
        }
    }
    let user_places: Vec<&Path> = XDG_DIR_KEYS
        .iter()
        .filter_map(|k| host.xdg_dir(k))
        .collect();
    links
        .iter()
        .filter(|at| {
            let name = at.file_name().unwrap_or_default();
            !user_places
                .iter()
                .any(|d| *d == at.as_path() || *d == real_home.join(name))
        })
        .filter_map(|at| {
            let leads = follow(at).leads;
            let target = top_link_target(p, host, at, &leads, &rules, &this.sams, &this);
            (target == TopLinkTarget::Shown).then(|| (resolve(&leads), rw))
        })
        .collect()
}

fn level(a: Perm) -> Access {
    match a {
        Perm::None => Access::Hidden,
        Perm::Ro => Access::ReadOnly,
        Perm::Rw => Access::ReadWrite,
    }
}

fn rank(a: Access) -> u8 {
    match a {
        Access::Hidden => 0,
        Access::ReadOnly => 1,
        Access::ReadWrite => 2,
    }
}

pub(crate) fn lowest(a: Access, b: Access) -> Access {
    if rank(a) <= rank(b) {
        a
    } else {
        b
    }
}

/// The most the person may do with the object at `path` (links followed)
/// outside the sandbox, judged where SAM plans the check: read and write
/// where they may write it or could change its mode, else read-only
/// ([`probe::person_can_write`]). The check's fourth part (the owner's
/// decision on review O1 of PR 213): a place the computer itself refuses
/// to write, under a grant that allows writing, failed a sandbox that did
/// what it should. It only lowers an expectation, so it is never less
/// safe: the probe still fails a place expected read-only that the app
/// can write, and one it cannot read.
fn outside(path: &Path) -> Access {
    if probe::person_can_write(path) {
        Access::ReadWrite
    } else {
        Access::ReadOnly
    }
}

/// What the plan's grant shows: writable or read-only.
fn shown(rw: bool) -> Access {
    if rw {
        Access::ReadWrite
    } else {
        Access::ReadOnly
    }
}

/// The check's items about the files of a start whose plan answers
/// `answers`, for an app with the permissions `p` on `host`, with the
/// check's own `lists` ([`Lists::of`]): the home, each user folder
/// `user-dirs.dirs` names (that is a folder and not the home itself) and
/// each extra folder of the settings that is a folder, in that order, each
/// probed at the place the settings name and expecting the object found
/// there.
pub fn file_checks(
    answers: &Answers,
    p: &PermissionSet,
    host: &HostInfo,
    lists: &Lists,
) -> Vec<ProbeCheck> {
    let fs = &p.filesystem;
    let home = &host.home;
    let ready = Ready::new(answers, p, host, lists);
    let mut v: Vec<ProbeCheck> = Vec::new();
    // The home. The whole home shown read-only is rebuilt: the folder at
    // the home is an empty folder of the sandbox's own with each entry of
    // the home bound by itself, so the check expects no object of the
    // computer there, only a folder the app can read and not write.
    let rebuilt = fs.home && fs.home_access == Perm::Ro;
    let seen = ready
        .plan
        .shown_at(home)
        .map(|rw| (home.clone(), shown(rw)));
    if let Some(want) = ready.expect(home, seen, false) {
        v.push(item(
            "home",
            if fs.home {
                n_("Your home folder")
            } else {
                n_("Your home folder stays private")
            },
            home.clone(),
            if rebuilt { None } else { probe::identity(home) },
            want,
        ));
    }
    v.extend(own_home_checks(answers, p, home));
    // Each user folder where `user-dirs.dirs` names it: the probe follows
    // links there as Linux does inside the sandbox, and finds what the
    // plan shows where it leads; where the name is not there inside the
    // sandbox, nothing.
    for (key, title) in USER_FOLDERS {
        let Some(path) = host.xdg_dir(key) else {
            continue;
        };
        if !path.is_dir() || path == home {
            continue;
        }
        let seen = ready.reached(path);
        if let Some(want) = ready.expect(path, seen, true) {
            v.push(item(
                key,
                title,
                path.to_path_buf(),
                probe::identity(path),
                want,
            ));
        }
    }
    // Each extra folder, at the name the settings give, expecting the
    // grant's answer: as granted, read-only at a start place, as the
    // writable folder above shows it, nothing in SAM's folders, and as
    // the rest of the plan shows the place where the plan leaves it out.
    for (write, list) in [(false, &fs.custom_read), (true, &fs.custom_write)] {
        for raw in list {
            let answer = answers
                .extra_folders
                .iter()
                .find(|e| e.write == write && e.written == *raw);
            let path = sam_core::util::expand_home(raw);
            if !path.is_dir() {
                continue;
            }
            let granted = shown(write);
            let seen = match answer.map(|e| (&e.why, &e.bound)) {
                Some((ExtraWhy::Granted, bound)) => Some((bound.clone(), granted)),
                Some((ExtraWhy::StartPlace, bound)) => Some((bound.clone(), Access::ReadOnly)),
                Some((ExtraWhy::Below(_), bound)) => ready
                    .plan
                    .shown_at(bound)
                    .map(|rw| (bound.clone(), shown(rw))),
                Some((ExtraWhy::InsideSam, _)) => None,
                Some((ExtraWhy::LeftOut | ExtraWhy::Moved, _)) | None => ready.reached(&path),
            };
            if let Some(want) = ready.expect(&path, seen, false) {
                let title = format!("Extra folder {}", sam_core::util::tildify(&path));
                let host_id = probe::identity(&path);
                v.push(item("custom", &title, path, host_id, want));
            }
        }
    }
    v
}

/// The check's items about the app's own home apart from the home, where
/// the start whose plan answers `answers` shows one: with the whole home's
/// reading kind, its own home at `/run/sam/home`
/// ([`sam_sandbox::reading_kind`]). It is probed there, writable, as the
/// private home SAM keeps for the app (any object where that home is an
/// empty folder of the sandbox's own, made new at each start), and `HOME`
/// must name it, unless the person names `HOME` among the app's own
/// variables (`environment.set`, `environment.passthrough`), whose own
/// probes then expect their value. Apart from what the plan says, the
/// person's home `home` itself must not be there: the probe of the own home
/// takes its object from the plan, and with a home made new at each start
/// it takes any object, so only this second probe fails a sandbox that
/// shows the person's home writable there before SAM's own mounts in it.
/// So a sandbox that leaves the app no writable home of its own, that shows
/// the person's home there, or that leads it to the read-only home, fails
/// the check, while the home's own item expects the home read-only. Where
/// SAM keeps the app's home between starts, another folder shown there
/// fails as well. With a home made new at each start, any other folder
/// shown there writable, not the home itself, passes both probes: neither
/// probe looks at what kind of folder it finds.
fn own_home_checks(answers: &Answers, p: &PermissionSet, home: &Path) -> Vec<ProbeCheck> {
    let Some(own) = &answers.own_home else {
        return Vec::new();
    };
    let mut v = vec![item(
        OWN_HOME_ID,
        n_("The app's own home"),
        own.clone(),
        answers.own_home_from.as_deref().and_then(probe::identity),
        Access::ReadWrite,
    )];
    // The home's own folder is not what the app finds there: a folder
    // probe that expects the home's object hidden passes wherever another
    // object, or nothing, is there. Where the home cannot be looked at,
    // there is no object to compare.
    if let Some(id) = probe::identity(home) {
        v.push(item(
            OWN_HOME_NOT_HOME_ID,
            n_("Your home folder is not the app's own home"),
            own.clone(),
            Some(id),
            Access::Hidden,
        ));
    }
    let env = &p.environment;
    let named = env.passthrough.iter().any(|k| k == "HOME") || env.set.contains_key("HOME");
    if !named {
        v.push(ProbeCheck {
            id: "own-home-variable".into(),
            group: sam_core::i18n::tr("Files"),
            title: sam_core::i18n::tr(n_("HOME names the app's own home")),
            test: ProbeTest::Env {
                name: "HOME".into(),
                expect: Some(own.to_string_lossy().into_owned()),
            },
        });
    }
    v
}

/// A check of the group "Files", with its title in the user's language.
fn item(
    id: &str,
    title: &str,
    path: PathBuf,
    host_id: Option<(u64, u64)>,
    expect: Access,
) -> ProbeCheck {
    ProbeCheck {
        id: id.into(),
        group: sam_core::i18n::tr("Files"),
        title: sam_core::i18n::tr(title),
        test: ProbeTest::Folder {
            path,
            host_id,
            expect,
        },
    }
}

/// The plan's answers, the settings and the check's own lists made ready
/// once for the many places one check asks about, as it asks about each
/// entry at the top of the home: the plan's grants indexed by place
/// ([`Lookup`]), "your files"' rules of this start built, and each place
/// the settings grant and each place of the check's own lists kept with
/// where it really is, each asked of the computer once (review of PR 213,
/// S5: asking for every grant and place again at each entry took seconds
/// for a home with 300 entries, and four times that for 600).
pub(crate) struct Ready<'a> {
    /// The plan's grants and links, indexed.
    pub(crate) plan: Lookup<'a>,
    p: &'a PermissionSet,
    host: &'a HostInfo,
    lists: &'a Lists,
    /// The rules of "your files" at the top of the home for this start.
    top: TopRules,
    /// The home as named and where it really is.
    homes: [PathBuf; 2],
    /// Each place a setting grants (the whole home, each user folder the
    /// shared rules do not refuse, each link "your files" makes anew, each
    /// extra folder the sandbox does not leave out), as the settings ceiling
    /// compares it and where that really is, with the most it grants there.
    grants: Vec<(PathBuf, PathBuf, Access)>,
    /// The key folders and stores not given, as named and where they
    /// really are.
    hidden: Vec<(PathBuf, PathBuf)>,
    /// The start places, as named and where they really are.
    start_places: Vec<(PathBuf, PathBuf)>,
}

impl<'a> Ready<'a> {
    /// The check's questions about a start whose plan answers `answers`,
    /// for an app with the permissions `p` on `host`, with the check's own
    /// `lists`.
    pub(crate) fn new(
        answers: &'a Answers,
        p: &'a PermissionSet,
        host: &'a HostInfo,
        lists: &'a Lists,
    ) -> Ready<'a> {
        let fs = &p.filesystem;
        let home = &host.home;
        let with_real = |named: PathBuf| {
            let real = resolve(&named);
            (named, real)
        };
        let mut grants: Vec<(PathBuf, PathBuf, Access)> = Vec::new();
        let mut grant = |place: PathBuf, a: Access| {
            let (named, real) = with_real(place);
            grants.push((named, real, a));
        };
        if fs.home {
            grant(home.clone(), level(fs.home_access));
        }
        // Each user folder's switch, or "your files" where it is not set, at
        // its place, unless the shared rules refuse it.
        for key in XDG_DIR_KEYS {
            let a = fs.user_folder(key);
            if !a.is_granted()
                || sam_core::places::user_folder_refused(p, host, key, &lists.this).is_some()
            {
                continue;
            }
            let place = host
                .xdg_dir(key)
                .and_then(|d| sam_core::places::user_folder_place(d, home));
            if let Some(place) = place {
                grant(place, level(a));
            }
        }
        // Where a link at the top that "your files" makes anew leads.
        for (target, rw) in &lists.files_links {
            grant(target.clone(), shown(*rw));
        }
        // Each extra folder, where it binds, unless the sandbox leaves it out.
        for (write, list) in [(false, &fs.custom_read), (true, &fs.custom_write)] {
            for raw in list {
                let named = sam_core::util::expand_home(raw);
                let left_out =
                    sam_core::places::linked_place_left_out(p, host, &named, write, &lists.this)
                        .is_some();
                if !left_out {
                    grant(resolve(&named), shown(write));
                }
            }
        }
        Ready {
            plan: answers.lookup(),
            p,
            host,
            lists,
            top: TopRules::for_start(host, &lists.this),
            homes: [home.clone(), resolve(home)],
            grants,
            hidden: lists.hidden.iter().cloned().map(with_real).collect(),
            start_places: lists.start_places.iter().cloned().map(with_real).collect(),
        }
    }

    /// Where the app reaches the host path `path` inside the sandbox of the
    /// plan, and what the plan shows there; `None` where the name is not
    /// there inside the sandbox.
    pub(crate) fn reached(&self, path: &Path) -> Option<(PathBuf, Access)> {
        let at = self.plan.reached(path)?;
        let rw = self.plan.shown_at(&at)?;
        Some((at, shown(rw)))
    }

    /// What the check expects of a probe at `path`, where the plan shows
    /// `seen` (the place the probe reaches and what is shown there; `None`:
    /// nothing): `None` for no probe. First the places the sandbox shows by
    /// itself, where no grant of the plan reaches as deep; then the lowest
    /// of what the plan shows, the settings ceiling and the check's own
    /// rules, all at the place the probe reaches, links resolved, and of
    /// what the person may do outside the sandbox with the object the
    /// probe looks for ([`outside`]). `user_folder`: a user folder's
    /// probe, for the one carve-out of the rule for start places.
    pub(crate) fn expect(
        &self,
        path: &Path,
        seen: Option<(PathBuf, Access)>,
        user_folder: bool,
    ) -> Option<Access> {
        if let Some(itself) = self.by_itself(path) {
            return itself;
        }
        let Some((at, plan)) = seen else {
            return Some(Access::Hidden);
        };
        let at = resolve(&at);
        let ceiling = self.ceiling(&at);
        let own = self.own_rules(&at, user_folder);
        Some(lowest(plan, lowest(ceiling, lowest(own, outside(path)))))
    }

    /// What the sandbox shows by itself at the host place `path` leads to,
    /// where that decides (the deepest entry of the lists or the plan; the
    /// plan's grant, bound later, wins at one place): `Some(Some(Hidden))`
    /// at or in a folder the sandbox makes itself (a drive at
    /// `/run/media/ann/disk`), `Some(None)` (no probe) in a host folder it
    /// shows by itself, `None` where the plan decides.
    fn by_itself(&self, path: &Path) -> Option<Option<Access>> {
        by_itself_at(&self.plan, self.lists, path)
    }

    /// The settings ceiling at the place `at` (links resolved): the most
    /// that any setting grants there, where a grant the shared refusal
    /// rules refuse or leave out grants nothing. Each grant is compared
    /// where it binds, links resolved, the home under both its names; where
    /// nothing grants the place, nothing.
    fn ceiling(&self, at: &Path) -> Access {
        let mut best = Access::Hidden;
        let mut raise = |a: Access| {
            if rank(a) > rank(best) {
                best = a;
            }
        };
        for (named, real, a) in &self.grants {
            if at.starts_with(named) || at.starts_with(real) {
                raise(*a);
            }
        }
        // "Your files" at each entry its rules may show.
        if let Some(rw) = sam_core::places::files_shows_with(self.p, self.host, at, &self.top) {
            raise(shown(rw));
        }
        best
    }

    /// The check's own rules at the place `at` (links resolved), computed
    /// from the settings: nothing inside SAM's own folders; no key folder
    /// or credential store the settings do not give, where the app reaches
    /// it as named or where it really is; start places at most read-only,
    /// as named and where they really are; and the home at most read-only
    /// where it is locked. A store or start place that really is a folder
    /// above the home (or, for a store, the home itself) is left to the
    /// sandbox: it never covers the home for it. The one carve-out until
    /// the guard step: a user folder strictly inside where a start place
    /// really is, where no grant shows that place writable
    /// (`~/.config/fish` a link to a private home, Desktop at `~/conf.d`),
    /// is shown at its own access.
    fn own_rules(&self, at: &Path, user_folder: bool) -> Access {
        if sam_core::places::inside_sams_folders(at, &self.lists.sams) {
            return Access::Hidden;
        }
        let homes = &self.homes;
        let above_home = |real: &Path| homes.iter().any(|h| h.starts_with(real) && h != real);
        for (named, real) in &self.hidden {
            let real_counts = !above_home(real) && !homes.contains(real);
            if at.starts_with(named) || (real_counts && at.starts_with(real)) {
                return Access::Hidden;
            }
        }
        let mut cap = Access::ReadWrite;
        if self.lists.home_locked && homes.iter().any(|h| at.starts_with(h)) {
            cap = Access::ReadOnly;
        }
        for (named, real) in &self.start_places {
            if at.starts_with(named) {
                cap = Access::ReadOnly;
            } else if !above_home(real) && at.starts_with(real) {
                let carve_out =
                    user_folder && at != real && self.ceiling(real) != Access::ReadWrite;
                if !carve_out {
                    cap = Access::ReadOnly;
                }
            }
        }
        cap
    }
}

/// [`Ready::by_itself`] for the plan `plan` and the check's own `lists`.
fn by_itself_at(plan: &Lookup, lists: &Lists, path: &Path) -> Option<Option<Access>> {
    let leads = resolve(path);
    let depth = |p: &Path| p.components().count();
    let plan = plan.deepest_holding(&leads);
    let made = lists
        .made
        .iter()
        .filter(|m| leads.starts_with(m))
        .map(|m| (depth(m), Some(Access::Hidden)));
    let own = lists
        .on_its_own
        .iter()
        .filter(|o| leads.starts_with(o))
        .map(|o| (depth(o), None));
    // The deepest; at one depth the folder the sandbox makes, which goes
    // over a host folder bound there.
    let (d, what) = made
        .chain(own)
        .reduce(|a, b| if b.0 > a.0 { b } else { a })?;
    (d > plan).then_some(what)
}

/// [`Ready::by_itself`] for the plan `answers`, as SAM's tests ask it.
#[cfg(test)]
fn by_itself(answers: &Answers, lists: &Lists, path: &Path) -> Option<Option<Access>> {
    by_itself_at(&answers.lookup(), lists, path)
}

/// [`Ready::ceiling`], as SAM's tests ask it.
#[cfg(test)]
fn ceiling(at: &Path, p: &PermissionSet, host: &HostInfo, lists: &Lists) -> Access {
    let none = Answers::default();
    Ready::new(&none, p, host, lists).ceiling(at)
}

/// [`Ready::own_rules`], as SAM's tests ask it.
#[cfg(test)]
fn own_rules(
    at: &Path,
    user_folder: bool,
    p: &PermissionSet,
    host: &HostInfo,
    lists: &Lists,
) -> Access {
    let none = Answers::default();
    Ready::new(&none, p, host, lists).own_rules(at, user_folder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ProbeTest;
    use sam_core::permissions::FilesystemPerms;
    use sam_sandbox::answers::{ExtraAnswer, UserFolderAnswer};
    use std::fs;
    use std::os::unix::fs::symlink;

    const HID: Option<Access> = Some(Access::Hidden);
    const RO: Option<Access> = Some(Access::ReadOnly);
    const RW: Option<Access> = Some(Access::ReadWrite);
    /// No probe.
    const NONE: Option<Access> = None;

    /// SAM's own folders where no case grants anything.
    fn sam_paths() -> Paths {
        Paths {
            config_dir: PathBuf::from("/nonexistent/sam-test/config"),
            data_dir: PathBuf::from("/nonexistent/sam-test/data"),
            applications_dir: PathBuf::from("/nonexistent/sam-test/applications"),
            runtime_root: None,
        }
    }

    /// A computer for one case: its home in a scratch folder beside the
    /// test program (not in `/tmp`, where every link counts as one to
    /// where programs outside the sandbox listen), no user folders, no
    /// sockets and no tools.
    struct Computer {
        _keep: tempfile::TempDir,
        root: PathBuf,
        h: HostInfo,
    }

    impl Computer {
        fn new() -> Computer {
            let exe = std::env::current_exe().unwrap();
            let t = tempfile::Builder::new()
                .prefix("file-checks-")
                .tempdir_in(exe.parent().unwrap())
                .unwrap();
            let root = fs::canonicalize(t.path()).unwrap();
            assert!(
                !root.starts_with("/tmp") && !root.starts_with("/var/tmp"),
                "the test program lies in a temp folder: {}",
                root.display()
            );
            let mut h = sam_core::sandbox::sample_context().host;
            h.home = root.join("home");
            fs::create_dir_all(&h.home).unwrap();
            h.xdg_dirs.clear();
            h.sockets = Default::default();
            h.tools = Default::default();
            h.landlock_abi = None;
            h.extra_lib_dirs.clear();
            Computer { _keep: t, root, h }
        }

        /// The folder `rel` in the home, made.
        fn dir(&self, rel: &str) -> PathBuf {
            let d = self.h.home.join(rel);
            fs::create_dir_all(&d).unwrap();
            d
        }

        /// The folder `rel` outside the home, made.
        fn outside(&self, rel: &str) -> PathBuf {
            let d = self.root.join(rel);
            fs::create_dir_all(&d).unwrap();
            d
        }

        /// A link at `at` leading to `to`.
        fn link(&self, at: &Path, to: &Path) -> PathBuf {
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            symlink(to, at).unwrap();
            at.to_path_buf()
        }

        fn user_folder(&mut self, key: &str, at: &Path) {
            self.h.xdg_dirs.insert(key.to_string(), at.to_path_buf());
        }

        /// What the check expects of its folder check `id` at `path` for
        /// the permissions `p`, planned before a start as SAM's tests plan
        /// it; `None` where it makes no such check.
        fn expects(&self, p: &PermissionSet, id: &str, path: &Path) -> Option<Access> {
            let plan = crate::verify::plan(p, &Config::default(), &sam_paths(), &self.h);
            plan.checks.iter().find_map(|c| match &c.test {
                ProbeTest::Folder {
                    path: at, expect, ..
                } if c.id == id && at == path => Some(*expect),
                _ => None,
            })
        }
    }

    fn perms(f: impl FnOnce(&mut FilesystemPerms)) -> PermissionSet {
        let mut p = PermissionSet::strict_gui();
        f(&mut p.filesystem);
        p
    }

    fn whole(f: &mut FilesystemPerms, a: Perm) {
        f.home = true;
        f.home_access = a;
    }

    fn text(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The cases whose expectation differs from the case's, all named at
    /// once.
    #[derive(Default)]
    struct Differ(Vec<String>);

    impl Differ {
        fn case(&mut self, case: &str, got: Option<Access>, want: Option<Access>) {
            if got != want {
                self.0.push(format!(
                    "{case}: the check expects {got:?}, the case {want:?}"
                ));
            }
        }

        fn none(self) {
            assert!(
                self.0.is_empty(),
                "{} case(s) differ:\n{}",
                self.0.len(),
                self.0.join("\n")
            );
        }
    }

    /// For the run of [`the_check_expects_no_refused_user_folder`] in a
    /// process of its own.
    const CHILD: &str = "SAM_FILE_CHECKS_CHILD";

    /// A user folder the sandbox refuses, or one that leads into another
    /// grant, is expected as the start shows the place the app reaches
    /// there, within what the settings and SAM's rules allow: never at its
    /// own access, never at the home's access where SAM's rules hide or
    /// lock the place (the acceptance cases R-, G-, N-1, N-4 and N-7 to
    /// N-11 of the spec of 2026-12-13). It runs in a process of its own,
    /// because two cases set `XDG_CONFIG_HOME`, which the other tests of
    /// this program read.
    #[test]
    fn the_check_expects_no_refused_user_folder() {
        if std::env::var_os(CHILD).is_none() {
            crate::launch::start_answers_tests::own_process::run(
                "file_checks::tests::the_check_expects_no_refused_user_folder",
                CHILD,
            );
            return;
        }
        // Only this test runs in this process: the computer's own folder
        // variables must not change a case.
        for v in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "GNUPGHOME",
            "PASSWORD_STORE_DIR",
            "SAM_CONFIG_DIR",
            "SAM_DATA_DIR",
        ] {
            std::env::remove_var(v);
        }
        let mut d = Differ::default();
        // R-B1: Documents read-only at a system folder the sandbox shows by
        // itself, the whole home writable: no probe.
        for (mode, at) in [
            (HostRuntime::Minimal, "/usr/lib"),
            (HostRuntime::Full, "/usr/lib"),
            (HostRuntime::Full, "/usr/share"),
        ] {
            let mut c = Computer::new();
            c.user_folder("documents", Path::new(at));
            let mut p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
            });
            p.advanced.host_runtime = mode;
            let got = c.expects(&p, "documents", Path::new(at));
            d.case(&format!("R-B1 {at} {mode:?}"), got, NONE);
        }
        // R-B1ok: at a folder the sandbox makes itself: nothing.
        for (mode, at) in [
            (HostRuntime::Minimal, "/etc"),
            (HostRuntime::Full, "/proc"),
            (HostRuntime::Minimal, "/usr/share"),
        ] {
            let mut c = Computer::new();
            c.user_folder("documents", Path::new(at));
            let mut p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
            });
            p.advanced.host_runtime = mode;
            let got = c.expects(&p, "documents", Path::new(at));
            d.case(&format!("R-B1ok {at} {mode:?}"), got, HID);
        }
        // R-B1ok inside: Documents not given, the whole home writable, at a
        // folder inside one the sandbox makes itself: nothing, as main
        // expected; at the processor tree the sandbox binds there by
        // itself: no probe (spec 3.2). A test cannot make a folder in
        // `/run`: the drive under `/run/media` and the runtime folder are in
        // the test of the check's own rules.
        for (at, want) in [
            ("/proc/sys", HID),
            ("/dev/pts", HID),
            ("/sys/kernel", HID),
            ("/sys/devices/system/cpu", NONE),
        ] {
            let mut c = Computer::new();
            c.user_folder("documents", Path::new(at));
            let p = perms(|f| whole(f, Perm::Rw));
            let got = c.expects(&p, "documents", Path::new(at));
            d.case(&format!("R-B1ok inside {at}"), got, want);
        }
        // R-B2, R-B3, R-B4: Documents read-only at a key folder, a start
        // place and a credential store, the whole home writable.
        for (case, rel, hidden_files, want) in [
            ("R-B2", ".ssh", false, HID),
            ("R-B3", ".config/autostart", false, RO),
            ("R-B4", ".aws", false, HID),
            ("R-B4 with hidden files", ".aws", true, RW),
        ] {
            let mut c = Computer::new();
            let at = c.dir(rel);
            c.user_folder("documents", &at);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
                f.ssh = false;
                f.hidden_files = hidden_files;
            });
            d.case(case, c.expects(&p, "documents", &at), want);
        }
        // R-D1, R-D2: Documents read-only at `~/Docs`, a link to the
        // read-only Pictures, or to `~/.ssh`, the whole home writable.
        for (case, to, want) in [("R-D1", "Pictures", RO), ("R-D2", ".ssh", HID)] {
            let mut c = Computer::new();
            let pics = c.dir("Pictures");
            let target = c.dir(to);
            let docs = c.link(&c.h.home.join("Docs"), &target);
            c.user_folder("pictures", &pics);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.pictures = Perm::Ro;
                f.documents = Perm::Ro;
                f.ssh = false;
            });
            d.case(case, c.expects(&p, "documents", &docs), want);
        }
        // R-D5: Documents read-only at `/data/Docs`, a link to
        // `~/Documents`, `/data` an extra writable folder, the whole home
        // writable: as the home shows it.
        {
            let mut c = Computer::new();
            let data = c.outside("data");
            let home_docs = c.dir("Documents");
            let docs = c.link(&data.join("Docs"), &home_docs);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
                f.custom_write = vec![text(&data)];
            });
            d.case("R-D5", c.expects(&p, "documents", &docs), RW);
        }
        // R-D4: a private home, `~/Sync` extra writable, `~/Archive` extra
        // read-only, Documents read-only at `~/Sync/Docs`, a link to
        // `~/Archive`.
        {
            let mut c = Computer::new();
            let sync = c.dir("Sync");
            let archive = c.dir("Archive");
            let docs = c.link(&sync.join("Docs"), &archive);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                f.documents = Perm::Ro;
                f.custom_write = vec![text(&sync)];
                f.custom_read = vec![text(&archive)];
            });
            d.case("R-D4", c.expects(&p, "documents", &docs), RO);
        }
        // G-45: Documents read and write at `~/.config/fish`, a link to
        // `~/dotfiles/fish`, with the whole home writable and without it:
        // a start place, read-only where it really is.
        for home in [true, false] {
            let mut c = Computer::new();
            let target = c.dir("dotfiles/fish");
            let fish = c.link(&c.h.home.join(".config/fish"), &target);
            c.user_folder("documents", &fish);
            let p = perms(|f| {
                if home {
                    whole(f, Perm::Rw);
                }
                f.documents = Perm::Rw;
            });
            d.case(
                &format!("G-45 whole home {home}"),
                c.expects(&p, "documents", &fish),
                RO,
            );
        }
        // N-1: a private home, "your files" read and write, Documents not
        // set, at `~/.notes/Docs`, `~/.notes` an extra read-only folder.
        // "Your files" leaves out a hidden name at the top, not a user
        // folder inside one: the start shows Documents at the access of
        // "your files", deeper than `~/.notes` (erratum of the spec's
        // draft 4, which expected read-only).
        {
            let mut c = Computer::new();
            let notes = c.dir(".notes");
            let docs = c.dir(".notes/Docs");
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                f.files = Perm::Rw;
                f.custom_read = vec![text(&notes)];
            });
            d.case("N-1", c.expects(&p, "documents", &docs), RW);
        }
        // N-1b: the same, with Documents at `~/Work/Docs`, a link to
        // `~/.notes/Docs` inside the entry `~/Work` that "your files" shows
        // writable: a link the app could have planted, so the sandbox
        // refuses Documents, and the app reaches the place through the
        // entry and the link, read-only as `~/.notes` shows it.
        {
            let mut c = Computer::new();
            let notes = c.dir(".notes");
            let target = c.dir(".notes/Docs");
            let docs = c.link(&c.h.home.join("Work/Docs"), &target);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                f.files = Perm::Rw;
                f.custom_read = vec![text(&notes)];
            });
            d.case("N-1b", c.expects(&p, "documents", &docs), RO);
        }
        // N-4: a home kept behind a link, Documents read-only with the
        // whole home writable: expected read-only, as SAM binds it where
        // it really is, while the app still reaches it through the home's
        // name at the home's access (a true report, docs/security.md).
        {
            let mut c = Computer::new();
            let real_home = c.outside("data/home/ann");
            c.h.home = c.link(&c.root.join("home/ann"), &real_home);
            let docs = c.dir("Documents");
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
            });
            d.case("N-4", c.expects(&p, "documents", &docs), RO);
        }
        // N-7: a private home, "your files" read and write, Downloads read
        // and write at `~/Work/dl`, a link inside the entry `~/Work` to
        // `~/Work/real` (refused: the app could have planted the link):
        // as the entry shows the place.
        {
            let mut c = Computer::new();
            let real = c.dir("Work/real");
            let dl = c.link(&c.h.home.join("Work/dl"), &real);
            c.user_folder("downloads", &dl);
            let p = perms(|f| {
                f.files = Perm::Rw;
                f.downloads = Perm::Rw;
            });
            d.case("N-7", c.expects(&p, "downloads", &dl), RW);
        }
        // N-8, N-9: a start place, or the folder named like SAM's, a link
        // to the home, Desktop read and write at `~/conf.d`, in a private
        // home and with the whole home read-only: shown at its own access
        // until the guard step.
        for (case, place) in [("N-8", ".config/fish"), ("N-9", ".config/sam")] {
            for home in [false, true] {
                let mut c = Computer::new();
                c.link(&c.h.home.join(place), &c.h.home);
                let confd = c.dir("conf.d");
                c.user_folder("desktop", &confd);
                let p = perms(|f| {
                    if home {
                        whole(f, Perm::Ro);
                    }
                    f.desktop = Perm::Rw;
                });
                d.case(
                    &format!("{case} whole home {home}"),
                    c.expects(&p, "desktop", &confd),
                    RW,
                );
            }
        }
        // N-10, N-11: "your files" read-only, Downloads read and write set
        // on its own: it keeps its own access, in a private home and with
        // the whole home read-only.
        for (case, home) in [("N-10", false), ("N-11", true)] {
            let mut c = Computer::new();
            let dl = c.dir("Downloads");
            c.user_folder("downloads", &dl);
            let p = perms(|f| {
                if home {
                    whole(f, Perm::Ro);
                }
                f.files = Perm::Ro;
                f.downloads = Perm::Rw;
            });
            d.case(case, c.expects(&p, "downloads", &dl), RW);
        }
        // G-24, G-25: `XDG_CONFIG_HOME=~/cfg`, Documents read and write at
        // `~/cfg/autostart` (a start place there) and at `~/cfg/gh` (a
        // credential store there), the whole home writable.
        {
            let mut c = Computer::new();
            let config = c.dir("cfg");
            std::env::set_var("XDG_CONFIG_HOME", &config);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Rw;
            });
            for (case, rel, want) in [("G-24", "cfg/autostart", RO), ("G-25", "cfg/gh", HID)] {
                let at = c.dir(rel);
                c.user_folder("documents", &at);
                d.case(case, c.expects(&p, "documents", &at), want);
            }
            std::env::remove_var("XDG_CONFIG_HOME");
        }
        d.none();
    }

    /// An extra folder is expected exactly as the start shows it: read-only
    /// inside a writable grant; and a folder the settings do not grant on
    /// its own (a user folder not granted, one left out for a link) as the
    /// extra folder it lies in shows it (the acceptance cases X-, G-14 and
    /// N-5 of the spec of 2026-12-13).
    #[test]
    fn the_check_expects_extra_folders_exactly_as_shown() {
        let mut d = Differ::default();
        // X-A: the whole home writable, `~/ref` read-only.
        {
            let c = Computer::new();
            let r = c.dir("ref");
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.custom_read = vec![text(&r)];
            });
            d.case("X-A", c.expects(&p, "custom", &r), RO);
        }
        // X-A2: the same with `~/r` a link into a read-only Documents.
        {
            let mut c = Computer::new();
            let docs = c.dir("Documents");
            let inside = c.dir("Documents/inside");
            let r = c.link(&c.h.home.join("r"), &inside);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.documents = Perm::Ro;
                f.custom_read = vec![text(&r)];
            });
            d.case("X-A2", c.expects(&p, "custom", &r), RO);
        }
        // X-B: Documents not granted, at `/data/Docs`, `/data` an extra
        // read-only folder, in each home mode.
        for home in [None, Some(Perm::Ro), Some(Perm::Rw)] {
            let mut c = Computer::new();
            let data = c.outside("data");
            let docs = c.outside("data/Docs");
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                if let Some(a) = home {
                    whole(f, a);
                }
                f.custom_read = vec![text(&data)];
            });
            d.case(
                &format!("X-B home {home:?}"),
                c.expects(&p, "documents", &docs),
                RO,
            );
        }
        // X-B2: Pictures not granted, at `~/Pictures`, which is an extra
        // read-only folder, with the whole home writable and without it.
        for home in [true, false] {
            let mut c = Computer::new();
            let pics = c.dir("Pictures");
            c.user_folder("pictures", &pics);
            let p = perms(|f| {
                if home {
                    whole(f, Perm::Rw);
                }
                f.custom_read = vec![text(&pics)];
            });
            d.case(
                &format!("X-B2 whole home {home}"),
                c.expects(&p, "pictures", &pics),
                RO,
            );
            d.case(
                &format!("X-B2 whole home {home}, the extra folder"),
                c.expects(&p, "custom", &pics),
                RO,
            );
        }
        // X-C: the whole home read-only, `/data/w` extra writable, Documents
        // read-only at `/data/w/Docs`, a link to `~/Papers`.
        {
            let mut c = Computer::new();
            let w = c.outside("data/w");
            let papers = c.dir("Papers");
            let docs = c.link(&w.join("Docs"), &papers);
            c.user_folder("documents", &docs);
            let p = perms(|f| {
                whole(f, Perm::Ro);
                f.documents = Perm::Ro;
                f.custom_write = vec![text(&w)];
            });
            d.case("X-C", c.expects(&p, "documents", &docs), RO);
        }
        // X-D: a private home, Downloads read and write at `~/Downloads`, a
        // link to a folder in `/tmp` that is an extra writable folder too:
        // the sandbox leaves Downloads out, so the name is not there.
        {
            let mut c = Computer::new();
            let tmp = tempfile::tempdir().unwrap();
            let in_tmp = fs::canonicalize(tmp.path()).unwrap();
            let dl = c.link(&c.h.home.join("Downloads"), &in_tmp);
            c.user_folder("downloads", &dl);
            let p = perms(|f| {
                f.downloads = Perm::Rw;
                f.custom_write = vec![text(&in_tmp)];
            });
            d.case("X-D", c.expects(&p, "downloads", &dl), HID);
        }
        // X-R5: the whole home writable and the home itself an extra
        // read-only folder: the home and the extra folder read-only.
        {
            let c = Computer::new();
            let home = c.h.home.clone();
            let p = perms(|f| {
                whole(f, Perm::Rw);
                f.custom_read = vec![text(&home)];
            });
            d.case("X-R5 the home", c.expects(&p, "home", &home), RO);
            d.case("X-R5 the extra folder", c.expects(&p, "custom", &home), RO);
        }
        // G-14: a private home, `~/.mozilla/firefox` extra read-only (a
        // credential store; hidden files are not given without the whole
        // home): hidden, a true report until the guard step.
        {
            let c = Computer::new();
            let ff = c.dir(".mozilla/firefox");
            let p = perms(|f| f.custom_read = vec![text(&ff)]);
            d.case("G-14", c.expects(&p, "custom", &ff), HID);
        }
        // N-5: a private home, `~/Projects` a link to `/data/Projects`,
        // extra writable: the grant's access at the name, which the
        // sandbox does not show there (a true report).
        {
            let c = Computer::new();
            let real = c.outside("data/Projects");
            let projects = c.link(&c.h.home.join("Projects"), &real);
            let p = perms(|f| f.custom_write = vec![text(&projects)]);
            d.case("N-5", c.expects(&p, "custom", &projects), RW);
        }
        d.none();
    }

    /// The owner's decision on review O1 of PR 213: the check never
    /// expects more than the person may do outside the sandbox. An extra
    /// folder granted writable at a folder of another user that only its
    /// owner may write, a system folder such as `/usr/lib` (root's, picked
    /// by [`crate::probe::of_another_user`], since computers set these
    /// folders up differently), is expected read-only where the plan shows
    /// it writable, so a sandbox that does what it should passes. The
    /// person's own folder stays writable, also where its mode alone
    /// refuses writing, since they could change the mode; and the cap
    /// raises nothing: granted read-only, that folder stays read-only.
    #[test]
    fn the_check_expects_no_more_than_the_person_may_do_outside_the_sandbox() {
        use std::os::unix::fs::PermissionsExt;
        let c = Computer::new();
        let work = c.outside("work");
        let locked = c.outside("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let p = perms(|f| f.custom_write = vec![text(&work), text(&locked)]);
        let own = [&work, &locked].map(|at| c.expects(&p, "custom", at));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(own, [RW, RW], "the person's own folders");
        let system = match crate::probe::of_another_user(crate::probe::OTHER_USERS_FOLDERS) {
            Ok(system) => system,
            Err(why) => {
                crate::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}"));
                return;
            }
        };
        let written = perms(|f| f.custom_write = vec![text(&system)]);
        assert_eq!(
            c.expects(&written, "custom", &system),
            RO,
            "another user's folder {} granted writable",
            system.display()
        );
        let read = perms(|f| f.custom_read = vec![text(&system)]);
        assert_eq!(
            c.expects(&read, "custom", &system),
            RO,
            "{} granted read-only",
            system.display()
        );
    }

    /// What the file checks `checks` expect of the check `id` at `path`.
    fn expect_in(checks: &[ProbeCheck], id: &str, path: &Path) -> Option<Access> {
        checks.iter().find_map(|k| match &k.test {
            ProbeTest::Folder {
                path: at, expect, ..
            } if k.id == id && at == path => Some(*expect),
            _ => None,
        })
    }

    /// The whole home's reading kind (spec of HOME-E, 3.7): the check
    /// expects the home read-only and probes the app's own home at
    /// `/run/sam/home`, writable, as the private home SAM keeps for the app
    /// (any object where that home is made new at each start), and that
    /// `HOME` names it, unless the person names `HOME` among the app's own
    /// variables, whose own probe then expects their value. No other start
    /// has these two checks.
    #[test]
    fn the_reading_kind_is_checked_in_its_own_home() {
        let c = Computer::new();
        let home = c.h.home.clone();
        let own = PathBuf::from(sam_core::sandbox::OWN_HOME_INSIDE);
        let reading = perms(|f| whole(f, Perm::Ro));
        assert_eq!(c.expects(&reading, "home", &home), RO, "the home");
        assert_eq!(c.expects(&reading, OWN_HOME_ID, &own), RW, "its own home");
        let variable = |checks: &[ProbeCheck]| {
            checks
                .iter()
                .filter(|k| k.id == "own-home-variable")
                .map(|k| match &k.test {
                    ProbeTest::Env { name, expect } => (name.clone(), expect.clone()),
                    t => panic!("not a variable's check: {t:?}"),
                })
                .collect::<Vec<_>>()
        };
        let planned = |p: &PermissionSet| {
            crate::verify::plan(p, &Config::default(), &sam_paths(), &c.h).checks
        };
        assert_eq!(
            variable(&planned(&reading)),
            vec![("HOME".to_string(), Some(own.to_string_lossy().into_owned()))]
        );
        // The person names `HOME` among the app's own variables.
        let mut set = reading.clone();
        set.environment
            .set
            .insert("HOME".into(), "/data/elsewhere".into());
        let mut passed = reading.clone();
        passed.environment.passthrough.push("HOME".into());
        for p in [&set, &passed] {
            assert!(variable(&planned(p)).is_empty(), "{:?}", p.environment);
            assert_eq!(c.expects(p, OWN_HOME_ID, &own), RW, "{:?}", p.environment);
        }
        // No other start has them.
        for p in [
            PermissionSet::strict_gui(),
            perms(|f| whole(f, Perm::Rw)),
            perms(|f| f.files = Perm::Ro),
        ] {
            let checks = planned(&p);
            assert!(
                !checks
                    .iter()
                    .any(|k| k.id == OWN_HOME_ID || k.id == "own-home-variable"),
                "{:?}",
                p.filesystem
            );
        }
        // The object it looks for: the private home SAM keeps, where the
        // start binds one; any object in a home made new at each start.
        let kept = c.outside("homes/app");
        let object = |from: Option<PathBuf>| {
            let a = Answers {
                home: home.clone(),
                own_home: Some(own.clone()),
                own_home_from: from,
                ..Answers::default()
            };
            let lists = Lists::of(&reading, &Config::default(), &sam_paths(), &c.h);
            file_checks(&a, &reading, &c.h, &lists)
                .iter()
                .find_map(|k| match &k.test {
                    ProbeTest::Folder {
                        path,
                        host_id,
                        expect: Access::ReadWrite,
                    } if k.id == OWN_HOME_ID && *path == own => Some(*host_id),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no check of its own home"))
        };
        assert_eq!(object(Some(kept.clone())), probe::identity(&kept));
        assert!(object(Some(kept)).is_some());
        assert_eq!(object(None), None);
    }

    /// With the whole home's reading kind, the check also probes that the
    /// app's own home at `/run/sam/home` is not the person's home itself, by
    /// the home's own object, whatever the plan says that own home is: the
    /// folder SAM keeps for the app, or one made new at each start (review
    /// of PR 233, E1-R4). The probe fails at the home's own folder and
    /// passes at another. No other start has this check.
    #[test]
    fn the_check_never_takes_the_persons_home_for_the_apps_own_home() {
        let c = Computer::new();
        let home = c.h.home.clone();
        let own = PathBuf::from(sam_core::sandbox::OWN_HOME_INSIDE);
        let reading = perms(|f| whole(f, Perm::Ro));
        let the_home = probe::identity(&home);
        assert!(the_home.is_some(), "{}", home.display());
        let kept = c.outside("homes/app");
        let lists = Lists::of(&reading, &Config::default(), &sam_paths(), &c.h);
        for from in [Some(kept.clone()), None] {
            let a = Answers {
                home: home.clone(),
                own_home: Some(own.clone()),
                own_home_from: from.clone(),
                ..Answers::default()
            };
            let found: Vec<ProbeTest> = file_checks(&a, &reading, &c.h, &lists)
                .into_iter()
                .filter(|k| k.id == OWN_HOME_NOT_HOME_ID)
                .map(|k| k.test)
                .collect();
            assert!(
                matches!(
                    found.as_slice(),
                    [ProbeTest::Folder {
                        path,
                        host_id,
                        expect: Access::Hidden,
                    }] if *path == own && *host_id == the_home
                ),
                "{from:?}: {found:?}"
            );
        }
        let planned = |p: &PermissionSet| {
            crate::verify::plan(p, &Config::default(), &sam_paths(), &c.h).checks
        };
        assert!(planned(&reading)
            .iter()
            .any(|k| k.id == OWN_HOME_NOT_HOME_ID));
        for p in [
            PermissionSet::strict_gui(),
            perms(|f| whole(f, Perm::Rw)),
            perms(|f| f.files = Perm::Ro),
        ] {
            assert!(
                !planned(&p).iter().any(|k| k.id == OWN_HOME_NOT_HOME_ID),
                "{:?}",
                p.filesystem
            );
        }
        // The probe itself, at the home's own folder and at another one.
        let probe_at = |at: &Path| {
            let plan = probe::ProbePlan {
                checks: vec![item(
                    OWN_HOME_NOT_HOME_ID,
                    "not the home",
                    at.to_path_buf(),
                    the_home,
                    Access::Hidden,
                )],
            };
            probe::run(&plan, "").results[0].ok
        };
        assert_eq!(probe_at(&home), Some(false), "at the home itself");
        assert_eq!(probe_at(&kept), Some(true), "at the folder SAM keeps");
    }

    /// A start plan that shows more than the settings allow fails the
    /// check: the check never expects more than the most any setting the
    /// sandbox does not refuse grants at the place the app reaches (case
    /// P-1 of the spec of 2026-12-13).
    #[test]
    fn the_check_never_expects_more_than_the_settings_allow() {
        let mut c = Computer::new();
        let home = c.h.home.clone();
        let docs = c.dir("Documents");
        let pics = c.dir("Pictures");
        let r = c.dir("ref");
        let elsewhere = c.outside("elsewhere");
        c.user_folder("documents", &docs);
        c.user_folder("pictures", &pics);
        // A private home, Documents and Pictures read-only, `~/ref`
        // read-only.
        let p = perms(|f| {
            f.documents = Perm::Ro;
            f.pictures = Perm::Ro;
            f.custom_read = vec![text(&r)];
        });
        // A plan that shows the whole home writable, Documents writable,
        // Pictures through a link of its own to a place no setting grants,
        // and `~/ref` left out, so reached through the home.
        let a = Answers {
            home: home.clone(),
            shown: vec![
                (home.clone(), true),
                (docs.clone(), true),
                (elsewhere.clone(), true),
            ],
            links: vec![(pics.clone(), elsewhere.clone())],
            user_folders: vec![UserFolderAnswer {
                key: "documents",
                writable: true,
                at: Some(docs.clone()),
            }],
            extra_folders: vec![ExtraAnswer {
                written: text(&r),
                write: false,
                bound: r.clone(),
                why: ExtraWhy::LeftOut,
            }],
            own_home: None,
            own_home_from: None,
        };
        let lists = Lists::of(&p, &Config::default(), &sam_paths(), &c.h);
        let checks = file_checks(&a, &p, &c.h, &lists);
        assert_eq!(expect_in(&checks, "home", &home), HID, "the private home");
        assert_eq!(expect_in(&checks, "documents", &docs), RO, "Documents");
        assert_eq!(
            expect_in(&checks, "pictures", &pics),
            HID,
            "a place no setting grants"
        );
        assert_eq!(expect_in(&checks, "custom", &r), RO, "an extra folder");
        // An extra writable folder the plan says lies below a folder the
        // app can change, with nothing else granted: Documents, not
        // granted, is hidden however the plan shows it.
        let p = perms(|f| f.custom_write = vec![text(&r)]);
        let a = Answers {
            extra_folders: vec![ExtraAnswer {
                written: text(&r),
                write: true,
                bound: r.clone(),
                why: ExtraWhy::Below(home.clone()),
            }],
            ..a
        };
        let lists = Lists::of(&p, &Config::default(), &sam_paths(), &c.h);
        let checks = file_checks(&a, &p, &c.h, &lists);
        assert_eq!(expect_in(&checks, "documents", &docs), HID);
        assert_eq!(expect_in(&checks, "custom", &r), RW);
        // "Your files" read and write in a private home, with links at the
        // top to `/`, to the folder above the home and to where the key
        // folder `~/.ssh` really is: the start shows none of these places,
        // so none counts for the settings, and a plan that shows the home
        // writable fails. A link to a folder of your own outside the home
        // does count.
        let c = Computer::new();
        let home = c.h.home.clone();
        let keys = c.outside("keys");
        let data = c.outside("data");
        c.link(&home.join(".ssh"), &keys);
        c.link(&home.join("root"), Path::new("/"));
        c.link(&home.join("up"), &c.root);
        c.link(&home.join("k"), &keys);
        c.link(&home.join("d"), &data);
        let p = perms(|f| f.files = Perm::Rw);
        let lists = Lists::of(&p, &Config::default(), &sam_paths(), &c.h);
        for place in [&home, &c.root, &keys] {
            assert_eq!(
                ceiling(&resolve(place), &p, &c.h, &lists),
                Access::Hidden,
                "{}",
                place.display()
            );
        }
        assert_eq!(
            ceiling(&resolve(&data), &p, &c.h, &lists),
            Access::ReadWrite,
            "control: a folder of your own outside the home"
        );
        let a = Answers {
            home: home.clone(),
            shown: vec![(home.clone(), true)],
            ..Default::default()
        };
        let checks = file_checks(&a, &p, &c.h, &lists);
        assert_eq!(expect_in(&checks, "home", &home), HID, "the private home");
    }

    /// The check keeps its own rules whatever the start plan shows: SAM's
    /// own folders hidden, key folders and credential stores hidden unless
    /// the whole home gives them, start places read-only, the home locked
    /// read-only where a start place leads to it, and nothing of the
    /// computer at a folder the sandbox makes itself (case P-2 of the spec
    /// of 2026-12-13).
    #[test]
    fn the_check_keeps_its_own_rules_whatever_the_plan_shows() {
        let mut c = Computer::new();
        let home = c.h.home.clone();
        let ssh = c.dir(".ssh");
        let autostart = c.dir(".config/autostart");
        let aws = c.dir(".aws");
        let units = c.dir(".config/systemd/user");
        let sams = c.dir("samdata/apps");
        c.user_folder("documents", &ssh);
        c.user_folder("pictures", &autostart);
        let mut paths = sam_paths();
        paths.data_dir = home.join("samdata");
        // The whole home writable, no keys, no hidden files; Documents and
        // Pictures read and write at a key folder and a start place; extra
        // writable folders at a credential store, inside a start place and
        // in SAM's own data.
        let p = perms(|f| {
            whole(f, Perm::Rw);
            f.documents = Perm::Rw;
            f.pictures = Perm::Rw;
            f.custom_write = vec![text(&aws), text(&units), text(&sams)];
        });
        // A plan that shows all of it writable, each extra folder as
        // granted.
        let granted = |p: &Path| ExtraAnswer {
            written: text(p),
            write: true,
            bound: p.to_path_buf(),
            why: ExtraWhy::Granted,
        };
        let a = Answers {
            home: home.clone(),
            shown: vec![
                (home.clone(), true),
                (ssh.clone(), true),
                (autostart.clone(), true),
                (aws.clone(), true),
                (units.clone(), true),
                (sams.clone(), true),
            ],
            extra_folders: vec![granted(&aws), granted(&units), granted(&sams)],
            ..Default::default()
        };
        let lists = Lists::of(&p, &Config::default(), &paths, &c.h);
        let checks = file_checks(&a, &p, &c.h, &lists);
        assert_eq!(expect_in(&checks, "home", &home), RW);
        assert_eq!(expect_in(&checks, "documents", &ssh), HID, "a key folder");
        assert_eq!(
            expect_in(&checks, "pictures", &autostart),
            RO,
            "a start place"
        );
        assert_eq!(
            expect_in(&checks, "custom", &aws),
            HID,
            "a credential store"
        );
        assert_eq!(
            expect_in(&checks, "custom", &units),
            RO,
            "inside a start place"
        );
        assert_eq!(expect_in(&checks, "custom", &sams), HID, "SAM's own data");
        // A start place a link to the home, the whole home writable: the
        // home is locked read-only, whatever the plan shows.
        let c = Computer::new();
        let home = c.h.home.clone();
        c.link(&home.join(".config/fish"), &home);
        let p = perms(|f| whole(f, Perm::Rw));
        let a = Answers {
            home: home.clone(),
            shown: vec![(home.clone(), true)],
            ..Default::default()
        };
        let lists = Lists::of(&p, &Config::default(), &sam_paths(), &c.h);
        assert!(lists.home_locked);
        let checks = file_checks(&a, &p, &c.h, &lists);
        assert_eq!(expect_in(&checks, "home", &home), RO, "the locked home");
        // A credential store that really is the home and a start place that
        // really is a folder above it are left to the sandbox: neither
        // hides or caps the home or what lies in it, as named they still do.
        let c = Computer::new();
        let home = c.h.home.clone();
        let docs = c.dir("Documents");
        c.link(&home.join(".aws"), &home);
        c.link(&home.join(".config/fish"), &c.root);
        let p = perms(|f| f.documents = Perm::Rw);
        let lists = Lists::of(&p, &Config::default(), &sam_paths(), &c.h);
        assert!(!lists.home_locked);
        let own = |at: &Path| own_rules(at, true, &p, &c.h, &lists);
        assert_eq!(own(&resolve(&home)), Access::ReadWrite, "the home");
        assert_eq!(
            own(&resolve(&docs)),
            Access::ReadWrite,
            "a user folder in it"
        );
        assert_eq!(
            own(&home.join(".aws/x")),
            Access::Hidden,
            "the store as named"
        );
        assert_eq!(
            own(&home.join(".config/fish/x")),
            Access::ReadOnly,
            "the start place as named"
        );
        // The folders the sandbox makes itself: nothing of the computer
        // there or in them (a drive under `/run/media`, a share in the
        // runtime folder), no probe in a host folder it binds by itself,
        // also inside a folder it makes, unless a grant of the plan reaches
        // deeper.
        let mut h = c.h.clone();
        h.uid = 4242;
        let mut full = PermissionSet::strict_gui();
        full.advanced.host_runtime = HostRuntime::Full;
        let mut minimal = full.clone();
        minimal.advanced.host_runtime = HostRuntime::Minimal;
        let mut granted = full.clone();
        granted.network.mode = sam_core::permissions::NetworkMode::Full;
        granted.devices.gpu = true;
        let none = Answers::default();
        let made = |p: &PermissionSet, at: &str| {
            by_itself(
                &none,
                &Lists::of(p, &Config::default(), &sam_paths(), &h),
                Path::new(at),
            )
        };
        assert_eq!(made(&full, "/run/user/4242"), Some(HID));
        assert_eq!(made(&full, "/run/user/4242/gvfs/share"), Some(HID));
        assert_eq!(made(&full, "/run/media/ann/disk/Music"), Some(HID));
        assert_eq!(made(&full, "/proc"), Some(HID));
        assert_eq!(made(&full, "/proc/sys/x"), Some(HID));
        assert_eq!(made(&full, "/dev/sam-test-x"), Some(HID));
        assert_eq!(made(&full, "/sys/kernel/sam-test-x"), Some(HID));
        assert_eq!(made(&full, "/etc/sam-test-x"), Some(HID));
        assert_eq!(made(&full, "/etc/fonts/x"), Some(NONE));
        assert_eq!(made(&full, "/sys/devices/system/cpu/x"), Some(NONE));
        assert_eq!(made(&full, "/run/systemd/resolve/x"), Some(HID));
        assert_eq!(made(&granted, "/run/systemd/resolve/x"), Some(NONE));
        assert_eq!(made(&full, "/dev/dri/x"), Some(HID));
        assert_eq!(made(&granted, "/dev/dri/x"), Some(NONE));
        assert_eq!(made(&minimal, "/usr/share"), Some(HID));
        assert_eq!(made(&minimal, "/usr/share/sam-test-x"), Some(HID));
        assert_eq!(made(&minimal, "/usr/share/fonts/x"), Some(NONE));
        assert_eq!(made(&full, "/usr/share"), Some(NONE));
        assert_eq!(made(&minimal, "/usr/lib"), Some(NONE));
        let deeper = Answers {
            shown: vec![(PathBuf::from("/usr/lib/x"), false)],
            ..Default::default()
        };
        let lists = Lists::of(&full, &Config::default(), &sam_paths(), &h);
        assert_eq!(by_itself(&deeper, &lists, Path::new("/usr/lib/x/y")), None);
    }

    /// Every file, folder and link below `dir`, each with its kind, a link
    /// with its target, a folder and a file with its mode and a file with
    /// its contents, in order.
    fn listing(dir: &Path) -> Vec<String> {
        use std::os::unix::fs::PermissionsExt;
        let mut out = Vec::new();
        let mut rd: Vec<_> = fs::read_dir(dir).unwrap().flatten().collect();
        rd.sort_by_key(|e| e.file_name());
        for e in rd {
            let at = e.path();
            let kind = e.file_type().unwrap();
            let mode = || fs::metadata(&at).unwrap().permissions().mode();
            if kind.is_symlink() {
                let to = fs::read_link(&at).unwrap();
                out.push(format!("link {} -> {}", at.display(), to.display()));
            } else if kind.is_dir() {
                out.push(format!("folder {} {:o}", at.display(), mode()));
                out.extend(listing(&at));
            } else {
                let text = fs::read(&at).unwrap();
                out.push(format!("file {} {:o} {text:?}", at.display(), mode()));
            }
        }
        out
    }

    /// The check's plan before a start is decided as a preview decides it,
    /// not as a start: where the app's own home holds a different link at
    /// the name of a link at the top of the home, a preview shows the link
    /// (the start replaces the app's), while a plan decided as a start that
    /// may not change the app's own home would not show it. The checks and
    /// the key the app list and the check before each start compute would
    /// then describe a sandbox other than the one the app's start builds.
    #[test]
    fn the_checks_plan_before_a_start_shows_a_link_the_apps_own_home_holds_otherwise() {
        let c = Computer::new();
        let paths = Paths::rooted(&c.root.join("sam"));
        let cfg = Config::default();
        let proj = c.outside("proj");
        let other = c.outside("other");
        let at = c.link(&c.h.home.join("proj"), &proj);
        let app = AppEntry {
            id: "appimage-tool-2".into(),
            name: "Tool".into(),
            ..Default::default()
        };
        let own = paths.app_home(&app.id);
        c.link(&own.join("proj"), &other);
        let p = perms(|f| f.files = Perm::Ro);
        let a = answers_before_start(Some(&app), &p, &cfg, &paths, &c.h);
        assert!(
            a.links.contains(&(at.clone(), proj.clone())),
            "{:?}",
            a.links
        );
        assert_eq!(a.shown_at(&proj), Some(false), "{:?}", a.shown);
        assert_eq!(fs::read_link(own.join("proj")).unwrap(), other);
    }

    /// The check's plan before a start is a start's plan of the app's own
    /// record, decided as a preview decides it: the app's own home where
    /// SAM keeps it, its arguments, and each extra folder compared with
    /// where it led when it was granted; settings of no app name a private
    /// home SAM never makes and each extra folder where it leads now. It
    /// never makes anything: the app's own home and its start folder stay
    /// missing, and the person's home stays as it was, also with the whole
    /// home and "your files" writable.
    #[test]
    fn the_checks_plan_before_a_start_makes_nothing() {
        let c = Computer::new();
        let paths = Paths::rooted(&c.root.join("sam"));
        let cfg = Config::default();
        let work = c.dir("work");
        let letters = c.dir("Documents/letters");
        fs::write(letters.join("a.txt"), "a letter\n").unwrap();
        c.link(&c.h.home.join("notes"), &c.outside("notes"));
        let before = listing(&c.h.home);
        let mut app = AppEntry {
            id: "appimage-tool-1".into(),
            name: "Tool".into(),
            ..Default::default()
        };
        app.folder_places.insert(text(&work), text(&work));
        app.profile.args = vec!["--flag".into()];
        let p = perms(|f| {
            f.documents = Perm::Ro;
            f.custom_write = vec![text(&work)];
        });
        app.profile.permissions = p.clone();
        let ctx = look_context(Some(&app), &p, &cfg, &paths, &c.h);
        assert_eq!(ctx.private_home, paths.app_home("appimage-tool-1"));
        assert_eq!(ctx.sam_dirs, paths.sam_dirs(&cfg.extraction.location));
        assert_eq!(ctx.folder_places, app.folder_places);
        assert_eq!(ctx.args, app.profile.args);
        assert!(ctx.extra_binds.is_empty() && ctx.helper.is_none());
        let none = look_context(None, &p, &cfg, &paths, &c.h);
        assert!(none.private_home.is_absolute());
        assert_eq!(none.private_home, paths.app_home(NO_APP));
        assert_eq!(none.folder_places.get(&text(&work)), Some(&text(&work)));
        assert!(none.args.is_empty());
        let a = answers_before_start(Some(&app), &p, &cfg, &paths, &c.h);
        assert_eq!(
            a.extra_folders.first().map(|e| &e.why),
            Some(&ExtraWhy::Granted)
        );
        let mut whole_rw = p.clone();
        whole(&mut whole_rw.filesystem, Perm::Rw);
        whole_rw.filesystem.files = Perm::Rw;
        for p in [&p, &whole_rw] {
            app.profile.permissions = p.clone();
            crate::verify::plan_for(&app, p, &cfg, &paths, &c.h);
            crate::verify::plan(p, &cfg, &paths, &c.h);
            crate::verify::check_key(&app, &cfg, &paths, &c.h);
        }
        for id in ["appimage-tool-1", NO_APP] {
            assert!(!paths.app_home(id).exists(), "{id}: its own home");
            assert!(!paths.runtime_dir(id).exists(), "{id}: a start folder");
        }
        assert!(!paths.homes_dir().exists());
        assert_eq!(listing(&c.h.home), before, "the person's home");
    }
}
