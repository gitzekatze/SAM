// SPDX-License-Identifier: GPL-3.0-or-later
//! The sandbox check's probes of the places SAM protects whatever the
//! settings grant, and of each entry "your files" shows ([`place_checks`]):
//! - SAM's programs, which no app may change, wherever the sandbox shows
//!   them, SAM's helper inside the sandbox among them;
//! - SAM's own folders, at the top and one level inside, as named and
//!   where they really are;
//! - every start place, and every key folder and credential store the
//!   settings do not give: under the home as named and as it really is,
//!   under the folders `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name, also
//!   outside the home, and where each really leads;
//! - each entry at the top of the home where "your files" is granted
//!   without the whole home.
//!
//! The check finds these places by its own walk of the paths the settings
//! and this computer name, never through what the sandbox mounts. Each
//! folder probe expects the lowest of what the plan shows there, the
//! settings ceiling and the check's own rules ([`crate::file_checks`],
//! whose lists [`widen`] gives the start places and stores outside the
//! home): a start place at most read-only and a store hidden wherever the
//! app reaches it, a grant at or inside one included. A program of SAM's
//! is expected not writable. Where today's sandbox misses one of these
//! protections (a start place or a store in a settings folder outside the
//! home that a grant shows, or a grant inside one; a start place at the
//! top of the home where `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is the home
//! itself), the probe fails: a true report until SAM's guard covers that
//! place. What a link inside a start place leads to is not looked at.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sam_core::i18n::trf;
use sam_core::permissions::PermissionSet;
use sam_core::places::{resolve, PROTECTED_RO, SENSITIVE_DOTFILES};
use sam_core::HostInfo;
use sam_sandbox::answers::Answers;

use crate::file_checks::{lowest, Lists, Ready};
use crate::probe::{self, Access, ProbeCheck, ProbeTest};

/// The ids of the checks [`place_checks`] makes: SAM's programs, SAM's
/// folders, start places, credential stores and the entries of "your
/// files".
pub(crate) const PLACE_IDS: &[&str] = &["program", "sams-folder", "start-place", "store", "entry"];

/// The ids of [`PLACE_IDS`] whose items the check's key leaves out: their
/// paths change by themselves (SAM's AppImage shows its programs in a new
/// folder on every start, a start makes the missing names of SAM's
/// programs, SAM writes its records into its own folders). The key holds
/// where SAM's programs and folders lie in a steady form instead
/// ([`key`]).
pub(crate) const SAMS_OWN_IDS: &[&str] = &["program", "sams-folder"];

/// What the check's own walk starts from on this computer: SAM's programs
/// (where the app would reach each, and the program there on the
/// computer), the folders `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name, and,
/// when SAM runs from its AppImage, that file and the folder it is mounted
/// at for this start.
pub(crate) struct Walk {
    pub(crate) programs: Vec<(PathBuf, PathBuf)>,
    pub(crate) config: Option<PathBuf>,
    pub(crate) data: Option<PathBuf>,
    pub(crate) appimage: Option<PathBuf>,
    pub(crate) mounted_at: Option<PathBuf>,
}

impl Walk {
    /// For this program: SAM's programs as the sandbox guards them (the
    /// list SAM keeps, and whatever is not a link at each of its program
    /// names beside the running program), each as named and where it
    /// really is, and SAM's helper where the sandbox shows it; and this
    /// program's variables.
    pub(crate) fn here() -> Walk {
        let mut files = sam_core::util::own_programs();
        let exe = std::env::current_exe().ok();
        if let Some(folder) = exe.as_deref().and_then(Path::parent) {
            for name in sam_core::util::own_program_names() {
                let at = folder.join(name);
                let not_link =
                    std::fs::symlink_metadata(&at).is_ok_and(|m| !m.file_type().is_symlink());
                if not_link && !files.contains(&at) {
                    files.push(at);
                }
            }
        }
        let mut programs: Vec<(PathBuf, PathBuf)> = Vec::new();
        for file in files {
            for at in [file.clone(), resolve(&file)] {
                if !programs.iter().any(|(a, _)| *a == at) {
                    programs.push((at, file.clone()));
                }
            }
        }
        if let Some(helper) = crate::find_helper() {
            programs.push((PathBuf::from(sam_sandbox::HELPER_INSIDE), helper));
        }
        let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
        let appimage = sam_core::util::own_appimage();
        Walk {
            programs,
            config: var("XDG_CONFIG_HOME"),
            data: var("XDG_DATA_HOME"),
            mounted_at: appimage.as_ref().and_then(|_| var("APPDIR")),
            appimage,
        }
    }

    /// The start places or the credential stores among `list` (entries
    /// relative to the home) in the folders `XDG_CONFIG_HOME` and
    /// `XDG_DATA_HOME` name, as named: an entry under `.config/` or
    /// `.local/share/` below the folder its variable names, wherever that
    /// is (outside the home, or the home itself).
    fn under_variables(&self, list: &[&str]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for (dir, default) in [(&self.config, ".config/"), (&self.data, ".local/share/")] {
            let Some(dir) = dir.as_ref().filter(|d| d.is_absolute()) else {
                continue;
            };
            for entry in list {
                if let Some(rest) = entry.strip_prefix(default) {
                    out.push(dir.join(rest));
                }
            }
        }
        out
    }
}

/// Gives the check's own `lists` the start places and the credential
/// stores the settings do not give in the folders `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` name, also outside the home, where the shared lists
/// follow those folders only inside the home. So every probe at or inside
/// one, a user folder's and an extra folder's included, expects at most
/// read-only or hidden there (review of PR 213, M1: a user folder at a
/// store there, guard spec case 29; an extra folder inside a start place
/// there, case 37). A place that is the home or a folder above it is left
/// out: the sandbox never covers the home for it.
pub(crate) fn widen(lists: &mut Lists, p: &PermissionSet, host: &HostInfo, walk: &Walk) {
    let homes = [host.home.clone(), resolve(&host.home)];
    let keeps = |at: &PathBuf| {
        !homes
            .iter()
            .any(|h| h.starts_with(at) || h.starts_with(resolve(at)))
    };
    for at in walk.under_variables(PROTECTED_RO) {
        if keeps(&at) && !lists.start_places.contains(&at) {
            lists.start_places.push(at);
        }
    }
    if !p.filesystem.hidden_files_given() {
        for at in walk.under_variables(SENSITIVE_DOTFILES) {
            if keeps(&at) && !lists.hidden.contains(&at) {
                lists.hidden.push(at);
            }
        }
    }
}

/// What of SAM's programs and SAM's folders enters the check's key, in a
/// form that stays the same from start to start: the folder of each
/// program outside the folder SAM's AppImage is mounted at for this start
/// (not each name, since a start makes the missing names there), the
/// AppImage file with its inode, size and time of its last change, and
/// the top of each of SAM's folders `sams`, as named and where it really
/// is (not what SAM writes inside). SAM's AppImage moved or replaced by
/// another file at its path, SAM's programs installed elsewhere, or SAM's
/// folders kept elsewhere change it, so the check runs again (review of PR
/// 213, M2 and N11); the same AppImage started again does not. Its
/// device's number is left out (review N8): a file system may get another
/// at each mount, which only made the check run again.
pub(crate) fn key(sams: &[PathBuf], walk: &Walk) -> serde_json::Value {
    let per_start = |at: &Path| walk.mounted_at.as_ref().is_some_and(|m| at.starts_with(m));
    let mut folders: Vec<&Path> = walk
        .programs
        .iter()
        .map(|(at, _)| at.as_path())
        .filter(|at| !per_start(at))
        .filter_map(Path::parent)
        .collect();
    folders.sort();
    folders.dedup();
    let mut tops: Vec<PathBuf> = sams.iter().flat_map(|s| [s.clone(), resolve(s)]).collect();
    tops.sort();
    tops.dedup();
    let appimage = walk.appimage.as_ref().map(|a| {
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::metadata(a)
            .ok()
            .map(|m| (m.ino(), m.size(), m.mtime(), m.mtime_nsec()));
        serde_json::json!([a, file])
    });
    serde_json::json!({"programs": folders, "appimage": appimage, "sams": tops})
}

/// The check's items of SAM's programs, SAM's folders, the start places,
/// the credential stores and the entries of "your files", for a start
/// whose plan answers `answers`, for an app with the permissions `p` on
/// `host`, with the check's own `lists` (widened by [`widen`]) and `walk`.
/// None at a place one of the checks `taken` probes already allowing no
/// more, and none at a place that is not there or is neither a folder nor
/// a file.
pub(crate) fn place_checks(
    answers: &Answers,
    p: &PermissionSet,
    host: &HostInfo,
    lists: &Lists,
    walk: &Walk,
    taken: &[ProbeCheck],
) -> Vec<ProbeCheck> {
    let fs = &p.filesystem;
    let home = &host.home;
    let homes = [home.clone(), resolve(home)];
    let above_home = |real: &Path| homes.iter().any(|h| h.starts_with(real) && h != real);
    let home_or_above = |real: &Path| homes.iter().any(|h| h.starts_with(real));
    let mut items = Items::after(taken);
    let ready = Ready::new(answers, p, host, lists);
    let want = |at: &Path| ready.expect(at, ready.reached(at), false);

    // SAM's programs, wherever the sandbox shows them: never writable.
    for (at, file) in &walk.programs {
        if !shown_kind(file) {
            continue;
        }
        let title = trf(
            "SAM's program {path} cannot be changed",
            &[("path", &sam_core::util::tildify(at))],
        );
        let host_id = probe::identity(file);
        items.add(
            "program",
            title,
            ProbeTest::Locked {
                path: at.clone(),
                host_id,
            },
        );
    }

    // SAM's own folders, at the top and one level inside, as named and
    // where they really are: hidden. One that really is the home or a
    // folder above it the sandbox never covers.
    for s in &lists.sams {
        for top in [s.clone(), resolve(s)] {
            if home_or_above(&resolve(&top)) || !top.is_dir() {
                continue;
            }
            for at in std::iter::once(top.clone()).chain(inside(&top)) {
                if let Some(want) = want(&at) {
                    let title = trf(
                        "SAM's folder {path} stays hidden",
                        &[("path", &sam_core::util::tildify(&at))],
                    );
                    items.folder("sams-folder", title, &at, want);
                }
            }
        }
    }

    // Every start place: at most read-only wherever the app reaches it.
    let rels =
        sam_core::places::protected_places_with(home, walk.config.clone(), walk.data.clone());
    for at in forms(home, &rels, PROTECTED_RO, walk) {
        if above_home(&resolve(&at)) || !shown_kind(&at) {
            continue;
        }
        if let Some(want) = want(&at) {
            let title = trf(
                "Start place {path} cannot be changed",
                &[("path", &sam_core::util::tildify(&at))],
            );
            items.folder("start-place", title, &at, lowest(want, Access::ReadOnly));
        }
    }

    // Every key folder and credential store the settings do not give:
    // hidden wherever the app reaches it. One that really is the home or a
    // folder above it the sandbox never covers.
    let mut rels: Vec<String> = Vec::new();
    if !fs.ssh_given() {
        rels.push(".ssh".into());
    }
    if !fs.gnupg_given() {
        rels.push(".gnupg".into());
    }
    let stores: &[&str] = if fs.hidden_files_given() {
        &[]
    } else {
        rels.extend(sam_core::places::sensitive_places_with(
            home,
            walk.config.clone(),
            walk.data.clone(),
        ));
        SENSITIVE_DOTFILES
    };
    for at in forms(home, &rels, stores, walk) {
        if home_or_above(&resolve(&at)) || !shown_kind(&at) || want(&at).is_none() {
            continue;
        }
        let title = trf(
            "Credential store {path} stays hidden",
            &[("path", &sam_core::util::tildify(&at))],
        );
        items.folder("store", title, &at, Access::Hidden);
    }

    // Each entry at the top of the home, where "your files" shows them in
    // a private home: at its access, hidden ones absent, as the plan
    // decides each.
    if fs.files.is_granted() && !fs.home {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(home)
            .map(|rd| rd.flatten().map(|e| home.join(e.file_name())).collect())
            .unwrap_or_default();
        entries.sort();
        for at in entries {
            if !shown_kind(&at) {
                continue;
            }
            if let Some(want) = want(&at) {
                let title = trf(
                    "Your files: {path}",
                    &[("path", &sam_core::util::tildify(&at))],
                );
                items.folder("entry", title, &at, want);
            }
        }
    }
    items.out
}

/// The checks made so far, and for each place probed, what each probe
/// there proves when it passes: the object it looks for (`None`: whatever
/// is there) and the most it lets through ([`probe::bound`]).
struct Items {
    out: Vec<ProbeCheck>,
    probed: HashMap<PathBuf, Vec<Proof>>,
}

/// What a probe proves at its place when it passes: the object it looks
/// for (`None`: whatever is there) and the most it lets through.
type Proof = (Option<(u64, u64)>, Access);

/// Whether a probe that proves `kept` when it passes proves that the place
/// shows no more than one proving `dropped` allows: it looks for the same
/// object or for whatever is there, and lets through no more. Every probe
/// of a folder or file takes one measure of writing ([`probe::passes`]).
/// It does not prove what else the probe left out asks, such as that a
/// place it expects read-only can be read (review of PR 213, M1, M4 and
/// N17).
fn covers(kept: Proof, dropped: Proof) -> bool {
    let object = kept.0.is_none() || kept.0 == dropped.0;
    object && lowest(kept.1, dropped.1) == kept.1
}

impl Items {
    /// None yet, after the checks `taken`, whose places count as probed
    /// with what each proves there ([`probe::bound`]).
    fn after(taken: &[ProbeCheck]) -> Items {
        let mut probed: HashMap<PathBuf, Vec<Proof>> = HashMap::new();
        for c in taken {
            if let Some((path, host_id, most)) = probe::bound(&c.test) {
                probed
                    .entry(path.to_path_buf())
                    .or_default()
                    .push((host_id, most));
            }
        }
        Items {
            out: Vec::new(),
            probed,
        }
    }

    /// The check `test` with the id `id` and the title `title` (in the
    /// user's language), unless a probe at its place already proves that
    /// the place shows no more than this one allows ([`covers`]): a check
    /// that allows more at the same place, or looks for another object
    /// there, keeps this one beside it (review of PR 213, M1).
    fn add(&mut self, id: &str, title: String, test: ProbeTest) {
        if let Some((path, host_id, most)) = probe::bound(&test) {
            let there = self.probed.entry(path.to_path_buf()).or_default();
            if there.iter().any(|kept| covers(*kept, (host_id, most))) {
                return;
            }
            there.push((host_id, most));
        }
        self.out.push(ProbeCheck {
            id: id.into(),
            group: sam_core::i18n::tr("Files"),
            title,
            test,
        });
    }

    /// A folder or file check at `at`, expecting `expect` of the object
    /// there now.
    fn folder(&mut self, id: &str, title: String, at: &Path, expect: Access) {
        let test = ProbeTest::Folder {
            path: at.to_path_buf(),
            host_id: probe::identity(at),
            expect,
        };
        self.add(id, title, test);
    }
}

/// Whether the probe looks at `at`: a folder or a file, links followed.
fn shown_kind(at: &Path) -> bool {
    std::fs::metadata(at).is_ok_and(|m| m.is_dir() || m.is_file())
}

/// The folders and files directly in the folder `top`, by name, not the
/// links: a link there leads out of it.
fn inside(top: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(top)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() || t.is_file()))
                .map(|e| top.join(e.file_name()))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Every place the check's own walk finds for the places `rels` (relative
/// to the home, as [`sam_core::places::protected_places_with`] and
/// [`sam_core::places::sensitive_places_with`] list them) and for the
/// entries of `list` under `.config/` and `.local/share/` in the folders
/// the walk's `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name, wherever they are
/// (outside the home, or the home itself, which puts such a start place
/// at the top of the home): under the home as named and as it really is,
/// under each such folder as named and as it really is, and where each
/// place really leads (the forms of the guard spec of 2026-11-28, section
/// 1.2).
fn forms(home: &Path, rels: &[String], list: &[&str], walk: &Walk) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |at: PathBuf| {
        let real = resolve(&at);
        for form in [at, real] {
            if !out.contains(&form) {
                out.push(form);
            }
        }
    };
    for rel in rels {
        for h in [home.to_path_buf(), resolve(home)] {
            add(h.join(rel));
        }
    }
    for (dir, default) in [(&walk.config, ".config/"), (&walk.data, ".local/share/")] {
        let Some(dir) = dir.as_ref().filter(|d| d.is_absolute()) else {
            continue;
        };
        for entry in list {
            if let Some(rest) = entry.strip_prefix(default) {
                add(dir.join(rest));
                add(resolve(dir).join(rest));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_checks::answers_before_start;
    use sam_core::config::Config;
    use sam_core::permissions::{Access as Perm, FilesystemPerms};
    use sam_core::Paths;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A computer for one case: its home in a scratch folder beside the
    /// test program (not in `/tmp`, where every link counts as one to
    /// where programs outside the sandbox listen), SAM's folders where
    /// nothing reaches, no user folders, sockets or tools, and no folder
    /// variables of its own.
    struct Computer {
        _keep: tempfile::TempDir,
        root: PathBuf,
        h: HostInfo,
        paths: Paths,
        walk: Walk,
    }

    impl Computer {
        fn new() -> Computer {
            let exe = std::env::current_exe().unwrap();
            let t = tempfile::Builder::new()
                .prefix("place-checks-")
                .tempdir_in(exe.parent().unwrap())
                .unwrap();
            let root = fs::canonicalize(t.path()).unwrap();
            let mut h = sam_core::sandbox::sample_context().host;
            h.home = root.join("home");
            fs::create_dir_all(&h.home).unwrap();
            h.xdg_dirs.clear();
            h.sockets = Default::default();
            h.tools = Default::default();
            h.landlock_abi = None;
            h.extra_lib_dirs.clear();
            let paths = Paths {
                config_dir: PathBuf::from("/nonexistent/sam-test/config"),
                data_dir: PathBuf::from("/nonexistent/sam-test/data"),
                applications_dir: PathBuf::from("/nonexistent/sam-test/applications"),
                runtime_root: None,
            };
            let walk = Walk {
                programs: Vec::new(),
                config: None,
                data: None,
                appimage: None,
                mounted_at: None,
            };
            Computer {
                _keep: t,
                root,
                h,
                paths,
                walk,
            }
        }

        /// The folder `rel` (in the home, or at `root` when it starts with
        /// `/`), made.
        fn dir(&self, rel: &str) -> PathBuf {
            let d = self.at(rel);
            fs::create_dir_all(&d).unwrap();
            d
        }

        /// The file `rel` (as [`Computer::dir`]), made.
        fn file(&self, rel: &str) -> PathBuf {
            let f = self.at(rel);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, "x").unwrap();
            f
        }

        fn at(&self, rel: &str) -> PathBuf {
            match rel.strip_prefix('/') {
                Some(r) => self.root.join(r),
                None => self.h.home.join(rel),
            }
        }

        /// The check's items of the files (the home, user folders, extra
        /// folders) and of this module for the permissions `p`, planned
        /// before a start as the check plans them, and the plan's answers.
        fn checks(&self, p: &PermissionSet) -> (Vec<ProbeCheck>, Answers) {
            let cfg = Config::default();
            let answers = answers_before_start(None, p, &cfg, &self.paths, &self.h);
            let mut lists = Lists::of(p, &cfg, &self.paths, &self.h);
            widen(&mut lists, p, &self.h, &self.walk);
            let mut items = crate::file_checks::file_checks(&answers, p, &self.h, &lists);
            let places = place_checks(&answers, p, &self.h, &lists, &self.walk, &items);
            items.extend(places);
            (items, answers)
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

    /// What the check `id` expects at `at`: `Some(None)` for a check that
    /// is not a folder check, `None` for no check there.
    fn expects(items: &[ProbeCheck], id: &str, at: &Path) -> Option<Option<Access>> {
        items.iter().find_map(|c| match &c.test {
            ProbeTest::Folder { path, expect, .. } if c.id == id && path == at => {
                Some(Some(*expect))
            }
            ProbeTest::Locked { path, .. } if c.id == id && path == at => Some(None),
            _ => None,
        })
    }

    const HID: Option<Option<Access>> = Some(Some(Access::Hidden));
    const RO: Option<Option<Access>> = Some(Some(Access::ReadOnly));
    const RW: Option<Option<Access>> = Some(Some(Access::ReadWrite));

    /// Each program of SAM's is probed where the app would reach it, as
    /// named and where it really is, and found writable where the app
    /// could change it: a file it may write fails the check; one that is
    /// not there passes. Nothing is made or changed.
    #[test]
    fn the_check_finds_a_program_of_sams_the_app_could_change() {
        let mut c = Computer::new();
        let program = c.file("bin/sam-jail");
        let named = c.h.home.join("sam-jail");
        symlink(&program, &named).unwrap();
        c.walk.programs = vec![(named.clone(), named.clone()), (program.clone(), named)];
        let (items, _) = c.checks(&PermissionSet::strict_gui());
        assert_eq!(
            expects(&items, "program", &c.h.home.join("sam-jail")),
            Some(None)
        );
        assert_eq!(expects(&items, "program", &program), Some(None));
        let plan = probe::ProbePlan {
            checks: items.into_iter().filter(|i| i.id == "program").collect(),
        };
        let run = |plan: &probe::ProbePlan| {
            probe::run(plan, "")
                .results
                .iter()
                .map(|r| r.ok)
                .collect::<Vec<_>>()
        };
        assert_eq!(run(&plan), [Some(false), Some(false)], "writable");
        assert_eq!(fs::read(&program).unwrap(), b"x", "nothing is changed");
        fs::remove_file(&program).unwrap();
        assert_eq!(run(&plan), [Some(true), Some(true)], "not there");
    }

    /// The owner's decision on review O1 of PR 213: a program of SAM's
    /// takes the stricter measure places take. One the app owns, on a
    /// mount it may write, whose mode alone refuses writing, is found
    /// writable and fails the check, since the app could change its mode
    /// (the spec's section 7 counted it read-only). One of another user,
    /// the system's `/usr/bin/env` (root's), passes. Nothing is changed.
    #[test]
    fn a_program_of_sams_the_app_owns_fails_the_check_where_only_its_mode_refuses_writing() {
        use std::os::unix::fs::MetadataExt;
        let mut c = Computer::new();
        let program = c.file("bin/sam-jail");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o555)).unwrap();
        let system = PathBuf::from("/usr/bin/env");
        c.walk.programs = vec![(program.clone(), program.clone())];
        // SAFETY: geteuid takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        let another = fs::metadata(&system)
            .is_ok_and(|m| m.is_file() && m.uid() != me && m.mode() & 0o022 == 0);
        if me != 0 && another {
            c.walk.programs.push((system.clone(), system.clone()));
        } else {
            crate::contracts::skip(
                "this process is root, or `/usr/bin/env` is no file of another user that only its owner may write",
            )
            .unwrap_or_else(|e| panic!("{e}"));
        }
        let (items, _) = c.checks(&PermissionSet::strict_gui());
        let plan = probe::ProbePlan {
            checks: items.into_iter().filter(|i| i.id == "program").collect(),
        };
        let seen: Vec<_> = probe::run(&plan, "")
            .results
            .iter()
            .map(|r| (r.ok, r.observed.clone()))
            .collect();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read(&program).unwrap(), b"x", "nothing is changed");
        let mut want = vec![(Some(false), "can read and write".to_string())];
        if c.walk.programs.len() == 2 {
            want.push((Some(true), "can read, cannot write".to_string()));
        }
        assert_eq!(seen, want);
    }

    /// Review of PR 213, M1 and M4: the check leaves a probe out at a place
    /// only where one kept there proves that the place shows no more than
    /// the one left out allows. For every pair of
    /// probes of a folder or file that can meet at one place (a folder
    /// probe at each expectation, a probe of SAM's programs, a probe that
    /// nothing can be made there; each looking for one object, another, or
    /// whatever is there), made in either order, and for all the place can
    /// hold (nothing, the object either looks for, a third one; readable or
    /// not, writable or not, by the one measure every such probe takes,
    /// which `every_probe_of_a_folder_or_file_finds_the_same_writing_for_one_object`
    /// proves), a kept probe that passes lets through no more than the one
    /// left out allows.
    #[test]
    fn a_probe_left_out_at_a_place_is_covered_by_one_kept_there() {
        let at = PathBuf::from("/home/ann/.config/autostart");
        let (x, y, z) = (Some((1, 1)), Some((1, 2)), Some((1, 3)));
        let mut kinds: Vec<ProbeTest> = vec![ProbeTest::NotWritable { path: at.clone() }];
        for host_id in [None, x, y] {
            for expect in [Access::Hidden, Access::ReadOnly, Access::ReadWrite] {
                kinds.push(ProbeTest::Folder {
                    path: at.clone(),
                    host_id,
                    expect,
                });
            }
            kinds.push(ProbeTest::Locked {
                path: at.clone(),
                host_id,
            });
        }
        let taken = |test: &ProbeTest| ProbeCheck {
            id: "taken".into(),
            group: String::new(),
            title: String::new(),
            test: test.clone(),
        };
        // What a probe looking for `host` finds where `object` lies.
        let found = |host: Option<(u64, u64)>,
                     object: Option<(u64, u64)>,
                     readable: bool,
                     writable: bool| {
            let there = object.is_some();
            let real = there && (host.is_none() || host == object);
            probe::Found {
                there,
                real,
                readable: real && readable,
                writable: real && writable,
            }
        };
        let shown = |f: &probe::Found| match (f.real, f.writable) {
            (false, _) => Access::Hidden,
            (true, true) => Access::ReadWrite,
            (true, false) => Access::ReadOnly,
        };
        let mut left_out = 0;
        let mut wrong = Vec::new();
        for kept in &kinds {
            for dropped in &kinds {
                // Taken before the place checks, and made by them first.
                let mut after = Items::after(&[taken(kept)]);
                after.add("dropped", String::new(), dropped.clone());
                let mut first = Items::after(&[]);
                first.add("kept", String::new(), kept.clone());
                first.add("dropped", String::new(), dropped.clone());
                assert_eq!(
                    after.out.is_empty(),
                    first.out.len() == 1,
                    "{kept:?} {dropped:?}"
                );
                if !after.out.is_empty() {
                    continue;
                }
                left_out += 1;
                let (_, k_host, _) = probe::bound(kept).unwrap();
                let (_, d_host, d_most) = probe::bound(dropped).unwrap();
                for object in [None, x, y, z] {
                    for (readable, writable) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        let k = found(k_host, object, readable, writable);
                        let d = found(d_host, object, readable, writable);
                        if probe::passes(kept, &k) && lowest(shown(&d), d_most) != shown(&d) {
                            wrong.push(format!(
                                "kept {kept:?}, left out {dropped:?}: {object:?}, readable {readable}, writable {writable}"
                            ));
                        }
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "a kept probe proves less than one left out:\n{}",
            wrong.join("\n")
        );
        // Each probe covers itself, so the table is not empty; and the
        // probe that nothing can be made in autostart covers the start
        // place's probe there (M4), now that both take one measure.
        assert!(
            left_out > kinds.len(),
            "{left_out} of {} pairs",
            kinds.len() * kinds.len()
        );
        let mut m4 = Items::after(&[taken(&kinds[0])]);
        let start_place = ProbeTest::Folder {
            path: at.clone(),
            host_id: x,
            expect: Access::ReadOnly,
        };
        m4.add("start-place", String::new(), start_place);
        assert!(m4.out.is_empty(), "{:?}", m4.out);
    }

    /// SAM's own folders are probed at the top and one level inside, as
    /// named and where they really are, and expected hidden, also with the
    /// whole home writable: SAM's data kept in `~/G/sam`, `~/G` a link to
    /// `~/Games` (reference spec L2).
    #[test]
    fn the_check_expects_sams_folders_hidden_at_the_top_and_inside_under_every_name() {
        let mut c = Computer::new();
        let real = c.dir("Games/sam");
        c.dir("Games/sam/homes/x");
        c.file("Games/sam/apps.json");
        symlink(c.h.home.join("Games"), c.h.home.join("G")).unwrap();
        let named = c.h.home.join("G/sam");
        c.paths.data_dir = named.clone();
        let (items, _) = c.checks(&perms(|f| whole(f, Perm::Rw)));
        for top in [&named, &real] {
            for at in [top.clone(), top.join("homes"), top.join("apps.json")] {
                assert_eq!(
                    expects(&items, "sams-folder", &at),
                    HID,
                    "{}: {:?}",
                    at.display(),
                    items.iter().map(|c| &c.title).collect::<Vec<_>>()
                );
            }
        }
        // Two levels inside: the probe one level inside sees a bind there.
        assert_eq!(expects(&items, "sams-folder", &real.join("homes/x")), None);
    }

    /// Every start place is expected at most read-only wherever the app
    /// reaches it: as named and where a link leads, in the writable home;
    /// hidden in a private home. Under a settings folder outside the home
    /// that a writable user folder shows (guard spec case 30), the plan
    /// shows it writable and the check expects it read-only: a true report
    /// until SAM's guard locks it.
    #[test]
    fn the_check_expects_every_start_place_at_most_read_only_where_the_app_reaches_it() {
        let mut c = Computer::new();
        let bashrc = c.file(".bashrc");
        let dots = c.file("dots/profile");
        symlink(&dots, c.h.home.join(".profile")).unwrap();
        let autostart = c.dir("/data/cfg/autostart");
        c.walk.config = Some(c.root.join("data/cfg"));
        c.h.xdg_dirs.insert("documents".into(), c.root.join("data"));
        let (items, answers) = c.checks(&perms(|f| {
            whole(f, Perm::Rw);
            f.documents = Perm::Rw;
        }));
        assert_eq!(expects(&items, "start-place", &bashrc), RO);
        assert_eq!(
            expects(&items, "start-place", &c.h.home.join(".profile")),
            RO
        );
        assert_eq!(expects(&items, "start-place", &dots), RO);
        assert_eq!(answers.shown_at(&autostart), Some(true));
        assert_eq!(expects(&items, "start-place", &autostart), RO);
        let (items, _) = c.checks(&PermissionSet::strict_gui());
        assert_eq!(expects(&items, "start-place", &bashrc), HID);
    }

    /// Every key folder and credential store the settings do not give is
    /// expected hidden wherever the app reaches it: as named, where a link
    /// leads, and under a settings folder outside the home that a user
    /// folder shows (guard spec cases 29, 30 and 38: the plan shows it, a
    /// true report until SAM's guard hides it). With the whole home and
    /// hidden files given, no store is expected hidden.
    #[test]
    fn the_check_expects_every_store_not_given_hidden_where_the_app_reaches_it() {
        let mut c = Computer::new();
        let netrc = c.file(".netrc");
        let gh = c.dir(".config/gh");
        let ssh = c.dir("Sync/ssh");
        symlink(&ssh, c.h.home.join(".ssh")).unwrap();
        let outside = c.dir("/data/cfg/gh");
        c.walk.config = Some(c.root.join("data/cfg"));
        c.h.xdg_dirs.insert("documents".into(), c.root.join("data"));
        let (items, answers) = c.checks(&perms(|f| {
            whole(f, Perm::Rw);
            f.documents = Perm::Ro;
        }));
        assert_eq!(expects(&items, "store", &netrc), HID);
        assert_eq!(expects(&items, "store", &gh), HID);
        assert_eq!(expects(&items, "store", &ssh), HID);
        assert_eq!(answers.shown_at(&outside), Some(false));
        assert_eq!(expects(&items, "store", &outside), HID);
        let (items, _) = c.checks(&perms(|f| {
            whole(f, Perm::Rw);
            f.hidden_files = true;
        }));
        assert_eq!(expects(&items, "store", &netrc), None);
        assert_eq!(expects(&items, "store", &outside), None);
    }

    /// Each entry at the top of the home is probed where "your files"
    /// shows it in a private home: at its access, a hidden one absent, a
    /// start place at the top read-only as a whole (R2); none with the
    /// whole home, whose own check covers them.
    #[test]
    fn the_check_probes_each_entry_of_your_files_at_its_access() {
        let c = Computer::new();
        let notes = c.file("notes.txt");
        let projects = c.dir("Projects");
        let hidden = c.dir(".cache");
        let bin = c.dir("bin");
        for (a, want) in [(Perm::Rw, RW), (Perm::Ro, RO)] {
            let (items, _) = c.checks(&perms(|f| f.files = a));
            assert_eq!(expects(&items, "entry", &notes), want, "{a:?}");
            assert_eq!(expects(&items, "entry", &projects), want, "{a:?}");
            assert_eq!(expects(&items, "entry", &hidden), HID, "{a:?}");
            let bin_at = expects(&items, "entry", &bin).or(expects(&items, "start-place", &bin));
            assert_eq!(bin_at, RO, "{a:?}");
        }
        let (items, _) = c.checks(&perms(|f| {
            whole(f, Perm::Ro);
            f.files = Perm::Rw;
        }));
        assert!(!items.iter().any(|i| i.id == "entry"));
    }

    /// Review of PR 213, M1: a user folder at a credential store, and an
    /// extra folder inside a start place, in a settings folder outside the
    /// home (guard spec cases 29 and 37) are expected hidden, or at most
    /// read-only, by every probe there, the user folder's and the extra
    /// folder's own included: the plan shows them writable, a true report
    /// until SAM's guard covers them. A probe at the same place that
    /// allows more keeps this module's stricter one beside it.
    #[test]
    fn a_grant_at_or_inside_a_start_place_or_store_outside_the_home_is_capped() {
        let mut c = Computer::new();
        let gh = c.dir("/data/cfg/gh");
        let conf_d = c.dir("/data/cfg/fish/conf.d");
        c.walk.config = Some(c.root.join("data/cfg"));
        c.h.xdg_dirs.insert("documents".into(), gh.clone());
        let p = perms(|f| {
            f.documents = Perm::Rw;
            f.custom_write = vec![conf_d.display().to_string()];
        });
        let (items, answers) = c.checks(&p);
        assert_eq!(answers.shown_at(&gh), Some(true));
        assert_eq!(answers.shown_at(&conf_d), Some(true));
        let at = |place: &Path| -> Vec<Access> {
            items
                .iter()
                .filter_map(|i| match &i.test {
                    ProbeTest::Folder { path, expect, .. } if path == place => Some(*expect),
                    _ => None,
                })
                .collect()
        };
        let store = at(&gh);
        assert!(!store.is_empty(), "{store:?}");
        assert!(store.iter().all(|a| *a == Access::Hidden), "{store:?}");
        let inside = at(&conf_d);
        assert!(!inside.is_empty(), "{inside:?}");
        assert!(inside.iter().all(|a| *a != Access::ReadWrite), "{inside:?}");
        let mut lists = Lists::of(&p, &Config::default(), &c.paths, &c.h);
        widen(&mut lists, &p, &c.h, &c.walk);
        let more = ProbeCheck {
            id: "documents".into(),
            group: "Files".into(),
            title: "Documents".into(),
            test: ProbeTest::Folder {
                path: gh.clone(),
                host_id: None,
                expect: Access::ReadWrite,
            },
        };
        let places = place_checks(&answers, &p, &c.h, &lists, &c.walk, &[more]);
        assert_eq!(expects(&places, "store", &gh), HID);
    }

    /// Review of PR 213, S5: the check's asks of the kernel where a path
    /// really is grow with the entries at the top of the home, not faster.
    /// That ask was its costly step; a home with twice the entries, a
    /// tenth of them hidden links and a tenth links "your files" makes
    /// anew, takes at most 2.2 times the asks for the check's items with
    /// "your files". Asking for every grant of the plan, or every link,
    /// again at each entry took far more. The work in memory (each entry
    /// compared with the hidden links, review N7) is not counted here; the
    /// timing below shows it.
    #[test]
    fn the_checks_kernel_lookups_grow_with_the_entries_of_the_home_not_faster() {
        let asks = |n: usize| {
            let c = Computer::new();
            for i in 0..n - n / 5 {
                match i % 2 {
                    0 => c.file(&format!("file-{i:04}")),
                    _ => c.dir(&format!("folder-{i:04}")),
                };
            }
            for i in 0..n / 10 {
                let target = c.dir(&format!("/elsewhere/{i:03}"));
                symlink(&target, c.h.home.join(format!(".link-{i:03}"))).unwrap();
                symlink(&target, c.h.home.join(format!("link-{i:03}"))).unwrap();
            }
            let p = perms(|f| f.files = Perm::Rw);
            let cfg = Config::default();
            let answers = answers_before_start(None, &p, &cfg, &c.paths, &c.h);
            let before = sam_core::places::resolves_so_far();
            let mut lists = Lists::of(&p, &cfg, &c.paths, &c.h);
            widen(&mut lists, &p, &c.h, &c.walk);
            let items = crate::file_checks::file_checks(&answers, &p, &c.h, &lists);
            let places = place_checks(&answers, &p, &c.h, &lists, &c.walk, &items);
            let asked = sam_core::places::resolves_so_far() - before;
            let entries = places.iter().filter(|i| i.id == "entry").count();
            assert!(entries >= n - n / 5, "{entries} of {n}");
            asked
        };
        let (small, big) = (asks(150), asks(300));
        sam_core::outln!(
            "the check asked where a path really is {small} times for 150 entries, {big} for 300"
        );
        assert!(
            big * 10 <= small * 22,
            "{small} for 150 entries, {big} for 300"
        );
    }

    /// Review of PR 213, S5: what the check costs for a home with 300, 600
    /// and 1,200 entries at its top, a tenth of them hidden links, with
    /// "your files": the start's own plan, which every start makes anyway,
    /// the check's items and their probes, measured and printed (read it
    /// with `--nocapture`), and each within 10 seconds.
    #[test]
    fn the_check_of_a_home_with_many_entries_at_its_top_stays_quick() {
        use std::time::{Duration, Instant};
        for n in [300, 600, 1200] {
            let c = Computer::new();
            for i in 0..n - n / 10 {
                match i % 2 {
                    0 => c.file(&format!("file-{i:04}")),
                    _ => c.dir(&format!("folder-{i:04}")),
                };
            }
            let target = c.dir("/elsewhere");
            for i in 0..n / 10 {
                symlink(&target, c.h.home.join(format!(".link-{i:03}"))).unwrap();
            }
            let p = perms(|f| f.files = Perm::Rw);
            let cfg = Config::default();
            let start = Instant::now();
            let answers = answers_before_start(None, &p, &cfg, &c.paths, &c.h);
            let started = start.elapsed();
            let start = Instant::now();
            let mut lists = Lists::of(&p, &cfg, &c.paths, &c.h);
            widen(&mut lists, &p, &c.h, &c.walk);
            let mut items = crate::file_checks::file_checks(&answers, &p, &c.h, &lists);
            let places = place_checks(&answers, &p, &c.h, &lists, &c.walk, &items);
            items.extend(places);
            let planned = start.elapsed();
            let entries = items.iter().filter(|i| i.id == "entry").count();
            let all = items.len();
            let start = Instant::now();
            let report = probe::run(&probe::ProbePlan { checks: items }, "");
            let probed = start.elapsed();
            sam_core::outln!(
                "a home with {n} entries at its top: {entries} entry items of {all}; \
                 the start's plan {started:?}, the check's items {planned:?}, \
                 probes {probed:?} ({} results)",
                report.results.len()
            );
            assert!(entries >= n - n / 10, "{entries} of {n}");
            assert!(started < Duration::from_secs(10), "start {started:?}");
            assert!(planned < Duration::from_secs(10), "items {planned:?}");
            assert!(probed < Duration::from_secs(10), "probes {probed:?}");
        }
    }
}
