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
//! settings ceiling and the check's own rules ([`crate::file_checks`]): a
//! start place at most read-only and a store hidden wherever the app
//! reaches it, also outside the home, where the check's own lists do not
//! reach. A program of SAM's is expected not writable. Where today's
//! sandbox misses one of these protections (a start place or a store in a
//! settings folder outside the home that a grant shows), the probe fails:
//! a true report until SAM's guard covers that place.

use std::path::{Path, PathBuf};

use sam_core::i18n::trf;
use sam_core::permissions::PermissionSet;
use sam_core::places::{resolve, PROTECTED_RO, SENSITIVE_DOTFILES};
use sam_core::HostInfo;
use sam_sandbox::answers::Answers;

use crate::file_checks::{expect, lowest, reached, Lists};
use crate::probe::{self, Access, ProbeCheck, ProbeTest};

/// The ids of the checks [`place_checks`] makes: SAM's programs, SAM's
/// folders, start places, credential stores and the entries of "your
/// files".
pub(crate) const PLACE_IDS: &[&str] = &["program", "sams-folder", "start-place", "store", "entry"];

/// The ids of [`PLACE_IDS`] whose places SAM changes itself: its AppImage
/// shows its programs at a new place on every start, a start makes the
/// missing names of its programs, and SAM writes its records into its own
/// folders. What the check expects there follows from the settings and
/// SAM's build alone.
pub(crate) const SAMS_OWN_IDS: &[&str] = &["program", "sams-folder"];

/// Where the sandbox shows SAM's helper, read-only (sam-sandbox's binds of
/// the helper).
const HELPER_INSIDE: &str = "/run/sam/sam-jail-run";

/// What the check's own walk starts from on this computer: SAM's programs
/// (where the app would reach each, and the program there on the
/// computer), and the folders `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name.
pub(crate) struct Walk {
    pub(crate) programs: Vec<(PathBuf, PathBuf)>,
    pub(crate) config: Option<PathBuf>,
    pub(crate) data: Option<PathBuf>,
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
            programs.push((PathBuf::from(HELPER_INSIDE), helper));
        }
        let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
        Walk {
            programs,
            config: var("XDG_CONFIG_HOME"),
            data: var("XDG_DATA_HOME"),
        }
    }
}

/// The check's items of SAM's programs, SAM's folders, the start places,
/// the credential stores and the entries of "your files", for a start
/// whose plan answers `answers`, for an app with the permissions `p` on
/// `host`, with the check's own `lists` and `walk`. None at a place one of
/// the checks `taken` probes already, and none at a place that is not
/// there or is neither a folder nor a file.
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
    let want = |at: &Path| expect(answers, p, host, lists, at, reached(answers, at), false);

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
            at,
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

/// The checks made so far, and the places probed.
struct Items {
    out: Vec<ProbeCheck>,
    probed: Vec<PathBuf>,
}

impl Items {
    /// None yet, after the checks `taken`, whose places count as probed.
    fn after(taken: &[ProbeCheck]) -> Items {
        let probed = taken
            .iter()
            .filter_map(|c| match &c.test {
                ProbeTest::Folder { path, .. }
                | ProbeTest::Locked { path, .. }
                | ProbeTest::NotWritable { path } => Some(path.clone()),
                _ => None,
            })
            .collect();
        Items {
            out: Vec::new(),
            probed,
        }
    }

    /// The check `test` with the id `id` and the title `title` (in the
    /// user's language), at `at`, unless `at` is probed already.
    fn add(&mut self, id: &str, title: String, at: &Path, test: ProbeTest) {
        if self.probed.iter().any(|p| p == at) {
            return;
        }
        self.probed.push(at.to_path_buf());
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
        self.add(id, title, at, test);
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
/// entries of `list` under `.config/` and `.local/share/` where the walk's
/// `XDG_CONFIG_HOME` and `XDG_DATA_HOME` name another folder, also outside
/// the home: under the home as named and as it really is, under each such
/// folder as named and as it really is, and where each place really leads
/// (the forms of the guard spec of 2026-11-28, section 1.2).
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

        /// The check's items for the permissions `p`, planned before a
        /// start, and the plan's answers.
        fn checks(&self, p: &PermissionSet) -> (Vec<ProbeCheck>, Answers) {
            let cfg = Config::default();
            let answers = answers_before_start(None, p, &cfg, &self.paths, &self.h);
            let lists = Lists::of(p, &cfg, &self.paths, &self.h);
            let items = place_checks(&answers, p, &self.h, &lists, &self.walk, &[]);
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
    /// could change it: a file it may write fails the check; one whose
    /// mode refuses writing, or that is not there, passes. Nothing is made
    /// or changed.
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
        fs::set_permissions(&program, fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(run(&plan), [Some(true), Some(true)], "refused by its mode");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read(&program).unwrap(), b"x", "nothing is changed");
        fs::remove_file(&program).unwrap();
        assert_eq!(run(&plan), [Some(true), Some(true)], "not there");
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
}
