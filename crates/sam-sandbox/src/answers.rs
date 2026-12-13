//! What a start's plan shows of the computer's files, as plain answers
//! another part of SAM can read ([`Answers`], made by
//! [`StartPlan::answers`]): where each grant is shown and at which access,
//! the links the sandbox makes itself, what became of each user folder and
//! each extra folder, and the folders a read-only whole home rebuilds. The
//! plan's own fields stay inside this crate; the sandbox check takes its
//! expectations from these answers instead of working them out again
//! (`sam_runner::file_checks`).

use std::path::{Path, PathBuf};

use sam_core::places::resolve;

use crate::plan::{Origin, StartPlan, Why};
use crate::Views;

/// What a start's plan decided about one extra folder
/// ([`ExtraAnswer::why`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtraWhy {
    /// Bound as granted.
    Granted,
    /// A writable folder that is a start place, inside one or where one
    /// really is: bound read-only.
    StartPlace,
    /// A writable folder below this folder, which the app can already
    /// change: not bound, that folder shows it.
    Below(PathBuf),
    /// A writable folder in SAM's own folders: not bound.
    InsideSam,
    /// Reached through a link the app could have planted, or through a
    /// link to where programs outside the sandbox listen: not bound.
    LeftOut,
    /// It leads elsewhere than where it led when the person granted it: not
    /// bound, and the start stops before anything runs.
    Moved,
}

/// One extra folder of the settings, as a start's plan decided it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraAnswer {
    /// As the person wrote it.
    pub written: String,
    /// Listed among the writable extra folders (`custom_write`), not the
    /// read-only ones (`custom_read`).
    pub write: bool,
    /// The place it binds: `~` expanded and the links on its way resolved.
    pub bound: PathBuf,
    /// What the plan decided.
    pub why: ExtraWhy,
}

/// One granted user folder, as a start's plan decided it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFolderAnswer {
    /// Its key (`documents`, `downloads`, …).
    pub key: &'static str,
    /// Shown writable where it is shown.
    pub writable: bool,
    /// Where it is shown (its real place), or `None` where the start does
    /// not show it.
    pub at: Option<PathBuf>,
}

/// What a start shows of the computer's files, read from its plan
/// ([`StartPlan::answers`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answers {
    /// The home, as the app sees it.
    pub home: PathBuf,
    /// Every grant as the command mounts it, in that order: the place and
    /// whether it is writable. The deepest decides, and of two at one
    /// place the later one, as mounted.
    pub shown: Vec<(PathBuf, bool)>,
    /// The links the sandbox makes itself: where each lies and its target
    /// as the link holds it (a user folder's link where the app looks for
    /// it, a link at the top of the home that "your files" makes anew, a
    /// link in a rebuilt read-only folder).
    pub links: Vec<(PathBuf, PathBuf)>,
    /// Each granted user folder, in the order of the keys.
    pub user_folders: Vec<UserFolderAnswer>,
    /// Each extra folder, the read-only ones first, each list in the order
    /// of the settings.
    pub extra_folders: Vec<ExtraAnswer>,
    /// The folders a read-only whole home rebuilds, the home first.
    pub rebuilt: Vec<PathBuf>,
}

impl Answers {
    /// Where the app reaches the host path `p` inside the sandbox, one part
    /// after the other as Linux reads a path: a link the sandbox makes
    /// itself is followed, and so is a link of the computer where a grant
    /// shows the folder it lies in. `None` where the way ends outside what
    /// the sandbox shows: the name is not there inside the sandbox.
    pub fn reached(&self, p: &Path) -> Option<PathBuf> {
        Views {
            grants: self.shown.clone(),
        }
        .reached_through(p, &self.links)
    }

    /// What the deepest grant shows at the host place `p`: `Some(true)`
    /// writable, `Some(false)` read-only, `None` nothing. Compared where
    /// each grant really is and where `p` really is, so a grant kept behind
    /// a link (the home, `/home/ann` a link to `/data/home/ann`) counts
    /// under both its names; of two at one place the later one decides, as
    /// mounted.
    pub fn shown_at(&self, p: &Path) -> Option<bool> {
        let real = resolve(p);
        self.shown
            .iter()
            .map(|(g, rw)| (resolve(g), g, *rw))
            .filter(|(rg, g, _)| real.starts_with(rg) || p.starts_with(g))
            .max_by_key(|(rg, _, _)| rg.components().count())
            .map(|(_, _, rw)| rw)
    }
}

impl StartPlan {
    /// What this start shows of the computer's files, as plain answers
    /// ([`Answers`]), read from this plan's own decisions: nothing is
    /// looked at again.
    pub fn answers(&self) -> Answers {
        let mut links: Vec<(PathBuf, PathBuf)> = self
            .grants
            .iter()
            .filter(|g| matches!(g.origin, Origin::UserFolder(_)) && g.bound())
            .filter_map(|g| g.link_at.clone().map(|at| (at, g.source.clone())))
            .collect();
        links.extend(self.top.links.iter().cloned());
        if let Some(r) = &self.rebuilt {
            links.extend(r.links.iter().cloned());
        }
        let extra_folders = self
            .grants
            .iter()
            .filter(|g| matches!(g.origin, Origin::ExtraRead | Origin::ExtraWrite))
            .map(|g| ExtraAnswer {
                written: g.written.clone(),
                write: g.origin == Origin::ExtraWrite,
                bound: g.source.clone(),
                why: match &g.why {
                    Why::Granted => ExtraWhy::Granted,
                    Why::StartPlace(_) => ExtraWhy::StartPlace,
                    Why::Below(f) => ExtraWhy::Below(f.clone()),
                    Why::InsideSam => ExtraWhy::InsideSam,
                    // Not bound, as a folder left out (only user folders
                    // are named as not shown).
                    Why::LeftOut(_) | Why::NotShown(_) => ExtraWhy::LeftOut,
                    Why::Moved(_) => ExtraWhy::Moved,
                },
            })
            .collect();
        Answers {
            home: self.home.clone(),
            shown: self.views.grants.clone(),
            links,
            user_folders: self
                .user_folders
                .iter()
                .map(|(key, acc, at)| UserFolderAnswer {
                    key,
                    writable: *acc == sam_core::permissions::Access::Rw,
                    at: at.as_ref().ok().cloned(),
                })
                .collect(),
            extra_folders,
            rebuilt: self.rebuilt_folders().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Mode;
    use sam_core::permissions::Access;
    use std::fs;
    use std::os::unix::fs::symlink;

    /// A start of a home in a scratch folder beside the test program (not
    /// in `/tmp`, where every link counts as one to where programs outside
    /// the sandbox listen), with no user folders and SAM's folders nowhere.
    fn start_in(root: &Path) -> sam_core::LaunchContext {
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut c = sam_core::sandbox::sample_context();
        c.host.home = home.clone();
        c.host.xdg_dirs.clear();
        c.private_home = home.with_file_name("own-home-not-made");
        c.sam_dirs = vec![PathBuf::from("/nonexistent/sam-answers-test")];
        c.permissions = sam_core::permissions::PermissionSet::strict_gui();
        c.runtime_dir = root.join("run/sam/app/look");
        c
    }

    fn scratch() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        tempfile::Builder::new()
            .prefix("answers-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap()
    }

    /// The answers are the plan's own: every grant as mounted, the deepest
    /// and then the later one deciding (a read-only extra folder inside
    /// the writable whole home stays read-only), each extra folder with
    /// what the plan decided, and the link the sandbox makes for a user
    /// folder kept as a link in a private home, which the way to it
    /// follows.
    #[test]
    fn the_answers_are_what_the_plan_decided() {
        let t = scratch();
        let root = fs::canonicalize(t.path()).unwrap();
        let mut ctx = start_in(&root);
        let home = ctx.host.home.clone();
        let (r, w, data) = (home.join("ref"), home.join("w"), root.join("data/Docs"));
        for d in [&r, &w, &data] {
            fs::create_dir_all(d).unwrap();
        }
        let planted = w.join("l");
        symlink(root.join("elsewhere"), &planted).unwrap();
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let fsp = &mut ctx.permissions.filesystem;
        fsp.home = true;
        fsp.home_access = Access::Rw;
        fsp.custom_read = vec![s(&r), s(&planted)];
        fsp.custom_write = vec![s(&w)];
        let a = StartPlan::decide(&ctx, Mode::Look).answers();
        assert_eq!(a.home, home);
        assert_eq!(a.shown_at(&home), Some(true));
        assert_eq!(a.shown_at(&r.join("x")), Some(false), "read-only inside");
        assert_eq!(a.shown_at(&root.join("elsewhere")), None);
        let why: Vec<(&str, bool, &ExtraWhy)> = a
            .extra_folders
            .iter()
            .map(|e| (e.written.as_str(), e.write, &e.why))
            .collect();
        assert_eq!(
            why,
            vec![
                (s(&r).as_str(), false, &ExtraWhy::Granted),
                (s(&planted).as_str(), false, &ExtraWhy::LeftOut),
                (s(&w).as_str(), true, &ExtraWhy::Below(home.clone())),
            ]
        );
        // Through the home's link: where it leads, outside what is shown.
        assert_eq!(a.reached(&planted), None);
        assert_eq!(a.reached(&r), Some(r.clone()));
        // A private home, Documents read-only kept as `~/Docs`, a link to
        // `/data/Docs`: the sandbox makes that link, so the name is there.
        let docs_link = home.join("Docs");
        symlink(&data, &docs_link).unwrap();
        ctx.host
            .xdg_dirs
            .insert("documents".into(), docs_link.clone());
        let fsp = &mut ctx.permissions.filesystem;
        fsp.home = false;
        fsp.documents = Access::Ro;
        fsp.custom_read.clear();
        fsp.custom_write.clear();
        let a = StartPlan::decide(&ctx, Mode::Look).answers();
        assert_eq!(
            a.user_folders,
            vec![UserFolderAnswer {
                key: "documents",
                writable: false,
                at: Some(data.clone()),
            }]
        );
        assert!(a.links.contains(&(docs_link.clone(), data.clone())));
        assert_eq!(a.reached(&docs_link), Some(data.clone()));
        assert_eq!(a.shown_at(&data), Some(false));
        assert_eq!(a.reached(&home.join("ref")), None, "a private home");
    }
}
