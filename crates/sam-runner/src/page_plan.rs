//! The start plan the app page reads: what a start of an app with the
//! settings being looked at would show of the computer's files, decided as
//! a preview decides it ([`sam_sandbox::plan::Mode::Look`]: nothing is
//! made, moved, held or registered), so the app page and `sam-jail info`
//! say what the start does from the start's own answer
//! ([`sam_core::warnings::PlanAnswers`]), never from a second one worked
//! out from the settings.
//!
//! The page cannot know what a start adds for itself: the files and
//! folders named on the command line, SAM's own binds of a diagnostic run,
//! and the folder the start is begun from. The plan here has none of them.

use std::path::{Path, PathBuf};

use sam_core::permissions::PermissionSet;
use sam_core::warnings::PlanAnswers;
use sam_core::{AppEntry, Config, HostInfo, LaunchContext, Paths};

/// The app id of a plan for settings that belong to no app yet (an
/// AppImage looked at before it is added): no app's own folders are named
/// by it.
const NO_APP: &str = ".no-app";

/// A start's context for the app page: `app`'s record (when it has one)
/// with the settings `perms` being looked at, on `host`, with SAM's folders
/// from `paths` and `cfg`. The app's own home is where SAM keeps it; for
/// settings of no app, a place SAM never makes. Each extra folder is
/// compared with where it led when the person granted it, as a start
/// compares it (decision 7 of 2026-11-23).
pub(crate) fn look_context(
    app: Option<&AppEntry>,
    perms: &PermissionSet,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> LaunchContext {
    let id = app.map_or(NO_APP, |a| a.id.as_str());
    let extraction = app.and_then(|a| a.extraction.as_ref());
    LaunchContext {
        app_id: id.to_string(),
        app_name: app
            .map(|a| a.display_name().to_string())
            .unwrap_or_default(),
        appdir: extraction.map(|x| x.appdir.clone()).unwrap_or_default(),
        sandbox_appdir: PathBuf::from("/opt/app"),
        entry: extraction.map(|x| x.entry.clone()).unwrap_or_default(),
        appimage: None,
        owd: host.home.clone(),
        args: Vec::new(),
        permissions: perms.clone(),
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
        folder_places: app.map(|a| a.folder_places.clone()).unwrap_or_default(),
    }
}

/// What the start plan of [`look_context`] tells the app page about the
/// files it does not show ([`sam_sandbox::page_answers::page_answers_of`]).
pub(crate) fn page_answers(
    app: Option<&AppEntry>,
    perms: &PermissionSet,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> PlanAnswers {
    let ctx = look_context(app, perms, cfg, paths, host);
    let plan = sam_sandbox::plan::StartPlan::decide(&ctx, sam_sandbox::plan::Mode::Look);
    sam_sandbox::page_answers::page_answers_of(&ctx, &plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::permissions::Access;

    /// Every path below `root`, each with whether it is a folder, sorted.
    fn tree(root: &Path) -> Vec<(PathBuf, bool)> {
        let mut out = Vec::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(dir) = todo.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let at = e.unwrap().path();
                let folder = std::fs::symlink_metadata(&at).unwrap().is_dir();
                if folder {
                    todo.push(at.clone());
                }
                out.push((at, folder));
            }
        }
        out.sort();
        out
    }

    /// The app page's plan is a start's plan of the app's own record: its
    /// own home where SAM keeps it, SAM's folders where this SAM keeps
    /// them, and each extra folder compared with where it led when it was
    /// granted; settings of no app name no app's own home. Deciding it
    /// changes nothing on disk, also with "your files" and a home kept
    /// between starts, where a start lists the top of the home and would
    /// make the app's own home: the app's own home and its start folder
    /// stay missing, and the folders below the test's root are the same
    /// before and after. That the plan is decided as a preview is not
    /// seen here: deciding a plan writes nothing in either mode.
    #[test]
    fn the_app_pages_plan_is_the_apps_own_start_made_of_nothing() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let cfg = Config::default();
        let host = HostInfo {
            home: t.path().join("home"),
            ..Default::default()
        };
        std::fs::create_dir_all(&host.home).unwrap();
        let mut app = AppEntry {
            id: "appimage-tool-1".into(),
            name: "Tool".into(),
            ..Default::default()
        };
        app.folder_places
            .insert("~/work".into(), "/data/work".into());
        let mut perms = PermissionSet::strict_gui();
        perms.filesystem.documents = Access::Ro;
        perms.filesystem.files = Access::Rw;
        perms.advanced.persistent_home = true;
        std::fs::create_dir_all(host.home.join("Projects")).unwrap();
        std::fs::write(host.home.join("notes.txt"), "notes").unwrap();
        let ctx = look_context(Some(&app), &perms, &cfg, &paths, &host);
        assert_eq!(ctx.private_home, paths.app_home("appimage-tool-1"));
        assert_eq!(ctx.sam_dirs, paths.sam_dirs(&cfg.extraction.location));
        assert_eq!(ctx.folder_places, app.folder_places);
        assert_eq!(ctx.permissions, perms);
        assert!(ctx.args.is_empty() && ctx.extra_binds.is_empty());
        let none = look_context(None, &perms, &cfg, &paths, &host);
        assert!(!none
            .private_home
            .starts_with(paths.app_home("appimage-tool-1")));
        assert!(none.folder_places.is_empty());
        let before = tree(t.path());
        page_answers(Some(&app), &perms, &cfg, &paths, &host);
        page_answers(None, &perms, &cfg, &paths, &host);
        assert_eq!(tree(t.path()), before, "nothing is made or changed");
        assert!(!ctx.private_home.exists(), "the app's own home is not made");
        assert!(!ctx.runtime_dir.exists(), "no start folder is made");
    }
}
