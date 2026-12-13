//! What the app page, `sam-jail info` and `sam-jail set` say about the
//! computer's files: read from the start plan of the settings being looked
//! at ([`crate::page_plan`]), so the page gives the start's own answer.

use super::*;

/// SAM's own folders and a home in a folder beside the test program,
/// never in `/tmp`, where SAM leaves out more for programs listening
/// there.
fn beside_tests() -> (tempfile::TempDir, PathBuf, Sam, HostInfo) {
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("appimage-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let host = HostInfo {
        home: root.join("home"),
        ..Default::default()
    };
    fs::create_dir_all(&host.home).unwrap();
    (tmp, root, sam, host)
}

/// The app page, `sam-jail info` and `sam-jail set` say when a start
/// does not show a granted user folder, with the words of the launch
/// note, from the start's own plan: Documents set to a system folder
/// (`XDG_DOCUMENTS_DIR=/etc`) and Pictures set inside SAM's own data
/// folder are each named "Not shown" at their own setting, for an app
/// and for settings looked at before an AppImage is added. Music, set
/// to an ordinary folder, is not named. Decided from the settings
/// alone, the page named neither, so the person saw the folder granted
/// and believed the app could see it.
#[test]
fn the_app_page_says_when_a_user_folder_is_not_shown() {
    let (_tmp, root, sam, mut host) = beside_tests();
    let pictures = sam.paths.data_dir.join("pics");
    fs::create_dir_all(&pictures).unwrap();
    fs::create_dir_all(root.join("music")).unwrap();
    host.xdg_dirs = [
        ("documents", PathBuf::from("/etc")),
        ("pictures", pictures.clone()),
        ("music", root.join("music")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.documents = Access::Ro;
    p.filesystem.pictures = Access::Rw;
    p.filesystem.music = Access::Ro;
    let app = AppEntry {
        id: "appimage-tool-1".into(),
        name: "Tool".into(),
        ..Default::default()
    };
    for app in [Some(&app), None] {
        let page = sam.evaluate(&p, app, &host).warnings;
        let not_shown = |key: &str| {
            page.iter()
                .find(|w| {
                    w.code == "user-folder-not-shown"
                        && w.key.as_deref() == Some(&format!("filesystem.{key}"))
                })
                .map(|w| (w.title.clone(), w.message.clone()))
        };
        let (title, note) = not_shown("documents")
            .unwrap_or_else(|| panic!("Documents at /etc is named: {page:?}"));
        assert_eq!(title, "Not shown");
        assert!(note.contains("/etc"), "{note}");
        let (_, note) = not_shown("pictures")
            .unwrap_or_else(|| panic!("Pictures in SAM's folders is named: {page:?}"));
        assert!(
            note.contains(&pictures.to_string_lossy().into_owned()),
            "{note}"
        );
        assert!(not_shown("music").is_none(), "{page:?}");
    }
}

/// The app page names an extra read-only folder inside SAM's own
/// folders as not shown, as the security page promises and as the
/// sandbox does (it binds the folder, then covers SAM's folder with an
/// empty one), from the start's own plan: one in SAM's data folder is
/// named "Not shown" at the extra read-only folders, also before an
/// AppImage is added. An ordinary folder, and one reached through a
/// folder named like SAM's that is a link to the home (which SAM never
/// hides, as that would cover the whole home), are shown and not named.
#[test]
fn the_app_page_names_a_read_grant_inside_sams_folders() {
    let (_tmp, root, sam, host) = beside_tests();
    let inside = sam.paths.data_dir.join("shared");
    fs::create_dir_all(&inside).unwrap();
    fs::create_dir_all(root.join("notes")).unwrap();
    fs::create_dir_all(host.home.join(".config")).unwrap();
    fs::create_dir_all(host.home.join("work")).unwrap();
    std::os::unix::fs::symlink(&host.home, host.home.join(".config/sam")).unwrap();
    let inside_written = inside.to_string_lossy().into_owned();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_read = vec![
        inside_written.clone(),
        root.join("notes").to_string_lossy().into_owned(),
        "~/.config/sam/work".into(),
    ];
    let app = AppEntry {
        id: "appimage-tool-1".into(),
        name: "Tool".into(),
        ..Default::default()
    };
    for app in [Some(&app), None] {
        let page = sam.evaluate(&p, app, &host).warnings;
        let named: Vec<&Warning> = page
            .iter()
            .filter(|w| w.key.as_deref() == Some("filesystem.custom_read"))
            .filter(|w| w.title == "Not shown")
            .collect();
        assert_eq!(named.len(), 1, "only the folder in SAM's folders: {page:?}");
        assert_eq!(named[0].code, "extra-folder-not-shown");
        assert!(named[0].message.contains(&inside_written), "{named:?}");
    }
}

/// The app page names a granted user folder the start leaves out because
/// programs outside the sandbox listen there, also one reached through a
/// link, from the start's own plan, with the words of the launch note:
/// Downloads set to `/tmp` and Videos set to `~/Vids`, a link to `/tmp`,
/// are each named "Not shown" at their own setting, for an app and for
/// settings looked at before an AppImage is added. The page takes this
/// answer from its plan; the settings answer of the same words is used
/// only by a start's own warnings.
#[test]
fn the_app_page_names_a_user_folder_left_out_for_listening_programs() {
    let (_tmp, _root, sam, mut host) = beside_tests();
    std::os::unix::fs::symlink("/tmp", host.home.join("Vids")).unwrap();
    host.xdg_dirs = [
        ("downloads", PathBuf::from("/tmp")),
        ("videos", host.home.join("Vids")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.downloads = Access::Rw;
    p.filesystem.videos = Access::Ro;
    let app = AppEntry {
        id: "appimage-tool-1".into(),
        name: "Tool".into(),
        ..Default::default()
    };
    for app in [Some(&app), None] {
        let page = sam.evaluate(&p, app, &host).warnings;
        let not_shown = |key: &str| {
            page.iter()
                .find(|w| {
                    w.code == "user-folder-not-shown"
                        && w.key.as_deref() == Some(&format!("filesystem.{key}"))
                })
                .map(|w| (w.title.clone(), w.message.clone()))
        };
        let (title, note) = not_shown("downloads")
            .unwrap_or_else(|| panic!("Downloads at /tmp is named: {page:?}"));
        assert_eq!(title, "Not shown");
        assert!(
            note.contains("programs outside the sandbox listen"),
            "{note}"
        );
        let (title, _) = not_shown("videos")
            .unwrap_or_else(|| panic!("Videos through a link to /tmp is named: {page:?}"));
        assert_eq!(title, "Not shown");
    }
}

/// The app page gives one answer about user folders set to one place at
/// different access, the start's: where that place lies in SAM's own
/// folders, which the start does not show, Music (read and write) and
/// Pictures (read-only) there are each named "Not shown" and the page
/// does not also say the app sees the place read-only; at an ordinary
/// folder, the page says the stricter setting wins, at Music. Before, the
/// page named both folders "Not shown" and said the app saw the place
/// read-only, two answers that contradict each other.
#[test]
fn the_app_page_names_no_shared_place_the_start_does_not_show() {
    let (_tmp, root, sam, mut host) = beside_tests();
    let inside = sam.paths.data_dir.join("media");
    let ordinary = root.join("media");
    fs::create_dir_all(&inside).unwrap();
    fs::create_dir_all(&ordinary).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.music = Access::Rw;
    p.filesystem.pictures = Access::Ro;
    let app = AppEntry {
        id: "appimage-tool-1".into(),
        name: "Tool".into(),
        ..Default::default()
    };
    for (place, shown) in [(&inside, false), (&ordinary, true)] {
        host.xdg_dirs = [("music", place.clone()), ("pictures", place.clone())]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        for app in [Some(&app), None] {
            let page = sam.evaluate(&p, app, &host).warnings;
            let one_place: Vec<&Warning> = page
                .iter()
                .filter(|w| w.code == "user-folders-one-place")
                .collect();
            let not_shown = page
                .iter()
                .filter(|w| w.code == "user-folder-not-shown")
                .count();
            if shown {
                assert_eq!(one_place.len(), 1, "{page:?}");
                assert_eq!(one_place[0].key.as_deref(), Some("filesystem.music"));
                assert_eq!(not_shown, 0, "{page:?}");
            } else {
                assert!(one_place.is_empty(), "{page:?}");
                assert_eq!(not_shown, 2, "{page:?}");
            }
        }
    }
}
