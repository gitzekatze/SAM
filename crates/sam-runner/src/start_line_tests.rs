//! What a terminal app's start line says about the computer's files: read
//! from the start's own plan, so it names what the start shows, at the
//! access the start shows it at, and nothing the sandbox refuses.

use std::fs;
use std::path::PathBuf;

use sam_core::permissions::Access;
use sam_core::AppEntry;

use super::terminal_banner;
use super::tests::scratch_beside_tests;

/// A terminal app's start context with its home at `home` and the strict
/// settings, and the app itself.
fn terminal_start(home: &std::path::Path) -> (sam_core::LaunchContext, AppEntry) {
    let mut ctx = sam_core::sandbox::sample_context();
    ctx.host.home = home.to_path_buf();
    ctx.owd = home.to_path_buf();
    ctx.host.xdg_dirs.clear();
    ctx.permissions = sam_core::permissions::PermissionSet::strict_gui();
    let app = AppEntry {
        name: "Tool".into(),
        ..Default::default()
    };
    (ctx, app)
}

/// A terminal app's start line never names a user folder the sandbox
/// refuses, with or without the whole home: Documents set to a system
/// folder (`XDG_DOCUMENTS_DIR=/etc`) and Pictures set inside SAM's own
/// folders kept outside the home are left out, while Music, set to an
/// ordinary folder beside them, is named. The line reads the start's
/// plan, so it takes the sandbox's refusals as they are.
#[test]
fn a_terminal_apps_start_line_never_names_a_refused_user_folder() {
    let (_tmp, root) = scratch_beside_tests();
    let home = root.join("home");
    for d in ["home", "data/sam/pics", "data/music"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let (mut ctx, app) = terminal_start(&home);
    ctx.sam_dirs = vec![root.join("data/sam")];
    ctx.host.xdg_dirs = [
        ("documents", PathBuf::from("/etc")),
        ("pictures", root.join("data/sam/pics")),
        ("music", root.join("data/music")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let f = &mut ctx.permissions.filesystem;
    f.documents = Access::Ro;
    f.pictures = Access::Rw;
    f.music = Access::Ro;
    for whole in [false, true] {
        ctx.permissions.filesystem.home = whole;
        let line = terminal_banner(&app, &ctx);
        assert!(!line.contains("/etc"), "whole home {whole}: {line}");
        assert!(!line.contains("data/sam"), "whole home {whole}: {line}");
        assert!(line.contains("data/music"), "whole home {whole}: {line}");
    }
}

/// With the whole home, a terminal app's start line names the whole home
/// and the access the start shows it at, and never a private home, which
/// the app then does not have; with the whole home read-only, the app's
/// own home at `/run/sam/home`, writable, which it then has, and never in
/// a writable home the sandbox locks read-only: read and write as granted,
/// read-only as granted, and read-only where the sandbox locks a writable
/// home because a protected place really is the home (`~/.config/sam` a
/// link to it).
/// A user folder the read-only home shows writable is named on its own,
/// with its access; one set to read and write in the locked home is
/// read-only there, as the sandbox check expects it, so it is not named.
/// Without the whole home, the line is as before.
#[test]
fn a_whole_home_start_line_names_the_home_and_its_access_and_no_private_home() {
    let (_tmp, root) = scratch_beside_tests();
    let home = root.join("home");
    fs::create_dir_all(home.join("Documents")).unwrap();
    let (mut ctx, app) = terminal_start(&home);
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("Tool runs sandboxed, in a terminal of its own. It sees only its private home (files it saves anywhere else stay there). It cannot type into this shell or use the clipboard through the terminal."),
        "without the whole home: {line}"
    );
    let f = &mut ctx.permissions.filesystem;
    f.home = true;
    f.home_access = Access::Rw;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("Tool runs sandboxed, in a terminal of its own. It sees your whole home folder (read and write). It cannot type into this shell or use the clipboard through the terminal."),
        "{line}"
    );
    assert!(!line.contains("private home"), "{line}");
    ctx.permissions.filesystem.home_access = Access::Ro;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("It sees your whole home folder (read-only), its own home folder at /run/sam/home (read and write)."),
        "{line}"
    );
    assert!(!line.contains("private home"), "{line}");
    // Documents writable inside the read-only home: named on its own.
    ctx.host
        .xdg_dirs
        .insert("documents".into(), home.join("Documents"));
    ctx.permissions.filesystem.documents = Access::Rw;
    let line = terminal_banner(&app, &ctx);
    let documents = sam_core::util::tildify(&home.join("Documents"));
    assert!(
        line.contains(&format!(
            "your whole home folder (read-only), its own home folder at /run/sam/home (read and write), {documents} (read and write)"
        )),
        "{line}"
    );
    assert!(!line.contains("private home"), "{line}");
    // The whole home granted read and write, locked read-only by the
    // sandbox: the line says read-only.
    ctx.host.xdg_dirs.clear();
    ctx.permissions.filesystem.documents = Access::None;
    ctx.permissions.filesystem.home_access = Access::Rw;
    fs::create_dir_all(home.join(".config")).unwrap();
    std::os::unix::fs::symlink(&home, home.join(".config/sam")).unwrap();
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("your whole home folder (read-only)"),
        "{line}"
    );
    assert!(!line.contains("private home"), "{line}");
    assert!(
        !line.contains("its own home folder"),
        "the locked writable home has no own home: {line}"
    );
    // In the locked home, Documents set to read and write is read-only
    // too, as the sandbox check expects it: at the home's access, so not
    // named, and never "(read and write)".
    ctx.host
        .xdg_dirs
        .insert("documents".into(), home.join("Documents"));
    ctx.permissions.filesystem.documents = Access::Rw;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("It sees your whole home folder (read-only). It cannot"),
        "a writable Documents in the locked home: {line}"
    );
}

/// With the whole home, a terminal app's start line names what the start
/// shows at another access than the home, with that access, in both
/// directions: "your files" read and write in a read-only home (the start
/// binds `~/Projects` and `~/notes.txt` writable) and read-only in a
/// writable home (it binds them read-only), and a user folder read-only in
/// a writable home, named once where two user folders are set to it.
/// Where "your files" and the user folders have the home's own access,
/// the line names the home (and, read-only, the app's own home) without
/// them. Before, the line named the home's access only, so it said the app
/// could only read `~/Projects` that it could change, or change
/// `~/Documents` that it could only read.
#[test]
fn a_whole_home_start_line_names_what_is_shown_at_another_access() {
    let (_tmp, root) = scratch_beside_tests();
    let home = root.join("home");
    fs::create_dir_all(home.join("Projects")).unwrap();
    fs::create_dir_all(home.join("Documents")).unwrap();
    fs::write(home.join("notes.txt"), "notes").unwrap();
    let (mut ctx, app) = terminal_start(&home);
    let files_rw = "the folders and files you see in your home folder (read and write)";
    let files_ro = "the folders and files you see in your home folder (read-only)";
    let f = &mut ctx.permissions.filesystem;
    f.home = true;
    f.home_access = Access::Ro;
    f.files = Access::Rw;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains(&format!(
            "It sees your whole home folder (read-only), {files_rw}, its own home folder at /run/sam/home (read and write)."
        )),
        "your files writable in a read-only home: {line}"
    );
    let f = &mut ctx.permissions.filesystem;
    f.home_access = Access::Rw;
    f.files = Access::Ro;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains(&format!(
            "It sees your whole home folder (read and write), {files_ro}."
        )),
        "your files read-only in a writable home: {line}"
    );
    // At the home's own access: the home alone.
    for (home_access, files) in [(Access::Rw, Access::Rw), (Access::Ro, Access::Ro)] {
        let f = &mut ctx.permissions.filesystem;
        f.home_access = home_access;
        f.files = files;
        let line = terminal_banner(&app, &ctx);
        assert!(
            !line.contains("the folders and files you see"),
            "{home_access:?} {files:?}: {line}"
        );
    }
    // Documents read-only in the writable home: named with its access; at
    // the home's own access, not named.
    let documents = sam_core::util::tildify(&home.join("Documents"));
    ctx.host
        .xdg_dirs
        .insert("documents".into(), home.join("Documents"));
    let f = &mut ctx.permissions.filesystem;
    f.home_access = Access::Rw;
    f.files = Access::None;
    f.documents = Access::Ro;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains(&format!(
            "It sees your whole home folder (read and write), {documents} (read-only)."
        )),
        "Documents read-only in a writable home: {line}"
    );
    ctx.permissions.filesystem.documents = Access::Rw;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains("It sees your whole home folder (read and write)."),
        "Documents at the home's access: {line}"
    );
    // Music and Pictures set to one place at different access: the
    // stricter setting wins, and the place is named once, read-only.
    fs::create_dir_all(home.join("Media")).unwrap();
    let media = sam_core::util::tildify(&home.join("Media"));
    ctx.host.xdg_dirs.clear();
    for key in ["music", "pictures"] {
        ctx.host.xdg_dirs.insert(key.into(), home.join("Media"));
    }
    let f = &mut ctx.permissions.filesystem;
    f.documents = Access::None;
    f.music = Access::Rw;
    f.pictures = Access::Ro;
    let line = terminal_banner(&app, &ctx);
    assert!(
        line.contains(&format!(
            "It sees your whole home folder (read and write), {media} (read-only)."
        )),
        "two user folders at one place: {line}"
    );
}
