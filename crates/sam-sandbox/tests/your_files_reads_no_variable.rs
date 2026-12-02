//! "Your files" judges the top of the home by the folder variables of the
//! start's own facts about the computer (`HostInfo::folder_vars`, read once
//! when SAM probes it), never by the variables of the program that asks: a
//! test sets them itself, and no answer changes with the runner's own. (The
//! names of SAM's own folders still follow the program's `XDG_CONFIG_HOME`
//! and `XDG_DATA_HOME`, as every protected place does; no entry here holds
//! one.) In its own file because it sets these variables for the test
//! process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::path::PathBuf;

use sam_core::host::FolderVars;
use sam_core::permissions::{Access, PermissionSet};
use sam_core::sandbox::sample_context;
use sam_core::LaunchContext;
use sam_sandbox::plan::{Mode, StartPlan};

/// What "your files" answers for the start of `ctx`: what its plan shows
/// writable, the user folders it shows, whether it shows the top of the
/// home, and the answers for single places and user folders.
fn answers(ctx: &LaunchContext, places: &[PathBuf]) -> String {
    let plan = StartPlan::decide(ctx, Mode::Look);
    let p = &ctx.permissions;
    let h = &ctx.host;
    let none = sam_core::places::ThisStart::default();
    let shows: Vec<Option<bool>> = places
        .iter()
        .map(|at| sam_core::places::files_shows(p, h, at, &none))
        .collect();
    format!(
        "writable {:?} {:?}\nuser folders {:?}\ntop {}\nshows {:?}\naccess {:?}\nrules {:?}",
        sam_sandbox::writable_this_start(&plan),
        sam_sandbox::writable_user_folders(ctx, &plan),
        sam_sandbox::shown_user_folders_of(ctx, &plan),
        plan.shows_the_top(),
        shows,
        sam_core::places::user_folder_accesses(p, h, &none),
        sam_core::places::files_user_folder_rules(p, h, &none),
    )
}

/// Each folder variable set in the test process to the home itself, and to
/// a build folder below it, changes none of the answers of "your files":
/// they come from the start's own facts, which the test leaves unset.
#[test]
fn your_files_reads_no_variable_of_the_program_that_asks() {
    let exe = std::env::current_exe().unwrap();
    let t = tempfile::Builder::new()
        .prefix("vars-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let home = root.join("home");
    for d in [
        "Projects/app",
        "bin",
        "Documents",
        ".build/debug",
        ".config",
    ] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join("notes.txt"), "notes").unwrap();
    std::fs::create_dir_all(root.join("own")).unwrap();
    let mut ctx = sample_context();
    ctx.host.home = home.clone();
    ctx.host.xdg_dirs.clear();
    ctx.host
        .xdg_dirs
        .insert("documents".into(), home.join("Documents"));
    ctx.host.folder_vars = FolderVars::default();
    ctx.owd = home.clone();
    ctx.private_home = root.join("own");
    ctx.appimage = None;
    ctx.only_start = true;
    ctx.permissions = PermissionSet::strict_gui();
    ctx.permissions.filesystem.files = Access::Rw;
    let places: Vec<PathBuf> = ["Projects/app", "bin", "notes.txt", ".build/debug"]
        .iter()
        .map(|r| home.join(r))
        .collect();
    let clear = || {
        for v in FolderVars::NAMES {
            std::env::remove_var(v);
        }
    };
    clear();
    let before = answers(&ctx, &places);
    assert!(before.contains("top true"), "{before}");
    // A build folder below the home (`CARGO_TARGET_DIR=~/.build`).
    let build = home.join(".build");
    for v in FolderVars::NAMES {
        for value in [home.as_path(), build.as_path()] {
            std::env::set_var(v, value);
            let now = answers(&ctx, &places);
            assert_eq!(now, before, "{v}={}", value.display());
            clear();
        }
    }
    // The control: the same variable in the start's own facts changes them.
    ctx.host.folder_vars = FolderVars::default().with("XDG_CONFIG_HOME", home.clone());
    assert_ne!(
        answers(&ctx, &places),
        before,
        "the start's own facts count"
    );
}
