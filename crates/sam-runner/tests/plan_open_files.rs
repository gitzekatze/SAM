//! A place a start's plan cannot hold because SAM may open no more files
//! stops the start instead of being bound without its hold. A test program
//! of its own: it lowers this process's soft limit of open files, which
//! every thread of the process shares.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;

use sam_sandbox::plan::{Mode, StartPlan};
use sam_sandbox::Bubblewrap;

/// The highest descriptor number open in this process now.
fn highest_open() -> libc::rlim_t {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<libc::rlim_t>().ok())
        .max()
        .unwrap()
}

/// A place the start's plan cannot hold because SAM may open no more files
/// (`EMFILE`) stops the start when its command is built, naming the place
/// and why, rather than being bound without SAM's hold. The control: with
/// room for both, the plan holds both extra writable folders and the
/// command is built. Then, with the soft limit of open files taken down to
/// one free place, the plan holds the first and cannot open the second.
#[test]
fn a_place_the_plan_cannot_hold_for_lack_of_open_files_stops_the_start() {
    // Beside the test program, never below /tmp.
    let exe = std::env::current_exe().unwrap();
    let t = tempfile::Builder::new()
        .prefix("plan-files-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(t.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    let home = root.join("home");
    let (a, b) = (root.join("work/a"), root.join("work/b"));
    for d in [&home, &a, &b] {
        fs::create_dir_all(d).unwrap();
    }
    let mut c = sam_core::sandbox::sample_context();
    c.host.home = home.clone();
    c.host.xdg_dirs.clear();
    c.owd = home.clone();
    c.private_home = root.join("own-home-not-made");
    c.appimage = None;
    c.permissions = sam_core::permissions::PermissionSet::strict_gui();
    c.permissions.filesystem.custom_write = vec![a.display().to_string(), b.display().to_string()];

    // The control: room for both.
    let mut plan = StartPlan::decide(&c, Mode::Hold);
    plan.hold();
    assert_eq!(plan.holds(), 2, "both held");
    Bubblewrap.build_from(&c, &plan).unwrap();
    drop(plan);

    // Decided first, then one free place below the soft limit.
    let mut plan = StartPlan::decide(&c, Mode::Hold);
    // SAFETY: getrlimit writes the struct given.
    let mut was: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: getrlimit writes the struct given.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut was) }, 0);
    let lowered = libc::rlimit {
        rlim_cur: highest_open() + 2,
        rlim_max: was.rlim_max,
    };
    // SAFETY: setrlimit reads the struct given; a lower soft limit closes
    // nothing.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
    let mut fillers = Vec::new();
    while let Ok(f) = fs::File::open("/dev/null") {
        fillers.push(f);
    }
    fillers.pop();
    plan.hold();
    let held = plan.holds();
    drop(fillers);
    // SAFETY: setrlimit reads the struct given.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
    assert_eq!(held, 1, "the first folder held, not the second");
    let why = format!("{:#}", Bubblewrap.build_from(&c, &plan).unwrap_err());
    assert!(why.contains("work/b"), "{why}");
    assert!(
        why.contains(&std::io::Error::from_raw_os_error(libc::EMFILE).to_string()),
        "{why}"
    );
}
