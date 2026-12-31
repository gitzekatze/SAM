#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// What SAM says an app may do, switch by switch (`sam-jail info`), and the
// change of a switch (`sam-jail set`): that the replies have the fields the
// window reads, that every permission has its row, and that nothing gives an
// app more without a yes to exactly what SAM then stores. The test runs
// Bubblewrap and mksquashfs, so it runs in CI only, never on a desktop.

mod common;

#[test]
fn sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes() {
    let replies = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/window/replies");
    let rows = include_str!("set.toml").replace("{replies}", replies);
    // A line that begins with {closed} or {open} is only there where this computer's own
    // setting is so. CI's Ubuntu jobs are closed (core/ci/cases.sh).
    let set = std::fs::read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let (here, other) = match set.as_deref() {
        Ok(b"1\n") => ("{closed}", "{open}"),
        _ => ("{open}", "{closed}"),
    };
    let rows: Vec<_> = rows.lines().filter(|l| !l.starts_with(other)).collect();
    common::rows("set", &rows.join("\n").replace(here, ""));
}
