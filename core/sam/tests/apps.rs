#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// What SAM says of its apps, in JSON and for a person: the list of them, also
// of those that cannot start, and of the AppImages it could add, in the usual
// folders, where the person named one and by what the menu starts; which runs,
// and that a stop reaches its starts and nothing else; its logs; how much each
// takes on the disk, and that a count ends with who asked for it; and that an
// app goes whatever became of its record, and however much it holds, but not
// while something is mounted in its folder; that an app removed with its files
// kept is no app any more, and is named apart; and that an uninstall takes all
// that SAM made and nothing else, or all but what the apps saved, and names what
// stays. The test runs Bubblewrap and mksquashfs, so it runs in CI only, never
// on a desktop.

mod common;

#[test]
fn sam_lists_every_app_and_stops_and_removes_the_one_named_alone() {
    common::rows("apps", include_str!("apps.toml"));
}
