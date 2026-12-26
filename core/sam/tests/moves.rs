#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// An app on a kernel without Landlock that may build sandboxes of its own and
// moves what it may only read to where no mount keeps it so. The test runs
// Bubblewrap and mksquashfs, so it runs in CI only, never on a desktop.

mod common;

#[test]
fn without_landlock_too_an_app_moves_nothing_out_from_under_its_read_only_mount() {
    common::rows("moves", include_str!("moves.toml"));
}
