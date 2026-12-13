//! Room service and the extra folders granted read and write: a room's
//! places are writable only where its app's Landlock rules reach, so a
//! room writes in such a folder exactly where the app can, at the place
//! the sandbox shows it.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

mod rooms_common;

use std::fs;

use rooms_common::{check, World};
use sam_runner::launch::{run, LaunchOptions};

/// A program the app starts in a room writes in an extra folder granted
/// read and write as the app does, at the place the sandbox shows it: here
/// one reached through a link that leads where it led when it was granted,
/// which the sandbox shows at the folder the link leads to. A room given
/// no rule for the folder (an empty list of the app's extra folders, or a
/// rule at the link, which the sandbox does not show) gets the folder
/// read-only and cannot write there; with the rule at the link, the app
/// could not either.
#[test]
fn a_room_writes_in_a_linked_extra_folder_as_its_app_does() {
    if !rooms_common::require() {
        return;
    }
    let _contracts = sam_runner::contracts::guard(&["bwrap-core", "bwrap-rooms", "kernel-seccomp"])
        .unwrap_or_else(|e| panic!("{e}"));
    let w = World::new();
    // Outside /tmp, where an extra folder reached through a link counts as
    // one where programs outside the sandbox listen.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = fs::canonicalize(dir.path()).unwrap();
    assert!(!base.starts_with("/tmp"), "{}", base.display());
    let shared = base.join("shared");
    fs::create_dir_all(&shared).unwrap();
    let link = base.join("shared-link");
    std::os::unix::fs::symlink(&shared, &link).unwrap();
    let id = w.add(
        "RoomExtraFolder",
        r#"
say control "$(rv room -- /usr/bin/echo ok)"
say app_write "$($P write "$SHARED" app-marker)"
say room_write "$(rv room --bind "$SHARED" "$SHARED" -- $P write "$SHARED" room-marker)"
"#,
    );
    let mut e = w.sam.resolve(&id).unwrap();
    let p = &mut e.profile.permissions;
    p.filesystem.custom_write = vec![link.display().to_string()];
    p.environment
        .set
        .insert("SHARED".into(), shared.display().to_string());
    // Granted while the link led to `shared` (decision 7 of 2026-11-23).
    e.folder_places
        .insert(link.display().to_string(), shared.display().to_string());
    let rec = run(
        &mut e,
        &LaunchOptions {
            quiet: true,
            timeout_secs: Some(120),
            ..Default::default()
        },
        &w.sam.config,
        &w.sam.paths,
        &w.host,
    )
    .unwrap_or_else(|e| panic!("the start of {id} failed: {e:#}"));
    let log = fs::read_to_string(rec.log_file.unwrap()).unwrap();
    let mut failures = check(
        &log,
        &[
            ("control", "ok"),
            ("app_write", "allowed"),
            ("room_write", "allowed"),
        ],
    );
    for marker in ["app-marker", "room-marker"] {
        if !shared.join(marker).exists() {
            failures.push(format!("{marker} is not in {}", shared.display()));
        }
    }
    assert!(failures.is_empty(), "{}\nlog:\n{log}", failures.join("\n"));
}
