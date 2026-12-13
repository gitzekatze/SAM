//! The upgrade test's choice of mode (`tests/upgrade/run.sh --self-test`).
//! The script runs from a temporary copy beside this checkout's own
//! `crates/sam-core/src/format.rs`. Its check of where it runs
//! (`tests/not-on-a-desktop.sh`) sees a container mark in a temporary
//! folder, so this test passes or fails alike wherever it runs; it never
//! runs in a desktop session either way (tests run only in a container).
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The paths tests/not-on-a-desktop.sh reads to learn whether it runs in a
/// container of its own, and the names this test gives them.
const CONTAINER_MARKS: [(&str, &str); 4] = [
    ("/run/.containerenv", "containerenv"),
    ("/.dockerenv", "dockerenv"),
    ("/run/.toolboxenv", "toolboxenv"),
    ("/run/host", "host"),
];

/// The upgrade test chooses its mode from the two source trees: break mode
/// when the format the older version writes (`CURRENT` in its format.rs, 0
/// where that file is missing, as in v0.1.0) is below the oldest app record
/// format the newer tree reads (`OLDEST_READ`), else continuity mode. Its
/// self-test checks a version without format.rs and one of format 1 against
/// this checkout (break mode), formats 2 and 3 against later trees that
/// still read them (continuity mode), format 2 against a tree that reads
/// only format 3 (break mode), and an error for a number that cannot be
/// read: a CURRENT that is no number or is named twice, a tree without
/// OLDEST_READ or without format.rs, and a ref git does not know.
#[test]
fn the_upgrade_test_chooses_its_mode_from_the_two_source_trees() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let (repo, marks) = (t.join("repo"), t.join("marks"));
    for file in ["tests/upgrade/run.sh", "crates/sam-core/src/format.rs"] {
        let to = repo.join(file);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(root().join(file), &to).unwrap();
    }
    let mut guard = fs::read_to_string(root().join("tests/not-on-a-desktop.sh")).unwrap();
    for (path, name) in CONTAINER_MARKS {
        assert!(guard.contains(path), "the guard reads {path}");
        guard = guard.replace(path, &marks.join(name).to_string_lossy());
    }
    fs::write(repo.join("tests/not-on-a-desktop.sh"), guard).unwrap();
    fs::create_dir_all(&marks).unwrap();
    fs::write(marks.join("containerenv"), "").unwrap();

    let out = Command::new("sh")
        .arg(repo.join("tests/upgrade/run.sh"))
        .arg("--self-test")
        .current_dir(t)
        .env("TMPDIR", t)
        .output()
        .unwrap();
    let (said, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success()
            && said.lines().last() == Some("RESULT pass")
            && said.lines().any(|l| l.starts_with("ok   "))
            && !said.lines().any(|l| l.starts_with("FAIL")),
        "the self-test of the upgrade test's mode: {:?}\n{said}{err}",
        out.status.code()
    );
}
