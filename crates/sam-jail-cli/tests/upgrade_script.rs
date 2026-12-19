//! The upgrade test's own checks (`tests/upgrade/run.sh --self-test`): its
//! choice of mode, its checks with the stand-in Bubblewrap, and the yes it
//! gives the older version. The script
//! runs from a temporary copy beside this checkout's own
//! `crates/sam-core/src/format.rs`. Its check of where it runs
//! (`tests/not-on-a-desktop.sh`) sees a container mark in a temporary
//! folder, so this test passes or fails alike wherever it runs. Its
//! `--self-test` runs only git and small stand-in scripts in a temporary
//! folder; it starts none of SAM's programs and no sandbox (the one
//! Bubblewrap it may reach is the stand-in), so passing the guard here
//! starts nothing of SAM's.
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

/// Runs the part `part` of the script's self-test from a temporary copy
/// and asserts that it passes with exactly `cases` cases, each named with
/// `part`, so a case that was lost does not go unnoticed.
fn self_test_passes(part: &str, cases: usize) {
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
        .args(["--self-test", part])
        .current_dir(t)
        .env("TMPDIR", t)
        .output()
        .unwrap();
    let (said, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let ok = said
        .lines()
        .filter(|l| l.starts_with(&format!("ok   {part}: ")))
        .count();
    assert!(
        out.status.success()
            && said.lines().last() == Some("RESULT pass")
            && ok == cases
            && !said.lines().any(|l| l.starts_with("FAIL")),
        "the self-test's part {part}: {:?}, {ok} of {cases} cases ok\n{said}{err}",
        out.status.code()
    );
}

/// The upgrade test chooses its mode from the two source trees: break mode
/// when the format the older version writes its app records in (`RECORD`
/// in its format.rs, `CURRENT` where it names no `RECORD`, 0 where that file
/// is missing, as in v0.1.0) is below the oldest app record format the
/// newer tree reads (`OLDEST_READ`), else continuity mode. Its self-test
/// checks a version without format.rs and one of format 1 against this
/// checkout (break mode), formats 2 and 3 against later trees that still
/// read them (continuity mode), format 2 against a tree that reads only
/// format 3 (break mode), app records of format 3 (`RECORD`) beside
/// settings of format 2 against that tree (continuity mode), and an error
/// for a number that cannot be read: a CURRENT that is no number or is
/// named twice, a RECORD that is no number, a tree without OLDEST_READ or
/// without format.rs, and a ref git does not know. All 13 cases must pass.
#[test]
fn the_upgrade_test_chooses_its_mode_from_the_two_source_trees() {
    self_test_passes("mode", 13);
}

/// The upgrade test's checks with the stand-in Bubblewrap judge correctly.
/// Its self-test runs them with small stand-in programs: no refusal
/// counts before a positive control passed; the control passes only for a
/// command that reaches the stand-in, and stops with an error naming the
/// stand-in for one that never does (SAM took another Bubblewrap). A
/// refusal counts only when the command fails, names the old record's
/// file with the reason, and reaches no Bubblewrap: not when it reaches the
/// stand-in after printing the reason, starts, fails otherwise, or names
/// another record. All 8 cases must pass.
#[test]
fn the_upgrade_test_shows_its_stand_in_bubblewrap_sees_a_start() {
    self_test_passes("stand-in", 8);
}

/// The upgrade test gives the older version the yes for its own changes
/// that add access exactly where that version takes one. Its self-test asks
/// small stand-ins for older versions: one whose `set` takes `--yes`, as
/// every SAM since the one rule for asking (it refuses such a change
/// without it), is given `--yes`; one whose `set` does not know it, as SAM
/// 0.1.0, one whose `set` names only a longer option that begins with
/// `--yes`, and one without `set` are given none. All 4 cases must pass.
/// Before, continuity mode passed no yes, so the older version refused
/// the test's own changes and the test could not reach its checks.
#[test]
fn the_upgrade_test_gives_the_older_version_the_yes_it_takes() {
    self_test_passes("yes", 4);
}
