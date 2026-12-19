//! App records saved by an older SAM, of a format this SAM no longer reads
//! (without a format number, or of format 1, which can still list repair
//! steps by name only): SAM never reads, changes or starts them and names
//! each, and the same AppImage added again becomes a new app. Through SAM's
//! app registry and the real `sam-jail` and `sam-jail-run`. A stand-in
//! `notify-send` writes down every notice, and a stand-in `bwrap` every
//! call that reaches it.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use sam_core::{AppEntry, Paths};
use sam_storage::Registry;

/// The part of the reason that names no file (in English, `LC_ALL=C`).
const OLDER: &str = "was saved by an older version of SAM, which this version no longer reads";

/// The line the menu's notice adds when opening SAM can repair the app.
const REPAIR: &str = "Open SAM to repair it.";

fn bwrap_works() -> bool {
    Command::new("bwrap")
        .args([
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn script(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// SAM's folders under `root` (as [`Paths::rooted`] names them), and the
/// stand-ins in `root/tools`: a `notify-send` that appends its arguments to
/// `root/notices`, and a `bwrap` that appends its arguments to
/// `root/bwrap-calls` and fails.
fn setup(root: &Path) {
    for d in ["config", "home", "images", "tools"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    script(
        &root.join("tools/notify-send"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
            root.join("notices").display()
        ),
    );
    script(
        &root.join("tools/bwrap"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 1\n",
            root.join("bwrap-calls").display()
        ),
    );
}

fn isolated(program: &str, root: &Path) -> Command {
    let mut c = Command::new(program);
    c.env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

/// `sam-jail` with the computer's own tools; it must succeed.
fn sam(root: &Path, args: &[&str]) -> Output {
    let o = isolated(env!("CARGO_BIN_EXE_sam-jail"), root)
        .args(args)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "sam-jail {args:?}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

/// `program` finding the stand-ins of `root/tools` first, and trusting
/// them (SAM runs a tool the user can change only from the folder a test
/// names).
fn with_stand_ins(program: &str, root: &Path, args: &[&str]) -> Output {
    let tools = root.join("tools");
    isolated(program, root)
        .args(args)
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("SAM_TRUST_TOOLS_IN", &tools)
        .output()
        .unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// The JSON envelope of a `--json` answer: the last line of standard output.
fn envelope(o: &Output) -> serde_json::Value {
    let line = o.stdout.split(|b| *b == b'\n').rfind(|l| !l.is_empty());
    serde_json::from_slice(line.unwrap_or_default()).unwrap_or_default()
}

/// A test AppImage named `name` that runs `apprun`, in `root/images`.
fn fixture(root: &Path, name: &str, apprun: &str) -> std::path::PathBuf {
    let s = root.join("apprun");
    script(&s, apprun);
    let img = root
        .join("images")
        .join(format!("{name}-1.0-x86_64.AppImage"));
    sam(
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            name,
            "--apprun",
            s.to_str().unwrap(),
            img.to_str().unwrap(),
        ],
    );
    img
}

/// Adds the AppImage `img`, its settings confirmed; the new app's ID.
fn add(root: &Path, img: &Path) -> String {
    let o = sam(
        root,
        &[
            "--json",
            "add",
            img.to_str().unwrap(),
            "--no-launcher",
            "--accept",
        ],
    );
    envelope(&o)["data"]["app"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The IDs `sam-jail list` shows.
fn listed(root: &Path) -> Vec<String> {
    envelope(&sam(root, &["--json", "list"]))["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap().to_string())
        .collect()
}

/// The record `record` (as SAM saved it) under the ID `id`, as a SAM whose
/// files had format 1 saved it: format 1, with SAM's checksum for it.
fn as_saved_by_format_1(record: &[u8], id: &str) -> Vec<u8> {
    let mut e: AppEntry = serde_json::from_slice(record).unwrap();
    e.id = id.to_string();
    e.format = 1;
    e.integrity = Some(sam_storage::integrity_of(&e).unwrap());
    serde_json::to_vec_pretty(&e).unwrap()
}

/// The names in the folder `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// App records an older SAM saved are never read or changed: one without a
/// format number, one of format 1 with SAM's checksum, one of format 1 that
/// lists a repair step by name only beside the copy of the settings the
/// first release kept, and a record of today's SAM whose format number was
/// lowered by hand. Listing leaves each out and names it on standard error;
/// getting, finding or changing one by its ID, and every save under its
/// ID, fail with the reason, which names the record and the app's menu
/// entry to delete; each file stays byte for byte as it was, and nothing is
/// written, moved or renamed beside it. A current app is read as before.
#[test]
fn records_saved_by_an_older_sam_are_never_read_or_changed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let paths = Paths::rooted(root);
    let reg = Registry::new(&paths);
    let mut current = AppEntry {
        id: "appimage-now-5555".into(),
        name: "Now".into(),
        ..Default::default()
    };
    reg.save(&mut current).unwrap();
    let mut lowered = AppEntry {
        id: "appimage-lowered-4444".into(),
        name: "Lowered".into(),
        ..Default::default()
    };
    reg.save(&mut lowered).unwrap();
    let mut lowered: serde_json::Value =
        serde_json::from_slice(&fs::read(paths.app_file("appimage-lowered-4444")).unwrap())
            .unwrap();
    assert!(
        lowered["integrity"].is_string(),
        "SAM's save wrote a checksum"
    );
    lowered["format"] = (sam_core::format::OLDEST_READ - 1).into();
    let one = AppEntry {
        id: "appimage-one-2222".into(),
        name: "One".into(),
        ..Default::default()
    };
    let old: Vec<(&str, Vec<u8>)> = vec![
        (
            "appimage-zero-1111",
            br#"{"id": "appimage-zero-1111", "name": "Zero", "source_path": "/nonexistent/Zero.AppImage"}"#
                .to_vec(),
        ),
        (
            "appimage-one-2222",
            as_saved_by_format_1(&serde_json::to_vec(&one).unwrap(), "appimage-one-2222"),
        ),
        (
            "appimage-steps-3333",
            br#"{"format": 1, "id": "appimage-steps-3333", "name": "Steps", "profile": {"args": ["--no-sandbox"]}, "repairs_applied": ["chromium-no-sandbox"], "repair_backup": {"permissions": {}, "args": []}}"#
                .to_vec(),
        ),
        (
            "appimage-lowered-4444",
            serde_json::to_vec(&lowered).unwrap(),
        ),
    ];
    for (id, bytes) in &old {
        fs::write(paths.app_file(id), bytes).unwrap();
    }
    let before = names_in(&paths.apps_dir());

    let ids: Vec<String> = reg.list().unwrap().into_iter().map(|e| e.id).collect();
    assert_eq!(ids, ["appimage-now-5555"], "only the current app is read");
    for (id, bytes) in &old {
        let file = paths.app_file(id).display().to_string();
        let launcher = paths.launcher_file(id).display().to_string();
        let over = AppEntry {
            id: id.to_string(),
            name: "Over".into(),
            ..Default::default()
        };
        let mut changed = AppEntry {
            name: "Changed".into(),
            ..over.clone()
        };
        let tries: [(&str, Result<(), String>); 5] = [
            ("get", reg.get(id).map(|_| ()).map_err(|e| format!("{e:#}"))),
            (
                "resolve",
                reg.resolve(id).map(|_| ()).map_err(|e| format!("{e:#}")),
            ),
            (
                "update",
                reg.update(id, |e| e.name = "Changed".into())
                    .map(|_| ())
                    .map_err(|e| format!("{e:#}")),
            ),
            (
                "save",
                reg.save(&mut over.clone()).map_err(|e| format!("{e:#}")),
            ),
            (
                "save_changes",
                reg.save_changes(&over, &mut changed)
                    .map_err(|e| format!("{e:#}")),
            ),
        ];
        for (what, r) in tries {
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{id}: {what} did not fail"));
            assert!(
                e.contains(OLDER) && e.contains(&file) && e.contains(&launcher),
                "{id}: {what} does not give the reason with both files: {e}"
            );
        }
        assert_eq!(
            fs::read(paths.app_file(id)).unwrap(),
            *bytes,
            "{id}: the record changed"
        );
    }
    assert_eq!(
        names_in(&paths.apps_dir()),
        before,
        "something was written, moved or renamed in the records folder"
    );

    // The command line: `list` names each record on standard error and
    // shows only the current app; `info`, `remove --yes`, `review` and
    // `stop` refuse with the reason and leave the record as it was.
    let o = sam(root, &["--json", "list"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(listed(root), ["appimage-now-5555"]);
    for (id, bytes) in &old {
        let file = paths.app_file(id).display().to_string();
        assert!(
            err.lines().any(|l| l.contains(&file) && l.contains(OLDER)),
            "{id}: list does not name it: {err}"
        );
        for args in [
            &["--json", "info", id][..],
            &["--json", "remove", id, "--yes"][..],
            &["--json", "review", id][..],
            &["--json", "stop", id][..],
        ] {
            let o = isolated(env!("CARGO_BIN_EXE_sam-jail"), root)
                .args(args)
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            let answer = envelope(&o);
            assert!(
                !o.status.success()
                    && answer["error"]
                        .as_str()
                        .is_some_and(|e| e.contains(OLDER) && e.contains(&file)),
                "{id}: {args:?}: {answer}"
            );
            assert_eq!(
                fs::read(paths.app_file(id)).unwrap(),
                *bytes,
                "{id}: {args:?} changed the record"
            );
        }
    }
    for (id, bytes) in &old {
        assert_eq!(fs::read(paths.app_file(id)).unwrap(), *bytes, "{id}");
    }
    assert_eq!(names_in(&paths.apps_dir()), before);
}

/// An app an older SAM saved never starts: `sam-jail run` and its old menu
/// entry (`sam-jail-run --app-id`) stop with the reason, which names the
/// record and the app's menu entry to delete (`sam-jail --json` gives the
/// code `older-format` with it), the menu's notice says it without sending
/// the person to SAM to repair the app, and no call reaches Bubblewrap;
/// also when the ID of a current app begins with the
/// old one, which is never started in its place. For a record without a
/// format number and one of format 1 with SAM's checksum; a record from a
/// newer SAM gets a notice without the repair line too. Once the old
/// record is damaged or deleted, the old menu entry, in both of the
/// launcher's forms, still starts nothing and names the reason: the
/// launcher takes the exact ID only, never a prefix. Its notice then names
/// the menu entry to delete, in sentences of their own after the refusal,
/// without the repair line. Control: a start
/// of the current app reaches the stand-in Bubblewrap, so its silence
/// before means something.
#[test]
fn starting_an_app_saved_by_an_older_sam_names_the_reason_and_starts_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let current = add(
        root,
        &fixture(root, "Tool", "#!/bin/sh\necho the app ran\n"),
    );
    // The old app's ID: the current one's without its last two characters,
    // so the current app's ID begins with it.
    let old = &current[..current.len() - 2];
    let paths = Paths::rooted(root);
    let record = fs::read(paths.app_file(&current)).unwrap();
    let old_file = paths.app_file(old);
    let launcher = paths.launcher_file(old).display().to_string();
    let mut without_format: serde_json::Value = serde_json::from_slice(&record).unwrap();
    without_format["id"] = old.into();
    for k in ["format", "integrity"] {
        without_format.as_object_mut().unwrap().remove(k);
    }
    for (case, bytes) in [
        (
            "without a format number",
            serde_json::to_vec_pretty(&without_format).unwrap(),
        ),
        ("of format 1", as_saved_by_format_1(&record, old)),
    ] {
        fs::write(&old_file, &bytes).unwrap();
        let cli = with_stand_ins(
            env!("CARGO_BIN_EXE_sam-jail"),
            root,
            &["--json", "run", old],
        );
        let menu = with_stand_ins(env!("CARGO_BIN_EXE_sam-jail-run"), root, &["--app-id", old]);
        for (how, o) in [("sam-jail run", &cli), ("sam-jail-run --app-id", &menu)] {
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(
                !o.status.success()
                    && !said.contains("the app ran")
                    && said.contains(OLDER)
                    && said.contains(&old_file.display().to_string())
                    && said.contains(&launcher),
                "{case}, {how}: {:?}: {said}",
                o.status.code()
            );
        }
        assert_eq!(
            envelope(&cli)["code"],
            "older-format",
            "{case}: the code of the refusal"
        );
        let seen = read(&root.join("notices"));
        assert!(
            seen.contains("SAM could not start the app")
                && seen.contains(OLDER)
                && !seen.contains(REPAIR),
            "{case}: the menu's notice: {seen:?}"
        );
        let _ = fs::remove_file(root.join("notices"));
        assert!(
            !root.join("bwrap-calls").exists(),
            "{case}: a call reached Bubblewrap: {}",
            read(&root.join("bwrap-calls"))
        );
        assert_eq!(
            fs::read(&old_file).unwrap(),
            bytes,
            "{case}: the old record changed"
        );
    }
    // A record from a newer SAM, which SAM leaves alone as well: the menu's
    // notice says to update SAM, and it too has nothing to repair.
    let mut newer: serde_json::Value = serde_json::from_slice(&record).unwrap();
    newer["id"] = old.into();
    newer["format"] = (sam_core::format::RECORD + 1).into();
    let bytes = serde_json::to_vec_pretty(&newer).unwrap();
    fs::write(&old_file, &bytes).unwrap();
    let cli = with_stand_ins(
        env!("CARGO_BIN_EXE_sam-jail"),
        root,
        &["--json", "run", old],
    );
    assert_eq!(
        envelope(&cli)["code"],
        "newer-format",
        "of a newer format: the code of the refusal"
    );
    let menu = with_stand_ins(env!("CARGO_BIN_EXE_sam-jail-run"), root, &["--app-id", old]);
    let seen = read(&root.join("notices"));
    assert!(
        !menu.status.success()
            && seen.contains("SAM could not start the app")
            && seen.contains("newer SAM")
            && !seen.contains(REPAIR),
        "of a newer format: the menu's notice: {seen:?}"
    );
    let _ = fs::remove_file(root.join("notices"));
    assert!(
        !root.join("bwrap-calls").exists(),
        "of a newer format: a call reached Bubblewrap"
    );
    assert_eq!(
        fs::read(&old_file).unwrap(),
        bytes,
        "the newer record changed"
    );
    // The old menu entry once its record is damaged (moved aside at the
    // start) or deleted: the launcher takes the exact ID only, so it stops
    // with the reason and never starts the current app, whose ID begins
    // with the old one, in its place. Both forms of the launcher. The
    // person kept the menu entry: the notice names it to delete and never
    // sends the person to SAM to repair an app SAM no longer has.
    let menu_entry = paths.launcher_file(old);
    fs::create_dir_all(menu_entry.parent().unwrap()).unwrap();
    fs::write(&menu_entry, "[Desktop Entry]\n").unwrap();
    let mut damaged = without_format.clone();
    damaged["format"] = serde_json::json!(2.0);
    for (case, record) in [
        (
            "damaged",
            Some(serde_json::to_vec_pretty(&damaged).unwrap()),
        ),
        ("deleted", None),
    ] {
        for form in [&["--app-id", old][..], &[old][..]] {
            match &record {
                Some(bytes) => fs::write(&old_file, bytes).unwrap(),
                None => drop(fs::remove_file(&old_file)),
            }
            let o = with_stand_ins(env!("CARGO_BIN_EXE_sam-jail-run"), root, form);
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            let reason = match case {
                "damaged" => {
                    said.contains("could not be read") && said.contains("no registered app")
                }
                _ => said.contains("no registered app"),
            };
            assert!(
                !o.status.success() && !said.contains("the app ran") && reason,
                "the old record {case}, {form:?}: {:?}: {said}",
                o.status.code()
            );
            // The refusal ends with its function, "(SAM function 19)"; the
            // notice's own sentence starts after a full stop, never run
            // into it (review 4 of #219, nit 2).
            let seen = read(&root.join("notices"));
            assert!(
                seen.contains("SAM could not start the app")
                    && seen.contains("). SAM has no app with this ID.")
                    && seen.contains(&launcher)
                    && !seen.contains(REPAIR),
                "the old record {case}, {form:?}: the menu's notice: {seen:?}"
            );
            assert!(
                !root.join("bwrap-calls").exists(),
                "the old record {case}, {form:?}: another app was started: {}",
                read(&root.join("bwrap-calls"))
            );
            let _ = fs::remove_file(root.join("notices"));
        }
    }
    // Control: the stand-in is the Bubblewrap SAM runs for a start.
    let _ = with_stand_ins(env!("CARGO_BIN_EXE_sam-jail"), root, &["run", &current]);
    assert!(
        root.join("bwrap-calls").exists(),
        "control: a start of the current app never reached the stand-in Bubblewrap"
    );
}

/// The same AppImage added again after an older SAM saved its app becomes
/// a new app: it gets an ID of its own (the old one with more of the
/// file's checksum), is listed alone, starts, and has a private home of its
/// own; the old record and what the old app keeps in its private home
/// stay byte for byte as they were.
#[test]
fn adding_an_app_again_after_the_break_makes_a_new_app() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let img = fixture(root, "Echo", "#!/bin/sh\necho the app ran\n");
    let old = add(root, &img);
    let paths = Paths::rooted(root);
    let old_file = paths.app_file(&old);
    let bytes = as_saved_by_format_1(&fs::read(&old_file).unwrap(), &old);
    fs::write(&old_file, &bytes).unwrap();
    let kept = paths.app_home(&old).join("kept.txt");
    fs::create_dir_all(kept.parent().unwrap()).unwrap();
    fs::write(&kept, "the old app's file").unwrap();

    let new = add(root, &img);
    assert_ne!(new, old, "the new app got the old app's ID");
    assert!(
        new.starts_with(&old),
        "the new ID {new} is not the old one {old} with more of the checksum"
    );
    assert_eq!(listed(root), [new.as_str()]);
    let run = sam(root, &["run", &new]);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("the app ran"),
        "the new app did not start: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        !paths.app_home(&new).join("kept.txt").exists(),
        "the new app got the old app's files"
    );
    assert_eq!(
        fs::read(&old_file).unwrap(),
        bytes,
        "the old record changed"
    );
    assert_eq!(
        fs::read_to_string(&kept).unwrap(),
        "the old app's file",
        "the old app's file changed"
    );
}
