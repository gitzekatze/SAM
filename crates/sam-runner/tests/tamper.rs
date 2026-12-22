//! App records changed outside SAM (by a program that is not sandboxed, or
//! by a damaged disk) must never make SAM delete anything outside its own
//! folders. Regression tests for holes found in the test audit. What add,
//! run and remove alone reach (an unpack folder or an id that climbs out,
//! a changed record's refused starts) the attack cases check
//! (`core/tests/cases/life-cycle-*.toml`); these reach the rest.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;

use sam_core::Paths;
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::ops::{AddOptions, Sam};

fn one_app(root: &std::path::Path) -> (Sam, String) {
    let img = root.join("Tool.AppImage");
    build(&img, &FixtureSpec::hello("Tool")).unwrap();
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let id = sam
        .add(
            &img,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    (sam, id)
}

/// Regression (found in the test audit): "go back to the earlier version"
/// moved the file a record named as the backup, wherever it was. A record
/// changed outside SAM could make SAM move any of the user's files. Only
/// files in SAM's own backup folder are moved now.
#[test]
fn undoing_an_update_never_moves_files_outside_sams_backup_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let (sam, id) = one_app(tmp.path());
    let victim = tmp.path().join("id_rsa");
    fs::write(&victim, "secret").unwrap();
    let file = sam.paths.app_file(&id);
    let mut rec: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    rec["update_backup"] = serde_json::json!({"file": victim, "original_path": tmp.path().join("stolen"), "replaced_at": 0});
    fs::write(&file, rec.to_string()).unwrap();
    assert!(sam.undo_update(&id).is_err());
    assert!(victim.exists(), "the user's file was moved");
    assert!(!tmp.path().join("stolen").exists());
}

/// Regression (audit U-L10): going back took the destination from the
/// record unchecked. A record changed outside SAM could make SAM put the
/// earlier version under any name anywhere, for example as a command in
/// ~/.local/bin, made executable, outside any sandbox. Now the earlier
/// version goes back only into the app's own folder, under the name of
/// its kept copy.
#[test]
fn going_back_puts_the_earlier_version_only_into_the_apps_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let (sam, id) = one_app(tmp.path());
    // A kept earlier version, where SAM keeps them.
    let kept = sam.paths.data_dir.join("update-backups").join(&id);
    fs::create_dir_all(&kept).unwrap();
    let earlier = kept.join("Tool-0.9-x86_64.AppImage");
    build(&earlier, &FixtureSpec::hello("Tool")).unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let file = sam.paths.app_file(&id);
    let mut rec: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    rec["update_backup"] =
        serde_json::json!({"file": earlier, "original_path": bin.join("sudo"), "replaced_at": 0});
    fs::write(&file, rec.to_string()).unwrap();
    let res = sam.undo_update(&id);
    assert!(
        !bin.join("sudo").exists(),
        "the earlier version was put where the record pointed"
    );
    let back = tmp.path().join("Tool-0.9-x86_64.AppImage");
    assert!(
        back.is_file(),
        "it went back into the app's folder: {res:?}"
    );
    if let Ok(e) = res {
        assert_eq!(e.source_path, fs::canonicalize(&back).unwrap());
    }
}

/// Regression (audit U-H1): the mark "changed outside SAM" was erased by the
/// next save of the record. The refused start saves its failure, so the
/// second start ran with the changed settings, never confirmed (the attack
/// case `life-cycle-an-app-whose-record-was-changed-does-not-start` starts
/// it twice); changing another switch, setting start arguments or the
/// change check erased it too. This goes through SAM's real start
/// (`launch::run`), not only the check before it, and ends with the
/// confirmation that lets the app start again.
#[test]
fn a_changed_record_stays_blocked_until_it_is_confirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let (sam, id) = one_app(tmp.path());
    let file = sam.paths.app_file(&id);
    let mut rec: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    rec["profile"]["permissions"]["filesystem"]["home"] = true.into();
    fs::write(&file, rec.to_string()).unwrap();

    let opts = sam_runner::launch::LaunchOptions {
        quiet: true,
        timeout_secs: Some(5),
        ..Default::default()
    };
    let refused = |what: &str| {
        let mut e = sam.resolve(&id).unwrap();
        assert!(e.changed_outside, "{what}: the mark is gone");
        let err = sam_runner::launch::run(&mut e, &opts, &sam.config, &sam.paths, &sam.host())
            .map(|r| r.summary)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed outside SAM"), "{what}: {err}");
    };
    sam.set_permission(&id, "devices.gpu", "true").unwrap();
    refused("after another switch was changed");
    sam.set_args(&id, vec!["--hello".into()]).unwrap();
    refused("after start arguments were set");
    sam.refresh(Some(&id), false).unwrap();
    refused("after the change check");
    assert!(
        sam.resolve(&id)
            .unwrap()
            .profile
            .permissions
            .filesystem
            .home,
        "the changed value is still there for the person to see"
    );

    sam.mark_reviewed(&id).unwrap();
    let e = sam.resolve(&id).unwrap();
    assert!(!e.changed_outside, "confirming clears it");
    assert!(sam_runner::launch::preflight(&e).0.is_empty());
}

/// Regression (audit I-F5): an id is the app's name plus four hex digits
/// of its file's checksum, so a crafted AppImage can get the id of a removed
/// app whose data was kept, and it inherited that private home. Now kept
/// data goes back only to the AppImage it belonged to; another file gets an
/// id of its own.
#[test]
fn kept_data_goes_back_only_to_its_own_appimage() {
    let tmp = tempfile::tempdir().unwrap();
    let (sam, id) = one_app(tmp.path());
    // An app with no kept data anywhere gets its normal, short id.
    let img = tmp.path().join("Tool.AppImage");
    let sha = sam_intake::fingerprint::compute(&img).unwrap().sha256;
    assert_eq!(
        id,
        sam_intake::id::generate_id("Tool", &img, &sha, |_| false)
    );
    let secret = sam.paths.app_home(&id).join("secret");
    fs::create_dir_all(secret.parent().unwrap()).unwrap();
    fs::write(&secret, "kept").unwrap();
    sam.remove(&id, true).unwrap();

    // The same file again: its data is back.
    let again = sam
        .add(
            &tmp.path().join("Tool.AppImage"),
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry;
    assert_eq!(again.id, id);
    assert!(secret.exists(), "its own kept data is used again");

    // Another file that gets the same id (here by planting kept data for
    // the id it will get, as a removed app with that id would have left).
    let other = tmp.path().join("Other.AppImage");
    let mut spec = FixtureSpec::hello("Tool");
    spec.comment = "a different file".into();
    build(&other, &spec).unwrap();
    let sha = sam_intake::fingerprint::compute(&other).unwrap().sha256;
    let would = sam_intake::id::generate_id("Tool", &other, &sha, |c| sam.resolve(c).is_ok());
    let planted = sam.paths.app_home(&would).join("secret");
    fs::create_dir_all(planted.parent().unwrap()).unwrap();
    fs::write(&planted, "another app's data").unwrap();
    let e = sam
        .add(
            &other,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry;
    assert_ne!(
        e.id, would,
        "an id holding another app's kept data is not reused"
    );
    assert!(!sam.paths.app_home(&e.id).join("secret").exists());
}
