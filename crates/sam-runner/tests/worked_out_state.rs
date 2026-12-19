//! An app's state is worked out from what its record holds, not stored
//! (plan decision 10): the records an earlier SAM saved with a stored state
//! keep their badges when this SAM reads them in its own format, and the
//! facts a change check records never refuse a confirmation from the app's
//! page. Nothing here unpacks or starts an app.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::Path;

use sam_core::model::{DependencyReport, IsolationVerdict};
use sam_core::{AppEntry, Badge, ExtractionInfo, LaunchRecord, Paths};
use sam_intake::fingerprint;
use sam_runner::ops::Sam;
use serde_json::Value;

const ID: &str = "appimage-tool-1";

/// The details of `file` as a record holds them.
fn details(file: &Path) -> Value {
    serde_json::to_value(fingerprint::compute(file).unwrap()).unwrap()
}

/// Plants the record of an app whose AppImage is `file`, as an earlier SAM
/// saved it in format 2: with its state stored, the details of `file` as
/// both the file last seen and the one unpacked, `change` applied, and
/// SAM's checksum over the result. Returns SAM with its records there.
fn plant_format_2(root: &Path, file: &Path, state: &str, change: impl FnOnce(&mut Value)) -> Sam {
    let paths = Paths::rooted(&root.join("sam"));
    fs::create_dir_all(paths.apps_dir()).unwrap();
    let mut v = serde_json::to_value(AppEntry {
        id: ID.into(),
        name: "Tool".into(),
        source_path: file.to_path_buf(),
        reviewed: true,
        extraction: Some(ExtractionInfo::default()),
        ..Default::default()
    })
    .unwrap();
    let seen = details(file);
    v["format"] = 2.into();
    v["state"] = state.into();
    v["source"] = seen.clone();
    v["extraction"]["source"] = seen;
    change(&mut v);
    v["integrity"] = sam_storage::integrity_of_json(v.clone()).unwrap().into();
    fs::write(paths.app_file(ID), v.to_string()).unwrap();
    Sam::with_paths(paths).unwrap()
}

fn record(sam: &Sam) -> AppEntry {
    sam.registry().get(ID).unwrap().unwrap()
}

fn unsafe_verdict() -> Value {
    serde_json::to_value(DependencyReport {
        verdict: Some(IsolationVerdict::UnsafeToSandbox),
        ..Default::default()
    })
    .unwrap()
}

fn failed_setup() -> Value {
    serde_json::to_value(LaunchRecord {
        sandbox_failure: true,
        summary: "the sandbox could not be built".into(),
        ..Default::default()
    })
    .unwrap()
}

/// Every record an earlier SAM could store, read in this SAM's format and
/// saved in it again, shows the badge it showed before; the accepted
/// changes show the truer badge and are asserted as themselves: (a) an app
/// that never unpacked and whose file then changed is *Broken*, for the
/// unpack that failed, instead of *Stale*, and its page names the failed
/// unpacking instead of the change (the change check's text, which no job
/// writes any more, is dropped from every record); (d) an app unsafe to sandbox
/// whose stored state had become *Ready* and whose last start failed in
/// the setup is *Unsafe* instead of *Broken*. A stored *Stale* whose file
/// the change check found back with only its details changed is *Ready*, as
/// the next change check made it before. Then, from records of the older
/// format: (b) a failed *Unpack Again* whose file then changes stays
/// *Broken* instead of *Stale*; (c) its file gone and back unchanged, it
/// stays *Broken* instead of *Ready*; and a missing file that comes back
/// changed makes the app *Stale*.
#[test]
fn every_badge_is_the_same_after_the_format_step() {
    type Change = Box<dyn FnOnce(&mut Value)>;
    let other = tempfile::tempdir().unwrap();
    let other_file = other.path().join("Other.AppImage");
    fs::write(&other_file, "another version of the app").unwrap();
    let another = details(&other_file);
    let unpacked_back = {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("Tool.AppImage");
        fs::write(&f, "the version SAM unpacked").unwrap();
        details(&f)
    };
    // What each record is, its stored state, how it differs from a ready
    // app, the badge main showed for it and the badge it shows now.
    let cases: Vec<(&str, &str, Change, Badge, Badge)> = vec![
        (
            "ready",
            "ready",
            Box::new(|_| {}),
            Badge::Ready,
            Badge::Ready,
        ),
        (
            "ready, not reviewed",
            "ready",
            Box::new(|v| v["reviewed"] = false.into()),
            Badge::NeedsReview,
            Badge::NeedsReview,
        ),
        (
            "unsafe",
            "unsafe",
            Box::new(|v| v["detection"] = unsafe_verdict()),
            Badge::Unsafe,
            Badge::Unsafe,
        ),
        (
            "unsafe after a failed setup",
            "unsafe",
            Box::new(|v| {
                v["detection"] = unsafe_verdict();
                v["last_launch"] = failed_setup();
            }),
            Badge::Unsafe,
            Badge::Unsafe,
        ),
        (
            "ready with an unsafe verdict (after a relocate or a change check)",
            "ready",
            Box::new(|v| v["detection"] = unsafe_verdict()),
            Badge::Unsafe,
            Badge::Unsafe,
        ),
        (
            "ready after a failed setup",
            "ready",
            Box::new(|v| v["last_launch"] = failed_setup()),
            Badge::Broken,
            Badge::Broken,
        ),
        (
            "stale",
            "stale",
            Box::new({
                let another = another.clone();
                move |v| {
                    v["source"] = another;
                    v["last_error"] = "AppImage changed: size".into();
                }
            }),
            Badge::Stale,
            Badge::Stale,
        ),
        (
            "missing",
            "missing",
            Box::new(|_| {}),
            Badge::Missing,
            Badge::Missing,
        ),
        (
            "missing after a changed file was seen",
            "missing",
            Box::new({
                let another = another.clone();
                move |v| v["source"] = another
            }),
            Badge::Missing,
            Badge::Missing,
        ),
        (
            "broken with an unpacked copy",
            "broken",
            Box::new(|v| v["last_error"] = "the disk is full".into()),
            Badge::Broken,
            Badge::Broken,
        ),
        (
            "broken without an unpacked copy",
            "broken",
            Box::new(|v| {
                v["extraction"] = Value::Null;
                v["last_error"] = "not an AppImage".into();
            }),
            Badge::Broken,
            Badge::Broken,
        ),
        (
            "broken with an empty error",
            "broken",
            Box::new(|v| v["last_error"] = Value::Null),
            Badge::Broken,
            Badge::Broken,
        ),
        (
            "a file swapped and swapped back",
            "ready",
            Box::new({
                let another = another.clone();
                move |v| v["source"] = another
            }),
            Badge::Ready,
            Badge::Ready,
        ),
        (
            "an unsafe app whose file was swapped and swapped back",
            "unsafe",
            Box::new({
                let another = another.clone();
                move |v| {
                    v["source"] = another;
                    v["detection"] = unsafe_verdict();
                }
            }),
            Badge::Unsafe,
            Badge::Unsafe,
        ),
        (
            "(a) never unpacked, then its file changed",
            "stale",
            Box::new(|v| {
                v["extraction"] = Value::Null;
                v["last_error"] = "AppImage changed: size".into();
            }),
            Badge::Stale,
            Badge::Broken,
        ),
        (
            "(d) ready with an unsafe verdict after a failed setup",
            "ready",
            Box::new(|v| {
                v["detection"] = unsafe_verdict();
                v["last_launch"] = failed_setup();
            }),
            Badge::Broken,
            Badge::Unsafe,
        ),
        (
            "stale, its file found back with only its details changed",
            "stale",
            Box::new({
                let back = unpacked_back.clone();
                move |v| {
                    v["source"] = back.clone();
                    v["extraction"]["source"] = back;
                }
            }),
            Badge::Stale,
            Badge::Ready,
        ),
    ];
    for (what, state, change, before, now) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("Tool.AppImage");
        fs::write(&file, "the version SAM unpacked").unwrap();
        let sam = plant_format_2(tmp.path(), &file, state, change);
        let e = record(&sam);
        assert!(!e.changed_outside, "{what}: SAM's own record was marked");
        assert_eq!(e.format, sam_core::format::RECORD, "{what}");
        if before == now {
            assert_eq!(e.badge(), before, "{what}: the badge changed");
        } else {
            assert_eq!(e.badge(), now, "{what}: not the accepted badge");
        }
        // Saved in this format, it still shows it, without a stored state.
        sam.registry().update(ID, |_| {}).unwrap();
        let file_text = fs::read_to_string(sam.paths.app_file(ID)).unwrap();
        let on_disk: Value = serde_json::from_str(&file_text).unwrap();
        assert!(on_disk.get("state").is_none(), "{what}: {on_disk}");
        assert_eq!(on_disk["format"], sam_core::format::RECORD, "{what}");
        let saved = record(&sam);
        assert!(!saved.changed_outside, "{what}: marked once saved");
        assert_eq!(saved.badge(), now, "{what}: once saved");
        assert!(
            sam.paths
                .app_file(ID)
                .with_file_name(format!("{ID}.json.format2.bak"))
                .exists(),
            "{what}: the original was not kept"
        );
        match what {
            "broken with an unpacked copy" => {
                assert_eq!(saved.last_error.as_deref(), Some("the disk is full"))
            }
            "broken with an empty error" => {
                assert_eq!(saved.last_error.as_deref(), Some("Unpacking failed."))
            }
            "a file swapped and swapped back" => assert_eq!(
                Some(&saved.source),
                saved.extraction.as_ref().map(|x| &x.source),
                "the file last seen is the unpacked one"
            ),
            "stale" => assert_eq!(
                saved.last_error, None,
                "the change check's text is no error"
            ),
            "(a) never unpacked, then its file changed" => {
                assert!(saved.unpack_failed, "its unpacking failed");
                assert_eq!(
                    saved.last_error.as_deref(),
                    Some("Unpacking failed."),
                    "its page names the unpacking, not the change"
                );
            }
            _ => {}
        }
    }

    // (b) A failed Unpack Again, then the file changes: still Broken.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("Tool.AppImage");
    fs::write(&file, "the version SAM unpacked").unwrap();
    let sam = plant_format_2(tmp.path(), &file, "broken", |v| {
        v["last_error"] = "the disk is full".into()
    });
    fs::write(&file, "a newer version").unwrap();
    sam.refresh(Some(ID), true).unwrap();
    let e = record(&sam);
    assert_eq!(e.badge(), Badge::Broken, "(b): main showed Stale");
    assert_eq!(e.last_error.as_deref(), Some("the disk is full"));

    // (c) Its file gone and back unchanged: Missing, then Broken again.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("Tool.AppImage");
    fs::write(&file, "the version SAM unpacked").unwrap();
    let sam = plant_format_2(tmp.path(), &file, "broken", |v| {
        v["last_error"] = "the disk is full".into()
    });
    let away = tmp.path().join("Away.AppImage");
    fs::rename(&file, &away).unwrap();
    sam.refresh(Some(ID), true).unwrap();
    assert_eq!(record(&sam).badge(), Badge::Missing, "(c): gone");
    fs::rename(&away, &file).unwrap();
    sam.refresh(Some(ID), true).unwrap();
    assert_eq!(
        record(&sam).badge(),
        Badge::Broken,
        "(c): main showed Ready"
    );

    // Missing, then a changed file is back at its place: Stale.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("Tool.AppImage");
    fs::write(&file, "the version SAM unpacked").unwrap();
    let sam = plant_format_2(tmp.path(), &file, "missing", |_| {});
    fs::write(&file, "a newer version").unwrap();
    sam.refresh(Some(ID), true).unwrap();
    assert_eq!(record(&sam).badge(), Badge::Stale, "a changed file back");
    fs::write(&file, "the version SAM unpacked").unwrap();
    sam.refresh(Some(ID), true).unwrap();
    assert_eq!(
        record(&sam).badge(),
        Badge::Ready,
        "the unpacked file back again"
    );
}

/// The app's page shows the app; before the person confirms it, the change
/// check finds its AppImage gone. The confirmation still goes through: what
/// the change check records is no part of what a review confirms. The
/// record is one of this SAM's format, so the test does not rest on the
/// format step.
#[test]
fn a_change_check_during_the_page_does_not_refuse_its_confirmation() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("Tool.AppImage");
    fs::write(&file, "the version SAM unpacked").unwrap();
    let paths = Paths::rooted(&tmp.path().join("sam"));
    let seen = fingerprint::compute(&file).unwrap();
    let mut e = AppEntry {
        id: ID.into(),
        name: "Tool".into(),
        source_path: file.clone(),
        source: seen.clone(),
        extraction: Some(ExtractionInfo {
            source: seen,
            ..Default::default()
        }),
        ..Default::default()
    };
    sam_storage::Registry::new(&paths).save(&mut e).unwrap();
    let sam = Sam::with_paths(paths).unwrap();
    let saved: Value =
        serde_json::from_str(&fs::read_to_string(sam.paths.app_file(ID)).unwrap()).unwrap();
    assert_eq!(saved["format"], sam_core::format::RECORD, "{saved}");
    // The page is drawn.
    let shown = sam_storage::review_fingerprint(&sam.resolve(ID).unwrap()).unwrap();
    assert_eq!(record(&sam).badge(), Badge::NeedsReview);
    // The change check finds the file gone.
    fs::remove_file(&file).unwrap();
    sam.refresh(Some(ID), true).unwrap();
    assert!(record(&sam).source_missing);
    // The person confirms what the page showed.
    let confirmed = sam
        .mark_reviewed_as_shown(ID, Some(&shown))
        .unwrap_or_else(|e| panic!("the confirmation was refused: {e:#}"));
    assert!(confirmed.reviewed);
    let e = record(&sam);
    assert!(e.reviewed);
    assert_eq!(e.badge(), Badge::Missing);
}
