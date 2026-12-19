//! App records of an older format that SAM still reads: the check of their
//! checksum on the record as it is in the file, and the step that moves
//! them to the format this SAM writes ([`sam_core::format::RECORD`]).
//!
//! Format 3 no longer stores the app's state: `AppEntry::state` works it
//! out from the record's facts. A format-2 record's stored state becomes
//! the facts it stood for, so every app keeps its badge.

use serde_json::Value;

/// Whether a record of an older format still carries the checksum SAM
/// wrote with it, compared on the record as it is in the file
/// ([`crate::integrity_of_json`]) and before it is moved to this SAM's
/// format, which changes it. A record without a checksum, or one whose
/// format number was lowered by hand (SAM wrote its checksum with the
/// higher number), does not match.
pub(crate) fn checksum_matches(record: &Value) -> serde_json::Result<bool> {
    match record.get("integrity").and_then(Value::as_str) {
        Some(stored) => Ok(crate::integrity_of_json(record.clone())? == stored),
        None => Ok(false),
    }
}

/// Moves a record of format `found` (one SAM still reads, below
/// [`sam_core::format::RECORD`]) to the format this SAM writes. There is
/// one step, from format 2 to format 3.
pub(crate) fn to_record_format(record: &mut Value, found: u32) {
    if found < 3 {
        stored_state_to_facts(record);
    }
}

/// The start of the text the change check of format 2 wrote as the app's
/// last error when it found the AppImage changed (untranslated). No job
/// writes it in format 3: it named the change, not why the app cannot
/// start.
const CHANGE_CHECK_TEXT: &str = "AppImage changed: ";

/// Format 2 to 3: the stored state becomes the facts it stood for, then it
/// is dropped.
/// - `missing`: the change check found no file (`source_missing`).
/// - `broken`, and any record without an unpacked copy: the last unpacking
///   failed (`unpack_failed`), as add and *Unpack Again* now note it. Only a
///   failed unpacking stored `broken`, and only a failed unpacking when the
///   app was added leaves a record without an unpacked copy. Its error
///   stays; a record without one gets a fixed text, so the app's page names
///   the unpacking.
/// - `ready` or `unsafe` while the file last seen differs from the one SAM
///   unpacked: the change check had found the unpacked file back (swapped
///   and swapped back) without noting it, so the file last seen becomes the
///   unpacked one, as the change check now notes it.
/// - The change check's own text in `last_error` ([`CHANGE_CHECK_TEXT`]) is
///   dropped; for a record whose unpacking failed, the fixed text takes its
///   place.
///
/// Any other state (`stale` among them) is what the facts already say.
fn stored_state_to_facts(record: &mut Value) {
    let Some(o) = record.as_object_mut() else {
        return;
    };
    let stored = o.remove("state");
    let state = stored.as_ref().and_then(Value::as_str);
    if o.get("last_error")
        .and_then(Value::as_str)
        .is_some_and(|s| s.starts_with(CHANGE_CHECK_TEXT))
    {
        o.remove("last_error");
    }
    if state == Some("missing") {
        o.insert("source_missing".into(), true.into());
    }
    let unpacked = o.get("extraction").is_some_and(Value::is_object);
    if state == Some("broken") || !unpacked {
        o.insert("unpack_failed".into(), true.into());
        let said = o
            .get("last_error")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !said {
            o.insert(
                "last_error".into(),
                sam_core::i18n::tr("Unpacking failed.").into(),
            );
        }
    }
    if matches!(state, Some("ready" | "unsafe")) {
        let unpacked = o
            .get("extraction")
            .and_then(|x| x.get("source"))
            .filter(|s| s.is_object())
            .cloned();
        if let Some(unpacked) = unpacked {
            let seen = o.get("source").and_then(|s| s.get("sha256"));
            if seen != unpacked.get("sha256") {
                o.insert("source".into(), unpacked);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::{AppEntry, AppState, Badge, ExtractionInfo, Fingerprint};
    use serde_json::json;

    fn file(sha: &str) -> Value {
        json!({"size": 1, "mtime": 2, "inode": 3, "device": 4, "sha256": sha})
    }

    /// A format-2 record as SAM wrote it: its stored state and its checksum.
    fn format_2(state: &str, change: impl FnOnce(&mut Value)) -> Value {
        let mut v = serde_json::to_value(AppEntry {
            id: "appimage-tool-1".into(),
            reviewed: true,
            ..Default::default()
        })
        .unwrap();
        v["format"] = 2.into();
        v["state"] = state.into();
        v["source"] = file("unpacked");
        v["extraction"] = serde_json::to_value(ExtractionInfo::default()).unwrap();
        v["extraction"]["source"] = file("unpacked");
        change(&mut v);
        v["integrity"] = crate::integrity_of_json(v.clone()).unwrap().into();
        v
    }

    fn moved(mut v: Value) -> AppEntry {
        assert!(checksum_matches(&v).unwrap(), "{v}");
        to_record_format(&mut v, 2);
        assert!(v.get("state").is_none(), "{v}");
        serde_json::from_value(v).unwrap()
    }

    /// Each stored state becomes the facts it stood for: a missing file, a
    /// failed unpacking (with its error, or a fixed text where it had none
    /// or only the change check's text) and a file swapped and swapped back;
    /// a record without an unpacked copy is one whose unpacking failed; a
    /// changed file stays what its facts say, without the change check's
    /// text as its error.
    #[test]
    fn each_stored_state_becomes_the_facts_it_stood_for() {
        let e = moved(format_2("missing", |_| {}));
        assert!(e.source_missing && !e.unpack_failed);
        assert_eq!(e.state(), AppState::Missing);

        let e = moved(format_2("broken", |v| v["last_error"] = "no room".into()));
        assert!(e.unpack_failed && !e.source_missing);
        assert_eq!(e.last_error.as_deref(), Some("no room"));
        assert_eq!(e.state(), AppState::Broken);
        for empty in [
            Value::Null,
            "".into(),
            "  ".into(),
            "AppImage changed: size".into(),
        ] {
            let e = moved(format_2("broken", |v| v["last_error"] = empty.clone()));
            assert_eq!(
                e.last_error.as_deref(),
                Some("Unpacking failed."),
                "{empty}"
            );
        }
        for state in ["stale", "missing"] {
            let e = moved(format_2(state, |v| {
                v["extraction"] = Value::Null;
                v["last_error"] = "AppImage changed: size".into();
            }));
            assert!(e.unpack_failed, "{state}: never unpacked");
            assert_eq!(
                e.last_error.as_deref(),
                Some("Unpacking failed."),
                "{state}"
            );
        }
        let e = moved(format_2("stale", |v| {
            v["extraction"] = Value::Null;
            v["last_error"] = "not an AppImage".into();
        }));
        assert!(e.unpack_failed);
        assert_eq!(e.last_error.as_deref(), Some("not an AppImage"));
        assert_eq!(e.state(), AppState::Broken);

        for state in ["ready", "unsafe"] {
            let e = moved(format_2(state, |v| v["source"] = file("swapped")));
            let unpacked: Fingerprint = serde_json::from_value(file("unpacked")).unwrap();
            assert_eq!(
                e.source, unpacked,
                "{state}: the file last seen is the unpacked one"
            );
            assert!(!e.source_missing && !e.unpack_failed);
        }
        let e = moved(format_2("ready", |_| {}));
        assert_eq!(e.badge(), Badge::Ready);

        let e = moved(format_2("stale", |v| {
            v["source"] = file("changed");
            v["last_error"] = "AppImage changed: size".into();
        }));
        assert_eq!(e.source.sha256, "changed");
        assert_eq!(e.state(), AppState::Stale);
        assert!(!e.unpack_failed);
        assert_eq!(e.last_error, None, "the change check's text is dropped");
    }

    /// The checksum is compared on the record as it is in the file: a
    /// record with a changed setting, one without a checksum and one whose
    /// format number was lowered do not match.
    #[test]
    fn the_checksum_of_an_older_record_is_compared_as_it_is_in_the_file() {
        let v = format_2("ready", |_| {});
        assert!(checksum_matches(&v).unwrap());
        let mut changed = v.clone();
        changed["profile"]["permissions"]["filesystem"]["home"] = "rw".into();
        assert!(!checksum_matches(&changed).unwrap());
        let mut without = v.clone();
        without.as_object_mut().unwrap().remove("integrity");
        assert!(!checksum_matches(&without).unwrap());
        let mut lowered = v.clone();
        lowered["format"] = 3.into();
        lowered["integrity"] = crate::integrity_of_json(lowered.clone()).unwrap().into();
        lowered["format"] = 2.into();
        assert!(!checksum_matches(&lowered).unwrap());
    }

    /// A record of the older format that a script changed (a setting, the
    /// checksum left in place or removed), and a record of this format whose
    /// format number was lowered by hand, are read marked as changed outside
    /// SAM, and the mark stays when SAM saves them in this format; a record
    /// SAM wrote in the older format is read unmarked, and its original is
    /// kept once beside it. Without the check on the record as it is in the
    /// file, the step to this format would read the changed one unmarked.
    #[test]
    fn a_changed_record_of_the_older_format_is_marked() {
        use std::fs;
        let id = "appimage-tool-1";
        let setup = || {
            let tmp = tempfile::tempdir().unwrap();
            let paths = sam_core::Paths::rooted(tmp.path());
            fs::create_dir_all(paths.apps_dir()).unwrap();
            (tmp, paths)
        };

        // As SAM wrote it.
        let (_tmp, paths) = setup();
        let reg = crate::Registry::new(&paths);
        let file = paths.app_file(id);
        let saved = format_2("ready", |_| {}).to_string();
        fs::write(&file, &saved).unwrap();
        let e = reg.get(id).unwrap().unwrap();
        assert!(!e.changed_outside, "SAM's own record of the older format");
        assert_eq!(e.format, sam_core::format::RECORD);
        assert_eq!(e.badge(), Badge::Ready);
        let kept = file.with_file_name(format!("{id}.json.format2.bak"));
        assert_eq!(
            fs::read_to_string(&kept).unwrap(),
            saved,
            "its original is kept"
        );

        // Changed by a script in the older format.
        for without_checksum in [false, true] {
            let (_tmp, paths) = setup();
            let reg = crate::Registry::new(&paths);
            let file = paths.app_file(id);
            let mut v = format_2("ready", |_| {});
            v["profile"]["permissions"]["network"]["mode"] = "full".into();
            if without_checksum {
                v.as_object_mut().unwrap().remove("integrity");
            }
            fs::write(&file, v.to_string()).unwrap();
            let case = format!("without checksum {without_checksum}");
            let e = reg.get(id).unwrap().unwrap();
            assert!(e.changed_outside, "{case}: read unmarked");
            assert_eq!(e.badge(), Badge::ChangedOutside, "{case}");
            reg.update(id, |e| e.name = "Saved".into()).unwrap();
            let on_disk: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(on_disk["format"], sam_core::format::RECORD, "{case}");
            assert_eq!(
                on_disk["changed_outside"], true,
                "{case}: the mark was not saved"
            );
            assert!(reg.get(id).unwrap().unwrap().changed_outside, "{case}");
        }

        // A record of this format whose format number was lowered by hand.
        let (_tmp, paths) = setup();
        let reg = crate::Registry::new(&paths);
        let file = paths.app_file(id);
        let mut e = AppEntry {
            id: id.into(),
            reviewed: true,
            extraction: Some(ExtractionInfo::default()),
            ..Default::default()
        };
        reg.save(&mut e).unwrap();
        assert!(!reg.get(id).unwrap().unwrap().changed_outside);
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        v["format"] = 2.into();
        fs::write(&file, v.to_string()).unwrap();
        assert!(
            reg.get(id).unwrap().unwrap().changed_outside,
            "a lowered format number"
        );
    }

    /// An app record byte for byte as SAM saved it in format 2, before this
    /// format, with the checksum that SAM computed (`format_2_record.golden`,
    /// written by the code of that version, which showed it *Ready*): read
    /// in this format, it is not marked as changed outside SAM, shows the
    /// same badge and keeps its settings, also once saved in this format,
    /// and its original is kept byte for byte. A change to how SAM computes
    /// the checksum would mark every record it moves to this format; this
    /// test fails first.
    #[test]
    fn a_record_sam_saved_in_the_older_format_reads_unmarked_with_its_badge() {
        use sam_core::permissions::{Access, NetworkMode};
        use std::fs;
        const SAVED: &str = include_str!("format_2_record.golden");
        let id = "appimage-writer-3f1c2b";
        let old: Value = serde_json::from_str(SAVED).unwrap();
        assert_eq!(old["format"], 2, "a record of format 2");
        assert_eq!(old["state"], "ready", "with its state stored");
        let tmp = tempfile::tempdir().unwrap();
        let paths = sam_core::Paths::rooted(tmp.path());
        fs::create_dir_all(paths.apps_dir()).unwrap();
        let file = paths.app_file(id);
        fs::write(&file, SAVED).unwrap();
        let reg = crate::Registry::new(&paths);
        for when in ["read", "saved in this format"] {
            let e = reg.get(id).unwrap().unwrap();
            assert!(!e.changed_outside, "{when}: marked as changed outside SAM");
            assert_eq!(e.badge(), Badge::Ready, "{when}");
            let p = &e.profile.permissions;
            assert_eq!(p.network.mode, NetworkMode::Full, "{when}");
            assert_eq!(p.filesystem.documents, Access::Rw, "{when}");
            reg.update(id, |_| {}).unwrap();
        }
        let on_disk: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(on_disk["format"], sam_core::format::RECORD);
        assert!(on_disk.get("state").is_none(), "{on_disk}");
        let kept = file.with_file_name(format!("{id}.json.format2.bak"));
        assert_eq!(fs::read_to_string(kept).unwrap(), SAVED, "its original");
    }
}
