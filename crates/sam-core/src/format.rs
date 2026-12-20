//! Versions of SAM's files (configuration, app records, presets), and what
//! happens with old, newer and damaged ones.
//!
//! - Every file carries `format`. A missing one means 0 (before versioning).
//!   App records have a number of their own ([`RECORD`]); the settings file
//!   and presets share [`CURRENT`], so a change of the records alone leaves
//!   their format, and their backups, as they are.
//! - Settings and presets of an older format are still read, in the shapes
//!   this SAM writes; the settings file's original is kept once as
//!   `<file>.format<N>.bak`. A shape only an older SAM read is not: a flat
//!   preset is damaged, and an old theme name is reset to its default.
//! - An app record of a format from [`OLDEST_READ`] up to the one before
//!   [`RECORD`] is read in this SAM's shape and saved in it the next time it
//!   is saved; its original is kept once as `<file>.format<N>.bak`. Its
//!   checksum is checked on the record as it is in the file, before it is
//!   moved to this SAM's shape, so a record changed outside SAM in the older
//!   format still asks to be looked at first.
//! - An app record older than [`OLDEST_READ`] is never read or changed:
//!   reading it is an error that names it and says how to add the app
//!   again ([`OlderFormat`]). Its rules no longer hold (a repair step listed
//!   by name only, for example), so SAM neither starts nor rewrites it.
//! - A file from a newer SAM is never changed: reading it is an error that
//!   says to update SAM (an older SAM would otherwise drop what it does not
//!   know when saving).
//! - A damaged file (not readable as its format) is moved aside as
//!   `<file>.damaged-<time>`, so nothing is lost, and SAM carries on. A
//!   damaged version moved aside in the same second before keeps its name,
//!   and the later one gets a number: `<file>.damaged-<time>-2`.
//!   `damaged_files` lists them for `sam-jail doctor`.

use std::fs;
use std::path::{Path, PathBuf};

/// The format of the settings file and the presets this SAM writes.
pub const CURRENT: u32 = 2;

/// The format of the app records this SAM writes. Format 3 no longer
/// stores the app's state: SAM works it out from what the record holds
/// (`AppEntry::state`), and a format-2 record's stored state becomes the
/// facts it stood for when it is read.
pub const RECORD: u32 = 3;

/// The oldest app record format this SAM reads (app records only; settings
/// and presets of every older format are still read). Format 2 is the
/// first one without the repair steps SAM 0.1.0 listed by name only.
pub const OLDEST_READ: u32 = 2;
const _: () = assert!(OLDEST_READ <= RECORD);

/// The code of a [`NewerFormat`] error (`sam-jail --json` reports it).
pub const NEWER_FORMAT: &str = "newer-format";

/// The code of an [`OlderFormat`] error (`sam-jail --json` reports it).
pub const OLDER_FORMAT: &str = "older-format";

/// The `format` of a file read as a JSON or TOML value (0 when missing).
pub fn of_json(v: &serde_json::Value) -> u32 {
    v.get("format")
        .and_then(serde_json::Value::as_u64)
        .map(|n| n.min(u32::MAX as u64) as u32)
        .unwrap_or(0)
}

/// The `format` of an app record read as a JSON value (0 when missing).
/// A record whose `format` is there but is no whole number of 0 or more
/// (`1.0`, `"2"`, `null`) is damaged, as it was before app records had a
/// lowest format; a record that is no JSON object (a JSON array, for
/// example) is now moved aside as well. The error is a JSON error, so the
/// record is moved aside, never named as saved by an older SAM.
pub fn of_record(v: &serde_json::Value) -> Result<u32, serde_json::Error> {
    use serde::de::Error as _;
    let Some(fields) = v.as_object() else {
        return Err(serde_json::Error::custom(
            "an app record must be a JSON object",
        ));
    };
    match fields.get("format") {
        None => Ok(0),
        Some(n) => n
            .as_u64()
            .map(|n| n.min(u32::MAX as u64) as u32)
            .ok_or_else(|| {
                serde_json::Error::custom(format!(
                    "the format number {n} is not a whole number of 0 or more"
                ))
            }),
    }
}

/// The `format` of a preset read as a TOML table, from its `[preset]`
/// table (0 when missing), read before anything else in the file, as for
/// app records ([`of_record`]): a preset of a newer SAM may hold values
/// this SAM's types cannot read (a new risk word, a date where this SAM
/// keeps a number), and it must be named as a newer SAM's and left alone,
/// never moved aside as damaged. A format number that is no whole number of
/// 0 or more is a TOML error, so the preset is moved aside as damaged; a
/// `preset` that is no table is left to the typed read, which refuses it
/// the same way.
pub fn of_preset(file: &toml::Table) -> Result<u32, toml::de::Error> {
    use serde::de::Error as _;
    let Some(toml::Value::Table(meta)) = file.get("preset") else {
        return Ok(0);
    };
    match meta.get("format") {
        None => Ok(0),
        Some(toml::Value::Integer(n)) if *n >= 0 => Ok((*n).min(u32::MAX as i64) as u32),
        Some(n) => Err(toml::de::Error::custom(format!(
            "the format number {n} is not a whole number of 0 or more"
        ))),
    }
}

/// Error for a file written by a newer SAM. `known` is the newest format
/// this SAM writes for that kind of file ([`RECORD`] for app records,
/// [`CURRENT`] for the settings file and presets).
#[derive(Debug)]
pub struct NewerFormat {
    pub path: PathBuf,
    pub found: u32,
    pub known: u32,
}

impl std::fmt::Display for NewerFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::i18n::trf(
            "{file} was written by a newer SAM (format {found}, this SAM knows up to {known}); update SAM. The file was left unchanged.",
            &[("file", &self.path.display()), ("found", &self.found), ("known", &self.known)],
        ))
    }
}

impl std::error::Error for NewerFormat {}

/// Refuses files from a newer SAM: `found` is above `current`, the format
/// this SAM writes for that kind of file ([`RECORD`] or [`CURRENT`]).
pub fn check_not_newer(path: &Path, found: u32, current: u32) -> anyhow::Result<()> {
    if found > current {
        return Err(NewerFormat {
            path: path.to_path_buf(),
            found,
            known: current,
        }
        .into());
    }
    Ok(())
}

/// Error for a file saved by an older SAM in a format this SAM no longer
/// reads. `launcher` is the menu entry that belongs to it, which the
/// message names beside the file for removing the old app by hand.
#[derive(Debug)]
pub struct OlderFormat {
    pub path: PathBuf,
    pub found: u32,
    pub launcher: PathBuf,
}

impl std::fmt::Display for OlderFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::i18n::trf(
            "{file} was saved by an older version of SAM, which this version no longer reads. SAM leaves it untouched. Add the app again to use it. To remove the old app, delete {file} and {launcher}; SAM's cleanup then offers its other files.",
            &[("file", &self.path.display()), ("launcher", &self.launcher.display())],
        ))
    }
}

impl std::error::Error for OlderFormat {}

/// Refuses files of a format older than `oldest`, which this SAM no longer
/// reads; `launcher` is the menu entry the message names beside the file.
pub fn check_readable(path: &Path, found: u32, oldest: u32, launcher: &Path) -> anyhow::Result<()> {
    if found < oldest {
        return Err(OlderFormat {
            path: path.to_path_buf(),
            found,
            launcher: launcher.to_path_buf(),
        }
        .into());
    }
    Ok(())
}

/// Keeps the original of a file of an older format than `current`, the
/// format this SAM writes for that kind of file, before SAM first saves it
/// in that one: the settings file ([`CURRENT`]) and an app record of a
/// format SAM still reads ([`RECORD`]; one older than [`OLDEST_READ`] is
/// never read, see [`check_readable`]). `original` is the text SAM read
/// from `path` and checked, never a second read: a save by another process
/// in between must not be kept as the original. The copy is written in one
/// step and readable by the user only, as SAM's other files; one kept
/// earlier stays.
pub fn backup_before_migration(path: &Path, found: u32, current: u32, original: &[u8]) {
    if found >= current {
        return;
    }
    let bak = with_suffix(path, &format!(".format{found}.bak"));
    if !bak.exists() {
        let _ = crate::util::atomic_write(&bak, original);
    }
}

/// Moves a damaged file aside; returns where it went, `None` when it could
/// not be moved. Never over another file: a damaged version of the same
/// file moved aside in the same second keeps its name, and this one gets
/// the next number (`<file>.damaged-<time>-2`, `-3` …), so each version
/// stays.
pub fn quarantine(path: &Path) -> Option<PathBuf> {
    quarantine_at(path, crate::util::now())
}

/// How many damaged versions of one file SAM moves aside in one second
/// before it leaves the file where it is.
const ASIDE_IN_ONE_SECOND: u32 = 100;

/// [`quarantine`] with `time` in the new name.
fn quarantine_at(path: &Path, time: i64) -> Option<PathBuf> {
    for n in 1..=ASIDE_IN_ONE_SECOND {
        let suffix = match n {
            1 => format!(".damaged-{time}"),
            n => format!(".damaged-{time}-{n}"),
        };
        let to = with_suffix(path, &suffix);
        match rename_noreplace(path, &to) {
            Ok(()) => return Some(to),
            // A version moved aside before (or another file) has that name.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Renames `from` to `to` only when nothing is at `to` (not even a link),
/// in one step. Where the file system cannot do that (`renameat2` with
/// `RENAME_NOREPLACE` is missing), SAM looks first and then renames.
pub fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
    };
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: both are valid NUL-terminated paths that live across the
    // call; renameat2 only reads them.
    let r = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            if fs::symlink_metadata(to).is_ok() {
                return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
            }
            fs::rename(from, to)
        }
        _ => Err(e),
    }
}

/// Damaged files moved aside in these folders (non-recursive).
pub fn damaged_files(dirs: &[&Path]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in dirs {
        if let Ok(rd) = fs::read_dir(d) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().contains(".damaged-") {
                    out.push(e.path());
                }
            }
        }
    }
    out.sort();
    out
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SAM refuses to overwrite a file written by a newer SAM and reads files without a format number as format 0.
    #[test]
    fn files_from_a_newer_sam_are_never_overwritten() {
        assert_eq!(of_json(&serde_json::json!({})), 0);
        assert_eq!(of_json(&serde_json::json!({"format": 1})), 1);
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.json");
        fs::write(&f, "{}").unwrap();
        for current in [CURRENT, RECORD] {
            assert!(check_not_newer(&f, current, current).is_ok());
            let e = check_not_newer(&f, current + 1, current).unwrap_err();
            assert!(
                e.downcast_ref::<NewerFormat>().is_some() && e.to_string().contains("newer SAM")
            );
            assert!(
                e.to_string()
                    .contains(&format!("this SAM knows up to {current}")),
                "{e}"
            );
        }
        backup_before_migration(&f, RECORD, RECORD, b"{}");
        assert!(!d.path().join("x.json.format3.bak").exists());
        backup_before_migration(&f, 0, CURRENT, b"{}");
        assert!(d.path().join("x.json.format0.bak").exists());
        let moved = quarantine(&f).unwrap();
        assert!(!f.exists() && moved.exists());
        assert_eq!(damaged_files(&[d.path()]), vec![moved]);
    }

    /// Damaged versions of one file moved aside in the same second all
    /// stay, each under a name of its own, and keep their text; the first
    /// keeps the name `<file>.damaged-<time>`. Before, the second took the
    /// first one's name and replaced it, so a damaged version was lost.
    #[test]
    fn damaged_versions_moved_aside_in_one_second_all_stay() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("appimage-x-1.json");
        let texts = ["{ first", "{ second", "{ third"];
        let mut moved = Vec::new();
        for text in texts {
            fs::write(&f, text).unwrap();
            moved.push(quarantine_at(&f, 1_700_000_000).expect("not moved aside"));
            assert!(!f.exists(), "{text}: left in place");
        }
        let kept: Vec<String> = moved
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect();
        assert_eq!(kept, texts, "a version moved aside before was replaced");
        assert_eq!(
            moved[0],
            d.path().join("appimage-x-1.json.damaged-1700000000")
        );
        assert_eq!(damaged_files(&[d.path()]).len(), texts.len());
    }

    /// The original SAM keeps of a file of an older format is the text it
    /// read and checked, also when another process saved the file again in
    /// between; it is readable by the user only, and one kept earlier stays.
    #[test]
    fn the_kept_original_is_the_text_sam_read() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("appimage-x-1.json");
        let kept = d.path().join("appimage-x-1.json.format2.bak");
        fs::write(&f, r#"{"format": 3, "saved": "meanwhile"}"#).unwrap();
        backup_before_migration(&f, 2, RECORD, br#"{"format": 2, "read": "first"}"#);
        assert_eq!(
            fs::read_to_string(&kept).unwrap(),
            r#"{"format": 2, "read": "first"}"#,
            "the file as saved meanwhile was kept, not the text read"
        );
        assert_eq!(
            fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
            0o600
        );
        backup_before_migration(&f, 2, RECORD, br#"{"format": 2, "read": "later"}"#);
        assert_eq!(
            fs::read_to_string(&kept).unwrap(),
            r#"{"format": 2, "read": "first"}"#,
            "the original kept first was replaced"
        );
    }
}
