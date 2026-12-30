// The app's ID and SAM's record of the app.
//
// Each app has a folder of its own, ~/.local/share/sam-jail/apps/ID/, which
// holds its permissions.toml, its record.toml, the unpacked app, its icon, if
// it has one that SAM takes, and its private home. The earlier SAM kept its
// apps in ~/.local/share/sam/, so the two never read each other's records.
//
// The ID names that folder, so it may hold only ASCII letters, digits, "-"
// and "_", at most 128 of them, and may not start with "-": no "/", no
// ".." and no hidden name, so no ID climbs out of SAM's apps folder or
// names a folder SAM does not own. A record is read only for the folder
// it lies in, and its own ID must be that folder's name, so a record
// changed outside SAM cannot point SAM at another folder.
//
// record.toml, format 1:
//
//   format = 1
//   check = "6f1e…"
//   id = "ID"
//   appimage = "/home/a/Apps/Krita-5.2.6-x86_64.AppImage"
//   x86_32 = false
//   terminal = false
//   own_names = ["org.kde.krita"]
//   granted = ["/home/a/Pictures", "/mnt/photos"]
//   name = "Krita"
//   fingerprint = { device = 64769, inode = 1234, size = 5678,
//                   changed = 1766480000, changed_ns = 0, sha256 = "9a02…" }
//
// appimage is the AppImage file SAM unpacked, as the person named it, and
// fingerprint that file, with the SHA-256 of the copy SAM unpacked, which
// each start compares it with; where the size and the content fit but
// another number does not, the start stores the new numbers (run.rs).
// x86_32 says whether the app's start program is a 32-bit x86 program,
// whose 32-bit calls only then pass the syscall filter; terminal, whether
// its desktop entry names it a terminal program, whose own exit codes are
// no failure (run.rs). own_names are the names the app learned to own on
// the session bus (names.rs), the oldest first. granted is where each
// granted folder led, links followed, when the person granted or last
// confirmed it: the user folders, then the extra folders, as
// Judged::granted gives them. While one leads elsewhere, the app does not
// start (run.rs). name is what the app calls itself, cleaned, or the name of
// its file (intake.rs, prepare()): the app's own words, which may be another
// app's name; one that was changed outside SAM is shown and cleaned before it
// is confirmed (run::review). It is empty in a record from before SAM kept
// it, which stays as good as it was; such an app has no name but its ID until
// it is added again. `adding = true` stands above the fingerprint only while
// an add takes a changed AppImage for the app, and after one that was
// stopped: the app may be half the old one and half the new one, so it does
// not start (run.rs) until an add of the same AppImage has ended well
// (intake.rs, renew()). `removed = true` stands there from when the person
// removed the app and kept what it saved (run::remove): the program is gone, or
// goes with the next remove, and the app does not start until an add gives it an
// AppImage again. A SAM from before this field knows no such record: it calls
// that app broken.
//
// proposed, which stands below the name, is the permissions text that SAM
// proposed for the AppImage as it was added last (propose.rs), whatever the
// person made of it, so that the app's page can say where the two differ
// (apps.rs). SAM keeps no facts of the app from which it could work that out
// anew. It is the text, not its values, or the check of every record would no
// longer fit once SAM knows another permission. It grants nothing.
//
// changed holds the keys of the settings that the person changed and that are not
// as SAM proposed, or that they changed while SAM had no proposal (apps::marks). It
// grants nothing either, and only tells on the app's page what is the person's own
// choice. A SAM from before this field calls an app with such a record broken, but
// loses nothing of it.
//
// check is the SHA-256 of the record's other fields and the exact text of
// permissions.toml: whatever writes the record seals both files with it
// (write()). Where it does not fit, something other than SAM changed one of
// them, and the app does not start until the person has looked at its
// settings (run::review); nor does one whose record has no check, which a
// SAM wrote that knew none yet. This finds accidents, scripts and damaged
// disks; a program of the same account that aims at SAM can compute the
// check too. A start takes the permissions from the very text that was
// checked and never reads the file again (kept()). Another app's names
// (names.rs) go by the record alone (read()), also a changed one, as long as
// it can be read: were it left out there, another app could learn its name. A
// remove goes by the ID and needs no record (intake::remove).

use crate::permissions::Permissions;
use crate::{failed, quoted, replace, Error};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// SAM's own folders, named like its program: below the home its data, with the
// folder of its apps, that of the links to the places where it looks for
// AppImages too (apps.rs) and that of the person's presets (presets.rs), and its
// state, and in the runtime folder the starts that run, with the apps' locks
// (run.rs). No app may see them (places.rs), so each name stands here alone.
pub const DATA: &str = ".local/share/sam-jail";
pub const APPS: &str = ".local/share/sam-jail/apps";
pub const SEARCHED: &str = ".local/share/sam-jail/searched";
pub const PRESETS: &str = ".local/share/sam-jail/presets";
pub const STATE: &str = ".local/state/sam-jail";
pub const STARTS: &str = "sam-jail";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId(String);

impl AppId {
    // The ID, if it is a safe name; otherwise an error that says why.
    pub fn new(id: &str) -> Result<AppId, Error> {
        let fits = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if id.is_empty() || id.len() > 128 || id.starts_with('-') || !id.chars().all(fits) {
            return Err(Error::Failed(format!(
                "{} is not a safe app ID: it may hold only ASCII letters, digits, \
                 \"-\" and \"_\", at most 128 of them, and may not start with \"-\"",
                quoted(id)
            )));
        }
        Ok(AppId(id.to_owned()))
    }

    // The ID `id` of an app that SAM has below `home`, by its folder alone.
    pub fn there(home: &Path, id: &str) -> Result<AppId, Error> {
        let id = AppId::new(id)?;
        match id.folder(home).exists() {
            true => Ok(id),
            false => Err(Error::Failed(format!("SAM has no app {}", id.0))),
        }
    }

    // The app's own folder for the home `home`:
    // HOME/.local/share/sam-jail/apps/ID.
    pub fn folder(&self, home: &Path) -> PathBuf {
        home.join(APPS).join(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// A file's numbers, as the kernel gives them, and the SHA-256 of its
// content, as sha256sum prints it. The numbers are its device, its inode, its
// size and the time of its last change (ctime), whether of its content or of
// anything else about it: on most file systems no program can set that time
// back, as it can the time of the last change to the content (mtime). On FAT
// the two are one value, so a program that may write there can; exFAT stores
// only the second, which is both once the drive is connected again. An
// unchanged file may have other numbers all the same: after a restart, the
// kernel may give another device to a file system on btrfs, and another
// inode to a file on FAT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub changed: i64,
    pub changed_ns: i64,
    pub sha256: String,
}

impl Fingerprint {
    // The numbers alone, without the content.
    pub fn of(m: &fs::Metadata) -> Fingerprint {
        Fingerprint {
            device: m.dev(),
            inode: m.ino(),
            size: m.size(),
            changed: m.ctime(),
            changed_ns: m.ctime_nsec(),
            sha256: String::new(),
        }
    }
}

// `bytes` as hexadecimal digits, two for each.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: AppId,
    pub appimage: PathBuf,
    pub fingerprint: Fingerprint,
    pub x86_32: bool,
    pub terminal: bool,
    pub own_names: Vec<String>,
    pub granted: Vec<String>,
    pub name: String,
    pub adding: bool,
    pub proposed: String,
    pub changed: BTreeSet<String>,
    pub removed: bool,
}

// The ID of each app below `home`, by its folder alone.
pub fn ids(home: &Path) -> impl Iterator<Item = AppId> {
    let apps = fs::read_dir(home.join(APPS));
    let apps = apps.into_iter().flatten().flatten();
    let apps = apps.filter(|a| a.path().is_dir());
    apps.filter_map(|a| AppId::new(a.file_name().to_str()?).ok())
}

// The record of each of them that can be read (Record::read).
pub fn all(home: &Path) -> impl Iterator<Item = Record> + '_ {
    ids(home).filter_map(|a| Record::read(home, &a).ok())
}

impl Record {
    // Reads the record of the app `id` from its folder below `home`. It
    // fails when the record is missing, not a regular file of its own (a
    // link is refused), not well formed, in another format, holds an
    // unknown key, or names another ID; the last error says "is not a safe
    // name or does not match the file name; the record is ignored". It does
    // not look at the check.
    pub fn read(home: &Path, id: &AppId) -> Result<Record, Error> {
        Ok(Record::stored(home, id)?.0)
    }

    // The same, and the check the record holds.
    fn stored(home: &Path, id: &AppId) -> Result<(Record, String), Error> {
        let file = id.folder(home).join("record.toml");
        let at = quoted(&file);
        let link = "is a link; SAM reads a record only as a file of its own";
        let text = crate::read_text(&file, false).map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => Error::Failed(format!("{at}: {link}")),
            _ => Error::Failed(format!("{at}: {e}")),
        })?;
        let stored: Stored = crate::format_1(&format!("{at}: the record"), &text)?;
        if stored.id != id.0 {
            return Err(Error::Failed(format!(
                "{at}: the app id {} is not a safe name or does not match the file name; the record is ignored",
                quoted(stored.id)
            )));
        }
        let record = Record {
            id: id.clone(),
            appimage: stored.appimage,
            fingerprint: stored.fingerprint,
            x86_32: stored.x86_32,
            terminal: stored.terminal,
            own_names: stored.own_names,
            granted: stored.granted,
            name: stored.name,
            adding: stored.adding,
            proposed: stored.proposed,
            changed: stored.changed,
            removed: stored.removed,
        };
        Ok((record, stored.check))
    }

    // What SAM keeps of the app `id`, each file read once: its record, its
    // permissions, and their text, which the check covers. With `checked`
    // it fails with the answer "review" (Error::Declined), where the check
    // does not fit, and without it the record then comes without its places
    // `granted`, which prove nothing and may belong to other grants, and
    // without what SAM `proposed` and the person `changed`, which somebody else
    // may have written. Each error names its file, and for an app that is there,
    // what to do.
    pub fn kept(
        home: &Path,
        id: &AppId,
        checked: bool,
    ) -> Result<(Record, Permissions, String), Error> {
        let folder = id.folder(home);
        let file = folder.join("permissions.toml");
        let kept = Record::stored(home, id).and_then(|(record, check)| {
            let text = crate::read_text(&file, false).map_err(|e| failed(&file, e))?;
            Ok((
                record,
                check,
                Permissions::parse(&text).map_err(|e| failed(&file, e))?,
                text,
            ))
        });
        let (mut record, check, permissions, text) = kept.map_err(|e| match folder.exists() {
            true => Error::Failed(format!(
                "SAM cannot read what it stored of this app: {e}. Put this right, or remove the \
                 app, or add its AppImage again under another path, as a new app"
            )),
            false => e,
        })?;
        if record.sealed(&text)?.check != check {
            if checked {
                let id = id.as_str();
                let why = format!(
                    "The settings of {id} were changed outside SAM (by a script, another program or \
                     a damaged file). SAM does not start the app until you have looked at them: open \
                     the app in SAM and confirm its settings, or run `sam-jail review {id}`."
                );
                let answer = "review";
                return Err(Error::Declined { answer, why });
            }
            record.granted.clear();
            record.proposed.clear();
            record.changed.clear();
        }
        Ok((record, permissions, text))
    }

    // Changes the record of the app `id` by `change`, as it is stored now:
    // one change at a time, with the app's folder locked, so that of two
    // starts at once neither undoes the other's, and none where the check
    // does not fit, as that would seal a change made outside SAM. It waits 5
    // seconds for that lock, as its start still holds the app's.
    pub fn update(home: &Path, id: &AppId, change: impl FnOnce(&mut Record)) -> Result<(), Error> {
        let folder = id.folder(home);
        let held = File::open(&folder).map_err(|e| failed(&folder, e))?;
        let mut tries = 0..500;
        while held.try_lock().is_err() {
            tries
                .next()
                .ok_or_else(|| failed(&folder, "SAM cannot lock it"))?;
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (mut record, _, permissions) = Record::kept(home, id, true)?;
        change(&mut record);
        record.write(&folder, &permissions)
    }

    // The record as it is stored beside a permissions file with the text
    // `permissions`, with its check: over the fields as JSON, whose form
    // does not depend on how a later toml writes them, and which holds no
    // zero byte, so nothing moves unseen from one to the other. No field of
    // Stored or Fingerprint may change its place, its name or its form, and
    // one added later is left out while it says nothing
    // (skip_serializing_if), or every record from before would look changed.
    pub(crate) fn sealed(&self, permissions: &str) -> Result<Stored, Error> {
        let mut stored = Stored {
            _format: 1,
            check: String::new(),
            id: self.id.0.clone(),
            appimage: self.appimage.clone(),
            x86_32: self.x86_32,
            terminal: self.terminal,
            own_names: self.own_names.clone(),
            granted: self.granted.clone(),
            name: self.name.clone(),
            adding: self.adding,
            proposed: self.proposed.clone(),
            changed: self.changed.clone(),
            removed: self.removed,
            fingerprint: self.fingerprint.clone(),
        };
        let fields = serde_json::to_string(&stored).map_err(|e| Error::Failed(e.to_string()))?;
        stored.check = hex(&Sha256::digest(format!("{fields}\0{permissions}")));
        Ok(stored)
    }

    // Writes the record in the folder `folder`, the app's, sealed with the
    // text `permissions` of its permissions file (replace()).
    pub fn write(&self, folder: &Path, permissions: &str) -> Result<(), Error> {
        let file = folder.join("record.toml");
        let text = toml::to_string(&self.sealed(permissions)?).map_err(|e| failed(&file, e))?;
        replace(&file, &text)
    }
}

// record.toml as it is stored; format_1 has read its format.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stored {
    #[serde(rename = "format")]
    _format: u32,
    // Missing in a record of a SAM that knew no check yet: it fits nothing.
    #[serde(default)]
    pub(crate) check: String,
    id: String,
    appimage: PathBuf,
    x86_32: bool,
    // Missing in a record of a SAM that did not read it yet: that app counts
    // as no terminal program, as it did there, until it is added again.
    #[serde(default)]
    terminal: bool,
    // Missing in a record of a SAM that learned no names yet.
    #[serde(default)]
    own_names: Vec<String>,
    // Missing in a record of a SAM that did not keep it yet, and of an app
    // with no granted folder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    granted: Vec<String>,
    // Missing in a record of a SAM that did not keep it yet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    // Missing in a record of a SAM that did not keep it yet, where SAM could not
    // look at the app's programs, and after a review of changed settings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    proposed: String,
    // Missing in a record of a SAM that did not keep it yet, and where the person
    // changed nothing.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    changed: BTreeSet<String>,
    // Each missing unless it is true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    adding: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
    fingerprint: Fingerprint,
}
