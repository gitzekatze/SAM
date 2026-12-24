// The app's ID and SAM's record of the app.
//
// Each app has a folder of its own, ~/.local/share/sam-core/apps/ID/, which
// holds its permissions.toml, its record.toml, the unpacked app and its
// private home. Today's SAM keeps its apps in ~/.local/share/sam/, so the
// two never read each other's records.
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
//   id = "ID"
//   appimage = "/home/a/Apps/Krita-5.2.6-x86_64.AppImage"
//   x86_32 = false
//   terminal = false
//   own_names = ["org.kde.krita"]
//   fingerprint = { device = 64769, inode = 1234, size = 5678, modified = 1766480000, modified_ns = 0 }
//
// appimage is the AppImage file SAM unpacked, as the person named it, and
// fingerprint that file as SAM copied it, which each start compares it
// with; x86_32 says whether the app's start program is a 32-bit x86
// program, whose 32-bit calls only then pass the syscall filter; terminal,
// whether its desktop entry names it a terminal program, whose own exit
// codes are no failure (run.rs). own_names are the names the app learned to
// own on the session bus (names.rs), the oldest first.

use crate::Error;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// SAM's own folders below the home: its apps, and its state.
pub const DATA: &str = ".local/share/sam-core";
pub const STATE: &str = ".local/state/sam-core";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId(String);

impl AppId {
    // The ID, if it is a safe name; otherwise an error that says why.
    pub fn new(id: &str) -> Result<AppId, Error> {
        let fits = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if id.is_empty() || id.len() > 128 || id.starts_with('-') || !id.chars().all(fits) {
            return Err(Error::Failed(format!(
                "{id:?} is not a safe app ID: it may hold only ASCII letters, digits, \
                 \"-\" and \"_\", at most 128 of them, and may not start with \"-\""
            )));
        }
        Ok(AppId(id.to_owned()))
    }

    // The app's own folder for the home `home`:
    // HOME/.local/share/sam-core/apps/ID.
    pub fn folder(&self, home: &Path) -> PathBuf {
        home.join(DATA).join("apps").join(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// A file as the kernel describes it: its device, inode, size and the time
// its content last changed. Another file in its place, or the same file
// changed, has another fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified: i64,
    pub modified_ns: i64,
}

impl Fingerprint {
    pub fn of(m: &fs::Metadata) -> Fingerprint {
        Fingerprint {
            device: m.dev(),
            inode: m.ino(),
            size: m.size(),
            modified: m.mtime(),
            modified_ns: m.mtime_nsec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: AppId,
    pub appimage: PathBuf,
    pub fingerprint: Fingerprint,
    pub x86_32: bool,
    pub terminal: bool,
    pub own_names: Vec<String>,
}

impl Record {
    // Reads the record of the app `id` from its folder below `home`. It
    // fails when the record is missing, not a regular file of its own (a
    // link is refused), not well formed, in another format, holds an
    // unknown key, or names another ID; the last error says "is not a safe
    // name or does not match the file name; the record is ignored", as
    // today's SAM says it.
    pub fn read(home: &Path, id: &AppId) -> Result<Record, Error> {
        let file = id.folder(home).join("record.toml");
        let at = format!("{file:?}");
        let link = "is a link; SAM reads a record only as a file of its own";
        let text = crate::read_text(&file, false).map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => Error::Failed(format!("{at}: {link}")),
            _ => Error::Failed(format!("{at}: {e}")),
        })?;
        let stored: Stored = crate::format_1(&format!("{at}: the record"), &text)?;
        if stored.id != id.0 {
            return Err(Error::Failed(format!(
                "{at}: the app id {:?} is not a safe name or does not match the file name; the record is ignored",
                stored.id
            )));
        }
        Ok(Record {
            id: id.clone(),
            appimage: stored.appimage,
            fingerprint: stored.fingerprint,
            x86_32: stored.x86_32,
            terminal: stored.terminal,
            own_names: stored.own_names,
        })
    }

    // Writes the record in the folder `folder`, the app's: as a new file
    // beside it, which then takes its name at once, so a start that reads it
    // meanwhile or a computer that stops finds the old record or the new one,
    // whole, and a link already there is replaced, never followed.
    pub fn write(&self, folder: &Path) -> Result<(), Error> {
        let file = folder.join("record.toml");
        let new = folder.join(format!("record.{}", std::process::id()));
        let stored = Stored {
            _format: 1,
            id: self.id.0.clone(),
            appimage: self.appimage.clone(),
            x86_32: self.x86_32,
            terminal: self.terminal,
            own_names: self.own_names.clone(),
            fingerprint: self.fingerprint,
        };
        let fail = |e: &dyn std::fmt::Display| Error::Failed(format!("{file:?}: {e}"));
        let text = toml::to_string(&stored).map_err(|e| fail(&e))?;
        let written = File::create(&new).and_then(|mut out| {
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            fs::rename(&new, &file)
        });
        written.map_err(|e| {
            let _ = fs::remove_file(&new);
            fail(&e)
        })
    }
}

// record.toml as it is stored; format_1 has read its format.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    #[serde(rename = "format")]
    _format: u32,
    id: String,
    appimage: PathBuf,
    x86_32: bool,
    // Missing in a record of a SAM that did not read it yet: that app counts
    // as no terminal program, as it did there, until it is added again.
    #[cfg_attr(not(target_arch = "aarch64"), serde(default))]
    terminal: bool,
    // Missing in a record of a SAM that learned no names yet.
    #[serde(default)]
    own_names: Vec<String>,
    fingerprint: Fingerprint,
}
