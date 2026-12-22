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

use crate::Error;
use serde::Deserialize;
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: AppId,
}

impl Record {
    // Reads the record of the app `id` from its folder below `home`. It
    // fails when the record is missing, not a regular file of its own (a
    // link is refused), not well formed, in another format, holds an
    // unknown key, or names another ID; the last error says "is not a safe
    // name or does not match the file name; the record is ignored", as
    // today's SAM says it. Writing records comes with adding apps.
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
        Ok(Record { id: id.clone() })
    }
}

// record.toml as it is stored; format_1 has read its format.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    #[serde(rename = "format")]
    _format: u32,
    id: String,
}
