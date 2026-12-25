// The permissions file, format 1: what an app may use. A missing key means
// off, an unknown key is refused, and each inline table may also be
// written as a [section]:
//
//   format = 1
//   files = { user_folders = { documents = "read-write", pictures = "read-only" },
//             extra_folders = [{ path = "/mnt/photos", access = "read-only" }],
//             opened_files = true }
//   network = { access = "none" }      (or "full")
//   desktop = { wayland = true, x11 = false, gpu = true, sound = true, dbus = true,
//               input_method = false, saved_logins = false, media_keys = false,
//               show_in_folder = false }
//   devices = { game_controllers = false }
//   engine = { nested_sandboxes = false }
//
// The file says what the person granted. What the app is then shown of each
// place is for the place rules to decide (places.rs), at every start. How
// risky each grant is, risk.rs says.

use crate::Error;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    // Always 1 once read: parse refuses any other format.
    pub format: u32,
    #[serde(default)]
    pub files: Files,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub desktop: Desktop,
    #[serde(default)]
    pub devices: Devices,
    #[serde(default)]
    pub engine: Engine,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Files {
    pub user_folders: BTreeMap<UserFolder, Access>,
    pub extra_folders: Vec<ExtraFolder>,
    // Whether the app may be handed files to open (`run --open PATH`).
    pub opened_files: bool,
}

// The folders that user-dirs.dirs names (places.rs finds where they are).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserFolder {
    Desktop,
    Documents,
    Downloads,
    Music,
    Pictures,
    Videos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

// A folder the person adds by its path, which is absolute.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraFolder {
    pub path: PathBuf,
    pub access: Access,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Network {
    pub access: NetworkAccess,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkAccess {
    #[default]
    None,
    Full,
}

// `dbus` gives the desktop portals, notifications, the tray and the app's
// own name on the session bus; the four switches after it add input
// methods, the keyring, media keys and "show in folder".
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Desktop {
    pub wayland: bool,
    pub x11: bool,
    pub gpu: bool,
    pub sound: bool,
    pub dbus: bool,
    pub input_method: bool,
    pub saved_logins: bool,
    pub media_keys: bool,
    pub show_in_folder: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Devices {
    pub game_controllers: bool,
}

// `nested_sandboxes` lets the app build its own inner box, as Electron,
// CEF, Qt WebEngine and WebKitGTK do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Engine {
    pub nested_sandboxes: bool,
}

impl Permissions {
    // Reads a permissions file's text. It fails on a format other than 1,
    // on an unknown key or value, naming the line, and on an extra folder
    // whose path is not absolute.
    pub fn parse(text: &str) -> Result<Permissions, Error> {
        let p: Permissions = crate::format_1("the permissions file", text)?;
        if let Some(e) = p.files.extra_folders.iter().find(|e| !e.path.is_absolute()) {
            return Err(Error::Failed(format!(
                "the permissions file names the extra folder {:?}, which is not an absolute path",
                e.path
            )));
        }
        Ok(p)
    }

    // Reads the permissions file `at` once: what it grants, and its text in
    // a memory file, which `at` cannot change any more. An add that reads
    // that file (under /proc/self/fd) stores the very text the person saw
    // and agreed to.
    pub fn once(at: &Path) -> Result<(Permissions, File), Error> {
        let fail = |e| crate::failed(at, e);
        let text = crate::read_text(at, true).map_err(fail)?;
        let mut copy = crate::memory_file(c"sam-permissions").map_err(fail)?;
        copy.write_all(text.as_bytes()).map_err(fail)?;
        Ok((Permissions::parse(&text)?, copy))
    }
}
