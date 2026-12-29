// The permissions file, format 1: what an app may use. A missing key means
// off, an unknown key is refused, and each inline table may also be
// written as a [section]:
//
//   format = 1
//   files = { user_folders = { documents = "read-write", pictures = "read-only" },
//             extra_folders = [{ path = "/mnt/photos", access = "read-only" }],
//             opened_files = "read-write", all_of_usr = false }
//   network = { access = "none" }      (or "full")
//   desktop = { wayland = true, x11 = false, gpu = true, sound = true, dbus = true,
//               links_unasked = false, input_method = false, saved_logins = false,
//               media_keys = false, show_in_folder = false, screen_sharing = false,
//               ssh_agent = false }
//   devices = { game_controllers = false, camera = false }
//   engine = { nested_sandboxes = false }
//
// opened_files is "read-only", "read-write", true, which says "read-write",
// or false, which is off.
//
// The file says what the person granted. What the app is then shown of each
// place is for the place rules to decide (places.rs), at every start. How
// risky each grant is, risk.rs says. SAM writes such a text itself where it
// proposes permissions (propose.rs).

use crate::{quoted, Error};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Files {
    pub user_folders: BTreeMap<UserFolder, Access>,
    pub extra_folders: Vec<ExtraFolder>,
    // What the app may do with files handed to it to open (`run --open
    // PATH`); none where it may be handed none.
    #[serde(deserialize_with = "level")]
    pub opened_files: Option<Access>,
    // Whether the app sees /usr whole, read-only, and not only the parts that
    // every box shows (boxes.rs).
    pub all_of_usr: bool,
}

// The level of opened_files, which was a switch at first: on is read and
// change, as it always was.
fn level<'de, D: Deserializer<'de>>(value: D) -> Result<Option<Access>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected true, false, read-only or read-write")]
    enum Stated {
        Switch(bool),
        Level(Access),
    }
    Ok(match Stated::deserialize(value)? {
        Stated::Switch(on) => on.then_some(Access::ReadWrite),
        Stated::Level(access) => Some(access),
    })
}

// The folders that user-dirs.dirs names (places.rs finds where they are).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UserFolder {
    Desktop,
    Documents,
    Downloads,
    Music,
    Pictures,
    Videos,
}

// The stricter access comes first (places::judge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

// A folder the person adds by its path, which is absolute.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraFolder {
    pub path: PathBuf,
    pub access: Access,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Network {
    pub access: NetworkAccess,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkAccess {
    #[default]
    None,
    Full,
}

// `dbus` gives the desktop portals, notifications, the tray, links and files
// opened through SAM, which asks, and the app's own name on the session bus.
// `links_unasked` lets it open them without a question, also by the link
// portal itself, and gives nothing without `dbus`. The four switches after it
// add input methods, the keyring, media keys and "show in folder".
// `screen_sharing` adds the desktop's portal for that, and gives nothing
// without `dbus` either. `ssh_agent` gives the socket of the program that uses
// the person's SSH keys for others (run.rs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Desktop {
    pub wayland: bool,
    pub x11: bool,
    pub gpu: bool,
    pub sound: bool,
    pub dbus: bool,
    pub links_unasked: bool,
    pub input_method: bool,
    pub saved_logins: bool,
    pub media_keys: bool,
    pub show_in_folder: bool,
    pub screen_sharing: bool,
    pub ssh_agent: bool,
}

// `camera` gives the cameras themselves (cameras.rs) and, with the desktop's
// `dbus`, the desktop's portal for them (dbus.rs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Devices {
    pub game_controllers: bool,
    pub camera: bool,
}

// `nested_sandboxes` lets the app build its own inner box, as Electron,
// CEF, Qt WebEngine and WebKitGTK do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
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
                "the permissions file names the extra folder {}, which is not an absolute path",
                quoted(&e.path)
            )));
        }
        Ok(p)
    }
}
