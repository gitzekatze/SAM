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
// place is for the place rules to decide (places.rs), at every start.

use crate::Error;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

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

    // What the permissions let the app do, one thing an entry, in plain
    // words, each path escaped, so that no name in it reaches past the
    // terminal or turns the text around. Each switch's words say what the
    // box then gives: the computer's own network (run.rs), X11 (display.rs)
    // and each bus service (dbus.rs). Each field is named here, so none
    // added later can be left out.
    pub fn in_words(&self) -> Vec<String> {
        let Permissions {
            format: _,
            files:
                Files {
                    user_folders,
                    extra_folders,
                    opened_files,
                },
            network: Network { access },
            desktop:
                Desktop {
                    wayland,
                    x11,
                    gpu,
                    sound,
                    dbus,
                    input_method,
                    saved_logins,
                    media_keys,
                    show_in_folder,
                },
            devices: Devices { game_controllers },
            engine: Engine { nested_sandboxes },
        } = self;
        let verb = |access| match access {
            Access::ReadOnly => "read",
            Access::ReadWrite => "read and change",
        };
        let user = user_folders
            .iter()
            .map(|(f, access)| format!("{} your {f:?} folder", verb(*access)));
        let extra = extra_folders
            .iter()
            .map(|e| format!("{} {:?}", verb(e.access), e.path));
        let network = &(*access == NetworkAccess::Full);
        let (show, cards) = match crate::on("debian") {
            true => ("use the graphics cards", "show windows"),
            false => ("show windows", "use the graphics cards"),
        };
        let switches = [
            (opened_files, "read and change files you open with it"),
            (network, "use every network, and services on this computer"),
            (wayland, show),
            (
                x11,
                "read your typing in all X11 apps, capture and control them",
            ),
            (gpu, cards),
            (sound, "play sound and record the microphone"),
            (dbus, "open links, use dialogs, notifications and the tray"),
            (input_method, "use your input method"),
            (
                saved_logins,
                "read and change all passwords in your keyring",
            ),
            (
                media_keys,
                "answer media keys, lock the screen or keep it on",
            ),
            (show_in_folder, "open folders in your file manager"),
            (game_controllers, "use game controllers (no effect yet)"),
            (
                nested_sandboxes,
                "build sandboxes, with more of the kernel in reach",
            ),
        ];
        let on = switches.into_iter().filter(|s| *s.0);
        user.chain(extra).chain(on.map(|s| s.1.into())).collect()
    }
}
