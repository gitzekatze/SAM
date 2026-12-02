//! The model's own reading of the computer, with plain `std`.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use sam_core::Paths;

use crate::lists::USER_FOLDERS;

/// What the model knows about the computer: the home, the XDG folders,
/// SAM's own folders and the user folders, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    /// The home as named (`$HOME`), not yet followed.
    pub home: PathBuf,
    /// `XDG_CONFIG_HOME`, or `~/.config` when unset.
    pub xdg_config_home: PathBuf,
    /// `XDG_DATA_HOME`, or `~/.local/share` when unset.
    pub xdg_data_home: PathBuf,
    /// `XDG_STATE_HOME`, or `~/.local/state` when unset.
    pub xdg_state_home: PathBuf,
    /// `XDG_CACHE_HOME`, or `~/.cache` when unset.
    pub xdg_cache_home: PathBuf,
    /// The key folder `GNUPGHOME` and the password folder
    /// `PASSWORD_STORE_DIR` name, where they are set.
    pub key_folders_by_variable: Vec<PathBuf>,
    /// Where this SAM keeps its own folders: settings, data, unpacked apps.
    pub sam_dirs: Vec<PathBuf>,
    /// Each user folder's key and the place `user-dirs.dirs` names for it
    /// (`None` when the file has no usable entry).
    pub user_dirs: Vec<(&'static str, Option<PathBuf>)>,
    /// The folders that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name in this
    /// start's environment (rule C2): hidden by the rules for the folders
    /// named like SAM's, whatever their own name.
    pub switch_folders: Vec<PathBuf>,
    /// SAM's own programs (rule C4), as the caller finds them.
    pub programs: Vec<PathBuf>,
    /// The folder holding SAM's programs beside the running one (rule C4),
    /// as the caller finds it: the names of SAM's programs there are
    /// read-only, also where one is missing. `None`: the caller gives none.
    pub program_folder: Option<PathBuf>,
    /// The runtime folder (`XDG_RUNTIME_DIR`), where programs outside the
    /// sandbox listen; `None` when the caller does not give it. Without it
    /// the model does not judge a place a link outside the home leads to.
    pub runtime_dir: Option<PathBuf>,
    /// SAM's runtime folders, which a link never takes a bind to ("SAM's
    /// runtime folders wherever they are"): `Paths::runtime_root` when it
    /// is set, else `sam` in the runtime folder.
    pub sams_runtime_dirs: Vec<PathBuf>,
}

impl World {
    /// Reads the computer. `xdg_config_home` and `xdg_data_home` are the
    /// environment's values (`None` when unset, empty or relative, which
    /// the XDG rules ignore). SAM's folders come from `paths` with the
    /// default unpack folder; [`World::with_sam_dirs`] sets others.
    pub fn read(
        home: &Path,
        paths: &Paths,
        xdg_config_home: Option<&Path>,
        xdg_data_home: Option<&Path>,
    ) -> World {
        let absolute = |p: Option<&Path>| p.filter(|p| p.is_absolute()).map(Path::to_path_buf);
        let xdg_config_home = absolute(xdg_config_home).unwrap_or_else(|| home.join(".config"));
        let xdg_data_home = absolute(xdg_data_home).unwrap_or_else(|| home.join(".local/share"));
        let text = fs::read_to_string(xdg_config_home.join("user-dirs.dirs")).unwrap_or_default();
        let user_dirs = USER_FOLDERS
            .iter()
            .map(|(key, var, _)| (*key, user_dir(&text, var, home)))
            .collect();
        World {
            home: home.to_path_buf(),
            xdg_config_home,
            xdg_data_home,
            xdg_state_home: home.join(".local/state"),
            xdg_cache_home: home.join(".cache"),
            key_folders_by_variable: Vec::new(),
            sam_dirs: paths.sam_dirs(""),
            user_dirs,
            switch_folders: Vec::new(),
            programs: Vec::new(),
            program_folder: None,
            runtime_dir: None,
            sams_runtime_dirs: paths.runtime_root.iter().cloned().collect(),
        }
    }

    /// The same computer with `XDG_STATE_HOME` and `XDG_CACHE_HOME` set to
    /// `state` and `cache` (`None`: unset, as for [`World::read`]), and
    /// `GNUPGHOME` and `PASSWORD_STORE_DIR` naming `keys`.
    pub fn with_folder_variables(
        mut self,
        state: Option<&Path>,
        cache: Option<&Path>,
        keys: Vec<PathBuf>,
    ) -> World {
        if let Some(s) = state.filter(|p| p.is_absolute()) {
            self.xdg_state_home = s.to_path_buf();
        }
        if let Some(c) = cache.filter(|p| p.is_absolute()) {
            self.xdg_cache_home = c.to_path_buf();
        }
        self.key_folders_by_variable = keys.into_iter().filter(|p| p.is_absolute()).collect();
        self
    }

    /// The same computer with SAM's folders at `dirs` (for a configured
    /// unpack folder: the caller passes `paths.sam_dirs(location)`).
    pub fn with_sam_dirs(mut self, dirs: Vec<PathBuf>) -> World {
        self.sam_dirs = dirs;
        self
    }

    /// The same computer with the folders SAM's folder switches name
    /// (rule C2).
    pub fn with_switch_folders(mut self, folders: Vec<PathBuf>) -> World {
        self.switch_folders = folders;
        self
    }

    /// The same computer with SAM's own programs at `programs` (rule C4).
    pub fn with_programs(mut self, programs: Vec<PathBuf>) -> World {
        self.programs = programs;
        self
    }

    /// The same computer with SAM's programs kept in `folder` (rule C4).
    pub fn with_program_folder(mut self, folder: PathBuf) -> World {
        self.program_folder = Some(folder);
        self
    }

    /// The same computer with its runtime folder at `dir`.
    pub fn with_runtime_dir(mut self, dir: PathBuf) -> World {
        if self.sams_runtime_dirs.is_empty() {
            self.sams_runtime_dirs.push(dir.join("sam"));
        }
        self.runtime_dir = Some(dir);
        self
    }

    /// The same computer with SAM's runtime folders at `dirs`.
    pub fn with_sams_runtime_dirs(mut self, dirs: Vec<PathBuf>) -> World {
        self.sams_runtime_dirs = dirs;
        self
    }

    /// The model's own device and inode of the object `path` names, links
    /// followed; `None` when nothing is there.
    pub fn id(path: &Path) -> Option<(u64, u64)> {
        fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }

    /// The place `user-dirs.dirs` names for the user folder `key`.
    pub fn user_folder(&self, key: &str) -> Option<&Path> {
        self.user_dirs
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, p)| p.as_deref())
    }
}

/// The value of `var` in the text of a `user-dirs.dirs` file, read by the
/// format's own rules: `VAR="$HOME/…"` or `VAR="/…"`, one per line, `#`
/// starts a comment, the last entry counts. Anything else is no entry.
fn user_dir(text: &str, var: &str, home: &Path) -> Option<PathBuf> {
    let mut found = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix(var) else {
            continue;
        };
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.trim();
        let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
            continue;
        };
        found = if value == "$HOME" {
            Some(home.to_path_buf())
        } else if let Some(rel) = value.strip_prefix("$HOME/") {
            Some(home.join(rel))
        } else if value.starts_with('/') {
            Some(PathBuf::from(value))
        } else {
            None
        };
    }
    found
}
