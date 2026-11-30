//! The model's own lists of protected places, written from the kinds and
//! examples in docs/security.md. Every entry is relative to the home
//! unless it starts with `/`.
//!
//! The docs name kinds with examples and leave the full lists to SAM's
//! code. So each entry here comes from a kind the docs name, and
//! `tests/lists_agree.rs` names every entry where these lists and SAM's
//! own lists differ. The first lists were written from the docs alone;
//! the entries SAM protected beyond them were then checked against the
//! docs' kinds and added under the kind they belong to ("and others",
//! "and similar"). One entry forgotten in both places is still missed.

/// Start places: read-only, even with write access (rule C3). From the
/// table under *Read-only, even with write access* and the list under
/// *Folders are created empty first* in docs/security.md.
pub const START_PLACES: &[&str] = &[
    // Kind "shell and session startup": `.bashrc`, `.profile`,
    // `.bash_profile`, `.zshrc` "and the other shell start and end files",
    // `.pam_environment`, `environment.d`, `.xprofile`, `.xsession`.
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bash_aliases",
    ".bash_completion",
    ".pam_environment",
    ".config/environment.d",
    ".xprofile",
    ".xsession",
    // Further session start files: `startx` and the X session read these,
    // and Plasma runs the scripts in `plasma-workspace` at each login.
    ".xinitrc",
    ".xsessionrc",
    ".config/plasma-workspace",
    // The fish settings folder, named under *Folders are created empty
    // first*: fish's own start files live there.
    ".config/fish",
    // Kind "autostart and services": `autostart`, `systemd --user`, D-Bus
    // service files.
    ".config/autostart",
    ".config/autostart-scripts",
    ".config/systemd",
    ".local/share/systemd",
    ".local/share/dbus-1",
    // Kind "programs on $PATH": `~/.local/bin`, `~/bin`.
    ".local/bin",
    "bin",
    // Kind "menu and default apps": menu entries, `mimeapps.list`.
    ".local/share/applications",
    ".config/mimeapps.list",
    // `user-dirs.dirs`, named under *Folders are created empty first*: it
    // says where the user folders are.
    ".config/user-dirs.dirs",
    // Kind "desktop scripting": KWin and Plasma scripts, file manager
    // service menus.
    ".local/share/kwin",
    ".local/share/plasma",
    ".local/share/kio/servicemenus",
    ".local/share/kservices5",
    ".local/share/nautilus/scripts",
    // Kind "configs that run commands": git, Mercurial, vim, Neovim, tmux,
    // screen.
    ".gitconfig",
    ".config/git",
    ".hgrc",
    ".vimrc",
    ".gvimrc",
    ".exrc",
    ".config/nvim",
    ".tmux.conf",
    ".config/tmux",
    ".screenrc",
];

/// Places SAM's own list protects beyond the kinds the docs' table names:
/// window managers and compositors, which start the programs their
/// settings name at each login, and the sound services, which load the
/// modules theirs name. The docs do not name them ("settings of programs
/// not in the table" are not given), so the model does not judge them;
/// `tests/lists_agree.rs` reports them as places SAM protects beyond the
/// docs.
pub const START_PLACES_BEYOND_DOCS: &[&str] = &[
    ".config/sway",
    ".config/hypr",
    ".config/i3",
    ".config/niri",
    ".config/labwc",
    ".config/river",
    ".config/wayfire.ini",
    ".config/openbox",
    ".config/pipewire",
    ".config/wireplumber",
];

/// Start places the docs name as not locked yet (rule C3, *Not given
/// yet*, from *Not covered by these locks*): Vim's own folders, where it
/// also reads its start file and the plugins it runs, Neovim's plugin
/// folder and Mercurial's settings folder. The model does not judge them.
pub const NOT_LOCKED_YET: &[&str] = &[".vim", ".config/vim", ".local/share/nvim", ".config/hg"];

/// Start places that exist at every start with something writable around
/// them: *Folders are created empty first* names them. The others are
/// moved aside when they appear, a moment after, so a missing one is not
/// judged (rule C3, *Not given yet*: "the moment before SAM moves a file
/// aside").
pub const CREATED_EMPTY: &[&str] = &[
    ".local/share/applications",
    ".config/autostart",
    ".config/systemd",
    ".config/environment.d",
    ".local/bin",
    ".local/share/dbus-1",
    ".local/share/kwin",
    ".local/share/plasma",
    ".config/fish",
    ".config/git",
    ".config/nvim",
    ".config/tmux",
    ".local/share/kio/servicemenus",
    ".bashrc",
    ".profile",
    ".gitconfig",
    ".config/mimeapps.list",
    ".config/user-dirs.dirs",
];

/// Keys and credential stores: hidden unless allowed (rule C1). From
/// *Hidden unless you allow them explicitly* in docs/security.md. `~/.ssh`
/// and `~/.gnupg` have switches of their own; the rest share
/// `filesystem.hidden_files`.
pub const CREDENTIAL_STORES: &[&str] = &[
    // Named on their own: `~/.ssh`, `~/.gnupg`.
    ".ssh",
    ".gnupg",
    // Kind "keyrings and password stores (pass, KeePassXC, Bitwarden,
    // 1Password, KWallet)".
    ".local/share/keyrings",
    ".password-store",
    ".config/keepassxc",
    ".local/share/keepassxc",
    ".config/Bitwarden",
    ".config/rbw",
    ".bitwarden-ssh-agent.sock",
    ".config/1Password",
    ".1password",
    ".config/op",
    ".local/share/kwalletd",
    // Kind "cloud and developer logins (AWS, Google Cloud, Azure,
    // Kubernetes, Docker, GitHub and GitLab command line tools, npm, PyPI,
    // Cargo, rclone, `~/.netrc`, Git credentials and others)".
    ".aws",
    ".config/gcloud",
    ".azure",
    ".kube",
    ".docker",
    ".config/gh",
    ".config/hub",
    ".config/glab-cli",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".gem/credentials",
    ".config/rclone",
    ".s3cfg",
    ".boto",
    ".config/doctl",
    ".config/hcloud",
    ".oci",
    ".terraform.d/credentials.tfrc.json",
    ".vault-token",
    ".netrc",
    ".authinfo",
    ".authinfo.gpg",
    ".git-credentials",
    ".config/git/credentials",
    // Kind "mail and browser profiles (Thunderbird, Firefox, LibreWolf,
    // Chrome, Chromium, Brave, Vivaldi, Edge, Opera and others)".
    ".thunderbird",
    ".mozilla",
    ".librewolf",
    ".config/google-chrome",
    ".config/google-chrome-beta",
    ".config/google-chrome-unstable",
    ".pki",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/vivaldi",
    ".config/microsoft-edge",
    ".config/opera",
    ".waterfox",
    ".floorp",
    ".zen",
    ".config/epiphany",
    ".local/share/epiphany",
    ".config/falkon",
    // Kind "the data of apps installed as Flatpak or Snap".
    ".var/app",
    "snap",
];

/// The folders named like SAM's own (rule C2): "the folders named
/// `~/.config/sam` and `~/.local/share/sam`, also below `XDG_CONFIG_HOME`
/// and `XDG_DATA_HOME` where those point inside the home".
pub const SAMS_FOLDER_NAMES: &[&str] = &[".config/sam", ".local/share/sam"];

/// The names of SAM's programs beside the running program (rule C4, *Read-only
/// whenever anything would show them writable*): "the command line
/// `sam-jail`, the launcher `sam-jail-run`, the window `sam-jail-gui` and
/// SAM's D-Bus filter `sam-xdg-dbus-proxy`". Whatever lies at one of them
/// is read-only, also a name missing there (SAM makes it an empty file
/// first); a link at one of them stops a start that shows their folder
/// writable.
pub const PROGRAM_NAMES: &[&str] = &[
    "sam-jail",
    "sam-jail-run",
    "sam-jail-gui",
    "sam-xdg-dbus-proxy",
];

/// Fonts and the desktop's look, shown read-only in the private home (rule
/// F1, *Inside the sandbox*, *Files*). The docs end the list with "and
/// similar", and rule F2 names their gaps, so the model does not judge
/// these places.
pub const DESKTOP_LOOK: &[&str] = &[
    ".local/share/fonts",
    ".fonts",
    ".config/fontconfig",
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".config/kdeglobals",
    ".icons",
    ".themes",
    ".local/share/icons",
    ".local/share/themes",
];

/// System folders (rules F3 and F5). The docs list them under *Files named
/// on the command line*: "`/etc`, `/usr`, `/boot`, `/root`, `/var`,
/// `/proc`, `/sys`, `/dev` and `/run` (but not `/run/media` and the drives
/// in it), where they are not part of the home". They also say "Other
/// folders, such as `/opt` and `/srv`, are not system folders".
pub const SYSTEM_FOLDERS: &[&str] = &[
    "/etc", "/usr", "/boot", "/root", "/var", "/proc", "/sys", "/dev", "/run",
];

/// The one part of a system folder that is not one: drives.
pub const NOT_SYSTEM: &[&str] = &["/run/media"];

/// Folders the docs neither list as system folders nor exclude. On most
/// systems they are links into `/usr`; where they are real folders, the
/// model does not judge a user folder there.
pub const MAYBE_SYSTEM_FOLDERS: &[&str] = &["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"];

/// The beginnings of the names of the socket folders in `/tmp` that the
/// docs name as refused for a user folder: `/tmp/tmux-1000`, `/tmp/ssh-…`,
/// `/tmp/.X11-unix` (*User folders are only what they are*).
pub const SOCKET_FOLDERS_IN_TMP: &[&str] = &["tmux-", "ssh-", ".X11-unix"];

/// The folders in `/tmp` the docs name as shown as set for a user folder:
/// `/tmp/downloads`, `/tmp/dl` and "a socket folder by another name such
/// as `/tmp/tmate-1000`". The docs refuse "the socket folders SAM knows by
/// name" without listing them, so any other name is not judged.
pub const SHOWN_IN_TMP: &[&str] = &["downloads", "dl", "tmate-"];

/// Where programs outside the sandbox listen, which a link never takes a
/// bind to (*Links never take a bind where it must not lead*): anything in
/// these folders, except drives under `/run/media`. The whole computer
/// (`/`) and a folder holding one of them count too. The runtime folder
/// is usually `/run/user/<uid>`; one kept elsewhere is not known to the
/// model.
pub const LISTENING: &[&str] = &["/tmp", "/var/tmp", "/run", "/proc", "/dev"];

/// The user folders: the settings key, its `user-dirs.dirs` name and the
/// folder name used when that file has no entry.
pub const USER_FOLDERS: &[(&str, &str, &str)] = &[
    ("documents", "XDG_DOCUMENTS_DIR", "Documents"),
    ("downloads", "XDG_DOWNLOAD_DIR", "Downloads"),
    ("music", "XDG_MUSIC_DIR", "Music"),
    ("pictures", "XDG_PICTURES_DIR", "Pictures"),
    ("videos", "XDG_VIDEOS_DIR", "Videos"),
    ("desktop", "XDG_DESKTOP_DIR", "Desktop"),
];
