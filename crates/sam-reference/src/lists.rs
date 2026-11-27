//! The model's own lists of protected places, written from the kinds and
//! examples in docs/security.md. Every entry is relative to the home.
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
    // Window managers and compositors start the programs their settings
    // name at each login.
    ".config/sway",
    ".config/hypr",
    ".config/i3",
    ".config/niri",
    ".config/labwc",
    ".config/river",
    ".config/wayfire.ini",
    ".config/openbox",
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
    // The sound services start the programs and modules their settings
    // name.
    ".config/pipewire",
    ".config/wireplumber",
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
    ".vim",
    ".config/nvim",
    ".tmux.conf",
    ".config/tmux",
    ".screenrc",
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

/// Fonts and the desktop's look, shown read-only in the private home (rule
/// F1, *Inside the sandbox*, *Files*). The docs end the list with "and
/// similar", so the model does not judge these places yet (RM-5).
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

/// Folders of the system (rule F3: a user folder set to "a system folder"
/// is not shown). The docs give no list; these are the folders no person
/// keeps their own files in.
pub const SYSTEM_FOLDERS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/run",
    "/sbin", "/sys", "/usr",
];

/// Folders the docs leave open for rule F3: they may or may not count as
/// "a system folder", so a user folder there is not judged.
pub const MAYBE_SYSTEM_FOLDERS: &[&str] = &["/opt", "/root", "/srv", "/var"];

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
