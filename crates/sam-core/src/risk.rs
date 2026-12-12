//! Risk scoring.

use serde::{Deserialize, Serialize};

use crate::permissions::*;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    #[default]
    Low,
    Medium,
    High,
    Dangerous,
}

impl RiskLevel {
    pub fn weight(self) -> u32 {
        match self {
            RiskLevel::Low => 1,
            RiskLevel::Medium => 5,
            RiskLevel::High => 15,
            RiskLevel::Dangerous => 35,
        }
    }
    /// The words people see, in the window and on the command line alike,
    /// translated: each level has its own words. Medium says "Some access"
    /// and no longer "Harmless" like Low: sound, the GPU or a shared folder
    /// are ordinary grants, but they are access, and calling them harmless
    /// said less than SAM knows (owner decision 17 of 2026-11-23). When SAM
    /// asks first does not depend on these words: it still asks from High
    /// on ([`new_risks`]).
    pub fn words(self) -> String {
        match self {
            RiskLevel::Low => crate::i18n::tr("Harmless"),
            RiskLevel::Medium => crate::i18n::tr("Some access"),
            RiskLevel::High => crate::i18n::tr("Think twice"),
            RiskLevel::Dangerous => crate::i18n::tr("Dangerous"),
        }
    }
    /// Whether `name` names this level: the internal name (`low`, `high`, …)
    /// or the words people see (`harmless`, `some-access`, `think-twice`,
    /// `dangerous`; a space or `_` works like `-`). `harmless` names Low
    /// only (owner decision 17 of 2026-11-23).
    pub fn is_named(self, name: &str) -> bool {
        let n = name.trim().to_lowercase().replace([' ', '_'], "-");
        n == self.label().to_lowercase()
            || match self {
                RiskLevel::Low => n == "harmless",
                RiskLevel::Medium => n == "some-access",
                RiskLevel::High => n == "think-twice",
                RiskLevel::Dangerous => false,
            }
    }
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Low => "Low",
            RiskLevel::Medium => "Medium",
            RiskLevel::High => "High",
            RiskLevel::Dangerous => "Dangerous",
        }
    }
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RiskItem {
    pub key: String,
    pub title: String,
    pub level: RiskLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct RiskAssessment {
    /// Highest individual risk.
    pub level: RiskLevel,
    /// Sum of item weights, capped at 100. Kept for scripts; not shown,
    /// because a number next to the level is easily misread.
    pub score: u32,
    pub items: Vec<RiskItem>,
}

impl RiskAssessment {
    /// The permissions that set `level` (the riskiest ones). Empty for low
    /// risk, where only harmless basics are granted.
    pub fn deciding(&self) -> Vec<&RiskItem> {
        if self.level == RiskLevel::Low {
            return Vec::new();
        }
        self.items
            .iter()
            .filter(|i| i.level == self.level && !i.key.starts_with("baseline."))
            .collect()
    }

    /// Why the level is what it is: "Network", "Network +2", or "" for low.
    pub fn reason(&self) -> String {
        let d = self.deciding();
        match d.len() {
            0 => String::new(),
            1 => d[0].title.clone(),
            n => format!("{} +{}", d[0].title, n - 1),
        }
    }
}

fn item(items: &mut Vec<RiskItem>, key: &str, title: &str, level: RiskLevel) {
    items.push(RiskItem {
        key: key.into(),
        title: crate::i18n::tr(title),
        level,
    });
}

/// The rating of the whole home at the access `home_access`: read-only is
/// Think twice, read and write Dangerous. The risk list and the whole
/// home's warning ([`crate::warnings`]) both take it from here, so the two
/// never disagree.
pub fn whole_home_level(home_access: Access) -> RiskLevel {
    if home_access == Access::Rw {
        RiskLevel::Dangerous
    } else {
        RiskLevel::High
    }
}

/// What `after` adds that is rated Think twice or Dangerous and `before`
/// did not have (at that level): the one rule for when a change asks first,
/// in the window, the Permission Manager, the command line and presets
/// (audit G-F2, G-F11, D-M9: each decided differently, and the window did
/// not ask at all when its permission list failed to load).
///
/// An item is the same as before when its key, title and level are: the
/// titles of list entries name the entry ("Socket …", "Calls …"). The raw
/// Bubblewrap arguments are one item whatever they say, so a change of
/// them is new as well (review F7: `--setenv A 1` accepted once let
/// `--bind / /` through without a question).
pub fn new_risks(before: &PermissionSet, after: &PermissionSet) -> Vec<RiskItem> {
    let had = assess(before).items;
    let same_args = before.advanced.extra_bwrap_args == after.advanced.extra_bwrap_args;
    assess(after)
        .items
        .into_iter()
        .filter(|i| {
            waits_for_yes(i.level, false, false)
                && ((i.key == "advanced.extra_bwrap_args" && !same_args)
                    || !had
                        .iter()
                        .any(|b| b.key == i.key && b.title == i.title && b.level >= i.level))
        })
        .collect()
}

/// Whether a change waits for a yes: one rated Think twice or Dangerous
/// (`level`: the highest of its label and what it adds, as
/// [`new_risks`] finds it), one that turns on compatibility mode, whose
/// whole session bus is a way out (audit D-H5), or one suggested by what
/// the app printed, which the app controls (audit U-M2). The rule behind
/// the gate's refusals of settings, compatibility mode, hints and repair
/// steps (`sam_runner::gate`) and the window's questions before them;
/// turning a protection off for every app is judged by
/// `Config::protections_turned_off` instead.
pub fn waits_for_yes(level: RiskLevel, turns_on_compat: bool, from_app_output: bool) -> bool {
    level >= RiskLevel::High || turns_on_compat || from_app_output
}

/// Whether a passed-through variable usually holds a secret or a way in
/// (a token, a key, a password, an agent or bus address).
fn secret_variable(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    [
        "TOKEN",
        "KEY",
        "SECRET",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "COOKIE",
        "SESSION",
        "SSH_",
        "GPG",
        "DBUS",
        "XAUTHORITY",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// Score a permission set.
pub fn assess(p: &PermissionSet) -> RiskAssessment {
    let mut items = Vec::new();

    // Baseline resources every sandbox gets.
    item(
        &mut items,
        "baseline.fonts",
        "Fonts (read-only)",
        RiskLevel::Low,
    );
    item(
        &mut items,
        "baseline.locale",
        "Locale and timezone (read-only)",
        RiskLevel::Low,
    );
    item(
        &mut items,
        "baseline.icons",
        "Icons and themes (read-only)",
        RiskLevel::Low,
    );

    let fs = &p.filesystem;
    if fs.home {
        let lvl = whole_home_level(fs.home_access);
        let t = if fs.home_access == Access::Rw {
            crate::i18n::n_("Whole home, with hidden settings")
        } else {
            crate::i18n::n_("Whole home, with hidden settings (read-only)")
        };
        item(&mut items, "filesystem.home", t, lvl);
        if fs.ssh {
            item(
                &mut items,
                "filesystem.ssh",
                "SSH keys",
                RiskLevel::Dangerous,
            );
        }
        if fs.gnupg {
            item(
                &mut items,
                "filesystem.gnupg",
                "GnuPG keys",
                RiskLevel::Dangerous,
            );
        }
        if fs.hidden_files {
            item(
                &mut items,
                "filesystem.hidden_files",
                "Sensitive dotfiles",
                RiskLevel::Dangerous,
            );
        }
    }
    // "Your files": Think twice at either access, never Dangerous on its
    // own. Read-only, the app reads every personal file, also secrets kept
    // in project folders, and a leak cannot be undone, so it asks once;
    // read and write, it is as an extra writable folder, while the hidden
    // settings and password files are not there at all.
    if fs.files.is_granted() {
        let t = if fs.files == Access::Rw {
            crate::i18n::n_("Your files (read & write)")
        } else {
            crate::i18n::n_("Your files (read-only)")
        };
        item(&mut items, "filesystem.files", t, RiskLevel::High);
    }
    for key in XDG_DIR_KEYS {
        match fs.xdg_access(key) {
            Access::None => {}
            // The switch's title and option words ("Desktop folder (read & write)").
            Access::Ro => item(
                &mut items,
                &format!("filesystem.{key}"),
                &format!("{} (read-only)", switch_title(key)),
                RiskLevel::Low,
            ),
            Access::Rw => item(
                &mut items,
                &format!("filesystem.{key}"),
                &format!("{} (read & write)", switch_title(key)),
                RiskLevel::Medium,
            ),
        }
    }
    for path in &fs.custom_read {
        item(
            &mut items,
            "filesystem.custom_read",
            &format!("Read {path}"),
            path_risk(path, false),
        );
    }
    for path in &fs.custom_write {
        item(
            &mut items,
            "filesystem.custom_write",
            &format!("Write {path}"),
            path_risk(path, true),
        );
    }

    match p.network.mode {
        NetworkMode::Full => item(&mut items, "network.mode", "Full network", RiskLevel::High),
        NetworkMode::Localhost => item(
            &mut items,
            "network.mode",
            "This computer only",
            RiskLevel::Low,
        ),
        NetworkMode::None => {}
    }

    if p.devices.gpu {
        item(
            &mut items,
            "devices.gpu",
            "GPU acceleration",
            RiskLevel::Medium,
        );
    }
    if p.devices.webcam {
        item(&mut items, "devices.webcam", "Webcam", RiskLevel::High);
    }
    if p.devices.gamepads && !p.devices.input {
        item(
            &mut items,
            "devices.gamepads",
            "Game controllers",
            RiskLevel::Medium,
        );
    }
    if p.devices.input {
        item(
            &mut items,
            "devices.input",
            "All input devices",
            RiskLevel::Dangerous,
        );
    }
    if p.devices.usb {
        item(&mut items, "devices.usb", "Raw USB", RiskLevel::Dangerous);
    }
    if p.devices.bluetooth {
        item(
            &mut items,
            "devices.bluetooth",
            "Bluetooth",
            RiskLevel::Dangerous,
        );
    }
    if p.audio.enabled {
        item(&mut items, "audio.enabled", "Sound", RiskLevel::Medium);
    }
    if p.display.wayland && p.display.wayland_privileged {
        item(
            &mut items,
            "display.wayland_privileged",
            "Privileged Wayland protocols",
            RiskLevel::High,
        );
    }
    if p.audio.pipewire {
        item(
            &mut items,
            "audio.pipewire",
            "Direct PipeWire access",
            RiskLevel::High,
        );
    }
    if p.audio.direct {
        item(
            &mut items,
            "audio.direct",
            "Sound without SAM's relay",
            RiskLevel::Dangerous,
        );
    }
    if p.audio.alsa_raw {
        item(
            &mut items,
            "audio.alsa_raw",
            "Raw ALSA devices",
            RiskLevel::High,
        );
    }
    if p.display.wayland {
        item(&mut items, "display.wayland", "Wayland", RiskLevel::Low);
    }
    if p.integrations.keyring {
        item(
            &mut items,
            "integrations.keyring",
            "Passwords & keyring",
            RiskLevel::High,
        );
    }
    if p.integrations.media_controls {
        item(
            &mut items,
            "integrations.media_controls",
            "Media controls",
            RiskLevel::Low,
        );
    }
    if p.integrations.screen_sharing {
        item(
            &mut items,
            "integrations.screen_sharing",
            "Screen sharing",
            RiskLevel::Medium,
        );
    }
    if p.integrations.input_method {
        item(
            &mut items,
            "integrations.input_method",
            "Input method",
            RiskLevel::Low,
        );
    }
    if p.integrations.file_manager {
        item(
            &mut items,
            "integrations.file_manager",
            "Open the file manager",
            RiskLevel::Low,
        );
    }
    if p.advanced.writable_appdir {
        item(
            &mut items,
            "advanced.writable_appdir",
            "Writable app folder",
            RiskLevel::Low,
        );
    }
    if p.display.x11 {
        item(&mut items, "display.x11", "X11 / XWayland", RiskLevel::High);
    }
    match p.dbus.session.mode {
        DbusMode::None => {}
        DbusMode::Filtered => item(
            &mut items,
            "dbus.session.mode",
            "Session bus: filtered",
            RiskLevel::Low,
        ),
        // The full bus includes org.freedesktop.systemd1, which can start
        // programs outside the sandbox: as dangerous as allowing that name.
        DbusMode::Full => item(
            &mut items,
            "dbus.session.mode",
            "Session bus: full access",
            RiskLevel::Dangerous,
        ),
    }
    // A service that hands out stored passwords counts as the keyring
    // switch does, whichever way it is reached (review F2: in the list of
    // allowed names it counted for nothing, so nothing asked first).
    for name in &p.dbus.session.allow {
        let level = if crate::permissions::dangerous_bus_name(name).is_some() {
            RiskLevel::Dangerous
        } else if crate::permissions::secret_bus_name(name) {
            RiskLevel::High
        } else {
            continue;
        };
        item(
            &mut items,
            "dbus.session.allow",
            &format!("Session service {name}"),
            level,
        );
    }
    if p.dbus.session.mode == DbusMode::Filtered {
        // Method and signal rules (`NAME=[METHOD][@PATH]`) reach a service
        // the app may not talk to otherwise: a call to systemd's is a way
        // out (audit D-H2: they counted for nothing).
        let service = |rule: &str| rule.split(['=', '@']).next().unwrap_or("").to_string();
        for rule in &p.dbus.session.calls {
            let level = if crate::permissions::dangerous_bus_name(&service(rule)).is_some() {
                RiskLevel::Dangerous
            } else {
                RiskLevel::High
            };
            item(
                &mut items,
                "dbus.session.calls",
                &format!("Calls {rule}"),
                level,
            );
        }
        for rule in &p.dbus.session.broadcasts {
            let level = if crate::permissions::dangerous_bus_name(&service(rule)).is_some() {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            item(
                &mut items,
                "dbus.session.broadcasts",
                &format!("Hears {rule}"),
                level,
            );
        }
        for name in &p.dbus.session.own {
            let level = if crate::permissions::dangerous_bus_name(name).is_some() {
                RiskLevel::Dangerous
            } else {
                RiskLevel::Medium
            };
            item(
                &mut items,
                "dbus.session.own",
                &format!("Owns {name}"),
                level,
            );
        }
    }
    match p.dbus.system.mode {
        DbusMode::None => {}
        DbusMode::Filtered => {} // not possible for the system bus (loads as none)
        DbusMode::Full => item(
            &mut items,
            "dbus.system.mode",
            "System bus: full access",
            RiskLevel::Dangerous,
        ),
    }
    // The agent decrypts, signs and logs in as you with your unlocked
    // keys (owner decision 11 of 2026-11-23).
    if p.sockets.ssh_agent {
        item(
            &mut items,
            "sockets.ssh_agent",
            "SSH agent",
            RiskLevel::Dangerous,
        );
    }
    if p.sockets.cups {
        item(&mut items, "sockets.cups", "Printing", RiskLevel::Low);
    }
    for s in &p.sockets.custom {
        let level = if crate::permissions::dangerous_socket(s).is_some() {
            RiskLevel::Dangerous
        } else {
            RiskLevel::High
        };
        item(&mut items, "sockets.custom", &format!("Socket {s}"), level);
    }
    if p.advanced.host_runtime == HostRuntime::Full {
        item(
            &mut items,
            "advanced.host_runtime",
            "All of /usr",
            RiskLevel::Medium,
        );
    }
    // Raw arguments can undo any part of the sandbox (`--bind / /`,
    // `--share-net`): audit D-M9.
    if !p.advanced.extra_bwrap_args.is_empty() {
        item(
            &mut items,
            "advanced.extra_bwrap_args",
            "Raw Bubblewrap arguments",
            RiskLevel::Dangerous,
        );
    }
    // Settings that take a protection away count too (audit D-H4, U-M10:
    // an app with the syscall filter off still read "Harmless").
    if !p.advanced.seccomp_baseline {
        item(
            &mut items,
            "advanced.seccomp_baseline",
            "Syscall filter off",
            RiskLevel::High,
        );
    }
    if p.advanced.landlock == Some(false) {
        item(
            &mut items,
            "advanced.landlock",
            "Landlock off",
            RiskLevel::High,
        );
    }
    if p.advanced.allow_userns {
        item(
            &mut items,
            "advanced.allow_userns",
            "Nested namespaces (more of the kernel within reach)",
            RiskLevel::Medium,
        );
    }
    for v in &p.environment.passthrough {
        let level = if secret_variable(v) {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        };
        item(
            &mut items,
            "environment.passthrough",
            &format!("Passes on {v}"),
            level,
        );
    }
    for port in &p.network.host_ports {
        item(
            &mut items,
            "network.host_ports",
            &format!("Reaches port {port} on this computer"),
            RiskLevel::High,
        );
    }
    for port in &p.network.app_ports {
        item(
            &mut items,
            "network.app_ports",
            &format!("Its port {port}, open to this computer"),
            RiskLevel::Low,
        );
    }
    // Together worse than apart: what the app can read, it can send with
    // the network (audit U-M10: full home and full network read the same as
    // the network alone). Not "your files": it shows no hidden entry at the
    // top of the home, key folder or password file (a setting kept in a
    // visible folder it reads like any file there), so with the network it stays Think
    // twice, which the network alone already is.
    let reads_secrets = fs.home
        || fs.ssh
        || fs.gnupg
        || p.sockets.ssh_agent
        // An extra socket that is a key agent (GnuPG's, an SSH agent) hands
        // out the same keys (owner decision 11 of 2026-11-23).
        || p.sockets.custom.iter().any(|s| crate::permissions::key_agent_socket(s))
        || p.integrations.keyring
        || p.dbus
            .session
            .allow
            .iter()
            .any(|n| crate::permissions::secret_bus_name(n))
        // A function rule reaches the password store as well
        // (`org.freedesktop.secrets=*`).
        || (p.dbus.session.mode == DbusMode::Filtered
            && p.dbus.session.calls.iter().any(|r| {
                crate::permissions::secret_bus_name(r.split(['=', '@']).next().unwrap_or(""))
            }));
    if p.network.mode == NetworkMode::Full && reads_secrets {
        item(
            &mut items,
            "combination.read_and_send",
            "Can send what it reads: your home, keys or passwords, with the network",
            RiskLevel::Dangerous,
        );
    }

    let level = items.iter().map(|i| i.level).max().unwrap_or_default();
    let score = items
        .iter()
        .filter(|i| !i.key.starts_with("baseline."))
        .map(|i| i.level.weight())
        .sum::<u32>()
        .min(100);
    RiskAssessment {
        level,
        score,
        items,
    }
}

/// The title of a personal folder's switch (`desktop` → "Desktop folder").
fn switch_title(folder: &str) -> String {
    let key = format!("filesystem.{folder}");
    crate::permissions::permission_catalog()
        .into_iter()
        .find(|i| i.key == key)
        .map(|i| i.title.to_string())
        .unwrap_or_else(|| folder.to_string())
}

/// Paths that must never be granted casually.
pub const SENSITIVE_PATHS: &[&str] = &[
    "/",
    "/etc",
    "/usr",
    "/boot",
    "/root",
    "/var",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "~",
    "~/.ssh",
    "~/.gnupg",
    "~/.config",
    "~/.local",
    "~/.local/share",
    "~/.bashrc",
    "~/.zshrc",
    "~/.profile",
    "~/.config/autostart",
    "~/.config/systemd",
    "~/.password-store",
    "~/.local/share/keyrings",
    "~/.mozilla",
    "~/.aws",
    "~/.kube",
    "~/.docker",
    "~/.config/sam",
    "~/.local/share/sam",
    "~/.local/share/applications",
];

pub fn is_sensitive_path(path: &str) -> bool {
    is_sensitive_path_in(path, &crate::util::home_dir())
}

/// Whether `p` is `/run/media` or lies in it: drives mounted there are
/// user files, not system ones, although they lie in `/run`. One rule for
/// [`is_system_folder`] and [`is_sensitive_path_in`].
fn on_run_media(p: &std::path::Path) -> bool {
    p.starts_with("/run/media")
}

/// Whether the absolute path `p` is or lies inside a system folder: the
/// entries of [`SENSITIVE_PATHS`] that start with `/`, except `/` itself
/// (`/etc`, `/usr`, `/boot`, `/root`, `/var`, `/proc`, `/sys`, `/dev` and
/// `/run`), but not `/run/media` and the drives in it. `/opt`, `/srv`,
/// `/mnt`, `/media`, `/nix` and `/home` are not system folders. Text only:
/// the caller decides which form of a path it asks about (as written,
/// where it leads, a link on its way).
pub fn is_system_folder(p: &std::path::Path) -> bool {
    !on_run_media(p)
        && SENSITIVE_PATHS
            .iter()
            .filter(|s| s.starts_with('/') && **s != "/")
            .any(|s| p.starts_with(s))
}

/// [`is_sensitive_path`] for the home folder `home`: the system folders,
/// the home itself and every folder that holds it, its key folders and
/// credential stores, and the places that make the computer run something
/// (start files, menu entries, SAM's own settings; the same lists the
/// sandbox locks, so a grant of `~/.bash_profile` is as dangerous as one of
/// `~/.bashrc`; audit D-M3). Compared as the path is reached: `.`, `..` and
/// repeated `/` count for nothing, so `/.` is `/` and `~/..` the folder
/// above the home (review F1: they were rated as harmless text). A
/// relative path is sensitive: what it names depends on where SAM was
/// started. Drives under `/run/media` are user files, not system ones.
pub fn is_sensitive_path_in(path: &str, home: &std::path::Path) -> bool {
    let home_abs = lexical_path(&home.to_string_lossy());
    let abs = lexical_path(&expand_home_text(path, &home_abs));
    if !abs.starts_with('/') {
        return true;
    }
    if home_abs == abs || home_abs.starts_with(&format!("{}/", abs.trim_end_matches('/'))) {
        return true;
    }
    let norm = normalize_display_path(path, home);
    if on_run_media(std::path::Path::new(&norm)) {
        return false;
    }
    let home_places = crate::places::PROTECTED_RO
        .iter()
        .chain(crate::places::SENSITIVE_DOTFILES)
        .map(|p| format!("~/{p}"));
    SENSITIVE_PATHS
        .iter()
        .map(|s| s.to_string())
        .chain(home_places)
        .any(|s| {
            let s = normalize_display_path(&s, home);
            norm == s || (s != "/" && s != "~" && norm.starts_with(&format!("{s}/")))
        })
}

/// Folders in `/tmp` where programs outside the sandbox listen: terminal
/// multiplexers, SSH connections and agents, the X server, editors, and
/// the session bus and sound server where they keep their socket in
/// `/tmp` (`dbus-launch` without systemd, PulseAudio without a runtime
/// folder).
const SOCKET_FOLDERS_IN_TMP: &[&str] = &[
    "tmux-",
    "ssh-",
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    "emacs",
    "dbus-",
    "pulse-",
];

/// Whether a folder grant of `path` shows the places in `/tmp` where
/// programs outside the sandbox listen. Connecting to them needs no write
/// access, so even a read-only grant hands them over: `tmux -S
/// /tmp/tmux-1000/default new-window …` runs a command outside the
/// sandbox (review SB-3). Only folder grants count: a file in `/tmp`
/// opened with the app shows no socket.
pub fn shows_host_sockets(path: &str) -> bool {
    shows_host_sockets_in(path, &crate::util::home_dir())
}

/// [`shows_host_sockets`] with `~` and `$HOME` standing for `home`.
pub fn shows_host_sockets_in(path: &str, home: &std::path::Path) -> bool {
    let abs = grant_lexical(path, home);
    match abs.strip_prefix("/tmp") {
        Some("") => true,
        Some(rest) => rest.strip_prefix('/').is_some_and(|first| {
            let first = first.split('/').next().unwrap_or("");
            SOCKET_FOLDERS_IN_TMP.iter().any(|s| first.starts_with(s))
        }),
        None => false,
    }
}

/// Whether a folder grant of `path` is dangerous by its name: a sensitive
/// path, a folder where outside programs listen, or a path with `..`. The
/// sandbox mounts a grant where its links lead, and `..` after a link goes
/// back from where the link leads, not from where it is written, so the
/// text alone cannot tell where such a grant ends up (review F1).
pub fn is_dangerous_grant(path: &str) -> bool {
    is_sensitive_path(path) || shows_host_sockets(path) || path.trim().split('/').any(|c| c == "..")
}

/// A folder grant `path` as the kernel reaches it when no link is on the
/// way, with `~` and `$HOME` standing for `home`: `/tmp/`, `//tmp` and
/// `/var/../tmp` all are `/tmp`.
pub(crate) fn grant_lexical(path: &str, home: &std::path::Path) -> String {
    lexical_path(&expand_home_text(
        path,
        &lexical_path(&home.to_string_lossy()),
    ))
}

/// A folder grant `path` with a leading `~` or `$HOME` written out as
/// `home`, otherwise as written.
pub(crate) fn grant_expanded(path: &str, home: &std::path::Path) -> String {
    expand_home_text(path, &lexical_path(&home.to_string_lossy()))
}

/// `p` with a leading `~` or `$HOME` written out as `home`.
fn expand_home_text(p: &str, home: &str) -> String {
    let t = p.trim();
    if t == "~" || t == "$HOME" {
        return home.to_string();
    }
    match t.strip_prefix("~/").or_else(|| t.strip_prefix("$HOME/")) {
        Some(rest) => format!("{}/{rest}", home.trim_end_matches('/')),
        None => t.to_string(),
    }
}

/// An absolute path as the kernel reaches it when no link is on the way:
/// without `.`, repeated `/` and trailing `/`, with `..` taking back the
/// folder before it (never above `/`). A relative path comes back
/// unchanged, without a trailing `/`.
fn lexical_path(p: &str) -> String {
    let p = p.trim();
    if !p.starts_with('/') {
        return p.trim_end_matches('/').to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

fn normalize_display_path(p: &str, home: &std::path::Path) -> String {
    let home_s = lexical_path(&home.to_string_lossy());
    let t = p.trim();
    if t.is_empty() {
        return "/".into();
    }
    let p = lexical_path(&expand_home_text(t, &home_s));
    if home_s == "/" {
        return p;
    }
    if p == home_s {
        return "~".into();
    }
    if let Some(rest) = p.strip_prefix(&format!("{home_s}/")) {
        return format!("~/{rest}");
    }
    p
}

fn path_risk(path: &str, write: bool) -> RiskLevel {
    grant_risk_in(path, write, &crate::util::home_dir())
}

/// How SAM rates an extra folder `path`, writable with `write`, in the
/// home `home`: the one rule for every place that rates such a grant, the
/// risk words and the app page's warnings. Dangerous where
/// [`is_dangerous_grant`] says so by its name, except a read-only grant
/// that only reads a start place ([`reads_only_a_start_place`]), which is
/// Think twice (reading a start file cannot make anything run, and the
/// whole home read-only, which reads every
/// start file, is Think twice too; a higher word on the narrow grant would
/// push people to the wide one). Otherwise Think twice when writable and
/// Some access when read-only.
pub fn grant_risk_in(path: &str, write: bool, home: &std::path::Path) -> RiskLevel {
    grant_risk_with(path, write, home, &|| rules_of_this_computer(home))
}

/// The rules of "your files" for the home `home` as this program's
/// environment sets the folder variables, which a start reads too when it
/// probes the computer ([`crate::host::FolderVars::from_env`]): the rating
/// asks outside a start, in the window or on the command line.
fn rules_of_this_computer(home: &std::path::Path) -> crate::places::TopRules {
    crate::places::TopRules::with_vars(
        home,
        &sams_own_folders(home),
        &crate::host::FolderVars::from_env(),
    )
}

/// [`grant_risk_in`] with the rules of "your files" for the home that
/// `rules` gives, asked only for a read-only grant named as dangerous.
fn grant_risk_with(
    path: &str,
    write: bool,
    home: &std::path::Path,
    rules: &dyn Fn() -> crate::places::TopRules,
) -> RiskLevel {
    let dangerous = is_sensitive_path_in(path, home)
        || shows_host_sockets_in(path, home)
        || path.trim().split('/').any(|c| c == "..");
    if dangerous && (write || !reads_only_a_start_place_with(path, home, &rules())) {
        RiskLevel::Dangerous
    } else if dangerous || write {
        RiskLevel::High
    } else {
        RiskLevel::Medium
    }
}

/// Whether the extra folder `path`, granted read-only in the home `home`,
/// only reads a start place, which cannot make anything run: it is or lies
/// in a start place (`~/.gitconfig`, `~/.config/fish`, `~/bin`; the list
/// SAM locks, also where `XDG_CONFIG_HOME` and `XDG_DATA_HOME` put it,
/// [`crate::places::protected_places`]), and neither as written nor where
/// its links lead now is it, does it hold or does it lie in a password
/// file or folder, a key folder (`~/.ssh`, `~/.gnupg`) or SAM's own
/// folders; it is not the home or a folder above it, not a system folder
/// and not a place where programs outside the sandbox listen, and has no
/// `..`. `~/.config/git` holds Git's password file and stays Dangerous.
/// The secrets are the ones "your files" keeps out
/// ([`crate::places::TopRules::touches_secrets`]): also the stores under an
/// `XDG_CONFIG_HOME` outside the home (`~/.gitconfig` kept as a link to
/// `/data/cfg/gh/hosts.yml`), the key and password folders `GNUPGHOME` and
/// `PASSWORD_STORE_DIR` name, every link on their way, and SAM's own
/// folders with its unpack folder.
pub fn reads_only_a_start_place(path: &str, home: &std::path::Path) -> bool {
    reads_only_a_start_place_with(path, home, &rules_of_this_computer(home))
}

/// SAM's own folders as this SAM keeps them (its settings, its data and
/// its unpack folder, [`crate::Paths::sam_dirs`]), the folders its folder
/// switches name, and the start places named like SAM's folders, for the
/// rating of a grant, which knows no start.
fn sams_own_folders(home: &std::path::Path) -> Vec<std::path::PathBuf> {
    let paths = crate::Paths::from_env();
    let location = crate::config::Config::load(&paths)
        .map(|c| c.extraction.location)
        .unwrap_or_default();
    sams_own_folders_with(home, &location)
}

/// [`sams_own_folders`] with the unpack folder `location` as SAM's
/// settings name it (config `extraction.location`, empty for the
/// default), for a caller that already knows it: it reads no settings
/// file.
pub(crate) fn sams_own_folders_with(
    home: &std::path::Path,
    location: &str,
) -> Vec<std::path::PathBuf> {
    let paths = crate::Paths::from_env();
    let mut out = paths.sam_dirs(location);
    out.extend(crate::paths::folders_named_by_switches());
    out.extend(
        crate::places::protected_places(home)
            .iter()
            .filter(|s| crate::places::is_sams_name(s))
            .map(|s| home.join(s)),
    );
    out
}

/// [`reads_only_a_start_place`] with the rules of "your files" `rules`.
fn reads_only_a_start_place_with(
    path: &str,
    home: &std::path::Path,
    rules: &crate::places::TopRules,
) -> bool {
    if path.trim().split('/').any(|c| c == "..") || shows_host_sockets_in(path, home) {
        return false;
    }
    let expanded = std::path::PathBuf::from(grant_expanded(path, home));
    let way = crate::places::follow(&expanded);
    let forms = [
        expanded.clone(),
        way.leads.clone(),
        crate::places::resolve(&expanded),
    ];
    if rules.touches_secrets(&forms) {
        return false;
    }
    let written = normalize_display_path(path, home);
    let leads = normalize_display_path(&way.leads.to_string_lossy(), home);
    let starts = crate::places::protected_places(home);
    let secrets: Vec<String> = crate::places::sensitive_places(home)
        .into_iter()
        .chain([".ssh".to_string(), ".gnupg".to_string()])
        .chain(
            starts
                .iter()
                .filter(|s| crate::places::is_sams_name(s))
                .cloned(),
        )
        .collect();
    let switched: Vec<String> = crate::paths::folders_named_by_switches()
        .iter()
        .map(|d| normalize_display_path(&d.to_string_lossy(), home))
        .collect();
    let in_place = |rel: &str, s: &str| rel == s || rel.starts_with(&format!("{s}/"));
    let touches = |rel: &str, s: &str| in_place(rel, s) || s.starts_with(&format!("{rel}/"));
    // Neither is, holds nor lies in a password file, key folder or SAM's
    // folders; in the home but not the home itself, or else outside every
    // system folder and place where programs listen.
    let clear = |norm: &str| {
        let secret = match norm.strip_prefix("~/") {
            Some(rel) => secrets.iter().any(|s| touches(rel, s)),
            None => norm == "~" || is_sensitive_path_in(norm, home),
        };
        !secret && !shows_host_sockets_in(norm, home) && !switched.iter().any(|s| touches(norm, s))
    };
    written
        .strip_prefix("~/")
        .is_some_and(|rel| starts.iter().any(|s| in_place(rel, s)))
        && clear(&written)
        && clear(&leads)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every switch says the same risk word in the window (its catalogue
    /// entry) as in the risk assessment that decides the badges and which
    /// changes ask first (audit D-M12: raw ALSA was "Think twice" in one and
    /// "Dangerous" in the other, so the window did not ask).
    #[test]
    fn every_switch_has_one_risk_word() {
        use crate::permissions::{permission_catalog, PermissionSet};
        let mut differ = Vec::new();
        for i in permission_catalog() {
            let mut p = PermissionSet::strict_gui();
            p.dbus.session.mode = DbusMode::Filtered;
            let had: Vec<String> = assess(&p)
                .items
                .iter()
                .filter(|x| x.key == i.key)
                .map(|x| x.title.clone())
                .collect();
            // A folder list gets a folder: "true" would be a relative
            // path, which is rated Dangerous (where it leads depends on
            // where SAM was started).
            // A choice gets its widest value, a map an entry (review F8:
            // a key that could not be set was skipped, which hid that the
            // function and signal rules could not be set while empty).
            let value = match i.key {
                "filesystem.custom_read" | "filesystem.custom_write" => "/srv/data",
                "network.mode"
                | "dbus.session.mode"
                | "dbus.system.mode"
                | "advanced.host_runtime" => "full",
                "environment.set" => r#"{"A":"1"}"#,
                _ => "true",
            };
            p.set_key(i.key, value)
                .unwrap_or_else(|e| panic!("{}: {e:#}", i.key));
            let got = assess(&p)
                .items
                .into_iter()
                .filter(|x| x.key == i.key && !had.contains(&x.title))
                .map(|x| x.level)
                .max();
            if let Some(level) = got {
                if level != i.risk {
                    differ.push(format!(
                        "{}: window {:?}, assessment {level:?}",
                        i.key, i.risk
                    ));
                }
            }
        }
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// Single functions and signals of a service count in the risk word: a
    /// function of a service that can act outside the sandbox is
    /// Dangerous, any other function Think twice, a signal Harmless
    /// (audit D-H2: they counted for nothing).
    #[test]
    fn function_and_signal_rules_count_in_the_risk_word() {
        let mut p = PermissionSet::strict_gui();
        p.dbus.session.mode = DbusMode::Filtered;
        let base = assess(&p).level;
        p.dbus.session.calls = vec![
            "org.freedesktop.systemd1=org.freedesktop.systemd1.Manager.StartTransientUnit".into(),
        ];
        assert_eq!(assess(&p).level, RiskLevel::Dangerous);
        p.dbus.session.calls = vec!["org.example.Service=org.example.Iface.Method".into()];
        assert_eq!(assess(&p).level.max(base), RiskLevel::High.max(base));
        assert!(assess(&p)
            .items
            .iter()
            .any(|i| i.key == "dbus.session.calls"));
        p.dbus.session.calls.clear();
        p.dbus.session.broadcasts = vec!["org.example.Service=org.example.Iface.Changed".into()];
        assert!(assess(&p)
            .items
            .iter()
            .any(|i| i.key == "dbus.session.broadcasts"));
        assert!(assess(&p).level <= RiskLevel::Medium.max(base));
    }

    /// The command line and the window name risk with the same words, and
    /// the command line's filter understands both names. Medium has words
    /// of its own since owner decision 17 of 2026-11-23 (it read "Harmless"
    /// like Low before, and `harmless` selected both), so the test now
    /// checks four words; its name stays as it was.
    #[test]
    fn risk_has_the_same_three_words_everywhere() {
        assert_eq!(RiskLevel::Low.words(), "Harmless");
        assert_eq!(RiskLevel::Medium.words(), "Some access");
        assert_eq!(RiskLevel::High.words(), "Think twice");
        assert_eq!(RiskLevel::Dangerous.words(), "Dangerous");
        assert!(RiskLevel::High.is_named("think twice") && RiskLevel::High.is_named("high"));
        assert!(!RiskLevel::Medium.is_named("harmless") && !RiskLevel::High.is_named("harmless"));
    }

    /// Each of the four levels has words of its own, and each word names
    /// exactly its level: `harmless` selects only Low, `some-access` (or
    /// "some access") only Medium (owner decision 17 of 2026-11-23).
    #[test]
    fn each_risk_level_has_words_of_its_own() {
        let all = [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Dangerous,
        ];
        let words: std::collections::BTreeSet<String> = all.iter().map(|l| l.words()).collect();
        assert_eq!(words.len(), all.len(), "{words:?}");
        for (name, level) in [
            ("harmless", RiskLevel::Low),
            ("Harmless", RiskLevel::Low),
            ("low", RiskLevel::Low),
            ("some-access", RiskLevel::Medium),
            ("some access", RiskLevel::Medium),
            ("Some_Access", RiskLevel::Medium),
            ("medium", RiskLevel::Medium),
            ("think-twice", RiskLevel::High),
            ("high", RiskLevel::High),
            ("dangerous", RiskLevel::Dangerous),
        ] {
            for l in all {
                assert_eq!(l.is_named(name), l == level, "{name:?} names {l:?}?");
            }
        }
        // Each level's own words name it, whatever their case.
        for l in all {
            assert!(l.is_named(&l.words()), "{l:?}");
        }
    }

    /// The one ask rule: a change asks when it adds something rated Think
    /// twice or Dangerous that was not there, or raises it; taking a risk
    /// away, keeping it, or adding something harmless does not ask
    /// (audit G-F2).
    #[test]
    fn only_new_or_higher_serious_risks_ask() {
        let mut before = PermissionSet::strict_gui();
        before.dbus.session.mode = DbusMode::Filtered;
        assert!(
            new_risks(&before, &before).is_empty(),
            "no change asks nothing"
        );
        let mut after = before.clone();
        after.devices.webcam = true;
        let added = new_risks(&before, &after);
        assert_eq!(added.len(), 1, "{added:#?}");
        assert_eq!(added[0].level, RiskLevel::High);
        assert!(
            new_risks(&after, &before).is_empty(),
            "taking it away does not ask"
        );
        assert!(
            new_risks(&after, &after).is_empty(),
            "keeping it does not ask"
        );
        let mut gpu = before.clone();
        gpu.devices.gpu = true;
        assert!(
            new_risks(&before, &gpu).is_empty(),
            "a harmless change does not ask"
        );
        // Raising the same switch asks again: read-only home to writable.
        let mut ro = before.clone();
        ro.filesystem.home = true;
        ro.filesystem.home_access = Access::Ro;
        let mut rw = ro.clone();
        rw.filesystem.home_access = Access::Rw;
        assert!(new_risks(&ro, &rw)
            .iter()
            .any(|i| i.level == RiskLevel::Dangerous));
        // A new item of a switch that already had one asks too: a second
        // secret passed through is a new secret.
        let mut one = before.clone();
        one.environment.passthrough = vec!["GITHUB_TOKEN".into()];
        let mut two = one.clone();
        two.environment
            .passthrough
            .push("AWS_SECRET_ACCESS_KEY".into());
        let added = new_risks(&one, &two);
        assert_eq!(added.len(), 1, "{added:#?}");
        assert!(added[0].title.contains("AWS_SECRET_ACCESS_KEY"));
        // Other raw Bubblewrap arguments ask again: accepted once for
        // `--setenv A 1`, they let `--bind / /` through (review F7), and
        // taking one of several away can undo a protection the others
        // gave (`--remount-ro /` after a bind).
        let mut args = before.clone();
        args.advanced.extra_bwrap_args = vec!["--setenv".into(), "A".into(), "1".into()];
        let mut bind = args.clone();
        bind.advanced.extra_bwrap_args = vec!["--bind".into(), "/".into(), "/".into()];
        let added = new_risks(&args, &bind);
        assert_eq!(added.len(), 1, "{added:#?}");
        assert_eq!(added[0].key, "advanced.extra_bwrap_args");
        assert_eq!(added[0].level, RiskLevel::Dangerous);
        let mut both = bind.clone();
        both.advanced
            .extra_bwrap_args
            .extend(["--remount-ro".to_string(), "/".to_string()]);
        assert_eq!(new_risks(&both, &bind).len(), 1, "taking one away asks");
        assert!(new_risks(&bind, &bind).is_empty(), "the same ones do not");
        assert!(
            new_risks(&bind, &before).is_empty(),
            "taking all away does not"
        );
    }

    /// The one rule for a yes: Think twice and Dangerous wait for one,
    /// Some access and Harmless do not; compatibility mode and a change
    /// from what the app printed wait for one whatever their level (audit
    /// D-H5, U-M2). `new_risks` names exactly what waits by this rule.
    #[test]
    fn a_change_waits_for_a_yes_by_one_rule() {
        use RiskLevel::*;
        for (level, waits) in [
            (Low, false),
            (Medium, false),
            (High, true),
            (Dangerous, true),
        ] {
            assert_eq!(waits_for_yes(level, false, false), waits, "{level:?}");
            assert!(waits_for_yes(level, true, false), "compat at {level:?}");
            assert!(waits_for_yes(level, false, true), "app output at {level:?}");
        }
        let before = PermissionSet::strict_gui();
        let mut after = before.clone();
        after.devices.gpu = true;
        after.devices.webcam = true;
        after.display.x11 = true;
        let added = new_risks(&before, &after);
        assert!(!added.is_empty());
        for i in &added {
            assert!(waits_for_yes(i.level, false, false), "{i:?}");
        }
        assert!(added.iter().all(|i| i.key != "devices.gpu"), "{added:?}");
    }

    /// Settings that take a protection away count in the risk word, and a
    /// secret passed through counts more than an ordinary variable (audit
    /// D-H4).
    #[test]
    fn switching_a_protection_off_counts() {
        let mut base = PermissionSet::strict_gui();
        base.dbus.session.mode = DbusMode::Filtered;
        let level_of = |p: &PermissionSet, key: &str| {
            assess(p)
                .items
                .into_iter()
                .filter(|i| i.key == key)
                .map(|i| i.level)
                .max()
        };
        let mut p = base.clone();
        p.advanced.seccomp_baseline = false;
        assert_eq!(
            level_of(&p, "advanced.seccomp_baseline"),
            Some(RiskLevel::High)
        );
        let mut p = base.clone();
        p.advanced.landlock = Some(false);
        assert_eq!(level_of(&p, "advanced.landlock"), Some(RiskLevel::High));
        let mut p = base.clone();
        p.advanced.extra_bwrap_args = vec!["--bind".into(), "/".into(), "/".into()];
        assert_eq!(
            level_of(&p, "advanced.extra_bwrap_args"),
            Some(RiskLevel::Dangerous)
        );
        let mut p = base.clone();
        p.environment.passthrough = vec!["LANG".into()];
        assert_eq!(
            level_of(&p, "environment.passthrough"),
            Some(RiskLevel::Medium)
        );
        p.environment.passthrough = vec!["GITHUB_TOKEN".into()];
        assert_eq!(
            level_of(&p, "environment.passthrough"),
            Some(RiskLevel::High)
        );
        let mut p = base.clone();
        p.network.host_ports = vec!["5432".into()];
        assert_eq!(level_of(&p, "network.host_ports"), Some(RiskLevel::High));
    }

    /// The network together with your home, keys or passwords is Dangerous:
    /// each alone is Think twice, but together the app can send what it
    /// reads (audit U-M10).
    #[test]
    fn reading_and_sending_together_is_dangerous() {
        let mut p = PermissionSet::strict_gui();
        p.dbus.session.mode = DbusMode::Filtered;
        p.network.mode = NetworkMode::Full;
        let combo = |p: &PermissionSet| {
            assess(p)
                .items
                .iter()
                .any(|i| i.key == "combination.read_and_send" && i.level == RiskLevel::Dangerous)
        };
        assert!(!combo(&p), "the network alone");
        let mut home = p.clone();
        home.filesystem.home = true;
        home.filesystem.home_access = Access::Ro;
        assert!(combo(&home), "network and the home, even read-only");
        let mut keys = p.clone();
        keys.filesystem.ssh = true;
        assert!(combo(&keys), "network and SSH keys");
        let mut gpg = p.clone();
        gpg.filesystem.gnupg = true;
        assert!(combo(&gpg), "network and GnuPG keys");
        let mut agent = p.clone();
        agent.sockets.ssh_agent = true;
        assert!(combo(&agent), "network and the SSH agent");
        let mut keyring = p.clone();
        keyring.integrations.keyring = true;
        assert!(combo(&keyring), "network and the keyring");
        let mut offline = home.clone();
        offline.network.mode = NetworkMode::None;
        assert!(!combo(&offline), "the home without the network");
    }

    /// The full session bus reaches systemd, which can start programs
    /// outside the sandbox, so it is rated like allowing systemd by name.
    #[test]
    fn the_full_session_bus_is_rated_dangerous() {
        let mut p = PermissionSet::default();
        p.dbus.session.mode = DbusMode::Full;
        let full = assess(&p);
        assert_eq!(full.level, RiskLevel::Dangerous);
        p.dbus.session.mode = DbusMode::Filtered;
        p.dbus.session.allow = vec!["org.freedesktop.systemd1".into()];
        assert_eq!(assess(&p).level, full.level, "the same as systemd by name");
    }

    /// SAM's strictest window profile counts as low risk.
    #[test]
    fn the_strictest_window_profile_is_low_risk() {
        let a = assess(&PermissionSet::strict_gui());
        assert_eq!(a.level, RiskLevel::Low);
    }

    /// The whole home counts as dangerous, and as think twice when it is
    /// read-only; its name says which, so a writable home never reads as a
    /// read-only one.
    #[test]
    fn full_home_is_dangerous() {
        let home = |p: &PermissionSet| {
            let a = assess(p);
            let i = a.items.iter().find(|i| i.key == "filesystem.home").unwrap();
            (i.title.clone(), i.level, a.level)
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        assert_eq!(
            home(&p),
            (
                "Whole home, with hidden settings".into(),
                RiskLevel::Dangerous,
                RiskLevel::Dangerous
            )
        );
        p.filesystem.home_access = Access::Ro;
        assert_eq!(
            home(&p),
            (
                "Whole home, with hidden settings (read-only)".into(),
                RiskLevel::High,
                RiskLevel::High
            )
        );
    }

    /// The reason given for a risk word names exactly the permissions at
    /// that level: the riskiest ones, never the milder ones next to them and
    /// never the basics every sandbox gets; low risk names none.
    #[test]
    fn the_reason_names_exactly_the_riskiest_permissions() {
        let deciding = |p: &PermissionSet| -> Vec<String> {
            assess(p).deciding().iter().map(|i| i.key.clone()).collect()
        };
        let mut p = PermissionSet::strict_gui();
        assert!(deciding(&p).is_empty(), "Wayland alone");
        assert_eq!(assess(&p).reason(), "");
        p.devices.gpu = true;
        assert_eq!(deciding(&p), ["devices.gpu"], "the one at Medium");
        p.network.mode = NetworkMode::Full;
        assert_eq!(deciding(&p), ["network.mode"]);
        assert_eq!(assess(&p).reason(), "Full network");
        p.devices.webcam = true;
        assert_eq!(deciding(&p), ["network.mode", "devices.webcam"]);
        assert_eq!(assess(&p).reason(), "Full network +1");
        let mut p = PermissionSet::strict_gui();
        p.devices.gpu = true;
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p.filesystem.ssh = true;
        assert_eq!(deciding(&p), ["filesystem.home", "filesystem.ssh"]);
    }

    /// Game controllers count on their own; with all input devices granted
    /// they are part of that one, which counts as dangerous.
    #[test]
    fn game_controllers_count_unless_all_input_is_granted() {
        let mut p = PermissionSet::strict_gui();
        p.devices.gamepads = true;
        let a = assess(&p);
        assert!(a
            .items
            .iter()
            .any(|i| i.key == "devices.gamepads" && i.level == RiskLevel::Medium));
        assert_eq!(a.level, RiskLevel::Medium);
        p.devices.input = true;
        let a = assess(&p);
        assert!(!a.items.iter().any(|i| i.key == "devices.gamepads"));
        assert!(a
            .items
            .iter()
            .any(|i| i.key == "devices.input" && i.level == RiskLevel::Dangerous));
    }

    /// A level shows as its name where it is put into a text (the message
    /// after saving a preset).
    #[test]
    fn a_risk_level_shows_as_its_name() {
        for l in [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Dangerous,
        ] {
            assert_eq!(l.to_string(), l.label());
        }
        assert_eq!(format!("({})", RiskLevel::High), "(High)");
    }

    /// Full network together with X11 makes the settings think twice (high risk).
    #[test]
    fn network_and_x11_high() {
        let mut p = PermissionSet::strict_gui();
        p.network.mode = NetworkMode::Full;
        p.display.x11 = true;
        let a = assess(&p);
        assert_eq!(a.level, RiskLevel::High);
        assert!(a.score >= 30);
    }

    /// Paths that hold keys or the whole system (~/.ssh, /etc, /) are recognized as sensitive; ordinary folders are not.
    #[test]
    fn key_and_system_folders_count_as_sensitive() {
        assert!(is_sensitive_path("~/.ssh"));
        assert!(is_sensitive_path("~/.ssh/id_rsa"));
        assert!(is_sensitive_path("/etc"));
        assert!(is_sensitive_path("/"));
        assert!(!is_sensitive_path("~/Projects"));
        assert!(!is_sensitive_path("/mnt/data"));
    }

    /// Every start place and credential store the sandbox locks or hides
    /// counts as sensitive, under any home; a drive under /run/media does
    /// not, though /run does (audit D-M2, D-M3).
    #[test]
    fn start_places_and_credential_stores_count_as_sensitive() {
        let home = std::path::Path::new("/mnt/disk/home/ann");
        let s = |p: &str| is_sensitive_path_in(p, home);
        for p in [
            "/mnt/disk/home/ann/.bash_profile",
            "/mnt/disk/home/ann/.ssh/id_ed25519",
            "/mnt/disk/home/ann/.config/vivaldi/Default",
            "/mnt/disk/home/ann/.local/bin/ls",
            "/mnt/disk/home/ann",
            "~/.zshenv",
            "/run/user/1000",
        ] {
            assert!(s(p), "{p}");
        }
        for p in ["/run/media/ann/stick/a.txt", "/mnt/disk/home/ann/Documents"] {
            assert!(!s(p), "{p}");
        }
    }

    /// A path is rated where it leads, not as it is written: `.`, `..`
    /// and repeated `/` count for nothing, so `/.` is the whole computer
    /// and `~/..` the folder above the home, and a folder that holds the
    /// home counts as the home. A relative path is sensitive (what it
    /// names depends on where SAM was started); `..` inside the home that
    /// stays inside it is not (review F1).
    #[test]
    fn a_path_with_dots_or_double_slashes_is_rated_where_it_leads() {
        let home = std::path::Path::new("/home/ann");
        let s = |p: &str| is_sensitive_path_in(p, home);
        for p in [
            "/.",
            "/tmp/..",
            "//run",
            "/run/./user",
            "~/..",
            "~/.",
            "~/./.ssh",
            "/home/ann/Music/../../..",
            "/home",
            "$HOME/../ann",
            ".",
            "Documents",
        ] {
            assert!(s(p), "{p}");
        }
        for p in [
            "~/Projects/./notes",
            "/home/ann/Projects/../Music",
            "/mnt//data/",
            "/run/media/ann/../ann/stick",
        ] {
            assert!(!s(p), "{p}");
        }
    }

    /// An extra folder written so that it mounts the whole computer, the
    /// whole home or a place found through `..` is Dangerous, warned about
    /// and asks first (review F1: `/.` read Harmless and a preset applied
    /// it without a question).
    #[test]
    fn an_extra_folder_that_leads_to_the_whole_computer_asks_first() {
        let before = PermissionSet::strict_gui();
        for (read, write) in [
            (vec!["/."], vec![]),
            (vec!["//run"], vec![]),
            (vec!["/tmp/.."], vec![]),
            (vec![], vec!["~/."]),
            (vec!["/mnt/data/link/.."], vec![]),
        ] {
            let mut after = before.clone();
            after.filesystem.custom_read = read.iter().map(|s| s.to_string()).collect();
            after.filesystem.custom_write = write.iter().map(|s| s.to_string()).collect();
            assert_eq!(
                assess(&after).level,
                RiskLevel::Dangerous,
                "{read:?} {write:?}"
            );
            assert!(!new_risks(&before, &after).is_empty(), "{read:?} {write:?}");
            let w = crate::warnings::evaluate(&after, &crate::warnings::WarningContext::default());
            assert!(
                w.iter().any(|w| w.code == "sensitive-path"),
                "{read:?} {write:?}: {w:?}"
            );
        }
    }

    /// A folder grant of /tmp, or of a place in it where outside programs
    /// listen, is Dangerous and warned about even read-only: connecting to
    /// a terminal session or an SSH connection there needs no write access
    /// (review SB-3). An ordinary folder in /tmp is not.
    #[test]
    fn a_grant_of_tmp_or_its_listening_places_is_dangerous_even_read_only() {
        let before = PermissionSet::strict_gui();
        for path in [
            "/tmp",
            "/tmp/",
            "/tmp/tmux-1000",
            "/tmp/ssh-XXXXabcd",
            "/tmp/.X11-unix",
            "/tmp/dbus-AbCdEf1234",
            "/tmp/pulse-AbCdEf1234",
        ] {
            let mut after = before.clone();
            after.filesystem.custom_read = vec![path.to_string()];
            assert_eq!(assess(&after).level, RiskLevel::Dangerous, "{path}");
            assert!(!new_risks(&before, &after).is_empty(), "{path}");
            let w = crate::warnings::evaluate(&after, &crate::warnings::WarningContext::default());
            assert!(w.iter().any(|w| w.code == "socket-folder"), "{path}: {w:?}");
            // The warning names the list the grant is in.
            assert!(
                w.iter().any(|w| w.code == "socket-folder"
                    && w.key.as_deref() == Some("filesystem.custom_read")),
                "{path}: {w:?}"
            );
        }
        let mut after = before.clone();
        after.filesystem.custom_read = vec!["/tmp/exchange".into()];
        assert!(!shows_host_sockets("/tmp/exchange"));
        assert_eq!(
            assess(&after)
                .items
                .iter()
                .find(|i| i.key == "filesystem.custom_read")
                .map(|i| i.level),
            Some(RiskLevel::Medium)
        );
    }

    /// A password service allowed by name counts as the keyring switch:
    /// Think twice, asks first, and with full network the app "can send
    /// what it reads". The default allowed names add nothing (review F2).
    #[test]
    fn a_password_service_allowed_by_name_counts_as_the_keyring_switch() {
        let mut before = PermissionSet::strict_gui();
        before.dbus.session.mode = DbusMode::Filtered;
        assert!(!assess(&before)
            .items
            .iter()
            .any(|i| i.key == "dbus.session.allow"));
        let (keyring, _) = IntegrationPerms {
            keyring: true,
            media_controls: false,
            file_manager: false,
            screen_sharing: false,
            input_method: false,
        }
        .bus_names();
        assert!(!keyring.is_empty());
        for name in keyring
            .into_iter()
            .chain(["org.freedesktop.secret*", "org.gnome.OnlineAccounts"])
        {
            let mut after = before.clone();
            after.dbus.session.allow.push(name.to_string());
            let added = new_risks(&before, &after);
            assert!(
                added
                    .iter()
                    .any(|i| i.key == "dbus.session.allow" && i.level == RiskLevel::High),
                "{name}: {added:?}"
            );
            after.network.mode = NetworkMode::Full;
            assert!(
                assess(&after)
                    .items
                    .iter()
                    .any(|i| i.key == "combination.read_and_send"),
                "{name}"
            );
        }
    }

    /// A function rule of a password service reaches the stored passwords
    /// as the allowed name does: with full network the app "can send what
    /// it reads" (review 2026-11-23).
    #[test]
    fn a_function_of_a_password_service_counts_with_the_network() {
        let mut p = PermissionSet::strict_gui();
        p.dbus.session.mode = DbusMode::Filtered;
        p.network.mode = NetworkMode::Full;
        let combined = |p: &PermissionSet| {
            assess(p)
                .items
                .iter()
                .any(|i| i.key == "combination.read_and_send")
        };
        assert!(!combined(&p));
        p.dbus.session.calls = vec!["org.freedesktop.secrets=*".into()];
        assert!(combined(&p));
        assert_eq!(assess(&p).level, RiskLevel::Dangerous);
    }

    /// A wildcard that covers the portal's own name lets every portal call
    /// through, past SAM's choice of interfaces: Dangerous. The portal's
    /// plain name stays allowed by default (review F2).
    #[test]
    fn a_wildcard_over_the_portal_is_dangerous() {
        for w in [
            "org.freedesktop.portal.Desktop.*",
            "org.freedesktop.portal.Desktop*",
            "org.freedesktop.portal.De*",
        ] {
            assert!(dangerous_bus_name(w).is_some(), "{w}");
            let mut p = PermissionSet::strict_gui();
            p.dbus.session.allow.push(w.into());
            assert_eq!(assess(&p).level, RiskLevel::Dangerous, "{w}");
        }
        assert!(dangerous_bus_name(PORTAL_NAME).is_none());
    }

    /// A terminal that runs any command it is sent is Dangerous to reach,
    /// by name, a wildcard over it or a function rule, so adding it asks
    /// first (audit D-M6: `set APP dbus.session.allow org.gnome.Terminal`
    /// added no risk and asked nothing). Owning such a name is left to the
    /// own-name rules, as before.
    #[test]
    fn a_terminal_that_runs_commands_is_dangerous_to_reach() {
        let mut before = PermissionSet::strict_gui();
        before.dbus.session.mode = DbusMode::Filtered;
        for name in [
            "org.gnome.Terminal",
            "org.gnome.Terminal.Factory0",
            "org.kde.konsole",
            "org.kde.konsole-4242",
            "org.kde.yakuake",
            "org.xfce.Terminal5",
            "org.guake3.RemoteControl",
            "org.gnome.Console",
            "org.gnome.Ptyxis",
            "com.gexperts.Tilix",
            "org.xfce.*",
        ] {
            let mut after = before.clone();
            after.dbus.session.allow.push(name.into());
            assert_eq!(assess(&after).level, RiskLevel::Dangerous, "{name}");
            assert!(!new_risks(&before, &after).is_empty(), "{name} asks first");
            let mut call = before.clone();
            call.dbus.session.calls.push(format!("{name}=*"));
            assert_eq!(assess(&call).level, RiskLevel::Dangerous, "{name}");
        }
        let none = std::collections::BTreeSet::new();
        assert!(crate::permissions::refuse_own_name("org.gnome.Terminal", &none).is_none());
        assert!(crate::permissions::refuse_own_name("org.kde.konsole", &none).is_none());
        // Still refused as its own name, as before.
        assert!(crate::permissions::refuse_own_name("org.kde.KWin", &none).is_some());
        assert!(crate::permissions::refuse_own_name("*", &none).is_some());
        let mut ordinary = before.clone();
        ordinary
            .dbus
            .session
            .allow
            .push("org.example.Viewer".into());
        assert!(new_risks(&before, &ordinary).is_empty());
    }

    /// The sound server's own socket listed as an extra socket is as
    /// dangerous as "Sound without SAM's relay" (review SB-4); PipeWire's
    /// stays at the level of "Direct PipeWire access".
    #[test]
    fn the_sound_servers_own_socket_is_dangerous_as_an_extra_socket() {
        let mut p = PermissionSet::strict_gui();
        p.sockets.custom = vec!["/run/user/1000/pulse/native".into()];
        assert_eq!(assess(&p).level, RiskLevel::Dangerous);
        p.sockets.custom = vec!["/run/user/1000/pipewire-0".into()];
        assert_eq!(assess(&p).level, RiskLevel::High);
    }

    /// A dangerous socket is known however its path is written: `.` and
    /// doubled `/` count for nothing, as for the kernel (review
    /// 2026-11-23: `/run/dbus//system_bus_socket` read as an ordinary
    /// extra socket).
    #[test]
    fn a_dangerous_socket_is_known_however_it_is_written() {
        for s in [
            "/run/dbus//system_bus_socket",
            "/run/user/1000/pulse/./native",
            "/run/user/1000/systemd//private",
            // Plain spellings: each socket that hands out control of the
            // computer or a way around the bus filter.
            "/run/docker.sock",
            "/var/run/docker.sock",
            "/run/user/1000/podman/podman.sock",
            "/run/containerd/containerd.sock",
            "/run/dbus/system_bus_socket",
            "/run/user/1000/bus",
            "/run/libvirt/libvirt-sock",
            "/run/user/1000/pulse/native",
        ] {
            assert!(dangerous_socket(s).is_some(), "{s}");
            let mut p = PermissionSet::strict_gui();
            p.sockets.custom = vec![s.into()];
            assert_eq!(assess(&p).level, RiskLevel::Dangerous, "{s}");
        }
        assert!(dangerous_socket("/run/user/1000/kpxc_server").is_none());
        assert!(dangerous_socket("/tmp/app.sock").is_none());
        let mut p = PermissionSet::strict_gui();
        p.sockets.custom = vec!["/tmp/app.sock".into()];
        assert_eq!(assess(&p).level, RiskLevel::High, "an ordinary socket");
    }

    /// Key agents are Dangerous: whoever reaches one uses your unlocked
    /// keys to decrypt, sign or log in to other computers as you (owner
    /// decision 11 of 2026-11-23). The SSH agent switch, and an extra
    /// socket at each usual place of GnuPG's agent or an SSH agent; an
    /// ordinary socket stays Think twice.
    #[test]
    fn key_agents_are_rated_dangerous() {
        let mut p = PermissionSet::strict_gui();
        p.sockets.ssh_agent = true;
        let switch = assess(&p);
        assert_eq!(switch.level, RiskLevel::Dangerous, "the SSH agent switch");
        assert!(
            switch
                .items
                .iter()
                .any(|i| i.key == "sockets.ssh_agent" && i.level == RiskLevel::Dangerous),
            "{switch:?}"
        );
        for s in [
            "/run/user/1000/gnupg/S.gpg-agent",
            "/run/user/1000/gnupg/S.gpg-agent.ssh",
            "/run/user/1000/gnupg/S.gpg-agent.extra",
            "/run/user/1000/gnupg/S.gpg-agent.browser",
            "/home/me/.gnupg/S.gpg-agent",
            "/tmp/ssh-XXXXabc123/agent.4242",
            "/tmp//ssh-q1w2e3/./agent.77",
            // OpenSSH's default place since 10.1 (review of decision 11).
            "/home/me/.ssh/agent/s.AbCdEf123",
            "~/.ssh/agent/s.x",
            "/run/user/1000/ssh-agent.socket",
            "/home/me/.bitwarden-ssh-agent.sock",
            "/run/user/1000/openssh_agent",
            "/run/user/1000/keyring/ssh",
            "/run/user/1000/gcr/ssh",
            "/home/me/.1password/agent.sock",
        ] {
            assert!(key_agent_socket(s), "{s}");
            let why = dangerous_socket(s).unwrap_or_else(|| panic!("{s} not dangerous"));
            assert!(why.contains("unlocked keys"), "{s}: {why}");
            let mut p = PermissionSet::strict_gui();
            p.sockets.custom = vec![s.into()];
            assert_eq!(assess(&p).level, RiskLevel::Dangerous, "{s}");
        }
        for s in [
            "/run/user/1000/kpxc_server",
            "/tmp/app.sock",
            "/tmp/ssh-XXXXabc123/control.sock",
            "/run/user/1000/agent.sock",
        ] {
            assert!(!key_agent_socket(s), "{s}");
            assert!(dangerous_socket(s).is_none(), "{s}");
            let mut p = PermissionSet::strict_gui();
            p.sockets.custom = vec![s.into()];
            assert_eq!(assess(&p).level, RiskLevel::High, "{s}");
        }
    }

    /// An extra socket that is a key agent counts as reading your keys:
    /// with the full network, the app can send what the agent decrypts
    /// (owner decision 11 of 2026-11-23). An ordinary socket does not.
    #[test]
    fn a_key_agent_socket_with_the_network_can_send_what_it_reads() {
        let combo = |socket: &str| {
            let mut p = PermissionSet::strict_gui();
            p.network.mode = NetworkMode::Full;
            p.sockets.custom = vec![socket.into()];
            assess(&p)
                .items
                .iter()
                .any(|i| i.key == "combination.read_and_send" && i.level == RiskLevel::Dangerous)
        };
        assert!(combo("/run/user/1000/gnupg/S.gpg-agent"), "GnuPG's agent");
        assert!(combo("/tmp/ssh-XXXXabc123/agent.4242"), "an SSH agent");
        assert!(!combo("/run/user/1000/kpxc_server"), "an ordinary socket");
    }

    /// "Your files" is Think twice, read-only and read and write, also with
    /// the full network: it shows no hidden entry at the top of the home,
    /// key folder or password file, so it is no grant that reads your keys
    /// or passwords (a setting kept in a visible folder it reads like any
    /// file there). The whole home
    /// with the network stays Dangerous (the control).
    #[test]
    fn your_files_is_think_twice_also_with_the_network() {
        for (access, word) in [(Access::Ro, "read-only"), (Access::Rw, "read & write")] {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.files = access;
            let a = assess(&p);
            let item = a
                .items
                .iter()
                .find(|i| i.key == "filesystem.files")
                .unwrap();
            assert_eq!(item.level, RiskLevel::High, "{access:?}");
            assert!(item.title.contains(word), "{}", item.title);
            assert_eq!(a.level, RiskLevel::High, "{access:?}");
            p.network.mode = NetworkMode::Full;
            let a = assess(&p);
            assert_eq!(a.level, RiskLevel::High, "{access:?} with the network");
            assert!(!a.items.iter().any(|i| i.key == "combination.read_and_send"));
        }
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        p.network.mode = NetworkMode::Full;
        assert_eq!(assess(&p).level, RiskLevel::Dangerous);
    }

    /// Reading a start place is Think twice, where it holds and lies in no
    /// password file, key folder or SAM's folder, since reading a start file
    /// cannot make anything run: `~/.gitconfig`, `~/.config/fish`, `~/bin`, also under
    /// `XDG_CONFIG_HOME`. Writing one stays Dangerous, and so does reading
    /// `~/.config/git` (it holds Git's password file), `~/.config/sam`,
    /// `~/.ssh`, `~/.config`, a system folder, `/tmp`, a path with `..`,
    /// and a start file that is a link to a key folder.
    #[test]
    fn reading_a_start_place_is_think_twice_writing_it_dangerous() {
        let t = beside_the_test();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        // The folder variables as the test sets them: none.
        let plain = || crate::places::TopRules::with(&home, &[], None, None);
        let grant_risk_in = |path: &str, write: bool, home: &std::path::Path| {
            grant_risk_with(path, write, home, &plain)
        };
        for path in [
            "~/.gitconfig",
            "~/.config/fish",
            "~/.config/fish/conf.d",
            "~/bin",
        ] {
            assert_eq!(
                grant_risk_in(path, false, &home),
                RiskLevel::High,
                "read {path}"
            );
            assert_eq!(
                grant_risk_in(path, true, &home),
                RiskLevel::Dangerous,
                "write {path}"
            );
        }
        for path in [
            "~/.config/git",
            "~/.config/sam",
            "~/.ssh",
            "~/.config",
            "~/.netrc",
            "/etc",
            "/tmp",
            "~/../x/.gitconfig",
            "~",
        ] {
            assert_eq!(
                grant_risk_in(path, false, &home),
                RiskLevel::Dangerous,
                "read {path}"
            );
        }
        // A start file kept as a link to a key folder is not "only a start
        // place" where it leads.
        std::os::unix::fs::symlink(home.join(".ssh"), home.join(".tmux.conf")).unwrap();
        assert_eq!(
            grant_risk_in("~/.tmux.conf", false, &home),
            RiskLevel::Dangerous
        );
        // An ordinary folder, as before.
        assert_eq!(grant_risk_in("~/Projects", false, &home), RiskLevel::Medium);
        assert_eq!(grant_risk_in("~/Projects", true, &home), RiskLevel::High);
    }

    /// A folder of the test's own beside the test program, never in the
    /// computer's temporary folder: `/var/tmp` and `/run` count as system
    /// folders, so a place there would rate for that, not for what it holds.
    fn beside_the_test() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        tempfile::Builder::new()
            .prefix("risk-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap()
    }

    /// The rule that reading a start place is Think twice holds exactly at
    /// its boundary: a start file kept as a link
    /// to a password file below a moved `XDG_CONFIG_HOME`, to a key folder
    /// `GNUPGHOME` names, or into SAM's unpack folder, and a start place
    /// leading to a system folder, are not "only a start place": the
    /// secrets are the ones "your files" keeps out. Each such row has a twin
    /// without the secret (the same link, no variable; another folder of
    /// the test's own) that rates Think twice, so it fails for the secret
    /// and for nothing else. The targets lie in a folder the test makes in
    /// its own home.
    #[test]
    fn reading_a_start_place_that_leads_to_a_secret_is_dangerous() {
        use crate::host::FolderVars;
        use crate::places::TopRules;
        use std::os::unix::fs::symlink;
        let t = beside_the_test();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        let own = home.join("own");
        let cfg = own.join("cfg");
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(cfg.join("gh")).unwrap();
        std::fs::create_dir_all(own.join("plain")).unwrap();
        std::fs::write(cfg.join("gh/hosts.yml"), "token\n").unwrap();
        symlink(cfg.join("gh/hosts.yml"), home.join(".gitconfig")).unwrap();
        let plain = || TopRules::with(&home, &[], None, None);
        let rate =
            |path: &str, rules: &dyn Fn() -> TopRules| grant_risk_with(path, false, &home, rules);
        let moved = || TopRules::with(&home, &[], Some(cfg.clone()), None);
        assert_eq!(rate("~/.gitconfig", &moved), RiskLevel::Dangerous);
        assert_eq!(rate("~/.gitconfig", &plain), RiskLevel::High, "twin");
        // A key folder `GNUPGHOME` names.
        let keys = own.join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        symlink(&keys, home.join(".config/fish")).unwrap();
        let gnupg = || {
            TopRules::with_vars(
                &home,
                &[],
                &FolderVars::default().with("GNUPGHOME", keys.clone()),
            )
        };
        assert_eq!(rate("~/.config/fish", &gnupg), RiskLevel::Dangerous);
        assert_eq!(rate("~/.config/fish", &plain), RiskLevel::High, "twin");
        // SAM's unpack folder.
        let unpack = own.join("Apps/sam");
        std::fs::create_dir_all(&unpack).unwrap();
        symlink(&unpack, home.join(".config/nvim")).unwrap();
        let sams = || TopRules::with(&home, std::slice::from_ref(&unpack), None, None);
        assert_eq!(rate("~/.config/nvim", &sams), RiskLevel::Dangerous);
        assert_eq!(rate("~/.config/nvim", &plain), RiskLevel::High, "twin");
        // A start place leading to a system folder, and its twin leading to
        // a folder of the test's own.
        symlink("/etc", home.join(".config/tmux")).unwrap();
        symlink(own.join("plain"), home.join(".config/systemd")).unwrap();
        assert_eq!(rate("~/.config/tmux", &plain), RiskLevel::Dangerous);
        assert_eq!(rate("~/.config/systemd", &plain), RiskLevel::High, "twin");
    }
}
