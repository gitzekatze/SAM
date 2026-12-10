//! Making apps work: first-run hints, a log analyzer that turns common error
//! messages into fixes (no strace needed), and the repair ladder that tries
//! one fix at a time.

use sam_core::i18n::tr;
use sam_core::permissions::dangerous_bus_name;
use sam_core::permissions::*;
use sam_core::risk::RiskLevel;
use sam_core::util::display_safe;
use sam_core::{AppEntry, Config, FixAction, Suggestion};

fn s(
    id: &str,
    title: &str,
    explanation: impl Into<String>,
    action: FixAction,
    risk: RiskLevel,
) -> Suggestion {
    // In the user's language; an explanation built from parts comes
    // translated already (`trf`).
    Suggestion {
        id: id.into(),
        title: tr(title),
        explanation: tr(&explanation.into()),
        action,
        risk,
        from_app_output: false,
    }
}
fn set(key: &str, value: &str) -> FixAction {
    FixAction::Set {
        key: key.into(),
        value: value.into(),
    }
}

/// Does applying `action` change anything for this profile?
pub fn changes_something(
    p: &PermissionSet,
    compat: bool,
    args: &[String],
    action: &FixAction,
) -> bool {
    match action {
        FixAction::Set { key, value } => {
            p.get_key(key)
                .ok()
                .map(|v| v.to_string().trim_matches('"').to_string())
                != Some(value.clone())
        }
        FixAction::Add { key, value } => !p
            .get_key(key)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .any(|x| x.as_str() == Some(value)),
        FixAction::Replace { key, from, .. } => list_of(p, key).iter().any(|x| x == from),
        FixAction::Compat => !compat,
        FixAction::AddArg { value } => !args.contains(value),
        FixAction::None => true,
    }
}

/// The list permission `key` of `p`; empty when it is none.
fn list_of(p: &PermissionSet, key: &str) -> Vec<String> {
    p.get_key(key)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

/// Replaces `from` with `to` in the list permission `key` of `p`, or drops
/// `from` when `to` is there already. Whether `to` was added.
fn replace_in(p: &mut PermissionSet, key: &str, from: &str, to: &str) -> anyhow::Result<bool> {
    use anyhow::Context;
    let mut list: Vec<String> = serde_json::from_value(p.get_key(key)?)
        .with_context(|| sam_core::i18n::trf("{key} is not a list", &[("key", &key)]))?;
    if !list.iter().any(|x| x == from) {
        return Ok(false);
    }
    let added = !list.iter().any(|x| x == to);
    let mut out: Vec<String> = Vec::new();
    for x in list.drain(..) {
        let x = if x == from { to.to_string() } else { x };
        if !out.contains(&x) {
            out.push(x);
        }
    }
    p.set_key(key, &serde_json::to_string(&out)?)?;
    Ok(added)
}

/// The repair step for an older grant of `/tmp` or of a known socket folder in it (tmux, SSH, the X server …): SAM keeps such a grant until the
/// person replaces it, and offers the folder of the app's own instead
/// (owner decision 10 of 2026-11-23). The first one found, writable ones
/// first; after applying it, the next one is offered. Judged as written:
/// an older grant through a link to `/tmp` is left out at each start
/// anyway, so the app does not see `/tmp` through it and gets no hint.
fn tmp_own_folder(e: &AppEntry) -> Option<Suggestion> {
    let home = sam_core::util::home_dir();
    let f = &e.profile.permissions.filesystem;
    let (key, from) = [
        ("filesystem.custom_write", &f.custom_write),
        ("filesystem.custom_read", &f.custom_read),
    ]
    .into_iter()
    .find_map(|(key, list)| {
        list.iter()
            .find(|p| sam_core::risk::shows_host_sockets_in(p, &home))
            .map(|p| (key, p.clone()))
    })?;
    let to = sam_core::places::own_tmp_folder(&e.id)
        .to_string_lossy()
        .into_owned();
    Some(s(
        "tmp-own-folder",
        "The app can reach programs outside its sandbox",
        sam_core::i18n::trf(
            "The app sees {path}, where programs outside the sandbox listen, such as terminal sessions, SSH connections and the X server. SAM keeps this older grant until you replace it. Replace it with {folder}, a folder of the app's own that SAM makes at each start, for you only. Files the app keeps in {path} stay there, but the app no longer sees them.",
            &[("path", &from), ("folder", &to)],
        ),
        FixAction::Replace {
            key: key.into(),
            from,
            to,
        },
        RiskLevel::Medium,
    ))
}

// ------------------------------------------------------------------ hints

/// Things likely to surprise the user right after creating a sandbox,
/// each with a one-click change. Shown once as the "first-run check".
pub fn first_run_hints(e: &AppEntry) -> Vec<Suggestion> {
    hints(e, chromium_sandbox_blocked())
}

/// [`first_run_hints`] on a computer that does or does not block
/// Chromium's own sandbox.
fn hints(e: &AppEntry, chromium_blocked: bool) -> Vec<Suggestion> {
    let p = &e.profile.permissions;
    let req = e
        .detection
        .as_ref()
        .map(|d| d.requirements.clone())
        .unwrap_or_default();
    let toolkit = req.toolkit.as_str();
    let mut out = Vec::new();
    if p.network.mode == NetworkMode::None && e.category == "game" && !(req.network || req.electron)
    {
        out.push(s("network", "No online play", "The game has no network access, so multiplayer, online accounts and downloads of extra content will not work. Single-player games run fine without it.", set("network.mode", "full"), RiskLevel::High));
    }
    if p.network.mode == NetworkMode::None && (req.network || req.electron) {
        out.push(s("network", "No internet", "The app has no network access. If it loads web content, syncs, signs in or talks to an AI model, it will seem broken. 'This computer only' is a middle ground for apps that use local servers.", set("network.mode", "full"), RiskLevel::High));
    }
    // "Your files" shows the folders too: the hint would say the app sees
    // none of them.
    let any_folder = p.filesystem.home
        || p.filesystem.files.is_granted()
        || XDG_DIR_KEYS
            .iter()
            .any(|k| p.filesystem.user_folder(k).is_granted());
    if !any_folder {
        out.push(s("files", "Files stay inside the sandbox", "The app cannot see your folders. Files it saves land in its private folder (open it with \"Files This App Saved\" under Launching). Grant Downloads to save there instead.", set("filesystem.downloads", "rw"), RiskLevel::Medium));
    }
    let windowed = !e.metadata.terminal;
    if windowed
        && !p.display.x11
        && !req.wayland
        && matches!(toolkit, "Unknown" | "")
        && e.detection.as_ref().is_some_and(|d| d.elf_count > 0)
    {
        out.push(s(
            "x11",
            "The window may not appear",
            "SAM found no Wayland support in this app. If no window opens, turn on X11 (XWayland).",
            set("display.x11", "true"),
            RiskLevel::High,
        ));
    }
    if windowed
        && !p.devices.gpu
        && !req.wayland
        && !req.x11
        && matches!(toolkit, "Unknown" | "")
        && e.detection.as_ref().is_some_and(|d| d.elf_count > 0)
    {
        out.push(s("gpu", "Graphics may not work", "SAM found no graphics libraries in this app, which usually means it loads them at start (common for Rust and game engines). If it fails to start or draw, turn on GPU acceleration.", set("devices.gpu", "true"), RiskLevel::Medium));
    }
    if req.electron && chromium_blocked && !e.profile.args.iter().any(|a| a == "--no-sandbox") {
        out.push(no_sandbox());
    }
    let signs_in = matches!(e.category.as_str(), "communication" | "browser") || req.electron;
    if signs_in && !p.integrations.keyring && p.dbus.session.mode != DbusMode::None {
        out.push(s("keyring", "Logins may not be remembered", "Apps that sign in usually store the login in your keyring or KWallet, which is blocked. Allowing it lets the app read every password stored there.", set("integrations.keyring", "true"), RiskLevel::High));
    }
    // A step tried at a start that did not help is not offered again,
    // here either (only the ladder knew, so it came back as a hint).
    out.retain(|st| !e.tried_repairs.contains(&st.id));
    // Not a step to make the app work but a grant to replace: offered
    // while one is there, also after a start on trial failed.
    out.extend(tmp_own_folder(e));
    // A hint is never labelled lower than what applying it adds: the
    // network next to a keyring or home already allowed is Dangerous
    // together ("can send what it reads"), not just Think twice. The
    // window and `hints --apply` ask by this label (owner decision 13 of
    // 2026-11-23).
    for st in &mut out {
        st.risk = st.risk.max(level_added(e, st));
    }
    out
}

/// Whether this computer keeps a program inside a sandbox from creating
/// its own, so Chromium's sandbox cannot start in SAM's: user namespaces
/// switched off, unprivileged ones forbidden, or Ubuntu's AppArmor
/// restriction. Read from the kernel's settings, nothing else.
pub fn chromium_sandbox_blocked() -> bool {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    blocked_by(
        read("/proc/sys/user/max_user_namespaces").as_deref(),
        read("/proc/sys/kernel/unprivileged_userns_clone").as_deref(),
        read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref(),
    )
}

/// [`chromium_sandbox_blocked`] from the three settings' values.
fn blocked_by(max: Option<&str>, clone: Option<&str>, apparmor: Option<&str>) -> bool {
    max == Some("0") || clone == Some("0") || apparmor == Some("1")
}

/// The argument that turns off the app's own Chromium sandbox, which the
/// repair step `chromium-no-sandbox` adds.
pub const NO_SANDBOX: &str = "--no-sandbox";

/// Starting without Chromium's own sandbox: only offered where this
/// computer blocks it (audit A1: offered to every Electron app, it took a
/// working layer away), saying what is lost.
fn no_sandbox() -> Suggestion {
    s(
        "chromium-no-sandbox",
        "Start without Chromium's own sandbox",
        "This computer does not let a program inside a sandbox make its own (AppArmor, or user namespaces switched off), so Chromium's sandbox cannot start in SAM's. Without it, the web pages the app shows are no longer kept apart from the rest of the app (your logins in it, its other windows); SAM's sandbox still keeps the app away from your files and your computer.",
        FixAction::AddArg {
            value: NO_SANDBOX.into(),
        },
        RiskLevel::High,
    )
}

// ------------------------------------------------------------- analyzer

/// Turn an app's error output into likely causes with fixes.
pub fn analyze(output: &str, p: &PermissionSet, signal: Option<i32>) -> Vec<Suggestion> {
    analyze_with(output, p, signal, chromium_sandbox_blocked())
}

/// [`analyze`] with whether this computer blocks Chromium's own sandbox.
fn analyze_with(
    output: &str,
    p: &PermissionSet,
    signal: Option<i32>,
    chromium_blocked: bool,
) -> Vec<Suggestion> {
    analyze_in(
        output,
        p,
        signal,
        chromium_blocked,
        &sam_core::util::home_dir(),
    )
}

/// [`analyze_with`] for the person's home folder `home`, where the paths
/// the app names are judged.
pub(crate) fn analyze_in(
    output: &str,
    p: &PermissionSet,
    signal: Option<i32>,
    chromium_blocked: bool,
    home: &std::path::Path,
) -> Vec<Suggestion> {
    let low = output.to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| low.contains(&n.to_lowercase()));
    let mut out: Vec<Suggestion> = Vec::new();
    let mut push = |x: Suggestion| {
        if !out.iter().any(|o| o.id == x.id) {
            out.push(x);
        }
    };

    if let Some(lib) = after(output, "error while loading shared libraries: ")
        .map(|r| display_safe(r.split(':').next().unwrap_or("").trim(), 120))
    {
        if p.advanced.host_runtime == HostRuntime::Minimal {
            push(s(
                "libs-missing",
                "A library is not visible",
                sam_core::i18n::trf("The app needs {lib}, which SAM's minimal system view may hide. Show all of /usr.", &[("lib", &lib)]),
                set("advanced.host_runtime", "full"),
                RiskLevel::Medium,
            ));
        } else {
            push(s(
                "libs-missing",
                "A library is missing on this system",
                sam_core::i18n::trf("The app needs {lib}, which is not installed. Install the package that provides it.", &[("lib", &lib)]),
                FixAction::None,
                RiskLevel::Low,
            ));
        }
    }
    if has(&[
        "failed to create xkb keymap",
        "xkbcommon: error",
        "couldn't find file \"rules/evdev\"",
        "could not find a usable locale",
        "locale: cannot set",
    ]) && p.advanced.host_runtime == HostRuntime::Minimal
    {
        push(s(
            "system-data",
            "System data is missing",
            "Keyboard layouts or locale data were not found in SAM's minimal system view. Show all of /usr.",
            set("advanced.host_runtime", "full"),
            RiskLevel::Medium,
        ));
    }
    if !p.display.x11
        && has(&[
            "cannot open display",
            "unable to open x display",
            "missing x server or $display",
            "can't connect to x11 window server",
            "java.awt.headlessexception",
            "could not connect to display",
            "could not load the qt platform plugin \"xcb\"",
            "no platform plugin",
            "qt.qpa.plugin: could not find the qt platform plugin \"wayland\"",
        ])
    {
        push(s(
            "x11",
            "The app needs X11",
            "The app tried to open a window through X11 (or has no Wayland support). Turn on X11 (XWayland).",
            set("display.x11", "true"),
            RiskLevel::High,
        ));
    }
    if has(&[
        "zygote process exited",
        "no usable sandbox",
        "suid sandbox helper binary",
        "failed to move to new namespace",
        "operation not permitted: clone",
        "credentials.cc",
    ]) {
        if !p.advanced.allow_userns {
            push(s(
                "userns",
                "Chromium's own sandbox cannot start",
                "Electron/Chromium apps start their own internal sandbox. Allow nested namespaces.",
                set("advanced.allow_userns", "true"),
                RiskLevel::Medium,
            ));
        } else if p.advanced.seccomp_strict {
            push(s(
                "seccomp",
                "The strict syscall filter blocks the app",
                "Turn off the strict syscall filter for this app.",
                set("advanced.seccomp_strict", "false"),
                RiskLevel::Low,
            ));
        } else if chromium_blocked {
            push(no_sandbox());
        }
    }
    if p.network.mode != NetworkMode::Full
        && has(&[
            "enotfound",
            "temporary failure in name resolution",
            "name or service not known",
            "network is unreachable",
            "err_name_not_resolved",
            "err_internet_disconnected",
            "could not resolve host",
            "getaddrinfo",
            "no address associated with hostname",
            "err_network_changed",
        ])
    {
        push(s(
            "network",
            "The app tried to go online",
            "Network requests failed because the app has no internet access.",
            set("network.mode", "full"),
            RiskLevel::High,
        ));
    }
    if has(&["read-only file system"])
        && low.contains("/opt/app")
        && !p.advanced.writable_appdir
        && sam_core::host::bwrap_supports_overlay()
    {
        push(s(
            "writable-appdir",
            "The app writes into its own folder",
            "Portable apps save settings next to themselves. Give it a writable app folder (changes go to a separate layer).",
            set("advanced.writable_appdir", "true"),
            RiskLevel::Low,
        ));
    }
    // A grant judged where it leads, in this home: a sensitive place, one
    // where programs outside listen, or a path with `..`.
    let dangerous = |x: &str| {
        sam_core::risk::is_dangerous_grant(x) || sam_core::risk::is_sensitive_path_in(x, home)
    };
    for line in output.lines() {
        if let Some(path) = denied_home_path(line, home) {
            let dir = std::path::Path::new(&path)
                .parent()
                .map(|d| d.display().to_string())
                .unwrap_or(path.clone());
            let (shown_path, shown_dir) = (display_safe(&path, 200), display_safe(&dir, 200));
            let too_broad =
                std::path::Path::new(&dir) == home || !std::path::Path::new(&dir).starts_with(home);
            // A file or folder directly in the home, with a visible name: in
            // place of the whole home, which SAM never offers, "your files"
            // read-only, at Think twice and always asked first (it comes from
            // the app's own words). Never read and write, never with "your
            // files" or the whole home already given, never for a hidden name,
            // a path with `..` or a sensitive one (owner decision A of
            // 2026-12-01).
            let visible_at_top = std::path::Path::new(&dir) == home
                && std::path::Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
                && !dangerous(&path);
            if visible_at_top && !p.filesystem.home && !p.filesystem.files.is_granted() {
                // It also shows places outside the home: the offer says so
                // in the one sentence every such question says (owner
                // decision D1 of 2026-12-03).
                push(s(
                    "your-files",
                    "Your files, read-only",
                    format!(
                        "{} {}",
                        sam_core::i18n::trf(
                            "The app reported that it could not open {shown_path}, directly in your home folder. SAM does not offer your whole home for it, but can show the app your files read-only: the folders and files you see in your home folder, except those that hold passwords, keys or other programs' settings.",
                            &[("shown_path", &shown_path)],
                        ),
                        sam_core::permissions::your_files_outside_home_note()
                    ),
                    set("filesystem.files", "ro"),
                    RiskLevel::High,
                ));
            // Judged as a folder grant, where it leads: the path comes from
            // the app's own output, and `~/x/../../../tmp` would otherwise
            // be offered as an ordinary folder in the home (review 2026-11-23).
            } else if dangerous(&dir) || dangerous(&path) || too_broad {
                push(s("grant-folder-refused", "The app asked for a protected location", sam_core::i18n::trf("The app reported that it could not open {shown_path}. SAM does not offer access to {shown_dir}: it holds keys, passwords or your whole home.", &[("shown_path", &shown_path), ("shown_dir", &shown_dir)]), FixAction::None, RiskLevel::Dangerous));
            } else {
                // Cleaned as every extra folder that enters SAM's settings,
                // after the checks above on the path as the app wrote it,
                // and here, where the step is made: the question names it,
                // and the settings and the step's undo then hold one text,
                // so switching the step off takes it back (decision 7 of
                // 2026-11-23).
                let dir = sam_core::places::clean_folder_text(&dir, home);
                let shown_dir = display_safe(&dir, 200);
                push(s(
                    "grant-folder",
                    "Access to a folder was denied",
                    sam_core::i18n::trf(
                        "The app reported that it could not open {shown_path}. Grant read/write access to {shown_dir}.",
                        &[("shown_path", &shown_path), ("shown_dir", &shown_dir)],
                    ),
                    FixAction::Add { key: "filesystem.custom_write".into(), value: dir },
                    RiskLevel::High,
                ));
            }
            break;
        }
    }
    // "/opt/app/usr/lib/libsystemd.so.0: version `LIBSYSTEMD_251' not found
    // (required by /usr/lib/libmount.so.1)": a bundled library is older than
    // a system library that needs it. The system's copy fits.
    if let Some((lib, needed_by)) = bundled_library_too_old(output) {
        push(s(
            "system-library",
            "A bundled library is too old for this system",
            sam_core::i18n::trf(
                "The app brings its own {lib}, which is older than your system's {needed_by} needs. Use your system's copy of {lib} instead (read-only).",
                &[("lib", &lib), ("needed_by", &needed_by)],
            ),
            FixAction::Add { key: "advanced.system_libraries".into(), value: lib },
            RiskLevel::Low,
        ));
    }
    if let Some(v) = after(output, "version `GLIBC_")
        .map(|r| display_safe(r.split('\'').next().unwrap_or(""), 16))
    {
        push(s(
            "glibc",
            "The app needs a newer system",
            sam_core::i18n::trf(
                "The app needs glibc {version}, newer than this system's. Update the system or use an older version of the app.",
                &[("version", &v)],
            ),
            FixAction::None,
            RiskLevel::Low,
        ));
    }
    if has(&[
        "libgl error: failed to load driver",
        "mesa-loader: failed to open",
        "failed to initialize glx",
        "gpu process isn't usable",
        "egl_not_initialized",
        "failed to get gbm",
        "wgpu error",
        "failed to create surface",
        "no suitable adapter",
        "failed to find a suitable gpu",
        "vk_error",
        "vulkan: no devices",
        "failed to create opengl context",
        "glutin",
    ]) {
        if !p.devices.gpu {
            push(s(
                "gpu",
                "Graphics acceleration is off",
                "The app could not use the GPU. Turn on GPU acceleration.",
                set("devices.gpu", "true"),
                RiskLevel::Medium,
            ));
        } else if p.advanced.host_runtime == HostRuntime::Minimal {
            push(s(
                "gpu-data",
                "Graphics driver files are hidden",
                "The GPU driver could not load in SAM's minimal system view. Show all of /usr.",
                set("advanced.host_runtime", "full"),
                RiskLevel::Medium,
            ));
        }
    }
    if let Some(name) = after(output, "The name ")
        .and_then(|r| r.split_whitespace().next())
        .filter(|_| low.contains("was not provided") || low.contains("serviceunknown"))
    {
        let name = name
            .trim_matches(|c| c == '\'' || c == '"' || c == ',')
            .to_string();
        let name = if name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            name
        } else {
            display_safe(&name, 80)
        };
        if name.contains("secrets") || name.contains("kwallet") {
            push(s(
                "keyring",
                "The app wants your keyring",
                "The app tried to store or read a login. Allowing the keyring lets it read every password stored there.",
                set("integrations.keyring", "true"),
                RiskLevel::High,
            ));
        } else if name.contains("ScreenSaver")
            || name.contains("PowerManagement")
            || name.contains("mpris")
        {
            push(s(
                "media",
                "The app wants media controls",
                "Allow media keys and keeping the screen awake.",
                set("integrations.media_controls", "true"),
                RiskLevel::Low,
            ));
        } else if let Some(why) = dangerous_bus_name(&name) {
            push(s(
                "dbus-name-refused",
                "The app asked for a dangerous service",
                sam_core::i18n::trf("The app tried to use {why}. SAM does not offer this: it would let the app escape the sandbox.", &[("why", &why)]),
                FixAction::None,
                RiskLevel::Dangerous,
            ));
        } else if name.contains('.') && !name.starts_with(':') {
            push(s(
                "dbus-name",
                "A desktop service is blocked",
                sam_core::i18n::trf("The app tried to use {name}, which the D-Bus filter blocks. Allow just this service.", &[("name", &name)]),
                FixAction::Add { key: "dbus.session.allow".into(), value: name.clone() },
                // A password store counts as the keyring switch does.
                if sam_core::permissions::secret_bus_name(&name) {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                },
            ));
        }
    }
    // A bus name of its own is never suggested from what the app printed:
    // SAM learns the name the app really asked for from the D-Bus filter's
    // record and allows it when nobody on this computer uses it
    // (`own_names`, option D of 2026-11-18). The app's own words named
    // anything it liked, a terminal's name too (audit D-M6).
    if !p.audio.enabled
        && has(&[
            "pa_context_connect",
            "connection to pulseaudio",
            "alsa lib",
            "cannot find card",
            "pipewire: can't connect",
        ])
    {
        push(s(
            "audio",
            "Sound is off",
            "The app tried to use audio. Turn on sound.",
            set("audio.enabled", "true"),
            RiskLevel::Medium,
        ));
    } else if p.audio.enabled
        && !p.audio.pipewire
        && has(&[
            "pipewire: can't connect",
            "pw_context_connect",
            "failed to connect to pipewire",
        ])
    {
        push(s("pipewire", "The app wants PipeWire directly", "It has sound through PulseAudio, but tried to connect to PipeWire itself. Direct access also reaches cameras and other apps' screen streams; allow it only if sound does not work otherwise.", set("audio.pipewire", "true"), RiskLevel::High));
    }
    if has(&["fusermount", "libfuse.so.2", "appimages require fuse"]) {
        push(s("fuse", "The app starts another AppImage", "It tried to mount an AppImage with FUSE, which is not available in a sandbox. SAM already asks AppImages to unpack themselves instead; if this still fails, the inner app needs its own sandbox.", FixAction::None, RiskLevel::Low));
    }
    drop(push);
    for x in &mut out {
        x.from_app_output = true;
    }
    if signal == Some(11) && out.is_empty() {
        out.push(s(
            "crash",
            "The app crashed",
            "A crash right at start is often a missing system file. Showing all of /usr is the safest first step.",
            set("advanced.host_runtime", "full"),
            RiskLevel::Medium,
        ));
    }
    out
}

/// `(bundled library, system library that needs a newer one)` from a
/// loader error like "/opt/app/usr/lib/libX.so.0: version `V' not found
/// (required by /usr/lib/libY.so.1)".
fn bundled_library_too_old(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        let Some((head, tail)) = line.split_once(": version `") else {
            continue;
        };
        let Some(by) = tail
            .split("(required by ")
            .nth(1)
            .and_then(|r| r.split(')').next())
        else {
            continue;
        };
        if !(by.starts_with("/usr/") || by.starts_with("/lib")) {
            continue;
        }
        // The library that is too old: the last path on the line before the
        // version, inside the app folder.
        let path = head.rsplit(": ").next().unwrap_or(head).trim();
        if !path.starts_with("/opt/app/") {
            continue;
        }
        let lib = path.rsplit('/').next().unwrap_or("");
        if sam_core::permissions::is_library_name(lib) {
            let by_name = by.rsplit('/').next().unwrap_or(by);
            return Some((lib.to_string(), display_safe(by_name, 60)));
        }
    }
    None
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.find(marker).map(|i| &text[i + marker.len()..])
}

/// `EACCES ... '/home/u/x'` or `/home/u/x: Permission denied`, for the
/// person's home folder `home`.
fn denied_home_path(line: &str, home: &std::path::Path) -> Option<String> {
    let l = line.to_lowercase();
    if !(l.contains("permission denied") || l.contains("eacces")) {
        return None;
    }
    // The user's real home folder (e.g. /var/home/… on Fedora Silverblue),
    // which is where the sandbox shows the app its private home.
    let home = format!("{}/", home.display());
    let start = line.find(&home).or_else(|| line.find("/home/"))?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c == '\'' || c == '"' || c == ':' || c.is_whitespace())
        .unwrap_or(rest.len());
    Some(rest[..end].to_string()).filter(|p| p.len() > 6)
}

// --------------------------------------------------------------- ladder

/// Repair steps to try, best first: what the last launch's output suggests,
/// then generic steps. Steps already applied, or that change nothing, are
/// left out.
/// The words of a permission as the switches and tags use them.
fn words(key: &str) -> (String, String) {
    let info = sam_core::permissions::permission_catalog()
        .into_iter()
        .find(|i| i.key == key);
    let title = match key {
        "network.mode" => tr("Full network"),
        "dbus.session.mode" => tr("Session bus: full access"),
        "advanced.host_runtime" => tr("All of /usr"),
        _ => info
            .as_ref()
            .map(|i| i.title.to_string())
            .unwrap_or_else(|| key.to_string()),
    };
    (
        title,
        info.map(|i| i.description.to_string()).unwrap_or_default(),
    )
}

/// What compatibility mode turns on for these settings, in the switches'
/// words (only what it actually changes).
pub fn compat_changes(p: &PermissionSet) -> Vec<String> {
    let wide = sam_profile::compatibility_profile(p);
    sam_core::permissions::permission_catalog()
        .into_iter()
        .filter(|i| p.get_key(i.key).ok() != wide.get_key(i.key).ok())
        .map(|i| words(i.key).0)
        .collect()
}

/// What applying a repair step changes, in one or two complete sentences,
/// including the protection it costs.
pub fn effect(s: &Suggestion, p: &PermissionSet) -> String {
    match &s.action {
        FixAction::Set { key, value } => {
            let (title, desc) = words(key);
            let off = matches!(value.as_str(), "false" | "none" | "minimal");
            // Whole sentences, so a translation can place the setting freely.
            if off {
                sam_core::i18n::trf("Turns off “{setting}”. {explanation}", &[("setting", &words_plain(key)), ("explanation", &desc)])
            } else {
                sam_core::i18n::trf("Turns on “{setting}”. {explanation}", &[("setting", &title), ("explanation", &desc)])
            }
        }
        FixAction::Add { key, value } => {
            let (title, desc) = words(key);
            sam_core::i18n::trf("Adds {value} to “{setting}”. {explanation}", &[("value", &value), ("setting", &title), ("explanation", &desc)])
        }
        FixAction::Replace { key, from, to } => {
            let (title, desc) = words(key);
            sam_core::i18n::trf("Replaces {from} with {to} in “{setting}”. {explanation}", &[("from", &from), ("to", &to), ("setting", &title), ("explanation", &desc)])
        }
        FixAction::Compat => {
            let c = compat_changes(p);
            if c.is_empty() {
                tr("Compatibility mode changes nothing more for these settings.")
            } else {
                sam_core::i18n::trf(
                    "Turns on: {settings}. Each of these weakens the sandbox; once the app works, try turning them off one by one.",
                    &[("settings", &c.join(", "))],
                )
            }
        }
        FixAction::AddArg { value } if value == "--no-sandbox" => {
            tr("Starts the app with --no-sandbox, which turns off the app's own internal sandbox; SAM's sandbox stays.")
        }
        FixAction::AddArg { value } => sam_core::i18n::trf("Starts the app with {value} every time.", &[("value", &value)]),
        FixAction::None => String::new(),
    }
}

/// What the applied repair step `id` changed, over every record of it, for
/// its one switch: a step applied again for another folder, service or
/// argument names each one it added, since switching it off takes back all
/// of them. A value that was there before the step is not named: switching
/// the step off does not take it back. Empty when the step has no record
/// of its own.
pub fn applied_effect(e: &AppEntry, id: &str) -> String {
    let records: Vec<(&sam_core::model::AppliedRepair, &Suggestion)> = e
        .applied_repairs
        .iter()
        .filter_map(|r| r.step.as_ref().map(|s| (r, s)))
        .filter(|(_, s)| s.id == id)
        .collect();
    let Some(&(_, first)) = records.first() else {
        return String::new();
    };
    let p = &e.profile.permissions;
    // Each added to the same list: one sentence naming every value added.
    let same_list = records
        .iter()
        .all(|(_, s)| match (&s.action, &first.action) {
            (FixAction::Add { key, .. }, FixAction::Add { key: k, .. }) => key == k,
            (FixAction::AddArg { .. }, FixAction::AddArg { .. }) => true,
            _ => false,
        });
    if same_list {
        let mut added: Vec<String> = Vec::new();
        for v in records.iter().filter_map(|(r, _)| r.added.as_ref()) {
            if !added.contains(v) {
                added.push(v.clone());
            }
        }
        if !added.is_empty() {
            let mut merged = first.clone();
            if let FixAction::Add { value, .. } | FixAction::AddArg { value } = &mut merged.action {
                *value = added.join(", ");
            }
            return effect(&merged, p);
        }
    }
    let mut out: Vec<String> = Vec::new();
    for (_, s) in records {
        let one = effect(s, p);
        if !out.contains(&one) {
            out.push(one);
        }
    }
    out.join(" ")
}

/// The catalog title of a key (for a switch being turned off).
fn words_plain(key: &str) -> String {
    sam_core::permissions::permission_catalog()
        .into_iter()
        .find(|i| i.key == key)
        .map(|i| i.title.to_string())
        .unwrap_or_else(|| key.to_string())
}

/// Compatibility mode: the full session bus in it is a way out of the
/// sandbox, so it is Dangerous and says so (audit D-H5: "broad access").
pub fn compat_step() -> Suggestion {
    s(
        "compat",
        "Compatibility mode",
        "Grants broad access: the network, all of /usr, X11, GPU, sound and the full session bus. Through the full session bus the app can ask desktop services to run programs outside its sandbox, so this is a way out. Only when nothing else helps, and only for apps you trust.",
        FixAction::Compat,
        RiskLevel::Dangerous,
    )
}

/// Makes the change the hint or repair step `sug` stands for in the app's
/// settings, and notes in `undo` what taking back exactly this step needs
/// (the counterpart of [`revert_step`]). One place for it, so the risk
/// label of a hint is checked against what applying it really changes
/// (owner decision 13 of 2026-11-23).
pub fn apply_step(
    e: &mut AppEntry,
    sug: &Suggestion,
    undo: &mut sam_core::model::AppliedRepair,
) -> anyhow::Result<()> {
    use anyhow::Context;
    match &sug.action {
        FixAction::Set { key, value } => {
            undo.before
                .push((key.clone(), e.profile.permissions.get_key(key)?));
            e.profile.permissions.set_key(key, value)?
        }
        FixAction::Add { key, value } => {
            let mut list: Vec<String> = serde_json::from_value(e.profile.permissions.get_key(key)?)
                .with_context(|| sam_core::i18n::trf("{key} is not a list", &[("key", &key)]))?;
            if !list.contains(value) {
                list.push(value.clone());
                undo.added = Some(value.clone());
            }
            e.profile
                .permissions
                .set_key(key, &serde_json::to_string(&list)?)?;
        }
        FixAction::Replace { key, from, to } => {
            if replace_in(&mut e.profile.permissions, key, from, to)? {
                undo.added = Some(to.clone());
            }
            // The settings kept from before compatibility mode and before
            // the first repair step are replaced too: turning compatibility
            // mode off or an undo of older records never brings the grant
            // back.
            if let Some(p) = e.profile.before_compat.as_mut() {
                replace_in(p, key, from, to)?;
            }
            if let Some(b) = e.repair_backup.as_mut() {
                replace_in(&mut b.permissions, key, from, to)?;
                if let Some(p) = b.before_compat.as_mut() {
                    replace_in(p, key, from, to)?;
                }
            }
        }
        FixAction::Compat => {
            if !e.profile.compatibility_mode {
                e.profile.before_compat = Some(e.profile.permissions.clone());
            }
            e.profile.compatibility_mode = true;
            e.profile.permissions = sam_profile::compatibility_profile(&e.profile.permissions);
        }
        FixAction::AddArg { value } => {
            if !e.profile.args.contains(value) {
                e.profile.args.push(value.clone());
                undo.added = Some(value.clone());
            }
        }
        FixAction::None => anyhow::bail!(
            "“{}” is an explanation only; there is nothing to apply",
            sug.title
        ),
    }
    Ok(())
}

/// The highest level among what applying `st` adds to the app's settings
/// that asks first (Think twice or Dangerous); Low when it adds none of
/// that, or cannot be applied at all (then it grants nothing either).
pub(crate) fn level_added(e: &AppEntry, st: &Suggestion) -> RiskLevel {
    let mut after = e.clone();
    if apply_step(&mut after, st, &mut Default::default()).is_err() {
        return RiskLevel::Low;
    }
    sam_core::risk::new_risks(&e.profile.permissions, &after.profile.permissions)
        .iter()
        .map(|i| i.level)
        .max()
        .unwrap_or(RiskLevel::Low)
}

/// Puts back exactly what the applied repair step `r` changed (already
/// taken out of `e.applied_repairs`), keeping the other steps.
pub fn revert_step(e: &mut AppEntry, r: &sam_core::model::AppliedRepair) -> anyhow::Result<()> {
    use anyhow::Context;
    let step = r
        .step
        .clone()
        .context(sam_core::i18n::tr("damaged repair record"))?;
    match &step.action {
        FixAction::Set { key: set, value } => {
            // Only a setting that still has the value the step gave it: one
            // changed since by the person stays as they set it (audit G-F4).
            let mut by_step = e.profile.permissions.clone();
            by_step.set_key(set, value)?;
            for (key, old) in &r.before {
                if e.profile.permissions.get_key(key)? == by_step.get_key(key)? {
                    e.profile
                        .permissions
                        .set_key(key, &serde_json::to_string(old)?)?;
                }
            }
            // The same in the settings kept for compatibility mode, which
            // turning it off puts back: a copy made while the step was on
            // holds the step's value, and turning compatibility mode off
            // brought the setting back with no step left to switch it off.
            if let Some(kept) = e.profile.before_compat.as_mut() {
                let mut by_step = kept.clone();
                by_step.set_key(set, value)?;
                for (key, old) in &r.before {
                    if kept.get_key(key)? == by_step.get_key(key)? {
                        kept.set_key(key, &serde_json::to_string(old)?)?;
                    }
                }
            }
        }
        FixAction::Add { key, .. } => {
            if let Some(v) = &r.added {
                let mut list: Vec<String> =
                    serde_json::from_value(e.profile.permissions.get_key(key)?)?;
                list.retain(|x| x != v);
                e.profile
                    .permissions
                    .set_key(key, &serde_json::to_string(&list)?)?;
                // Also from the settings kept for compatibility mode, which
                // turning it off puts back: otherwise the folder or service
                // came back then, with no step left to switch it off.
                if let Some(kept) = e.profile.before_compat.as_mut() {
                    let mut list = list_of(kept, key);
                    if list.contains(v) {
                        list.retain(|x| x != v);
                        kept.set_key(key, &serde_json::to_string(&list)?)?;
                    }
                }
            }
        }
        FixAction::Replace { key, from, to } => {
            // Never back to a grant SAM refuses as new (owner decision 10
            // of 2026-11-23): the folder of the app's own stays.
            if !sam_core::places::refused_tmp_grant(from, &sam_core::util::home_dir()) {
                let mut list = list_of(&e.profile.permissions, key);
                if r.added.as_deref() == Some(to.as_str()) {
                    list.retain(|x| x != to);
                }
                if !list.contains(from) {
                    list.push(from.clone());
                }
                e.profile
                    .permissions
                    .set_key(key, &serde_json::to_string(&list)?)?;
            }
        }
        FixAction::Compat => {
            // Only while compatibility mode is still on. Turned off
            // meanwhile, its settings from before are back already, and
            // the settings stay as they are: never the recommendation,
            // which after an update comes from the new version and is put
            // in place only with a yes.
            if e.profile.compatibility_mode {
                e.profile.permissions = e
                    .profile
                    .before_compat
                    .take()
                    .unwrap_or_else(|| e.recommended.clone());
                e.profile.compatibility_mode = false;
            }
        }
        FixAction::AddArg { .. } => {
            if let Some(v) = &r.added {
                e.profile.args.retain(|x| x != v);
            }
        }
        FixAction::None => {}
    }
    // A step applied again for another folder or service has a record for
    // each time: it stays listed until its last record is taken back, so
    // the list and the records never disagree (and the ladder does not
    // offer a step that is still on).
    if !has_record(e, &step.id) {
        e.repairs_applied.retain(|id| *id != step.id);
    }
    // The copy from before the first step stays while any step is listed:
    // a step SAM 0.1.0 listed only by name is switched off by putting that
    // copy back (owner decision C of 2026-11-30). Before, switching off
    // the last newer step, or its failed trial, dropped the copy while
    // such a step was still listed, and "Switch off all repair steps" was
    // no longer offered.
    if e.applied_repairs.is_empty() && e.repairs_applied.is_empty() {
        e.repair_backup = None;
    }
    Ok(())
}

/// Whether the app's record holds a record of its own of the applied
/// repair step `id` (SAM 0.1.0 listed steps by id only, with none).
pub fn has_record(e: &AppEntry, id: &str) -> bool {
    e.applied_repairs
        .iter()
        .any(|r| r.step.as_ref().is_some_and(|s| s.id == id))
}

/// The repair steps the app's record lists only by name, as SAM 0.1.0
/// saved them: ids in `repairs_applied` with no record of their own.
/// SAM 0.1.0 kept one copy of the settings from before the first step
/// (`repair_backup`) and nothing about what each step changed, so no code
/// can tell afterwards which change came from which step. Such steps are
/// switched off together, by putting that copy back, never one by one
/// (owner decision C of 2026-11-30).
pub fn old_steps(e: &AppEntry) -> Vec<&str> {
    e.repairs_applied
        .iter()
        .filter(|id| !has_record(e, id))
        .map(String::as_str)
        .collect()
}

/// Whether "Switch off all repair steps" (`sam-jail repair --undo`) has
/// something to switch off: while a step is listed or has a record, or the
/// copy from before the first step is kept. The one rule for
/// [`crate::Sam::undo_repairs`] and the command line's `can_undo` and its
/// hint; the app's page asks the same of the record it shows. Before, the
/// command line asked for the copy only, which an older SAM dropped while
/// a step of SAM 0.1.0 was still listed.
pub fn can_undo_repairs(e: &AppEntry) -> bool {
    !e.repairs_applied.is_empty() || !e.applied_repairs.is_empty() || e.repair_backup.is_some()
}

/// How "Switch off all repair steps" switches off the steps of an app
/// ([`switch_off_all`]; owner decision C of 2026-11-30).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SwitchOffAll {
    /// Only steps with a record of their own: each is taken back, newest
    /// first, taking back only what it changed; the compatibility mode
    /// step puts back all settings from before it, as turning that mode
    /// off does.
    OneByOne,
    /// A step of SAM 0.1.0 is listed, or only the copy from before the
    /// first step is kept: that whole copy comes back.
    Copy,
    /// A step of SAM 0.1.0 is listed and that copy is missing: SAM's
    /// recommendation takes its place, with compatibility mode and
    /// `--no-sandbox` off.
    Recommendation,
}

/// How "Switch off all repair steps" switches off the steps of `e`, or
/// none when there is nothing to switch off ([`can_undo_repairs`]).
pub fn switch_off_all(e: &AppEntry) -> Option<SwitchOffAll> {
    if !can_undo_repairs(e) {
        None
    } else if old_steps(e).is_empty() && !e.applied_repairs.is_empty() {
        Some(SwitchOffAll::OneByOne)
    } else if e.repair_backup.is_some() {
        Some(SwitchOffAll::Copy)
    } else {
        Some(SwitchOffAll::Recommendation)
    }
}

/// Switches off repair steps of `e` in place: the step `step` (every
/// record of it, newest first), or, without one, all of them as
/// [`switch_off_all`] says. The one place where steps are switched off on
/// request, so [`crate::Sam::switch_off_steps`] and the page's preview
/// ([`switch_off_preview`]) judge the same result. Refused: nothing to
/// switch off, a step that is not applied, and a step that a record saved
/// by SAM 0.1.0 lists only by name, which is switched off only with all
/// steps (owner decision C of 2026-11-30).
pub fn switch_off(e: &mut AppEntry, step: Option<&str>) -> anyhow::Result<SwitchOffAll> {
    if let Some(step_id) = step {
        if old_steps(e).contains(&step_id) {
            anyhow::bail!(
                "{}",
                sam_core::i18n::trf(
                    "SAM 0.1.0 applied the repair step '{step_id}' without saving what it changed, so the steps of SAM 0.1.0 can only be switched off together: use “Switch off all repair steps” on the app's page, or sam-jail repair {app} --undo.",
                    &[("step_id", &step_id), ("app", &e.id)],
                )
            );
        }
        if !has_record(e, step_id) {
            anyhow::bail!(
                "{}",
                sam_core::i18n::trf(
                    "the repair step '{step_id}' is not applied",
                    &[("step_id", &step_id)],
                )
            );
        }
        while let Some(i) = e
            .applied_repairs
            .iter()
            .rposition(|r| r.step.as_ref().is_some_and(|s| s.id == step_id))
        {
            let r = e.applied_repairs.remove(i);
            revert_step(e, &r)?;
        }
        return Ok(SwitchOffAll::OneByOne);
    }
    let Some(way) = switch_off_all(e) else {
        anyhow::bail!(
            "{}",
            sam_core::i18n::trf(
                "no repair steps to undo for {app}",
                &[("app", &e.display_name())]
            )
        )
    };
    if way == SwitchOffAll::OneByOne {
        for r in e.applied_repairs.clone().iter().rev() {
            revert_step(e, r)?;
        }
    } else {
        e.profile = match e.repair_backup.clone() {
            Some(copy) => copy,
            None => {
                // As narrow as SAM can tell: without the copy, SAM cannot
                // tell whether `--no-sandbox` was set before the first step.
                let off = arguments_added_by_steps(e);
                sam_core::model::SandboxProfile {
                    permissions: e.recommended.clone(),
                    args: e
                        .profile
                        .args
                        .iter()
                        .filter(|a| *a != NO_SANDBOX && !off.contains(a))
                        .cloned()
                        .collect(),
                    ..Default::default()
                }
            }
        };
    }
    e.repair_backup = None;
    e.repairs_applied.clear();
    e.applied_repairs.clear();
    e.tried_repairs.clear();
    Ok(way)
}

/// The settings that turning compatibility mode off gives the profile `p`:
/// the settings it keeps from before it, or, when it keeps none (an odd
/// record, one SAM 0.1.0 saved, say), the app's recommended settings
/// `recommended`, as `Sam::set_compat` puts them in place; with
/// compatibility mode off, the settings themselves.
fn settings_without_compat<'a>(
    p: &'a sam_core::model::SandboxProfile,
    recommended: &'a sam_core::permissions::PermissionSet,
) -> &'a sam_core::permissions::PermissionSet {
    match (p.compatibility_mode, &p.before_compat) {
        (true, Some(kept)) => kept,
        (true, None) => recommended,
        (false, _) => &p.permissions,
    }
}

/// What going from the settings `now` to `after` turns on that waits for a
/// yes, each named with its level: what `after` adds that is rated Think
/// twice or Dangerous ([`sam_core::risk::new_risks`]), compatibility mode
/// turned on, what turning compatibility mode off would then give beyond
/// what it gives now (see below; `recommended` is the app's recommended
/// settings), and each start argument `after` adds, counted as Dangerous
/// (such as `--no-sandbox`, which turns off the app's own sandbox, and
/// which [`sam_core::risk`] does not rate as a setting).
pub fn turned_on(
    now: &sam_core::model::SandboxProfile,
    after: &sam_core::model::SandboxProfile,
    recommended: &sam_core::permissions::PermissionSet,
) -> Vec<String> {
    let mut out: Vec<String> = sam_core::risk::new_risks(&now.permissions, &after.permissions)
        .iter()
        .map(|i| format!("{} ({})", i.title, i.level.words()))
        .collect();
    if after.compatibility_mode && !now.compatibility_mode {
        out.push(format!(
            "{} ({})",
            tr("Compatibility mode"),
            RiskLevel::Dangerous.words()
        ));
    }
    // With compatibility mode on in `after`, turning it off puts the
    // settings it keeps from before it (`before_compat`) in place, or the
    // recommendation when it keeps none, without a yes. So what that gives
    // beyond what turning it off gives now counts too
    // ([`settings_without_compat`]). Before, putting back a copy from
    // before the first repair step, with compatibility mode on now and in
    // the copy, brought wider kept settings back unnamed, and the person's
    // own switch turned them on later (review 3 of the repair-steps change,
    // J), and a copy that keeps none brought the recommendation back
    // unnamed the same way (re-check 2, N3).
    if after.compatibility_mode {
        let back_now = settings_without_compat(now, recommended);
        let back_after = settings_without_compat(after, recommended);
        for i in sam_core::risk::new_risks(back_now, back_after) {
            let named = format!("{} ({})", i.title, i.level.words());
            if !out.contains(&named) {
                out.push(format!(
                    "{} ({})",
                    sam_core::i18n::trf(
                        "{setting}, once compatibility mode is turned off",
                        &[("setting", &i.title)]
                    ),
                    i.level.words()
                ));
            }
        }
    }
    for a in after.args.iter().filter(|a| !now.args.contains(a)) {
        out.push(format!(
            "{} ({})",
            sam_core::i18n::trf("Start option {arg}", &[("arg", &display_safe(a, 80))]),
            RiskLevel::Dangerous.words()
        ));
    }
    out
}

/// The fingerprint of switching off repair steps as a page shows it: the
/// settings now, the settings that switching off puts in place, and the
/// app's recommended settings (which turning compatibility mode off may
/// put in place, [`turned_on`]), so a yes given on the page covers exactly
/// what it showed.
pub fn switch_off_fingerprint(
    now: &sam_core::model::SandboxProfile,
    after: &sam_core::model::SandboxProfile,
    recommended: &sam_core::permissions::PermissionSet,
) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(serde_json::to_vec(&(now, after, recommended))?);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// What switching off repair steps would turn on, for a page that asks
/// first: [`turned_on`] and [`switch_off_fingerprint`] of [`switch_off`]
/// applied to a copy of the record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SwitchOffPreview {
    pub adds: Vec<String>,
    /// Whether switching off turns "your files" on or raises it
    /// ([`raises_your_files`]): the question then says that it also shows
    /// places outside the home.
    pub shows_places_outside_home: bool,
    pub fingerprint: String,
}

/// [`SwitchOffPreview`] of switching off `step` (or all steps) of `e`;
/// none when that is refused (nothing to switch off, a step of SAM 0.1.0
/// alone).
pub fn switch_off_preview(e: &AppEntry, step: Option<&str>) -> Option<SwitchOffPreview> {
    let mut after = e.clone();
    switch_off(&mut after, step).ok()?;
    Some(SwitchOffPreview {
        adds: turned_on(&e.profile, &after.profile, &e.recommended),
        shows_places_outside_home: raises_your_files(&e.profile, &after.profile, &e.recommended),
        fingerprint: switch_off_fingerprint(&e.profile, &after.profile, &e.recommended).ok()?,
    })
}

/// Whether going from the settings `now` to `after` turns "your files" on
/// or raises its access, by the one rule
/// ([`sam_core::permissions::turns_on_your_files`]): directly, or once
/// compatibility mode, on in `after`, is turned off and puts back the
/// settings it keeps (as [`turned_on`] counts them). A step that lowered
/// "your files" (the `your-files` offer applied over read and write)
/// raises it again when switched off; so may the copy from before the
/// first step and the settings kept from before compatibility mode.
pub fn raises_your_files(
    now: &sam_core::model::SandboxProfile,
    after: &sam_core::model::SandboxProfile,
    recommended: &sam_core::permissions::PermissionSet,
) -> bool {
    use sam_core::permissions::turns_on_your_files;
    turns_on_your_files(&now.permissions.filesystem, &after.permissions.filesystem)
        || (after.compatibility_mode
            && turns_on_your_files(
                &settings_without_compat(now, recommended).filesystem,
                &settings_without_compat(after, recommended).filesystem,
            ))
}

/// The arguments the applied repair steps of the app added, which a reset
/// takes off: each one a step with its own record added, and `--no-sandbox`
/// of the step `chromium-no-sandbox` when a record saved by SAM 0.1.0 lists
/// it by name only (the one step of SAM 0.1.0 that adds an argument).
/// That one stays when the copy from before the first step has it: it was
/// set before the first step. Without that copy SAM cannot tell, and takes
/// it off (owner decision C of 2026-11-30).
pub fn arguments_added_by_steps(e: &AppEntry) -> Vec<String> {
    let mut out: Vec<String> = e
        .applied_repairs
        .iter()
        .filter(|r| {
            r.step
                .as_ref()
                .is_some_and(|s| matches!(s.action, FixAction::AddArg { .. }))
        })
        .filter_map(|r| r.added.clone())
        .collect();
    let before = e
        .repair_backup
        .as_ref()
        .is_some_and(|b| b.args.iter().any(|a| a == NO_SANDBOX));
    if old_steps(e).contains(&no_sandbox().id.as_str()) && !before {
        out.push(NO_SANDBOX.into());
    }
    out
}

/// After a start: repair steps on trial that the start proved are kept
/// (`worked`), or undone and remembered as tried when it failed (owner
/// decision of 2026-11-18; night run N3). Newest first, so each step finds
/// the settings it changed. Returns the titles of the undone steps, each
/// once. A step applied more than once counts as undone, and as tried,
/// only when its last record is taken back. Steps a record saved by SAM
/// 0.1.0 lists only by name have no record and are never on trial: a
/// failed start of a newer step takes back that step alone, and they stay
/// listed with the copy from before the first step, which switches them
/// off together (owner decision C of 2026-11-30).
pub fn judge_trials(e: &mut AppEntry, worked: bool) -> Vec<String> {
    let mut undone = Vec::new();
    let mut i = e.applied_repairs.len();
    while i > 0 {
        i -= 1;
        if !e.applied_repairs[i].on_trial {
            continue;
        }
        if worked {
            e.applied_repairs[i].on_trial = false;
            continue;
        }
        let r = e.applied_repairs.remove(i);
        let (id, title) = r
            .step
            .as_ref()
            .map(|s| (s.id.clone(), s.title.clone()))
            .unwrap_or_default();
        if revert_step(e, &r).is_ok() {
            // A step applied again for another folder or service whose
            // earlier apply stays is still on: it is neither marked as
            // tried nor named as switched off, since its switch stays on.
            // Only with its last record gone does it count as undone (and
            // a step applied twice is named once).
            if has_record(e, &id) {
                continue;
            }
            if !e.tried_repairs.contains(&id) {
                e.tried_repairs.push(id);
            }
            if !undone.contains(&title) {
                undone.push(title);
            }
        } else {
            // Could not be undone (damaged record): keep it, judged.
            let mut r = r;
            r.on_trial = false;
            e.applied_repairs.insert(i, r);
        }
    }
    undone
}

/// SAM's own repair steps, from mild to strong, each labelled as the risk
/// catalog rates what applying it adds (owner decision 17 of 2026-11-23:
/// honest risk words): nested namespaces are Some access, turning off the
/// syscall filter is Think twice.
fn own_steps() -> [Suggestion; 7] {
    [
        s(
            "full-usr",
            "Show all of /usr",
            "Most crashes at start are a system file hidden by SAM's minimal view.",
            set("advanced.host_runtime", "full"),
            RiskLevel::Medium,
        ),
        s(
            "x11",
            "Turn on X11",
            "For apps without Wayland support, or whose window does not appear.",
            set("display.x11", "true"),
            RiskLevel::High,
        ),
        s(
            "gpu",
            "Turn on GPU acceleration",
            "Some apps refuse to start without hardware graphics.",
            set("devices.gpu", "true"),
            RiskLevel::Medium,
        ),
        s(
            "userns",
            "Allow nested namespaces",
            "Needed by apps that start their own sandbox (Chromium, Electron, WebKit).",
            set("advanced.allow_userns", "true"),
            RiskLevel::Medium,
        ),
        s(
            "seccomp-baseline",
            "Turn off the baseline syscall filter",
            "Rarely needed: some apps use kernel interfaces the filter blocks.",
            set("advanced.seccomp_baseline", "false"),
            RiskLevel::High,
        ),
        s(
            "writable-appdir",
            "Writable app folder",
            "For apps that save next to themselves.",
            set("advanced.writable_appdir", "true"),
            RiskLevel::Low,
        ),
        compat_step(),
    ]
}

pub fn ladder(e: &AppEntry, cfg: &Config, paths: &sam_core::Paths) -> Vec<Suggestion> {
    ladder_for(e, cfg, paths, chromium_sandbox_blocked())
}

/// [`ladder`] with whether this computer blocks Chromium's own sandbox.
fn ladder_for(
    e: &AppEntry,
    cfg: &Config,
    paths: &sam_core::Paths,
    chromium_blocked: bool,
) -> Vec<Suggestion> {
    let p = &e.profile.permissions;
    let mut steps: Vec<Suggestion> = e
        .last_launch
        .as_ref()
        .map(|l| l.findings.clone())
        .unwrap_or_default();
    steps.extend(own_steps());
    if chromium_blocked
        && e.detection
            .as_ref()
            .is_some_and(|d| d.requirements.electron)
    {
        steps.insert(steps.len().saturating_sub(1), no_sandbox());
    }
    // "Never offer compatibility mode" (Preferences): never (audit U-M9).
    if cfg.compatibility.behavior == sam_core::config::CompatBehavior::Never {
        steps.retain(|st| !matches!(st.action, FixAction::Compat));
    }
    let mut seen = Vec::new();
    steps.retain(|st| {
        let keep = !seen.contains(&st.id)
            && !e.repairs_applied.contains(&st.id)
            // Tried, did not help, undone: not again.
            && !e.tried_repairs.contains(&st.id)
            && !matches!(st.action, FixAction::None)
            // A terminal program has no window: display steps cannot help.
            && !(e.metadata.terminal && matches!(st.id.as_str(), "x11" | "gpu"))
            // Needs overlays: Bubblewrap 0.11+ and a filesystem that can
            // hold the app's changes.
            && !(st.id == "writable-appdir" && !sam_core::host::overlay_works_in(&paths.overlays_dir()))
            && changes_something(p, e.profile.compatibility_mode, &e.profile.args, &st.action);
        seen.push(st.id.clone());
        keep
    });
    // A step is never labelled lower than what applying it adds to these
    // settings, as for the hints: a step from the app's output that turns
    // on the network next to a home already allowed is Dangerous, whatever
    // its own label says. The window asks by this label (owner decision 13
    // of 2026-11-23).
    for st in &mut steps {
        st.risk = st.risk.max(level_added(e, st));
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{confirm_hint, confirm_step};
    use sam_core::Paths;

    /// An older grant of /tmp or of a known socket folder in it
    /// gets a hint that replaces it with the folder of the app's own,
    /// writable ones first, one after the other; it is offered also after
    /// a failed trial. The writable one asks first (it adds a writable
    /// folder), the read-only one does not; a grant through a link to /tmp
    /// gets none (owner decision 10 of 2026-11-23).
    #[test]
    fn an_older_tmp_grant_gets_a_hint_to_a_folder_of_its_own() {
        let mut e = AppEntry {
            id: "appimage-older-1a2b".into(),
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        let own = "/tmp/sam-appimage-older-1a2b".to_string();
        let hint = |e: &AppEntry| {
            hints(e, false)
                .into_iter()
                .find(|h| h.id == "tmp-own-folder")
        };
        assert!(hint(&e).is_none(), "no grant, no hint");
        // An older grant through a link to /tmp is left out at each start,
        // so the app does not see /tmp through it: no hint.
        let t = tempfile::tempdir().unwrap();
        let link = t.path().join("t");
        std::os::unix::fs::symlink("/tmp", &link).unwrap();
        e.profile.permissions.filesystem.custom_write = vec![link.display().to_string()];
        assert!(hint(&e).is_none(), "a grant through a link");
        e.profile.permissions.filesystem.custom_write = vec!["/a".into(), "/tmp".into()];
        e.profile.permissions.filesystem.custom_read = vec!["/tmp/.X11-unix".into()];
        e.tried_repairs.push("tmp-own-folder".into());
        let first = hint(&e).expect("a hint for the writable grant");
        assert_eq!(
            first.action,
            FixAction::Replace {
                key: "filesystem.custom_write".into(),
                from: "/tmp".into(),
                to: own.clone(),
            }
        );
        assert!(first.risk >= RiskLevel::High, "{:?}", first.risk);
        let err = confirm_hint(&e, &first, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("hint-needs-yes"));
        assert!(effect(&first, &e.profile.permissions).starts_with("Replaces /tmp with /tmp/sam-"));
        apply_step(&mut e, &first, &mut Default::default()).unwrap();
        assert_eq!(
            e.profile.permissions.filesystem.custom_write,
            vec!["/a".to_string(), own.clone()]
        );
        let next = hint(&e).expect("then the read-only grant");
        assert_eq!(
            next.action,
            FixAction::Replace {
                key: "filesystem.custom_read".into(),
                from: "/tmp/.X11-unix".into(),
                to: own.clone(),
            }
        );
        assert!(next.risk < RiskLevel::High, "{:?}", next.risk);
        assert!(confirm_hint(&e, &next, false).is_ok());
        apply_step(&mut e, &next, &mut Default::default()).unwrap();
        assert_eq!(
            e.profile.permissions.filesystem.custom_read,
            vec![own.clone()]
        );
        assert!(hint(&e).is_none(), "nothing left to replace");
        // The folder of its own is in the list already: the grant goes.
        e.profile.permissions.filesystem.custom_read = vec![own.clone(), "/tmp".into()];
        let again = hint(&e).unwrap();
        apply_step(&mut e, &again, &mut Default::default()).unwrap();
        assert_eq!(e.profile.permissions.filesystem.custom_read, vec![own]);
    }

    /// Compatibility mode lists only what it actually changes, in the words
    /// of the switches.
    #[test]
    fn compatibility_mode_names_only_what_it_changes() {
        let mut p = PermissionSet::strict_gui();
        let all = compat_changes(&p);
        assert!(
            all.contains(&"Full network".to_string())
                && all.contains(&"X11 / XWayland".to_string()),
            "{all:?}"
        );
        p.display.x11 = true;
        assert!(
            !compat_changes(&p).contains(&"X11 / XWayland".to_string()),
            "already on, so not listed"
        );
    }

    /// A repair step says in a sentence what it turns on or off, with the
    /// switch's own explanation of what that allows.
    #[test]
    fn a_repair_step_says_what_it_changes_and_costs() {
        let p = PermissionSet::strict_gui();
        let x11 = Suggestion {
            id: "x11".into(),
            title: "X11".into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: "display.x11".into(),
                value: "true".into(),
            },
            risk: RiskLevel::High,
            from_app_output: false,
        };
        let t = effect(&x11, &p);
        assert!(
            t.starts_with("Turns on “X11 / XWayland”.") && t.contains("observe input"),
            "{t}"
        );
        let off = Suggestion {
            action: FixAction::Set {
                key: "advanced.seccomp_baseline".into(),
                value: "false".into(),
            },
            ..x11.clone()
        };
        assert!(
            effect(&off, &p).starts_with("Turns off “Baseline syscall filter”."),
            "{}",
            effect(&off, &p)
        );
        let compat = Suggestion {
            action: FixAction::Compat,
            ..x11
        };
        assert!(effect(&compat, &p).contains("Full network"));
    }

    /// The one switch of a step applied for two folders names both, since
    /// switching it off takes back both, and not a folder that was there
    /// before; a step applied once says what it says alone, and a step
    /// with no record of its own says nothing.
    #[test]
    fn the_switch_of_a_step_applied_twice_names_both_folders() {
        let grant = |dir: &str| sam_core::model::AppliedRepair {
            step: Some(Suggestion {
                id: "grant-folder".into(),
                title: "Access to a folder was denied".into(),
                explanation: String::new(),
                action: FixAction::Add {
                    key: "filesystem.custom_write".into(),
                    value: dir.into(),
                },
                risk: RiskLevel::High,
                from_app_output: true,
            }),
            added: Some(dir.into()),
            ..Default::default()
        };
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        assert_eq!(applied_effect(&e, "grant-folder"), "");
        e.applied_repairs = vec![grant("~/Projects/A")];
        let once = applied_effect(&e, "grant-folder");
        assert!(once.starts_with("Adds ~/Projects/A to "), "{once}");
        e.applied_repairs.push(grant("~/Projects/B"));
        let twice = applied_effect(&e, "grant-folder");
        assert!(
            twice.starts_with("Adds ~/Projects/A, ~/Projects/B to "),
            "{twice}"
        );
        // A folder that was there before the step is not named: switching
        // the step off does not take it back.
        let mut there = grant("~/Before");
        there.added = None;
        e.applied_repairs.insert(0, there);
        let named = applied_effect(&e, "grant-folder");
        assert!(
            named.starts_with("Adds ~/Projects/A, ~/Projects/B to "),
            "{named}"
        );
    }

    /// What the app prints never gets it a bus name, whatever name it
    /// claims it needs (a terminal's name runs host commands; audit D-M6):
    /// names come only from the D-Bus filter's record (`own_names`).
    #[test]
    fn the_apps_own_words_never_give_it_a_bus_name() {
        let p = PermissionSet::default();
        for log in [
            "kf.dbusaddons: Failed to register name 'com.nextcloud.desktopclient.nextcloud' with DBUS",
            "Failed to register name 'org.gnome.Terminal' with DBUS",
            "failed to acquire bus name 'org.kde.konsole'",
            "Could not register D-Bus service 'org.example.App'",
            "Unable to register service 'org.example.App'",
        ] {
            assert!(
                !analyze(log, &p, None)
                    .iter()
                    .any(|s| matches!(&s.action, FixAction::Add { key, .. } if key == "dbus.session.own")),
                "{log}"
            );
        }
    }

    /// What the app prints never gets it a terminal to talk to either: a
    /// terminal runs any command it is sent, outside the sandbox (audit
    /// D-M6, the TALK half: "Allow just this service" was offered as
    /// harmless). An ordinary service is still offered, asking first.
    #[test]
    fn the_apps_own_words_never_give_it_a_terminal_to_talk_to() {
        let mut p = PermissionSet::strict_gui();
        p.dbus.session.mode = DbusMode::Filtered;
        for name in [
            "org.gnome.Terminal",
            "org.gnome.Terminal.Factory0",
            "org.kde.konsole",
            "org.kde.konsole-4242",
            "org.kde.yakuake",
            "org.xfce.Terminal5",
            "org.guake3.RemoteControl",
        ] {
            let log = format!("GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: The name {name} was not provided by any .service files");
            let out = analyze(&log, &p, None);
            assert!(
                !out.iter()
                    .any(|s| matches!(&s.action, FixAction::Add { .. })),
                "{name}: {out:#?}"
            );
            assert!(
                out.iter().any(|s| s.id == "dbus-name-refused"),
                "{name}: says why: {out:#?}"
            );
        }
        let log = "The name org.example.Viewer was not provided by any .service files";
        assert!(analyze(log, &p, None).iter().any(|s| matches!(
            &s.action,
            FixAction::Add { key, value } if key == "dbus.session.allow" && value == "org.example.Viewer"
        )));
    }

    #[test]
    fn analyzer_maps_errors_to_fixes() {
        let p = PermissionSet::strict_gui();
        let ids = |out: &str| {
            analyze(out, &p, None)
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("./app: error while loading shared libraries: libfoo.so.1: cannot open shared object file"), vec!["libs-missing"]);
        assert_eq!(
            ids("(app:2): Gdk-ERROR **: Failed to create XKB keymap"),
            vec!["system-data"]
        );
        assert_eq!(ids("Error: Missing X server or $DISPLAY"), vec!["x11"]);
        // Audacity 4: Qt forced to xcb, with colour codes from its logger.
        let audacity = "\x1b[1;33m20:59:06.972 | WARN  | main_thread     | Qt              | could not connect to display \x1b[0m\n\x1b[1;32m20:59:06.973 | INFO  | main_thread     | Qt              | Could not load the Qt platform plugin \"xcb\" in \"\" even though it was found.\x1b[0m\n/opt/app/AppRun: line 34:     6 Aborted                    (core dumped)";
        assert!(
            ids(audacity).contains(&"x11".to_string()),
            "{:?}",
            ids(audacity)
        );
        assert_eq!(
            ids("Error: getaddrinfo ENOTFOUND api.example.com"),
            vec!["network"]
        );
        let home = sam_core::util::home_dir().display().to_string();
        assert_eq!(
            ids(&format!(
                "EACCES: permission denied, open '{home}/Projects/x.txt'"
            )),
            vec!["grant-folder"]
        );
        // Homes outside /home (Fedora Silverblue, root) are recognised too.
        if !home.starts_with("/home/") {
            assert_eq!(
                ids(&format!("permission denied: '{home}/Music/a.mp3'")),
                vec!["grant-folder"]
            );
        }
        assert_eq!(
            ids(&format!(
                "EACCES: permission denied, open '{home}/.ssh/id_ed25519'"
            )),
            vec!["grant-folder-refused"]
        );
        assert_eq!(
            ids("ServiceUnknown: The name org.freedesktop.systemd1 was not provided"),
            vec!["dbus-name-refused"]
        );
        assert!(analyze("Error: getaddrinfo ENOTFOUND x", &p, None)
            .iter()
            .all(|s| s.from_app_output));
        assert!(analyze(
            "error while loading shared libraries: <img src=x>: cannot open",
            &p,
            None
        )[0]
        .explanation
        .contains("‹img"));
        assert_eq!(ids("org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.secrets was not provided"), vec!["keyring"]);
        // Offered only where Bubblewrap can do it (0.11+, overlays).
        let expected: Vec<&str> = if sam_core::host::bwrap_supports_overlay() {
            vec!["writable-appdir"]
        } else {
            vec![]
        };
        assert_eq!(
            ids("touch: cannot touch '/opt/app/settings.ini': Read-only file system"),
            expected
        );
        assert_eq!(
            ids("/lib/libc.so.6: version `GLIBC_2.99' not found"),
            vec!["glibc"]
        );
        // A bundled library too old for a system library that needs it
        // (regression: ImHex bundles libsystemd 249, the system's libmount
        // needs 251, and SAM had no step for it).
        let imhex = "/opt/app/usr/bin/imhex: /opt/app/usr/bin/../lib/libsystemd.so.0: version `LIBSYSTEMD_251' not found (required by /usr/lib/libmount.so.1)";
        let found = analyze(imhex, &p, None);
        assert_eq!(
            found.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            vec!["system-library"]
        );
        assert!(
            matches!(&found[0].action, FixAction::Add { key, value } if key == "advanced.system_libraries" && value == "libsystemd.so.0")
        );
        assert!(found[0].explanation.contains("libmount.so.1"));
        assert_eq!(ids("ERROR eframe::native::run] Exiting because of error: WGPU error: Failed to create surface for any enabled backend"), vec!["gpu"]);
        assert!(ids("all good").is_empty());
        assert_eq!(analyze("", &p, Some(11))[0].id, "crash");
        // Nested namespaces are off by default: allowing them comes first;
        // when they are on already, starting without Chromium's sandbox, but
        // only where this computer blocks it (audit A1).
        let zygote = |p: &PermissionSet, blocked: bool| {
            analyze_with("Zygote process exited prematurely", p, None, blocked)
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(zygote(&p, true), vec!["userns"]);
        let mut nested = p.clone();
        nested.advanced.allow_userns = true;
        assert_eq!(zygote(&nested, true), vec!["chromium-no-sandbox"]);
        assert!(zygote(&nested, false).is_empty(), "not where it works");
    }

    /// A folder the app names in its output is judged where it leads: with
    /// `..` it can name `/tmp`, another home or the whole computer while
    /// it still starts with the home, so it is never offered. A password
    /// store the app asks for is offered at the keyring switch's level
    /// (review 2026-11-23).
    #[test]
    fn a_folder_or_password_store_from_the_apps_words_is_judged_where_it_leads() {
        let p = PermissionSet::strict_gui();
        let home = sam_core::util::home_dir().display().to_string();
        for out in [
            format!("EACCES: permission denied, open '{home}/x/../../../tmp/f'"),
            format!("EACCES: permission denied, open '{home}/x/../../other/f'"),
        ] {
            let got: Vec<_> = analyze(&out, &p, None).into_iter().map(|s| s.id).collect();
            assert_eq!(got, vec!["grant-folder-refused"], "{out}");
        }
        let step = analyze(
            "org.freedesktop.DBus.Error.ServiceUnknown: The name org.gnome.OnlineAccounts was not provided",
            &p,
            None,
        );
        assert_eq!(step.len(), 1, "{step:?}");
        assert_eq!(step[0].id, "dbus-name");
        assert_eq!(step[0].risk, RiskLevel::High);
    }

    /// The home the "your files" offer is judged in by its tests: a fixed
    /// one, so the runner's own home (which may hold a space, a quote or a
    /// colon, where the reading of the app's line ends) never decides them.
    const TEST_HOME: &str = "/home/sam-test-home";

    /// What the app's line "permission denied" for `path` gets, judged in
    /// [`TEST_HOME`] for the settings `p`.
    fn denied_in_test_home(path: &str, p: &PermissionSet) -> Vec<Suggestion> {
        analyze_in(
            &format!("EACCES: permission denied, open '{path}'"),
            p,
            None,
            false,
            std::path::Path::new(TEST_HOME),
        )
    }

    /// A file directly in the home that the app could not open gets "your
    /// files" read-only offered in place of the whole home, which SAM never
    /// offers: Think twice, from the app's own words (so it always waits for
    /// a yes), saying that it also shows places outside the home, and
    /// applied it turns on "your files" read-only and nothing else: not the
    /// whole home, not read and write, no extra folder.
    #[test]
    fn a_file_at_the_top_of_the_home_gets_your_files_read_only_and_nothing_else() {
        let p = PermissionSet::strict_gui();
        let found = denied_in_test_home(&format!("{TEST_HOME}/notes.txt"), &p);
        assert_eq!(found.len(), 1, "{found:?}");
        let st = &found[0];
        assert_eq!(st.id, "your-files");
        assert_eq!(st.action, set("filesystem.files", "ro"));
        assert_eq!(st.risk, RiskLevel::High);
        assert!(st.from_app_output, "not marked as the app's own words");
        assert!(
            st.explanation
                .contains(&sam_core::permissions::your_files_outside_home_note()),
            "{}",
            st.explanation
        );
        let mut e = AppEntry::default();
        e.profile.permissions = p.clone();
        apply_step(&mut e, st, &mut Default::default()).unwrap();
        let mut want = p.clone();
        want.filesystem.files = Access::Ro;
        assert_eq!(
            e.profile.permissions, want,
            "more than your files read-only"
        );
    }

    /// "Your files" is offered only for a visible name directly in the home
    /// and only to an app that has neither "your files" nor the whole home:
    /// a hidden name at the top, a visible name that is a start place or
    /// another sensitive place (`~/bin`), a path inside a hidden folder, a
    /// path outside the home or one with `..` keep today's answer, and an
    /// app that already has either setting gets no such offer.
    #[test]
    fn your_files_is_offered_only_for_a_visible_name_at_the_top() {
        let p = PermissionSet::strict_gui();
        let ids = |path: &str, p: &PermissionSet| -> Vec<String> {
            denied_in_test_home(path, p)
                .into_iter()
                .map(|s| s.id)
                .collect()
        };
        for (path, today) in [
            (format!("{TEST_HOME}/.netrc"), "grant-folder-refused"),
            (format!("{TEST_HOME}/.hidden-notes"), "grant-folder-refused"),
            (format!("{TEST_HOME}/bin"), "grant-folder-refused"),
            (
                format!("{TEST_HOME}/x/../notes.txt"),
                "grant-folder-refused",
            ),
            (
                format!("{TEST_HOME}/.config/app/settings.ini"),
                "grant-folder-refused",
            ),
            (format!("{TEST_HOME}/Projects/.env"), "grant-folder"),
            (
                "/home/someone-else/notes.txt".to_string(),
                "grant-folder-refused",
            ),
        ] {
            assert_eq!(ids(&path, &p), vec![today.to_string()], "{path}");
        }
        let top = format!("{TEST_HOME}/notes.txt");
        assert_eq!(ids(&top, &p), vec!["your-files".to_string()]);
        for (what, change) in [
            ("your files read-only", ("filesystem.files", "ro")),
            ("your files read and write", ("filesystem.files", "rw")),
            ("the whole home", ("filesystem.home", "true")),
        ] {
            let mut q = p.clone();
            q.set_key(change.0, change.1).unwrap();
            let got = ids(&top, &q);
            assert!(!got.contains(&"your-files".to_string()), "{what}: {got:?}");
        }
    }

    /// The offer of "your files" changes nothing without the person's yes:
    /// the command line's `repair --apply` without `--yes` and the window's
    /// question answered with Cancel reach SAM's gate unconfirmed, which
    /// refuses it, and `hints --apply` does not know it (it is no first-run
    /// hint).
    #[test]
    fn the_your_files_offer_waits_for_a_yes() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let offer = denied_in_test_home(&format!("{TEST_HOME}/notes.txt"), &e.profile.permissions)
            .into_iter()
            .find(|s| s.id == "your-files")
            .expect("offered");
        e.last_launch = Some(sam_core::model::LaunchRecord {
            findings: vec![offer.clone()],
            ..Default::default()
        });
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, paths) = (Config::default(), Paths::rooted(tmp.path()));
        let listed = ladder(&e, &cfg, &paths)
            .into_iter()
            .find(|s| s.id == "your-files")
            .expect("in the ladder");
        assert_eq!(listed.risk, RiskLevel::High);
        let apply = crate::gate::Change::Apply {
            e: &e,
            cfg: &cfg,
            paths: &paths,
            sug: &offer,
        };
        let err = crate::gate::confirm(&apply, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("repair-needs-yes"));
        let mut quiet = offer.clone();
        quiet.from_app_output = false;
        let err = confirm_step(&e, &cfg, &paths, &quiet, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("step-needs-yes"));
        assert!(crate::gate::confirm(&apply, true).is_ok());
        assert!(!first_run_hints(&e).iter().any(|h| h.id == "your-files"));
    }

    /// The repair ladder leaves out steps already applied and steps that would change nothing.
    #[test]
    fn ladder_skips_applied_and_noop_steps() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let cfg = Config::default();
        let tmp = tempfile::tempdir().unwrap();
        let ids: Vec<String> = ladder(&e, &cfg, &Paths::rooted(tmp.path()))
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids.first().map(String::as_str), Some("full-usr"));
        assert!(
            ids.contains(&"userns".to_string()),
            "offered: nested namespaces are off by default"
        );
        e.profile.permissions.advanced.allow_userns = true;
        assert!(
            !ladder(&e, &cfg, &Paths::rooted(tmp.path()))
                .iter()
                .any(|s| s.id == "userns"),
            "not offered once allowed"
        );
        e.profile.permissions.advanced.allow_userns = false;
        e.repairs_applied.push("full-usr".into());
        assert_ne!(
            ladder(&e, &cfg, &Paths::rooted(tmp.path()))[0].id,
            "full-usr"
        );
    }

    /// A step on trial is kept when the next start works and undone when it
    /// fails: exactly what it changed is put back, it is remembered as
    /// tried and not offered again; a step from before (not on trial) is
    /// never touched (owner decision of 2026-11-18; night run N3).
    #[test]
    fn a_repair_step_that_did_not_help_is_undone() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let step = |id: &str, key: &str, value: &str, on_trial: bool, e: &AppEntry| {
            sam_core::model::AppliedRepair {
                step: Some(s(id, id, "", set(key, value), RiskLevel::Medium)),
                before: vec![(key.to_string(), e.profile.permissions.get_key(key).unwrap())],
                added: None,
                on_trial,
            }
        };
        // An older step that worked before, and two new ones on trial.
        let old = step("gpu", "devices.gpu", "true", false, &e);
        e.profile.permissions.devices.gpu = true;
        let x11 = step("x11", "display.x11", "true", true, &e);
        e.profile.permissions.display.x11 = true;
        let usr = step("full-usr", "advanced.host_runtime", "full", true, &e);
        e.profile.permissions.advanced.host_runtime = HostRuntime::Full;
        e.applied_repairs = vec![old, x11, usr];
        e.repairs_applied = vec!["gpu".into(), "x11".into(), "full-usr".into()];
        e.repair_backup = Some(Default::default());

        let mut worked = e.clone();
        assert!(judge_trials(&mut worked, true).is_empty());
        assert!(
            worked.applied_repairs.iter().all(|r| !r.on_trial),
            "kept, judged"
        );
        assert!(worked.profile.permissions.display.x11);

        let undone = judge_trials(&mut e, false);
        assert_eq!(undone, ["full-usr", "x11"]);
        let p = &e.profile.permissions;
        assert!(!p.display.x11 && p.advanced.host_runtime == HostRuntime::Minimal);
        assert!(p.devices.gpu, "the older step stays");
        assert_eq!(e.repairs_applied, ["gpu"]);
        assert_eq!(e.tried_repairs, ["full-usr", "x11"]);
        let tmp = tempfile::tempdir().unwrap();
        let ids: Vec<String> =
            ladder_for(&e, &Config::default(), &Paths::rooted(tmp.path()), false)
                .into_iter()
                .map(|s| s.id)
                .collect();
        assert!(
            !ids.contains(&"x11".to_string()) && !ids.contains(&"full-usr".to_string()),
            "{ids:?}"
        );
        assert!(
            judge_trials(&mut e, false).is_empty(),
            "nothing left on trial"
        );
    }

    /// Steps that add a list entry or an argument are undone by removing
    /// exactly that, and a tried step is not offered again as a first-run
    /// hint either.
    #[test]
    fn steps_that_add_are_undone_and_tried_steps_are_no_hints() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        e.profile.permissions.filesystem.custom_read = vec!["/data/keep".into()];
        e.profile
            .permissions
            .filesystem
            .custom_read
            .push("/data/added".into());
        e.profile.args = vec!["--keep".into(), "--no-sandbox".into()];
        e.applied_repairs = vec![
            sam_core::model::AppliedRepair {
                step: Some(s(
                    "dir",
                    "dir",
                    "",
                    FixAction::Add {
                        key: "filesystem.custom_read".into(),
                        value: "/data/added".into(),
                    },
                    RiskLevel::Medium,
                )),
                added: Some("/data/added".into()),
                on_trial: true,
                ..Default::default()
            },
            sam_core::model::AppliedRepair {
                step: Some(no_sandbox()),
                added: Some("--no-sandbox".into()),
                on_trial: true,
                ..Default::default()
            },
        ];
        assert_eq!(judge_trials(&mut e, false).len(), 2);
        assert_eq!(e.profile.permissions.filesystem.custom_read, ["/data/keep"]);
        assert_eq!(e.profile.args, ["--keep"]);

        // The gpu hint: offered for an app with programs but no graphics
        // libraries, not once tried.
        let mut h = AppEntry::default();
        h.profile.permissions = PermissionSet::strict_gui();
        h.detection = Some(sam_core::DependencyReport {
            elf_count: 1,
            ..Default::default()
        });
        let hint = |h: &AppEntry| first_run_hints(h).iter().any(|s| s.id == "gpu");
        assert!(hint(&h), "{:?}", first_run_hints(&h));
        h.tried_repairs.push("gpu".into());
        assert!(!hint(&h));
    }

    /// Starting without Chromium's own sandbox is offered only where this
    /// computer blocks it (audit A1), compatibility mode is Dangerous and
    /// says it is a way out (D-H5), and "never offer compatibility mode"
    /// keeps it out (U-M9).
    #[test]
    fn the_ladder_offers_only_what_can_help_and_says_what_it_costs() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        e.detection = Some(sam_core::DependencyReport {
            requirements: sam_core::model::Requirements {
                electron: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let ids = |cfg: &Config, blocked: bool| -> Vec<String> {
            ladder_for(&e, cfg, &paths, blocked)
                .into_iter()
                .map(|s| s.id)
                .collect()
        };
        let cfg = Config::default();
        assert!(!ids(&cfg, false).contains(&"chromium-no-sandbox".to_string()));
        assert!(ids(&cfg, true).contains(&"chromium-no-sandbox".to_string()));
        let compat = ladder_for(&e, &cfg, &paths, false)
            .into_iter()
            .find(|s| s.id == "compat")
            .expect("offered");
        assert_eq!(compat.risk, RiskLevel::Dangerous);
        assert!(
            compat.explanation.contains("way out"),
            "{}",
            compat.explanation
        );
        let mut never = Config::default();
        never.compatibility.behavior = sam_core::config::CompatBehavior::Never;
        assert!(!ids(&never, false).contains(&"compat".to_string()));
        assert!(no_sandbox().explanation.contains("kept apart"));
        // The three settings that block Chromium's own sandbox.
        assert!(blocked_by(Some("0"), None, None));
        assert!(blocked_by(None, Some("0"), None));
        assert!(blocked_by(None, None, Some("1")));
        assert!(!blocked_by(Some("63000"), Some("1"), Some("0")));
        assert!(!blocked_by(None, None, None));
    }

    /// The first-start hints offer starting without Chromium's own sandbox
    /// only to an Electron app that does not already start without it, and
    /// only where the computer blocks that sandbox (audit A1; mutation run
    /// P14: offering it to every app, or on every computer, went
    /// unnoticed). Both kinds of computer are checked here; CI and most
    /// computers do not block it.
    #[test]
    fn the_no_sandbox_hint_is_only_for_electron_where_it_is_blocked() {
        let app = |electron: bool| {
            let mut e = AppEntry::default();
            e.profile.permissions = PermissionSet::strict_gui();
            e.detection = Some(sam_core::DependencyReport {
                requirements: sam_core::model::Requirements {
                    electron,
                    ..Default::default()
                },
                ..Default::default()
            });
            e
        };
        let offered = |e: &AppEntry, blocked: bool| {
            hints(e, blocked)
                .iter()
                .any(|s| s.id == "chromium-no-sandbox")
        };
        assert!(offered(&app(true), true), "Electron, blocked");
        assert!(!offered(&app(true), false), "Electron, not blocked");
        assert!(!offered(&app(false), true), "never for another app");
        let mut has_it = app(true);
        has_it.profile.args.push("--no-sandbox".into());
        assert!(
            !offered(&has_it, true),
            "not when it already starts without"
        );
        // On this computer: what its kernel settings say.
        let ids = |v: Vec<Suggestion>| v.into_iter().map(|s| s.id).collect::<Vec<_>>();
        assert_eq!(
            ids(first_run_hints(&app(true))),
            ids(hints(&app(true), chromium_sandbox_blocked()))
        );
    }

    /// A first-run hint or repair step is never labelled lower than what
    /// applying it grants: for every hint and every step of the repair
    /// ladder SAM offers (apps built to trigger each one, alone and next
    /// to a home, a keyring or the network already allowed, with steps
    /// from what an app printed, on a computer that blocks Chromium's own
    /// sandbox and on one that does not), the rating is at least the
    /// highest level the change adds. The window and `hints --apply` ask
    /// by that rating (owner decision 13 of 2026-11-23), so a step
    /// labelled too low would be applied without a question.
    #[test]
    fn a_hint_is_never_rated_below_what_it_grants() {
        use sam_core::model::Requirements;
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let home = sam_core::util::home_dir().display().to_string();
        let printed = format!(
            "Error: Missing X server or $DISPLAY\nError: getaddrinfo ENOTFOUND api.example.com\n\
             EACCES: permission denied, open '{home}/Projects/x.txt'\n\
             org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.secrets was not provided"
        );
        // One message about a bus name gives one step, so this one alone.
        let printed_bus = "org.freedesktop.DBus.Error.ServiceUnknown: The name org.gnome.OnlineAccounts was not provided";
        let mut seen = std::collections::BTreeSet::new();
        let mut raised = Vec::new();
        for category in ["game", "communication", "utility"] {
            for (electron, network) in [(false, false), (false, true), (true, false)] {
                for elf_count in [0, 1] {
                    // What the app already has: nothing, its home, the
                    // network, or the keyring and its session bus.
                    for had in 0..4 {
                        let mut e = AppEntry {
                            category: category.into(),
                            ..Default::default()
                        };
                        let p = &mut e.profile.permissions;
                        *p = PermissionSet::strict_gui();
                        p.dbus.session.mode = DbusMode::Filtered;
                        match had {
                            1 => p.filesystem.home = true,
                            2 => p.network.mode = NetworkMode::Full,
                            3 => p.integrations.keyring = true,
                            _ => {}
                        }
                        e.detection = Some(sam_core::DependencyReport {
                            elf_count,
                            requirements: Requirements {
                                electron,
                                network,
                                ..Default::default()
                            },
                            ..Default::default()
                        });
                        for blocked in [false, true] {
                            let mut e = e.clone();
                            if elf_count == 1 {
                                let out = if had == 0 { printed_bus } else { &printed };
                                e.last_launch = Some(sam_core::model::LaunchRecord {
                                    findings: analyze_with(
                                        out,
                                        &e.profile.permissions,
                                        None,
                                        blocked,
                                    ),
                                    ..Default::default()
                                });
                            }
                            let offered = hints(&e, blocked).into_iter().map(|h| ("hint", h));
                            let steps = ladder_for(&e, &Config::default(), &paths, blocked)
                                .into_iter()
                                .map(|h| ("step", h));
                            for (kind, h) in offered.chain(steps) {
                                let mut after = e.clone();
                                apply_step(&mut after, &h, &mut Default::default())
                                    .unwrap_or_else(|err| panic!("{}: {err:#}", h.id));
                                let added = sam_core::risk::new_risks(
                                    &e.profile.permissions,
                                    &after.profile.permissions,
                                );
                                for item in &added {
                                    assert!(
                                        h.risk >= item.level,
                                        "the {kind} {:?} is rated {:?} but adds {:?} ({:?}) for {category}, had {had}",
                                        h.id,
                                        h.risk,
                                        item.title,
                                        item.level
                                    );
                                }
                                if matches!(h.action, FixAction::Compat) {
                                    assert!(h.risk >= RiskLevel::High, "{}", h.id);
                                }
                                if added.iter().any(|i| i.level == RiskLevel::Dangerous) {
                                    raised.push(format!("{kind} {}", h.id));
                                }
                                seen.insert(format!("{kind} {}", h.id));
                            }
                        }
                    }
                }
            }
        }
        // Every hint and ladder step SAM can offer came up here (and
        // steps from what the app printed); a new one is added above.
        for id in [
            "hint chromium-no-sandbox",
            "hint files",
            "hint gpu",
            "hint keyring",
            "hint network",
            "hint x11",
            "step full-usr",
            "step x11",
            "step gpu",
            "step userns",
            "step seccomp-baseline",
            "step compat",
            "step chromium-no-sandbox",
            "step network",
            "step keyring",
            "step grant-folder",
            "step dbus-name",
        ] {
            assert!(seen.contains(id), "{id} never came up: {seen:?}");
        }
        // The network next to a home or keyring, and the keyring next to
        // the network, are Dangerous together: such hints came up.
        assert!(raised.iter().any(|id| id == "hint network"), "{raised:?}");
        assert!(raised.iter().any(|id| id == "hint keyring"), "{raised:?}");
        // Turning off the syscall filter is Think twice, not Medium.
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let off = ladder_for(&e, &Config::default(), &paths, false)
            .into_iter()
            .find(|s| s.id == "seccomp-baseline")
            .expect("offered");
        assert!(off.risk >= RiskLevel::High, "{off:?}");
    }

    /// Each of SAM's own repair steps, and the nested namespaces step its
    /// log analyzer finds, is labelled at least as the risk catalog rates
    /// what applying it adds, at every level: nested namespaces are Some
    /// access, not Harmless, and turning off the syscall filter is Think
    /// twice, not Some access (owner decision 17 of 2026-11-23: honest risk
    /// words; the labels were written by hand and contradicted the
    /// catalog).
    #[test]
    fn a_repair_steps_label_is_never_below_what_applying_it_adds() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let found = analyze_with("credentials.cc", &e.profile.permissions, None, false);
        assert!(found.iter().any(|f| f.id == "userns"), "{found:?}");
        let had = sam_core::risk::assess(&e.profile.permissions).items;
        let mut checked = Vec::new();
        for st in own_steps().into_iter().chain(found) {
            let mut after = e.clone();
            apply_step(&mut after, &st, &mut Default::default())
                .unwrap_or_else(|err| panic!("{}: {err:#}", st.id));
            for item in sam_core::risk::assess(&after.profile.permissions).items {
                if !had.contains(&item) {
                    assert!(
                        st.risk >= item.level,
                        "{} is labelled {:?} but adds {:?} ({:?})",
                        st.id,
                        st.risk,
                        item.title,
                        item.level
                    );
                }
            }
            checked.push(st.id);
        }
        for id in ["userns", "seccomp-baseline", "full-usr", "x11", "compat"] {
            assert!(checked.iter().any(|c| c == id), "{id}: {checked:?}");
        }
    }

    /// A first-run hint rated Think twice or Dangerous needs a yes,
    /// whichever command applies it, and the refusal names the hint, what
    /// it turns on and what it adds; a Medium hint and an ordinary repair
    /// step do not (owner decision 13 of 2026-11-23; review of the first
    /// build: `repair --apply network` applied the hint unasked).
    #[test]
    fn a_risky_hint_needs_yes_and_says_what_it_allows() {
        let mut game = AppEntry {
            category: "game".into(),
            ..Default::default()
        };
        game.profile.permissions = PermissionSet::strict_gui();
        let hint = |e: &AppEntry, id: &str| {
            hints(e, false)
                .into_iter()
                .find(|h| h.id == id)
                .unwrap_or_else(|| panic!("{id} offered"))
        };
        let network = hint(&game, "network");
        let err = confirm_hint(&game, &network, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("hint-needs-yes"));
        let text = format!("{err:#}");
        assert!(text.contains(&format!("\"{}\"", network.title)), "{text}");
        assert!(text.contains("Turns on"), "says what it turns on: {text}");
        assert!(text.contains("Full network"), "names what it adds: {text}");
        assert!(text.contains("--yes"), "{text}");
        assert!(confirm_hint(&game, &network, true).is_ok());
        assert!(
            confirm_hint(&game, &hint(&game, "files"), false).is_ok(),
            "Medium applies"
        );
        // The same change found as a repair step is the same hint.
        let mut as_step = network.clone();
        as_step.risk = RiskLevel::Low;
        assert!(
            confirm_hint(&game, &as_step, false).is_err(),
            "judged here, not by its label"
        );
        // An ordinary repair step is not judged here.
        let tmp = tempfile::tempdir().unwrap();
        let seccomp = ladder_for(&game, &Config::default(), &Paths::rooted(tmp.path()), false)
            .into_iter()
            .find(|s| s.id == "seccomp-baseline")
            .expect("offered");
        assert!(confirm_hint(&game, &seccomp, false).is_ok());
        // Turning on compatibility mode under a hint's id asks whatever
        // its label, also where it adds nothing rated Think twice: here
        // the settings have all of it but the graphics card (Medium).
        let mut wide = game.clone();
        wide.profile.permissions = sam_profile::compatibility_profile(&wide.profile.permissions);
        wide.profile.permissions.devices.gpu = false;
        wide.detection = Some(sam_core::DependencyReport {
            elf_count: 1,
            ..Default::default()
        });
        let mut compat = hint(&wide, "gpu");
        compat.action = FixAction::Compat;
        assert!(
            level_added(&wide, &compat) < RiskLevel::High,
            "adds only Medium"
        );
        assert!(confirm_hint(&wide, &compat, false).is_err());
        // Raised by what the app already has: the network next to its
        // home is Dangerous, and the refusal says why.
        let mut reader = game.clone();
        reader.profile.permissions.filesystem.home = true;
        let network = hint(&reader, "network");
        assert_eq!(network.risk, RiskLevel::Dangerous);
        let text = format!("{:#}", confirm_hint(&reader, &network, false).unwrap_err());
        assert!(text.contains("Can send what it reads"), "{text}");
    }

    /// A repair step rated Think twice or Dangerous, or one that turns on
    /// compatibility mode, needs a yes like a risky hint, and the refusal
    /// names the step, what it changes and the two ways to say yes; a step
    /// rated Some access does not. Judged by the highest of
    /// its own label, its label in the ladder and what it adds, so a lower
    /// label handed in skips nothing; a first-run hint is left to
    /// `confirm_hint` (owner decision A of 2026-11-25: `repair --apply
    /// seccomp-baseline` turned off the syscall filter unasked).
    #[test]
    fn a_risky_repair_step_needs_yes_and_says_what_it_changes() {
        let mut game = AppEntry {
            category: "game".into(),
            ..Default::default()
        };
        game.profile.permissions = PermissionSet::strict_gui();
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, paths) = (Config::default(), Paths::rooted(tmp.path()));
        let step = |id: &str| {
            ladder(&game, &cfg, &paths)
                .into_iter()
                .find(|s| s.id == id)
                .unwrap_or_else(|| panic!("{id} offered"))
        };
        let refused = |sug: &Suggestion| {
            let err = confirm_step(&game, &cfg, &paths, sug, false).unwrap_err();
            assert_eq!(sam_core::error::code_of(&err), Some("step-needs-yes"));
            format!("{err:#}")
        };
        // The syscall filter: labelled Think twice, as what it adds.
        let seccomp = step("seccomp-baseline");
        let text = refused(&seccomp);
        assert!(text.contains(&format!("\"{}\"", seccomp.title)), "{text}");
        assert!(text.contains("Turns off"), "says what it changes: {text}");
        assert!(text.contains("--yes") && text.contains("window"), "{text}");
        assert!(confirm_step(&game, &cfg, &paths, &seccomp, true).is_ok());
        // Handed in with a lower label, it is the same step.
        let mut low = seccomp.clone();
        low.risk = RiskLevel::Low;
        refused(&low);
        // Compatibility mode, and a change no list offers that adds X11.
        refused(&step("compat"));
        let unlisted = Suggestion {
            id: "not-offered".into(),
            title: "X11".into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: "display.x11".into(),
                value: "true".into(),
            },
            risk: RiskLevel::Low,
            from_app_output: false,
        };
        refused(&unlisted);
        // Some access applies at once.
        for id in ["full-usr", "userns"] {
            assert!(
                confirm_step(&game, &cfg, &paths, &step(id), false).is_ok(),
                "{id}"
            );
        }
        // A first-run hint is judged by confirm_hint, with its own code.
        let network = hints(&game, false)
            .into_iter()
            .find(|h| h.id == "network")
            .expect("offered");
        assert!(confirm_step(&game, &cfg, &paths, &network, false).is_ok());
        assert!(confirm_hint(&game, &network, false).is_err());
        // A step that adds no setting (an argument) keeps the label SAM
        // gave it: handed in lower, the ladder's label counts.
        let found = Suggestion {
            id: "chromium-no-sandbox".into(),
            title: "Start without Chromium's own sandbox".into(),
            explanation: String::new(),
            action: FixAction::AddArg {
                value: "--no-sandbox".into(),
            },
            risk: RiskLevel::High,
            from_app_output: false,
        };
        let mut failed = game.clone();
        failed.last_launch = Some(sam_core::model::LaunchRecord {
            findings: vec![found.clone()],
            ..Default::default()
        });
        let mut lowered = found;
        lowered.risk = RiskLevel::Low;
        let err = confirm_step(&failed, &cfg, &paths, &lowered, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("step-needs-yes"));
        // Compatibility mode under any id and label asks, also where the
        // settings have all of it but the graphics card (Some access).
        let mut wide = game.clone();
        wide.profile.permissions = sam_profile::compatibility_profile(&wide.profile.permissions);
        wide.profile.permissions.devices.gpu = false;
        let compat = Suggestion {
            id: "not-offered".into(),
            action: FixAction::Compat,
            risk: RiskLevel::Low,
            ..unlisted
        };
        assert!(
            level_added(&wide, &compat) < RiskLevel::High,
            "adds only Some access"
        );
        let err = confirm_step(&wide, &cfg, &paths, &compat, false).unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("step-needs-yes"));
    }

    /// The graphics hint is only for a windowed app that has no graphics
    /// card yet and showed no sign of how it draws (mutation run of
    /// 2026-11-21: offering it to every windowed app went unnoticed).
    #[test]
    fn the_graphics_hint_is_only_for_apps_without_it() {
        let app = |gpu: bool| {
            let mut e = AppEntry::default();
            e.profile.permissions = PermissionSet::strict_gui();
            e.profile.permissions.devices.gpu = gpu;
            e.detection = Some(sam_core::DependencyReport {
                elf_count: 1,
                ..Default::default()
            });
            e
        };
        let offered = |e: &AppEntry| hints(e, false).iter().any(|s| s.id == "gpu");
        assert!(
            offered(&app(false)),
            "no graphics card, no sign of how it draws"
        );
        assert!(!offered(&app(true)), "it already has the graphics card");
        let mut wayland = app(false);
        if let Some(d) = wayland.detection.as_mut() {
            d.requirements.wayland = true;
        }
        assert!(!offered(&wayland), "it draws through Wayland");
        let mut no_programs = app(false);
        if let Some(d) = no_programs.detection.as_mut() {
            d.elf_count = 0;
        }
        assert!(!offered(&no_programs), "no program of its own to look at");
    }

    /// What SAM reads from the kernel's settings matches what this computer
    /// really allows: a program creating its own sandbox (a user namespace
    /// with a network namespace in it, as Chromium's sandbox does) works
    /// exactly where SAM says it is not blocked.
    #[test]
    fn the_chromium_sandbox_check_matches_what_this_computer_allows() {
        if sam_core::util::which("unshare").is_none() {
            crate::contracts::skip("unshare (util-linux) is not installed")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let can = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert_eq!(
            chromium_sandbox_blocked(),
            !can,
            "a sandbox in a sandbox works: {can}"
        );
    }

    /// The repair steps offer a writable app folder only where an overlay
    /// can work: not where SAM's overlay folder cannot hold one
    /// (regression: the step was offered by Bubblewrap's version alone, and
    /// on such disks the app then started read-only anyway).
    #[test]
    fn a_writable_app_folder_is_offered_only_where_it_can_work() {
        let mut e = AppEntry::default();
        e.profile.permissions = PermissionSet::strict_gui();
        let cfg = Config::default();
        let tmp = tempfile::tempdir().unwrap();
        let good = Paths::rooted(&tmp.path().join("good"));
        let offered = ladder(&e, &cfg, &good)
            .iter()
            .any(|s| s.id == "writable-appdir");
        assert_eq!(
            offered,
            sam_core::host::overlay_works_in(&good.overlays_dir())
        );
        // A file where the overlay folder belongs: no overlay can work there.
        let bad = Paths::rooted(&tmp.path().join("bad"));
        std::fs::create_dir_all(&bad.data_dir).unwrap();
        std::fs::write(bad.overlays_dir(), "not a folder").unwrap();
        assert!(!ladder(&e, &cfg, &bad)
            .iter()
            .any(|s| s.id == "writable-appdir"));
    }
}
