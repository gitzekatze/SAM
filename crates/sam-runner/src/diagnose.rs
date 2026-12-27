//! Dynamic dependency fallback.
//!
//! The app is launched once in diagnostic mode under `strace`, inside the
//! *same* sandbox (never with full home access). Failed file and socket
//! accesses are collected and classified:
//!
//! * low risk (read-only shared data under /usr/share, /etc): applied
//!   automatically when `dependencies.automatic_low_risk_fixes` is on
//! * medium/high risk (devices, sockets, home folders): only suggested

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Result};
use sam_core::risk::{is_sensitive_path, RiskLevel};
use sam_core::util::tildify;
use sam_core::{AppEntry, HostInfo, PermissionSet};
use serde::Serialize;

use crate::launch::{run, LaunchOptions};
use crate::ops::Sam;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    pub error: String,
    pub risk: RiskLevel,
    pub suggestion: String,
    /// `(permission key, value)` that would fix it.
    pub fix: Option<(String, String)>,
    pub applied: bool,
    /// The fix is already in effect, so the access failed for another
    /// reason; `trace_line` shows the call as the app made it.
    pub already_granted: bool,
    /// The failed call, exactly as strace recorded it.
    pub trace_line: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnoseResult {
    pub findings: Vec<Finding>,
    pub applied: usize,
    pub log_file: Option<PathBuf>,
    /// The full trace of the diagnostic run, kept in the app's log folder.
    pub trace_file: Option<PathBuf>,
    pub launch_summary: String,
}

const ETC_SENSITIVE: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh",
    "/etc/NetworkManager",
    "/etc/polkit-1",
    "/etc/pam.d",
    "/etc/security",
];

/// The path `path` as Linux reads it: without doubled `/`, without `.`
/// parts and without a trailing `/`. Every place in a trace is judged in
/// this form, with the same text checks as before: `/etc//shadow` and
/// `/etc/./shadow` are `/etc/shadow`, and `/etc/` or `/etc/.` is `/etc`
/// itself, not a file in it. A `..` stays in (the callers refuse it or
/// only drop lines for it).
fn as_linux_reads(path: &str) -> String {
    Path::new(path)
        .components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
}

/// Whether the path `clean` (as Linux reads it, [`as_linux_reads`]) is one
/// of the system files and folders of [`ETC_SENSITIVE`]. Compared by text,
/// so `/etc/shadow-`, `/etc/gshadow-` and `/etc/sudoers.d` stay denied
/// with the names they start with; a near name such as `/etc/sshfoo` is
/// left denied too, the safe side.
fn is_sensitive_system_file(clean: &str) -> bool {
    ETC_SENSITIVE.iter().any(|s| clean.starts_with(s))
}

/// System calls that change a file rather than read or reach it.
const CHANGE_CALLS: &[&str] = &[
    "chmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "lchown",
    "fchownat",
    "utime",
    "utimes",
    "utimensat",
    "futimesat",
    "mkdir",
    "mkdirat",
    "unlink",
    "unlinkat",
    "rmdir",
    "rename",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "mknod",
    "mknodat",
    "truncate",
    "setxattr",
    "lsetxattr",
    "removexattr",
    "lremovexattr",
];

/// Parse strace lines: `123 openat(AT_FDCWD, "/path", O_RDONLY) = -1 ENOENT (No such file or directory)`.
/// Returns each path once, with its error and the first line that failed.
pub fn parse_trace(text: &str) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(eq) = line.rfind(" = -1 ") else {
            continue;
        };
        let err = line[eq + 6..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        if !matches!(
            err.as_str(),
            "ENOENT" | "EACCES" | "EPERM" | "EROFS" | "ECONNREFUSED"
        ) {
            continue;
        }
        // Failed attempts to change a file (its mode, owner, name) are not
        // missing access: they fail for any ordinary user, sandbox or not.
        // NVIDIA's driver, for one, tries to chmod its device nodes.
        let call = line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.split('(').next())
            .unwrap_or("");
        if CHANGE_CALLS.contains(&call) {
            continue;
        }
        let Some(q1) = line.find('"') else { continue };
        let Some(q2) = line[q1 + 1..].find('"') else {
            continue;
        };
        let path = &line[q1 + 1..q1 + 1 + q2];
        // Judged as Linux reads the path, so `//` or `/./` in the app's
        // word does not change the answer.
        let clean = as_linux_reads(path);
        // Asking to write under /usr or /etc (access with W_OK, or an open
        // for writing) fails for every ordinary user; apps often just check.
        let writes = line.contains("W_OK")
            || line.contains("O_WRONLY")
            || line.contains("O_RDWR")
            || line.contains("O_CREAT");
        let system = clean.starts_with("/usr/") || clean.starts_with("/etc/");
        if writes && system {
            continue;
        }
        // The sandbox's own places: /proc, the app's image, and SAM's
        // folders in /run (`/run/sam`, `/run/sam-diag`).
        if !path.starts_with('/')
            || clean.starts_with("/proc/")
            || clean.starts_with("/opt/app")
            || clean.starts_with("/run/sam")
        {
            continue;
        }
        out.entry(path.to_string())
            .or_insert((err, line.trim().to_string()));
    }
    out
}

pub fn classify(path: &str, err: &str, host: &HostInfo) -> Option<Finding> {
    let p = Path::new(path);
    // The trace lies in a folder the app can write, so a path in it is the
    // app's word: one with ".." could point anywhere and is ignored. A "."
    // after the root is no part of the path as Linux reads it, and every
    // place below is judged in that form ([`as_linux_reads`]), so
    // `/etc/./shadow` is judged as `/etc/shadow`.
    if !p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let clean = as_linux_reads(path);
    // An extra folder is suggested as SAM stores it (`clean_folder_text`,
    // decision 7 of 2026-11-23): the app's word may hold `//` or end in
    // `/`, and only the stored text lets a later look see it granted
    // ([`mark_already_granted`]).
    let mk = |risk, suggestion: String, fix: Option<(&str, String)>| Finding {
        path: path.to_string(),
        error: err.to_string(),
        risk,
        suggestion,
        fix: fix.map(|(k, v)| {
            let v = if k.starts_with("filesystem.custom_") {
                sam_core::places::clean_folder_text(&v, &sam_core::util::home_dir())
            } else {
                v
            };
            (k.to_string(), v)
        }),
        applied: false,
        already_granted: false,
        trace_line: String::new(),
    };
    let run = format!("/run/user/{}", host.uid);
    if clean.starts_with("/dev/dri") || clean.starts_with("/dev/nvidia") {
        return Some(mk(
            RiskLevel::Medium,
            sam_core::i18n::tr("The app tried to use the GPU. Enable GPU acceleration."),
            Some(("devices.gpu", "true".into())),
        ));
    }
    if clean.starts_with("/dev/snd") {
        return Some(mk(
            RiskLevel::High,
            sam_core::i18n::tr(
                "The app tried to open sound devices directly. Enable audio (or raw ALSA).",
            ),
            Some(("audio.enabled", "true".into())),
        ));
    }
    if clean.starts_with("/dev/video") {
        return Some(mk(
            RiskLevel::High,
            sam_core::i18n::tr("The app tried to open a camera."),
            Some(("devices.webcam", "true".into())),
        ));
    }
    if clean.starts_with("/dev/input") {
        return Some(mk(
            RiskLevel::Medium,
            sam_core::i18n::tr("The app looked for input devices, probably game controllers. Allow game controllers."),
            Some(("devices.gamepads", "true".into())),
        ));
    }
    if clean.starts_with("/tmp/.X11-unix") {
        return Some(mk(
            RiskLevel::High,
            sam_core::i18n::tr("The app tried to connect to X11. Enable X11 / XWayland."),
            Some(("display.x11", "true".into())),
        ));
    }
    if clean.starts_with(&format!("{run}/wayland")) {
        return Some(mk(
            RiskLevel::Low,
            sam_core::i18n::tr("The app tried to connect to Wayland."),
            Some(("display.wayland", "true".into())),
        ));
    }
    if clean.starts_with(&format!("{run}/pulse")) || clean.starts_with(&format!("{run}/pipewire")) {
        return Some(mk(
            RiskLevel::Medium,
            sam_core::i18n::tr("The app tried to use the sound server."),
            Some(("audio.enabled", "true".into())),
        ));
    }
    if clean == format!("{run}/bus") {
        return Some(mk(
            RiskLevel::High,
            sam_core::i18n::tr("The app tried to use the session D-Bus."),
            Some(("dbus.session.mode", "filtered".into())),
        ));
    }
    if clean.starts_with("/run/dbus/system_bus_socket") {
        return Some(mk(
            RiskLevel::Dangerous,
            sam_core::i18n::tr("The app tried to use the system D-Bus (left denied)."),
            None,
        ));
    }
    // Only report filesystem paths that actually exist on the host;
    // missing-everywhere paths are normal library probing.
    if !p.exists() {
        return None;
    }
    if clean.starts_with("/usr/share/")
        || clean.starts_with("/usr/lib/")
        || clean.starts_with("/etc/")
    {
        if is_sensitive_system_file(&clean) {
            return Some(mk(
                RiskLevel::Dangerous,
                sam_core::i18n::trf("The app tried to read {path}, which holds sensitive system data (left denied).", &[("path", &path)]),
                None,
            ));
        }
        // Files in /etc describe this computer (its disks, its system, its
        // package sources). Apps ran without them, so they are suggested
        // and never added by themselves.
        if clean.starts_with("/etc/") {
            return Some(mk(
                RiskLevel::Medium,
                sam_core::i18n::trf(
                    "The app looked for {path}, which the sandbox hides because it describes this computer. Allow it only if the app misses something.",
                    &[("path", &path)],
                ),
                Some(("filesystem.custom_read", path.to_string())),
            ));
        }
        let top: PathBuf = p.components().take(4).collect();
        let dir = if p.is_dir() {
            p.to_path_buf()
        } else {
            top.clone()
        };
        let dir = if dir.as_os_str().len() > top.as_os_str().len() {
            top
        } else {
            dir
        };
        // Granted only as the real folder, and only when it really is shared
        // system data (a symlink could lead elsewhere).
        let dir = fs::canonicalize(&dir).ok()?;
        if !(dir.starts_with("/usr/share") || dir.starts_with("/usr/lib"))
            || dir.components().count() < 4
        {
            return None;
        }
        return Some(mk(
            RiskLevel::Low,
            sam_core::i18n::trf(
                "Read-only system data {folder} is needed.",
                &[("folder", &dir.display())],
            ),
            Some(("filesystem.custom_read", dir.display().to_string())),
        ));
    }
    if let Ok(rel) = p.strip_prefix(&host.home) {
        // The app's own cache, settings and data live in its private home,
        // where they do not exist yet on the first start; the app creates
        // them itself. Granting the real folder would only share yours.
        let own = [".cache", ".config", ".local"];
        if err == "ENOENT"
            && rel
                .components()
                .next()
                .is_some_and(|c| own.iter().any(|o| c.as_os_str() == *o))
        {
            return None;
        }
        if is_sensitive_path(path) {
            return Some(mk(
                RiskLevel::Dangerous,
                sam_core::i18n::trf(
                    "The app tried to access {path} (sensitive; left denied).",
                    &[("path", &tildify(p))],
                ),
                None,
            ));
        }
        // Suggest the closest top-level folder in home.
        let first: PathBuf = host.home.join(
            rel.components()
                .next()
                .map(|c| c.as_os_str())
                .unwrap_or_default(),
        );
        let key = if err == "EROFS" {
            "filesystem.custom_write"
        } else {
            "filesystem.custom_read"
        };
        return Some(mk(
            RiskLevel::High,
            sam_core::i18n::trf(
                "The app tried to access {path}. Grant the folder if this is expected.",
                &[("path", &tildify(p))],
            ),
            Some((key, tildify(&first))),
        ));
    }
    None
}

/// The most of a trace SAM reads.
const MAX_TRACE: u64 = 32 << 20;

/// The trace of a diagnose run, at most `max` bytes. It lies in a folder
/// the app can write, so the app may have put something else there: only
/// a plain file is read, never through a link (to `/dev/zero`, which would
/// fill SAM's memory, or to a private file, which SAM would copy into the
/// app's log folder), never a named pipe (SAM would wait forever), and
/// never a second name of another file (audit U-M3).
fn read_trace(path: &Path, max: u64) -> String {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(f) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return String::new();
    };
    if !f
        .metadata()
        .is_ok_and(|m| m.file_type().is_file() && m.nlink() == 1)
    {
        return String::new();
    }
    let mut text = Vec::new();
    let _ = f.take(max).read_to_end(&mut text);
    String::from_utf8_lossy(&text).into_owned()
}

pub fn diagnose(
    sam: &Sam,
    entry: &mut AppEntry,
    timeout: u64,
    apply_low_risk: bool,
) -> Result<DiagnoseResult> {
    if !sam.config.dependencies.dynamic_fallback {
        bail!("{}", sam_core::i18n::tr("diagnostic runs, which run an app under strace, are switched off; switch them on with `sam-jail config set dependencies.dynamic_fallback true`"));
    }
    let host = HostInfo::probe();
    let strace = host.tools.strace.clone();
    let Some(strace) = strace else {
        bail!(
            "{}",
            sam_core::i18n::trf(
                "strace is not installed; it is needed for the diagnose run. {hint}",
                &[("hint", &sam_core::host::install_hint("strace"))]
            )
        )
    };
    // No change of the sandbox until this start has ended (app_lock); the
    // check below looks at the record as it is under the lock.
    let _start = sam.start_lock(entry)?;
    if entry.profile.permissions.filesystem.home {
        bail!(
            "{}",
            sam_core::i18n::tr(
                "diagnostic runs are refused while the app has “Whole home, with hidden settings”"
            )
        );
    }
    let diag_dir = sam.paths.runtime_dir(&entry.id).join("diag");
    let _ = fs::remove_dir_all(&diag_dir);
    fs::create_dir_all(&diag_dir)?;
    let opts = LaunchOptions {
        tracer: Some(vec![
            strace.path.display().to_string(),
            "-f".into(),
            "-qq".into(),
            "-e".into(),
            "trace=%file,connect".into(),
            "-o".into(),
            "/run/sam-diag/trace.log".into(),
        ]),
        extra_binds: vec![(diag_dir.clone(), PathBuf::from("/run/sam-diag"), true)],
        timeout_secs: Some(timeout),
        quiet: true,
        ..Default::default()
    };
    let rec = run(entry, &opts, &sam.config, &sam.paths, &host)?;
    let trace = read_trace(&diag_dir.join("trace.log"), MAX_TRACE);
    let mut findings: Vec<Finding> = parse_trace(&trace)
        .into_iter()
        .filter_map(|(p, (e, line))| {
            classify(&p, &e, &host).map(|f| Finding {
                trace_line: line,
                ..f
            })
        })
        .collect();
    findings.dedup_by(|a, b| a.fix == b.fix && a.fix.is_some());
    if entry.profile.permissions.network.mode != sam_core::permissions::NetworkMode::Full {
        findings.retain(|f| !is_network_file(&f.path));
    }
    mark_already_granted(&mut findings, &entry.profile.permissions);
    // The whole trace stays in the app's log folder, so a finding can be
    // checked against what really happened.
    let logs = sam.paths.app_logs_dir(&entry.id);
    let trace_file = fs::create_dir_all(&logs)
        .and_then(|_| fs::write(logs.join("diagnose-trace.log"), &trace))
        .ok()
        .map(|_| logs.join("diagnose-trace.log"));

    let mut applied = 0;
    if apply_low_risk && sam.config.dependencies.automatic_low_risk_fixes {
        let perms;
        (perms, applied) = with_low_risk_fixes(&entry.profile.permissions, &mut findings);
        if applied > 0 {
            *entry = sam.change_permissions(&entry.id, &entry.profile.permissions, &perms)?;
        }
    }
    let _ = fs::remove_dir_all(&diag_dir);
    Ok(DiagnoseResult {
        findings,
        applied,
        log_file: rec.log_file,
        trace_file,
        launch_summary: rec.summary,
    })
}

/// The settings `perms` with the fix of each low-risk finding of
/// `findings` that the app does not have yet, each marked applied, and how
/// many were applied. Each extra folder new to its list is cleaned as every
/// folder that enters SAM's settings (decision 7 of 2026-11-23).
fn with_low_risk_fixes(perms: &PermissionSet, findings: &mut [Finding]) -> (PermissionSet, usize) {
    let mut after = perms.clone();
    let mut applied = 0;
    for f in findings
        .iter_mut()
        .filter(|f| f.risk == RiskLevel::Low && !f.already_granted)
    {
        if let Some((k, v)) = &f.fix {
            let ok = if k == "filesystem.custom_read" {
                if !after.filesystem.custom_read.contains(v) {
                    after.filesystem.custom_read.push(v.clone());
                }
                true
            } else {
                after.set_key(k, v).is_ok()
            };
            if ok {
                f.applied = true;
                applied += 1;
            }
        }
    }
    (crate::ops::cleaned_folders(perms, after), applied)
}

/// The network's configuration files, which the sandbox hides on purpose
/// when the app has no full network access.
/// Judged as Linux reads the path, so `/etc//hosts` is `/etc/hosts`.
pub fn is_network_file(path: &str) -> bool {
    let clean = as_linux_reads(path);
    [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/services",
        "/etc/protocols",
        "/etc/nsswitch.conf",
    ]
    .contains(&clean.as_str())
}

/// Marks findings whose fix the app already has: the access failed for
/// another reason, and suggesting the same switch again would mislead.
pub fn mark_already_granted(findings: &mut [Finding], perms: &PermissionSet) {
    for f in findings.iter_mut() {
        let Some((k, v)) = &f.fix else { continue };
        let has = match k.as_str() {
            "filesystem.custom_read" => {
                perms.filesystem.custom_read.contains(v)
                    || perms.filesystem.custom_write.contains(v)
            }
            "filesystem.custom_write" => perms.filesystem.custom_write.contains(v),
            _ => perms.get_key(k).ok().is_some_and(|cur| match cur {
                serde_json::Value::String(s) => s == *v,
                other => {
                    serde_json::from_str::<serde_json::Value>(v).is_ok_and(|want| want == other)
                }
            }),
        };
        if has {
            f.already_granted = true;
            f.suggestion = sam_core::i18n::trf(
                "{path} could not be opened ({error}), although the app already has this access. The cause is elsewhere; the trace line shows the call.",
                &[("path", &f.path), ("error", &f.error)],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::sandbox::sample_context;

    /// Regression (audit U-M3): SAM read the trace, which lies in a folder
    /// the app can write, with `read_to_string` through links. The app
    /// could replace it with a link to a private file (SAM copied it into
    /// the log folder), to /dev/zero (SAM's memory filled up) or with a
    /// named pipe (SAM waited forever). Only a plain file is read, at most
    /// a set size.
    #[test]
    fn the_trace_is_read_only_as_a_plain_file_of_limited_size() {
        let t = tempfile::tempdir().unwrap();
        let secret = t.path().join("secret");
        fs::write(&secret, "private").unwrap();
        let trace = t.path().join("trace.log");
        std::os::unix::fs::symlink(&secret, &trace).unwrap();
        assert_eq!(read_trace(&trace, 1 << 20), "", "not through a link");
        fs::remove_file(&trace).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &trace).unwrap();
        assert_eq!(read_trace(&trace, 1 << 20), "", "not a device");
        fs::remove_file(&trace).unwrap();
        fs::hard_link(&secret, &trace).unwrap();
        assert_eq!(read_trace(&trace, 1 << 20), "", "not a second name");
        fs::remove_file(&trace).unwrap();
        let c = std::ffi::CString::new(trace.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: creates a named pipe at a NUL-terminated path; no memory
        // is shared with the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(read_trace(&trace, 1 << 20), "", "not a named pipe");
        fs::remove_file(&trace).unwrap();
        fs::write(&trace, "x".repeat(5000)).unwrap();
        assert_eq!(read_trace(&trace, 1000).len(), 1000, "at most the limit");
        fs::write(&trace, "1 openat() = -1 ENOENT").unwrap();
        assert_eq!(read_trace(&trace, 1000), "1 openat() = -1 ENOENT");
    }

    /// Failed file and socket accesses are read from a diagnostic trace.
    #[test]
    fn failed_accesses_are_read_from_a_trace() {
        let t = r#"12 openat(AT_FDCWD, "/usr/share/X11/xkb/rules/evdev", O_RDONLY) = -1 ENOENT (No such file or directory)
12 openat(AT_FDCWD, "/opt/app/usr/lib/libfoo.so", O_RDONLY) = -1 ENOENT (No such file or directory)
12 connect(5, {sa_family=AF_UNIX, sun_path="/tmp/.X11-unix/X0"}, 20) = -1 ENOENT (No such file or directory)
12 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 3
"#;
        let m = parse_trace(t);
        assert!(
            m["/usr/share/X11/xkb/rules/evdev"]
                .1
                .starts_with("12 openat(AT_FDCWD, \"/usr/share/X11/xkb/rules/evdev\""),
            "the raw line is kept"
        );
        assert!(m.contains_key("/tmp/.X11-unix/X0"));
        assert!(!m.contains_key("/opt/app/usr/lib/libfoo.so"));
        assert!(!m.contains_key("/etc/hosts"));
    }

    /// Failed accesses are mapped to the permission that would fix them (X11 socket, GPU device), and unknown paths to none.
    #[test]
    fn failed_accesses_map_to_the_permission_that_fixes_them() {
        let host = sample_context().host;
        let f = classify("/tmp/.X11-unix/X0", "ENOENT", &host).unwrap();
        assert_eq!(f.fix.unwrap().0, "display.x11");
        let f = classify("/dev/dri/renderD128", "ENOENT", &host).unwrap();
        assert_eq!(f.risk, RiskLevel::Medium);
        assert!(classify("/definitely/not/here", "ENOENT", &host).is_none());
        if Path::new("/usr/share/zoneinfo").exists() {
            let f = classify("/usr/share/zoneinfo", "ENOENT", &host).unwrap();
            assert_eq!(f.risk, RiskLevel::Low);
        }
    }

    /// A forged trace line cannot widen a low-risk grant: paths with ".."
    /// are ignored, and a grant is only ever a real folder of shared system
    /// data, never a parent such as /usr.
    #[test]
    fn a_forged_trace_line_cannot_widen_a_low_risk_grant() {
        let host = sample_context().host;
        for forged in ["/usr/lib/../lib/x", "/usr/lib/..", "/usr/lib/../../home"] {
            assert!(
                classify(forged, "ENOENT", &host).is_none(),
                "{forged} grants nothing"
            );
        }
        if Path::new("/usr/share/zoneinfo").exists() {
            let f = classify("/usr/share/zoneinfo/Europe", "ENOENT", &host).unwrap();
            let (key, dir) = f.fix.unwrap();
            assert_eq!(key, "filesystem.custom_read");
            assert!(
                Path::new(&dir).starts_with("/usr/share")
                    && Path::new(&dir).components().count() >= 4,
                "a real data folder, not a parent: {dir}"
            );
        }
    }

    /// A GPU device that fails to open while the GPU is already allowed is
    /// reported as "already granted", not as a suggestion to allow the GPU
    /// (regression: neovide on NVIDIA got "Enable GPU acceleration" twice).
    #[test]
    fn a_failure_despite_the_permission_is_not_suggested_again() {
        let host = sample_context().host;
        let mut perms = PermissionSet::default();
        perms.devices.gpu = true;
        let mut f = vec![classify("/dev/nvidia-modeset", "EACCES", &host).unwrap()];
        mark_already_granted(&mut f, &perms);
        assert!(f[0].already_granted);
        assert!(
            f[0].suggestion.contains("already has this access"),
            "{}",
            f[0].suggestion
        );
        perms.devices.gpu = false;
        let mut f = vec![classify("/dev/nvidia-modeset", "EACCES", &host).unwrap()];
        mark_already_granted(&mut f, &perms);
        assert!(!f[0].already_granted);
    }

    /// A folder the app's trace names with `//` is suggested as SAM stores
    /// it (decision 7 of 2026-11-23), so once granted, the next diagnose
    /// sees it granted instead of suggesting it again.
    #[test]
    fn a_suggested_folder_is_the_text_sam_stores() {
        let host = sample_context().host;
        if !Path::new("/etc/os-release").exists() {
            crate::contracts::skip("this computer has no /etc/os-release to suggest")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let f = classify("/etc//os-release", "ENOENT", &host).unwrap();
        assert_eq!(
            f.fix,
            Some((
                "filesystem.custom_read".to_string(),
                "/etc/os-release".to_string()
            ))
        );
        let mut perms = PermissionSet::default();
        perms.filesystem.custom_read = vec!["/etc/os-release".into()];
        let mut f = vec![f];
        mark_already_granted(&mut f, &perms);
        assert!(f[0].already_granted);
    }

    /// The low-risk fixes a diagnose applies store each extra folder new to
    /// its list cleaned (decision 7 of 2026-11-23); a text the list held
    /// already keeps its text, and a finding of another risk is not
    /// applied.
    #[test]
    fn the_fixes_a_diagnose_applies_store_folders_cleaned() {
        let mut perms = PermissionSet::default();
        perms.filesystem.custom_read = vec!["/usr/share//old/".into()];
        let finding = |path: &str, risk| Finding {
            path: path.into(),
            error: "ENOENT".into(),
            risk,
            suggestion: String::new(),
            fix: Some(("filesystem.custom_read".into(), path.into())),
            applied: false,
            already_granted: false,
            trace_line: String::new(),
        };
        let mut found = vec![
            finding("/usr/share//fonts/./x/", RiskLevel::Low),
            finding("/usr/share/old//", RiskLevel::Low),
            finding("/usr/share//icons", RiskLevel::Medium),
        ];
        let (after, applied) = super::with_low_risk_fixes(&perms, &mut found);
        assert_eq!(applied, 2);
        assert!(found[0].applied && found[1].applied && !found[2].applied);
        assert_eq!(
            after.filesystem.custom_read,
            ["/usr/share//old/", "/usr/share/fonts/x", "/usr/share/old"]
        );
    }

    /// A missing cache, settings or data folder in the app's private home is
    /// the app's own and is not reported, while a missing document folder
    /// is (regression: ~/.cache/nvidia was suggested as a folder to grant).
    #[test]
    fn the_apps_own_folders_in_its_private_home_are_not_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = sample_context().host;
        host.home = tmp.path().to_path_buf();
        for d in [".cache/nvidia", "Documents"] {
            fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        let cache = tmp.path().join(".cache/nvidia");
        assert!(classify(cache.to_str().unwrap(), "ENOENT", &host).is_none());
        let docs = tmp.path().join("Documents");
        assert!(classify(docs.to_str().unwrap(), "ENOENT", &host).is_some());
    }

    /// A failed attempt to change a file's mode is not missing access
    /// (regression: NVIDIA's driver chmods /dev/nvidia-modeset, which fails
    /// for every ordinary user, and diagnose reported it as a GPU problem).
    #[test]
    fn failed_changes_to_a_file_are_not_missing_access() {
        let t = "5     chmod(\"/dev/nvidia-modeset\", 0666) = -1 EPERM (Operation not permitted)\n5     mkdir(\"/usr/share/foo\", 0755) = -1 EROFS (Read-only file system)\n5     openat(AT_FDCWD, \"/dev/nvidia0\", O_RDWR) = -1 EACCES (Permission denied)\n";
        let m = parse_trace(t);
        assert!(!m.contains_key("/dev/nvidia-modeset"));
        assert!(!m.contains_key("/usr/share/foo"));
        assert!(m.contains_key("/dev/nvidia0"), "a failed open still counts");
    }

    /// Checking whether a system file is writable is not missing access
    /// (regression: Zrythm and mpv ask access(W_OK) for files in /usr, which
    /// fails for every user, and diagnose suggested granting /usr/lib/lv2).
    #[test]
    fn write_checks_on_system_folders_are_not_missing_access() {
        let t = "35 access(\"/usr/lib/lv2/x.lv2/.\", W_OK) = -1 EACCES (Permission denied)\n35 openat(AT_FDCWD, \"/etc/foo.conf\", O_WRONLY|O_CREAT, 0644) = -1 EROFS (Read-only file system)\n35 access(\"/usr/share/icons/x/index.theme\", R_OK) = -1 EACCES (Permission denied)\n";
        let m = parse_trace(t);
        assert!(!m.contains_key("/usr/lib/lv2/x.lv2/."));
        assert!(!m.contains_key("/etc/foo.conf"));
        assert!(
            m.contains_key("/usr/share/icons/x/index.theme"),
            "a failed read still counts"
        );
    }

    /// A file in /etc is suggested, never added by itself, because it
    /// describes this computer (regression: /etc/fstab and /etc/pacman.conf
    /// were "low risk" and added automatically, although the apps ran
    /// without them).
    #[test]
    fn files_in_etc_are_suggested_and_not_added_automatically() {
        let host = sample_context().host;
        if Path::new("/etc/fstab").exists() {
            let f = classify("/etc/fstab", "ENOENT", &host).unwrap();
            assert_eq!(f.risk, RiskLevel::Medium);
        }
        assert!(is_network_file("/etc/resolv.conf"));
        assert!(!is_network_file("/etc/fstab"));
    }

    /// The app's own settings folder in its private home is not reported as
    /// a sensitive folder (regression: ~/.config was "dangerous").
    /// "Allow diagnostic runs" in Preferences is respected: when it is
    /// off, no app is run under strace.
    #[test]
    fn diagnostic_runs_obey_the_preference() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = sam_core::Paths::rooted(tmp.path());
        std::fs::create_dir_all(paths.config_file().parent().unwrap()).unwrap();
        std::fs::write(
            paths.config_file(),
            "format = 1\n[dependencies]\ndynamic_fallback = false\n",
        )
        .unwrap();
        let sam = Sam::with_paths(paths).unwrap();
        let Err(err) = diagnose(&sam, &mut AppEntry::default(), 1, false) else {
            panic!("a diagnostic run was not refused");
        };
        assert!(err.to_string().contains("switched off"), "{err}");
    }

    #[test]
    fn the_apps_own_settings_folder_is_not_reported_as_sensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = sample_context().host;
        host.home = tmp.path().to_path_buf();
        fs::create_dir_all(tmp.path().join(".config/kwinrc")).unwrap();
        for p in [".config", ".config/kwinrc", ".local"] {
            fs::create_dir_all(tmp.path().join(p)).unwrap();
            assert!(
                classify(tmp.path().join(p).to_str().unwrap(), "ENOENT", &host).is_none(),
                "{p}"
            );
        }
    }

    /// Regression (review of PR 203): diagnose judged the app's word as
    /// written, so `/etc//shadow` and `/etc/./shadow` were not on the list
    /// of sensitive system files and got an "allow it" suggestion. The list
    /// is checked on the path as Linux reads it, still by the start of its
    /// text, so the backup password files (`/etc/shadow-`, `/etc/gshadow-`)
    /// and sudo's rule folder (`/etc/sudoers.d`) stay denied as well.
    #[test]
    fn sensitive_system_files_are_judged_as_linux_reads_the_path() {
        for p in [
            "/etc/shadow",
            "/etc//shadow",
            "/etc/./shadow",
            "//etc/shadow",
            "/etc/shadow/",
            "/etc/ssh/sshd_config",
            "/etc/shadow-",
            "/etc//gshadow-",
            "/etc/./sudoers.d",
            "/etc/sudoers.d/README",
            "/etc/sshfoo",
        ] {
            assert!(
                is_sensitive_system_file(&as_linux_reads(p)),
                "{p} is sensitive"
            );
        }
        for p in ["/etc/fstab", "/etc/hosts", "/etc/sh", "/etc"] {
            assert!(!is_sensitive_system_file(&as_linux_reads(p)), "{p} is not");
        }
    }

    /// A sensitive system file stays denied however the app's trace writes
    /// it: with `//`, with `/./`, or with a `..` that leads back to it, which
    /// is refused as before (review of PR 203). Its plain form stays denied.
    #[test]
    fn denied_system_files_stay_denied_however_the_path_is_written() {
        let host = sample_context().host;
        if !Path::new("/etc/shadow").exists() {
            crate::contracts::skip("this computer has no /etc/shadow")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let denied = |f: &Option<Finding>| {
            f.as_ref()
                .is_none_or(|f| f.risk == RiskLevel::Dangerous && f.fix.is_none())
        };
        for p in ["/etc/shadow", "/etc//shadow", "/etc/./shadow"] {
            let f = classify(p, "EACCES", &host);
            assert!(f.is_some() && denied(&f), "{p} is left denied: {f:?}");
        }
        // The backup password files and sudo's rule folder, where this
        // computer has them (the test above covers their names on every
        // computer).
        for name in ["shadow-", "gshadow-", "sudoers.d"] {
            if !Path::new("/etc").join(name).exists() {
                continue;
            }
            for p in [format!("/etc/{name}"), format!("/etc//{name}")] {
                let f = classify(&p, "EACCES", &host);
                assert!(f.is_some() && denied(&f), "{p} is left denied: {f:?}");
            }
        }
        // A `..` after a folder that is really there, so the path exists
        // and only the refusal of `..` keeps it from a suggestion.
        let mut ups = vec!["/etc/x/../shadow".to_string()];
        let mut dirs: Vec<PathBuf> = fs::read_dir("/etc")
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|d| {
                fs::symlink_metadata(d).is_ok_and(|m| m.is_dir())
                    && !is_sensitive_system_file(&d.to_string_lossy())
            })
            .collect();
        dirs.sort();
        ups.extend(dirs.first().map(|d| format!("{}/../shadow", d.display())));
        assert_eq!(ups.len(), 2, "a folder in /etc to go back from");
        for p in &ups {
            let f = classify(p, "EACCES", &host);
            assert!(denied(&f), "{p} is never suggested: {f:?}");
        }
    }

    /// `/etc/`, `/etc/.` and `/etc//` are /etc itself, not a file in it, and
    /// are never suggested: the text check read them as a file of /etc and
    /// offered the whole folder.
    #[test]
    fn a_system_folder_itself_is_never_suggested() {
        let host = sample_context().host;
        for p in ["/etc/", "/etc/.", "/etc//", "/usr/share/", "/usr/share/."] {
            let f = classify(p, "ENOENT", &host);
            assert!(f.is_none(), "{p} is not suggested: {f:?}");
        }
    }

    /// A harmless folder of shared system data keeps its low-risk
    /// suggestion, and an ordinary file of /etc its suggestion to ask, also
    /// when the trace writes it with `//` or `/./` (the text check found
    /// those in no folder and said nothing).
    #[test]
    fn a_harmless_system_folder_keeps_its_suggestion_however_written() {
        let host = sample_context().host;
        if !Path::new("/etc/os-release").exists() {
            crate::contracts::skip("this computer has no /etc/os-release to suggest")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        for (top, data) in [("usr", "share"), ("usr", "lib")] {
            let parent = format!("/{top}/{data}");
            let mut dirs: Vec<PathBuf> = fs::read_dir(&parent)
                .map(|r| r.filter_map(|e| e.ok().map(|e| e.path())).collect())
                .unwrap_or_default();
            dirs.sort();
            let Some(name) = dirs
                .iter()
                .find(|d| fs::canonicalize(d).is_ok_and(|c| c == **d && c.is_dir()))
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().into_owned())
            else {
                crate::contracts::skip(&format!("this computer has no folder in {parent}"))
                    .unwrap_or_else(|e| panic!("{e}"));
                return;
            };
            let want = format!("{parent}/{name}");
            for p in [
                want.clone(),
                format!("/{top}/{data}//{name}"),
                format!("/{top}//{data}/./{name}"),
            ] {
                let f = classify(&p, "ENOENT", &host).unwrap_or_else(|| panic!("{p} is suggested"));
                assert_eq!(f.risk, RiskLevel::Low, "{p}");
                assert_eq!(
                    f.fix,
                    Some(("filesystem.custom_read".to_string(), want.clone())),
                    "{p}"
                );
            }
        }
        for p in ["/etc/os-release", "//etc/os-release", "/etc/./os-release"] {
            let f = classify(p, "ENOENT", &host).unwrap_or_else(|| panic!("{p} is suggested"));
            assert_eq!(f.risk, RiskLevel::Medium, "{p}");
            assert_eq!(
                f.fix,
                Some((
                    "filesystem.custom_read".to_string(),
                    "/etc/os-release".to_string()
                )),
                "{p}"
            );
        }
    }

    /// Devices and sockets are judged as Linux reads the path too: `//` or
    /// `/./` in the trace gives the same suggestion as the plain path, and a
    /// device named by its stem and a number (`nvidia0`, `video0`,
    /// `wayland-0`) still counts.
    #[test]
    fn devices_and_sockets_are_found_however_the_path_is_written() {
        let host = sample_context().host;
        // The sample host's runtime folder, written out: the messages below
        // name each path, and a path built from the user id would put that
        // id in a test's output.
        assert!(host.uid == 65530, "the sample host is user 65530");
        let run = "/run/user/65530";
        let cases = [
            ("/dev//dri/renderD128".to_string(), Some("devices.gpu")),
            ("/dev/./nvidia0".to_string(), Some("devices.gpu")),
            ("/dev/nvidia-modeset".to_string(), Some("devices.gpu")),
            ("/dev//snd/pcmC0D0p".to_string(), Some("audio.enabled")),
            ("/dev/./video0".to_string(), Some("devices.webcam")),
            ("/dev//input/event3".to_string(), Some("devices.gamepads")),
            ("/tmp//.X11-unix/X0".to_string(), Some("display.x11")),
            (format!("{run}//wayland-0"), Some("display.wayland")),
            (format!("{run}/./pulse/native"), Some("audio.enabled")),
            (format!("{run}//pipewire-0"), Some("audio.enabled")),
            (format!("{run}/./bus"), Some("dbus.session.mode")),
            ("/run//dbus/system_bus_socket".to_string(), None),
        ];
        for (p, key) in cases {
            let f = classify(&p, "ENOENT", &host).unwrap_or_else(|| panic!("{p} is found"));
            assert_eq!(f.fix.map(|(k, _)| k).as_deref(), key, "{p}");
        }
    }

    /// The network's files stay hidden without full network access however
    /// the trace writes them, and only those files.
    #[test]
    fn network_files_are_judged_as_linux_reads_the_path() {
        for p in ["/etc/resolv.conf", "/etc//resolv.conf", "/etc/./hosts"] {
            assert!(is_network_file(p), "{p}");
        }
        for p in ["/etc/hostsfoo", "/etc/fstab"] {
            assert!(!is_network_file(p), "{p}");
        }
    }

    /// A write check on a system file and SAM's own places are left out of
    /// the trace however it writes them.
    #[test]
    fn the_trace_leaves_out_the_same_places_however_written() {
        let t = "1 openat(AT_FDCWD, \"//etc/foo.conf\", O_WRONLY|O_CREAT, 0644) = -1 EROFS (Read-only file system)\n1 access(\"//usr/lib/x\", W_OK) = -1 EACCES (Permission denied)\n1 openat(AT_FDCWD, \"//proc/self/x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n1 openat(AT_FDCWD, \"/run//sam/x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n1 openat(AT_FDCWD, \"/run/sam-diag/x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n1 openat(AT_FDCWD, \"/opt//app/x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n1 openat(AT_FDCWD, \"//etc/foo.conf\", O_RDONLY) = -1 EACCES (Permission denied)\n";
        let m = parse_trace(t);
        assert_eq!(
            m.keys().collect::<Vec<_>>(),
            ["//etc/foo.conf"],
            "only the failed read counts"
        );
        assert!(m["//etc/foo.conf"].1.contains("O_RDONLY"));
    }
}
