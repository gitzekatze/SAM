//! Quick checks of SAM's contracts with the outside world
//! (docs/contracts.toml): `sam-jail doctor --contracts` and bug reports run
//! them on any computer, so a breakage after an update names the contract
//! and the component version instead of "something broke".
//!
//! Every check only reads: it asks a program for its version or its help,
//! looks for a socket, a file or a kernel feature. Nothing is started that
//! could change the system. Contracts without a quick check are covered by
//! the tests named in the map.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use sam_core::util::which;
use sam_core::HostInfo;
use sam_core::{errln, outln};

/// The contract map, built into SAM so the checks and the map cannot differ.
const MAP: &str = include_str!("../../../docs/contracts.toml");

/// The script that builds SAM's own xdg-dbus-proxy and pins its release
/// (owner decision of 2026-11-30): the quick check `dbus-proxy-own` reads
/// the pinned version from it, so the two cannot differ.
const DBUS_PROXY_BUILD: &str = include_str!("../../../scripts/build-dbus-proxy.sh");

/// The xdg-dbus-proxy release SAM's own copy is built from (its
/// `VERSION=` line).
pub(crate) fn pinned_dbus_proxy_version() -> Option<&'static str> {
    DBUS_PROXY_BUILD
        .lines()
        .find_map(|l| l.strip_prefix("VERSION="))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Whether `answer`, the first line SAM's own copy printed for
/// `--version`, names the pinned release: a copy that cannot start (no
/// GLib, too old a GLib, a damaged file) answers with the loader's error
/// instead, and a stale copy with another version. Doctor and the quick
/// check `dbus-proxy-own` judge by this one rule.
pub(crate) fn answers_as_pinned(answer: &str) -> bool {
    pinned_dbus_proxy_version().is_some_and(|pinned| answer.split_whitespace().any(|w| w == pinned))
}

#[derive(Debug, Clone, Deserialize)]
struct Map {
    component: Vec<Component>,
    contract: Vec<Contract>,
}

#[derive(Debug, Clone, Deserialize)]
struct Component {
    id: String,
    name: String,
    #[serde(default)]
    program: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Contract {
    id: String,
    component: String,
    assumes: String,
    on_break: String,
    probe: String,
    playbook: String,
}

/// What a quick check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The assumption holds on this computer.
    Holds,
    /// The component is there, but does not behave as SAM assumes.
    Broken,
    /// The component is not installed (SAM then does what `on_break` says).
    Absent,
    /// Not checkable here (no quick check, or it does not apply to this
    /// session, for example X11 checks in a Wayland-only session).
    NotHere,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractState {
    pub id: String,
    pub component: String,
    pub state: State,
    /// What was found, in a few words (a version, a missing option).
    pub detail: String,
    /// What SAM does when the contract is broken (refuse, safer, warn,
    /// feature, none).
    pub on_break: String,
    pub assumes: String,
    pub playbook: String,
}

/// The version each component reports, for the record of a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentVersion {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractReport {
    pub contracts: Vec<ContractState>,
    pub components: Vec<ComponentVersion>,
}

fn map() -> Map {
    // The map is checked by a test at build time (`the_built_in_contract_map_parses`).
    toml::from_str(MAP).unwrap_or(Map {
        component: Vec::new(),
        contract: Vec::new(),
    })
}

/// The quick checks this module knows; a contract naming another one fails
/// the test `every_contract_probe_is_known`.
pub const PROBES: &[&str] = &[
    "none",
    "bwrap-runs",
    "bwrap-option:",
    "pasta-splice-only",
    "pasta-auto-on-address",
    "dbus-proxy-present",
    "dbus-proxy-own",
    "program:",
    "userns",
    "landlock",
    "seccomp",
    "wayland-socket",
    "wayland-security-context",
    "audio-sockets",
    "portal-openuri-ask",
    "sound-relay",
    "dbus-buses",
    "portal-interfaces",
    "x11-socket",
    "fs-layout",
    "name-resolution",
    "dbus-services-dir",
    "gnupg-signer",
    "system-secrets",
];

/// Names in /etc that hold the system's secrets or its login and
/// administration rules (contract sensitive-system-files). SAM's allow
/// list for /etc names none of them.
pub const LOGIN_AND_ADMIN_FILES: &[&str] = &[
    "shadow",
    "gshadow",
    "sudoers",
    "sudoers.d",
    "pam.d",
    "polkit-1",
    "security",
    "ssh",
];

/// The quick check of the contract sensitive-system-files, for `etc`.
fn login_and_admin_files_in(etc: &Path) -> (State, String) {
    let there: Vec<&str> = LOGIN_AND_ADMIN_FILES
        .iter()
        .copied()
        .filter(|f| etc.join(f).exists())
        .collect();
    if there.contains(&"shadow") {
        (
            State::Holds,
            format!(
                "system secrets are in {} ({})",
                etc.display(),
                there.join(", ")
            ),
        )
    } else {
        (
            State::Broken,
            format!(
                "no {}/shadow: the system's secrets live somewhere else now",
                etc.display()
            ),
        )
    }
}

/// Runs `program args`, returning its output (stdout and stderr) when it ran.
/// curl runs in its sandbox without network, as every curl SAM starts
/// ([`crate::updates::curl_command`]): its libraries would otherwise look up
/// this computer's name. Without the sandbox its version stays unknown.
fn output(program: &str, args: &[&str]) -> Option<String> {
    if program == "curl" {
        #[expect(
            clippy::disallowed_methods,
            reason = "way out: curl in its sandbox, no network"
        )]
        let mut cmd = crate::updates::curl_command(false).ok()?;
        let out = cmd.args(args).stdin(Stdio::null()).output().ok()?;
        // A sandbox that could not start leaves the version unknown; its
        // error is no version.
        if !out.status.success() {
            return None;
        }
        return Some(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let path = which(program)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a tool a contract names"
    )]
    let mut cmd = Command::new(path);
    let out = cmd.args(args).stdin(Stdio::null()).output().ok()?;
    Some(format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// The version a program reports, as its first line with digits.
fn version_of(program: &str) -> Option<String> {
    // Most tools answer --version; a few use another spelling.
    let args: &[&str] = match program {
        "unsquashfs" => &["-version"],
        "strace" => &["-V"],
        "Xwayland" => &["-version"],
        _ => &["--version"],
    };
    first_version(&output(program, args)?)
}

/// The version in a program's answer to its version option.
fn first_version(text: &str) -> Option<String> {
    // The first word that starts with a digit: "bubblewrap 0.13.1" -> 0.13.1,
    // "pasta 2026_10_02.cba3570" -> 2026_10_02.cba3570.
    text.split_whitespace()
        .find(|w| w.starts_with(|c: char| c.is_ascii_digit()))
        .map(|w| {
            w.trim_end_matches([',', ')', ';'])
                .chars()
                .take(40)
                .collect()
        })
}

/// SAM's sound relay against this computer's PipeWire: sound information
/// comes through, and loading a module is refused (audit S-F1). A module
/// that loads anyway is unloaded at once.
fn sound_relay(host: &HostInfo) -> (State, String) {
    if !crate::sound_relay::relay_possible(host) {
        return (
            State::Absent,
            "PipeWire is not running or not installed".into(),
        );
    }
    if which("pactl").is_none() {
        return (
            State::Absent,
            "pactl is not installed (needed to check the relay)".into(),
        );
    }
    let base = host
        .runtime_dir
        .clone()
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("sam-contract-{}", std::process::id()));
    let relay = match crate::sound_relay::SoundRelay::start(host, &base) {
        Ok(r) => r,
        Err(e) => return (State::Broken, format!("{e:#}")),
    };
    let server = format!("unix:{}", relay.socket.display());
    let info = output("pactl", &["-s", &server, "info"]).unwrap_or_default();
    let load = output(
        "pactl",
        &[
            "-s",
            &server,
            "load-module",
            "module-null-sink",
            "sink_name=sam_contract_probe",
        ],
    )
    .unwrap_or_default();
    let loaded = load.trim().parse::<u32>().ok();
    if let Some(id) = loaded {
        let _ = output("pactl", &["-s", &server, "unload-module", &id.to_string()]);
    }
    let contained = relay.contained(&host.home);
    drop(relay);
    let _ = std::fs::remove_dir_all(&base);
    match (info.contains("Server Name"), loaded, contained) {
        (_, _, false) => (
            State::Broken,
            "the relay is not held in its own sandbox".into(),
        ),
        (true, None, true) => (
            State::Holds,
            "the relay passes sound and refuses to load modules".into(),
        ),
        (true, Some(_), true) => (
            State::Holds,
            "the relay passes sound; this PipeWire (before 1.2) lets it load modules, but only inside the relay's own sandbox".into(),
        ),
        (false, _, true) => (
            State::Broken,
            format!("the relay does not answer: {}", info.trim()),
        ),
    }
}

/// The quick check `dbus-proxy-own`: where the build brings SAM's own copy
/// of xdg-dbus-proxy (`own`), the copy SAM runs (`copy`) starts here,
/// against this computer's GLib, and prints the pinned release's version
/// (owner decision of 2026-11-30).
fn own_dbus_proxy(own: bool, copy: Option<&Path>) -> (State, String) {
    if !own {
        return (
            State::NotHere,
            "this build of SAM uses the system's xdg-dbus-proxy".into(),
        );
    }
    let Some(copy) = copy else {
        return (
            State::Absent,
            "SAM's own copy of xdg-dbus-proxy is missing".into(),
        );
    };
    let pinned = pinned_dbus_proxy_version().unwrap_or("?");
    // The first line of its answer to --version, as doctor reads it.
    match sam_core::host::tool_version(copy, &["--version"]) {
        None => (
            State::Broken,
            format!("SAM's own copy at {} does not start", copy.display()),
        ),
        Some(text) if answers_as_pinned(&text) => (
            State::Holds,
            format!("SAM's own copy, xdg-dbus-proxy {pinned}"),
        ),
        Some(text) => (
            State::Broken,
            format!(
                "SAM's own copy prints {:?}, not the pinned version {pinned}",
                text.lines().next().unwrap_or("").trim()
            ),
        ),
    }
}

/// The quick check `bwrap-option:<opt>`: whether the Bubblewrap at `bwrap`
/// (None: not installed) offers `opt`, by SAM's one test for Bubblewrap's
/// options ([`sam_core::host::bwrap_lists_option`]), the same one the
/// writable app folder and Room service use.
fn bwrap_option(bwrap: Option<&Path>, opt: &str) -> (State, String) {
    match bwrap {
        None => (State::Absent, "bwrap is not installed".into()),
        Some(b) if sam_core::host::bwrap_lists_option(b, opt) => {
            (State::Holds, format!("bwrap knows {opt}"))
        }
        Some(_) => (State::Broken, format!("bwrap does not know {opt}")),
    }
}

fn probe(name: &str, host: &HostInfo) -> (State, String) {
    let holds = |d: &str| (State::Holds, d.to_string());
    let broken = |d: String| (State::Broken, d);
    match name {
        "none" => (State::NotHere, "checked by the tests only".into()),
        "bwrap-runs" => match &host.tools.bwrap {
            None => (State::Absent, "bwrap is not installed".into()),
            Some(_) => match crate::doctor::bwrap_functional(host) {
                Ok(()) => holds("a test sandbox starts"),
                Err(e) => broken(e),
            },
        },
        p if p.starts_with("bwrap-option:") => {
            bwrap_option(which("bwrap").as_deref(), &p["bwrap-option:".len()..])
        }
        "pasta-splice-only" => {
            if which("pasta").is_none() {
                return (State::Absent, "pasta is not installed".into());
            }
            match crate::netns::pasta_usable() {
                Ok(_) => holds("pasta has --splice-only"),
                Err(e) => broken(format!("{e:#}")),
            }
        }
        // Which kind SAM reads from pasta's help, for the record of a run:
        // both kinds are safe, so neither is broken.
        "pasta-auto-on-address" => match crate::netns::pasta_usable() {
            Ok(p) if p.auto_on_address => holds("pasta's help shows auto after an address: the app's ports are offered automatically on loopback"),
            Ok(_) => holds("pasta's help shows no auto after an address: the app's ports are offered only when listed"),
            Err(_) if which("pasta").is_none() => (State::Absent, "pasta is not installed".into()),
            Err(e) => (State::NotHere, format!("{e:#}")),
        },
        "dbus-proxy-present" => match &host.tools.xdg_dbus_proxy {
            Some(_) => holds("installed"),
            None => (State::Absent, "xdg-dbus-proxy is not installed".into()),
        },
        "dbus-proxy-own" => own_dbus_proxy(
            host.tools.xdg_dbus_proxy_own,
            host.tools.xdg_dbus_proxy.as_ref().map(|t| t.path.as_path()),
        ),
        p if p.starts_with("program:") => {
            let prog = &p["program:".len()..];
            match which(prog) {
                Some(_) => holds("installed"),
                None => (State::Absent, format!("{prog} is not installed")),
            }
        }
        "userns" => {
            if host.userns.usable() {
                holds("user namespaces are available, or only unprivileged ones are switched off and a setuid Bubblewrap may still make them")
            } else {
                broken(host.userns.explain())
            }
        }
        "landlock" => match host.landlock_abi {
            Some(abi) => holds(&format!("Landlock ABI {abi}")),
            None => broken("the kernel offers no Landlock".into()),
        },
        "seccomp" => {
            if host.seccomp {
                holds("seccomp filters can be loaded")
            } else {
                broken("the kernel does not allow seccomp filters".into())
            }
        }
        "wayland-socket" => match &host.sockets.wayland {
            Some(_) => holds("the compositor's socket is there"),
            None if host.session_type == "wayland" => {
                broken("a Wayland session without a usable socket".into())
            }
            None => (State::NotHere, "not a Wayland session".into()),
        },
        "wayland-security-context" => match &host.sockets.wayland {
            Some(sock) => {
                if crate::wayland_ctx::supported(sock) {
                    holds("the compositor offers wp_security_context_manager_v1")
                } else {
                    broken("the compositor does not offer security contexts".into())
                }
            }
            None => (State::NotHere, "not a Wayland session".into()),
        },
        "audio-sockets" => {
            if host.sockets.pipewire.is_some() || host.sockets.pulse.is_some() {
                holds("a sound socket is there")
            } else {
                (State::Absent, "no PipeWire or PulseAudio socket".into())
            }
        }
        "sound-relay" => sound_relay(host),
        "dbus-buses" => match (&host.sockets.dbus_session, &host.sockets.dbus_system) {
            (Some(_), Some(_)) => holds("session and system bus"),
            (Some(_), None) => holds("session bus (no system bus)"),
            (None, _) => (State::Absent, "no session bus".into()),
        },
        "portal-interfaces" => portal_interfaces(Path::new("/usr/share/dbus-1/interfaces")),
        "portal-openuri-ask" => portal_openuri_ask(Path::new("/usr/share/dbus-1/interfaces")),
        "x11-socket" => match (&host.sockets.x11_display, &host.sockets.x11) {
            (Some(_), Some(_)) => holds("the X11 socket is there"),
            (Some(d), None) => broken(format!("DISPLAY={d}, but no socket in /tmp/.X11-unix")),
            (None, _) => (State::NotHere, "no X11 display in this session".into()),
        },
        "fs-layout" => {
            let sh = Path::new("/bin/sh").exists();
            let libs = ["/usr/lib", "/usr/lib64"]
                .iter()
                .any(|d| Path::new(d).is_dir());
            if sh && libs {
                holds("/bin/sh and the libraries under /usr are there")
            } else {
                broken(format!("/bin/sh: {sh}, libraries under /usr: {libs}"))
            }
        }
        "name-resolution" => {
            // openSUSE keeps the vendor default in /usr/etc.
            let nss = ["/etc/nsswitch.conf", "/usr/etc/nsswitch.conf"]
                .into_iter()
                .find(|f| Path::new(f).exists());
            match (Path::new("/etc/hosts").exists(), nss) {
                (true, Some(n)) => holds(&format!("/etc/hosts and {n} are there")),
                _ => broken("/etc/hosts, or nsswitch.conf in /etc or /usr/etc, is missing".into()),
            }
        }
        "system-secrets" => {
            // Where the sandbox tests look for them: the files must be there
            // on this computer, or a test that finds them missing inside a
            // sandbox proves nothing.
            login_and_admin_files_in(Path::new("/etc"))
        }
        "dbus-services-dir" => {
            if Path::new("/usr/share/dbus-1/services").is_dir() {
                holds("/usr/share/dbus-1/services is there")
            } else {
                broken(
                    "no /usr/share/dbus-1/services: on-demand services cannot be recognized".into(),
                )
            }
        }
        "gnupg-signer" => {
            if which("gpg").is_none() || which("gpgv").is_none() {
                return (State::Absent, "GnuPG (gpg, gpgv) is not installed".into());
            }
            match sam_detect::signature::gnupg_contract(
                sam_detect::signature::CONTRACT_MSG,
                sam_detect::signature::CONTRACT_SIGNER,
            ) {
                Ok(()) => holds("gpgv names the key that really signed"),
                Err(e) => broken(e),
            }
        }
        other => broken(format!("unknown quick check {other}")),
    }
}

/// Every portal interface SAM may allow must be described by the installed
/// xdg-desktop-portal (one XML file per interface).
pub fn portal_interfaces(dir: &Path) -> (State, String) {
    if !dir.join("org.freedesktop.portal.FileChooser.xml").exists() {
        return (State::Absent, "xdg-desktop-portal is not installed".into());
    }
    let mut all = sam_core::permissions::PermissionSet::default();
    all.devices.webcam = true;
    all.integrations.screen_sharing = true;
    let missing: Vec<&str> = sam_core::permissions::portal_interfaces(&all)
        .into_iter()
        .filter(|i| !dir.join(format!("org.freedesktop.portal.{i}.xml")).exists())
        .collect();
    if missing.is_empty() {
        (
            State::Holds,
            "every interface SAM allows is described".into(),
        )
    } else {
        (
            State::Broken,
            format!("not described: {}", missing.join(", ")),
        )
    }
}

/// The link portal knows the `ask` option, which makes it show its app
/// chooser: SAM's link helper uses it for every link that is not a web or
/// mail link (audit L-F14). Read from the portal's own description.
pub fn portal_openuri_ask(dir: &Path) -> (State, String) {
    let Ok(text) = std::fs::read_to_string(dir.join("org.freedesktop.portal.OpenURI.xml")) else {
        return (State::Absent, "the link portal is not installed".into());
    };
    if text.contains("``ask``") {
        (
            State::Holds,
            "the link portal can ask with its app chooser".into(),
        )
    } else {
        (
            State::Broken,
            "the link portal has no ask option: links to other programs open without asking".into(),
        )
    }
}

/// Runs every quick check, with the versions of the components involved.
pub fn check_all(host: &HostInfo) -> ContractReport {
    let m = map();
    let contracts = m
        .contract
        .iter()
        .map(|c| {
            let (state, detail) = probe(&c.probe, host);
            ContractState {
                id: c.id.clone(),
                component: c.component.clone(),
                state,
                detail,
                on_break: c.on_break.clone(),
                assumes: c.assumes.clone(),
                playbook: c.playbook.clone(),
            }
        })
        .collect();
    let mut versions: BTreeMap<String, ComponentVersion> = BTreeMap::new();
    for comp in &m.component {
        let version = match comp.id.as_str() {
            "kernel" => Some(host.kernel.clone()),
            "distribution" => Some(host.distro.clone()),
            // The copy SAM runs, its own where the build brings one, not
            // whichever xdg-dbus-proxy is first on PATH.
            "xdg-dbus-proxy" => host.tools.xdg_dbus_proxy.as_ref().and_then(|t| {
                first_version(&sam_core::host::tool_version(&t.path, &["--version"])?)
            }),
            _ => comp.program.as_deref().and_then(version_of),
        };
        versions.insert(
            comp.id.clone(),
            ComponentVersion {
                id: comp.id.clone(),
                name: comp.name.clone(),
                version,
            },
        );
    }
    ContractReport {
        contracts,
        components: versions.into_values().collect(),
    }
}

/// Named sections for the large sandbox tests (matrix, breakout, hostile
/// AppImages). Each section runs its checks; a failing one is recorded with
/// its name and message, and the next section still runs. `finish` lists
/// every failed section, so a failure names the exact part
/// ("CHECK FAIL network: ...") instead of stopping at the first assertion.
/// The sections share one sandbox setup, so the test stays one test (its
/// steps change the process environment and must not run in parallel).
pub struct Checks {
    test: String,
    failed: Vec<String>,
    passed: Vec<String>,
}

impl Checks {
    pub fn new(test: &str) -> Self {
        Checks {
            test: test.into(),
            failed: Vec::new(),
            passed: Vec::new(),
        }
    }

    pub fn section(&mut self, name: &str, f: impl FnOnce()) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        match result {
            Ok(()) => {
                outln!("CHECK ok   {}/{name}", self.test);
                self.passed.push(name.into());
            }
            Err(e) => {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                outln!("CHECK FAIL {}/{name}: {msg}", self.test);
                self.failed.push(format!("{name}: {msg}"));
            }
        }
    }

    /// Ok when every section passed; otherwise every failed section.
    pub fn finish(self) -> Result<(), String> {
        if self.failed.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} of {} sections failed in {}:\n{}",
                self.failed.len(),
                self.failed.len() + self.passed.len(),
                self.test,
                self.failed.join("\n")
            ))
        }
    }
}

/// A test that does not apply to this computer at all (another processor,
/// a component version SAM itself refuses to use): never a failure, not even
/// in CI, but recorded like a skip, so a run still says it did not run here.
pub fn not_here(reason: &str) {
    errln!("not here: {reason}");
    record_skip(&format!("not here: {reason}"));
}

/// For tests that need something from the computer they run on (a working
/// Bubblewrap, kernel headers, a local HTTPS server). Locally a missing
/// requirement skips the test with a note. Where the run must prove
/// everything (CI sets `SAM_REQUIRE_SANDBOX=1`), it is an error instead: a
/// protected test that silently skips would turn a run green without
/// testing anything.
pub fn skip(reason: &str) -> Result<(), String> {
    let required = std::env::var("SAM_REQUIRE_SANDBOX").as_deref() == Ok("1");
    let verdict = judge_skip(required, reason);
    if verdict.is_ok() {
        errln!("skipped: {reason}");
        record_skip(reason);
    }
    verdict
}

/// Folders of the computer that tests grant as a folder of another user
/// that only its owner may write, in the order [`of_another_user`] tries
/// them. Computers set these up differently: GitHub's Ubuntu runner images
/// make `/usr/share` and `/opt` writable for everyone (`chmod -R 777` in
/// their `configure-system.sh`), so no single folder serves on every host.
pub const OTHER_USERS_FOLDERS: &[&str] = &["/usr/lib", "/usr/share", "/usr/libexec", "/var/lib"];

/// The first of `candidates` (folders or files, as the caller lists them)
/// that belongs to another user than this process's and that only its
/// owner may write: no write bit for its group or for others. For the tests
/// of what the person may do outside the sandbox. `Err` names the exact
/// part that is missing: that this process runs as root, or this process's
/// user id and each candidate's owner and mode, or why it could not be
/// read (review of PR 213, CI run 49150914140).
pub fn of_another_user(candidates: &[&str]) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        return Err(
            "this process runs as root (user id 0), which may write every folder and file".into(),
        );
    }
    let mut seen = Vec::new();
    for at in candidates {
        match std::fs::metadata(at) {
            Ok(m) if m.uid() != me && m.mode() & 0o022 == 0 => return Ok(PathBuf::from(at)),
            Ok(m) => seen.push(format!(
                "`{at}` has owner {} and mode {:04o}",
                m.uid(),
                m.mode() & 0o7777
            )),
            Err(e) => seen.push(format!("`{at}` cannot be read ({e})")),
        }
    }
    Err(format!(
        "this process runs as user {me}, and none of these belongs to another user and lets only its owner write: {}",
        seen.join("; ")
    ))
}

/// For tests that end processes by namespace or by number: they run only
/// on a computer nobody works at (CI, the test container), which says so
/// with `SAM_ISOLATED=1`; never on a desktop, where a mistake ends the
/// person's whole session (incident 2026-11-25). Elsewhere they do not
/// apply ("not here"); CI's list of such tests keeps them from being lost.
pub fn isolated_only(what: &str) -> bool {
    if std::env::var("SAM_ISOLATED").as_deref() == Ok("1") {
        return true;
    }
    not_here(&format!(
        "{what} runs only on an isolated computer (SAM_ISOLATED=1)"
    ));
    false
}

/// Whether a test may skip: never where a run must prove everything (CI).
fn judge_skip(required: bool, reason: &str) -> Result<(), String> {
    if required {
        Err(format!(
            "this run must not skip (SAM_REQUIRE_SANDBOX=1), but: {reason}"
        ))
    } else {
        Ok(())
    }
}

/// Notes a skipped test in `$SAM_SKIP_LOG` (one line: the test, the
/// reason), so a run can say how many tests did not run instead of passing
/// them silently (`make test` prints the summary).
fn record_skip(reason: &str) {
    if let Some(path) = std::env::var_os("SAM_SKIP_LOG") {
        let test = std::thread::current()
            .name()
            .unwrap_or("a test")
            .to_string();
        record_skip_to(std::path::Path::new(&path), &test, reason);
    }
}

fn record_skip_to(path: &std::path::Path, test: &str, reason: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = std::io::Write::write_all(&mut f, format!("{test}: {reason}\n").as_bytes());
    }
}

/// For the sandbox tests: checks the contracts a test relies on before it
/// runs. A broken contract whose break makes SAM refuse to start a sandbox
/// fails the test at once with the contract's name and playbook ("the
/// outside world changed"), instead of a confusing failure deep inside. A
/// broken contract that SAM handles by falling back (safer, warn, feature)
/// is a normal state the test must check, so it is only noted. The returned
/// guard notes, if the test fails later, that its contracts held, so the
/// failure is in SAM's own code.
pub fn guard(ids: &[&str]) -> Result<Guard, String> {
    guard_with(&check_all(&HostInfo::probe()), ids)
}

/// `guard` with a report given (for testing the guard itself).
pub fn guard_with(report: &ContractReport, ids: &[&str]) -> Result<Guard, String> {
    let mut broken = Vec::new();
    for id in ids {
        match report.contracts.iter().find(|c| c.id == *id) {
            None => return Err(format!("no contract {id} in docs/contracts.toml")),
            Some(c) if c.state == State::Broken && c.on_break != "refuse" => errln!(
                "note: contract {} does not hold here ({}); SAM falls back ({}), which this test checks",
                c.id, c.detail, c.on_break
            ),
            Some(c) if c.state == State::Broken => broken.push(format!(
                "CONTRACT BROKEN: {} ({}) -> {}",
                c.id, c.detail, c.playbook
            )),
            Some(_) => {}
        }
    }
    if broken.is_empty() {
        Ok(Guard {
            ids: ids.iter().map(|s| s.to_string()).collect(),
        })
    } else {
        Err(format!(
            "the outside world changed, not SAM:\n{}",
            broken.join("\n")
        ))
    }
}

/// Says, when a test fails after its contracts were checked, that the
/// failure is SAM's own.
pub struct Guard {
    ids: Vec<String>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            errln!(
                "SAM ERROR: the contracts this test relies on hold ({}); the failure is in SAM's own code, not in the outside world.",
                self.ids.join(", ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The quick check for login and admin files holds where /etc/shadow is, names
    /// what it found, and breaks where it is not (then the sandbox tests
    /// would look for the secrets in the wrong place).
    #[test]
    fn the_login_files_check_looks_for_shadow() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("pam.d")).unwrap();
        let (state, text) = login_and_admin_files_in(t.path());
        assert_eq!(state, State::Broken, "{text}");
        assert!(text.contains("shadow"), "{text}");
        std::fs::write(t.path().join("shadow"), "").unwrap();
        let (state, text) = login_and_admin_files_in(t.path());
        assert_eq!(state, State::Holds, "{text}");
        assert!(text.ends_with("(shadow, pam.d)"), "{text}");
    }

    fn known(probe: &str) -> bool {
        PROBES.iter().any(|p| {
            probe == *p || (p.ends_with(':') && probe.starts_with(p) && probe.len() > p.len())
        })
    }

    /// A skipped test is written to the skip log with its name and reason,
    /// one line each, so a run can report it instead of passing it silently.
    #[test]
    fn a_skipped_test_is_recorded_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("skips.log");
        record_skip_to(&log, "verify", "bubblewrap cannot run here");
        record_skip_to(&log, "breakout", "python3 is missing");
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            text,
            "verify: bubblewrap cannot run here\nbreakout: python3 is missing\n"
        );
    }

    /// The quick check of SAM's own D-Bus filter holds only for a copy that
    /// starts and prints the pinned release's version; a stale copy, one
    /// that cannot start (no GLib, for example) or a missing one is named,
    /// and a build that uses the system's copy is not judged.
    #[test]
    fn the_own_copy_check_names_its_version() {
        use std::os::unix::fs::PermissionsExt;
        let pinned = pinned_dbus_proxy_version().unwrap();
        assert!(
            pinned.starts_with("0.1.") || pinned.starts_with(|c: char| c.is_ascii_digit()),
            "{pinned}"
        );
        let t = tempfile::tempdir().unwrap();
        let copy = |name: &str, script: &str| {
            let p = t.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            // A process another test starts at this moment inherits the new
            // file's open handle for an instant, and Linux then refuses to
            // run it ("Text file busy"): the check would read that as a copy
            // that cannot start (CI, Ubuntu 26.04, 2026-11-30). So the
            // stand-in is run until it starts, for at most two seconds, as
            // the unpack tests do; once it ran, no handle to it is left open.
            let start = std::time::Instant::now();
            while std::process::Command::new(&p)
                .output()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ExecutableFileBusy)
                && start.elapsed() < std::time::Duration::from_secs(2)
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            p
        };
        let good = copy("good", &format!("echo 'xdg-dbus-proxy {pinned}'"));
        let (state, why) = own_dbus_proxy(true, Some(&good));
        assert_eq!(state, State::Holds, "{why}");
        assert!(why.contains(pinned), "{why}");
        let stale = copy("stale", "echo 'xdg-dbus-proxy 0.1.5'");
        let (state, why) = own_dbus_proxy(true, Some(&stale));
        assert_eq!(state, State::Broken, "{why}");
        assert!(why.contains("0.1.5"), "{why}");
        let (state, why) = own_dbus_proxy(true, Some(&t.path().join("gone")));
        assert_eq!(state, State::Broken, "{why}");
        assert_eq!(own_dbus_proxy(true, None).0, State::Absent);
        assert_eq!(own_dbus_proxy(false, Some(&good)).0, State::NotHere);
    }

    #[test]
    fn the_built_in_contract_map_parses() {
        let m: Map = toml::from_str(MAP).unwrap();
        assert!(m.contract.len() > 20, "the map lists the contracts");
    }

    /// The relay's quick check says "not here" on a computer without
    /// PipeWire, instead of reporting the contract broken.
    #[test]
    fn the_sound_relay_check_needs_pipewire() {
        let (state, why) = probe("sound-relay", &HostInfo::default());
        assert!(matches!(state, State::Absent), "{why}");
    }

    /// A Wayland session whose compositor socket SAM cannot find breaks the
    /// Wayland contract (the sandbox tests would otherwise skip every
    /// window check); on an X11 session the socket is simply not there.
    #[test]
    fn a_wayland_session_without_its_socket_breaks_the_wayland_contract() {
        let mut host = sam_core::sandbox::sample_context().host;
        let (state, why) = probe("wayland-socket", &host);
        assert!(matches!(state, State::Holds), "{why}");
        host.sockets.wayland = None;
        let (state, why) = probe("wayland-socket", &host);
        assert!(matches!(state, State::Broken), "{why}");
        host.session_type = "x11".into();
        let (state, why) = probe("wayland-socket", &host);
        assert!(matches!(state, State::NotHere), "{why}");
    }

    /// The link portal's ask option is found in its description, and its
    /// absence is reported (stand-in descriptions; the real one is checked
    /// by `sam-jail doctor --contracts` and on CI).
    #[test]
    fn the_link_portal_check_finds_the_ask_option() {
        let t = tempfile::tempdir().unwrap();
        assert!(matches!(portal_openuri_ask(t.path()).0, State::Absent));
        let f = t.path().join("org.freedesktop.portal.OpenURI.xml");
        std::fs::write(&f, "<method name=\"OpenURI\"> * ``ask`` (``b``) </method>").unwrap();
        assert!(matches!(portal_openuri_ask(t.path()).0, State::Holds));
        std::fs::write(
            &f,
            "<method name=\"OpenURI\"> * ``writable`` (``b``) </method>",
        )
        .unwrap();
        assert!(matches!(portal_openuri_ask(t.path()).0, State::Broken));
    }

    /// The quick check for a Bubblewrap option asks SAM's one option test:
    /// a look-alike that merely contains the name, help on standard error
    /// only or a failing help do not count, and no Bubblewrap is "not
    /// here" (stand-ins; the real one is checked by `sam-jail doctor
    /// --contracts` and on CI).
    #[test]
    fn the_bubblewrap_option_check_counts_only_the_option_itself() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let fake = |name: &str, body: &str| {
            let p = t.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let real = fake("real", "printf 'usage: bwrap\\n    --overlay-src SRC\\n'");
        let alike = fake("alike", "printf 'usage: bwrap\\n    --overlay-srcs SRC\\n'");
        let stderr = fake(
            "stderr",
            "printf 'usage: bwrap\\n    --overlay-src SRC\\n' >&2",
        );
        let fails = fake(
            "fails",
            "printf 'usage: bwrap\\n    --overlay-src SRC\\n'; exit 1",
        );
        let opt = "--overlay-src";
        assert!(matches!(bwrap_option(Some(&real), opt).0, State::Holds));
        assert!(matches!(bwrap_option(Some(&alike), opt).0, State::Broken));
        assert!(matches!(bwrap_option(Some(&stderr), opt).0, State::Broken));
        assert!(matches!(bwrap_option(Some(&fails), opt).0, State::Broken));
        assert!(matches!(bwrap_option(None, opt).0, State::Absent));
    }

    #[test]
    fn every_contract_probe_is_known() {
        for c in map().contract {
            assert!(
                known(&c.probe),
                "contract {}: unknown quick check {}",
                c.id,
                c.probe
            );
        }
    }

    #[test]
    fn a_broken_contract_fails_a_test_with_its_name_and_playbook() {
        let state = |id: &str, state: State| ContractState {
            id: id.into(),
            component: "bubblewrap".into(),
            state,
            detail: "bwrap does not know --disable-userns".into(),
            on_break: if id == "pasta-splice-only" {
                "safer"
            } else {
                "refuse"
            }
            .into(),
            assumes: String::new(),
            playbook: "raise the minimum version".into(),
        };
        let report = ContractReport {
            contracts: vec![
                state("bwrap-core", State::Holds),
                state("bwrap-disable-userns", State::Broken),
                state("dwarfs", State::Absent),
                state("pasta-splice-only", State::Broken),
            ],
            components: Vec::new(),
        };
        let err = guard_with(&report, &["bwrap-core", "bwrap-disable-userns"])
            .err()
            .unwrap();
        assert!(
            err.contains("CONTRACT BROKEN: bwrap-disable-userns"),
            "{err}"
        );
        assert!(
            err.contains("raise the minimum version"),
            "the playbook: {err}"
        );
        assert!(
            guard_with(&report, &["bwrap-core", "dwarfs"]).is_ok(),
            "absent is not broken"
        );
        // An old pasta: SAM falls back to no network, and the test checks that.
        assert!(
            guard_with(&report, &["bwrap-core", "pasta-splice-only"]).is_ok(),
            "a broken contract SAM falls back from does not stop the test"
        );
        assert!(
            guard_with(&report, &["no-such-contract"]).is_err(),
            "a typo is caught"
        );
    }

    #[test]
    fn a_failing_section_is_named_and_the_next_still_runs() {
        let mut c = Checks::new("demo");
        let mut ran = false;
        c.section("first", || panic!("boom"));
        c.section("second", || ran = true);
        assert!(ran, "the second section ran after the first failed");
        let err = c.finish().unwrap_err();
        assert!(
            err.contains("1 of 2 sections failed") && err.contains("first: boom"),
            "{err}"
        );
        let mut ok = Checks::new("demo");
        ok.section("only", || {});
        assert!(ok.finish().is_ok());
    }

    /// Where a run must prove everything (CI), a skip is an error; locally it
    /// is a note. Judged without touching the environment: changing
    /// SAM_REQUIRE_SANDBOX here would switch CI's rule off for every other
    /// test in this process, and a real skip would land in the skip log.
    #[test]
    fn a_required_run_does_not_skip() {
        assert!(
            judge_skip(true, "bubblewrap cannot run here").is_err(),
            "CI must not skip"
        );
        assert!(
            judge_skip(false, "bubblewrap cannot run here").is_ok(),
            "locally a skip is fine"
        );
    }

    /// Review of PR 213, CI run 49150914140: where no folder of another
    /// user that only its owner may write is found, the reason names the
    /// exact part (small-gear rule): this process's user id, and for each
    /// place its owner and mode, or why it could not be read. A folder of
    /// this process's own, one its group may write and a missing place
    /// are each passed over; the first that fits is taken.
    #[test]
    fn a_folder_of_another_user_is_picked_by_its_owner_and_mode_and_a_miss_names_each() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let own = t.path().join("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shared = t.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        let missing = t.path().join("missing");
        let [own, shared, missing] = [&own, &shared, &missing].map(|p| p.display().to_string());
        // SAFETY: geteuid takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        let why = of_another_user(&[&own, &shared, &missing]).unwrap_err();
        if me == 0 {
            assert!(why.contains("runs as root (user id 0)"), "{why}");
            return;
        }
        for part in [
            format!("runs as user {me}"),
            format!("`{own}` has owner {me} and mode 0755"),
            format!("`{shared}` has owner {me} and mode 0775"),
            format!("`{missing}` cannot be read"),
        ] {
            assert!(why.contains(&part), "{part:?} in {why:?}");
        }
        // Another user's folder after those is taken: root's `/`.
        match of_another_user(&["/"]) {
            Ok(top) => {
                let at = top.display().to_string();
                assert_eq!(of_another_user(&[&own, &missing, &at]), Ok(top));
            }
            Err(why) => skip(&why).unwrap_or_else(|e| panic!("{e}")),
        }
    }

    #[test]
    fn a_missing_portal_interface_breaks_the_portal_contract() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            portal_interfaces(d.path()).0,
            State::Absent,
            "no portal at all"
        );
        let mut all = sam_core::permissions::PermissionSet::default();
        all.devices.webcam = true;
        all.integrations.screen_sharing = true;
        for i in sam_core::permissions::portal_interfaces(&all) {
            std::fs::write(
                d.path().join(format!("org.freedesktop.portal.{i}.xml")),
                "<node/>",
            )
            .unwrap();
        }
        assert_eq!(portal_interfaces(d.path()).0, State::Holds);
        std::fs::remove_file(d.path().join("org.freedesktop.portal.ScreenCast.xml")).unwrap();
        let (state, detail) = portal_interfaces(d.path());
        assert_eq!(state, State::Broken);
        assert!(detail.contains("ScreenCast"), "{detail}");
    }
}
