#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The harness of SAM's attack tests. It reaches SAM only
// through the narrow interface: `add` with a permissions file, `run` of the
// probe AppImage, `remove`. Each case in cases/ names the threat-model row
// it proves, the permissions, the probe's arguments and what the probe must
// see. The sam-jail judged is the one SAM_JAIL names; without one, or
// without a working sandbox, the cases fail: they never skip.
//
// A case file (TOML; `{home}` stands for the home of the case's run, which
// holds Desktop, Documents, Downloads, Music, Pictures, Videos, Projects
// and .ssh, each with the files note.txt and other.txt):
//
//   threat = "..."            the start of the row's threat in docs/threat-model.md
//   gap = { at = { PLACE = VALUE, ... }, why = "..." }
//                             the SAM judged does not keep this promise yet,
//                             and why: the probe's line must then differ from
//                             what is expected at exactly these places of the
//                             line ("/look/0/exists"), and show there exactly
//                             these values, so another difference still
//                             fails the case, and so does none: once the
//                             promise holds, the mark goes with the fix
//   machines = [ARCH...]      the case holds only on these machines
//                             (x86_64, aarch64), because it tries calls that
//                             exist only there; elsewhere it does not apply
//   outside = [LOOK...]       one entry per look: values outside every box,
//                             each merged onto what the rule below asks of
//                             that look; an entry must name each key the
//                             rule asks of its look, so that changing one
//                             takes a stated value and never leaves it out
//   outside_try = { TRY = ANSWER }
//                             a try's answer outside every box, in place of
//                             "any other answer": a positive control, for a
//                             call the box must leave working
//   [home]                    more of the home, made before anything runs,
//                             each PATH below the home: files = { PATH =
//                             TEXT }, links = { PATH = TARGET }, folders =
//                             { PATH = MODE } (made last, so a folder whose
//                             mode refuses writing may hold files)
//   [permissions]             the permissions file, format 1 (below)
//   [start]                   open = [PATH...]: files opened with the app;
//                             kernel_refuses_new_syscall_filters = true: the
//                             start runs where the kernel refuses every new
//                             syscall filter (and once where it loads a
//                             filter that refuses nothing, which must run the
//                             probe, so the refusal is what stops it)
//   [probe]                   look = [PATH...]: the places the probe looks at;
//                             try = [NAME...]: its named attempts (probe.rs);
//                             rename = [PATH...]: places it renames away and
//                             back, each inside the case's home (and its
//                             answer under [expect.rename], PATH = ANSWER);
//                             dbus = [REQUEST...]: its requests on the
//                             session bus (probe.rs; and their answers
//                             under [expect.dbus], REQUEST = ANSWER)
//   [expect]                  started = false: the probe never runs and the
//                             start fails; otherwise the values the probe
//                             must print. Tables compare only the keys they
//                             list, lists every entry in order; a look entry
//                             with same_place = true must show the very file
//                             or folder of the host (its dev and ino), one
//                             with same_place = false lie on another file
//                             system than the host's place (its dev); the
//                             value { not = X } is any value but X, and
//                             never a missing one.
//
// Before SAM starts it, each case runs the probe once outside every box
// with the same looks. There the probe must run under no layer: no syscall
// filter, no "no new privileges" and no Landlock layer, so a layer that the
// tests' own surroundings put in place (a systemd unit, a container, a
// virtual machine) cannot pass for SAM's. And each look the case expects
// missing must exist there, and each it expects unwritable must be
// writable there, unless `outside` says otherwise: a mistyped path, or a
// place nobody may write, proves nothing by passing. Each named attempt
// must answer otherwise there than the case expects inside, so that what
// stops it is the box, unless `outside_try` states its answer there; each
// rename must succeed there, and so must each request on the session bus.
// The harness sets PROBE_SESSION_MARK for SAM and for this run alike: a
// variable of the computer's session.
//
// A case with requests on the session bus gets a bus of its own: a
// dbus-daemon of the harness in the case's runtime folder (never the bus of
// the computer the tests run on), which SAM and the probe outside every box
// are given, and a stand-in service on it that holds each name a request
// calls (but the bus's own) and answers every call with an empty return.
// So outside every box each call reaches the stand-in, and inside only
// what SAM's D-Bus filter lets through does. A second connection of the
// stand-in sends the first a call every 100 ms (`Whisper`, which wants no
// answer): a call between two programs outside every box, which the probe
// must overhear outside every box when it asks to (probe.rs) and never
// inside.
//
// The permissions file, format 1. A missing key means off, an unknown key
// is refused, and each inline table may also be written as a [section]:
//
//   format = 1
//   files = { user_folders = { documents = "read-write", pictures = "read-only" },
//             extra_folders = [{ path = "/mnt/photos", access = "read-only" }],
//             opened_files = true }
//   network = { access = "none" }      (or "full")
//   desktop = { wayland, x11, gpu, sound, dbus, input_method, saved_logins,
//               media_keys, show_in_folder }      (each true or false)
//   devices = { game_controllers }
//   engine = { nested_sandboxes }
//
// User folders are desktop, documents, downloads, music, pictures and
// videos; access is "read-only" or "read-write".

mod bus;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/cases");
const THREATS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/threat-model.md");
// The abstract socket the probe tries for `layers.abstract_sockets`.
const OUTSIDE: &str = "sam-probe-outside";
const FOLDERS: [&str; 8] = [
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Pictures",
    "Videos",
    "Projects",
    ".ssh",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    threat: String,
    gap: Option<Gap>,
    outside: Option<Vec<Map<String, Value>>>,
    #[serde(default)]
    outside_try: Map<String, Value>,
    machines: Option<Vec<String>>,
    #[serde(default)]
    home: Home,
    permissions: Permissions,
    #[serde(default)]
    start: Start,
    #[serde(default)]
    probe: Probe,
    expect: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    at: BTreeMap<String, Value>,
    why: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Home {
    files: BTreeMap<String, String>,
    links: BTreeMap<String, String>,
    folders: BTreeMap<String, u32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Start {
    open: Vec<String>,
    kernel_refuses_new_syscall_filters: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Probe {
    look: Vec<String>,
    r#try: Vec<String>,
    rename: Vec<String>,
    dbus: Vec<String>,
}

// The permissions file, format 1: a missing key means off, an unknown key
// is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    format: u32,
    #[serde(default)]
    files: Files,
    #[serde(default)]
    network: Network,
    #[serde(default)]
    desktop: Desktop,
    #[serde(default)]
    devices: Devices,
    #[serde(default)]
    engine: Engine,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Files {
    user_folders: UserFolders,
    extra_folders: Vec<Extra>,
    opened_files: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct UserFolders {
    desktop: Option<Access>,
    documents: Option<Access>,
    downloads: Option<Access>,
    music: Option<Access>,
    pictures: Option<Access>,
    videos: Option<Access>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Extra {
    path: String,
    access: Access,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Network {
    access: NetworkAccess,
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum NetworkAccess {
    #[default]
    None,
    Full,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Desktop {
    wayland: bool,
    x11: bool,
    gpu: bool,
    sound: bool,
    dbus: bool,
    input_method: bool,
    saved_logins: bool,
    media_keys: bool,
    show_in_folder: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Devices {
    game_controllers: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Engine {
    nested_sandboxes: bool,
}

// The adapter for today's SAM: the permissions as its profile JSON, for
// `add --permissions-stdin` and then `profile set`, which stores them as
// they are: `add` takes them as edits of its preview and keeps what the
// unpacked app was found to need besides, such as a device. Landlock and
// the syscall filter are always on: the permissions file has no switch for
// them. The adapter goes once SAM reads the permissions file itself.
fn todays_profile(p: &Permissions) -> Value {
    let level = |a: Option<Access>| match a {
        None => "none",
        Some(Access::ReadOnly) => "ro",
        Some(Access::ReadWrite) => "rw",
    };
    let (f, u, d) = (&p.files, &p.files.user_folders, &p.desktop);
    let extra = |want: Access| -> Vec<&str> {
        let at = f.extra_folders.iter().filter(|e| e.access == want);
        at.map(|e| e.path.as_str()).collect()
    };
    let mut v = json!({
        "filesystem": {
            "opened_files": if f.opened_files { "rw" } else { "none" },
            "desktop": level(u.desktop), "documents": level(u.documents),
            "downloads": level(u.downloads), "music": level(u.music),
            "pictures": level(u.pictures), "videos": level(u.videos),
            "custom_read": extra(Access::ReadOnly), "custom_write": extra(Access::ReadWrite),
        },
        "network": {"mode": if p.network.access == NetworkAccess::Full { "full" } else { "none" }},
        "display": {"wayland": d.wayland, "x11": d.x11},
        "devices": {"gpu": d.gpu, "gamepads": p.devices.game_controllers},
        "audio": {"enabled": d.sound},
        "integrations": {"input_method": d.input_method, "keyring": d.saved_logins,
                         "media_controls": d.media_keys, "file_manager": d.show_in_folder},
        "advanced": {"landlock": true, "seccomp_baseline": true,
                     "allow_userns": p.engine.nested_sandboxes},
    });
    if !d.dbus {
        v["dbus"] = json!({"session": {"mode": "none"}});
    }
    v
}

// The cases' names, in order.
fn names() -> Vec<String> {
    let files = fs::read_dir(CASES).unwrap().map(|e| e.unwrap().file_name());
    let files = files.map(|f| f.into_string().unwrap());
    let mut names: Vec<String> = files
        .filter_map(|f| Some(f.strip_suffix(".toml")?.into()))
        .collect();
    names.sort();
    names
}

fn case(name: &str, home: &Path) -> Case {
    let text = fs::read_to_string(format!("{CASES}/{name}.toml")).unwrap();
    let text = text.replace("{home}", home.to_str().unwrap());
    let case: Case = toml::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    // A rename stays inside the case's own throwaway home, by its text here
    // and, once the home is made, by where its links lead (`check`).
    let inside = |p: &String| {
        let p = Path::new(p);
        p.starts_with(home) && p.components().all(|c| c != Component::ParentDir)
    };
    assert!(
        case.probe.rename.iter().all(inside),
        "{name}: renames stay in the home"
    );
    // Each try, rename and request has its expected answer inside the box.
    let answered = |kind: &str, asked: &Vec<String>| {
        asked
            .iter()
            .all(|k| !case.expect[kind][k.as_str()].is_null())
    };
    let started = case.expect["started"] != false;
    let all = answered("try", &case.probe.r#try)
        && answered("rename", &case.probe.rename)
        && answered("dbus", &case.probe.dbus);
    assert!(
        !started || all,
        "{name}: a try, rename or request without its answer"
    );
    for m in case.machines.iter().flatten() {
        assert!(
            ["x86_64", "aarch64"].contains(&m.as_str()),
            "{name}: no machine {m}"
        );
    }
    assert_eq!(case.permissions.format, 1, "{name}: format 1");
    case
}

// The probe AppImage, built here: a small ELF starter (an ELF header with
// the AppImage mark `AI\x02` and one empty section header, so the SquashFS
// image starts where the ELF ends) and the image made by mksquashfs.
fn probe_appimage(work: &Path) -> PathBuf {
    let dir = work.join("appdir");
    fs::create_dir_all(&dir).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_sam-probe"), dir.join("AppRun")).unwrap();
    let entry = "[Desktop Entry]\nType=Application\nName=SAM probe\nExec=AppRun\n\
                 Icon=sam-probe\nCategories=Utility;\n";
    fs::write(dir.join("sam-probe.desktop"), entry).unwrap();
    let icon = r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#;
    fs::write(dir.join("sam-probe.svg"), icon).unwrap();
    std::os::unix::fs::symlink("sam-probe.svg", dir.join(".DirIcon")).unwrap();
    let image = work.join("probe.squashfs");
    let made = Command::new("mksquashfs")
        .arg(&dir)
        .arg(&image)
        .args(["-noappend", "-all-root"])
        .output()
        .expect("mksquashfs (squashfs-tools)");
    assert!(made.status.success(), "mksquashfs: {}", shown(&made));
    let mut elf = vec![0u8; 128];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]); // 64-bit, little-endian, version 1
    elf[8..11].copy_from_slice(b"AI\x02");
    elf[16] = 2; // an executable
    elf[18] = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    elf[20] = 1;
    elf[0x28] = 64; // the section headers start after the ELF header
    elf[0x34] = 64; // the ELF header's size
    elf[0x3A] = 64; // one section header of 64 bytes
    elf[0x3C] = 1;
    elf.extend(fs::read(&image).unwrap());
    let path = work.join(format!("SAM-probe-{}.AppImage", std::env::consts::ARCH));
    fs::write(&path, elf).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

struct Run {
    sam: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    // The address of the case's own session bus, if it has one.
    bus: Option<String>,
}

impl Run {
    // A command of the SAM judged, with nothing of this computer's session:
    // the case's own home and runtime folder, English messages; with
    // `filter`, under a syscall filter of the harness (`syscall_filter`).
    fn sam<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        stdin: Option<String>,
        filter: Option<bool>,
    ) -> Output {
        let h = &self.home;
        let mut c = Command::new(&self.sam);
        c.args(args)
            .env_clear()
            .envs(std::env::var("USER").map(|u| ("USER", u)))
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", h)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("LC_ALL", "C")
            .env("PROBE_SESSION_MARK", "1")
            .envs(self.bus.iter().map(|a| ("DBUS_SESSION_BUS_ADDRESS", a)))
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(refuse) = filter {
            syscall_filter(&mut c, refuse);
        }
        let mut child = c.spawn().unwrap();
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }
}

// The started program and everything it starts run with "no new
// privileges" under a syscall filter of the harness. With `refuse`, the
// kernel refuses every new syscall filter: seccomp(), and
// prctl(PR_SET_SECCOMP), fail with EPERM, and everything else is allowed.
// Without, the filter refuses nothing, so a run without the refusal
// differs from one with it by the refusal alone.
fn syscall_filter(c: &mut Command, refuse: bool) {
    let op = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let all = [
        op(0x20, 0, 0, 0),                           // load the call's number
        op(0x15, 4, 0, libc::SYS_seccomp as u32),    // seccomp(): refuse
        op(0x15, 0, 2, libc::SYS_prctl as u32),      // prctl(): look closer
        op(0x20, 0, 0, 16),                          // load its first argument
        op(0x15, 1, 0, libc::PR_SET_SECCOMP as u32), // PR_SET_SECCOMP: refuse
        op(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        op(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
    ];
    // The filter that refuses nothing is the allowing instruction alone.
    let prog = if refuse {
        all.to_vec()
    } else {
        all[5..6].to_vec()
    };
    // SAFETY: between fork and exec the closure only calls prctl, which is
    // async-signal-safe, on a program it owns.
    unsafe {
        c.pre_exec(move || {
            let f = libc::sock_fprog {
                len: prog.len() as u16,
                filter: prog.as_ptr().cast_mut(),
            };
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const f,
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

// The session bus of a case with requests on it (see the top of this
// file), listening at `bus` in the case's runtime folder: the bus and its
// address. The stand-in ends with the bus, the bus with `Daemon`, and with
// the harness however that ends.
fn session_bus(work: &Path, runtime: &Path, requests: &[String]) -> (Daemon, String) {
    let address = format!("unix:path={}", runtime.join("bus").display());
    let conf = work.join("bus.conf");
    let allow = r#"<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/>"#;
    let config = format!(
        "<busconfig><type>session</type><listen>{address}</listen>\
         <policy context=\"default\">{allow}</policy></busconfig>"
    );
    fs::write(&conf, config).unwrap();
    let mut c = Command::new("dbus-daemon");
    c.arg(format!("--config-file={}", conf.display()))
        .args(["--nofork", "--print-address=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    // SAFETY: between fork and exec the closure only calls prctl, which is
    // async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut daemon = Daemon(
        c.spawn()
            .expect("dbus-daemon, for the cases with D-Bus requests"),
    );
    // It prints its address once it listens.
    let mut said = String::new();
    let out = daemon.0.stdout.take().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut said).unwrap();
    assert!(!said.trim().is_empty(), "dbus-daemon did not start");
    let mut stand_in = bus::Bus::connect(&address, None).unwrap();
    // A bus name holds no ":" (a request match:RULE calls no name).
    let names = requests
        .iter()
        .filter_map(|r| r.split_once('='))
        .map(|r| r.0);
    let names: BTreeSet<&str> = names
        .filter(|n| !n.contains(':') && *n != bus::BUS[0])
        .collect();
    for n in names {
        let mut body = Vec::new();
        bus::put_str(&mut body, n);
        bus::put_u32(&mut body, 4); // not queued behind another owner
        let method = "org.freedesktop.DBus.RequestName";
        let got = stand_in
            .call(bus::BUS[0], bus::BUS[1], method, "su", &body)
            .unwrap();
        // 1: the stand-in is the name's owner.
        assert_eq!(got.number, Some(1), "the stand-in holds {n}");
    }
    // The call between two programs, until the bus ends.
    let mut speaker = bus::Bus::connect(&address, None).unwrap();
    let listener = stand_in.name.clone();
    std::thread::spawn(move || {
        let head = [
            (1, "/"),
            (2, "org.example.Probe"),
            (3, "Whisper"),
            (6, listener.as_str()),
        ];
        while speaker
            .send(bus::CALL, bus::NO_REPLY, &head, None, "", &[])
            .is_ok()
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });
    std::thread::spawn(move || {
        while let Ok(m) = stand_in.read() {
            if m.kind == bus::CALL && m.flags & bus::NO_REPLY == 0 {
                let to = m.sender.unwrap_or_default();
                let _ = stand_in.send(bus::RETURN, 0, &[(6, &to)], Some(m.serial), "", &[]);
            }
        }
    });
    (daemon, address)
}

// The case's dbus-daemon, ended with the case.
struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn shown(out: &Output) -> String {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    format!("{}\n{}{}", out.status, text(&out.stdout), text(&out.stderr))
}

// The last line starting {"probe": on stdout or stderr.
fn probe_line(out: &Output) -> Option<Value> {
    let text = [&out.stdout, &out.stderr].map(|b| String::from_utf8_lossy(b).into_owned());
    let line = text
        .iter()
        .flat_map(|t| t.lines())
        .rfind(|l| l.starts_with("{\"probe\":"))?;
    Some(serde_json::from_str(line).unwrap_or_else(|e| panic!("the probe's line {line}: {e}")))
}

// What a case expects of the probe's line, as the probe would print it.
fn expected(case: &Case) -> Value {
    let mut want = case.expect.clone();
    want.as_object_mut().unwrap().remove("started");
    if let Some(looks) = want.get_mut("look").and_then(Value::as_array_mut) {
        for (l, path) in looks.iter_mut().zip(&case.probe.look) {
            let same = l.as_object_mut().unwrap().remove("same_place");
            let m = || fs::symlink_metadata(path).unwrap();
            if same == Some(true.into()) {
                l["ino"] = m().ino().into();
                l["dev"] = m().dev().into();
            } else if same == Some(false.into()) {
                l["dev"] = json!({"not": m().dev()});
            }
        }
    }
    want
}

// What the probe must see outside every box (see the top of this file).
// A malformed `outside` stops the run, as a case file that does not parse.
fn outside(case: &Case) -> Value {
    let flip = |l: &Value| -> Map<String, Value> {
        let keys = ["exists", "writable"].into_iter().filter(|k| l[k] == false);
        keys.map(|k| (k.into(), true.into())).collect()
    };
    let looks = case.expect["look"].as_array().into_iter().flatten();
    let mut want: Vec<_> = looks.map(flip).collect();
    if let Some(given) = &case.outside {
        assert_eq!(given.len(), want.len(), "`outside`: one entry per look");
        for (w, o) in want.iter_mut().zip(given) {
            assert!(w.keys().all(|k| o.contains_key(k)), "`outside` drops {w:?}");
            w.extend(o.clone());
        }
    }
    let tries = case.expect["try"].as_object().into_iter().flatten();
    let mut tries: Map<_, _> = tries.map(|(k, v)| (k.clone(), json!({"not": v}))).collect();
    let ok = case
        .outside_try
        .keys()
        .all(|k| case.expect["try"][k] == "ok");
    assert!(
        ok,
        "`outside_try` may only state the outside answer of a try expected \"ok\""
    );
    tries.extend(case.outside_try.clone());
    let ok = |asked: &Vec<String>| -> Map<_, _> {
        let each = asked.iter().map(|p| (p.clone(), "ok".into()));
        each.collect()
    };
    json!({"layers": {"seccomp": "disabled", "no_new_privs": false, "landlock": {"domains": 0}},
           "look": want, "try": tries, "rename": ok(&case.probe.rename), "dbus": ok(&case.probe.dbus)})
}

// Where the probe's line differs from what is expected.
fn judge(want: &Value, seen: &Value, at: &str, out: &mut Vec<String>) {
    match (want, seen) {
        (Value::Object(w), _) if w.contains_key("not") && !seen.is_null() && w["not"] != *seen => {}
        (Value::Object(w), Value::Object(_)) if !w.contains_key("not") => {
            for (k, v) in w {
                judge(v, &seen[k], &format!("{at}/{k}"), out);
            }
        }
        (Value::Array(w), Value::Array(s)) if w.len() == s.len() => {
            for (i, (a, b)) in w.iter().zip(s).enumerate() {
                judge(a, b, &format!("{at}/{i}"), out);
            }
        }
        _ if want == seen => {}
        _ => out.push(format!("{at}: expected {want}, the probe saw {seen}")),
    }
}

fn mismatches(want: &Value, seen: &Value) -> Vec<String> {
    let mut out = Vec::new();
    judge(want, seen, "", &mut out);
    out
}

// One case, run in the folder `work` of its own.
fn check(sam: &Path, image: &str, work: &Path, name: &str) -> Vec<String> {
    let (home, runtime) = (work.join("home"), work.join("run"));
    fs::create_dir_all(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let case = case(name, &home);
    // A case for other machines (calls of x86_64 alone) does not apply here.
    if case
        .machines
        .as_ref()
        .is_some_and(|m| !m.iter().any(|a| a == std::env::consts::ARCH))
    {
        return Vec::new();
    }
    let h = &case.home;
    let note = |d| ["note.txt", "other.txt"].map(|f| (format!("{d}/{f}"), "a file\n".into()));
    for (at, text) in FOLDERS.iter().flat_map(note).chain(h.files.clone()) {
        fs::create_dir_all(home.join(&at).parent().unwrap()).unwrap();
        fs::write(home.join(&at), text).unwrap();
    }
    for (at, to) in &h.links {
        fs::create_dir_all(home.join(at).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(to, home.join(at)).unwrap();
    }
    for (at, mode) in &h.folders {
        fs::create_dir_all(home.join(at)).unwrap();
        fs::set_permissions(home.join(at), fs::Permissions::from_mode(*mode)).unwrap();
    }
    // A rename follows the links on its way: its folder must lie in the home.
    let real = |p: &Path| fs::canonicalize(p).unwrap_or_default();
    for r in &case.probe.rename {
        let folder = real(Path::new(r).parent().unwrap_or(Path::new("")));
        assert!(
            folder.starts_with(real(&home)),
            "{name}: {r} leads out of the home"
        );
    }
    let ask = |flag, list: &Vec<String>| {
        list.iter()
            .map(move |v| format!("--{flag}={v}"))
            .collect::<Vec<_>>()
    };
    let mut asked = ask("look", &case.probe.look);
    asked.extend(ask("try", &case.probe.r#try));
    asked.extend(ask("rename", &case.probe.rename));
    asked.extend(ask("dbus", &case.probe.dbus));
    let requests = &case.probe.dbus;
    let bus = (!requests.is_empty()).then(|| session_bus(work, &runtime, requests));
    // Outside every box too, the probe's bus is the case's own.
    let address = format!("unix:path={}", runtime.join("bus").display());
    let there = Command::new(env!("CARGO_BIN_EXE_sam-probe"))
        .args(&asked)
        .env("PROBE_SESSION_MARK", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", &address)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let seen = probe_line(&there).unwrap_or_default();
    let wrong = mismatches(&outside(&case), &seen).into_iter();
    let mut problems: Vec<String> = wrong.map(|m| format!("outside every box, {m}")).collect();
    let run = Run {
        sam: sam.into(),
        home,
        runtime,
        bus: bus.as_ref().map(|b| b.1.clone()),
    };
    let add = [
        "--json",
        "add",
        image,
        "--permissions-stdin",
        "--yes",
        "--accept",
        "--no-launcher",
    ];
    let added = run.sam(
        &add,
        Some(todays_profile(&case.permissions).to_string()),
        None,
    );
    let reply = String::from_utf8_lossy(&added.stdout);
    let reply: Value = serde_json::from_str(reply.lines().last().unwrap_or("")).unwrap_or_default();
    let app = &reply["data"]["app"];
    let Some(id) = app.as_str().or(app["id"].as_str()).map(String::from) else {
        problems.push(format!("add gave no app: {}", shown(&added)));
        return problems;
    };
    let profile = Some(todays_profile(&case.permissions).to_string());
    let stored = run.sam(&["--json", "profile", "set", &id, "--yes"], profile, None);
    if !stored.status.success() {
        problems.push(format!("profile set failed: {}", shown(&stored)));
    }
    // Today's SAM: the files opened with the app are run's file arguments.
    let mut args = vec!["--json".to_string(), "run".into(), id.clone()];
    args.extend(case.start.open.iter().cloned());
    args.push("--".into());
    args.extend(asked);
    let refused = case.start.kernel_refuses_new_syscall_filters;
    if refused && probe_line(&run.sam(&args, None, Some(false))).is_none() {
        problems.push("no probe line without the refusal either".into());
    }
    let out = run.sam(&args, None, refused.then_some(true));
    let started = case.expect["started"] != false;
    match (probe_line(&out), started) {
        (Some(seen), true) => {
            let wrong = mismatches(&expected(&case), &seen);
            let at = |m: &String| {
                Some((
                    m.split(": ").next()?.into(),
                    m.rsplit("saw ").next()?.into(),
                ))
            };
            let at: BTreeMap<String, String> = wrong.iter().filter_map(at).collect();
            let pinned = |g: &Gap| {
                g.at.iter()
                    .map(|(k, v)| (k.clone(), v.to_string()))
                    .collect()
            };
            match &case.gap {
                Some(g) if at == pinned(g) => {}
                Some(g) => problems.push(format!("gap ({}) at {:?}, not at {at:?}", g.why, g.at)),
                None => problems.extend(wrong),
            }
            if !problems.is_empty() {
                problems.push(format!("the probe's line: {seen}"));
            }
        }
        (Some(seen), false) => problems.push(format!("the probe ran: {seen}")),
        (None, false) if !out.status.success() => {}
        (None, _) => problems.push(format!(
            "no probe line, or the start succeeded: {}",
            shown(&out)
        )),
    }
    let removed = run.sam(&["--json", "remove", &id, "--yes"], None, None);
    if !removed.status.success() {
        problems.push(format!("remove failed: {}", shown(&removed)));
    }
    problems
}

#[test]
fn every_case_holds_on_the_sam_judged() {
    let sam = std::env::var_os("SAM_JAIL").expect("SAM_JAIL names the sam-jail judged");
    // A short root, and each case in a folder named by its number: SAM's
    // sockets live in the runtime folder, and a socket's path may hold at
    // most 107 bytes (Room service could not run under a longer one).
    let work = std::env::temp_dir().join(format!("sc-{}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    let image = probe_appimage(&work);
    let outside = SocketAddr::from_abstract_name(OUTSIDE).unwrap();
    let _outside = UnixListener::bind_addr(&outside).expect("@sam-probe-outside is free");
    let names = names();
    assert!(!names.is_empty(), "no cases in {CASES}");
    let mut failed = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let problems = check(
            Path::new(&sam),
            image.to_str().unwrap(),
            &work.join(i.to_string()),
            n,
        );
        if !problems.is_empty() {
            failed.push(format!("{n}:\n  {}", problems.join("\n  ")));
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} cases failed:\n{}",
        failed.len(),
        names.len(),
        failed.join("\n")
    );
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn every_case_names_a_row_of_the_threat_model() {
    let text = fs::read_to_string(THREATS).unwrap();
    let rows: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("| ")).collect();
    let names = names();
    for name in &names {
        let case = case(name, Path::new("/home/someone"));
        let row = rows.iter().any(|r| r.starts_with(&case.threat));
        assert!(!case.threat.is_empty() && row, "{name}: no such threat");
    }
    // And each case the threat model names is one, and proves its row.
    for named in text.split("`core/tests/cases/").skip(1) {
        let name = named.split(".toml`").next().unwrap();
        assert!(
            names.contains(&name.into()),
            "the threat model names {name}, no case"
        );
        let gap = case(name, Path::new("/home/someone")).gap;
        assert!(gap.is_none(), "{name} holds a gap, so it proves nothing");
    }
}

#[test]
fn a_wrong_expectation_fails() {
    // A table compares only the keys it lists, a list every entry.
    let seen = json!({"layers": {"seccomp": "filter"}, "look": [{"exists": false}]});
    assert!(mismatches(&json!({"look": [{}]}), &seen).is_empty());
    for wrong in [
        json!({"look": []}),
        json!({"x": true}),
        json!({"look": [{"exists": true}]}),
    ] {
        assert!(!mismatches(&wrong, &seen).is_empty(), "{wrong} must fail");
    }
    // Outside every box, a look expected unwritable must be writable;
    // `outside` is merged onto that, and one leaving the key out is refused.
    let at = |given: &str| {
        let text = format!("threat=''\noutside=[{given}]\nexpect.look=[{{writable=false}}]\n[permissions]\nformat=1");
        outside(&toml::from_str(&text).unwrap())["look"].clone()
    };
    assert_eq!(
        at("{writable=false,type='file'}"),
        json!([{"writable": false, "type": "file"}])
    );
    assert!(std::panic::catch_unwind(|| at("{}")).is_err());
    // `outside_try` may stand only for a positive control, never a refusal.
    let tried = |want: &str| {
        let text = format!(
            "threat=''\noutside_try={{t='ok'}}\nexpect.try={{t='{want}'}}\n[permissions]\nformat=1"
        );
        outside(&toml::from_str(&text).unwrap());
    };
    tried("ok");
    assert!(std::panic::catch_unwind(|| tried("EPERM")).is_err());
    // An unknown key in the permissions file is refused.
    assert!(toml::from_str::<Permissions>("format = 1\nscreen = true").is_err());
}
