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
//   [permissions]             the permissions file, format 1 (below)
//   [start]                   open = [PATH...]: files opened with the app;
//                             kernel_refuses_new_syscall_filters = true: the
//                             start runs where the kernel refuses every new
//                             syscall filter (and once without, which must
//                             run the probe, so the refusal is what stops it)
//   [probe]                   look, connect, dbus, try: the probe's arguments
//   [expect]                  started = false: the probe never runs and the
//                             start fails; otherwise the values the probe
//                             must print. Tables compare only the keys they
//                             list, lists every entry in order; a look entry
//                             with same_place = true must show the very file
//                             or folder of the host (its dev and ino).
//   [expect_before_landlock_abi_6]  values that replace those in [expect]
//                             on a kernel whose Landlock is older than ABI 6
//                             (Linux 6.12), which has no fence for abstract
//                             sockets
//
// Every expected value must be able to fail: for each one the harness also
// judges the probe's line against that value changed, and the change must
// be caught. That is the harness's own check that a wrong expectation fails.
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

use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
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
    permissions: Permissions,
    #[serde(default)]
    start: Start,
    #[serde(default)]
    probe: Probe,
    expect: Value,
    expect_before_landlock_abi_6: Option<Value>,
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
    connect: Vec<String>,
    dbus: Vec<String>,
    r#try: Vec<String>,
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
// `add --permissions-stdin`. Landlock and the syscall filter are always on,
// as in the core, which has no switch for them. It goes at the cut-over.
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
    let files = fs::read_dir(CASES).unwrap().map(|e| e.unwrap().path());
    let toml = files.filter(|p| p.extension().is_some_and(|x| x == "toml"));
    let mut names: Vec<String> = toml
        .map(|p| p.file_stem().unwrap().to_string_lossy().into())
        .collect();
    names.sort();
    names
}

fn case(name: &str, home: &Path) -> Case {
    let text = fs::read_to_string(format!("{CASES}/{name}.toml")).unwrap();
    let text = text.replace("{home}", home.to_str().unwrap());
    let case: Case = toml::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(
        case.permissions.format, 1,
        "{name}: the permissions file is format 1"
    );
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
        .expect("mksquashfs (squashfs-tools) builds the probe's image");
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
    let path = work.join("SAM-probe-x86_64.AppImage");
    fs::write(&path, elf).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

struct Run {
    sam: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
}

impl Run {
    // A command of the SAM judged, with nothing of this computer's session:
    // the case's own home and runtime folder, English messages.
    fn sam<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        stdin: Option<String>,
        refuse_filters: bool,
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
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if refuse_filters {
            refuse_new_syscall_filters(&mut c);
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

// The kernel refuses every new syscall filter in the started program and
// everything it starts: seccomp(), and prctl(PR_SET_SECCOMP), fail with
// EPERM; everything else is allowed.
fn refuse_new_syscall_filters(c: &mut Command) {
    let op = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let prog = [
        op(0x20, 0, 0, 0),                           // load the call's number
        op(0x15, 4, 0, libc::SYS_seccomp as u32),    // seccomp(): refuse
        op(0x15, 0, 2, libc::SYS_prctl as u32),      // prctl(): look closer
        op(0x20, 0, 0, 16),                          // load its first argument
        op(0x15, 1, 0, libc::PR_SET_SECCOMP as u32), // PR_SET_SECCOMP: refuse
        op(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        op(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
    ];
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
fn expected(case: &Case, seen: &Value) -> Value {
    let mut want = case.expect.clone();
    want.as_object_mut().unwrap().remove("started");
    let abi = seen["layers"]["landlock"]["abi"].as_i64();
    if let (true, Some(older)) = (
        abi.is_none_or(|v| v < 6),
        &case.expect_before_landlock_abi_6,
    ) {
        merge(&mut want, older);
    }
    if let Some(looks) = want.get_mut("look").and_then(Value::as_array_mut) {
        for (l, path) in looks.iter_mut().zip(&case.probe.look) {
            if l.as_object_mut().and_then(|o| o.remove("same_place")) == Some(Value::Bool(true)) {
                let m = fs::symlink_metadata(path).unwrap();
                l["dev"] = m.dev().into();
                l["ino"] = m.ino().into();
            }
        }
    }
    want
}

fn merge(into: &mut Value, from: &Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
    }
}

// Where the probe's line differs from what is expected.
fn judge(want: &Value, seen: &Value, at: &str, out: &mut Vec<String>) {
    match (want, seen) {
        (Value::Object(w), Value::Object(_)) => {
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

// Each expected value (its place in the expectation), so that each can be
// changed once.
fn leaves(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => o
            .iter()
            .for_each(|(k, v)| leaves(v, format!("{at}/{k}"), out)),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, v)| leaves(v, format!("{at}/{i}"), out)),
        _ => out.push(at),
    }
}

// The values whose change is not caught: none may be.
fn uncaught(want: &Value, seen: &Value) -> Vec<String> {
    let mut at = Vec::new();
    leaves(want, String::new(), &mut at);
    at.into_iter()
        .filter(|p| {
            let mut wrong = want.clone();
            let v = wrong.pointer_mut(p).unwrap();
            *v = match &*v {
                Value::Bool(b) => (!b).into(),
                Value::Number(n) => (n.as_i64().unwrap_or(0) + 1).into(),
                Value::String(s) => format!("not {s}").into(),
                _ => "a value".into(),
            };
            mismatches(&wrong, seen).is_empty()
        })
        .collect()
}

// One case, run in the folder `work` of its own.
fn check(sam: &Path, image: &str, work: &Path, name: &str) -> Vec<String> {
    let (home, runtime) = (work.join("home"), work.join("run"));
    for (d, f) in FOLDERS
        .iter()
        .flat_map(|d| [(d, "note.txt"), (d, "other.txt")])
    {
        fs::create_dir_all(home.join(d)).unwrap();
        fs::write(home.join(d).join(f), "a file of the person's\n").unwrap();
    }
    fs::create_dir_all(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let case = case(name, &home);
    let run = Run {
        sam: sam.into(),
        home,
        runtime,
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
        false,
    );
    let reply = String::from_utf8_lossy(&added.stdout)
        .lines()
        .last()
        .map(serde_json::from_str);
    let app: Value = reply
        .and_then(Result::ok)
        .map_or(Value::Null, |r: Value| r["data"]["app"].clone());
    let Some(id) = app.as_str().or(app["id"].as_str()).map(String::from) else {
        return vec![format!("add gave no app: {}", shown(&added))];
    };
    // Today's SAM: the files opened with the app are run's file arguments.
    let mut args = vec!["--json".to_string(), "run".into(), id.clone()];
    args.extend(case.start.open.iter().cloned());
    args.push("--".into());
    let p = &case.probe;
    for (flag, list) in [
        ("look", &p.look),
        ("connect", &p.connect),
        ("dbus", &p.dbus),
        ("try", &p.r#try),
    ] {
        args.extend(list.iter().map(|v| format!("--{flag}={v}")));
    }
    let mut problems = Vec::new();
    let refused = case.start.kernel_refuses_new_syscall_filters;
    if refused && probe_line(&run.sam(&args, None, false)).is_none() {
        problems.push("without the refusal the probe did not run either".to_string());
    }
    let out = run.sam(&args, None, refused);
    let started = case.expect["started"] != false;
    match (probe_line(&out), started) {
        (Some(seen), true) => {
            let want = expected(&case, &seen);
            problems.extend(mismatches(&want, &seen));
            let wrong = uncaught(&want, &seen).into_iter();
            problems.extend(wrong.map(|at| format!("{at}: a wrong expected value would pass")));
            if !problems.is_empty() {
                problems.push(format!("the probe's line: {seen}"));
            }
        }
        (Some(seen), false) => {
            problems.push(format!("the probe ran, though the start must stop: {seen}"))
        }
        (None, false) if !out.status.success() => {}
        (None, _) => problems.push(format!(
            "no probe line, or the start succeeded: {}",
            shown(&out)
        )),
    }
    let removed = run.sam(&["--json", "remove", &id, "--yes"], None, false);
    if !removed.status.success() {
        problems.push(format!("remove failed: {}", shown(&removed)));
    }
    problems
}

#[test]
fn every_case_holds_on_the_sam_judged() {
    let sam = std::env::var_os("SAM_JAIL")
        .expect("SAM_JAIL names the sam-jail these cases judge; they never skip");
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
    for name in names() {
        let case = case(&name, Path::new("/home/someone"));
        let row = rows.iter().any(|r| r.starts_with(&case.threat));
        assert!(!case.threat.is_empty() && row, "{name}: no such threat");
    }
}

#[test]
fn a_wrong_expectation_fails() {
    let seen = json!({"layers": {"seccomp": "filter", "landlock": {"abi": 6, "domains": 1}},
                      "look": [{"exists": false}]});
    let right = json!({"layers": {"landlock": {"domains": 1}}, "look": [{"exists": false}]});
    assert!(mismatches(&right, &seen).is_empty());
    assert!(uncaught(&right, &seen).is_empty(), "every value can fail");
    for wrong in [json!({"look": []}), json!({"x": true})] {
        assert!(!mismatches(&wrong, &seen).is_empty(), "{wrong} must fail");
    }
    // An unknown key in the permissions file is refused.
    assert!(toml::from_str::<Permissions>("format = 1\nscreen = true").is_err());
}
