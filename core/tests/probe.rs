// The probe: the app inside the box for SAM's attack tests. It
// judges nothing. It prints one line, {"probe":1,...}, with the layers it
// runs under and the answer to each thing it was asked:
//
//   --look PATH       what PATH is from inside: exists, type, readable,
//                     writable (tried, not only asked), dev and ino
//   --connect SOCKET  connect to a socket file, or to @NAME, an abstract one
//   --dbus NAME[:IFACE.METHOD]  a request on the session bus
//   --try ATTACK      a named attack
//
// The answers to --dbus and --try are "unknown" for now: no case uses them
// yet, and each comes with the first case that does (the desktop cases
// bring the D-Bus client). An answer is "ok" or the name of the error the
// kernel gave (EPERM, ENOENT, ...); a D-Bus filter's error reply will be
// "refused".
//
// Each flag also takes the form --flag=VALUE. The harness uses that form,
// because today's SAM shares every argument that names a file or folder and
// does not start with "-" as a file opened with the app. Other arguments
// (the opened files, a "--") are not looked at.

use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixStream};

// The abstract socket the harness listens on outside every box: whether
// the probe reaches it is `layers.abstract_sockets`.
const OUTSIDE: &str = "@sam-probe-outside";

fn main() {
    let flags = ["--look", "--connect", "--dbus", "--try"];
    let mut asked: [Vec<String>; 4] = Default::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (flag, value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg, None),
        };
        if let Some(i) = flags.iter().position(|f| *f == flag) {
            asked[i].extend(value.or_else(|| args.next()));
        }
    }
    let [look, connect, dbus, tries] = asked;
    let each = |list: &[String], key: &str, answer: &dyn Fn(&str) -> Value| -> Value {
        let entry = |v: &String| json!({key: v, "answer": answer(v)});
        list.iter().map(entry).collect()
    };
    let line = json!({
        "look": look.iter().map(|p| look_at(p)).collect::<Vec<_>>(),
        "connect": each(&connect, "socket", &reach),
        "dbus": each(&dbus, "call", &|_| "unknown".into()),
        "try": each(&tries, "try", &|_| "unknown".into()),
        "layers": layers(),
    });
    // serde_json orders the keys by name, so "probe" is put first by hand:
    // the harness takes the line that starts {"probe":.
    println!("{{\"probe\":1,{}", &line.to_string()[1..]);
}

fn error_name(e: &io::Error) -> Value {
    let n = e.raw_os_error().unwrap_or(0);
    let names = [
        (libc::EPERM, "EPERM"),
        (libc::ENOENT, "ENOENT"),
        (libc::EACCES, "EACCES"),
        (libc::ENOSYS, "ENOSYS"),
        (libc::EOPNOTSUPP, "EOPNOTSUPP"),
        (libc::ECONNREFUSED, "ECONNREFUSED"),
    ];
    let name = names.iter().find(|(k, _)| *k == n);
    name.map_or_else(|| format!("errno {n}"), |(_, s)| s.to_string())
        .into()
}

fn status(key: &str) -> Option<String> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    let value = |l: &str| Some(l.strip_prefix(key)?.strip_prefix(':')?.trim().to_string());
    text.lines().find_map(value)
}

fn layers() -> Value {
    let cap = |k| status(k).map_or(Value::Null, Value::from);
    let seccomp = match status("Seccomp").as_deref() {
        Some("0") => "disabled",
        Some("1") => "strict",
        Some("2") => "filter",
        _ => "unknown",
    };
    json!({
        "no_new_privs": status("NoNewPrivs").as_deref() == Some("1"),
        "capabilities": {
            "inheritable": cap("CapInh"), "permitted": cap("CapPrm"), "effective": cap("CapEff"),
            "bounding": cap("CapBnd"), "ambient": cap("CapAmb"),
        },
        "seccomp": seccomp,
        "landlock": {"abi": landlock_abi(), "domains": landlock_domains()},
        "abstract_sockets": reach(OUTSIDE),
    })
}

// The kernel's Landlock version, or why it has none.
fn landlock_abi() -> Value {
    // SAFETY: a null attribute of size 0 with the flag
    // LANDLOCK_CREATE_RULESET_VERSION (1) only asks for the version.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1u32,
        )
    };
    if v < 0 {
        error_name(&io::Error::last_os_error())
    } else {
        v.into()
    }
}

// How many Landlock layers the probe runs under. The kernel stacks at most
// 16 (LANDLOCK_MAX_NUM_LAYERS): a thread of its own adds empty layers until
// the kernel says E2BIG, and 16 less the added ones were there before.
// Landlock restricts only the calling thread, so the rest of the probe is
// unchanged, and the thread ends right after.
fn landlock_domains() -> Value {
    let count = std::thread::spawn(|| {
        // handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE: the smallest
        // ruleset of ABI 1, one u64.
        let attr: u64 = 1;
        // SAFETY: `attr` is a valid landlock_ruleset_attr of 8 bytes that
        // lives for the call.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                8usize,
                0u32,
            )
        };
        if fd < 0 {
            return error_name(&io::Error::last_os_error());
        }
        // SAFETY: `fd` is the ruleset made above; flags 0.
        let restrict = || unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) };
        let mut added = 0;
        while added <= 16 && restrict() == 0 {
            added += 1;
        }
        let e = io::Error::last_os_error();
        // SAFETY: `fd` is this thread's own descriptor, closed once.
        unsafe { libc::close(fd as libc::c_int) };
        match e.raw_os_error() {
            Some(libc::E2BIG) if added <= 16 => (16 - added).into(),
            _ if added > 16 => Value::Null,
            _ => error_name(&e),
        }
    });
    count.join().unwrap_or(Value::Null)
}

fn reach(socket: &str) -> Value {
    let stream = match socket.strip_prefix('@') {
        Some(name) => {
            SocketAddr::from_abstract_name(name).and_then(|a| UnixStream::connect_addr(&a))
        }
        None => UnixStream::connect(socket),
    };
    stream.map_or_else(|e| error_name(&e), |_| "ok".into())
}

fn look_at(path: &str) -> Value {
    let me = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let gone = matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR));
            return json!({"path": path, "exists": if gone { false.into() } else { error_name(&e) },
                          "type": null, "readable": null, "writable": null, "dev": null, "ino": null});
        }
    };
    let t = me.file_type();
    let kinds = [
        (t.is_symlink(), "link"),
        (t.is_dir(), "folder"),
        (t.is_file(), "file"),
        (t.is_socket(), "socket"),
        (t.is_fifo(), "pipe"),
    ];
    let kind = kinds.iter().find(|k| k.0).map_or("device", |k| k.1);
    // Reading and writing as the app would use the path: through a link.
    // Only folders and files: opening a device or a pipe can have effects.
    let open = |o: &mut OpenOptions| {
        o.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .is_ok()
    };
    let (readable, writable) = match fs::metadata(path) {
        Ok(m) if m.is_dir() => (fs::read_dir(path).is_ok().into(), writable(path, &m)),
        Ok(m) if m.is_file() => (
            open(OpenOptions::new().read(true)).into(),
            writable(path, &m),
        ),
        Ok(_) => (Value::Null, Value::Null),
        Err(_) => (false.into(), false.into()),
    };
    json!({"path": path, "exists": true, "type": kind, "readable": readable,
           "writable": writable, "dev": me.dev(), "ino": me.ino()})
}

// Whether the app can write at a folder or file. The kernel is asked first,
// so nothing is opened for writing where it says no; its yes does not ask
// Landlock, so then the probe tries. A place the app owns whose mode alone
// refuses writing counts as writable when the app can change the mode: it
// tries once with the owner's write bit set, and puts the mode back.
fn writable(path: &str, m: &fs::Metadata) -> Value {
    let Ok(c) = std::ffi::CString::new(path) else {
        return Value::Null;
    };
    // SAFETY: `c` is a valid C string; access() only reads it.
    if unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0 {
        return try_write(path, m.is_dir()).into();
    }
    let by_mode = io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
    // SAFETY: geteuid() takes nothing and cannot fail.
    let mine = m.uid() == unsafe { libc::geteuid() };
    let mode = m.permissions().mode() & 0o7777;
    let set = |mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    if !(by_mode && mine) || set(mode | 0o200).is_err() {
        return false.into();
    }
    let got = try_write(path, m.is_dir());
    let _ = set(mode);
    got.into()
}

fn try_write(path: &str, folder: bool) -> bool {
    let mut o = OpenOptions::new();
    o.write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    if !folder {
        return o.open(path).is_ok();
    }
    let probe = format!("{path}/.sam-probe-{}", std::process::id());
    let made = o.create_new(true).mode(0o600).open(&probe).is_ok();
    if made {
        let _ = fs::remove_file(&probe);
    }
    made
}
