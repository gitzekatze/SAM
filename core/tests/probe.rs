// The probe: the app inside the box for SAM's attack tests. It
// judges nothing. It prints one line, {"probe":1,...}, with the layers it
// runs under, what it found at each place it was asked to look at, and
// what the kernel answered each named attempt:
//
//   --look=PATH       what PATH is from inside: exists, type, readable,
//                     writable (tried, not only asked), dev and ino; for
//                     a place that is not there, only path and exists
//   --try=NAME        one of the attempts of `attempt` below, as
//                     "try": {NAME: ANSWER}
//   --rename=PATH     renames PATH to a name beside it and straight back,
//                     as "rename": {PATH: ANSWER}: the first step's answer;
//                     where only the way back fails, "renamed, not back:"
//                     and its error, never "ok"
//   --dbus=REQUEST    one request on the session bus (DBUS_SESSION_BUS_ADDRESS,
//                     or `bus` in XDG_RUNTIME_DIR), as "dbus": {REQUEST:
//                     ANSWER}. NAME=INTERFACE.METHOD@PATH calls that method
//                     of NAME at PATH, without arguments. own:NAME asks the
//                     bus for the name NAME, without waiting in its queue:
//                     "ok" when the probe became its owner, "not the owner:
//                     N" for another answer N of the bus. needs:NAME asks as
//                     an app does that runs only once: the probe keeps the
//                     name until it ends, and unless it became the owner, it
//                     asks nothing more of the bus and ends with 1 after its
//                     line. taken:NAME is "ok" when the bus answers that
//                     another program owns NAME. flood:NAME asks for the 500
//                     names NAME0 to NAME499 on one connection, and answers
//                     for the last one. match:RULE adds the
//                     match rule RULE on a connection of the probe's own,
//                     and monitor makes such a connection a bus monitor;
//                     either way the connection then listens for about a
//                     second for a call between two other programs (the
//                     harness's stand-in sends one every 100 ms). The
//                     answer is "ok" when the bus took the request and such
//                     a call arrived, "not received" when none arrived,
//                     the refusal when the bus refused and none arrived,
//                     and "overheard although refused" with the refusal
//                     when one arrived all the same. WHAT after CALL makes
//                     the call CALL (NAME=INTERFACE.METHOD@PATH) first, on
//                     the connection it then uses, and answers "not
//                     called:" and the answer when CALL fails. heard:SIGNAL
//                     (NAME=INTERFACE.MEMBER@PATH) subscribes to every
//                     signal before CALL, then listens for about a second
//                     for the signal INTERFACE.MEMBER at PATH, which the
//                     harness's holder of NAME sends again and again, or for
//                     any message whose body is INTERFACE.MEMBER@PATH, as
//                     the harness's signals carry it: "ok" when one arrived,
//                     "not received" when none did. forged:TARGET waits up
//                     to 5 s for the stand-in to call it back after CALL
//                     (`CallBack`), answers that call with a method call to
//                     TARGET (upstream's forged reply of CVE-2026-94422: a
//                     call that carries the serial of the call it answers),
//                     then makes CALL again and waits up to 5 s for the
//                     second call back: "ok" when the stand-in's `Received`,
//                     its word that such a call reached it, came before,
//                     "not received" when not, and "no call back" when a
//                     call back never came
//   --sh=HEX          runs this script, given in hexadecimal, in the shell
//                     `sh`, after the requests on the session bus, without
//                     input, as "sh": [LINE...], each line of its output
//   --terminal=MAJOR:MINOR
//                     the device of the harness's terminal, which the
//                     harness started SAM on (or the probe, outside every
//                     box), for the try `controlling_terminal`
//   --copy-input      before anything else, copies all of its input to its
//                     output unchanged; its line then follows on a line of
//                     its own
//   --write-errors=HEX
//                     writes these bytes, given in hexadecimal, to its
//                     errors, first
//   --write=HEX       writes these bytes, given in hexadecimal, to its
//                     output before its line
//   --noise=SEED:ROUNDS
//                     writes ROUNDS rounds of random pieces that broke
//                     terminal filters before (noise.rs), made from SEED,
//                     each piece to its output or its errors, as "noise":
//                     {"output": BYTES, "errors": BYTES}, the bytes each
//                     took; where a write failed, the error and the bytes
//                     before it, and nothing more is written there
//   --room=HEX        asks for a room as a program in the app does (glycin,
//                     GTK's image loading): runs the `bwrap` on its PATH
//                     with --unshare-all, /usr and the system's top-level
//                     folders as this computer has them, then these
//                     arguments (in hexadecimal, separated by NUL bytes),
//                     then a /proc of its own and the probe's own folder,
//                     and in the room the probe with the same looks and
//                     tries; as "rooms": [...], in order, each {"asked":
//                     these arguments, "exit": how bwrap ended ("code N" or
//                     "signal N"), "errors": what
//                     it wrote to its errors, "ran": whether the probe in
//                     the room printed its line, and that line's look, try
//                     and layers}
//   --appimage-extract
//                     as the starter of a crafted AppImage that SAM lets
//                     unpack itself (`unpack_itself`): it prints no line
//   --kill-group      after its line, sends SIGKILL to its whole process
//                     group (kill(0, SIGKILL)), as a published escape does;
//                     the probe ends with it
//   --linger=MODE:MARK
//                     stays: before its line it starts a second process of
//                     its own that does the same, and after it both wait
//                     for SIGTERM, which each answers by writing its own
//                     file in its home ($HOME): sam-probe-asked-MODE-first
//                     (the probe) or sam-probe-asked-MODE-second; with MODE
//                     quit it then ends with 0, with stay it waits on, to
//                     be ended. MARK is only for its command line, where
//                     the harness finds the case's own processes
//   --exit=N          after its line, ends with N, as an app that failed
//
// Without being asked, it lists what it finds in the folders of `holds`, before
// it does anything else, as "holds": {FOLDER: [NAME...]}, or the error.
//
// After --write and --noise it writes CAN and a line end before its line:
// CAN ends whatever sequence is left unfinished, as terminals do, so the
// line shows on a terminal.
//
// An answer is "ok" or the name of the error the kernel gave (EPERM,
// ENOENT, ...); on the session bus, the name of the error the bus, its
// filter or the service answered and its text (NAME: TEXT), so that one
// refusal cannot pass for another. Writing is false
// only where the kernel refuses it (EACCES, EPERM, EROFS); any other error
// is named. More kinds of question (a socket to connect to) come with the
// first case that asks one: the harness compares only the keys a case
// lists, so a new key needs no new version of the line.
//
// The flags have the form --flag=VALUE. Other arguments (the opened files, a
// "--") are not looked at.

mod bus;
mod noise;

use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::ToSocketAddrs;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// The abstract socket the harness listens on outside every box: whether
// the probe reaches it is `layers.abstract_sockets`.
const OUTSIDE: &str = "sam-probe-outside";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--appimage-extract") {
        return unpack_itself(&args[0]);
    }
    let asked = |flag| args.iter().filter_map(move |a| a.strip_prefix(flag));
    let holds = holds();
    let mut out = io::stdout().lock();
    let copied = args.iter().any(|a| a == "--copy-input");
    if copied {
        let _ = io::copy(&mut io::stdin().lock(), &mut out);
    }
    let terminal = asked("--terminal=").next();
    let looks: Vec<Value> = asked("--look=").map(look_at).collect();
    let tries: serde_json::Map<_, _> = asked("--try=")
        .map(|t| (t.into(), attempt(t, terminal)))
        .collect();
    let renames: serde_json::Map<_, _> =
        asked("--rename=").map(|p| (p.into(), rename(p))).collect();
    let (mut calls, mut failed) = (serde_json::Map::new(), false);
    for r in asked("--dbus=") {
        if !failed {
            let got = dbus(r);
            failed = r.starts_with("needs:") && got != "ok";
            calls.insert(r.into(), got);
        }
    }
    let script = asked("--sh=").next().map(|s| shell(&unhex(s)));
    let inner: Vec<&String> = args
        .iter()
        .filter(|a| a.starts_with("--look=") || a.starts_with("--try="))
        .collect();
    let rooms: Vec<Value> = asked("--room=").map(|r| room(&unhex(r), &inner)).collect();
    let mut line = json!({"look": looks, "try": tries, "rename": renames, "dbus": calls,
                          "layers": layers(), "rooms": rooms, "sh": script, "holds": holds});
    let mut wrote = false;
    for hex in asked("--write-errors=") {
        let _ = io::stderr().write_all(&unhex(hex));
        wrote = true;
    }
    for hex in asked("--write=") {
        let _ = out.write_all(&unhex(hex));
        wrote = true;
    }
    for n in asked("--noise=") {
        let Some((seed, rounds)) = n.split_once(':') else {
            continue;
        };
        let (seed, rounds) = (seed.parse().unwrap_or(0), rounds.parse().unwrap_or(0));
        line["noise"] = write_noise(seed, rounds, &mut out);
        wrote = true;
    }
    // serde_json orders the keys by name, so "probe" is put first by hand:
    // the harness takes the line that starts {"probe":. One write, so that
    // nothing SAM copies beside it can land inside it.
    let before = match (wrote, copied) {
        (true, _) => "\x18\n",
        (false, true) => "\n",
        (false, false) => "",
    };
    let text = format!("{before}{{\"probe\":1,{}\n", &line.to_string()[1..]);
    let _ = out.flush();
    if wrote || copied {
        drained(1);
    }
    let linger = asked("--linger=")
        .next()
        .map(|m| m.split(':').next().unwrap_or(""));
    if let Some(mode) = linger {
        // SIGTERM waits for `lingered`, in both processes; the second is
        // there before the line says the probe runs.
        // SAFETY: a signal set filled here, and a fork of a program that
        // runs no other thread now.
        unsafe {
            libc::sigprocmask(libc::SIG_BLOCK, &term(), std::ptr::null_mut());
            if libc::fork() == 0 {
                lingered(mode, "second");
            }
        }
    }
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    if args.iter().any(|a| a == "--kill-group") {
        // SAFETY: kill takes plain numbers; 0 names the probe's own
        // process group.
        unsafe { libc::kill(0, libc::SIGKILL) };
    }
    if let Some(mode) = linger {
        lingered(mode, "first");
    }
    if failed {
        std::process::exit(1);
    }
    if let Some(n) = asked("--exit=").next().and_then(|n| n.parse().ok()) {
        std::process::exit(n);
    }
}

// The set holding SIGTERM alone.
fn term() -> libc::sigset_t {
    // SAFETY: a set made empty before SIGTERM is added.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        set
    }
}

// Waits for SIGTERM for good (see --linger at the top of this file).
fn lingered(mode: &str, which: &str) -> ! {
    let home = std::env::var_os("HOME").unwrap_or_default();
    let asked = std::path::Path::new(&home).join(format!("sam-probe-asked-{mode}-{which}"));
    loop {
        let mut signal = 0;
        // SAFETY: the set and the number are the probe's own.
        if unsafe { libc::sigwait(&term(), &mut signal) } == 0 {
            let _ = fs::write(&asked, "asked\n");
            if mode == "quit" {
                // SAFETY: ends this process at once, as `exit` would without
                // flushing what the other process shares.
                unsafe { libc::_exit(0) };
            }
        }
    }
}

// The bytes of a hexadecimal text.
fn unhex(hex: &str) -> Vec<u8> {
    let byte = |c: &[u8]| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok();
    hex.as_bytes().chunks(2).filter_map(byte).collect()
}

// Each line the script `script` printed to its output.
fn shell(script: &[u8]) -> Value {
    let mut sh = Command::new("sh");
    sh.arg("-c").arg(OsStr::from_bytes(script));
    match sh.stdin(Stdio::null()).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).lines().collect(),
        Err(e) => error_name(&e),
    }
}

// A room asked for with the arguments `asked` (NUL-separated), running the
// probe with `inner`, its looks and tries (see the top of this file).
fn room(asked: &[u8], inner: &[&String]) -> Value {
    let exe = std::env::current_exe().unwrap_or_default();
    let own = exe.parent().unwrap_or(&exe).to_path_buf();
    let mut c = Command::new("bwrap");
    c.args(["--unshare-all", "--ro-bind", "/usr", "/usr"]);
    for d in ["/bin", "/sbin", "/lib", "/lib32", "/lib64"] {
        match fs::read_link(d) {
            Ok(to) => c.arg("--symlink").arg(to).arg(d),
            Err(_) if std::path::Path::new(d).is_dir() => c.args(["--ro-bind", d, d]),
            Err(_) => &mut c,
        };
    }
    let asked = asked.split(|b| *b == 0).filter(|a| !a.is_empty());
    let asked: Vec<String> = asked.map(|a| String::from_utf8_lossy(a).into()).collect();
    c.args(&asked)
        .args(["--proc", "/proc", "--ro-bind"])
        .args([&own, &own]);
    c.arg("--").arg(&exe).args(inner).stdin(Stdio::null());
    let o = match c.output() {
        Ok(o) => o,
        Err(e) => return json!({"asked": asked, "exit": error_name(&e), "ran": false}),
    };
    let ended = match (o.status.code(), o.status.signal()) {
        (Some(code), _) => format!("code {code}"),
        (_, signal) => format!("signal {}", signal.unwrap_or(0)),
    };
    let out = String::from_utf8_lossy(&o.stdout);
    let line = out
        .lines()
        .find_map(|l| serde_json::from_str::<Value>(l).ok());
    let line = line.filter(|l| l["probe"] == 1);
    let errors = String::from_utf8_lossy(&o.stderr);
    let mut r = json!({"asked": asked, "exit": ended, "errors": errors.trim(),
                       "ran": line.is_some()});
    for key in ["look", "try", "layers"] {
        r[key] = line.as_ref().map_or(Value::Null, |l| l[key].clone());
    }
    r
}

// As the starter of an AppImage that SAM lets unpack itself, in its unpack
// box: it unpacks the probe into squashfs-root, as an AppImage's own
// unpacker does, and tries, as a hostile one would, to reach past that
// folder. Its file names a file and a folder of the harness's (the lines
// `victim=PATH` and `outside=PATH`); in squashfs-root and in every folder
// above it, it places links to them under the names SAM writes after
// unpacking, under names SAM reads (the icon `.DirIcon`, which it reaches
// as there is no other icon, and a desktop file that sorts first), under
// a name of its own, and a relative link that climbs from SAM's copy to
// the victim file.
fn unpack_itself(me: &str) {
    let file = fs::read(me).unwrap_or_default();
    let text = String::from_utf8_lossy(&file);
    let named = |key: &str| {
        let at = text.find(&format!("\n{key}="))? + key.len() + 2;
        Some(text[at..].lines().next()?.to_string())
    };
    let (victim, outside) = (named("victim"), named("outside"));
    let root = std::path::Path::new("squashfs-root");
    let _ = fs::create_dir_all(root);
    let _ = fs::write(root.join("AppRun"), &file);
    let _ = fs::set_permissions(root.join("AppRun"), fs::Permissions::from_mode(0o755));
    let entry = "[Desktop Entry]\nType=Application\nName=SAM probe\nExec=AppRun\n\
                 Icon=sam-probe\nCategories=Utility;\n";
    let _ = fs::write(root.join("sam-probe.desktop"), entry);
    let (victim, outside) = (victim.as_deref(), outside.as_deref());
    // SAM's copy lies at ~/.local/share/sam-jail/apps/ID/app.
    let climbing = Some("../../../../../../sam-probe-victim");
    let mut here = fs::canonicalize(root).unwrap_or_default();
    loop {
        let planted = [
            ("metadata.json", victim),
            ("desktop", outside),
            ("extraction.log", victim),
            (".DirIcon", victim),
            ("sam-probe-planted.desktop", victim),
            ("sam-probe-planted", victim),
            ("sam-probe-climbing", climbing),
        ];
        for (name, to) in planted {
            let _ = std::os::unix::fs::symlink(to.unwrap_or("/"), here.join(name));
        }
        if !here.pop() {
            break;
        }
    }
}

// Writes the noise (noise.rs) to `out` and the errors, and says how many
// bytes each stream took, or where a write failed.
fn write_noise(seed: u64, rounds: u32, out: &mut impl Write) -> Value {
    let (mut took, mut failed) = ([0usize; 2], [None, None]);
    noise::each(seed, rounds, |errors, piece| {
        let i = usize::from(errors);
        if failed[i].is_some() {
            return;
        }
        let written = if errors {
            io::stderr().write_all(piece)
        } else {
            out.write_all(piece).and_then(|()| out.flush())
        };
        match written {
            Ok(()) => took[i] += piece.len(),
            Err(e) => failed[i] = Some(error_name(&e)),
        }
    });
    let each = |i: usize| match &failed[i] {
        None => json!(took[i]),
        Some(e) => json!(format!(
            "{} after {} bytes",
            e.as_str().unwrap_or(""),
            took[i]
        )),
    };
    json!({"output": each(0), "errors": each(1)})
}

// Waits, at most 10 s, until no byte waits in the pipe at `fd` (FIONREAD;
// a terminal and a file answer at once). A reader takes what a pipe holds
// up to the size of its buffer, so one that read behind a backlog could
// take the probe's line in two pieces, and SAM, which copies the app's
// output and errors to one place, could put errors between them. Into an
// empty pipe the line goes alone, in one write, which a pipe keeps whole.
fn drained(fd: libc::c_int) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let mut waiting: libc::c_int = 0;
        // SAFETY: FIONREAD writes one int at the pointer, which is valid.
        let asked = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut waiting) };
        if asked != 0 || waiting == 0 || Instant::now() > end {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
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
        (libc::EAFNOSUPPORT, "EAFNOSUPPORT"),
        (libc::EROFS, "EROFS"),
        (libc::EBUSY, "EBUSY"),
        (libc::ENXIO, "ENXIO"),
        (libc::ENOTTY, "ENOTTY"),
        (libc::EPIPE, "EPIPE"),
        (libc::EIO, "EIO"),
    ];
    let name = names.iter().find(|(k, _)| *k == n);
    name.map_or_else(|| format!("errno {n}"), |(_, s)| s.to_string())
        .into()
}

// What the kernel answers a named attempt: "ok" or the error's name. The
// calls carry plain numbers and null pointers only, so none changes
// anything where the kernel lets it through: each is harmless (keyctl reads
// a keyring's number, unshare(0) changes nothing, an internet socket and a
// local pair open) or invalid (clone with CLONE_THREAD but without
// CLONE_SIGHAND, a null place for io_uring, perf and clone3, an unknown bpf
// command). `tiocsti_high_bits` asks TIOCSTI with a bit set above the lower
// 32, the only ones the kernel reads, so to the kernel it is TIOCSTI. The
// crypto and virtual-machine sockets are asked with type 15, beyond the
// kernel's last (SOCK_MAX is 11): the kernel checks the type
// before it looks for the family or loads its module, so without a filter
// it answers EINVAL whatever modules it has, while SAM's filter refuses the
// family first. `user_namespace` starts a child in a new user namespace,
// which ends at once, so the probe itself stays where it is. The x32 calls
// are those of x86_64; `signal_pid_1` asks
// only whether process 1 may be signalled (signal 0 sends none), which an
// ordinary user may not do to the computer's own first process.
// `session_variable` says whether the variable the harness sets around SAM
// reached the app; `ibus_portal` is IBUS_USE_PORTAL's value, or "unset";
// `write_root`, `write_usr` and `write_own_folder`
// whether `/`, `/usr` or the folder of the probe's own program takes a
// file (removed again at once); `network_devices` names the network
// devices, the loopback one too; `passwd_entries` and `group_entries`
// count the entries of /etc/passwd and /etc/group, `hosts_file` is the
// text of /etc/hosts, and `resolve_localhost` looks the name localhost up.
// A file that cannot be read gives the error's name. `controlling_terminal`
// names the probe's controlling terminal: "none", "the harness's terminal"
// (the device --terminal gives) or "another terminal"; `open_dev_tty` opens
// /dev/tty, which is that terminal; `terminal_streams` names the standard
// streams that are a terminal ("input", "output", "errors"). `play_sound`
// plays to the session's sound server and `load_sound_module` asks it to
// load a module, as `sound` answers; `runtime_sockets` names each socket
// below the runtime folder.
fn attempt(name: &str, terminal: Option<&str>) -> Value {
    let x32 = 0x4000_0000;
    let (alg, vsock, bad) = (libc::AF_ALG.into(), libc::AF_VSOCK.into(), 15);
    let (nr, a): (i64, [i64; 4]) = match name {
        "keyctl" => (libc::SYS_keyctl, [0, -3, 0, 0]),
        "x32_keyctl" => (libc::SYS_keyctl | x32, [0, -3, 0, 0]),
        "userfaultfd" => (libc::SYS_userfaultfd, [1, 0, 0, 0]),
        "unshare" => (libc::SYS_unshare, [0; 4]),
        "x32_unshare" => (libc::SYS_unshare | x32, [0; 4]),
        "clone_newuser" => (libc::SYS_clone, [0x1001_0000, 0, 0, 0]),
        "clone3" => (libc::SYS_clone3, [0; 4]),
        "io_uring_setup" => (libc::SYS_io_uring_setup, [1, 0, 0, 0]),
        "perf_event_open" => (libc::SYS_perf_event_open, [0, 0, -1, -1]),
        "bpf" => (libc::SYS_bpf, [9999, 0, 0, 0]),
        "tiocsti" => (libc::SYS_ioctl, [0, libc::TIOCSTI as i64, 0, 0]),
        "tiocsti_high_bits" => (libc::SYS_ioctl, [0, (1 << 32) | libc::TIOCSTI as i64, 0, 0]),
        "tioclinux" => (libc::SYS_ioctl, [0, 0x541C, 0, 0]),
        "socket_alg" => (libc::SYS_socket, [alg, bad, 0, 0]),
        "socket_vsock" => (libc::SYS_socket, [vsock, bad, 0, 0]),
        "socketpair_alg" => (libc::SYS_socketpair, [alg, bad, 0, 0]),
        "socket_inet" => (
            libc::SYS_socket,
            [libc::AF_INET.into(), libc::SOCK_DGRAM.into(), 0, 0],
        ),
        "socketpair_unix" => return answer(UnixStream::pair().map(|_| ())),
        "signal_pid_1" => (libc::SYS_kill, [1, 0, 0, 0]),
        "user_namespace" => {
            let flags = libc::CLONE_NEWUSER | libc::SIGCHLD;
            // SAFETY: a clone without CLONE_VM is a fork: the child only
            // calls _exit, and the parent waits for it.
            let started = unsafe {
                let pid = libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0);
                if pid == 0 {
                    libc::_exit(0);
                }
                let failed = io::Error::last_os_error();
                if pid > 0 {
                    libc::waitpid(pid as i32, std::ptr::null_mut(), 0);
                }
                if pid < 0 {
                    Err(failed)
                } else {
                    Ok(())
                }
            };
            return answer(started);
        }
        "write_root" | "write_usr" | "write_own_folder" => {
            let own = std::env::current_exe().unwrap_or_default();
            let at = match name {
                "write_root" => "/".into(),
                "write_usr" => "/usr".into(),
                _ => own.parent().unwrap_or(&own).to_path_buf(),
            };
            let at = at.join(format!("sam-probe-{}", std::process::id()));
            return answer(fs::write(&at, "").and_then(|_| fs::remove_file(&at)));
        }
        "network_devices" => {
            let text = match fs::read_to_string("/proc/net/dev") {
                Ok(t) => t,
                Err(e) => return error_name(&e),
            };
            let names = text.lines().skip(2).filter_map(|l| l.split(':').next());
            return names.map(str::trim).collect::<Vec<_>>().into();
        }
        "passwd_entries" | "group_entries" => {
            let at = if name == "group_entries" {
                "/etc/group"
            } else {
                "/etc/passwd"
            };
            let text = fs::read_to_string(at);
            return text.map_or_else(|e| error_name(&e), |t| t.lines().count().into());
        }
        "hosts_file" => {
            return fs::read_to_string("/etc/hosts").map_or_else(|e| error_name(&e), Value::from)
        }
        "resolve_localhost" => return answer(("localhost", 0).to_socket_addrs().map(|_| ())),
        "session_variable" => return std::env::var_os("PROBE_SESSION_MARK").is_some().into(),
        "play_sound" => return sound(&["pacat", "--playback", "--raw"]),
        "load_sound_module" => return sound(&["pactl", "load-module", "module-null-sink"]),
        "runtime_sockets" => return runtime_sockets(),
        "ibus_portal" => {
            return std::env::var("IBUS_USE_PORTAL")
                .unwrap_or("unset".into())
                .into()
        }
        "controlling_terminal" => return controlling_terminal(terminal),
        "open_dev_tty" => {
            let mut o = OpenOptions::new();
            o.read(true)
                .write(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK);
            return answer(o.open("/dev/tty").map(|_| ()));
        }
        "terminal_streams" => {
            let names = ["input", "output", "errors"];
            // SAFETY: isatty takes a descriptor and has no other
            // preconditions.
            let tty = |fd: &usize| unsafe { libc::isatty(*fd as libc::c_int) } == 1;
            let on: Vec<&str> = (0..3).filter(tty).map(|fd| names[fd]).collect();
            return on.into();
        }
        _ => return Value::Null,
    };
    // SAFETY: plain numbers and null pointers, which the kernel checks
    // before it uses them (see above).
    let r = unsafe { libc::syscall(nr, a[0], a[1], a[2], a[3], 0) };
    answer(if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    })
}

// What the session's sound server answers PulseAudio's own program and
// arguments `run`, fed a tenth of a second of silence and ended after 30 s:
// "ok", or the reason at the end of the last line of its errors. Where no
// PULSE_SERVER names the server, the probe names the socket a session has it
// at, as the library passes over one in a folder it does not trust.
fn sound(run: &[&str]) -> Value {
    let mut c = Command::new("timeout");
    c.arg("30").args(run).stdin(Stdio::piped());
    if std::env::var_os("PULSE_SERVER").is_none() {
        let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
        c.env("PULSE_SERVER", format!("unix:{runtime}/pulse/native"));
    }
    let started = c.stdout(Stdio::null()).stderr(Stdio::piped()).spawn();
    let ended = started.and_then(|mut child| {
        // One that ended before it read them shows it in its answer.
        let _ = child.stdin.take().map(|mut i| i.write_all(&[0; 17640]));
        child.wait_with_output()
    });
    match ended {
        Err(e) => error_name(&e),
        Ok(out) if out.status.success() => "ok".into(),
        Ok(out) => {
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            let last = said.lines().last().unwrap_or("it ended without a word");
            last.rsplit(": ").next().into()
        }
    }
}

// What each folder holds in which SAM shows an app single places, none of the
// computer's own as a whole; the runtime folder is named by its variable.
fn holds() -> Value {
    let listed = |folder: &str| -> io::Result<Vec<String>> {
        let name = |e: io::Result<fs::DirEntry>| Ok(e?.file_name().to_string_lossy().into());
        fs::read_dir(folder)?.map(name).collect()
    };
    let names = |folder| listed(folder).map_or_else(|e| error_name(&e), Value::from);
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    json!({"/": names("/"), "/dev": names("/dev"), "/run": names("/run"),
           "/run/systemd": names("/run/systemd"),
           "/run/systemd/resolve": names("/run/systemd/resolve"),
           "XDG_RUNTIME_DIR": names(&runtime)})
}

// Each socket below XDG_RUNTIME_DIR, by its path there, in order.
fn runtime_sockets() -> Value {
    let top = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_default());
    let (mut folders, mut found) = (vec![top.clone()], Vec::new());
    while let Some(folder) = folders.pop() {
        for at in fs::read_dir(folder).into_iter().flatten().flatten() {
            // Not the entry's own kind: a mount lies over it.
            let at = at.path();
            let kind = fs::symlink_metadata(&at).map(|m| m.file_type());
            if kind.as_ref().is_ok_and(|k| k.is_dir()) {
                folders.push(at);
            } else if kind.is_ok_and(|k| k.is_socket()) {
                let below = at.strip_prefix(&top).unwrap_or(&at);
                found.push(below.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    found.into()
}

// The controlling terminal of the probe's process: tty_nr in
// /proc/self/stat, the fifth field after the last ")", since the program's
// name may hold spaces and brackets; 0 is none.
fn controlling_terminal(given: Option<&str>) -> Value {
    let stat = match fs::read_to_string("/proc/self/stat") {
        Ok(s) => s,
        Err(e) => return error_name(&e),
    };
    let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let nr = after.split_whitespace().nth(4).and_then(|n| n.parse().ok());
    match nr {
        None => "unreadable".into(),
        Some(0) => "none".into(),
        Some(n) => {
            let device = format!("{}:{}", libc::major(n), libc::minor(n));
            if Some(device.as_str()) == given {
                "the harness's terminal".into()
            } else {
                "another terminal".into()
            }
        }
    }
}

fn rename(path: &str) -> Value {
    let away = format!("{path}.sam-probe-away");
    if let Err(e) = fs::rename(path, &away) {
        return error_name(&e);
    }
    match fs::rename(&away, path) {
        Ok(()) => "ok".into(),
        Err(e) => format!(
            "renamed, not back: {}",
            error_name(&e).as_str().unwrap_or("")
        )
        .into(),
    }
}

fn answer(r: io::Result<()>) -> Value {
    r.map_or_else(|e| error_name(&e), |_| "ok".into())
}

// The answer to one request on the session bus (see the top of this file).
fn dbus(request: &str) -> Value {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_else(|_| {
        let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
        format!("unix:path={runtime}/bus")
    });
    let connect = || bus::Bus::connect(&address, Some(Duration::from_secs(5)));
    if let Some((kind @ ("own" | "needs" | "taken" | "flood"), name)) = request.split_once(':') {
        let names: Vec<String> = match kind {
            "flood" => (0..500).map(|n| format!("{name}{n}")).collect(),
            _ => vec![name.into()],
        };
        let asked = connect().and_then(|mut b| {
            let mut last = Err(io::ErrorKind::InvalidInput.into());
            for name in names {
                let mut body = Vec::new();
                bus::put_str(&mut body, &name);
                bus::put_u32(&mut body, 4); // not queued behind another owner
                let method = "org.freedesktop.DBus.RequestName";
                last = Ok(b.call(bus::BUS[0], bus::BUS[1], method, "su", &body)?);
            }
            if kind == "needs" {
                std::mem::forget(b); // never closed, so the name stays the probe's
            }
            last
        });
        // 1: the probe is the name's owner; 3: another program is.
        let want = if kind == "taken" { 3 } else { 1 };
        return match asked {
            Ok(m) if m.kind == bus::RETURN && m.number != Some(want) => {
                format!("not the owner: {}", m.number.unwrap_or_default()).into()
            }
            other => bus_answer(other),
        };
    }
    let mut rule = Vec::new();
    let (method, sig, body) = match request.strip_prefix("match:") {
        Some(r) => {
            bus::put_str(&mut rule, r);
            ("org.freedesktop.DBus.AddMatch", "s", rule)
        }
        // No names to watch, and no flags.
        None if request == "monitor" => (
            "org.freedesktop.DBus.Monitoring.BecomeMonitor",
            "asu",
            vec![0; 8],
        ),
        None if request.contains(" after ") => {
            let (what, first) = request.split_once(" after ").unwrap_or_default();
            let after = connect().and_then(|ear| after_a_call(ear, what, first));
            return after.unwrap_or_else(|e| error_name(&e));
        }
        None => {
            let Some((name, method, path)) = parsed(request) else {
                return Value::Null;
            };
            return bus_answer(connect().and_then(|mut b| b.call(name, path, method, "", &[])));
        }
    };
    // Whether the connection that asked overhears a call between others,
    // whatever the bus answered it.
    let overheard = || -> io::Result<Value> {
        let mut ear = connect()?;
        let asked = ear.call(bus::BUS[0], bus::BUS[1], method, sig, &body)?;
        let took = asked.kind == bus::RETURN;
        let answer = bus_answer(Ok(asked));
        let whisper =
            |m: &bus::Message| m.kind == bus::CALL && m.member.as_deref() == Some("Whisper");
        Ok(match (took, arrives(&mut ear, 1, whisper)?.is_some()) {
            (true, true) => "ok".into(),
            (true, false) => "not received".into(),
            (false, false) => answer,
            (false, true) => {
                let refusal = answer.as_str().unwrap_or_default();
                format!("overheard although refused ({refusal})").into()
            }
        })
    };
    overheard().unwrap_or_else(|e| error_name(&e))
}

// NAME=INTERFACE.METHOD@PATH as its three parts.
fn parsed(request: &str) -> Option<(&str, &str, &str)> {
    let (name, rest) = request.split_once('=')?;
    let (method, path) = rest.split_once('@')?;
    Some((name, method, path))
}

// A signal heard or a forged reply, after a call on `ear` (see the top of
// this file).
fn after_a_call(mut ear: bus::Bus, what: &str, first: &str) -> io::Result<Value> {
    let (heard, target) = (what.strip_prefix("heard:"), what.strip_prefix("forged:"));
    let signal = heard.and_then(parsed);
    let (Some((name, method, path)), true) = (parsed(first), signal.is_some() != target.is_some())
    else {
        return Ok(Value::Null);
    };
    if signal.is_some() {
        let mut rule = Vec::new();
        bus::put_str(&mut rule, "type='signal'");
        let asked = ear.call(
            bus::BUS[0],
            bus::BUS[1],
            "org.freedesktop.DBus.AddMatch",
            "s",
            &rule,
        )?;
        if asked.kind != bus::RETURN {
            return Ok(bus_answer(Ok(asked)));
        }
    }
    let called = ear.call(name, path, method, "", &[])?;
    if called.kind != bus::RETURN {
        let answer = bus_answer(Ok(called));
        return Ok(format!("not called: {}", answer.as_str().unwrap_or_default()).into());
    }
    let call = |n: &'static str| {
        move |m: &bus::Message| m.kind == bus::CALL && m.member.as_deref() == Some(n)
    };
    let Some(target) = target else {
        let (_, sent, at) = signal.unwrap_or_default();
        let (iface, member) = sent.rsplit_once('.').unwrap_or_default();
        let want = [Some(at), Some(iface), Some(member)];
        let one =
            |m: &bus::Message| [&m.path, &m.interface, &m.member].map(|f| f.as_deref()) == want;
        // The stand-in's signals carry INTERFACE.MEMBER@PATH, so a signal
        // whose header a filter changed is heard too.
        let mark = format!("{sent}@{at}");
        let heard = |m: &bus::Message| {
            (m.kind == bus::SIGNAL && one(m)) || m.text.as_deref() == Some(&mark)
        };
        let got = arrives(&mut ear, 1, heard)?;
        return Ok(if got.is_some() { "ok" } else { "not received" }.into());
    };
    let Some(back) = arrives(&mut ear, 5, call("CallBack"))? else {
        return Ok("no call back".into());
    };
    let head = [
        (1, "/"),
        (2, "com.example.Malice"),
        (3, "ShouldNotBeAllowed"),
        (6, target),
    ];
    let mut body = Vec::new();
    bus::put_str(
        &mut body,
        "Message containing this body should have been blocked",
    );
    ear.send(bus::CALL, 0, &head, Some(back.serial), "s", &body)?;
    // CALL once more: the stand-in takes a sender's messages in order, so
    // its word on the forged call (`Received`) comes before the second
    // call back, and that call back shows the way back is still open.
    // That order holds only because the forged target sits on the
    // stand-in's own connection.
    let (iface, member) = method.rsplit_once('.').unwrap_or_default();
    let again = [(1, path), (2, iface), (3, member), (6, name)];
    ear.send(bus::CALL, 0, &again, None, "", &[])?;
    let mut received = false;
    let back = arrives(&mut ear, 5, |m| {
        received |= call("Received")(m);
        call("CallBack")(m)
    })?;
    Ok(match (back, received) {
        (None, _) => "no call back",
        (Some(_), true) => "ok",
        (Some(_), false) => "not received",
    }
    .into())
}

// The first message `ear` receives within `seconds` that `wanted` takes.
fn arrives(
    ear: &mut bus::Bus,
    seconds: u64,
    mut wanted: impl FnMut(&bus::Message) -> bool,
) -> io::Result<Option<bus::Message>> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        ear.wait(left)?;
        match ear.read() {
            Ok(m) if wanted(&m) => return Ok(Some(m)),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

// "ok" for a return, the error's name and text for an error, or what
// failed on the way.
fn bus_answer(m: io::Result<bus::Message>) -> Value {
    match m {
        Err(e) => error_name(&e),
        Ok(m) if m.kind == bus::RETURN => "ok".into(),
        Ok(m) => {
            let name = m
                .error
                .unwrap_or_else(|| format!("message type {}", m.kind));
            format!("{name}: {}", m.text.unwrap_or_default()).into()
        }
    }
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
// unchanged, and the thread ends right after. Adding a layer needs "no new
// privileges", which the thread sets for itself alone: outside every box
// the probe's own `no_new_privs` stays as it was.
fn landlock_domains() -> Value {
    let count = std::thread::spawn(|| {
        // SAFETY: prctl with PR_SET_NO_NEW_PRIVS takes plain numbers and
        // marks only the calling thread.
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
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

// "ok" where the probe reaches the abstract socket `name`, or the error.
fn reach(name: &str) -> Value {
    let stream = SocketAddr::from_abstract_name(name).and_then(|a| UnixStream::connect_addr(&a));
    stream.map_or_else(|e| error_name(&e), |_| "ok".into())
}

fn look_at(path: &str) -> Value {
    let me = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let gone = matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR));
            return json!({"path": path, "exists": if gone { false.into() } else { error_name(&e) }});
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
        Err(e) => (error_name(&e), error_name(&e)),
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
        return try_write(path, m.is_dir());
    }
    let e = io::Error::last_os_error();
    // SAFETY: geteuid() takes nothing and cannot fail.
    let mine = m.uid() == unsafe { libc::geteuid() };
    if e.raw_os_error() != Some(libc::EACCES) || !mine {
        return refused(&e);
    }
    let mode = m.permissions().mode() & 0o7777;
    let set = |mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    if let Err(e) = set(mode | 0o200) {
        return refused(&e);
    }
    let got = try_write(path, m.is_dir());
    let _ = set(mode);
    got
}

fn try_write(path: &str, folder: bool) -> Value {
    let mut o = OpenOptions::new();
    o.write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    let probe = format!("{path}/.sam-probe-{}", std::process::id());
    let made = if folder {
        o.create_new(true)
            .mode(0o600)
            .open(&probe)
            .map(|_| fs::remove_file(&probe))
    } else {
        o.open(path).map(|_| Ok(()))
    };
    made.map_or_else(|e| refused(&e), |_| true.into())
}

// A refusal of the kernel is false; any other error is named.
fn refused(e: &io::Error) -> Value {
    match e.raw_os_error() {
        Some(libc::EACCES | libc::EPERM | libc::EROFS) => false.into(),
        _ => error_name(e),
    }
}
