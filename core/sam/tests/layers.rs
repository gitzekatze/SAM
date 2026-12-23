#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The two layers inside every box and the helper that applies Landlock.
// Each test applies its layer in a thread of its own, which ends with the
// test: the syscall filter and Landlock act on the thread that applies them
// and on what it starts, never on the rest of the test's process. The
// filter is loaded as Bubblewrap loads it, from the memory file's bytes, and
// each refused call is checked for its exact error. The calls carry zeros,
// so a refused call the filter let through would be invalid or change
// nothing for the ordinary user CI runs the tests as. These tests run in CI
// only, never on a desktop.

use libseccomp::{check_version, ScmpArch, ScmpSyscall, ScmpVersion};
use sam::layers::{self, OPEN_TREE_ATTR, REFUSED, REFUSED_WITHOUT_NESTED, SOCKET_FAMILIES};
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::thread;

// A call's answer as the tests compare it: "ok", or the error's text.
fn said(r: i64) -> String {
    match r {
        0.. => "ok".into(),
        _ => io::Error::from_raw_os_error(-r as i32).to_string(),
    }
}

fn error(e: i32) -> String {
    said(-i64::from(e))
}

// The call `nr` of this processor with the arguments `a`, then zeros: what
// it returns, or its error negated.
fn call(nr: i64, a: [u64; 3]) -> i64 {
    // SAFETY: plain numbers, or a pointer to the caller's own memory; see
    // the top of this file.
    let r = unsafe { libc::syscall(nr, a[0], a[1], a[2], 0, 0, 0) };
    if r < 0 {
        -i64::from(io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        r
    }
}

// The same call of 32-bit x86, made with int 0x80 as a 32-bit program makes
// it, so the filter sees a call of 32-bit x86.
#[cfg(target_arch = "x86_64")]
fn call_32(nr: i64, a: [u64; 3]) -> i64 {
    let r: i32;
    // SAFETY: int 0x80 is the kernel's 32-bit entry, with plain numbers and
    // zeros after them; rbx, which Rust may not name, is swapped in and back,
    // and r8 to r11 count as changed.
    unsafe {
        std::arch::asm!(
            "xchg {b}, rbx", "int 0x80", "xchg {b}, rbx",
            b = inout(reg) a[0] => _,
            inlateout("eax") nr as i32 => r,
            in("ecx") a[1] as u32, in("edx") a[2] as u32, in("esi") 0, in("edi") 0,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
        );
    }
    r.into()
}

// The filter's program as Bubblewrap reads it from the memory file, which
// is sealed against every change.
fn program(nested: bool) -> Vec<libc::sock_filter> {
    let mut file = layers::syscall_filter(nested).unwrap();
    // SAFETY: F_GET_SEALS only reads the file's seals.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let all = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    assert_eq!(seals, all);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    let step = |i: &[u8; 8]| libc::sock_filter {
        code: u16::from_ne_bytes([i[0], i[1]]),
        jt: i[2],
        jf: i[3],
        k: u32::from_ne_bytes([i[4], i[5], i[6], i[7]]),
    };
    bytes.as_chunks::<8>().0.iter().map(step).collect()
}

// A call to judge: its name, number, arguments and the answer expected.
type Call = (String, i64, [u64; 3], String);

// The refused calls by their numbers on `arch`, each expected to answer EPERM.
fn refused(arch: ScmpArch) -> Vec<Call> {
    let all = REFUSED.iter().chain(REFUSED_WITHOUT_NESTED);
    let nr = |n: &str| {
        ScmpSyscall::from_name_by_arch(n, arch)
            .unwrap()
            .as_raw_syscall()
    };
    let each = all.map(|n| (n.to_string(), nr(n).into(), [0; 3], error(libc::EPERM)));
    each.filter(|c| c.1 >= 0).collect()
}

// Each call's answer, made by `make` in a thread of its own under the
// filter, beside the one expected.
fn judge(nested: bool, calls: Vec<Call>, make: fn(i64, [u64; 3]) -> i64) {
    let want: Vec<String> = calls.iter().map(|c| format!("{}: {}", c.0, c.3)).collect();
    let mut program = program(nested);
    let filtered = move || {
        let prog = libc::sock_fprog {
            len: program.len().try_into().unwrap(),
            filter: program.as_mut_ptr(),
        };
        // SAFETY: plain prctl calls on this thread; the kernel copies the
        // program, which lives until then.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            let at = std::ptr::from_ref(&prog);
            let set = libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, at);
            assert_eq!(set, 0, "{}", io::Error::last_os_error());
        }
        let each = calls
            .iter()
            .map(|c| format!("{}: {}", c.0, said(make(c.1, c.2))));
        each.collect::<Vec<_>>()
    };
    assert_eq!(thread::spawn(filtered).join().unwrap(), want);
}

// The kernel's Landlock is at least 6 (Linux 6.12), which the fence needs,
// as on every CI machine (core/ci/cases.sh guards the core's jobs).
fn landlock_6() {
    let abi = call(libc::SYS_landlock_create_ruleset, [0, 0, 1]);
    assert!(abi >= 6, "this kernel's Landlock is {abi}");
}

// Every refused call is a name libseccomp knows; these are the ones a
// processor the filter holds has no call for, as another processor's call
// or a 32-bit form. open_tree_attr is refused by its number, the one each
// table that knows it gives.
#[test]
fn every_refused_call_resolves_on_x86_64_x86_aarch64_and_arm() {
    let none = [
        (
            ScmpArch::X8664,
            "clock_adjtime64 clock_settime64 stime umount",
        ),
        (ScmpArch::X86, "kexec_file_load"),
        (
            ScmpArch::Aarch64,
            "clock_adjtime64 clock_settime64 ioperm iopl stime umount uselib",
        ),
        (ScmpArch::Arm, "ioperm iopl stime umount"),
    ];
    for (arch, missing) in none {
        let nr = |n: &&str| {
            ScmpSyscall::from_name_by_arch(n, arch)
                .unwrap()
                .as_raw_syscall()
        };
        let all = REFUSED.iter().chain(REFUSED_WITHOUT_NESTED);
        let mut lacking: Vec<&str> = all.filter(|n| nr(n) < 0).copied().collect();
        lacking.sort_unstable();
        assert_eq!(lacking.join(" "), missing, "{arch:?}");
        match ScmpSyscall::from_name_by_arch("open_tree_attr", arch) {
            Ok(n) => assert_eq!(n.as_raw_syscall(), OPEN_TREE_ATTR as i32, "{arch:?}"),
            Err(_) => assert!(!check_version(ScmpVersion::from((2, 6, 1))).unwrap()),
        }
    }
}

// Under the filter, every refused call of this processor answers EPERM, and
// each limited one answers as the filter decides only for the uses it
// refuses: ioctl's typing requests and clone's new user namespace, also with
// bits set above the lower 32, a socket or a pair of a family not listed,
// clone3 and open_tree_attr; on x86_64 every x32 call, getpid too. The
// kernel answers the rest: an unknown descriptor, a thread without its
// signal handlers, a socket of a type beyond the last, a pair with no place
// to put it.
#[test]
fn the_filter_refuses_each_call_with_its_exact_error() {
    let mut calls = refused(ScmpArch::Native);
    let (high, fd, thread) = (1 << 32, u32::MAX.into(), libc::CLONE_THREAD as u64);
    let user = libc::CLONE_NEWUSER as u64 | thread;
    let (ioctl, clone, x32) = (libc::SYS_ioctl, libc::SYS_clone, 0x4000_0000);
    let mut limited = vec![
        ("TIOCSTI", ioctl, [fd, libc::TIOCSTI, 0], libc::EPERM),
        (
            "TIOCSTI high",
            ioctl,
            [fd, high | libc::TIOCSTI, 0],
            libc::EPERM,
        ),
        ("TIOCLINUX", ioctl, [fd, libc::TIOCLINUX, 0], libc::EPERM),
        (
            "TIOCLINUX high",
            ioctl,
            [fd, high | libc::TIOCLINUX, 0],
            libc::EPERM,
        ),
        (
            "TIOCGWINSZ high",
            ioctl,
            [fd, high | libc::TIOCGWINSZ, 0],
            libc::EBADF,
        ),
        ("clone user", clone, [user, 0, 0], libc::EPERM),
        ("clone user high", clone, [high | user, 0, 0], libc::EPERM),
        ("clone thread", clone, [thread, 0, 0], libc::EINVAL),
        ("clone3", libc::SYS_clone3, [0; 3], libc::ENOSYS),
        ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EPERM),
        (
            "socket AF_UNIX high",
            libc::SYS_socket,
            [high | 1, 15, 0],
            libc::EAFNOSUPPORT,
        ),
    ];
    if cfg!(target_arch = "x86_64") {
        limited.push(("x32 getpid", x32 | libc::SYS_getpid, [0; 3], libc::EPERM));
        limited.push(("x32 keyctl", x32 | libc::SYS_keyctl, [0; 3], libc::EPERM));
    }
    let limited = limited
        .into_iter()
        .map(|(n, nr, a, e)| (n.into(), nr, a, error(e)));
    calls.extend(limited);
    for family in 0..48 {
        let listed = SOCKET_FAMILIES.contains(&(family as i32));
        let kernel = |e| error(if listed { e } else { libc::EAFNOSUPPORT });
        let socket = (
            format!("socket {family}"),
            libc::SYS_socket,
            [family, 15, 0],
            kernel(libc::EINVAL),
        );
        // No place for the pair, which the kernel checks before the family.
        let pair = (
            format!("socketpair {family}"),
            libc::SYS_socketpair,
            [family, 15, 0],
            kernel(libc::EFAULT),
        );
        calls.extend([socket, pair]);
    }
    judge(false, calls, call);
}

// With nested sandboxes granted, the namespace and mount calls go to the
// kernel, which answers them as it does without a filter; the rest of the
// filter holds.
#[test]
fn with_nested_sandboxes_the_filter_leaves_namespaces_to_the_kernel() {
    let user = (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u64;
    let (tiocsti, vsock) = (
        [u32::MAX.into(), libc::TIOCSTI, 0],
        [libc::AF_VSOCK as u64, 15, 0],
    );
    // None: the kernel's own answer, the one it gives without a filter.
    let each = [
        ("unshare", libc::SYS_unshare, [0; 3], None),
        ("clone user", libc::SYS_clone, [user, 0, 0], None),
        ("clone3", libc::SYS_clone3, [0; 3], None),
        ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], None),
        ("keyctl", libc::SYS_keyctl, [0; 3], Some(libc::EPERM)),
        ("TIOCSTI", libc::SYS_ioctl, tiocsti, Some(libc::EPERM)),
        ("socket", libc::SYS_socket, vsock, Some(libc::EAFNOSUPPORT)),
    ];
    let calls =
        each.map(|(n, nr, a, e)| (n.into(), nr, a, e.map_or_else(|| said(call(nr, a)), error)));
    judge(true, calls.into(), call);
}

// The filter holds the calls of the processor's 32-bit mode: on x86_64 each
// refused call of 32-bit x86 answers EPERM at its 32-bit number, and so do
// the limited ones, while getpid answers and a socket of an unlisted family
// is let through, the gap socketcall leaves (layers.rs). On aarch64, whose
// CPUs may run no 32-bit ARM code, the program compares the architecture
// with 32-bit ARM's.
#[test]
fn the_filter_holds_the_32_bit_calls_by_their_own_numbers() {
    let older = if cfg!(target_arch = "x86_64") {
        0x4000_0003
    } else {
        0x4000_0028
    };
    let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    assert!(program(false).iter().any(|i| i.code == jeq && i.k == older));
    #[cfg(target_arch = "x86_64")]
    {
        let mut calls = refused(ScmpArch::X86);
        let user = (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u64;
        let limited = [
            (
                "TIOCSTI",
                54,
                [u32::MAX.into(), libc::TIOCSTI, 0],
                libc::EPERM,
            ),
            (
                "TIOCGWINSZ",
                54,
                [u32::MAX.into(), libc::TIOCGWINSZ, 0],
                libc::EBADF,
            ),
            ("clone user", 120, [user, 0, 0], libc::EPERM),
            ("clone3", 435, [0; 3], libc::ENOSYS),
            ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EPERM),
            (
                "socket AF_ALG",
                359,
                [libc::AF_ALG as u64, 15, 0],
                libc::EINVAL,
            ),
            ("getpid", 20, [0; 3], 0),
        ];
        calls.extend(limited.map(|(n, nr, a, e)| (n.into(), nr, a, said(-i64::from(e)))));
        judge(false, calls, call_32);
    }
}

// Landlock lets the thread read everywhere and write only below the places
// it was given; its fence refuses an abstract socket and a signal to a
// process made outside it, which the test itself reaches.
#[test]
fn landlock_lets_write_only_below_the_writable_places_and_fences_sockets_and_signals() {
    landlock_6();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("layers-landlock");
    let _ = fs::remove_dir_all(&root);
    let (writable, other) = (root.join("writable"), root.join("other"));
    fs::create_dir_all(&writable).unwrap();
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("kept"), "kept").unwrap();
    let name = format!("sam-layers-test-{}", std::process::id());
    let at = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let _listener = UnixListener::bind_addr(&at).unwrap();
    let mut outside = Command::new("sleep").arg("60").spawn().unwrap();
    let pid = outside.id().into();
    let answer = |r: io::Result<()>| r.map_or_else(|e| e.to_string(), |_| "ok".into());
    let reach = move || {
        let connect = answer(UnixStream::connect_addr(&at).map(|_| ()));
        [connect, said(call(libc::SYS_kill, [pid, 0, 0]))]
    };
    assert_eq!(reach(), ["ok", "ok"]);
    let fenced = move || {
        let held = layers::landlock(std::slice::from_ref(&writable)).unwrap();
        let write = |at: &Path| answer(fs::write(at.join("made"), ""));
        let read = answer(fs::read(other.join("kept")).map(|_| ()));
        let [connect, signal] = reach();
        [
            held.to_string(),
            write(&writable),
            write(&other),
            read,
            connect,
            signal,
        ]
    };
    let got = thread::spawn(fenced).join().unwrap();
    outside.kill().unwrap();
    outside.wait().unwrap();
    let (eacces, eperm) = (error(libc::EACCES), error(libc::EPERM));
    let fence = "landlock full, fence on".into();
    assert_eq!(
        got,
        [
            fence,
            "ok".into(),
            eacces,
            "ok".into(),
            eperm.clone(),
            eperm
        ]
    );
}

// The helper applies Landlock, reports on its pipe, closes it and starts the
// app with its variables: the app sees LD_PRELOAD, which the C library's
// loader complained of once, for the app alone, so it never acted on the
// helper; the app writes only where it may, and its report pipe is closed.
#[test]
fn the_helper_reports_its_layers_then_starts_the_app_with_its_variables() {
    landlock_6();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("layers-helper");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("w")).unwrap();
    fs::create_dir_all(root.join("r")).unwrap();
    let (mut report, end) = io::pipe().unwrap();
    let fd = end.as_raw_fd();
    // printf, not ":": a shell ends at a special built-in's failed redirection.
    // The refused write's complaint goes to stderr; /dev/null is not writable.
    let script = r#"printf '%s\n' "$LD_PRELOAD"; printf '' > "$1/w/made"; printf '' > "$1/r/made" && echo wrote; [ -e "/proc/self/fd/$2" ] && echo open; exit 0"#;
    let mut helper = Command::new(env!("CARGO_BIN_EXE_sam-jail-inside"));
    let preload = "LD_PRELOAD=/nonexistent/sam-test.so";
    helper
        .arg("--report")
        .arg(fd.to_string())
        .arg("--write")
        .arg(root.join("w"));
    helper.args(["--set", preload, "--", "/bin/sh", "-c", script, "sh"]);
    helper.arg(&root).arg(fd.to_string());
    // SAFETY: fcntl alone, in the child before it starts the helper, keeps
    // the report's end open for it.
    unsafe {
        helper.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        });
    }
    let out = helper.output().unwrap();
    drop(end);
    let mut line = String::new();
    report.read_to_string(&mut line).unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{errors}");
    assert_eq!(line, "landlock full, fence on\n");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "/nonexistent/sam-test.so\n"
    );
    let complaints = errors.matches("from LD_PRELOAD cannot be preloaded");
    assert_eq!(complaints.count(), 1, "{errors}");
    assert!(root.join("w/made").exists() && !root.join("r/made").exists());
}
