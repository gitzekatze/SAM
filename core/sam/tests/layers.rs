#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The two layers inside every box and the helper that applies Landlock.
// Each test applies its layer in a thread of its own, which ends with the
// test: the syscall filter and Landlock act on the thread that applies them
// and on what it starts, never on the rest of the test's process. The
// filter is loaded as Bubblewrap loads it, from the memory file's bytes,
// over a sentinel filter that answers EXDEV for each call the test makes:
// among errors the kernel takes the newest filter's, so a call answers
// SAM's error where SAM refuses it and EXDEV where SAM lets it through, and
// none reaches the kernel. These tests run in CI only, never on a desktop.

mod common;

use landlock::{LandlockStatus, RulesetStatus, ABI};
use libseccomp::{check_version, ScmpArch, ScmpSyscall, ScmpVersion};
use sam::boxes::Kind;
use sam::layers::{
    self, LIMITED, OPEN_TREE_ATTR, REFUSED, REFUSED_WHILE_UNPACKING, REFUSED_WITHOUT_NESTED,
    SECOND_PROCESS, SOCKET_FAMILIES,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::thread;

// The kernel's names of the architectures (AUDIT_ARCH_*), which a filter's
// program compares.
const I386: u32 = 0x4000_0003;
const ARM: u32 = 0x4000_0028;
const NATIVE: u32 = if cfg!(target_arch = "x86_64") {
    0xC000_003E
} else {
    0xC000_00B7
};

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
// it returns, or its error negated. A test may make any call.
#[expect(clippy::disallowed_methods)]
fn call(nr: i64, a: [u64; 3]) -> i64 {
    // SAFETY: plain numbers; the calls the sentinel catches never reach the
    // kernel, and the rest are harmless (see the tests).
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
// is sealed against every change (the kernel may add F_SEAL_EXEC).
fn program(nested: bool, x86_32: bool) -> Vec<libc::sock_filter> {
    let app = Kind::App {
        nested_sandboxes: nested,
        x86_32,
        network: false,
        all_of_usr: false,
    };
    read(layers::syscall_filter(app).unwrap())
}

fn read(mut file: fs::File) -> Vec<libc::sock_filter> {
    // SAFETY: F_GET_SEALS only reads the file's seals.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let all = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    assert_eq!(seals & all, all);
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

// Whether the program compares the architecture with `arch`.
fn holds(program: &[libc::sock_filter], arch: u32) -> bool {
    let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    program.iter().any(|i| i.code == jeq && i.k == arch)
}

// A call to judge: its name, number, arguments and the error expected.
type Call = (String, i64, [u64; 3], i32);

// The calls `names` by their numbers on `arch`, each expected to answer `e`.
fn by_name(arch: ScmpArch, names: &[&str], e: i32) -> Vec<Call> {
    let nr = |n: &str| {
        ScmpSyscall::from_name_by_arch(n, arch)
            .unwrap()
            .as_raw_syscall()
    };
    let each = names
        .iter()
        .map(|n| (n.to_string(), nr(n).into(), [0; 3], e));
    each.filter(|c| c.1 >= 0).collect()
}

// The requests that change what an input device means or reports, for every
// program, and those that send a camera its maker's own commands, by the number
// `ioctl` of that call: refused, also with another size in the request where the
// kernel accepts any, as a 32-bit x86 program's camera request has, and with a
// bit above its lower 32; while the same requests that only read pass, as
// rumble, the exclusive use of a device, and what every camera has do, among it
// setting one of its ordinary controls (linux/input.h, linux/joystick.h,
// linux/uvcvideo.h and linux/videodev2.h).
fn device_requests(ioctl: i64) -> impl Iterator<Item = Call> {
    let refused = [
        ("EVIOCSKEYCODE", 0x4008_4504),
        ("EVIOCSKEYCODE_V2", 0x4028_4504),
        ("EVIOCSABS", 0x4018_45C0),
        ("EVIOCSABS, the last axis, no size", 0x4000_45FF),
        ("JSIOCSAXMAP", 0x4040_6A31),
        ("JSIOCSAXMAP, one axis", 0x4001_6A31),
        ("JSIOCSBTNMAP", 0x4400_6A33),
        ("JSIOCSBTNMAP, one button", 0x4002_6A33),
        ("JSIOCSCORR", 0x4024_6A21),
        ("JSIOCSCORR high", 0x1_4024_6A21),
        ("UVCIOC_CTRL_MAP", 0xC060_7520),
        ("UVCIOC_CTRL_MAP, 32-bit", 0xC058_7520),
        ("UVCIOC_CTRL_QUERY", 0xC010_7521),
        ("UVCIOC_CTRL_QUERY, 32-bit", 0xC00C_7521),
    ];
    let pass = [
        ("EVIOCSFF", 0x4030_4580),
        ("EVIOCGRAB", 0x4004_4590),
        ("EVIOCGKEYCODE", 0x8008_4504),
        ("EVIOCGKEYCODE_V2", 0x8028_4504),
        ("EVIOCGABS", 0x8018_4540),
        ("JSIOCGAXMAP", 0x8040_6A32),
        ("JSIOCGBTNMAP", 0x8400_6A34),
        ("JSIOCGCORR", 0x8024_6A22),
        ("VIDIOC_S_CTRL", 0xC008_561C),
    ];
    let refused = refused.into_iter().map(|r| (r, libc::EPERM));
    let all = refused.chain(pass.map(|r| (r, libc::EXDEV)));
    all.map(move |((n, request), e)| (n.into(), ioctl, [u32::MAX.into(), request, 0], e))
}

// The sentinel: EXDEV for each of `calls`' numbers on `arch`.
fn sentinel(arch: u32, calls: &[Call]) -> Vec<libc::sock_filter> {
    let step = |code: u32, jt, jf, k| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let (ld, jeq) = (
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
    );
    let (ret, allow) = (libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW);
    let exdev = step(ret, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EXDEV as u32);
    let mut steps = vec![
        step(ld, 0, 0, 4),
        step(jeq, 1, 0, arch),
        step(ret, 0, 0, allow),
        step(ld, 0, 0, 0),
    ];
    for c in calls {
        steps.extend([step(jeq, 0, 1, c.1 as u32), exdev]);
    }
    steps.push(step(ret, 0, 0, allow));
    steps
}

// Loads `program` on this thread alone.
fn load(mut program: Vec<libc::sock_filter>) {
    let len = program.len().try_into().unwrap();
    let prog = libc::sock_fprog {
        len,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: a plain prctl call; the kernel copies the program first.
    let set = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
}

// Each call's answer, made by `make` in a thread of its own under the
// sentinel for `arch` and SAM's `filter`, beside the one expected.
fn judge(
    filter: Vec<libc::sock_filter>,
    arch: u32,
    calls: Vec<Call>,
    make: fn(i64, [u64; 3]) -> i64,
) {
    let want: Vec<String> = calls
        .iter()
        .map(|c| format!("{}: {}", c.0, error(c.3)))
        .collect();
    let sentinel = sentinel(arch, &calls);
    let filtered = move || {
        // SAFETY: a plain prctl call on this thread.
        let set = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        assert_eq!(set, 0);
        load(sentinel);
        load(filter);
        let each = calls
            .iter()
            .map(|c| format!("{}: {}", c.0, said(make(c.1, c.2))));
        each.collect::<Vec<_>>()
    };
    assert_eq!(thread::spawn(filtered).join().unwrap(), want);
}

// The kernel's Landlock version, at least 6 (Linux 6.12), which the fence
// needs, as on every CI machine (core/ci/cases.sh guards the core's jobs).
fn landlock_6() -> i64 {
    let abi = call(libc::SYS_landlock_create_ruleset, [0, 0, 1]);
    assert!(abi >= 6, "this kernel's Landlock is {abi}");
    abi
}

// docs/syscalls-reviewed.txt: each call's name and the decision on it.
fn reviewed() -> BTreeMap<String, String> {
    let list = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/syscalls-reviewed.txt"
    );
    let text = fs::read_to_string(list).unwrap();
    let rows = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'));
    rows.map(|(n, d)| (n.into(), d.into())).collect()
}

// Every refused call is a name libseccomp knows; these are the ones a
// processor the filter holds has no call for, as another processor's call
// or a 32-bit form. open_tree_attr is refused by its number, the one each
// table that knows it gives.
#[test]
fn every_refused_call_resolves_on_x86_64_x86_and_aarch64() {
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
    ];
    for (arch, missing) in none {
        let all = REFUSED.iter().chain(REFUSED_WITHOUT_NESTED);
        let nr = |n: &&str| {
            ScmpSyscall::from_name_by_arch(n, arch)
                .unwrap()
                .as_raw_syscall()
        };
        let mut lacking: Vec<&str> = all.filter(|n| nr(n) < 0).copied().collect();
        lacking.sort_unstable();
        assert_eq!(lacking.join(" "), missing, "{arch:?}");
        match ScmpSyscall::from_name_by_arch("open_tree_attr", arch) {
            Ok(n) => assert_eq!(n.as_raw_syscall(), OPEN_TREE_ATTR as i32, "{arch:?}"),
            Err(_) => assert!(!check_version(ScmpVersion::from((2, 6, 1))).unwrap()),
        }
    }
}

// The calls whose number the program compares, by the architecture known
// at the compare (None: before the program has read it), found by following
// every path: a compare counts where the accumulator holds the call's number
// on each path that reaches it. The program must be libseccomp's flat form,
// equality compares on the number (and on x86_64 the x32 check); any other
// shape fails here, so the check never passes unread.
fn compared(program: &[libc::sock_filter]) -> BTreeMap<Option<u32>, BTreeSet<u32>> {
    // What a path knows on reaching a step: the offset the accumulator was
    // loaded from (None before a load or once changed) and the architecture.
    type Known = (Option<u32>, Option<u32>);
    let (ld, alu, jmp, ret) = (
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
        libc::BPF_ALU,
        libc::BPF_JMP,
        libc::BPF_RET,
    );
    let (ja, jeq, jge) = (libc::BPF_JA, libc::BPF_JEQ, libc::BPF_JGE);
    let x32 = cfg!(target_arch = "x86_64").then_some(NATIVE);
    let mut reach = vec![BTreeSet::<Known>::new(); program.len()];
    reach[0].insert((None, None));
    let mut found = BTreeMap::<Option<u32>, BTreeSet<u32>>::new();
    for (i, s) in program.iter().enumerate() {
        let known: Vec<Known> = reach[i].iter().copied().collect();
        let (code, k) = (u32::from(s.code), s.k);
        let (class, op) = (code & 0x07, code & 0xf0);
        let mut next = |to: usize, at: Known| {
            assert!(to < program.len(), "step {i} jumps past the program");
            reach[to].insert(at);
        };
        if code == ld {
            known.iter().for_each(|at| next(i + 1, (Some(k), at.1)));
        } else if class == alu {
            let number = known.iter().any(|at| at.0 == Some(0));
            assert!(!number, "step {i} ({code:#x}) changes the call's number");
            known.iter().for_each(|at| next(i + 1, (None, at.1)));
        } else if class == jmp && op == ja {
            known.iter().for_each(|at| next(i + 1 + k as usize, *at));
        } else if class == jmp && code & libc::BPF_X == 0 {
            if known.iter().any(|at| at.0 == Some(0)) {
                let arch = known[0].1;
                let same = known.iter().all(|at| *at == (Some(0), arch));
                assert!(
                    same,
                    "step {i} compares the call's number on some paths only"
                );
                // libseccomp's x32 check on x86_64: a number from 0x40000000
                // up, and -1 among them, is not this processor's call.
                let x32_check = x32.is_some()
                    && arch == x32
                    && ((op == jge && k == 0x4000_0000) || (op == jeq && k == u32::MAX));
                if op == jeq && !x32_check {
                    found.entry(arch).or_default().insert(k);
                } else if !x32_check {
                    panic!("step {i} ({code:#x} {k:#x}) compares the call's number other than for equality: not libseccomp's flat form");
                }
            }
            for at in &known {
                let arch = if op == jeq && at.0 == Some(4) {
                    Some(k)
                } else {
                    at.1
                };
                next(i + 1 + usize::from(s.jt), (at.0, arch));
                next(i + 1 + usize::from(s.jf), *at);
            }
        } else {
            assert_eq!(
                code,
                ret | libc::BPF_K,
                "step {i} ({code:#x}) is a step this check cannot read"
            );
        }
    }
    assert!(!found.is_empty(), "the program compares no call's number");
    found
}

// The program compares exactly the calls the filter's lists name, so no
// rule can name a call they leave out: each refused call, open_tree_attr
// before the architecture without nested sandboxes, and the limited calls
// (LIMITED; on 32-bit x86 not socket and socketpair, see layers.rs), for
// each grant and for a 32-bit start.
#[test]
fn the_program_compares_only_the_calls_the_lists_name() {
    let [ioctl, clone, socket, socketpair] = LIMITED;
    for (nested, x86_32) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut arches = vec![(NATIVE, ScmpArch::Native)];
        if x86_32 && cfg!(target_arch = "x86_64") {
            arches.push((I386, ScmpArch::X86));
        }
        let by_number = |audit: Option<u32>, numbers: &BTreeSet<u32>| {
            let arch = arches.iter().find(|a| Some(a.0) == audit).map(|a| a.1);
            let name = |n: &u32| {
                let named =
                    arch.and_then(|a| ScmpSyscall::from(*n as i32).get_name_by_arch(a).ok());
                named.unwrap_or_else(|| n.to_string())
            };
            numbers.iter().map(name).collect::<BTreeSet<String>>()
        };
        let mut want = BTreeMap::new();
        if !nested {
            want.insert(None, BTreeSet::from([OPEN_TREE_ATTR]));
        }
        for (audit, arch) in &arches {
            let mut names: Vec<&str> = REFUSED.iter().copied().chain([ioctl]).collect();
            if *arch != ScmpArch::X86 {
                names.extend([socket, socketpair]);
            }
            if !nested {
                names.extend(REFUSED_WITHOUT_NESTED.iter().chain(&[clone, "clone3"]));
            }
            let nr = |n: &&str| {
                ScmpSyscall::from_name_by_arch(n, *arch)
                    .unwrap()
                    .as_raw_syscall()
            };
            let numbers = names.iter().map(nr).filter_map(|n| u32::try_from(n).ok());
            want.insert(Some(*audit), numbers.collect());
        }
        let named = |m: BTreeMap<Option<u32>, BTreeSet<u32>>| {
            let each = m.iter().map(|(a, n)| (*a, by_number(*a, n)));
            each.collect::<BTreeMap<_, _>>()
        };
        let seen = named(compared(&program(nested, x86_32)));
        assert_eq!(seen, named(want), "nested {nested}, 32-bit {x86_32}");
    }
}

// The review list says of each call what the filter decides: refused,
// refused unless nested sandboxes, or limited, a 32-bit form that the list
// does not name counted as its call; and the filter refuses each call the
// list refuses.
#[test]
fn the_review_list_says_what_the_filter_decides() {
    let forms = [("stime", "settimeofday"), ("umount", "umount2")];
    let unless = "blocked unless nested sandboxes";
    let decisions: [(&[&str], &str); 4] = [
        (REFUSED, "blocked"),
        (REFUSED_WITHOUT_NESTED, unless),
        (&["clone3", "open_tree_attr"], unless),
        (&LIMITED, "limited"),
    ];
    let mut decided = BTreeMap::new();
    for (names, decision) in decisions {
        for n in names {
            let call = forms.iter().find(|f| f.0 == *n).map_or(*n, |f| f.1);
            decided.insert(call.to_string(), decision.to_string());
        }
    }
    let mut refused = reviewed();
    refused.retain(|_, d| d != "allowed");
    assert_eq!(refused, decided);
}

// The filter is a deny list, so a call the kernel or libseccomp adds is
// allowed until it is reviewed: each call the kernel's headers or
// libseccomp's tables name for x86_64 or aarch64 is on the review list.
#[test]
fn every_call_the_kernel_or_libseccomp_names_is_reviewed() {
    let mut known = BTreeSet::new();
    for arch in [ScmpArch::X8664, ScmpArch::Aarch64] {
        known.extend((0..1024).filter_map(|n| ScmpSyscall::from(n).get_name_by_arch(arch).ok()));
    }
    let headers = [
        "/usr/include/asm/unistd_64.h",
        "/usr/include/asm-generic/unistd.h",
        "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
        "/usr/include/aarch64-linux-gnu/asm/unistd.h",
    ];
    let texts: Vec<String> = headers
        .iter()
        .filter_map(|h| fs::read_to_string(h).ok())
        .collect();
    assert!(!texts.is_empty(), "no kernel headers in {headers:?}");
    for line in texts.iter().flat_map(|t| t.lines()) {
        let mut words = line.split_whitespace();
        let (Some("#define"), Some(name), Some(value)) = (words.next(), words.next(), words.next())
        else {
            continue;
        };
        let Some(n) = name
            .strip_prefix("__NR3264_")
            .or_else(|| name.strip_prefix("__NR_"))
        else {
            continue;
        };
        let number = value.bytes().all(|b| b.is_ascii_digit()) || value.starts_with("(__NR_");
        if number && n != "syscalls" && n != "arch_specific_syscall" {
            known.insert(n.to_string());
        }
    }
    let reviewed = reviewed();
    let new: Vec<&String> = known
        .iter()
        .filter(|n| !reviewed.contains_key(*n))
        .collect();
    assert!(new.is_empty(), "calls nobody has reviewed: {new:?}");
}

// Under the filter, every refused call of this processor answers EPERM,
// pidfd_getfd by name too, and each limited one answers as the filter
// decides only for the uses it refuses: ioctl's requests that type or change
// an input device, and clone's new user namespace, also with bits set above
// the lower 32, a socket or a pair of a family not listed, clone3 and
// open_tree_attr; on x86_64 every x32 call, getpid too. Every other use
// passes to the sentinel (EXDEV), getpid itself too.
#[test]
fn the_filter_refuses_each_call_with_its_exact_error() {
    let mut calls = by_name(ScmpArch::Native, REFUSED, libc::EPERM);
    calls.extend(by_name(
        ScmpArch::Native,
        REFUSED_WITHOUT_NESTED,
        libc::EPERM,
    ));
    let (high, fd, thread) = (1 << 32, u32::MAX.into(), libc::CLONE_THREAD as u64);
    let user = libc::CLONE_NEWUSER as u64 | thread;
    let (ioctl, clone, x32) = (libc::SYS_ioctl, libc::SYS_clone, 0x4000_0000);
    let mut limited = vec![
        ("getpid", libc::SYS_getpid, [0; 3], libc::EXDEV),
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
            libc::EXDEV,
        ),
        ("clone user", clone, [user, 0, 0], libc::EPERM),
        ("clone user high", clone, [high | user, 0, 0], libc::EPERM),
        ("clone thread", clone, [thread, 0, 0], libc::EXDEV),
        ("clone3", libc::SYS_clone3, [0; 3], libc::ENOSYS),
        ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EPERM),
        (
            "pidfd_getfd",
            libc::SYS_pidfd_getfd,
            [fd, 0, 0],
            libc::EPERM,
        ),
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
    calls.extend(
        limited
            .into_iter()
            .map(|(n, nr, a, e)| (n.into(), nr, a, e)),
    );
    calls.extend(device_requests(ioctl));
    for family in 0..48 {
        let listed = SOCKET_FAMILIES.contains(&(family as i32));
        let e = if listed {
            libc::EXDEV
        } else {
            libc::EAFNOSUPPORT
        };
        let socket = (
            format!("socket {family}"),
            libc::SYS_socket,
            [family, 15, 0],
            e,
        );
        let pair = (
            format!("socketpair {family}"),
            libc::SYS_socketpair,
            [family, 15, 0],
            e,
        );
        calls.extend([socket, pair]);
    }
    judge(program(false, false), NATIVE, calls, call);
}

// The unpack box's filter is an app's without nested sandboxes, and it
// answers ENOSYS for memory files and System V shared memory and EPERM for
// a second process, which an app's lets through, but not for a thread;
// every 32-bit call answers EPERM. For an AppImage that unpacks itself it
// lets a second process through, and holds the rest.
#[test]
fn the_unpack_filter_refuses_memory_that_no_limit_counts() {
    let mut calls = by_name(ScmpArch::Native, &REFUSED_WHILE_UNPACKING, libc::ENOSYS);
    calls.extend(by_name(ScmpArch::Native, REFUSED, libc::EPERM));
    calls.extend(by_name(
        ScmpArch::Native,
        REFUSED_WITHOUT_NESTED,
        libc::EPERM,
    ));
    calls.extend(by_name(ScmpArch::Native, &SECOND_PROCESS, libc::EPERM));
    let (process, thread) = (
        [libc::SIGCHLD as u64, 0, 0],
        [
            (libc::CLONE_THREAD | libc::CLONE_VM | libc::CLONE_SIGHAND) as u64,
            0,
            0,
        ],
    );
    let user = [(libc::CLONE_NEWUSER | libc::SIGCHLD) as u64, 0, 0];
    let each = [
        ("clone3", libc::SYS_clone3, [0; 3], libc::ENOSYS),
        ("clone user", libc::SYS_clone, user, libc::EPERM),
        ("getpid", libc::SYS_getpid, [0; 3], libc::EXDEV),
        ("clone", libc::SYS_clone, process, libc::EPERM),
        ("clone thread", libc::SYS_clone, thread, libc::EXDEV),
    ];
    calls.extend(each.map(|(n, nr, a, e)| (n.into(), nr, a, e)));
    let unpack = |itself| read(layers::syscall_filter(Kind::Unpack { itself }).unwrap());
    let unpacking = unpack(false);
    assert!(!holds(&unpacking, I386) && !holds(&unpacking, ARM));
    let mut itself = calls.clone();
    let second = |n: &str| SECOND_PROCESS.contains(&n) || n == "clone";
    itself
        .iter_mut()
        .filter(|c| second(&c.0))
        .for_each(|c| c.3 = libc::EXDEV);
    judge(unpacking, NATIVE, calls, call);
    judge(unpack(true), NATIVE, itself, call);
    let mut app = by_name(ScmpArch::Native, &REFUSED_WHILE_UNPACKING, libc::EXDEV);
    app.extend(by_name(ScmpArch::Native, &SECOND_PROCESS, libc::EXDEV));
    app.push(("clone".into(), libc::SYS_clone, process, libc::EXDEV));
    judge(program(false, false), NATIVE, app, call);
}

// With nested sandboxes granted, the namespace and mount calls pass to the
// sentinel; the rest of the filter holds.
#[test]
fn with_nested_sandboxes_the_filter_leaves_namespaces_to_the_kernel() {
    let mut calls = by_name(ScmpArch::Native, REFUSED, libc::EPERM);
    calls.extend(by_name(
        ScmpArch::Native,
        REFUSED_WITHOUT_NESTED,
        libc::EXDEV,
    ));
    let user = (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u64;
    let (tiocsti, vsock) = (
        [u32::MAX.into(), libc::TIOCSTI, 0],
        [libc::AF_VSOCK as u64, 15, 0],
    );
    let each = [
        ("clone user", libc::SYS_clone, [user, 0, 0], libc::EXDEV),
        ("clone3", libc::SYS_clone3, [0; 3], libc::EXDEV),
        ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EXDEV),
        ("TIOCSTI", libc::SYS_ioctl, tiocsti, libc::EPERM),
        ("socket", libc::SYS_socket, vsock, libc::EAFNOSUPPORT),
    ];
    calls.extend(each.map(|(n, nr, a, e)| (n.into(), nr, a, e)));
    calls.extend(device_requests(libc::SYS_ioctl));
    judge(program(true, false), NATIVE, calls, call);
}

// The filter holds 32-bit x86's calls only for an app whose start program is
// 32-bit x86, on x86_64: then each refused call answers EPERM at its 32-bit
// number, and so do the limited ones, while a socket of an unlisted family
// passes, directly or through socketcall, the gap layers.rs names. For every
// other app each 32-bit call answers EPERM, getpid and socketcall too; on
// aarch64 the filter holds no 32-bit ARM call either way.
#[test]
fn the_filter_holds_32_bit_calls_only_for_a_32_bit_start() {
    let (other, start_32) = (program(false, false), program(false, true));
    assert!(!holds(&other, I386) && !holds(&other, ARM) && !holds(&start_32, ARM));
    assert_eq!(holds(&start_32, I386), cfg!(target_arch = "x86_64"));
    #[cfg(target_arch = "x86_64")]
    {
        let alg = [libc::AF_ALG as u64, 15, 0];
        let none = [
            ("getpid", 20, [0; 3]),
            ("socket AF_ALG", 359, alg),
            ("socketcall", 102, [1, 0, 0]),
        ];
        judge(
            other,
            I386,
            none.map(|(n, nr, a)| (n.into(), nr, a, libc::EPERM)).into(),
            call_32,
        );
        let mut calls = by_name(ScmpArch::X86, REFUSED, libc::EPERM);
        calls.extend(by_name(ScmpArch::X86, REFUSED_WITHOUT_NESTED, libc::EPERM));
        let (fd, user) = (
            u32::MAX.into(),
            (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u64,
        );
        let limited = [
            ("getpid", 20, [0; 3], libc::EXDEV),
            ("TIOCSTI", 54, [fd, libc::TIOCSTI, 0], libc::EPERM),
            ("TIOCGWINSZ", 54, [fd, libc::TIOCGWINSZ, 0], libc::EXDEV),
            ("clone user", 120, [user, 0, 0], libc::EPERM),
            ("clone3", 435, [0; 3], libc::ENOSYS),
            ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EPERM),
            ("socket AF_ALG", 359, alg, libc::EXDEV),
            ("socketcall", 102, [1, 0, 0], libc::EXDEV),
        ];
        calls.extend(limited.map(|(n, nr, a, e)| (n.into(), nr, a, e)));
        calls.extend(device_requests(54));
        judge(start_32, I386, calls, call_32);
    }
}

// With nested sandboxes granted to an app whose start program is 32-bit x86,
// the 32-bit namespace and mount calls pass to the sentinel too, by their
// 32-bit numbers, and the rest of the filter holds, as for the processor's
// own calls (x86_64 alone).
#[cfg(target_arch = "x86_64")]
#[test]
fn with_nested_sandboxes_a_32_bit_start_leaves_namespaces_to_the_kernel() {
    let mut calls = by_name(ScmpArch::X86, REFUSED, libc::EPERM);
    calls.extend(by_name(ScmpArch::X86, REFUSED_WITHOUT_NESTED, libc::EXDEV));
    let (fd, user) = (
        u32::MAX.into(),
        (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u64,
    );
    let each = [
        ("clone user", 120, [user, 0, 0], libc::EXDEV),
        ("clone3", 435, [0; 3], libc::EXDEV),
        ("open_tree_attr", OPEN_TREE_ATTR.into(), [0; 3], libc::EXDEV),
        ("TIOCSTI", 54, [fd, libc::TIOCSTI, 0], libc::EPERM),
    ];
    calls.extend(each.map(|(n, nr, a, e)| (n.into(), nr, a, e)));
    calls.extend(device_requests(54));
    judge(program(true, true), I386, calls, call_32);
}

// The report says how much of Landlock holds, the kernel's version of it,
// and whether the fence holds: from version 6 on, wherever Landlock holds. A
// kernel of version 5 holds nothing of the fence asked for alone.
#[test]
fn the_landlock_report_says_how_much_holds_and_whether_the_fence_does() {
    use LandlockStatus::{Available, NotEnabled, NotImplemented};
    use RulesetStatus::{FullyEnforced, NotEnforced, PartiallyEnforced};
    let at = |abi, newer| Available {
        effective_abi: abi,
        kernel_abi: newer,
    };
    let reports = [
        (
            FullyEnforced,
            at(ABI::V10, Some(11)),
            "full, version 11, fence on",
        ),
        (
            FullyEnforced,
            at(ABI::V6, None),
            "full, version 6, fence on",
        ),
        (
            PartiallyEnforced,
            at(ABI::V6, None),
            "partial, version 6, fence on",
        ),
        (
            PartiallyEnforced,
            at(ABI::V5, None),
            "partial, version 5, fence off",
        ),
        (NotEnforced, at(ABI::V5, None), "none, version 5, fence off"),
        (NotEnforced, NotEnabled, "none, version 0, fence off"),
        (NotEnforced, NotImplemented, "none, version 0, fence off"),
    ];
    for (ruleset, kernel, line) in reports {
        assert_eq!(layers::report(ruleset, kernel), format!("landlock {line}"));
    }
    // Landlock 5 lacks the fence alone, so SAM says nothing of files there.
    let files = |report| layers::lost(report).unwrap().contains("mounts");
    assert!(files("landlock partial, version 4,") && !files("landlock partial, version 5,"));
}

// Landlock lets the thread read everywhere and write only below the places
// it was given; its fence refuses an abstract socket and a signal to a
// process made outside it, which the test itself reaches.
#[test]
fn landlock_lets_write_only_below_the_writable_places_and_fences_sockets_and_signals() {
    let version = landlock_6();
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
        [held, write(&writable), write(&other), read, connect, signal]
    };
    let got = thread::spawn(fenced).join().unwrap();
    outside.kill().unwrap();
    outside.wait().unwrap();
    let (eacces, eperm) = (error(libc::EACCES), error(libc::EPERM));
    let report = format!("landlock full, version {version}, fence on");
    assert_eq!(
        got,
        [
            report,
            "ok".into(),
            eacces,
            "ok".into(),
            eperm.clone(),
            eperm
        ]
    );
}

// The helper starts nothing unless the kernel counts the filters it was
// told, one more than the test's own, as SAM's box holds: under no filter
// of its own it ends with 127, runs nothing and reports nothing, also with
// a report descriptor it could write. The same where a writable place
// cannot be opened without following a link, and where the helper cannot
// make itself not dumpable, which a filter refuses here: so it does that
// before the app starts, never after. Under a filter that allows every
// call, as Bubblewrap loads SAM's, it applies Landlock and starts the app
// with its variables, staying with --stay: the app sees LD_PRELOAD, which
// the C library's loader complained of once, for the app alone, so it
// never acted on the helper, and a variable whose value holds a "=" and a
// line break; the app writes only where it may, neither the report pipe
// nor another descriptor the helper was handed, SAM's pipe and the file
// with the variables among them, reaches it, it cannot open that pipe
// through /proc (the helper is not dumpable), and it ignores none of the
// signals that the helper does here (SIGHUP, SIGINT, SIGQUIT, SIGTERM and SIGTSTP), started
// as Bubblewrap starts it. The helper reports and ends with the app's own
// exit code; that it waits for what the app left running, self_unpack.rs
// shows in a box, where it is process 1. A second --report ends the helper
// with 2.
#[test]
fn the_helper_reports_its_layers_then_starts_the_app_with_its_variables() {
    let version = landlock_6();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("layers-helper");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("w")).unwrap();
    fs::create_dir_all(root.join("r")).unwrap();
    std::os::unix::fs::symlink(root.join("r"), root.join("link")).unwrap();
    let ((mut report, end), (sam, mut go)) = (io::pipe().unwrap(), io::pipe().unwrap());
    // For the start that comes to its dumpable step, and the one that runs.
    go.write_all(b"11").unwrap();
    let extra = fs::File::open("/dev/null").unwrap();
    let variables = "LD_PRELOAD=/nonexistent/sam-test.so\0A=b=c\nd\0";
    fs::write(root.join("set"), variables).unwrap();
    let variables = fs::File::open(root.join("set")).unwrap();
    let (fd, more, stay) = (end.as_raw_fd(), extra.as_raw_fd(), sam.as_raw_fd());
    let set = variables.as_raw_fd();
    // printf, not ":": a shell ends at a special built-in's failed redirection.
    // Refused writes and reads complain on stderr; /dev/null is not writable.
    // cat, not the shell, shows the ignored signals: Bash itself ignores
    // SIGQUIT, and gives what it starts the settings it was started with.
    let script = r#"printf '%s\n' "$LD_PRELOAD" "$A"; printf '' > "$1/w/made"; printf '' > "$1/r/made" && echo wrote; for fd in "$2" "$3" "$4" "$5"; do [ -e "/proc/self/fd/$fd" ] && echo "open $fd"; done
printf '' >> "/proc/$PPID/fd/$4" && echo "opens SAM's pipe"
LD_PRELOAD= cat /proc/self/status | while read -r k v; do [ "$k" = SigIgn: ] && echo "ignores: $((0x$v & 0x84007))"; done
exit 7"#;
    let mine = layers::filters().unwrap();
    let (helper, filters) = (
        env!("CARGO_BIN_EXE_sam-jail-inside"),
        (mine + 1).to_string(),
    );
    let twice = [
        "--report",
        "5",
        "--report",
        "5",
        "--filters",
        &filters,
        "--",
        "/bin/true",
    ];
    assert_eq!(
        Command::new(helper).args(twice).status().unwrap().code(),
        Some(2)
    );
    let step = |code: u32, jf, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let (load, equal) = (libc::BPF_LD | libc::BPF_ABS, libc::BPF_JMP | libc::BPF_JEQ);
    // A filter that refuses prctl's request `refused`, if there is such a
    // one, and allows every other call; none loads no filter.
    let start = |refused: Option<i32>, args: Vec<OsString>| {
        let filter = [
            step(load, 0, 0),
            step(equal, 3, libc::SYS_prctl as u32),
            step(load, 0, 16),
            step(equal, 1, refused.unwrap_or_default() as u32),
            step(libc::BPF_RET, 0, libc::SECCOMP_RET_ERRNO | 1),
            step(libc::BPF_RET, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let mut helper = Command::new(helper);
        helper.args(["--report", &fd.to_string(), "--filters", &filters]);
        helper.args(["--stay", &stay.to_string()]);
        sam::boxes::on_closing(&mut helper, libc::SIG_IGN);
        // SAFETY: in the child before it starts the helper: fcntl keeps the
        // descriptors open for it, and prctl loads the filter, so the helper
        // runs under one more, as in a box.
        unsafe {
            helper.args(args).pre_exec(move || {
                let program = libc::sock_fprog {
                    len: 6,
                    filter: filter.as_ptr().cast_mut(),
                };
                let mode = libc::SECCOMP_MODE_FILTER;
                for at in [fd, more, stay, set] {
                    if libc::fcntl(at, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if refused.is_some()
                    && (libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const program) != 0)
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        helper.output().unwrap()
    };
    let unloaded = format!("not loaded ({mine} filters, not {filters})");
    let traced = Some(libc::PR_SET_DUMPABLE);
    for (refused, place, why) in [
        (None, "w", &unloaded[..]),
        (Some(-1), "link", "cannot be opened"),
        (traced, "w", "cannot keep the app from tracing it"),
    ] {
        let mut args: Vec<OsString> = vec!["--write".into(), root.join(place).into()];
        args.extend(["--", "/bin/echo", "ran"].map(OsString::from));
        let out = start(refused, args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!((out.status.code(), &out.stdout[..]), (Some(127), &b""[..]));
        assert!(said.contains(why), "{said}");
    }
    let mut args: Vec<OsString> = vec!["--write".into(), root.join("w").into(), "--set".into()];
    args.push(set.to_string().into());
    args.extend(["--", "/bin/sh", "-c", script, "sh"].map(OsString::from));
    args.push(root.clone().into());
    args.extend([fd, more, stay, set].map(|fd| OsString::from(fd.to_string())));
    let out = start(Some(-1), args);
    drop((end, extra));
    let mut line = String::new();
    report.read_to_string(&mut line).unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{errors}");
    assert_eq!(
        line,
        format!("landlock full, version {version}, fence on\n")
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "/nonexistent/sam-test.so\nb=c\nd\nignores: 0\n"
    );
    let complaints = errors.matches("from LD_PRELOAD cannot be preloaded");
    assert_eq!(complaints.count(), 1, "{errors}");
    assert!(root.join("w/made").exists() && !root.join("r/made").exists());
}
