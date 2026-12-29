// The two layers inside every box, behind Bubblewrap. No setting turns
// either off.
//
// The syscall filter is a deny list, built with libseccomp the way Flatpak
// builds its own: the calls named below answer an error, and every other
// call is allowed, so a call the kernel adds later is allowed until it is
// reviewed. syscall_filter() writes the compiled program to a sealed memory
// file, which SAM's launcher hands to Bubblewrap (`--seccomp FD`).
// Bubblewrap loads it as its last step before it starts SAM's helper, and a
// filter that fails to build or to load stops the start. The filter holds:
//
// - the calls of this processor (x86_64 or aarch64), and on x86_64, for an
//   app whose start program is 32-bit x86, the calls of 32-bit x86 under the
//   same rules, by their own numbers;
// - EPERM for a call of any other architecture: libseccomp's answer for an
//   architecture the filter does not hold. So every 32-bit call of any other
//   app answers EPERM, every 32-bit ARM call on aarch64 too (SAM has no
//   32-bit ARM part), and on x86_64 every call through the x32 ABI (a rare
//   64-bit mode with numbers of its own; no AppImage is an x32 program).
//
// The kernel reads ioctl's request and clone's flags in their lower 32 bits
// only, so the filter compares only those: a request with higher bits set
// is the same request to the kernel, and is refused the same (Flatpak's
// filter could once be passed so, CVE-2019-10063).
//
// The unpack box's filter (Kind::Unpack) is an app's without nested
// sandboxes or 32-bit calls, whatever the app's permissions say, and it
// refuses memory files and System V shared memory too
// (REFUSED_WHILE_UNPACKING), and a second process (SECOND_PROCESS).
//
// Two gaps are left, as in Flatpak. 32-bit x86 programs open sockets through
// socketcall, which passes the family in memory no filter can read, so the
// families are not limited for 32-bit x86 calls: libseccomp writes every rule
// on a 32-bit x86 socket's family as a rule on socketcall, which would refuse
// every socket such a program opens (glibc for 32-bit x86 opens them all
// that way). And a call the kernel adds after libseccomp's table is allowed
// until both know it; open_tree_attr is the one such call refused today
// (OPEN_TREE_ATTR).
//
// landlock() is what SAM's helper in the box (sam-jail-inside) applies before
// it starts the app: the app may read and run everything the box shows, and
// write only below the places the box shows writable; from Linux 6.12 its
// fence also keeps the app from reaching an abstract socket made, or
// signalling a process, outside the Landlock domain, Bubblewrap's pid 1
// inside the box included. Each right a kernel lacks is left out, and the
// helper's report says how much holds. fence() applies the fence without the
// file rules.

use crate::boxes::Kind;
use crate::{places, quoted, Error};
use libseccomp::{
    ScmpAction, ScmpArch, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall,
};
use std::fmt;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

// Refused for every app (EPERM): kernel interfaces no desktop app needs that
// have a history of exploits or reach beyond the app. The names are
// libseccomp's; a processor that has no such call has no rule for it.
pub const REFUSED: &[&str] = &[
    // Kernel modules, a new kernel, rebooting, swap, process accounting.
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    // The computer's clock; stime, clock_settime64 and clock_adjtime64 are
    // the 32-bit forms.
    "settimeofday",
    "stime",
    "clock_settime",
    "clock_settime64",
    "adjtimex",
    "clock_adjtime",
    "clock_adjtime64",
    // Disk quotas, the kernel's log, hanging up the terminal.
    "quotactl",
    "quotactl_fd",
    "syslog",
    "vhangup",
    // BPF, perf, userfaultfd, the kernel's keyrings, opening files by their
    // handle, io_uring (Docker, ChromeOS and Android refuse it too; programs
    // fall back to ordinary reads and writes).
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
    "open_by_handle_at",
    "name_to_handle_at",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    // Which memory banks of a many-processor server a program uses, as in
    // Flatpak: reading them tells another process's placement, changing them
    // moves pages of the machine.
    "mbind",
    "move_pages",
    "migrate_pages",
    "get_mempolicy",
    "set_mempolicy",
    "set_mempolicy_home_node",
    // Hardware ports and the old way of loading libraries (x86 alone).
    "iopl",
    "ioperm",
    "uselib",
    // Taking another process's descriptor through its pidfd, which an app
    // can get of SAM's D-Bus filter through its socket: on a kernel without
    // Landlock, where SAM still starts the app, this would hand it the
    // filter's own connection to the session bus.
    "pidfd_getfd",
];

// Refused (EPERM) unless the app may build its own inner box
// (`engine.nested_sandboxes`, for Electron, CEF, Qt WebEngine and
// WebKitGTK), which needs namespaces and mounts; without it nothing inside
// does. umount is the 32-bit form of umount2. Without the grant, the filter
// also refuses clone asking for a new user namespace (EPERM), clone3 as a
// whole (ENOSYS, since its flags lie in memory no filter can read; the C
// library then falls back to clone) and open_tree_attr (OPEN_TREE_ATTR).
pub const REFUSED_WITHOUT_NESTED: &[&str] = &[
    "unshare",
    "setns",
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    "chroot",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsmount",
    "fsconfig",
    "fspick",
    "mount_setattr",
];

// The socket families every app may open, as in Flatpak: local sockets, the
// internet (the box's network decides whether it leads anywhere) and
// netlink (the kernel's status channel; glib, udev and Chromium need it).
// socket and socketpair answer every other family EAFNOSUPPORT, and so a
// family with bits set above its lower 32.
pub const SOCKET_FAMILIES: [i32; 4] = [
    libc::AF_UNIX,
    libc::AF_INET,
    libc::AF_INET6,
    libc::AF_NETLINK,
];

// open_tree_attr (Linux 6.15), refused with the mount calls it combines
// (open_tree and mount_setattr), by its number: libseccomp before 2.6.1,
// which Ubuntu 26.04 and Debian 13 ship, does not know its name. It is 467
// on x86_64, 32-bit x86, aarch64 and 32-bit ARM alike, and the filter's
// first three instructions refuse it before libseccomp's own program runs;
// they can go once every supported system's libseccomp knows the call.
pub const OPEN_TREE_ATTR: u32 = 467;

// The calls the filter refuses only for some of their arguments: rules()
// takes their names from here alone, and the review list calls each of them
// limited. core/sam/tests/layers.rs reads the compiled program and checks
// that it compares no call these lists leave out.
pub const LIMITED: [&str; 4] = ["ioctl", "clone", "socket", "socketpair"];

// The requests that ioctl refuses, each as the bits the kernel compares and
// their value. After the two that type into a terminal come those that change
// what an input device means or reports for every program, until it goes:
// EVIOCSKEYCODE, EVIOCSKEYCODE_V2 and EVIOCSABS (linux/input.h), JSIOCSAXMAP,
// JSIOCSBTNMAP and JSIOCSCORR (linux/joystick.h). The libc crate lacks them.
// Whoever may read the device may ask them. The kernel accepts any size in
// three of them, and EVIOCSABS has a number for each axis. They are the
// same on every processor SAM supports, 32-bit x86 too. Others that write to
// a device are left: EVIOCSFF is rumble, EVIOCGRAB, EVIOCSMASK and
// EVIOCSCLOCKID end with the app's own handle, EVIOCSREP needs a device that
// repeats keys, and JS_SET_CAL and JS_SET_ALL reach only programs that still
// read a joystick by its driver's first protocol.
// The last two send a USB camera its maker's own commands, which no program
// needs to film: they can put out its light while it films, and load another
// program into some: UVCIOC_CTRL_MAP and UVCIOC_CTRL_QUERY (linux/uvcvideo.h),
// of another size for a 32-bit x86 program.
const REQUESTS: [(u64, u64); 10] = [
    (WHOLE, libc::TIOCSTI),
    (WHOLE, libc::TIOCLINUX),
    (WHOLE, 0x4008_4504),
    (WHOLE, 0x4028_4504),
    (0xC000_FFC0, 0x4000_45C0),
    (0xC000_FFFF, 0x4000_6A31),
    (0xC000_FFFF, 0x4000_6A33),
    (WHOLE, 0x4024_6A21),
    (0xC000_FFFF, 0xC000_7520),
    (0xC000_FFFF, 0xC000_7521),
];
const WHOLE: u64 = 0xFFFF_FFFF;

// Refused (ENOSYS) in the unpack box alone, never for an app: browsers and
// Electron need them. A memory file (memfd_secret's pages stay in it after
// munmap) and System V shared memory hold memory that the unpack box's
// limit on each process's address space does not count; "not implemented"
// makes a program take its way for an old kernel instead, a file, which the
// box's limit on each file's size counts.
pub const REFUSED_WHILE_UNPACKING: [&str; 3] = ["memfd_create", "memfd_secret", "shmget"];

// Refused (EPERM) in the unpack box alone, with clone unless it makes a
// thread: a second process, which would get an address space of its own,
// as no cgroup counts the unpacking's processes. Bubblewrap loads the
// filter after its own process 1 has forked, and the helper starts the
// tool in its own place. An AppImage that unpacks itself, after the
// person's yes, may start processes: uruntime starts its unpacker from a
// file once a memory file is refused, and a process of its own removes
// that file. The helper caps that box's tasks instead
// (sam-jail-inside's --tasks).
pub const SECOND_PROCESS: [&str; 2] = ["fork", "vfork"];

// A sealed memory file that holds the syscall filter's program for a box of
// this `kind` from its start. It holds the calls of 32-bit x86 only for an
// app whose start program is 32-bit x86; on aarch64 that adds nothing.
pub fn syscall_filter(kind: Kind) -> Result<File, Error> {
    let fail = |e: &dyn fmt::Display| Error::Failed(format!("the syscall filter: {e}"));
    let arch = std::env::consts::ARCH;
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(fail(&format!("SAM's core has no filter for {arch}")));
    }
    let mut filter = rules(ScmpArch::Native, kind).map_err(|e| fail(&e))?;
    if matches!(kind, Kind::App { x86_32: true, .. }) && arch == "x86_64" {
        let more = rules(ScmpArch::X86, kind).map_err(|e| fail(&e))?;
        filter.merge(more).map_err(|e| fail(&e))?;
    }
    let mut file = crate::memory_file(c"sam-syscall-filter").map_err(|e| fail(&e))?;
    if !kind.nested_sandboxes() {
        let step = |code: u32, skip: u8, k: u32| {
            [
                &(code as u16).to_ne_bytes()[..],
                &[0, skip],
                &k.to_ne_bytes(),
            ]
            .concat()
        };
        let first = [
            // The call's number; open_tree_attr's is refused, any other goes
            // on to libseccomp's program, which loads what it compares.
            step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
            step(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                OPEN_TREE_ATTR,
            ),
            step(
                libc::BPF_RET | libc::BPF_K,
                0,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            ),
        ];
        file.write_all(&first.concat()).map_err(|e| fail(&e))?;
    }
    filter.export_bpf(&file).map_err(|e| fail(&e))?;
    file.seek(SeekFrom::Start(0)).map_err(|e| fail(&e))?;
    crate::seal(&file).map_err(|e| fail(&e))?;
    Ok(file)
}

// The rules for the calls of `arch`, the processor's own (Native) or 32-bit
// x86, in a box of this `kind`: in the unpack box also its own refusals, all
// of them, or for an AppImage that unpacks itself all but SECOND_PROCESS.
fn rules(arch: ScmpArch, kind: Kind) -> Result<ScmpFilterContext, libseccomp::error::SeccompError> {
    let nested = kind.nested_sandboxes();
    let mut f = ScmpFilterContext::new(ScmpAction::Allow)?;
    f.set_act_badarch(ScmpAction::Errno(libc::EPERM))?;
    if arch != ScmpArch::Native {
        f.add_arch(arch)?;
        f.remove_arch(ScmpArch::Native)?;
    }
    let (eperm, call) = (ScmpAction::Errno(libc::EPERM), ScmpSyscall::from_name);
    let [ioctl, clone, socket, socketpair] = LIMITED;
    let has = |arg, mask, value| ScmpArgCompare::new(arg, ScmpCompareOp::MaskedEqual(mask), value);
    let without_nested = if nested {
        &[][..]
    } else {
        REFUSED_WITHOUT_NESTED
    };
    for name in REFUSED.iter().chain(without_nested) {
        f.add_rule(eperm, call(name)?)?;
    }
    if let Kind::Unpack { itself } = kind {
        for name in REFUSED_WHILE_UNPACKING {
            f.add_rule(ScmpAction::Errno(libc::ENOSYS), call(name)?)?;
        }
        if !itself {
            for name in SECOND_PROCESS {
                f.add_rule(eperm, call(name)?)?;
            }
            let thread = libc::CLONE_THREAD as u64;
            f.add_rule_conditional(eperm, call(clone)?, &[has(0, thread, 0)])?;
        }
    }
    for (bits, request) in REQUESTS {
        f.add_rule_conditional(eperm, call(ioctl)?, &[has(1, bits, request)])?;
    }
    if !nested {
        let user = libc::CLONE_NEWUSER as u64;
        f.add_rule_conditional(eperm, call(clone)?, &[has(0, user, user)])?;
        f.add_rule(ScmpAction::Errno(libc::ENOSYS), call("clone3")?)?;
    }
    if arch != ScmpArch::X86 {
        let refused = ScmpAction::Errno(libc::EAFNOSUPPORT);
        let last = libc::AF_NETLINK as u64;
        for name in [socket, socketpair] {
            let others = (0..last).filter(|v| !SOCKET_FAMILIES.iter().any(|a| *a as u64 == *v));
            for family in others {
                let is = ScmpArgCompare::new(0, ScmpCompareOp::Equal, family);
                f.add_rule_conditional(refused, call(name)?, &[is])?;
            }
            let beyond = ScmpArgCompare::new(0, ScmpCompareOp::Greater, last);
            f.add_rule_conditional(refused, call(name)?, &[beyond])?;
        }
    }
    Ok(f)
}

// How much of Landlock holds in a box, as the one line SAM's helper reports,
// "landlock full, version 7, fence on": all of its rules, some ("partial", a
// kernel with an older Landlock) or none (a kernel without it); the kernel's
// Landlock version (0 without it); and whether its fence holds (Landlock 6,
// Linux 6.12). It goes by what the landlock crate says of the ruleset and
// the kernel, and nothing else.
pub fn report(ruleset: landlock::RulesetStatus, kernel: landlock::LandlockStatus) -> String {
    use landlock::{LandlockStatus, RulesetStatus};
    let held = match ruleset {
        RulesetStatus::FullyEnforced => "full",
        RulesetStatus::PartiallyEnforced => "partial",
        RulesetStatus::NotEnforced => "none",
    };
    let version = match kernel {
        LandlockStatus::Available {
            effective_abi,
            kernel_abi,
        } => kernel_abi.unwrap_or(effective_abi as i32),
        _ => 0,
    };
    let fenced = ruleset != RulesetStatus::NotEnforced && version >= 6;
    let fence = if fenced { "on" } else { "off" };
    format!("landlock {held}, version {version}, fence {fence}")
}

// What the person loses where the helper's report says that a part of
// Landlock does not hold; none where all of it does, or without a report.
pub fn lost(report: &str) -> Option<String> {
    let (full, fence) = (
        report.starts_with("landlock full"),
        report.contains("fence on"),
    );
    if report.is_empty() || full && fence {
        return None;
    }
    // Landlock 5 (Linux 6.10 and 6.11) lacks the fence alone.
    let full = full || report.contains("version 5,");
    let files = "; the box's read-only mounts alone guard other files against some or all changes";
    let sockets = "; with the full network the app can reach services of your desktop, such as \
                   the X server, through abstract sockets, which only Linux 6.12 or newer prevents";
    Some(format!(
        "this kernel lacks Landlock, the second layer around the app, or a part of it, or has it \
         turned off ({}){}{}",
        report.trim(),
        if full { "" } else { files },
        if fence { "" } else { sockets }
    ))
}

// The number of syscall filters on the calling thread, as the kernel
// counts them (Seccomp_filters, Linux 5.9); none where it does not say. A
// box holds one more than SAM, its own, which its helper checks.
pub fn filters() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/thread-self/status").ok()?;
    let count = status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"));
    count?.trim().parse().ok()
}

// Applies Landlock to this thread and every process it starts afterwards,
// at the best level the kernel offers, after "no new privileges": reading
// and running everywhere, writing only below each of `writable`, and the
// fence. Each writable place is opened with no link followed anywhere on
// the way, and Landlock gets that very place; where one cannot be opened so,
// this fails before it applies anything. The file rights are Landlock 5's,
// which 6 to 8 keep unchanged; 9's right to reach a named socket waits for
// the start that knows the box's sockets. A device's ioctl requests
// (Landlock 5) are allowed only where writing is, so the start lists /dev
// writable. Gives the report().
pub fn landlock(writable: &[PathBuf]) -> Result<String, Error> {
    use landlock::{path_beneath_rules, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr};
    use landlock::{RulesetCreatedAttr, RulesetError, Scope, ABI};
    let fail = |e: RulesetError| Error::Failed(format!("Landlock: {e}"));
    let opened = |place: &PathBuf| {
        let folder = places::open_plain(place).map(|fd| (fd, AccessFs::from_all(ABI::V5)));
        let any = || places::open_file(place).map(|fd| (fd, AccessFs::from_file(ABI::V5)));
        let (fd, rights) = folder.or_else(|_| any()).map_err(|e| {
            Error::Failed(format!(
                "the writable place {} cannot be opened: {e}",
                quoted(place)
            ))
        })?;
        Ok(PathBeneath::new(fd, rights))
    };
    let writable: Vec<_> = writable.iter().map(opened).collect::<Result<_, Error>>()?;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V5))
        .and_then(|r| r.scope(Scope::from_all(ABI::V6)))
        .and_then(|r| r.create())
        .and_then(|r| r.add_rules(path_beneath_rules(["/"], AccessFs::from_read(ABI::V5))))
        .and_then(|r| r.add_rules(writable.into_iter().map(Ok::<_, RulesetError>)))
        .and_then(|r| r.restrict_self())
        .map_err(fail)?;
    Ok(report(status.ruleset, status.landlock))
}

// Applies landlock()'s fence alone, for a box that builds boxes of its own:
// under any file rule the kernel refuses every mount, and Bubblewrap needs
// them. So here the box's mounts alone say what can be written. Gives the
// report(); on a kernel before Linux 6.12 nothing holds, and it says "none"
// and "fence off". The report reads like landlock()'s, though no file rule
// holds, so a caller takes "fence on" alone from it and does not use lost().
pub fn fence() -> Result<String, Error> {
    use landlock::{Access, Ruleset, RulesetAttr, Scope, ABI};
    let status = Ruleset::default()
        .scope(Scope::from_all(ABI::V6))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self())
        .map_err(|e| Error::Failed(format!("Landlock: {e}")))?;
    Ok(report(status.ruleset, status.landlock))
}
