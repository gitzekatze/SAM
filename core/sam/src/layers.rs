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
// The unpack box's filter (unpack_filter) is an app's without nested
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
// helper's report says how much holds.

use crate::{places, Error};
use libseccomp::{
    ScmpAction, ScmpArch, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall,
};
use std::fmt;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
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
    // filter's own connection to the session bus. Today's SAM refuses it
    // only with its strict filter.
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

// Refused (ENOSYS) in the unpack box alone, never for an app: browsers and
// Electron need them. A memory file (memfd_secret's pages stay in it after
// munmap) and System V shared memory hold memory that the unpack box's
// limit on each process's address space does not count; "not implemented"
// makes a program take its way for an old kernel instead, a file, which the
// box's limit on each file's size counts. As today's SAM refuses them.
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

// A sealed memory file that holds the syscall filter's program from its
// start, for an app that may build its own inner box or not. `x86_32` is
// true only for an app whose start program is 32-bit x86, as today's SAM
// decides; on aarch64 it adds nothing.
pub fn syscall_filter(nested_sandboxes: bool, x86_32: bool) -> Result<File, Error> {
    compiled(nested_sandboxes, x86_32, None)
}

// The filter of the unpack box, whatever an app's permissions say: an
// app's without nested sandboxes and 32-bit calls, which also refuses
// REFUSED_WHILE_UNPACKING, and SECOND_PROCESS unless the AppImage unpacks
// `itself`.
pub fn unpack_filter(itself: bool) -> Result<File, Error> {
    compiled(false, false, Some(itself))
}

fn compiled(nested_sandboxes: bool, x86_32: bool, unpack: Option<bool>) -> Result<File, Error> {
    let fail = |e: &dyn fmt::Display| Error::Failed(format!("the syscall filter: {e}"));
    let arch = std::env::consts::ARCH;
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(fail(&format!("SAM's core has no filter for {arch}")));
    }
    let mut filter = rules(ScmpArch::Native, nested_sandboxes, unpack).map_err(|e| fail(&e))?;
    if x86_32 && arch == "x86_64" {
        let more = rules(ScmpArch::X86, nested_sandboxes, None).map_err(|e| fail(&e))?;
        filter.merge(more).map_err(|e| fail(&e))?;
    }
    let mut file = crate::memory_file(c"sam-syscall-filter").map_err(|e| fail(&e))?;
    if !nested_sandboxes {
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
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: fcntl on a descriptor this File owns, with plain numbers.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(fail(&std::io::Error::last_os_error()));
    }
    Ok(file)
}

// The rules for the calls of `arch`, the processor's own (Native) or 32-bit
// x86, with the unpack box's own refusals where `unpack` is Some: all of
// them, or with Some(true), for an AppImage that unpacks itself, all but
// SECOND_PROCESS.
fn rules(
    arch: ScmpArch,
    nested: bool,
    unpack: Option<bool>,
) -> Result<ScmpFilterContext, libseccomp::error::SeccompError> {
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
    for name in REFUSED_WHILE_UNPACKING.iter().filter(|_| unpack.is_some()) {
        f.add_rule(ScmpAction::Errno(libc::ENOSYS), call(name)?)?;
    }
    if unpack == Some(false) {
        for name in SECOND_PROCESS {
            f.add_rule(eperm, call(name)?)?;
        }
        let thread = libc::CLONE_THREAD as u64;
        f.add_rule_conditional(eperm, call(clone)?, &[has(0, thread, 0)])?;
    }
    for request in [libc::TIOCSTI, libc::TIOCLINUX] {
        f.add_rule_conditional(eperm, call(ioctl)?, &[has(1, u32::MAX.into(), request)])?;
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

// How much of Landlock holds in a box, as SAM's helper reports it: all of
// its rules, some (a kernel with an older Landlock) or none (a kernel
// without it); the kernel's Landlock version (0 without it); and whether
// its fence holds (Landlock 6, Linux 6.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Landlock {
    pub held: Held,
    pub version: i32,
    pub fence: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Fully,
    Partly,
    Not,
}

// The helper's report, one line: "landlock full, version 7, fence on".
impl fmt::Display for Landlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = match self.held {
            Held::Fully => "full",
            Held::Partly => "partial",
            Held::Not => "none",
        };
        let fence = if self.fence { "on" } else { "off" };
        write!(
            f,
            "landlock {held}, version {}, fence {fence}",
            self.version
        )
    }
}

// The report from what the landlock crate says of the ruleset and the
// kernel, and nothing else.
pub fn report(ruleset: landlock::RulesetStatus, kernel: landlock::LandlockStatus) -> Landlock {
    use landlock::{LandlockStatus, RulesetStatus};
    let held = match ruleset {
        RulesetStatus::FullyEnforced => Held::Fully,
        RulesetStatus::PartiallyEnforced => Held::Partly,
        RulesetStatus::NotEnforced => Held::Not,
    };
    let version = match kernel {
        LandlockStatus::Available {
            effective_abi,
            kernel_abi,
        } => kernel_abi.unwrap_or(effective_abi as i32),
        _ => 0,
    };
    let fence = held != Held::Not && version >= 6;
    Landlock {
        held,
        version,
        fence,
    }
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
// writable.
pub fn landlock(writable: &[PathBuf]) -> Result<Landlock, Error> {
    use landlock::{path_beneath_rules, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr};
    use landlock::{RulesetCreatedAttr, RulesetError, Scope, ABI};
    let fail = |e: RulesetError| Error::Failed(format!("Landlock: {e}"));
    let opened = |place: &PathBuf| {
        let folder = places::open_plain(place).map(|fd| (fd, AccessFs::from_all(ABI::V5)));
        let any = || places::open_file(place).map(|fd| (fd, AccessFs::from_file(ABI::V5)));
        let (fd, rights) = folder.or_else(|_| any()).map_err(|e| {
            Error::Failed(format!(
                "the writable place {place:?} cannot be opened: {e}"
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
