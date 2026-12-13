//! How much memory an unpacking may use (review S5-1, decision 20, owner's
//! answer to Q1: option A). Two locks, one rule:
//!
//! - **The address-space limit always holds** ([`address_space`]): every
//!   unpacking program gets 8 GiB, or `extraction.max_memory_mb` when that
//!   is higher. It counts each process on its own, and address space is
//!   more than the memory a program uses, so it is only the second lock,
//!   kept so that a cgroup that is missing or ignored never leaves no limit
//!   at all.
//! - **A memory cgroup on top, where the system offers one** ([`Scope`]):
//!   every unpacking program (the tools, SAM's own reader, the AppImage's
//!   own unpacker) starts in a temporary scope of the user's service
//!   manager, `systemd-run --user --scope -p MemoryMax=<limit>
//!   -p MemorySwapMax=0 -p TasksMax=<n>`, with `extraction.max_memory_mb`
//!   as the limit (4 GiB by default). The cgroup counts every process in
//!   it, and the memory files they write.
//!
//! "Offers one" is checked before use, once per limit in a SAM process, by
//! a probe with the same properties ([`scope`]): `systemd-run` can exist
//! and still fail to make a scope (no user service manager, no bus), and
//! its exit code 1 would then read as a failed tool. The probe's scope
//! reads its own cgroup in the kernel's files: the cgroup counts only when
//! `memory.max` shows exactly the limit asked and `memory.swap.max` shows
//! `0` (a missing swap file means no swap accounting, so it does not count
//! either). A wrong or fake manager can therefore make the cgroup not
//! count, never make it count falsely. Any other outcome means no scope:
//! every unpacking then starts without `systemd-run`, under the
//! address-space limit alone, so the exit code SAM reads is always the
//! tool's own (`systemd-run --scope` runs the command in its own place).
//!
//! `systemd-run` finds the user's manager through `XDG_RUNTIME_DIR`. SAM
//! gives it, and only it, `/run/user/<SAM's uid>` when that is a real
//! folder of SAM's user with mode 0700, where logind puts every user
//! manager's sockets; otherwise the value SAM inherited. For a person
//! this changes nothing. For SAM's tests, whose environment points
//! `XDG_RUNTIME_DIR` at a private folder, it is the way to the manager of
//! the test machine (CI or the test VM; tests never run on a desktop).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::normalize::Limits;

/// The least address space an unpacking program gets (decision 20).
pub const ADDRESS_SPACE_FLOOR: u64 = 8 * 1024 * 1024 * 1024;

/// The address space each unpacking program may use: 8 GiB, or the
/// setting when that is higher (Q1's option A). Always on.
pub fn address_space(limits: &Limits) -> u64 {
    limits.max_memory.max(ADDRESS_SPACE_FLOOR)
}

/// How many processes and threads a scope may hold: 64, and four for each
/// processor (`unsquashfs` starts a thread per processor).
pub fn tasks_max() -> u64 {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    64 + 4 * cpus
}

/// The kernel files the probe reads, in its own cgroup. A fixed command of
/// SAM's, with no input from the AppImage.
const PROBE: &str = r#"d="/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)"; cat "$d/memory.max" "$d/memory.swap.max""#;

/// How long the probe may take before it counts as failed.
const PROBE_SECONDS: u64 = 10;

/// A temporary scope of the user's service manager with a memory limit:
/// where the probe confirmed it, every unpacking program starts in one.
#[derive(Debug, Clone)]
pub struct Scope {
    systemd_run: PathBuf,
    runtime_dir: Option<OsString>,
    limit: u64,
    tasks: u64,
}

impl Scope {
    /// A scope started through `systemd_run` with the memory limit `limit`
    /// (bytes) and at most `tasks` processes. `runtime_dir`, when given, is
    /// handed to `systemd-run` alone as `XDG_RUNTIME_DIR` ([`runtime_dir_of`]
    /// says which folder may be); without it, `systemd-run` keeps the value
    /// SAM inherited.
    pub fn new(systemd_run: &Path, limit: u64, tasks: u64, runtime_dir: Option<OsString>) -> Scope {
        Scope {
            systemd_run: systemd_run.to_path_buf(),
            runtime_dir,
            limit,
            tasks,
        }
    }

    /// The memory limit of this scope, in bytes.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// `program` started in a new scope: `systemd-run --user --scope …
    /// -- program`. Its arguments follow.
    pub fn around(&self, program: &Path) -> Command {
        self.command(None, program)
    }

    fn command(&self, unit: Option<&str>, program: &Path) -> Command {
        #[expect(
            clippy::disallowed_methods,
            reason = "way out: systemd-run, a memory cgroup for unpacking"
        )]
        let mut c = Command::new(&self.systemd_run);
        if let Some(d) = &self.runtime_dir {
            c.env("XDG_RUNTIME_DIR", d);
        }
        c.args(["--user", "--scope", "--quiet"]);
        if let Some(u) = unit {
            c.arg(format!("--unit={u}"));
        }
        c.arg("-p")
            .arg(format!("MemoryMax={}", self.limit))
            .args(["-p", "MemorySwapMax=0", "-p"])
            .arg(format!("TasksMax={}", self.tasks))
            .arg("--")
            .arg(program);
        c
    }

    /// Whether a scope with these properties really gets its memory limit:
    /// the probe's own cgroup must show the limit asked and no swap.
    pub fn works(&self) -> bool {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unit = format!(
            "sam-unpack-probe-{}-{}-{}",
            std::process::id(),
            sam_core::util::now(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut c = self.command(Some(&unit), Path::new("/bin/sh"));
        c.args(["-c", PROBE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let Ok(mut child) = c.spawn() else {
            return false;
        };
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if started.elapsed() < Duration::from_secs(PROBE_SECONDS) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        };
        let mut out = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            use std::io::Read;
            let _ = pipe.by_ref().take(4096).read_to_end(&mut out);
        }
        status.success() && counts(&out, self.limit)
    }
}

/// The probe's answer counts only as exactly two lines: the limit asked,
/// then `0` for swap.
fn counts(out: &[u8], limit: u64) -> bool {
    out == format!("{limit}\n0\n").as_bytes()
}

/// `dir` when it is a real folder (not a link) of the user `uid` with mode
/// 0700, as logind makes `/run/user/<uid>`; otherwise nothing, and
/// `systemd-run` keeps the value SAM inherited.
pub fn runtime_dir_of(dir: &Path, uid: u32) -> Option<OsString> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(dir).ok()?;
    (m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700)
        .then(|| dir.as_os_str().to_os_string())
}

/// This user's own runtime folder, `/run/user/<uid>`, where logind puts
/// the user's manager, when it is one ([`runtime_dir_of`]).
fn users_runtime_dir() -> Option<OsString> {
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    runtime_dir_of(&Path::new("/run/user").join(me.to_string()), me)
}

/// The scope every unpacking program with these limits starts in, where
/// the system offers one; `None` means the address-space limit alone. The
/// probe runs at the first unpacking with each limit in a SAM process, and
/// its answer holds for the rest of it. A memory limit of 0 asks for no
/// cgroup.
pub fn scope(limits: &Limits) -> Option<Scope> {
    if limits.max_memory == 0 {
        return None;
    }
    static SEEN: Mutex<Vec<(u64, Option<Scope>)>> = Mutex::new(Vec::new());
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, s)) = seen.iter().find(|(l, _)| *l == limits.max_memory) {
        return s.clone();
    }
    let s = sam_core::util::which("systemd-run")
        .map(|p| Scope::new(&p, limits.max_memory, tasks_max(), users_runtime_dir()))
        .filter(Scope::works);
    seen.push((limits.max_memory, s.clone()));
    s
}

/// Which memory limit holds for an unpacking with these limits, in words,
/// and whether it is a cgroup (for `doctor`).
pub fn describe(limits: &Limits) -> (bool, String) {
    let space = sam_core::util::human_size(address_space(limits));
    match scope(limits) {
        Some(s) => (
            true,
            sam_core::i18n::trf(
                "a memory cgroup of {cgroup} for each unpacking (systemd-run), and an address space of {space} for each of its programs",
                &[
                    ("cgroup", &sam_core::util::human_size(s.limit())),
                    ("space", &space),
                ],
            ),
        ),
        None => (
            false,
            sam_core::i18n::trf(
                "an address space of {space} for each unpacking program only: systemd-run could not give a scope a memory limit here",
                &[("space", &space)],
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn stand_in(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// The probe counts a cgroup only for exactly the limit asked and then
    /// `0` for swap. Stand-ins for `systemd-run` answer in every other way
    /// a manager or kernel could: the cgroup's `max`, another number,
    /// nothing, the right limit with swap allowed, the right limit with no
    /// swap line (no swap accounting), and the right answer with a failed
    /// exit. None counts. The exact answer does, which shows the stand-ins
    /// reach the probe.
    #[test]
    fn a_probe_with_the_wrong_limit_counts_no_cgroup() {
        let d = tempfile::tempdir().unwrap();
        let limit = 134_217_728;
        let verdict = |name: &str, body: &str| {
            Scope::new(&stand_in(d.path(), name, body), limit, 70, None).works()
        };
        for (name, body) in [
            ("max", "printf 'max\\n0\\n'"),
            ("other", "printf '268435456\\n0\\n'"),
            ("nothing", "exit 0"),
            ("swap", "printf '134217728\\n1048576\\n'"),
            ("no-swap-line", "printf '134217728\\n'"),
            ("failed", "printf '134217728\\n0\\n'; exit 1"),
        ] {
            assert!(!verdict(name, body), "{name}: counted as a cgroup");
        }
        assert!(
            verdict("right", "printf '134217728\\n0\\n'"),
            "the exact answer did not count"
        );
    }

    /// `systemd-run`, and only it, gets this user's own runtime folder,
    /// whatever `XDG_RUNTIME_DIR` SAM inherited (SAM's tests point it at a
    /// private folder): a real folder of this user with mode 0700. A
    /// missing folder, a link to a good one, one with another mode, and
    /// another user's leave the inherited value: the command then sets
    /// none. A folder of the test's own stands in for `/run/user/<uid>`,
    /// and another user id for its owner.
    #[test]
    fn systemd_run_gets_the_users_own_runtime_folder() {
        let d = tempfile::tempdir().unwrap();
        let own = d.path().join("own");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();
        let open = d.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        let link = d.path().join("link");
        symlink(&own, &link).unwrap();
        // SAFETY: getuid has no preconditions and cannot fail.
        let me = unsafe { libc::getuid() };
        let given = |dir: &Path, uid: u32| {
            let c = Scope::new(
                Path::new("/usr/bin/systemd-run"),
                1 << 30,
                70,
                runtime_dir_of(dir, uid),
            )
            .around(Path::new("/bin/true"));
            c.get_envs()
                .find(|(k, _)| *k == "XDG_RUNTIME_DIR")
                .map(|(_, v)| v.map(|v| v.to_os_string()))
        };
        assert_eq!(given(&own, me), Some(Some(own.clone().into_os_string())));
        for (other, uid) in [
            (&d.path().join("missing"), me),
            (&link, me),
            (&open, me),
            (&own, me.wrapping_add(1)),
        ] {
            assert_eq!(given(other, uid), None, "{} of {uid}", other.display());
        }
    }
}
