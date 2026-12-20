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
//! The probe's answer says which part failed ([`verdict`]), for `doctor`
//! and the unpacking's log.
//!
//! `systemd-run` finds the user's manager through `XDG_RUNTIME_DIR`. SAM
//! sets it on the `systemd-run` command to `/run/user/<SAM's uid>` when
//! that is a real folder of SAM's user with mode 0700, where logind puts
//! every user manager's sockets; otherwise `systemd-run` keeps the value
//! SAM inherited. With `--scope` the program inherits `systemd-run`'s
//! environment, so it sees that value too: both unpack sandboxes clear the
//! environment, but a tool SAM runs without a sandbox (where none can be
//! built) sees it. For a person this changes nothing, since logind's folder
//! is the one the session has. For SAM's tests, whose environment points
//! `XDG_RUNTIME_DIR` at a private folder, it is the way to the manager of
//! the test machine (CI or the test VM; tests never run on a desktop).
//!
//! Every scope is named `sam-unpack-…` (the probe's `sam-unpack-probe-…`),
//! so `systemctl --user` shows which are SAM's, and a drop-in folder for
//! that prefix applies to the probe and the real runs alike.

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

/// The only folders the probe's shell looks in for `sed` and `cat`: SAM's
/// own `PATH` may start with a folder an app can write (`~/.local/bin`),
/// and the probe runs outside any sandbox.
const PROBE_PATH: &str = "/usr/bin:/bin";

/// Where logind puts each user's runtime folder, `<RUN_USER>/<uid>`.
const RUN_USER: &str = "/run/user";

/// A fresh scope name: `sam-unpack-<kind><pid>-<seconds>-<n>`.
fn unit_name(kind: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "sam-unpack-{kind}{}-{}-{}",
        std::process::id(),
        sam_core::util::now(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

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
    /// set as `XDG_RUNTIME_DIR` on the `systemd-run` command, and so reaches
    /// the program too ([`runtime_dir_of`] says which folder may be);
    /// without it, `systemd-run` keeps the value SAM inherited.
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

    /// `program` started in a new scope, `sam-unpack-…`: `systemd-run
    /// --user --scope … -- program`. Its arguments follow. It dies with
    /// SAM, from before `systemd-run` sets up the scope
    /// ([`crate::extract::die_with_sam`]).
    pub fn around(&self, program: &Path) -> Command {
        self.command(&unit_name(""), program)
    }

    fn command(&self, unit: &str, program: &Path) -> Command {
        #[expect(
            clippy::disallowed_methods,
            reason = "way out: systemd-run, a memory cgroup for unpacking"
        )]
        let mut c = Command::new(&self.systemd_run);
        // `systemd-run` is the first program of a scoped unpacking and of
        // the probe; it runs its program in its own process, which keeps
        // the death signal.
        crate::extract::die_with_sam(&mut c);
        if let Some(d) = &self.runtime_dir {
            c.env("XDG_RUNTIME_DIR", d);
        }
        c.args(["--user", "--scope", "--quiet"])
            .arg(format!("--unit={unit}"));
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
    /// Otherwise, which part failed, in words for `doctor` and the log.
    pub fn check(&self) -> Result<(), String> {
        use sam_core::i18n::trf;
        let mut c = self.command(&unit_name("probe-"), Path::new("/bin/sh"));
        c.args(["-c", PROBE])
            .env("PATH", PROBE_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| {
            trf(
                "systemd-run could not be started: {error}",
                &[("error", &e)],
            )
        })?;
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
                    return Err(trf(
                        "systemd-run did not finish within {seconds} seconds",
                        &[("seconds", &PROBE_SECONDS)],
                    ));
                }
            }
        };
        let out = first_bytes(child.stdout.take());
        let err = first_bytes(child.stderr.take());
        if !status.success() {
            let first = String::from_utf8_lossy(&err)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|l| sam_core::util::display_safe(l, 200));
            return Err(match first {
                Some(message) => trf(
                    "systemd-run ended with {status}: {message}",
                    &[("status", &status), ("message", &message)],
                ),
                None => trf("systemd-run ended with {status}", &[("status", &status)]),
            });
        }
        if counts(&out, self.limit) {
            return Ok(());
        }
        let answer = String::from_utf8_lossy(&out)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        Err(trf(
            "the scope's own cgroup shows “{answer}” in memory.max and memory.swap.max, not “{expected}”",
            &[
                ("answer", &sam_core::util::display_safe(&answer, 80)),
                ("expected", &format!("{} 0", self.limit)),
            ],
        ))
    }
}

/// The first 4 KiB of a finished probe's output.
fn first_bytes(pipe: Option<impl std::io::Read>) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    if let Some(pipe) = pipe {
        let _ = pipe.take(4096).read_to_end(&mut out);
    }
    out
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

/// The runtime folder of the user `uid` under `base` (`/run/user` outside
/// tests), when it is one ([`runtime_dir_of`]).
fn runtime_dir_in(base: &Path, uid: u32) -> Option<OsString> {
    runtime_dir_of(&base.join(uid.to_string()), uid)
}

/// This user's own runtime folder, `/run/user/<uid>`, where logind puts
/// the user's manager, when it is one ([`runtime_dir_of`]).
fn users_runtime_dir() -> Option<OsString> {
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    runtime_dir_in(Path::new(RUN_USER), me)
}

/// The scope every unpacking program with these limits starts in, where
/// the system offers one; `None` means the address-space limit alone
/// ([`verdict`] says why).
pub fn scope(limits: &Limits) -> Option<Scope> {
    verdict(limits).ok()
}

/// The scope every unpacking program with these limits starts in, or, where
/// there is none, why, in words. The probe runs at the first unpacking with
/// each limit in a SAM process, and its answer holds for the rest of it. A
/// memory limit of 0 asks for no cgroup.
pub fn verdict(limits: &Limits) -> Result<Scope, String> {
    if limits.max_memory == 0 {
        return Err(sam_core::i18n::tr(
            "extraction.max_memory_mb is 0, which asks for no memory cgroup",
        ));
    }
    type Seen = Vec<(u64, Result<Scope, String>)>;
    static SEEN: Mutex<Seen> = Mutex::new(Vec::new());
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, s)) = seen.iter().find(|(l, _)| *l == limits.max_memory) {
        return s.clone();
    }
    let s = sam_core::util::which("systemd-run")
        .ok_or_else(|| sam_core::i18n::tr("systemd-run is not installed"))
        .map(|p| Scope::new(&p, limits.max_memory, tasks_max(), users_runtime_dir()))
        .and_then(|s| s.check().map(|()| s));
    seen.push((limits.max_memory, s.clone()));
    s
}

/// Which memory limit holds for an unpacking with these limits, in words,
/// and whether it is a cgroup (for `doctor`). Without one, the words say
/// which part failed.
pub fn describe(limits: &Limits) -> (bool, String) {
    let space = sam_core::util::human_size(address_space(limits));
    match verdict(limits) {
        Ok(s) => (
            true,
            sam_core::i18n::trf(
                "a memory cgroup of {cgroup} for each unpacking (systemd-run), and an address space of {space} for each of its programs",
                &[
                    ("cgroup", &sam_core::util::human_size(s.limit())),
                    ("space", &space),
                ],
            ),
        ),
        Err(why) => (
            false,
            sam_core::i18n::trf(
                "an address space of {space} for each unpacking program only, and no memory cgroup: {reason}",
                &[("space", &space), ("reason", &why)],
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
    /// exit. None counts, and each answer names the part that failed. The
    /// exact answer does count, which shows the stand-ins reach the probe;
    /// it is given only to a probe whose `PATH` holds the system's folders
    /// alone, so `sed` and `cat` come from there and never from a folder an
    /// app can write.
    #[test]
    fn a_probe_with_the_wrong_limit_counts_no_cgroup() {
        let d = tempfile::tempdir().unwrap();
        let limit = 134_217_728;
        let verdict = |name: &str, body: &str| {
            Scope::new(&stand_in(d.path(), name, body), limit, 70, None).check()
        };
        let shown = "in memory.max and memory.swap.max";
        for (name, body, why) in [
            ("max", "printf 'max\\n0\\n'", "“max 0”"),
            ("other", "printf '268435456\\n0\\n'", "“268435456 0”"),
            ("nothing", "exit 0", "“”"),
            ("swap", "printf '134217728\\n1048576\\n'", "“134217728 1048576”"),
            ("no-swap-line", "printf '134217728\\n'", "“134217728”"),
            (
                "failed",
                "printf '134217728\\n0\\n'; echo 'Failed to connect to bus: No medium found' >&2; exit 1",
                "Failed to connect to bus: No medium found",
            ),
        ] {
            let e = verdict(name, body).expect_err(name);
            assert!(e.contains(why), "{name}: {e}");
            assert_eq!(e.contains(shown), name != "failed", "{name}: {e}");
        }
        verdict(
            "right",
            "[ \"$PATH\" = /usr/bin:/bin ] && printf '134217728\\n0\\n'",
        )
        .unwrap_or_else(|e| panic!("the exact answer did not count: {e}"));
    }

    /// Every scope of an unpacking program is named `sam-unpack-…`, as the
    /// probe's is `sam-unpack-probe-…`: `systemctl --user` shows which are
    /// SAM's, and a drop-in for that prefix in the user's systemd
    /// configuration reaches the probe and the real runs alike. Two scopes
    /// never share a name.
    #[test]
    fn every_unpacking_scope_carries_sams_name() {
        let s = Scope::new(Path::new("/usr/bin/systemd-run"), 1 << 30, 70, None);
        let unit = |c: Command| {
            c.get_args()
                .filter_map(|a| a.to_str()?.strip_prefix("--unit=").map(str::to_string))
                .collect::<Vec<_>>()
        };
        let a = unit(s.around(Path::new("/bin/true")));
        let b = unit(s.around(Path::new("/bin/true")));
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].starts_with("sam-unpack-"), "{a:?}");
        assert!(!a[0].starts_with("sam-unpack-probe-"), "{a:?}");
        assert_ne!(a, b);
        let probe = unit(s.command(&unit_name("probe-"), Path::new("/bin/sh")));
        assert!(probe[0].starts_with("sam-unpack-probe-"), "{probe:?}");
    }

    /// The `systemd-run` command gets this user's own runtime folder,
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
        // Each case names its folder and whose user id it is given, never
        // the number itself.
        for (other, uid, whose) in [
            (&d.path().join("missing"), me, "this user"),
            (&link, me, "this user"),
            (&open, me, "this user"),
            (&own, me.wrapping_add(1), "another user"),
        ] {
            assert_eq!(given(other, uid), None, "{} for {whose}", other.display());
        }

        // The folder is looked up as `<base>/<uid>`, for this process's
        // own user (read here from the kernel's view of the process), under
        // `/run/user`.
        let base = d.path().join("run-user");
        let mine = base.join(me.to_string());
        fs::create_dir_all(&mine).unwrap();
        fs::set_permissions(&mine, fs::Permissions::from_mode(0o700)).unwrap();
        // These checks name their case, not the folders, which hold the uid.
        assert!(
            runtime_dir_in(&base, me) == Some(mine.into_os_string()),
            "the user's own folder under the base was not found"
        );
        assert!(
            runtime_dir_in(&base, me.wrapping_add(1)).is_none(),
            "another user's folder was given to this user"
        );
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let real_uid: u32 = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|u| u.parse().ok())
            .unwrap();
        assert_eq!(RUN_USER, "/run/user");
        assert!(
            users_runtime_dir()
                == runtime_dir_of(&Path::new(RUN_USER).join(real_uid.to_string()), real_uid),
            "the runtime folder is not /run/user/ joined with this process's own user id"
        );
    }
}
