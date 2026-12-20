//! The environment of SAM's tests: the computer without the person's
//! desktop session, a runtime folder of the test's own, and private
//! services (a session bus without services, an SSH agent) instead of the
//! person's. Only tests use this module (TEST_ONLY in scripts/contract-map.py),
//! so the programs it starts are not SAM's outside assumptions.

/// The computer as a test that starts sandboxes should see it: without the
/// person's desktop session (display, session bus, sound, SSH agent), so the
/// run is the same on a desktop as on CI and never reaches the real
/// compositor or bus. Inside SAM's own test session (tests/gui/session.sh
/// sets SAM_TEST_SESSION=1) that session's display and bus are kept: they
/// are the test's own.
pub fn test_host(host: sam_core::HostInfo) -> sam_core::HostInfo {
    if std::env::var("SAM_TEST_SESSION").as_deref() == Ok("1") {
        host
    } else {
        host.without_desktop()
    }
}

/// The person's desktop session in the environment: dropped by
/// [`isolate_command`] and [`isolate_this_process`].
const DESKTOP_VARS: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "PULSE_SERVER",
    "PIPEWIRE_REMOTE",
];

/// The runtime folder for a test rooted at `root` (see `Paths::rooted`),
/// created private, as a runtime folder must be.
fn test_runtime(root: &std::path::Path) -> std::path::PathBuf {
    let run = sam_core::Paths::rooted(root)
        .runtime_root
        .unwrap_or_else(|| root.join("run"));
    let _ = std::fs::create_dir_all(&run);
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700));
    }
    run
}

/// A SAM program started by a test runs the same on every computer: the
/// runtime folder of `Paths::rooted(root)` (SAM_RUNTIME_DIR), no desktop
/// session of the person (kept inside SAM's own test session, see
/// [`test_host`]), English messages.
pub fn isolate_command(cmd: &mut std::process::Command, root: &std::path::Path) {
    if std::env::var("SAM_TEST_SESSION").as_deref() != Ok("1") {
        for v in DESKTOP_VARS {
            cmd.env_remove(v);
        }
        cmd.env("XDG_RUNTIME_DIR", test_runtime(root));
    }
    // The program finds its launches where `Paths::rooted(root)` does.
    cmd.env("SAM_RUNTIME_DIR", test_runtime(root));
    cmd.env("LC_ALL", "C").env_remove("LANGUAGE");
}

/// [`isolate_command`] for the test process itself, for tests that call
/// SAM's functions directly. Changes the environment: only for a test file
/// with a single test, before anything else runs.
pub fn isolate_this_process(root: &std::path::Path) {
    if std::env::var("SAM_TEST_SESSION").as_deref() != Ok("1") {
        for v in DESKTOP_VARS {
            std::env::remove_var(v);
        }
        std::env::set_var("XDG_RUNTIME_DIR", test_runtime(root));
    }
    std::env::set_var("SAM_RUNTIME_DIR", test_runtime(root));
    std::env::set_var("LC_ALL", "C");
    std::env::remove_var("LANGUAGE");
}

/// A session bus without any services and an SSH agent, started for one
/// test and ended with it. Tests use them instead of the person's own, so
/// their bus and agent sections run on every computer, CI included.
pub struct PrivateServices {
    bus: Option<(String, std::path::PathBuf)>,
    agent: Option<std::path::PathBuf>,
    children: Vec<std::process::Child>,
}

impl PrivateServices {
    /// Starts what is installed here (dbus-daemon, ssh-agent), below the
    /// runtime folder of `Paths::rooted(root)` (short socket paths).
    pub fn start(root: &std::path::Path) -> Self {
        use std::process::Stdio;
        let dir = test_runtime(root).join("services");
        let _ = std::fs::create_dir_all(&dir);
        let mut me = PrivateServices {
            bus: None,
            agent: None,
            children: Vec::new(),
        };
        if sam_core::util::which("dbus-daemon").is_some() {
            let socket = dir.join("bus");
            let conf = dir.join("bus.conf");
            let _ = std::fs::write(
                &conf,
                format!(
                    "<busconfig><type>session</type><listen>unix:path={}</listen>\
                     <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                     <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                    socket.display()
                ),
            );
            if let Ok(mut child) = spawn_service("dbus-daemon", &dir, |c| {
                c.arg(format!("--config-file={}", conf.display()))
                    .args(["--nofork", "--print-address=1"])
                    .stdout(Stdio::piped());
            }) {
                let mut address = String::new();
                if let Some(out) = child.stdout.take() {
                    let _ = std::io::BufRead::read_line(
                        &mut std::io::BufReader::new(out),
                        &mut address,
                    );
                }
                if !address.trim().is_empty() {
                    me.bus = Some((address.trim().to_string(), socket));
                }
                me.children.push(child);
            }
        }
        if sam_core::util::which("ssh-agent").is_some() {
            let socket = dir.join("agent");
            if let Ok(child) = spawn_service("ssh-agent", &dir, |c| {
                c.arg("-D")
                    .arg("-a")
                    .arg(&socket)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
            }) {
                me.children.push(child);
                let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !socket.exists() && std::time::Instant::now() < end {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                if socket.exists() {
                    me.agent = Some(socket);
                }
            }
        }
        me
    }

    /// The private session bus's address, if dbus-daemon is installed.
    pub fn bus_address(&self) -> Option<&str> {
        self.bus.as_ref().map(|(a, _)| a.as_str())
    }

    /// `host` with these as its session bus and SSH agent; the process's
    /// SSH_AUTH_SOCK points at this agent (or is removed). Changes the
    /// environment: only for a test file with a single test.
    pub fn apply_to_this_process(&self, mut host: sam_core::HostInfo) -> sam_core::HostInfo {
        if let Some((address, socket)) = &self.bus {
            host.sockets.dbus_session_address = Some(address.clone());
            host.sockets.dbus_session = Some(socket.clone());
        }
        host.sockets.ssh_agent = self.agent.clone();
        match &self.agent {
            Some(a) => std::env::set_var("SSH_AUTH_SOCK", a),
            None => std::env::remove_var("SSH_AUTH_SOCK"),
        }
        host
    }
}

/// A session bus of a test's own, set up by the configuration file
/// `config`, for a test that needs service files or a policy of its own
/// (others use [`PrivateServices`]): dbus-daemon from a copy beside
/// `config` ([`spawn_service`]), so it ends with the test process however
/// that ends. `setup` adds the test's own arguments and pipes. Start it on
/// the thread that uses it: it ends when that thread ends (the kernel ties
/// the end-with-the-parent signal to the starting thread).
pub fn private_bus(
    config: &std::path::Path,
    setup: impl Fn(&mut std::process::Command),
) -> std::io::Result<std::process::Child> {
    let dir = config.parent().unwrap_or(std::path::Path::new("."));
    spawn_service("dbus-daemon", dir, |c| {
        c.arg(format!("--config-file={}", config.display()))
            .arg("--nofork");
        setup(c);
    })
}

/// The command for a Python stand-in a test leaves running (a host program
/// that owns bus names): `python3`, which ends with the test ([`service`]).
/// Only Python: this module is part of SAM's library, and a general
/// "start any program" here would be a way out the network-use list does
/// not see (crates/sam-jail-cli/tests/network_use.rs). Start it on the
/// thread that uses it: it ends when that thread ends.
pub fn python_stand_in() -> std::process::Command {
    service("python3")
}

/// Starts the private service `name` (see [`service`]) from a copy of its
/// own in `dir` ([`plain_program`]), set up by `setup`, and removes the
/// copy once it runs (the running service keeps its file). A copy another
/// thread's new process still holds open for writing for a moment (busy,
/// ETXTBSY) is tried again. When no copy can be made or started (a folder
/// that runs no programs), the installed program is started instead, which
/// may then outlive a killed test as before, and a line on standard error
/// says so.
fn spawn_service(
    name: &str,
    dir: &std::path::Path,
    setup: impl Fn(&mut std::process::Command),
) -> std::io::Result<std::process::Child> {
    let mut why = String::from("no copy could be made");
    if let Some(copy) = plain_program(name, dir) {
        let mut tries = 0;
        let started = loop {
            let mut c = service(&copy);
            setup(&mut c);
            match c.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => break other,
            }
        };
        if let Some(own) = copy.parent() {
            let _ = std::fs::remove_dir_all(own);
        }
        match started {
            Ok(child) => return Ok(child),
            Err(e) => why = format!("its copy did not start: {e}"),
        }
    }
    let installed = sam_core::util::which(name).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{name} is not installed"),
        )
    })?;
    sam_core::errln!(
        "testenv: {name} runs as installed ({}), {why}; it may outlive a killed test",
        installed.display()
    );
    let mut c = service(installed);
    setup(&mut c);
    c.spawn()
}

/// A copy of the installed `name` in a new folder of its own in `dir`: the
/// same program as a plain file of the test's own. The kernel drops the
/// end-with-the-parent signal (`service`) when a program starts with other
/// rights, and a copy has none of the installed file's: no set-user-ID or
/// set-group-ID bit (Ubuntu's ssh-agent is set-group-ID, `_ssh`), no file
/// capabilities, and no SELinux label or AppArmor profile tied to the
/// installed file that moves the program into a domain of its own. On
/// Fedora and openSUSE `/usr/bin/dbus-daemon` runs as `unconfined_dbusd_t`
/// and outlived its test, while the copy (labelled like the test's folder)
/// stays in the test's domain (2026-12-19, both test VMs). Each call gets
/// its own folder, so starts at the same time never share a file. `None`
/// when `name` is not installed or no copy can be made.
fn plain_program(name: &str, dir: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    static COPIES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let installed = sam_core::util::which(name)?;
    let n = COPIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let own = dir.join(format!(".copy-{}-{n}", std::process::id()));
    // A folder of this name is left over from an earlier process that had
    // the same number.
    let _ = std::fs::remove_dir_all(&own);
    let copy = own.join(name);
    let made = std::fs::create_dir(&own).is_ok()
        && std::fs::copy(&installed, &copy).is_ok()
        && std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).is_ok();
    if made {
        Some(copy)
    } else {
        let _ = std::fs::remove_dir_all(&own);
        None
    }
}

/// A private service's command: the service ends with the test process
/// however that ends (killed, a closed output pipe, an abort), when no
/// `Drop` runs, and it inherits no descriptor above the standard three.
/// On 2026-11-23 a dbus-daemon and an ssh-agent that outlived their test
/// held a build slot's lock for 5.5 hours.
fn service(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    use std::os::unix::process::CommandExt;
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a program a test starts"
    )]
    let mut c = std::process::Command::new(program);
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };
    // SAFETY: runs between fork and exec and calls only prctl, getppid,
    // syscall(close_range), fcntl and _exit, which are async-signal-safe.
    unsafe {
        c.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            // The test process may have ended before prctl took effect.
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            let (nr, flags) = (libc::SYS_close_range, libc::CLOSE_RANGE_CLOEXEC);
            #[expect(clippy::disallowed_methods, reason = "way out: a syscall, close_range")]
            let marked = libc::syscall(nr, 3u32, u32::MAX, flags);
            if marked != 0 {
                // Before Linux 5.11: one by one.
                for fd in 3..65536 {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                }
            }
            Ok(())
        });
    }
    c
}

impl Drop for PrivateServices {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{plain_program, PrivateServices};
    use std::fs;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    const NAME: &str =
        "testenv::tests::private_services_end_with_the_test_process_that_started_them";
    const CHILD: &str = "SAM_TEST_SERVICES_HOLDER";

    /// Gone, a zombie, or a dead process being collected, from its
    /// `/proc/PID/stat` (see `read_ended`).
    fn ended(pid: u32) -> bool {
        read_ended(pid, std::fs::read_to_string(format!("/proc/{pid}/stat")))
    }

    /// The reading of a service's `/proc/PID/stat`: only a missing entry
    /// (ENOENT, ESRCH) counts as gone. Any other error fails the test, so
    /// a passing read error (too many open files, no memory) never counts
    /// as an ended service.
    fn read_ended(pid: u32, read: std::io::Result<String>) -> bool {
        match read {
            Ok(s) => stat_ended(&s),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                true
            }
            Err(e) => panic!("the state of service {pid} could not be read: {e}"),
        }
    }

    /// Only a missing `/proc` entry counts as a service gone: another error
    /// reading it fails the test instead of passing it.
    #[test]
    fn only_a_missing_proc_entry_counts_as_a_service_gone() {
        use std::io::Error;
        assert!(read_ended(42, Err(Error::from_raw_os_error(libc::ENOENT))));
        assert!(read_ended(42, Err(Error::from_raw_os_error(libc::ESRCH))));
        assert!(!read_ended(42, Ok("42 (ssh-agent) S 1 42 42 0".into())));
        for errno in [libc::EMFILE, libc::ENOMEM, libc::EACCES] {
            let read =
                std::panic::catch_unwind(|| read_ended(42, Err(Error::from_raw_os_error(errno))));
            assert!(read.is_err(), "error {errno} counted as an ended service");
        }
    }

    /// Whether a `/proc/PID/stat` text names an ended process: a zombie
    /// (`Z`), or a dead one (`X`) in the short moment while its parent
    /// collects it (and `x`, which proc(5) lists for Linux 2.6.33 to 3.13).
    /// The state follows the last `)`, since the program's name may hold
    /// one.
    fn stat_ended(stat: &str) -> bool {
        stat.rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with(['Z', 'X', 'x']))
    }

    /// A service counts as ended once it is a zombie or a dead process
    /// being collected, not while it runs or sleeps, and a program name
    /// with brackets and spaces does not hide its state.
    #[test]
    fn a_dead_or_zombie_service_counts_as_ended() {
        for (stat, want) in [
            ("42 (dbus-daemon) Z 1 42 42 0", true),
            ("42 (dbus-daemon) X 1 42 42 0", true),
            ("42 (ssh-agent) x 1 42 42 0", true),
            ("42 (ssh-agent) S 1 42 42 0", false),
            ("42 (dbus-daemon) R 1 42 42 0", false),
            ("42 (a) Z (b)) S 1 42 42 0", false),
            ("42 (a) S (b)) Z 1 42 42 0", true),
            ("", false),
        ] {
            assert_eq!(stat_ended(stat), want, "{stat:?}");
        }
    }

    /// A private service runs from a plain copy of its own, also when the
    /// installed program has no set-ID bit: the installed file's label could
    /// move it into an SELinux domain of its own, which drops its
    /// end-with-the-test signal (Fedora's and openSUSE's dbus-daemon,
    /// 2026-12-19). The copy is the same program as a plain file, each
    /// start gets its own, and none is left once the service runs.
    #[test]
    fn a_private_service_runs_from_a_plain_copy_removed_once_it_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let installed = sam_core::util::which("sh").expect("sh is installed");
        let (a, b) = (
            plain_program("sh", dir.path()).unwrap(),
            plain_program("sh", dir.path()).unwrap(),
        );
        assert_ne!(a, b, "each start has a copy of its own");
        for p in [&a, &b] {
            assert!(
                p.starts_with(dir.path()),
                "{p:?} is a copy in the test's folder"
            );
            assert_eq!(
                p.file_name(),
                installed.file_name(),
                "the copy keeps its name"
            );
            let md = fs::symlink_metadata(p).unwrap();
            assert!(md.file_type().is_file(), "a plain file, not a link");
            assert_eq!(md.permissions().mode() & 0o7777, 0o755);
            assert_eq!(fs::read(p).unwrap(), fs::read(&installed).unwrap());
            fs::remove_dir_all(p.parent().unwrap()).unwrap();
        }
        // The started program is the copy, and the copy is gone once it
        // runs. (The shell waits on its input, so its program is read while
        // it still runs.)
        let mut child = super::spawn_service("sh", dir.path(), |c| {
            c.args(["-c", "read _ || :"])
                .stdin(std::process::Stdio::piped());
        })
        .unwrap();
        let ran = fs::read_link(format!("/proc/{}/exe", child.id()));
        drop(child.stdin.take());
        let ended = child.wait().unwrap();
        let ran = ran.unwrap();
        assert!(ended.success(), "the service ended with {ended}");
        // (The kernel names the program by its real path.)
        let real = fs::canonicalize(dir.path()).unwrap();
        assert!(
            ran.starts_with(&real),
            "the service ran {ran:?}, not a copy in {real:?}"
        );
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert!(left.is_empty(), "copies left behind: {left:?}");
    }

    /// TEST-LEAK (2026-11-23): a test process killed while it holds private
    /// services takes them along, and they never held one of its
    /// descriptors: a pipe the test process inherited reaches its end
    /// once the test process is gone, and both services have ended, and so
    /// has a bus of the test's own configuration ([`super::private_bus`]).
    /// (A service that outlived its test held a build lock for hours.)
    #[test]
    fn private_services_end_with_the_test_process_that_started_them() {
        if let Some(dir) = std::env::var_os(CHILD) {
            let services = PrivateServices::start(std::path::Path::new(&dir));
            // A bus of the test's own configuration ([`super::private_bus`]),
            // in the services' folder.
            let folder = super::test_runtime(std::path::Path::new(&dir)).join("services");
            let (conf, socket) = (folder.join("own-bus.conf"), folder.join("own-bus"));
            fs::write(
                &conf,
                format!(
                    "<busconfig><type>session</type><listen>unix:path={}</listen>\
                     <policy context=\"default\"><allow send_destination=\"*\"/>\
                     <allow own=\"*\"/></policy></busconfig>",
                    socket.display()
                ),
            )
            .unwrap();
            let own = super::private_bus(&conf, |c| {
                c.stdout(std::process::Stdio::null());
            });
            let end = Instant::now() + Duration::from_secs(10);
            while own.is_ok() && !socket.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            let own_state = match &own {
                Ok(_) if socket.exists() => "true".to_string(),
                Ok(_) => "no socket".to_string(),
                Err(e) => format!("not started ({e})"),
            };
            let own = own.ok();
            let mut pids: Vec<String> = services
                .children
                .iter()
                .map(|c| c.id().to_string())
                .collect();
            pids.extend(own.as_ref().map(|c| c.id().to_string()));
            sam_core::outln!(
                "pids: {}; bus: {}; agent: {}; own bus: {}",
                pids.join(" "),
                services.bus.is_some(),
                services.agent.is_some(),
                own_state
            );
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if sam_core::util::which("dbus-daemon").is_none()
            || sam_core::util::which("ssh-agent").is_none()
        {
            crate::contracts::skip("dbus-daemon and ssh-agent are needed")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let root = tempfile::tempdir().unwrap();
        // A pipe whose write end the test process inherits, as it inherits
        // a build lock (only it: other tests here start programs too).
        let mut ends = [0; 2];
        // SAFETY: pipe2 writes two descriptors into the array.
        let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(made, 0);
        // SAFETY: both descriptors were just made and belong to this test.
        let (read, write) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let inherited = write.as_raw_fd();
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap());
        holder
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, root.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        // SAFETY: getpid has no preconditions.
        let parent = unsafe { libc::getpid() };
        // SAFETY: between fork and exec only prctl, getppid, _exit and
        // dup2, which are async-signal-safe; the copy has no close-on-exec
        // mark. Or only fcntl, also async-signal-safe: when the pipe
        // already is 10, dup2 changes nothing and leaves its mark, so then
        // only the mark is cleared. The holder ends with this test, so a
        // test killed alone does not leave the holder and its services.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut holder, move || {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                if inherited == 10 {
                    if libc::fcntl(inherited, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    return Ok(());
                }
                if libc::dup2(inherited, 10) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // Ended however this test ends, a failed assertion too.
        struct Holder(std::process::Child);
        impl Drop for Holder {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut holder = Holder(holder.spawn().unwrap());
        // From now on only the holder holds the write end.
        drop(write);
        let out = holder.0.stdout.take().unwrap();
        // The holder's line with the services' numbers, within a minute.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for l in std::io::BufRead::lines(std::io::BufReader::new(out)).map_while(Result::ok) {
                // After the test harness's "test NAME ... " on the same line.
                if let Some((_, rest)) = l.split_once("pids: ") {
                    let _ = tx.send(rest.to_string());
                    return;
                }
            }
        });
        let line = rx
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("the holder never said which services it started"));
        // Both services serve (a bus address, an agent socket): a service
        // that died at its start would otherwise count as ended below.
        let (numbers, served) = line.split_once("; ").unwrap_or((&line, ""));
        assert_eq!(
            served, "bus: true; agent: true; own bus: true",
            "the three services serve: {line:?}"
        );
        let pids: Vec<u32> = numbers
            .split_whitespace()
            .map(|p| p.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), 3, "the three services started: {line:?}");
        // While they run, neither holds the pipe the holder inherited.
        let pipe = {
            use std::os::unix::fs::MetadataExt;
            let ino = fs::metadata(format!("/proc/self/fd/{}", read.as_raw_fd()))
                .unwrap()
                .ino();
            format!("pipe:[{ino}]")
        };
        // The holder really has the pipe at 10; else nothing here tests
        // that the services leave it alone.
        let at_ten = fs::read_link(format!("/proc/{}/fd/10", holder.0.id()))
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        assert_eq!(at_ten, pipe, "the holder has the test's pipe at 10");
        // (ssh-agent hides its descriptors from everyone: it makes itself
        // non-dumpable. dbus-daemon shows them.)
        let mut looked = 0;
        for p in &pids {
            let Ok(fds) = fs::read_dir(format!("/proc/{p}/fd")) else {
                continue;
            };
            let held: Vec<String> = fds
                .flatten()
                .filter_map(|e| fs::read_link(e.path()).ok())
                .map(|t| t.display().to_string())
                .collect();
            assert!(!held.contains(&pipe), "service {p} holds {pipe}: {held:?}");
            looked += 1;
        }
        assert!(looked > 0, "at least one service shows its descriptors");
        // Both still run before the test process ends, and each one whose
        // program can be seen runs from its copy in the services' folder
        // (ssh-agent hides it too; dbus-daemon shows it).
        for p in &pids {
            assert!(
                !ended(*p),
                "service {p} ended before the test process: {line:?}"
            );
        }
        let folder = fs::canonicalize(super::test_runtime(root.path()).join("services")).unwrap();
        let programs: Vec<std::path::PathBuf> = pids
            .iter()
            .filter_map(|p| fs::read_link(format!("/proc/{p}/exe")).ok())
            .collect();
        assert!(
            !programs.is_empty(),
            "at least one service shows its program"
        );
        for p in &programs {
            assert!(
                p.starts_with(&folder),
                "a service runs {p:?}, not a copy in {folder:?}"
            );
        }
        holder.0.kill().unwrap();
        holder.0.wait().unwrap();
        // The pipe ends when nobody holds its write end any more.
        let fd = read.as_raw_fd();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut buf = [0u8; 1];
        let at_end = loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut pfd, 1, 200) } > 0 {
                // SAFETY: reads at most one byte into `buf`.
                break unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) } == 0;
            }
            if Instant::now() > deadline {
                break false;
            }
        };
        assert!(at_end, "no service kept the test process's descriptor");
        // Each service is read once per round, and one seen ended stays
        // ended: reading it again after the wait could land in the moment
        // its new parent collects it.
        let mut running = pids.clone();
        loop {
            running.retain(|p| !ended(*p));
            if running.is_empty() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            running.is_empty(),
            "services {running:?} still ran a minute after the test process ended"
        );
    }

    /// Every test starts dbus-daemon and ssh-agent through this module, so
    /// each ends with its test (TEST-LEAK, 2026-11-23), and only tests use
    /// it. In every other Rust file of SAM: no `Command::new` of a string
    /// naming dbus-daemon, ssh-agent, dbus-run-session or dbus-launch (a
    /// path or a raw string too); no `which` of dbus-daemon or ssh-agent
    /// other than to ask whether it is installed; no string that starts
    /// one of them with an option, as a command line does
    /// (`sh -c "dbus-daemon --session"`); and in
    /// program code (`src/`), `testenv::` only after the file's first
    /// `#[cfg(test)]`. `tests/evil.rs` and `dbus_check.rs` started
    /// dbus-daemon directly, without the end-with-the-test signal, until
    /// 2026-12-19. A check against slips, not a proof: a program started
    /// from a path built elsewhere is not seen.
    #[test]
    fn tests_start_dbus_daemon_and_ssh_agent_only_through_this_module() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    if p.file_name().is_some_and(|n| n != "target") {
                        rust_files(&p, out);
                    }
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        /// The text of the string literal at the start of `rest` (plain or
        /// raw), if one is there.
        fn literal(rest: &str) -> Option<&str> {
            let raw = rest.strip_prefix('r').map(|r| r.trim_start_matches('#'));
            let body = raw.unwrap_or(rest).strip_prefix('"')?;
            body.find('"').map(|end| &body[..end])
        }
        const DAEMONS: [&str; 4] = [
            "dbus-daemon",
            "ssh-agent",
            "dbus-run-session",
            "dbus-launch",
        ];
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let mut files = Vec::new();
        rust_files(crates, &mut files);
        assert!(
            files
                .iter()
                .any(|f| f.ends_with("sam-runner/tests/evil.rs")),
            "the crates' Rust files are read from {crates:?}"
        );
        let mut found = Vec::new();
        for f in files
            .iter()
            .filter(|f| !f.ends_with("sam-runner/src/testenv.rs"))
        {
            let text = fs::read_to_string(f).unwrap();
            let name = f.display();
            for (i, _) in text.match_indices("Command::new(") {
                let rest = text[i + "Command::new(".len()..].trim_start();
                if let Some(s) = literal(rest) {
                    let last = s.rsplit('/').next().unwrap_or(s);
                    if DAEMONS.contains(&last) {
                        found.push(format!("{name} starts {s}"));
                    }
                }
            }
            for d in &DAEMONS[..2] {
                let call = format!("which(\"{d}\")");
                for (i, _) in text.match_indices(&call) {
                    let rest = text[i + call.len()..].trim_start();
                    if !rest.starts_with(".is_none()") && !rest.starts_with(".is_some()") {
                        found.push(format!("{name} takes {d}'s path"));
                    }
                }
            }
            for (i, _) in text.match_indices('"') {
                let rest = &text[i + 1..];
                if DAEMONS.iter().any(|d| rest.starts_with(&format!("{d} -"))) {
                    let line: String = rest.chars().take_while(|c| *c != '"').collect();
                    found.push(format!("{name} runs {line:?}"));
                }
            }
            let inside = f.strip_prefix(crates).unwrap_or(f);
            if inside.components().any(|c| c.as_os_str() == "src") {
                let tests = text.find("#[cfg(test)]").unwrap_or(text.len());
                if text[..tests].contains("testenv::") {
                    found.push(format!("{name} uses testenv in program code"));
                }
            }
        }
        assert!(
            found.is_empty(),
            "started without testenv's end-with-the-test signal, or testenv outside tests: {found:?}"
        );
    }
}
