//! Payload extraction.
//!
//! Preferred order:
//! 1. Static extraction without executing the AppImage:
//!    * Type 2: built-in SquashFS reader (gzip/xz/zstd/lz4), then `unsquashfs`
//!    * Type 2 with a DwarFS image (uruntime): `dwarfsextract`
//!    * Type 1: `bsdtar` (libarchive), reading the ISO 9660 image from its
//!      standard input with the system area as zeros ([`crate::type1`])
//! 2. Optional fallback: the AppImage's own `--appimage-extract`, run inside a
//!    network-less bubblewrap sandbox, only with explicit user consent.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use sam_core::util::which;
use sam_core::AppImageType;
use sam_detect::AppImageInfo;

use crate::normalize::{normalize, sanitize_archive_path, Limits, NormalizeReport};

pub struct ExtractRequest<'a> {
    pub source: &'a Path,
    pub info: &'a AppImageInfo,
    /// `extracted/<app-id>/`; the payload ends up in `<root>/AppDir`.
    pub root: &'a Path,
    pub limits: Limits,
    /// The user consented to running the AppImage's own extractor.
    pub allow_fallback: bool,
    /// Run the extractors inside a minimal Bubblewrap sandbox (source
    /// read-only, only the target writable, no network, no capabilities).
    /// `None` extracts in-process (tests, or Bubblewrap unavailable).
    pub isolation: Option<Isolation>,
}

/// How to isolate extraction: the bwrap binary and SAM's own CLI binary,
/// which provides the built-in SquashFS reader as `sam-jail dev extract-squashfs`.
#[derive(Debug, Clone)]
pub struct Isolation {
    pub bwrap: PathBuf,
    pub self_exe: PathBuf,
    /// The system the sandbox shows, as Bubblewrap arguments: the view
    /// every sandbox SAM builds rests on (`sam_sandbox::helper_system_args`),
    /// so unpacking sees the same system as the apps on every distribution.
    pub system: Vec<String>,
    /// The unpack sandboxes' syscall filter as raw BPF (what `bwrap
    /// --seccomp` reads): an app's filter, with memory files and System V
    /// shared memory refused as well (spec B1-1). Unpacking untrusted
    /// input, by SAM's reader, a tool or the AppImage's own extractor,
    /// meets at least an app's kernel limits (audit I-F17: the self-unpack
    /// sandbox had no filter).
    pub filter: Option<Vec<u8>>,
}

/// Hands `filter` to Bubblewrap as `--seccomp N`: a memory file holding the
/// program, kept open across `exec` in the child only (N is its number).
fn with_filter(c: &mut Command, filter: &[u8]) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    // SAFETY: memfd_create takes a NUL-terminated name and flags; it returns a new descriptor or -1.
    let raw = unsafe { libc::memfd_create(c"sam-filter".as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        bail!("memfd_create: {}", io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor memfd_create just returned and nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut file = fs::File::from(fd);
    file.write_all(filter)?;
    use std::io::Seek;
    file.seek(io::SeekFrom::Start(0))?;
    let n = file.as_raw_fd();
    c.arg("--seccomp").arg(n.to_string());
    // SAFETY: the closure runs between fork and exec and calls only fcntl, which is async-signal-safe.
    unsafe {
        c.pre_exec(move || {
            // Owned here, so the file lives as long as the command.
            let n = file.as_raw_fd();
            let flags = libc::fcntl(n, libc::F_GETFD);
            if flags < 0 || libc::fcntl(n, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// The program `cmd` starts dies with this SAM process, however SAM ends
/// (SIGKILL included, when no clean-up code of SAM's runs): the kernel
/// sends it SIGKILL (`PR_SET_PDEATHSIG`). The first program of each
/// unpacking carries it: `systemd-run` where the memory cgroup's scope
/// holds ([`crate::memory_limit::Scope`], its probe too), otherwise
/// Bubblewrap, or the tool where SAM can build no sandbox; so do the
/// preview's reader and, where it runs in its sandbox, GnuPG, which start in
/// the same sandbox ([`isolated_reader`], [`isolated_program`]). GnuPG run
/// directly (in a developer build, and for SAM's own update where SAM can
/// build no sandbox) does not carry it. Bubblewrap's own
/// `--die-with-parent` holds only from the moment Bubblewrap has set it: a
/// SAM killed before, while `systemd-run` set up the scope, left the
/// unpacking to run on to its end (review M2 of REC R4).
///
/// The kernel sends the signal when the thread that started the program
/// ends, not only the process, so each caller starts the program and waits
/// for it in one thread: [`run_tool_reading`] every unpacking program,
/// `peek_isolated` the preview's reader, `sam_core::util::output_within`
/// GnuPG, and [`crate::memory_limit::Scope::check`] the probe. The signal
/// stays across the program's `exec` (`systemd-run --scope` replaces itself
/// with its program by `exec`, so the program runs in the process SAM
/// started), except where the kernel starts the program as a secure exec:
/// a program installed setuid or setgid, one with file capabilities, or one
/// that a security module moves into a domain of its own when it starts.
/// The kernel clears the signal there. A Bubblewrap started so ends with
/// SAM only by its own `--die-with-parent`, from the moment it has set it:
/// a `sam-jail` killed in the short span before still leaves the unpacking
/// running, and, unlike app starts, no keeper ends it.
///
/// The twin of `die_with_launcher` in `crates/sam-runner/src/launch.rs`,
/// which app starts use: sam-intake lies below sam-runner and cannot use
/// it, so the guard is written here once more. Unlike the twin, it also
/// refuses the start when the kernel does not take the signal.
pub(crate) fn die_with_sam(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let sam = std::process::id();
    // SAFETY: runs between fork and exec, in the new process only, and calls
    // only prctl, getppid and _exit, which are async-signal-safe; the error
    // is read from errno, without allocating.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAM may have ended before prctl took effect.
            if libc::getppid() as u32 != sam {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

/// Nothing inside an unpack sandbox may make a user namespace of its own:
/// one gives the program inside full rights over a fresh network namespace
/// and with it the kernel's netfilter, the usual way into kernel bugs
/// (review K-2). The syscall filter refuses it too; this holds even where
/// a call slips past the filter. App sandboxes do the same
/// (sam-sandbox, `--disable-userns`).
const NO_NESTED_USERNS: [&str; 2] = ["--unshare-user", "--disable-userns"];

/// `bwrap … --` prefix for running an extractor on untrusted input.
/// `tool` is the program that will run; one installed outside `/usr` (for
/// example in `~/.local/bin`) is added read-only so it exists inside. With
/// `scope`, Bubblewrap starts in it ([`crate::memory_limit`]).
///
/// No folder in memory is writable inside: `/` (with `/tmp`) and `/dev`
/// (with `/dev/shm`) are read-only, so a crafted image cannot make the
/// tool fill memory through files, which no per-process limit counts
/// (review S5-1). Only `writable` is, and `TMPDIR` points there.
pub(crate) fn isolated(
    iso: &Isolation,
    source: &Path,
    writable: &Path,
    tool: &Path,
    scope: Option<&crate::memory_limit::Scope>,
) -> Result<Command> {
    sandbox(iso, source, Some(writable), tool, scope)
}

/// The same sandbox as [`isolated`] for SAM's own reader of names and icons
/// (the preview), with no writable folder at all: it answers on its
/// standard output, so nothing it writes lands in a file (spec B1-1).
pub(crate) fn isolated_reader(iso: &Isolation, source: &Path) -> Result<Command> {
    sandbox(iso, source, None, &iso.self_exe, None)
}

fn sandbox(
    iso: &Isolation,
    source: &Path,
    writable: Option<&Path>,
    tool: &Path,
    scope: Option<&crate::memory_limit::Scope>,
) -> Result<Command> {
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: bwrap, the unpack sandbox"
    )]
    let mut c = Command::new(&iso.bwrap);
    match scope {
        // `systemd-run` starts first and dies with SAM (`Scope::around`).
        Some(s) => c = s.around(&iso.bwrap),
        None => die_with_sam(&mut c),
    }
    c.args(["--die-with-parent", "--new-session", "--unshare-all"]);
    c.args(NO_NESTED_USERNS);
    c.args(["--cap-drop", "ALL", "--clearenv", "--tmpfs", "/"]);
    c.args(&iso.system);
    if let Some(f) = &iso.filter {
        with_filter(&mut c, f)?;
    }
    c.args(["--dev", "/dev", "--proc", "/proc"]);
    c.arg("--ro-bind").arg(source).arg(source);
    if let Some(w) = writable {
        c.arg("--bind").arg(w).arg(w);
    }
    c.arg("--ro-bind").arg(&iso.self_exe).arg(&iso.self_exe);
    if !tool.starts_with("/usr") && tool != iso.self_exe {
        c.arg("--ro-bind").arg(tool).arg(tool);
    }
    c.args(["--setenv", "PATH", "/usr/bin:/bin"]);
    if let Some(w) = writable {
        c.arg("--setenv").arg("TMPDIR").arg(w);
    }
    c.args(FEW_MALLOC_ARENAS);
    // `--remount-ro` changes one mount only, never those below it.
    c.args(["--remount-ro", "/", "--remount-ro", "/dev", "--"]);
    Ok(c)
}

/// Unpacking programs run with an address-space limit
/// ([`crate::memory_limit::address_space`]). The C library reserves address space for
/// each thread's own memory pool, so a tool with a thread per processor
/// could reach the limit on a computer with many processors without using
/// the memory; two pools are plenty for unpacking.
const FEW_MALLOC_ARENAS: [&str; 3] = ["--setenv", "MALLOC_ARENA_MAX", "2"];

/// `program` inside the same sandbox as the unpacking tools, with `home`
/// as the only folder it sees of the computer's own files, writable: for
/// GnuPG, which reads the key and the signature an AppImage carries (review
/// 2026-11-23, F6; audit I-F18). No network, nothing of the home, the
/// unpack sandboxes' syscall filter; a program it leaves behind (a gpg-agent) ends
/// with the sandbox.
pub fn isolated_program(iso: &Isolation, home: &Path, program: &Path) -> Result<Command> {
    let mut c = isolated(iso, home, home, program, None)?;
    c.arg(program);
    Ok(c)
}

/// Exit code of `sam-jail dev extract-squashfs` when an unpacking limit was
/// exceeded inside the sandbox. Without it the parent saw only "failed",
/// tried the next tool (which has only a time limit) and then offered to let
/// the AppImage unpack itself: a crafted image escaped the limits (audit
/// I-F3).
pub const EXIT_LIMIT: i32 = 87;

/// Exit code of `sam-jail dev extract-squashfs` when the disk became full
/// inside the sandbox. Without it the parent saw only "exited with 1", so
/// SAM filled the disk again with the next tool and then offered to let
/// the AppImage unpack itself (review F2).
pub const EXIT_DISK_FULL: i32 = 88;

/// Entry point of `sam-jail dev extract-squashfs` (runs inside the sandbox).
pub fn builtin_squashfs_entry(src: &Path, offset: u64, dst: &Path, limits: &Limits) -> Result<()> {
    builtin_squashfs(src, offset, dst, limits, Instant::now(), &mut io::stderr())
}

#[derive(Debug)]
pub struct ExtractOutcome {
    pub appdir: PathBuf,
    pub method: String,
    pub report: NormalizeReport,
    pub attempts: Vec<String>,
}

/// Error type signalling that only the consent-gated fallback is left.
#[derive(Debug)]
pub struct NeedsFallbackConsent {
    pub attempts: Vec<String>,
}

impl std::fmt::Display for NeedsFallbackConsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SAM could not unpack it by itself ({}). The AppImage can unpack itself instead, which runs code from it inside a sandbox with no network, no access to your files and at least the same limits on kernel calls as an app: allow that in SAM's window, or with `sam-jail reextract APP --allow-fallback`.",
            self.attempts.join("; ")
        )
    }
}
impl std::error::Error for NeedsFallbackConsent {}

/// Free bytes for an unprivileged user in the file system that holds `dir`.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs is a plain C struct; all zeros is a valid value.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a NUL-terminated path and `st` a valid, writable statvfs.
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0)
        .then(|| st.f_bavail as u64 * st.f_frsize as u64)
}

/// About how much space unpacking an AppImage of `source_size` bytes takes:
/// SquashFS and DwarFS images usually unpack to two or three times their
/// size; never more than the unpack limit allows.
pub fn space_needed(source_size: u64, limits: &Limits) -> u64 {
    source_size
        .saturating_mul(3)
        .saturating_add(64 * 1024 * 1024)
        .min(limits.max_bytes.saturating_add(64 * 1024 * 1024))
}

/// Refuses to start unpacking when the folder clearly has too little room,
/// with what to do about it, instead of failing halfway with a full disk.
pub fn check_space(
    root: &Path,
    source_size: u64,
    limits: &Limits,
    free: Option<u64>,
) -> Result<()> {
    let needed = space_needed(source_size, limits);
    match free {
        Some(free) if free < needed => bail!(
            "{}",
            sam_core::i18n::trf(
                "There is not enough free space to unpack this AppImage: it needs about {needed}, but the folder {folder} has only {free} free. Free some space, or choose another folder for unpacked apps under Preferences → Unpacking → Location.",
                &[("needed", &sam_core::util::human_size(needed)), ("folder", &root.display()), ("free", &sam_core::util::human_size(free))],
            )
        ),
        _ => Ok(()),
    }
}

/// A limit error with why the limit exists and how to raise it.
fn explain_limit(e: anyhow::Error) -> anyhow::Error {
    anyhow!(
        "{}",
        sam_core::i18n::trf(
            "SAM stopped unpacking this AppImage: {reason}. The limits protect your computer from AppImages built to fill the disk or keep SAM busy. If you trust this AppImage, raise the limit, for example with `sam-jail config set extraction.max_files 400000` (also extraction.max_size_mb, extraction.max_seconds and extraction.max_memory_mb), then create the sandbox again.",
            &[("reason", &format!("{e:#}"))],
        )
    )
}

/// An end by a signal SAM did not send, with what it can mean. SAM cannot
/// tell the memory cgroup's out-of-memory kill from a crash or a program
/// that ended itself, so the words name no limit and give no advice to
/// raise one (review of #226, S2). It keeps its code, so a program reading
/// SAM's JSON output can tell it apart (docs/json-interface.md).
fn explain_signal(e: anyhow::Error) -> anyhow::Error {
    sam_core::error::CodedError::new(
        "extraction-signal",
        sam_core::i18n::trf(
            "SAM stopped unpacking this AppImage: {reason}. A program ends this way when it crashes or runs out of memory, for example on a damaged or crafted image. SAM tries no other way of unpacking it, since each would read the same image.",
            &[("reason", &format!("{e:#}"))],
        ),
    )
    .into()
}

/// What SAM says when the disk became full while unpacking into `root`.
fn disk_full(root: &Path) -> anyhow::Error {
    anyhow!(
        "{}",
        sam_core::i18n::trf(
            "The disk became full while unpacking this AppImage into {folder}. SAM removed the part that was already unpacked. Free some space, or choose another folder for unpacked apps under Preferences → Unpacking → Location.",
            &[("folder", &root.display())],
        )
    )
}

/// Whether an unpacking error came from a full disk.
pub fn is_disk_full(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.raw_os_error() == Some(libc::ENOSPC))
            || c.to_string().contains("No space left on device")
    })
}

pub fn extract(req: &ExtractRequest, log: &mut dyn Write) -> Result<ExtractOutcome> {
    fs::create_dir_all(req.root)?;
    let source_size = fs::metadata(req.source).map(|m| m.len()).unwrap_or(0);
    check_space(req.root, source_size, &req.limits, free_bytes(req.root))?;
    // Each attempt unpacks into `staging` inside a fresh, empty box; only the
    // box is writable for the unpacking tool. The rest of the app's folder
    // (where SAM writes its records, the menu entry and the icon afterwards)
    // stays out of its reach: a tool tricked by a crafted image could
    // otherwise plant links there that SAM would then write through,
    // outside any sandbox (regression, audit I-F2).
    let unpack_box = req.root.join(format!(".unpack-{}", std::process::id()));
    let staging = unpack_box.join("out");
    let fresh_box = || -> Result<()> {
        if fs::symlink_metadata(&unpack_box).is_ok() {
            remove_box(&unpack_box)?;
        }
        fs::create_dir(&unpack_box)?;
        Ok(())
    };
    let started = Instant::now();
    let mut attempts = Vec::new();
    // The memory cgroup every unpacking program starts in, where the
    // system offers one; the address-space limit holds either way.
    let scope = crate::memory_limit::verdict(&req.limits);
    writeln!(
        log,
        "[extract] memory limit: {}",
        match &scope {
            Ok(s) => format!(
                "a cgroup of {} bytes (systemd-run), and an address space of {} bytes",
                s.limit(),
                crate::memory_limit::address_space(&req.limits)
            ),
            Err(why) => format!(
                "an address space of {} bytes; no cgroup: {why}",
                crate::memory_limit::address_space(&req.limits)
            ),
        }
    )?;
    let scope = scope.as_ref().ok();
    // Where SAM can build no sandbox, a tool runs directly, in the scope
    // where there is one, and dies with SAM either way (in the scope,
    // `systemd-run` starts first and dies with SAM by `Scope::around`). A
    // sandboxed tool's command dies with SAM already (`sandbox`).
    let scoped = |mut c: Command, program: &Path| match (scope, &req.isolation) {
        (Some(s), None) => s.around(program),
        (None, None) => {
            die_with_sam(&mut c);
            c
        }
        (_, Some(_)) => c,
    };

    type Method<'m> = (
        &'static str,
        Box<dyn Fn(&Path, &mut dyn Write) -> Result<()> + 'm>,
    );
    let mut methods: Vec<Method> = Vec::new();
    match req.info.kind {
        AppImageType::Type2 if req.info.payload == sam_detect::appimage::PayloadFormat::Dwarfs => {
            // DwarFS (uruntime): unpacked by the dwarfs tools, inside the
            // same minimal sandbox as the other extractors.
            let off = req.info.payload_offset.context(sam_core::i18n::tr(
                "the app image inside the AppImage was not found",
            ))?;
            if let Some(d) = which("dwarfsextract") {
                methods.push((
                    "dwarfsextract",
                    Box::new(move |dst: &Path, log: &mut dyn Write| {
                        fs::create_dir_all(dst)?;
                        let c = match &req.isolation {
                            Some(iso) => {
                                let mut c = isolated(
                                    iso,
                                    req.source,
                                    dst.parent().unwrap_or(dst),
                                    &d,
                                    scope,
                                )?;
                                c.arg(&d);
                                c
                            }
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "way out: dwarfsextract without the unpack sandbox"
                            )]
                            None => Command::new(&d),
                        };
                        let mut c = scoped(c, &d);
                        run_tool(
                            c.arg("-i")
                                .arg(req.source)
                                .arg("-O")
                                .arg(off.to_string())
                                .arg("-o")
                                .arg(dst),
                            &req.limits,
                            started,
                            log,
                            dst.parent().unwrap_or(dst),
                        )
                    }),
                ));
            } else {
                attempts
                    .push(sam_core::i18n::tr("this AppImage uses a DwarFS image; install the dwarfs tools (dwarfsextract) to unpack it without running it"));
            }
        }
        AppImageType::Type2 => {
            let off = req.info.payload_offset.context(sam_core::i18n::tr(
                "the app image inside the AppImage was not found",
            ))?;
            methods.push((
                "builtin-squashfs",
                Box::new(
                    move |dst: &Path, log: &mut dyn Write| match &req.isolation {
                        Some(iso) => {
                            let mut c = isolated(
                                iso,
                                req.source,
                                dst.parent().unwrap_or(dst),
                                &iso.self_exe,
                                scope,
                            )?;
                            c.arg(&iso.self_exe)
                                .args(["dev", "extract-squashfs"])
                                .arg(req.source)
                                .arg(off.to_string())
                                .arg(dst);
                            c.args([
                                "--max-files",
                                &req.limits.max_files.to_string(),
                                "--max-bytes",
                                &req.limits.max_bytes.to_string(),
                                "--max-seconds",
                                &req.limits.max_seconds.to_string(),
                            ]);
                            run_sams_reader(
                                &mut c,
                                &req.limits,
                                started,
                                log,
                                dst.parent().unwrap_or(dst),
                            )
                        }
                        // In SAM's own process (no sandbox for the reader): a
                        // panic of the SquashFS reader on a damaged image becomes
                        // an error, like in the sandboxed reader process.
                        None => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            builtin_squashfs(req.source, off, dst, &req.limits, started, log)
                        }))
                        .unwrap_or_else(|_| {
                            Err(anyhow!(
                                "{}",
                                sam_core::i18n::tr(
                                    "the AppImage's SquashFS image is damaged (the reader stopped)"
                                )
                            ))
                        }),
                    },
                ),
            ));
            if let Some(u) = which("unsquashfs") {
                methods.push((
                    "unsquashfs",
                    Box::new(move |dst: &Path, log: &mut dyn Write| {
                        let c = match &req.isolation {
                            Some(iso) => {
                                let mut c = isolated(
                                    iso,
                                    req.source,
                                    dst.parent().unwrap_or(dst),
                                    &u,
                                    scope,
                                )?;
                                c.arg(&u);
                                c
                            }
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "way out: unsquashfs without the unpack sandbox"
                            )]
                            None => Command::new(&u),
                        };
                        let mut c = scoped(c, &u);
                        run_tool(
                            c.arg("-o")
                                .arg(off.to_string())
                                .arg("-d")
                                .arg(dst)
                                .args(["-f", "-no-xattrs", "-no-progress", "-quiet"])
                                .arg(req.source),
                            &req.limits,
                            started,
                            log,
                            dst.parent().unwrap_or(dst),
                        )
                    }),
                ));
            }
        }
        AppImageType::Type1 => {
            if let Some(b) = which("bsdtar") {
                methods.push((
                    "bsdtar",
                    Box::new(move |dst: &Path, log: &mut dyn Write| {
                        fs::create_dir_all(dst)?;
                        let c = match &req.isolation {
                            Some(iso) => {
                                let mut c = isolated(
                                    iso,
                                    req.source,
                                    dst.parent().unwrap_or(dst),
                                    &b,
                                    scope,
                                )?;
                                c.arg(&b);
                                c
                            }
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "way out: bsdtar without the unpack sandbox"
                            )]
                            None => Command::new(&b),
                        };
                        let mut c = scoped(c, &b);
                        // The image comes on standard input, its system
                        // area as zeros: the AppImage's ELF runtime there
                        // made bsdtar take the file for another format
                        // (crate::type1).
                        run_tool_with_image(
                            c.args(["-xf", "-", "-C"]).arg(dst).args([
                                "--no-same-owner",
                                "--no-xattrs",
                                "--no-acls",
                            ]),
                            &req.limits,
                            started,
                            log,
                            dst.parent().unwrap_or(dst),
                            req.source,
                        )?;
                        // The zeroed system area is also an empty tar
                        // archive to libarchive: an image whose ISO 9660
                        // file system it does not accept unpacks to
                        // nothing, with exit status 0. That is a failed
                        // way of unpacking, not an empty app. A top folder
                        // the image made unreadable is opened as the
                        // count opens it (`normalize` makes it readable
                        // afterwards); one that is a link, or lies
                        // elsewhere, is left to the checks after the tool.
                        let empty = match fs::read_dir(dst) {
                            Ok(mut entries) => entries.next().is_none(),
                            Err(_) => read_dir_inside(dst.parent().unwrap_or(dst), dst)
                                .is_some_and(|mut entries| entries.next().is_none()),
                        };
                        if empty {
                            bail!(
                                "{}",
                                sam_core::i18n::tr("bsdtar found nothing to unpack in the image")
                            );
                        }
                        Ok(())
                    }),
                ));
            } else {
                attempts.push(sam_core::i18n::tr("bsdtar (libarchive) is not installed"));
            }
        }
        AppImageType::Unknown => bail!(
            "{}",
            sam_core::i18n::trf(
                "{file} is not a recognized AppImage",
                &[("file", &req.source.display())]
            )
        ),
    }

    match &req.isolation {
        Some(iso) => writeln!(
            log,
            "[extract] isolated: extractors run inside {} (no network, read-only source)",
            iso.bwrap.display()
        )?,
        None => writeln!(
            log,
            "[extract] not isolated: extracting in-process (Bubblewrap unavailable)"
        )?,
    }
    let mut method_used = None;
    for (name, f) in &methods {
        writeln!(log, "[extract] trying {name}")?;
        fresh_box()?;
        match f(&staging, log) {
            Ok(()) => {
                method_used = Some(name.to_string());
                break;
            }
            Err(e) => {
                writeln!(log, "[extract] {name} failed: {e:#}")?;
                if is_limit_error(&e) {
                    let _ = remove_box(&unpack_box);
                    return Err(explain_limit(e));
                }
                // The next method would read the same image.
                if is_signal_error(&e) {
                    let _ = remove_box(&unpack_box);
                    return Err(explain_signal(e));
                }
                // A full disk: remove what was unpacked so far and say so;
                // the next method would fail the same way.
                if is_disk_full(&e) {
                    let _ = remove_box(&unpack_box);
                    return Err(disk_full(req.root));
                }
                attempts.push(format!("{name}: {e:#}"));
            }
        }
    }

    if method_used.is_none() {
        if !req.allow_fallback {
            let _ = remove_box(&unpack_box);
            return Err(anyhow!(NeedsFallbackConsent { attempts }));
        }
        writeln!(
            log,
            "[extract] trying sandboxed --appimage-extract (user consented)"
        )?;
        fresh_box()?;
        match self_extract_sandboxed(
            req.isolation.as_ref(),
            req.source,
            &staging,
            &req.limits,
            started,
            log,
            scope,
        ) {
            Ok(()) => method_used = Some("appimage-extract (sandboxed)".into()),
            Err(e) => {
                let _ = remove_box(&unpack_box);
                if is_limit_error(&e) {
                    return Err(explain_limit(e));
                }
                if is_signal_error(&e) {
                    return Err(explain_signal(e));
                }
                if is_disk_full(&e) {
                    return Err(disk_full(req.root));
                }
                attempts.push(format!("appimage-extract: {e:#}"));
                bail!(
                    "{}",
                    sam_core::i18n::trf(
                        "all ways of unpacking failed:\n  {attempts}",
                        &[("attempts", &attempts.join("\n  "))]
                    )
                );
            }
        }
    }

    // What the tool left must be a real folder, not a link to elsewhere.
    if !fs::symlink_metadata(&staging).is_ok_and(|m| m.is_dir()) {
        let _ = remove_box(&unpack_box);
        bail!(
            "{}",
            sam_core::i18n::tr("the unpacked app is not a plain folder; it was removed")
        );
    }
    let report = match normalize(&staging, &req.limits, started) {
        Ok(r) => r,
        Err(e) => {
            let _ = remove_box(&unpack_box);
            return Err(if is_limit_error(&e) {
                explain_limit(e)
            } else {
                e
            });
        }
    };
    writeln!(
        log,
        "[extract] normalized {} entries, {} bytes; {} setid bits removed, {} escaping symlinks removed, {} special files removed",
        report.file_count,
        report.total_size,
        report.setid_removed.len(),
        report.removed_symlinks.len(),
        report.removed_special.len()
    )?;

    let appdir = req.root.join("AppDir");
    let old = req.root.join(format!(".old-{}", std::process::id()));
    let swapped = swap_into_place(&staging, &appdir, &old, true);
    let _ = remove_box(&unpack_box);
    swapped?;
    if fs::symlink_metadata(&old).is_ok() {
        let _ = fs::remove_dir_all(&old);
    }
    Ok(ExtractOutcome {
        appdir,
        method: method_used.unwrap_or_default(),
        report,
        attempts,
    })
}

/// Puts the unpacked app `new` at `appdir`, in one step where the file
/// system can: the old app and the new one change places at once, so there
/// is never a moment without an app (`old` then holds the old one). Where
/// it cannot (`exchange` false, or a file system without that), the old app
/// is moved to `old` first and put back if the new one cannot follow: a
/// failed second step left the app with no unpacked files at all (audit
/// I-F16).
fn swap_into_place(new: &Path, appdir: &Path, old: &Path, exchange: bool) -> Result<()> {
    let one_step: &OneStepSwap = &exchange_paths;
    swap_into_place_with(new, appdir, old, exchange.then_some(one_step))
}

/// A way to swap two paths in one step ([`exchange_paths`]).
type OneStepSwap = dyn Fn(&Path, &Path) -> io::Result<()>;

/// [`swap_into_place`] with the one-step swap `exchange` (normally
/// [`exchange_paths`]), so a file system that cannot swap in one step can
/// be played in a test.
fn swap_into_place_with(
    new: &Path,
    appdir: &Path,
    old: &Path,
    exchange: Option<&OneStepSwap>,
) -> Result<()> {
    if fs::symlink_metadata(appdir).is_err() {
        fs::rename(new, appdir).with_context(|| format!("moving into {}", appdir.display()))?;
        return Ok(());
    }
    if let Some(exchange) = exchange {
        match exchange(new, appdir) {
            Ok(()) => {
                // The old app now sits where the new one was; the new one is
                // in place whatever happens to the old one now.
                if fs::rename(new, old).is_err() {
                    let _ = fs::remove_dir_all(new);
                }
                return Ok(());
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) => {}
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("moving into {}", appdir.display()))
                )
            }
        }
    }
    fs::rename(appdir, old)?;
    if let Err(e) = fs::rename(new, appdir) {
        fs::rename(old, appdir)
            .with_context(|| format!("putting the old app back at {} ({e})", appdir.display()))?;
        return Err(anyhow::Error::new(e).context(format!("moving into {}", appdir.display())));
    }
    Ok(())
}

/// Swaps two paths in one step (`renameat2` with `RENAME_EXCHANGE`).
fn exchange_paths(a: &Path, b: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let ca = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let cb = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: both are NUL-terminated paths; renameat2 only renames.
    let r = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// An error for an exceeded unpacking limit. It carries a code, so it is
/// recognized whatever language its message is in.
pub(crate) fn limit_error(message: String) -> anyhow::Error {
    sam_core::error::CodedError::new("extraction-limit", message).into()
}

fn is_limit_error(e: &anyhow::Error) -> bool {
    sam_core::error::code_of(e) == Some("extraction-limit")
}

/// An error for an unpacking program that ended by a signal SAM did not
/// send (not its time or size limit). It stops the unpacking like a limit,
/// but is told apart from one ([`explain_signal`]).
fn signal_error(signal: i32) -> anyhow::Error {
    sam_core::error::CodedError::new(
        "extraction-signal",
        sam_core::i18n::trf(
            "the unpacking program ended through signal {signal}",
            &[("signal", &signal)],
        ),
    )
    .into()
}

fn is_signal_error(e: &anyhow::Error) -> bool {
    sam_core::error::code_of(e) == Some("extraction-signal")
}

/// Make sure every existing ancestor of `rel` inside `root` is a real
/// directory (not a symlink), creating missing ones.
fn safe_mkdirs(root: &Path, rel: &Path) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => bail!(
                "{}",
                sam_core::i18n::trf(
                    "a link at {path} points outside the app",
                    &[("path", &cur.display())]
                )
            ),
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!(
                "{}",
                sam_core::i18n::trf("{path} is not a folder", &[("path", &cur.display())])
            ),
            Err(_) => fs::create_dir(&cur)?,
        }
    }
    Ok(cur)
}

struct LimitedReader<'a, R> {
    inner: R,
    total: &'a mut u64,
    max: u64,
}
impl<R: Read> Read for LimitedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        *self.total += n as u64;
        if *self.total > self.max {
            return Err(io::Error::other(sam_core::error::CodedError::new(
                "extraction-limit",
                sam_core::i18n::tr("unpacking limit exceeded: the app is too large"),
            )));
        }
        Ok(n)
    }
}

fn builtin_squashfs(
    src: &Path,
    offset: u64,
    dst: &Path,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
) -> Result<()> {
    use backhand::{FilesystemReader, InnerNode};
    let reader = BufReader::new(File::open(src)?);
    let sqfs =
        FilesystemReader::from_reader_with_offset(reader, offset).map_err(|e| anyhow!("{e}"))?;
    fs::create_dir_all(dst)?;
    let mut count = 0u64;
    let mut total = 0u64;
    let mut skipped = 0u64;
    for node in sqfs.files() {
        count += 1;
        if count > limits.max_files {
            return Err(limit_error(sam_core::i18n::trf(
                "unpacking limit exceeded: more than {count} files",
                &[("count", &limits.max_files)],
            )));
        }
        if started.elapsed() > Duration::from_secs(limits.max_seconds) {
            return Err(limit_error(sam_core::i18n::trf(
                "unpacking limit exceeded: it took longer than {seconds} seconds",
                &[("seconds", &limits.max_seconds)],
            )));
        }
        let Some(rel) = sanitize_archive_path(&node.fullpath) else {
            if node
                .fullpath
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                writeln!(
                    log,
                    "[extract] refusing path traversal entry {}",
                    node.fullpath.display()
                )?;
                skipped += 1;
            }
            continue;
        };
        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let parent = safe_mkdirs(dst, parent_rel)?;
        let target = parent.join(
            rel.file_name()
                .context(sam_core::i18n::tr("entry without name"))?,
        );
        match &node.inner {
            InnerNode::Dir(_) => {
                safe_mkdirs(dst, &rel)?;
            }
            InnerNode::File(f) => {
                if fs::symlink_metadata(&target).is_ok() {
                    bail!("duplicate entry {}", rel.display());
                }
                let mut out = File::create(&target)?;
                let mut r = LimitedReader {
                    inner: sqfs.file(f).reader(),
                    total: &mut total,
                    max: limits.max_bytes,
                };
                io::copy(&mut r, &mut out)
                    .map_err(|e| anyhow::Error::new(e).context(rel.display().to_string()))?;
                let mode = if node.header.permissions & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                };
                fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
            }
            InnerNode::Symlink(s) => {
                symlink(&s.link, &target)?;
            }
            InnerNode::CharacterDevice(_)
            | InnerNode::BlockDevice(_)
            | InnerNode::NamedPipe
            | InnerNode::Socket => {
                writeln!(log, "[extract] skipping special file {}", rel.display())?;
                skipped += 1;
            }
        }
    }
    writeln!(
        log,
        "[extract] builtin reader: {count} entries, {total} bytes, {skipped} skipped"
    )?;
    Ok(())
}

pub(crate) fn wait_with_timeout(
    child: std::process::Child,
    limits: &Limits,
    started: Instant,
) -> Result<std::process::ExitStatus> {
    wait_within_limits(child, limits, started, None)
}

/// Waits for an unpacking program, stopping it at the time limit and, with
/// `watch`, as soon as the folder it writes holds more files or bytes than
/// the limits allow. Only SAM's own reader counted while it unpacked; every
/// other tool (`unsquashfs`, `bsdtar`, `dwarfsextract`, the AppImage's own
/// extractor) was checked only after it had finished, so a crafted image
/// that SAM's reader cannot read could fill the disk first (review F1).
/// The folder is measured again after a pause several times as long as
/// the last measuring took, so a large unpack is not slowed down by it.
fn wait_within_limits(
    mut child: std::process::Child,
    limits: &Limits,
    started: Instant,
    watch: Option<&Path>,
) -> Result<std::process::ExitStatus> {
    let mut next_count = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st);
        }
        let over = if started.elapsed() > Duration::from_secs(limits.max_seconds) {
            Some(limit_error(sam_core::i18n::trf(
                "unpacking limit exceeded: it took longer than {seconds} seconds",
                &[("seconds", &limits.max_seconds)],
            )))
        } else {
            match watch.filter(|_| Instant::now() >= next_count) {
                Some(dir) => {
                    let t = Instant::now();
                    let over = over_limits(dir, limits);
                    next_count = Instant::now()
                        + (t.elapsed() * 4)
                            .clamp(Duration::from_millis(200), Duration::from_secs(5));
                    over
                }
                None => None,
            }
        };
        if let Some(e) = over {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The limit `dir` is past, if any: more entries than `max_files`, or more
/// bytes in its files than `max_bytes`. Counted as `normalize` counts them
/// afterwards (which holds the exact limit); links are not followed.
fn over_limits(dir: &Path, limits: &Limits) -> Option<anyhow::Error> {
    let (mut entries, mut bytes) = (0u64, 0u64);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(rd) => rd,
            // Removed or replaced by the tool meanwhile.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => continue,
            // A folder the tool made unreadable: `unsquashfs` gives each
            // folder its mode from the image once its files are written, so
            // passing over it let an image hide any amount there.
            Err(_) => match read_dir_inside(dir, &d) {
                Some(rd) => rd,
                None => {
                    return Some(limit_error(sam_core::i18n::tr(
                        "unpacking limit exceeded: some unpacked files cannot be counted",
                    )))
                }
            },
        };
        for e in rd.flatten() {
            entries += 1;
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(d.join(e.file_name()));
            } else if m.is_file() {
                bytes = bytes.saturating_add(m.len());
            }
            // The box's own folders (the tool's top folder) do not count:
            // `normalize` counts only what is inside the app.
            if entries > limits.max_files.saturating_add(2) {
                return Some(limit_error(sam_core::i18n::trf(
                    "unpacking limit exceeded: more than {count} files",
                    &[("count", &limits.max_files)],
                )));
            }
            if bytes > limits.max_bytes {
                return Some(limit_error(sam_core::i18n::trf(
                    "unpacking limit exceeded: more than {size} unpacked",
                    &[("size", &sam_core::util::human_size(limits.max_bytes))],
                )));
            }
        }
    }
    None
}

/// Reads the folder `d` of the unpack box `top` that SAM may not read,
/// after making it readable for SAM (SAM's user owns everything in the
/// box; `normalize` opens every folder afterwards anyway). The tool is
/// still running, so the folder is opened without following a link and
/// changed only when the opened folder really lies inside `top`: swapping
/// a folder for a link cannot make SAM change anything outside the box.
fn read_dir_inside(top: &Path, d: &Path) -> Option<fs::ReadDir> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(d)
        .ok()?;
    let fd = Path::new("/proc/self/fd").join(f.as_raw_fd().to_string());
    let top = fs::canonicalize(top).ok()?;
    if !fs::read_link(&fd).ok()?.starts_with(&top) {
        return None;
    }
    fs::set_permissions(&fd, fs::Permissions::from_mode(0o700)).ok()?;
    fs::read_dir(&fd).ok()
}

/// Removes an unpack box, also where the tool left folders that nobody may
/// enter (their modes come from the image), which `remove_dir_all` cannot
/// empty: the partial output stayed on the disk. Only after the tool has
/// ended, so nothing changes the folders meanwhile.
fn remove_box(b: &Path) -> io::Result<()> {
    if fs::remove_dir_all(b).is_ok() || fs::symlink_metadata(b).is_err() {
        return Ok(());
    }
    let mut stack = vec![b.to_path_buf()];
    while let Some(d) = stack.pop() {
        if !fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(&d) {
            stack.extend(rd.flatten().map(|e| e.path()));
        }
    }
    fs::remove_dir_all(b)
}

/// Limits the kernel holds for an unpacking program and everything it
/// starts: no file larger than the size limit (the write fails, or the
/// program is stopped with SIGXFSZ), and no more address space than
/// [`crate::memory_limit::address_space`], always, also where a memory
/// cgroup holds too. A crafted image could otherwise make a tool use up
/// the memory and freeze the session (review F5).
fn with_kernel_limits(c: &mut Command, limits: &Limits) {
    use std::os::unix::process::CommandExt;
    let (fsize, memory) = (limits.max_bytes, crate::memory_limit::address_space(limits));
    // SAFETY: runs between fork and exec and calls only setrlimit, which
    // is async-signal-safe.
    unsafe {
        c.pre_exec(move || {
            let set = |what, n: u64| {
                let lim = libc::rlimit {
                    rlim_cur: n,
                    rlim_max: n,
                };
                if libc::setrlimit(what, &lim) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            set(libc::RLIMIT_FSIZE, fsize.max(1))?;
            set(libc::RLIMIT_AS, memory)?;
            Ok(())
        });
    }
}

/// Which program an unpacking runs, for how SAM reads its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Program {
    /// SAM's own reader (`sam-jail dev extract-squashfs`): the one program
    /// whose exit codes [`EXIT_LIMIT`] and [`EXIT_DISK_FULL`] are SAM's, and
    /// whose words "memory allocation of" are Rust's own.
    SamsReader,
    /// A tool of the system (`unsquashfs`, `bsdtar`, `dwarfsextract`): it
    /// says a full disk in its own words, in the sandbox's C locale.
    Tool,
    /// The AppImage's own unpacker: no exit code or word of it counts, not
    /// even the size limit's signal (SIGXFSZ, or exit code 153 as Bubblewrap
    /// reports it); only the disk itself shows a full disk.
    OwnUnpacker,
}

/// Runs one unpacking program within every limit. `watch` is the folder
/// it writes in (the unpack box).
fn run_tool(
    cmd: &mut Command,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    watch: &Path,
) -> Result<()> {
    run_tool_reading(cmd, limits, started, log, watch, None, Program::Tool)
}

/// [`run_tool`] for SAM's own reader (`sam-jail dev extract-squashfs`), the
/// one program whose exit code [`EXIT_LIMIT`] says that one of SAM's limits
/// was reached. From any other program that code is a plain failure: an
/// AppImage's own unpacker, or a tool tricked by a crafted image, could
/// otherwise end the unpacking as a "limit" in words of its choosing.
fn run_sams_reader(
    cmd: &mut Command,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    watch: &Path,
) -> Result<()> {
    run_tool_reading(cmd, limits, started, log, watch, None, Program::SamsReader)
}

/// [`run_tool`] for the AppImage's own unpacker: none of its exit codes or
/// words counts as one of SAM's limits or as a full disk.
fn run_own_unpacker(
    cmd: &mut Command,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    watch: &Path,
) -> Result<()> {
    run_tool_reading(cmd, limits, started, log, watch, None, Program::OwnUnpacker)
}

/// [`run_tool`] for `bsdtar` reading a type 1 AppImage's ISO 9660 image
/// from its standard input: SAM writes the image at `source` there, its
/// system area as zeros ([`crate::type1`]).
fn run_tool_with_image(
    cmd: &mut Command,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    watch: &Path,
    source: &Path,
) -> Result<()> {
    run_tool_reading(
        cmd,
        limits,
        started,
        log,
        watch,
        Some(source),
        Program::Tool,
    )
}

fn run_tool_reading(
    cmd: &mut Command,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    watch: &Path,
    image: Option<&Path>,
    program: Program,
) -> Result<()> {
    // Opened before the tool starts: an image SAM cannot read is SAM's
    // error, not the tool's. Its size now is the size SAM must hand over
    // (crate::type1::feed).
    let image = image
        .map(|p| {
            sam_core::util::open_regular_only(p)
                .and_then(|f| Ok((f.metadata()?.len(), f)))
                .with_context(|| sam_core::i18n::trf("opening {path}", &[("path", &p.display())]))
        })
        .transpose()?;
    with_kernel_limits(cmd, limits);
    let mut child = cmd
        .stdin(if image.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context(sam_core::i18n::tr("starting the unpacking tool"))?;
    let errors = child.stderr.take().map(ErrorOutput::drain);
    let feeding = match (image, child.stdin.take()) {
        (Some((len, f)), Some(pipe)) => Some(crate::type1::feed(f, len, pipe)),
        _ => None,
    };
    let st = wait_within_limits(child, limits, started, Some(watch));
    // The tool has ended or was stopped, so its end of the pipe is closed
    // and the copy ends too.
    let cut = feeding.and_then(|h| crate::type1::cut_short(h.join()));
    let st = st?;
    let err = errors.map(ErrorOutput::kept).unwrap_or_default();
    if !err.trim().is_empty() {
        writeln!(log, "{}", err.trim_end())?;
    }
    let cut = cut.map(|why| {
        sam_core::i18n::trf(
            "the image reached the tool incomplete: {why}",
            &[("why", &why)],
        )
    });
    if let Some(why) = &cut {
        writeln!(log, "[extract] {why}")?;
    }
    // Only SAM's own reader reports a limit by its exit code; its words are
    // still read from the image's program's error output, so they are
    // cleaned like any text from an AppImage (review S5-1, nit 1).
    if program == Program::SamsReader && st.code() == Some(EXIT_LIMIT) {
        let why = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("an unpacking limit was exceeded")
            .trim_start_matches("error: ");
        return Err(limit_error(sam_core::util::display_safe(why, 300)));
    }
    // A file reached the size limit: the kernel stopped the tool, or, where
    // it ignores that signal, its write failed (EFBIG, in the C locale of
    // the sandbox). Only SAM's reader and the tools are believed: the
    // AppImage's own unpacker could end with exit code 153 or print the
    // words to make SAM advise raising a limit, so its SIGXFSZ end gets the
    // neutral message of any signal below, and its words a plain failure
    // (spec B1-1, review 2 of #226).
    if program != Program::OwnUnpacker
        && (died_of(&st, libc::SIGXFSZ) || (!st.success() && err.contains("File too large")))
    {
        return Err(limit_error(sam_core::i18n::trf(
            "unpacking limit exceeded: more than {size} unpacked",
            &[("size", &sam_core::util::human_size(limits.max_bytes))],
        )));
    }
    // SAM's own reader ran out of the address space it may use: a limit
    // too, so SAM stops instead of trying a tool without SAM's checks. Rust
    // says so when the address space runs out; from another program the
    // same words prove nothing.
    if program == Program::SamsReader
        && died_of(&st, libc::SIGABRT)
        && err.contains("memory allocation of")
    {
        return Err(limit_error(sam_core::i18n::trf(
            "unpacking limit exceeded: it needed more than {size} of memory",
            &[(
                "size",
                &sam_core::util::human_size(crate::memory_limit::address_space(limits)),
            )],
        )));
    }
    // Any other end by a signal stops the unpacking too: the memory
    // cgroup's out-of-memory kill, a C++ tool's abort when its memory runs
    // out, a crash on a crafted image, or a program that ended itself. SAM
    // cannot tell them apart, so this is no limit (review of #226, S2).
    // SAM's own signals (the time and the size limit) are limits already.
    // The next tool, or the AppImage's own unpacker, would meet the same
    // image (review S5-1).
    if let Some(signal) = ended_by_signal(&st) {
        return Err(signal_error(signal));
    }
    if !st.success() {
        return Err(failed_tool(&st, &err, free_bytes(watch), program));
    }
    // The tool succeeded on an image SAM could not hand it whole: what it
    // unpacked may be incomplete.
    if let Some(why) = cut {
        bail!("{why}");
    }
    Ok(())
}

/// The error for `program` that failed with `st` and the error output
/// `err`, when `free` bytes are left where it unpacks: a full disk, said by
/// SAM's reader through its exit code, by a tool in its own words (the
/// sandbox runs it in the C locale), or seen on the disk itself (less than
/// 1 MiB left, whoever ran); otherwise a plain failure. The AppImage's own
/// unpacker cannot claim a full disk by a code or a word (review of #226,
/// N4).
fn failed_tool(
    st: &std::process::ExitStatus,
    err: &str,
    free: Option<u64>,
    program: Program,
) -> anyhow::Error {
    let full = (program == Program::SamsReader && st.code() == Some(EXIT_DISK_FULL))
        || (program != Program::OwnUnpacker && err.contains("No space left on device"))
        || free.is_some_and(|f| f < 1024 * 1024);
    if full {
        anyhow::Error::new(io::Error::from_raw_os_error(libc::ENOSPC))
            .context(format!("exited with {st}"))
    } else {
        anyhow!("exited with {st}")
    }
}

/// Whether a program ended through `signal`, also as Bubblewrap reports it
/// for the program inside (exit code 128 + the signal's number).
fn died_of(st: &std::process::ExitStatus, signal: i32) -> bool {
    use std::os::unix::process::ExitStatusExt;
    st.signal() == Some(signal) || st.code() == Some(128 + signal)
}

/// The signal a program ended through, also as Bubblewrap reports it for
/// the program inside (exit code 128 + the signal's number).
fn ended_by_signal(st: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    st.signal().or_else(|| {
        st.code()
            .filter(|c| (129..=128 + 64).contains(c))
            .map(|c| c - 128)
    })
}

/// How much of a tool's error output SAM keeps.
const ERROR_OUTPUT_KEPT: usize = 16 * 1024;

/// A tool's error output, read from a pipe by a thread of SAM's until its
/// end: the first [`ERROR_OUTPUT_KEPT`] bytes are kept, the rest is read
/// and dropped. No file of the computer grows with what a tool prints (it
/// was an unlinked file in the shared temporary folder, capped only by the
/// size limit; review S5-1, nit 2), and a tool that prints a line per file
/// never waits on a full pipe or dies of a closed one.
struct ErrorOutput {
    kept: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    done: std::sync::mpsc::Receiver<()>,
}

impl ErrorOutput {
    fn drain(mut pipe: std::process::ChildStderr) -> ErrorOutput {
        let kept = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, done) = std::sync::mpsc::channel();
        let into = kept.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut v = into
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let room = ERROR_OUTPUT_KEPT.saturating_sub(v.len());
                        v.extend_from_slice(&buf[..n.min(room)]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = tx.send(());
        });
        ErrorOutput { kept, done }
    }

    /// What was kept, once the pipe has ended. A program the tool left
    /// behind may hold the pipe open (only without a sandbox, which ends
    /// them all): then SAM takes what it has after a short wait.
    fn kept(self) -> String {
        let _ = self.done.recv_timeout(Duration::from_secs(2));
        let v = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&v).into_owned()
    }
}

/// Run `<appimage> --appimage-extract` inside a minimal Bubblewrap sandbox:
/// no network, no home, the shared read-only system view, only the work
/// folder writable (no folder in memory is: `/`, `/tmp` and `/dev` are
/// read-only, and `TMPDIR` points into the work folder), and the unpack
/// sandboxes' syscall filter. With `scope`, Bubblewrap starts in it. A
/// runtime that runs its helpers from a memory file (uruntime) is refused
/// one and writes them to `TMPDIR`, the work folder, which therefore must
/// allow running programs.
fn self_extract_sandboxed(
    iso: Option<&Isolation>,
    src: &Path,
    staging: &Path,
    limits: &Limits,
    started: Instant,
    log: &mut dyn Write,
    scope: Option<&crate::memory_limit::Scope>,
) -> Result<()> {
    let iso = iso.context(sam_core::i18n::tr(
        "Bubblewrap is needed to let the AppImage unpack itself in a sandbox",
    ))?;
    let work = staging.with_extension("work");
    if work.exists() {
        fs::remove_dir_all(&work)?;
    }
    fs::create_dir_all(&work).with_context(|| format!("creating {}", work.display()))?;
    // The AppImage's own extractor runs from the file, which must be
    // executable; browsers save downloads without that bit. Then it runs
    // from an executable copy (outside the folder it extracts to).
    let exe_copy = work.with_extension("appimage");
    let src = {
        use std::os::unix::fs::PermissionsExt;
        let executable = fs::metadata(src)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
        if executable {
            src.to_path_buf()
        } else {
            fs::copy(src, &exe_copy).context(sam_core::i18n::tr(
                "copying the AppImage so it can unpack itself",
            ))?;
            fs::set_permissions(&exe_copy, fs::Permissions::from_mode(0o755))
                .context(sam_core::i18n::tr("making the copy executable"))?;
            exe_copy.clone()
        }
    };
    let src = src.as_path();
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: bwrap, the unpack sandbox"
    )]
    let mut cmd = Command::new(&iso.bwrap);
    match scope {
        // `systemd-run` starts first and dies with SAM (`Scope::around`).
        Some(s) => cmd = s.around(&iso.bwrap),
        None => die_with_sam(&mut cmd),
    }
    cmd.args(["--unshare-all", "--die-with-parent", "--new-session"])
        .args(NO_NESTED_USERNS)
        .args(["--cap-drop", "ALL"])
        .args(&iso.system);
    if let Some(f) = &iso.filter {
        with_filter(&mut cmd, f)?;
    }
    cmd.args(["--proc", "/proc", "--dev", "/dev"])
        .arg("--ro-bind")
        .arg(src)
        .arg("/in/app.AppImage")
        .arg("--bind")
        .arg(&work)
        .arg("/out")
        .args([
            "--chdir",
            "/out",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            "HOME",
            "/out",
            "--setenv",
            "TMPDIR",
            "/out",
        ])
        .args(FEW_MALLOC_ARENAS)
        // `--remount-ro` changes one mount only, never those below it.
        .args(["--remount-ro", "/", "--remount-ro", "/dev"])
        .args(["--", "/in/app.AppImage", "--appimage-extract"]);
    let ran = run_own_unpacker(&mut cmd, limits, started, log, &work);
    let _ = fs::remove_file(&exe_copy);
    ran?;
    // Classic runtimes write squashfs-root; uruntime writes AppDir and makes
    // squashfs-root a link to it. Follow the link, but only inside the work
    // folder (moving the link itself would leave it pointing nowhere).
    let out = ["squashfs-root", "AppDir"]
        .iter()
        .filter_map(|n| fs::canonicalize(work.join(n)).ok())
        .find(|p| {
            p.starts_with(fs::canonicalize(&work).unwrap_or_else(|_| work.clone())) && p.is_dir()
        });
    let Some(out) = out else {
        let _ = fs::remove_dir_all(&work);
        bail!(
            "{}",
            sam_core::i18n::tr("--appimage-extract produced no squashfs-root")
        );
    };
    fs::rename(&out, staging).with_context(|| {
        sam_core::i18n::trf(
            "moving the unpacked app to {folder}",
            &[("folder", &staging.display())],
        )
    })?;
    let _ = fs::remove_dir_all(&work);
    Ok(())
}

#[cfg(test)]
mod space_tests {
    /// The question before the AppImage unpacks itself says what the
    /// sandbox holds back, including the kernel limits (audit I-F17: it
    /// named only the network and the files), and why SAM could not.
    #[test]
    fn the_self_unpack_question_names_the_sandbox_and_the_reason() {
        let text = NeedsFallbackConsent {
            attempts: vec!["builtin-squashfs: damaged image".into()],
        }
        .to_string();
        for part in [
            "builtin-squashfs: damaged image",
            "no network",
            "no access to your files",
            "limits on kernel calls",
            "--allow-fallback",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    use super::*;

    /// Tools started at the same moment in one process each get their own
    /// error output: an unpack running beside another neither fails (it
    /// did on CI with "File exists" when error files shared a name) nor
    /// reads the other's words.
    #[test]
    fn two_unpacks_at_once_get_their_own_error_files() {
        let threads = 8;
        let start = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let handles: Vec<_> = (0..threads)
            .map(|n| {
                let start = start.clone();
                std::thread::spawn(move || {
                    let watch = tempfile::tempdir().unwrap();
                    start.wait();
                    let mut log = Vec::new();
                    let mut cmd = Command::new("sh");
                    cmd.args(["-c", &format!("echo said-by-{n}- >&2; exit 1")]);
                    let r = run_tool(
                        &mut cmd,
                        &Limits::default(),
                        Instant::now(),
                        &mut log,
                        watch.path(),
                    );
                    (n, r.is_err(), String::from_utf8_lossy(&log).into_owned())
                })
            })
            .collect();
        for h in handles {
            let (n, failed, log) = h.join().unwrap();
            assert!(failed, "tool {n} failed, but SAM took it for a success");
            for other in 0..threads {
                assert_eq!(
                    log.contains(&format!("said-by-{other}-")),
                    other == n,
                    "tool {n}'s error output: {log}"
                );
            }
        }
    }

    /// A tool's error output goes through a pipe SAM reads to its end,
    /// keeping 16 KiB: a tool that prints far more than the size limit
    /// fills no file (it filled an unlinked file in the shared temporary
    /// folder, up to the size limit, which then stopped the tool) and is
    /// read as the success it is.
    #[test]
    fn a_tool_that_prints_without_end_fills_nothing() {
        let limits = Limits {
            max_bytes: 1024 * 1024,
            max_memory: 64 * 1024 * 1024,
            ..Limits::default()
        };
        let watch = tempfile::tempdir().unwrap();
        let mut log = Vec::new();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "head -c 4194304 /dev/zero | tr '\\0' x >&2"]);
        run_tool(&mut cmd, &limits, Instant::now(), &mut log, watch.path())
            .unwrap_or_else(|e| panic!("{e:#}"));
        let kept = log.iter().filter(|b| **b == b'x').count();
        assert_eq!(kept, 16 * 1024, "bytes of error output kept");
    }

    /// Unpacking does not start when the folder clearly has too little room;
    /// the message names the folder, both sizes, and where to choose another
    /// folder. With enough room, or when the free space is unknown, it starts.
    #[test]
    fn unpacking_refuses_to_start_without_enough_free_space() {
        let lim = Limits::default();
        let size = 500 * 1024 * 1024;
        let err = check_space(
            Path::new("/data/unpacked"),
            size,
            &lim,
            Some(100 * 1024 * 1024),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("/data/unpacked")
                && err.contains("100.0 MiB")
                && err.contains("Preferences → Unpacking → Location"),
            "{err}"
        );
        assert!(check_space(Path::new("/x"), size, &lim, Some(10 * 1024 * 1024 * 1024)).is_ok());
        assert!(
            check_space(Path::new("/x"), size, &lim, None).is_ok(),
            "unknown free space does not block"
        );
        assert!(
            space_needed(u64::MAX / 2, &lim) <= lim.max_bytes + 64 * 1024 * 1024,
            "never more than the unpack limit"
        );
    }

    /// A full disk during unpacking is recognized, also inside an error
    /// chain, so SAM can clean up and say what happened.
    #[test]
    fn a_full_disk_during_unpacking_is_recognized() {
        let e = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC))
            .context("writing usr/lib/libbig.so");
        assert!(is_disk_full(&e));
        assert!(!is_disk_full(&anyhow!("some other problem")));
    }

    /// Regression (audit I-F16): putting a new unpack in place was two
    /// renames, and when the second failed the app had no unpacked files
    /// left. Now the old app stays (or comes back) when the new one cannot
    /// be moved in, both with the one-step swap and without it; and a
    /// working swap leaves the new app in place and the old one aside.
    #[test]
    fn a_failed_swap_keeps_the_old_app() {
        for exchange in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let appdir = d.path().join("AppDir");
            let old = d.path().join(".old-1");
            fs::create_dir(&appdir).unwrap();
            fs::write(appdir.join("AppRun"), "old").unwrap();
            // The new unpack cannot be moved in: it is not there.
            let gone = d.path().join("gone");
            assert!(swap_into_place(&gone, &appdir, &old, exchange).is_err());
            assert_eq!(
                fs::read_to_string(appdir.join("AppRun")).ok().as_deref(),
                Some("old"),
                "exchange {exchange}: the old app is gone"
            );
            assert!(fs::symlink_metadata(&old).is_err());

            let new = d.path().join("new");
            fs::create_dir(&new).unwrap();
            fs::write(new.join("AppRun"), "new").unwrap();
            swap_into_place(&new, &appdir, &old, exchange).unwrap();
            assert_eq!(fs::read_to_string(appdir.join("AppRun")).unwrap(), "new");
            assert_eq!(fs::read_to_string(old.join("AppRun")).unwrap(), "old");
            assert!(fs::symlink_metadata(&new).is_err());
        }
    }

    /// Regression (review 2026-11-23, F1): a stopped unpack left folders
    /// that nobody may enter (modes from the image), which `remove_dir_all`
    /// cannot empty, so the partial output stayed on the disk. The box goes
    /// completely, and a link in it is removed, not followed.
    #[test]
    fn an_unpack_box_with_locked_folders_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "x").unwrap();
        let b = d.path().join(".unpack-1");
        let locked = b.join("out/locked");
        fs::create_dir_all(locked.join("deeper")).unwrap();
        fs::write(locked.join("deeper/f"), vec![0u8; 4096]).unwrap();
        symlink(&outside, b.join("out/link")).unwrap();
        for p in [locked.join("deeper"), locked.clone()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        }
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o750)).unwrap();
        let removed = remove_box(&b);
        let outside_mode = fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
        // The test's own folder can be removed whatever happened above.
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(d.path())
            .status();
        removed.unwrap();
        assert!(fs::symlink_metadata(&b).is_err(), "the box is still there");
        assert!(outside.join("keep").exists());
        assert_eq!(outside_mode, 0o750, "the link's target was changed");
    }

    /// Only an exceeded limit counts as one: other errors are not explained
    /// as a limit the user could raise.
    #[test]
    fn only_an_exceeded_limit_counts_as_one() {
        assert!(is_limit_error(
            &limit_error("more than 10 files".into()).context("unpacking")
        ));
        assert!(!is_limit_error(&anyhow!("the image is damaged")));
    }
}

/// The unpacking limits at their exact edges, and how a tool's end is read
/// (mutation run over PR 95, which found these untested).
#[cfg(test)]
mod limit_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn limits(max_files: u64, max_bytes: u64) -> Limits {
        Limits {
            max_files,
            max_bytes,
            ..Limits::default()
        }
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(p: &Path, m: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }

    /// The counting holds the exact limits: as many bytes as allowed pass
    /// and one more is over; for the files it allows two entries of slack
    /// for the box's own folders (`normalize` holds the exact limit
    /// afterwards).
    #[test]
    fn the_unpacking_limits_hold_at_their_exact_edge() {
        let t = tempfile::tempdir().unwrap();
        for i in 0..3 {
            fs::write(t.path().join(format!("f{i}")), "").unwrap();
        }
        assert!(
            over_limits(t.path(), &limits(1, 100)).is_none(),
            "1 file and 2 entries of slack fit"
        );
        fs::write(t.path().join("f3"), "").unwrap();
        assert!(
            over_limits(t.path(), &limits(1, 100)).is_some(),
            "one entry more is over"
        );
        let b = tempfile::tempdir().unwrap();
        fs::write(b.path().join("ten"), "0123456789").unwrap();
        assert!(
            over_limits(b.path(), &limits(100, 10)).is_none(),
            "10 bytes fit a 10-byte limit"
        );
        assert!(
            over_limits(b.path(), &limits(100, 9)).is_some(),
            "10 bytes are over a 9-byte limit"
        );
    }

    /// A folder the tool removed or replaced meanwhile is passed over, and
    /// a folder the tool made unreadable inside the box is opened and
    /// counted: what it holds counts against the limits, never reported as
    /// "cannot be counted" and never passed over.
    #[test]
    fn folders_gone_or_unreadable_meanwhile_are_still_counted() {
        let t = tempfile::tempdir().unwrap();
        assert!(over_limits(&t.path().join("gone"), &limits(10, 100)).is_none());
        fs::write(t.path().join("file"), "").unwrap();
        assert!(over_limits(&t.path().join("file"), &limits(10, 100)).is_none());
        let shut = t.path().join("shut");
        fs::create_dir(&shut).unwrap();
        fs::write(shut.join("inside"), "12345").unwrap();
        set_mode(&shut, 0o000);
        let unreadable = fs::read_dir(&shut).is_err();
        let within = over_limits(t.path(), &limits(10, 100));
        let opened = mode(&shut);
        set_mode(&shut, 0o000);
        let over = over_limits(t.path(), &limits(10, 4));
        set_mode(&shut, 0o700);
        assert!(
            unreadable,
            "mode 000 must lock the folder: run as a normal user"
        );
        assert!(within.is_none(), "{within:?}");
        assert_eq!(opened, 0o700, "SAM opened the locked folder to count it");
        let msg = format!(
            "{:#}",
            over.expect("its 5 bytes count against a 4-byte limit")
        );
        assert!(
            msg.contains("more than") && !msg.contains("cannot be counted"),
            "{msg}"
        );
    }

    /// A folder the tool swapped for a link while SAM counts is never
    /// opened through the link, wherever it leads, and a folder reached
    /// through a link further up leaves the box: nothing outside it is
    /// opened or changed.
    #[test]
    fn a_folder_swapped_for_a_link_is_not_opened() {
        let t = tempfile::tempdir().unwrap();
        let (top, outside) = (t.path().join("box"), t.path().join("outside"));
        fs::create_dir_all(top.join("real")).unwrap();
        fs::create_dir_all(outside.join("sub")).unwrap();
        set_mode(&outside.join("sub"), 0o755);
        std::os::unix::fs::symlink(top.join("real"), top.join("inside")).unwrap();
        std::os::unix::fs::symlink(&outside, top.join("out")).unwrap();
        assert!(
            read_dir_inside(&top, &top.join("real")).is_some(),
            "its own folder"
        );
        assert!(
            read_dir_inside(&top, &top.join("inside")).is_none(),
            "a link inside"
        );
        assert!(
            read_dir_inside(&top, &top.join("out")).is_none(),
            "a link out"
        );
        assert!(
            read_dir_inside(&top, &top.join("out/sub")).is_none(),
            "through a link further up"
        );
        assert_eq!(mode(&outside.join("sub")), 0o755, "left unchanged");
    }

    /// Removing a box that is not there (never made, or removed already)
    /// is not an error.
    #[test]
    fn removing_a_missing_box_succeeds() {
        let t = tempfile::tempdir().unwrap();
        assert!(remove_box(&t.path().join("never-made")).is_ok());
    }

    /// Runs `script` as an unpacking tool and returns its result.
    fn tool(script: &str, limits: &Limits) -> Result<()> {
        run_script(script, limits, Program::Tool)
    }

    /// Runs `script` as SAM's own reader and returns its result.
    fn reader(script: &str, limits: &Limits) -> Result<()> {
        run_script(script, limits, Program::SamsReader)
    }

    /// Runs `script` as the AppImage's own unpacker and returns its result.
    fn own_unpacker(script: &str, limits: &Limits) -> Result<()> {
        run_script(script, limits, Program::OwnUnpacker)
    }

    fn run_script(script: &str, limits: &Limits, program: Program) -> Result<()> {
        let watch = tempfile::tempdir().unwrap();
        // With less than 1 MiB free, any failure reads as a full disk.
        assert!(
            free_bytes(watch.path()).is_some_and(|f| f >= 1024 * 1024),
            "the temporary folder needs 1 MiB free"
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        let mut log = Vec::new();
        let (now, w) = (Instant::now(), watch.path());
        match program {
            Program::SamsReader => run_sams_reader(&mut cmd, limits, now, &mut log, w),
            Program::Tool => run_tool(&mut cmd, limits, now, &mut log, w),
            Program::OwnUnpacker => run_own_unpacker(&mut cmd, limits, now, &mut log, w),
        }
    }

    /// A memory limit of 0 asks for no memory cgroup; the address-space
    /// limit (8 GiB) still holds, and the tool runs.
    #[test]
    fn no_memory_limit_lets_the_tool_run() {
        let none = Limits {
            max_memory: 0,
            ..Limits::default()
        };
        tool("exit 0", &none).unwrap();
    }

    /// How a tool's end is read: a plain failure is neither a limit nor a
    /// full disk; a full disk is told by SAM's own reader's exit code, or by
    /// a tool's own words, each on its own; a limit SAM's own reader reports
    /// comes with its reason. The exit code means nothing from a tool, and
    /// neither it nor the words count from the AppImage's own unpacker
    /// (review of #226, N4).
    #[test]
    fn a_failed_tool_is_told_apart_from_a_limit_and_a_full_disk() {
        let d = Limits::default();
        let full = |e: &anyhow::Error| {
            e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::ENOSPC)
        };
        let plain = tool("echo broken image >&2; exit 1", &d).unwrap_err();
        assert!(!is_limit_error(&plain) && !full(&plain), "{plain:#}");
        let code = format!("exit {EXIT_DISK_FULL}");
        let words = "echo 'write: No space left on device' >&2; exit 1";
        for (who, e) in [
            ("SAM's reader, by its code", reader(&code, &d)),
            ("a tool, in its words", tool(words, &d)),
            ("SAM's reader, in its words", reader(words, &d)),
        ] {
            let e = e.unwrap_err();
            assert!(full(&e) && !is_limit_error(&e), "{who}: {e:#}");
        }
        for (who, e) in [
            ("a tool, by the code", tool(&code, &d)),
            (
                "the AppImage's own unpacker, by the code",
                own_unpacker(&code, &d),
            ),
            (
                "the AppImage's own unpacker, in words",
                own_unpacker(words, &d),
            ),
        ] {
            let e = e.unwrap_err();
            assert!(!full(&e) && !is_limit_error(&e), "{who}: {e:#}");
        }
        let e = reader(&format!("echo 'error: too big' >&2; exit {EXIT_LIMIT}"), &d).unwrap_err();
        assert!(
            is_limit_error(&e) && format!("{e:#}").contains("too big"),
            "{e:#}"
        );
    }

    /// A program that ends by a signal SAM did not send stops the unpacking,
    /// but is no limit: SAM cannot tell the memory cgroup's kill from a
    /// crash or a program that ended itself, so its words name no limit and
    /// give no advice to raise one (review of #226, S2). Rust's words for an
    /// address space that ran out count as a limit only from SAM's own
    /// reader.
    #[test]
    fn an_end_by_a_signal_is_not_called_a_limit() {
        let d = Limits::default();
        for (who, e) in [
            ("a tool", tool("kill -KILL $$", &d)),
            (
                "the AppImage's own unpacker",
                own_unpacker("kill -ABRT $$", &d),
            ),
            (
                "a tool with Rust's words",
                tool(
                    "echo 'memory allocation of 9 bytes failed' >&2; kill -ABRT $$",
                    &d,
                ),
            ),
            ("Bubblewrap's report of a signal", tool("exit 137", &d)),
        ] {
            let e = e.unwrap_err();
            assert!(is_signal_error(&e) && !is_limit_error(&e), "{who}: {e:#}");
            let text = format!("{:#}", explain_signal(e));
            assert!(
                text.starts_with("SAM stopped unpacking this AppImage")
                    && text.contains("signal")
                    && !text.contains("limit")
                    && !text.contains("raise")
                    && !text.contains("extraction."),
                "{who}: {text}"
            );
        }
        let e = reader(
            "echo 'memory allocation of 9 bytes failed' >&2; kill -ABRT $$",
            &d,
        )
        .unwrap_err();
        assert!(is_limit_error(&e), "{e:#}");
    }

    /// The AppImage's own unpacker cannot make SAM name the size limit and
    /// advise raising it (spec B1-1, review 2 of #226): its exit code 153
    /// (how Bubblewrap reports SIGXFSZ) and its own SIGXFSZ end get the
    /// neutral message of a signal, and its words "File too large" a plain
    /// failure. SAM's reader that the kernel really stops at the file-size
    /// limit, and a tool that says the words, still get the size limit.
    #[test]
    fn the_own_unpacker_cannot_claim_the_size_limit() {
        let d = Limits::default();
        for (who, e) in [
            ("exit code 153", own_unpacker("exit 153", &d)),
            ("its own SIGXFSZ", own_unpacker("kill -XFSZ $$", &d)),
        ] {
            let e = e.unwrap_err();
            assert!(is_signal_error(&e) && !is_limit_error(&e), "{who}: {e:#}");
            let text = format!("{:#}", explain_signal(e));
            assert!(
                !text.contains("limit") && !text.contains("raise") && !text.contains("more than"),
                "{who}: {text}"
            );
        }
        let e = own_unpacker("echo 'write: File too large' >&2; exit 1", &d).unwrap_err();
        assert!(
            !is_limit_error(&e) && !is_signal_error(&e),
            "the words \"File too large\": {e:#}"
        );

        let t = tempfile::tempdir().unwrap();
        let small = limits(100, 4096);
        let script = format!(
            "head -c 8192 /dev/zero > '{}'",
            t.path().join("big").display()
        );
        let e = reader(&script, &small).unwrap_err();
        assert!(
            is_limit_error(&e) && format!("{e:#}").contains("more than"),
            "SAM's reader at the real file-size limit: {e:#}"
        );
        let e = tool("echo 'write: File too large' >&2; exit 1", &d).unwrap_err();
        assert!(is_limit_error(&e), "a tool's words: {e:#}");
    }

    /// Exit code 87 says "a limit was reached" only from SAM's own reader
    /// (nit 1 of review S5): from any other tool, or from the AppImage's own
    /// unpacker, it is a plain failure, so a crafted image cannot end the
    /// unpacking as a limit in words of its choosing. The reader's words
    /// are cleaned like any text from an AppImage: no markup, no hidden
    /// characters.
    #[test]
    fn only_sams_reader_can_report_a_limit() {
        let d = Limits::default();
        let script = format!("printf 'error: <b>too big</b>\\033[31m\\n' >&2; exit {EXIT_LIMIT}");
        let e = tool(&script, &d).unwrap_err();
        assert!(!is_limit_error(&e), "another tool reported a limit: {e:#}");
        let e = reader(&script, &d).unwrap_err();
        let text = format!("{e:#}");
        assert!(is_limit_error(&e), "{text:?}");
        assert!(
            text.contains("‹b›too big‹/b›") && !text.contains('<') && !text.contains('\u{1b}'),
            "{text:?}"
        );
    }

    /// A tool that fails where less than 1 MiB is left ran out of disk,
    /// whatever it said (review S5-8: this check had no test that could
    /// fail). With 1 MiB or more left, or the space unknown, it is a plain
    /// failure.
    #[test]
    fn a_failure_with_less_than_one_mib_free_is_a_full_disk() {
        use std::os::unix::process::ExitStatusExt;
        let failed = std::process::ExitStatus::from_raw(1 << 8);
        let full = |free: Option<u64>| {
            failed_tool(&failed, "broken image", free, Program::OwnUnpacker)
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::ENOSPC)
        };
        assert!(full(Some(0)));
        assert!(full(Some(1024 * 1024 - 1)));
        assert!(!full(Some(1024 * 1024)));
        assert!(!full(None));
    }

    /// Where the file system cannot swap two folders in one step (it
    /// answers EINVAL, ENOSYS or EOPNOTSUPP), the new app still takes the
    /// old one's place, in two steps (review S5-8: this fallback had no test
    /// that could fail). Any other error of the one-step swap is the swap's
    /// error, and the old app stays.
    #[test]
    fn a_file_system_without_one_step_swaps_still_gets_the_new_app() {
        let setup = || {
            let d = tempfile::tempdir().unwrap();
            let appdir = d.path().join("AppDir");
            fs::create_dir(&appdir).unwrap();
            fs::write(appdir.join("AppRun"), "old").unwrap();
            let new = d.path().join("new");
            fs::create_dir(&new).unwrap();
            fs::write(new.join("AppRun"), "new").unwrap();
            let old = d.path().join(".old-1");
            (d, appdir, new, old)
        };
        for errno in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP] {
            let (_d, appdir, new, old) = setup();
            let refused = move |_: &Path, _: &Path| Err(io::Error::from_raw_os_error(errno));
            swap_into_place_with(&new, &appdir, &old, Some(&refused))
                .unwrap_or_else(|e| panic!("errno {errno}: {e:#}"));
            assert_eq!(fs::read_to_string(appdir.join("AppRun")).unwrap(), "new");
            assert_eq!(fs::read_to_string(old.join("AppRun")).unwrap(), "old");
            assert!(fs::symlink_metadata(&new).is_err());
        }
        let (_d, appdir, new, old) = setup();
        let refused = |_: &Path, _: &Path| Err(io::Error::from_raw_os_error(libc::EACCES));
        assert!(swap_into_place_with(&new, &appdir, &old, Some(&refused)).is_err());
        assert_eq!(fs::read_to_string(appdir.join("AppRun")).unwrap(), "old");
        assert!(fs::symlink_metadata(&old).is_err());
    }

    /// Unpacking checks the free space before it starts (review S5-8: the
    /// check itself was tested, its call was not). A sparse AppImage of
    /// 4 TiB needs about 12 TiB, which no test machine has free: unpacking
    /// refuses before it writes or tries anything.
    #[test]
    fn unpacking_checks_free_space_before_it_starts() {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("Huge.AppImage");
        let size: u64 = 4 << 40;
        File::create(&source).unwrap().set_len(size).unwrap();
        let info = sam_detect::appimage::AppImageInfo {
            path: source.clone(),
            size,
            is_elf: true,
            magic: true,
            kind: AppImageType::Type2,
            payload: sam_detect::appimage::PayloadFormat::Squashfs,
            payload_offset: Some(0),
            payload_size: None,
            compression: None,
            arch: Some("x86_64".into()),
            notes: vec![],
        };
        let root = d.path().join("unpacked");
        let mut log = Vec::new();
        let e = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &root,
                limits: Limits {
                    max_bytes: u64::MAX / 4,
                    ..Limits::default()
                },
                allow_fallback: false,
                isolation: None,
            },
            &mut log,
        )
        .unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("not enough free space"), "{text}");
        assert!(log.is_empty(), "{}", String::from_utf8_lossy(&log));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0, "unpacking began");
    }
}
