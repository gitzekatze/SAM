//! Kernel security features: Landlock and seccomp.
//!
//! * Landlock is applied *inside* the sandbox by `sam-jail-run --sandbox-exec`
//!   (a Landlock domain cannot set up mounts, so it must come after bwrap).
//!   Reads stay allowed everywhere the mounts allow; writes are limited to the
//!   locations the profile grants read/write. This is defense in depth for the
//!   bind-mount layout, not a complete sandbox.
//!   It also scopes abstract UNIX sockets (Landlock ABI 6): the app cannot
//!   connect to abstract sockets created outside the sandbox, e.g. XWayland's
//!   `@/tmp/.X11-unix/X0`, which is reachable whenever the app shares the
//!   host network namespace.
//! * Seccomp filters are built from one table of rules (`RULES`) and loaded
//!   by the same helper right before exec: a baseline filter (on by default; without
//!   nested sandboxes it blocks what Flatpak's default filter blocks except
//!   `ptrace`, some `personality` values and `modify_ldt`, and more: see
//!   docs/security.md) and an optional strict one. Loading them in the helper rather
//!   than via `bwrap --seccomp <fd>` also works when bwrap runs under pasta,
//!   which does not pass extra file descriptors on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use sam_core::permissions::*;
use sam_core::sandbox::CheckedPlace;
use sam_core::util::expand_home;
use sam_core::HostInfo;
use sam_core::{errln, outln};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SandboxSpec {
    pub landlock: Option<LandlockSpec>,
    #[serde(default)]
    pub seccomp: Option<SeccompSpec>,
    /// Sandbox check: run these checks instead of the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<crate::probe::ProbePlan>,
    /// The app's own variables ([`sam_core::SandboxCommand::exec_env`]):
    /// set once every layer is in place, for the app alone (review SB-5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<(String, String)>,
    /// The places SAM bound as it judged them
    /// ([`sam_core::SandboxCommand::checked_places`]): checked first, before
    /// Landlock, the syscall filter and the app ([`sandbox_exec`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<CheckedPlace>,
}

/// Why SAM's helper ends a start at a place ([`PlaceRefusal`]), in the
/// words of its report to SAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceWhy {
    /// A link lies at the place or on its way.
    Link,
    /// Nothing is there.
    Gone,
    /// It cannot be opened.
    Unreadable,
    /// Another file or folder is there.
    Other,
    /// The very file or folder, but not through the mount SAM had made.
    Moved,
    /// The kernel does not say whether a place is the root of a mount.
    KernelCannotTell,
}

impl PlaceWhy {
    /// Why, from what the check found. A kernel without `openat2` (before
    /// Linux 5.6) cannot check, like one without the mount-root answer.
    fn of(m: &sam_core::place_check::Mismatch) -> PlaceWhy {
        use sam_core::place_check::Mismatch;
        match m {
            Mismatch::NotReached(e) if e.raw_os_error() == Some(libc::ELOOP) => PlaceWhy::Link,
            Mismatch::NotReached(e) if e.raw_os_error() == Some(libc::ENOENT) => PlaceWhy::Gone,
            Mismatch::NotReached(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                PlaceWhy::KernelCannotTell
            }
            Mismatch::NotReached(_) => PlaceWhy::Unreadable,
            // Another folder holds a covered place, or something else than
            // the cover is mounted there: not what SAM chose.
            Mismatch::Other { .. } | Mismatch::OtherParent { .. } | Mismatch::NotTheCover => {
                PlaceWhy::Other
            }
            Mismatch::NotAMount => PlaceWhy::Moved,
            Mismatch::MountUnknown => PlaceWhy::KernelCannotTell,
        }
    }

    const WORDS: [(PlaceWhy, &'static str); 6] = [
        (PlaceWhy::Link, "link"),
        (PlaceWhy::Gone, "gone"),
        (PlaceWhy::Unreadable, "unreadable"),
        (PlaceWhy::Other, "other"),
        (PlaceWhy::Moved, "moved"),
        (PlaceWhy::KernelCannotTell, "kernel"),
    ];
    fn word(self) -> &'static str {
        Self::WORDS
            .iter()
            .find(|(w, _)| *w == self)
            .map_or("other", |(_, s)| s)
    }
    fn of_word(word: &str) -> Option<PlaceWhy> {
        Self::WORDS
            .iter()
            .find(|(_, s)| *s == word)
            .map(|(w, _)| *w)
    }
}

/// A place that is not what SAM chose for this start, found by SAM's
/// helper inside the finished sandbox: which one (its number in
/// [`SandboxSpec::places`]), why, and the filesystem found there. The
/// helper reports it to SAM on its private channel, which the app never
/// reaches, and SAM says it in the person's words ([`PlaceRefusal::message`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceRefusal {
    pub index: usize,
    pub why: PlaceWhy,
    pub found_filesystem: Option<u64>,
}

/// How the helper's report of a refused place starts.
const PLACES_REFUSED: &str = "places: refused ";

impl PlaceRefusal {
    /// The helper's report: `places: refused INDEX WHY FILESYSTEM`.
    pub fn line(&self) -> String {
        let fs = self
            .found_filesystem
            .map_or_else(|| "-".to_string(), |f| format!("{f:x}"));
        format!("{PLACES_REFUSED}{} {} {fs}", self.index, self.why.word())
    }

    /// The refusal in a report of SAM's helper, if it is one.
    pub fn from_report(report: &str) -> Option<PlaceRefusal> {
        let mut words = report.trim().strip_prefix(PLACES_REFUSED)?.split(' ');
        let index = words.next()?.parse().ok()?;
        let why = PlaceWhy::of_word(words.next()?)?;
        let found_filesystem = match words.next()? {
            "-" => None,
            hex => Some(u64::from_str_radix(hex, 16).ok()?),
        };
        Some(PlaceRefusal {
            index,
            why,
            found_filesystem,
        })
    }

    /// What SAM tells the person: the place as they know it, that the
    /// start ended before the app ran, the filesystems where they differ,
    /// and that a new start checks again ("Try again", the only way on).
    /// With `own_link`, the link the app left in its own home on the way to
    /// the place ([`link_in_private_home`]): then trying again does not help
    /// until that link is gone, and the message says what to look at
    /// instead, as SAM's look at the places Bubblewrap makes says it, and
    /// asks the person to remove nothing.
    pub fn message(&self, places: &[CheckedPlace], own_link: Option<&Path>) -> String {
        let place = places.get(self.index);
        let named = place.map_or_else(
            || sam_core::i18n::tr("a granted place"),
            |p| sam_core::util::tildify(&p.at),
        );
        if let Some(link) = own_link.filter(|_| self.why == PlaceWhy::Link) {
            return sam_core::i18n::trf(
                "SAM stopped the start before the app ran: the home SAM keeps for the app holds a link at {link} on the way to {place}, so {place} cannot be shown as SAM chose it. Look at it in your file manager: if you made it, put the folder itself in its place; if you did not, the app made it.",
                &[("link", &link.display()), ("place", &named)],
            );
        }
        if self.why == PlaceWhy::KernelCannotTell {
            return sam_core::i18n::trf(
                "SAM stopped the start before the app ran: this kernel does not say whether {place} is shown through the mount SAM made there, so SAM cannot check it (Linux 5.8 or newer is needed).",
                &[("place", &named)],
            );
        }
        let covered = place
            .is_some_and(|p| matches!(p.expect, sam_core::place_check::Expect::CoveredIn { .. }));
        let mut text = if covered {
            // A place SAM hides: the cover would land elsewhere, or is not
            // the one SAM put there.
            sam_core::i18n::trf(
                "SAM stopped the start before the app ran: {place} is not hidden the way SAM chose for this start; something changed it or the folder that holds it while the start was prepared.",
                &[("place", &named)],
            )
        } else if place.is_some_and(|p| !p.folder) {
            sam_core::i18n::trf(
                "SAM stopped the start before the app ran: {place} is not the file SAM chose for this start; something changed it while the start was prepared.",
                &[("place", &named)],
            )
        } else {
            sam_core::i18n::trf(
                "SAM stopped the start before the app ran: {place} is not the folder SAM chose for this start; something changed it while the start was prepared.",
                &[("place", &named)],
            )
        };
        let chosen = place.map_or(0, |p| p.filesystem);
        if let Some(found) = self
            .found_filesystem
            .filter(|f| chosen != 0 && *f != chosen)
        {
            text.push(' ');
            text.push_str(&sam_core::i18n::trf(
                "SAM chose it on {chosen}; inside the sandbox the place lies on {found}.",
                &[
                    ("chosen", &sam_core::place_check::filesystem_name(chosen)),
                    ("found", &sam_core::place_check::filesystem_name(found)),
                ],
            ));
        }
        text.push(' ');
        text.push_str(&sam_core::i18n::tr("Try again."));
        text
    }
}

/// The link that the app left in the private home SAM keeps for it
/// between starts (`private_home`, shown at `home`) on the way to `place`,
/// if there is one. Such a link lies in the app's own files, so the
/// sandbox follows it at every start and the place check ends every start
/// there; only removing it helps.
pub fn link_in_private_home(private_home: &Path, home: &Path, place: &Path) -> Option<PathBuf> {
    let rel = place.strip_prefix(home).ok()?;
    let mut at = private_home.to_path_buf();
    for part in rel.components() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => return Some(at),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    None
}

/// Step 0 of [`sandbox_exec`]: whether each place SAM bound is exactly
/// what SAM chose (`sam_core::place_check::check`: the root of a mount
/// that shows the very file or folder SAM opened, reached without any
/// link). The number of places checked, or the first that is not, with
/// what the check found there.
pub fn check_places(
    places: &[CheckedPlace],
) -> Result<usize, (PlaceRefusal, sam_core::place_check::Mismatch)> {
    use sam_core::place_check;
    for (index, p) in places.iter().enumerate() {
        let Err(m) = place_check::check(&p.at, &p.expect) else {
            continue;
        };
        let why = PlaceWhy::of(&m);
        // What lies there now, wherever a link leads: only for the message.
        let found_filesystem = place_check::open_path(&p.at)
            .and_then(|fd| place_check::filesystem_type(&fd))
            .ok();
        return Err((
            PlaceRefusal {
                index,
                why,
                found_filesystem,
            },
            m,
        ));
    }
    Ok(places.len())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SeccompSpec {
    /// Also apply the strict filter on top of the baseline.
    pub strict: bool,
    /// Nested sandboxes allowed (Chromium, Electron, WebKit's bwrap):
    /// keep unshare/setns and the mount family.
    pub allow_userns: bool,
    /// Bluetooth sockets allowed (the Bluetooth switch).
    #[serde(default)]
    pub bluetooth: bool,
    /// The program the app starts is a 32-bit x86 program: its 32-bit
    /// calls go through the same rules (see [`seccomp_program`]) instead
    /// of ending it. Off for every other app, whose 32-bit calls still end
    /// the process. No effect on other processors.
    #[serde(default)]
    pub i386: bool,
    /// The filter of SAM's unpack sandboxes (the tools', also used for
    /// GnuPG and the preview, and the AppImage's own unpacker's), never an
    /// app's: it also refuses the calls that make a memory file
    /// (`memfd_create`, `memfd_secret`) and System V shared memory
    /// (`shmget`) with "not implemented", so no unpacking program keeps
    /// memory files the address-space limit does not count (spec B1-1,
    /// reviews S1 of #226 and S-1 of its third round). A program then
    /// takes its path for an old kernel: a temporary file, which the
    /// file-size limit and the free-space check count. Kernel memory such
    /// as pipe buffers and System V message queues stays outside that
    /// limit. It is bounded only per process, by the open-file limit,
    /// which SAM does not lower, and per IPC namespace.
    #[serde(default)]
    pub unpacking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LandlockSpec {
    /// Paths that are readable and executable.
    pub read: Vec<PathBuf>,
    /// Paths that are fully writable.
    pub write: Vec<PathBuf>,
}

/// Writable locations implied by a permission set (sandbox paths).
/// `user_folders`: the user folders the start's plan shows writable
/// ([`sam_sandbox::writable_user_folders`]), the one answer the mounts take
/// too. `extra_folders`: the extra writable folders the start's plan shows
/// writable, at the place the sandbox shows them
/// ([`sam_sandbox::writable_extra_folders`]): one the plan leaves out or
/// shows read-only gets no rule of its own (the home's rule, the extra
/// sockets and the user folders are made as before). `extra_write`: paths
/// mounted writable for this launch only, e.g. files passed with "Open
/// with" (else the app could open but not save them). Only paths that are
/// valid text are kept, as the binds keep them: the rules go to SAM's
/// helper as text, and a path that is not text is not bound either.
pub fn landlock_spec(
    p: &PermissionSet,
    host: &HostInfo,
    runtime_dir_in_sandbox: &str,
    user_folders: &[PathBuf],
    extra_folders: &[PathBuf],
    extra_write: &[PathBuf],
) -> LandlockSpec {
    let mut write: Vec<PathBuf> = ["/tmp", "/var/tmp", "/dev", "/proc", runtime_dir_in_sandbox]
        .iter()
        .map(PathBuf::from)
        .collect();
    let fs = &p.filesystem;
    if !fs.home || fs.home_access == Access::Rw {
        // Private home (or full home read/write).
        write.push(host.home.clone());
    } else if let Some(own) = sam_sandbox::reading_kind::own_home_apart(p) {
        // The whole home's reading kind: the home stays read-only, and the
        // app writes its own home where the sandbox shows it, which `HOME`
        // names.
        write.push(own);
    }
    // At the access the sandbox shows each at, from the start's plan: two
    // set to one place at different access are both read-only (stricter
    // wins), and one only "your files" grants follows its rules.
    write.extend(user_folders.iter().cloned());
    // Each extra writable folder as the start's plan shows it, where the
    // sandbox shows it. Taken from the settings at the path as written,
    // which Landlock follows inside the sandbox, one the start leaves out
    // or shows read-only got a write rule anyway: where it leads through a
    // link the app could have planted, inside SAM's own folders, in a
    // start place.
    write.extend(extra_folders.iter().cloned());
    for s in &p.sockets.custom {
        let sp = expand_home(s);
        if sam_sandbox::is_socket(&sp) {
            write.push(sp);
        }
    }
    write.extend(extra_write.iter().cloned());
    // The rules reach SAM's helper as text (the launcher writes them as
    // JSON), and the sandbox binds no place whose path is not text (an
    // optional bind is left out): one such path, an extra folder that is
    // not there yet below a link to a name that is not text, would end
    // the start, which ran without that folder when the rule was the
    // setting's text.
    write.retain(|w| w.to_str().is_some());
    LandlockSpec {
        read: vec![PathBuf::from("/")],
        write,
    }
}

/// Entry point for `sam-jail-run --sandbox-exec <spec> -- <cmd...>`:
/// apply restrictions and exec. Never returns on success.
pub fn sandbox_exec(spec_path: &Path, argv: &[String]) -> Result<()> {
    let spec: SandboxSpec = serde_json::from_slice(
        &std::fs::read(spec_path).context(sam_core::i18n::tr("reading sandbox spec"))?,
    )?;
    let (prog, rest) = argv
        .split_first()
        .context(sam_core::i18n::tr("no command given"))?;
    // SAM's private channel, read before the app's variables are set: one
    // of them cannot redirect the report.
    let status_fd = std::env::var("SAM_STATUS_FD")
        .ok()
        .and_then(|v| v.parse::<i32>().ok());
    let mut report: Vec<String> = Vec::new();
    // Step 0, before every layer and before the app: each place SAM bound
    // for this start is exactly the one SAM chose, and each cover SAM put
    // over a place lies in the folder SAM judged. A second program that
    // swapped one of them (the home, a grant, an opened file, a pin, a
    // lock, a socket, the folder holding a cover) for a link, or for
    // another file or folder, between SAM's look and Bubblewrap's mount
    // ends the start
    // here; it is reported to SAM on its private channel, and nothing of
    // the app runs. A move made later, while the app runs, is not caught.
    match check_places(&spec.places) {
        // Said only where there are places: a start without any has
        // nothing to check, and the app page shows this report.
        Ok(0) => {}
        Ok(n) => report.push(format!("places: {n} checked")),
        Err((refused, found)) => {
            if let Some(fd) = status_fd {
                let line = format!("{}\n", refused.line());
                // SAFETY: `line` is a valid buffer of line.len() bytes; `fd` was handed to this process for this one report and is not used afterwards.
                unsafe {
                    libc::write(fd, line.as_ptr().cast(), line.len());
                    libc::close(fd);
                }
            }
            let at = spec
                .places
                .get(refused.index)
                .map(|p| p.at.display().to_string())
                .unwrap_or_default();
            bail!(
                "{}",
                sam_core::i18n::trf(
                    "SAM's place check ended the start before the app ran: {place} is not what SAM chose for this start ({why})",
                    &[("place", &at), ("why", &found)],
                )
            );
        }
    }
    if let Some(ll) = &spec.landlock {
        match apply_landlock(ll) {
            Ok((status, enforced)) => {
                report.push(format!("landlock: {status}"));
                if let Some(fully) = enforced {
                    report.push(scope_report(fully, sam_core::host::landlock_abi()).into());
                }
            }
            Err(e) => {
                errln!("sam-jail: landlock not applied: {e:#}");
                report.push(format!("landlock: NOT applied ({e})"));
            }
        }
    }
    if let Some(sc) = &spec.seccomp {
        // A filter that fails to load must stop the launch: running without
        // it while the UI says it is on would be false confidence.
        apply_seccomp(sc).context(sam_core::i18n::tr("loading the seccomp filter"))?;
        report.push(format!(
            "seccomp: {} loaded",
            if sc.strict { "strict" } else { "baseline" }
        ));
    }
    // Only now, with every layer in place, the app's own variables: this
    // helper's loader has long finished, so LD_PRELOAD, LD_LIBRARY_PATH,
    // LD_AUDIT and the like act on the app alone, inside its layers
    // (review SB-5). The sandbox check below sees them as the app will.
    set_app_variables(&spec.env);
    // Report to SAM on a private fd, then close it before the app runs, so
    // the app cannot forge or read the report.
    if let Some(plan) = &spec.probe {
        // Every layer is in place: check what the app would get, report, stop.
        let r = crate::probe::run(plan, &report.join("; "));
        outln!(
            "{}{}",
            crate::probe::REPORT_MARKER,
            serde_json::to_string(&r)?
        );
        std::process::exit(0);
    }
    if let Some(fd) = status_fd {
        let line = format!("{}\n", report.join("; "));
        // SAFETY: `line` is a valid buffer of line.len() bytes; `fd` was handed to this process for this one report and is not used afterwards.
        unsafe {
            libc::write(fd, line.as_ptr().cast(), line.len());
            libc::close(fd);
        }
    }
    run_and_reap(prog, rest)
}

/// Sets the app's own variables in this process, whose children inherit
/// them. A name the environment cannot hold (empty, with `=` or NUL) or a
/// value with NUL is left out, and so is SAM's status channel.
fn set_app_variables(env: &[(String, String)]) {
    for (k, v) in env {
        let holds = !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0');
        if holds && k != "SAM_STATUS_FD" {
            std::env::set_var(k, v);
        }
    }
}

/// Starts the app and stays until its last process has ended, not only the
/// first: many start scripts (Pulsar, WezTerm) launch the real program in
/// the background and exit at once, and when the first process of a
/// Bubblewrap sandbox ends, the whole sandbox ends with it. As subreaper the
/// helper inherits such background processes and waits for them too.
/// Returns the exit status of the program it started.
fn run_and_reap(prog: &str, args: &[String]) -> Result<()> {
    // SAFETY: plain prctl; only changes who reaps orphaned descendants.
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: the program a sandbox runs"
    )]
    let mut cmd = Command::new(prog);
    let child = cmd
        .args(args)
        .env_remove("SAM_STATUS_FD")
        .spawn()
        .with_context(|| format!("starting {prog}"))?;
    let main = child.id() as libc::pid_t;
    // Closing the app (sam-jail stop) signals every process in the sandbox;
    // the helper outlives them so they can quit cleanly. Set only here, in
    // the helper: an ignored signal would be inherited by the app.
    // SAFETY: setting signal dispositions to SIG_IGN.
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(sig, libc::SIG_IGN);
        }
    }
    let mut code = 0;
    loop {
        let mut status = 0;
        // SAFETY: waitpid on any child, status points to a local.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break; // ECHILD: nothing of the app is left
        }
        if pid == main {
            code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            };
        }
    }
    std::process::exit(code)
}

/// The helper's report item when Landlock fences abstract UNIX sockets.
pub const ABSTRACT_SCOPED: &str = "abstract sockets: scoped";

/// What the helper reports about the abstract-socket fence (Landlock ABI 6,
/// Linux 6.12), once Landlock itself is in place: its own item, because an
/// older kernel drops the fence without a word and Landlock then only reads
/// "partially enforced" (review K-1). `fully`: every part of the ruleset
/// was applied; `abi`: the kernel's Landlock version.
fn scope_report(fully: bool, abi: Option<u32>) -> &'static str {
    if fully || abi.is_some_and(|v| v >= 6) {
        ABSTRACT_SCOPED
    } else {
        "abstract sockets: NOT scoped (needs Linux 6.12)"
    }
}

/// Applies the ruleset: how it was enforced, and whether every part of it
/// (the abstract-socket fence too) was; `None` when nothing was.
fn apply_landlock(spec: &LandlockSpec) -> Result<(String, Option<bool>)> {
    use landlock::{
        path_beneath_rules, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, Scope, ABI,
    };
    let abi = ABI::V3;
    let read = AccessFs::from_read(abi);
    let all = AccessFs::from_all(abi);
    let write_existing: Vec<&PathBuf> = spec.write.iter().filter(|p| p.exists()).collect();
    // Best effort: kernels before 6.12 (ABI 6) ignore the scope.
    let status = Ruleset::default()
        .handle_access(all)
        .map_err(|e| anyhow!("{e}"))?
        .scope(Scope::AbstractUnixSocket)
        .map_err(|e| anyhow!("{e}"))?
        .create()
        .map_err(|e| anyhow!("{e}"))?
        .add_rules(path_beneath_rules(&spec.read, read))
        .map_err(|e| anyhow!("{e}"))?
        .add_rules(path_beneath_rules(&write_existing, all))
        .map_err(|e| anyhow!("{e}"))?
        .restrict_self()
        .map_err(|e| anyhow!("{e}"))?;
    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => ("fully enforced".into(), Some(true)),
        RulesetStatus::PartiallyEnforced => ("partially enforced".into(), Some(false)),
        RulesetStatus::NotEnforced => ("not enforced (kernel too old)".into(), None),
    })
}

/// Who a row of the filter applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// Every app: the baseline filter, on by default.
    Baseline,
    /// Apps without nested sandboxes. Nested sandboxes (Chromium,
    /// Electron, WebKit's bwrap) need namespaces and mounts; without them
    /// nothing inside does.
    WithoutNested,
    /// Apps with the strict filter on, on top of the baseline.
    Strict,
    /// SAM's unpack sandboxes only ([`SeccompSpec::unpacking`]), never an
    /// app: apps keep these calls, and the review list, which describes
    /// the apps' filter, leaves these rows out.
    Unpacking,
}

/// Which uses of a call a row refuses. An argument is compared by its
/// lower 32 bits only: the kernel reads `ioctl`'s request, `socket`'s
/// family and `clone`'s flags no wider, so a value with something in the
/// upper half is the same request to it (review R74).
#[derive(Clone, Copy, Debug)]
enum Uses {
    /// Every use.
    All,
    /// When argument number `.0` is one of these values.
    ArgIs(u32, &'static [u32]),
    /// When argument number `.0` has this bit set.
    ArgHasBit(u32, u32),
    /// When argument number `.0` is a socket family the app may not open:
    /// one outside [`SOCKET_FAMILIES`], or Bluetooth without its switch.
    FamilyNotAllowed(u32),
}

/// One row of the filter: a call, whom the row applies to, which uses it
/// refuses, and the error a refused call answers.
#[derive(Debug)]
struct Rule {
    /// The call's name, as docs/syscalls-reviewed.txt says it.
    name: &'static str,
    /// Its number on this processor; none where this processor has no
    /// such call.
    nr: Option<u32>,
    /// Its 32-bit x86 numbers, older forms of the same call included.
    i386: &'static [u32],
    scope: Scope,
    uses: Uses,
    errno: i32,
}

impl Rule {
    /// Whether the row is part of the filter for `spec`.
    fn applies(&self, spec: &SeccompSpec) -> bool {
        match self.scope {
            Scope::Baseline => true,
            Scope::WithoutNested => !spec.allow_userns,
            Scope::Strict => spec.strict,
            Scope::Unpacking => spec.unpacking,
        }
    }
}

/// A call's name from its libc constant: `SYS_mount` is "mount".
const fn call_name(constant: &'static str) -> &'static str {
    constant.split_at("SYS_".len()).1
}

/// This processor's number of a call only x86-64 has; none elsewhere.
#[cfg(target_arch = "x86_64")]
macro_rules! x86_only {
    ($sys:ident) => {
        Some(libc::$sys as u32)
    };
}
#[cfg(not(target_arch = "x86_64"))]
macro_rules! x86_only {
    ($sys:ident) => {
        None
    };
}

/// A row of [`RULES`], named after its libc constant, with this
/// processor's number from libc: `row!(SYS_mount, [21], WithoutNested)`
/// refuses every use of `mount` with "not permitted"; the 32-bit x86
/// number of `mount` is 21. A fourth and fifth part name the uses refused
/// and the error; `x86_only` marks a call only x86-64 has.
macro_rules! row {
    (x86_only $sys:ident, $i386:expr, $scope:ident) => {
        row!(@ $sys, x86_only!($sys), $i386, $scope, Uses::All, libc::EPERM)
    };
    ($sys:ident, $i386:expr, $scope:ident) => {
        row!($sys, $i386, $scope, Uses::All, libc::EPERM)
    };
    ($sys:ident, $i386:expr, $scope:ident, $uses:expr, $errno:expr) => {
        row!(@ $sys, Some(libc::$sys as u32), $i386, $scope, $uses, $errno)
    };
    (@ $sys:ident, $nr:expr, $i386:expr, $scope:ident, $uses:expr, $errno:expr) => {
        Rule {
            name: call_name(stringify!($sys)),
            nr: $nr,
            i386: &$i386,
            scope: Scope::$scope,
            uses: $uses,
            errno: $errno,
        }
    };
}

/// What the syscall filter refuses: one row per call, with this
/// processor's number and the 32-bit x86 numbers side by side, so a call
/// added for one is added for the other. Every call not named here is
/// allowed: the filter is a deny list (contract `kernel-seccomp`), and
/// docs/syscalls-reviewed.txt says what it does with every call
/// ([`review_statuses`]). [`seccomp_program`] turns the rows into the
/// filter program.
const RULES: &[Rule] = &[
    // The baseline: kernel interfaces no desktop app needs and that have
    // a history of exploits: modules, kexec, BPF, perf, keyrings,
    // userfaultfd, handle-based opens, io_uring.
    row!(SYS_kexec_load, [283], Baseline),
    // On every processor (it sat with the x86-only calls, so ARM did not
    // block it; found by the review list test on ARM). 32-bit x86 has no
    // such call.
    row!(SYS_kexec_file_load, [], Baseline),
    row!(SYS_init_module, [128], Baseline),
    row!(SYS_finit_module, [350], Baseline),
    row!(SYS_delete_module, [129], Baseline),
    row!(SYS_reboot, [88], Baseline),
    row!(SYS_swapon, [87], Baseline),
    row!(SYS_swapoff, [115], Baseline),
    row!(SYS_acct, [51], Baseline),
    row!(SYS_settimeofday, [79, 25 /* stime */], Baseline),
    row!(
        SYS_clock_settime,
        [264, 404 /* clock_settime64 */],
        Baseline
    ),
    row!(SYS_adjtimex, [124], Baseline),
    // The same as adjtimex and quotactl through another door (audit
    // S-F10: the siblings were blocked, these were not).
    row!(
        SYS_clock_adjtime,
        [343, 405 /* clock_adjtime64 */],
        Baseline
    ),
    row!(SYS_quotactl, [131], Baseline),
    row!(SYS_quotactl_fd, [443], Baseline),
    row!(SYS_bpf, [357], Baseline),
    row!(SYS_perf_event_open, [336], Baseline),
    row!(SYS_userfaultfd, [374], Baseline),
    row!(SYS_keyctl, [288], Baseline),
    row!(SYS_add_key, [286], Baseline),
    row!(SYS_request_key, [287], Baseline),
    row!(SYS_open_by_handle_at, [342], Baseline),
    row!(SYS_name_to_handle_at, [341], Baseline),
    row!(SYS_vhangup, [111], Baseline),
    row!(SYS_syslog, [103], Baseline),
    // io_uring: a frequent source of kernel privilege escalations,
    // blocked by Docker, ChromeOS and Android too. Programs that use it
    // fall back to ordinary I/O when it is refused.
    row!(SYS_io_uring_setup, [425], Baseline),
    row!(SYS_io_uring_enter, [426], Baseline),
    row!(SYS_io_uring_register, [427], Baseline),
    // Blocked by Flatpak's default filter too, and needed by no desktop
    // app (review R69; owner, 2026-11-25): the NUMA memory calls (which
    // memory banks of a many-processor server a program uses; reading
    // them tells another process's placement, changing them moves pages
    // of the machine). `chroot` is with the namespace calls below:
    // Chromium's own sandbox needs it.
    row!(SYS_mbind, [274], Baseline),
    row!(SYS_move_pages, [317], Baseline),
    row!(SYS_migrate_pages, [294], Baseline),
    row!(SYS_get_mempolicy, [275], Baseline),
    row!(SYS_set_mempolicy, [276], Baseline),
    row!(SYS_set_mempolicy_home_node, [450], Baseline),
    // Calls only x86-64 has (and 32-bit x86).
    row!(x86_only SYS_iopl, [110], Baseline),
    row!(x86_only SYS_ioperm, [101], Baseline),
    row!(x86_only SYS_uselib, [86], Baseline),
    // Typing into the terminal of the app's parent: TIOCSTI and
    // TIOCLINUX (0x541C; libc has no name for it).
    row!(
        SYS_ioctl,
        [54],
        Baseline,
        Uses::ArgIs(1, &[libc::TIOCSTI as u32, 0x541C]),
        libc::EPERM
    ),
    // Only the families in SOCKET_FAMILIES, as in Flatpak (audit S-F7).
    // `socketpair` makes its sockets as `socket` does, so it would load
    // and open any other family as well (a usable pair of TIPC sockets,
    // for one; review R66).
    row!(
        SYS_socket,
        [359],
        Baseline,
        Uses::FamilyNotAllowed(0),
        libc::EAFNOSUPPORT
    ),
    row!(
        SYS_socketpair,
        [360],
        Baseline,
        Uses::FamilyNotAllowed(0),
        libc::EAFNOSUPPORT
    ),
    // Without nested sandboxes nothing inside needs namespaces or mounts.
    row!(SYS_unshare, [310], WithoutNested),
    row!(SYS_setns, [346], WithoutNested),
    row!(SYS_mount, [21], WithoutNested),
    row!(SYS_umount2, [52, 22 /* umount */], WithoutNested),
    row!(SYS_pivot_root, [217], WithoutNested),
    row!(SYS_open_tree, [428], WithoutNested),
    row!(SYS_move_mount, [429], WithoutNested),
    row!(SYS_fsopen, [430], WithoutNested),
    row!(SYS_fsmount, [432], WithoutNested),
    row!(SYS_fsconfig, [431], WithoutNested),
    row!(SYS_fspick, [433], WithoutNested),
    row!(SYS_mount_setattr, [442], WithoutNested),
    // open_tree and mount_setattr in one call (Linux 6.15): blocked like
    // the two it combines (review R67). The libc crate has no name for it
    // yet; its number is 467 on x86_64, i386 and aarch64, the only
    // processors the filter supports.
    Rule {
        name: "open_tree_attr",
        nr: Some(467),
        i386: &[467],
        scope: Scope::WithoutNested,
        uses: Uses::All,
        errno: libc::EPERM,
    },
    // Changing the root folder (review R69, as in Flatpak). It needs a
    // right the app has only in a namespace of its own, so the kernel
    // refuses it there anyway; with nested sandboxes Chromium's sandbox
    // (Electron, CEF) uses it to drop the file system, and refusing it
    // would push apps to `--no-sandbox`.
    row!(SYS_chroot, [61], WithoutNested),
    // clone() can make a user namespace as well as unshare() can (review
    // K-2): refused when its flags ask for one. A thread or a plain child
    // process stays allowed.
    row!(
        SYS_clone,
        [120],
        WithoutNested,
        Uses::ArgHasBit(0, libc::CLONE_NEWUSER as u32),
        libc::EPERM
    ),
    // clone3 keeps its flags in memory, where no filter can read them, so
    // it is refused as a whole (review K-2). "Not implemented" makes the C
    // library fall back to clone(), whose flags the row above checks, as
    // in Flatpak.
    row!(SYS_clone3, [435], WithoutNested, Uses::All, libc::ENOSYS),
    // The strict filter: `ptrace` and every call that reaches into
    // another process as far (its memory, its descriptors, its kernel
    // objects), and `personality` (review R68: the help text promised
    // these, three were missing). The NUMA memory calls the strict filter
    // used to add are in the baseline since review R69. `ptrace` and
    // `personality` stay here: crash reporters and Wine use them, and
    // programs ask `personality` for their mode. The full promise is
    // written in `docs/security.md`, section "strict filter".
    row!(SYS_ptrace, [26], Strict),
    row!(SYS_process_vm_writev, [348], Strict),
    row!(SYS_process_vm_readv, [347], Strict),
    row!(SYS_process_madvise, [440], Strict),
    row!(SYS_pidfd_getfd, [438], Strict),
    row!(SYS_kcmp, [349], Strict),
    row!(SYS_personality, [136], Strict),
    // SAM's unpack sandboxes only: memory in a memory file (`memfd_create`,
    // or `memfd_secret`, whose pages stay in the file after `munmap`) or in
    // System V shared memory lies outside the address-space limit, the
    // unpacking's limit where no memory cgroup can be made. "Not
    // implemented" makes a program use a temporary file instead (spec
    // B1-1). Browsers and Electron apps need these calls, so apps keep
    // them. The 32-bit numbers are the direct calls, never used today: the
    // unpack sandboxes end every 32-bit call. Were they ever given a 32-bit
    // part, `ipc` (117) would need a row as well, since it reaches `shmget`.
    row!(SYS_memfd_create, [356], Unpacking, Uses::All, libc::ENOSYS),
    row!(SYS_memfd_secret, [447], Unpacking, Uses::All, libc::ENOSYS),
    row!(SYS_shmget, [395], Unpacking, Uses::All, libc::ENOSYS),
];

/// What the filter does with each call it names, as the review list says
/// it: "blocked" (always), "blocked unless nested sandboxes" (nested
/// sandboxes need namespaces and mounts), "blocked by the strict filter"
/// (only with the strict filter on) or "limited" (only some uses refused:
/// `ioctl` typing into the terminal, `socket` and `socketpair` the
/// families outside [`SOCKET_FAMILIES`], `clone` a new user namespace
/// without nested sandboxes). Every other call is allowed (audit S-F10:
/// the list said "blocked" for calls the default filter allows). The
/// calls only x86-64 has are "blocked" on every processor: elsewhere
/// there is no such call, and the list is shared. The rows only SAM's
/// unpack sandboxes use are not the apps' filter, so they are left out.
pub fn review_statuses() -> BTreeMap<&'static str, &'static str> {
    RULES
        .iter()
        .filter(|r| r.scope != Scope::Unpacking)
        .map(|r| {
            let status = match (r.uses, r.scope) {
                (Uses::All, Scope::Baseline) => "blocked",
                (Uses::All, Scope::WithoutNested) => "blocked unless nested sandboxes",
                (Uses::All, Scope::Strict) => "blocked by the strict filter",
                _ => "limited",
            };
            (r.name, status)
        })
        .collect()
}

/// Socket families every app may open: local sockets, the internet (the
/// network namespace decides whether it leads anywhere) and netlink (the
/// kernel's status channel: network interfaces, device events; glib, udev
/// and Chromium need it). Everything else answers "family not supported",
/// as in Flatpak: virtual-machine sockets (`AF_VSOCK`, not tied to the
/// network namespace), raw packets, kernel crypto (`AF_ALG`) and the other
/// rarely used families with a history of kernel bugs (audit S-F7).
/// Bluetooth only with the Bluetooth switch.
pub const SOCKET_FAMILIES: &[i32] = &[
    libc::AF_UNIX,
    libc::AF_INET,
    libc::AF_INET6,
    libc::AF_NETLINK,
];

/// socketcall's 32-bit x86 number: the call through which older C
/// libraries open sockets, passing the family in memory.
const SOCKETCALL_I386: u32 = 102;

impl SeccompSpec {
    /// The filter has its 32-bit part ([`seccomp_program`], step 1).
    pub fn filters_32_bit_calls(&self) -> bool {
        self.i386 && cfg!(target_arch = "x86_64")
    }

    /// The filter has its 32-bit part and no row of it names socketcall,
    /// so a 32-bit socket made through socketcall is not limited to the
    /// families (the gap in [`seccomp_program`], step 1). The app page and
    /// the sandbox check say so. Read from the rows, so a row that closes
    /// the gap later removes the note with it; `tests/seccomp_decisions.rs`
    /// ties this to what the built program answers.
    pub fn socketcall_unlimited(&self) -> bool {
        self.filters_32_bit_calls()
            && !RULES
                .iter()
                .any(|r| r.applies(self) && r.i386.contains(&SOCKETCALL_I386))
    }
}

// The filter language (classic BPF) as the kernel's seccomp runs it, and
// the call it looks at (`struct seccomp_data`; linux/filter.h,
// linux/seccomp.h, linux/audit.h).
const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS: load a 32-bit word of the call
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K: jump on equal
const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K: jump when a bit is set
const RET_K: u16 = 0x06; // BPF_RET | BPF_K: answer
const RET_ALLOW: u32 = 0x7fff_0000; // SECCOMP_RET_ALLOW
const RET_ERRNO: u32 = 0x0005_0000; // SECCOMP_RET_ERRNO, the error in the low 16 bits
const RET_KILL_PROCESS: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
const NR: u32 = 0; // seccomp_data.nr: the call number
const ARCH: u32 = 4; // seccomp_data.arch: the architecture the call came from
const ARGS: u32 = 16; // seccomp_data.args[0]; 8 bytes per argument, low half first (little endian)
const X32: u32 = 0x4000_0000; // __X32_SYSCALL_BIT of a call number
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

fn stmt(code: u16, k: u32) -> seccompiler::sock_filter {
    jump(code, k, 0, 0)
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> seccompiler::sock_filter {
    seccompiler::sock_filter { code, jt, jf, k }
}

/// The answer "refused with `errno`".
fn refusal(errno: i32) -> seccompiler::sock_filter {
    stmt(RET_K, RET_ERRNO | errno as u32)
}

/// The architecture of this processor's own calls. The filter supports
/// x86-64 and aarch64 (both little endian, as [`ARGS`] assumes).
fn native_arch() -> Result<u32> {
    if cfg!(target_arch = "x86_64") {
        Ok(AUDIT_ARCH_X86_64)
    } else if cfg!(target_arch = "aarch64") {
        Ok(AUDIT_ARCH_AARCH64)
    } else {
        bail!(
            "{}",
            sam_core::i18n::tr("seccomp filters are not supported on this architecture")
        );
    }
}

/// The instructions of one row for one call number. They expect the call
/// number loaded and leave it loaded: a call with another number, or a use
/// the row does not refuse, goes on to the next row.
fn check(nr: u32, rule: &Rule, families: &[u32]) -> Result<Vec<seccompiler::sock_filter>> {
    // Compares of the argument: each either jumps to the refusal right
    // after them or past it, to where the call number is loaded again.
    let (arg, compares) = match rule.uses {
        Uses::All => return Ok(vec![jump(JEQ_K, nr, 0, 1), refusal(rule.errno)]),
        Uses::ArgIs(arg, values) => (arg, one_of(values, true)?),
        Uses::FamilyNotAllowed(arg) => (arg, one_of(families, false)?),
        Uses::ArgHasBit(arg, bit) => (arg, vec![jump(JSET_K, bit, 0, 1)]),
    };
    // Another call number skips the argument's load, the compares and the
    // refusal.
    let skip = u8::try_from(compares.len() + 2).context("too many values for one row")?;
    let mut out = vec![jump(JEQ_K, nr, 0, skip), stmt(LD_W_ABS, ARGS + 8 * arg)];
    out.extend(compares);
    out.extend([refusal(rule.errno), stmt(LD_W_ABS, NR)]);
    Ok(out)
}

/// Compares the loaded argument with each value. With `refuse`, a value
/// that matches goes to the refusal after the compares and none matching
/// goes past it; without, the other way round.
fn one_of(values: &[u32], refuse: bool) -> Result<Vec<seccompiler::sock_filter>> {
    let n = u8::try_from(values.len()).context("too many values for one row")?;
    Ok((0..n)
        .zip(values)
        .map(|(i, v)| {
            // From compare i: the refusal is n - 1 - i instructions ahead.
            let (to_refusal, past_it) = (n - 1 - i, n - i);
            let last = i + 1 == n;
            if refuse {
                jump(JEQ_K, *v, to_refusal, u8::from(last))
            } else {
                jump(JEQ_K, *v, past_it, 0)
            }
        })
        .collect())
}

/// The filter program for `spec`, made from the rows of [`RULES`] that
/// apply to it:
/// 1. For a 32-bit app on x86-64 ([`SeccompSpec::i386`]; review K-3: such
///    apps once ran with no filter at all, and an app could choose that
///    by making its start program 32-bit), a 32-bit x86 call goes through
///    the rows by its 32-bit numbers and is allowed when none refuses it.
///    A call of another architecture jumps past this part. One gap is
///    left, as in Flatpak: socketcall(), through which older C libraries
///    open sockets, passes the family in memory the filter cannot read,
///    so a 32-bit socket made that way is not limited to the families.
/// 2. A call of any architecture other than this processor's ends the
///    process before any number is compared, since a 32-bit number can be
///    a different call here (41 is `dup` there, `socket` here; review
///    R71).
/// 3. Every call through the x32 ABI is refused. x32 programs share the
///    architecture of x86-64 programs but number some calls on their own
///    (x32 `ptrace` is 521, not 101), so refusing each call by its number
///    missed those (audit S-F9). No AppImage is an x32 program.
/// 4. The call goes through the rows by this processor's numbers and is
///    allowed when none refuses it.
///
/// No call number is in two rows (`each_call_number_is_in_one_row`), so
/// the order of the rows changes no answer.
pub fn seccomp_program(spec: &SeccompSpec) -> Result<seccompiler::BpfProgram> {
    let native = native_arch()?;
    let rules: Vec<&Rule> = RULES.iter().filter(|r| r.applies(spec)).collect();
    let mut families: Vec<u32> = SOCKET_FAMILIES.iter().map(|f| *f as u32).collect();
    if spec.bluetooth {
        families.push(libc::AF_BLUETOOTH as u32);
    }
    let mut program = Vec::new();
    if spec.filters_32_bit_calls() {
        let mut part = vec![stmt(LD_W_ABS, NR)];
        for rule in &rules {
            for nr in rule.i386 {
                part.extend(check(*nr, rule, &families)?);
            }
        }
        part.push(stmt(RET_K, RET_ALLOW));
        let skip =
            u8::try_from(part.len()).context("the 32-bit filter is too long for one jump")?;
        program.extend([stmt(LD_W_ABS, ARCH), jump(JEQ_K, AUDIT_ARCH_I386, 0, skip)]);
        program.extend(part);
    }
    program.extend([
        stmt(LD_W_ABS, ARCH),
        jump(JEQ_K, native, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, NR),
        jump(JSET_K, X32, 0, 1),
        refusal(libc::EPERM),
    ]);
    for rule in &rules {
        if let Some(nr) = rule.nr {
            program.extend(check(nr, rule, &families)?);
        }
    }
    program.push(stmt(RET_K, RET_ALLOW));
    Ok(program)
}

/// The filter as `bwrap --seccomp` reads it: the program's instructions,
/// eight bytes each in the machine's byte order.
pub fn filter_bytes(spec: &SeccompSpec) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for i in seccomp_program(spec)? {
        out.extend(i.code.to_ne_bytes());
        out.push(i.jt);
        out.push(i.jf);
        out.extend(i.k.to_ne_bytes());
    }
    Ok(out)
}

fn apply_seccomp(spec: &SeccompSpec) -> Result<()> {
    let prog = seccomp_program(spec)?;
    // Required for unprivileged filters (bwrap sets it too).
    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) takes plain integers and has no memory preconditions.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        bail!("PR_SET_NO_NEW_PRIVS: {}", std::io::Error::last_os_error());
    }
    seccompiler::apply_filter(&prog).map_err(|e| anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::sandbox::sample_context;

    /// The Landlock rules allow writing exactly in the folders the
    /// permissions grant, a user folder at the access the sandbox shows it
    /// at, as the start's plan decides it (the one answer the mounts take
    /// too): Documents read and write set to the same place as Pictures
    /// read-only is not writable (the stricter setting wins).
    #[test]
    fn landlock_allows_writing_exactly_in_granted_folders() {
        let mut ctx = sample_context();
        let spec = |p: &PermissionSet, ctx: &sam_core::LaunchContext| {
            let mut c = ctx.clone();
            c.permissions = p.clone();
            let plan = sam_sandbox::plan::StartPlan::decide(&c, sam_sandbox::plan::Mode::Look);
            let folders = sam_sandbox::writable_user_folders(&c, &plan);
            let extra = sam_sandbox::writable_extra_folders(&plan);
            landlock_spec(p, &c.host, "/run/user/65530", &folders, &extra, &[])
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Rw;
        p.filesystem.music = Access::Ro;
        let s = spec(&p, &ctx);
        assert!(s
            .write
            .contains(&PathBuf::from("/home/sam-sample/Documents")));
        assert!(!s.write.contains(&PathBuf::from("/home/sam-sample/Music")));
        let mut same = p.clone();
        same.filesystem.pictures = Access::Ro;
        let docs = ctx.host.xdg_dir("documents").unwrap().to_path_buf();
        ctx.host.xdg_dirs.insert("pictures".into(), docs.clone());
        let s = spec(&same, &ctx);
        assert!(!s.write.contains(&docs), "{:?}", s.write);
        assert!(
            s.write.contains(&PathBuf::from("/home/sam-sample")),
            "private home is writable"
        );
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        let s = spec(&p, &ctx);
        assert!(
            !s.write.contains(&PathBuf::from("/home/sam-sample")),
            "read-only full home"
        );
    }

    /// With the whole home's reading kind, Landlock lets the app write its
    /// own home where the sandbox shows it (`/run/sam/home`), never the
    /// home, which stays read-only; without the whole home and with the
    /// whole home writable, the home's own place, as before (spec HOME-E,
    /// test T1).
    #[test]
    fn landlock_lets_the_reading_kind_write_its_own_home_and_never_the_home() {
        let mut p = PermissionSet::strict_gui();
        let host = sample_context().host;
        let write =
            |p: &PermissionSet| landlock_spec(p, &host, "/run/user/65530", &[], &[], &[]).write;
        let (home, own) = (
            PathBuf::from("/home/sam-sample"),
            PathBuf::from("/run/sam/home"),
        );
        let w = write(&p);
        assert!(w.contains(&home) && !w.contains(&own), "{w:?}");
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        let w = write(&p);
        assert!(w.contains(&home) && !w.contains(&own), "{w:?}");
        p.filesystem.home_access = Access::Ro;
        let w = write(&p);
        assert!(w.contains(&own), "the app's own home: {w:?}");
        assert!(!w.contains(&home), "the home stays read-only: {w:?}");
    }

    /// A scratch folder beside the test program, outside `/tmp`, where an
    /// extra folder reached through a link counts as one where programs
    /// outside the sandbox listen.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("landlock-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = std::fs::canonicalize(t.path()).unwrap();
        assert!(!real.starts_with("/tmp"), "{}", real.display());
        (t, real)
    }

    /// Landlock's rules for the start of `c`, from its plan `plan`, as the
    /// launcher makes them (`prepare`): the user folders and the extra
    /// writable folders the plan shows writable, and what the start shows
    /// writable besides (`launch_writable_paths`: the starts here have no
    /// bind of SAM's own and no writable app folder).
    fn landlock_of(
        c: &sam_core::LaunchContext,
        plan: &sam_sandbox::plan::StartPlan,
    ) -> LandlockSpec {
        assert!(c.extra_binds.is_empty() && !c.permissions.advanced.writable_appdir);
        landlock_spec(
            &c.permissions,
            &c.host,
            "/run/user/65530",
            &sam_sandbox::writable_user_folders(c, plan),
            &sam_sandbox::writable_extra_folders(plan),
            &sam_sandbox::writable_this_start(plan),
        )
    }

    /// Landlock never lets the app write where the sandbox shows nothing
    /// writable. An extra folder granted read and write gets a write rule
    /// only where the start's plan shows it writable, at the place the
    /// sandbox shows it: none for one the start leaves out, as written or
    /// where it leads (a link the app could have planted in a folder it can
    /// change, leading to a folder shown read-only; a folder that leads
    /// somewhere else than where it led when the person granted it; one
    /// inside SAM's own folders; one below a folder the start leaves out),
    /// none for one it shows read-only (a start place), and none for an
    /// entry at the top of the home that "your files" shows read-only or
    /// leaves out. Regression: read from the settings, each got a rule at
    /// its path, which Landlock follows inside the sandbox, so a wrong
    /// mount there was not stopped by it, and the planted link gave the
    /// folder shown read-only a write rule. The controls: a folder below a
    /// writable one stays writable through it, a "your files" entry shown
    /// writable keeps its rule, a granted folder reached through a link
    /// gets its rule where the sandbox shows it, a folder granted twice or
    /// together with a link to it stays writable, and so does a folder
    /// below a writable user folder reached through a link (through the
    /// user folder's rule); in every start, no rule of an extra folder, a
    /// user folder or an opened place lies outside what the start shows
    /// writable. Landlock follows the real
    /// place of what the app writes, so the places are compared where they
    /// really are; the home's own rule is left aside (a read-only mount
    /// inside the home wins over it).
    #[test]
    fn landlock_never_allows_writing_where_the_sandbox_shows_nothing() {
        use std::os::unix::fs::symlink;
        let (_t, root) = scratch();
        let (home, files_home, data) = (root.join("home"), root.join("files"), root.join("data"));
        for d in [
            home.join(".config/autostart"),
            files_home.join("Projects"),
            files_home.join("bin"),
            files_home.join("snap"),
            root.join("own"),
            root.join("sam/apps/x"),
            data.join("work/proj"),
            data.join("ro/sub/deep"),
            data.join("now"),
            data.join("linked"),
            data.join("music/sub"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        // A link the app could have made in the writable `work` in an
        // earlier start, to a folder shown read-only (`ro`).
        symlink(data.join("ro/sub"), data.join("work/planted")).unwrap();
        // `~/proj` led to `then` when the person granted it, now to `now`.
        symlink(data.join("now"), home.join("proj")).unwrap();
        // `~/linked` leads where it led when the person granted it.
        symlink(data.join("linked"), home.join("linked")).unwrap();
        // The user folder Music is `~/MusicLink`, which leads to `music`.
        symlink(data.join("music"), home.join("MusicLink")).unwrap();
        let text = |p: &Path| p.display().to_string();
        // A start with `home` as the home, the extra writable folder `work`
        // and the ones in `write`, and the extra read-only folder `ro`.
        let start = |home: &Path, write: &[PathBuf]| {
            let mut c = sample_context();
            c.host.home = home.to_path_buf();
            c.host.xdg_dirs.clear();
            c.owd = home.to_path_buf();
            c.private_home = root.join("own");
            c.appimage = None;
            c.sam_dirs = vec![root.join("sam")];
            c.permissions = PermissionSet::strict_gui();
            let fs = &mut c.permissions.filesystem;
            fs.custom_read = vec![text(&data.join("ro"))];
            fs.custom_write = std::iter::once(data.join("work"))
                .chain(write.iter().cloned())
                .map(|p| text(&p))
                .collect();
            c
        };
        let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        // Each start: what it is, its context, the places where the sandbox
        // shows nothing writable, and those it shows writable.
        let mut cases: Vec<(&str, sam_core::LaunchContext, Vec<PathBuf>, Vec<PathBuf>)> =
            Vec::new();
        let planted = data.join("work/planted");
        cases.push((
            "a link the app could have planted, to a folder shown read-only",
            start(&home, std::slice::from_ref(&planted)),
            vec![planted.clone()],
            vec![data.join("work")],
        ));
        let mut moved = start(&home, &[home.join("proj")]);
        moved
            .folder_places
            .insert(text(&home.join("proj")), text(&data.join("then")));
        cases.push((
            "a folder that leads elsewhere than when it was granted",
            moved,
            vec![home.join("proj")],
            vec![data.join("work")],
        ));
        cases.push((
            "a folder inside SAM's own folders",
            start(&home, &[root.join("sam/apps/x")]),
            vec![root.join("sam/apps/x")],
            vec![data.join("work")],
        ));
        cases.push((
            "a start place, shown read-only",
            start(&home, &[home.join(".config/autostart")]),
            vec![home.join(".config/autostart")],
            vec![data.join("work")],
        ));
        cases.push((
            "a folder below one the start leaves out, and one below a writable folder",
            start(
                &home,
                &[
                    planted.clone(),
                    data.join("ro/sub/deep"),
                    data.join("work/proj"),
                ],
            ),
            vec![data.join("ro/sub/deep")],
            vec![data.join("work"), data.join("work/proj")],
        ));
        let mut files = start(&files_home, &[files_home.join("bin")]);
        files.permissions.filesystem.files = Access::Rw;
        cases.push((
            "\"your files\": an entry it shows read-only, also granted writable, and one it leaves out",
            files,
            vec![files_home.join("bin"), files_home.join("snap")],
            vec![data.join("work"), files_home.join("Projects")],
        ));
        let mut linked = start(&home, &[home.join("linked")]);
        linked
            .folder_places
            .insert(text(&home.join("linked")), text(&data.join("linked")));
        cases.push((
            "a granted folder reached through a link",
            linked,
            Vec::new(),
            vec![data.join("work"), data.join("linked")],
        ));
        let mut twice = start(
            &home,
            &[data.join("work"), home.join("linked"), data.join("linked")],
        );
        twice
            .folder_places
            .insert(text(&home.join("linked")), text(&data.join("linked")));
        cases.push((
            "a folder granted twice, and a link and the folder it leads to both granted",
            twice,
            Vec::new(),
            vec![data.join("work"), data.join("linked")],
        ));
        let mut below_user = start(&home, &[home.join("MusicLink/sub")]);
        below_user
            .host
            .xdg_dirs
            .insert("music".into(), home.join("MusicLink"));
        below_user.permissions.filesystem.music = Access::Rw;
        below_user.folder_places.insert(
            text(&home.join("MusicLink/sub")),
            text(&data.join("music/sub")),
        );
        cases.push((
            "a folder below a writable user folder reached through a link",
            below_user,
            Vec::new(),
            vec![
                data.join("work"),
                data.join("music"),
                data.join("music/sub"),
            ],
        ));
        let mut failed: Vec<String> = Vec::new();
        for (what, c, nothing, writable) in &cases {
            let plan = sam_sandbox::plan::StartPlan::decide(c, sam_sandbox::plan::Mode::Look);
            let spec = landlock_of(c, &plan);
            let args = sam_sandbox::Bubblewrap
                .build_from(c, &plan)
                .unwrap_or_else(|e| panic!("{what}: {e:#}"))
                .args;
            // The rules besides the sandbox's own places and the home's.
            let own: Vec<PathBuf> = ["/tmp", "/var/tmp", "/dev", "/proc", "/run/user/65530"]
                .iter()
                .map(PathBuf::from)
                .chain([c.host.home.clone()])
                .collect();
            let rules: Vec<&PathBuf> = spec.write.iter().filter(|w| !own.contains(w)).collect();
            let lets_write = |p: &Path| rules.iter().any(|w| real(p).starts_with(real(w)));
            // Whether the command binds `p` writable, as named or where it leads.
            let bound_writable = |p: &Path| {
                args.windows(3).any(|a| {
                    matches!(a[0].as_str(), "--bind" | "--bind-try")
                        && (Path::new(&a[2]) == p || Path::new(&a[2]) == real(p))
                })
            };
            for p in nothing {
                assert!(
                    !bound_writable(p),
                    "{what}: the sandbox shows {} writable: {args:?}",
                    p.display()
                );
                if lets_write(p) {
                    failed.push(format!(
                        "{what}: Landlock lets the app write at {} (really {}), where the sandbox shows nothing writable: {:?}",
                        p.display(),
                        real(p).display(),
                        spec.write
                    ));
                }
            }
            // No rule of an extra folder, a user folder or an opened place
            // outside what the start shows writable.
            for w in &rules {
                if !writable.iter().any(|p| real(w).starts_with(real(p))) {
                    failed.push(format!(
                        "{what}: Landlock has a rule at {} (really {}), outside what the sandbox shows writable: {:?}",
                        w.display(),
                        real(w).display(),
                        spec.write
                    ));
                }
            }
            for p in writable {
                if !lets_write(p) {
                    failed.push(format!(
                        "{what}: Landlock does not let the app write at {}, which the sandbox shows writable: {:?}",
                        p.display(),
                        spec.write
                    ));
                }
            }
            if *what == "a link the app could have planted, to a folder shown read-only" {
                assert!(bound_writable(&data.join("work")), "{args:?}");
            }
            if *what == "a folder that leads elsewhere than when it was granted" {
                assert!(!plan.moved_folders().is_empty(), "{what}");
            }
            // Where the sandbox shows the folder reached through a link:
            // at its real place, not at the link.
            if *what == "a granted folder reached through a link" {
                assert!(bound_writable(&data.join("linked")), "{args:?}");
                if !spec.write.contains(&data.join("linked")) {
                    failed.push(format!(
                        "{what}: Landlock's rule is not where the sandbox shows the folder ({}): {:?}",
                        data.join("linked").display(),
                        spec.write
                    ));
                }
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// Landlock's rules hold only paths that are valid text, as the
    /// sandbox's binds do, so that a start the sandbox can build is never
    /// ended by its rules: an extra writable folder that is not there yet,
    /// below a link to a folder whose name is not text, is left out of the
    /// command and gets no rule, while the other extra folder keeps its
    /// own. The launcher hands the rules to SAM's helper as JSON
    /// (`prepare`), which takes only text; a rule at a path that is not
    /// text ended the start.
    #[test]
    fn landlock_rules_hold_only_paths_that_are_text() {
        use std::os::unix::ffi::OsStrExt;
        let (_t, root) = scratch();
        let (home, data) = (root.join("home"), root.join("data"));
        let not_text = data.join(std::ffi::OsStr::from_bytes(b"not-text-\xff"));
        for d in [&home, &root.join("own"), &data.join("work"), &not_text] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&not_text, home.join("lnk")).unwrap();
        let mut c = sample_context();
        c.host.home = home.clone();
        c.host.xdg_dirs.clear();
        c.owd = home.clone();
        c.private_home = root.join("own");
        c.appimage = None;
        c.sam_dirs = vec![root.join("sam")];
        c.permissions = PermissionSet::strict_gui();
        c.permissions.filesystem.custom_write = vec![
            data.join("work").display().to_string(),
            home.join("lnk/missing").display().to_string(),
        ];
        let plan = sam_sandbox::plan::StartPlan::decide(&c, sam_sandbox::plan::Mode::Look);
        // The case: the plan shows the missing folder writable at a place
        // that is not text, and the sandbox can be built without it.
        assert!(
            sam_sandbox::writable_extra_folders(&plan)
                .iter()
                .any(|p| p.to_str().is_none()),
            "{:?}",
            sam_sandbox::writable_extra_folders(&plan)
        );
        sam_sandbox::Bubblewrap
            .build_from(&c, &plan)
            .unwrap_or_else(|e| panic!("{e:#}"));
        let spec = landlock_of(&c, &plan);
        assert!(
            spec.write.iter().all(|w| w.to_str().is_some()),
            "a rule at a path that is not text: {:?}",
            spec.write
        );
        assert!(spec.write.contains(&data.join("work")), "{:?}", spec.write);
        serde_json::to_vec_pretty(&spec)
            .unwrap_or_else(|e| panic!("the launcher cannot hand these rules to the helper: {e}"));
    }

    /// What each of `calls` answers in a child process: 0 for success,
    /// else its errno. Under the filter of `spec`, or without one (the
    /// control) when `spec` is `None`.
    fn errnos(spec: Option<&SeccompSpec>, calls: &[fn() -> libc::c_long]) -> Vec<i32> {
        let (out, status) = errnos_and_status(spec, calls);
        assert_eq!(status, 0, "the child ran every call");
        out
    }

    /// [`errnos`], also when the filter ends the child: the answers it
    /// gave before that, and the child's wait status (0: it ran every call).
    fn errnos_and_status(
        spec: Option<&SeccompSpec>,
        calls: &[fn() -> libc::c_long],
    ) -> (Vec<i32>, i32) {
        let prog = spec.map(|s| seccomp_program(s).unwrap());
        let fprog = prog.as_ref().map(|p| libc::sock_fprog {
            len: p.len() as u16,
            filter: p.as_ptr() as *mut libc::sock_filter,
        });
        let mut fds = [0; 2];
        // SAFETY: pipe fills the two descriptors of a valid array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: the child calls only async-signal-safe functions (prctl,
        // the probed syscalls, write, _exit) and touches no allocation.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: as above; `fprog` points to a program that outlives the child.
            unsafe {
                if let Some(f) = &fprog {
                    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                    if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, f) != 0 {
                        libc::_exit(2);
                    }
                }
                for c in calls {
                    let e: i32 = if c() < 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                    libc::write(fds[1], (&raw const e).cast(), 4);
                }
                libc::_exit(0);
            }
        }
        // SAFETY: closing the write end the parent no longer needs.
        unsafe { libc::close(fds[1]) };
        let mut buf = vec![0u8; calls.len() * 4];
        let mut got = 0;
        while got < buf.len() {
            // SAFETY: reads into the unread rest of `buf`.
            let n = unsafe { libc::read(fds[0], buf[got..].as_mut_ptr().cast(), buf.len() - got) };
            if n <= 0 {
                break;
            }
            got += n as usize;
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        unsafe {
            libc::close(fds[0]);
            libc::waitpid(pid, &mut status, 0);
        }
        buf.truncate(got - got % 4);
        let out = buf
            .chunks(4)
            .map(|c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        (out, status)
    }

    /// A raw call with plain integer arguments.
    fn raw(nr: libc::c_long, a: libc::c_long, b: libc::c_long) -> libc::c_long {
        // SAFETY: the probed calls take plain integers or a null pointer.
        unsafe { libc::syscall(nr, a, b, 0, 0, 0) }
    }

    /// `clock_adjtime` reading the clock (no change requested).
    fn read_clock() -> libc::c_long {
        // SAFETY: `t` is a zeroed `timex` the call may fill.
        unsafe {
            let mut t: libc::timex = std::mem::zeroed();
            libc::syscall(libc::SYS_clock_adjtime, libc::CLOCK_REALTIME, &mut t)
        }
    }

    fn sock(family: i32, kind: i32, proto: i32) -> libc::c_long {
        // SAFETY: socket takes plain integers.
        unsafe { libc::socket(family, kind, proto) as libc::c_long }
    }

    /// Review R71: the architecture check that opens [`seccomp_program`]
    /// (for an app that is not a 32-bit app) is the one seccompiler builds
    /// for this processor (same field, same number, same end), for the
    /// processor the test runs on. A wrong number would end every call of
    /// every app there. CI runs it on x86_64; the aarch64 number is checked
    /// wherever the tests run on an aarch64 machine.
    #[test]
    fn the_filter_checks_the_architecture_seccompiler_checks() {
        use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
        let arch = TargetArch::try_from(std::env::consts::ARCH).unwrap();
        let reference: seccompiler::BpfProgram = SeccompFilter::new(
            BTreeMap::new(),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .unwrap()
        .try_into()
        .unwrap();
        for spec in [
            SeccompSpec::default(),
            SeccompSpec {
                strict: true,
                bluetooth: true,
                ..SeccompSpec::default()
            },
        ] {
            let program = seccomp_program(&spec).unwrap();
            assert_eq!(program[..3], reference[..3], "the architecture check");
        }
    }

    /// The filter, applied by the real kernel in a child process: every
    /// call through the x32 ABI is refused (audit S-F9; x32 `ptrace` has its
    /// own number), the siblings of blocked calls are blocked too (S-F10),
    /// and a socket opens only as local, internet or netlink, Bluetooth
    /// only with its switch (S-F7). The control without the filter shows
    /// each refusal is the filter's.
    #[test]
    fn the_filter_refuses_x32_odd_sockets_and_the_siblings() {
        const X32: libc::c_long = 0x4000_0000;
        let calls: Vec<fn() -> libc::c_long> = vec![
            || sock(libc::AF_UNIX, libc::SOCK_STREAM, 0),
            || sock(libc::AF_INET, libc::SOCK_DGRAM, 0),
            || sock(libc::AF_INET6, libc::SOCK_DGRAM, 0),
            || sock(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
            || sock(libc::AF_ALG, libc::SOCK_SEQPACKET, 0),
            || sock(libc::AF_VSOCK, libc::SOCK_STREAM, 0),
            || sock(libc::AF_PACKET, libc::SOCK_RAW, 0),
            || sock(libc::AF_BLUETOOTH, libc::SOCK_STREAM, 0),
            || raw(libc::SYS_getpid | X32, 0, 0),
            || raw(521 | X32, 0, 0), // x32 ptrace
            read_clock,
            || raw(libc::SYS_quotactl_fd, -1, 0),
            || raw(libc::SYS_fspick, -1, 0),
            || raw(libc::SYS_mount_setattr, -1, 0),
            || raw(467, -1, 0), // open_tree_attr (review R67)
        ];
        let spec = SeccompSpec::default();
        let filtered = errnos(Some(&spec), &calls);
        let control = errnos(None, &calls);
        let (eperm, eaf) = (libc::EPERM, libc::EAFNOSUPPORT);
        assert_eq!(
            &filtered[..4],
            &control[..4],
            "local, internet, netlink as without the filter"
        );
        assert_eq!(
            &filtered[4..8],
            &[eaf; 4],
            "crypto, VM, packet, Bluetooth sockets"
        );
        assert_eq!(&filtered[8..], &[eperm; 7], "x32 calls and the siblings");
        assert!(
            control[8] != eperm && control[9] != eperm,
            "x32: the kernel's answer, not the filter's"
        );
        assert_eq!(
            control[10], 0,
            "clock_adjtime reads the clock without the filter"
        );
        // quotactl_fd, mount_setattr and open_tree_attr answer "bad
        // descriptor", "invalid" or (before Linux 6.15) "no such call"
        // without the filter; fspick needs administrator rights, so the
        // kernel refuses it either way.
        assert!(
            control[11] != eperm && control[13] != eperm && control[14] != eperm,
            "{control:?}"
        );
        // With the Bluetooth switch, Bluetooth sockets as without the filter.
        let bt = SeccompSpec {
            bluetooth: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&bt), &calls[7..8]), control[7..8]);
        // Nested sandboxes keep fspick, mount_setattr and open_tree_attr.
        let nested = SeccompSpec {
            allow_userns: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&nested), &calls[12..]), control[12..]);
    }

    /// Review R68: the strict filter promised to block access to other
    /// processes and the NUMA memory calls, but let through
    /// `process_madvise`, `pidfd_getfd` (another process's descriptors,
    /// the same right as `ptrace`), `kcmp` and three NUMA calls. Each
    /// answers as without the filter under the baseline, and "not
    /// permitted" under the strict filter; the control shows the kernel
    /// never says that itself here.
    #[test]
    fn the_strict_filter_blocks_every_call_its_text_names() {
        let calls: Vec<fn() -> libc::c_long> = vec![
            || raw(libc::SYS_process_madvise, -1, 0),
            || raw(libc::SYS_pidfd_getfd, -1, 0),
            || raw(libc::SYS_kcmp, 0, 0),
            || raw(libc::SYS_get_mempolicy, 0, 0),
            || raw(libc::SYS_set_mempolicy, 0, 0), // MPOL_DEFAULT: no change
            || raw(libc::SYS_set_mempolicy_home_node, 0, 0),
        ];
        let control = errnos(None, &calls);
        assert!(!control.contains(&libc::EPERM), "{control:?}");
        let baseline = errnos(Some(&SeccompSpec::default()), &calls);
        assert_eq!(
            baseline[..3],
            control[..3],
            "the baseline leaves the process calls"
        );
        // The NUMA calls are in the baseline since review R69.
        assert_eq!(
            baseline[3..],
            [libc::EPERM; 3],
            "the baseline blocks NUMA calls"
        );
        let strict = SeccompSpec {
            strict: true,
            ..SeccompSpec::default()
        };
        assert_eq!(
            errnos(Some(&strict), &calls),
            [libc::EPERM; 6],
            "control {control:?}"
        );
    }

    /// Review R69: the baseline blocks what Flatpak's default filter blocks
    /// and no desktop app needs: `chroot` and the NUMA memory calls. Each
    /// gets arguments that change nothing (a null folder, no pages, the
    /// default policy); the control shows the kernel never answers "not
    /// permitted" itself here. With nested sandboxes `chroot` stays open
    /// (Chromium's own sandbox uses it), the NUMA calls stay blocked.
    #[test]
    fn the_baseline_blocks_what_no_desktop_app_needs() {
        let calls: Vec<fn() -> libc::c_long> = vec![
            || raw(libc::SYS_chroot, 0, 0),
            || raw(libc::SYS_mbind, 0, 0),
            || raw(libc::SYS_move_pages, 0, 0),
            || raw(libc::SYS_migrate_pages, 0, 0),
            || raw(libc::SYS_get_mempolicy, 0, 0),
            || raw(libc::SYS_set_mempolicy, 0, 0),
            || raw(libc::SYS_set_mempolicy_home_node, 0, 0),
        ];
        let control = errnos(None, &calls);
        assert!(!control.contains(&libc::EPERM), "{control:?}");
        let n = calls.len();
        assert_eq!(
            errnos(Some(&SeccompSpec::default()), &calls),
            vec![libc::EPERM; n],
            "control {control:?}"
        );
        let nested = SeccompSpec {
            allow_userns: true,
            ..SeccompSpec::default()
        };
        let mut nested_want = vec![libc::EPERM; n];
        nested_want[0] = control[0];
        assert_eq!(errnos(Some(&nested), &calls), nested_want, "nested");
    }

    /// `socketpair(family, type, protocol, NULL)`: no place for the pair,
    /// so the kernel never hands one out.
    fn pair(family: i32, kind: i32) -> libc::c_long {
        raw(libc::SYS_socketpair, family.into(), kind.into())
    }

    /// Review R66: `socketpair` makes its sockets as `socket` does, but
    /// only `socket` had the family limit, so a pair of crypto, packet or
    /// virtual-machine sockets reached the kernel (and loaded its module;
    /// TIPC even works as a pair). Now a pair answers "family not
    /// supported" for the same families, a local or internet pair passes
    /// as before, and Bluetooth pairs follow the Bluetooth switch. The
    /// pair has no place (a null pointer), so nothing is left open; the
    /// control shows each refusal is the filter's.
    #[test]
    fn a_socket_pair_opens_only_the_listed_families_too() {
        let calls: Vec<fn() -> libc::c_long> = vec![
            || pair(libc::AF_UNIX, libc::SOCK_STREAM),
            || pair(libc::AF_INET, libc::SOCK_STREAM),
            || pair(libc::AF_ALG, libc::SOCK_SEQPACKET),
            || pair(libc::AF_PACKET, libc::SOCK_DGRAM),
            || pair(libc::AF_VSOCK, libc::SOCK_STREAM),
            || pair(libc::AF_BLUETOOTH, libc::SOCK_STREAM),
        ];
        let control = errnos(None, &calls);
        let filtered = errnos(Some(&SeccompSpec::default()), &calls);
        assert_eq!(
            &filtered[..2],
            &control[..2],
            "local and internet pairs as without the filter"
        );
        assert_eq!(
            &filtered[2..],
            &[libc::EAFNOSUPPORT; 4],
            "crypto, packet, VM and Bluetooth pairs (control {control:?})"
        );
        // Without the filter the kernel writes the pair's place before it
        // looks at the family (Linux 4.17 and later), so it answers "bad
        // address" for every family and makes no socket; never "family
        // not supported".
        assert!(!control[2..].contains(&libc::EAFNOSUPPORT), "{control:?}");
        let bt = SeccompSpec {
            bluetooth: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&bt), &calls[5..]), control[5..], "Bluetooth");
        let nested = SeccompSpec {
            allow_userns: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&nested), &calls), filtered, "nested sandboxes");
    }

    /// Review R74: the kernel reads `ioctl`'s request and `socket`'s family
    /// as 32-bit numbers and drops the upper half of the register. The
    /// filter must compare the same half. A request of 0x1_0000_5412 is
    /// TIOCSTI to the kernel: a terminal rule that compared all 64 bits
    /// would let it through (Flatpak's CVE-2019-10063). A family of
    /// (1 << 32) | AF_PACKET is AF_PACKET: a family check that read the
    /// upper half would let it through. The controls show the kernel takes
    /// both as their lower half (FIONREAD with bit 32 set still reads a
    /// pipe; a local family with bit 32 set still opens).
    #[test]
    fn the_filter_reads_arguments_as_wide_as_the_kernel_does() {
        const HIGH: libc::c_long = 1 << 32;
        let calls: Vec<fn() -> libc::c_long> = vec![
            || raw(libc::SYS_ioctl, -1, HIGH | libc::TIOCSTI as libc::c_long),
            || raw(libc::SYS_ioctl, -1, HIGH | 0x541C), // TIOCLINUX
            || {
                raw(
                    libc::SYS_socket,
                    HIGH | libc::c_long::from(libc::AF_PACKET),
                    libc::c_long::from(libc::SOCK_DGRAM),
                )
            },
            || {
                raw(
                    libc::SYS_socket,
                    HIGH | libc::c_long::from(libc::AF_UNIX),
                    libc::c_long::from(libc::SOCK_STREAM),
                )
            },
            // FIONREAD with bit 32 set on a pipe: answered only by a
            // kernel that drops the upper half (else "not a terminal").
            || {
                let mut p = [0; 2];
                let mut n: libc::c_int = 0;
                // SAFETY: pipe fills a valid array; FIONREAD writes one int to `n`.
                unsafe {
                    if libc::pipe(p.as_mut_ptr()) != 0 {
                        return -1;
                    }
                    libc::syscall(
                        libc::SYS_ioctl,
                        libc::c_long::from(p[0]),
                        HIGH | libc::FIONREAD as libc::c_long,
                        &raw mut n,
                    )
                }
            },
        ];
        let control = errnos(None, &calls);
        assert_eq!(control[..2], [libc::EBADF; 2], "no descriptor -1");
        assert_ne!(
            control[2],
            libc::EAFNOSUPPORT,
            "this kernel has no packet sockets (CONFIG_PACKET), which the control needs: {control:?}"
        );
        assert_eq!(control[3], 0, "a local socket opens");
        assert_eq!(control[4], 0, "the kernel reads FIONREAD's lower half");
        assert_eq!(
            errnos(Some(&SeccompSpec::default()), &calls),
            [libc::EPERM, libc::EPERM, libc::EAFNOSUPPORT, 0, 0],
            "control {control:?}"
        );
    }

    /// Bubblewrap reads the filter as eight bytes per instruction.
    #[test]
    fn the_filter_reaches_bubblewrap_as_whole_instructions() {
        let spec = SeccompSpec::default();
        let p = seccomp_program(&spec).unwrap();
        let b = filter_bytes(&spec).unwrap();
        assert_eq!(b.len(), p.len() * 8);
        assert_eq!(&b[..2], &p[0].code.to_ne_bytes());
        assert_eq!(&b[4..8], &p[0].k.to_ne_bytes());
    }

    /// The syscall filter compiles in every variant and always blocks mount and io_uring.
    #[test]
    fn the_syscall_filter_compiles_and_blocks_mount_and_io_uring() {
        for (strict, allow_userns) in [(false, true), (false, false), (true, true)] {
            assert!(!seccomp_program(&SeccompSpec {
                strict,
                allow_userns,
                bluetooth: false,
                i386: strict,
                unpacking: false,
            })
            .unwrap()
            .is_empty());
        }
        // The calls a filter refuses in every use, with this processor's numbers.
        let refused = |allow_userns| -> Vec<(&str, Option<u32>)> {
            let spec = SeccompSpec {
                allow_userns,
                ..SeccompSpec::default()
            };
            RULES
                .iter()
                .filter(|r| r.applies(&spec) && matches!(r.uses, Uses::All))
                .map(|r| (r.name, r.nr))
                .collect()
        };
        let mount = ("mount", Some(libc::SYS_mount as u32));
        assert!(refused(false).contains(&mount));
        assert!(
            refused(true).contains(&("io_uring_setup", Some(libc::SYS_io_uring_setup as u32))),
            "io_uring is blocked even with nested sandboxes"
        );
        assert!(
            !refused(true).contains(&mount),
            "nested sandboxes need mount"
        );
    }
    /// A raw clone with these flags. CLONE_THREAD without CLONE_SIGHAND
    /// is invalid, so without a filter the kernel answers EINVAL and no
    /// process is ever made; a filter answers before the kernel looks.
    fn bad_clone(flags: libc::c_long) -> libc::c_long {
        raw(
            libc::SYS_clone,
            flags | libc::CLONE_THREAD as libc::c_long,
            0,
        )
    }

    /// Review K-2: without nested sandboxes the filter refused unshare()
    /// but let clone() and clone3() make a new user namespace, which the
    /// unpack sandbox did not stop otherwise. Now clone with a new user
    /// namespace is refused and clone3 answers "not implemented" (so the C
    /// library falls back to clone); a clone without one is untouched, and
    /// an app that may run nested sandboxes keeps both.
    #[test]
    fn without_nested_sandboxes_clone_cannot_make_a_user_namespace() {
        let calls: Vec<fn() -> libc::c_long> = vec![
            || bad_clone(libc::CLONE_NEWUSER as libc::c_long),
            || bad_clone(0),
            // clone3 with no arguments: EINVAL from the kernel.
            || raw(libc::SYS_clone3, 0, 0),
        ];
        let control = errnos(None, &calls);
        assert_eq!(control, [libc::EINVAL; 3], "the kernel's own answers");
        let filtered = errnos(Some(&SeccompSpec::default()), &calls);
        assert_eq!(
            filtered,
            [libc::EPERM, libc::EINVAL, libc::ENOSYS],
            "new user namespace refused, plain clone untouched, clone3 not implemented"
        );
        let nested = SeccompSpec {
            allow_userns: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&nested), &calls), control, "nested sandboxes");
    }

    /// A 32-bit x86 call (`int 0x80`) with up to three integer arguments,
    /// made from this 64-bit test: the kernel and the filter see it exactly
    /// as a call from a 32-bit program. Sets errno like the C library.
    #[cfg(target_arch = "x86_64")]
    fn call32(nr: u32, a: u32, b: u32, c: u32) -> libc::c_long {
        let r: u64;
        // SAFETY: a system call with integer arguments only; rbx is
        // reserved by the compiler, so it is swapped in and back.
        unsafe {
            std::arch::asm!(
                "xchg {a:r}, rbx",
                "int 0x80",
                "xchg {a:r}, rbx",
                a = inout(reg) u64::from(a) => _,
                inlateout("rax") u64::from(nr) => r,
                in("rcx") u64::from(b),
                in("rdx") u64::from(c),
                // A fourth argument, null (socketpair's place for the pair).
                in("rsi") 0u64,
            );
        }
        let r = r as u32 as i32;
        if r < 0 {
            // SAFETY: errno is this thread's own variable.
            unsafe { *libc::__errno_location() = -r };
            -1
        } else {
            libc::c_long::from(r)
        }
    }

    /// Review K-3: a 32-bit start program switched the whole filter off,
    /// and a 64-bit program it started then ran with no filter at all.
    /// Now a 32-bit app's filter answers 32-bit calls like their 64-bit
    /// twins: allowed calls work, blocked ones are refused, the terminal,
    /// socket families and user namespaces are limited, and its 64-bit
    /// calls are filtered as before. Every other app's 32-bit calls still
    /// end the process (they would open the 32-bit kernel interface to a
    /// 64-bit app).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_32_bit_app_gets_its_calls_filtered_not_switched_off() {
        let calls: Vec<fn() -> libc::c_long> = vec![
            || call32(20, 0, 0, 0),             // getpid
            || call32(288, 0, -3i32 as u32, 0), // keyctl(GET_KEYRING_ID, SESSION)
            || call32(425, 1, 0, 0),            // io_uring_setup(1, NULL)
            || call32(357, 9999, 0, 0),         // bpf(invalid command)
            || call32(310, 0, 0, 0),            // unshare(0)
            || call32(120, (libc::CLONE_NEWUSER | libc::CLONE_THREAD) as u32, 0, 0),
            || call32(120, libc::CLONE_THREAD as u32, 0, 0), // clone without a namespace
            || call32(435, 0, 0, 0),                         // clone3(NULL, 0)
            || call32(54, 0, libc::TIOCSTI as u32, 0),       // ioctl(0, TIOCSTI)
            || call32(359, libc::AF_ALG as u32, libc::SOCK_SEQPACKET as u32, 0),
            || call32(359, libc::AF_UNIX as u32, libc::SOCK_STREAM as u32, 0),
            || raw(libc::SYS_keyctl, 0, -3), // the 64-bit twin
            || call32(54, 0, 0x541C, 0),     // ioctl(0, TIOCLINUX)
            || call32(26, 1, 0, 0),          // ptrace(PEEKTEXT, pid 0): ESRCH
        ];
        let (control, status) = errnos_and_status(None, &calls);
        if status != 0 {
            // A kernel without 32-bit support (ia32_emulation=0) ends a
            // 32-bit call with SIGSEGV; there is nothing to filter then.
            crate::contracts::skip("this kernel runs no 32-bit x86 programs")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let (eperm, einval) = (libc::EPERM, libc::EINVAL);
        assert_eq!(control[0], 0, "getpid works without the filter");
        assert_eq!(control[4], 0, "unshare(0) works without the filter");
        assert_eq!(control[5], einval, "invalid clone flags");
        assert_eq!(control[7], einval, "clone3 without arguments");
        assert_eq!(control[10], 0, "a local socket opens");
        // Any other app: its first 32-bit call ends it, as before.
        let (_, ended) = errnos_and_status(Some(&SeccompSpec::default()), &calls[..1]);
        assert!(
            libc::WIFSIGNALED(ended) && libc::WTERMSIG(ended) == libc::SIGSYS,
            "a 64-bit app's 32-bit call ends it: {ended:#x}"
        );
        // Also the 32-bit numbers that are socket (41, `dup` there) and
        // clone3 (435) here: no answer, the end (review R71).
        let twins: [fn() -> libc::c_long; 2] = [|| call32(41, 5, 0, 0), || call32(435, 0, 0, 0)];
        for (n, call) in twins.into_iter().enumerate() {
            let (_, ended) = errnos_and_status(Some(&SeccompSpec::default()), &[call]);
            assert!(
                libc::WIFSIGNALED(ended) && libc::WTERMSIG(ended) == libc::SIGSYS,
                "32-bit twin {n} ends a 64-bit app: {ended:#x}"
            );
        }
        let spec = SeccompSpec {
            i386: true,
            ..SeccompSpec::default()
        };
        let filtered = errnos(Some(&spec), &calls);
        assert_eq!(
            filtered,
            [
                0,
                eperm,
                eperm,
                eperm,
                eperm,
                eperm,
                einval,
                libc::ENOSYS,
                eperm,
                libc::EAFNOSUPPORT,
                0,
                eperm,
                eperm,
                libc::ESRCH
            ],
            "control: {control:?}"
        );
        assert_ne!(control[12], eperm, "TIOCLINUX is refused by the filter");
        assert_eq!(control[13], libc::ESRCH, "no process 0 to trace");
        // Every allowed socket family answers as without the filter, not
        // only the first one it checks (mutation run 2026-11-24: a jump
        // past the allowing answer for all but AF_UNIX went unnoticed).
        let families: Vec<fn() -> libc::c_long> = vec![
            || call32(359, libc::AF_INET as u32, libc::SOCK_DGRAM as u32, 0),
            || call32(359, libc::AF_INET6 as u32, libc::SOCK_DGRAM as u32, 0),
            || call32(359, libc::AF_NETLINK as u32, libc::SOCK_DGRAM as u32, 0),
        ];
        let open = errnos(None, &families);
        assert_eq!(open[0], 0, "an internet socket opens without the filter");
        for (name, errno) in [("IPv6", open[1]), ("netlink", open[2])] {
            if errno != 0 {
                // Off on this computer: the filter's own refusal could not
                // be told apart from the kernel's.
                crate::contracts::skip(&format!("{name} sockets are off here"))
                    .unwrap_or_else(|e| panic!("{e}"));
            }
        }
        assert_eq!(errnos(Some(&spec), &families), open, "allowed families");
        // socketpair (32-bit number 360) is limited like socket (review
        // R66); the pair has no place, so nothing is left open.
        let pairs: Vec<fn() -> libc::c_long> = vec![
            || call32(360, libc::AF_PACKET as u32, libc::SOCK_DGRAM as u32, 0),
            || call32(360, libc::AF_UNIX as u32, libc::SOCK_STREAM as u32, 0),
        ];
        let open_pairs = errnos(None, &pairs);
        assert_ne!(open_pairs[0], libc::EAFNOSUPPORT, "{open_pairs:?}");
        assert_eq!(
            errnos(Some(&spec), &pairs),
            [libc::EAFNOSUPPORT, open_pairs[1]],
            "32-bit pairs"
        );
        // The strict filter's calls are refused through their 32-bit
        // numbers too.
        let strict = SeccompSpec {
            i386: true,
            strict: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&strict), &calls[13..]), [eperm], "strict");
        // The six calls the strict filter gained (review R68; the three
        // NUMA ones are in the baseline since R69), each through its own
        // 32-bit number, with arguments that change nothing.
        let reach: Vec<fn() -> libc::c_long> = vec![
            || call32(440, -1i32 as u32, 0, 0), // process_madvise(-1)
            || call32(438, -1i32 as u32, 0, 0), // pidfd_getfd(-1)
            || call32(349, 0, 0, 0),            // kcmp: no process 0
            || call32(275, 0, 0, 0),            // get_mempolicy(NULL)
            || call32(276, 0, 0, 0),            // set_mempolicy(MPOL_DEFAULT)
            || call32(450, 0, 0, 0),            // set_mempolicy_home_node, no pages
        ];
        let open_reach = errnos(None, &reach);
        assert!(!open_reach.contains(&eperm), "{open_reach:?}");
        assert_eq!(errnos(Some(&strict), &reach), [eperm; 6], "strict, 32-bit");
        // open_tree_attr through its 32-bit number (review R67).
        let tree: Vec<fn() -> libc::c_long> = vec![|| call32(467, -1i32 as u32, 0, 0)];
        let open_tree = errnos(None, &tree);
        assert_ne!(open_tree, [eperm], "the kernel's own answer");
        assert_eq!(errnos(Some(&spec), &tree), [eperm], "32-bit open_tree_attr");
        // Review R69: `chroot` and the NUMA calls the baseline gained,
        // through their 32-bit numbers.
        let gained: Vec<fn() -> libc::c_long> = vec![
            || call32(61, 0, 0, 0),  // chroot(NULL)
            || call32(274, 0, 0, 0), // mbind, no pages
            || call32(317, 0, 0, 0), // move_pages, no pages
            || call32(294, 0, 0, 0), // migrate_pages, no nodes
            || call32(275, 0, 0, 0), // get_mempolicy(NULL)
            || call32(276, 0, 0, 0), // set_mempolicy(MPOL_DEFAULT)
            || call32(450, 0, 0, 0), // set_mempolicy_home_node, no pages
        ];
        let open_gained = errnos(None, &gained);
        assert!(!open_gained.contains(&eperm), "{open_gained:?}");
        assert_eq!(errnos(Some(&spec), &gained), [eperm; 7], "32-bit baseline");
        let nested_tree = SeccompSpec {
            i386: true,
            allow_userns: true,
            ..SeccompSpec::default()
        };
        assert_eq!(
            errnos(Some(&nested_tree), &tree),
            open_tree,
            "nested, 32-bit"
        );
        // Nested sandboxes: the namespace calls as without the filter.
        let nested = SeccompSpec {
            i386: true,
            allow_userns: true,
            ..SeccompSpec::default()
        };
        assert_eq!(errnos(Some(&nested), &calls[4..8]), control[4..8]);
    }

    /// Review K-1: the abstract-socket fence is its own item in the
    /// helper's report. A kernel before 6.12 drops it without a word, and
    /// Landlock then reads only "partially enforced".
    #[test]
    fn the_helper_reports_the_socket_fence_on_its_own() {
        assert_eq!(scope_report(true, Some(6)), ABSTRACT_SCOPED);
        assert_eq!(scope_report(false, Some(7)), ABSTRACT_SCOPED);
        for abi in [Some(4), Some(5), None] {
            let r = scope_report(false, abi);
            assert!(r.contains("NOT scoped"), "{abi:?}: {r}");
            assert!(!r.contains(ABSTRACT_SCOPED), "{abi:?}: {r}");
        }
    }

    /// Every row of the filter has its 32-bit x86 numbers (kexec_file_load
    /// has none): a call added to the filter is not forgotten for 32-bit
    /// apps.
    #[test]
    fn every_blocked_call_is_blocked_for_32_bit_apps_too() {
        for r in RULES {
            assert!(
                r.name == "kexec_file_load" || !r.i386.is_empty(),
                "{} has no 32-bit number in its row",
                r.name
            );
        }
    }

    /// No call is named twice and no call number is in two rows, neither
    /// this processor's nor a 32-bit one, so one row says everything a call
    /// gets. With two rows for one number the order of the rows would
    /// matter: a row that refuses every use answers the call, and a later
    /// row for it is never read; a row that refuses only some uses lets the
    /// others go on, and a later row for the same number then answers them.
    #[test]
    fn each_call_number_is_in_one_row() {
        let mut names = std::collections::BTreeSet::new();
        let mut native = std::collections::BTreeSet::new();
        let mut i386 = std::collections::BTreeSet::new();
        for r in RULES {
            assert!(names.insert(r.name), "{} has two rows", r.name);
            if let Some(nr) = r.nr {
                assert!(native.insert(nr), "{}: number {nr} has two rows", r.name);
            }
            for nr in r.i386 {
                assert!(
                    i386.insert(*nr),
                    "{}: 32-bit number {nr} has two rows",
                    r.name
                );
            }
        }
    }
}

#[cfg(test)]
mod place_check_tests {
    use super::*;
    use sam_core::place_check::Expect;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;

    /// The record of `p` as SAM makes it when it binds the place.
    fn place(p: &Path, dev: u64, ino: u64, filesystem: u64, folder: bool) -> CheckedPlace {
        CheckedPlace {
            at: p.to_path_buf(),
            expect: Expect::MountOf { dev, ino },
            filesystem,
            folder,
        }
    }

    /// SAM's helper started on its own with `places` and nothing else to
    /// do, running a program that leaves a mark: whether the program ran,
    /// what the helper reported on its private channel, and what it said.
    fn helper_with(places: &[CheckedPlace]) -> (bool, String, String, Option<i32>) {
        let helper = crate::find_helper().expect(
            "SAM's helper is built before the tests (cargo build --workspace --bins), as in CI",
        );
        let dir = tempfile::tempdir().unwrap();
        let spec = dir.path().join("sandbox.json");
        let spec_text = serde_json::to_vec(&SandboxSpec {
            places: places.to_vec(),
            ..Default::default()
        })
        .unwrap();
        std::fs::write(&spec, spec_text).unwrap();
        let mark = dir.path().join("the-app-ran");
        let (mut report, writer) = std::io::pipe().unwrap();
        let w = std::os::fd::AsRawFd::as_raw_fd(&writer);
        let mut c = Command::new(helper);
        c.arg("--sandbox-exec")
            .arg(&spec)
            .args(["--", "/bin/sh", "-c", "echo yes > \"$0\""])
            .arg(&mark)
            .env("SAM_STATUS_FD", w.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        // SAFETY: between fork and exec only fcntl, which is
        // async-signal-safe, on the pipe's own end: the helper gets it under
        // its own number, whatever that is, without the close-on-exec mark
        // (moving it to a fixed number with dup2 kept the mark whenever the
        // end already had that number).
        unsafe {
            c.pre_exec(move || {
                if libc::fcntl(w, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = c.spawn().unwrap();
        drop(c);
        drop(writer);
        let out = child.wait_with_output().unwrap();
        let mut line = String::new();
        std::io::Read::read_to_string(&mut report, &mut line).unwrap();
        (
            mark.exists(),
            line,
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code(),
        )
    }

    /// Step 0 of SAM's helper: every place SAM bound is checked before
    /// Landlock, the syscall filter and the app. A place that is not the
    /// one SAM chose (another folder there, a link, nothing, the same
    /// folder no longer through its mount) ends the start before the app
    /// runs, reported to SAM on its private channel with the place's number,
    /// why, and the filesystem found there; SAM then names the place, says
    /// that something changed it while the start was prepared, names both
    /// filesystems where they differ, and offers only to try again. The
    /// same start with the place as SAM chose it runs the app and reports
    /// how many places were checked; one without places says nothing
    /// about them.
    #[test]
    fn a_place_that_is_not_the_one_sam_chose_ends_the_start() {
        let root = Path::new("/");
        let m = std::fs::metadata(root).unwrap();
        let fs_root = sam_core::place_check::filesystem_type(
            &sam_core::place_check::open_no_link(root).unwrap(),
        )
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("work");
        std::fs::create_dir(&folder).unwrap();
        let fm = std::fs::metadata(&folder).unwrap();
        let link = tmp.path().join("lnk");
        std::os::unix::fs::symlink(&folder, &link).unwrap();
        let good = place(root, m.dev(), m.ino(), fs_root, true);
        for (p, why) in [
            (
                place(root, m.dev(), m.ino() + 1, fs_root, true),
                PlaceWhy::Other,
            ),
            (place(&folder, fm.dev(), fm.ino(), 1, true), PlaceWhy::Moved),
            (place(&link, fm.dev(), fm.ino(), 1, true), PlaceWhy::Link),
            (
                place(&tmp.path().join("gone"), 1, 2, 1, false),
                PlaceWhy::Gone,
            ),
        ] {
            let places = [good.clone(), p];
            let (refused, found) = check_places(&places).unwrap_err();
            assert_eq!((refused.index, refused.why), (1, why), "{found}");
            assert_eq!(PlaceRefusal::from_report(&refused.line()), Some(refused));
        }
        assert_eq!(check_places(&[good.clone(), good.clone()]).unwrap(), 2);
        assert_eq!(check_places(&[]).unwrap(), 0);

        // What SAM says, in the person's words.
        let home = sam_core::util::home_dir();
        let work = home.join("work/proj");
        let chosen = [place(&work, 1, 2, 0x9123_683e, true)];
        let swapped = PlaceRefusal {
            index: 0,
            why: PlaceWhy::Link,
            found_filesystem: Some(0x0102_1994),
        };
        let text = swapped.message(&chosen, None);
        for words in [
            "~/work/proj is not the folder SAM chose for this start",
            "something changed it while the start was prepared",
            "before the app ran",
            "btrfs",
            "tmpfs",
            "Try again.",
        ] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(!text.contains("anyway"), "only trying again: {text}");
        let same_fs = PlaceRefusal {
            found_filesystem: Some(0x9123_683e),
            ..swapped.clone()
        };
        assert!(
            !same_fs.message(&chosen, None).contains("btrfs"),
            "named only where they differ"
        );
        let file = [place(&work, 1, 2, 0, false)];
        assert!(swapped
            .message(&file, None)
            .contains("is not the file SAM chose"));
        // A link the app left in its own home: named, with what helps.
        let own = tmp.path().join("own-home");
        std::fs::create_dir_all(own.join("w")).unwrap();
        std::os::unix::fs::symlink("/tmp", own.join("w/proj")).unwrap();
        let link = link_in_private_home(&own, &home, &home.join("w/proj/sub"));
        assert_eq!(link.as_deref(), Some(own.join("w/proj").as_path()));
        assert_eq!(
            link_in_private_home(&own, &home, &home.join("w/other")),
            None
        );
        let told = swapped.message(&chosen, link.as_deref());
        let link_named = own.join("w/proj").display().to_string();
        assert!(
            told.contains("put the folder itself in its place") && told.contains(&link_named),
            "{told}"
        );
        assert!(!told.contains("something changed it"), "{told}");
        assert!(!told.to_lowercase().contains("remove"), "{told}");
        let kernel = PlaceRefusal {
            why: PlaceWhy::KernelCannotTell,
            ..swapped.clone()
        };
        assert!(kernel.message(&chosen, None).contains("Linux 5.8"));
        // A kernel without openat2 cannot check either.
        let no_openat2 = sam_core::place_check::Mismatch::NotReached(
            std::io::Error::from_raw_os_error(libc::ENOSYS),
        );
        assert_eq!(PlaceWhy::of(&no_openat2), PlaceWhy::KernelCannotTell);
        assert_eq!(PlaceRefusal::from_report("landlock: fully enforced"), None);

        // SAM's helper itself: the app never runs past a place that is not
        // the one SAM chose, and does with the place as SAM chose it.
        let wrong = place(root, m.dev(), m.ino() + 1, fs_root, true);
        let (ran, line, said, code) = helper_with(&[good.clone(), wrong]);
        assert!(!ran, "the app ran past a place SAM did not choose: {said}");
        assert_ne!(code, Some(0), "{said}");
        let refused = PlaceRefusal::from_report(&line).unwrap_or_else(|| panic!("{line:?} {said}"));
        assert_eq!((refused.index, refused.why), (1, PlaceWhy::Other));
        assert_eq!(refused.found_filesystem, Some(fs_root));
        assert!(said.contains("place check") && said.contains('/'), "{said}");
        let (ran, line, said, code) = helper_with(&[good]);
        assert!(ran, "{said}");
        assert_eq!(code, Some(0), "{said}");
        assert!(line.contains("places: 1 checked"), "{line:?}");
        // A start without places says nothing about them.
        let (ran, line, said, _) = helper_with(&[]);
        assert!(ran, "{said}");
        assert!(!line.contains("places"), "{line:?}");
    }

    /// A cover SAM put over a place is checked by SAM's helper with the
    /// other places, before the app runs: one that is not where SAM put it
    /// (another folder holds the place, a link lies on the way, or what is
    /// mounted there is not the cover) ends the start before the app runs,
    /// reported as any other place; SAM then says that the place is not
    /// hidden the way it chose, that something changed it or the folder
    /// holding it, and offers only to try again.
    #[test]
    fn a_cover_that_is_not_where_sam_put_it_ends_the_start() {
        use sam_core::place_check::{Cover, Mismatch};
        let root = Path::new("/");
        let m = std::fs::metadata(root).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("keys/gnupg")).unwrap();
        std::os::unix::fs::symlink("keys", tmp.path().join("lnk")).unwrap();
        let cover = |at: &Path, parent: Option<(u64, u64)>, cover| CheckedPlace {
            at: at.to_path_buf(),
            expect: Expect::CoveredIn { parent, cover },
            filesystem: 0,
            folder: cover == Cover::Tmpfs,
        };
        let good = place(root, m.dev(), m.ino(), 0, true);
        let keys = std::fs::metadata(tmp.path().join("keys")).unwrap();
        for (p, why) in [
            // `/proc` is a mount in `/`, but no empty folder.
            (
                cover(Path::new("/proc"), Some((m.dev(), m.ino())), Cover::Tmpfs),
                PlaceWhy::Other,
            ),
            // Another folder holds it.
            (
                cover(
                    Path::new("/proc"),
                    Some((m.dev(), m.ino() + 1)),
                    Cover::Tmpfs,
                ),
                PlaceWhy::Other,
            ),
            (
                cover(
                    &tmp.path().join("lnk/gnupg"),
                    Some((keys.dev(), keys.ino())),
                    Cover::Tmpfs,
                ),
                PlaceWhy::Link,
            ),
            // In the very folder, but no mount.
            (
                cover(
                    &tmp.path().join("keys/gnupg"),
                    Some((keys.dev(), keys.ino())),
                    Cover::Tmpfs,
                ),
                PlaceWhy::Moved,
            ),
        ] {
            let places = [good.clone(), p];
            let (refused, found) = check_places(&places).unwrap_err();
            assert_eq!((refused.index, refused.why), (1, why), "{found}");
            let text = refused.message(&places, None);
            for words in [
                "is not hidden the way SAM chose for this start",
                "something changed it or the folder that holds it",
                "before the app ran",
                "Try again.",
            ] {
                assert!(text.contains(words), "{words}: {text}");
            }
            assert!(!text.contains("anyway"), "{text}");
        }
        assert_eq!(
            PlaceWhy::of(&Mismatch::OtherParent { dev: 1, ino: 2 }),
            PlaceWhy::Other
        );
        assert_eq!(PlaceWhy::of(&Mismatch::NotTheCover), PlaceWhy::Other);
        // SAM's helper itself: the app never runs past such a cover.
        let wrong = cover(Path::new("/proc"), Some((m.dev(), m.ino())), Cover::Tmpfs);
        let (ran, line, said, code) = helper_with(&[good, wrong]);
        assert!(
            !ran,
            "the app ran past a cover SAM did not put there: {said}"
        );
        assert_ne!(code, Some(0), "{said}");
        let refused = PlaceRefusal::from_report(&line).unwrap_or_else(|| panic!("{line:?} {said}"));
        assert_eq!((refused.index, refused.why), (1, PlaceWhy::Other));
    }
}
