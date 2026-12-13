//! Small helpers shared across crates.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Current time as unix seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Unix seconds as calendar time: local (`localtime_r`) or UTC (`gmtime_r`).
/// The C library knows the time zone; SAM needs no date library for this.
fn calendar(ts: i64, local: bool) -> Option<libc::tm> {
    // time_t is 64 bits on the systems SAM runs on; a conversion keeps it
    // correct where it is not.
    #[allow(clippy::useless_conversion)]
    let t: libc::time_t = ts.try_into().ok()?;
    // SAFETY: tm is a plain C struct for which all-zero bytes are valid.
    let mut out: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call; the _r variants write
    // only into `out` and keep no reference to it.
    let r = unsafe {
        if local {
            libc::localtime_r(&t, &mut out)
        } else {
            libc::gmtime_r(&t, &mut out)
        }
    };
    (!r.is_null()).then_some(out)
}

/// Format unix seconds as a local, human readable timestamp.
pub fn format_ts(ts: i64) -> String {
    match calendar(ts, true) {
        Some(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.tm_year + 1900,
            t.tm_mon + 1,
            t.tm_mday,
            t.tm_hour,
            t.tm_min,
            t.tm_sec
        ),
        None => ts.to_string(),
    }
}

/// Unix seconds as an e-mail/HTTP style UTC date, "Thu, 01 Jan 1970 00:00:00
/// +0000" (English names, as the formats require).
pub fn format_utc_date(ts: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    match calendar(ts, false) {
        Some(t) => format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
            DAYS.get(t.tm_wday as usize).unwrap_or(&"Sun"),
            t.tm_mday,
            MONTHS.get(t.tm_mon as usize).unwrap_or(&"Jan"),
            t.tm_year + 1900,
            t.tm_hour,
            t.tm_min,
            t.tm_sec
        ),
        None => ts.to_string(),
    }
}

/// Expand a leading `~` / `~/` and `$HOME` to the user's home directory.
pub fn expand_home(p: &str) -> PathBuf {
    let home = home_dir();
    if p == "~" {
        return home;
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return home.join(rest);
    }
    if let Some(rest) = p.strip_prefix("$HOME/") {
        return home.join(rest);
    }
    PathBuf::from(p)
}

/// Replace the home prefix of a path with `~` for display.
pub fn tildify(p: &Path) -> String {
    let home = home_dir();
    match p.strip_prefix(&home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Opens `path` for reading only if it is a regular file, without waiting:
/// opening a named pipe for reading blocks until someone writes to it, so
/// a menu entry or a scanned folder that names one would hang SAM (audit
/// I-F9, I-F15). For a regular file the flag changes nothing; anything else
/// (a pipe, a device, a folder) is refused after opening, so a file swapped
/// for one between a check and the open is refused too.
pub fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(f)
}

/// Opens `path`, following the links on its way, for reading only if it
/// is a regular file, and opens nothing else for reading at all: it is
/// first opened without reading (`O_PATH`), its type is checked through
/// that handle, and only a regular file is then opened for reading through
/// the same handle (`/proc/self/fd/N`), never by its path again. A device a
/// link leads to (a webcam, `/dev/zero`), a named pipe, a socket or a
/// folder is refused unopened, so it has no side effect and makes nothing
/// wait. Anything not a regular file is an `InvalidInput` error.
pub fn open_regular_only(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let at = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)?;
    let found = at.metadata()?;
    if !found.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(Path::new("/proc/self/fd").join(at.as_raw_fd().to_string()))?;
    let opened = f.metadata()?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(f)
}

/// Reads at most `limit` bytes of a regular file. Files inside an unpacked
/// AppImage are the AppImage's choice: a link to `/dev/zero` or a huge file
/// must not fill SAM's memory. The type is checked on the opened file, so a
/// swap between check and read changes nothing.
pub fn read_regular(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = open_regular(path)?;
    let meta = f.metadata()?;
    let mut data = Vec::with_capacity(meta.len().min(limit) as usize);
    f.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

/// Write a file atomically (write to temp file in same dir, then rename).
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .context(crate::i18n::tr("path has no parent"))?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(OsStr::to_str).unwrap_or("file"),
        std::process::id()
    ));
    {
        // Readable by the user only: records hold environment values such
        // as API keys, which other people on the computer must not read
        // (audit U-L6). A leftover from a crash is replaced, not reused
        // with its old mode.
        use std::os::unix::fs::OpenOptionsExt;
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(data)?;
        // Some disks report a failed write only here; a file that never
        // reached the disk must not replace the old one (audit S-F18).
        f.sync_all()
            .with_context(|| format!("writing {}", tmp.display()))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    // The new name lasts a crash only once the folder is written too.
    if let Ok(d) = fs::File::open(dir) {
        d.sync_all().ok();
    }
    Ok(())
}

/// The AppImage file SAM itself runs from, when this program was started
/// from SAM's own AppImage (its runtime sets `$APPIMAGE` and `$APPDIR`, and
/// the program lies inside `$APPDIR`). Menu entries must then call the
/// AppImage file: the folder it is mounted at changes on every start.
pub fn own_appimage() -> Option<PathBuf> {
    appimage_running(
        std::env::var_os("APPIMAGE"),
        std::env::var_os("APPDIR"),
        std::env::current_exe().ok(),
    )
}

/// [`own_appimage`] for the values of `$APPIMAGE` and `$APPDIR` and the
/// running program `exe`: the AppImage file only when it exists and the
/// program lies inside `$APPDIR`. Values inherited from another AppImage
/// (a terminal shipped as one) point elsewhere and are not SAM's. Both
/// must be absolute paths, and `$APPDIR` a folder other than `/`: an empty
/// or relative value, or the root that holds every program, names no
/// AppImage. The program is compared with `$APPDIR` as it really is
/// (links resolved), as the running program's own path is.
fn appimage_running(
    appimage: Option<std::ffi::OsString>,
    appdir: Option<std::ffi::OsString>,
    exe: Option<PathBuf>,
) -> Option<PathBuf> {
    let appimage = PathBuf::from(appimage?);
    let appdir = PathBuf::from(appdir?);
    if !appimage.is_absolute() || !appdir.is_absolute() {
        return None;
    }
    let appdir = fs::canonicalize(&appdir).ok()?;
    appdir.parent()?;
    let exe = exe?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    (exe.starts_with(&appdir) && appimage.is_file()).then_some(appimage)
}

/// SAM's own programs that run outside the sandbox: SAM's AppImage file,
/// this program, and SAM's programs next to it (menu entries call
/// `sam-jail-run` there, the window `sam-jail` and `sam-jail-run`, and a
/// start with filtered D-Bus SAM's own D-Bus filter, [`OWN_DBUS_PROXY`]).
/// Every start shows them read-only at most: an app that replaced one would
/// run its own code unsandboxed at the next click on a menu entry (security
/// review 2026-11-23, SB-1: SAM kept in `~/Downloads`, or `cargo install`ed
/// into `~/.cargo/bin`).
pub fn own_programs() -> Vec<PathBuf> {
    let named = match DbusProxySource::of_this_build() {
        DbusProxySource::Debug => named_dbus_proxy(&DeveloperVars::of_this_build()),
        _ => None,
    };
    with_named_copy(
        programs_beside(std::env::current_exe().ok().as_deref(), own_appimage()),
        named,
    )
}

/// SAM's programs `programs` and, in a developer build, the copy of SAM's
/// D-Bus filter `SAM_DBUS_PROXY` names (`named`): it runs outside the
/// sandbox at every start with filtered D-Bus, so every start protects it
/// like SAM's own programs (review 2 of the change). Only an absolute path
/// to a file counts, as for the lookup.
fn with_named_copy(mut programs: Vec<PathBuf>, named: Option<PathBuf>) -> Vec<PathBuf> {
    if let Some(p) = named.filter(|p| named_copy_counts(p) && p.is_file()) {
        if !programs.contains(&p) {
            programs.push(p);
        }
    }
    programs
}

/// [`own_programs`] for the running program `exe` and SAM's AppImage.
fn programs_beside(exe: Option<&Path>, appimage: Option<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = appimage.into_iter().collect();
    if let Some(exe) = exe {
        out.push(exe.to_path_buf());
        if let Some(dir) = exe.parent() {
            for name in own_program_names() {
                let p = dir.join(name);
                if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    let mut seen = Vec::new();
    out.retain(|p| {
        let new = !seen.contains(p);
        seen.push(p.clone());
        new
    });
    out
}

/// The names of SAM's programs that lie beside each other: SAM's own
/// programs and the D-Bus filter SAM brings ([`OWN_DBUS_PROXY`]). Every
/// start protects those that exist ([`own_programs`]); before a start
/// that shows their folder writable, SAM makes each one missing there an
/// empty file that cannot run and locks it too, and locks a folder or any
/// other file at such a name that is not a link; a link there, or a
/// missing name it cannot make, stops such a start where the app could
/// write that folder (sam-sandbox, `prepare_program_names`). SAM takes a
/// program by one of these names
/// only through [`beside_program`].
pub fn own_program_names() -> [&'static str; 4] {
    ["sam-jail", "sam-jail-run", "sam-jail-gui", OWN_DBUS_PROXY]
}

/// SAM's program `name` in the folder `dir`, the one lookup for a program
/// SAM runs from beside its own (menu entries and the window take
/// `sam-jail-run`, the window `sam-jail`, a menu start's notice
/// `sam-jail-gui`, the unpacker's sandbox `sam-jail`, a start with
/// filtered D-Bus SAM's D-Bus filter): only an executable regular file at
/// that name. Before a start that shows that folder writable, SAM makes
/// each of its program names missing there an empty file that cannot run
/// and keeps it read-only for the app, so that the app cannot put a
/// program of its own there (owner decision of 2026-11-30: SAM brings its
/// own fixed D-Bus filter, with the names beside its programs guarded).
/// Such a file counts as missing here: the empty file is never run as
/// SAM's program, and the lookup goes on as if nothing were there. A link
/// at the name counts as missing too, also one that leads to a program:
/// no way SAM is installed puts one there, and a start can lock only what
/// a link leads to, never the link itself, so an app that may write the
/// folder could point it at a program of its own; a start that shows that
/// folder writable stops at such a link where the app could write the
/// folder. A folder or anything else there
/// counts as missing as well.
pub fn beside_program(dir: &Path, name: &str) -> Option<PathBuf> {
    let p = dir.join(name);
    is_program_file(&p).then_some(p)
}

/// Whether `p` is an executable regular file, reached without a link at
/// its own name ([`beside_program`]).
fn is_program_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(p)
        .is_ok_and(|m| m.file_type().is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The name of SAM's own copy of xdg-dbus-proxy, which SAM's AppImage and
/// `make install` bring beside SAM's programs, built from upstream's pinned
/// fixed release by `scripts/build-dbus-proxy.sh` (owner decision of
/// 2026-11-30: SAM brings its own fixed xdg-dbus-proxy). It never takes
/// the place of the system's `xdg-dbus-proxy`.
pub const OWN_DBUS_PROXY: &str = "sam-xdg-dbus-proxy";

/// Where a build of SAM takes its D-Bus filter from. The build decides,
/// and each kind looks in one place only, so no copy an app planted
/// elsewhere is ever run (owner decision of 2026-11-30, spec part D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbusProxySource {
    /// Marked at build time (`SAM_OWN_DBUS_PROXY=beside`: the AppImage, the
    /// Makefile's `make` and `make install`): only [`OWN_DBUS_PROXY`]
    /// beside the running program. Missing means no D-Bus filter, never
    /// the system's.
    Beside,
    /// A developer build (developers, CI, tests, mutation runs): only
    /// [`OWN_DBUS_PROXY`] in its own Cargo build folder, `target/<profile>/`
    /// ([`cargo_build_folder`]), or the copy the developer variable
    /// `SAM_DBUS_PROXY` names ([`named_dbus_proxy`]), which then is the only
    /// place looked at. Missing means no D-Bus filter.
    Debug,
    /// Any other build (`cargo install`, distribution packages): the
    /// system's `xdg-dbus-proxy`, through [`which`], which skips a copy
    /// the user can change.
    System,
}

impl DbusProxySource {
    /// This build's kind. The mark is read when SAM is compiled; Cargo
    /// builds again when it changes.
    pub fn of_this_build() -> DbusProxySource {
        Self::from_build(option_env!("SAM_OWN_DBUS_PROXY"), cfg!(debug_assertions))
    }

    /// The kind for the build mark `mark` in a developer build or not.
    fn from_build(mark: Option<&str>, developer_build: bool) -> DbusProxySource {
        if mark == Some("beside") {
            DbusProxySource::Beside
        } else if developer_build {
            DbusProxySource::Debug
        } else {
            DbusProxySource::System
        }
    }

    /// Whether this kind uses SAM's own copy (beside or in the build
    /// folder) rather than the system's.
    pub fn is_own(self) -> bool {
        self != DbusProxySource::System
    }
}

/// The D-Bus filter this build of SAM runs ([`DbusProxySource`]): SAM's
/// own copy where the build says so, else the system's `xdg-dbus-proxy`.
/// `None`: there is none, and apps with filtered D-Bus get no session bus.
pub fn own_dbus_proxy() -> Option<PathBuf> {
    dbus_proxy_for(
        DbusProxySource::of_this_build(),
        std::env::current_exe().ok().as_deref(),
        &search_path(),
        SYSTEM_DBUS_PROXY,
        named_dbus_proxy(&DeveloperVars::of_this_build()),
    )
}

/// Whether the copy a developer named at `p` may count at all: by its
/// absolute path, and that path is its real one, with no link on the way.
/// A link the person named could lie in a folder an app may write, and the
/// protection of SAM's programs locks only where a link leads, so the app
/// could point it at a program of its own (review 3 of the change).
fn named_copy_counts(p: &Path) -> bool {
    p.is_absolute() && fs::canonicalize(p).is_ok_and(|real| real == p)
}

/// The copy of SAM's D-Bus filter the developer variable `SAM_DBUS_PROXY`
/// names, by its absolute path: only a developer build reads it
/// ([`DeveloperVars`]). Mutation
/// runs and the version report build SAM's copy once and name it, so the
/// copies of the source tree they test need no build folder holding it
/// (review 1 of the change, finding 4: copying the whole build folder for
/// each copy needed tens of GB).
fn named_dbus_proxy(dev: &DeveloperVars) -> Option<PathBuf> {
    dev.get("SAM_DBUS_PROXY").map(PathBuf::from)
}

/// The system's D-Bus filter, by its program name.
const SYSTEM_DBUS_PROXY: &str = "xdg-dbus-proxy";

/// [`own_dbus_proxy`] for the kind of build `source`, the running program
/// `exe`, the search path `path` and program name `system` that only
/// [`DbusProxySource::System`] uses (tests name a program every computer
/// has), and the copy a developer named (`named`, which only
/// [`DbusProxySource::Debug`] uses). SAM's own copy counts only as an
/// executable regular file, through the one lookup beside SAM's programs
/// ([`beside_program`]): an empty placeholder, or a link at its name,
/// counts as missing.
fn dbus_proxy_for(
    source: DbusProxySource,
    exe: Option<&Path>,
    path: &OsStr,
    system: &str,
    named: Option<PathBuf>,
) -> Option<PathBuf> {
    let own_in = |dir: &Path| beside_program(dir, OWN_DBUS_PROXY);
    match source {
        DbusProxySource::Beside => own_in(exe?.parent()?),
        // A named copy counts only by its absolute path: a bare name would
        // be looked up on PATH when it is started, where another program
        // than the one checked here could lie. Anything else named means
        // no D-Bus filter, never a fallback.
        DbusProxySource::Debug => match named {
            Some(p) => (named_copy_counts(&p) && is_executable(&p)).then_some(p),
            None => own_in(&cargo_build_folder(exe?)?),
        },
        DbusProxySource::System => which_in(path, system),
    }
}

/// The Cargo build folder (`target/<profile>/`) a developer build runs
/// from, recognised by Cargo's `.cargo-lock` in it, at one of the places
/// Cargo puts a program, never searched further up:
/// - the program's own folder (`sam-jail` in `target/debug/`);
/// - for a test program, the folder above `deps/` (Cargo's older layout,
///   `target/debug/deps/<test>`) or the folder that holds
///   `build/<package>/<hash>/out/` (its newer layout, which the Rust SAM's
///   tests run with uses).
///
/// Unlike the search for SAM's helper programs, no other folder above is
/// looked at: a `.cargo-lock` and a copy an app planted in the home are
/// never used.
fn cargo_build_folder(exe: &Path) -> Option<PathBuf> {
    let marked = |dir: &Path| dir.join(".cargo-lock").is_file();
    let own = exe.parent()?;
    let named = |dir: &Path, name: &str| dir.file_name() == Some(OsStr::new(name));
    let folder = if marked(own) {
        own
    } else if named(own, "deps") {
        own.parent().filter(|up| marked(up))?
    } else if named(own, "out") {
        // out/ in <hash>/ in <package>/ in build/ in the build folder.
        let build = own.parent()?.parent()?.parent()?;
        if !named(build, "build") {
            return None;
        }
        build.parent().filter(|up| marked(up))?
    } else {
        return None;
    };
    Some(folder.to_path_buf())
}

/// SAM's developer variables (`SAM_CLI`, `SAM_RUN`, `SAM_LOCALE_DIR`,
/// `SAM_DBUS_LOG`, `SAM_DBUS_PROXY`, the test hook `SAM_TRUST_TOOLS_IN`, and the folder
/// switches `SAM_CONFIG_DIR`, `SAM_DATA_DIR`, `SAM_APPLICATIONS_DIR`,
/// `SAM_RUNTIME_DIR`): they point SAM at other programs, other
/// translations, a log file, a folder of stand-in tools or other folders
/// for its settings, data, menu entries and runtime files, and exist for
/// working on SAM itself. Only a developer (debug) build reads them. A
/// release build ignores them: the window takes SAM's programs next to it
/// or a copy on `$PATH` the user cannot change, SAM takes the installed
/// translations, keeps no D-Bus log, runs only tools the user cannot
/// change and keeps its files in the standard folders (which
/// `XDG_CONFIG_HOME` and `XDG_DATA_HOME` still move). It reads
/// `SAM_CONFIG_DIR` and `SAM_DATA_DIR` only to keep the folders they name
/// hidden from every app ([`crate::paths::folders_named_by_switches`]),
/// never to use them. So a forgotten
/// developer setting, or a variable something else put into the desktop's
/// environment, never changes what an installed SAM runs, shows, records
/// or keeps where (owner decision 16 of 2026-11-23; the folder switches by
/// the owner's decision of 2026-11-27).
///
/// Every reader takes one of these: [`DeveloperVars::of_this_build`] in
/// SAM, a stand-in with its own variables in tests, which so never change
/// the environment of the test program.
#[derive(Clone, Copy)]
pub struct DeveloperVars<'a> {
    developer_build: bool,
    lookup: &'a dyn Fn(&str) -> Option<OsString>,
}

/// The process environment, for [`DeveloperVars::of_this_build`] and
/// [`crate::paths::Paths::from_env`].
pub(crate) fn environment(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

impl<'a> DeveloperVars<'a> {
    /// This program's: a developer build reads its environment, a release
    /// build nothing. The one place that decides which build this is.
    pub fn of_this_build() -> DeveloperVars<'static> {
        DeveloperVars {
            developer_build: cfg!(debug_assertions),
            lookup: &environment,
        }
    }

    /// For a build that is (`developer_build`) or is not a developer
    /// build, with the variables `lookup` gives (a test's stand-in).
    pub fn new(developer_build: bool, lookup: &'a dyn Fn(&str) -> Option<OsString>) -> Self {
        DeveloperVars {
            developer_build,
            lookup,
        }
    }

    /// Whether this is a developer build.
    pub fn developer_build(&self) -> bool {
        self.developer_build
    }

    /// The value of the developer variable `name`: only in a developer
    /// build, and an empty value counts as not set.
    pub fn get(&self, name: &str) -> Option<OsString> {
        if !self.developer_build {
            return None;
        }
        (self.lookup)(name).filter(|v| !v.is_empty())
    }

    /// The value of the developer variable `name` in every build, a
    /// release build too, which never uses it: only for what can only
    /// hide more from the apps, never for what SAM uses or shows (the
    /// folders that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name stay hidden,
    /// [`crate::paths::folders_named_by_switches`]). An empty value counts
    /// as not set.
    pub(crate) fn set_in_any_build(&self, name: &str) -> Option<OsString> {
        (self.lookup)(name).filter(|v| !v.is_empty())
    }
}

/// Finds a program SAM may run: the first one on `$PATH` that the user
/// cannot change. Every program SAM starts
/// runs outside the sandbox, and an app with write access to the home could
/// put its own `bwrap` or `pasta` into `~/.cargo/bin`, `~/go/bin` or
/// `~/.nix-profile/bin`, which are often on `$PATH` (audit L-F12): such a
/// copy is skipped ([`may_run`]).
///
/// The path returned has its folders resolved but keeps the program's own
/// name: some programs act by the name they are started under (`pasta` is
/// a link to `passt`, which without that name sets up a virtual machine's
/// network instead).
pub fn which(name: &str) -> Option<PathBuf> {
    which_in(&search_path(), name)
}

/// [`which`] along the search path `path` (a `$PATH` value).
fn which_in(path: &OsStr, name: &str) -> Option<PathBuf> {
    candidates_in(path, name)
        .into_iter()
        .find(|p| may_run(p))
        .and_then(|p| {
            let dir = fs::canonicalize(p.parent()?).ok()?;
            Some(dir.join(p.file_name()?))
        })
}

/// The first copy of `name` that [`which`] skipped because the user can
/// change it, to name it in a message.
pub fn skipped_copy(name: &str) -> Option<PathBuf> {
    which(name)
        .is_none()
        .then(|| candidates(name).into_iter().find(|p| !may_run(p)))
        .flatten()
}

/// The search path without `$PATH`.
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// This process's `$PATH`, or [`DEFAULT_PATH`].
fn search_path() -> OsString {
    std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_PATH.into())
}

fn candidates(name: &str) -> Vec<PathBuf> {
    candidates_in(&search_path(), name)
}

fn candidates_in(path: &OsStr, name: &str) -> Vec<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if is_executable(&p) { vec![p] } else { vec![] };
    }
    std::env::split_paths(path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .filter(|p| is_executable(p))
        .collect()
}

/// Whether SAM may run the program at `p`: the user (and so every app,
/// which runs as the user) can change neither the file nor any folder on
/// its way, through links too. Not owned by the user (an owner can always
/// make it writable) and not writable for the user by group or others.
/// Run as root, the system's own files are root's: then no one else may
/// write them.
///
/// Tests name a folder of stand-in tools in `SAM_TRUST_TOOLS_IN`; its
/// programs may run although the user owns them. Only a developer build
/// reads it ([`DeveloperVars`]): a test hook has no business in an
/// installed SAM, where a forgotten or planted value would let SAM run a
/// tool the user (and so every app) can change, outside any sandbox
/// (owner decision 16 of 2026-11-23).
pub fn may_run(p: &Path) -> bool {
    may_run_in(p, &DeveloperVars::of_this_build())
}

/// [`may_run`] with the developer variables `dev`.
fn may_run_in(p: &Path, dev: &DeveloperVars) -> bool {
    let Ok(real) = fs::canonicalize(p) else {
        return false;
    };
    // The folder holding a link, too: whoever can write there can point the
    // link elsewhere.
    let Some(folder) = p.parent().and_then(|d| fs::canonicalize(d).ok()) else {
        return false;
    };
    if let Some(dir) = dev.get("SAM_TRUST_TOOLS_IN") {
        if fs::canonicalize(dir).is_ok_and(|d| d == folder) {
            return true;
        }
    }
    unchanged_by_user(&real) && unchanged_by_user(&folder)
}

/// Whether the user can change neither `real` (links resolved) nor any
/// folder above it; see [`may_run`]. The translations SAM reads pass the
/// same check ([`crate::i18n::locale_dir`]).
pub(crate) fn unchanged_by_user(real: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    real.ancestors().all(|a| {
        let Ok(m) = fs::metadata(a) else {
            return false;
        };
        // A path that cannot be handed to access() counts as writable.
        let writable = || {
            std::ffi::CString::new(a.as_os_str().as_encoded_bytes()).map_or(true, |c| {
                // SAFETY: `c` is a valid NUL-terminated path; access only reads it.
                unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
            })
        };
        user_cannot_change(me, m.uid(), m.gid(), m.mode(), writable)
    })
}

/// For one file or folder with owner `uid`, group `gid` and `mode`: whether
/// user `me` cannot change it. Root goes by [`only_root_can_change`];
/// anyone else neither owns it nor may write it (`writable`, which asks the
/// system and so also counts ACLs and the user's groups, root's among them).
fn user_cannot_change(
    me: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    writable: impl FnOnce() -> bool,
) -> bool {
    if me == 0 {
        return only_root_can_change(uid, gid, mode);
    }
    uid != me && !writable()
}

/// For SAM run as root: a file or folder only root can change, owned by
/// root and writable by no one else (a group other than root's counts as
/// someone else).
fn only_root_can_change(uid: u32, gid: u32, mode: u32) -> bool {
    let others_write = mode & 0o002 != 0 || (mode & 0o020 != 0 && gid != 0);
    uid == 0 && !others_write
}

/// Why this user may not make or remove names in the folder `folder`, as
/// the system answers it (`access(W_OK)`, which also counts a read-only
/// filesystem, ACLs and the user's groups), or `None` where the user may.
/// A path that cannot be handed to the system is refused as such.
pub fn write_refused(folder: &Path) -> Option<std::io::Error> {
    let Ok(c) = std::ffi::CString::new(folder.as_os_str().as_encoded_bytes()) else {
        return Some(std::io::ErrorKind::InvalidInput.into());
    };
    // SAFETY: `c` is a valid NUL-terminated path; access only reads it.
    let refused = unsafe { libc::access(c.as_ptr(), libc::W_OK) } != 0;
    refused.then(std::io::Error::last_os_error)
}

pub fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Runs `cmd` (stdin closed, stderr dropped) and returns its exit status and
/// at most `max_out` bytes of its standard output. A program that is still
/// running after `limit` is killed and an error is returned: SAM hands
/// untrusted input to helper programs (GnuPG reads keys and signatures that
/// came with an AppImage) and must not hang with them. The program runs in a
/// process group of its own, and at the limit the whole group is killed, so
/// a program it started cannot keep SAM waiting either (regression: under
/// dash, `sh -c 'sleep 30'` kept the output open for 30 s after the shell
/// was killed). The rest of a longer output is read and dropped, so the
/// program never blocks on a full pipe.
pub fn output_within(
    cmd: &mut std::process::Command,
    limit: std::time::Duration,
    max_out: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let group = child.id();
    let kill_group = || {
        if let Ok(g) = i32::try_from(group) {
            // SAFETY: kill(2) with a negative pid signals the process group
            // the child leads (it was started with process_group(0)); no
            // memory is involved.
            unsafe {
                libc::kill(-g, libc::SIGKILL);
            }
        }
    };
    let mut out = child.stdout.take().context("stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 8192];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = max_out.saturating_sub(kept.len());
            kept.extend_from_slice(buf.get(..n.min(room)).unwrap_or_default());
        }
        let _ = tx.send(kept);
    });
    let started = Instant::now();
    let stopped = || {
        anyhow::anyhow!(
            "{}",
            crate::i18n::trf(
                "{program} did not finish within {seconds} seconds and was stopped",
                &[
                    ("program", &cmd.get_program().to_string_lossy()),
                    ("seconds", &limit.as_secs())
                ]
            )
        )
    };
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if started.elapsed() > limit {
            kill_group();
            let _ = child.wait();
            return Err(stopped());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // The program ended; something it started may still hold its output.
    let left = limit.saturating_sub(started.elapsed());
    match rx.recv_timeout(left) {
        Ok(kept) => Ok((status, kept)),
        Err(_) => {
            kill_group();
            Err(stopped())
        }
    }
}

/// Writes `data` as a new file at `path`, never through a link: whatever is
/// at `path` (a file or a link, never a folder) is removed first, and the
/// file is created exclusively without following links. For files SAM
/// writes into folders an untrusted program could have touched (audit I-F2:
/// a planted `metadata.json` link made SAM write into `~/.bashrc`).
pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => anyhow::bail!("{} is a folder", path.display()),
        Ok(_) => fs::remove_file(path)?,
        Err(_) => {}
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

/// Makes sure `dir` is a real folder: a link in its place is removed (never
/// followed), a missing folder is created.
pub fn real_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => fs::remove_file(dir)?,
        Err(_) => {}
    }
    fs::create_dir(dir).with_context(|| format!("creating {}", dir.display()))
}

/// Quote a single argument for display as a POSIX shell word.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn shell_join<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter()
        .map(|a| shell_quote(a.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Characters that show nothing themselves but change what is around them:
/// control characters (also the 8-bit ones, U+0080 to U+009F), the marks
/// and overrides that turn the reading direction (`invoice\u{202E}fdp.exe`
/// shows as `invoiceexe.pdf`), and invisible ones (zero-width space, word
/// joiner, byte order mark, tag characters) that make two names look the
/// same. Zero-width joiner and non-joiner stay: some scripts and emoji
/// need them.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'                    // soft hyphen
            | '\u{061C}'                  // Arabic letter mark
            | '\u{115F}' | '\u{1160}'     // Hangul fillers
            | '\u{180E}'                  // Mongolian vowel separator
            | '\u{200B}'                  // zero-width space
            | '\u{200E}' | '\u{200F}'     // left-to-right, right-to-left mark
            | '\u{202A}'..='\u{202E}'     // embeddings and overrides
            | '\u{2060}'..='\u{206F}'     // word joiner, isolates, invisible operators
            | '\u{3164}' | '\u{FFA0}'     // Hangul fillers
            | '\u{FEFF}'                  // byte order mark
            | '\u{FFF9}'..='\u{FFFB}'     // interlinear annotation
            | '\u{E0000}'..='\u{E007F}') // tag characters
}

/// Text from an untrusted source (an AppImage's desktop file, an app's
/// output, a file name) made safe to show: hidden characters
/// ([`is_hidden`]) removed, length capped, and `<`/`>` replaced by
/// look-alikes so no UI toolkit can mistake it for markup (some render HTML
/// automatically, including remote images).
pub fn display_safe(s: &str, max_chars: usize) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !is_hidden(*c))
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            c => c,
        })
        .take(max_chars)
        .collect();
    if s.chars().filter(|c| !is_hidden(*c)).count() > max_chars {
        out.push('…');
    }
    out
}

/// Lowercase ASCII slug: `Krita 5.2 (x86_64)` -> `krita-5-2-x86-64`.
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Blocks SIGPIPE for the calling thread only; every other thread keeps
/// its signal mask. For a thread of its own that writes into another
/// program's standard input: `sam-jail` keeps SIGPIPE at its default
/// action, which ends the whole program, and the kernel raises it on the
/// writing thread when the program has closed its end of the pipe.
/// Blocked, the signal stays pending on that thread and goes with it, and
/// the write fails with a broken pipe instead.
pub fn block_sigpipe() -> std::io::Result<()> {
    // SAFETY: `set` is a local signal set that sigemptyset initialises
    // before use; pthread_sigmask changes only the calling thread's mask
    // and is given no place for the old one.
    let r = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut())
    };
    match r {
        0 => Ok(()),
        e => Err(std::io::Error::from_raw_os_error(e)),
    }
}

/// Creates `dir` for this user only (0700), with the folders between `base`
/// and it, and makes those that exist already (an older SAM made them
/// readable for everyone) private too: an app's private home, its own
/// layer of the app folder and what SAM moved aside hold its data, which
/// other users on the computer must not read (review F4; Flatpak does the
/// same for `~/.var/app`). A folder whose mode cannot be changed (a
/// filesystem without modes) stays as it is.
pub fn private_dirs(base: &Path, dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    for d in dir
        .ancestors()
        .take_while(|d| *d != base && d.starts_with(base))
    {
        let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Marks every open descriptor from 3 up close-on-exec, so a descriptor
/// this program inherited without that mark (a terminal's or launcher's
/// leak, a shell's `exec 3<>/dev/tty`) never reaches a program it starts,
/// an app's sandbox above all: Bubblewrap passes on what it gets (review
/// F6). This program can still use them. Called first thing by SAM's
/// programs that start apps. Linux 5.11 marks them all at once; older
/// kernels go through `/proc/self/fd`.
pub fn close_inherited_on_exec() {
    close_inherited_with(|| {
        let (nr, flags) = (libc::SYS_close_range, libc::CLOSE_RANGE_CLOEXEC);
        #[expect(clippy::disallowed_methods, reason = "way out: a syscall, close_range")]
        // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on
        // this process's own descriptors; it closes nothing.
        let r = unsafe { libc::syscall(nr, 3u32, u32::MAX, flags) };
        r
    });
}

/// [`close_inherited_on_exec`] with the call to close_range given, so a
/// test can run the older kernels' way on any kernel.
fn close_inherited_with(close_range: impl FnOnce() -> libc::c_long) {
    if close_range() == 0 {
        return;
    }
    let open: Vec<i32> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in open {
        // SAFETY: fcntl on a descriptor number only reads and sets its
        // flags; one closed in between gives EBADF, which is ignored.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The descriptor flags of `fd` in this process, -1 when it is not open.
    fn fd_flags(fd: i32) -> i32 {
        // SAFETY: F_GETFD only reads the flags of a descriptor number.
        unsafe { libc::fcntl(fd, libc::F_GETFD) }
    }

    /// Sets the descriptor flags of `fd` in this process.
    fn set_fd_flags(fd: i32, flags: i32) {
        // SAFETY: F_SETFD only sets the flags of this test's descriptor.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, flags) }, 0);
    }

    /// Review F6 on kernels before 5.11, which have no close_range: the
    /// way through `/proc/self/fd` marks an inherited descriptor
    /// close-on-exec, keeps the mark on one that has it, and leaves the
    /// standard three alone, which a started program needs. The mutation
    /// run over PR 95 found this way untested, as test computers have
    /// newer kernels.
    ///
    /// It marks every descriptor of this test process for good, as SAM's
    /// programs do: no test in this crate may hand a child a descriptor by
    /// inheritance.
    #[test]
    fn without_close_range_each_descriptor_above_the_standard_three_is_marked() {
        use std::os::fd::AsRawFd;
        /// Puts standard error's flags back however the test ends.
        struct Restore(i32);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: F_SETFD only sets the flags of standard error.
                unsafe { libc::fcntl(2, libc::F_SETFD, self.0) };
            }
        }
        let leaked = fs::File::open("/dev/null").unwrap();
        set_fd_flags(leaked.as_raw_fd(), 0);
        let marked = fs::File::open("/dev/null").unwrap();
        assert_ne!(fd_flags(marked.as_raw_fd()) & libc::FD_CLOEXEC, 0);
        // Standard error without the mark, as a started program gets it.
        let standard: Vec<i32> = (0..3).map(fd_flags).collect();
        assert!(standard[2] >= 0, "standard error is open");
        let _restore = Restore(standard[2]);
        set_fd_flags(2, 0);
        close_inherited_with(|| -1);
        let after: Vec<i32> = (0..3).map(fd_flags).collect();
        assert_ne!(
            fd_flags(leaked.as_raw_fd()) & libc::FD_CLOEXEC,
            0,
            "the inherited descriptor is marked"
        );
        assert_ne!(
            fd_flags(marked.as_raw_fd()) & libc::FD_CLOEXEC,
            0,
            "a marked descriptor keeps its mark"
        );
        assert_eq!(
            after,
            [standard[0], standard[1], 0],
            "the standard three are left alone"
        );
    }

    /// Review F4: `private_dirs` makes the folders from `dir` up to `base`
    /// private, those that exist already too, and never `base` or a folder
    /// above it: SAM's data folder and the person's own folders keep their
    /// modes. The mutation run over PR 95 found the upper end untested.
    #[test]
    fn private_dirs_stops_below_its_base() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let above = t.path().join("above");
        let base = above.join("base");
        let older = base.join("older");
        fs::create_dir_all(&older).unwrap();
        let set = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        set(&above, 0o751);
        set(&base, 0o755);
        set(&older, 0o755);
        let dir = older.join("new");
        private_dirs(&base, &dir).unwrap();
        assert_eq!(mode(&dir), 0o700, "the new folder");
        assert_eq!(mode(&older), 0o700, "the folder an older SAM made");
        assert_eq!(mode(&base), 0o755, "the base");
        assert_eq!(mode(&above), 0o751, "the folder above the base");
    }

    /// SAM's own programs are its AppImage, the running program and SAM's
    /// programs next to it, each once; other files there are not (security
    /// review 2026-11-23, SB-1).
    #[test]
    fn sams_own_programs_are_its_appimage_and_the_programs_beside_it() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for f in ["sam-jail-gui", "sam-jail-run", "unrelated"] {
            fs::write(bin.join(f), "").unwrap();
        }
        let gui = bin.join("sam-jail-gui");
        let appimage = t.path().join("SAM.AppImage");
        assert_eq!(
            programs_beside(Some(&gui), Some(appimage.clone())),
            vec![appimage, gui.clone(), bin.join("sam-jail-run")]
        );
        assert_eq!(
            programs_beside(Some(&gui), None),
            vec![gui.clone(), bin.join("sam-jail-run")]
        );
        assert!(programs_beside(None, None).is_empty());
    }

    /// SAM's own D-Bus filter lies beside SAM's programs in the AppImage and
    /// after `make install`, so every start protects it like them: an app
    /// that replaced it would run its own code outside the sandbox at the
    /// next start with filtered D-Bus (security review 2026-11-23, SB-1).
    #[test]
    fn sams_own_copy_is_among_the_programs_every_start_protects() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        for f in ["sam-jail-run", OWN_DBUS_PROXY] {
            fs::write(bin.join(f), "").unwrap();
        }
        let run = bin.join("sam-jail-run");
        assert_eq!(
            programs_beside(Some(&run), None),
            vec![run.clone(), bin.join("sam-xdg-dbus-proxy")]
        );
        assert!(own_program_names().contains(&"sam-xdg-dbus-proxy"));
    }

    /// An executable file at `p` (folders made).
    fn program(p: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "#!/bin/sh\n").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        p.to_path_buf()
    }

    /// A search path on which the system lookup finds a program every
    /// computer has (`sh`, which the user cannot change), so a lookup that
    /// fell back to the system would find one.
    const SYSTEM_PATH: &str = "/usr/bin:/bin";

    /// A marked build (the AppImage, `make install`) runs only the copy
    /// beside its own program: not one in a Cargo build folder or a folder
    /// above, not the system's, and not an empty placeholder in its place
    /// (owner decision of 2026-11-30, spec part D).
    #[test]
    fn a_beside_build_takes_only_the_copy_beside_it() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("usr/bin");
        let exe = program(&bin.join("sam-jail-run"));
        // Decoys: a build folder's mark and a copy above the program.
        fs::write(t.path().join("usr/.cargo-lock"), "").unwrap();
        program(&t.path().join("usr").join(OWN_DBUS_PROXY));
        let path = OsStr::new(SYSTEM_PATH);
        let beside =
            |exe: &Path| dbus_proxy_for(DbusProxySource::Beside, Some(exe), path, "sh", None);
        assert_eq!(beside(&exe), None, "no copy beside it");
        let copy = program(&bin.join(OWN_DBUS_PROXY));
        assert_eq!(beside(&exe), Some(copy.clone()));
        // An empty file that cannot run counts as missing.
        fs::write(&copy, "").unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(beside(&exe), None, "a placeholder is not a copy");
        // A link at its name counts as missing, also one to a real copy.
        fs::remove_file(&copy).unwrap();
        let kept = program(&t.path().join("elsewhere").join(OWN_DBUS_PROXY));
        std::os::unix::fs::symlink(&kept, &copy).unwrap();
        assert_eq!(beside(&exe), None, "a link is not a copy");
    }

    /// SAM takes one of its programs from beside its own only as an
    /// executable regular file at that name. The empty, read-only file a
    /// start makes at a missing name (mode 0444) counts as missing, and so
    /// do a link at the name (also one that leads to a program, and one
    /// that leads nowhere) and a folder: no lookup runs any of them as
    /// SAM's program (owner decision of 2026-11-30).
    #[test]
    fn the_lookup_beside_sams_programs_takes_only_a_program_that_can_run() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let gui = bin.join("sam-jail-gui");
        assert_eq!(beside_program(&bin, "sam-jail-gui"), None, "nothing there");
        fs::write(&gui, "").unwrap();
        fs::set_permissions(&gui, fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(beside_program(&bin, "sam-jail-gui"), None, "the empty file");
        fs::set_permissions(&gui, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(beside_program(&bin, "sam-jail-gui"), Some(gui), "a program");
        let elsewhere = program(&t.path().join("elsewhere/sam-jail-run"));
        symlink(&elsewhere, bin.join("sam-jail-run")).unwrap();
        assert!(
            is_executable(&bin.join("sam-jail-run")),
            "control: it leads to a program"
        );
        assert_eq!(
            beside_program(&bin, "sam-jail-run"),
            None,
            "a link to a program"
        );
        symlink(t.path().join("nowhere"), bin.join(OWN_DBUS_PROXY)).unwrap();
        assert_eq!(
            beside_program(&bin, OWN_DBUS_PROXY),
            None,
            "a link to nothing"
        );
        fs::create_dir(bin.join("sam-jail")).unwrap();
        assert_eq!(beside_program(&bin, "sam-jail"), None, "a folder");
    }

    /// Without its copy, a marked build has no D-Bus filter at all and never
    /// falls back to the system's, which may be a flawed one (CVE-2026-94422
    /// in copies before 0.1.9): the start then gives filtered apps no
    /// session bus.
    #[test]
    fn a_beside_build_without_its_copy_has_no_doorman() {
        let t = tempfile::tempdir().unwrap();
        let exe = program(&t.path().join("bin/sam-jail"));
        let path = OsStr::new(SYSTEM_PATH);
        assert!(
            dbus_proxy_for(DbusProxySource::System, Some(&exe), path, "sh", None).is_some(),
            "the system lookup finds sh here"
        );
        assert_eq!(
            dbus_proxy_for(DbusProxySource::Beside, Some(&exe), path, "sh", None),
            None
        );
        assert_eq!(
            dbus_proxy_for(DbusProxySource::Beside, None, path, "sh", None),
            None,
            "no running program, no copy"
        );
    }

    /// Without `SAM_DBUS_PROXY`, a developer build runs only the copy in its
    /// own Cargo build folder,
    /// which `.cargo-lock` marks: beside the program (`sam-jail`), or for a
    /// test program in Cargo's older layout (`deps/`) or its newer one
    /// (`build/<package>/<hash>/out/`). Without it there is no D-Bus filter,
    /// never the system's.
    #[test]
    fn a_debug_build_takes_only_its_own_builds_copy() {
        let t = tempfile::tempdir().unwrap();
        let debug = t.path().join("target/debug");
        let tool = program(&debug.join("sam-jail"));
        let older = program(&debug.join("deps").join("evil-0123"));
        let newer = program(&debug.join("build/sam-runner/0123/out").join("evil-0123"));
        let path = OsStr::new(SYSTEM_PATH);
        let debug_for =
            |exe: &Path| dbus_proxy_for(DbusProxySource::Debug, Some(exe), path, "sh", None);
        let copy = program(&debug.join(OWN_DBUS_PROXY));
        assert_eq!(debug_for(&tool), None, "no .cargo-lock: not a build folder");
        fs::write(debug.join(".cargo-lock"), "").unwrap();
        for exe in [&tool, &older, &newer] {
            assert_eq!(debug_for(exe), Some(copy.clone()), "{}", exe.display());
        }
        // A copy beside a test program is not the build folder's.
        program(&debug.join("deps").join(OWN_DBUS_PROXY));
        program(&debug.join("build/sam-runner/0123/out").join(OWN_DBUS_PROXY));
        assert_eq!(debug_for(&older), Some(copy.clone()));
        assert_eq!(debug_for(&newer), Some(copy.clone()));
        fs::remove_file(&copy).unwrap();
        for exe in [&tool, &older, &newer] {
            assert_eq!(debug_for(exe), None, "missing: no filter, not the system's");
        }
    }

    /// Any other build (`cargo install`, a distribution's package) runs the
    /// system's copy, found by [`which`]: never SAM's own copy beside it or in
    /// a build folder, and never a copy the user (and so every app) can
    /// change (audit L-F12).
    #[test]
    fn another_build_takes_the_systems_copy_only_through_may_run() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        let exe = program(&bin.join("sam-jail"));
        fs::write(bin.join(".cargo-lock"), "").unwrap();
        program(&bin.join(OWN_DBUS_PROXY));
        // Not the copy a developer variable names either.
        let found = dbus_proxy_for(
            DbusProxySource::System,
            Some(&exe),
            OsStr::new(SYSTEM_PATH),
            "sh",
            Some(bin.join(OWN_DBUS_PROXY)),
        );
        assert!(
            found.as_ref().is_some_and(
                |p| p.file_name() == Some(OsStr::new("sh")) && !p.starts_with(t.path())
            ),
            "{found:?}"
        );
        // The user's own folder first on the search path, with a copy of the
        // system's program: the user can change it, so it is skipped.
        let home_bin = t.path().join("home/.cargo/bin");
        program(&home_bin.join("xdg-dbus-proxy"));
        let path = std::env::join_paths([home_bin.as_path(), Path::new("/nonexistent")]).unwrap();
        assert_eq!(
            dbus_proxy_for(
                DbusProxySource::System,
                Some(&exe),
                &path,
                "xdg-dbus-proxy",
                None
            ),
            None
        );
    }

    /// No folder above the program is searched: a `.cargo-lock` and a copy an
    /// app planted in the home, above the folder SAM was built or installed
    /// in, are never used, whatever the kind of build.
    #[test]
    fn no_folder_above_the_program_is_searched() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let target = home.join("src/target");
        for dir in [&home, &target] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(".cargo-lock"), "").unwrap();
            program(&dir.join(OWN_DBUS_PROXY));
        }
        let path = OsStr::new(SYSTEM_PATH);
        for exe in [
            program(&target.join("debug/sam-jail")),
            program(&target.join("debug/deps").join("evil-0123")),
            program(&target.join("debug/deps/nested").join("test-0123")),
            program(
                &target
                    .join("debug/build/sam-runner/0123/out")
                    .join("evil-0123"),
            ),
            program(&target.join("debug/build/0123/out").join("evil-0123")),
            program(&home.join(".local/bin/sam-jail-run")),
        ] {
            for source in [DbusProxySource::Beside, DbusProxySource::Debug] {
                assert_eq!(
                    dbus_proxy_for(source, Some(&exe), path, "sh", None),
                    None,
                    "{source:?} for {}",
                    exe.display()
                );
            }
        }
    }

    /// A developer build takes the copy `SAM_DBUS_PROXY` names by its
    /// absolute path, and then only that one: a missing or relative named
    /// copy means no D-Bus filter, not the build folder's or the system's.
    /// Every start protects the named copy like SAM's programs. A release
    /// build never reads the variable, and a marked build never takes it.
    #[test]
    fn a_debug_build_takes_the_copy_a_developer_names() {
        let t = tempfile::tempdir().unwrap();
        let debug = t.path().join("target/debug");
        let exe = program(&debug.join("sam-jail"));
        fs::write(debug.join(".cargo-lock"), "").unwrap();
        let built = program(&debug.join(OWN_DBUS_PROXY));
        // Its real place, as the named copy must be named.
        let base = fs::canonicalize(t.path()).unwrap();
        let named = program(&base.join("elsewhere").join(OWN_DBUS_PROXY));
        // A link to it, or a path through a linked folder, means no filter:
        // an app that can write where the link lies could point it at a
        // program of its own.
        let link = base.join("link-to-proxy");
        std::os::unix::fs::symlink(&named, &link).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere"), base.join("linked")).unwrap();
        let through = base.join("linked").join(OWN_DBUS_PROXY);
        let path = OsStr::new(SYSTEM_PATH);
        let with =
            |source, named: Option<PathBuf>| dbus_proxy_for(source, Some(&exe), path, "sh", named);
        assert_eq!(
            with(DbusProxySource::Debug, Some(named.clone())),
            Some(named.clone())
        );
        assert_eq!(
            with(DbusProxySource::Debug, Some(link.clone())),
            None,
            "a link"
        );
        assert_eq!(
            with(DbusProxySource::Debug, Some(through.clone())),
            None,
            "a linked folder"
        );
        assert_eq!(
            with_named_copy(vec![], Some(link.clone())),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            with(DbusProxySource::Debug, Some(t.path().join("gone"))),
            None,
            "a named copy that is missing: no filter, not the build folder's"
        );
        assert_eq!(with(DbusProxySource::Debug, None), Some(built.clone()));
        assert_eq!(
            with(DbusProxySource::Beside, Some(named.clone())),
            Some(built.clone()),
            "a marked build looks only beside its program, never at the named copy"
        );
        // Only by an absolute path: a relative one means no filter, even
        // where it names the copy from the working folder.
        let cwd = std::env::current_dir().unwrap();
        let relative = PathBuf::from("../".repeat(cwd.components().count() - 1))
            .join(named.strip_prefix("/").unwrap());
        assert!(is_executable(&relative), "{}", relative.display());
        assert_eq!(with(DbusProxySource::Debug, Some(relative.clone())), None);
        assert_eq!(
            with(DbusProxySource::Debug, Some(PathBuf::from(OWN_DBUS_PROXY))),
            None
        );
        // Every start protects the named copy like SAM's own programs.
        let programs = vec![exe.clone()];
        assert_eq!(
            with_named_copy(programs.clone(), Some(named.clone())),
            vec![exe.clone(), named.clone()]
        );
        assert_eq!(with_named_copy(programs.clone(), Some(relative)), programs);
        assert_eq!(with_named_copy(programs.clone(), None), programs);
        let set = |_: &str| Some(OsString::from(named.as_os_str()));
        assert_eq!(
            named_dbus_proxy(&DeveloperVars::new(true, &set)),
            Some(named.clone())
        );
        assert_eq!(
            named_dbus_proxy(&DeveloperVars::new(false, &set)),
            None,
            "a release build ignores SAM_DBUS_PROXY"
        );
    }

    /// The build mark decides the kind of build: a marked build takes the
    /// copy beside it whether built for developers or not; an unmarked
    /// developer build its build folder's (or the one `SAM_DBUS_PROXY`
    /// names); any other the system's.
    #[test]
    fn the_build_mark_decides_where_the_doorman_comes_from() {
        use DbusProxySource::*;
        assert_eq!(DbusProxySource::from_build(Some("beside"), false), Beside);
        assert_eq!(DbusProxySource::from_build(Some("beside"), true), Beside);
        assert_eq!(DbusProxySource::from_build(None, true), Debug);
        assert_eq!(DbusProxySource::from_build(None, false), System);
        assert_eq!(DbusProxySource::from_build(Some("yes"), false), System);
        assert!(Beside.is_own() && Debug.is_own() && !System.is_own());
        assert_eq!(
            DbusProxySource::of_this_build(),
            Debug,
            "tests are developer builds"
        );
    }

    /// A release build ignores a developer variable that is set; only a
    /// developer build takes it, and an empty value means "not set"
    /// (owner decision 16 of 2026-11-23). The variables are a stand-in's.
    #[test]
    fn a_release_build_ignores_developer_variables() {
        let env = |name: &str| match name {
            "SAM_CLI" => Some(OsString::from("/home/ann/.local/planted/sam-jail")),
            "SAM_RUN" => Some(OsString::new()),
            _ => None,
        };
        let release = DeveloperVars::new(false, &env);
        let developer = DeveloperVars::new(true, &env);
        assert!(!release.developer_build() && developer.developer_build());
        assert_eq!(
            release.get("SAM_CLI"),
            None,
            "a release build took a developer variable"
        );
        assert_eq!(
            developer.get("SAM_CLI"),
            Some(OsString::from("/home/ann/.local/planted/sam-jail"))
        );
        assert_eq!(developer.get("SAM_RUN"), None, "an empty value is not set");
        assert_eq!(developer.get("SAM_LOCALE_DIR"), None);
    }

    /// Reading a file from an untrusted app returns at once for anything
    /// that is not a regular file: a named pipe made SAM wait forever
    /// (audit I-F9, I-F15). A regular file is read up to the limit.
    #[test]
    fn a_named_pipe_is_refused_without_waiting() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("AppRun");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let f = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_regular(&f, 1024).is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "refused, and without waiting"
        );
        let file = tmp.path().join("plain");
        fs::write(&file, "0123456789").unwrap();
        assert_eq!(read_regular(&file, 4).unwrap(), b"0123");
        assert!(read_regular(tmp.path(), 4).is_err(), "a folder is refused");
    }

    /// SAM's own files in folders an untrusted program could have touched
    /// are written without following links: a planted link is replaced, the
    /// file it pointed to stays as it was, and a link in place of a folder
    /// becomes a real folder (audit I-F2).
    #[test]
    fn files_sam_writes_never_go_through_a_planted_link() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let victim = d.join("bashrc");
        fs::write(&victim, "the person's file").unwrap();
        let planted = d.join("metadata.json");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        write_new(&planted, b"{}").unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "the person's file");
        assert!(fs::symlink_metadata(&planted).unwrap().is_file());
        assert_eq!(fs::read(&planted).unwrap(), b"{}");
        write_new(&planted, b"again").unwrap();
        assert_eq!(
            fs::read(&planted).unwrap(),
            b"again",
            "an old file is replaced"
        );
        assert!(write_new(d, b"x").is_err(), "a folder is not replaced");

        let elsewhere = d.join("autostart");
        fs::create_dir(&elsewhere).unwrap();
        let desktop = d.join("desktop");
        std::os::unix::fs::symlink(&elsewhere, &desktop).unwrap();
        real_dir(&desktop).unwrap();
        assert!(fs::symlink_metadata(&desktop).unwrap().is_dir());
        write_new(&desktop.join("app.desktop"), b"[Desktop Entry]").unwrap();
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
        real_dir(&desktop).unwrap();
        real_dir(&d.join("new")).unwrap();
        assert!(d.join("new").is_dir());
    }

    /// A helper program that hangs is stopped at the time limit instead of
    /// hanging SAM (GnuPG reads keys from untrusted AppImages), and a
    /// program that prints more than SAM keeps neither blocks nor floods
    /// SAM's memory.
    #[test]
    fn a_helper_program_is_stopped_at_its_time_limit() {
        use std::process::Command;
        use std::time::{Duration, Instant};
        // A hanging program, also one that hangs in a program it started
        // (`; true` makes every shell start `sleep` as a child of its own).
        for script in ["sleep 30", "sleep 30; true"] {
            let t = Instant::now();
            let e = output_within(
                Command::new("sh").args(["-c", script]),
                Duration::from_millis(300),
                100,
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("did not finish"), "{script}: {e}");
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "{script}: {:?}",
                t.elapsed()
            );
        }
        // A program that ends but leaves a program behind that holds its
        // output: SAM still returns at the limit, and the leftover is ended.
        let t = Instant::now();
        // A sleep with a time no other program uses, to find it afterwards
        // (portable: dash, Ubuntu's sh, has no `exec -a`).
        let marker = format!("sleep 29.{}", std::process::id());
        let e = output_within(
            Command::new("sh").args(["-c", &format!("({marker}) & echo started")]),
            Duration::from_millis(500),
            100,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("did not finish"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        std::thread::sleep(Duration::from_millis(200));
        let left = Command::new("pgrep")
            .args(["-f", &marker])
            .output()
            .unwrap();
        assert!(left.stdout.is_empty(), "the leftover still runs");

        // 1 MiB of output, 10 bytes kept; the program still ends normally.
        let (st, out) = output_within(
            Command::new("sh").args(["-c", "head -c 1048576 /dev/zero; exit 3"]),
            Duration::from_secs(20),
            10,
        )
        .unwrap();
        assert_eq!(st.code(), Some(3));
        assert_eq!(out, vec![0u8; 10]);

        let (st, out) = output_within(
            Command::new("printf").arg("hello"),
            Duration::from_secs(20),
            100,
        )
        .unwrap();
        assert!(st.success());
        assert_eq!(out, b"hello");
    }

    /// Times are shown without a date library: UTC dates exactly, local
    /// times in the computer's own zone and shape (chrono was dropped when
    /// it became unmaintained, RUSTSEC-2026-0543).
    #[test]
    fn times_are_shown_without_a_date_library() {
        assert_eq!(format_utc_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            format_utc_date(1_794_885_600),
            "Tue, 17 Nov 2026 03:20:00 +0000"
        );
        assert_eq!(
            format_utc_date(951_782_400),
            "Tue, 29 Feb 2000 00:00:00 +0000",
            "a leap day"
        );
        let local = format_ts(1_794_885_600);
        let b = local.as_bytes();
        assert_eq!(b.len(), 19, "{local}");
        assert!(local.starts_with("2026-11-1"), "{local}");
        assert!(
            b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':' && b[16] == b':',
            "{local}"
        );
        let n = now();
        assert!(n > 1_794_000_000 && n < 4_000_000_000, "{n}");
    }

    /// A link to a device that never ends, or a file larger than the limit,
    /// cannot fill SAM's memory (regression: an AppImage whose AppRun links
    /// to /dev/zero made adding it grow without end).
    #[test]
    fn reading_a_file_of_an_appimage_is_bounded() {
        let t = tempfile::tempdir().unwrap();
        let link = t.path().join("AppRun");
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        assert!(read_regular(&link, 1024).is_err(), "a device is not read");
        let big = t.path().join("big");
        std::fs::write(&big, vec![7u8; 5000]).unwrap();
        assert_eq!(read_regular(&big, 1000).unwrap().len(), 1000);
        assert_eq!(read_regular(&big, 9000).unwrap().len(), 5000);
    }

    /// Names become safe identifiers made of lowercase letters, digits and dashes.
    #[test]
    fn names_become_safe_identifiers() {
        assert_eq!(slugify("Krita 5.2 (x86_64)"), "krita-5-2-x86-64");
        assert_eq!(slugify("--Hello__World--"), "hello-world");
    }

    /// Shell quoting keeps spaces, quotes and empty strings intact.
    #[test]
    fn shell_quoting_keeps_spaces_and_quotes_intact() {
        assert_eq!(shell_quote("abc"), "abc");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    /// SAM's own AppImage is the one whose mounted folder holds this
    /// program, and only while the file exists: values inherited from
    /// another AppImage (a terminal shipped as one), or a stale `APPDIR`
    /// with its file gone, never make menu entries run another program.
    #[test]
    fn only_the_appimage_this_program_runs_from_is_sams_own() {
        let tmp = tempfile::tempdir().unwrap();
        let mount = tmp.path().join(".mount_SAM");
        fs::create_dir(&mount).unwrap();
        let exe = mount.join("usr/bin/sam-jail");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, "").unwrap();
        let file = tmp.path().join("SAM.AppImage");
        fs::write(&file, "AppImage").unwrap();
        let other = tmp.path().join(".mount_Term");
        fs::create_dir(&other).unwrap();
        let got = |img: &Path, dir: &Path, exe: Option<&Path>| {
            appimage_running(
                Some(img.as_os_str().into()),
                Some(dir.as_os_str().into()),
                exe.map(Path::to_path_buf),
            )
        };
        assert_eq!(got(&file, &mount, Some(&exe)), Some(file.clone()));
        assert_eq!(got(&file, &other, Some(&exe)), None, "another AppImage's");
        assert_eq!(
            got(&tmp.path().join("gone.AppImage"), &mount, Some(&exe)),
            None,
            "its file is gone"
        );
        assert_eq!(got(&mount, &mount, Some(&exe)), None, "a folder");
        assert_eq!(got(&file, &mount, None), None);
        assert_eq!(
            appimage_running(None, Some(mount.into()), Some(exe.clone())),
            None
        );
        assert_eq!(appimage_running(Some(file.into()), None, Some(exe)), None);
    }

    /// Only absolute `$APPIMAGE` and `$APPDIR` values name SAM's own
    /// AppImage: a relative file (found from wherever the program runs),
    /// an empty or relative `$APPDIR`, or `/` (which holds every program)
    /// do not, even when the file exists.
    #[test]
    fn only_absolute_appimage_values_name_sams_own() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("SAM.AppImage");
        fs::write(&file, "AppImage").unwrap();
        let exe = std::env::current_exe().unwrap();
        let got = |img: &OsStr, dir: &OsStr| {
            appimage_running(Some(img.into()), Some(dir.into()), Some(exe.clone()))
        };
        let here = exe.parent().unwrap().as_os_str();
        assert_eq!(got(file.as_os_str(), here), Some(file.clone()), "control");
        // A file that exists relative to the folder the tests run in.
        assert!(Path::new("Cargo.toml").is_file());
        assert_eq!(got(OsStr::new("Cargo.toml"), here), None, "relative file");
        for dir in ["", "/", ".", "target"] {
            assert_eq!(got(file.as_os_str(), OsStr::new(dir)), None, "{dir:?}");
        }
    }

    /// Sizes are shown in the largest unit up to TiB, also for sizes far
    /// beyond (a sparse file can claim any size): no unit past the table.
    #[test]
    fn sizes_beyond_a_tebibyte_stay_in_tebibytes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1 << 40), "1.0 TiB");
        assert_eq!(human_size(1 << 50), "1024.0 TiB");
        assert_eq!(human_size(u64::MAX), "16777216.0 TiB");
    }
}

#[cfg(test)]
mod may_run_tests {
    use super::*;

    /// Run as root, SAM takes a program only where root alone can change
    /// it: owned by root, not writable for others, and writable for a group
    /// only when that group is root's.
    #[test]
    fn as_root_only_what_no_one_else_can_change_may_run() {
        assert!(only_root_can_change(0, 0, 0o755));
        assert!(only_root_can_change(0, 0, 0o775));
        assert!(only_root_can_change(0, 50, 0o755));
        assert!(!only_root_can_change(0, 50, 0o775), "group staff may write");
        assert!(!only_root_can_change(0, 0, 0o757), "everyone may write");
        assert!(!only_root_can_change(0, 0, 0o777));
        assert!(!only_root_can_change(1000, 0, 0o755), "owned by a user");
        assert!(!only_root_can_change(1000, 1000, 0o555));
    }

    /// A normal user may run only what they neither own nor can write:
    /// write access through root's group or an ACL is still write access
    /// (the system's answer counts, not the owner), and a program owned by
    /// another user that the user cannot write may run. Root is judged by
    /// owner and mode alone.
    #[test]
    fn a_user_may_run_only_what_they_neither_own_nor_can_write() {
        assert!(
            !user_cannot_change(1000, 0, 0, 0o775, || true),
            "writable through root's group"
        );
        assert!(
            !user_cannot_change(1000, 0, 0, 0o755, || true),
            "writable through an ACL"
        );
        assert!(user_cannot_change(1000, 0, 0, 0o755, || false));
        assert!(
            user_cannot_change(1000, 65534, 65534, 0o755, || false),
            "owned by another user who alone may write it"
        );
        assert!(
            !user_cannot_change(1000, 1000, 1000, 0o555, || false),
            "owned by the user"
        );
        let unasked = || -> bool { panic!("root is not asked about access") };
        assert!(user_cannot_change(0, 0, 0, 0o755, unasked));
        assert!(!user_cannot_change(0, 65534, 0, 0o755, unasked));
        assert!(!user_cannot_change(0, 0, 50, 0o775, unasked));
    }

    /// Only regular files with an execute bit count as programs: not a
    /// file without one (a tool an admin switched off with `chmod -x`),
    /// not a folder, not a missing path. `which` skips such a copy and
    /// finds the working one further on.
    #[test]
    fn only_executable_files_count_as_programs() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mode =
            |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let f = tmp.path().join("tool");
        fs::write(&f, "#!/bin/sh\n").unwrap();
        for m in [0o644, 0o600, 0o666] {
            mode(&f, m);
            assert!(!is_executable(&f), "mode {m:o}");
        }
        for m in [0o755, 0o700, 0o744, 0o701, 0o710, 0o100] {
            mode(&f, m);
            assert!(is_executable(&f), "mode {m:o}");
        }
        let d = tmp.path().join("dir");
        fs::create_dir(&d).unwrap();
        mode(&d, 0o755);
        assert!(!is_executable(&d), "a folder");
        assert!(!is_executable(&tmp.path().join("missing")));
        mode(&f, 0o644);
        assert!(
            candidates(f.to_str().unwrap()).is_empty(),
            "a path to a non-program"
        );
    }

    /// SAM runs only programs the user cannot change: one in a folder the
    /// user owns is refused, also behind a link, and a link there that
    /// leads to a system program is followed to it (audit L-F12).
    #[test]
    fn only_programs_the_user_cannot_change_may_run() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("bwrap");
        fs::write(&own, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!may_run(&own));
        let sh = fs::canonicalize("/bin/sh").unwrap();
        assert!(may_run(&sh), "{}", sh.display());
        // A link in a folder of the user's could be pointed elsewhere after
        // the check, even where it now leads to a system program.
        let link = tmp.path().join("sh");
        std::os::unix::fs::symlink(&sh, &link).unwrap();
        assert!(!may_run(&link));
        let to_own = tmp.path().join("to-own");
        std::os::unix::fs::symlink(&own, &to_own).unwrap();
        assert!(!may_run(&to_own));
        assert!(!may_run(&tmp.path().join("missing")));
        // A program the user owns, even where nobody may write it now: the
        // owner can make it writable again.
        let locked = tmp.path().join("locked");
        fs::create_dir(&locked).unwrap();
        let prog = locked.join("bwrap");
        fs::write(&prog, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&prog, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        // SAFETY: getuid has no preconditions.
        if unsafe { libc::getuid() } != 0 {
            assert!(!may_run(&prog));
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        // A system link keeps the name it was found under: some programs
        // act by it (pasta is a link to passt).
        if let Some(found) = which("sh") {
            assert_eq!(found.file_name().unwrap(), "sh", "{}", found.display());
        }
        // A folder the user can write, even owned by someone else: a
        // world-writable one like /tmp.
        let shared = Path::new("/tmp");
        if fs::metadata(shared).is_ok_and(|m| m.permissions().mode() & 0o002 != 0) {
            assert!(!may_run(shared));
        }
    }

    /// A release build never trusts the folder of stand-in tools that
    /// tests name in `SAM_TRUST_TOOLS_IN`: a tool there that anyone may
    /// change is refused, as everywhere else. A developer build (the
    /// tests) trusts it (owner decision 16 of 2026-11-23). The folder is
    /// writable for everyone, so the release build refuses it also when
    /// the test runs as root. The variable is a stand-in's.
    #[test]
    fn a_release_build_trusts_no_folder_of_test_tools() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let tools = tmp.path().join("tools");
        fs::create_dir(&tools).unwrap();
        fs::set_permissions(&tools, fs::Permissions::from_mode(0o777)).unwrap();
        let bwrap = tools.join("bwrap");
        fs::write(&bwrap, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o777)).unwrap();
        let env = |name: &str| (name == "SAM_TRUST_TOOLS_IN").then(|| tools.clone().into());
        assert!(
            !may_run_in(&bwrap, &DeveloperVars::new(false, &env)),
            "a release build trusted SAM_TRUST_TOOLS_IN"
        );
        assert!(
            may_run_in(&bwrap, &DeveloperVars::new(true, &env)),
            "the tests' folder of stand-in tools is trusted"
        );
    }
}

#[cfg(test)]
mod display_safe_tests {
    use super::display_safe;

    /// Text from an app is shown without markup or control characters, and
    /// only text longer than allowed is shortened.
    #[test]
    fn neutralizes_markup_and_controls() {
        assert_eq!(display_safe("<b>X</b>\u{7}", 100), "‹b›X‹/b›");
        assert_eq!(display_safe("abcdef", 3), "abc…");
        assert_eq!(display_safe("abc", 3), "abc", "exactly as long as allowed");
        assert_eq!(
            display_safe("a\u{202E}bc", 3),
            "abc",
            "hidden characters do not count"
        );
    }

    /// Names that would show other than they are lose the characters that
    /// do it (audit I-F12): a direction override (`invoice\u{202E}fdp.exe` shows
    /// as `invoiceexe.pdf`), invisible spaces and joiners between letters,
    /// tag characters, 8-bit control codes. Joiners that scripts and emoji
    /// need stay.
    #[test]
    fn names_lose_direction_overrides_and_invisible_characters() {
        assert_eq!(
            display_safe("invoice\u{202E}fdp.exe", 100),
            "invoicefdp.exe"
        );
        for c in [
            '\u{200B}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{2066}',
            '\u{2069}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{061C}',
            '\u{180E}',
            '\u{E0001}',
            '\u{E007F}',
            '\u{9B}',
            '\u{3164}',
            '\u{FFF9}',
        ] {
            assert_eq!(
                display_safe(&format!("pay{c}pal"), 100),
                "paypal",
                "{:04X}",
                c as u32
            );
        }
        let kept = "👩\u{200D}💻 می\u{200C}خواهم ❤\u{FE0F}";
        assert_eq!(display_safe(kept, 100), kept);
        assert_eq!(display_safe("a\u{202E}\u{202E}bc", 2), "ab…");
    }
}
