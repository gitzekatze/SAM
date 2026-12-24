// The desktop's message bus, the session bus, as an app's box shows it:
// through xdg-dbus-proxy, the D-Bus filter, where the app's permissions
// give it (filter()), and not at all where they do not.
//
// SAM runs the filter only from PROXY, /usr/bin/xdg-dbus-proxy, never from
// PATH: the copy of the computer's distribution. Each distribution SAM
// supports ships a fixed copy, Debian and Ubuntu under their older version
// numbers (Arch and Fedora ship 0.1.9; Debian 13's 0.1.6-1+deb13u3 and
// Ubuntu 26.04's 0.1.7-1ubuntu0.1 carry its fixes), so SAM does not judge
// the copy by its number.
//
// The filter shows the app a name only as its rules (rules()) say. Each
// switch of the permissions file adds today's SAM's list for it:
//
// - dbus: the desktop portal, on its own object, with only the functions
//   that need the person or show what happens (PORTAL: opening links,
//   notifications, appearance settings, file dialogs, printing, email,
//   inhibit and the system monitors), its request objects, whose signals
//   carry its answers, reading its properties, as a version check does,
//   and its signals; every other function of the portal is refused, among
//   them Screenshot, Background, DynamicLauncher, Trash, Wallpaper,
//   RemoteDesktop, InputCapture, GlobalShortcuts, Location, Usb,
//   Clipboard, Secret, Camera and ScreenCast, and every other portal stays
//   hidden, Flatpak's spawn portal among them. Then the notification
//   service and the tray's watcher, the tray's item names (for processes
//   2 to 12 of the box and items 0 to 2, as the toolkits name them), and
//   the names below the app's own, io.github.gitzekatze.SAM.ID.*;
// - input_method: the sandbox frontends of Fcitx 5 and IBus, never
//   Fcitx's controller, which can change its settings, and
//   IBUS_USE_PORTAL, as today's SAM sets it: IBus's library uses its
//   frontend only with it or in Flatpak's boxes;
// - saved_logins: the keyring, as a whole, as it hands out every password
//   it keeps anyway;
// - media_keys: the screen saver, and of power management only its
//   inhibit object, never the one that suspends or shuts down;
// - show_in_folder: the file manager.
//
// Each of these services but the keyring is reached only on its own
// objects: the filter gives a program the rules of every name it holds,
// and one program often holds many: on KDE Plasma the program behind the
// notification service also holds the clipboard history and the shell's
// script runner. With any switch on, the app may own each name it learned,
// exactly (names.rs). Everything else stays hidden, systemd's
// manager and the desktop's launchers among them. Without any switch on,
// the box has no bus.
//
// The filter runs outside every box, as today's SAM runs it. The app's
// process namespace hides the filter from /proc and kill; the app can
// still get a pidfd of the filter through its socket, and its Landlock
// domain keeps it from tracing the filter or taking its descriptors (Yama
// too, where set), as the syscall filter's refusal of pidfd_getfd does
// where the kernel has no Landlock (layers.rs). The filter runs with no
// variable of the session, no input and no errors, and its output, its
// record of the messages it passes and refuses (--log), goes to SAM alone,
// which reads the names the app asked for from it and keeps nothing else
// (names.rs); it runs in the start's own folder, where it listens at
// "bus" (removing first what a killed start of the same number left),
// named relative to that folder, so that a long ID cannot make the
// socket's path longer than the kernel takes; the box shows the socket
// read-only, by its handle, where the session bus lies, and names it in
// DBUS_SESSION_BUS_ADDRESS.
//
// It ends when the start drops its Filter, and with SAM's process however
// that ends, a SIGKILL among them, through no death signal, which the
// start of a set-user-ID program or a change of credentials clears: it
// holds the write end of a pipe as its --fd, says there when it listens,
// and stops once nobody holds the read end, which SAM alone holds.

use crate::boxes::{self, Base};
use crate::names;
use crate::permissions::Desktop;
use crate::record::AppId;
use crate::Error;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, PipeReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};

const PROXY: &str = "/usr/bin/xdg-dbus-proxy";

// The desktop portal's functions an app may call.
const PORTAL: [&str; 11] = [
    "OpenURI",
    "Notification",
    "Settings",
    "FileChooser",
    "Print",
    "Email",
    "Inhibit",
    "NetworkMonitor",
    "ProxyResolver",
    "MemoryMonitor",
    "PowerProfileMonitor",
];

// The filter's rules for an app `id` with the switches of `desktop` (see
// the top of this file); none where no switch is on.
fn rules(desktop: &Desktop, id: &AppId) -> Vec<String> {
    let d = desktop;
    // Each service with its own objects: a path, and with "/*" the path
    // and all below it.
    let services: [(bool, &str, &[&str]); 7] = [
        (
            d.dbus,
            "org.freedesktop.Notifications",
            &["/org/freedesktop/Notifications"],
        ),
        (
            d.dbus,
            "org.kde.StatusNotifierWatcher",
            &["/StatusNotifierWatcher"],
        ),
        (
            d.input_method,
            "org.freedesktop.portal.Fcitx",
            &["/org/freedesktop/portal/*", "/inputmethod"],
        ),
        (
            d.input_method,
            "org.freedesktop.portal.IBus",
            &["/org/freedesktop/IBus/*"],
        ),
        (
            d.media_keys,
            "org.freedesktop.ScreenSaver",
            &["/ScreenSaver", "/org/freedesktop/ScreenSaver"],
        ),
        (
            d.media_keys,
            "org.freedesktop.PowerManagement",
            &["/org/freedesktop/PowerManagement/Inhibit"],
        ),
        (
            d.show_in_folder,
            "org.freedesktop.FileManager1",
            &["/org/freedesktop/FileManager1"],
        ),
    ];
    let mut rules = Vec::new();
    for (_, name, paths) in services.into_iter().filter(|s| s.0) {
        for path in paths {
            rules.extend(["call", "broadcast"].map(|k| format!("--{k}={name}=*@{path}")));
        }
    }
    if d.saved_logins {
        let keyring = [
            "org.freedesktop.secrets",
            "org.kde.kwalletd6",
            "org.kde.kwalletd5",
        ];
        rules.extend(keyring.map(|name| format!("--talk={name}")));
    }
    if d.dbus {
        let (portal, at) = (
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
        );
        let functions = PORTAL.map(|f| format!("portal.{f}.*@{at}"));
        let more = [
            format!("portal.Request.*@{at}/request/*"),
            format!("DBus.Properties.Get@{at}"),
            format!("DBus.Properties.GetAll@{at}"),
            format!("DBus.Introspectable.*@{at}"),
        ];
        let calls = functions.into_iter().chain(more);
        rules.extend(calls.map(|c| format!("--call={portal}=org.freedesktop.{c}")));
        rules.push(format!("--broadcast={portal}=@/org/freedesktop/portal/*"));
        for item in ["org.kde", "org.freedesktop"] {
            for process in 2..=12 {
                for n in 0..=2 {
                    rules.push(format!("--own={item}.StatusNotifierItem-{process}-{n}"));
                }
            }
        }
        let own = id.as_str().replace('-', "_");
        rules.push(format!("--own=io.github.gitzekatze.SAM.{own}.*"));
    }
    rules
}

// A start's filter while it runs (filter()). It ends when this is dropped:
// SAM ends it, waits for its end and removes its socket.
pub struct Filter {
    proxy: Child,
    // The read end of the filter's --fd.
    end: PipeReader,
    socket: PathBuf,
    // Reads the filter's record until the filter ends.
    asked: Option<JoinHandle<BTreeSet<String>>>,
}

impl Filter {
    // Ends the filter: the names the app asked it for and may not own.
    pub fn ended(mut self) -> BTreeSet<String> {
        let asked = self.asked.take();
        drop(self);
        asked.and_then(|a| a.join().ok()).unwrap_or_default()
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        let _ = self.proxy.kill();
        let _ = self.proxy.wait();
        let _ = fs::remove_file(&self.socket);
    }
}

// The address of the session bus: the one DBUS_SESSION_BUS_ADDRESS names,
// else the one in the runtime folder `runtime`.
pub(crate) fn address(runtime: &Path) -> OsString {
    let mut bus = OsString::from("unix:path=");
    bus.push(runtime.join("bus"));
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").unwrap_or(bus)
}

// Starts the filter of the app `id` with the switches of `desktop` (see
// the top of this file) and the names `own` it may own beside theirs, in
// the start's folder `folder`, which the start made, and shows it in the
// box `b` where the session bus lies; none, and no bus in the box, where no
// switch is on. The filter passes on to the session bus (address(), with
// the runtime folder `runtime`). It fails where the filter cannot start or
// does not say within 10 s that it listens, so the app does not start
// without the bus its permissions give it, and a filter that hangs does
// not hang the start.
pub fn filter(
    b: &mut Base,
    desktop: &Desktop,
    id: &AppId,
    own: &[String],
    runtime: &Path,
    folder: &Path,
) -> Result<Option<Filter>, Error> {
    let mut rules = rules(desktop, id);
    if rules.is_empty() {
        return Ok(None);
    }
    rules.extend(own.iter().take(0).cloned());
    let fail = |e: io::Error| {
        Error::Failed(format!(
            "SAM's D-Bus filter {PROXY} cannot start ({e}), so SAM does not start the app, \
             whose permissions give it the desktop bus"
        ))
    };
    let socket = folder.join("bus");
    let (end, held) = io::pipe().map_err(fail)?;
    let mut proxy = Command::new(PROXY);
    proxy
        .env_clear()
        .current_dir(folder)
        .arg(format!("--fd={}", held.as_raw_fd()))
        .arg(address(runtime))
        .args(["bus", "--filter", "--log"])
        .args(rules)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: between fork and exec the child only keeps `held`, which the
    // closure holds open, past exec: fcntl, which is async-signal-safe.
    unsafe {
        proxy.pre_exec(
            move || match libc::fcntl(held.as_raw_fd(), libc::F_SETFD, 0) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            },
        );
    }
    let started = proxy.spawn();
    // The filter holds the write end alone from here.
    drop(proxy);
    let mut proxy = started.map_err(fail)?;
    let record = proxy.stdout.take();
    let mut filter = Filter {
        proxy,
        end,
        socket,
        asked: None,
    };
    let read = move || {
        thread::sleep(std::time::Duration::from_secs(8));
        record.map(names::asked).unwrap_or_default()
    };
    filter.asked = Some(thread::Builder::new().spawn(read).map_err(fail)?);
    let mut ready = libc::pollfd {
        fd: filter.end.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll reads and writes the one pollfd it is given.
    let waited = unsafe { libc::poll(&raw mut ready, 1, 10_000) };
    if waited != 1 || !matches!(filter.end.read(&mut [0]), Ok(1)) {
        let _ = filter.proxy.kill();
        let ended = filter.proxy.wait().map_err(fail)?;
        return Err(fail(io::Error::other(format!(
            "it ended, or did not say within 10 s that it listens: {ended}"
        ))));
    }
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW);
    let socket = open.open(&filter.socket).map_err(fail)?;
    let at = format!("{}/bus", boxes::runtime_folder());
    let address = format!("unix:path={at}");
    b.args(["--setenv", "DBUS_SESSION_BUS_ADDRESS", address.as_str()]);
    if desktop.input_method {
        b.args(["--setenv", "IBUS_USE_PORTAL", "1"]);
    }
    b.bind(socket.into(), at);
    Ok(Some(filter))
}
