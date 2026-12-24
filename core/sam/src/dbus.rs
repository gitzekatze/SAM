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
//   Fcitx's controller, which can change its settings;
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
// script runner. Everything else stays hidden, systemd's
// manager and the desktop's launchers among them. Without any switch on,
// the box has no bus.
//
// The filter runs outside every box, as today's SAM runs it, so the app
// reaches it only through its socket: the app's own process and user
// namespaces keep it from naming or tracing the filter, and its Landlock
// domain from tracing any process outside it. The filter runs with no
// variable of the session and no input, output or errors (its messages
// may quote the app's), in the start's own folder, where it listens at
// "bus", named relative to that folder, so that a long ID cannot make the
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
use crate::permissions::Desktop;
use crate::record::AppId;
use crate::Error;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, PipeReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const PROXY: &str = "/usr/bin/xdg-dbus-proxy";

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
            &["/org/freedesktop/PowerManagement/*"],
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
}

impl Drop for Filter {
    fn drop(&mut self) {
        let _ = self.proxy.kill();
        let _ = self.proxy.wait();
        let _ = fs::remove_file(&self.socket);
    }
}

// Starts the filter of the app `id` with the switches of `desktop` (see
// the top of this file), in the start's folder `folder`, made where it is
// missing, and shows it in the box `b` where the session bus lies; none,
// and no bus in the box, where no switch is on. The filter passes on to
// the session bus that DBUS_SESSION_BUS_ADDRESS names, else to the one in
// the runtime folder `runtime`. It fails where the filter cannot start or
// does not say within 10 s that it listens, so the app does not start
// without the bus its permissions give it, and a filter that hangs does
// not hang the start.
pub fn filter(
    b: &mut Base,
    desktop: &Desktop,
    id: &AppId,
    runtime: &Path,
    folder: &Path,
) -> Result<Option<Filter>, Error> {
    let rules = rules(desktop, id);
    if rules.is_empty() {
        return Ok(None);
    }
    let fail = |e: io::Error| {
        Error::Failed(format!(
            "SAM's D-Bus filter {PROXY} cannot start ({e}), so SAM does not start the app, \
             whose permissions give it the desktop bus"
        ))
    };
    let mut bus = OsString::from("unix:path=");
    bus.push(runtime.join("bus"));
    let address = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").unwrap_or(bus);
    let made = DirBuilder::new().mode(0o700).recursive(true).create(folder);
    made.map_err(fail)?;
    // What a killed start of the same number left.
    let socket = folder.join("bus");
    let _ = fs::remove_file(&socket);
    let (end, held) = io::pipe().map_err(fail)?;
    let kept = end.as_raw_fd();
    let mut proxy = Command::new(PROXY);
    proxy
        .env_clear()
        .current_dir(folder)
        .arg(format!("--fd={}", held.as_raw_fd()))
        .arg(address)
        .args(["bus", "--filter"])
        .args(rules)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: between fork and exec the child only keeps `held`, which the
    // closure holds open, past exec: fcntl, which is async-signal-safe.
    unsafe {
        proxy.pre_exec(move || {
            match libc::fcntl(held.as_raw_fd(), libc::F_SETFD, 0)
                + libc::fcntl(kept, libc::F_SETFD, 0)
            {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        });
    }
    let started = proxy.spawn();
    // The filter holds the write end alone from here.
    drop(proxy);
    let mut filter = Filter {
        proxy: started.map_err(fail)?,
        end,
        socket,
    };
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
            "it did not listen within 10 s: {ended}"
        ))));
    }
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW);
    let socket = open.open(&filter.socket).map_err(fail)?;
    let at = format!("{}/bus", boxes::runtime_folder());
    let address = format!("unix:path={at}");
    b.args(["--setenv", "DBUS_SESSION_BUS_ADDRESS", address.as_str()]);
    b.bind(socket.into(), at);
    Ok(Some(filter))
}
