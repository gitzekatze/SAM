// The desktop's message buses as an app's box shows them, each through
// xdg-dbus-proxy, the D-Bus filter (filter()): the session bus where the
// app's permissions give it, and not at all where they do not; and the bus
// of the desktop's screen readers (the accessibility bus, AT-SPI) for each
// app that may open windows.
//
// SAM runs the filter only from PROXY, /usr/bin/xdg-dbus-proxy, never from
// PATH: the copy of the computer's distribution. Each distribution SAM
// supports ships a fixed copy, Debian and Ubuntu under their older version
// numbers (Arch and Fedora ship 0.1.9; Debian 13's 0.1.6-1+deb13u3 and
// Ubuntu 26.04's 0.1.7-1ubuntu0.1 carry its fixes), so SAM does not judge
// the copy by its number. The system check names it (version()), and for one
// that does not call itself 0.1.9 or newer what to look for in the package,
// as such a copy does not tell whether its distribution added the fixes.
//
// The filter shows the app a name only as its rules (rules()) say. Each
// switch of the permissions file adds a list of its own:
//
// - dbus: the desktop portal, on its own object, with only the functions
//   that need the person or show what happens (PORTAL: notifications,
//   appearance settings, file dialogs, printing, email, inhibit and the
//   system monitors), its request objects, whose signals carry its
//   answers, reading its properties, as a version check does, and its
//   signals; every other function of the portal is refused, among them
//   Screenshot, Background, DynamicLauncher, Trash, Wallpaper,
//   RemoteDesktop, InputCapture, GlobalShortcuts, Location, Usb,
//   Clipboard and Secret, and every other portal stays
//   hidden, Flatpak's spawn portal among them. Then the notification
//   service and the tray's watcher, the tray's item names (for processes
//   2 to 12 of the box and items 0 to 2, as the toolkits name them), and
//   the names below the app's own, io.github.gitzekatze.SAM.ID.*;
// - dbus with the network: the portal's NetworkMonitor and ProxyResolver
//   too. They have the desktop look up or judge an address the app names,
//   whose name can carry data out. The portal itself refuses both to a
//   Flatpak app without the network, but takes SAM's for one outside every
//   box;
// - links_unasked, with dbus: the link portal too (OpenURI). An app that
//   calls it itself opens any link, and any file it can read, without a
//   question, as the filter sees no arguments: so without this switch the
//   filter refuses it, and SAM opens links and files for the app (links.rs);
// - devices.camera, with dbus: the camera portal too (Camera). It hands the app
//   a connection to PipeWire, the desktop's server for sound and pictures, on
//   which PipeWire shows it the cameras alone: no microphone and no screen. The
//   desktop does not ask for each app and each time: it asks once for the name
//   it knows a program by, and for one with no name it may not ask at all, or
//   take an answer that another such program got. So SAM's own question is the
//   one that counts, and its words say so (risk.rs);
// - screen_sharing, with dbus: the screen cast portal too (ScreenCast), and the
//   sessions it works in (Session), so that an app can end one. The desktop
//   asks which screens or windows the app gets, but shows it those that the
//   person let it remember without a question, and hands the app a connection
//   to PipeWire on which it sees these alone. RemoteDesktop, which presses keys
//   and moves the mouse, stays refused as an interface of its own: it acts only
//   in sessions that it made itself.
//   What an app sees on the connection of either portal, WirePlumber, PipeWire's
//   manager, decides, and there are two catches (portals()). From 0.5.15 to
//   0.5.19 it gives each such app every right on everything in PipeWire, the
//   microphone among it; 0.5.20 put that right, and up to 0.5.14 it was right. So
//   where the installed one is of these, or does not say its version, the app
//   gets neither portal. And every version also shows the cameras, on the
//   connection for the screen, to a program that the desktop has no name for. The
//   portal takes the name from the systemd unit of the program that calls it,
//   which is SAM's filter. So for an app that may share the screen, but not use
//   the camera, SAM runs the filter in a unit that names the app. Where it
//   cannot, the app gets no screen cast. The person reads why each time;
// - input_method: the sandbox frontends of Fcitx 5 and IBus, never
//   Fcitx's controller, which can change its settings, and
//   IBUS_USE_PORTAL: IBus's library uses its frontend only with it or in
//   Flatpak's boxes;
// - saved_logins: the keyring, as a whole, as it hands out every password
//   it keeps anyway;
// - media_keys: the screen saver, and of power management only its
//   inhibit object, never the one that suspends or shuts down;
// - show_in_folder: the file manager. It opens any address the app hands it,
//   also one on the network, so without the network SAM does not propose it
//   (propose.rs) and rates it higher (risk.rs).
//
// Each of these services but the keyring is reached only on its own
// objects: the filter gives a program the rules of every name it holds,
// and one program often holds many: on KDE Plasma the program behind the
// notification service also holds the clipboard history and the shell's
// script runner. With any switch on, the app may own each name it learned,
// exactly (names.rs). Everything else stays hidden, systemd's
// manager and the desktop's launchers among them. Without any switch on,
// the box has no session bus.
//
// Screen readers read an app over a bus of their own, on which each program
// answers for its windows and could ask every other one, press keys and
// listen to them. So the app reaches only the registry there, with the
// functions of READERS: it adds itself to the list of programs (Embed),
// hears that a listener came or went, asks who listens, and hands on its own
// keys. The readers call it, and it answers and says what changes in its
// windows. This is Flatpak's list, but for Unembed: that call names whom to
// take out of the list in its text, which the filter does not read, so an
// app could take out another one, or end the key commands of the screen
// reader; the registry drops a program by itself once it is gone. Embed
// names the app in the same way, so an app can have another one listed
// twice. With --sloppy-names it sees programs come and go by their numbers,
// as the toolkits need to know when a reader left.
//
// SAM asks org.a11y.Bus on the session bus where that bus is (readers()),
// and shows it at the same place in the box, named by AT_SPI_BUS_ADDRESS:
// GTK, and Qt since 6.4, go by that variable, older Qt and Chromium by the
// session bus. An app that has the session bus may therefore ask that name
// for the address and for its properties, by which the desktop says whether
// a screen reader runs, and hears when these change (WHERE); it cannot set
// them. An app has windows all the same where nobody can read them, so
// nothing here stops a start: no answer is no bus, and a filter that fails
// is told and tried again for the session bus alone.
//
// The filter runs outside every box. The app's process namespace hides
// the filter from /proc and kill; the app can
// still get a pidfd of the filter through its socket, and its Landlock
// domain keeps it from tracing the filter or taking its descriptors (Yama
// too, where set), as the syscall filter's refusal of pidfd_getfd does
// where the kernel has no Landlock (layers.rs). The filter runs with no
// variable of the session but the runtime folder's, by which systemd-run finds
// the service manager, no input and no errors, and its output, its
// record of the messages it passes and refuses on the session bus (--log,
// which it keeps for that bus alone), goes to SAM alone, which reads the
// names the app asked for from it and keeps nothing else (names.rs); it
// runs in the start's own folder, where it listens with one socket for each
// bus (removing first what a killed start of the same number left), named
// relative to that folder, so that a long ID cannot make the socket's path
// longer than the kernel takes; the box shows each read-only, by its
// handle, where its bus lies, and names it in that bus's variable.
//
// It ends when the start drops its Filter, and with SAM's process however
// that ends, a SIGKILL among them, through no death signal, which the
// start of a set-user-ID program or a change of credentials clears: it
// holds the write end of a pipe as its --fd, says there when it listens,
// and stops once nobody holds the read end, which SAM alone holds. It is in
// a process group of its own, so Ctrl-C in SAM's terminal does not end it
// before the app, and ignores SIGTERM and SIGHUP, so a logout leaves the app
// its bus while it saves (boxes::on_closing).

use crate::boxes::{self, numbers, Base, Beside};
use crate::permissions::{NetworkAccess, Permissions};
use crate::places::{self, Host};
use crate::record::AppId;
use crate::{display, menu, names, quoted, read_text, Error};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::{fcntl_setfd, retry_on_intr, FdFlags};
use std::ffi::OsString;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::thread::{self, JoinHandle};

pub const PROXY: &str = "/usr/bin/xdg-dbus-proxy";

// The desktop portal's functions an app may call, beside those that have a
// switch of their own and those that need the network.
const PORTAL: [&str; 8] = [
    "Notification",
    "Settings",
    "FileChooser",
    "Print",
    "Email",
    "Inhibit",
    "MemoryMonitor",
    "PowerProfileMonitor",
];

// The rules between an app and the registry of the screen readers' bus, for
// short: the registry's name follows the "=", and its interfaces and objects
// lie below org.a11y.atspi and /org/a11y/atspi (readers()).
const READERS: [&str; 8] = [
    "broadcast=Registry.EventListenerRegistered@registry",
    "broadcast=Registry.EventListenerDeregistered@registry",
    "call=Registry.GetRegisteredEvents@registry",
    "call=Socket.Embed@accessible/root",
    "call=DeviceEventController.GetKeystrokeListeners@registry/deviceeventcontroller",
    "call=DeviceEventController.GetDeviceEventListeners@registry/deviceeventcontroller",
    "call=DeviceEventController.NotifyListenersSync@registry/deviceeventcontroller",
    "call=DeviceEventController.NotifyListenersAsync@registry/deviceeventcontroller",
];

// The session bus's rules by which an app with windows learns where the
// screen readers' bus is and whether a screen reader runs, also later.
const WHERE: [&str; 3] = [
    "--call=org.a11y.Bus=org.a11y.Bus.GetAddress@/org/a11y/bus",
    "--call=org.a11y.Bus=org.freedesktop.DBus.Properties.Get@/org/a11y/bus",
    "--broadcast=org.a11y.Bus=org.freedesktop.DBus.Properties.PropertiesChanged@/org/a11y/bus",
];

// The filter's rules on the session bus for an app `id` with `permissions`
// (see the top of this file); none where no switch of the desktop's is on.
fn rules(permissions: &Permissions, id: &AppId) -> Vec<String> {
    let d = &permissions.desktop;
    let network = permissions.network.access == NetworkAccess::Full;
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
        let functions = PORTAL
            .into_iter()
            .chain(d.links_unasked.then_some("OpenURI"))
            .chain(d.screen_sharing.then_some("ScreenCast"))
            .chain(permissions.devices.camera.then_some("Camera"))
            .chain(network.then_some("NetworkMonitor"))
            .chain(network.then_some("ProxyResolver"))
            .map(|f| format!("portal.{f}.*@{at}"));
        let more = [
            format!("portal.Request.*@{at}/request/*"),
            format!("DBus.Properties.Get@{at}"),
            format!("DBus.Properties.GetAll@{at}"),
            format!("DBus.Introspectable.*@{at}"),
        ];
        let session = || format!("portal.Session.*@{at}/session/*");
        for call in functions.chain(more).chain(d.screen_sharing.then(session)) {
            rules.push(format!("--call={portal}=org.freedesktop.{call}"));
        }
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

// The first 40 characters of what the filter answers to --version, as it
// says them, for the system check (doctor.rs).
pub fn version() -> String {
    says(PROXY).trim().chars().take(40).collect()
}

// What `program` answers to --version; it has 5 s to answer.
fn says(program: &str) -> String {
    let said = Command::new("/usr/bin/timeout")
        .args(["5", program, "--version"])
        .env_clear()
        .output();
    let said = said.map(|o| o.stdout).unwrap_or_default();
    String::from_utf8_lossy(&said).into_owned()
}

// A start's filter while it runs (filter()), and the thread that reads its
// record until it ends.
pub struct Filter {
    beside: Beside,
    asked: JoinHandle<Vec<String>>,
}

impl Filter {
    // Ends the filter, and with it its record, before it waits for the
    // thread: the names the app asked it for and may not own.
    pub fn ended(self) -> Vec<String> {
        drop(self.beside);
        self.asked.join().unwrap_or_default()
    }
}

// The address of the session bus: the one DBUS_SESSION_BUS_ADDRESS names,
// else the one in the runtime folder `runtime`.
pub fn address(runtime: &Path) -> OsString {
    let mut bus = OsString::from("unix:path=");
    bus.push(runtime.join("bus"));
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").unwrap_or(bus)
}

// A bus the filter passes on: its address, the filter's options for it, and
// where the box shows it in its runtime folder, with the variable that names
// it there.
struct Bus {
    address: OsString,
    rules: Vec<String>,
    at: String,
    variable: &'static str,
}

impl Bus {
    // The name of the filter's socket for it, in the start's folder.
    fn socket(&self) -> String {
        self.at.replace('/', "-")
    }
}

// The bus of the desktop's screen readers: the socket right in "at-spi" of
// the runtime folder of `host` that org.a11y.Bus names, which starts that
// bus where none runs; none where it does not answer within 5 s or names
// anything else. SAM takes a name of plain characters from the answer and
// makes the address itself, as an address may hold more than one, or lead
// to another computer.
fn readers(host: &Host) -> Option<Bus> {
    let runtime = host.runtime();
    let said = names::bus(runtime, "org.a11y.Bus", "/org/a11y/bus", &["GetAddress"]);
    let at = said.split('"').nth(1)?.strip_prefix("unix:path=")?;
    let (at, folder) = (at.split(',').next()?, runtime.join("at-spi"));
    let name = Path::new(at).strip_prefix(&folder).ok()?.to_str()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    display::socket(&folder.join(name)).filter(|_| name.chars().all(plain))?;
    let rules = READERS.map(|r| {
        let r = r.replace('=', "=org.a11y.atspi.Registry=org.a11y.atspi.");
        format!("--{}", r.replace('@', "@/org/a11y/atspi/"))
    });
    Some(Bus {
        address: format!("unix:path={}", folder.join(name).display()).into(),
        rules: [&rules[..], &["--sloppy-names".into()]].concat(),
        at: format!("at-spi/{name}"),
        variable: "AT_SPI_BUS_ADDRESS",
    })
}

// Starts the filter of the app `id` with its `permissions` (see
// the top of this file) and the names it may own beside theirs, which `own`
// finds, in the start's folder `folder`, which the start made, and shows in
// the box `b` each bus it passes on: the screen readers' on `host`, where
// the app may open windows, and the session bus, where a switch gives it;
// where neither does, there is no filter, no bus in the box and no question
// to the computer's. Where the filter fails with the screen readers' bus,
// `tell` gets why, and the app goes without that one; where it fails in a unit
// that names the app (portals()), the app goes without the screen. It fails
// where the filter cannot start for the session bus alone, so the app does not
// start without the bus its permissions give it.
pub fn filter(
    b: &mut Base,
    permissions: &Permissions,
    id: &AppId,
    own: impl Fn() -> Vec<String>,
    host: &Host,
    folder: &Path,
    tell: &mut dyn FnMut(&str),
) -> Result<Option<Filter>, Error> {
    let mut may = permissions.clone();
    let named = portals(&mut may, id, host, tell);
    let desktop = &may.desktop;
    let windows = desktop.wayland || desktop.x11;
    let mut buses = Vec::from_iter(windows.then(|| readers(host)).flatten());
    let mut rules = rules(&may, id);
    if !rules.is_empty() {
        rules.extend(own().iter().map(|name| format!("--own={name}")));
        rules.push("--log".into());
        buses.push(Bus {
            address: address(host.runtime()),
            rules,
            at: "bus".into(),
            variable: "DBUS_SESSION_BUS_ADDRESS",
        });
    }
    let (filter, sockets) = loop {
        let Some(first) = buses.first() else {
            return Ok(None);
        };
        let why = match started(named.as_deref().unwrap_or(PROXY), host, folder, &buses) {
            Ok(begun) => break begun,
            Err(_) if named.is_some() => {
                tell(&no_screen(
                    "SAM's filter did not start under its name",
                    "Check that \"systemctl --user\" answers",
                ));
                may.desktop.screen_sharing = false;
                return filter(b, &may, id, own, host, folder, tell);
            }
            Err(e) => format!("SAM's D-Bus filter {PROXY} cannot start ({e})"),
        };
        if first.at == "bus" {
            return Err(Error::Failed(format!(
                "{why}, so SAM does not start the app, whose permissions give it the desktop bus"
            )));
        }
        tell(&format!("Screen readers cannot read this app: {why}"));
        buses.remove(0);
    };
    for (bus, socket) in buses.iter().zip(sockets) {
        b.socket(socket, &bus.at, bus.variable, "unix:path=");
    }
    if desktop.input_method {
        b.args(["--setenv", "IBUS_USE_PORTAL", "1"]);
    }
    Ok(Some(filter))
}

// Takes the screen and the camera from the permissions `may` of the app `id`
// where the desktop's portal would open more to it with them than they say (see
// the top of this file), of which `tell` gets a line each time. Where the app
// needs a name for the screen, it returns the command that runs the filter in a
// unit of its own of the person's service manager, by whose name the portal knows
// the app: as the program that the menu entry sam-ID.desktop starts
// (systemd.io/DESKTOP_ENVIRONMENTS). Without an entry it has no name for the unit
// either (known()). Its last part, which the portal leaves out, is new for each
// start in this process, as systemd may still hold the last one's. systemd-run
// becomes the filter once it is in the unit, and ends where it cannot be; from
// 259 on it would read variables into the filter's arguments, which nobody asked.
fn portals(
    may: &mut Permissions,
    id: &AppId,
    host: &Host,
    tell: &mut dyn FnMut(&str),
) -> Option<String> {
    static STARTS: AtomicU32 = AtomicU32::new(0);
    let (screen, camera) = (&mut may.desktop.screen_sharing, &mut may.devices.camera);
    if !may.desktop.dbus || !*screen && !*camera {
        return None;
    }
    let said = says("/usr/bin/wireplumber");
    let mut lines = said.lines();
    let version = lines.find_map(|l| l.strip_prefix("Compiled with libwireplumber "));
    let faulty = vec![0, 5, 15]..vec![0, 5, 20];
    let number = version.and_then(|v| numbers("", v));
    if number.is_none_or(|n| faulty.contains(&n)) {
        (*screen, *camera) = (false, false);
        tell(&format!(
            "The app gets no screen and no camera from your desktop, whose manager for sound and \
             video, WirePlumber (version {}), could open your microphone too. That needs \
             WirePlumber 0.5.20 or later. Once your system has it, log out and in again. An app \
             that may use the camera can still open it itself.",
            version.unwrap_or("unknown")
        ));
    }
    if !*screen || *camera {
        return None;
    }
    let entry = menu::file(&host.data, id);
    if !known(&entry) {
        *screen = false;
        let (why, entry) = ("its menu entry is gone, hidden or changed", quoted(entry));
        let way = format!("Delete {entry}, if it is there, and add the app again");
        tell(&no_screen(why, &way));
        return None;
    }
    let (id, pid) = (id.as_str().replace('-', "\\x2d"), std::process::id());
    let start = STARTS.fetch_add(1, Relaxed);
    Some(format!(
        "/usr/bin/systemd-run --user --scope --collect --expand-environment=no \
         --unit=app-sam\\x2d{id}-{pid}x{start}.scope -- {PROXY}"
    ))
}

// What the person reads of an app that gets no screen: `why` the desktop has no
// name for it, and the way out, `way`.
fn no_screen(why: &str, way: &str) -> String {
    format!(
        "The app cannot share your screen: {why}, and your desktop would then show it your cameras \
         too. {way}, or allow the app the camera as well."
    )
}

// Whether the desktop's portal finds an app by its menu entry `at`. GLib, by
// which the portal reads it, takes only an application whose programs are there
// and which nobody hid, in a file it can read to the end. SAM writes each entry
// so, whatever the app says of itself (menu.rs), but the person may change it,
// and SAM's own program may lie elsewhere. An entry in another form than SAM's,
// without a name, with blanks around a key, a comment or a second group, counts
// as none, also where GLib would take it. So does one with a key that GLib
// refuses, such as KDE's "Path[$e]". Codes and quotes in a value that GLib cannot
// read are not looked for: only the person can have put them there.
fn known(at: &Path) -> bool {
    let text = read_text(at, true).unwrap_or_default();
    let sound = text.lines().skip(1).all(|line| match line.split_once('=') {
        Some(("Type", v)) => v == "Application",
        Some(("Hidden", v)) => v == "false",
        Some(("Exec" | "TryExec", v)) => {
            let program = v.split_whitespace().next().unwrap_or_default();
            Path::new("/usr/bin").join(program).is_file()
        }
        Some((key, _)) => {
            let fits = |c: char| c.is_ascii_alphanumeric() || "-[]_@.".contains(c);
            !key.is_empty() && key.chars().all(fits)
        }
        None => false,
    });
    let own = text.starts_with("[Desktop Entry]\n");
    own && sound && text.contains("\nType=") && text.contains("\nName=")
}

// Starts one filter for `buses` by `command` in the start's folder `folder`,
// and opens the sockets it listens on, in their order. It fails where the
// filter does not say within 10 s that it listens on all of them, so one that
// hangs does not hang the start.
fn started(
    command: &str,
    host: &Host,
    folder: &Path,
    buses: &[Bus],
) -> io::Result<(Filter, Vec<OwnedFd>)> {
    let (end, held) = io::pipe()?;
    let mut words = command.split(' ');
    let mut proxy = Command::new(words.next().unwrap_or_default());
    proxy
        .args(words)
        .env_clear()
        .env("XDG_RUNTIME_DIR", host.runtime())
        .current_dir(folder)
        .process_group(0)
        .arg(format!("--fd={}", held.as_raw_fd()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for bus in buses {
        proxy.arg(&bus.address).args([&bus.socket(), "--filter"]);
        proxy.args(&bus.rules);
    }
    // The last of two is the session bus.
    if buses.len() > 1 {
        proxy.args(WHERE);
    }
    // SAFETY: between fork and exec the child only keeps `held`, which the
    // closure holds open, past exec: fcntl_setfd, one system call, which
    // allocates nothing and takes no lock.
    unsafe {
        proxy.pre_exec(move || Ok(fcntl_setfd(&held, FdFlags::empty())?));
    }
    boxes::on_closing(&mut proxy, libc::SIG_IGN);
    let started = proxy.spawn();
    // The filter holds the write end alone from here.
    drop(proxy);
    let mut child = started?;
    let record = child.stdout.take();
    let mut filter = Beside {
        child,
        end,
        sam: None,
    };
    let read = move || record.map(names::asked).unwrap_or_default();
    let asked = thread::Builder::new().spawn(read)?;
    let (tv_sec, tv_nsec) = (10, 0);
    let time = Timespec { tv_sec, tv_nsec };
    // A signal that asks SAM to close is no failure of the filter; the start
    // looks at it next.
    let waited = retry_on_intr(|| {
        let mut ready = [PollFd::new(&filter.end, PollFlags::IN)];
        poll(&mut ready, Some(&time))
    });
    if waited != Ok(1) || !matches!(filter.end.read(&mut [0]), Ok(1)) {
        let _ = filter.child.kill();
        let ended = filter.child.wait()?;
        return Err(io::Error::other(format!(
            "it ended, or did not say within 10 s that it listens: {ended}"
        )));
    }
    let sockets = buses.iter().map(|b| folder.join(b.socket()));
    let sockets = sockets.map(|s| places::open_file(&s));
    let sockets = sockets.collect::<io::Result<_>>()?;
    let beside = filter;
    Ok((Filter { beside, asked }, sockets))
}
