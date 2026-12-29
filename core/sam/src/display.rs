// The person's display and graphics cards, as an app's box shows them
// (show()): nothing of either without its own switch.
//
// Wayland (`wayland`): an app on the compositor's own socket gets every
// function the compositor offers, also reading the clipboard in the
// background, capturing the screen and typing for the person. So SAM makes
// a socket of its own for each start, in the start's folder, and hands it
// to the compositor with a security context (wp_security_context_v1) that
// names SAM as the sandbox engine, the app and the start: the compositor
// withholds those functions from whoever connects there, as it does for
// Flatpak's apps. The box shows that one socket as wayland-0 in its
// runtime folder, named by WAYLAND_DISPLAY.
//
// - The compositor listens there until the pipe it got with the socket has
//   no writer left. SAM's process alone holds that end, so the compositor
//   stops when the start ends, however SAM ends, a SIGKILL among them.
// - A compositor that offers security contexts but does not set one up, or
//   one that does not answer within ANSWER, stops the start.
// - A compositor that offers none leaves nothing to set up: the app gets
//   the compositor's own socket, and SAM tells the person what that means.
//
// X11 (`x11`): every X11 app can read the keys typed into every other one,
// and its picture, so X11 has a switch of its own. The box shows the one
// socket of the display DISPLAY names, no other of /tmp/.X11-unix, and a
// copy in memory of that display's cookies (cookies()). The display has the
// number 99 in the box (100 where that is its own): X11's library tries a
// display's abstract socket first, which Landlock's fence refuses where the
// app has the computer's network, and the older copies of the library that
// many AppImages bring give up at that refusal, but not where no such
// socket is. The box shares the computer's IPC namespace (Base::share_ipc):
// the server offers its MIT-SHM extension, and GTK and Electron apps end
// with BadAccess when it then cannot attach their System V shared memory.
// The namespace also holds the computer's semaphores
// and message queues, POSIX message queues among them; X11 itself gives an
// app far more. Without the switch the box holds no socket of an X server;
// an abstract one lies in the computer's network alone, and an app that has
// the network is kept from it by Landlock's fence, from Linux 6.12.
//
// Graphics (`gpu`): the cards' device nodes, usable, and read-only what
// their drivers read (cards(), PLACES) and the library folders the system's
// loader searches beyond the system's own (graphics()).
//
// The box tells the app which display it has: WAYLAND_DISPLAY, DISPLAY,
// XAUTHORITY and XDG_SESSION_TYPE, by which Electron and Qt choose, and a
// toolkit's own variable only where it chooses wrongly by itself:
// QT_QPA_PLATFORM and SDL_VIDEODRIVER are "wayland" where there is no X11,
// as Qt 5 and some games on SDL try X11 alone, and QT_QPA_PLATFORM is
// "offscreen" without any display, where Qt's programs for the terminal
// would end.

use crate::boxes::{self, Base};
use crate::intake::by;
use crate::permissions::Desktop;
use crate::places::{self, Host};
use crate::record::AppId;
use crate::{quoted, Error};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use wayland_client::globals::registry_queue_init;
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
use wayland_protocols::wp::security_context::v1::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;

// SAM's name as a sandbox engine.
const ENGINE: &str = "io.github.gitzekatze.SAM";

// How long the compositor may take; its answers take milliseconds.
const ANSWER: Duration = Duration::from_secs(10);

// The app's Wayland socket, in the start's folder and in the box's runtime
// folder.
const SOCKET: &str = "wayland-0";

// What `gpu` shows beyond a card's own folder: the cards' nodes, the
// drivers' lists for Vulkan and OpenCL, NVIDIA's profiles, Mesa's settings
// for single programs and the names of AMD's cards.
const PLACES: [&str; 8] = [
    "dev/dri",
    "etc/vulkan",
    "etc/OpenCL",
    "etc/nvidia",
    "usr/share/vulkan",
    "usr/share/drirc.d",
    "usr/share/libdrm",
    "usr/share/nvidia",
];

// The folders of links by which the drivers find a card's own folder:
// NVIDIA's libraries by the first, Intel's video library and NVIDIA's
// management library by the second, libdrm and Mesa by the last.
const LINKS: [&str; 3] = ["sys/bus/pci/devices", "sys/class/drm", "sys/dev/char"];

// The library folders of the loader lie below these alone, by name and by
// real path; the last two are Fedora Atomic's /opt and /usr/local.
const LIBRARIES: [&str; 4] = ["/opt", "/usr/local", "/var/opt", "/var/usrlocal"];

// An answer of the compositor, or why there is none.
type Answer<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// Shows the box `b` of the app `id` on `host` what the switches of
// `desktop` give of the display and the graphics cards, with the session's
// variables read through `var` (see the top of this file). The app's
// Wayland socket lies in the start's folder `folder`, and the compositor
// listens there until the returned pipe end is dropped. `tell` gets each
// line for the person, before the app starts.
pub fn show(
    b: &mut Base,
    desktop: &Desktop,
    host: &Host,
    id: &AppId,
    folder: &Path,
    var: impl Fn(&str) -> Option<OsString>,
    tell: &mut dyn FnMut(&str),
) -> Result<Option<PipeWriter>, Error> {
    if desktop.gpu {
        graphics(b, host, tell);
    }
    let var = |name: &str| var(name).filter(|v| !v.is_empty());
    let run = boxes::runtime_folder();
    let own = compositor(host, var);
    let mut shown = socket(&own).filter(|_| desktop.wayland);
    let (wayland, mut open) = (shown.is_some(), None);
    if wayland {
        // The app as its menu entry names it, by which the desktop finds
        // the icon of its windows.
        let app = format!("sam-{}", id.as_str());
        open = context(own, app, folder).map_err(|e| {
            Error::Failed(format!(
                "the desktop did not set up the Wayland security context, which keeps the app \
                 from the clipboard, the screen and other windows ({e}), so SAM does not start \
                 the app"
            ))
        })?;
        if open.is_some() {
            shown = socket(&folder.join(SOCKET));
        } else {
            tell(
                "this desktop does not support Wayland security contexts, so the app can use \
                 every Wayland function it offers, including privileged ones some desktops \
                 provide (clipboard history, screen capture)",
            );
        }
    }
    if let Some(fd) = shown {
        b.bind(fd, format!("{run}/{SOCKET}"));
        b.args(["--setenv", "WAYLAND_DISPLAY", SOCKET]);
    }
    let display = var("DISPLAY").filter(|_| desktop.x11).unwrap_or_default();
    let x11 = x11(&display);
    let (session, qt) = match (wayland, x11.is_some()) {
        (true, true) => ("wayland", None),
        (true, false) => ("wayland", Some("wayland")),
        (false, true) => ("x11", None),
        (false, false) => ("tty", Some("offscreen")),
    };
    b.args(["--setenv", "XDG_SESSION_TYPE", session]);
    if let Some(qt) = qt {
        b.args(["--setenv", "QT_QPA_PLATFORM", qt]);
    }
    if qt == Some("wayland") {
        b.args(["--setenv", "SDL_VIDEODRIVER", "wayland"]);
    }
    if desktop.x11 && x11.is_none() {
        tell("SAM found no X11 display for this app, so it can open no window through X11");
    }
    if desktop.wayland && !wayland && !desktop.x11 {
        tell(
            "SAM found no Wayland display for this app, so it can open no window; with the \
             switch desktop.x11 it could use an X11 display, where it can read what you type \
             into every X11 app and capture its windows",
        );
    }
    if let Some((number, socket)) = x11 {
        let own = if number == "99" { "100" } else { "99" };
        b.bind(socket, format!("/tmp/.X11-unix/X{own}"));
        b.share_ipc = true;
        b.args(["--setenv", "DISPLAY", &format!(":{own}")]);
        let file = var("XAUTHORITY").map(PathBuf::from);
        let file = file.unwrap_or_else(|| host.home().join(".Xauthority"));
        // No file is no failure: many desktops let the person's own
        // programs in without a cookie.
        if let Ok(file) = crate::read_file(&file, true) {
            let at = format!("{run}/Xauthority");
            b.data(&at, "0600", cookies(&file, number, own))?;
            b.args(["--setenv", "XAUTHORITY", &at]);
        }
    }
    Ok(open)
}

// Where the session's compositor listens, by the session's variables, read
// through `var`.
fn compositor(host: &Host, var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let own = var("WAYLAND_DISPLAY").filter(|v| !v.is_empty());
    host.runtime().join(own.unwrap_or_else(|| SOCKET.into()))
}

// Whether the session offers Wayland, as show() finds it at a start.
pub fn offers_wayland(host: &Host, var: impl Fn(&str) -> Option<OsString>) -> bool {
    socket(&compositor(host, var)).is_some()
}

// The X11 display that DISPLAY names, `display`: its number, and its socket.
fn x11(display: &OsStr) -> Option<(&str, OwnedFd)> {
    let n = number(display)?;
    Some((n, socket(format!("/tmp/.X11-unix/X{n}").as_ref())?))
}

// Whether the session offers X11, as show() finds it at a start.
pub fn offers_x11(var: impl Fn(&str) -> Option<OsString>) -> bool {
    x11(&var("DISPLAY").unwrap_or_default()).is_some()
}

// The socket at `path`, every link on the way followed, as its handle; none
// where there is anything else, so that a variable of the session that
// names a file never shows it to the app.
pub(crate) fn socket(path: &Path) -> Option<OwnedFd> {
    let file = File::from(places::open_file(&places::real_path(path).ok()?).ok()?);
    let socket = file.metadata().ok()?.file_type().is_socket();
    socket.then(|| file.into())
}

// Makes the socket SOCKET in `folder`, on which the compositor at
// `compositor` listens for the app `app` alone, with a security context,
// until the returned pipe end is dropped; none where the compositor offers
// no security contexts. The compositor is asked on a thread of its own, as
// neither connecting nor the Wayland library has a time limit; one that
// answers too late finds the pipe closed, and stops listening. The thread
// that asked one that never answers stays until SAM ends, which a program
// that outlives its starts, such as SAM's window, must solve first.
fn context(compositor: PathBuf, app: String, folder: &Path) -> Answer<Option<PipeWriter>> {
    // What a killed launcher of the same number left.
    let _ = fs::remove_file(folder.join(SOCKET));
    // By the folder's handle, as a long ID makes the path of the socket
    // longer than the kernel takes.
    let place = places::open_plain(folder)?;
    let listener = UnixListener::bind(by(&place).join(SOCKET))?;
    let (closed, open) = io::pipe()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || tx.send(asked(&compositor, &listener, &closed, app)));
    let late = |_| format!("no answer within {} seconds", ANSWER.as_secs());
    let offered = rx.recv_timeout(ANSWER).map_err(late)??;
    Ok(offered.then_some(open))
}

// Asks the compositor at `compositor` to listen on `listener` for the app
// `app` until `closed` has no writer left: whether it offers security
// contexts. The last round trip brings its refusal, if it refuses.
fn asked(
    compositor: &Path,
    listener: &UnixListener,
    closed: &PipeReader,
    app: String,
) -> Answer<bool> {
    let connection = Connection::from_socket(UnixStream::connect(compositor)?)?;
    let (globals, mut queue) = registry_queue_init::<Client>(&connection)?;
    let handle = queue.handle();
    let Ok(manager) = globals.bind::<WpSecurityContextManagerV1, _, _>(&handle, 1..=1, ()) else {
        return Ok(false);
    };
    let context = manager.create_listener(listener.as_fd(), closed.as_fd(), &handle, ());
    context.set_sandbox_engine(ENGINE.into());
    context.set_app_id(app);
    context.set_instance_id(std::process::id().to_string());
    context.commit();
    queue.roundtrip(&mut Client)?;
    Ok(true)
}

// SAM as a client of the compositor, which acts on no event.
struct Client;

impl<I: Proxy, D> Dispatch<I, D> for Client {
    fn event(_: &mut Self, _: &I, _: I::Event, _: &D, _: &Connection, _: &QueueHandle<Self>) {}
}

// The number of the display DISPLAY names, `display`, where it is one of
// this computer (:N, :N.SCREEN or unix:N).
fn number(display: &OsStr) -> Option<&str> {
    let (host, number) = display.to_str()?.rsplit_once(':')?;
    let number = number.split('.').next()?;
    (matches!(host, "" | "unix") && number.parse::<u32>().is_ok()).then_some(number)
}

// The records of the authority file `file` by which a program on this
// computer reaches the display `number` through its socket, naming the
// display `own` instead: those of the family FamilyLocal or FamilyWild, for
// that display or for any. A record is its family, then its address, its
// display's number, its cookie's name and its cookie, each after its
// length, in big-endian numbers of 16 bits; a damaged one ends the file.
fn cookies(mut file: &[u8], number: &str, own: &str) -> Vec<u8> {
    let mut kept = Vec::new();
    while let Some((family, rest)) = file.split_first_chunk::<2>() {
        file = rest;
        let mut fields = [&[][..]; 4];
        for field in &mut fields {
            let split = file.split_first_chunk();
            let split = split.and_then(|(n, f)| f.split_at_checked(u16::from_be_bytes(*n).into()));
            let Some(split) = split else {
                return kept;
            };
            (*field, file) = split;
        }
        let local = matches!(family, [1, 0] | [255, 255]);
        if local && (fields[1].is_empty() || fields[1] == number.as_bytes()) {
            fields[1] = own.as_bytes();
            kept.extend(family);
            for field in fields {
                kept.extend((field.len() as u16).to_be_bytes());
                kept.extend(field);
            }
        }
    }
    kept
}

// Shows the box `b` of an app on `host` the graphics cards (cards()), and
// each library folder that a file in /etc/ld.so.conf.d names, such as
// CUDA's in /opt: at its name, by its handle, only where it lies below
// LIBRARIES by its name and by its real path and is no place of the
// person's by another path (Host::plain). None is shown again in a place the
// box has by now (Base::shows): /usr/local/lib, all of /usr, the app, or a
// folder the person granted. Bubblewrap ends at one there that is a link, as
// CUDA's may be. In /usr, which no granted folder shows (place rule 5), SAM
// shows where the link leads instead, at its own place (`at`). Nor is a library
// folder shown that holds such a place (Base::holds), a granted folder or the
// AppImage, which it would cover. Nor is one behind a link (`laid`) that an app
// could have made, this one or another, to have a folder shown that nobody
// granted: that is so for each link on the way, whether SAM would show the
// folder at its name or where the link leads. An app's links are the person's
// own, whatever folder it was ever granted, so SAM follows root's, and else only
// one whose path no grant can name, such as one below /usr (Host::keep). By that
// it still follows an app's link in a granted folder that is mounted below /usr
// too, and where an app's files count as root's: the person is root, or the
// drive says so of all its files. SAM names what it leaves out (`tell`), as the
// app then lacks the libraries in it.
fn graphics(b: &mut Base, host: &Host, tell: &mut dyn FnMut(&str)) {
    for place in cards(Path::new("/")) {
        if place.starts_with("/dev") {
            b.device(&place);
        } else {
            b.system(&place);
        }
    }
    // Sorted, so that none hides one below it.
    let mut named = BTreeSet::new();
    for file in entries(Path::new("/etc/ld.so.conf.d")) {
        let text = crate::read_text(&file, true).unwrap_or_default();
        named.extend(text.lines().map(|l| PathBuf::from(l.trim())));
    }
    let below = |p: &Path| {
        LIBRARIES
            .iter()
            .any(|l| p.starts_with(l) && p != Path::new(l))
    };
    for name in named {
        let mut ways = vec![];
        let real = places::resolve(&name, false, &mut ways).ok();
        let Some(real) = real.filter(|r| below(r) && below(&name)) else {
            continue;
        };
        let laid = ways
            .iter()
            .find(|l| host.keep(l) && !fs::symlink_metadata(l).is_ok_and(|m| m.uid() == 0));
        let linked = name.starts_with("/usr") && b.shows(&name);
        let at = if linked { &real } else { &name };
        let why = if b.shows(at) {
            continue;
        } else if b.holds(at) {
            "which would cover what you granted inside it, or the AppImage. Move that out of it"
        } else if let Some(link) = laid {
            &format!(
                "as an app could have made the link {}. Check where it leads and make it anew as \
                 root",
                quoted(link)
            )
        } else {
            let fd = places::open_plain(&real).ok();
            if let Some(fd) = fd.filter(|fd| host.plain(fd, &real, true)) {
                b.bind(fd, at);
            }
            continue;
        };
        tell(&format!(
            "SAM does not show the app the library folder {}, {why} if a program needs its \
             libraries, such as CUDA's.",
            quoted(at)
        ));
    }
}

// What a box shows of the graphics cards of the computer whose files lie
// below `root` ("/" at a start; a test passes its own): the device nodes,
// also NVIDIA's own (/dev/nvidia…); of /sys, each card's own folder, which
// is the device behind an entry of /sys/class/drm, the links of LINKS that
// lead into one, and NVIDIA's kernel modules, whose version its libraries
// compare; and PLACES. The rest of /sys/dev, /sys/devices, /sys/bus and
// /sys/class, and udev's database, name the computer's disks, USB devices
// and network interfaces with their serial numbers and addresses; no
// driver needs those, so SAM leaves them out. A card's
// own folder still names each monitor, with its serial number (`edid`).
pub fn cards(root: &Path) -> Vec<PathBuf> {
    let all = |folder: &str| entries(&root.join(folder));
    let device = |card: PathBuf| fs::canonicalize(card.join("device")).ok();
    let mut shown: Vec<_> = all("sys/class/drm").filter_map(device).collect();
    // Each folder once, and none that lies in another.
    shown.sort();
    shown.dedup_by(|p, above| p.starts_with(above));
    let leads = |link: &PathBuf| {
        fs::canonicalize(link).is_ok_and(|to| shown.iter().any(|card| to.starts_with(card)))
    };
    let links: Vec<_> = LINKS.into_iter().flat_map(all).filter(leads).collect();
    let nvidia = |p: &PathBuf| {
        p.file_name()
            .is_some_and(|n| n.as_encoded_bytes().starts_with(b"nvidia"))
    };
    let nvidia = ["sys/module", "dev"]
        .into_iter()
        .flat_map(all)
        .filter(nvidia);
    shown.extend(links.into_iter().chain(nvidia));
    shown.extend(PLACES.map(|p| root.join(p)));
    shown
}

// What lies in the folder `folder`; nothing where it is not there.
fn entries(folder: &Path) -> impl Iterator<Item = PathBuf> {
    let all = fs::read_dir(folder).into_iter().flatten().flatten();
    all.map(|e| e.path())
}
