// Links and files an app opens outside its box.
//
// Many apps, Electron's among them, open a link by running xdg-open or a
// relative of it. In the box the system's own would find no browser of the
// person's, or start a second, empty one. So every app's box has a stand-in
// under each of these names (NAMES) in FOLDER, the first folder on the app's
// PATH: a link to SAM's helper, read-only as the box's root is, so the app
// can neither change nor replace one. An app that puts an xdg-open of its
// own first on its PATH runs that one, as without SAM. An app built on GLib,
// as GTK's are, runs none of them, but the program of a desktop entry, so the
// box has one for the stand-in (GLIB).
//
// Called by such a name, the helper (open()) has nothing the app does not
// have. It sends its first argument to SAM as one text: the path in the box
// of a file or folder that is there, also after "file://", or else the text
// as it is. Where no file has the name after "file://", its percent signs are
// read, as Qt spells a space or an umlaut so; and where none has that either,
// it is looked for without what follows its first "#", a part of the page,
// which the program outside is then not told. xdg-email takes a mail address
// without "mailto:" too. The helper shows why nothing opened, and ends with
// 4, xdg-open's code for an action that failed; without the switch for the
// desktop bus the box has no way to SAM, and nothing opens. Neither it nor
// SAM ever repeats the link, which may hold a secret, as a start's log keeps
// what an app prints (log.rs).
//
// The way to SAM is the socket SOCKET, one of each start's own. SAM reads it
// outside the box (Links), with the person's rights, and an app may speak
// there itself, so SAM trusts nothing that comes: a request is one text of at
// most MOST bytes, within READ in all however slowly it comes, with no NUL,
// and AT_ONCE are under way at most; a further one waits in the socket's
// queue, unread.
//
// - A text that begins with "/" is a path in the box. SAM opens it from the
//   box's root, which it has held since before the app began, and then looks
//   for the same file, by its device and inode, where it lies outside: at the
//   same path, or in the app's own home or program folder. It follows no link
//   in either, so nothing the app puts there leads SAM elsewhere, and it hands
//   over the very file it compared, by its handle. What only the box has (its
//   /tmp, its /proc) lies nowhere outside, and only a file or folder is
//   opened, never a pipe or a device. The person is asked first, as one
//   program alone may handle a kind of file and then runs it at once (a
//   .jar); but not about a folder that lies at the same path outside: one
//   they granted, or one of the system's.
// - Any other text must be a link, of a kind that is not "file". A mail link
//   opens in the mail program, which shows it before it is sent. A web link
//   carries data out, so the person is asked where the app has no network of
//   its own. Any other link starts the program that handles its kind, so the
//   person is asked.
//
// The desktop's question may name neither the app nor all of a link, and
// shows no more than the end of a long one. So before it asks about a web
// link SAM has the desktop notify the person which app wants it opened, and
// first of all which host the browser then goes to (host()).
//
// The switch links_unasked, which SAM never proposes, takes all of the
// questions away, and the notifications with them; the app then reaches the
// link portal itself too (dbus.rs). It gives nothing without the desktop bus.
//
// What opens the link or file, and asks, is the desktop's link portal, which
// the program sam-jail calls (portal.rs, a Portal here): it alone links GLib,
// and neither this library nor the helper does. Until the box goes on SAM
// answers nobody, and requests wait. The thread that serves a box lives as
// long as SAM; once the box has ended nothing reaches its socket, whose file
// went with the start's folder.

use crate::boxes::{self, Base, HELPER, PATH};
use crate::permissions::{NetworkAccess, Permissions};
use crate::places::{self, Host};
use crate::record::AppId;
use crate::run::APP;
use crate::{failed, intake, quoted, Error};
use rustix::fs::{OFlags, ResolveFlags};
use std::env::ArgsOs;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const FOLDER: &str = "/run/sam/bin";
const SOCKET: &str = "/run/sam/links";

const READ: Duration = Duration::from_secs(10);
const MOST: usize = 128 << 10;
const AT_ONCE: usize = 8;
// How long SAM waits before it looks again whether it can take a request.
const PAUSE: Duration = Duration::from_millis(50);

// The stand-in's names: `bwrap`, which asks for a sandbox instead (rooms.rs),
// xdg-open and its relatives, and one of GLib's: GLib starts the program of
// a desktop entry through a small one of its own, gio-launch-desktop. GLib
// 2.58 to 2.62 looks for that on the PATH, 2.64 to 2.72 uses /bin/sh instead,
// and since 2.74 GLib takes its distribution's, or else looks on the PATH.
// This computer may have none where the GLib that an AppImage brings along
// looks, so the box has one on the PATH.
const NAMES: [&str; 11] = [
    "bwrap",
    "gio-launch-desktop",
    "xdg-open",
    "xdg-email",
    "kde-open",
    "kde-open5",
    "kde-open6",
    "gnome-open",
    "sensible-browser",
    "x-www-browser",
    "www-browser",
];

// What has GLib start the stand-in: a desktop entry, and the list that names
// it for each kind of link. They lie in the last folder where GLib looks for
// programs, which shows none of the person's, and the list adds the entry
// without making it the default: so a program that the app itself names for
// a kind of link comes first. Only for a file, whose kind is "file", GLib asks
// for a program for that kind before one for the file's type, so a file opens
// outside even where the app names a program of its own for its type.
// NoDisplay keeps the entry out of menus. An app that sees all of /usr has an
// empty folder in that place (boxes::base), as a program of the computer's would
// else open a link inside the box.
pub const PROGRAMS: &str = "/usr/share/applications";
const GLIB: [(&str, &str); 2] = [
    (
        "/usr/share/applications/sam-links.desktop",
        "[Desktop Entry]\nType=Application\nName=Open outside the sandbox\nNoDisplay=true\n\
         Exec=/run/sam/bin/xdg-open %u\n",
    ),
    (
        "/usr/share/applications/mimeapps.list",
        "[Added Associations]\nx-scheme-handler/http=sam-links.desktop\n\
         x-scheme-handler/https=sam-links.desktop\nx-scheme-handler/mailto=sam-links.desktop\n\
         x-scheme-handler/file=sam-links.desktop\n",
    ),
];

// SAM's answer where the link or file opened, or the desktop's question about
// it is open.
const OPENED: &str = "opened";

// What the portal is to open: the file, or else the link; whether it asks
// the person first; the title and text of a notification before that; and
// the runtime folder, by which SAM finds the session bus (dbus::address).
pub struct Wish {
    pub link: String,
    pub file: Option<File>,
    pub ask: bool,
    pub notice: Option<(String, String)>,
    pub runtime: PathBuf,
}

// Has the desktop open a wish, and returns once it did, or why it did not. It
// calls the function it is given where the app is to go on before that.
pub type Portal = fn(Wish, &mut dyn FnMut()) -> Result<(), &'static str>;

// The name of NAMES by which the helper was called as `by`, if it was.
pub fn called(by: &OsStr) -> Option<&'static str> {
    let by = Path::new(by).file_name()?;
    NAMES.into_iter().find(|name| by == *name)
}

// In the box, has SAM open the first of `args`, as the stand-in `name`; or
// says why nothing opened. As GLib's starter it does what GLib's own does: it
// starts the program they name in this process's place, looked for along the
// PATH, with the rest of them and with its number in GLib's variable.
pub fn open(name: &str, mut args: ArgsOs) -> Result<(), String> {
    let target = args.next().unwrap_or_default();
    if name == "gio-launch-desktop" {
        let number = std::process::id().to_string();
        let why = Command::new(&target)
            .args(args)
            .env("GIO_LAUNCHED_DESKTOP_FILE_PID", number)
            .exec();
        return Err(format!("{} cannot be started: {why}", quoted(target)));
    }
    let target = target.as_bytes();
    let link = target.strip_prefix(b"file://");
    let there = |path: &[u8]| fs::canonicalize(OsStr::from_bytes(path)).ok();
    let path = there(link.unwrap_or(target))
        .or_else(|| there(&plain(link?)))
        .or_else(|| there(&plain(link?.split(|b| *b == b'#').next()?)));
    let address = name == "xdg-email"
        && target.contains(&b'@')
        && !target.starts_with(b"-")
        && !target.starts_with(b"mailto:");
    let text = match path {
        Some(path) => path.as_os_str().as_bytes().to_vec(),
        None if address => [b"mailto:", target].concat(),
        None => target.to_vec(),
    };
    const SILENT: &str = "SAM did not answer";
    let mut sam = UnixStream::connect(SOCKET).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            "nothing was opened, as this app has no desktop bus (dbus in its permissions)"
        }
        _ => SILENT,
    })?;
    // SAM may answer before it has read all.
    let _ = sam.write_all(&text);
    let _ = sam.shutdown(Shutdown::Write);
    let mut said = Vec::new();
    let _ = sam.read_to_end(&mut said);
    match String::from_utf8_lossy(&said).as_ref() {
        OPENED => Ok(()),
        "" => Err(SILENT.into()),
        why => Err(why.into()),
    }
}

// `text` with each percent sign and its two hexadecimal digits read as the
// byte they stand for.
fn plain(text: &[u8]) -> Vec<u8> {
    let digit = |at: usize| char::from(*text.get(at)?).to_digit(16);
    let (mut plain, mut at) = (Vec::new(), 0);
    while let Some(&byte) = text.get(at) {
        let code = digit(at + 1).zip(digit(at + 2)).filter(|_| byte == b'%');
        plain.push(code.map_or(byte, |(high, low)| (high * 16 + low) as u8));
        at += if code.is_some() { 3 } else { 1 };
    }
    plain
}

// The host to which a browser takes a web link, with its port, given what
// follows the link's "http:" or "https:": what lies after the last "@" of the
// part up to the first "/", "?" or "#". In small letters, as a capital I
// passes for a small l; and of more than 40 only the last, as a host's end
// says whose it is. None where that part holds more than plain letters, digits
// and the marks of a host, as a browser may read it in another way than SAM:
// it takes a backslash for a slash, reads percent signs and letters beyond
// ASCII as others, and drops a line's end. None either without the "//", which
// a browser does not need; for a port that begins with 0, as any number of
// zeros could fill the 40 and hide the host; and for a host that begins with
// 0, as a browser reads that part of an IPv4 address as an octal or a
// hexadecimal number (010.1.2.3 is 8.1.2.3), while one with such a zero only
// in a later part (10.010.1.1) is named as it is written.
fn host(link: &str) -> Option<String> {
    let whole = link.strip_prefix("//")?.split(['/', '?', '#']).next()?;
    let host = whole.rsplit('@').next()?;
    let other = |c: char| !c.is_ascii_alphanumeric() && !"_-.:[]@".contains(c);
    let zero = host.starts_with('0') || host.contains(":0");
    if host.is_empty() || zero || whole.contains(other) {
        return None;
    }
    let hidden = host.len().saturating_sub(40);
    let cut = if hidden > 0 { "…" } else { "" };
    Some(cut.to_owned() + &host[hidden..].to_ascii_lowercase())
}

// What SAM needs to open what the app in a box asks for: the app's ID; where
// its own folders lie, in the box and outside; whether it has the network,
// and may open links unasked; and the runtime folder, with the function that
// asks the portal on the session bus.
pub struct Links {
    id: String,
    own: [(PathBuf, PathBuf); 2],
    network: bool,
    unasked: bool,
    runtime: PathBuf,
    portal: Portal,
}

// Puts the stand-ins into the box `b` of the app `id`, first on its PATH,
// with GLib's way to one, and with the switch for the desktop bus the way to
// SAM, whose socket, returned too, lies in the start's folder `start`.
pub fn show(
    b: &mut Base,
    permissions: &Permissions,
    host: &Host,
    id: &AppId,
    start: &Path,
    portal: Portal,
) -> Result<Option<(UnixListener, Links)>, Error> {
    for name in NAMES {
        b.args(["--symlink", HELPER, &format!("{FOLDER}/{name}")]);
    }
    // All of /usr is there by now, with the empty folder or, where this computer
    // has none, without: nothing can be laid there then. Without all of /usr the
    // box may hold a file of that folder, handed in to be opened, but not the
    // folder as a mount, and Bubblewrap ends where it is to make that read-only.
    let empty = b.shows(PROGRAMS.as_ref()) && b.holds(PROGRAMS.as_ref());
    if empty || !b.shows(PROGRAMS.as_ref()) {
        for (at, text) in GLIB {
            b.data(at, "0644", text)?;
        }
    }
    if empty {
        b.args(["--remount-ro", PROGRAMS]);
    }
    b.args(["--setenv", "PATH", &format!("{FOLDER}:{PATH}")]);
    if !permissions.desktop.dbus {
        return Ok(None);
    }
    let app = places::real_path(&id.folder(host.home()))?;
    let links = Links {
        id: id.as_str().into(),
        own: [
            (host.home().into(), app.join("home")),
            (APP.into(), app.join("app")),
        ],
        network: permissions.network.access == NetworkAccess::Full,
        unasked: permissions.desktop.links_unasked,
        runtime: host.runtime().into(),
        portal,
    };
    Ok(Some((socket(b, start, "links")?, links)))
}

// A new socket `name` in the start's folder `start`, which the box `b` shows
// as /run/sam/NAME.
pub fn socket(b: &mut Base, start: &Path, name: &str) -> Result<UnixListener, Error> {
    let fail = |e: io::Error| failed(start, e);
    // By the folder's handle, as a long ID makes the path of the socket
    // longer than the kernel takes.
    let folder = places::open_plain(start).map_err(fail)?;
    let at = intake::by(&folder).join(name);
    // What a killed launcher of the same number left.
    let _ = fs::remove_file(&at);
    let socket = UnixListener::bind(at).map_err(fail)?;
    let shown = places::open_file(&start.join(name)).map_err(fail)?;
    b.bind(shown, format!("/run/sam/{name}"));
    Ok(socket)
}

// Has `answer` answer each request on `socket`, on a thread of its own and
// `at_once` of them at most, for as long as this process lives. `full` runs once,
// the first time that so many are under way.
pub fn each(
    socket: &UnixListener,
    at_once: usize,
    answer: impl Fn(&UnixStream) + Send + Sync + 'static,
    full: impl FnOnce(),
) {
    let (answer, mut full) = (Arc::new(answer), Some(full));
    loop {
        // This thread holds one of them itself.
        let free = Arc::strong_count(&answer) <= at_once;
        if let Some(full) = full.take_if(|_| !free) {
            full();
        }
        match free.then(|| socket.accept()) {
            Some(Ok((app, _))) => {
                let answer = answer.clone();
                // Where a thread cannot start, its end of the socket closes,
                // and the stand-in says that nobody answered.
                let _ = thread::Builder::new().spawn(move || answer(&app));
            }
            // All are under way, or too many files are open for one more.
            _ => thread::sleep(PAUSE),
        }
    }
}

impl Links {
    // Answers the app in the box whose root is `root`, on its `socket`, from
    // here on.
    pub fn serve(self, socket: UnixListener, root: File) {
        let answer = move |app: &UnixStream| self.answer(&root, app);
        let _ = thread::Builder::new().spawn(move || each(&socket, AT_ONCE, answer, || ()));
    }

    // Reads the request on `app`, has the portal open it and says what
    // became of it, or that it opened where the portal says first that the
    // app is to go on: nothing said after that reaches the app.
    fn answer(&self, root: &File, mut app: &UnixStream) {
        let wish = self.wish(root, app);
        let mut say = |what: &str| {
            let _ = app.write_all(what.as_bytes());
            let _ = app.shutdown(Shutdown::Both);
        };
        let opened = wish.and_then(|wish| (self.portal)(wish, &mut || say(OPENED)));
        say(opened.err().unwrap_or(OPENED));
    }

    // The request on `app` as a wish, or why SAM does not open it.
    fn wish(&self, root: &File, app: &UnixStream) -> Result<Wish, &'static str> {
        const UNREAD: &str = "SAM could not read what to open";
        let text = read(app).map_err(|_| UNREAD)?;
        if text.len() > MOST {
            return Err("the link is too long");
        }
        if text.contains(&0) {
            return Err(UNREAD);
        }
        let mut wish = Wish {
            link: String::new(),
            file: None,
            ask: !self.unasked,
            notice: None,
            runtime: self.runtime.clone(),
        };
        if text.starts_with(b"/") {
            let found = self.outside(root, Path::new(OsStr::from_bytes(&text)));
            let (file, ask) = found.ok_or(
                "no program outside the app's sandbox can open this: it cannot be read there, or \
                 only the sandbox has it, as in /tmp",
            )?;
            wish.file = Some(file);
            wish.ask &= ask;
            return Ok(wish);
        }
        wish.link = String::from_utf8(text).map_err(|_| UNREAD)?;
        let (kind, rest) = wish.link.split_once(':').unwrap_or_default();
        let kind = kind.to_ascii_lowercase();
        let letter = kind.starts_with(|c: char| c.is_ascii_alphabetic());
        let plain = |c: char| c.is_ascii_alphanumeric() || "+-.".contains(c);
        if !letter || !kind.chars().all(plain) || kind == "file" {
            return Err("it takes one link, file or mail address that is there, and no options");
        }
        let web = kind == "http" || kind == "https";
        wish.ask &= kind != "mailto" && !(web && self.network);
        if web && wish.ask {
            wish.notice = Some((
                host(rest).unwrap_or("An address SAM cannot read".into()) + ": open this link?",
                format!(
                    "The app {} has no network and wants your browser to open this link, which \
                     can carry data out. The desktop asks you next.",
                    self.id
                ),
            ));
        }
        Ok(wish)
    }

    // The file or folder that the box with the root `root` shows at `path`,
    // opened where it lies outside, and whether the person is asked; none
    // where it is not there, is anything else, or lies in the box alone.
    fn outside(&self, root: &File, path: &Path) -> Option<(File, bool)> {
        let below = path.strip_prefix("/").ok()?;
        let shown = places::opened(root, below, OFlags::empty(), ResolveFlags::IN_ROOT).ok()?;
        let (id, _, _, folder) = boxes::identity(&shown).ok()?;
        let own = self.own.iter().filter_map(|(inside, outside)| {
            let below = path.strip_prefix(inside).ok()?;
            Some((outside.join(below), true))
        });
        let mut places = [(path.to_owned(), false)].into_iter().chain(own);
        let (file, own) = places.find_map(|(place, own)| {
            let file = places::open_file(&place).ok()?;
            let same = boxes::identity(&file).ok()?.0 == id;
            same.then(|| (File::from(file), own))
        })?;
        if !folder && !file.metadata().ok()?.is_file() {
            return None;
        }
        Some((File::open(intake::by(&file)).ok()?, own || !folder))
    }
}

// What comes on `app` until its other end closes, or more than MOST bytes of
// it; an error where that takes longer than READ.
fn read(mut app: &UnixStream) -> io::Result<Vec<u8>> {
    let until = Instant::now() + READ;
    let (mut text, mut part) = (Vec::new(), [0; 4096]);
    while text.len() <= MOST {
        // No time left is an error here.
        app.set_read_timeout(Some(until.saturating_duration_since(Instant::now())))?;
        match app.read(&mut part) {
            Ok(0) => break,
            Ok(n) => text.extend_from_slice(&part[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(text)
}
