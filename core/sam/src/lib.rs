// SAM's core: what the command line, the window and the helper inside the
// box share.
//
// - permissions: the permissions file, format 1;
// - risk: what the permissions let an app do, in words, and how risky it is;
// - record: the app's ID and its record, in SAM's own folder;
// - places: the place rules, which decide what of the computer an app may
//   be shown;
// - layers: the syscall filter and Landlock, the two layers inside every
//   box behind Bubblewrap;
// - boxes: Bubblewrap, and the base of every box SAM builds with it;
// - intake: adding an AppImage, unpacked in the unpack box, and removing
//   it again;
// - inspect: what an unpacked app's programs tell, its name and its icon,
//   read in that box;
// - propose: the fewest permissions a new app needs, by what that found;
// - menu: the app's menu entry, which starts it only through SAM;
// - dbus: the desktop bus an app's box shows, through the D-Bus filter;
// - names: the names an app may own there, learned from what it asks for;
// - links: the links and files an app opens outside its box;
// - rooms: the service an app's own programs ask for a sandbox, in a box of
//   its own beside the app's;
// - options: what such a sandbox may have;
// - sound: the app's sound, through SAM's sound relay in a box of its own;
// - display: the display and the graphics cards an app's box shows;
// - pads: the game controllers an app's box shows;
// - network: the network, and the files by which an app finds names there;
// - terminal: the filter for what an app prints on a terminal;
// - log: the short private log of each start;
// - reasons: why an app failed, from what it printed;
// - notice: SAM's desktop notifications;
// - run: starting an app SAM added, in its box with both layers, asking its
//   starts to close, and removing it;
// - apps: the list of the apps, and of the AppImages SAM could add; what one
//   app may do, switch by switch, and the change of that;
// - words: what SAM says of each of these settings, so that a person can decide;
// - presets: settings that a person saved under a name, to give them to apps;
// - groups: apps that a person saved together under a name, as each was set;
// - doctor: whether this computer can run SAM's boxes.
//
// Every failure is an Error that says in one plain sentence what went
// wrong. A place rule's refusal carries the rule's number, so a reply can
// name it, and SAM's answer to an AppImage it does not add is one of
// intake's answers.

pub mod apps;
pub mod boxes;
pub mod cameras;
pub mod dbus;
pub mod display;
pub mod doctor;
pub mod groups;
pub mod inspect;
pub mod intake;
pub mod layers;
pub mod links;
pub mod log;
pub mod menu;
pub mod names;
mod network;
pub mod notice;
pub mod options;
pub mod pads;
pub mod permissions;
pub mod places;
pub mod presets;
pub mod propose;
mod reasons;
pub mod record;
pub mod risk;
pub mod rooms;
pub mod run;
pub mod sound;
pub mod terminal;
mod words;

use rustix::fs::{fcntl_add_seals, memfd_create, MemfdFlags, SealFlags};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::ffi::{CStr, OsStr};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    // A place rule refuses a place: the rule's number (1 to 7) and why.
    // Shown as "place rule N: why".
    Refused { rule: u8, reason: String },
    // SAM does not do it: its answer, a code that docs/json.md names, and
    // why. For an AppImage it does not add, the top of intake.rs names them.
    // A command may need the person's yes first ("needs-yes", sam-jail.rs), or
    // their review of an app's settings ("review", record.rs, run.rs), or its
    // AppImage added again ("add-again", run.rs); or a newer SAM wrote what this
    // one was to read ("newer-sam", format_1()); or no box can be built here
    // ("no-box", no_box()); or SAM does not know the command ("usage",
    // sam-jail.rs).
    Declined { answer: &'static str, why: String },
    // Any other failure, such as a file that cannot be read or is not
    // well formed.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused { rule, reason } => write!(f, "place rule {rule}: {reason}"),
            Error::Declined { why, .. } | Error::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

// What failed at `at`, and why.
fn failed(at: &Path, e: impl fmt::Display) -> Error {
    Error::Failed(format!("{}: {e}", quoted(at)))
}

// SAM's answer where this computer builds no box, or not this one, and why.
pub fn no_box(why: String) -> Error {
    let answer = "no-box";
    Error::Declined { answer, why }
}

// The path or name `text` in quotes, for a person: what a line of SAM's shows
// of a text that is not SAM's own.
pub fn quoted(text: impl AsRef<OsStr>) -> String {
    format!("\"{}\"", escaped(&text.as_ref().to_string_lossy()))
}

// The signs that look like a double quote, and so could seem to end what SAM puts
// into quotes: the quotes of Unicode, the double primes and accents that look the
// same, the ditto mark and the one of Hebrew abbreviations. Not the single ones, as
// names such as "L’Équipe" have them, nor «, 「 and the like, which look different.
// The window has the same list (ask.rs there); a test compares the two (crates.rs).
const QUOTES: &str = "\"“”„‟❝❞❠⹂〝〞〟＂🙶🙷🙸″‶ʺˮ˝˵˶〃״";

// The same without the quotes, as for what another tool said: each character
// that a person sees stands as it is (log::seen), whatever the compiler's own
// rule, and any other, which could begin a line, reach past the terminal or
// turn text around, by its number. A backslash stands before each quote
// (QUOTES) and each backslash, so that nothing in the text seems to end it.
fn escaped(text: &str) -> String {
    let mut shown = String::new();
    for c in text.chars() {
        if c == '\\' || QUOTES.contains(c) {
            shown.push('\\');
        }
        match log::seen(c) {
            Some(same) if same == c => shown.push(c),
            _ => shown.extend(c.escape_default()),
        }
    }
    shown
}

// A TOML file's error in one line: "WHAT, line N: why". The why may quote
// the file, which may hold codes a terminal obeys, so it is escaped.
fn toml_error(what: &str, text: &str, e: &toml::de::Error) -> Error {
    let before = e.span().and_then(|s| text.get(..s.start));
    let line = before.map(|t| format!(", line {}", t.matches('\n').count() + 1));
    let at = line.unwrap_or_default();
    let why = escaped(e.message());
    Error::Failed(format!("{what}{at}: {why}"))
}

// Reads `text`, the file `what`, in format 1: first its key `format`
// alone, so a file of a newer format says so whatever else it holds, then
// the whole file, refusing any key or value format 1 does not know. A newer
// format is no damage, and nobody should delete anything for it. So it has an
// answer of its own ("newer-sam"), which begins with the one thing that helps, as
// a notification cuts a long text.
fn format_1<T: DeserializeOwned>(what: &str, text: &str) -> Result<T, Error> {
    #[derive(Deserialize)]
    struct Format {
        format: u32,
    }
    let fail = |e| toml_error(what, text, &e);
    let n = toml::from_str::<Format>(text).map_err(fail)?.format;
    if n != 1 {
        let why = format!(
            "A newer SAM wrote this, so use that one again: {what} is in format {n}; this SAM reads \
             format 1"
        );
        return Err(Error::Declined {
            answer: "newer-sam",
            why,
        });
    }
    toml::from_str(text).map_err(fail)
}

// What can be read of the folder `folder`: nothing where it cannot be, and without a
// word. Never for a place rule or any other check that protects: that has to fail there,
// as places::entries does.
pub fn readable_in(folder: &Path) -> impl Iterator<Item = fs::DirEntry> {
    fs::read_dir(folder).into_iter().flatten().flatten()
}

// The bytes of the regular file `path`, at most 64 KiB (read_most).
fn read_file(path: &Path, follow: bool) -> io::Result<Vec<u8>> {
    read_most(path, 64 << 10, follow)
}

// The bytes of the regular file `path`, at most `most`, following a link
// to it only when `follow` says so: a pipe, a device or a huge file put
// in its place cannot stop SAM. It is opened without waiting (a pipe would
// wait for a writer), never as SAM's controlling terminal, and judged as
// opened, so nothing can be swapped in between.
fn read_most(path: &Path, most: u64, follow: bool) -> io::Result<Vec<u8>> {
    let not = || {
        let most = most >> 10;
        io::Error::other(format!("not a regular file of at most {most} KiB"))
    };
    let nofollow = if follow { 0 } else { libc::O_NOFOLLOW };
    let file = open_read_only(path, libc::O_NONBLOCK | libc::O_NOCTTY | nofollow)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > most {
        return Err(not());
    }
    let mut bytes = Vec::new();
    file.take(most + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err(not());
    }
    Ok(bytes)
}

// read_file's bytes as text, which must be UTF-8.
fn read_text(path: &Path, follow: bool) -> io::Result<String> {
    String::from_utf8(read_file(path, follow)?).map_err(io::Error::other)
}

// The text of the permissions file `file`, an app's or one that a person hands in. Each
// error names the file, also where a newer SAM wrote it, as parse() does not know it.
fn read_permissions(file: &Path, follow: bool) -> Result<String, Error> {
    let text = read_text(file, follow).map_err(|e| failed(file, e))?;
    format_1::<toml::Table>(&quoted(file), &text)?;
    Ok(text)
}

// Writes `text` as the file `at`: as a new file beside it, which then takes
// its name at once, so who reads it meanwhile, or a computer that stops,
// finds the old file or the new one, whole, and a link already there is
// replaced, never followed. The new file's name ends with SAM's process
// number in place of the ending of `at`; what a SAM that was killed left
// under it goes first.
fn replace(at: &Path, text: impl AsRef<[u8]>) -> Result<(), Error> {
    let new = at.with_extension(std::process::id().to_string());
    let _ = fs::remove_file(&new);
    let written = File::create_new(&new).and_then(|mut out| {
        out.write_all(text.as_ref())?;
        out.sync_all()?;
        fs::rename(&new, at)
    });
    written.map_err(|e| {
        let _ = fs::remove_file(&new);
        failed(at, e)
    })
}

// Opens what is at `path` only to read it, or with O_PATH only to name it,
// with the open flags `flags`, and closed in what SAM starts. It does no
// more than they say: without O_NOFOLLOW it follows a link, and without
// O_NONBLOCK it waits at a pipe. Not where a link on the way matters too,
// which places::opened refuses.
fn open_read_only(path: impl AsRef<Path>, flags: i32) -> io::Result<File> {
    let mut open = OpenOptions::new();
    open.read(true).custom_flags(flags).open(path)
}

// Makes the new folder `path`, which SAM's user alone may enter (mode 0700).
// It fails where anything is there already, a link too. Who goes on all the
// same opens it next with no link followed, as run::made does.
fn new_private_folder(path: impl AsRef<Path>) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

// Makes the folder `path` and each one missing on its way, as
// new_private_folder makes one. A folder there already stays as it is,
// whoever made it, and a link is followed: not for a place an app can write
// to, which run::made is for, nor for a folder that must be new.
fn private_folders(path: impl AsRef<Path>) -> io::Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
}

// A new, empty memory file named `name`, which may be sealed, for what
// SAM hands to Bubblewrap by its descriptor; no program SAM starts gets it
// unless SAM hands it on.
fn memory_file(name: &CStr) -> io::Result<File> {
    let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    Ok(memfd_create(name, flags)?.into())
}

// The seals of a memory file that nothing changes any more.
const SEALS: SealFlags = SealFlags::SEAL
    .union(SealFlags::SHRINK)
    .union(SealFlags::GROW)
    .union(SealFlags::WRITE);

// Seals the memory file `file` for good, once it is written.
fn seal(file: &File) -> io::Result<()> {
    Ok(fcntl_add_seals(file, SEALS)?)
}

// A sealed memory file named `name` that holds `text`, to be read from its start.
fn sealed(name: &CStr, text: &[u8]) -> io::Result<File> {
    let file = memory_file(name)?;
    file.write_all_at(text, 0)?;
    seal(&file)?;
    Ok(file)
}
