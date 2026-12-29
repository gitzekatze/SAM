// The log of each start (Log), for the person whose app did not do what it
// should: a text file of its own in ~/.local/state/sam-jail/logs/ID/, 1.log
// for the last start and up to 5.log (KEPT) for the ones before. An app that
// SAM starts once more for its name on the desktop bus has one for each. A
// start that finds no Bubblewrap, or that names no app of SAM's, has none. An empty
// file beside them says that the last start failed soon (fails()).
//
// What goes in, a line each, up to 1 MiB in all (MOST), of which 64 KiB (LINE) are
// not for the app's lines. One of these with more than 64 KiB is cut into several:
//
// - "SAM: …": what SAM tells the person about the start, and at last how it
//   ended, or why it did not begin, and why the app failed, where its output
//   tells (reasons.rs);
// - "app: …": what comes from the box, the app's output and errors, and
//   Bubblewrap's, where SAM takes them (terminal.rs): on their way to a
//   terminal, to the journal, as for an app started from a menu, or to
//   nowhere. Not what goes to a file or a pipe, which the person chose and
//   which holds it already, and not what SAM's own terminal shows, where the
//   person reads it, and types. But always what comes from the box beside the
//   app's, such as why a program of the app got no sandbox (rooms.rs), which
//   nothing else shows.
//
// Each line of the file begins with who wrote it, whatever the app prints; on
// a screen the rest of a long line may look like a line of its own. Each is
// its text alone (Text), read on its own, so that no code the app leaves open
// hides the lines after it, and a terminal may show the file. SAM does not
// list what the app was handed, its arguments and files. But a reason names
// the granted folder or the opened file it is about: why the app did not
// start, or why it may only read what the person lets it change.
//
// The log is private: SAM makes its folders 0700 and its files 0600, whatever
// the umask, and no box shows them, as they lie in a folder of SAM's own
// (place rule 3), which the person may keep elsewhere through a link; from
// there on SAM follows none. All logs go when the app is removed
// (run::remove), but those on a drive that is not there then, which stay.
//
// A log never harms its start. Where it cannot be made, or takes no more, as
// on a full disk, SAM goes on without it, reads the app's output to its end
// and passes it on, and says why once, at the end (run::run).

use crate::intake::by;
use crate::reasons::END;
use crate::record::{AppId, STATE};
use crate::{failed, private_folders, read_most, run, Error};
use std::fs::{self, File};
use std::io::{self, Write};
use std::mem::take;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use vte::{Parser, Perform};

// How many starts of an app keep their log, and how many bytes one holds, of
// which the last LINE are not for the app, but for what SAM says at the end.
const KEPT: u32 = 5;
const MOST: usize = 1 << 20;
const LINE: usize = 64 << 10;
// The empty file beside an app's logs that says that its last start failed soon.
const FAILED: &str = "failed";

// The log of one start; without a file until open() gives it one.
#[derive(Default)]
pub struct Log(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    file: Option<File>,
    // How many bytes more it takes, of its text or of what came, whichever
    // are more.
    left: usize,
    // Why it lacks something of the start, if it does.
    lost: Option<String>,
    // The last bytes SAM passed on of what the app printed, for the reason
    // it failed (reasons.rs), also of what goes in no log: in memory alone.
    end: Vec<u8>,
}

impl Log {
    // Gives the log a new file, for a start of the app `id` below `home`. The
    // caller holds the app's lock, so that no remove is under way.
    pub(crate) fn open(&self, home: &Path, id: &AppId) {
        let Ok(mut kept) = self.0.lock() else { return };
        // The kernel ends a process that writes past its limit (SIGXFSZ).
        let mut limit = [MOST; 2];
        // SAFETY: getrlimit writes a limit's two numbers.
        unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, limit.as_mut_ptr().cast()) };
        let file = new(home, id);
        *kept = Kept {
            left: MOST.min(limit[0]),
            lost: file.as_ref().err().map(io::Error::to_string),
            file: file.ok(),
            end: Vec::new(),
        };
    }

    // Keeps the end of what the app printed so far, up to its next output
    // `bytes`.
    pub(crate) fn keep(&self, bytes: &[u8]) {
        let Ok(mut kept) = self.0.lock() else { return };
        kept.end.extend(bytes);
        let old = kept.end.len().saturating_sub(END);
        kept.end.drain(..old);
    }

    // That end, up to END bytes.
    pub(crate) fn end(&self) -> Vec<u8> {
        self.0.lock().map(|k| k.end.clone()).unwrap_or_default()
    }

    // Writes the text of `bytes` as one line that `who` says, SAM or the app.
    // Once it lacks a line, none of the app's goes in, so that it has no gap.
    pub(crate) fn line(&self, who: &str, bytes: &[u8]) {
        let Ok(mut kept) = self.0.lock() else { return };
        let Kept {
            file, left, lost, ..
        } = &mut *kept;
        let app = who == "app";
        let Some(to) = file.as_mut().filter(|_| !app || lost.is_none()) else {
            return;
        };
        let mut text = Text(format!("{who}: "));
        // vte takes a text at once, but after each byte that is none it looks
        // through all the rest again. Here such bytes become U+FFFD first.
        let whole = String::from_utf8_lossy(bytes);
        Parser::<4096>::new_with_size().advance(&mut text, whole.as_bytes());
        text.0.push('\n');
        // The bytes count where they are more, so that output without any text
        // does not keep SAM reading it for ever.
        let size = text.0.len().max(bytes.len());
        if size + LINE * usize::from(app) > *left {
            *lost = Some("it reached its size limit".into());
            return;
        }
        *left -= size;
        if let Err(e) = to.write_all(text.0.as_bytes()) {
            *lost = Some(e.to_string());
            *file = None;
        }
    }

    // Writes the lines of the app that end in `bytes`, its next output, whose
    // first may begin in `held`, and leaves there the start of the next one.
    pub(crate) fn add(&self, held: &mut Vec<u8>, bytes: &[u8]) {
        for &byte in bytes {
            if byte != b'\n' {
                held.push(byte);
            }
            if byte == b'\n' || held.len() == LINE {
                self.line("app", &take(held));
            }
        }
    }

    // Why the log lacks something of its start, if it does.
    pub(crate) fn lost(&self) -> Option<String> {
        self.0.lock().ok()?.lost.clone()
    }
}

// The text of the log `n`.log of the app `id` below `home`: 1 is the last
// start's. It is cleaned once more, line by line, as another program may have
// written the file since.
pub fn text(home: &Path, id: &AppId, n: u32) -> Result<String, Error> {
    let logs = home.join(STATE).join("logs").join(id.as_str());
    let at = logs.join(format!("{n}.log"));
    let bytes = read_most(&at, MOST as u64, false).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            Error::Failed(format!("SAM keeps no log {n} of {}", id.as_str()))
        }
        _ => failed(&at, e),
    })?;
    let shown = |c| match c {
        '\n' | '\t' => Some(c),
        c => seen(c),
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.chars().filter_map(shown).collect())
}

// The file of a new log of the app `id` below `home`. Each log there gets the
// next higher number first, and the last one goes.
fn new(home: &Path, id: &AppId) -> io::Result<File> {
    let folder = folder(home, id)?;
    // Another start may do the same, for as long as this takes. Where a drive
    // knows no such lock, two at once may lose an old log, or keep one less.
    let _ = folder.lock();
    let at = |n: u32| by(&folder).join(format!("{n}.log"));
    for n in (1..KEPT).rev() {
        let _ = fs::rename(at(n), at(n + 1));
    }
    let _ = fs::remove_file(by(&folder).join(FAILED));
    private(&at(1))
}

// A new file `at`, for the person alone.
fn private(at: &Path) -> io::Result<File> {
    let mut open = File::options();
    open.write(true).create_new(true).mode(0o600).open(at)
}

// Keeps, beside the logs of the app `id` below `home`, that its last start failed
// soon (run::Ended), until the next one gets its log. The caller holds the app's
// lock, as for open(). Where SAM can keep no log, it cannot keep this either.
pub(crate) fn fails(home: &Path, id: &AppId) {
    let _ = folder(home, id).and_then(|folder| private(&by(&folder).join(FAILED)));
}

// Whether it did.
pub(crate) fn last_failed(home: &Path, id: &AppId) -> bool {
    let logs = home.join(STATE).join("logs").join(id.as_str());
    logs.join(FAILED).is_file()
}

// The folder of the logs of the app `id` below `home`, made where it is
// missing (see the top of this file).
pub(crate) fn folder(home: &Path, id: &AppId) -> io::Result<File> {
    let state = home.join(STATE);
    private_folders(&state)?;
    let logs = Path::new("logs").join(id.as_str());
    let logs = run::made(&File::open(state)?.into(), &logs)?;
    File::open(by(&logs))
}

// What a person sees of `c`, a character of a text that is not SAM's, in the
// log and of an app's name (inspect.rs): none of a control character, of what
// shows as nothing or of what turns text around. The two joiners, U+200C and
// U+200D, and the variation marks stay, though they show as nothing: some
// scripts and emoji need them. White space of any kind, a line's or a
// paragraph's end (U+2028 and U+2029) among it, is a space, so that words stay
// apart, and so is each sign that shows as a blank, such as Braille's U+2800:
// a row of them could fill a line, so that a name's next words seem to be
// SAM's. `&` and the backslash stay too, so a place that reads markup or
// backslash codes must still escape them.
//
// The rule does not depend on the compiler: what Rust itself would escape
// changes with its version, and 1.100 escapes each accent and each vowel sign
// of Hindi and Thai too, so that a rule by it damages honest names. The list
// holds what turns text around and what shows as nothing, with all else that
// Unicode says a font may leave out (Default_Ignorable_Code_Point, also
// the places it keeps free for more): a joiner without a use, two vowels of
// Khmer and the codes that lay out shorthand and music; and those that lay out
// hieroglyphs and Khitan, and the blanks. What Unicode has not assigned
// elsewhere, or leaves to a font's maker, stays, as it shows as a box or a
// sign.
pub(crate) fn seen(c: char) -> Option<char> {
    match u32::from(c) {
        _ if c.is_whitespace() => Some(' '),
        // Blanks of Braille, of hieroglyphs and of music.
        0x2800 | 0x13441 | 0x13442 | 0x1d159 => Some(' '),
        _ if c.is_control() => None,
        // A soft hyphen, zero-width spaces and the byte order mark.
        0xad | 0x34f | 0x180e | 0x200b | 0xfeff => None,
        // Fillers of Korean and of Khitan, and vowels of Khmer that show as
        // nothing.
        0x115f | 0x1160 | 0x3164 | 0xffa0 | 0x16fe4 | 0x17b4 | 0x17b5 => None,
        // What turns the reading direction, with the word joiner and the
        // signs of mathematics that show as nothing.
        0x61c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2060..=0x206f => None,
        // Marks of notes in a line, and codes that lay out other signs.
        0xfff0..=0xfffb | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a => None,
        // Tags, on both sides of the variation marks among them.
        0xe0000..=0xe00ff | 0xe01f0..=0xe0fff => None,
        _ => Some(c),
    }
}

// The text of a line: what a person sees of it (seen()), without the codes a
// terminal obeys, and with its tabs.
struct Text(String);

impl Perform for Text {
    fn print(&mut self, c: char) {
        self.0.extend(seen(c));
    }

    fn execute(&mut self, byte: u8) {
        if byte == b'\t' {
            self.0.push('\t');
        }
    }
}
