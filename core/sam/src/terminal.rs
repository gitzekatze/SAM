// The app and the person's terminal: a terminal of SAM's own for the app
// (Relay), the filter that what it prints passes (Filter), and the way there
// (streams(), Streams).
//
// The app never gets the person's terminal. One that has it can type into
// the shell (TIOCSTI, TIOCLINUX), change its settings, and go on reading
// what is typed there after its start. So where SAM's input and output are
// the person's terminal, and SAM is in front there (person()), the app gets
// another one, which SAM makes, and SAM joins the two while the app runs:
//
// - The app has SAM's as its controlling terminal, in its box's own session
//   (sam-jail-inside.rs, --terminal), with the person's settings at first
//   and its size always.
// - SAM holds the person's raw: each key goes to the app's as it is, and
//   Ctrl-C acts there. Ctrl-Z stops what an interactive shell in the box
//   runs, but not the app itself: no shell there could have it go on, so the
//   kernel drops that stop (its process group is orphaned).
// - What the app prints passes the filter. SAM reads what the terminal
//   answers, and hands it to the app, so the app may ask it for its size, a
//   colour or its kind, and have it report by itself.
//
// Raw only once the app runs (begins()): until then Ctrl-C ends SAM as it
// ends any program, and a start that fails touches nothing. However the
// start ends after that, by the app's end, by SIGTERM, SIGHUP, SIGINT or
// SIGQUIT to SAM (run.rs), or with an error, SAM ends it here (ended()):
// first what the app left on is switched off, then what the terminal still
// answers is read and dropped, so that it does not wait there for the shell,
// then the terminal is as it was. An answer that comes after 150 ms of
// silence, as over a slow line, still reaches the shell. Where the terminal
// itself is gone, the app is asked to quit. SIGKILL alone, or a fault that
// ends SAM as hard, leaves the terminal raw (`reset` helps), and SIGSTOP does
// until the shell sets it back, as shells do; the box goes on then. Where SAM
// goes on after that, it takes the terminal again. A SAM that is behind, in
// the background, never reads or sets the terminal, for which the kernel
// would stop it, and lets no request pass: the answer would be the shell's.
// One that is started there gives the app no terminal, even if it comes to
// the front.
//
// Any other start (a pipe, a file) has no terminal to read, and where SAM's
// input is one, the app's is empty.
//
// A terminal obeys the codes in what it shows, and some reach past it: they
// read or set the clipboard, show notifications, or make the terminal "type"
// text into the shell. So where the app's output or its errors go to a
// terminal, SAM takes them, through its own terminal or a pipe, and shows
// what the filter lets through.
//
// Each stream is judged on its own (taken()). A file or a pipe is the app's
// itself, as the person chose it, so it gets the app's bytes unchanged and
// lies in no log. All else, such as the journal's socket, to which a desktop
// sends what an app of its menu prints, or /dev/null, SAM takes through a
// pipe, passes on unchanged and keeps in the start's log (log.rs), and so it
// keeps what it shows on a terminal, but for its own: there the person reads
// what the app says and types what no file should hold.
//
// The filter reads with vte, the parser of the terminal Alacritty, and never
// passes a code on as it came: it writes each anew from the parts vte names,
// and only one it knows as harmless. What it lets through:
//
// - text, without control characters, DEL and the 8-bit ones (U+0080 to
//   U+009F) among them, which some terminals obey also as UTF-8;
// - BEL, backspace, tab, the line ends and the two shifts (0x07 to 0x0F);
// - the escape and control sequences esc_dispatch() and csi_dispatch() list:
//   the cursor, erasing, scrolling, colours, tabs, margins, modes, character
//   sets, the title stack, the window's size and kitty's keyboard modes;
// - the strings osc_dispatch() lists: titles, colours, links and prompt
//   marks, each only whole, as text without a control character, below 4,096
//   bytes and below 16 parts: vte cuts what is longer and does not say so.
//
// A request the terminal answers, such as for its size or a colour, what has
// it report by itself, such as its focus (REPORTS), and what changes the codes
// that most of its keys send pass only while SAM reads what comes from it (asks()):
// else nothing does but the shell. The title and the clipboard, which hold what
// others wrote, no app may ask for.
//
// At the output's end SAM switches off what the app left on of these: the
// modes but those of STAY, what most keys send, colours and links (finish()).
// The rest stays as the app left it, such as character sets, margins, the
// cursor's shape, the keypad's mode (`ESC=`) and the terminal's own colours
// (OSC 4 and 10 to 19). And nothing is switched off where SAM ends first:
// without a terminal of SAM's, Ctrl-C ends SAM at once, and a start that SAM
// was asked to close waits for a terminal that stands still for CLOSING at
// most.
//
// Two streams to the same place share one way and one filter, so that they
// keep their order, and neither can end a code the other began.

use crate::log::Log;
use crate::run;
use rustix::pty::{ioctl_tiocgptpeer, unlockpt, OpenptFlags};
use rustix::termios::{self, OptionalActions::Now, SpecialCodeIndex, Termios};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, PipeReader, PipeWriter, Read, Write as _};
use std::mem::take;
use std::os::fd::{AsFd, AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use vte::{Params, Parser, Perform};

// The longest string vte holds, and the most parts it cuts one into.
const STRING: usize = 4096;
const PARTS: usize = 16;

// The longest parameters of a control sequence; real ones are far shorter.
const PARAMETERS: usize = 64;

// The private modes that pass: the cursor and its keys, reversed colours,
// where a line wraps, the alternate screen, the mouse, bracketed paste, whole
// pictures (2026) and wide characters (2027). REPORTS are switched on only
// while SAM reads what the terminal says, as they make it report at once and
// from then on: the focus (1004), dark or light colours (2031), its size
// (2048). They may always be switched off. No other mode passes: whether its
// window can be seen (2033) would only save an app some drawing, and tells it
// when nobody looks.
const MODES: [u16; 22] = [
    1, 5, 6, 7, 12, 25, 45, 47, 1000, 1002, 1003, 1005, 1006, 1007, 1015, 1016, 1047, 1048, 1049,
    2004, 2026, 2027,
];
const REPORTS: [u16; 3] = [1004, 2031, 2048];

// Those on when nobody touched them, wrapping and the cursor, and those SAM
// leaves as they are at the end: to switch 6 or 1048 off moves the cursor,
// and the others are on at first in some terminals.
const ON: [u16; 2] = [7, 25];
const STAY: [u16; 5] = [6, 12, 1007, 1048, 2027];

// Switches off all of kitty's keyboard modes, from the main screen. A terminal
// keeps a stack of them for each of its two screens, so SAM empties this one's,
// visits the alternate one, empties that one's too, and comes back to where the
// cursor was (1049). It counts nothing: more than any terminal keeps (Alacritty:
// 4,096) goes at once. The 0 comes first, as WezTerm keeps an entry for it.
const KEYBOARDS: &str = "\x1b[=0u\x1b[<9999u\x1b[?1049h\x1b[=0u\x1b[<9999u\x1b[?1049l";

// How long a start that SAM was asked to close waits for a terminal that
// stands still, and any start, at its end, for one that goes on answering.
const CLOSING: Duration = Duration::from_secs(1);

// The filter for one terminal, which gets the output in pieces of any size.
pub struct Filter {
    parser: Parser<STRING>,
    kept: Kept,
    // The start of a character whose end has not come yet.
    cut: Vec<u8>,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter {
            // vte has new_with_size() only without its feature `std`, with
            // which nothing bounds a string: turned on, SAM does not build.
            parser: Parser::new_with_size(),
            kept: Kept::default(),
            cut: Vec::new(),
        }
    }
}

impl Filter {
    // Whether the app may ask the terminal something from here on. Where it
    // no longer may, a string it has not ended yet is dropped, as that may
    // ask.
    pub fn asks(&mut self, may: bool) {
        if self.kept.asks && !may {
            self.kept.held.clear();
        }
        self.kept.asks = may;
    }

    // What the terminal gets of `bytes`, the output's next piece.
    pub fn filter(&mut self, bytes: &[u8]) -> String {
        // vte gets whole characters only: of one that comes in two pieces,
        // vte 0.15.0 can lose the character after it.
        self.cut.extend(bytes);
        let mut whole = take(&mut self.cut);
        let unfinished = |n: &usize| {
            let end = std::str::from_utf8(&whole[whole.len() - n..]);
            end.is_err_and(|e| e.error_len().is_none())
        };
        let cut = (1..=whole.len().min(3)).find(unfinished).unwrap_or(0);
        self.cut = whole.split_off(whole.len() - cut);
        self.parser.advance(&mut self.kept, &whole);
        take(&mut self.kept.shown)
    }

    // What switches off, at the output's end, what the app left on (see the
    // top of this file). An unfinished character or code is dropped.
    pub fn finish(self) -> String {
        let mut end = String::new();
        for mode in self.kept.modes {
            let off = if ON.contains(&mode) { 'h' } else { 'l' };
            let _ = write!(end, "\x1b[?{mode}{off}");
        }
        end.extend(self.kept.off);
        end
    }
}

// What passed, and what it left on.
#[derive(Default)]
struct Kept {
    asks: bool,
    shown: String,
    // A string that an ESC ended, until the \ that makes it whole.
    held: String,
    modes: BTreeSet<u16>,
    // The codes that switch off whatever else the app used.
    off: BTreeSet<&'static str>,
}

impl Perform for Kept {
    fn print(&mut self, c: char) {
        self.held.clear();
        if !c.is_control() {
            self.shown.push(c);
        }
    }

    fn execute(&mut self, byte: u8) {
        self.held.clear();
        // 0x05 asks for the terminal's own text (answerback).
        if matches!(byte, 0x07..=0x0f) || byte == 0x05 && self.asks {
            self.shown.push(byte.into());
        }
    }

    // A device control string: only one that asks what the terminal can do
    // (`+q`) or has set (`$q`), up to a limit, and none that holds a control
    // character. DEL and most bytes from 0x80 on vte leaves out, so such a
    // string passes without them.
    fn hook(&mut self, _: &Params, inter: &[u8], ignore: bool, action: char) {
        self.held.clear();
        if let ([sign @ (b'+' | b'$')], 'q', false, true) = (inter, action, ignore, self.asks) {
            self.held = format!("\x1bP{}q", char::from(*sign));
        }
    }

    fn put(&mut self, byte: u8) {
        if !matches!(byte, b' '..=b'~') || self.held.len() >= STRING {
            self.held.clear();
        } else if !self.held.is_empty() {
            self.held.push(byte.into());
        }
    }

    fn esc_dispatch(&mut self, inter: &[u8], ignore: bool, byte: u8) {
        let held = take(&mut self.held);
        match (inter, byte) {
            _ if ignore => return,
            ([], b'\\') if !held.is_empty() => self.shown.push_str(&held),
            // The cursor, the keypad, tabs, single shifts, a full reset.
            ([], b'7' | b'8' | b'=' | b'>' | b'D' | b'E' | b'H' | b'M' | b'N' | b'O' | b'c') => {}
            // Character sets, and lines of double width or height.
            ([b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/'], _) | ([b'#'], b'3'..=b'8') => {}
            // What the terminal is.
            ([], b'Z') if self.asks => {}
            _ => return,
        }
        self.shown.push('\x1b');
        let code = inter.iter().chain([&byte]);
        self.shown.extend(code.map(|b| char::from(*b)));
    }

    fn csi_dispatch(&mut self, params: &Params, inter: &[u8], ignore: bool, action: char) {
        self.held.clear();
        if ignore {
            return;
        }
        let one = |p: &[u16]| p.iter().map(u16::to_string).collect::<Vec<_>>().join(":");
        let mut numbers = params.iter().map(one).collect::<Vec<_>>().join(";");
        // vte names a 0 where there is no number, and a terminal reads none
        // as 0, but for a few codes that mean something else with a number.
        if numbers == "0" {
            numbers.clear();
        }
        if numbers.len() >= PARAMETERS {
            return;
        }
        let each = || params.iter().flatten().copied();
        let (first, asks) = (each().next().unwrap_or(0), self.asks);
        match (inter, action) {
            // Its state and the cursor's place, what it is, a mode, its
            // version, its keyboard modes, and sizes; never its title (21).
            (b"" | b"?", 'n') | (b"" | b">" | b"=", 'c') if asks => {}
            (b"$" | b"?$", 'p') | (b">", 'q') | (b"?", 'u') if asks => {}
            (b"", 't') if asks && matches!(first, 14 | 16 | 18 | 19) => {}
            // The cursor, editing, scrolling, tabs, margins.
            (b"", '@'..='M' | 'P' | 'S' | 'T' | 'X' | 'Z' | '`' | 'a' | 'b') => {}
            (b"", 'd'..='g' | 'r' | 's' | 'u') => {}
            // The plain modes: insert mode, and tmux's and screen's bright
            // cursor, which `l` switches on. A code that names any other is
            // dropped whole: 2 locks the keyboard, 12 has the terminal show
            // what is typed, a password too, and 20 has Enter send a line feed
            // as well, which may answer the next question. 3 shows control
            // characters on Linux's console, and 8 turns text around, where
            // terminals differ in which of its states is the usual one.
            (b"", 'h' | 'l') if each().all(|m| matches!(m, 4 | 34)) => {
                let off = |m| if m == 4 { "\x1b[4l" } else { "\x1b[34h" };
                self.off.extend(each().map(off));
            }
            (b"", 'm') => self.off.extend(["\x1b[0m"]),
            // The window's size, and the stack of titles.
            (b"", 't') if matches!(first, 8 | 22 | 23) => {}
            // Erasing, the cursor's shape, a reset.
            (b"?", 'J' | 'K') | (b" ", 'q') | (b"!", 'p') => {}
            // A code that names any other mode is dropped whole.
            (b"?", 'h' | 'l')
                if each().all(|m| {
                    MODES.contains(&m) || (asks || action == 'l') && REPORTS.contains(&m)
                }) =>
            {
                for mode in each().filter(|m| !STAY.contains(m)) {
                    if (action == 'h') == ON.contains(&mode) {
                        self.modes.remove(&mode);
                    } else {
                        self.modes.insert(mode);
                    }
                }
            }
            // Which keys send what, only while the app gets them: the shell's
            // Ctrl-C may end nothing with either of these. xterm's way, for
            // most keys (4) alone, as `ESC[>4m` sets no other back, and with 7
            // Enter may end no line in the shell any more; and kitty's modes:
            // set, one more, some fewer.
            (b">", 'm') if asks && first == 4 => self.off.extend(["\x1b[>4m"]),
            (b"<" | b"=" | b">", 'u') if asks => self.off.extend([KEYBOARDS]),
            _ => return,
        }
        // A private marker stands before the numbers, all else after them.
        let inter = String::from_utf8_lossy(inter);
        let (mark, after) = inter.split_at(inter.starts_with(['<', '=', '>', '?']).into());
        let _ = write!(self.shown, "\x1b[{mark}{numbers}{after}{action}");
    }

    fn osc_dispatch(&mut self, parts: &[&[u8]], bell: bool) {
        self.held.clear();
        let Ok(text) = String::from_utf8(parts.join(&b';')) else {
            return;
        };
        if parts.len() >= PARTS || text.len() >= STRING || text.contains(char::is_control) {
            return;
        }
        // The number as programs write it: no sign, no zero before it.
        let number = text.split(';').next().unwrap_or_default();
        let known = number.parse::<u16>().ok();
        match known.filter(|n| n.to_string() == number) {
            // Titles, prompt marks, links.
            Some(0..=2 | 133) => {}
            Some(8) => self.off.extend(["\x1b]8;;\x1b\\"]),
            // Colours; a ? asks for one.
            Some(4 | 10..=19 | 104 | 110..=119) if self.asks || !text.contains('?') => {}
            _ => return,
        }
        // Only a BEL ends it here. After an ESC, a \ does (esc_dispatch).
        let whole = format!("\x1b]{text}");
        if bell {
            self.shown.push_str(&whole);
            self.shown.push('\x07');
        } else {
            self.held = whole;
        }
    }
}

// The person's terminal, where the app is to have one of SAM's own beside it
// (see the top of this file): SAM's input, where that and `output`, to which the
// app's goes, are the same terminal, and SAM is in front there. SAM's output need
// only be a terminal: it is `output` itself or, with --json, holds SAM's reply
// alone, and nothing of the app's.
pub fn person(output: &OwnedFd) -> io::Result<Option<File>> {
    let person = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let same = number(&person) != 0 && number(&person) == number(output);
    let relay = same && io::stdout().is_terminal() && front(&person);
    Ok(relay.then_some(person))
}

// A terminal's own number, which it has also as /dev/tty; 0 for all else.
fn number(of: &impl AsRawFd) -> libc::c_uint {
    let mut number = 0;
    // SAFETY: TIOCGDEV writes one number.
    unsafe { libc::ioctl(of.as_raw_fd(), libc::TIOCGDEV, &mut number) };
    number
}

// Which place `to` is, where SAM takes what goes there: a terminal by its
// number, any other by its device and inode. None for a file or a pipe.
fn taken(to: &OwnedFd) -> io::Result<Option<(u64, u64)>> {
    let m = File::from(to.try_clone()?).metadata()?;
    let direct = m.is_file() || m.file_type().is_fifo();
    Ok((!direct).then(|| match number(to) {
        0 => (m.dev(), m.ino()),
        n => (0, n.into()),
    }))
}

// Whether SAM may read and set the terminal `person`: its group is the one in
// front, or the terminal is not SAM's controlling one, where the kernel
// knows no front.
fn front(person: &File) -> bool {
    // SAFETY: both take and return plain numbers.
    let (front, own) = unsafe { (libc::tcgetpgrp(person.as_raw_fd()), libc::getpgrp()) };
    front < 0 || front == own
}

// The person's terminal, as it `was`, and SAM's side of its own (see the top
// of this file). `changed` holds a byte once the person's may have another
// size, or be SAM's again.
struct Relay {
    person: File,
    was: Termios,
    own: File,
    changed: PipeReader,
}

// The writing end of the last relay's `changed`, which SAM never closes, as
// a handler on another thread may be about to write to it.
static CHANGED: AtomicI32 = AtomicI32::new(-1);

extern "C" fn changed(_: libc::c_int) {
    run::put(CHANGED.load(SeqCst), 1);
}

impl Relay {
    // A new terminal of SAM's beside `person`, and the app's side of it.
    fn new(person: File) -> io::Result<(Arc<Relay>, OwnedFd)> {
        let mut both = File::options();
        both.read(true).write(true);
        both.custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK);
        let (own, (changed, write)) = (both.open("/dev/ptmx")?, io::pipe()?);
        let how = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let was = termios::tcgetattr(&person)?;
        let _ = unlockpt(&own);
        let app = ioctl_tiocgptpeer(&own, how)?;
        let _ = termios::tcsetattr(&app, Now, &was);
        CHANGED.store(write.into_raw_fd(), SeqCst);
        let relay = Relay {
            person,
            was,
            own,
            changed,
        };
        relay.sizes();
        Ok((Arc::new(relay), app))
    }

    // Gives SAM's terminal the size of the person's; where that is another
    // one, the kernel tells the app. A terminal that is gone has none, and
    // the app, which is about to save, keeps its last.
    fn sizes(&self) {
        if let Ok(size) = termios::tcgetwinsize(&self.person) {
            let _ = termios::tcsetwinsize(&self.own, size);
        }
    }

    // Where SAM is in front, makes the person's terminal raw and copies its
    // size; says whether it is. A read there never waits (VMIN).
    fn takes(&self) -> bool {
        let front = front(&self.person);
        if front {
            let mut raw = self.was.clone();
            raw.make_raw();
            raw.special_codes[SpecialCodeIndex::VMIN] = 0;
            let _ = termios::tcsetattr(&self.person, Now, &raw);
            self.sizes();
        }
        front
    }

    // Hands the app what is typed while SAM is in front, until the box has
    // ended; no key is read before the app's terminal has taken the last.
    // While it has not, or SAM is behind, SAM looks again 20 times a second.
    fn types(&self, box_ended: &PipeReader) {
        let (mut typed, mut bytes, mut wait) = (Vec::new(), [0; 4096], 0);
        loop {
            let person = if wait < 0 {
                self.person.as_raw_fd()
            } else {
                -1
            };
            let [over, changed, key] = ready(
                [box_ended.as_raw_fd(), self.changed.as_raw_fd(), person],
                wait,
            );
            if over {
                return;
            }
            if changed {
                let _ = (&self.changed).read(&mut bytes);
            }
            let front = self.takes();
            if key && front {
                match (&self.person).read(&mut bytes) {
                    Ok(n @ 1..) => typed.extend(&bytes[..n]),
                    // Another program read it first.
                    _ if self.person.is_terminal() => {}
                    // The terminal is gone.
                    _ => return run::asked(libc::SIGHUP),
                }
            }
            if let Ok(n) = (&self.own).write(&typed) {
                typed.drain(..n);
            }
            wait = if front && typed.is_empty() { -1 } else { 50 };
        }
    }

    // Reads and drops what the person's terminal still answers, until it has
    // said nothing for 150 ms, for CLOSING at most, and sets it back. The
    // clock measures both, as a signal may end any wait early.
    fn gives_back(&self) {
        let (begun, mut late) = (Instant::now(), [0; 4096]);
        let mut said = begun;
        while begun.elapsed() < CLOSING && said.elapsed() < Duration::from_millis(150) {
            if ready([self.person.as_raw_fd()], 10) == [true] {
                if !(&self.person).read(&mut late).is_ok_and(|n| n > 0) {
                    break;
                }
                said = Instant::now();
            }
        }
        let _ = termios::tcflush(&self.person, termios::QueueSelector::IFlush);
        let _ = termios::tcsetattr(&self.person, Now, &self.was);
    }
}

// The app's streams that SAM takes on their way, until the box has ended
// (ended()).
pub struct Streams {
    // Nothing is written here: its end says that the box has ended.
    over: PipeWriter,
    threads: Vec<JoinHandle<()>>,
    relay: Option<Arc<Relay>>,
    // What the signal of Ctrl-Z did before the app ran; none until it runs
    // (begins()).
    begun: Option<libc::sighandler_t>,
}

// Gives `command`, which starts the app's box, its three streams (see the
// top of this file), its output for `output` and its errors for `errors`, on
// a terminal of SAM's own beside `person`, if there is one; `log` gets what
// passes elsewhere. That terminal's threads are made here, where one that
// cannot be made still stops the start, and wait for the app (begins()). It
// returns also where a program beside the app writes what goes to `log` alone.
pub fn streams(
    command: &mut Command,
    person: Option<File>,
    output: OwnedFd,
    errors: OwnedFd,
    log: &Arc<Log>,
) -> io::Result<(Streams, OwnedFd)> {
    let same = taken(&errors)?.is_some() && taken(&errors)? == taken(&output)?;
    let (box_ended, over) = io::pipe()?;
    let mut threads = Vec::new();
    let mut way = |to: OwnedFd, own: Option<(Arc<Relay>, OwnedFd)>, keeps| {
        if taken(&to)?.is_none() {
            return io::Result::Ok(to);
        }
        let (to, ended, log) = (File::from(to), box_ended.try_clone()?, log.clone());
        let (app, write, relay) = match own {
            Some((relay, app)) => (relay.own.try_clone()?, app, Some(relay)),
            None => {
                let (app, write) = io::pipe()?;
                (File::from(OwnedFd::from(app)), write.into(), None)
            }
        };
        if let Some(relay) = relay.clone() {
            let ended = ended.try_clone()?;
            threads.push(thread::Builder::new().spawn(move || {
                thread::park();
                relay.types(&ended);
            })?);
        }
        threads.push(thread::Builder::new().spawn(move || {
            if relay.is_some() {
                thread::park();
            }
            show(app, &ended, &to, relay.as_deref(), &log, keeps);
        })?);
        Ok(write)
    };
    let own = person.map(Relay::new).transpose()?;
    let relay = own.as_ref().map(|own| own.0.clone());
    let output = way(output, own, true)?;
    if relay.is_some() {
        command.stdin(output.try_clone()?);
    } else if io::stdin().is_terminal() {
        command.stdin(Stdio::null());
    }
    let errors = match same {
        true => output.try_clone()?,
        false => way(errors, None, true)?,
    };
    command.stdout(output).stderr(errors);
    let nowhere = File::options().write(true).open("/dev/null")?;
    let to_log = way(nowhere.into(), None, false)?;
    let begun = None;
    let streams = Streams {
        over,
        threads,
        relay,
        begun,
    };
    Ok((streams, to_log))
}

impl Streams {
    // The app runs: from here on SAM holds the person's terminal for it, if
    // it has one of SAM's own. Each signal that would end or stop SAM with
    // that terminal raw, and that SAM can answer, does something else now:
    // SIGINT and SIGQUIT ask SAM to close, and SIGTSTP, which no key sends
    // on a raw terminal, does nothing until the app has ended.
    pub fn begins(&mut self) {
        let Some(relay) = &self.relay else { return };
        run::closes(&[libc::SIGINT, libc::SIGQUIT]);
        // SAFETY: the handler is async-signal-safe (run::put).
        let hears = |signal| unsafe { libc::signal(signal, changed as *const () as usize) };
        hears(libc::SIGWINCH);
        hears(libc::SIGCONT);
        self.begun = Some(hears(libc::SIGTSTP));
        relay.takes();
        self.threads.iter().for_each(|t| t.thread().unpark());
    }

    // Waits, once the box has ended, until the terminals show all the app
    // printed, and gives the person's back. One that stands still, as after
    // Ctrl-S, SAM waits for, as the app would without SAM; but once SAM is
    // asked to close (`closing`), for CLOSING at most.
    pub fn ended(self, closing: impl Fn() -> bool) {
        drop(self.over);
        self.threads.iter().for_each(|t| t.thread().unpark());
        let mut until = None;
        while !self.threads.iter().all(JoinHandle::is_finished) {
            if closing() && Instant::now() > *until.get_or_insert(Instant::now() + CLOSING) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if let (Some(relay), Some(stops)) = (self.relay, self.begun) {
            if front(&relay.person) {
                relay.gives_back();
            }
            // SAM may still wait for the desktop's question (portal.rs).
            // SAFETY: `stops` is what the signal did before.
            unsafe { libc::signal(libc::SIGTSTP, stops) };
        }
    }
}

// Hands `to` what comes from `app`, a pipe or, with a `relay`, SAM's own
// terminal: where `to` is a terminal, what the filter lets through, else all
// of it unchanged; and without a `relay` its text to `log`, which `keeps` the
// end of it either way, in memory (Log::keep), but not of what another
// program than the app says. It goes on up to the end, or, once `box_ended`
// ends, up to what `app` holds then, or 64 KiB where that is less, as a
// terminal does not say all it holds. The app may have handed its output to a
// program outside the box, which could hold it open, and fill it, for ever.
fn show(
    mut app: File,
    box_ended: &PipeReader,
    to: &File,
    relay: Option<&Relay>,
    log: &Log,
    keeps: bool,
) {
    let terminal = to.is_terminal();
    let (mut filter, mut bytes) = (Filter::default(), [0; 8192]);
    let (mut left, mut line) = (None, Vec::new());
    loop {
        let wait = if left.is_none() { -1 } else { 0 };
        match (left, ready([app.as_raw_fd(), box_ended.as_raw_fd()], wait)) {
            (None, [_, true]) => {
                let held = rustix::io::ioctl_fionread(&app).unwrap_or(0);
                left = Some((held as usize).max(65536));
                continue;
            }
            // A signal came, and nothing else.
            (None, [false, _]) => continue,
            // Somebody else read what was left.
            (Some(_), [false, _]) => break,
            _ => {}
        }
        let most = left.unwrap_or(bytes.len()).min(bytes.len());
        match app.read(&mut bytes[..most]) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Ok(0) | Err(_) => break,
            Ok(n) => {
                left = left.map(|l| l - n);
                if keeps {
                    log.keep(&bytes[..n]);
                }
                if relay.is_none() {
                    log.add(&mut line, &bytes[..n]);
                }
                if terminal {
                    filter.asks(relay.is_some_and(|r| front(&r.person)));
                    write_all(to, filter.filter(&bytes[..n]).as_bytes());
                } else if !write_all(to, &bytes[..n]) {
                    // Whoever read a socket is gone: the app hears of it, by
                    // SIGPIPE, as it would without SAM.
                    break;
                }
            }
        }
    }
    // The last line may have no end.
    if !line.is_empty() {
        log.line("app", &line);
    }
    write_all(to, filter.finish().as_bytes());
}

// Writes `bytes` to `to`, also where another program has set it not to wait,
// and says whether its reader may still be there. What `to` does not take for
// any other reason is lost, as on a terminal that is gone or a device that is
// full, and the app runs on.
fn write_all(mut to: &File, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(n @ 1..) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // poll can call a terminal ready that then takes nothing.
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            failed => return !failed.is_err_and(|e| e.kind() == ErrorKind::BrokenPipe),
        }
    }
    true
}

// Waits up to `wait` milliseconds, for ever with -1, until one of these
// descriptors holds something or has ended, and says which do; none after a
// signal. One that is -1 never does.
pub fn ready<const N: usize>(of: [RawFd; N], wait: i32) -> [bool; N] {
    let mut asked = of.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: poll reads and writes the entries of `asked` alone.
    unsafe { libc::poll(asked.as_mut_ptr(), N as libc::nfds_t, wait) };
    asked.map(|a| a.revents != 0)
}
