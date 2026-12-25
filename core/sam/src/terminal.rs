// What an app prints on a terminal: the filter it passes (Filter), and the
// way there (streams(), Streams).
//
// A terminal obeys the codes in what it shows, and some reach past it: they
// read or set the clipboard, show notifications, or make the terminal "type"
// text into the shell. So where the app's output or its errors go to a
// terminal, SAM takes them through a pipe of its own and shows what the
// filter lets through. A file or a pipe gets the app's bytes unchanged. The
// app never reads the terminal: where SAM's input is one, the app's is
// empty.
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
// Never a request the terminal answers, such as for its size or a colour, nor
// a mode in which it reports by itself, such as its focus: nothing reads the
// answer but the shell.
//
// At the output's end SAM switches off what the app left on of these: the
// private modes but those of STAY, what most keys send, colours and links
// (finish()). The rest stays as the app left it, such as character sets,
// margins, the cursor's shape, insert mode (`ESC[4h`), the keypad's mode
// (`ESC=`) and the terminal's own colours (OSC 4 and 10 to 19). And nothing
// is switched off where SAM ends first: Ctrl-C ends SAM at once, and a start
// that SAM was asked to close waits for a terminal that stands still for
// CLOSING at most.
//
// Two streams on the same terminal share one pipe and one filter, so that
// they keep their order, and neither can end a code the other began.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, PipeReader, PipeWriter, Read, Write as _};
use std::mem::take;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::{Command, Stdio};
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
// pictures (2026) and wide characters (2027). No other does, as some make
// the terminal report at once and from then on: the focus (1004), its colours
// (2031), whether its window can be seen (2033), its size (2048).
const MODES: [u16; 22] = [
    1, 5, 6, 7, 12, 25, 45, 47, 1000, 1002, 1003, 1005, 1006, 1007, 1015, 1016, 1047, 1048, 1049,
    2004, 2026, 2027,
];

// Those on when nobody touched them, wrapping and the cursor, and those SAM
// leaves as they are at the end: to switch 6 or 1048 off moves the cursor,
// and the others are on at first in some terminals.
const ON: [u16; 2] = [7, 25];
const STAY: [u16; 5] = [6, 12, 1007, 1048, 2027];

// How long a start that SAM was asked to close waits for a terminal that
// stands still.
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
        if self.kept.keyboards > 0 {
            let _ = write!(end, "\x1b[<{}u", self.kept.keyboards);
        }
        end.extend(self.kept.off);
        end
    }
}

// What passed, and what it left on.
#[derive(Default)]
struct Kept {
    shown: String,
    // A string that an ESC ended, until the \ that makes it whole.
    held: String,
    modes: BTreeSet<u16>,
    keyboards: u16,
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
        if let 0x07..=0x0f = byte {
            self.shown.push(byte.into());
        }
    }

    // A device control string: none passes.
    fn hook(&mut self, _: &Params, _: &[u8], _: bool, _: char) {
        self.held.clear();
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
        let first = each().next().unwrap_or(0);
        match (inter, action) {
            // The cursor, editing, scrolling, tabs, margins.
            (b"", '@'..='M' | 'P' | 'S' | 'T' | 'X' | 'Z' | '`' | 'a' | 'b') => {}
            (b"", 'd'..='h' | 'l' | 'r' | 's' | 'u') => {}
            (b"", 'm') => self.off.extend(["\x1b[0m"]),
            // The window's size, and the stack of titles.
            (b"", 't') if matches!(first, 8 | 22 | 23) => {}
            // Erasing, the cursor's shape, a reset.
            (b"?", 'J' | 'K') | (b" ", 'q') | (b"!", 'p') => {}
            // A code that names any other mode is dropped whole.
            (b"?", 'h' | 'l') if each().all(|m| MODES.contains(&m)) => {
                for mode in each().filter(|m| !STAY.contains(m)) {
                    if (action == 'h') == ON.contains(&mode) {
                        self.modes.remove(&mode);
                    } else {
                        self.modes.insert(mode);
                    }
                }
            }
            // Which keys send what: xterm's way (4 stands for most keys), and
            // kitty's keyboard modes: set, one more, some fewer.
            (b">", 'm') => self.off.extend(["\x1b[>4m"]),
            (b"=", 'u') => self.off.extend(["\x1b[=0u"]),
            (b">", 'u') => self.keyboards = 64.min(self.keyboards + 1),
            (b"<", 'u') => self.keyboards = self.keyboards.saturating_sub(first.max(1)),
            _ => return,
        }
        // A private marker stands before the numbers, all else after them.
        let inter = String::from_utf8_lossy(inter);
        let _ = match inter.starts_with(['<', '=', '>', '?']) {
            true => write!(self.shown, "\x1b[{inter}{numbers}{action}"),
            false => write!(self.shown, "\x1b[{numbers}{inter}{action}"),
        };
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
            Some(4 | 10..=19 | 104 | 110..=119) if !text.contains('?') => {}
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

// The app's streams on their way to a terminal, until the box has ended
// (ended()).
pub struct Streams {
    // Nothing is written here: its end says that the box has ended.
    over: PipeWriter,
    threads: Vec<JoinHandle<()>>,
}

// Gives `command`, which starts the app's box, its three streams (see the
// top of this file), its output for `output` and its errors for `errors`.
pub fn streams(command: &mut Command, output: OwnedFd, errors: OwnedFd) -> io::Result<Streams> {
    if io::stdin().is_terminal() {
        command.stdin(Stdio::null());
    }
    let (output, errors) = (File::from(output), File::from(errors));
    // A terminal's own number, which it has also as /dev/tty; 0 for all else.
    let number = |f: &File| {
        let mut number: libc::c_uint = 0;
        // SAFETY: TIOCGDEV writes one number.
        unsafe { libc::ioctl(f.as_raw_fd(), libc::TIOCGDEV, &mut number) };
        number
    };
    let same = number(&errors) != 0 && number(&output) == number(&errors);
    let (box_ended, over) = io::pipe()?;
    let mut threads = Vec::new();
    let mut way = |to: File| {
        if !to.is_terminal() {
            return io::Result::Ok(OwnedFd::from(to));
        }
        let ((app, write), box_ended) = (io::pipe()?, box_ended.try_clone()?);
        threads.push(thread::Builder::new().spawn(move || show(app, &box_ended, &to))?);
        Ok(write.into())
    };
    let errors = way(errors)?;
    let output = match same {
        true => errors.try_clone()?,
        false => way(output)?,
    };
    command.stdout(output).stderr(errors);
    Ok(Streams { over, threads })
}

impl Streams {
    // Waits, once the box has ended, until the terminals show all the app
    // printed. One that stands still, as after Ctrl-S, SAM waits for, as the
    // app would without SAM; but once SAM is asked to close (`closing`), for
    // CLOSING at most.
    pub fn ended(self, closing: impl Fn() -> bool) {
        drop(self.over);
        let mut until = None;
        while !self.threads.iter().all(JoinHandle::is_finished) {
            if closing() && Instant::now() > *until.get_or_insert(Instant::now() + CLOSING) {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

// Shows on the terminal `to` what the filter lets through of what comes from
// `app`: up to its end, or, once `box_ended` ends, up to what it holds then.
// The app may have handed its output to a program outside the box, which
// could hold it open, and fill it, for ever.
fn show(mut app: PipeReader, box_ended: &PipeReader, to: &File) {
    let (mut filter, mut bytes) = (Filter::default(), [0; 8192]);
    let mut left = None;
    loop {
        let wait = if left.is_none() { -1 } else { 0 };
        match (left, ready([&app, box_ended], wait)) {
            (None, [_, true]) => {
                let mut held = 0;
                // SAFETY: FIONREAD writes one int, how many bytes the pipe holds.
                unsafe { libc::ioctl(app.as_raw_fd(), libc::FIONREAD, &mut held) };
                left = Some(usize::try_from(held).unwrap_or(0));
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
            Ok(0) | Err(_) => break,
            Ok(n) => {
                left = left.map(|l| l - n);
                write_all(to, &filter.filter(&bytes[..n]));
            }
        }
    }
    write_all(to, &filter.finish());
}

// Writes `text` to the terminal `to`, also where another program has set it
// not to wait. Where it is gone, `text` is lost, and the app runs on.
fn write_all(mut to: &File, text: &str) {
    let mut bytes = text.as_bytes();
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(n @ 1..) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // poll can call a terminal ready that then takes nothing.
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            _ => return,
        }
    }
}

// Waits up to `wait` milliseconds, for ever with -1, until one of `pipes`
// holds something or has ended, and says which do; none after a signal.
fn ready(pipes: [&PipeReader; 2], wait: i32) -> [bool; 2] {
    let mut asked = pipes.map(|pipe| libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: poll reads and writes the two entries of `asked` alone, whose
    // descriptors stay open meanwhile, as `pipes` borrows them.
    unsafe { libc::poll(asked.as_mut_ptr(), 2, wait) };
    asked.map(|a| a.revents != 0)
}
