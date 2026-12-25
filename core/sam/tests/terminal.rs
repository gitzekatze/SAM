// A test: a panic is a failed test.
#![allow(clippy::unwrap_used)]

// What an app prints on a terminal: SAM's filter, held against today's SAM's
// filter and against the model of a terminal the attack cases use, and the
// way to the terminal. No test here starts a box.

use sam::terminal::{streams, Filter, Streams};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[path = "../../tests/noise.rs"]
mod noise;
#[path = "../../tests/terminal_model.rs"]
mod terminal_model;

// Today's filter, for as long as today's code is here: this and what
// compares with it goes with that code. The file's own tests run along.
#[path = "../../../crates/sam-core/src/terminal.rs"]
#[allow(dead_code)]
mod today;

// The one function that file takes from its library, for its own tests
// alone: the filter compared here never calls it.
mod util {
    pub fn is_hidden(c: char) -> bool {
        c.is_control() || "\u{200b}\u{202e}\u{2066}\u{feff}\u{e0041}".contains(c)
    }
}

// What a terminal gets of `pieces`, and what the filter adds at the end.
fn core(pieces: &[&[u8]]) -> [String; 2] {
    let mut filter = Filter::default();
    let shown = pieces.iter().map(|p| filter.filter(p)).collect();
    [shown, filter.finish()]
}

fn todays(output: &str) -> [String; 2] {
    let mut filter = today::Filter::for_pipe();
    let both = [filter.filter(output.as_bytes()), filter.finish()];
    both.map(|bytes| String::from_utf8(bytes).unwrap())
}

// The tables in terminal.toml, each output whole and cut in two at every
// place, and with it what switches off at the end what it left on.
#[test]
fn the_filter_shows_what_todays_does_wherever_the_output_is_cut() {
    let tables: BTreeMap<String, BTreeMap<String, String>> =
        toml::from_str(include_str!("terminal.toml")).unwrap();
    for (output, shown) in tables.values().flatten() {
        let whole = core(&[output.as_bytes()]);
        assert_eq!(&whole.concat(), shown, "{output:?}");
        for cut in 0..=output.len() {
            let (a, b) = output.as_bytes().split_at(cut);
            assert_eq!(core(&[a, b]), whole, "{output:?} cut at {cut}");
        }
        let same = tables["same"].contains_key(output);
        assert_eq!(todays(output) == whole, same, "{output:?}");
    }
    // vte 0.15.0 loses the `a` where it gets these pieces as they are.
    let bytes = core(&[b"\xc3", b"\xa9a\xc3\xa9\x9b\xff\xe2\x82"]);
    assert_eq!(bytes, ["éaé\u{fffd}", ""]);
}

// A string or a sequence passes up to its limit, and is dropped whole, never
// cut, beyond it.
#[test]
fn what_is_too_long_is_dropped_whole() {
    let title = |long: usize| format!("\x1b]0;{}\x07", "a".repeat(long - 2));
    let parts = |many: usize| format!("\x1b]0{}\x07", ";a".repeat(many - 1));
    let colour = |last| format!("\x1b[{}{last}m", "1;".repeat(31));
    for code in [title(4095), parts(15), colour("1")] {
        assert_eq!(core(&[code.as_bytes()])[0], code);
    }
    let long = [title(4096), title(9000), parts(16), parts(40)];
    for code in long.iter().chain(&["11", "1;1"].map(colour)) {
        assert_eq!(core(&[code.as_bytes(), b"."])[0], ".", "{code:?}");
    }
}

// Random output, in the pieces it came in: nothing of it reaches past the
// terminal, today's filter would let all of it through unchanged, and how it
// was cut changes nothing. Unfiltered, much of it does reach past.
#[test]
fn random_output_never_reaches_past_the_terminal() {
    let mut pieces = Vec::new();
    noise::each(5, 20_000, |_, piece| pieces.push(piece.to_vec()));
    let pieces: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
    let whole = pieces.concat();
    let all = core(&pieces);
    let past = |bytes| terminal_model::reaching_past(bytes, false);
    assert_eq!(past(all[0].as_bytes()), [""; 0]);
    assert!(past(&whole).len() > 5);
    assert!(todays(&all[0])[0] == all[0]);
    assert!(core(&[&whole]) == all);
}

// A pseudo-terminal: its screen, and the terminal, set not to wait, as
// another program may leave it. No program a test starts inherits either.
fn terminal() -> (File, OwnedFd) {
    let both = File::options().read(true).write(true).open("/dev/ptmx");
    let screen = both.unwrap();
    let how = libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let at = screen.as_raw_fd();
    // SAFETY: both take the open screen and a number; the second makes a new
    // descriptor, which nothing else owns.
    let terminal = unsafe {
        libc::unlockpt(at);
        OwnedFd::from_raw_fd(libc::ioctl(at, libc::TIOCGPTPEER, how))
    };
    (screen, terminal)
}

// All that `screen` shows, read from `after` on, once nothing holds its
// terminal any more; the last read fails then.
fn read(mut screen: File, after: u64) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(after));
        let mut shown = Vec::new();
        let _ = screen.read_to_end(&mut shown);
        shown
    })
}

// The shell has run `script`, its output and errors on their way to these
// two, and ended with `code`.
fn ran(script: &str, output: &OwnedFd, errors: &OwnedFd, code: i32) -> Streams {
    let mut command = Command::new("/bin/sh");
    let [output, errors] = [output, errors].map(|fd| fd.try_clone().unwrap());
    let streams = streams(command.args(["-c", script]), output, errors).unwrap();
    assert_eq!(command.status().unwrap().code(), Some(code));
    streams
}

// How long SAM waits, in milliseconds, once the app has ended.
fn waited(streams: Streams, closing: bool) -> u128 {
    let begun = Instant::now();
    streams.ended(|| closing);
    begun.elapsed().as_millis()
}

// More than a terminal nobody reads holds, and less than a pipe does, so the
// app ends and SAM is left with it.
const MANY: &str = r"head -c 40000 /dev/zero | tr '\0' a;";

// Output and errors on one terminal, which stands still for longer than a
// closing start would wait: they keep their order, a code one begins and the
// other ends is read as the one it is, and the last piece, without a line
// end, and what switches its colour off arrive too.
#[test]
fn a_slow_terminal_shows_everything_in_order() {
    let (screen, terminal) = terminal();
    let shown = read(screen, 3000);
    let script = r"for i in $(seq 500); do printf o$i; printf e$i >&2; done
        printf '\033]52;c;e'; printf 'A==\007' >&2; printf 'last\033[31m\342\202'";
    let slow = ran(&[MANY, script].concat(), &terminal, &terminal, 0);
    assert!(waited(slow, false) > 1500);
    drop(terminal);
    let order: String = (1..=500).map(|i| format!("o{i}e{i}")).collect();
    let all = "a".repeat(40_000) + &order + "last\x1b[31m\x1b[0m";
    assert!(shown.join().unwrap() == all.as_bytes());
}

// Once the app has ended, only a terminal that stands still holds SAM, and
// that no longer than a second once SAM is asked to close: neither a process
// that keeps the app's output open, nor a terminal that is gone, which holds
// no app either. And a file gets the output unchanged.
#[test]
fn nothing_holds_sam_once_the_app_has_ended() {
    let at = concat!(env!("CARGO_TARGET_TMPDIR"), "/output");
    let file = File::create(at).unwrap().into();
    let (screen, terminal) = self::terminal();
    let app = r"printf '\033]52;c;eA==\007\377|' | tee /dev/stderr; sleep 9 &";
    assert!(waited(ran(app, &file, &terminal, 0), false) < 5000);
    assert_eq!(fs::read(at).unwrap(), b"\x1b]52;c;eA==\x07\xff|");

    let stands = ran(MANY, &terminal, &terminal, 0);
    assert!((900..5000).contains(&waited(stands, true)));
    drop(terminal);
    let shown = read(screen, 0).join().unwrap();
    assert!(shown == ["\u{fffd}|", &"a".repeat(40_000)].concat().as_bytes());

    // Its window closes while the app runs.
    let (screen, terminal) = self::terminal();
    let window = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        drop(screen);
    });
    let app = "sleep 1; head -c 300000 /dev/zero && exit 7";
    assert!(waited(ran(app, &terminal, &terminal, 7), false) < 5000);
    window.join().unwrap();
}
