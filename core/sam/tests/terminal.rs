// A test: a panic is a failed test.
#![allow(clippy::unwrap_used)]

// What an app prints on a terminal: SAM's filter, held against the tables in
// terminal.toml and against the model of a terminal the attack cases use, and
// the way to the terminal. Only the last test starts a box.

mod common;

use sam::terminal::{ready, streams, Filter, Streams};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[path = "../../tests/noise.rs"]
mod noise;
#[path = "../../tests/terminal_model.rs"]
mod terminal_model;

// What a terminal gets of `pieces`, and what the filter adds at the end.
// `asks` says whether SAM reads what the terminal answers.
fn asked(asks: bool, pieces: &[&[u8]]) -> [String; 2] {
    let mut filter = Filter::default();
    filter.asks(asks);
    let shown = pieces.iter().map(|p| filter.filter(p)).collect();
    [shown, filter.finish()]
}

// The tables in terminal.toml, each output whole and cut in two at every
// place, and with it what switches off at the end what it left on.
#[test]
fn the_filter_shows_what_the_tables_say_wherever_the_output_is_cut() {
    let tables: BTreeMap<String, BTreeMap<String, String>> =
        toml::from_str(include_str!("terminal.toml")).unwrap();
    for (asks, table) in [(false, "shown"), (true, "asked")] {
        for (output, shown) in tables[table].iter().chain(&tables["either"]) {
            let whole = asked(asks, &[output.as_bytes()]);
            assert_eq!(&whole.concat(), shown, "{output:?}");
            for cut in 0..=output.len() {
                let (a, b) = output.as_bytes().split_at(cut);
                assert_eq!(asked(asks, &[a, b]), whole, "{output:?} cut at {cut}");
            }
        }
    }
    // vte 0.15.0 loses the `a` where it gets these pieces as they are.
    let bytes = asked(false, &[b"\xc3", b"\xa9a\xc3\xa9\x9b\xff\xe2\x82"]);
    assert_eq!(bytes, ["éaé\u{fffd}", ""]);
    // However many keyboard modes the app stacked, the same code empties the
    // stack: the deepest holds 4,096, Alacritty's.
    let stacked = |many| asked(true, &[&b"\x1b[>31u".repeat(many)])[1].clone();
    assert_eq!(stacked(5000), stacked(1));
    // Nor does a request pass that ends only once SAM no longer reads what
    // the terminal answers.
    let mut filter = Filter::default();
    filter.asks(true);
    filter.filter(b"\x1b]11;?\x1b");
    filter.asks(false);
    assert_eq!(filter.filter(b"\\"), "");
}

// A string or a sequence passes up to its limit, and is dropped whole, never
// cut, beyond it.
#[test]
fn what_is_too_long_is_dropped_whole() {
    let title = |long: usize| format!("\x1b]0;{}\x07", "a".repeat(long - 2));
    let parts = |many: usize| format!("\x1b]0{}\x07", ";a".repeat(many - 1));
    let colour = |last| format!("\x1b[{}{last}m", "1;".repeat(31));
    for code in [title(4095), parts(15), colour("1")] {
        assert_eq!(asked(false, &[code.as_bytes()])[0], code);
    }
    let long = [title(4096), title(9000), parts(16), parts(40)];
    for code in long.iter().chain(&["11", "1;1"].map(colour)) {
        assert_eq!(asked(false, &[code.as_bytes(), b"."])[0], ".", "{code:?}");
    }
}

// Random output, in the pieces it came in: nothing of it reaches past the
// terminal, what is shown holds whole codes that pass and nothing else, as
// the filter lets all of it through once more unchanged, and how it was cut
// changes nothing, where SAM reads the terminal's answers and where not.
// Unfiltered, much of it does reach past.
#[test]
fn random_output_never_reaches_past_the_terminal() {
    let mut pieces = Vec::new();
    noise::each(5, 20_000, |_, piece| pieces.push(piece.to_vec()));
    let pieces: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
    let whole = pieces.concat();
    for asks in [false, true] {
        let all = asked(asks, &pieces);
        let past = |bytes| terminal_model::reaching_past(bytes, asks);
        assert_eq!(past(all[0].as_bytes()), [""; 0]);
        assert!(past(&whole).len() > 5);
        assert!(asked(asks, &[all[0].as_bytes()])[0] == all[0]);
        assert!(asked(asks, &[&whole]) == all);
    }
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
    let log = Default::default();
    let (streams, _) = streams(command.args(["-c", script]), None, output, errors, &log).unwrap();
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

// Once the app has ended and the person has their terminal back, Ctrl-Z does
// what it did before the app ran, here nothing, as under some programs that
// start others. SAM may go on after that, until the desktop's question about a
// file that the app opened is answered.
#[test]
fn ctrl_z_does_what_it_did_once_the_app_has_ended() {
    let (_screen, terminal) = terminal();
    let [person, output, errors] = [(); 3].map(|()| terminal.try_clone().unwrap());
    let (mut command, log) = (Command::new("true"), Default::default());
    let own = streams(&mut command, Some(person.into()), output, errors, &log);
    let (mut own, _) = own.unwrap();
    // SAFETY: it hands the signal to no code, and gives what had it before.
    let stop = |does| unsafe { libc::signal(libc::SIGTSTP, does) };
    stop(libc::SIG_IGN);
    own.begins();
    own.ended(|| false);
    assert_eq!(stop(libc::SIG_DFL), libc::SIG_IGN);
}

// An app that turns the terminal's focus reports on, asks it something and
// reads a line, says its terminal's size when that changes, keeps it when
// that is gone, and ends with a code of its own for each signal.
const APP: &str = r"trap 'stty size >closed; exit 41' HUP; trap 'exit 42' INT; trap 'exit 43' TERM
    trap 'stty size' WINCH; printf '\033[?1004h\033[6nready'; read -r line; echo got $line
    while :; do sleep 0.1; done";

// The person's shell. It starts the app with SAM ($0), goes on with it where
// SAM was stopped, with the terminal set back meanwhile, and says how it
// ended, if the terminal is as it was, and how much waits there to be read.
// Then it starts an app whose start program ends before what it left running
// there; and at last SAM in the background, where it says nothing if SAM is
// stopped for touching the terminal, and all that the logs hold of any app:
// what this last one said, and nothing shown on SAM's own terminal.
const SHELL: &str = r#"set -m; was=$(stty -g); "$0" run term -- -c "$1"; code=$?
    [ $code = 147 ] && stty "$was" && { fg; code=$?; }
    [ "$(stty -g)" = "$was" ] && echo "ended $code, $(cat | wc -c) left"
    "$0" run term -- -c '(sleep 1; echo lives on) &'
    "$0" run term -- -c 'echo behind; exit 5' & wait $!
    echo "ended $?, logged $(grep -h app: ~/.local/state/sam-jail/logs/term/* | sort -u).""#;

// Reads on until `screen` has shown `mark`.
fn until(screen: &File, shown: &mut String, mark: &str) {
    while !shown.contains(mark) {
        more(screen, shown, mark);
    }
}

// Reads once what `screen` shows, on the way to `mark`.
fn more(mut screen: &File, shown: &mut String, mark: &str) {
    let mut bytes = [0; 4096];
    let n = screen.read(&mut bytes).unwrap_or(0);
    assert!(n > 0, "never {mark:?}: {shown:?}");
    *shown += &String::from_utf8_lossy(&bytes[..n]);
}

// On a terminal of SAM's own, what is typed, Ctrl-C and a new size reach the
// app, and what it asks passes. However SAM ends, by the app's end, asked to
// stop or stopped and continued before, or by a signal to its whole process
// group, Bubblewrap too, the app has its time, the person's terminal is as
// it was, the focus reports are off, and answers that come late do not wait
// there for the shell, whatever signal SAM gets meanwhile. Where the
// terminal is gone, the app hears of it, with its size as it was, and the
// start ends. What a start program leaves running on SAM's terminal lives
// on, as SAM's helper, not that program, leads the session there. This test
// runs Bubblewrap, so it runs in CI only, never on a desktop.
#[test]
fn a_terminal_of_sams_own_gives_yours_back_however_the_start_ends() {
    let (_, host) = common::host("terminal");
    let folder = common::shell(&host, "term", "format = 1");
    // Those that stop or ask to stop end by Ctrl-C.
    let ways = "closed 0 TSTP 42 STOP 42 TERM 43 INT 43 QUIT 43 HUP 41";
    let ways: Vec<_> = ways.split(' ').collect();
    let (mut ways, mut again): (Vec<_>, _) = (ways.chunks(2).rev().collect(), 0);
    while let Some(way) = ways.pop() {
        let (mut screen, terminal) = self::terminal();
        let at = screen.as_raw_fd();
        // SAFETY: it reads four numbers, as a terminal's size has.
        let size = |rows: u16| unsafe { libc::ioctl(at, libc::TIOCSWINSZ, &[rows, 100, 0, 0]) };
        let side = || terminal.try_clone().unwrap();
        // A start that hangs loses its shell and its terminal, and `until`
        // fails.
        let mut shell = common::command("timeout", host.home(), &host);
        shell.args(["-s", "KILL", "90", "setsid", "-c", "/bin/sh", "-c", SHELL]);
        // SAM's program lies beside its helper.
        shell.args([common::INSIDE.trim_end_matches("-inside"), APP]);
        shell.stdin(side()).stdout(side()).stderr(side());
        let mut child = shell.spawn().unwrap();
        drop((shell, terminal));
        let mut shown = String::new();
        until(&screen, &mut shown, "\x1b[?1004h\x1b[6nready");
        screen.write_all(b"hello\r").unwrap();
        until(&screen, &mut shown, "got hello");
        // The start's folder, which has SAM's number for its name.
        let starts = fs::read_dir(host.runtime().join("sam-jail/term"));
        let start = starts.unwrap().next().unwrap().unwrap().path();
        let sh = |line: &str| {
            let mut sh = Command::new("timeout");
            sh.args(["30", "/bin/sh", "-c", line]);
            assert!(sh.arg(&start).arg(way[0]).status().unwrap().success());
        };
        sh("case $1 in *ST*P) kill -$1 -${0##*/}; esac");
        size(30);
        until(&screen, &mut shown, "30 100");
        let mut last = Instant::now();
        match way[0] {
            "closed" => {
                drop(screen);
                sh("while [ -e $0 ]; do sleep 0.1; done");
                let closed = fs::read_to_string(folder.join("home/closed"));
                assert_eq!(closed.unwrap(), "30 100\n");
                child.wait().unwrap();
                continue;
            }
            "TSTP" | "STOP" => screen.write_all(b"\x03").unwrap(),
            _ => sh("kill -$1 -${0##*/}"),
        }
        // The terminal answers all the time, from before the app's end until 20
        // answers after it. With each of those comes a new size, which sends
        // SAM a signal, so that some come while SAM reads answers. SAM takes a
        // silence of 150 ms for their end, and waits a second at most: where
        // the machine held this test up for 40 ms, also between the signal and
        // the first answer, SAM may have stopped rightly.
        let off = "\x1b[?1004l";
        let (mut held, mut sizes) = (false, 31..51);
        loop {
            screen.write_all(b"\x1b[1;1R\r").unwrap();
            held |= last.elapsed() > Duration::from_millis(40);
            last = Instant::now();
            thread::sleep(Duration::from_millis(5));
            if ready([at], 0) == [true] {
                more(&screen, &mut shown, off);
            }
            if shown.contains(off) {
                let Some(rows) = sizes.next() else { break };
                size(rows);
            }
        }
        let left = if held { "" } else { "0 left" };
        let ended = format!("ended {}, {left}", way[1]);
        for mark in [&ended, "lives on", "ended 5, logged app: behind."] {
            until(&screen, &mut shown, mark);
        }
        child.wait().unwrap();
        // Then this way of ending is gone through once more.
        if held {
            again += 1;
            assert!(again < 20, "the machine holds the test up each time");
            ways.push(way);
        }
    }
}
