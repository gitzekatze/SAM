#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The log SAM keeps of each start: what goes in, as what and up to which
// limits, who may read it, and that it goes with the app; and that a place
// that takes no log, or not all of it, changes nothing for the app. These
// tests run Bubblewrap, so they run in CI only, never on a desktop. What an
// app shows on SAM's own terminal, which goes in no log, is in terminal.rs.

mod common;

use std::collections::BTreeMap;
use std::io;
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::process::{Command, Stdio};

// The shell's `script` shows what log.toml says under `name`, in a fresh home
// and a mount namespace of its own, where "$0" is SAM and the apps "log" and
// "menu", which may have sound and use X11, run a shell. Its output and
// errors are one socket, as a desktop hands an app of its menu the journal's.
fn shows(name: &str, script: &str) {
    let (_, host) = common::host(name);
    common::shell(&host, "log", "format = 1");
    common::shell(
        &host,
        "menu",
        "format = 1\ndesktop = { sound = true, x11 = true }",
    );
    let (here, there) = UnixStream::pair().unwrap();
    let there = OwnedFd::from(there);
    // The test's own ends of the socket close with the command.
    let mut child = Command::new("/usr/bin/unshare")
        .args(["-Urm", "/bin/sh", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sam-jail"))
        .current_dir(host.home())
        .env("HOME", host.home())
        .env("XDG_RUNTIME_DIR", host.runtime())
        .stdin(Stdio::null())
        .stderr(there.try_clone().unwrap())
        .stdout(there)
        .spawn()
        .unwrap();
    let shown = io::read_to_string(here).unwrap();
    child.wait().unwrap();
    let all: BTreeMap<String, String> = toml::from_str(include_str!("log.toml")).unwrap();
    assert_eq!(shown.replace(&"a".repeat(3_000_000), "{many}"), all[name]);
}

// Whoever reads the output gets all of it unchanged, the log its text alone,
// and the app finds no log in its box. A file or a pipe the person chose is
// no matter of the log's, but the output beside it is, also where it goes
// nowhere; the starts 4 and 5 run at once. The sixth prints more than one log
// holds, in one line: SAM's own last lines have their room, and that log ends
// the first. The person keeps ~/.local/state elsewhere. Then, what SAM tells
// of an app without an X11 display and without sound, a line each, is in its
// log too; and so is why an app failed, which SAM says once, and not where
// the app's output goes to a pipe. At last, where the app has no start
// program, and where the kernel lets Bubblewrap make no box, SAM says one
// sentence of its own.
#[test]
fn a_start_keeps_a_short_private_log_in_plain_text() {
    let script = r#"umask 0; mkdir disk; ln -s ../disk .local/state; l=.local/state/sam-core/logs/log
        "$0" run log -- -c 'printf "a\tb\033[31mc\033]52;c;eA==\007\177\302\205\342\200\256d"
            printf "\302\240e\342\200\214f\342\200\215g\342\200\250\343\205\244he\314\201\r\n"
            ls -A ~/.local/state; printf "last\n" >&2; exit 5'
        stat -c %a $l/../.. $l $l/1.log
        set -- run log -- -c 'echo out; echo err >&2'
        "$0" "$@" 2>&1 >file | cat >pipe
        "$0" "$@" 2>>file >/dev/null
        "$0" "$@" >/dev/null 2>&1 & "$0" "$@" >/dev/null 2>&1; wait
        head file pipe $l/*
        "$0" run log -- -c 'head -c 3000000 /dev/zero | tr "\0" a'
        wc -c <$l/1.log; wc -L <$l/1.log; tail -n 2 $l/1.log; ls $l
        DISPLAY= "$0" run menu 2>&1 | cat - $l/../menu/1.log | cut -c-58
        set -- run log -- -c 'echo "cannot open display:" >&2; exit 134'
        "$0" "$@"; cat $l/1.log; "$0" "$@" 2>&1 | cat
        rm .local/share/sam-core/apps/log/app/AppRun; "$0" "$@" 2>&1 | grep SAM
        echo 0 >/proc/sys/user/max_user_namespaces; "$0" "$@" 2>&1 | grep SAM"#;
    shows("log", script);
}

// The disk is full or read-only, or SAM may write no large file, which would
// end it: the app runs to its end all the same, and all it prints passes. An
// app whose output nothing takes prints on to its own end too. Four lines of
// bytes that are no text, the first 260,000, leave room in its log, and the
// zeros after them, none of which it holds, fill it; that takes no long time.
#[test]
fn a_place_that_takes_no_log_changes_nothing_for_the_app() {
    let script = r#"cd .local; mkdir state
        set -- run log -- -c 'head -c 3000000 /dev/zero | tr "\0" a; exit 7'
        for how in size=64k ro; do
            mount -t tmpfs -o $how none state; "$0" "$@"; echo $?; umount state
        done
        timeout 10 "$0" run log >/dev/full -- -c 'head -c 260000 /dev/zero | tr "\0" "\200"
            head -c 3000000 /dev/zero; echo; exit 5'
        echo $?; ulimit -f 200; "$0" "$@"; echo $?"#;
    shows("log-harms", script);
}

// Where SAM cannot remove the logs, here behind a link, the app stays too, so
// that the remove can be asked for again; and no start of an app that is gone
// makes a log.
#[test]
fn the_logs_go_with_the_app() {
    let script = r#"l=.local/state/sam-core/logs; a=.local/share/sam-core/apps
        "$0" run log; mv $l/log moved; ln -s ~/moved $l/log
        "$0" remove log --yes 2>/dev/null || ls moved $a
        rm $l/log; mv moved $l/log
        "$0" remove log --yes; "$0" run log 2>/dev/null || ls $l $a"#;
    shows("log-removed", script);
}
