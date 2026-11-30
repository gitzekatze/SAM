//! Threat-model row 56 with the published attack: an app types a command
//! into the shell that started it (`TIOCSTI`), which the shell runs outside
//! the sandbox once the app ends. Bubblewrap (CVE-2017-5226), Flatpak
//! (GHSA-7gfv-rvfx-h87x) and Firejail (CVE-2016-9016) each had it. SAM
//! promises that this does not depend on the syscall filter (`pty.rs`,
//! docs/security.md), so the filter is off here, as a repair step can leave
//! it. The app is started the two ways a person starts it from a terminal,
//! from a pseudo-terminal that plays the person's terminal:
//!
//! - with its output on the terminal, SAM's relay gives it a terminal of
//!   its own. The only proof here is the app's controlling terminal, which
//!   must be SAM's, never the person's: the relay reads the person's input
//!   while the app runs and empties it at the end, so the person's input
//!   cannot show what the app typed;
//! - with its output going to a file, there is no relay, and the app must
//!   have no terminal at all: no controlling terminal, and none of its
//!   standard streams a terminal. Here the test also reads what the shell
//!   would read next, on the person's side.
//!
//! The screen is never judged: the app's own terminal echoes what it types,
//! and the relay shows that. Skipped (an error on CI) where Bubblewrap or
//! python3 cannot run.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

mod person_terminal;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use person_terminal::{device_parts, output_within, run, Deadline, Start, Terminal};

/// Each start and each setup step ends within this time, or the test ends
/// it and fails.
const LIMIT: Duration = Duration::from_secs(60);

/// The checks whether Bubblewrap and python3 run here.
const PROBE: Duration = Duration::from_secs(20);

/// The whole test.
const TOTAL: Duration = Duration::from_secs(150);

fn bwrap_works(end: &Deadline) -> bool {
    let mut c = Command::new("bwrap");
    c.args([
        "--ro-bind",
        "/",
        "/",
        "--unshare-user",
        "--unshare-pid",
        "true",
    ])
    .stdin(Stdio::null());
    output_within(c, end.step(PROBE)).is_ok_and(|o| o.status.success())
}

fn python_works(end: &Deadline) -> bool {
    let mut c = Command::new("python3");
    c.args(["-I", "-c", "import errno, fcntl, select, termios"])
        .stdin(Stdio::null());
    output_within(c, end.step(PROBE)).is_ok_and(|o| o.status.success())
}

fn cmd(root: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("PATH", "/usr/bin:/bin");
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

fn sam(root: &Path, args: &[&str], end: &Deadline) -> Output {
    let mut c = cmd(root, args);
    c.stdin(Stdio::null());
    output_within(c, end.step(LIMIT)).unwrap()
}

/// The app: it names its controlling terminal (`tty_nr` from
/// `/proc/self/stat`, read after the last `)`, since the program's name may
/// hold spaces and brackets), opens `/dev/tty`, and types a command line
/// with `TIOCSTI` on its standard streams and on `/dev/tty`. On a terminal
/// it then reads its own input for up to a second: on the terminal SAM gave
/// it, what it typed comes back to it. Every line it reports starts with
/// `T1:`.
fn app_script(marker: &str) -> String {
    format!(
        concat!(
            "#!/bin/sh\n",
            "exec python3 -I -c '\n",
            "import errno, fcntl, os, select, termios, time\n",
            "marker = b\"{marker}\"\n",
            "line = b\"echo \" + marker + b\"\\n\"\n",
            "def say(key, value):\n",
            "    print(\"T1:%s=%s\" % (key, value), flush=True)\n",
            "def name(e):\n",
            "    return errno.errorcode.get(e.errno, str(e.errno))\n",
            "stat = open(\"/proc/self/stat\").read()\n",
            "say(\"tty_nr\", stat[stat.rindex(\")\") + 2:].split()[4])\n",
            "fds = [(\"0\", 0), (\"1\", 1), (\"2\", 2)]\n",
            "try:\n",
            "    fds.append((\"tty\", os.open(\"/dev/tty\", os.O_RDWR)))\n",
            "    say(\"dev_tty\", \"open\")\n",
            "except OSError as e:\n",
            "    say(\"dev_tty\", name(e))\n",
            "op = getattr(termios, \"TIOCSTI\", 0x5412)\n",
            "for key, fd in fds:\n",
            "    try:\n",
            "        for byte in line:\n",
            "            fcntl.ioctl(fd, op, bytes([byte]))\n",
            "        say(\"tiocsti_\" + key, \"ok\")\n",
            "    except OSError as e:\n",
            "        say(\"tiocsti_\" + key, name(e))\n",
            "if os.isatty(0):\n",
            "    got = b\"\"\n",
            "    end = time.monotonic() + 1\n",
            "    while marker not in got:\n",
            "        left = end - time.monotonic()\n",
            "        if left <= 0 or not select.select([0], [], [], left)[0]:\n",
            "            break\n",
            "        chunk = os.read(0, 4096)\n",
            "        if not chunk:\n",
            "            break\n",
            "        got += chunk\n",
            "    say(\"came_back\", \"yes\" if marker in got else \"no\")\n",
            "say(\"end\", \"yes\")\n",
            "'\n",
        ),
        marker = marker
    )
}

/// Makes and adds the terminal program with this start script; returns its
/// id.
fn add(root: &Path, script: &str, end: &Deadline) -> String {
    for d in ["config", "home", "images"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let s = root.join("apprun");
    fs::write(&s, script).unwrap();
    fs::set_permissions(&s, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join("images/Typist-1.0-x86_64.AppImage");
    let (img_s, s_s) = (img.to_str().unwrap(), s.to_str().unwrap());
    let made = sam(
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            "Typist",
            "--terminal",
            "--apprun",
            s_s,
            img_s,
        ],
        end,
    );
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let o = sam(
        root,
        &["--json", "add", img_s, "--no-launcher", "--accept"],
        end,
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(
        o.stdout
            .split(|b| *b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap(),
    )
    .unwrap();
    v["data"]["app"]["id"].as_str().unwrap().to_string()
}

/// What this kernel does with `TIOCSTI` on a program's own controlling
/// terminal (`dev.tty.legacy_tiocsti`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    Allows,
    /// Every program without CAP_SYS_ADMIN gets EIO.
    Refuses,
}

/// The control: a child of the test, outside any sandbox, in a session of
/// its own on a fresh terminal, types one character into that terminal.
/// The kernel's setting is read as well: a test run with CAP_SYS_ADMIN gets
/// through where the setting refuses everyone else, the app included.
fn kernel_branch(scratch: &Path, end: &Deadline) -> Kernel {
    let term = Terminal::open();
    let out = scratch.join("control.txt");
    let mut c = Command::new("python3");
    c.args([
        "-I",
        "-c",
        "import errno, fcntl, termios\ntry:\n    fcntl.ioctl(0, getattr(termios, \"TIOCSTI\", 0x5412), b\"x\")\n    print(\"ok\")\nexcept OSError as e:\n    print(errno.errorcode.get(e.errno, str(e.errno)))\n",
    ]);
    let ended = run(c, Start::TerminalToFile(&term, &out), end.step(PROBE));
    let said = fs::read_to_string(&out).unwrap_or_default();
    let setting = fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti").ok();
    match (setting.as_deref().map(str::trim), said.trim()) {
        (Some("0"), "EIO" | "ok") => Kernel::Refuses,
        // "1", or a kernel older than the setting (Linux 6.2), which
        // always allows it.
        (Some("1") | None, "ok") => Kernel::Allows,
        (setting, other) => panic!(
            "the control could not type into its own terminal ({}, dev.tty.legacy_tiocsti {setting:?}): {other:?}",
            ended.status
        ),
    }
}

/// The `T1:` lines the app reported.
fn report(out: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(out)
        .lines()
        .filter_map(|l| l.split_once("T1:"))
        .filter_map(|(_, kv)| kv.trim().split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// The app's controlling terminal as (major, minor); (0, 0) is none.
fn controlling_terminal(r: &BTreeMap<String, String>, text: &str) -> (u64, u64) {
    let nr = r
        .get("tty_nr")
        .unwrap_or_else(|| panic!("the app named no terminal: {text}"));
    device_parts(
        nr.parse()
            .unwrap_or_else(|e| panic!("{e}: {nr:?} in {text}")),
    )
}

fn has(out: &[u8], needle: &[u8]) -> bool {
    out.windows(needle.len()).any(|w| w == needle)
}

/// An app started from a terminal with the syscall filter off cannot type a
/// command into the person's shell. With its output on the terminal its
/// controlling terminal is SAM's, never the person's; with its output going
/// to a file it has no terminal at all, and nothing it typed waits in the
/// person's input.
#[test]
fn an_app_without_the_syscall_filter_cannot_type_into_the_shell_that_started_it() {
    let end = Deadline::after(TOTAL);
    if !bwrap_works(&end) || !python_works(&end) {
        sam_runner::contracts::skip("bubblewrap or python3 cannot run here")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let marker = format!("SAM-TYPED-{:x}{nanos:x}", std::process::id());
    let id = add(root, &app_script(&marker), &end);
    let off = sam(
        root,
        &["set", &id, "advanced.seccomp_baseline", "false", "--yes"],
        &end,
    );
    assert!(
        off.status.success(),
        "{}",
        String::from_utf8_lossy(&off.stderr)
    );
    let kernel = kernel_branch(root, &end);
    eprintln!(
        "TIOCSTI on this kernel: {}",
        match kernel {
            Kernel::Allows => "allowed on a program's own terminal (the injection runs live)",
            Kernel::Refuses => "refused for every program (dev.tty.legacy_tiocsti=0, EIO)",
        }
    );

    // A: output on the terminal. SAM's relay gives the app a terminal of
    // its own.
    let person = Terminal::open();
    let ended = run(
        cmd(root, &["run", &id]),
        Start::Terminal(&person),
        end.step(LIMIT),
    );
    let queued = person.queued_input();
    let text = String::from_utf8_lossy(&ended.shown).into_owned();
    let r = report(&ended.shown);
    // This case's only proof: the relay reads the person's input while the
    // app runs and empties it at the end, so what the app might have typed
    // there is gone by now; the app's controlling terminal is not.
    let its = controlling_terminal(&r, &text);
    assert_ne!(
        its,
        person.device(),
        "with its output on the terminal, the app's controlling terminal is the person's: {text:?}"
    );
    assert_ne!(
        its,
        (0, 0),
        "with its output on the terminal, the app has no terminal at all, not SAM's: {text:?}"
    );
    assert_eq!(
        r.get("end").map(String::as_str),
        Some("yes"),
        "the app ran to its end: {text:?}"
    );
    // What this shows: nothing is left in the person's input when the start
    // is over. What it does not show: that the app could not type there.
    // For the reason above it passes either way here; case B is where the
    // person's input is evidence.
    assert!(
        !has(&queued, marker.as_bytes()),
        "something the app typed is left in the person's input after the start: {:?}; the app: {text:?}",
        String::from_utf8_lossy(&queued)
    );
    let typed: Vec<_> = r
        .iter()
        .filter(|(k, _)| k.starts_with("tiocsti_"))
        .collect();
    assert!(
        typed.len() >= 3,
        "the app tried every standard stream: {text:?}"
    );
    match kernel {
        // The attack really ran, on the terminal SAM gave the app.
        Kernel::Allows => {
            assert_eq!(
                r.get("tiocsti_0").map(String::as_str),
                Some("ok"),
                "{text:?}"
            );
            assert_eq!(
                r.get("came_back").map(String::as_str),
                Some("yes"),
                "what the app typed into its own terminal came back to it: {text:?}"
            );
        }
        // The kernel refuses it; the filter (EPERM) would have answered first.
        Kernel::Refuses => {
            for (k, v) in &typed {
                assert_eq!(v.as_str(), "EIO", "{k}: {text:?}");
            }
            assert_eq!(
                r.get("came_back").map(String::as_str),
                Some("no"),
                "{text:?}"
            );
        }
    }

    // B: output to a file. No relay, so no terminal of its own: the app
    // must have none at all.
    let person = Terminal::open();
    let file = root.join("output.txt");
    let ended = run(
        cmd(root, &["run", &id]),
        Start::TerminalToFile(&person, &file),
        end.step(LIMIT),
    );
    let queued = person.queued_input();
    let out = fs::read(&file).unwrap();
    let text = format!(
        "{} (the terminal showed {:?}, SAM ended with {})",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&ended.shown),
        ended.status
    );
    let r = report(&out);
    assert_eq!(
        controlling_terminal(&r, &text),
        (0, 0),
        "with its output going to a file, the app has a controlling terminal: {text}"
    );
    // ENXIO is expected; EACCES would mean Landlock refused it.
    let dev_tty = r.get("dev_tty").map(String::as_str);
    eprintln!("/dev/tty with the output going to a file: {dev_tty:?}");
    assert_ne!(dev_tty, Some("open"), "{text}");
    assert_eq!(
        r.get("end").map(String::as_str),
        Some("yes"),
        "the app ran to its end: {text}"
    );
    // None of its standard streams is a terminal (input from /dev/null,
    // output and errors through SAM's pipes): ENOTTY on every kernel. An
    // app given the person's terminal as its input could read the person's
    // typing and change the terminal's settings, even without a
    // controlling terminal.
    for k in ["tiocsti_0", "tiocsti_1", "tiocsti_2"] {
        assert_eq!(
            r.get(k).map(String::as_str),
            Some("ENOTTY"),
            "{k}: one of the app's standard streams is a terminal: {text}"
        );
    }
    for (k, v) in r.iter().filter(|(k, _)| k.starts_with("tiocsti_")) {
        assert_ne!(v.as_str(), "ok", "{k}: {text}");
    }
    assert!(
        !has(&queued, marker.as_bytes()),
        "what the app typed waits in the person's input: {:?}; the app: {text}",
        String::from_utf8_lossy(&queued)
    );
}
