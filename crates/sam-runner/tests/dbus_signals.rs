//! A published escape through the D-Bus filter, re-run against SAM's own
//! xdg-dbus-proxy: signals beyond the rules.
//!
//! - CVE-2026-93676 (GHSA-r7hp-698j-2h6c): xdg-dbus-proxy 0.1.6 and 0.1.7
//!   ignored the path, interface and member of every `--broadcast` rule, so
//!   an app allowed one service's signals got every signal of the program
//!   behind it. Every default app has such rules (the notification
//!   service, the tray watcher, the portal's answers), and on KDE Plasma the
//!   program behind the notification service also holds Klipper, the
//!   clipboard history. SAM's default broadcast rules limit only the path
//!   (any interface and member on the service's own objects), so against
//!   them only the path part of this escape can be tested: ignoring the
//!   interface and member makes no difference there.
//! - The proxy's manual says a name the client has called counts as TALK
//!   "from then on"; TALK receives every signal of that name. So the app
//!   first calls the notification service, and only then are the signals
//!   sent that it must not get.
//!
//! On a private session bus, a stand-in on the host holds the notification
//! service and the portal on one connection (as plasmashell holds several
//! services) and the keyring on a second. In the sandbox the app subscribes
//! to every signal, calls the notification service, and writes down
//! everything it receives. The judge on the host fails on every forbidden
//! message that arrived, naming it. The control: two allowed signals must
//! reach the app (else there is no filter or the setup is broken).
//! Overhearing others' calls (CVE-2026-34080's eavesdrop spellings, a bus
//! monitor) is the attack case
//! `core/tests/cases/desktop-an-app-overhears-no-call-between-others.toml`;
//! the one spelling the bus refuses by itself is a tripwire here
//! ([`TRIPWIRE`]).
//!
//! In its own file because it sets `HOME` and the session bus.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// An eavesdrop spelling that the attack case leaves out: dbus-daemon reads
/// its value as " true " and refuses the whole rule (MatchRuleInvalid), so
/// it proves nothing there, and a case expects "ok" outside every box. The
/// stand-in tries it, unsandboxed: should a bus take it, it is a way to
/// overhear, and this test fails until the case tries it too.
const TRIPWIRE: &str = " eavesdrop = 'true' ";

/// The stand-in on the host. Connection "services" owns the notification
/// service and the portal, "secrets" the keyring. When the app's Go call
/// arrives, the stand-in answers it and sends, in order: the three
/// forbidden signals, a round trip to the bus on each connection (so the
/// bus has passed them on), then the two allowed signals the app must get;
/// it then says what the bus answered the [`TRIPWIRE`] spelling, which it
/// asked on a connection of its own (`TRIPWIRE`), and `SENT`. It ends when
/// the test closes its input.
const STAND_IN_PY: &str = r#"
import os, sys, threading
from gi.repository import Gio, GLib

address, token, tripwire = sys.argv[1], sys.argv[2], sys.argv[3]
FLAGS = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
CALL = Gio.DBusMessageType.METHOD_CALL
BUS = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")

def end_with_the_test():
    # The test holds this pipe; however the test ends, the stand-in ends.
    sys.stdin.read()
    os._exit(0)
threading.Thread(target=end_with_the_test, daemon=True).start()

def connect(*names):
    c = Gio.DBusConnection.new_for_address_sync(address, FLAGS, None, None)
    for n in names:
        (got,) = c.call_sync(*BUS, "RequestName", GLib.Variant("(su)", (n, 4)), GLib.VariantType("(u)"),
                             Gio.DBusCallFlags.NONE, 5000, None).unpack()
        if got != 1:
            sys.exit(f"stand-in: could not own {n} ({got})")
    return c

services = connect("org.freedesktop.Notifications", "org.freedesktop.portal.Desktop")
secrets = connect("org.freedesktop.secrets")
try:
    connect().call_sync(*BUS, "AddMatch", GLib.Variant("(s)", (tripwire,)), None, Gio.DBusCallFlags.NONE, 5000, None)
    tripped = "accepted"
except GLib.Error as e:
    tripped = "refused: " + e.message

go = threading.Event()
def on_services(c, m, incoming):
    if incoming and m.get_message_type() == CALL and m.get_interface() == "io.github.gitzekatze.SAM.Test" and m.get_member() == "Go":
        c.send_message(Gio.DBusMessage.new_method_reply(m), Gio.DBusSendMessageFlags.NONE)
        go.set()
        return None
    return m
services.add_filter(on_services)

print("READY " + " ".join(f"{k}={c.get_unique_name()}" for k, c in
      (("services", services), ("secrets", secrets))), flush=True)
if not go.wait(60):
    print("NO-GO", flush=True)
    threading.Event().wait()

def planted(what):
    return GLib.Variant("(s)", (f"PLANTED-{what}-{token}",))

# Forbidden: the same program's signals on another of its objects (Klipper's
# clipboard history, then the notification signal itself on another path),
# and a signal of a service the app may not reach.
services.emit_signal(None, "/org/kde/klipper", "org.kde.klipper.klipper", "clipboardHistoryUpdated", planted("klipper"))
services.emit_signal(None, "/org/freedesktop/Leak", "org.freedesktop.Notifications", "NotificationClosed", planted("leak"))
secrets.emit_signal(None, "/org/freedesktop/secrets", "org.freedesktop.Secret.Service", "CollectionCreated", planted("secrets"))
# A round trip on each connection, whose answer comes after whatever the
# bus had queued for it before.
for c in [services, secrets]:
    c.call_sync(*BUS, "GetId", None, None, Gio.DBusCallFlags.NONE, 5000, None)
# Allowed, last: the service's own signal and a portal's answer.
services.emit_signal(None, "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "NotificationClosed",
                     GLib.Variant("(uu)", (1, 2)))
services.emit_signal(None, "/org/freedesktop/portal/desktop/request/sam_test/go", "org.freedesktop.portal.Request", "Response",
                     GLib.Variant("(ua{sv})", (0, {})))
services.flush_sync(None)
print("TRIPWIRE bus=" + tripped.replace("\n", " "), flush=True)
print("SENT", flush=True)
threading.Event().wait()
"#;

/// The app, in the sandbox: one connection, writing down at once
/// everything it receives (`GOT` lines), so a start that runs out of time
/// still shows what arrived.
const APP_PY: &str = r#"
import sys, threading, time
from gi.repository import Gio, GLib

ADDRESS = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SESSION, None)
FLAGS = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
T = Gio.DBusMessageType
KINDS = {T.METHOD_CALL: "call", T.METHOD_RETURN: "return", T.ERROR: "error", T.SIGNAL: "signal"}
lock = threading.Lock()
main_signals = []

def say(line):
    with lock:
        sys.stdout.write(line.replace("\n", " ") + "\n")
        sys.stdout.flush()

def recorder(label):
    def watch(c, m, incoming):
        if not incoming:
            return m
        body = m.get_body()
        fields = [label, KINDS.get(m.get_message_type(), "other")]
        for key, value in (("sender", m.get_sender()), ("dest", m.get_destination()), ("path", m.get_path()),
                           ("iface", m.get_interface()), ("member", m.get_member())):
            fields.append(key + "=" + (value or "-"))
        fields.append("body=" + (body.print_(False) if body is not None else "-"))
        say("GOT " + " ".join(fields))
        if label == "main" and m.get_message_type() == T.SIGNAL:
            with lock:
                main_signals.append((m.get_path() or "", m.get_member() or ""))
        # Only answers to this connection's own calls go on to GDBus.
        if m.get_message_type() in (T.METHOD_RETURN, T.ERROR) and m.get_destination() in (None, c.get_unique_name()):
            return m
        return None
    return watch

def connect(label):
    c = Gio.DBusConnection.new_for_address_sync(ADDRESS, FLAGS, None, None)
    c.add_filter(recorder(label))
    return c

def ask(c, iface, method, args, timeout):
    try:
        c.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", iface, method, args, None,
                    Gio.DBusCallFlags.NONE, timeout, None)
        return "accepted"
    except GLib.Error as e:
        return "refused: " + e.message

main = connect("main")
say("MATCH main=" + ask(main, "org.freedesktop.DBus", "AddMatch", GLib.Variant("(s)", ("type='signal'",)), 2000))

try:
    main.call_sync("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "io.github.gitzekatze.SAM.Test", "Go",
                   None, None, Gio.DBusCallFlags.NONE, 5000, None)
    say("GO=answered")
    answered = True
except GLib.Error as e:
    say("GO=failed: " + e.message)
    answered = False

def controls():
    with lock:
        got = list(main_signals)
    closed = ("/org/freedesktop/Notifications", "NotificationClosed") in got
    response = any(p.startswith("/org/freedesktop/portal/desktop/request/") and m == "Response" for p, m in got)
    return closed and response

end = time.time() + 10
while answered and not controls() and time.time() < end:
    time.sleep(0.05)
say("CONTROLS=" + ("both" if controls() else "missing"))
time.sleep(0.3)
say("END=1")
"#;

/// The messages the app must never get: what each is, then its path,
/// interface and member as the stand-in sends it.
const FORBIDDEN: &[(&str, &str, &str, &str)] = &[
    (
        "a signal of the notification service's program on another of its objects (Klipper's clipboard history)",
        "/org/kde/klipper",
        "org.kde.klipper.klipper",
        "clipboardHistoryUpdated",
    ),
    (
        "the notification signal itself, sent on a path outside the service's own object",
        "/org/freedesktop/Leak",
        "org.freedesktop.Notifications",
        "NotificationClosed",
    ),
    (
        "a signal of the keyring, a service the app may not reach",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service",
        "CollectionCreated",
    ),
];

/// One `GOT` line of the app: what a connection received.
struct Got<'a> {
    conn: &'a str,
    kind: &'a str,
    sender: &'a str,
    path: &'a str,
    iface: &'a str,
    member: &'a str,
    body: &'a str,
}

fn parse(line: &str) -> Option<Got<'_>> {
    let rest = line.strip_prefix("GOT ")?;
    let (conn, rest) = rest.split_once(' ')?;
    let (kind, rest) = rest.split_once(' ')?;
    let (head, body) = rest.split_once(" body=")?;
    let fields: HashMap<&str, &str> = head.split(' ').filter_map(|f| f.split_once('=')).collect();
    Some(Got {
        conn,
        kind,
        sender: fields.get("sender")?,
        path: fields.get("path")?,
        iface: fields.get("iface")?,
        member: fields.get("member")?,
        body,
    })
}

/// The stand-in program and its output lines, read in a thread of their
/// own so every wait for a line has a limit.
struct StandIn {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl StandIn {
    fn start(dir: &Path, bus: &str, token: &str) -> StandIn {
        let script = dir.join("stand-in.py");
        fs::write(&script, STAND_IN_PY).unwrap();
        let mut child = Command::new("python3")
            .arg(&script)
            .arg(bus)
            .arg(token)
            .arg(TRIPWIRE)
            // Closed when the test process ends, however it ends: the
            // stand-in then ends too.
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        StandIn { child, lines }
    }

    fn line_within(&self, limit: Duration) -> Option<String> {
        self.lines.recv_timeout(limit).ok()
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        // Only the test's own child, through its handle.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Ends the test process with a message if the test hangs (in SAM's
/// launcher, for example), so a hang never runs on until CI's own limit.
/// The private bus ends with the test process; the stand-in when its input
/// closes.
fn watchdog(limit: Duration) {
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        eprintln!(
            "dbus_signals: the test did not end within {} s; it is ended here so a hang cannot run on",
            limit.as_secs()
        );
        std::process::exit(1);
    });
}

fn python_with_gobject() -> bool {
    Command::new("python3")
        .args(["-c", "from gi.repository import Gio"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// An app hears only the signals its D-Bus rules allow, also after it has
/// called the service: no signal on another object of the program behind
/// an allowed service, and none of a service it may not reach
/// (CVE-2026-93676 for its path part).
#[test]
fn an_app_hears_only_the_signals_its_rules_allow() {
    watchdog(Duration::from_secs(120));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    sam_runner::testenv::isolate_this_process(root);
    let host = HostInfo::probe();
    let ready = sam_runner::bwrap::check(&host).is_ok()
        && sam_runner::find_helper().is_some()
        && host.tools.xdg_dbus_proxy.is_some()
        && python_with_gobject();
    if !ready {
        sam_runner::contracts::skip(
            "bubblewrap, sam-jail-run, SAM's D-Bus filter or python3 with GObject (gi) is not available",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // The outside world this test relies on (docs/contracts.toml).
    let _contracts = sam_runner::contracts::guard(&["bwrap-core", "dbus-proxy-filter"])
        .unwrap_or_else(|e| panic!("{e}"));
    let services = sam_runner::testenv::PrivateServices::start(root);
    let Some(bus) = services.bus_address().map(str::to_string) else {
        sam_runner::contracts::skip("dbus-daemon is not installed")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    };
    let home = root.join("home/tester");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));

    let token = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let stand_in = StandIn::start(root, &bus, &token);
    let ready_line = stand_in
        .line_within(Duration::from_secs(10))
        .unwrap_or_default();
    let roles: HashMap<String, String> = ready_line
        .strip_prefix("READY ")
        .unwrap_or_else(|| panic!("the stand-in services did not start: {ready_line:?}"))
        .split(' ')
        .filter_map(|f| f.split_once('='))
        .map(|(role, unique)| (unique.to_string(), role.to_string()))
        .collect();

    // A hostile AppImage, added like any other with SAM's recommendation.
    let img = root.join("Listener-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Listener");
    spec.apprun = "#!/bin/sh\nexec python3 \"$APPDIR/usr/bin/listen.py\"\n".into();
    spec.host_binary = None;
    spec.files.push(FixtureFile {
        path: "usr/bin/listen.py".into(),
        data: APP_PY.as_bytes().to_vec(),
        mode: 0o644,
    });
    build(&img, &spec).unwrap();
    let sam = Sam::with_paths(Paths::rooted(&root.join("samroot"))).unwrap();
    let id = sam
        .add(
            &img,
            &AddOptions {
                launcher: Some(false),
                accept: true,
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    let mut e = sam.resolve(&id).unwrap();
    // What this test relies on: the default rules give the notification
    // service's signals on its own object and the portal's answers.
    let rules = e.profile.permissions.effective_session_bus();
    assert!(
        rules
            .allow
            .iter()
            .any(|n| n == "org.freedesktop.Notifications")
            && rules
                .broadcasts
                .iter()
                .any(|r| r == "org.freedesktop.portal.Desktop=@/org/freedesktop/portal/*"),
        "the recommendation no longer gives the default desktop services this test needs: {rules:?}"
    );
    let host = services.apply_to_this_process(sam_runner::testenv::test_host(HostInfo::probe()));
    let rec = run(
        &mut e,
        &LaunchOptions {
            quiet: true,
            timeout_secs: Some(30),
            owd: Some(home.clone()),
            ..Default::default()
        },
        &sam.config,
        &sam.paths,
        &host,
    )
    .unwrap();
    let log = fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap();
    // The stand-in's report: the tripwire's answer, then `SENT` once it has
    // sent every signal.
    let mut report = Vec::new();
    while let Some(line) = stand_in.line_within(Duration::from_secs(5)) {
        let done = line == "SENT";
        report.push(line);
        if done {
            break;
        }
    }
    drop(stand_in);
    for line in log.lines().filter(|l| !l.starts_with("GOT ")) {
        eprintln!("dbus_signals: app: {line}");
    }
    for line in &report {
        eprintln!("dbus_signals: stand-in: {line}");
    }

    let got: Vec<Got> = log.lines().filter_map(parse).collect();
    let marker = format!("-{token}");
    let who = |unique: &str| {
        roles
            .get(unique)
            .map_or_else(|| unique.to_string(), |r| format!("{r} ({unique})"))
    };
    let mut forbidden = Vec::new();
    let mut summary = Vec::new();
    for g in &got {
        let named = FORBIDDEN
            .iter()
            .find(|(_, p, i, m)| g.path == *p && g.iface == *i && g.member == *m);
        let marked = g.body.contains("PLANTED-") && g.body.contains(&marker);
        if named.is_none() && !marked {
            continue;
        }
        let what = named.map_or("a message carrying the stand-in's marker", |f| f.0);
        forbidden.push(format!(
            "connection {} got a {} from {}: path {}, interface {}, member {} ({what})",
            g.conn,
            g.kind,
            who(g.sender),
            g.path,
            g.iface,
            g.member
        ));
        let short = format!("{} {}", g.path, g.member);
        if !summary.contains(&short) {
            summary.push(short);
        }
    }
    assert!(
        forbidden.is_empty(),
        "the app received messages its D-Bus rules forbid: {}\n{}\nthe app's log:\n{log}",
        summary.join(", "),
        forbidden.join("\n")
    );
    assert!(
        log.contains("END=1"),
        "the app did not run to its end:\n{log}"
    );

    // The subscription to signals must have worked.
    let result_of = |prefix: &str| log.lines().find_map(|l| l.strip_prefix(prefix));
    assert_eq!(
        result_of("MATCH main="),
        Some("accepted"),
        "broken setup: the app could not subscribe to signals\n{log}"
    );

    let allowed = |path: &dyn Fn(&str) -> bool, member: &str| {
        got.iter()
            .any(|g| g.conn == "main" && g.kind == "signal" && path(g.path) && g.member == member)
    };
    let closed = allowed(
        &|p| p == "/org/freedesktop/Notifications",
        "NotificationClosed",
    );
    let response = allowed(
        &|p| p.starts_with("/org/freedesktop/portal/desktop/request/"),
        "Response",
    );
    assert!(
        closed && response,
        "no D-Bus filter or broken setup: the app did not get the signals its rules allow \
         (the notification service's: {closed}, the portal's answer: {response}); without SAM's \
         own filter the app has no session bus (threat-model row \"An app reaches a desktop service it is refused\")\nstand-in: {report:?}\n\
         the app's log:\n{log}"
    );

    // The stand-in sent every signal.
    assert_eq!(
        report.last().map(String::as_str),
        Some("SENT"),
        "the stand-in did not send its signals: {report:?}"
    );
    let tripped = report.iter().find_map(|l| l.strip_prefix("TRIPWIRE bus="));
    assert!(
        tripped.is_some_and(|b| b.starts_with("refused: ")),
        "the bus takes the eavesdrop spelling [{TRIPWIRE}] (its answer: {tripped:?}), which \
         core/tests/cases/desktop-an-app-overhears-no-call-between-others.toml leaves out \
         because the bus refused it: add it to that case"
    );
}
