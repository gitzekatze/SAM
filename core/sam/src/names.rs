// The names an app may own on the session bus beyond the ones SAM gives
// every app (dbus.rs): its own, learned from what it asks for.
//
// Some apps end at once where the bus refuses them their own name: a GTK
// app that runs only once ("Failed to register"), or a KDE one. SAM cannot
// know the name before the app asks for it, so, as today's SAM does, it
// reads it from the D-Bus filter's own record of what it refused (asked()),
// and where nobody else on this computer has the name, keeps it in the
// app's record (learn()), never in the permissions file, so it goes with
// the app. The app then owns exactly that name, never a pattern of names,
// from its next start on; sam-jail starts it again at once, one time, where
// its first start failed.
//
// The filter's record holds text of the app's: a name it asks for may hold
// line ends and look like further lines. So SAM takes every line for the
// app's word, which gives an app nothing: a line it forged names what it
// could have asked for anyway. SAM reads the record to its end, so the
// filter never waits for SAM, at most 512 bytes of a line at a time (a name
// holds at most 255), and keeps at most MOST names of it. The same line
// stands for a name the app only asked to give up or whose queue it asked
// for, which SAM cannot tell apart.
//
// This holds with any switch that gives the app a bus: an app that ends for
// want of its name does so with the keyring's switch alone too. An app may
// own a name (judged()) only when
//
// - it is a valid name of the bus, no pattern and no number of the bus's
//   own (":1.42");
// - it is, holds or lies below none of RESERVED, nor the ID of a menu entry
//   installed on this computer (whoever owns org.gnome.Terminal gets what
//   others send to it), nor the name of a service the bus starts on demand;
// - it is no name of the media players' protocol (org.mpris), except a
//   player's own, org.mpris.MediaPlayer2.NAME, with the switch media_keys,
//   as the desktop finds the player to send its media keys to by that name;
// - no other app of SAM's has learned it; an entry of the same AppImage is
//   no other app, as a changed AppImage is added again beside its old one;
// - nobody owns it right now.
//
// Each start asks all of these again for the names in the app's record, so
// an app installed since then gets its name back, and a name a record holds
// for another reason gives nothing more. Only the last one is left out while
// another start of the same app runs, which may own the name (run.rs). It
// is asked at each start because the filter lets an app call whoever owns a
// name the app may own, so a name learned while its owner did not run would
// reach that owner now. SAM asks the bus itself, through systemd's busctl,
// from its fixed place; where the bus does not answer, the app gets no
// name.
//
// An app keeps MOST names, 8, the most today's SAM learns in one start: an
// app has one name of its own, and the few others carry a number (an icon
// in the tray, a KDE app's process). Where that number changes from start
// to start, the newest name takes the place of the oldest, so old ones
// never keep the app from its name. An app that asks for more and more
// names gains nothing by it: it has 8 at a time, and each has passed every
// rule above at that very start.
//
// What stays open, as with today's SAM: a name nobody can tell belongs to
// somebody, as its owner does not run now, has no menu entry of that ID and
// is not started on demand, or is not installed yet. An app that learned it
// and runs before its owner does gets what others send to that name, keeps
// it from its owner, or calls the owner once it runs, until the app ends.

use crate::permissions::Desktop;
use crate::places::Host;
use crate::record::{AppId, Record, DATA};
use crate::Error;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::Command;
use std::{env, fs};

// The most names one app has, and SAM reads from one start.
const MOST: usize = 8;

// How the names start that belong to the desktop's protocols and SAM; to
// services that start programs, run scripts or control the desktop, on a
// desktop that has them; to services SAM lets apps talk to, which another
// app would trust with its passwords or its icon; to a file manager that
// asks every owner of such a name about the folders it opens; and to
// terminals that run what they are sent under a name that is no menu
// entry's.
const RESERVED: [&str; 22] = [
    "org.freedesktop.",
    "org.gtk.",
    "org.a11y.",
    "ca.desrt.",
    "io.github.gitzekatze.SAM",
    "org.gnome.Shell",
    "org.gnome.SessionManager",
    "org.kde.KWin",
    "org.kde.plasmashell",
    "org.kde.klauncher",
    "org.kde.kded",
    "org.kde.krunner",
    "org.kde.ksmserver",
    "org.kde.kglobalaccel",
    "org.kde.kwalletd",
    "org.kde.StatusNotifierWatcher",
    "org.kde.dolphin",
    "org.kde.konsole",
    "org.xfce.Terminal",
    "org.mate.Terminal",
    "org.guake3.",
    "net.tenshu.Terminator",
];

// The names the app asked to own and the filter refused, from the filter's
// record `record`, read to its end: the first MOST, in the order asked. Of
// its lines only "Filtering message due to arg0 NAME, policy: N (required
// 3)" counts, where 3 is the right to own.
pub fn asked(record: impl Read) -> Vec<String> {
    let (mut record, mut line) = (BufReader::new(record), Vec::new());
    let mut names = Vec::new();
    while let Ok(1..) = record.by_ref().take(512).read_until(b'\n', &mut line) {
        let text = String::from_utf8_lossy(&line);
        let refused = text.strip_prefix("Filtering message due to arg0 ");
        let refused = refused.and_then(|r| r.split_once(", policy: "));
        let own = refused.filter(|r| r.1.ends_with("(required 3)\n") && valid(r.0));
        let name = own.map(|r| r.0.to_owned());
        names.extend(name.filter(|n| names.len() < MOST && !names.contains(n)));
        line.clear();
    }
    names
}

// Of the names `asked` of a start of the app of `record` with the switches
// of `desktop`, which `failed` or not, those it may own go into its record
// for its next start: whether one of them is new to it, and what to tell the
// person, for a failed start also why the app may not own the others.
pub fn learn(
    host: &Host,
    record: &Record,
    desktop: &Desktop,
    asked: Vec<String>,
    failed: bool,
) -> Result<(bool, Vec<String>), Error> {
    let mut tell = Vec::new();
    let (mut new, refused) = judged(host, record, desktop, asked, true);
    if failed && !refused.is_empty() {
        let refused = refused.join(", ");
        tell.push(format!(
            "SAM refused the app names on the desktop bus: {refused}"
        ));
    }
    new.retain(|n| !record.own_names.contains(n));
    let learned = !new.is_empty();
    if learned {
        let names = new.join(", ");
        tell.push(format!(
            "SAM lets the app own its name on the desktop bus from its next start on: {names}"
        ));
        Record::update(host.home(), &record.id, |stored| {
            // Another start may have learned one of them meanwhile.
            let own = &mut stored.own_names;
            own.retain(|n| !new.contains(n));
            own.extend(new);
            own.drain(..own.len().saturating_sub(MOST));
        })?;
    }
    Ok((learned, tell))
}

// Which of `names` the app of `record` may own (see the top of this file)
// with the switches of `desktop`, and each other one with the reason why
// not; `unowned` asks that nobody owns them right now.
pub fn judged(
    host: &Host,
    record: &Record,
    desktop: &Desktop,
    names: Vec<String>,
    unowned: bool,
) -> (Vec<String>, Vec<String>) {
    let (mut free, mut refused) = (Vec::new(), Vec::new());
    if names.is_empty() {
        return (free, refused);
    }
    let apps = fs::read_dir(host.home().join(DATA).join("apps"));
    let apps = apps.into_iter().flatten().flatten();
    let apps = apps.filter_map(|a| AppId::new(a.file_name().to_str()?).ok());
    let others = apps.filter_map(|a| Record::read(host.home(), &a).ok());
    // Neither this app itself nor its entry from before its AppImage changed.
    let others = others.filter(|o| o.appimage != record.appimage);
    let others: Vec<String> = others.flat_map(|o| o.own_names).collect();
    let runtime = host.runtime();
    let ask = |c| {
        bus(
            runtime,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            &[c],
        )
    };
    let (owned, on_demand) = (ask("ListNames"), ask("ListActivatableNames"));
    let menu = menu(host);
    for name in names {
        let dotted = format!("{name}.");
        // Whether the name is `other`, or lies below or above it.
        let near =
            |other: &str| dotted.starts_with(&format!("{other}.")) || other.starts_with(&dotted);
        let reserved = |r: &&str| dotted.starts_with(r) || r.starts_with(&dotted);
        let player = desktop.media_keys && name.starts_with("org.mpris.MediaPlayer2.");
        let why = if !valid(&name) {
            "no valid name"
        } else if RESERVED.iter().any(reserved) {
            "reserved by SAM"
        } else if near("org.mpris") && !player {
            "for media players with media_keys"
        } else if menu.iter().any(|m| near(m)) {
            "an installed app's"
        } else if others.contains(&name) {
            "another app's in SAM"
        } else if owned.is_empty() || on_demand.is_empty() {
            "the bus does not answer"
        } else if on_demand.split('"').any(near) {
            "a service's"
        } else if unowned && owned.contains(&format!("\"{name}\"")) {
            "in use now"
        } else {
            free.push(name);
            continue;
        };
        refused.push(format!("{name} ({why})"));
    }
    (free, refused)
}

// Whether `name` is a name a program may own on the bus: at most 255 bytes,
// two or more words of ASCII letters, digits, "_" and "-" with dots between
// them, none starting with a digit, nor with "-", though the bus takes that.
fn valid(name: &str) -> bool {
    let word = |w: &str| {
        w.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
    };
    name.len() <= 255 && name.contains('.') && name.split('.').all(word)
}

// The IDs of the menu entries installed for the person and on this
// computer: the name of each file NAME.desktop right in "applications" of
// each data folder. An entry in a folder below has that folder's name and a
// "-" in its ID, so no program has its ID as its name on the bus.
fn menu(host: &Host) -> Vec<String> {
    let set = ["XDG_DATA_HOME", "XDG_DATA_DIRS"].map(|v| env::var_os(v).unwrap_or_default());
    let usual = env::split_paths("/usr/local/share:/usr/share");
    let all = usual.chain(set.iter().flat_map(env::split_paths));
    let all = all.chain([host.home().join(".local/share")]);
    let all = all.filter(|d| d.is_absolute());
    let entries = all.flat_map(|d| fs::read_dir(d.join("applications")));
    let ids = entries.flatten().flatten().filter_map(|e| {
        let name = e.file_name();
        Some(name.to_str()?.strip_suffix(".desktop")?.to_owned())
    });
    ids.collect()
}

// What the service `name` on the session bus, found by the runtime folder
// `runtime` (dbus::address), answers `call`: a function of the interface of the
// same name at its object `at`, and then its arguments as busctl reads them.
// The answer is as busctl writes it, a list of names as
// "as 2 \"NAME\" \"NAME\""; nothing where none comes within 5 s, once the bus
// lets busctl in, for which busctl has a longer limit of its own. The bus's own
// name is on each list of its names, so none is empty.
pub(crate) fn bus(runtime: &Path, name: &str, at: &str, call: &[&str]) -> String {
    let address = crate::dbus::address(runtime);
    let mut busctl = Command::new("/usr/bin/busctl");
    busctl.env_clear().env("DBUS_SESSION_BUS_ADDRESS", address);
    // After "--" no argument passes for an option of busctl's.
    busctl.args(["--user", "--timeout=5", "--", "call", name, at, name]);
    let said = busctl.args(call).output().ok();
    let said = said.filter(|s| s.status.success());
    let said = said.and_then(|s| String::from_utf8(s.stdout).ok());
    said.unwrap_or_default()
}
