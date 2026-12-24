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
// own a name (allowed()) only when
//
// - it is a valid name of the bus, no pattern and no number of the bus's
//   own (":1.42");
// - it is, holds or lies below none of RESERVED, nor the ID of a menu entry
//   installed on this computer (whoever owns org.gnome.Terminal gets what
//   others send to it), nor a name another app of SAM's learned, nor that
//   of a service the bus starts on demand;
// - it is no name of the media players' protocol (org.mpris.), except a
//   player's own, org.mpris.MediaPlayer2.NAME, with the switch media_keys,
//   as the desktop finds the player to send its media keys to by that name;
// - nobody owns it right now.
//
// Each start asks all of these again for the names in the app's record, so
// an app installed since then gets its name back, and a record changed
// outside SAM gives nothing more. Only the last one is left out while
// another start of the same app runs, which may own the name, or while the
// folder of a start that was killed is still there (run.rs). It is asked at
// each start because the filter lets an app call whoever owns a name the
// app may own, so a name learned while its owner did not run would reach
// that owner now. SAM asks the bus itself, through systemd's busctl, from
// its fixed place; where it cannot ask, the app gets no name.
//
// MOST is 8, the most today's SAM learns in one start: an app has one name
// of its own, and the few others carry a number (an icon in the tray, a KDE
// app's process), which in the box is small and mostly the same at each
// start. An app that asks for hundreds is not looking for its own name.
//
// What stays open, as with today's SAM: a name nobody can tell belongs to
// somebody, as its owner does not run now, has no menu entry of that ID and
// is not started on demand, or is not installed yet. An app that learned it
// and runs before its owner does gets what others send to that name, keeps
// it from its owner, or calls the owner once it runs, until the app ends.

use crate::places::Host;
use crate::record::{AppId, Record, DATA};
use crate::Error;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

// The most names one app learns, and SAM reads from one start.
const MOST: usize = 8;

// How the names start that belong to the desktop's protocols and SAM; to
// services that start programs, run scripts or control the desktop, on a
// desktop that has them; to services SAM lets apps talk to, which another
// app would trust with its passwords or its icon; and to terminals that run
// what they are sent under a name that is no menu entry's.
const RESERVED: [&str; 19] = [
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
    "org.kde.konsole",
    "org.xfce.Terminal",
    "org.guake3.",
];

// The names the app asked to own and the filter refused, from the filter's
// record `record`, read to its end: the first MOST. Of its lines only
// "Filtering message due to arg0 NAME, policy: N (required 3)" counts,
// where 3 is the right to own.
pub fn asked(record: impl Read) -> BTreeSet<String> {
    let (mut record, mut line) = (BufReader::new(record), Vec::new());
    let mut names = BTreeSet::new();
    while let Ok(1..) = record.by_ref().take(512).read_until(b'\n', &mut line) {
        let text = String::from_utf8_lossy(&line);
        let refused = text.strip_prefix("Filtering message due to arg0 ");
        let refused = refused.and_then(|r| r.split_once(", policy: "));
        let own = refused.filter(|r| r.1.ends_with("(required 3)\n") && valid(r.0));
        if names.len() < MOST {
            names.extend(own.map(|r| r.0.to_owned()));
        }
        line.clear();
    }
    names
}

// Of the names `asked` of a start of the app `id`, those it may own from
// its next start on: they join the ones in its record, MOST in all.
pub fn learn(
    host: &Host,
    id: &AppId,
    media_keys: bool,
    asked: BTreeSet<String>,
) -> Result<Vec<String>, Error> {
    let mut learned = allowed(host, id, media_keys, asked, true);
    if !learned.is_empty() {
        let mut record = Record::read(host.home(), id)?;
        learned.truncate(MOST.saturating_sub(record.own_names.len()));
        record.own_names.extend(learned.iter().cloned());
        record.write(&id.folder(host.home()))?;
    }
    Ok(learned)
}

// Of `names`, those the app `id` may own (see the top of this file), with
// its switch `media_keys`; `unowned` asks that nobody owns them right now.
pub fn allowed(
    host: &Host,
    id: &AppId,
    media_keys: bool,
    names: BTreeSet<String>,
    unowned: bool,
) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    let on_demand = bus(host, &["ListActivatableNames"]);
    if on_demand.is_empty() {
        return Vec::new();
    }
    let apps = fs::read_dir(host.home().join(DATA).join("apps"));
    let apps = apps.into_iter().flatten().flatten();
    let apps = apps.filter_map(|a| AppId::new(a.file_name().to_str()?).ok());
    let records = apps.filter(|a| a != id);
    let records = records.filter_map(|a| Record::read(host.home(), &a).ok());
    // Each with a dot at its end, so that a name lies below another where
    // it starts with it.
    let taken = on_demand.split('"').map(String::from).chain(menu(host));
    let taken = taken.chain(records.flat_map(|r| r.own_names));
    let taken = taken.map(|name| name + ".");
    let taken: Vec<String> = taken.chain(RESERVED.map(String::from)).collect();
    let free = |name: &String| {
        let dotted = format!("{name}.");
        let player = name.strip_prefix("org.mpris.");
        valid(name)
            && player.is_none_or(|p| media_keys && p.starts_with("MediaPlayer2."))
            && !taken
                .iter()
                .any(|t| dotted.starts_with(t) || t.starts_with(&dotted))
            && (!unowned || bus(host, &["NameHasOwner", "s", name]) == "b false\n")
    };
    names.into_iter().filter(free).collect()
}

// Whether `name` is a name a program may own on the bus: at most 255 bytes,
// two or more words of ASCII letters, digits, "_" and "-" with dots between
// them, none starting with a digit. None starts with "-" either, though the
// bus takes such a name, so a name is never an option of busctl's.
fn valid(name: &str) -> bool {
    let first = |c: char| c.is_ascii_alphabetic() || c == '_';
    let fits = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let word = |w: &str| w.starts_with(first) && w.chars().all(fits);
    name.len() <= 255 && name.contains('.') && name.split('.').all(word)
}

// The IDs of the menu entries installed for the person and on this
// computer: the name of each file NAME.desktop, whatever folder below
// "applications" it lies in; no folder that is a link is entered there.
fn menu(host: &Host) -> Vec<String> {
    let usual = [host.home().join(".local/share"), "/usr/local/share".into()];
    let mut data = Vec::from(usual);
    data.push("/usr/share".into());
    for set in ["XDG_DATA_HOME", "XDG_DATA_DIRS"].map(env::var_os) {
        data.extend(env::split_paths(&set.unwrap_or_default()));
    }
    let mut folders: Vec<PathBuf> = data.iter().map(|d| d.join("applications")).collect();
    let mut ids = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            if let Some(id) = entry.file_name().to_string_lossy().strip_suffix(".desktop") {
                ids.push(id.to_owned());
            } else if entry.file_type().is_ok_and(|t| t.is_dir()) {
                folders.push(entry.path());
            }
        }
    }
    ids
}

// What the session bus answers its own function `call`, with its
// arguments' types and values, as busctl writes it ("b false", "as 2
// \"NAME\" \"NAME\""); nothing where it does not answer within 5 s.
fn bus(host: &Host, call: &[&str]) -> String {
    let name = "org.freedesktop.DBus";
    let mut busctl = Command::new("/usr/bin/busctl");
    busctl.env_clear();
    busctl.env(
        "DBUS_SESSION_BUS_ADDRESS",
        crate::dbus::address(host.runtime()),
    );
    busctl.args([
        "--user",
        "--timeout=5",
        "call",
        name,
        "/org/freedesktop/DBus",
        name,
    ]);
    let said = busctl.args(call).output().map(|o| o.stdout);
    String::from_utf8_lossy(&said.unwrap_or_default()).into_owned()
}
