// The list of SAM's apps, with what each needs before it starts, and of the
// AppImages that SAM does not have yet: those in the usual folders, those that
// the person named, themselves or by a folder, and those that the menu or the
// login starts without SAM.
//
// An app whose record or settings SAM cannot use is in the list all the same,
// with why, so that the person sees it and can remove it. The list tries no
// start, so SAM may still refuse to start an app that is "ready": for a new
// content of the same size, a granted folder that leads elsewhere since or that
// a place rule refuses (places.rs), a link in the app's home, or for want of
// something of this computer's (run.rs).
//
// These folders, Downloads among them, are the person's, and other programs may
// write there too, as may an app that is granted one of them read-write. So
// SAM takes only a regular file, opens it without waiting and follows no link
// to it, and reads no more than the few bytes that tell a whole AppImage for
// this computer (intake::image), whatever the file is called. A name or a
// file's bytes can lie: the list promises nothing about a file, and an add
// looks at it as at any other.
//
// The system's own tool names the files (FIND): those in a folder, in the
// folders there and in the folders in those, as people sort AppImages by kind
// and version; deeper lies mostly what a program unpacked. On the way down it
// follows no link, so it never goes round or leaves the folder; it stays on the
// folder's drive, as a home may hold a network's drive that nobody named; and it
// enters no folder whose name begins with a dot, nor Snap's, where programs
// keep their data. Nothing in the folder of SAM's apps counts, wherever the
// person keeps it: SAM knows it by its drive and number, as anybody can put a
// file with a name of SAM's anywhere.
//
// A folder may be a whole home or hold a million files, and a network drive may
// not answer. So the tool gets the time LOOK for each place, SAM takes what came
// within twice that, and lists so many at most (FOUND); where that may not be
// all, `says` tells, but not where a place is gone or SAM may not read it, as
// most people lack some of the usual folders. Each place has a thread, which
// looks at its files too and hands on each AppImage at once, so that one that
// hangs keeps back no other place and nothing that it found before. A tool that
// waits for a dead drive cannot even be ended, but SAM ends all the same: only
// the tool stays until the drive answers, with each list one more for each such
// place. Where a drive falls silent only as SAM itself opens a file, the reply
// comes in time too, but the end of sam-jail may wait (menu.rs).
//
// In the reply no field is ever missing or null; an empty text means none. The
// `path` of an app's AppImage or a file found and the `icon` are exact paths, to
// open and not to show. An app's `name` and what is `shown` of a path are cleaned for showing
// (inspect::clean). What `says` and a row of info() quote, of a broken record
// or a path, is escaped, on one line, but may still pass for markup. All else
// is SAM's own. A path that is no valid text is left out, as SAM's record could
// not hold it.
//
// And what one app may do, switch by switch (info()), or several on one page
// (several()), and the change of that (set()). The words and ratings are those of
// risk.rs, for a switch beside all else that is on, as one can be worse with
// another, but for one line that only a change can give (Change::new). A change is
// compared by what the settings let the app do before and after it, never by its
// keys, and one question may be about the changes of several apps. The person can
// change them for a new app too, on the page that a program shows for the question
// whether to add it (page(), changed(); sam-jail.rs asks).

use crate::display::{offers_wayland, offers_x11};
use crate::inspect::{clean, NAME};
use crate::intake::{Asked, Prepared, Tool};
use crate::permissions::{Access, ExtraFolder, Permissions, ARGUMENTS, VARIABLE};
use crate::places::{self, real_path, unjudged, Host};
use crate::record::{self, hex, AppId, Record, APPS, SEARCHED};
use crate::risk::{always, Question, Risk, Yes};
use crate::{
    boxes, escaped, intake, log, menu, open_read_only, presets, quoted, replace, run, sound, words,
    Error,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{absolute, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use std::{env, fs, io, iter, mem, sync::mpsc, thread};

// What a setting can be, the least first: each value with its title.
type Choices = &'static [(&'static str, &'static str)];
const ON: Choices = &[("off", "Off"), ("true", "On")];
const FULL: Choices = &[("off", "No network"), ("full", "Full network")];
const LEVELS: Choices = &[
    ("off", "No access"),
    ("read-only", "Read-only"),
    ("read-write", "Read & write"),
];

// The setting by which SAM hides the menu entries of others (menu.rs). It is no
// permission and not in the permissions file: the app's folder holds it, and
// put() only takes its values.
pub(crate) const HIDE: &str = "menu.hide_others";
const NESTED: &str = "engine.nested_sandboxes";

// What a person can set: its key in the permissions file, its title, a line of
// what it is for, its choices, and whether it has a label, for a glance at what is
// on. What every app with a window has, or what says little, has none, but never
// something risky. An extra folder's key is "folder:" and its path. The line of a
// folder is empty here, as it names places (about()). Last comes the row's
// `scope` (tell()): PRESET for what a person sets for several apps at once and a
// preset holds; ALL for what they set so too, but no preset holds, as an app may
// not start without it or have no use for it; and ONE for what only an app's own
// page changes, as it is no permission.
type Row<'a> = (&'a str, &'a str, &'a str, Choices, bool, &'static str);
pub(crate) const PRESET: &str = "preset";
const ALL: &str = "apps";
const ONE: &str = "app";

// An app's page, group by group: the title of each, a line of what it is about,
// and its settings. The first is about them all, and the last about what no
// setting changes, so neither has any. Nor has "Launching", as what it holds is a
// text and no choice (rows()).
const GROUPS: [(&str, &str, &[Row<'static>]); 10] = [
    (
        "Overview",
        "How much this app can reach with the settings below.",
        &[],
    ),
    (
        "Network",
        "Internet and connections to services on this computer.",
        &[(
            "network.access",
            "Network access",
            "The internet, your local network and services on this computer.",
            FULL,
            true,
            PRESET,
        )],
    ),
    (
        "Display",
        "How the app shows its windows.",
        &[
            (
                "desktop.wayland",
                "Wayland",
                "Windows on your screen, each app apart from the others.",
                ON,
                false,
                ALL,
            ),
            (
                "desktop.x11",
                "X11 / XWayland",
                "The older way to show windows. Apps that use it can read each other's typing \
                 and windows.",
                ON,
                true,
                ALL,
            ),
        ],
    ),
    (
        "Sound and devices",
        "Audio and hardware the app may use.",
        &[
            (
                "desktop.sound",
                "Sound & microphone",
                "Playing sound, recording the microphone and other apps' sound, and stopping that.",
                ON,
                true,
                PRESET,
            ),
            (
                "desktop.gpu",
                "GPU acceleration",
                "Fast graphics. Most games, browsers and editors need it.",
                ON,
                true,
                ALL,
            ),
            (
                "devices.camera",
                "Webcam",
                "Pictures from your cameras. The app can film you while it runs.",
                ON,
                true,
                PRESET,
            ),
            (
                "devices.game_controllers",
                "Game controllers",
                "Gamepads and joysticks, also those that you plug in later.",
                ON,
                true,
                PRESET,
            ),
        ],
    ),
    (
        FILES,
        "Folders the app can see. Everything else in your home stays hidden, but for your fonts \
         and themes.",
        &[
            (
                "files.user_folders.documents",
                "Documents",
                "",
                LEVELS,
                true,
                PRESET,
            ),
            (
                "files.user_folders.downloads",
                "Downloads",
                "",
                LEVELS,
                true,
                PRESET,
            ),
            (
                "files.user_folders.pictures",
                "Pictures",
                "",
                LEVELS,
                true,
                PRESET,
            ),
            ("files.user_folders.music", "Music", "", LEVELS, true, PRESET),
            ("files.user_folders.videos", "Videos", "", LEVELS, true, PRESET),
            (
                "files.user_folders.desktop",
                "Desktop folder",
                "",
                LEVELS,
                true,
                PRESET,
            ),
            (
                "files.opened_files",
                "Files you open with the app",
                "Each file that you hand to it, for example from the file manager.",
                LEVELS,
                false,
                ALL,
            ),
        ],
    ),
    (
        "Desktop integration",
        "Desktop services the app may use.",
        &[
            (
                "desktop.dbus",
                "Desktop services",
                "Links, file dialogs, printing, notifications and the tray.",
                ON,
                false,
                ALL,
            ),
            (
                "desktop.show_in_folder",
                "Open the file manager",
                "Shows a file that the app saved, in your file manager.",
                ON,
                true,
                PRESET,
            ),
            (
                "desktop.media_keys",
                "Media controls",
                "Media keys, and a screen that stays on while something plays.",
                ON,
                true,
                PRESET,
            ),
            (
                "desktop.screen_sharing",
                "Screen sharing",
                "Your screen or a window, for a video call. Your desktop asks, but often only once.",
                ON,
                true,
                PRESET,
            ),
            (
                "desktop.saved_logins",
                "Passwords & keyring",
                "Your keyring or KWallet. The app can read and change every password in it.",
                ON,
                true,
                PRESET,
            ),
            (
                "desktop.ssh_agent",
                "SSH agent",
                "Your SSH keys, for example for Git. The app can use them as you, but not copy them.",
                ON,
                true,
                ALL,
            ),
            (
                "desktop.input_method",
                "Input method",
                "Typing with Fcitx or IBus, for example in Chinese or Japanese.",
                ON,
                false,
                ALL,
            ),
            (
                "desktop.links_unasked",
                "Open links without asking",
                "Links and files open in other programs without a question.",
                ON,
                true,
                PRESET,
            ),
        ],
    ),
    (LAUNCHING, "How SAM starts this app.", &[]),
    (
        "Menu Entries",
        "How this app appears in your application menu.",
        &[(
            HIDE,
            "Hide other menu entries for this AppImage",
            "Entries of other programs that start it without a sandbox, from the menu or at login.",
            ON,
            false,
            ONE,
        )],
    ),
    (
        "Advanced",
        "Change these only if an app does not work.",
        &[
            (
                "files.all_of_usr",
                "All of /usr",
                "The programs in /usr and what you keep there, read-only. For editors that run compilers.",
                ON,
                true,
                ALL,
            ),
            (
                NESTED,
                "Sandboxes of its own",
                "Browsers, and apps built on a browser engine, usually need this to start.",
                ON,
                false,
                ALL,
            ),
        ],
    ),
    (ALWAYS, "What the app may do whatever you set.", &[]),
];
const FILES: &str = "Files";
const LAUNCHING: &str = "Launching";
const ALWAYS: &str = "Always";
const EXTRAS: [&str; 2] = ["Extra read-only folders", "Extra read/write folders"];

// The `scope` of the row with the key `key`. A folder that a person added is like the
// usual ones. What else is not in GROUPS is for one app alone: a line that only says
// something of it, and a start option, which is made for one program and may hold a
// password. So nothing new gets into a preset unnoticed.
pub(crate) fn scope(key: &Value) -> &'static str {
    let folder = key.as_str().is_some_and(|key| key.starts_with("folder:"));
    let other = if folder { PRESET } else { ONE };
    settings()
        .find(|row| key == row.0)
        .map_or(other, |row| row.5)
}

// All settings, in that order.
fn settings() -> impl Iterator<Item = &'static Row<'static>> {
    GROUPS.iter().flat_map(|group| group.2)
}

// Where people keep AppImages, below the home; found() adds Downloads and what
// the person named. SAM's window names them all in a sentence, "SAM always looks
// in" (its left.rs).
const FOLDERS: [&str; 4] = ["Applications", "AppImages", ".local/bin", "bin"];
// The bounds of the search (see the top of this file). The tool writes each name
// out at once (\c), so that none is lost where its time ends.
const FIND: &str = "-mindepth 1 -maxdepth 3 -xdev -type d ( -name .* -o -name snap ) -prune -o \
                    -type f -printf %p\\0\\c";
const FOUND: usize = 100;
const LOOK: Duration = Duration::from_secs(2);

// All of it, for the home `home` and the runtime folder `runtime`, without
// which SAM could not tell what runs: SAM's apps, beside them those of which the
// person kept only what they saved (`left`), and the files found. What adds that
// were killed left goes first. `says` is empty, or tells that SAM may not have
// found all.
pub fn list(home: &Path, runtime: &Path) -> Value {
    intake::sweep(&home.join(APPS));
    let mut ids: Vec<_> = record::ids(home).collect();
    ids.sort();
    let removed = |id: &AppId| Record::read(home, id).is_ok_and(|r| r.removed);
    let (left, apps): (Vec<_>, Vec<_>) = ids.into_iter().partition(removed);
    let [apps, left] = [apps, left].map(|ids| {
        let all = ids.iter().map(|id| app(home, runtime, id));
        all.collect::<Vec<_>>()
    });
    let (found, says) = found(home);
    json!({"apps": apps, "left": left, "found": found, "says": says})
}

// The files and folders where SAM looks for AppImages too, because the person
// named them, after `change`: one of them, and whether SAM looks there from now
// on. The path of a folder ends with "/" and that of a file does not, so that
// both can be told apart where the drive does not answer. An AppImage or a
// folder must be there to be added, or nobody would notice a name typed wrong;
// SAM keeps its real path, and gives that too, or an empty one where none was
// added. For each there is a link in a folder of SAM's own, which no app reaches
// (place rule 3), named by the checksum of the path; no other link there counts.
// So no file has to be written anew with each change, or read, that could be
// damaged.
pub fn locations(
    home: &Path,
    change: Option<(&Path, bool)>,
) -> Result<(BTreeSet<String>, String), Error> {
    let links = home.join(SEARCHED);
    let link = |at: &str| links.join(hex(&Sha256::digest(at.trim_end_matches('/'))));
    let mut added = String::new();
    if let Some((named, add)) = change {
        let fail = |e| crate::failed(named, e);
        if add {
            // SAM keeps text alone, so a path that is none is not there.
            let at = fs::canonicalize(named).map_err(fail)?;
            added = at.to_string_lossy().into_owned();
            if let Err(why) = seen(added.as_ref()) {
                fs::read_dir(&added).map_err(|_| why)?;
                added.push('/');
            }
            crate::private_folders(&links).map_err(fail)?;
            let _ = fs::remove_file(link(&added));
            symlink(&added, link(&added)).map_err(fail)?;
        } else {
            // As it is written first: it may be gone, or its drive not answer.
            let gone = |at: PathBuf| fs::remove_file(link(&at.to_string_lossy()));
            let real = |_| fs::canonicalize(named).and_then(gone);
            let not = "you added no such path, and SAM always looks into the usual folders";
            let done = absolute(named).and_then(gone).or_else(real);
            done.map_err(|_| crate::failed(named, not))?;
        }
    }
    let kept = fs::read_dir(&links).into_iter().flatten().flatten();
    let kept = kept.filter_map(|kept| {
        let at = fs::read_link(kept.path()).ok()?;
        let at = at.to_str()?;
        (at.starts_with('/') && link(at) == kept.path()).then_some(at.into())
    });
    Ok((kept.collect(), added))
}

// The app `id`: its ID, its name, its icon's file, whether it runs, and its
// state: "ready"; "review", where the person looks at its settings first;
// "add-again", where they add its AppImage again first; or "broken", where SAM
// cannot use its files. `says` tells why. `path` is its AppImage's exact path,
// `shown` the same as it may be shown, `terminal` whether it is a terminal
// program, `failed` whether its last start failed soon (log::fails), and `lost` what
// its starts that run lack of Landlock (run::lost).
fn app(home: &Path, runtime: &Path, id: &AppId) -> Value {
    let (state, says) = match Record::kept(home, id, true) {
        Ok((r, ..)) if r.removed => (
            "add-again",
            "You removed it and kept what it saved. Add its AppImage again to use that.".into(),
        ),
        Ok((r, ..)) if r.adding => (
            "add-again",
            "SAM has not finished taking its changed AppImage.".into(),
        ),
        // As a start takes it (run.rs), but for the content.
        Ok((r, ..)) => match fs::metadata(&r.appimage) {
            Ok(m) if m.len() == r.fingerprint.size => ("ready", String::new()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (
                "ready",
                "Its AppImage is gone. The app starts all the same.".into(),
            ),
            _ => (
                "add-again",
                "Its AppImage changed since SAM unpacked it, or SAM cannot look at it.".into(),
            ),
        },
        Err(Error::Declined { answer, why }) => (answer, why),
        Err(e) => ("broken", e.to_string()),
    };
    let record = Record::read(home, id).ok();
    let name = record.as_ref().map(|r| clean(&r.name, NAME));
    let name = name.filter(|n| !n.is_empty());
    let at = record.as_ref().and_then(|r| r.appimage.to_str());
    let at = at.unwrap_or_default();
    let icons = ["icon.png", "icon.svg"].map(|i| id.folder(home).join(i));
    // An update whose picture is of the other kind leaves the old one, which the
    // menu entry may name, so the newest is the app's.
    let written = |icon: &&PathBuf| fs::metadata(icon).and_then(|m| m.modified()).ok();
    let icon = icons.iter().filter(|i| i.is_file()).max_by_key(written);
    json!({
        "app": id.as_str(),
        "name": name.as_deref().unwrap_or(id.as_str()),
        "icon": icon.and_then(|i| i.to_str()).unwrap_or_default(),
        "running": !run::running(runtime, id).is_empty(),
        "state": state,
        "says": says,
        "path": at,
        "shown": clean(at, 4096),
        "terminal": record.as_ref().is_some_and(|r| r.terminal),
        "failed": log::last_failed(home, id),
        "lost": run::lost(runtime, id),
    })
}

// All an app's page shows of the app `id`: what the list says of it; what SAM
// tells of the entries of others that start its AppImage (menu::others), for
// which each call reads the menu's entries; and its settings (tell()): the rows,
// one for each thing it may always do and for each setting, on or off. An app
// that is broken has no rows, and one that was removed neither HIDE's nor such
// entries: SAM brought them back itself.
pub fn info(host: &Host, id: &str) -> Result<Value, Error> {
    let id = AppId::there(host.home(), id)?;
    let mut data = app(host.home(), host.runtime(), &id);
    data["others"] = json!(menu::others(host, &id, false).2);
    tell(&mut data, own(host, &id, false).unwrap_or_default());
    Ok(data)
}

// The rows of the app `id` alone, or why SAM has none; with `checked` also where
// its settings changed outside SAM (Record::kept).
fn own(host: &Host, id: &AppId, checked: bool) -> Result<Vec<Value>, Error> {
    let (r, permissions, _) = Record::kept(host.home(), id, checked)?;
    let always = always(&r.appimage, r.x86_32);
    let shows = id.folder(host.home()).join("hidden").is_file();
    let hides = (!r.removed).then_some(!shows);
    let rows = rows(host, always, &r.granted, &permissions, &r.proposed, hides);
    Ok(rows)
}

// One page for the apps `ids`, each named once, in the form of info(), but with
// nothing that only the list says of an app. SAM takes no lock for it, and
// follows the links in the settings folders once for all apps. An app that it
// cannot show, or whose settings need a review first, is only in `left_out`, a
// sentence with why, and all others are shown; where none is, that is the error.
//
// The rows are those of each app alone (own()), and those that say the same
// setting has the same value are one, with the `apps` that have it. So a setting
// has a row for each of its values, the least first, and a folder that a person
// added has none for the apps without it. Apps that may change a folder which SAM
// shows them read-only all the same have a row of their own for that value, or it
// would say so of the others too, and so have those that still reach a folder which
// is off. A row without choices is one with another only where both say the same. The
// `rating` and the `words` of a row are those of the app for which it is riskiest, or
// of the first of these, and the rating of each choice is the highest that it would
// bring to one of them. A `proposal`, a `hint` or what the computer `lacks` is there
// only where it holds for each app of the row.
pub fn several(host: &Host, ids: &[&str]) -> Result<Value, Error> {
    let followed = host.followed(true);
    let host = followed.as_ref().unwrap_or(host);
    // A folder that a place rule refuses is worse than any other.
    let rated = |of: &Value| {
        let at = RISKS.iter().position(|risk| of["rating"] == json!(risk));
        (of["rating"] == "refused", at)
    };
    let (mut all, mut left_out) = (BTreeMap::new(), vec![]);
    for id in ids {
        let own = AppId::there(host.home(), id).and_then(|id| own(host, &id, true));
        let own = own.map_err(|why| left_out.push(leaves_out(id, &why)));
        for row in own.into_iter().flatten() {
            let text = |part: &str| row[part].as_str().unwrap_or_default().to_owned();
            let (key, choices) = (text("key"), row["choices"].as_array());
            let mut choices = choices.into_iter().flatten();
            let chosen = choices.position(|choice| choice["value"] == row["value"]);
            // What must be the same for one row, too: all that one without
            // choices says, and of any other why SAM shows its folder read-only
            // all the same, a sentence that places.rs begins so, and through which
            // folder the app reaches one that is off.
            let words = text("words");
            let same = chosen.map_or(0, |_| words.find("; SAM shows ").unwrap_or(words.len()));
            // Its place among those that tell() leaves in this order: what is no
            // setting, or adds a variable, comes last.
            let at = (
                key.is_empty() || key == VARIABLE,
                key,
                chosen,
                words[same..].to_owned() + &text("reached"),
            );
            let (one, apps) = all.entry(at).or_insert_with(|| (row.clone(), vec![]));
            for part in ["proposal", "hint", "lacks"] {
                if one[part] != row[part] {
                    one[part] = "".into();
                }
            }
            if rated(&row) > rated(one) {
                for part in ["rating", "words"] {
                    one[part] = row[part].clone();
                }
            }
            if rated(&row["through"]) > rated(&one["through"]) {
                one["through"] = row["through"].clone();
            }
            let has = one["choices"].as_array_mut().into_iter().flatten();
            for (has, brings) in iter::zip(has, row["choices"].as_array().into_iter().flatten()) {
                if rated(brings) > rated(has) {
                    *has = brings.clone();
                }
            }
            // A file by hand may name a folder twice.
            if apps.last() != Some(id) {
                apps.push(*id);
            }
        }
    }
    if left_out.len() == ids.len() {
        return Err(failed(left_out.join("\n")));
    }
    let rows = all.into_values().map(|(mut row, apps)| {
        row["apps"] = json!(apps);
        row
    });
    let mut data = json!({"left_out": left_out});
    tell(&mut data, rows.collect());
    data["groups"][0]["line"] = "How much these apps can reach with the settings below.".into();
    Ok(data)
}

// The sentence on the app `id`, which SAM passes over where a person names
// several, and `why`.
fn leaves_out(id: &str, why: &Error) -> String {
    format!("SAM leaves out {id}: {why}")
}

const RISKS: [Risk; 4] = [
    Risk::Harmless,
    Risk::SomeAccess,
    Risk::ThinkTwice,
    Risk::Dangerous,
];

// Puts into the reply `data` the `rows` of a page, in the order of words.rs, and last
// those that it does not name; the `areas` in which that places them, each with the
// titles of what is on elsewhere and has `reached` into it; the `groups`; how risky all
// that is on is together (`risk`), as the riskiest row, or empty where nothing is; and
// what `raises` it, in a sentence, a folder at two levels only once. A folder that a
// place rule refuses has no rating of its own: with it no app starts. "off" is a value
// like any other where a row has no choices. Each row gets its `area`, or an empty one,
// what words.rs says of it (`short` and `more`), its `scope`, which tells whether the
// setting is one for several apps, and for a preset (Row), and an empty list of `apps`
// where it has none yet: only a page of several apps names them (several()).
pub(crate) fn tell(data: &mut Value, mut rows: Vec<Value>) {
    for row in &mut rows {
        let of = words::of(&row["key"]).unwrap_or_default();
        let (_, area, [_, short, with, without, know]) = of;
        row["area"] = area.into();
        // A folder has its path there already (rows()).
        if !short.is_empty() {
            row["short"] = short.into();
        }
        row["more"] = json!({"with": with, "without": without, "know": know});
        row["scope"] = scope(&row["key"]).into();
        if row["apps"].is_null() {
            row["apps"] = json!([]);
        }
    }
    rows.sort_by_cached_key(|row| words::of(&row["key"]).map_or(usize::MAX, |of| of.0));
    let is_on = |row: &&Value| row["value"] != "off" || row["choices"][0].is_null();
    let areas = words::AREAS.map(|(title, reach, _)| {
        let on = rows.iter().filter(is_on);
        let on = on.filter(|row| reach.iter().any(|key| row["key"] == *key));
        let on: Vec<_> = on.filter_map(|row| row["title"].as_str()).collect();
        json!({"title": title, "reached": on.join(", ")})
    });
    data["areas"] = json!(areas);
    (data["risk"], data["raises"]) = ("".into(), "".into());
    for risk in RISKS {
        let on = rows.iter().filter(is_on);
        let on = on.filter(|row| row["rating"] == json!(risk));
        let mut titles: Vec<_> = on.filter_map(|row| row["title"].as_str()).collect();
        titles.dedup();
        if !titles.is_empty() {
            data["risk"] = json!(risk);
            data["raises"] = match risk {
                Risk::Harmless => "Nothing that is on raises it".into(),
                _ => format!("Set by the riskiest: {}", titles.join(", ")).into(),
            };
        }
    }
    let groups = GROUPS.map(|(title, line, _)| json!({"title": title, "line": line}));
    data["groups"] = json!(groups);
    data["rows"] = rows.into();
}

// The page of the new app `it`, which SAM looked at and asks about, with the
// settings `asked`: how it `calls` itself, a sentence of SAM's; its AppImage's
// path as it may be `shown`; what SAM did with it so far (`says`); and its
// settings, in the form of info(). The page has no icon, as no program outside
// the box is to draw a picture of the app's before the yes.
//
// `always` is what the question lists that the app may do anyway, and `may`
// what it lists of the settings, the granted folders first
// (Permissions::grants). The row of a granted folder holds the question's own
// line, and is not judged anew: a yes stores the places of `asked`, wherever a
// link leads by now. `host` judges only what the app has not.
pub fn page(
    host: &Host,
    it: &Prepared,
    asked: &Asked,
    calls: &str,
    always: Vec<(Risk, String)>,
    may: &[(Risk, String)],
) -> Value {
    let ran = match it.by {
        Tool::Itself => "Only its own unpacker has run, in that box",
        _ => "Nothing of it has run",
    };
    let says = format!(
        "SAM unpacked this app in a sealed box to look at it. {ran}, and SAM keeps nothing of it \
         unless you create its sandbox. SAM also hides menu entries of other programs that start \
         this AppImage without a sandbox, and you can bring them back."
    );
    let mut rows = rows(
        host,
        always,
        &asked.judged.granted(),
        &asked.permissions,
        &it.proposed,
        None,
    );
    let folders = iter::zip(folders(&asked.permissions), &asked.judged.shown);
    for (((folder, access), shown), (risk, words)) in folders.zip(may) {
        let path = folder.to_string_lossy();
        let key = match folder.is_absolute() {
            true => format!("folder:{path}"),
            false => format!("files.user_folders.{}", path.to_lowercase()),
        };
        let (line, at) = about(host.home(), &path, Some(shown.real.clone()));
        let short = beside(&at, shown.read_only_because.as_slice());
        let words = iter::once(words).chain(&shown.read_only_because);
        let words: Vec<_> = words.cloned().collect();
        for row in rows.iter_mut().filter(|row| row["key"] == key) {
            (row["line"], row["short"]) = (json!(line), json!(short));
            (row["rating"], row["words"]) = (json!(risk), words.join("; ").into());
            row["choices"][access as usize + 1]["rating"] = json!(risk);
        }
    }
    let shown = clean(&it.appimage.to_string_lossy(), 4096);
    let mut page = json!({"calls": calls, "shown": shown, "says": says});
    tell(&mut page, rows);
    page
}

// The settings `asked` of a new app with `changes`, each a key and its value, or with
// what a preset holds (wanted()), as set() does it, but with all places judged anew, as
// an add stores them all; and where each folder led in `asked`, by its name, as the
// change may have put another in front of it. A folder that is new there led nowhere
// else. Last come the changes that take these back, each key with its value behind it
// (now()). HIDE is no part of `asked`, so a change of it would be lost.
pub fn changed(
    host: &Host,
    asked: &Asked,
    changes: &[(&str, &str)],
) -> Result<(Asked, Vec<String>, Vec<String>), Error> {
    if changes.iter().any(|change| change.0 == HIDE) {
        return Err(failed(format!(
            "SAM can set \"{HIDE}\" once it has the app"
        )));
    }
    let mut then = asked.permissions.clone();
    let presets = &mut BTreeMap::new();
    let changes = wanted(host.home(), &then, changes, presets)?;
    for (key, to) in &changes {
        put(&mut then, key, to)?;
    }
    let [was, is] = [&asked.permissions, &then].map(|of| now(Path::new(""), of, &changes));
    let undo = was.difference(&is).flatten().cloned().collect();
    let then = Asked::of(host, toml::to_string(&then).map_err(failed)?)?;
    let places = |of: &Asked| iter::zip(folders(&of.permissions), of.judged.granted());
    let before = places(&then).map(|(folder, now)| {
        let was = places(asked).find(|was| was.0 .0 == folder.0);
        was.map_or(now, |was| was.1)
    });
    let before = before.collect();
    Ok((then, before, undo))
}

// The rows of an app with `permissions` that may do what `always` says anyway,
// and whose folders led to `led` when the person confirmed them, or as SAM
// judged them last. `value` is what is set. `rating` and `words` tell what the
// setting gives the app beside all others that are on, and for one that is off,
// what its first choice would give; or "refused", and why a place rule refuses
// the folder. For a folder that the app may change but SAM shows read-only,
// `words` say so, and why. Each choice has the `rating` that it would bring in
// the same way, and "off" an empty one, but where the app could then change
// what it may only read now. `label` is the title, or what the network is set
// to, and empty for what is off; all extra folders that the app may only read
// share one, and so do those that it may change, and all start options. The folders
// that the person added, on or off, stand in the order of their paths. `short` is the
// path of a folder, where that leads elsewhere, and why SAM shows it read-only all the
// same, and is empty for all else (tell()). A row without choices only says something,
// but for the one by which the person adds a folder, and those that take a text
// (takes_text()): the start options, each with its whole text and the question's own
// line (starts()), and the one that adds a variable. The links in the settings folders
// and the start places are followed once for all rows; where that fails, each folder's
// row tries it itself and says why.
//
// `proposed` is the permissions text that SAM proposed for the app (record.rs).
// Where a setting is another there, `proposal` says so: SAM recommends only to
// turn off, as it goes by what the app says of itself (propose.rs), and it says
// nothing of an extra folder, which it never proposes. `hint` is what the app
// may miss by the setting (hint()), and `lacks` what this computer lacks for one
// that is on: Wayland only where the app cannot use X11 either, but X11 always,
// as many apps know nothing else; and a folder that is not there. `reached` says of a
// folder that is off through which one that is on the app reaches it all the same, and
// at which level: one whose place is or holds its place. Where there are several, it
// names one with the widest level, and `through` has that level as a `value`, and the
// highest `rating` of them all, by the places where they lead. All of these are empty
// where there is nothing to say.
//
// `hides` is whether HIDE is on. It gives the app nothing, so its row has no
// rating and no proposal; a new app has no such row yet, and a removed one none
// any more.
fn rows(
    host: &Host,
    always: Vec<(Risk, String)>,
    led: &[String],
    permissions: &Permissions,
    proposed: &str,
    hides: Option<bool>,
) -> Vec<Value> {
    let followed = host.followed(true);
    let host = followed.as_ref().unwrap_or(host);
    let proposed = Permissions::parse(proposed).ok();
    let missed = hint(permissions);
    // Where each folder that is on leads: as the person confirmed it, else as SAM looks,
    // as for an app that needs a review.
    let on = folders(permissions);
    let leads = |(at, (folder, _)): (usize, &(PathBuf, Access))| {
        let now = || real_path(&unjudged(host.home(), &folder.to_string_lossy()));
        let now = || now().unwrap_or_default().to_string_lossy().into();
        led.get(at).cloned().unwrap_or_else(now)
    };
    let places: Vec<String> = on.iter().enumerate().map(leads).collect();
    let risks = permissions.grants(host.home(), &[], &places).into_iter();
    let on = iter::zip(&on, &places).zip(risks.map(|(risk, _)| risk));
    let on: Vec<_> = on.collect();
    let var = |name: &str| env::var_os(name);
    let x11 = offers_x11(var);
    let shows = offers_wayland(host, var) || x11 && permissions.desktop.x11;
    let line = |group: &str, key: &str, title: &str, line: &str| {
        json!({"group": group, "key": key, "title": title, "line": line, "short": "",
               "value": "", "rating": "", "words": "", "label": "", "proposal": "",
               "hint": "", "lacks": "", "reached": "",
               "through": {"value": "", "rating": ""}, "choices": []})
    };
    let setting = |group: &str, row: Row, at: usize| {
        let (key, title, line, choices, label, _) = row;
        let mut through = json!({"value": "", "rating": ""});
        let (line, path, reached, none) = match line {
            "" => {
                let path = key.strip_prefix("folder:");
                let name = path.unwrap_or(title.trim_end_matches(" folder"));
                let real = real_path(&unjudged(host.home(), name)).ok();
                // By the paths of the places, and never by one that is no path.
                let holds = |((_, place), _): &&((_, &String), _)| {
                    let lies = real.as_ref().is_some_and(|real| real.starts_with(place));
                    at == 0 && place.starts_with('/') && lies
                };
                let holds = on.iter().filter(holds);
                let widest = holds.clone().max_by_key(|((of, _), _)| of.1 as usize);
                let reached = widest.map(|(((folder, access), _), _)| {
                    let (folder, level) = (quoted(folder), LEVELS[*access as usize + 1]);
                    let rating = holds.map(|(_, risk)| risk).max();
                    through = json!({"value": level.0, "rating": rating});
                    let level = level.1;
                    format!("The app still reaches this folder through {folder} ({level}).")
                });
                let (line, path) = about(host.home(), name, real.clone());
                let none = real.filter(|real| matches!(real.try_exists(), Ok(false)));
                let none = none.map(|real| not_there(&real)).unwrap_or_default();
                (line, path, reached.unwrap_or_default(), none)
            }
            _ => (
                line.into(),
                Default::default(),
                String::new(),
                String::new(),
            ),
        };
        let brings = |(gives, _): &(&str, &str)| {
            if key == HIDE {
                let words =
                    "SAM looks for them when you add the app and when you turn this on, also again";
                return ("".into(), words.into(), vec![]);
            }
            let off = *gives == "off";
            let changes = [(key, "off"), (key, *gives)];
            match Change::new(host, permissions, led, &changes[off as usize..]) {
                Ok(with) if off && with.may.is_empty() => ("".into(), String::new(), vec![]),
                Ok(with) => {
                    let all = Question::new(Yes::Allow, "", "", String::new(), with.may);
                    let words = all.may.iter().map(|(_, words)| words);
                    let words: Vec<_> = words.chain(&with.read_only).cloned().collect();
                    (json!(all.risk()), words.join("; "), with.read_only)
                }
                Err(e) => ("refused".into(), e.to_string(), vec![]),
            }
        };
        let all: Vec<_> = choices.iter().map(brings).collect();
        let (rating, words, read_only) = &all[at.max(1)];
        let short = beside(&path, read_only);
        let each = iter::zip(choices, &all);
        let each = each.map(
            |(choice, brings)| json!({"value": choice.0, "title": choice.1, "rating": brings.0}),
        );
        let never = key.starts_with("folder:") || key == HIDE;
        let then = proposed.as_ref().filter(|_| !never);
        let then = then.map_or(at, |then| value(then, key, choices));
        let proposal = match then.cmp(&at) {
            Less => format!("SAM recommends: {}", choices[then].1),
            Equal => String::new(),
            Greater => format!("SAM proposed: {}", choices[then].1),
        };
        let hint = missed.as_ref().filter(|hint| hint.0 == key);
        let lacks = match key {
            _ if at == 0 => "",
            "desktop.wayland" if !shows => {
                "SAM found no Wayland display for this app, so it can open no window"
            }
            "desktop.x11" if !x11 => {
                "SAM found no X11 display for this app, so it can open no window through X11"
            }
            "desktop.sound" if !sound::offered(host) => {
                "PipeWire is not installed or does not run, so the app has no sound"
            }
            _ => &none,
        };
        let label = match key {
            _ if at == 0 || !label => "",
            "network.access" => choices[at].1,
            _ if key.starts_with("folder:") => EXTRAS[at - 1],
            _ => title,
        };
        json!({"group": group, "key": key, "title": title, "line": line, "short": short,
               "value": choices[at].0, "rating": rating, "words": words, "label": label,
               "proposal": proposal, "hint": hint.map_or("", |hint| &hint.1),
               "lacks": lacks, "reached": reached, "through": through,
               "choices": each.collect::<Vec<_>>()})
    };
    let mut rows = vec![];
    for (group, _, settings) in GROUPS {
        for row in settings {
            let at = match (row.0, hides) {
                (HIDE, None) => continue,
                (HIDE, Some(on)) => on as usize,
                _ => value(permissions, row.0, row.3),
            };
            rows.push(setting(group, *row, at));
        }
        if group == FILES {
            let files = &permissions.files;
            let on = files.extra_folders.iter();
            let on = on.map(|folder| (&folder.path, folder.access as usize + 1));
            let mut own: Vec<_> = files.folders_off.iter().map(|path| (path, 0)).collect();
            own.extend(on);
            own.sort();
            for (path, at) in own {
                let path = path.to_string_lossy();
                let (key, title) = (format!("folder:{path}"), escaped(&path));
                let row = (&key[..], &title[..], "", LEVELS, true, PRESET);
                rows.push(setting(group, row, at));
            }
            rows.push(line(group, "folder:", "Add a _Folder…", ""));
        }
        if group == LAUNCHING {
            for (key, value, words) in permissions.launch.starts() {
                let (title, about) = match key.strip_prefix(VARIABLE) {
                    Some(name) => (name, "The app gets it at each start."),
                    None => (
                        "Launch arguments",
                        "Options for the app, cut at spaces, also inside quotes, such as \
                         --disable-gpu. One at the end that waits for a value takes the first \
                         file that you open. No password here: others on this computer can read it.",
                    ),
                };
                let mut row = line(group, &key, title, about);
                if !value.is_empty() {
                    (row["value"], row["label"]) = (value.into(), "Start options".into());
                    (row["rating"], row["words"]) = (json!(Risk::ThinkTwice), words.into());
                }
                rows.push(row);
            }
            let about =
                "Small settings that an app reads when it starts, such as QT_SCALE_FACTOR=1.5.";
            rows.push(line(group, VARIABLE, "Environment variables", about));
        }
    }
    // A title for each line of it: zip would drop one without.
    let titles = [
        ("Its AppImage", "The file that the app came from."),
        ("32-bit programs", "The app starts with one."),
    ];
    for ((title, about), (risk, words)) in iter::zip(titles, always) {
        let mut row = line(ALWAYS, "", title, about);
        (row["rating"], row["words"]) = (json!(risk), words.into());
        rows.push(row);
    }
    rows
}

// The line of the folder `name`, a user folder's name or any other's path: which
// one it is, and where it leads, if elsewhere. That is `now`; where SAM cannot tell,
// the line says nothing of it. And for beside() its path, with "~" for the home, and
// what the line says of the place, or nothing.
fn about(home: &Path, name: &str, now: Option<PathBuf>) -> (String, [String; 2]) {
    let at = unjudged(home, name);
    let leads = now.filter(|now| *now != at);
    let leads = leads.map(|now| format!(", which leads to {} now", quoted(now)));
    let leads = leads.unwrap_or_default();
    let path = Path::new("~").join(at.strip_prefix(home).unwrap_or(&at));
    let path = escaped(&path.to_string_lossy());
    let says = match name.starts_with('/') {
        true => "A folder beside those above".into(),
        false => format!("Your files in {path}"),
    };
    (format!("{says}{leads}."), [path, leads])
}

// What stands beside the switch of a folder: its path, where it leads, and why SAM
// shows it read-only. Where more than the path stands there, that is in quotes, so that
// a program can tell a folder's name from words of SAM's.
fn beside([path, leads]: &[String; 2], read_only: &[String]) -> String {
    let more = read_only.iter().map(|why| format!("; {why}"));
    let more = leads.clone() + &more.collect::<String>();
    match &more[..] {
        "" => path.clone(),
        _ => format!("\"{path}\"{more}"),
    }
}

// What SAM says where a folder that is on leads to `place` and none is there. That is
// no error, as it may lie on a drive that is not plugged in, but a name typed wrong
// looks the same, so the person has to see the path. An app that runs sees a folder
// made meanwhile only where it lies in another one that the app has.
fn not_there(place: &Path) -> String {
    format!(
        "There is no folder {} now, so the app does not see it. Create it or connect its drive, \
         and the app sees it at its next start.",
        quoted(place)
    )
}

// The title of the setting `key` on an app's page.
pub(crate) fn title(key: &str) -> &str {
    settings().find(|row| row.0 == key).map_or(key, |row| row.1)
}

// What the app may miss most by its settings `permissions`, with the key of the
// setting that is off. Without the network it has no logins that it could
// forget, so SAM names one of the two at most.
pub fn hint(permissions: &Permissions) -> Option<(&'static str, String)> {
    let says = [
        ("network.access", "The app has no internet"),
        ("desktop.saved_logins", "The app may forget your logins"),
    ];
    says.into_iter().find_map(|(key, says)| {
        let row = settings().find(|row| row.0 == key)?;
        let off = value(permissions, key, row.3) == 0;
        off.then(|| (key, format!("{says}, as \"{}\" is off for it", row.1)))
    })
}

// Which of its `choices` the setting `key` has in `permissions`, by its place
// there: the one that changes nothing, or the first, which is "off".
fn value(permissions: &Permissions, key: &str, choices: Choices) -> usize {
    let same = |choice: &(&str, &str)| {
        let mut then = permissions.clone();
        put(&mut then, key, choice.0).is_ok() && then == *permissions
    };
    choices.iter().position(same).unwrap_or(0)
}

// Whether a person gives the setting `key` a text and not one of some choices. An
// empty text takes it away.
pub fn takes_text(key: &str) -> bool {
    key == ARGUMENTS || key.starts_with(VARIABLE)
}

// The value of the setting `key`, one with choices, in `permissions`.
fn set_to(permissions: &Permissions, key: &str) -> &'static str {
    let choices = settings().find(|row| row.0 == key).map_or(LEVELS, |r| r.3);
    choices[value(permissions, key, choices)].0
}

// Each setting that `changes` name, by its key, with the value it has now in an app
// with the folder `app` and with `permissions`. For a folder that is not on, this is
// "listed" where it is off in the app's list, and "remove" where it is not there, so
// that `undo` gives back the one or the other. No row has these two values. One that a
// file by hand names twice has the lesser level, as in the box.
fn now(app: &Path, permissions: &Permissions, changes: &[(String, &str)]) -> BTreeSet<[String; 2]> {
    let has = |(key, _): &(String, _)| {
        let mut starts = permissions.launch.starts();
        let to = match &key[..] {
            HIDE => ON[usize::from(!app.join("hidden").is_file())].0,
            text if takes_text(text) => starts.find(|s| s.0 == text).map_or("", |s| s.1),
            _ => match key.strip_prefix("folder:").map(Path::new) {
                Some(path) => {
                    let files = &permissions.files;
                    let off = usize::from(files.folders_off.contains(path));
                    let on = files.extra_folders.iter().filter(|f| f.path == path);
                    let least = on.map(|f| f.access as usize + 1).min();
                    least.map_or(["remove", "listed"][off], |at| LEVELS[at].0)
                }
                None => set_to(permissions, key),
            },
        };
        [key.clone(), to.into()]
    };
    changes.iter().map(has).collect()
}

// Sets `key` to `value` in `permissions`, both as a row holds them. A folder that is
// "off" stays in the app's list, and "remove" takes it off that, whether it is on or
// off; "listed" is "off" also for one that is not there, as only `undo` needs it
// (now()). It fails with what is possible for a key or a value that SAM does not know,
// and where the folder or the variable to take away is not there.
pub(crate) fn put(permissions: &mut Permissions, key: &str, value: &str) -> Result<(), Error> {
    if takes_text(key) {
        let launch = &mut permissions.launch;
        match key.strip_prefix(VARIABLE) {
            None => launch.arguments = value.into(),
            Some(name) if value.is_empty() => {
                launch.variables.remove(name).ok_or_else(|| {
                    let name = quoted(name);
                    failed(format!(
                        "there is no variable {name} that SAM could take away"
                    ))
                })?;
            }
            Some(name) => drop(launch.variables.insert(name.into(), value.into())),
        }
        return Ok(());
    }
    let path = key.strip_prefix("folder:").map(Path::new);
    let known = settings().find(|row| row.0 == key).map(|row| row.3);
    let Some(choices) = known.or(path.map(|_| LEVELS)) else {
        let keys: Vec<_> = settings().map(|row| row.0).collect();
        return Err(failed(format!(
            "SAM can set no {}. It can set {}, {ARGUMENTS}, folder:PATH for the folder PATH, and \
             {VARIABLE}NAME for the variable NAME",
            quoted(key),
            keys.join(", ")
        )));
    };
    let mut values: Vec<_> = choices.iter().map(|c| c.0).collect();
    if path.is_some() {
        values.extend(["remove", "listed"]);
    }
    if !values.contains(&value) {
        return Err(failed(format!(
            "{} can be one of these: {}; not {}",
            quoted(key),
            values.join(", "),
            quoted(value)
        )));
    }
    if key == HIDE {
        return Ok(());
    }
    if let Some(path) = path {
        // As "~/Work", since no shell writes the home in its place here.
        if !path.is_absolute() {
            return Err(failed(format!(
                "{} is not the full path of a folder. Write all of it, such as \
                 folder:/home/NAME/Work",
                quoted(path)
            )));
        }
        let (on, off) = (
            &mut permissions.files.extra_folders,
            &mut permissions.files.folders_off,
        );
        let there = on.iter().any(|f| f.path == path);
        // It is in one of the two lists at most (Permissions::parse).
        let was_off = off.remove(path);
        let access = match value {
            "read-only" => Access::ReadOnly,
            "read-write" => Access::ReadWrite,
            _ if !there && !was_off && value != "listed" => {
                let path = quoted(path);
                return Err(failed(format!(
                    "there is no folder {path} that SAM could take away"
                )));
            }
            _ => {
                on.retain(|f| f.path != path);
                if value != "remove" {
                    off.insert(path.into());
                }
                return Ok(());
            }
        };
        if there {
            let same = on.iter_mut().filter(|f| f.path == path);
            same.for_each(|f| f.access = access);
        } else {
            let path = path.into();
            on.push(ExtraFolder { path, access });
        }
        return Ok(());
    }
    let mut all = toml::Value::try_from(&*permissions).map_err(failed)?;
    let (table, name) = key.rsplit_once('.').unwrap_or_default();
    let table = table.split('.').fold(&mut all, |all, part| &mut all[part]);
    if let Some(table) = table.as_table_mut() {
        // What is missing is off.
        table.remove(name);
        if value != "off" {
            let value = value.parse().map_or(value.into(), toml::Value::Boolean);
            table.insert(name.into(), value);
        }
    }
    *permissions = all.try_into().map_err(failed)?;
    Ok(())
}

// What `changes`, each a key and its value, ask for in an app with the settings `was`.
// In place of settings they may name one preset, as "like" with the value
// "preset:NAME": then it is what gives the app what that one holds. `presets` keeps
// what SAM read, so that all apps of one question get the same, whatever becomes of
// the file meanwhile.
fn wanted<'a>(
    home: &Path,
    was: &Permissions,
    changes: &[(&str, &'a str)],
    presets: &mut BTreeMap<&'a str, Permissions>,
) -> Result<Vec<(String, &'a str)>, Error> {
    let [("like", from)] = changes else {
        return Ok(changes.iter().map(|c| (c.0.to_owned(), c.1)).collect());
    };
    let name = from.strip_prefix("preset:").unwrap_or_default();
    if !presets.contains_key(name) {
        presets.insert(name, presets::read(home, name)?);
    }
    Ok(instead(was, &presets[name]))
}

// The changes that give an app with the settings `was` what the preset `to` holds,
// and take what the preset lacks: a folder that the person added is off then, and
// stays in the app's list. One that is off in the preset adds nothing. What no
// preset holds stays. Each key comes once: "off" and then on again would make what
// the app has already new (Change::new).
fn instead(was: &Permissions, to: &Permissions) -> Vec<(String, &'static str)> {
    let keys = settings().filter(|row| row.5 == PRESET);
    let own = [was, to].into_iter().flat_map(|of| &of.files.extra_folders);
    // As paths, since put() finds a folder also where it is spelled in another way.
    let own: BTreeSet<_> = own.map(|folder| &folder.path).collect();
    let own = own.iter().map(|path| format!("folder:{}", path.display()));
    keys.map(|row| row.0.to_owned())
        .chain(own)
        .map(|key| {
            let to = set_to(to, &key);
            (key, to)
        })
        .collect()
}

// What `changes` take from an app with the settings `was`, by the titles on its page:
// the settings, not the access, as another one may still give that. First what is not
// below the settings `proposed`, then what is. A key that comes twice counts twice, as
// in Change::new: "off" and then on again takes the setting and gives it anew.
fn takes(was: &Permissions, proposed: &Permissions, changes: &[(String, &str)]) -> [String; 2] {
    let mut takes = [vec![], vec![]];
    for (key, to) in changes {
        let still = match (set_to(was, key), *to) {
            (had, "off") if had != "off" => "",
            ("read-write", "read-only") => " (stays read-only)",
            _ => continue,
        };
        let less = ![*to, "off"].contains(&set_to(proposed, key));
        let name = quoted(title(key.trim_start_matches("folder:")));
        takes[usize::from(less)].push(name + still);
    }
    takes.map(|what| what.join(", "))
}

// The settings `all` without those that no preset holds, and so without start options.
// A folder that a file by hand names twice has its last level.
pub(crate) fn shared(mut all: Permissions) -> Result<Permissions, Error> {
    all.launch = Default::default();
    for ExtraFolder { path, access } in all.files.extra_folders.clone() {
        let key = format!("folder:{}", path.display());
        put(&mut all, &key, LEVELS[access as usize + 1].0)?;
    }
    for row in settings().filter(|row| row.5 != PRESET) {
        put(&mut all, row.0, "off")?;
    }
    Ok(all)
}

// The rows of the preset `preset`, as an app's page has them.
pub(crate) fn sheet(host: &Host, preset: &Permissions) -> Vec<Value> {
    let led = places::judge(host, preset, &[]).map(|all| all.granted());
    let mut rows = rows(host, vec![], &led.unwrap_or_default(), preset, "", None);
    rows.retain(|row| scope(&row["key"]) == PRESET);
    rows
}

// An error that says `why`.
pub(crate) fn failed(why: impl ToString) -> Error {
    Error::Failed(why.to_string())
}

// The folders `permissions` grant, in the order of Judged::granted: a user
// folder by its name, which no extra folder's path can be, as that is
// absolute.
fn folders(permissions: &Permissions) -> Vec<(PathBuf, Access)> {
    let files = &permissions.files;
    let user = files.user_folders.iter();
    let user = user.map(|(folder, access)| (format!("{folder:?}").into(), *access));
    let extra = files.extra_folders.iter();
    user.chain(extra.map(|e| (e.path.clone(), e.access)))
        .collect()
}

// An app's settings after a change: the text SAM stores, where each granted
// folder leads (Record::granted), and what the app may do that it could not
// before. `asks` says whether SAM needs a yes for it whatever its rating, as a folder
// whose access rises leads elsewhere than the person confirmed, or a new one, but for
// the user folders, elsewhere than to its own path, or the record lacks a folder's
// place; or as the person named a preset and no setting (set()). HOME counts as the
// home's own path, also where it leads there over a link. `fails` says whether the app
// may stop working, which only set() can tell. `read_only` says why a folder newly
// granted read-write is shown read-only all the same, and `none` which folder that is
// newly granted, or whose access rises, is not there.
struct Change {
    text: String,
    places: Vec<String>,
    may: Vec<(Risk, String)>,
    asks: bool,
    fails: bool,
    read_only: Vec<String>,
    none: Vec<String>,
}

impl Change {
    // `changes`, each a key and its value, to the settings `was`, whose folders
    // led to `led` when the person confirmed them. New is what the app may do
    // after the change, but for what it could do before with only the lowering
    // parts of the change made: so nothing that a change only takes away is
    // new, whatever its words are by then. One thing is, and has a line of its
    // own: a folder that the app could only read, and no longer has so, lies in
    // or is one that it may change, as the box kept it read-only there. The
    // places tell, not the names: by their paths, and by device and inode where a
    // bind mount shows one place at two paths, as places::judge() knows it. One that
    // is no path, as the record keeps a name that is no valid text or lacks a
    // place, counts as inside. The folder's own rise is no such case, but where a
    // file by hand names it a second time, to change.
    //
    // The place rules judge each folder that is newly granted or whose access
    // rises. Any other keeps the place the person confirmed, also where it
    // leads elsewhere by now or a rule refuses it: a start judges it again and
    // refuses it (run.rs), and the person can still take it away.
    fn new(
        host: &Host,
        was: &Permissions,
        led: &[String],
        changes: &[(impl AsRef<str>, &str)],
    ) -> Result<Change, Error> {
        let (mut then, mut less) = (was.clone(), was.clone());
        for (key, to) in changes {
            let key = key.as_ref();
            put(&mut then, key, to)?;
            // Never more than `was`, also where a key comes twice. A text may be
            // "off" too, and is then as new as any other.
            let lowers = ["off", "remove", "listed"].contains(to)
                || *to == "read-only" && value(&less, key, LEVELS) == 2;
            if !takes_text(key) && lowers {
                let _ = put(&mut less, key, to);
            }
        }
        let text = toml::to_string(&then).map_err(failed)?;
        let then = Permissions::parse(&text)?;
        let lacks = led.len() < folders(was).len();
        let led: Vec<_> = folders(was).into_iter().zip(led.iter().cloned()).collect();
        let led = |folder: &Path| led.iter().find(|l| l.0 .0 == folder).map(|l| l.1.clone());
        let kept = folders(&less);
        let mut anew = then.clone();
        let files = &mut anew.files;
        let same = |folder, access: &Access| kept.contains(&(folder, *access));
        files
            .user_folders
            .retain(|f, access| !same(format!("{f:?}").into(), access));
        files
            .extra_folders
            .retain(|e| !same(e.path.clone(), &e.access));
        let judged = places::judge(host, &anew, &[])?;
        let mut now = judged.granted().into_iter();
        let (mut before, mut places, mut elsewhere) = (vec![], vec![], lacks);
        let (home, named) = (host.home(), env::var_os("HOME").unwrap_or_default());
        let after = folders(&then);
        for folder in &after {
            let was = led(&folder.0);
            // A place that the record does not hold fits none: a start refuses.
            let place = match kept.contains(folder) {
                true => was.clone(),
                false => now.next(),
            };
            let place = place.unwrap_or_default();
            // Of a new folder the person named only its own path, maybe long ago:
            // an app that may change the folder around it can put a link there. The way
            // to the home itself may hold one of the system's, as Fedora Atomic's /home,
            // so below HOME only what comes after it counts, and no other way there.
            let own = home.join(folder.0.strip_prefix(&named).unwrap_or(&folder.0));
            elsewhere |= was.is_none() && folder.0.is_absolute() && own != Path::new(&place);
            before.push(was.unwrap_or_else(|| place.clone()));
            places.push(place);
        }
        let had: Vec<_> = kept.iter().map(|f| led(&f.0).unwrap_or_default()).collect();
        let had = less.grants(home, &[], &had);
        let mut may = then.grants(home, &before, &places);
        may.retain(|grant| !had.contains(grant));
        // Links are followed, as one may lie on the way since the person's yes. Of a
        // place that is gone the paths alone tell.
        let id = |at: &str| {
            let at = open_read_only(at, libc::O_PATH).ok()?;
            boxes::identity(&at).ok().map(|id| id.0)
        };
        for lost in folders(was) {
            let at = led(&lost.0).unwrap_or_default();
            let opens = |(folder, place): (&(PathBuf, Access), &String)| {
                let paths = at.starts_with('/') && place.starts_with('/');
                let one = || id(&at).is_some_and(|it| id(place) == Some(it));
                folder.1 == Access::ReadWrite
                    && (folder.0 != lost.0 || kept.contains(folder))
                    && (!paths || Path::new(&at).starts_with(place) || one())
            };
            let gone = lost.1 == Access::ReadOnly && !after.contains(&lost);
            if gone && after.iter().zip(&places).any(opens) {
                let words = format!("change what it could only read in {}", quoted(&lost.0));
                may.push((Risk::ThinkTwice, words));
            }
        }
        // Another folder at the place of one that rises can keep that one
        // read-only, so all are judged for the reason, as a start does. Where
        // a rule refuses another, no start comes that far.
        let writes = folders(&anew).iter().any(|f| f.1 == Access::ReadWrite);
        let all = writes
            .then(|| places::judge(host, &then, &[]).ok())
            .flatten();
        let shown = all.as_ref().unwrap_or(&judged).shown.iter();
        let shown = shown.filter(|s| judged.shown.iter().any(|j| j.named == s.named));
        let none = judged.shown.iter().filter(|s| s.fd.is_none());
        Ok(Change {
            text,
            asks: before != places || elsewhere,
            fails: false,
            places,
            may,
            read_only: shown.filter_map(|s| s.read_only_because.clone()).collect(),
            none: none.map(|s| not_there(&s.real)).collect(),
        })
    }
}

// Apps, by the IDs that the person named, and the changes to each of them, each a key
// and its value as info() gives them, or in their place a preset (wanted()). Last comes
// for an undo, else empty, each of these keys with the value that it must still have,
// as now() gives it.
pub type Changes<'a> = (
    Vec<&'a str>,
    Vec<(&'a str, &'a str)>,
    Vec<(&'a str, &'a str)>,
);

// What became of the changes to several apps: the IDs of the `apps` that SAM
// changed; a sentence on each that it left out, with why, or of whose change it
// could not store all, with what holds for it now (`left_out`); the words that
// take the changes back, as `sam-jail set` reads them (`undo`): for each app that
// has another value now its ID and the old one of each setting; the same with the new
// ones (`redo`), but not of an app whose settings SAM cannot read by now; and what SAM
// has to `tell` beside that: what stays, as somebody changed it since, what a preset
// took where SAM asked nothing, the reasons for which a folder granted read-write is
// shown read-only, which folder that an app got is not there, and what it says of the
// menu entries of others that it hid, did not hide, or cannot bring back, by a change of
// HIDE. `running` and `kept` are how many of the apps left out run, and how many the
// person kept as they were.
#[derive(Default)]
pub struct Changed {
    pub apps: Vec<String>,
    pub left_out: Vec<String>,
    pub running: usize,
    pub kept: usize,
    pub undo: Vec<String>,
    pub redo: Vec<String>,
    pub tell: Vec<String>,
}

// Changes what the apps `all` may do, each named once, once `agreed` returns the
// person's yes to the one question for all of them. SAM needs one where something
// new is rated "Think twice" or worse, where a folder leads elsewhere (`asks` of
// Change), or where two or more apps get NESTED, which brings more of the kernel into
// the reach of each, and which hardly anybody needs for all. Else `agreed` only shows
// what is new, with the yes known (`Some(true)`), and is not called where nothing is. A
// change of HIDE needs no yes. Of an app that the person removed, with its files kept,
// HIDE can only be turned off.
//
// SAM judges each app alone, by its own settings. Where several could do the same
// new thing, one line of the question names them all, and that is made of the
// very changes that SAM then stores, never of the words of the command. Where
// only one app is named and SAM cannot change it, that is the error. Of several,
// SAM leaves such an app out, says so in the question, a line for each, and
// changes the others, if there is one.
//
// SAM holds each app's lock alone from before it reads until all is stored for
// every app (run::locked), so no copy of one runs, and it waits for none. It
// stores the very text and the very places it asked about. It changes nothing
// where the settings were changed outside SAM (Record::kept). The text is SAM's
// own: comments, and the order of a file handed in, are not in it. A SAM that is
// killed between the two files, or cannot write the record after the text, which
// is an error, leaves the new text in an app that needs a review. What HIDE needs
// beside that comes last, as SAM looks for entries without a lock (menu::others).
//
// A preset is a change like any other. SAM reads each only once for all its apps
// (wanted()), and judges for each app what that gives and takes. But the person
// named only the preset, not its settings. So anything new that it gives needs the
// yes, whatever its rating, and the question also says what SAM takes from each app,
// and what is risky and stays on, as no preset holds it. Where it only takes, SAM asks
// nothing, as for any other change, but tells both.
//
// Where the same changes go to several apps, the person had none of them alone in
// mind. So where such a change takes from one what SAM proposed for it, SAM asks too,
// and names that app and what it loses. The person may then keep these apps as they
// are, where another one is left (`agreed` returns true). What each app gets by words
// of its own, as in `undo`, is no such case.
//
// An undo may only take back what the change made. So a setting that has another value
// by now than `all` says it must have stays as it is, and SAM names it. That is compared
// under the lock, and what is left is judged and asked about as if the person had named
// only that. Where nothing is left for any app, the answer is "changed-since". A caller
// can so tell that from an app left out as it runs, for which the words help later.
pub fn set(
    host: &Host,
    all: &[Changes],
    agreed: impl FnOnce(Option<bool>, &Question) -> Result<bool, Error>,
) -> Result<Changed, Error> {
    // Only what names a folder is judged by where the links lead that this follows.
    let mut keys = all.iter().flat_map(|app| &app.1).map(|c| c.0);
    let folder = keys
        .find(|k| *k == "like" || k.starts_with("folder:") || k.starts_with("files.user_folders."));
    let followed = folder.and_then(|_| host.followed(true).ok());
    let host = followed.as_ref().unwrap_or(host);
    let (home, one) = (host.home(), matches!(all, [(ids, ..)] if ids.len() == 1));
    // `lost` holds what apps lose and who these are, first all but what SAM proposed.
    let mut lost: [BTreeMap<_, Vec<_>>; 2] = Default::default();
    // `nested` is how many apps get NESTED.
    let (mut presets, mut stays, mut nested) = (BTreeMap::new(), vec![], 0);
    let (mut done, mut locks, mut ready) = (Changed::default(), vec![], vec![]);
    let mut since = 0;
    let answer = "changed-since";
    for (ids, changes, still) in all {
        for named in ids {
            let mut judged = || {
                let id = AppId::there(home, named)?;
                let lock = run::locked(host.runtime(), &id, Some("change what it may do"));
                let lock = lock.inspect_err(|_| {
                    done.running += usize::from(!run::running(host.runtime(), &id).is_empty());
                })?;
                let (mut record, was, _) = Record::kept(home, &id, true)?;
                let like = changes.iter().any(|c| c.0 == "like");
                let mut changes = wanted(home, &was, changes, &mut presets)?;
                let is = now(&id.folder(home), &was, &changes);
                let other = |s: &(&str, &str)| !is.contains(&[s.0.into(), s.1.into()]);
                let other: Vec<_> = still.iter().filter(|s| other(s)).map(|s| s.0).collect();
                changes.retain(|change| !other.contains(&&*change.0));
                let title = |key: &&str| quoted(title(key.trim_start_matches("folder:")));
                let titles: Vec<_> = other.iter().map(title).collect();
                let why = "What was changed since stays as it is: ".to_owned() + &titles.join(", ");
                if changes.is_empty() {
                    since += 1;
                    return Err(Error::Declined { answer, why });
                }
                let mut change = Change::new(host, &was, &record.granted, &changes)?;
                let note = &mut change.read_only;
                note.extend((!other.is_empty()).then_some(why));
                let proposed = if ids.len() > 1 { &record.proposed } else { "" };
                let proposed = Permissions::parse(proposed).unwrap_or_default();
                let takes = takes(&was, &proposed, &changes);
                change.fails = !takes[1].is_empty();
                change.asks |= change.fails || like && !change.may.is_empty();
                record.granted = mem::take(&mut change.places);
                let hide = changes.iter().rfind(|c| c.0 == HIDE).map(|c| c.1);
                if record.removed && hide == Some("true") {
                    return Err(failed(
                        "SAM hides no menu entries for an app that you removed. Add its AppImage \
                         again first",
                    ));
                }
                // Who named a setting knows what goes, but for what SAM proposed.
                for (less, what) in takes.into_iter().enumerate() {
                    if !what.is_empty() && (like || less == 1) {
                        lost[less].entry(what).or_default().push(*named);
                    }
                }
                if like {
                    // What is "Think twice" or worse by itself. Any start option is.
                    let risky = |row: &&Row| {
                        let mut alone = Permissions::default();
                        let _ = put(&mut alone, row.0, set_to(&was, row.0));
                        let may = alone.grants(home, &[], &[]);
                        may.iter().any(|(risk, _)| *risk >= Risk::ThinkTwice)
                    };
                    let on = settings().filter(|row| row.5 != PRESET).filter(risky);
                    let text = was.launch != Default::default();
                    for title in on.map(|row| row.1).chain(text.then_some("Start options")) {
                        if !stays.contains(&title) {
                            stays.push(title);
                        }
                    }
                }
                let to = changes.iter().rfind(|c| c.0 == NESTED).map(|c| c.1);
                nested += usize::from(to == Some("true") && set_to(&was, NESTED) == "off");
                let had = now(&id.folder(home), &was, &changes);
                Ok((lock, (record, change, hide, had, changes)))
            };
            match judged() {
                Ok((lock, app)) => {
                    locks.push(lock);
                    ready.push(app);
                }
                Err(why) if one => return Err(why),
                Err(why) => done.left_out.push(leaves_out(named, &why)),
            }
        }
    }
    let [rest, mut lost] = lost.map(|lost| {
        let lines = lost
            .iter()
            .map(|(what, ids)| format!("{}: {what}", ids.join(", ")));
        lines.collect::<Vec<_>>()
    });
    let fails = ready.iter().filter(|app| app.1.fails).count();
    let (mut also, mut button) = ("", "Allow");
    if fails > 0 {
        lost.insert(
            0,
            if fails == 1 {
                "One app may stop working, as SAM takes away what it proposed for it:"
            } else {
                "Some apps may stop working, as SAM takes away what it proposed for them:"
            }
            .into(),
        );
        (also, button) = (" also", "Change All");
    }
    if !rest.is_empty() {
        lost.push(format!("SAM{also} takes from {}", rest.join("; from ")));
    }
    if !stays.is_empty() {
        lost.push(format!(
            "No preset changes these, so they stay on where an app has them: \"{}\"",
            stays.join("\", \"")
        ));
    }
    // SAM's window shows the last line right above the list, where there is one.
    let mut says = [&lost[..], &done.left_out].concat();
    let (title, may) = match &ready[..] {
        [(record, change, ..)] if one => {
            says.push(format!("With this change, {} may", record.id.as_str()));
            ("Let the App Do This?", change.may.clone())
        }
        _ => {
            let mut may = BTreeMap::<_, Vec<_>>::new();
            for (record, change, ..) in &ready {
                for new in &change.may {
                    may.entry(new).or_default().push(record.id.as_str());
                }
            }
            let may = may
                .into_iter()
                .map(|((risk, words), ids)| (*risk, format!("{words}: {}", ids.join(", "))));
            let may: Vec<_> = may.collect();
            let title = if may.is_empty() {
                "Some Apps May Stop Working"
            } else {
                says.push("With this change, the apps named in each line may".into());
                "Let These Apps Do This?"
            };
            (title, may)
        }
    };
    let mut question = Question::new(Yes::Allow, title, button, says.join("\n"), may);
    if (1..ready.len()).contains(&fails) {
        question.keep = "Change Only the Others";
    }
    let low = question.risk() < Risk::ThinkTwice && ready.iter().all(|app| !app.1.asks);
    let low = low && nested < 2;
    let known = low.then_some(true);
    if question.may.is_empty() && fails == 0 {
        done.tell = lost;
    } else if agreed(known, &question)? {
        done.kept = fails;
        let why = failed("you chose to change only the others");
        let out = ready.extract_if(.., |app| app.1.fails);
        done.left_out
            .extend(out.map(|app| leaves_out(app.0.id.as_str(), &why)));
    }
    for (record, change, hide, had, changes) in &mut ready {
        let (id, app) = (&record.id, record.id.folder(home));
        let (name, hidden) = (id.as_str(), app.join("hidden"));
        let tell = &mut change.read_only;
        tell.append(&mut change.none);
        let mut store = || {
            // Without the new text the app does not get the folder either.
            let text = replace(&app.join("permissions.toml"), &change.text);
            text.inspect_err(|_| tell.clear())?;
            record.write(&app, &change.text)?;
            if *hide == Some("off") {
                // The person asked for just that, so SAM names only what stays.
                tell.extend(menu::shown(home, id, |_| ()));
                let _ = fs::remove_dir_all(&hidden);
                return replace(&hidden, "");
            }
            if hide.is_some() {
                let _ = fs::remove_file(&hidden);
            }
            Ok(())
        };
        let stored = store();
        // None where the check does not fit now, or SAM cannot read them.
        let has = Record::kept(home, id, true).map(|(_, is, _)| now(&app, &is, changes));
        let has = has.unwrap_or_default();
        for (words, of, not) in [(&mut done.undo, &*had, &has), (&mut done.redo, &has, &*had)] {
            let other: Vec<_> = of.difference(not).map(|now| now.join("=")).collect();
            if !other.is_empty() {
                words.push(name.into());
                words.extend(other);
            }
        }
        match stored {
            Ok(()) => done.apps.push(name.into()),
            Err(why) => {
                // A stored text may be a password, so of that the key alone. To a person
                // a folder is off, whether it is in the app's list or not.
                let has = has.iter().map(|[key, to]| match &to[..] {
                    text if takes_text(key) && !text.is_empty() => key.clone(),
                    "listed" | "remove" => format!("{key}=off"),
                    to => format!("{key}={to}"),
                });
                let has = match &has.collect::<Vec<_>>()[..] {
                    // Only the text is the new one, so the check of the record does not fit.
                    [] => format!(
                        "Its new settings are stored, but SAM does not start it until you confirm \
                         them: open the app in SAM and confirm its settings, or run `sam-jail \
                         review {name}`."
                    ),
                    has => format!("It has {} now", escaped(&has.join(", "))),
                };
                let why = format!("SAM could not store all of the change to {name}: {why}. {has}");
                done.left_out.push(why);
                *hide = None;
            }
        }
    }
    // What follows may take seconds for each app, and an app may start by now.
    drop(locks);
    for (record, change, hide, ..) in ready {
        let (id, mut tell) = (record.id, change.read_only);
        match hide {
            Some("off") => menu::refresh(&host.data),
            Some(_) => tell.extend(menu::others(host, &id, true).2),
            None => {}
        }
        let line = |line| match one {
            true => line,
            false => format!("{}: {line}", id.as_str()),
        };
        done.tell.extend(tell.into_iter().map(line));
    }
    let why = done.left_out.join("\n");
    match done.apps.is_empty() {
        true if since == done.left_out.len() => Err(Error::Declined { answer, why }),
        true => Err(failed(why)),
        false => Ok(done),
    }
}

// The AppImages that SAM finds for `home`, each once, but for those SAM has an
// app from, and what `says` tells (list()). An app that was removed counts for
// none of this, or the list would lead its files to whatever has its name or its
// path by now. Each comes with the app it may be another version of: the one app
// whose ID its name would give it too, if there is exactly one. A file from
// before the version SAM has of such an app is left out, or each new version
// would leave the old one as an offer. What the menu starts comes first, as it
// runs without a box today, and the Downloads folder last, so that what lies
// there crowds nothing out of the others' share of FOUND. An empty path stands
// for the menu.
fn found(home: &Path) -> (Vec<Value>, &'static str) {
    let start = Instant::now();
    let number = |m: fs::Metadata| (m.dev(), m.ino());
    let file = move |at: &Path| fs::metadata(at).map(number).ok();
    let apps = file(&home.join(APPS));
    let named = locations(home, None)
        .into_iter()
        .flat_map(|(named, _)| named)
        .map(PathBuf::from);
    let usual = FOLDERS.iter().map(|f| home.join(f));
    let places = iter::once(PathBuf::new()).chain(usual).chain(named);
    let searches = places.chain([unjudged(home, "Downloads")]).map(|place| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            look(place, |at| {
                if let Ok(m) = seen(&at) {
                    if !at.ancestors().any(|at| file(at) == apps) {
                        let _ = tx.send((at, m));
                    }
                }
            });
        });
        rx
    });
    let searches: Vec<_> = searches.collect();
    let had: Vec<_> = record::all(home).filter(|r| !r.removed).collect();
    let mut known: BTreeSet<_> = had.iter().map(|r| file(&r.appimage)).collect();
    let left = move || (2 * LOOK).saturating_sub(start.elapsed());
    let next = |rx| iter::from_fn(move || mpsc::Receiver::recv_timeout(rx, left()).ok());
    let found = searches.iter().flat_map(next).filter_map(|(path, m)| {
        let at = path.to_str()?;
        let of = had.iter().filter(|r| intake::alike(&r.id, &path));
        let of: Vec<_> = of.collect();
        let since = |r: &&Record| {
            let taken = &r.fingerprint;
            (taken.changed, taken.changed_ns) > (m.ctime(), m.ctime_nsec())
        };
        if of.iter().any(since) || !known.insert(Some(number(m))) {
            return None;
        }
        let of = match of[..] {
            [one] => one.id.as_str(),
            _ => "",
        };
        Some(json!({"path": at, "shown": clean(at, 4096), "for": of}))
    });
    let mut found: Vec<_> = found.take(FOUND + 1).collect();
    let says = if start.elapsed() < LOOK && found.len() <= FOUND {
        ""
    } else {
        "SAM may not have found every AppImage."
    };
    found.truncate(FOUND);
    found.sort_by_key(|one| one["path"].to_string());
    (found, says)
}

// The file `at` as it is, if it is an AppImage, or why SAM takes it for none. SAM
// reads from no other kind of file, such as a device.
fn seen(at: &Path) -> Result<fs::Metadata, Error> {
    let flags = libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW;
    let opened = open_read_only(at, flags).ok();
    let m = opened.as_ref().and_then(|opened| opened.metadata().ok());
    let file = opened.zip(m.filter(|m| m.is_file()));
    let none = || crate::failed(at, "SAM can read no AppImage or folder there");
    let (opened, m) = file.ok_or_else(none)?;
    intake::image(&opened, at).map(|_| m)
}

// Hands each file at `place` to `send`: the file itself, or those in the folder
// and below it, or where it is empty all that the entries of the menu and the
// login start, but none where the settings are such that SAM starts no app
// (Host::new). An entry may name anything, such as a device, which SAM must not
// even open. The place is an absolute path, so the tool takes it for no option.
fn look(place: PathBuf, send: impl Fn(PathBuf)) {
    if place.as_os_str().is_empty() {
        let host = Host::new(|name| env::var_os(name));
        let entries = host.iter().flat_map(menu::all);
        let files = entries.flat_map(|at| menu::starts(&at, 0..10_000));
        return files.filter(|at| at.is_file()).for_each(send);
    }
    let find = Command::new("/usr/bin/timeout")
        .args(["2", "/usr/bin/find", "-H"])
        .arg(&place)
        .args(FIND.split_whitespace())
        .output();
    if let Ok(find) = find {
        let names = String::from_utf8_lossy(&find.stdout);
        names.split('\0').map(PathBuf::from).for_each(&send);
        // Only now, as the tool ended: the drive of the place answers.
        send(place);
    }
}
