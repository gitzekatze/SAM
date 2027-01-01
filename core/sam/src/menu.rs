// An app's entry in the desktop's menu, applications/sam-ID.desktop in the
// person's data folder: the name display.rs gives the app's windows, so that
// the desktop finds their icon. The form is freedesktop.org's Desktop Entry
// Specification.
//
// The app only gives words that the desktop shows, sorts by or knows windows
// by, cleaned (inspect::Entry::cleaned): Name, Comment, Categories,
// StartupWMClass, Terminal and MimeType. Every other key of its own entry is left
// out, known or not. SAM writes what starts:
//
//   Exec=/usr/bin/sam-jail open ID %F
//   TryExec=/usr/bin/sam-jail
//
// SAM's package puts sam-jail there (ADR 0008), where no app can change it,
// and without it the desktop hides the entry. An ID holds only letters,
// digits, "-" and "_", so nothing in that line needs a quote, and the desktop
// puts each file in the place of %F as a word of its own, all of which `open`
// takes for files. A name that ends with "(SAM)" tells the entry from another of the
// same name, a comment that ends with "(sandboxed by SAM)" says what that means, and the
// icon has a closed lock on it (locked()). None is a proof, as another program's entry can
// say and show the same: the command is.
//
// In the entry of an app that may not be handed files, %F is missing, and the file
// types stand under a key that no desktop reads (TAKES). An add writes the entry once
// the app is stored. After that SAM changes only those two, when the person turns the
// switch for opened files, so what the person changes in it stays. This and a remove
// touch it only while its command is as SAM wrote it (turn()). While anything lies at
// its name, no new app gets that ID (intake.rs), so within one data folder an entry
// left over never starts another app.
//
// An entry of another program (AppImageLauncher, Gear Lever, appimaged, the
// app itself) or of the person's own hand may start the same AppImage with no
// box at all, from the menu or at each login, while they believe that SAM
// protects them. others() finds those: hide() hides what it can, and SAM names
// the rest. It looks through the person's autostart folder and the menu
// folders. An entry counts where a path anywhere in its commands leads to the
// AppImage, also in those of its further actions, and also where NoDisplay
// only takes it out of the menu, as it still opens files. It does not count
// where it is hidden, by its own group alone, as the tools copy the other
// groups from the app; where the person's file of the same ID hides it; nor
// where the command is SAM's. All these files are others' words: they may be
// huge, broken, no files at all, or on a network drive that does not answer,
// so others() reads none above 1 MiB and waits at most 5 s for all. That
// limits the search, not the end of the program: where a FUSE disk (sshfs)
// does not answer, the thread may wait in the kernel, which holds sam-jail's
// end until the disk answers or is unmounted. SAM's list looks for AppImages in
// the same entries (apps.rs).
//
// The tools often keep a copy of the AppImage in a folder of their own, and an older
// version may have its entry still. So an entry also counts where it leads to another
// AppImage whose file name gives the app's ID, but for its number (intake::alike()).
// That is only a guess by a name that whoever offers a file chooses, so SAM says
// which file it is, and hides none before the person chose that. What an app calls
// itself counts for nothing here, and its ID stays as the first add made it.
//
// SAM hides an entry in the person's own menu or login folder by moving it aside
// (kept()): nothing but a file NAME.desktop counts there. It cannot move one of
// the system. By the desktop's rules, one with the line Hidden=true counts as
// not there, for the menu, the login and the files it opens, and covers those of
// the same name in later folders. So SAM writes such a file of its own (cover())
// into the person's folder. It also does where the system has an entry of the
// same name as one that SAM moved, whatever that starts, as it would show then,
// and always in the login folder, as SAM does not look for the system's entries
// there. SAM never writes to an entry, and none of its moves replaces a file.
//
// This is a setting of each app (apps::HIDE), on until the person turns it off,
// and then off also for an add after a remove that kept the app's files. SAM
// looks for entries to hide at an add and when the person turns it on, also
// again; what comes later, info names. The app's own folder, which no app is
// shown (places.rs), holds "hidden": a folder with a link for each such entry to
// its place, by a number, or an empty file where the setting is off. An empty file
// "versions" in that folder stands for the choice to hide those of other versions,
// too. Where the person takes that back, all come back before SAM looks anew
// (apps::set). It looks without a lock, so where the app starts or SAM is killed in
// these seconds, all stay in the menu, and info names them. SAM makes the link first,
// so after a SAM that was killed at any moment the next off or remove still finds all
// (shown()), also where the app's record is broken. Where the other program, or the
// person, has put another file in the place of an entry since, that stays, and SAM
// names what it kept. SAM deletes only its own cover, and only as it wrote it, also in
// part or empty.
//
// SAM hides less than others() finds: only what starts nothing else (only()),
// by the very path in the app's record, or the real one of the other version, and
// through no link in the person's folders. Where another path leads may be up to an
// app that can write to a folder on the way, but no app can write to an entry, to a
// record or to "hidden". So none can have another program's entry hidden or brought
// back, unless the person chose the other versions and the app can lay an AppImage in
// the place of that very program.
//
// The person may also change the command in an entry of SAM's own to the bare
// AppImage. In a menu folder SAM hides none with a name that it gives,
// sam-appimage-NAME-N.desktop (intake.rs, commit()), of whichever app, or that
// app would have no entry at all. So shown() never finds one in "hidden", and
// turn() names a changed one. In the login folder SAM has no entries, so one of
// such a name there is hidden like any other.

use crate::apps::{self, title, HIDE, HIDES};
use crate::inspect::Entry;
use crate::places::Host;
use crate::record::{AppId, Record};
use crate::{failed, intake, private_folders, quoted, read_most, read_text, replace, run, Error};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs, os::unix::fs::symlink, sync::mpsc, thread, time::Duration};

const SAM: &str = "/usr/bin/sam-jail";

// How the command ends, and under which key the app's file types stand: first in the
// entry of an app that may not be handed files, then of one that may.
const TAKES: [(&str, &str); 2] = [("", "X-SAM-MimeType"), (" %F", "MimeType")];

// The entry's icon, beside the app (locked()).
pub(crate) const ICON: &str = "menu.png";

// The menu folder in the data folder.
const MENU: &str = "applications";

// The file types no app's entry offers to open, in small letters, or a whole
// family of them: links, folders, drives and "every file"; Linux programs,
// shell scripts, AppImages, entries like this one and data of no known type;
// and plain text and web pages, which are the usual way to look at anything.
// Some are another's old name. Any other type an app may claim, also other
// scripts and the programs of Windows and Java.
const NEVER: [&str; 22] = [
    "x-scheme-handler/",
    "inode/",
    "x-content/",
    "x-directory/",
    "all/",
    "application/x-desktop",
    "application/x-gnome-app-info",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-shellscript",
    "application/x-sh",
    "text/x-sh",
    "text/x-shellscript",
    "application/x-csh",
    "text/x-csh",
    "application/vnd.appimage",
    "application/x-iso9660-appimage",
    "application/octet-stream",
    "text/plain",
    "text/html",
    "application/xhtml+xml",
];

// The entry of the app `id` in the data folder `data`.
pub(crate) fn file(data: &Path, id: &AppId) -> PathBuf {
    data.join(MENU).join(format!("sam-{}.desktop", id.as_str()))
}

// The command of the app `id`'s entry, but for the files.
fn exec(id: &AppId) -> String {
    format!("{SAM} open {}", id.as_str())
}

// What the entry's icon is drawn from (intake.rs, inspected()), for an app with the logo
// `png`: an SVG of SAM's own that holds that file as it is and a closed lock over its lower
// right corner, so that the entry is told from another one of the app also where the
// desktop shows no name. SAM decodes nothing for it. Each byte of the file is "%" and two
// digits, 0 to F, so nothing in it ends its place. It is not base64, as that would need
// GLib's function for it here.
//
// 256 pixels a side are enough for the largest icons that are known here, the 128 of KDE's
// window switcher with large icons, at twice the scale.
pub(crate) fn locked(png: &[u8]) -> String {
    let data: String = png.iter().map(|byte| format!("%{byte:02X}")).collect();
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256">
<image width="256" height="256" href="data:image/png,{data}"/>
<circle cx="196" cy="196" r="56" fill="#1a7a4c" stroke="#fff" stroke-width="8"/>
<path d="M168 192h56v36h-56z" fill="#fff"/>
<path d="M180 192v-14a16 16 0 0 1 32 0v14" fill="none" stroke="#fff" stroke-width="10"/>
</svg>
"##
    )
}

// Writes the entry of the app `id`, which says `entry` of itself and whose
// icon is the file `icon`; `files` says whether it may be handed files.
pub(crate) fn write(
    data: &Path,
    id: &AppId,
    entry: &Entry,
    icon: Option<PathBuf>,
    files: bool,
) -> Result<(), Error> {
    // A backslash begins a code, and a line break would begin another key.
    let value = |v: &str| v.replace('\\', "\\\\").replace('\n', "\\n");
    let list = |words: &[String]| words.iter().map(|w| format!("{w};")).collect::<String>();
    let icon = icon.as_deref().and_then(Path::to_str);
    let types = entry.file_types.iter().map(|t| t.to_ascii_lowercase());
    let types = types.filter(|t| {
        let never = |n: &&str| t == n || n.ends_with('/') && t.starts_with(n);
        !NEVER.iter().any(never)
    });
    let (ends, offers) = TAKES[usize::from(files)];
    let keys = [
        ("Type", "Application".to_owned()),
        ("Name", value(&entry.name) + " (SAM)"),
        // A blank right behind the "=" counts for nothing.
        ("Comment", value(&entry.comment) + " (sandboxed by SAM)"),
        ("Exec", exec(id) + ends),
        ("TryExec", SAM.to_owned()),
        ("Icon", value(icon.unwrap_or("application-x-executable"))),
        ("Terminal", entry.terminal.to_string()),
        ("Categories", list(&entry.categories)),
        (offers, list(&types.collect::<Vec<_>>())),
        // Where an app gives none, KDE knows its windows by the entry's name. That ends
        // with "(SAM)", which no window has, so the plain name stands here.
        (
            "StartupWMClass",
            value(if entry.wm_class.is_empty() {
                &entry.name
            } else {
                &entry.wm_class
            }),
        ),
    ];
    let mut text = "[Desktop Entry]\n".to_owned();
    for (key, value) in keys.iter().filter(|(_, v)| !v.is_empty()) {
        text.push_str(&format!("{key}={value}\n"));
    }
    let menu = data.join(MENU);
    fs::create_dir_all(&menu).map_err(|e| failed(&menu, e))?;
    replace(&file(data, id), &text)?;
    refresh(data);
    Ok(())
}

// Has the entry of the app `id` offer it for files or not, as `files` says, and leaves
// all else in it; or deletes it, where that is none. Or says why it stays, and "Open
// With" as it was: its command, the first in it, is not one of the two that write()
// gives it, so the person changed it; a link lies there, which SAM does not follow; or
// it cannot be read, written or deleted. None there is as good. The caller has the
// desktop list the types anew (refresh()), which may take seconds.
pub(crate) fn turn(data: &Path, id: &AppId, files: Option<bool>) -> Option<String> {
    let at = file(data, id);
    let turned = read_text(&at, false).and_then(|text| {
        let command = text.lines().find_map(|l| l.strip_prefix("Exec="));
        let command = command.unwrap_or_default();
        if command.strip_suffix(TAKES[1].0).unwrap_or(command) != exec(id) {
            return Err(io::Error::other("its command was changed"));
        }
        let Some(files) = files else {
            return fs::remove_file(&at);
        };
        let [(_, had), (ends, offers)] = [!files, files].map(|on| TAKES[usize::from(on)]);
        let is = format!("\nExec={}{ends}", exec(id));
        let text = text.replacen(&format!("\nExec={command}"), &is, 1);
        let text = text.replacen(&format!("\n{had}="), &format!("\n{offers}="), 1);
        replace(&at, text).map_err(io::Error::other)
    });
    let why = turned
        .err()
        .filter(|e| e.kind() != io::ErrorKind::NotFound)?;
    let follows = "\"Open With\" in your file manager stays as it was, as ";
    let says = files.map_or("", |_| follows);
    Some(format!("{says}the menu entry {} stays: {why}", quoted(at)))
}

// The entries of others that start the AppImage of the app `id` without SAM (see
// the top of this file), those that start it at the login first; whether SAM
// looked at every entry: not where the 5 s were over, or where there are more
// than the 20 it names; and what SAM tells the person of both, a sentence
// each. Those that start maybe another version are in these sentences alone, each
// with the file. Of an app that the person removed, with its files kept, SAM names
// none, as it brought them back itself. The thread that looks may go on until the
// program ends, so one that lives long must not ask again and again. What shows the
// entries themselves must escape them, as whoever wrote a file chose its name.
//
// With `hides` SAM then hides what it can, says so first, and returns and names
// only the rest. While it looks it holds no lock, as an app must not wait for
// that before it starts, nor while the desktop lists anew what is left.
pub fn others(host: &Host, id: &AppId, hides: bool) -> (Vec<String>, bool, Vec<String>) {
    let there = Record::read(host.home(), id).ok().filter(|r| !r.removed);
    let menus = host.clone();
    let ((tx, rx), (done, ended)) = (mpsc::channel(), mpsc::channel());
    thread::spawn(move || {
        let Some(r) = there else {
            return done.send(()).ok();
        };
        // No entry leads to an empty path.
        let this = fs::canonicalize(&r.appimage).unwrap_or_default();
        for at in all(&menus) {
            let mut starts = starts(&at, 0_u64..);
            let own = starts.contains(&this);
            starts.retain(|to| !own && intake::alike(&r.id, to) && apps::seen(to).is_ok());
            if own || !starts.is_empty() {
                // The first, as an entry that SAM can hide begins with the file it starts.
                tx.send((at.to_string_lossy().into(), starts.into_iter().next()))
                    .ok()?;
            }
        }
        done.send(()).ok()
    });
    let all = ended.recv_timeout(Duration::from_secs(5)).is_ok();
    let mut others = rx.try_iter().take(20).collect();
    let all = all && rx.try_recv().is_err();
    let hid = hides.then(|| hide(host, id, &mut others)).flatten();
    let hid = hid.inspect(|_| refresh(&host.data));
    let entry = |(other, to): &Other| {
        let (to, maybe, more) = match to {
            None => (
                "this AppImage".into(),
                ";",
                "SAM's own entry is marked \"(SAM)\"".into(),
            ),
            Some(to) => (
                quoted(to),
                ", by its name maybe another version of this app. If it is one,",
                format!(
                    "If it can, SAM hides it each time you set \"{}\" to \"{}\" ({HIDE}=versions)",
                    title(HIDE),
                    HIDES[2].1
                ),
            ),
        };
        format!(
            "The menu or autostart entry {} starts {to} without SAM's box{maybe} delete that entry, \
             or switch it off with the line Hidden=true. {more}",
            quoted(other)
        )
    };
    let more = "SAM did not get through every menu and autostart entry, so more of them may start \
                this app without its box";
    let more = (!all).then(|| more.into());
    let says = hid.into_iter().chain(others.iter().map(entry));
    let says = says.chain(more).collect();
    (
        others
            .into_iter()
            .filter_map(|(other, to)| to.is_none().then_some(other))
            .collect(),
        all,
        says,
    )
}

// An entry, and the AppImage that it starts where this is maybe another version.
type Other = (String, Option<PathBuf>);

// Hides those of the entries `others` that it can (see the top of this file) for
// the app `id`, takes them out of `others`, and says which. SAM holds the app's
// lock alone, or no remove and no change of the setting would find what it hides
// in that moment. So it hides none where the app runs, nor where the setting is
// off or SAM's own entry of the app is gone, as the menu would then have none.
// Without any that the setting lets it hide (`may`) it takes no lock and makes no
// folder. Under the lock it asks the setting again, as that may be another by then.
fn hide(host: &Host, id: &AppId, others: &mut Vec<Other>) -> Option<String> {
    let app = id.folder(host.home());
    let may = |other: &Other| other.1.is_none() || apps::hides(&app) > 1;
    others.iter().any(may).then_some(())?;
    let _held = run::locked(host.runtime(), id, Some("")).ok()?;
    fs::metadata(file(&host.data, id)).ok()?;
    let appimage = Record::read(host.home(), id).ok()?.appimage;
    let notes = app.join("hidden");
    private_folders(&notes).ok()?;
    let hide = |other: &Other| {
        let (found, to) = (Path::new(&other.0), other.1.as_ref().unwrap_or(&appimage));
        let (name, login) = (found.file_name()?, found.starts_with(&host.config));
        let at = if login {
            found.into()
        } else {
            host.data.join(MENU).join(name)
        };
        let own = at == found;
        let sams = !login && name.to_str()?.starts_with("sam-appimage-");
        if sams || !may(other) || !only(&read_text(found, !own).ok()?, to) {
            return None;
        }
        // SAM makes the link with the first number that is free for both.
        let note = |n: &u16| {
            fs::symlink_metadata(kept(id, &at, *n)).is_err()
                && symlink(&at, notes.join(n.to_string())).is_ok()
        };
        let n = (0..NOTES).find(note)?;
        if own {
            intake::noreplace(&at, &kept(id, &at, n)).ok()?;
        }
        let covers = login || menus(host).iter().any(|menu| menu.join(name).exists());
        let cover = || fs::File::create_new(&at)?.write_all(cover(id).as_bytes());
        // One that SAM moved is hidden, whether or not it could write the cover.
        (covers && cover().is_ok() || own).then_some(())
    };
    let hid = others.extract_if(.., |other| hide(other).is_some());
    let hid = hid
        .map(|other| quoted(other.0))
        .reduce(|all, one| all + ", " + &one)?;
    Some(format!(
        "SAM hid what would start this app without SAM's box: {hid}. With it goes what only \
         it did, such as a start at login, links that it opened or arguments of its own. To bring \
         it back, turn off \"{}\" ({HIDE})",
        title(HIDE)
    ))
}

// Whether the entry `text` starts the AppImage `at` and nothing else. Its first
// command, that of its own group, is that very path, in quotes of either kind or
// none, maybe behind `env` and variables, as Gear Lever writes it. A variable has
// only letters, digits and marks that mean nothing in a command, so no quote or
// blank in it can make another word the program. Each other command, of a
// further action, has the path as a word, as the one by which a tool deletes the
// AppImage. "\0" stands for the path here, as no command can hold that. A path
// with a blank counts in quotes alone, as without them it is several words.
fn only(text: &str, at: &Path) -> bool {
    let (at, mut text) = (at.to_string_lossy(), text.to_owned());
    let blank = usize::from(at.contains(char::is_whitespace));
    for quote in &["\"", "'", ""][..3 - blank] {
        text = text.replace(&format!("{quote}{at}{quote}"), "\0");
    }
    let sets = |word: &&str| {
        let plain = |c: char| c.is_ascii_alphanumeric() || "_=./:,@+-".contains(c);
        word.contains('=') && !word.starts_with('-') && word.chars().all(plain)
    };
    let mut first = true;
    for (key, command) in text.lines().filter_map(|line| line.split_once('=')) {
        if key.trim() != "Exec" {
            continue;
        }
        let mut words = command.trim().split(' ');
        let mut word = words.next();
        if first && word == Some("env") {
            word = words.find(|word| !sets(word));
        }
        if word != Some("\0") && (first || !words.any(|word| word == "\0")) {
            return false;
        }
        first = false;
    }
    !first
}

// Brings back all that SAM hid for the app `id` below `home`, the newest first,
// and says what it cannot, with what the person can do (see the top of this
// file). What is back already, or was not hidden yet when a SAM was killed, needs
// nothing. A file of SAM's own that such a SAM wrote only in part, or not at all
// yet, is as good as a whole one. The links stay until the caller deletes them,
// as its last step: where one before that fails, SAM can name the same again.
//
// It also tells which entries count again, in one line, as they start the
// AppImage past SAM. One of the system, whose place it does not know, it calls by
// its name alone, and so also one whose kept file somebody deleted.
pub(crate) fn shown(home: &Path, id: &AppId, tell: impl Fn(&str)) -> Vec<String> {
    let notes = id.folder(home).join("hidden");
    let mut again = vec![];
    let stays = (0..NOTES).rev().filter_map(|n| {
        let at = notes.join(n.to_string()).read_link().ok()?;
        let kept = kept(id, &at, n);
        let uncovered = match read_text(&at, false) {
            Ok(text) if cover(id).starts_with(&text) => fs::remove_file(&at),
            Ok(text) if text.contains("X-SAM-Hidden") => Err(io::Error::other("it was changed")),
            _ => Ok(()),
        };
        let back = uncovered.and_then(|()| intake::noreplace(&kept, &at));
        let Some(why) = back.err().filter(|e| e.kind() != io::ErrorKind::NotFound) else {
            again.push(quoted(if at.exists() {
                at.as_os_str()
            } else {
                at.file_name()?
            }));
            return None;
        };
        Some(format!(
            "SAM cannot bring back {}: {why}. If you want the kept one instead, move what lies \
             there away and rename {} to that, if there is such a file",
            quoted(at),
            quoted(kept)
        ))
    });
    let stays = stays.collect();
    if !again.is_empty() {
        tell(&format!(
            "These menu or autostart entries may start the app without SAM's box again: {}",
            again.join(", ")
        ));
    }
    stays
}

// How many entries SAM can hide for one app at a time.
const NOTES: u16 = 999;

// Where SAM moves the entry `at` for the app `id`, which it notes by `n`.
fn kept(id: &AppId, at: &Path, n: u16) -> PathBuf {
    at.with_extension(format!("sam-{}-{n}", id.as_str()))
}

// The entry by which SAM covers those of the same name in later folders for the
// app `id`.
fn cover(id: &AppId) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Hidden by SAM\nHidden=true\nX-SAM-Hidden-For={}\n",
        id.as_str()
    )
}

// Every entry, those that start something at the login first.
pub(crate) fn all(host: &Host) -> impl Iterator<Item = PathBuf> {
    let login = vec![host.config.join("autostart")];
    let all = [login, menus(host)].into_iter().flat_map(entries);
    all.map(|(_, at)| at)
}

// The menu folders of the person and of this computer, the person's first.
pub(crate) fn menus(host: &Host) -> Vec<PathBuf> {
    let set = env::var_os("XDG_DATA_DIRS").unwrap_or_default();
    let own = [host.data.clone(), host.home().join(".local/share")];
    let all = own.into_iter().chain(env::split_paths(&set));
    let all = all.chain(["/usr/local/share".into(), "/usr/share".into()]);
    let all = all.filter(|d| d.is_absolute());
    all.map(|d| d.join(MENU)).collect()
}

// The entries right in `folders` by their IDs: each file ID.desktop. Of one ID
// only the first counts, as the desktop has it for the menu folders.
pub(crate) fn entries(folders: Vec<PathBuf>) -> BTreeMap<String, PathBuf> {
    let mut entries = BTreeMap::new();
    for e in folders.iter().flat_map(fs::read_dir).flatten().flatten() {
        if let Some(id) = e.file_name().to_string_lossy().strip_suffix(".desktop") {
            entries.entry(id.to_owned()).or_insert(e.path());
        }
    }
    entries
}

// The real path of each file that the entry `at` starts without SAM, in the entry's
// order. It may name anything, such as a device or a pipe, which SAM must not even
// open, so only regular files count. The words are others', so whoever takes a path
// from here looks at the file, and runs nothing. It tries so many paths (`tries`), as
// an entry may hold so many that all of them take hours.
pub(crate) fn starts(at: &Path, mut tries: impl Iterator) -> Vec<PathBuf> {
    let text = read_most(at, 1 << 20, true).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let (mut own, mut hidden, mut starts) = (false, false, vec![]);
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            own = line == "[Desktop Entry]";
        }
        let (key, v) = line.split_once('=').unwrap_or_default();
        let v = v.trim();
        match key.trim() {
            "Hidden" if own => hidden = v == "true",
            "Exec" | "TryExec" if !v.starts_with(SAM) => starts.extend(leads(v, &mut tries)),
            _ => {}
        }
    }
    starts.retain(|to: &PathBuf| !hidden && to.is_file());
    starts
}

// Where each path anywhere in `command` leads, through links too. A path
// begins and ends where a space, a quote or another mark stands; of all the
// places where it may end, the last with something there counts. So quotes, a
// shell's command and spaces in a name need no rules of their own, and a path
// that only begins like an AppImage's ("App.AppImage.old") is another. "%%"
// stands for "%" in an entry.
fn leads(command: &str, tries: &mut impl Iterator) -> Vec<PathBuf> {
    let text = format!(" {command} ").replace('\\', "").replace("%%", "%");
    let edge = |c: char| " \"'`=:;&|()".contains(c);
    let real = |(i, _)| {
        let (before, path) = text.split_at(i);
        let ends = path.rmatch_indices(edge).zip(tries.by_ref());
        let mut ends = ends.take_while(|_| before.ends_with(edge));
        ends.find_map(|((end, _), _)| fs::canonicalize(&path[..end]).ok())
    };
    text.match_indices('/').filter_map(real).collect()
}

// Has the desktop's own tool, where it is installed, list anew which entries
// open which file types. Without it, only that list lags. It reads every entry
// there and would wait at a pipe, so it gets 5 s.
pub(crate) fn refresh(data: &Path) {
    let mut tool = Command::new("/usr/bin/timeout");
    tool.args(["5", "/usr/bin/update-desktop-database", "-q"]);
    tool.arg(data.join(MENU)).stdin(Stdio::null());
    let _ = tool.stdout(Stdio::null()).stderr(Stdio::null()).status();
}
