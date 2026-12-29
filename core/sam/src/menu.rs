// An app's entry in the desktop's menu, applications/sam-ID.desktop in the
// person's data folder: the name display.rs gives the app's windows, so that
// the desktop finds their icon. The form is freedesktop.org's Desktop Entry
// Specification.
//
// The app only gives words that the desktop shows, sorts by or knows windows
// by, cleaned (inspect::Entry::cleaned): Name, Comment, Categories,
// StartupWMClass, Terminal, and, where the app may be handed files, MimeType.
// Every other key of its own entry is left out, known or not. SAM writes what
// starts:
//
//   Exec=/usr/bin/sam-jail open ID %F
//   TryExec=/usr/bin/sam-jail
//
// SAM's package puts sam-jail there (ADR 0008), where no app can change it,
// and without it the desktop hides the entry. An ID holds only letters,
// digits, "-" and "_", so nothing in that line needs a quote, and the desktop
// puts each file in the place of %F as a word of its own, all of which `open`
// takes for files. A comment that ends with "(sandboxed by SAM)" tells the
// entry from another of the same name.
//
// An add writes the entry once the app is stored, and no other start or
// command changes it, so what the person changes in it stays. A remove takes
// it only while its command is as SAM wrote it. While anything lies at its
// name, no new app gets that ID (intake.rs), so within one data folder an
// entry left over never starts another app.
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
// SAM hides an entry as the desktop's rules provide for: one with the line
// Hidden=true counts as not there, for the menu, the login and the files it
// opens, and in the menu it covers those of the same name in later folders. So
// SAM puts a file of its own (cover()) by the entry's name into the person's
// menu folder. Where the entry itself lies there, or in the login folder, SAM
// writes that file beside it and exchanges the two in one step (swap()): the
// other program still finds a file by that name, and its own, which SAM never
// writes to, lies beside it (kept()) and comes back as it was.
//
// This is a setting of each app (apps::HIDE), on until the person turns it off.
// SAM looks for entries to hide at an add and when the person turns it on, also
// again; what comes later, info names. The app's own folder, which no app is
// shown (places.rs), holds "hidden": a folder with a link to each such entry,
// or an empty file where the setting is off. SAM makes the link first, so after
// a SAM that was killed at any moment the next off or remove still finds all
// (shown()), also where the app's record is broken. It deletes and moves only
// what is its own cover to the letter. So where the other program, or the
// person, changed an entry since, wrote it anew or deleted it, that stays, and
// SAM names it with the file it kept. Only where SAM hides an entry once more
// that was written anew does the new one take the place of the kept one.
//
// SAM hides less than others() finds: only what starts nothing else (only()),
// by the very path in the app's record, and through no link in the person's
// folders. Where another path leads may be up to an app that can write to a
// folder on the way, but no app can write to an entry, to a record or to
// "hidden". So none can have another program's entry hidden or brought back.

use crate::apps::{title, HIDE};
use crate::inspect::Entry;
use crate::places::Host;
use crate::record::{AppId, Record};
use crate::{failed, intake, private_folders, quoted, read_most, read_text, replace, run, Error};
use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs, io, os::unix::fs::symlink, sync::mpsc, thread, time::Duration};

const SAM: &str = "/usr/bin/sam-jail";

// What follows an entry's command where the app may be handed files.
const FILES: &str = " %F";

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
    let comment = [&entry.comment, &entry.name][usize::from(entry.comment.is_empty())];
    let icon = icon.as_deref().and_then(Path::to_str);
    let types = entry.file_types.iter().map(|t| t.to_ascii_lowercase());
    let types = types.filter(|t| {
        let never = |n: &&str| t == n || n.ends_with('/') && t.starts_with(n);
        files && !NEVER.iter().any(never)
    });
    let keys = [
        ("Type", "Application".to_owned()),
        ("Name", value(&entry.name)),
        ("Comment", value(comment) + " (sandboxed by SAM)"),
        ("Exec", exec(id) + if files { FILES } else { "" }),
        ("TryExec", SAM.to_owned()),
        ("Icon", value(icon.unwrap_or("application-x-executable"))),
        ("Terminal", entry.terminal.to_string()),
        ("Categories", list(&entry.categories)),
        ("MimeType", list(&types.collect::<Vec<_>>())),
        ("StartupWMClass", value(&entry.wm_class)),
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

// Deletes the entry of the app `id`, or says why it stays: its command, the
// first in it, is not one of the two that write() gives it, so the person
// changed it; a link lies there, which SAM does not follow; or it cannot be
// read or deleted. None there is as good.
pub(crate) fn remove(data: &Path, id: &AppId) -> Option<String> {
    let at = file(data, id);
    let deleted = read_text(&at, false).and_then(|text| {
        let command = text.lines().find_map(|l| l.strip_prefix("Exec="));
        let command = command.unwrap_or_default();
        if command.strip_suffix(FILES).unwrap_or(command) != exec(id) {
            return Err(io::Error::other("its command was changed"));
        }
        fs::remove_file(&at)
    });
    match deleted {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => Some(format!("the menu entry {} stays: {e}", quoted(at))),
        Ok(()) => {
            refresh(data);
            None
        }
    }
}

// The entries of others that start the AppImage `appimage` without SAM (see
// the top of this file), those that start it at the login first; whether SAM
// looked at every entry: not where the 5 s were over, or where there are more
// than the 20 it names; and what SAM tells the person of both, a sentence
// each. Nothing starts an AppImage that is gone. The thread that looks may go
// on until the program ends, so one that lives long must not ask again and
// again. What shows the entries themselves must escape them, as whoever wrote
// a file chose its name.
pub fn others(host: &Host, appimage: &Path) -> (Vec<String>, bool, Vec<String>) {
    let (host, appimage) = (host.clone(), appimage.to_owned());
    let ((tx, rx), (done, ended)) = (mpsc::channel(), mpsc::channel());
    thread::spawn(move || {
        let Ok(appimage) = fs::canonicalize(appimage) else {
            return done.send(()).ok();
        };
        for at in all(&host).filter(|at| starts(at, 0_u64..).contains(&appimage)) {
            tx.send(at.to_string_lossy().into()).ok()?;
        }
        done.send(()).ok()
    });
    let all = ended.recv_timeout(Duration::from_secs(5)).is_ok();
    let others: Vec<String> = rx.try_iter().take(20).collect();
    let all = all && rx.try_recv().is_err();
    let entry = |other| {
        format!(
            "The menu or autostart entry {} starts this AppImage without SAM's box; delete it, or switch it off \
             with the line Hidden=true. SAM's own entry is marked \"(sandboxed by SAM)\"",
            quoted(other)
        )
    };
    let more = "SAM did not get through every menu and autostart entry, so more of them may start \
                this AppImage without its box";
    let more = (!all).then(|| more.into());
    let says = others.iter().map(entry).chain(more).collect();
    (others, all, says)
}

// Hides the entries of others that start the AppImage of the app `id`, where
// its setting is on and SAM can (see the top of this file), and says which. SAM
// holds the app's lock alone, or no remove and no change of the setting would
// find what it hides in that moment, and a second hide would take the cover for
// the entry. Where an app runs already SAM hides none, and others() names them.
pub fn hide(host: &Host, id: &AppId) -> Option<String> {
    let _held = run::locked(host.runtime(), id, Some("hide what else starts it")).ok()?;
    let appimage = Record::read(host.home(), id).ok()?.appimage;
    let notes = id.folder(host.home()).join("hidden");
    private_folders(&notes).ok()?;
    let menu = host.data.join(MENU);
    let hide = |at: &String| {
        let at = Path::new(at);
        let own = at.starts_with(&menu) || at.starts_with(&host.config);
        let text = read_text(at, !own).ok();
        text.filter(|text| only(text, &appimage))?;
        let at = if own {
            at.into()
        } else {
            menu.join(at.file_name()?)
        };
        let number = notes.read_dir().ok()?.count().to_string();
        symlink(&at, notes.join(number)).ok()?;
        let kept = kept(id, &at);
        replace(&kept, &cover(id)).ok()?;
        swap(&kept, &at).ok()
    };
    let mut hid = others(host, &appimage).0;
    hid.retain(|at| hide(at).is_some());
    let hid = hid
        .iter()
        .map(quoted)
        .reduce(|all, one| all + ", " + &one)?;
    Some(format!(
        "SAM hid what would start this AppImage without SAM's box: {hid}. To bring that back, turn \
         off \"{}\" ({HIDE})",
        title(HIDE)
    ))
}

// Whether the entry `text` starts the AppImage `at` and nothing else: the first
// word of its first command, that of its own group, is that very path, in
// quotes or not, and each other command, of a further action, has it as a word,
// as the one by which a tool removes the AppImage. "/" stands for it here, as no
// program has that name.
fn only(text: &str, at: &Path) -> bool {
    let at = at.to_string_lossy();
    let text = text.replace(&format!("\"{at}\""), "/").replace(&*at, "/");
    let all = text.lines().filter_map(|l| l.trim().strip_prefix("Exec"));
    let mut all = all.map(|l| l.split(['=', ' ']).filter(|word| !word.is_empty()));
    all.next().is_some_and(|mut l| l.next() == Some("/")) && all.all(|mut l| l.any(|w| w == "/"))
}

// Brings back all that SAM hid for the app `id` below `home`, and says what it
// cannot (see the top of this file). An entry that is back already, as after a
// SAM that was killed, or that SAM noted and did not hide, needs nothing. A file
// that SAM cannot read counts as empty here, and an empty one is never deleted.
// Where somebody writes to one in the very moment of the exchange, that lies
// beside it then and is named, too.
pub(crate) fn shown(home: &Path, id: &AppId) -> Vec<String> {
    let cover = cover(id);
    let text = |at: &Path| read_text(at, false).unwrap_or_default();
    let notes = id.folder(home).join("hidden").read_dir();
    let stays = notes.into_iter().flatten().flatten().filter_map(|note| {
        let at = note.path().read_link().ok()?;
        let kept = kept(id, &at);
        if text(&at) == cover {
            let _ = swap(&at, &kept);
        }
        let (now, was) = (text(&at), text(&kept));
        if was == cover || was == now && !was.is_empty() {
            let _ = fs::remove_file(&kept);
        }
        (now.contains(id.as_str()) || kept.exists()).then(|| {
            format!(
                "SAM cannot bring back {}, as somebody changed it or SAM may not write there; what \
                 SAM kept of it is {}, if that is there",
                quoted(at),
                quoted(kept)
            )
        })
    });
    stays.collect()
}

// The file that SAM keeps beside the entry `at` which it hides for the app `id`.
fn kept(id: &AppId, at: &Path) -> PathBuf {
    at.with_extension(format!("sam-{}", id.as_str()))
}

// The entry that SAM puts in the place of one that it hides for the app `id`.
fn cover(id: &AppId) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Hidden by SAM\nHidden=true\nX-SAM-Hidden-For={}\n",
        id.as_str()
    )
}

// Exchanges two files in one step, or moves `one` where no `other` is.
fn swap(one: &Path, other: &Path) -> io::Result<()> {
    let swapped = renameat_with(CWD, one, CWD, other, RenameFlags::EXCHANGE);
    swapped.or_else(|_| intake::noreplace(one, other))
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

// The real path of each file, of whatever kind, that the entry `at` starts
// without SAM. The words are others', so whoever takes a path from here looks at
// the file, and runs nothing. It tries so many paths (`tries`), as an entry may
// hold so many that all of them take hours.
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
    starts.retain(|_| !hidden);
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
fn refresh(data: &Path) {
    let mut tool = Command::new("/usr/bin/timeout");
    tool.args(["5", "/usr/bin/update-desktop-database", "-q"]);
    tool.arg(data.join(MENU)).stdin(Stdio::null());
    let _ = tool.stdout(Stdio::null()).stderr(Stdio::null()).status();
}
