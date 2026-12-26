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

use crate::inspect::Entry;
use crate::record::AppId;
use crate::{failed, read_text, replace, Error};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
        let command = command.map(|c| c.strip_suffix(FILES).unwrap_or(c));
        if command != Some(exec(id).as_str()) {
            return Err(io::Error::other("its command was changed"));
        }
        fs::remove_file(&at)
    });
    match deleted {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => Some(format!("the menu entry {at:?} stays: {e}")),
        Ok(()) => {
            refresh(data);
            None
        }
    }
}

// Has the desktop's own tool, where it is installed, list anew which entries
// open which file types. Without it, only that list lags.
fn refresh(data: &Path) {
    let mut tool = Command::new("/usr/bin/update-desktop-database");
    tool.arg("-q").arg(data.join(MENU)).stdin(Stdio::null());
    let _ = tool.stdout(Stdio::null()).stderr(Stdio::null()).status();
}
