// The list of SAM's apps, with what each needs before it starts, and of the
// AppImages in the usual folders that SAM does not have yet.
//
// An app whose record or settings SAM cannot use is in the list all the same,
// with why, so that the person sees it and can remove it. The list tries no
// start, so SAM may still refuse to start an app that is "ready": for a new
// content of the same size, a granted folder that leads elsewhere since or that
// a place rule refuses (places.rs), a link in the app's home, or for want of
// something of this computer's (run.rs).
//
// The usual folders, Downloads among them, are the person's, and other programs
// may write there too, as may an app that is granted one of them read-write.
// So SAM takes only a regular file, right in one of them, opens it without
// waiting and follows no link to it, and reads no more than the few bytes that
// tell a whole AppImage for this computer (intake::image), whatever the file
// is called. It looks at so many names of a folder (NAMES) and lists so many
// files (FOUND) at most. A name or a file's bytes can lie: the list promises
// nothing about a file, and an add looks at it as at any other.
//
// In the reply no field is ever missing or null; an empty text means none. The
// `path` of a file found and the `icon` are exact paths, to open and not to
// show. An app's `name` and what is `shown` of a path are cleaned for showing
// (inspect::clean). What `says` quotes, of a broken record or a path, is
// escaped, on one line, but may still pass for markup. All else is SAM's own.
// A path that is no valid text is left out, as SAM's record could not hold it.

use crate::inspect::{clean, NAME};
use crate::places::Host;
use crate::record::{self, AppId, Record, DATA};
use crate::{intake, open_read_only, run, Error};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::{fs, io};

// Where people keep AppImages, below the home; found() adds Downloads.
const FOLDERS: [&str; 4] = ["Applications", "AppImages", ".local/bin", "bin"];
const NAMES: usize = 10_000;
const FOUND: usize = 100;

// All of it, for the home `home` and the runtime folder `runtime`, without
// which SAM could not tell what runs. What adds that were killed left goes
// first.
pub fn list(home: &Path, runtime: &Path) -> Value {
    intake::sweep(&home.join(DATA).join("apps"));
    let mut ids: Vec<_> = record::ids(home).collect();
    ids.sort();
    let apps: Vec<_> = ids.iter().map(|id| app(home, runtime, id)).collect();
    json!({"apps": apps, "found": found(home)})
}

// The app `id`: its ID, its name, its icon's file, whether it runs, and its
// state: "ready"; "review", where the person looks at its settings first; "add
// again", where they add its AppImage again first; or "broken", where SAM
// cannot use its files. `says` tells why.
fn app(home: &Path, runtime: &Path, id: &AppId) -> Value {
    let (state, says) = match Record::kept(home, id, true) {
        Ok((r, ..)) if r.adding => (
            "add again",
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
                "add again",
                "Its AppImage changed since SAM unpacked it, or SAM cannot look at it.".into(),
            ),
        },
        Err(Error::Declined { answer, why }) => (answer, why),
        Err(e) => ("broken", e.to_string()),
    };
    let name = Record::read(home, id).map(|r| clean(&r.name, NAME));
    let name = name.ok().filter(|n| !n.is_empty());
    let icons = ["icon.png", "icon.svg"].map(|i| id.folder(home).join(i));
    let icon = icons.iter().find(|i| i.is_file());
    json!({
        "app": id.as_str(),
        "name": name.as_deref().unwrap_or(id.as_str()),
        "icon": icon.and_then(|i| i.to_str()).unwrap_or_default(),
        "running": !run::running(runtime, id).is_empty(),
        "state": state,
        "says": says,
    })
}

// The AppImages in the usual folders of `home`, each once, but for those SAM
// has an app from. Each comes with the app it may be another version of: the
// one app whose ID its name would give it too, if there is exactly one. A file
// from before the version SAM has of such an app is left out, or each new
// version would leave the old one as an offer. The Downloads folder comes last,
// so that what lies there crowds nothing out of the other folders' share of
// FOUND. It is where user-dirs.dirs puts it, or has its usual name where SAM
// cannot tell, as the list must work also where SAM starts no app.
fn found(home: &Path) -> Vec<Value> {
    let had: Vec<_> = record::all(home).collect();
    let file = |m: &fs::Metadata| (m.dev(), m.ino());
    let known = had.iter().flat_map(|r| fs::metadata(&r.appimage));
    let mut known: BTreeSet<_> = known.map(|m| file(&m)).collect();
    let host = Host::new(|name| std::env::var_os(name));
    let downloads = host.and_then(|h| h.downloads());
    let downloads = downloads.unwrap_or_else(|_| home.join("Downloads"));
    let folders = FOLDERS.iter().map(|f| home.join(f)).chain([downloads]);
    let folders = folders.flat_map(fs::read_dir);
    let found = folders.flat_map(|f| f.flatten().take(NAMES));
    let found = found.filter_map(|entry| {
        let path = entry.path();
        let at = path.to_str()?;
        let flags = libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW;
        let opened = open_read_only(&path, flags).ok()?;
        let m = opened.metadata().ok().filter(|m| m.is_file())?;
        intake::image(&opened, &path).ok()?;
        let of = had.iter().filter(|r| intake::alike(&r.id, &path));
        let of: Vec<_> = of.collect();
        let since = |r: &&Record| {
            let taken = &r.fingerprint;
            (taken.changed, taken.changed_ns) > (m.ctime(), m.ctime_nsec())
        };
        if of.iter().any(since) || !known.insert(file(&m)) {
            return None;
        }
        let of = match of[..] {
            [one] => one.id.as_str(),
            _ => "",
        };
        Some(json!({"path": at, "shown": clean(at, 4096), "for": of}))
    });
    let mut found: Vec<_> = found.take(FOUND).collect();
    found.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    found
}
