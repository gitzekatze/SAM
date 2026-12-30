// A person's presets: settings that they saved under a name, to give them to apps.
//
// A preset gives nothing by itself. Applying one is a change of an app's settings
// like any other (apps::set), which SAM judges for that app, and asks about, by
// what the preset holds at that moment, whoever wrote it. So its file has no check,
// as an app's settings do. The app gets a copy: no app changes when the preset it
// got does, or is deleted.
//
// Each preset is a permissions file, named after it, in a folder of SAM's own, which
// no app reaches (place rule 3). So a damaged one spoils no other, and a change
// writes no other anew. SAM reads one as it reads an app's settings: at most 64 KiB,
// and never through a link, neither in its place nor in that of the folder. It holds
// only what several apps can share (apps::shared). What else another program wrote
// into it does not count, and goes with SAM's next change. One that SAM cannot read,
// as with a setting it does not know, SAM changes in no part, but the person can
// replace or delete it.

use crate::apps::{self, failed, put, shared};
use crate::inspect::clean;
use crate::permissions::Permissions;
use crate::places::Host;
use crate::record::{AppId, Record, PRESETS};
use crate::risk::{Question, Yes};
use crate::{groups, private_folders, quoted, read_text, replace, Error};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind::NotFound;
use std::path::{Path, PathBuf};

// How the name of a preset's file ends.
const END: &str = ".toml";

// Whether a preset or a group can be called `name`. A "/" would lead to another folder. A
// name that clean() would change does not show as it is, and none is left of an empty one.
fn fits(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.contains('/') && clean(name, 64) == name
}

// The file of the preset `name`, or with the ending of a group (groups.rs) that group's.
pub(crate) fn file(home: &Path, name: &str, end: &str) -> Result<PathBuf, Error> {
    if !fits(name) {
        return Err(failed(format!(
            "{} is no name for a preset or a group. SAM takes up to 64 visible signs, with a \
             letter or digit, but no /, < or >, no dot at the start, and no space at an end or \
             beside another",
            quoted(name)
        )));
    }
    let all = home.join(PRESETS);
    match all.is_symlink() {
        true => Err(crate::failed(&all, "SAM follows no link here")),
        false => Ok(all.join(format!("{name}{end}"))),
    }
}

// The names of all whose file ends so, in their order. A file whose name is none for a
// preset is left out: it is not the person's, but for example what a SAM that was killed
// left (replace).
pub(crate) fn names(home: &Path, end: &str) -> BTreeSet<String> {
    let files = fs::read_dir(home.join(PRESETS));
    files
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|file| Some(file.file_name().to_str()?.strip_suffix(end)?.to_owned()))
        .filter(|name| fits(name))
        .collect()
}

// What the preset `name` holds.
pub(crate) fn read(home: &Path, name: &str) -> Result<Permissions, Error> {
    let text = read_text(&file(home, name, END)?, false);
    let name = quoted(name);
    if matches!(&text, Err(e) if e.kind() == NotFound) {
        return Err(failed(format!("You have no preset {name}")));
    }
    text.map_err(failed)
        .and_then(|text| shared(Permissions::parse(&text)?))
        .map_err(|why| failed(format!("SAM cannot use your preset {name}: {why}")))
}

// All presets, each with its page, in the form of apps::info: what it would give an app
// that has nothing else. Of one that SAM cannot use, `says` tells why, and it has no
// rows. Beside them stand the person's groups.
pub fn list(host: &Host) -> Value {
    let followed = host.followed(true);
    let host = followed.as_ref().unwrap_or(host);
    let names = names(host.home(), END);
    let presets = names.iter().map(|name| {
        let (rows, says) = match read(host.home(), name) {
            Ok(preset) => (apps::sheet(host, &preset), String::new()),
            Err(why) => (vec![], why.to_string()),
        };
        let mut data = json!({"name": name, "says": says});
        apps::tell(&mut data, rows);
        data
    });
    json!({"presets": presets.collect::<Vec<_>>(), "groups": groups::list(host.home())})
}

// Saves the preset `name`: a new one, which holds nothing, where `changes` are empty;
// one with what an app may do, where they are "like" and the app's ID alone; or the one
// there is, after `changes`, each a key and its value. Where the first two would take
// the place of another preset, SAM first asks (`agreed`), and so it does where there
// are no `changes` at all: that deletes the preset, also one that SAM cannot use. It
// judges no folder yet: a place rule may refuse it for one app, or by the time that an
// app gets it.
pub fn set(
    home: &Path,
    name: &str,
    changes: Option<&[(&str, &str)]>,
    agreed: impl FnOnce(&Question) -> Result<(), Error>,
) -> Result<(), Error> {
    let file = file(home, name, END)?;
    let there = file.symlink_metadata().is_ok();
    let called = quoted(name);
    let agreed = |yes, title, button, says: String| {
        let says = says + " Apps that used it keep their current settings.";
        agreed(&Question::new(yes, title, button, says, vec![]))
    };
    let Some(changes) = changes else {
        if !there {
            read(home, name)?;
        }
        let says = format!("SAM deletes your preset {called}, and it cannot be brought back.");
        agreed(Yes::Delete, "Delete This Preset?", "Delete", says)?;
        return fs::remove_file(&file).map_err(|e| crate::failed(&file, e));
    };
    let (new, preset) = match changes {
        [] => (true, Permissions::parse("format = 1")?),
        [("like", id)] => {
            let mut app = Record::kept(home, &AppId::there(home, id)?, true)?.1;
            // A preset is what an app may do, and these give it nothing.
            app.files.folders_off.clear();
            (true, shared(app)?)
        }
        _ => {
            let mut preset = read(home, name)?;
            for (key, to) in changes {
                // It knows each key, and names all where there is no such one.
                put(&mut preset, key, to)?;
                if apps::scope(&json!(key)) != apps::PRESET {
                    return Err(failed(format!(
                        "{} depends on the app, so no preset holds it",
                        quoted(key)
                    )));
                }
            }
            (false, preset)
        }
    };
    if there && new {
        let says = format!("You have a preset {called} already. Its settings are replaced.");
        agreed(Yes::Replace, "Replace This Preset?", "Replace", says)?;
    }
    let text = toml::to_string(&preset).map_err(failed)?;
    // All that this can still refuse is a text too long for SAM to read again.
    Permissions::parse(&text)?;
    file.parent().map(private_folders);
    replace(&file, &text)
}
