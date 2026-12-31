// A person's groups: apps that they chose together and saved under a name, to choose
// them again later, with how each of these was set then.
//
// A group gives nothing by itself: an app goes back to what it holds only once the person
// said yes to all of that (apps::set). So its file has no check, as a preset's has none.
// Else no app changes when a group does, and SAM asks only before it deletes one.
//
// Each group is a file in the folder of the presets, and what presets.rs says of theirs
// holds for it too: no app reaches it, a damaged one spoils no other, and SAM reads at
// most 64 KiB of it and never through a link. By the ID of each app it holds what the
// app's permissions file held, but no start option, as its text may be a password.
//
// SAM takes such a file whole or not at all. It writes over none that it cannot use, as
// a newer SAM may have saved that, and what it says of it repeats nothing of it. An app
// that SAM does not have is in no group, whatever the file says, and with its last app a
// group goes.

use crate::apps::{self, failed};
use crate::permissions::Permissions;
use crate::presets::{file, names};
use crate::record::{AppId, Record};
use crate::risk::{Question, Yes};
use crate::{private_folders, quoted, read_text, replace, Error};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind::NotFound;
use std::path::Path;

// How the name of a group's file ends.
const END: &str = ".group";

// The apps of a group, each by its ID with its settings. As in an app's own file, a
// setting that is missing there is off: a file that lacks one, also as an earlier SAM did
// not know it, can only have SAM offer to take something, and never gives anything.
type Group = BTreeMap<String, Permissions>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    apps: Group,
}

// What `text` says of the group `name`, without the apps that SAM does not have.
fn parse(home: &Path, name: &str, text: &str) -> Result<Group, Error> {
    let Ok(mut group) = crate::format_1::<Stored>("", text) else {
        return Err(failed(format!(
            "SAM cannot use your group {}. If a newer SAM saved it, use that one again. Else it is \
             damaged: delete it before you save another by this name",
            quoted(name)
        )));
    };
    group.apps.retain(|id, _| AppId::there(home, id).is_ok());
    Ok(group.apps)
}

// The group `name`, which has no apps where there is none. A file that SAM cannot read
// is a damaged one.
pub(crate) fn read(home: &Path, name: &str) -> Result<Group, Error> {
    match read_text(&file(home, name, END)?, false) {
        Err(e) if e.kind() == NotFound => Ok(Group::new()),
        text => parse(home, name, &text.unwrap_or_default()),
    }
}

// Has the group `name` be `is`, which `was` another, and gives what sam-jail replies: the
// words by which back() takes this back, and those by which it makes it again. There are
// none where nothing changed.
fn store(home: &Path, name: &str, was: Group, is: Group) -> Result<Value, Error> {
    let (file, same, gone) = (file(home, name, END)?, was == is, is.is_empty());
    let text = |apps| toml::to_string(&Stored { format: 1, apps }).map_err(failed);
    let (old, new) = (text(was)?, text(is)?);
    if new.len() > 64 << 10 {
        return Err(failed(
            "These are too many apps for one group. Save them as two",
        ));
    }
    if gone {
        fs::remove_file(&file).map_err(|e| crate::failed(&file, e))?;
    } else {
        file.parent().map(private_folders);
        replace(&file, &new)?;
    }
    let words = [old, new].map(|text| match same {
        true => vec![],
        false => vec![format!("group:{name}"), text],
    });
    Ok(json!({"group": name, "apps": [], "left_out": [], "undo": words[0], "redo": words[1]}))
}

// Saves the apps `ids` as the group `name`, as each is set now, in place of the group
// there is.
pub fn save(home: &Path, name: &str, ids: &[&str]) -> Result<Value, Error> {
    let is = ids.iter().map(|id| {
        let mut app = Record::kept(home, &AppId::there(home, id)?, true)?.1;
        app.launch = Default::default();
        Ok(((*id).to_owned(), app))
    });
    store(home, name, read(home, name)?, is.collect::<Result<_, _>>()?)
}

// Has the group `name` be again what the text `to` says, but only where it still is what
// `still` says. Where it is as in `to` already, as all apps of both are gone, nothing is
// left to do, and the answer is the same: the words are of no use any more.
pub fn back(home: &Path, name: &str, to: &str, still: &str) -> Result<Value, Error> {
    let parse = |text| parse(home, name, text);
    let (to, was) = (parse(to)?, read(home, name)?);
    if was != parse(still)? || was == to {
        return Err(Error::Declined {
            answer: "changed-since",
            why: format!(
                "Your group {} was changed since, so it stays as it is",
                quoted(name)
            ),
        });
    }
    store(home, name, was, to)
}

// Deletes the group `name`, also one that SAM cannot use, once the person `agreed`. What
// such a one was no words bring back.
pub fn remove(
    home: &Path,
    name: &str,
    agreed: impl FnOnce(&Question) -> Result<(), Error>,
) -> Result<Value, Error> {
    let called = quoted(name);
    if file(home, name, END)?.symlink_metadata().is_err() {
        return Err(failed(format!("You have no group {called}")));
    }
    let says = format!("SAM deletes your group {called}. Its apps stay as they are.");
    agreed(&Question::new(
        Yes::Delete,
        "Delete This Group?",
        "Delete",
        says,
        vec![],
    ))?;
    let was = read(home, name).unwrap_or_default();
    store(home, name, was, Group::new())
}

// Takes the app `id` out of every group, as another may get its ID, and says of which it
// could not.
pub(crate) fn without(home: &Path, id: &str) -> Vec<String> {
    let takes = |name: &String| {
        let was = read(home, name).ok()?;
        let mut is = was.clone();
        is.remove(id)?;
        let why = store(home, name, was, is).err()?;
        Some(format!(
            "SAM could not take {id} out of your group {}: {why}",
            quoted(name)
        ))
    };
    names(home, END).iter().filter_map(takes).collect()
}

// All groups, each with its apps, or `says` why SAM cannot use it. `changes` holds how
// many settings of an app are others by now, where there are any. An app that SAM cannot
// read, that needs a review, or that the person removed but for its files, counts for none.
pub(crate) fn list(home: &Path) -> Vec<Value> {
    let shows = |name: &String| {
        let group = read(home, name);
        let says = group.as_ref().err().map(ToString::to_string);
        let group = group.unwrap_or_default();
        let changes = group.iter().filter_map(|(id, was)| {
            let (record, app, _) = Record::kept(home, &AppId::new(id).ok()?, true).ok()?;
            Some((id, apps::others(&app, was).len())).filter(|app| app.1 > 0 && !record.removed)
        });
        json!({"name": name, "says": says.unwrap_or_default(),
               "apps": group.keys().collect::<Vec<_>>(),
               "changes": changes.collect::<BTreeMap<_, _>>()})
    };
    names(home, END).iter().map(shows).collect()
}
