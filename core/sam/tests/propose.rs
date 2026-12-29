#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// What SAM proposes for a new app (sam::propose): the rows of propose.toml,
// which also hold what the earlier SAM proposed (`today` here), so that SAM
// never proposes more; and the folders it leaves out. Nothing here runs an app.

mod common;

use sam::inspect::{Entry, Facts, Seen};
use sam::propose::propose;
use sam::risk::Risk;
use std::collections::BTreeSet;
use std::fs;
use toml::{Table, Value};

// What the look saw of an app with a row's own words and facts.
fn seen(own: &str, facts: Table) -> Seen {
    let looked = !facts.is_empty();
    let mut all = Table::try_from(Facts::default()).unwrap();
    all.extend(facts);
    let entry = Entry {
        name: "An app".into(),
        terminal: own.ends_with("terminal"),
        categories: own.split(' ').map(String::from).collect(),
        ..Entry::default()
    };
    Seen {
        facts: looked.then(|| all.try_into().unwrap()),
        entry,
        icon: None,
    }
}

fn words(text: &str) -> BTreeSet<String> {
    text.split_whitespace().map(String::from).collect()
}

// Adds what the permissions `value` at `key` grant, in the words of
// propose.toml, and anything no row holds as it is written; not what is off or
// an empty text, and not the format, 1.
fn add(key: &str, value: Value, grants: &mut BTreeSet<String>) {
    let written = value.to_string().replace('"', "");
    if let Value::Table(inner) = value {
        inner.into_iter().for_each(|(k, v)| add(&k, v, grants));
    } else if !["", "false", "[]", "none", "1"].contains(&&*written) {
        grants.insert(format!("{key}={written}").replace("=true", ""));
    }
}

#[test]
fn an_app_is_proposed_the_fewest_and_never_more_than_today() {
    let (_, host) = common::host("propose");
    for folder in ["Documents", "Downloads", "Music", "Pictures", "Videos"] {
        fs::create_dir(host.home().join(folder)).unwrap();
    }
    let mut table: Table = toml::from_str(include_str!("propose.toml")).unwrap();
    let mut apps = 0;
    let lists = [
        ("rows", false),
        ("x11_session", true),
        ("more_than_today", false),
    ];
    for (list, x11_only) in lists {
        let rows = table.remove(list).unwrap();
        let rows: Vec<(u32, String, Table, String, String)> = rows.try_into().unwrap();
        for (count, own, facts, today, core) in rows {
            apps += count;
            let row = format!("{own}: {facts}");
            let (asked, tell) = propose(&host, &seen(&own, facts), x11_only).unwrap();
            let mut grants = BTreeSet::new();
            add("", toml::from_str(asked.text()).unwrap(), &mut grants);
            assert_eq!(grants, words(&core), "{row}");
            let read = today.replace("read-write", "read-only");
            // Where the session has nothing but X11, an app may have that too.
            let x11 = if x11_only { "x11" } else { "" };
            let most = words(&format!("{today} {read} {x11}"));
            assert_eq!(grants.is_subset(&most), list != "more_than_today", "{row}");
            let places = asked.judged.granted();
            let grants = asked.permissions.grants(host.home(), &[], &places);
            assert!(grants.iter().all(|g| g.0 < Risk::Dangerous), "{row}");
            // One that says "Network" and does not get it hears so.
            let refused = own.contains("Network") && !core.contains("access=full");
            assert_eq!(tell.len(), usize::from(refused), "{row}: {tell:?}");
        }
    }
    assert_eq!(apps, 239);
}

// A folder that is not there, one of the system's own and one that leads to
// a secret are each left out and named, and so is the network. No word of
// the app's gets into the text.
#[test]
fn what_sam_leaves_out_is_named() {
    let (_, host) = common::host("propose-folders");
    let config = host.home().join(".config");
    fs::create_dir(&config).unwrap();
    let dirs = "XDG_VIDEOS_DIR=\"$HOME/.ssh\"\nXDG_PICTURES_DIR=\"/var/lib\"\n";
    fs::write(config.join("user-dirs.dirs"), dirs).unwrap();
    let facts = toml::from_str("programs = 0").unwrap();
    let mut seen = seen("AudioVideoEditing Video Network", facts);
    seen.entry.name = "Cut\"\nnetwork.access = \"full".into();
    let (asked, tell) = propose(&host, &seen, false).unwrap();
    let want = [
        "The app, which calls itself \"Cut'\nnetwork.access = 'full\", says that it uses the network",
        "SAM does not propose your Music folder: it is not there",
        "SAM does not propose your Pictures folder: with it the app could read your Pictures folder, which leads to \"/var/lib\" now, a place of the system",
        "SAM does not propose your Videos folder: the user folder Videos at \"",
    ];
    assert_eq!(tell.len(), want.len(), "{tell:?}");
    for (said, want) in tell.iter().zip(want) {
        assert!(said.starts_with(want), "{said:?}, not {want:?}");
    }
    let text = asked.text();
    for word in "Cut full music pictures videos folder=true".split(' ') {
        assert!(!text.replace(' ', "").contains(word), "{text}");
    }
}
