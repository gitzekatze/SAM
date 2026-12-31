#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The app's ID and record: an ID never climbs out of SAM's apps folder, and
// a record is read only for its own folder, in its own format, as written;
// one that changed outside SAM, or whose permissions did, starts nothing;
// and what SAM asks before it adds or removes an app, and stores then. The
// last three tests run SAM's program, so they run in CI only, never on a
// desktop.

mod common;

use sam::record::{AppId, Fingerprint, Record};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn an_app_id_is_a_name_that_stays_in_sams_apps_folder() {
    let (home, apps) = (Path::new("/home/a"), "/home/a/.local/share/sam-jail/apps");
    let longest = "x".repeat(128);
    for good in ["firefox", "Krita-5_2", "a", longest.as_str()] {
        let folder = AppId::new(good).unwrap().folder(home);
        assert_eq!(folder, Path::new(apps).join(good));
    }
    let longer = "x".repeat(129);
    let bad = [
        "",
        ".",
        "..",
        "../../victim",
        "a/b",
        "/a",
        "-a",
        ".a",
        "a b",
        "é",
        "a\0b",
    ];
    for id in bad.into_iter().chain([longer.as_str()]) {
        let e = AppId::new(id).unwrap_err().to_string();
        let shown = id.replace('\0', "\\u{0}");
        let start = format!("\"{shown}\" is not a safe app ID");
        assert!(e.starts_with(&start), "{e}");
    }
}

fn record() -> Record {
    let fingerprint = Fingerprint {
        device: 1,
        inode: 2,
        size: 3,
        changed: -4,
        changed_ns: 5,
        sha256: "9a02".into(),
    };
    Record {
        format: 1,
        check: String::new(),
        id: AppId::new("app").unwrap(),
        appimage: "/a.AppImage".into(),
        fingerprint,
        x86_32: true,
        terminal: true,
        own_names: vec!["org.example.App".into()],
        granted: Default::default(),
        name: "App".into(),
        adding: false,
        proposed: "App".into(),
        changed: ["App".into()].into(),
        removed: false,
    }
}

// The record `read` without the check that it was stored with, as record() has none.
fn unsealed(read: Record) -> Record {
    let check = String::new();
    Record { check, ..read }
}

// How SAM's program ended with `args` in the home `home`, on a terminal of
// the test's own: SAM's answer, or "none", what the terminal showed, and the
// reply, null where SAM was killed. "yes" is typed before SAM starts,
// which answers nothing, and `typed` once SAM asks, after `asked` ran with
// SAM's process number. The input and the errors are the terminal each where
// `on` says so, else a file that says yes.
fn ended(
    home: &Path,
    args: &[&str],
    typed: &str,
    on: [bool; 2],
    asked: &dyn Fn(i32),
) -> (String, String, Value) {
    let (mut ours, mut theirs) = (-1, -1);
    let none = std::ptr::null_mut();
    // SAFETY: openpty writes two new descriptors, which nothing else owns.
    let [mut ours, theirs] = unsafe {
        libc::openpty(&mut ours, &mut theirs, none, none.cast(), none.cast());
        [ours, theirs].map(|fd| File::from_raw_fd(fd))
    };
    let (run, says_yes) = (home.join("run"), home.join("yes"));
    fs::create_dir_all(&run).unwrap();
    fs::write(&says_yes, "yes\n").unwrap();
    ours.write_all(b"yes\n").unwrap();
    let [input, errors] = on.map(|on| match on {
        true => theirs.try_clone().unwrap(),
        false => File::open(&says_yes).unwrap(),
    });
    let mut sam = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    sam.arg("--json").args(args).env("HOME", home);
    sam.env("DISPLAY", ":6");
    sam.env("XDG_RUNTIME_DIR", run).stdin(input).stderr(errors);
    let mut child = sam.stdout(Stdio::piped()).spawn().unwrap();
    drop((sam, theirs));
    // One that asked unseen would wait for its answer for ever.
    while !on[1] && child.try_wait().unwrap().is_none() {
        let _ = ours.write_all(typed.as_bytes());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Reading fails once SAM, the last on the terminal, has ended.
    let (mut shown, mut byte) = (String::new(), [0]);
    while ours.read_exact(&mut byte).is_ok() {
        shown.push(byte[0].into());
        let asks = ["[y/N] ", "in full: ", "type delete: "];
        if asks.iter().any(|end| shown.ends_with(end)) {
            asked(child.id() as i32);
            ours.write_all(typed.as_bytes()).unwrap();
        }
    }
    // The reply is all of the output: the question goes to the errors.
    let out = child.wait_with_output().unwrap().stdout;
    let reply: Value = serde_json::from_slice(&out).unwrap_or_default();
    let answer = reply["data"]["answer"].as_str().unwrap_or("none");
    (answer.to_owned(), shown.replace('\r', ""), reply)
}

#[test]
fn a_record_is_read_for_its_own_folder_only() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("record");
    let _ = fs::remove_dir_all(&home);
    let id = AppId::new("app").unwrap();
    let file = id.folder(&home).join("record.toml");
    fs::create_dir_all(id.folder(&home)).unwrap();
    let at = format!("{file:?}");
    let missing = Record::read(&home, &id).unwrap_err().to_string();
    assert!(missing.starts_with(&format!("{at}: ")), "{missing}");
    let record = record();
    record.write(&id.folder(&home), "").unwrap();
    assert_eq!(unsealed(Record::read(&home, &id).unwrap()), record);
    let written = fs::read_to_string(&file).unwrap();
    fs::remove_file(&file).unwrap();
    // A link to a well-formed record is no record: it is not opened.
    let elsewhere = home.join("elsewhere.toml");
    fs::write(&elsewhere, &written).unwrap();
    symlink(&elsewhere, &file).unwrap();
    let link = Record::read(&home, &id).unwrap_err().to_string();
    let own = "is a link; SAM reads a record only as a file of its own";
    assert_eq!(link, format!("{at}: {own}"));
    // A new record takes the place of whatever is there, is never written
    // through a link, and leaves no other file behind.
    let next = Record {
        terminal: false,
        own_names: Default::default(),
        name: Default::default(),
        proposed: Default::default(),
        changed: Default::default(),
        ..record
    };
    next.write(&id.folder(&home), "").unwrap();
    assert_eq!(unsealed(Record::read(&home, &id).unwrap()), next);
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), written);
    assert_eq!(fs::read_dir(id.folder(&home)).unwrap().count(), 1);
    fs::write(&file, [b'#'; 64 * 1024 + 1]).unwrap();
    let big = Record::read(&home, &id).unwrap_err().to_string();
    assert_eq!(big, format!("{at}: not a regular file of at most 64 KiB"));
    let ignored = "is not a safe name or does not match the file name; the record is ignored";
    let unknown = format!(
        "{at}: the record, line 3: unknown field `root`, expected one of `format`, `check`, \
         `id`, `appimage`, `x86_32`, `terminal`, `own_names`, `granted`, \
         `name`, `proposed`, `changed`, `adding`, `removed`, `fingerprint`"
    );
    let other = format!("{at}: the record is in format 2; this SAM reads format 1");
    let not = |id: &str| format!("{at}: the app id {id:?} {ignored}");
    let line = |n: u8, why: &str| format!("{at}: the record, line {n}: {why}");
    let number = "invalid type: integer `5`, expected a string";
    let changed = [
        (1, "id = '../../victim'", not("../../victim")),
        (1, "", line(1, "missing field `id`")),
        (1, "id = 5", line(2, number)),
        (1, "id = 'app'\nid = 'app'", line(3, "duplicate key")),
        (1, "id = 'app'\nroot = '/'", unknown),
        (2, "id = 'app'\nroot = '/'", other),
    ];
    // The record of a SAM that kept none of these yet.
    let newer = "terminal = true\nown_names = [\"org.example.App\"]\nname = \"App\"\n\
                 proposed = \"App\"\nchanged = [\"App\"]\n";
    let older = written.replace(newer, "");
    assert_ne!(older, written);
    fs::write(&file, older).unwrap();
    assert_eq!(unsealed(Record::read(&home, &id).unwrap()), next);
    let rest = written.split_once("\nid = \"app\"\n").unwrap().1;
    for (format, text, said) in changed {
        fs::write(&file, format!("format = {format}\n{text}\n{rest}")).unwrap();
        assert_eq!(Record::read(&home, &id).unwrap_err().to_string(), said);
    }
}

// What SAM writes, letter for letter, for a record with all its fields and for one
// with the fewest, each with its check, worked out apart from SAM: were one of
// them another, the records that SAM has already would look changed. A field that
// says nothing fits the same check where it stands there and where it is missing,
// whichever of the two SAM writes.
#[test]
fn a_record_has_the_same_text_and_check_as_ever() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("text");
    let _ = fs::remove_dir_all(&home);
    let all = Record {
        granted: vec!["/a".into()],
        adding: true,
        removed: true,
        ..record()
    };
    let fewest = Record {
        x86_32: false,
        terminal: false,
        own_names: Default::default(),
        name: Default::default(),
        proposed: Default::default(),
        changed: Default::default(),
        ..record()
    };
    let (id, folder) = (&all.id, all.id.folder(&home));
    fs::create_dir_all(&folder).unwrap();
    let file = folder.join("record.toml");
    fs::write(folder.join("permissions.toml"), "format = 1\n").unwrap();
    let all_text = r#"format = 1
check = "83687200971f819d3afa647be77fdbffaaab9babc20e1f962e724fd37f5461f1"
id = "app"
appimage = "/a.AppImage"
x86_32 = true
terminal = true
own_names = ["org.example.App"]
granted = ["/a"]
name = "App"
proposed = "App"
changed = ["App"]
adding = true
removed = true

[fingerprint]
device = 1
inode = 2
size = 3
changed = -4
changed_ns = 5
sha256 = "9a02"
"#;
    let fewest_text = r#"format = 1
check = "4741784d84ff4ff1ff9a12ccc4c5d72e19767bd91ffe5009e95c1746f1781882"
id = "app"
appimage = "/a.AppImage"
x86_32 = false
terminal = false
own_names = []

[fingerprint]
device = 1
inode = 2
size = 3
changed = -4
changed_ns = 5
sha256 = "9a02"
"#;
    for (record, text) in [(&all, all_text), (&fewest, fewest_text)] {
        record.write(&folder, "format = 1\n").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        Record::kept(&home, id, true).unwrap();
    }
    let nothing = "terminal = false\nown_names = []\n";
    let more =
        "granted = []\nname = ''\nproposed = ''\nchanged = []\nadding = false\nremoved = false\n";
    for says in ["", &format!("{nothing}{more}")] {
        fs::write(&file, fewest_text.replace(nothing, says)).unwrap();
        Record::kept(&home, id, true).unwrap();
    }
}

// The check covers each field of the record and the text of the permissions:
// whatever changes outside SAM, a start is refused and an update, as a start
// that learned a name makes, writes nothing, so it never confirms the
// change; the record itself is still read. The check's form is pinned, or
// each record from before a new one would look changed. A review confirms
// nothing without the person's yes: not off a terminal, nor on one after
// Enter alone. Of names learned at once, none is lost, and one gives up
// where something else keeps the folder locked.
#[test]
fn what_changed_outside_sam_starts_nothing_until_the_person_says_yes() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("changed");
    let _ = fs::remove_dir_all(&home);
    let record = record();
    let (id, folder) = (&record.id, record.id.folder(&home));
    fs::create_dir_all(&folder).unwrap();
    let [file, permissions] = ["record.toml", "permissions.toml"].map(|n| folder.join(n));
    fs::write(&permissions, "format = 1\n").unwrap();
    let kept = || Record::kept(&home, id, true);
    // Of a record from before SAM kept the name, of one from before it kept its
    // proposal, of one from before it kept what the person changed, and of the
    // record() above, worked out apart from SAM.
    let unmarked = Record {
        changed: Default::default(),
        ..record.clone()
    };
    let older = Record {
        proposed: String::new(),
        ..unmarked.clone()
    };
    let nameless = Record {
        name: String::new(),
        ..older.clone()
    };
    let checks = [
        "600de7a59804410b3be79839ee4b540a12eed42203ad24b520cfc9b7ad4e0d70",
        "ac80e2ea08eeef25a8abf554babe738a696ab0d6e9bb60d2a57fbbbd18e56a25",
        "65b8dca1c8d28b75dc21354c4977ca5843d1e0273460dc2226f548eb3433cbaf",
        "2a01016c0c951d4a62db343542e26bc18961730a777dc26b1bd3189d7a0f9f22",
    ];
    let mut written = String::new();
    let records = [&nameless, &older, &unmarked, &record];
    for (record, check) in records.into_iter().zip(checks) {
        record.write(&folder, "format = 1\n").unwrap();
        assert_eq!(unsealed(kept().unwrap().0), *record);
        written = fs::read_to_string(&file).unwrap();
        assert!(written.contains(&format!("\ncheck = \"{check}\"\n")));
    }
    let refused = |what: &str| {
        let before = fs::read_to_string(&file).unwrap();
        for refused in [kept().map(|_| ()), Record::update(&home, id, |_| ())] {
            let e = refused.expect_err(what).to_string();
            assert!(e.contains("app were changed outside SAM"), "{what}: {e}");
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        Record::read(&home, id).unwrap();
    };
    let mut changed = 0;
    // All but the format; the check becomes a comment, so it is missing.
    for line in written.lines().skip(1) {
        let new = line.replace("true", "false").replace("App", "Own");
        let mut new = new.replace("check", "#").replace("\"9a02\"", "\"9a03\"");
        new.extend(line.ends_with(char::is_numeric).then_some('0'));
        if new != line {
            fs::write(&file, written.replacen(line, &new, 1)).unwrap();
            refused(line);
            changed += 1;
        }
    }
    assert_eq!(changed, 14);
    fs::write(&file, &written).unwrap();
    fs::write(&permissions, "format = 1 # changed\n").unwrap();
    refused("the permissions");

    // With a yes, SAM keeps a name that was changed too as it cleans it.
    let named = written.replace("name = \"App\"", "name = \"X\\nExec=/bin/sh\"");
    fs::write(&file, named).unwrap();
    for (typed, input, yes) in [("", false, false), ("\n", true, false), ("y\n", true, true)] {
        let (answer, shown, _) = ended(&home, &["review", "app"], typed, [input, true], &|_| ());
        assert_eq!((answer == "none", kept().is_ok()), (yes, yes), "{shown}");
    }
    assert_eq!(kept().unwrap().0.name, "X Exec=/bin/sh");

    // Where the granted folders lead stays as it is when a name is learned.
    let places = vec!["/a \u{1b}\"".to_owned()];
    Record::update(&home, id, |r| r.granted = places.clone()).unwrap();
    std::thread::scope(|s| {
        for n in 0..8 {
            let learn = move |r: &mut Record| r.own_names.push(format!("org.example.N{n}"));
            let home = &home;
            s.spawn(move || Record::update(home, id, learn).unwrap());
        }
    });
    let record = kept().unwrap().0;
    assert_eq!((record.own_names.len(), record.granted), (1 + 8, places));
    let held = File::open(&folder).unwrap();
    held.lock().unwrap();
    Record::update(&home, id, |_| ()).unwrap_err();
}

// What the person confirms is what SAM stores. By its own words the app here
// is a harmless game, but its files ask for X11 and the network. --yes alone
// confirms neither: SAM names both, right above where a question would stand,
// and hands over the name, the text, the ratings and the checksum. That text
// is what SAM then stores, byte by byte, after a "y" on a terminal too. The
// box is looked at for two of its grants: the app prints its network and the
// X11 displays it finds, with X11 on, and with X11 turned off by the person
// in the text. The yes to a file needs the checksum, and holds
// for no other content behind the path, which SAM does not even unpack: a
// damaged one gets the same answer. That an app starts with a 32-bit program,
// which only x86_64 runs as one, SAM tells once: with what it proposes, or
// after the yes to a file, as it unpacks nothing before that. The same holds for
// a 32-bit AppImage whose app starts with a script, which may not start, as SAM
// lets it run no 32-bit programs. On a terminal SAM
// asks; what a SAM killed at its question left goes with the next add, and a yes
// holds for what SAM looked at, also where the file is another by then.
#[test]
fn sam_stores_exactly_the_text_the_person_confirmed() {
    let (root, host) = common::host("yes");
    let apps = host.home().join(".local/share/sam-jail/apps");
    let file = root.join("p.toml");
    let files = [
        (
            "AppRun",
            "#!/bin/sh\nls -l /proc/self/ns/net /tmp/.X11-unix\n",
        ),
        (
            "toy.desktop",
            "[Desktop Entry]\nName=Toy\" is harmless\nCategories=Game;\n",
        ),
        ("usr/lib/libX11.so.6", ""),
        ("usr/lib/libcurl.so.4", ""),
    ];
    let image = common::squashfs(&root, &files.map(|(at, text)| (at, text.into())));
    let script = fs::read(image).unwrap();
    let toy = [&fs::read(common::INSIDE).unwrap()[..], &script].concat();
    // SAM's answer to an add is `want`, and its apps folder then holds `left`.
    // At a question the file changes, and SAM is killed where `typed` is empty.
    // The AppImage of each app lies in a folder of its own, as SAM knows an app
    // by its AppImage's path.
    let held = || fs::read_dir(&apps).map_or(0, |all| all.count());
    let add = |content: &[u8], more: &[&str], typed: &str, want: &str, left: usize| {
        let app = root.join(held().to_string()).join("Toy.AppImage");
        fs::create_dir_all(app.parent().unwrap()).unwrap();
        fs::write(&app, content).unwrap();
        let asked = |pid| {
            fs::write(&app, "").unwrap();
            if typed.is_empty() {
                // SAFETY: kill only sends a signal, to a child nobody reaped yet.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        };
        let args = [&["add", app.to_str().unwrap()], more].concat();
        let (answer, shown, mut reply) = ended(host.home(), &args, typed, [true; 2], &asked);
        assert_eq!(answer, want, "{shown}");
        assert_eq!(held(), left);
        (shown, reply["data"].take())
    };
    let stored = |id: &str| fs::read_to_string(apps.join(id).join("permissions.toml")).unwrap();

    let (shown, data) = add(&toy, &["--yes"], "", "needs-yes", 0);
    let words = "read your typing in all X11 apps, capture and control them";
    let list = format!(
        "\n- [Think twice] use every network, and services on this computer
- [Think twice] {words}\n"
    );
    assert!(shown.contains("itself \"Toy' is harmless\".\nSAM") && shown.ends_with(&list));
    assert_eq!(data["name"], "Toy\" is harmless");
    assert_eq!(data.get("app"), Some(&Value::Null));
    assert_eq!(
        data["may"][9],
        json!({"rating": "think-twice", "words": words})
    );
    let [text, sum] = ["permissions", "checksum"].map(|k| data[k].as_str().unwrap());

    let _x11 = common::x_server(6);
    let network = fs::read_link("/proc/self/ns/net").unwrap();
    let less = text.replace("x11 = true", "x11 = false # mine");
    let confirmed = [
        "--permissions",
        file.to_str().unwrap(),
        "--yes",
        "--checksum",
        sum,
    ];
    for (n, text) in [(1, text), (2, &less)] {
        fs::write(&file, text).unwrap();
        add(&toy, &confirmed[..3], "", "none", n - 1);
        add(&toy[..200], &confirmed, "", "other-checksum", n - 1);
        add(&toy, &confirmed, "", "none", n);
        let id = format!("appimage-toy-{n}");
        assert_eq!(stored(&id), text);
        let (_, shown, _) = ended(host.home(), &["run", &id], "", [true; 2], &|_| ());
        let saw = [network.to_str().unwrap(), "X99"].map(|s| shown.contains(s));
        assert_eq!(saw, [true, n == 1], "{shown}");
    }

    // An app that starts with a 32-bit program: SAM says so once, with its own
    // proposal and with a file. The image also holds the two libraries from above,
    // as common::squashfs() packs the same folder again. By them SAM proposes the
    // network and X11, for which --yes alone is not enough.
    let mut run = vec![0u8; 52];
    run[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    run[18] = 3;
    let image = common::squashfs(&root, &[("AppRun", run.clone())]);
    let old = [fs::read(common::INSIDE).unwrap(), fs::read(image).unwrap()].concat();
    // How often SAM says that the app may run such programs, and that it may not
    // start, as it is a 32-bit one that starts with a script.
    let told = |shown: &str| {
        let words = ["run 32-bit programs", "look for a 64-bit version"];
        words.map(|words| shown.matches(words).count())
    };
    let once = usize::from(cfg!(target_arch = "x86_64"));
    let (shown, data) = add(&old, &["--yes"], "", "needs-yes", 2);
    assert_eq!(told(&shown), [once, 0], "{shown}");
    let sum = data["checksum"].as_str().unwrap();
    let (shown, _) = add(&old, &[&confirmed[..4], &[sum]].concat(), "", "none", 3);
    assert_eq!(told(&shown), [once, 0], "{shown}");

    // The other way round: the AppImage's own starter is the 32-bit program, whose
    // section headers would begin where its image does, and the app starts with a
    // script. Only x86_64 takes such an AppImage, and so has an app more from here.
    run[0x20] = 128;
    run.resize(128, 0);
    let mixed = [run, script].concat();
    let want = ["other-processor", "needs-yes"][once];
    let (shown, data) = add(&mixed, &["--yes"], "", want, 3);
    assert_eq!(told(&shown), [0, once], "{shown}");
    if let Some(sum) = data["checksum"].as_str() {
        let (shown, _) = add(&mixed, &[&confirmed[..4], &[sum]].concat(), "", "none", 4);
        assert_eq!(told(&shown), [0, 1], "{shown}");
    }

    let last = 4 + once;
    add(&toy, &[], "", "none", last);
    add(&toy, &[], "y\n", "none", last);
    assert_eq!(stored(&format!("appimage-toy-{last}")), text);
}

// Without --yes, SAM asks before it adds an app, risky or not, and before it
// deletes one: Enter alone is a no, and so is "y" where something is
// Dangerous. Where it deletes, it takes no "y" that is given by habit, but the
// word "delete", or "keep" for what the app saved, and the next question is
// whether to delete that. It asks only where both the question and the answer
// pass a terminal, and else adds nothing. The keyring alone is not Dangerous,
// with the network it is. A no stores nothing, and who was asked gets no advice
// on how to give a yes. The list shows every name escaped and where a folder's
// link leads. What was typed before the question answers nothing. SAM adds what
// it showed: here, as soon as the question is there, the permissions file
// changes to one that SAM cannot read, and the link to lead to a place that a
// rule refuses. The AppImage is a text file, so an add that goes on ends as
// `not-appimage`.
#[test]
fn sam_asks_before_it_grants_a_risk_or_deletes_an_app() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("asked");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    let at = home.display();
    let (app, file) = (format!("{at}/\u{1b}\u{200f}"), format!("{at}/p.toml"));
    fs::write(&app, "a text\n").unwrap();
    let now = |permissions: &str, to: &str| {
        let link = home.join("\u{200f}");
        let _ = fs::remove_file(&link);
        symlink(home.join(to), link).unwrap();
        fs::write(&file, permissions).unwrap();
    };
    let (no, on) = ("needs-yes", "not-appimage");
    let harmless = "format = 1\ndesktop.sound = true\n";
    let keyring = "format = 1\ndesktop.saved_logins = true\n";
    let risky = "format = 1\nnetwork.access = 'full'\n";
    let worst = format!(
        "{risky}desktop = {{ wayland = true, saved_logins = true }}
files.extra_folders = [{{ path = \"{at}/\\u200f\", access = 'read-write' }}]\n"
    );
    let adds = [
        (risky, "\n", [true, true], no),
        (risky, "y\n", [true, true], on),
        (risky, "y\n", [false, true], no),
        (risky, "y\n", [true, false], no),
        (keyring, "y\n", [true, true], on),
        (&worst, "y\n", [true, true], no),
        (&worst, "yes\n", [true, true], on),
        (harmless, "\n", [true, true], no),
        (harmless, "y\n", [true, true], on),
        (harmless, "y\n", [false, true], no),
    ];
    let list = format!(
        "With these permissions, the app may
- [Harmless] read its AppImage, \"{at}/\\u{{1b}}\\u{{200f}}\"
- [Harmless] show windows
- [Think twice] read and change \"{at}/\\u{{200f}}\", which leads to \"{at}/to\" now
"
    );
    let stored = home.join(".local");
    for (permissions, typed, terminal, want) in adds {
        let _ = fs::remove_dir_all(&stored);
        now(permissions, "to");
        let add = ["add", &app, "--permissions", &file];
        let changed = |_| now("format = 2\n", "/etc");
        let (answer, shown, reply) = ended(&home, &add, typed, terminal, &changed);
        let short = reply["error"] == "SAM changed nothing without your yes.";
        let wanted = (want, want == on, want == no && terminal == [true; 2]);
        assert_eq!((&*answer, stored.exists(), short), wanted, "{shown}");
        assert_eq!(shown.contains(&list), permissions == worst, "{shown}");
        // Nothing of logins without the network.
        let [net, logins] = ["network", "logins"].map(|switch| permissions.contains(switch));
        let all = shown.contains("the app may\n");
        for (hint, off) in [("no internet", !net), ("forget your", net && !logins)] {
            assert_eq!(shown.contains(hint), all && off, "{shown}");
        }
    }

    let (record, permissions) = (record(), "format = 1\n");
    let folder = record.id.folder(&home);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("permissions.toml"), permissions).unwrap();
    record.write(&folder, permissions).unwrap();
    let first = "\nTo keep what was saved, type keep. To delete that too, type delete: ";
    let next = "\nTo delete all this, type delete: ";
    for (typed, input, want, asks) in [
        ("", false, no, ""),
        ("\n", true, no, first),
        ("y\n", true, no, first),
        ("yes\n", true, no, first),
        ("keep\n", true, "none", first),
        ("yes\n", true, no, next),
        ("keep\n", true, no, next),
        ("delete\n", true, "none", next),
    ] {
        let (answer, shown, _) = ended(&home, &["remove", "app"], typed, [input, true], &|_| ());
        let left = typed != "delete\n";
        assert_eq!((&*answer, folder.exists()), (want, left), "{shown}");
        assert!(shown.contains(asks), "{shown}");
    }
}
