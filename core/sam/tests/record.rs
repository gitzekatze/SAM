#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The app's ID and record: an ID never climbs out of SAM's apps folder, and
// a record is read only for its own folder, in its own format, as written;
// one that changed outside SAM, or whose permissions did, starts nothing.
// The last test runs SAM's program, so it runs in CI only, never on a
// desktop.

use sam::record::{AppId, Fingerprint, Record};
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn an_app_id_is_a_name_that_stays_in_sams_apps_folder() {
    let (home, apps) = (Path::new("/home/a"), "/home/a/.local/share/sam-core/apps");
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
        let start = format!("{id:?} is not a safe app ID");
        assert!(e.starts_with(&start), "{e}");
    }
}

fn record() -> Record {
    let fingerprint = Fingerprint {
        device: 1,
        inode: 2,
        size: 3,
        modified: -4,
        modified_ns: 5,
    };
    Record {
        id: AppId::new("app").unwrap(),
        appimage: "/a.AppImage".into(),
        fingerprint,
        x86_32: true,
        terminal: true,
        own_names: vec!["org.example.App".into()],
        granted: Default::default(),
    }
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
    assert_eq!(Record::read(&home, &id).unwrap(), record);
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
        ..record
    };
    next.write(&id.folder(&home), "").unwrap();
    assert_eq!(Record::read(&home, &id).unwrap(), next);
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), written);
    assert_eq!(fs::read_dir(id.folder(&home)).unwrap().count(), 1);
    fs::write(&file, [b'#'; 64 * 1024 + 1]).unwrap();
    let big = Record::read(&home, &id).unwrap_err().to_string();
    assert_eq!(big, format!("{at}: not a regular file of at most 64 KiB"));
    let ignored = "is not a safe name or does not match the file name; the record is ignored";
    let unknown = format!(
        "{at}: the record, line 3: unknown field `root`, expected one of `format`, `check`, \
         `id`, `appimage`, `x86_32`, `terminal`, `own_names`, `granted`, \
         `fingerprint`"
    );
    let other = format!("{at}: the record is in format 2; this SAM reads format 1");
    let not = |id: &str| format!("{at}: the app id {id:?} {ignored}");
    let changed = [
        (1, "id = '../../victim'", not("../../victim")),
        (1, "id = 'app'\nroot = '/'", unknown),
        (2, "id = 'app'\nroot = '/'", other),
    ];
    // The record of a SAM that read neither of them yet.
    let newer = "terminal = true\nown_names = [\"org.example.App\"]\n";
    let older = written.replace(newer, "");
    assert_ne!(older, written);
    fs::write(&file, older).unwrap();
    assert_eq!(Record::read(&home, &id).unwrap(), next);
    let rest = written.split_once("\nid = \"app\"\n").unwrap().1;
    for (format, text, said) in changed {
        fs::write(&file, format!("format = {format}\n{text}\n{rest}")).unwrap();
        assert_eq!(Record::read(&home, &id).unwrap_err().to_string(), said);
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
    record.write(&folder, "format = 1\n").unwrap();
    let kept = || Record::kept(&home, id, true);
    assert_eq!(kept().unwrap().0, record);
    let written = fs::read_to_string(&file).unwrap();
    // Of the record() above, worked out apart from SAM.
    let check = "976a9bd2ff4c9345950e0fb0cb9b36122afb0b67d9f948e18d4ea527b5c3a48e";
    assert!(written.contains(&format!("\ncheck = \"{check}\"\n")));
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
        let mut new = new.replace("check", "#");
        new.extend(line.ends_with(char::is_numeric).then_some('0'));
        if new != line {
            fs::write(&file, written.replacen(line, &new, 1)).unwrap();
            refused(line);
            changed += 1;
        }
    }
    assert_eq!(changed, 10);
    fs::write(&file, &written).unwrap();
    fs::write(&permissions, "format = 1 # changed\n").unwrap();
    refused("the permissions");

    let (mut ours, mut theirs) = (-1, -1);
    let none = std::ptr::null_mut();
    // SAFETY: openpty writes two new descriptors, which nothing else owns.
    let [mut ours, theirs] = unsafe {
        libc::openpty(&mut ours, &mut theirs, none, none.cast(), none.cast());
        [ours, theirs].map(|fd| File::from_raw_fd(fd))
    };
    let terminal = || Stdio::from(theirs.try_clone().unwrap());
    let answers = [
        ("", Stdio::null(), false),
        ("\n", terminal(), false),
        ("y\n", terminal(), true),
    ];
    for (typed, input, yes) in answers {
        ours.write_all(typed.as_bytes()).unwrap();
        let mut sam = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
        sam.args(["review", "app"]).env("HOME", &home);
        sam.env("XDG_RUNTIME_DIR", &home).stdin(input);
        let ended = sam.stderr(terminal()).status().unwrap();
        assert_eq!((ended.success(), kept().is_ok()), (yes, yes), "{typed:?}");
    }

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
