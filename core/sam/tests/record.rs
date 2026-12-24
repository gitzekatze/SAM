#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The app's ID and record: an ID never climbs out of SAM's apps folder, and
// a record is read only for its own folder, in its own format, as written;
// one that changed outside SAM, or whose permissions did, starts nothing.

use sam::record::{AppId, Fingerprint, Record};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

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
    let fingerprint = Fingerprint {
        device: 1,
        inode: 2,
        size: 3,
        modified: -4,
        modified_ns: 5,
    };
    let record = Record {
        id: id.clone(),
        appimage: "/a.AppImage".into(),
        fingerprint,
        x86_32: true,
        terminal: true,
        own_names: vec!["org.example.App".into()],
    };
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
         `id`, `appimage`, `x86_32`, `terminal`, `own_names`, `fingerprint`"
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
// change; the record itself is still read. Of names learned at once, none
// is lost.
#[test]
fn what_changed_outside_sam_starts_nothing_and_is_never_sealed_by_an_update() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("changed");
    let _ = fs::remove_dir_all(&home);
    let id = AppId::new("app").unwrap();
    let folder = id.folder(&home);
    fs::create_dir_all(&folder).unwrap();
    let [file, permissions] = ["record.toml", "permissions.toml"].map(|n| folder.join(n));
    let fingerprint = Fingerprint {
        device: 10,
        inode: 20,
        size: 30,
        modified: 40,
        modified_ns: 50,
    };
    let record = Record {
        id: id.clone(),
        appimage: "/a.AppImage".into(),
        fingerprint,
        x86_32: false,
        terminal: false,
        own_names: vec!["org.example.App".into()],
    };
    let text = "format = 1 # all off\n";
    fs::write(&permissions, text).unwrap();
    record.write(&folder, text).unwrap();
    let (kept, _, read) = Record::kept(&home, &id, true).unwrap();
    assert_eq!((&kept, read.as_str()), (&record, text));
    let written = fs::read_to_string(&file).unwrap();
    let check = written.lines().find(|l| l.starts_with("check")).unwrap();
    let changes = [
        (&permissions, "all", "ALL"),
        (&file, check, ""),
        (&file, "/a.AppImage", "/b.AppImage"),
        (&file, "x86_32 = false", "x86_32 = true"),
        (&file, "terminal = false", "terminal = true"),
        (&file, "example.App", "example.Own"),
        (&file, "device = 10", "device = 11"),
        (&file, "inode = 20", "inode = 21"),
        (&file, "size = 30", "size = 31"),
        (&file, "modified = 40", "modified = 41"),
        (&file, "modified_ns = 50", "modified_ns = 51"),
    ];
    for (at, from, to) in changes {
        let before = fs::read_to_string(at).unwrap();
        let changed = before.replace(from, to);
        assert_ne!(changed, before, "{from}");
        fs::write(at, &changed).unwrap();
        let start = Record::kept(&home, &id, true).map(|_| ());
        for refused in [start, Record::update(&home, &id, |_| ())] {
            let e = refused.expect_err(from).to_string();
            assert!(e.contains("app were changed outside SAM"), "{from}: {e}");
        }
        assert_eq!(fs::read_to_string(at).unwrap(), changed);
        Record::read(&home, &id).unwrap();
        fs::write(at, before).unwrap();
    }
    let learn = |n: usize| {
        let name = |i| format!("org.example.N{n}.I{i}");
        (0..10).for_each(|i| {
            Record::update(&home, &id, |r| r.own_names.push(name(i))).unwrap();
        });
    };
    std::thread::scope(|s| {
        (0..8).for_each(|n| {
            s.spawn(move || learn(n));
        });
    });
    let (kept, ..) = Record::kept(&home, &id, true).unwrap();
    assert_eq!(kept.own_names.len(), 1 + 8 * 10);
}
