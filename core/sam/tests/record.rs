#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The app's ID and record: an ID never climbs out of SAM's apps folder, and
// a record is read only for its own folder, in its own format.

use sam::record::{AppId, Record};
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
    // A link to a well-formed record is no record: it is not opened.
    fs::write(home.join("elsewhere.toml"), "format = 1\nid = 'app'").unwrap();
    symlink(home.join("elsewhere.toml"), &file).unwrap();
    let link = Record::read(&home, &id).unwrap_err().to_string();
    let own = "is a link; SAM reads a record only as a file of its own";
    assert_eq!(link, format!("{at}: {own}"));
    fs::remove_file(&file).unwrap();
    fs::write(&file, [b'#'; 64 * 1024 + 1]).unwrap();
    let big = Record::read(&home, &id).unwrap_err().to_string();
    assert_eq!(big, format!("{at}: not a regular file of at most 64 KiB"));
    fs::write(&file, "format = 1\nid = 'app'").unwrap();
    assert_eq!(Record::read(&home, &id).unwrap(), Record { id: id.clone() });
    let ignored = "is not a safe name or does not match the file name; the record is ignored";
    let unknown =
        format!("{at}: the record, line 3: unknown field `root`, expected `format` or `id`");
    let other = format!("{at}: the record is in format 2; this SAM reads format 1");
    let not = |id: &str| format!("{at}: the app id {id:?} {ignored}");
    let changed = [
        (1, "id = '../../victim'", not("../../victim")),
        (1, "id = 'app'\nroot = '/'", unknown),
        (2, "id = 'app'\nroot = '/'", other),
    ];
    for (format, text, said) in changed {
        fs::write(&file, format!("format = {format}\n{text}")).unwrap();
        assert_eq!(Record::read(&home, &id).unwrap_err().to_string(), said);
    }
}
