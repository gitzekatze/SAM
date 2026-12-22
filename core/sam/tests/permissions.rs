#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The permissions file, format 1: read as written, a missing key off, an
// unknown key or value refused with its line.

use sam::permissions::{Access, Desktop, ExtraFolder, NetworkAccess, Permissions, UserFolder};
use std::collections::BTreeMap;

#[test]
fn the_example_file_reads_as_written() {
    let text = r#"
format = 1
files = { user_folders = { documents = "read-write", pictures = "read-only" }, extra_folders = [{ path = "/mnt/photos", access = "read-only" }], opened_files = true }
network = { access = "none" }
desktop = { wayland = true, x11 = false, gpu = true, sound = true, dbus = true, input_method = false, saved_logins = false, media_keys = false, show_in_folder = false }
devices = { game_controllers = false }
engine = { nested_sandboxes = false }
"#;
    let p = Permissions::parse(text).unwrap();
    let folders = [
        (UserFolder::Documents, Access::ReadWrite),
        (UserFolder::Pictures, Access::ReadOnly),
    ];
    assert_eq!(p.files.user_folders, BTreeMap::from(folders));
    let photos = ExtraFolder {
        path: "/mnt/photos".into(),
        access: Access::ReadOnly,
    };
    assert_eq!(p.files.extra_folders, [photos]);
    assert!(p.files.opened_files);
    let desktop = Desktop {
        wayland: true,
        gpu: true,
        sound: true,
        dbus: true,
        ..Desktop::default()
    };
    assert_eq!(p.desktop, desktop);
}

#[test]
fn a_missing_key_means_off() {
    let off = Permissions::parse("format = 1\n").unwrap();
    assert!(off.files.user_folders.is_empty() && off.files.extra_folders.is_empty());
    assert!(!off.files.opened_files && !off.devices.game_controllers);
    assert!(!off.engine.nested_sandboxes && off.desktop == Desktop::default());
    assert_eq!(off.network.access, NetworkAccess::None);
    let full = Permissions::parse("format = 1\nnetwork.access = 'full'").unwrap();
    assert_eq!(full.network.access, NetworkAccess::Full);
}

#[test]
fn an_unknown_key_or_value_is_refused_with_its_line() {
    let refused = [
        ("format = 1\nhome = true", 2, "unknown field `home`"),
        (
            "format = 1\n[desktop]\nwayland = true\nclipboard = true",
            4,
            "unknown field `clipboard`",
        ),
        (
            "format = 1\nfiles.user_folders.projects = 'read-only'",
            2,
            "unknown variant `projects`",
        ),
        (
            "format = 1\n\nfiles.extra_folders = [{ path = '/srv', access = 'write' }]",
            3,
            "unknown variant `write`",
        ),
    ];
    for (text, line, said) in refused {
        let e = Permissions::parse(text).unwrap_err().to_string();
        let want = format!("the permissions file, line {line}: {said}");
        assert!(e.starts_with(&want), "{e:?}, not {want:?}");
    }
}

#[test]
fn only_format_1_with_absolute_extra_folders_is_read() {
    let e = |text: &str| Permissions::parse(text).unwrap_err().to_string();
    assert!(e("").contains("missing field `format`"), "{}", e(""));
    // A newer file says so, whatever keys of its own it holds.
    let other = "the permissions file is in format 2; this SAM reads format 1";
    assert_eq!(e("format = 2\n[clipboard]\nshare = 'both'"), other);
    let relative = "format = 1\nfiles.extra_folders = [{ path = 'a', access = 'read-only' }]";
    let said = "the permissions file names the extra folder \"a\", which is not an absolute path";
    assert_eq!(e(relative), said);
}
