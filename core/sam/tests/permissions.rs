#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The permissions file, format 1: read as written, a missing key off, an
// unknown key or value refused with its line; and how risky each grant is.

use sam::permissions::*;
use sam::risk::{Question, Risk, Yes};
use std::collections::BTreeMap;

#[test]
fn the_example_file_reads_as_written() {
    let text = r#"
format = 1
files = { user_folders = { documents = "read-write", pictures = "read-only" }, extra_folders = [{ path = "/mnt/photos", access = "read-only" }], opened_files = true, all_of_usr = false }
network = { access = "none" }
desktop = { wayland = true, x11 = false, gpu = true, sound = true, dbus = true, links_unasked = false, input_method = false, saved_logins = false, media_keys = false, show_in_folder = false, screen_sharing = false, ssh_agent = false }
devices = { game_controllers = false, camera = false }
engine = { nested_sandboxes = false }
launch = { arguments = "--disable-gpu", variables = { QT_SCALE_FACTOR = "1.5" } }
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
    assert_eq!(p.files.opened_files, Some(Access::ReadWrite));
    let desktop = Desktop {
        wayland: true,
        gpu: true,
        sound: true,
        dbus: true,
        ..Desktop::default()
    };
    assert_eq!(p.desktop, desktop);
    let launch = Launch {
        arguments: "--disable-gpu".into(),
        variables: BTreeMap::from([("QT_SCALE_FACTOR".into(), "1.5".into())]),
    };
    assert_eq!(p.launch, launch);
}

#[test]
fn a_missing_key_means_off() {
    let off = Permissions::parse("format = 1\n").unwrap();
    assert!(off.files.user_folders.is_empty() && off.files.extra_folders.is_empty());
    assert!(off.files.opened_files.is_none() && !off.files.all_of_usr);
    assert_eq!(off.devices, Devices::default());
    assert_eq!(off.launch, Launch::default());
    assert!(!off.engine.nested_sandboxes && off.desktop == Desktop::default());
    assert_eq!(off.network.access, NetworkAccess::None);
    let full = Permissions::parse("format = 1\nnetwork.access = 'full'").unwrap();
    assert_eq!(full.network.access, NetworkAccess::Full);
}

// Every field is named here, so a new one does not build until it is, and
// each has its rating: each switch its own, a folder beside the network at
// least "Think twice", and one that leads into the system's own folders, also by a
// name that is no valid text, or to a place nobody judged, Dangerous. A folder
// that is off has none.
#[test]
fn every_permission_has_its_rating() {
    let extra = |access| ExtraFolder {
        path: "/x".into(),
        access,
    };
    let (read, write) = (Access::ReadOnly, Access::ReadWrite);
    let user = [(UserFolder::Music, read), (UserFolder::Videos, write)];
    let all = Permissions {
        format: 1,
        files: Files {
            user_folders: BTreeMap::from(user),
            extra_folders: [read, write, read, read, write, read].map(extra).into(),
            folders_off: ["/off".into()].into(),
            opened_files: Some(write),
            all_of_usr: true,
        },
        network: Network {
            access: NetworkAccess::Full,
        },
        desktop: Desktop {
            wayland: true,
            x11: true,
            gpu: true,
            sound: true,
            dbus: true,
            links_unasked: true,
            input_method: true,
            saved_logins: true,
            media_keys: true,
            show_in_folder: true,
            screen_sharing: true,
            ssh_agent: true,
        },
        devices: Devices {
            game_controllers: true,
            camera: true,
        },
        engine: Engine {
            nested_sandboxes: true,
        },
        launch: Launch {
            arguments: "--disable-gpu".into(),
            variables: BTreeMap::from(["A", "B"].map(|name| (name.into(), "1".into()))),
        },
    };
    let places = [
        "/h/Music",
        "/h/Videos",
        "/var/home/a/x",
        "/various",
        "/var/lib/x",
        "\"/var/lib/\\xFF\"",
        "/root/x",
    ];
    let grants = all.grants("/h".as_ref(), &[], &places.map(String::from));
    // Each rating by its first letter: Harmless, Some access, Think twice,
    // Dangerous. The folders beside the network (without it: set.toml), then opened files, the network, Wayland, X11,
    // graphics, sound, the camera, screen sharing, the bus, links unasked, input
    // methods, the keyring, the keyring with a way out, the SSH agent, media keys,
    // the file manager, game controllers, all of /usr, nested sandboxes by this
    // computer's own setting (set.toml, `closed`), the launch arguments and each of the
    // two variables.
    let letters: String = grants.iter().map(|g| g.0.to_string().remove(0)).collect();
    let set = std::fs::read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let nested = if set.is_ok_and(|set| set == b"1\n") {
        "T"
    } else {
        "S"
    };
    assert_eq!(letters, format!("TTTTDDDDSTHTSSTTHDHDDDHHST{nested}TTT"));
    // The keyring without a way out.
    let text = "format = 1\nfiles.opened_files = 'read-only'\ndesktop.saved_logins = true";
    let said = "\n- [Harmless] read files you open with it\
                \n- [Dangerous] read and change all passwords in your keyring";
    let may = Permissions::parse(text).unwrap();
    let may = may.grants("/h".as_ref(), &[], &[]);
    let asked = Question::new(Yes::Allow, "", "", String::new(), may);
    assert_eq!((asked.risk(), &*asked.text()), (Risk::Dangerous, said));
}

// A text in a newer format, with a key of its own, is in a row of apps.toml ("states").
#[test]
fn an_unknown_key_or_value_is_refused_with_its_line() {
    let refused = [
        ("", 1, "missing field `format`"),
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
        (
            "format = 1\nfiles.opened_files = 'none'",
            2,
            "expected true, false, read-only or read-write",
        ),
    ];
    for (text, line, said) in refused {
        let e = Permissions::parse(text).unwrap_err().to_string();
        let want = format!("the permissions file, line {line}: {said}");
        assert!(e.starts_with(&want), "{e:?}, not {want:?}");
    }
}

// A folder that is off gives the app nothing: it is no extra folder, and no line of
// what the app may do names it. A file is refused where a folder of it, on or off, has no
// absolute path, and where it calls one folder on and off, also spelled in two ways. Where
// no folder is off, the text that SAM writes has no such key, which an earlier SAM would
// refuse.
#[test]
fn a_folder_that_is_off_gives_nothing() {
    let read = |files: &str| Permissions::parse(&format!("format = 1\n{files}"));
    let off = read("files.folders_off = ['/mnt/photos', '/srv']").unwrap();
    assert!(off.files.extra_folders.is_empty());
    assert_eq!(off.grants("/h".as_ref(), &[], &[]), []);
    let text = toml::to_string(&off).unwrap();
    assert!(text.contains("folders_off = [\"/mnt/photos\", \"/srv\"]"));
    assert_eq!(Permissions::parse(&text), Ok(off));
    assert!(!toml::to_string(&read("").unwrap()).unwrap().contains("off"));
    let e = |files: &str| read(files).unwrap_err().to_string();
    let said = "the permissions file names the extra folder \"a\", which is not an absolute path";
    for off_or_on in [
        "folders_off = ['a']",
        "extra_folders = [{ path = 'a', access = 'read-only' }]",
    ] {
        assert_eq!(e(&format!("files.{off_or_on}")), said);
    }
    let both = "[files]\nextra_folders = [{ path = '/a/', access = 'read-only' }]";
    let said = "the permissions file names the folder \"/a\" both as on and as off";
    assert_eq!(e(&format!("{both}\nfolders_off = ['/a']")), said);
}

// What SAM could not hand an app as it stands, or nobody could look over in a
// question, is refused with the reason, each beside the last that SAM takes.
#[test]
fn a_start_option_has_its_bounds() {
    let arguments = |n| format!("launch.arguments = '{}'", "a".repeat(n));
    let variable = |name: &str, value: &str| format!("launch.variables.{name} = \"{value}\"\n");
    let long = |n| variable("A", &"a".repeat(n));
    let many = |n, long| -> String {
        let each = (0..n).map(|i| variable(&format!("A{i}"), &"a".repeat(long)));
        each.collect()
    };
    let bytes = "holds a start option of more than 4096 bytes, or with a zero byte";
    let much = "is longer than 64 KiB";
    let named = |name: &str| {
        format!(
            "names the variable \"{name}\", but it needs a name of letters, digits and \"_\", no \
             digit first, and a value"
        )
    };
    let zero = variable("A", "\\u0000");
    let pairs = [
        (arguments(4096), arguments(4097), bytes.into()),
        (long(4094), long(4095), bytes.into()),
        (variable("A", "\\u0001"), zero, bytes.into()),
        (many(16, 4000), many(17, 4000), much.into()),
        (variable("_1a", "b"), variable("1a", "b"), named("1a")),
        (variable("a_b", "b"), variable("a-b", "b"), named("a-b")),
        (variable("'e'", "b"), variable("'é'", "b"), named("é")),
        (variable("'A'", "b"), variable("''", "b"), named("")),
        (variable("A", " "), variable("A", ""), named("A")),
    ];
    for (takes, refuses, why) in pairs {
        let read = |text| Permissions::parse(&format!("format = 1\n{text}"));
        let taken = read(takes).map(|p| p.launch != Launch::default());
        assert_eq!(taken, Ok(true), "beside: {why}");
        let why = format!("the permissions file {why}");
        assert_eq!(read(refuses).unwrap_err().to_string(), why);
    }
}
