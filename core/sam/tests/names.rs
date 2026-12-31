// The names an app asked for in vain, as SAM reads them from the D-Bus
// filter's record, which holds text of the app's: only a valid name the
// filter refused to give is one, and neither a flood nor a line without an
// end stops the reading. Which of them an app may own, the cases judge, on
// a real bus; here, what SAM refuses without one.

#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

use sam::places::Host;
use sam::record::{AppId, Fingerprint, Record};
use std::fs;
use std::io::Read;
use std::path::Path;

fn line(name: &str) -> String {
    format!("Filtering message due to arg0 {name}, policy: 0 (required 3)\n")
}

#[test]
fn only_a_valid_name_the_filter_refused_is_read_from_its_record() {
    let good = ["org.example.App", "_a.b-2", "org.example.my_app"];
    let long = format!("org.{}", "x".repeat(252));
    let bad = [
        "",
        "org",
        "org.",
        ".org.example",
        "org..example",
        "org.example.*",
        "org.example.9",
        "org.-example",
        ":1.42",
        "org.example.\u{e9}",
        "org.example.a b",
        "org.example.\u{1b}[2J",
        &long,
    ];
    let mut record = bad.map(line).concat();
    // Another right refused, and the text inside another line.
    record += &line("org.example.Talk").replace("required 3", "required 2");
    record += &format!("C1: -> {}", line("org.example.Inside"));
    record += &good.map(line).concat().repeat(2);
    // A line the filter had no time to end.
    record += line("org.example.Cut").trim_end();
    let bytes = [b"\xff\xfe\n", record.as_bytes()].concat();
    assert_eq!(sam::names::asked(&bytes[..]), good);
    // An app writes a line of its own only by asking for a name with a line
    // end in it: SAM reads the name in it as if the app had asked for it.
    let forged = line(&format!("x\n{}y", line("org.example.Forged")));
    let asked = sam::names::asked(forged.as_bytes());
    assert_eq!(asked, ["org.example.Forged"]);
}

#[test]
fn a_flood_is_read_to_its_end_and_gives_the_first_eight_names() {
    let endless = std::io::repeat(b'x').take(8 << 20);
    let names: Vec<String> = (0..50_000).map(|n| format!("org.example.N{n}")).collect();
    let many: String = names.iter().map(|n| line(n)).collect();
    let mut rest = std::io::Cursor::new(format!("\n{many}"));
    let asked = sam::names::asked(endless.chain(&mut rest));
    assert_eq!(asked, names[..8]);
    // All of it, or the filter would wait for SAM.
    assert_eq!(rest.position(), rest.get_ref().len() as u64);
}

// Where no bus answers, SAM knows only what it need not ask the bus, and
// the app gets no name at all.
#[test]
fn a_name_is_refused_for_what_it_is_and_every_other_while_no_bus_answers() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("names");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
    let var = |n: &str| {
        ["HOME", "XDG_RUNTIME_DIR"]
            .contains(&n)
            .then(|| (&home).into())
    };
    let host = Host::new(var).unwrap();
    let fingerprint = Fingerprint {
        device: 1,
        inode: 1,
        size: 1,
        changed: 1,
        changed_ns: 1,
        sha256: "1".into(),
    };
    let app = |id: &str, appimage: &str, own: &str| {
        let record = Record {
            format: 1,
            check: String::new(),
            id: AppId::new(id).unwrap(),
            appimage: appimage.into(),
            fingerprint: fingerprint.clone(),
            x86_32: false,
            terminal: false,
            own_names: vec![own.into()],
            granted: Default::default(),
            name: Default::default(),
            adding: false,
            proposed: Default::default(),
            changed: Default::default(),
            removed: false,
        };
        let folder = record.id.folder(&home);
        fs::create_dir_all(&folder).unwrap();
        record.write(&folder, "").unwrap();
        record
    };
    app("other", "/other.AppImage", "org.example.Other");
    // Another app of the same AppImage: its names are its own.
    app("before", "/app.AppImage", "org.example.App");
    let record = app("app", "/app.AppImage", "org.example.Mine");
    let (reserved, unknown) = ("reserved by SAM", "the bus does not answer");
    let player = "for media players with media_keys";
    let judged = [
        ("org.example.*", "no valid name"),
        ("org.freedesktop.portal", reserved),
        ("org.freedesktop", reserved),
        // Terminals and a file manager under names no menu entry has.
        ("org.xfce.Terminal5", reserved),
        ("org.mate.Terminal.Display_0", reserved),
        ("net.tenshu.Terminator2", reserved),
        ("org.kde.dolphin-1234", reserved),
        ("org.mpris", player),
        ("org.mpris.MediaPlayer2.example", player),
        ("org.example.Other", "another app's in SAM"),
        ("org.example.Other.Own", unknown),
        ("org.example", unknown),
        ("org.example.App", "another app's in SAM"),
        ("org.example.Mine", unknown),
    ];
    let names = judged.map(|(n, _)| n.to_owned()).into();
    let refused: Vec<_> = judged.map(|(n, why)| format!("{n} ({why})")).into();
    let none = Vec::<String>::new();
    let found = sam::names::judged(&host, &record, &Default::default(), names, false);
    assert_eq!(found, (none, refused));
}
