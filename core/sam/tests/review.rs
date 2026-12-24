#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// `sam-jail review` on the command line: it shows every text another program
// can choose escaped, so none reaches past the terminal, and confirms
// nothing without the person's yes. It runs SAM's program, so it runs in CI
// only, never on a desktop.

use sam::record::{AppId, Fingerprint, Record};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};

// A code that writes the terminal's clipboard (OSC 52), and a right-to-left
// mark; as SAM writes them, and as a TOML file does.
const CODES: &str = "\u{1b}]52;c;WA==\u{7}\u{200f}";
const SHOWN: &str = "\\u{1b}]52;c;WA==\\u{7}\\u{200f}";
const IN_TOML: &str = "\\u001b]52;c;WA==\\u0007\\u200f";

#[test]
fn a_review_shows_no_codes_and_confirms_nothing_without_a_yes() {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join("review");
    let _ = fs::remove_dir_all(&home);
    let id = AppId::new("app").unwrap();
    let folder = id.folder(&home);
    fs::create_dir_all(&folder).unwrap();
    let record = Record {
        id: id.clone(),
        appimage: format!("/{CODES}.AppImage").into(),
        fingerprint: Fingerprint::of(&fs::metadata(&home).unwrap()),
        x86_32: true,
        terminal: false,
        own_names: Vec::new(),
    };
    record.write(&folder, "as it was").unwrap();
    let file = folder.join("permissions.toml");
    let extra = format!("[{{ path = \"/{IN_TOML}\", access = 'read-write' }}]");
    let every = "[desktop]\nwayland = true\nx11 = true\ngpu = true\nsound = true\ndbus = true\n\
                 input_method = true\nsaved_logins = true\nmedia_keys = true\n\
                 show_in_folder = true\n";
    let text = format!("format = 1\nfiles.extra_folders = {extra}\n{every}");
    fs::write(&file, text).unwrap();
    let sam = |args: &[&str]| {
        let mut sam = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
        sam.args(["review", "app"]).args(args);
        sam.env("HOME", &home).env("XDG_RUNTIME_DIR", &home);
        sam
    };
    let confirmed = || Record::kept(&home, &id, true).is_ok();
    // On a terminal, with `answer` typed: whether SAM succeeded, and what
    // the terminal showed.
    let asked = |answer: &str| {
        let (mut ours, mut theirs) = (0, 0);
        let none = std::ptr::null_mut();
        // SAFETY: openpty writes two new descriptors, which nothing else owns.
        let (mut ours, theirs) = unsafe {
            assert_eq!(
                libc::openpty(&mut ours, &mut theirs, none, none.cast(), none.cast()),
                0
            );
            (File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
        };
        ours.write_all(answer.as_bytes()).unwrap();
        let on = || Stdio::from(theirs.try_clone().unwrap());
        let ended = sam(&[]).stdin(on()).stdout(on()).stderr(on()).status();
        drop(theirs);
        // The terminal's end reads as an error once SAM is gone.
        let mut shown = Vec::new();
        let _ = ours.read_to_end(&mut shown);
        (ended.unwrap().success(), String::from_utf8(shown).unwrap())
    };
    let plain = |said: &str| {
        let codes = ['\u{1b}', '\u{7}', '\u{200f}'];
        assert!(!said.contains(codes), "{said:?}");
    };

    let out = sam(&[]).stdin(Stdio::null()).output().unwrap();
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success() && said.contains("--yes") && !confirmed());
    plain(&said);
    let named = [
        format!("- read and change \"/{SHOWN}\"\n"),
        format!("- read its AppImage, \"/{SHOWN}.AppImage\"\n"),
        "- show windows and watch your others (X11)\n".into(),
        "- read the passwords in your keyring\n".into(),
        "- run 32-bit programs\n".into(),
    ];
    for name in named {
        assert!(said.contains(&name), "{name:?} is not in {said:?}");
    }
    for no in ["\n", "no\n"] {
        let (ok, shown) = asked(no);
        assert!(!ok && shown.contains("[y/N]") && !confirmed(), "{shown:?}");
        plain(&shown);
    }
    let (ok, shown) = asked("y\n");
    assert!(ok && confirmed(), "{shown:?}");
    // What SAM cannot read it quotes as escaped, and it says what to do.
    fs::write(&file, format!("format = 1\n\"{IN_TOML}\" = 1\n")).unwrap();
    let out = sam(&["--yes"]).output().unwrap();
    let said = String::from_utf8(out.stderr).unwrap();
    plain(&said);
    let help = said.contains(SHOWN) && said.contains("or add the AppImage again");
    assert!(!out.status.success() && help, "{said}");
}
