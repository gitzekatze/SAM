#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The menu entry of an app: what goes in, what its command line starts, and
// what becomes of it with the app, with the person's own changes, and where
// SAM cannot write it. The test runs Bubblewrap and mksquashfs, so it runs in
// CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

// The app tells the files it was handed, by name and with what they hold.
const APP: &str = "#!/bin/sh\necho \"$# files\"; for f; do echo \"$f\"; cat \"$f\"; done\n";

// What each script of menu.toml may use: SAM is "$0". `add` adds the row's
// AppImage and shows what SAM says of a menu entry. `valid` shows what is
// wrong with the first app's entry by freedesktop.org's own check, and where
// the desktop's list of file types does not name it. On the systems the core
// supports, core/ci/cases.sh installs both tools, so there it shows a missing
// one too.
const TOOLS: &str = r#"exec 2>&1
    app=appimage-app-1 menu=.local/share/applications
    entry=$menu/sam-$app.desktop
    add() { "$0" add App.AppImage --permissions permissions.toml 2>&1 >/dev/null | grep entry; }
    valid() {
        [ "$SAM_TARGET" = core ] || return
        desktop-file-validate --no-hints $entry
        grep -q "=sam-$app.desktop;" $menu/mimeinfo.cache || echo "no file type opens the app"
    }
    "#;

// Each row of menu.toml is a home of its own, with an AppImage that holds the
// row's desktop entry, a picture and APP, and the row's permissions file.
#[test]
fn sams_menu_entry_starts_the_app_only_through_sam() {
    let (root, host) = common::host("menu");
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0\0\0\x01\0";
    let x86 = cfg!(target_arch = "x86_64");
    let starter = common::starter(if x86 { 62 } else { 183 });
    let rows: BTreeMap<String, [String; 4]> = toml::from_str(include_str!("menu.toml")).unwrap();
    let shown = rows.iter().map(|(name, [permissions, entry, script, _])| {
        let home = root.join(name);
        let files = [
            ("app.desktop", entry.clone().into()),
            ("app.png", png.to_vec()),
            ("AppRun", APP.into()),
        ];
        let image = fs::read(common::squashfs(&home, &files)).unwrap();
        fs::write(home.join("App.AppImage"), [starter.clone(), image].concat()).unwrap();
        fs::write(home.join("permissions.toml"), permissions).unwrap();
        let out = Command::new("/bin/sh")
            .args(["-c", &(TOOLS.to_owned() + script)])
            .arg(env!("CARGO_BIN_EXE_sam-jail"))
            .current_dir(&home)
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", host.runtime())
            .env_remove("XDG_DATA_HOME")
            .output()
            .unwrap();
        let shown = String::from_utf8(out.stdout).unwrap();
        shown.replace(root.to_str().unwrap(), "{root}")
    });
    let shown: Vec<_> = shown.collect();
    let want: Vec<_> = rows.values().map(|row| row[3].clone()).collect();
    assert_eq!(shown, want);
}
