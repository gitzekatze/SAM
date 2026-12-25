#![allow(dead_code)] // no test uses all of it

// What the core's tests share: SAM's helper, a fresh folder of a test's own
// with the host for it, and an app there.

use sam::places::Host;
use sam::record::{AppId, Fingerprint, Record};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

pub const INSIDE: &str = env!("CARGO_BIN_EXE_sam-jail-inside");

// A fresh folder of the test's own, with a home and a runtime folder, and
// the host for them.
pub fn host(name: &str) -> (PathBuf, Host) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("intake")
        .join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let var = |n: &str| match n {
        "HOME" => Some(root.join("home").into()),
        "XDG_RUNTIME_DIR" => Some(root.join("run").into()),
        _ => None,
    };
    let host = Host::new(var).unwrap();
    (root, host)
}

// The folder of the app `name` with `permissions`, a terminal program whose
// start program is the system's shell, as SAM stores one on `host`.
pub fn shell(host: &Host, name: &str, permissions: &str) -> PathBuf {
    let id = AppId::new(name).unwrap();
    let folder = id.folder(host.home());
    fs::create_dir_all(folder.join("app")).unwrap();
    symlink("/bin/sh", folder.join("app/AppRun")).unwrap();
    let record = Record {
        id,
        appimage: "/gone".into(),
        fingerprint: Fingerprint::of(&fs::metadata("/").unwrap()),
        x86_32: false,
        terminal: true,
        own_names: Default::default(),
        granted: Default::default(),
    };
    fs::write(folder.join("permissions.toml"), permissions).unwrap();
    record.write(&folder, permissions).unwrap();
    folder
}
