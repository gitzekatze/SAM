// What the intake tests share: SAM's helper, and a fresh folder of a
// test's own with the host for it.

use sam::places::Host;
use std::fs;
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
