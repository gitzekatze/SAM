#![allow(dead_code)] // no test uses all of it

// What the core's tests share: SAM's helper, a fresh folder of a test's own
// with the host for it, an app there, and the parts of an AppImage.

use sam::intake::{self, Added, Asked};
use sam::places::Host;
use sam::record::{AppId, Fingerprint, Record};
use sam::Error;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

// Adds the AppImage `path` on `host` with `asked`, and with the person's yes
// to let it unpack itself or not (`itself`).
pub fn add(host: &Host, path: &Path, asked: Asked, itself: bool) -> Result<Added, Error> {
    let prepared = intake::prepare(host, INSIDE.as_ref(), path, None, itself)?;
    intake::store(prepared, asked)
}

// A SquashFS image in `root`, made by mksquashfs, of a folder that holds
// `files`, each with its bytes and mode 0755.
pub fn squashfs(root: &Path, files: &[(&str, Vec<u8>)]) -> PathBuf {
    let (dir, image) = (root.join("appdir"), root.join("image"));
    fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in files {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
    }
    let mut made = Command::new("mksquashfs");
    made.arg(&dir)
        .arg(&image)
        .args(["-noappend", "-all-root", "-no-progress"]);
    let made = made.output().unwrap();
    assert!(made.status.success(), "{made:?}");
    image
}

// The ELF header of a 64-bit starter for the processor `machine`, whose
// section headers end at byte 128, where the image starts.
pub fn starter(machine: u16) -> Vec<u8> {
    let mut elf = vec![0u8; 128];
    elf[..11].copy_from_slice(b"\x7fELF\x02\x01\x01\0AI\x02");
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    (elf[16], elf[20], elf[0x28], elf[0x3A], elf[0x3C]) = (2, 1, 64, 64, 1);
    elf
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
        name: Default::default(),
    };
    fs::write(folder.join("permissions.toml"), permissions).unwrap();
    record.write(&folder, permissions).unwrap();
    folder
}

// What the shell's `script` shows in the home of `host`, in a mount namespace
// of its own, where "$0" is SAM. Its output and errors are one socket, as a
// desktop hands an app of its menu the journal's.
pub fn shown(host: &Host, script: &str) -> String {
    let (here, there) = UnixStream::pair().unwrap();
    let there = OwnedFd::from(there);
    // The test's own ends of the socket close with the command.
    let mut child = Command::new("/usr/bin/unshare")
        .args(["-Urm", "/bin/sh", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sam-jail"))
        .current_dir(host.home())
        .env("HOME", host.home())
        .env("XDG_RUNTIME_DIR", host.runtime())
        .stdin(Stdio::null())
        .stderr(there.try_clone().unwrap())
        .stdout(there)
        .spawn()
        .unwrap();
    let shown = io::read_to_string(here).unwrap();
    child.wait().unwrap();
    shown
}
