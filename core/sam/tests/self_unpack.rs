#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The AppImage's own unpacker, which SAM runs only for a DwarFS image and
// only with the person's yes, in the unpack box. This test is that unpacker
// too (harness = false): started as SAM starts it, `IMAGE --appimage-extract`,
// it unpacks a small app as uruntime lays one out, AppDir with squashfs-root
// a link to it, and, as a hostile unpacker would, it tries what the box
// refuses, writes the answers into the app, and plants a link out of it. An
// image that says so makes it claim a limit instead, in the words of a tool
// out of memory and with the file-size limit's exit code. It runs
// Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::intake;
use sam::Error;
use std::fs;
use std::io;
use std::os::unix::fs::symlink;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--appimage-extract") {
        return unpack_itself(&args[0]);
    }
    an_appimage_unpacks_itself_only_in_the_unpack_box();
}

// SAM runs the AppImage's own unpacker in the unpack box, whose filter
// refuses it a second process and a memory file (the box's other walls are
// those of every tool: intake.rs). SAM takes AppDir, never the link
// squashfs-root, and cleans it, so the link out goes. A claim of a limit counts for nothing: the add is
// damaged, and SAM's reason holds none of the unpacker's words.
fn an_appimage_unpacks_itself_only_in_the_unpack_box() {
    let (root, host) = host("self-unpack");
    let me = fs::read(std::env::current_exe().unwrap()).unwrap();
    let (appimage, permissions) = (root.join("App.AppImage"), root.join("permissions.toml"));
    fs::write(&permissions, "format = 1\n").unwrap();
    let add = |says: &str| {
        let image = [&me[..], b"DWARFS\x02\x05\n", says.as_bytes()].concat();
        fs::write(&appimage, image).unwrap();
        intake::add(&host, INSIDE.as_ref(), &appimage, &permissions, true)
    };
    match add("claims a limit\n") {
        Err(Error::Declined { answer, why }) => {
            assert_eq!(
                (answer, why.contains("memory")),
                ("damaged", false),
                "{why}"
            );
        }
        other => panic!("{other:?}"),
    }
    let added = add("").unwrap();
    assert_eq!(added.by.name(), "the AppImage itself");
    let seen = fs::read_to_string(added.copy.join("seen")).unwrap();
    assert_eq!(
        seen,
        format!("fork {}, memfd {}\n", libc::EPERM, libc::ENOSYS)
    );
    assert!(fs::symlink_metadata(added.copy.join("out")).is_err());
}

// The hostile unpacker (see the top of this file), in its unpack box, from
// the AppImage `me`.
fn unpack_itself(me: &str) {
    if fs::read(me).unwrap().ends_with(b"claims a limit\n") {
        eprintln!("Out of memory");
        std::process::exit(128 + libc::SIGXFSZ);
    }
    let errno = |failed: bool| match failed {
        true => io::Error::last_os_error().raw_os_error().unwrap_or(-1),
        false => 0,
    };
    // SAFETY: fork, whose child, if the box made one, ends at once, and
    // memfd_create, which reads a C string that lives until it returns.
    let (fork, memfd) = unsafe {
        let fork = match libc::fork() {
            0 => libc::_exit(0),
            n => errno(n < 0),
        };
        (fork, errno(libc::memfd_create(c"sam-test".as_ptr(), 0) < 0))
    };
    fs::create_dir("AppDir").unwrap();
    symlink("AppDir", "squashfs-root").unwrap();
    fs::write("AppDir/seen", format!("fork {fork}, memfd {memfd}\n")).unwrap();
    symlink("../..", "AppDir/out").unwrap();
}
