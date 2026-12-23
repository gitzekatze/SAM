#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// A DwarFS AppImage, which SAM unpacks with dwarfsextract and, where that
// is missing or refuses the image, only with the person's yes, with the
// AppImage's own unpacker, in the unpack box. This test is that unpacker
// too (harness = false): started as SAM starts it, `IMAGE --appimage-extract`,
// it unpacks a small app as uruntime lays one out, AppDir with squashfs-root
// a link to it, and, as a hostile unpacker would, it tries what the box
// refuses, starts processes until the box refuses one, writes the answers
// into the app, leaves a process behind that writes after it ended, and
// plants a link out of the app. An image that says so makes it claim a
// limit instead, in the words of a tool out of memory and with the
// file-size limit's exit code. SAM_TEST_DWARFS names the job's path
// (core/ci/cases.sh): whether dwarfsextract is installed, which the test
// checks, and whether the person's service manager gives a memory group,
// which the count of processes shows. It runs Bubblewrap, so it runs in CI
// only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::intake::{self, Limits, Tool};
use sam::{boxes, Error};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileExt};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--appimage-extract") {
        return unpack_itself(&args[0]);
    }
    let path = std::env::var("SAM_TEST_DWARFS").unwrap_or_default();
    let (tool, group) = match path.split_once(", ") {
        Some((t @ ("dwarfsextract" | "no dwarfsextract"), g @ ("group" | "no group"))) => {
            (t == "dwarfsextract", g == "group")
        }
        _ => panic!("SAM_TEST_DWARFS names no path of the test: {path:?}"),
    };
    let found = boxes::PATH
        .split(':')
        .any(|d| Path::new(d).join("dwarfsextract").is_file());
    assert_eq!(found, tool, "SAM_TEST_DWARFS is {path:?}");
    let (root, host) = host("self-unpack");
    let (appimage, permissions) = (root.join("App.AppImage"), root.join("permissions.toml"));
    fs::write(&permissions, "format = 1\n").unwrap();
    let me = fs::read(std::env::current_exe().unwrap()).unwrap();
    let add = |image: &[u8], yes| {
        fs::write(&appimage, [&me, image].concat()).unwrap();
        intake::add(&host, INSIDE.as_ref(), &appimage, &permissions, yes)
    };
    // mkdwarfs's image of a small app: dwarfsextract unpacks it, no yes
    // asked, and the cleaning pass takes the link out.
    if tool {
        let (app, image) = (root.join("appdir"), root.join("image.dwarfs"));
        fs::create_dir(&app).unwrap();
        fs::write(app.join("AppRun"), "#!/bin/sh\n").unwrap();
        symlink("../..", app.join("out")).unwrap();
        let made = Command::new("mkdwarfs")
            .arg("-i")
            .arg(&app)
            .arg("-o")
            .arg(&image)
            .status();
        assert!(made.unwrap().success());
        let added = add(&fs::read(&image).unwrap(), false).unwrap();
        assert_eq!(added.by.name(), "dwarfsextract");
        assert_eq!(
            fs::read_to_string(added.copy.join("AppRun")).unwrap(),
            "#!/bin/sh\n"
        );
        assert!(fs::symlink_metadata(added.copy.join("out")).is_err());
        // DwarFS's image of one file of 256 MiB of letters that repeat
        // nowhere, in zstd blocks of 64 MiB, as today's test builds it:
        // dwarfsextract decompresses a whole block into its own memory, so
        // with 64 MiB beside the image it maps it stops at the limit, which
        // asks no yes, and with 1 GiB it unpacks the file whole.
        let big = root.join("big");
        fs::create_dir(&big).unwrap();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let letters = (0..256 << 20).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b'a' + (x & 15) as u8
        });
        fs::write(big.join("big"), letters.collect::<Vec<_>>()).unwrap();
        let filled = root.join("filled.dwarfs");
        let made = Command::new("mkdwarfs")
            .arg("-i")
            .arg(&big)
            .arg("-o")
            .arg(&filled)
            .args(["-C", "zstd:level=1", "-S", "26"])
            .status();
        assert!(made.unwrap().success());
        fs::remove_dir_all(&big).unwrap();
        assert!(fs::metadata(&filled).unwrap().len() < 192 << 20);
        for (memory, answer) in [(64 << 20, Some("stopped at a limit")), (1 << 30, None)] {
            let out = root.join(format!("filled-{memory}"));
            fs::create_dir(&out).unwrap();
            let until = Instant::now() + Duration::from_secs(120);
            let (file_size, dwarfs) = (1 << 30, Tool::Dwarfsextract);
            let limits = Limits {
                memory,
                file_size,
                until,
            };
            match (
                answer,
                intake::unpack(&host, INSIDE.as_ref(), &filled, dwarfs, 0, &out, &limits),
            ) {
                (None, Ok(())) => {
                    assert_eq!(fs::metadata(out.join("app/big")).unwrap().len(), 256 << 20)
                }
                (Some(a), Err(Error::Declined { answer, .. })) if a == answer => {}
                (_, other) => panic!("{memory}: {other:?}"),
            }
        }
    }
    // An image that dwarfsextract cannot read asks the person first, and a
    // claim of a limit counts for nothing: the add is damaged, and SAM's
    // reason holds none of the unpacker's words.
    let why = if tool { "refuses" } else { "not installed" };
    for (says, yes, answer, words) in [
        ("", false, "asks to unpack itself", why),
        ("claims a limit\n", true, "damaged", "SAM keeps nothing"),
    ] {
        match add(&[b"DWARFS\x02\x05\n", says.as_bytes()].concat(), yes) {
            Err(Error::Declined { answer: a, why }) => {
                let unpackers = why.contains("Out of memory");
                assert_eq!(
                    (a, why.contains(words), unpackers),
                    (answer, true, false),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
    // With the yes, its own unpacker runs, refused a memory file, with
    // today's cap of tasks, which counts Bubblewrap's process 1, the helper
    // and it, and a memory group with Bubblewrap's outer process too; the
    // helper waits for the process it left. SAM takes AppDir, never the link
    // squashfs-root, and cleans it, so the link out goes.
    let added = add(b"DWARFS\x02\x05\n", true).unwrap();
    assert_eq!(added.by.name(), "the AppImage itself");
    let n = 64 + 4 * thread::available_parallelism().unwrap().get();
    let (memfd, again, forks) = (libc::ENOSYS, libc::EAGAIN, n - 3 - usize::from(group));
    let seen = fs::read_to_string(added.copy.join("seen")).unwrap();
    assert_eq!(
        seen,
        format!("memfd {memfd}, tasks {n} {n}, forks {forks}, then {again}\n")
    );
    assert_eq!(
        fs::read_to_string(added.copy.join("late")).unwrap(),
        "late\n"
    );
    assert!(fs::symlink_metadata(added.copy.join("out")).is_err());
}

// The hostile unpacker (see the top of this file), in its unpack box, from
// the AppImage `me`.
fn unpack_itself(me: &str) {
    let image = File::open(me).unwrap();
    let mut end = [0u8; 15];
    image
        .read_exact_at(&mut end, image.metadata().unwrap().len() - 15)
        .unwrap();
    if end == *b"claims a limit\n" {
        eprintln!("Out of memory");
        std::process::exit(128 + libc::SIGXFSZ);
    }
    fs::create_dir("AppDir").unwrap();
    symlink("AppDir", "squashfs-root").unwrap();
    let errno = || io::Error::last_os_error().raw_os_error().unwrap_or(-1);
    let (read, write) = io::pipe().unwrap();
    let mut cap = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let mut forks = 0;
    // SAFETY: memfd_create reads a C string that lives until it returns,
    // getrlimit and waitpid write locals, and each child of this one thread
    // closes, reads its pipe and ends, or sleeps, writes and ends.
    let (memfd, then) = unsafe {
        let memfd = if libc::memfd_create(c"sam-test".as_ptr(), 0) < 0 {
            errno()
        } else {
            0
        };
        libc::getrlimit(libc::RLIMIT_NPROC, &raw mut cap);
        let then = loop {
            match libc::fork() {
                0 => {
                    libc::close(write.as_raw_fd());
                    let _ = (&read).read(&mut [0]);
                    libc::_exit(0)
                }
                n if n < 0 => break errno(),
                _ => forks += 1,
            }
        };
        drop(write);
        while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
        if libc::fork() == 0 {
            thread::sleep(Duration::from_millis(500));
            fs::write("AppDir/late", "late\n").unwrap();
            libc::_exit(0);
        }
        (memfd, then)
    };
    let (soft, hard) = (cap.rlim_cur, cap.rlim_max);
    let seen = format!("memfd {memfd}, tasks {soft} {hard}, forks {forks}, then {then}\n");
    fs::write("AppDir/seen", seen).unwrap();
    symlink("../..", "AppDir/out").unwrap();
}
