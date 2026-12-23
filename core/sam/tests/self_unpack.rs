#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// A DwarFS AppImage, which SAM unpacks with dwarfsextract and, where that
// is missing or refuses the image, only with the person's yes, with the
// AppImage's own unpacker, in the unpack box, and two DwarFS images that
// hold dwarfsextract to its memory limit. This test is that unpacker
// too (harness = false): started as SAM starts it, `IMAGE --appimage-extract`,
// it unpacks a small app as uruntime lays one out, AppDir with squashfs-root
// a link to it, and, as a hostile unpacker would, it tries what the box
// refuses, starts processes until the box refuses one, writes the answers
// into the app, leaves a process behind that writes after it ended, and
// plants a link out of the app. An image that says so makes it claim a
// limit instead, in the words of a tool out of memory and with the
// file-size limit's exit code, or take 128 MiB first. SAM_TEST_DWARFS
// names the job's path (core/ci/cases.sh), which the test prints once it
// held: whether dwarfsextract is installed, which the test checks, and
// whether the person's service manager gives a memory group, which the
// count of processes shows. It runs Bubblewrap, so it runs in CI only,
// never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::intake::{self, Limits, Tool};
use sam::Error;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--appimage-extract") {
        return unpack_itself(&args[0]);
    }
    // A test runner that asks for the list of tests: this file is one.
    if args.iter().any(|a| a == "--list") {
        return;
    }
    let path = std::env::var("SAM_TEST_DWARFS").unwrap_or_default();
    let (tool, group) = match path.split_once(", ") {
        Some((t @ ("dwarfsextract" | "no dwarfsextract"), g @ ("group" | "no group"))) => {
            (t == "dwarfsextract", g == "group")
        }
        _ => panic!("SAM_TEST_DWARFS names no path of the test: {path:?}"),
    };
    let found = intake::found("dwarfsextract").is_some();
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
        // DwarFS's images of one file that repeats nowhere. One of 256 MiB
        // of letters in zstd blocks of 64 MiB, as today's test builds it:
        // dwarfsextract decompresses a whole block into its own memory, so
        // with 64 MiB beside the image it maps it stops at the limit, which
        // asks no yes, and with 1 GiB it unpacks the file whole. One of
        // 384 MiB of bytes stored as they are, larger than its limit of
        // 256 MiB: dwarfsextract maps the image whole and reads the blocks
        // there, so it unpacks only where its box holds the image beside
        // that limit.
        let (filled, raw) = (root.join("filled.dwarfs"), root.join("raw.dwarfs"));
        assert!(noise(&filled, 256, true, &["-C", "zstd:level=1", "-S", "26"]) < 192 << 20);
        assert!(noise(&raw, 384, false, &["-C", "null"]) > 384 << 20);
        for (image, memory, answer, size) in [
            (&filled, 64 << 20, Some("stopped at a limit"), 0),
            (&filled, 1 << 30, None, 256 << 20),
            (&raw, 256 << 20, None, 384 << 20),
        ] {
            let out = root.join(format!("out-{memory}"));
            fs::create_dir(&out).unwrap();
            let until = Instant::now() + Duration::from_secs(120);
            let (file_size, dwarfs) = (1 << 30, Tool::Dwarfsextract);
            let limits = Limits {
                memory,
                file_size,
                until,
            };
            let done = intake::unpack(&host, INSIDE.as_ref(), image, dwarfs, 0, &out, &limits);
            match (answer, done) {
                (None, Ok(())) => {
                    assert_eq!(fs::metadata(out.join("app/big")).unwrap().len(), size)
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
    // The AppImage's own unpacker, which takes 128 MiB, under 64 MiB of
    // memory: the memory group ends it, and the unpacking is damaged;
    // without one, today's floor of 8 GiB of address space lets it through.
    let (takes, out) = (root.join("Takes.AppImage"), root.join("takes"));
    let image = [&me[..], b"DWARFS\x02\x05\ntouches memory\n"].concat();
    fs::write(&takes, image).unwrap();
    fs::set_permissions(&takes, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&out).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let limits = Limits {
        memory: 64 << 20,
        file_size: 1 << 30,
        until,
    };
    let done = intake::unpack(
        &host,
        INSIDE.as_ref(),
        &takes,
        Tool::Itself,
        0,
        &out,
        &limits,
    );
    match done {
        Err(Error::Declined {
            answer: "damaged", ..
        }) if group => {}
        Ok(()) if !group => {}
        other => panic!("{other:?}"),
    }
    println!("self-unpack held on the path {path:?}");
}

// A DwarFS image at `image`, made by mkdwarfs with `options`, of one file,
// big, of `mib` MiB that repeat nowhere: of 16 letters, which zstd halves,
// or of bytes. Its size.
fn noise(image: &Path, mib: usize, letters: bool, options: &[&str]) -> u64 {
    let dir = image.with_extension("in");
    fs::create_dir(&dir).unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let bytes = (0..mib << 17).flat_map(|_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()
            .map(|b| if letters { b'a' + (b & 15) } else { b })
    });
    fs::write(dir.join("big"), bytes.collect::<Vec<_>>()).unwrap();
    let made = Command::new("mkdwarfs")
        .arg("-i")
        .arg(&dir)
        .arg("-o")
        .arg(image)
        .args(options)
        .status();
    assert!(made.unwrap().success());
    fs::remove_dir_all(&dir).unwrap();
    fs::metadata(image).unwrap().len()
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
    if end == *b"touches memory\n" {
        std::hint::black_box(vec![1u8; 128 << 20]);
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
