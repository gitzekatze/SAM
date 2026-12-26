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
// file-size limit's exit code, or take 128 MiB first, or write more than
// SAM lets it (writes()), also on a small disk. No memory group stays
// behind, however its unpacker ended. SAM_TEST_DWARFS names the job's path (core/ci/cases.sh), which the test prints once it
// held: whether dwarfsextract is installed, which the test checks, and
// whether the person's service manager gives a memory group, which the
// count of processes shows. It runs Bubblewrap, so it runs in CI only,
// never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::intake::{self, Asked, Limits, Tool};
use sam::places::Host;
use sam::Error;
use std::fs::{self, File};
use std::io::{self, Read, Write};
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
    if args.get(1).is_some_and(|a| a == SMALL_DISK) {
        return on_a_small_disk();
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
    let me = fs::read(std::env::current_exe().unwrap()).unwrap();
    let add = |image: &[u8], yes| add(&root, &host, image, yes);
    // `tool` unpacks `image` under `memory` into an empty folder `name`.
    let unpack = |name: &str, image: &Path, tool, memory| {
        let out = root.join(name);
        fs::create_dir(&out).unwrap();
        let until = Instant::now() + Duration::from_secs(120);
        let limits = Limits {
            memory,
            file_size: 8 << 30,
            room: u64::MAX,
            until,
        };
        let done = intake::unpack(&host, INSIDE.as_ref(), image, tool, 0, &out, &limits);
        (done, out)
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
        // with 64 MiB beside the image it maps it stops at the limit, in
        // its words, which asks no yes, and with 1 GiB it unpacks the file
        // whole. One of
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
            let name = format!("out-{memory}");
            let (done, out) = unpack(&name, image, Tool::Dwarfsextract, memory);
            match (answer, done) {
                (None, Ok(())) => {
                    assert_eq!(fs::metadata(out.join("app/big")).unwrap().len(), size)
                }
                (Some(a), Err(Error::Declined { answer, why }))
                    if a == answer && why.contains("needed more than") => {}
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
    // today's cap of tasks, which counts the helper, its thread that watches
    // for SAM's end, and it, and a memory group with Bubblewrap's outer
    // process too; the helper waits for the process it left. SAM takes
    // AppDir, never the link squashfs-root, and cleans it, so the link out
    // goes.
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
    let own = |name: &str, says: &[u8], memory| {
        let at = root.join("Own.AppImage");
        fs::write(&at, [&me, &b"DWARFS\x02\x05\n"[..], says].concat()).unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o700)).unwrap();
        unpack(name, &at, Tool::Itself, memory).0
    };
    match own("takes", b"touches memory\n", 64 << 20) {
        Err(Error::Declined {
            answer: "damaged", ..
        }) if group => {}
        Ok(()) if !group => {}
        other => panic!("{other:?}"),
    }
    // Where the disk's room sets no limit, two files of 5 GiB without data
    // pass the limit of 8 GiB together, and SAM stops the unpacker, which
    // stays.
    let total = own("total", b"writes 10 GiB.\n", 1 << 30).unwrap_err();
    assert!(total.to_string().contains("more than 8 GiB"), "{total}");
    // No memory group stays with the person's service manager, also not the
    // one that ended at its limit.
    let units = || {
        let mut list = Command::new("systemctl");
        list.args(["--user", "list-units", "--all", "--plain", "--no-legend"]);
        list.env("XDG_RUNTIME_DIR", sam::boxes::runtime_folder());
        let out = list.arg("sam-unpack-*").output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let until = Instant::now() + Duration::from_secs(10);
    while group && !units().is_empty() {
        assert!(Instant::now() < until, "left behind: {}", units());
        thread::sleep(Duration::from_millis(100));
    }
    // This test again, as the same ordinary user, where a disk of 1.5 GiB
    // in memory lies over the folder of on_a_small_disk().
    let small = Path::new(env!("CARGO_TARGET_TMPDIR")).join("intake/small-disk");
    fs::create_dir_all(&small).unwrap();
    let script = r#"mount -t tmpfs -o size=1536m none "$1" &&
        exec setpriv --inh-caps=-all --ambient-caps=-all "$0" "$2""#;
    let ran = Command::new("/usr/bin/unshare")
        .args(["--map-current-user", "--keep-caps", "--mount"])
        .args(["/bin/sh", "-c", script])
        .args([&std::env::current_exe().unwrap(), &small])
        .arg(SMALL_DISK)
        .status();
    assert!(ran.unwrap().success());
    println!("self-unpack held on the path {path:?}");
}

// SAM's answer to the AppImage of this test and `image`, with the person's
// `yes` to let it unpack itself.
fn add(root: &Path, host: &Host, image: &[u8], yes: bool) -> Result<intake::Added, Error> {
    let (appimage, permissions) = (root.join("App.AppImage"), root.join("permissions.toml"));
    fs::write(&permissions, "format = 1\n").unwrap();
    let me = fs::read(std::env::current_exe().unwrap()).unwrap();
    fs::write(&appimage, [&me, image].concat()).unwrap();
    let asked = Asked::read(host, &permissions).unwrap();
    intake::add(host, INSIDE.as_ref(), &appimage, asked, yes)
}

const SMALL_DISK: &str = "--on-a-small-disk";

// On a disk with 1.5 GiB, SAM adds the small app. Before its time limit it
// stops an unpacker that stays once it wrote too many files, into a folder
// it then locks, or that locks a folder again each time SAM opens it, or
// that wrote 600 MiB into a file with no name any more, which only the free
// space shows; and it keeps nothing of one that ended with two files of
// 5 GiB without data, which only the count shows, as on a file system that
// tells late what it holds: the first passes the disk's room, before both
// pass 8 GiB. With less than 1 GiB free it copies nothing. Only the small
// app stays.
fn on_a_small_disk() {
    let (root, host) = host("small-disk");
    let add = |says: &str| {
        let image = [b"DWARFS\x02\x05\n", says.as_bytes()].concat();
        add(&root, &host, &image, true)
    };
    add("").unwrap();
    // Where the disk has room for 1 MiB, the cleaning pass counts 2 reserved
    // for an empty file, and it stops at too many names in a folder as it
    // reads them, before it looks at a file: each of these passes the room.
    let script = "mkdir full many; >full/empty; fallocate -n -l 2M full/empty
        cd many; truncate -s 2M {1..99999}; truncate -s 2M {100000..200000}";
    let made = Command::new("bash")
        .args(["-ec", script])
        .current_dir(&root)
        .status();
    assert!(made.unwrap().success());
    let mut wrong = Vec::new();
    for (says, words) in [
        ("full", "would stay free"),
        ("many", "200000 files"),
        ("writes a crowd\n", "200000 files"),
        ("writes locked.\n", "cannot count"),
        ("writes unseen.\n", "would stay free"),
        ("claims 10 GiB.\n", "would stay free"),
        ("", "SAM needs"),
    ] {
        if says.is_empty() {
            fs::write(root.join("filler"), vec![1; 512 << 20]).unwrap();
        }
        let done = match says {
            "full" | "many" => intake::clean(&root.join(says), Limits::for_image(0).until, 1 << 20),
            _ => add(says).map(drop),
        };
        match done {
            Err(e) if e.to_string().contains(words) => {}
            other => wrong.push(format!("{says}: {other:?}")),
        }
    }
    let apps = host.home().join(".local/share/sam-core/apps");
    let kept = fs::read_dir(apps).unwrap().count();
    assert!(wrong.is_empty() && kept == 1, "{kept} apps, {wrong:#?}");
}

// A DwarFS image at `image`, made by mkdwarfs with `options`, of one file,
// big, of `mib` MiB from /dev/urandom, which repeat nowhere: as 16
// letters, which zstd halves, or as they are. Its size.
fn noise(image: &Path, mib: u64, letters: bool, options: &[&str]) -> u64 {
    let dir = image.with_extension("in");
    fs::create_dir(&dir).unwrap();
    let mut bytes = Vec::new();
    let mut random = File::open("/dev/urandom").unwrap().take(mib << 20);
    random.read_to_end(&mut bytes).unwrap();
    if letters {
        bytes.iter_mut().for_each(|b| *b = b'a' + (*b & 15));
    }
    fs::write(dir.join("big"), bytes).unwrap();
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

// The hostile unpacker writes too much, where the image's `end` says so,
// and then, for some, stays longer than SAM's time limit.
fn writes(end: &[u8]) -> bool {
    match end {
        b"writes a crowd\n" => {
            fs::create_dir("AppDir/many").unwrap();
            for i in 0..200_001 {
                File::create(format!("AppDir/many/{i}")).unwrap();
            }
            fs::set_permissions("AppDir/many", fs::Permissions::from_mode(0o000)).unwrap();
        }
        b"writes locked.\n" => {
            fs::create_dir("AppDir/many").unwrap();
            loop {
                let _ = fs::set_permissions("AppDir/many", fs::Permissions::from_mode(0o0));
            }
        }
        b"writes 10 GiB.\n" | b"claims 10 GiB.\n" => {
            for name in ["AppDir/a", "AppDir/b"] {
                File::create(name).unwrap().set_len(5 << 30).unwrap();
            }
        }
        b"writes unseen.\n" => {
            let mut unseen = File::create("AppDir/a").unwrap();
            fs::remove_file("AppDir/a").unwrap();
            unseen.write_all(&vec![1; 600 << 20]).unwrap();
            // It stays open, so its bytes stay on the disk.
            std::mem::forget(unseen);
        }
        _ => return false,
    }
    if end.starts_with(b"writes") {
        thread::sleep(Duration::from_secs(120));
    }
    true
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
    if writes(&end) {
        return;
    }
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
