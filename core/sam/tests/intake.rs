#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// Adding an AppImage: the answer for one SAM does not add, which stores
// nothing; what an add stores, and remove takes again; the unpack box,
// which writes its output folder alone and holds its limits; and the
// cleaning pass; and a type 1 AppImage, which bsdtar unpacks. These tests
// run Bubblewrap, unsquashfs and bsdtar, so they run in CI only, never on a
// desktop.

mod common;

use common::{host, INSIDE};
use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};
use sam::intake::{self, Asked, Limits, Tool, IMAGE, OUT};
use sam::record::{AppId, Fingerprint, Record};
use sam::Error;
use std::fs::{self, File, Permissions};
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

// A SquashFS image in `root`, made by mksquashfs, of a folder that holds
// `files`, each with its bytes and mode 0755.
fn squashfs(root: &Path, files: &[(&str, Vec<u8>)]) -> PathBuf {
    let (dir, image) = (root.join("appdir"), root.join("image"));
    fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in files {
        fs::write(dir.join(name), bytes).unwrap();
        fs::set_permissions(dir.join(name), Permissions::from_mode(0o755)).unwrap();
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
fn starter(machine: u16) -> Vec<u8> {
    let mut elf = vec![0u8; 128];
    elf[..11].copy_from_slice(b"\x7fELF\x02\x01\x01\0AI\x02");
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    (elf[16], elf[20], elf[0x28], elf[0x3A], elf[0x3C]) = (2, 1, 64, 64, 1);
    elf
}

// What SAM does not add gets its answer, and a grant a place rule refuses
// its rule: a text file is no AppImage, a starter of another processor is
// refused before anything is unpacked, a file shorter than its image is
// incomplete, and one whose image unsquashfs refuses is damaged, here also
// for a device, whose name, with a right-to-left mark, SAM shows escaped;
// an image whose header counts five files and folders, which have 200,001
// names, as hard links, is stopped once SAM has counted the names itself;
// each also
// with the person's yes to let it unpack itself, which only a DwarFS image
// takes; none leaves anything in SAM's apps folder, and each add first
// removes the staging folder a killed add left, never one that a running
// add holds. What SAM adds, it stores: the permissions file exactly as
// handed in, and a record of the AppImage's fingerprint and of its start
// program, here a 32-bit x86 program, which only x86_64 runs as one, and of
// its desktop entry, here a terminal program's in usr/share/applications. A
// SquashFS image unpacks with unsquashfs also with that yes. remove takes
// the app's whole folder, also a folder in its home that nobody may enter;
// one that fails half-way, here as no folder can go, leaves the record, so
// that the next one takes the rest; and then it finds no app any more.
// Zeros after an image buy it no time to unpack: SAM goes by the size its
// header states.
#[test]
fn an_add_stores_the_app_whole_or_nothing() {
    let (root, host) = host("answers");
    let (native, other) = match cfg!(target_arch = "x86_64") {
        true => (62, 183),
        false => (183, 62),
    };
    let mut run = vec![0u8; 52];
    run[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    run[18] = 3;
    let entry = "usr/share/applications/app.desktop";
    fs::create_dir_all(root.join("appdir/usr/share/applications")).unwrap();
    let terminal = "\u{feff}[Desktop Entry]\nTerminal = True\n".into();
    let image = squashfs(&root, &[("AppRun", run), (entry, terminal)]);
    let image = fs::read(image).unwrap();
    let mut device = Command::new("mksquashfs");
    device.args([root.join("appdir"), root.join("device")]);
    device.args(["-p", "n\u{200f} c 666 0 0 1 3"]);
    device.output().unwrap();
    let device = [starter(native), fs::read(root.join("device")).unwrap()].concat();
    let used = u64::from_le_bytes(image[40..48].try_into().unwrap()) as usize;
    let at = |name: &str, bytes: &[u8]| {
        fs::write(root.join(name), bytes).unwrap();
        root.join(name)
    };
    let dir = root.join("names/appdir");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..4 {
        fs::write(dir.join(i.to_string()), "x").unwrap();
    }
    for i in 4..200_000 {
        fs::hard_link(dir.join((i % 4).to_string()), dir.join(i.to_string())).unwrap();
    }
    let names = fs::read(squashfs(&root.join("names"), &[])).unwrap();
    assert_eq!(names[4..8], [5, 0, 0, 0]);
    let names = [starter(native), names].concat();
    let whole = at(
        "App-1.0-x86_64.AppImage",
        &[starter(native), image.clone(), vec![0; 1 << 20]].concat(),
    );
    let (_, _, size) = intake::image(&File::open(&whole).unwrap(), &whole).unwrap();
    assert_eq!(size, used as u64);
    let damaged = [starter(native), image[..96].to_vec(), vec![0; used - 96]].concat();
    let answers = [
        (at("note.txt", b"a note\n"), "not an AppImage"),
        (
            at("other.AppImage", &starter(other)),
            "for another processor",
        ),
        (
            at("cut", &fs::read(&whole).unwrap()[..127 + used]),
            "incomplete",
        ),
        (at("Damaged.AppImage", &damaged), "damaged"),
        (at("Device.AppImage", &device), "damaged"),
        (at("Names.AppImage", &names), "stopped at a limit"),
    ];
    let permissions = at("permissions.toml", b"format = 1 # all off\n");
    let apps = host.home().join(".local/share/sam-core/apps");
    let stale = apps.join(".adding-appimage-old-1/locked");
    fs::create_dir_all(&stale).unwrap();
    fs::write(stale.join("f"), "x").unwrap();
    // A folder of the record's name, as an AppImage's own unpacker may make.
    fs::create_dir(stale.with_file_name("record.toml")).unwrap();
    fs::set_permissions(&stale, Permissions::from_mode(0o000)).unwrap();
    fs::create_dir(apps.join(".adding-appimage-running-1")).unwrap();
    let running = File::open(apps.join(".adding-appimage-running-1")).unwrap();
    running.try_lock().unwrap();
    let names = |d: &Path| {
        let mut names: Vec<_> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let asked = || Asked::read(&host, &permissions).unwrap();
    for (path, answer) in answers {
        for yes in [false, true] {
            match intake::add(&host, INSIDE.as_ref(), &path, asked(), yes) {
                Err(Error::Declined { answer: a, why }) => {
                    let own = why.contains("own unpacker");
                    let seen = (a, own, why.contains("/n\\u{200f},"));
                    let device = path.ends_with("Device.AppImage");
                    assert_eq!(seen, (answer, false, device), "{path:?}: {why}");
                }
                other => panic!("{path:?}: {other:?}"),
            }
        }
    }
    let above =
        format!("format = 1\nfiles.extra_folders = [{{ path = {root:?}, access = 'read-only' }}]");
    let refused = at("refused.toml", above.as_bytes());
    let e = Asked::read(&host, &refused).unwrap_err();
    assert!(matches!(e, Error::Refused { rule: 1, .. }), "{e}");
    assert_eq!(names(&apps), [".adding-appimage-running-1"]);
    let added = intake::add(&host, INSIDE.as_ref(), &whole, asked(), true).unwrap();
    let folder = added.id.folder(host.home());
    assert_eq!(added.id, AppId::new("appimage-app-1").unwrap());
    assert_eq!(added.by.name(), "unsquashfs");
    assert_eq!(
        fs::read(added.copy.join("AppRun")).unwrap()[..7],
        *b"\x7fELF\x01\x01\x01"
    );
    let stored = fs::read_to_string(folder.join("permissions.toml")).unwrap();
    assert_eq!(stored, "format = 1 # all off\n");
    let record = Record::read(host.home(), &added.id).unwrap();
    let mut fingerprint = Fingerprint::of(&fs::metadata(&whole).unwrap());
    // As a person works it out.
    let sum = Command::new("sha256sum").arg(&whole).output().unwrap();
    fingerprint.sha256 = String::from_utf8_lossy(&sum.stdout)[..64].into();
    assert_eq!((record.appimage, record.fingerprint), (whole, fingerprint));
    assert_eq!(record.x86_32, cfg!(target_arch = "x86_64"));
    assert!(record.terminal);
    assert_eq!(names(&folder), ["app", "permissions.toml", "record.toml"]);
    // A folder nobody may enter, as an app may make in its home.
    let locked = folder.join("home/locked");
    fs::create_dir_all(locked.join("in")).unwrap();
    fs::set_permissions(&locked, Permissions::from_mode(0o000)).unwrap();
    // A file of the app's own goes with the rest, whatever its name.
    fs::write(folder.join("home/record.toml"), "").unwrap();
    let both = [".adding-appimage-running-1", "appimage-app-1"];
    assert_eq!(names(&apps), both);
    // A thread of its own, whose filter goes with it.
    let half = std::thread::scope(|s| {
        let half = s.spawn(|| {
            let mut f = ScmpFilterContext::new(ScmpAction::Allow).unwrap();
            let busy = ScmpAction::Errno(libc::EBUSY);
            // How each processor's C library removes a folder.
            let (name, flags) = match cfg!(target_arch = "x86_64") {
                true => ("rmdir", None),
                false => ("unlinkat", Some(libc::AT_REMOVEDIR as u64)),
            };
            let flags = flags.map(|f| ScmpArgCompare::new(2, ScmpCompareOp::MaskedEqual(f), f));
            let call = ScmpSyscall::from_name(name).unwrap();
            f.add_rule_conditional(busy, call, flags.as_slice())
                .unwrap();
            f.load().unwrap();
            intake::remove(host.home(), added.id.as_str())
        });
        half.join().unwrap()
    });
    assert!(half.is_err());
    assert_eq!(names(&folder), ["app", "home", "record.toml"]);
    intake::remove(host.home(), added.id.as_str()).unwrap();
    assert_eq!(names(&apps), [".adding-appimage-running-1"]);
    assert!(intake::remove(host.home(), added.id.as_str()).is_err());
}

// The unpack box writes nothing but its output folder: its root, /dev, its
// folders in memory, its runtime folder and the AppImage's copy, which it
// reads, are read-only, Landlock refuses what the box leaves writable
// elsewhere, as /dev/null, and the home is not there. Its one process runs
// under its limits with no core file, the unpack box's filter, which
// refuses a second process, and two memory pools, in its output folder,
// which is also its folder for temporary files, and the helper reports.
#[test]
fn the_unpack_box_writes_its_output_folder_alone() {
    let (root, host) = host("box");
    let image = squashfs(&root, &[("f", b"x".to_vec())]);
    let out = root.join("out");
    fs::create_dir(&out).unwrap();
    // The test's own core limit at its most, so that the box alone sets 0.
    let mut core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit read and set this process's own limit.
    unsafe {
        libc::getrlimit(libc::RLIMIT_CORE, &mut core);
        core.rlim_cur = core.rlim_max;
        libc::setrlimit(libc::RLIMIT_CORE, &core);
    }
    let limits = Limits {
        memory: 1 << 30,
        file_size: 1 << 20,
        room: u64::MAX,
        until: Instant::now(),
    };
    let says = r#"for p in /made /dev/made /dev/shm/made /tmp/made /var/tmp/made "$XDG_RUNTIME_DIR/made" "$1" /dev/null "$2/made"; do if printf x 2>"$2/e" >> "$p"; then echo "writes: $p"; else while IFS= read -r l; do echo "${l##*: }: $p"; done < "$2/e"; fi; done
[ -e "$HOME" ] || echo "no home"; IFS= read -r l < "$1"; case $l in hsqs*) echo "reads the image";; esac
while read -r a b c d e f; do case "$b $c" in "file size"|"address space") echo "$b $c: $d";; "core file") echo "core file size: $e";; esac; done < /proc/self/limits
while read -r k v; do case $k in Seccomp:|Seccomp_filters:) echo "$k $v";; esac; done < /proc/self/status
echo "pools: $MALLOC_ARENA_MAX, in $PWD, $TMPDIR"; /bin/true && echo "forks""#;
    let shell = ["/bin/sh", "-c", says, "sh", IMAGE, OUT];
    let made = intake::unpack_box(
        &host,
        INSIDE.as_ref(),
        &image,
        &out,
        &limits,
        &shell,
        Tool::Unsquashfs,
    );
    let (mut command, mut report, _) = made.unwrap();
    let said = command.output().unwrap();
    drop(command);
    let mut reported = String::new();
    report.read_to_string(&mut reported).unwrap();
    // SAFETY: getuid only reads this process's id.
    let uid = unsafe { libc::getuid() };
    let run = format!("/run/user/{uid}");
    let ro = ["", "/dev", "/dev/shm", "/tmp", "/var/tmp", &run];
    let ro: String = ro
        .iter()
        .map(|p| format!("Read-only file system: {p}/made\n"))
        .collect();
    let want = format!(
        "{ro}Read-only file system: {IMAGE}\nPermission denied: /dev/null\nwrites: {OUT}/made\n\
         no home\nreads the image\nfile size: 1048576\ncore file size: 0\n\
         address space: 1073741824\nSeccomp: 2\nSeccomp_filters: 1\npools: 2, in {OUT}, {OUT}\n"
    );
    assert_eq!(String::from_utf8_lossy(&said.stdout), want, "{said:?}");
    assert!(
        String::from_utf8_lossy(&said.stderr).contains("fork"),
        "{said:?}"
    );
    assert!(!reported.is_empty(), "the helper reports its layers");
    assert_eq!(fs::read(out.join("made")).unwrap(), b"x");
}

// unsquashfs unpacks within the limits it is given, and an unpacking that
// passes one stops at it: a file larger than the file-size limit, and the
// time limit reached, which is 10 minutes for the largest image.
#[test]
fn an_unpacking_stops_at_its_limits() {
    let most = Instant::now() + Duration::from_secs(660);
    assert!(Limits::for_image(u64::MAX).until < most);
    let (root, host) = host("limits");
    let image = squashfs(&root, &[("big", vec![b'x'; 2 << 20])]);
    let unpack = |name: &str, file_size, seconds| {
        let out = root.join(name);
        fs::create_dir(&out).unwrap();
        let until = Instant::now() + Duration::from_secs(seconds);
        let limits = Limits {
            memory: 4 << 30,
            file_size,
            room: u64::MAX,
            until,
        };
        intake::unpack(
            &host,
            INSIDE.as_ref(),
            &image,
            Tool::Unsquashfs,
            0,
            &out,
            &limits,
        )
    };
    unpack("whole", 4 << 20, 60).unwrap();
    assert_eq!(
        fs::metadata(root.join("whole/app/big")).unwrap().len(),
        2 << 20
    );
    for (name, file_size, seconds) in [("big", 1 << 20, 60), ("late", 4 << 20, 0)] {
        match unpack(name, file_size, seconds) {
            Err(Error::Declined { answer, .. }) => assert_eq!(answer, "stopped at a limit"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

// An old type 1 AppImage, an ISO 9660 image whose unused system area holds
// its starter, unpacks with bsdtar, which reads the system area as zeros:
// with the starter's ELF header there, libarchive 3.8.11 takes the image
// for a self-extracting 7-Zip archive. A link in it that leads out of the
// app is cleaned away. Its header states its size too, so zeros after it
// count for nothing. The add says that game controllers have no effect
// yet. An image of which bsdtar finds nothing, here one whose volume
// descriptor has no version, which libarchive then reads as an empty tar
// archive, is damaged.
#[test]
fn a_type_1_appimage_unpacks_with_bsdtar() {
    let (root, host) = host("type-1");
    let dir = root.join("appdir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("AppRun"), "#!/bin/sh\n").unwrap();
    symlink("../..", dir.join("out")).unwrap();
    let iso = root.join("image.iso");
    let mut made = Command::new("bsdtar");
    made.args(["--format", "iso9660", "-cf"]).arg(&iso);
    let made = made.arg("-C").arg(&dir).arg(".").output().unwrap();
    assert!(made.status.success(), "{made:?}");
    let mut image = fs::read(&iso).unwrap();
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    image[..128].copy_from_slice(&starter(machine));
    image[10] = 1;
    let end = image.len() as u64;
    image.extend([0; 4096]);
    let (old, unread) = (root.join("Old-1.AppImage"), root.join("Unread.AppImage"));
    fs::write(&old, &image).unwrap();
    let (_, _, size) = intake::image(&File::open(&old).unwrap(), &old).unwrap();
    assert!(size <= end, "{size} of {end}");
    image[0x8006] = 0;
    fs::write(&unread, &image).unwrap();
    let permissions = root.join("permissions.toml");
    let pads = "format = 1\ndevices = { game_controllers = true }\n";
    fs::write(&permissions, pads).unwrap();
    let asked = || Asked::read(&host, &permissions).unwrap();
    let added = intake::add(&host, INSIDE.as_ref(), &old, asked(), false).unwrap();
    let why = "SAM gives no app the game controllers yet, so game_controllers = true has no effect";
    assert_eq!(added.tell, [why]);
    assert_eq!(added.by.name(), "bsdtar");
    assert_eq!(fs::read(added.copy.join("AppRun")).unwrap(), b"#!/bin/sh\n");
    assert!(fs::symlink_metadata(added.copy.join("out")).is_err());
    match intake::add(&host, INSIDE.as_ref(), &unread, asked(), false) {
        Err(Error::Declined { answer, .. }) => assert_eq!(answer, "damaged"),
        other => panic!("{other:?}"),
    }
}

// The cleaning pass gives each folder mode 0755 and each file 0755 or 0644,
// so no setuid, setgid or sticky bit and nothing writable for others
// stays; it removes a pipe and a socket, and each link that leads out of
// the app or round in a loop, also through a link and through a folder the
// image locked, and keeps each link that stays inside the app or leads to
// an absolute path, which only a box gives a meaning; it stops past
// its time limit, the disk's room, and the number of names SAM allows.
#[test]
fn the_cleaning_pass_keeps_no_special_bit_or_link_out() {
    let (root, _) = host("clean");
    let top = root.join("app");
    for d in ["a", "locked", "open"] {
        fs::create_dir_all(top.join(d)).unwrap();
    }
    for (f, mode) in [("run", 0o6777), ("data", 0o666), ("open/note", 0o1600)] {
        fs::write(top.join(f), "x").unwrap();
        fs::set_permissions(top.join(f), Permissions::from_mode(mode)).unwrap();
    }
    let links = [
        ("a/up", ".."),
        ("start", "a/up/run"),
        ("abs", "/usr"),
        ("through-abs", "abs/../.."),
        ("missing", "a/none"),
        ("esc", "a/up/.."),
        ("a/deep", "../a/up/a/up/.."),
        ("a/again", "up/start"),
        ("self", "self"),
        ("round", "a/../round"),
        ("locked/l", "../open/u/.."),
        ("open/u", ".."),
    ];
    for (l, to) in links {
        symlink(to, top.join(l)).unwrap();
    }
    let pipe = std::ffi::CString::new(top.join("pipe").into_os_string().into_vec()).unwrap();
    // SAFETY: mkfifo reads the C string, which lives until it returns.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o644) }, 0);
    drop(UnixListener::bind(top.join("socket")).unwrap());
    fs::set_permissions(top.join("open"), Permissions::from_mode(0o1777)).unwrap();
    fs::set_permissions(top.join("locked"), Permissions::from_mode(0o000)).unwrap();
    // It stops past its time limit, also among folders with nothing else;
    // where the disk has room for 1 MiB and an empty file has 2 reserved; and
    // at too many names in a folder as it reads them, before it looks at a
    // file: two of these pass 8 GiB, without data.
    let script = "mkdir -p late/a/a full many; fallocate -n -l 2M full/empty
        cd many; seq 200000 | xargs truncate -s 5G";
    let mut made = Command::new("sh");
    made.args(["-ec", script]).current_dir(&root);
    assert!(made.status().unwrap().success());
    let now = Instant::now();
    let later = now + Duration::from_secs(60);
    for (name, until, room, words) in [
        ("late", now, u64::MAX, "its time limit"),
        ("full", later, 1 << 20, "would stay free"),
        ("many", later, u64::MAX, "more than 200000 files"),
    ] {
        let e = intake::clean(&root.join(name), until, room).unwrap_err();
        assert!(e.to_string().contains(words), "{name}: {e}");
    }
    intake::clean(&top, later, u64::MAX).unwrap();
    let mut seen = Vec::new();
    let mut todo = vec![top.clone()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            let name = p.strip_prefix(&top).unwrap().display().to_string();
            match fs::read_link(&p) {
                Ok(to) => seen.push(format!("{name} -> {}", to.display())),
                Err(_) => seen.push(format!("{name} {:o}", m.mode() & 0o7777)),
            }
            if m.is_dir() {
                todo.push(p);
            }
        }
    }
    seen.sort();
    let want = "a 755,a/again -> up/start,a/up -> ..,abs -> /usr,data 644,locked 755,\
                missing -> a/none,open 755,open/note 644,open/u -> ..,run 755,start -> a/up/run,\
                through-abs -> abs/../..";
    assert_eq!(seen.join(","), want);
}
