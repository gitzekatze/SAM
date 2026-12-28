#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// Starting an app SAM added, in its box: its start program runs with the
// app's variables and arguments, in its home, which it may write, with the
// calls of 32-bit x86 only for an app whose record says its start program
// is a 32-bit x86 program, and reads the AppImage file APPIMAGE names; a
// terminal program that a signal ends did not succeed, and one that ends
// by itself with an error code did; the start's folder in the runtime
// folder goes with the start, with all in it and no link in it followed; a
// link in the place of the app's home, of its files, of the folder of its
// starts or of a folder that the box shows in the home, and an AppImage that
// holds something else since it was unpacked, stop the start, as does, also
// after the person's yes, a record changed to name what is no AppImage; a link
// in the place of the app's folder does not, nor an AppImage that is gone, nor
// one that holds the same as another file or with another device number in the
// record, which then gets its numbers. The app's lock
// keeps a start and a remove apart, in either order, a running start holds
// it until it ends, so a second start that finds other settings starts
// nothing, and the remove takes the app and its folder of starts once it is
// free, and leaves the app where that folder cannot go. A box with a mount
// that a folder swapped for a link moved never runs, and neither does an app
// whose start SAM is asked to close before. SAM tells the person where the
// kernel lacks Landlock. These tests run Bubblewrap, so they run in CI only,
// never on a desktop. One test alone, so no other thread of this test
// program holds a program it writes open while a box starts it (ETXTBSY).

mod common;

use common::EXIT_32;
use sam::boxes::Bubblewrap;
use sam::places::Host;
use sam::record::{AppId, Fingerprint, Record};
use sam::run::{self, Start};
use std::ffi::{OsStr, OsString};
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// Two apps written as SAM stores them, each with its record: "app-64",
// whose start program is a script that tells what it was given and then
// runs the 32-bit program (on x86_64), and "app-32", whose start program is
// the 32-bit program itself.
#[test]
fn a_start_goes_through_no_link_in_the_apps_folder_with_32_bit_calls_only_for_a_32_bit_app() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("run");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let (home, runtime) = (root.join("home"), root.join("run"));
    let var = |n: &str| match n {
        "HOME" => Some(home.clone().into()),
        "XDG_RUNTIME_DIR" => Some(runtime.clone().into()),
        _ => None,
    };
    let host = Host::new(var).unwrap();
    let appimage = root.join("App.AppImage");
    fs::write(&appimage, common::appimage("an AppImage")).unwrap();
    // The numbers of `file`, and the content SAM unpacked, that of "an
    // AppImage", worked out apart from SAM. The record holds another device
    // number, as after a restart on btrfs.
    let unpacked = "b21a30b1b86b4b380ef784e08cdd6b1265a77c6ea8e82205e1eaba88f2f1c164";
    let numbers = |file: &Path| Fingerprint {
        sha256: unpacked.into(),
        ..Fingerprint::of(&fs::metadata(file).unwrap())
    };
    let mut fingerprint = numbers(&appimage);
    fingerprint.device += 1;
    let x86 = cfg!(target_arch = "x86_64");
    let hex = |i| u8::from_str_radix(&EXIT_32[i..i + 2], 16).unwrap();
    let elf: Vec<u8> = (0..EXIT_32.len()).step_by(2).map(hex).collect();
    // It reads no pipe, which would wait for a writer.
    let script =
        "#!/bin/sh\nholds=$([ -p \"$APPIMAGE\" ] || tail -c 11 \"$APPIMAGE\")\n\
                  printf '%s\\n' \"$APPDIR\" \"$ARGV0\" \"$APPIMAGE\" \"$holds\" \"$PWD\" \"$@\" \
                  > \"$HOME/said\"\n\
                  [ \"$1\" = wait ] && { printf '' > \"$HOME/waiting\"; i=0; while [ ! -e \"$HOME/go\" ] \
                  && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done; }\n\
                  [ -e /opt/app/exit-32 ] && exec /opt/app/exit-32\nexit 5\n";
    let apps = home.join(".local/share/sam-jail/apps");
    for (name, x86_32, apprun) in [("app-64", false, script.as_bytes()), ("app-32", true, &elf)] {
        let folder = apps.join(name);
        fs::create_dir_all(folder.join("app")).unwrap();
        let files = [("AppRun", apprun), ("exit-32", &elf)];
        for (file, bytes) in files.iter().take(1 + usize::from(x86)) {
            fs::write(folder.join("app").join(file), bytes).unwrap();
            let mode = Permissions::from_mode(0o755);
            fs::set_permissions(folder.join("app").join(file), mode).unwrap();
        }
        let permissions = "format = 1\n";
        fs::write(folder.join("permissions.toml"), permissions).unwrap();
        let (id, appimage) = (AppId::new(name).unwrap(), appimage.clone());
        let record = Record {
            id,
            appimage,
            fingerprint: fingerprint.clone(),
            x86_32,
            terminal: true,
            own_names: Default::default(),
            granted: Default::default(),
            name: Default::default(),
            adding: false,
        };
        record.write(&folder, permissions).unwrap();
    }
    let inside = Path::new(env!("CARGO_BIN_EXE_sam-jail-inside"));
    let args: [OsString; 2] = ["a b".into(), "c".into()];
    let bwrap = Bubblewrap::find().unwrap();
    let told = Mutex::new(String::new());
    let begin = |bwrap: &Bubblewrap, id: &str, args: &[OsString]| {
        let (opened, to_errors) = (&[], false);
        let app = Start {
            id,
            opened,
            args,
            to_errors,
            portal: |_, _| Ok(()),
            lost: &|_| (),
        };
        let mut tell = |line: &str| told.lock().unwrap().push_str(line);
        run::start(
            &host,
            bwrap,
            inside,
            &app,
            &Default::default(),
            &mut tell,
            &[],
        )
    };
    let start = |name: &str| begin(&bwrap, name, &args);
    let refused = if x86 { 128 + libc::SIGSEGV } else { 5 };
    // What a relay that could not start leaves in the start's folder.
    let starts = runtime.join("sam-jail/app-64");
    let left = starts.join(std::process::id().to_string()).join("sound");
    fs::create_dir_all(&left).unwrap();
    symlink(&apps, left.join("link")).unwrap();
    let ended = start("app-64").unwrap();
    assert_eq!((ended.code, ended.success), (refused, !x86));
    assert!(ended.layers.unwrap().starts_with("landlock full"));
    if x86 {
        assert_eq!(start("app-32").unwrap().code, 0);
    }
    let said = fs::read_to_string(apps.join("app-64/home/said")).unwrap();
    let (shown, at) = (appimage.display(), home.display());
    let want = format!("/opt/app\nApp.AppImage\n{shown}\nan AppImage\n{at}\na b\nc\n");
    assert_eq!(said, want);
    assert_eq!(fs::read_dir(&starts).unwrap().count(), 0);
    // The person may keep the app's folder elsewhere, through a link in its
    // place. A start goes through none in the place of the app's home, of its
    // files, of the folder of its starts or of .cache, which the first start
    // made, as every start does.
    let kept = root.join("kept");
    for (at, why) in [
        ("app-64", "started"),
        ("app-64/home", "Too many"),
        ("app-64/app", "Too many"),
        (starts.to_str().unwrap(), "Too many"),
        ("app-64/home/.cache", "no plain folder"),
    ] {
        let link = apps.join(at);
        fs::rename(&link, &kept).unwrap();
        symlink(&kept, &link).unwrap();
        let ended = start("app-64").map_or_else(|e| e.to_string(), |_| "started".into());
        assert!(ended.contains(why), "{at}: {ended}");
        fs::remove_file(&link).unwrap();
        fs::rename(&kept, &link).unwrap();
    }
    // A copy that a link leads to since starts too, and the record gets its
    // numbers.
    let id = AppId::new("app-64").unwrap();
    let copy = root.join("copy");
    fs::copy(&appimage, &copy).unwrap();
    fs::remove_file(&appimage).unwrap();
    symlink(&copy, &appimage).unwrap();
    assert_eq!(start("app-64").unwrap().code, refused);
    let stored = Record::read(&home, &id).unwrap();
    assert_eq!(stored.fingerprint, numbers(&copy));
    // Something else of the same size in that very file, with the time of its
    // last change to the content set back, and the same where the record's
    // device number alone differs, as if the link led to another drive.
    let changed = || {
        let why = start("app-64").unwrap_err().to_string();
        assert!(why.contains("changed since SAM unpacked it"), "{why}");
    };
    let file = fs::File::open(&copy).unwrap();
    let time = file.metadata().unwrap().modified().unwrap();
    fs::write(&copy, common::appimage("no AppImage")).unwrap();
    file.set_modified(time).unwrap();
    changed();
    let mut other = numbers(&copy);
    other.device = 0;
    Record::update(&home, &id, |r| r.fingerprint = other).unwrap();
    changed();
    fs::write(&appimage, common::appimage("another program")).unwrap();
    changed();
    // The record changed outside SAM to name something else, with the numbers
    // that fit it and a file's checksum, and the person's yes to that: only an
    // AppImage starts, which differs from the key in its first bytes alone.
    let named = ["folder", "pipe", "key", "Other.AppImage"].map(|n| root.join(n));
    let [folder, pipe, key, image] = &named;
    fs::create_dir(folder).unwrap();
    assert!(Command::new("mkfifo").arg(pipe).status().unwrap().success());
    fs::write(key, "a secret").unwrap();
    fs::write(image, common::appimage("a secret")).unwrap();
    let hows = named.map(|appimage| {
        let sum = appimage.is_file().then(|| run::sha256(&appimage, 999));
        let sha256 = sum.map_or(String::new(), |s| s.unwrap());
        let fingerprint = Fingerprint {
            sha256,
            ..numbers(&appimage)
        };
        let changed = Record {
            appimage,
            fingerprint,
            ..stored.clone()
        };
        // Sealed with other permissions than those there.
        changed.write(&id.folder(&home), "").unwrap();
        let review = start("app-64").unwrap_err().to_string();
        assert!(review.contains("were changed outside SAM"), "{review}");
        run::review(&host, "app-64", |_, _, _| Ok(())).unwrap();
        let how = start("app-64").map_or_else(|e| e.to_string(), |_| "started".into());
        how.split(',').next().unwrap().to_owned()
    });
    let no = "SAM did not start app-64: its AppImage changed since SAM unpacked it";
    assert_eq!(hows, [no, no, no, "started"]);
    stored.write(&id.folder(&home), "format = 1\n").unwrap();
    fs::remove_file(&appimage).unwrap();
    assert_eq!(start("app-64").unwrap().code, refused);
    // A start holds the app's lock until it ends: a remove while its app
    // waits is refused, and with its settings changed outside SAM a second
    // start too; the app, told to go on, ends as it does.
    let (waiting, wait) = (apps.join("app-64/home/waiting"), ["wait".into()]);
    let (busy, second, ended) = std::thread::scope(|s| {
        let running = s.spawn(|| begin(&bwrap, "app-64", &wait));
        let until = Instant::now() + Duration::from_secs(120);
        while !waiting.exists() && !running.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        let busy = run::remove(&home, &home, &runtime, "app-64").map_err(|e| e.to_string());
        let settings = apps.join("app-64/permissions.toml");
        fs::write(&settings, "format = 1 # changed\n").unwrap();
        let second = start("app-64").map_err(|e| e.to_string());
        fs::write(&settings, "format = 1\n").unwrap();
        let _ = fs::write(apps.join("app-64/home/go"), "");
        (busy, second, running.join().unwrap())
    });
    let running = "app-64 is running (maybe only in the system tray)";
    assert!(
        busy.as_ref().is_err_and(|e| e.contains(running)),
        "{busy:?}"
    );
    let second = second.unwrap_err();
    assert!(second.contains("were changed outside SAM"), "{second}");
    assert_eq!(ended.unwrap().code, refused);
    let removing = fs::File::open(runtime.join("sam-jail/.app-64.lock")).unwrap();
    removing.lock().unwrap();
    let busy = start("app-64").unwrap_err().to_string();
    assert!(busy.contains("app-64 is being changed, removed"), "{busy}");
    drop(removing);
    // A folder granted read-write, which the box shows in the home. A
    // running copy of the app swaps the folder on its way in the app's home
    // for a link to /run while Bubblewrap builds the box (here a stand-in of
    // Bubblewrap does, right before it): the grant lands over SAM's helper,
    // with a helper of its own. SAM finds it in the box's mount table, or
    // first SAM's helper's mount that it hides, and ends the box before
    // anything in it runs.
    let grant = |place: &Path| {
        let grant = format!("path = {place:?}, access = 'read-write'");
        let grant = format!("format = 1\nfiles = {{ extra_folders = [{{ {grant} }}] }}\n");
        fs::write(apps.join("app-64/permissions.toml"), grant).unwrap();
        run::review(&host, "app-64", |_, _, _| Ok(())).unwrap();
    };
    // A shell writes each stand-in, with the files given, so no descriptor
    // of this test's process holds one open for writing when it starts
    // (ETXTBSY). Each runs its lines on Bubblewrap's arguments `a` first.
    let stand_in = |name: &str, lines: &str, also: &[(&str, &Path)]| {
        let bwrap = bwrap.path();
        let script = format!("#!/bin/bash\na=(\"$@\")\n{lines}\nexec {bwrap:?} \"${{a[@]}}\"\n");
        let at = root.join(name);
        let each = r#"while [ "$#" -gt 1 ]; do printf '%s' "$1" > "$2" && chmod +x "$2" || exit 1; shift 2; done"#;
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", each, "sh", &script]).arg(&at);
        for (text, file) in also {
            shell.arg(text).arg(file);
        }
        assert!(shell.status().unwrap().success());
        Bubblewrap::at(&at).unwrap()
    };
    // A start through `bwrap` must stop at the box check, at the place `at`.
    let stops = |bwrap: &Bubblewrap, at: String| {
        let ended = begin(bwrap, "app-64", &args);
        let stopped = ended.unwrap_err().to_string();
        let at = format!("the mounts SAM asked for at {at}");
        assert!(stopped.contains(&at), "{stopped}");
    };
    let planted = home.join("x/sam");
    fs::create_dir_all(&planted).unwrap();
    grant(&planted);
    // A record of a SAM that did not keep yet where a granted folder leads.
    let (kept, _, text) = Record::kept(&home, &id, true).unwrap();
    let granted = Vec::new();
    let old = Record { granted, ..kept };
    old.write(&id.folder(&home), &text).unwrap();
    let unknown = start("app-64").unwrap_err().to_string();
    let not_yet = "SAM has not yet remembered where the extra folder ";
    assert!(unknown.contains(not_yet), "{unknown}");
    // A link pointed from one folder to another, whose names in an old
    // encoding are no UTF-8 and equally long, so they differ in no letter.
    let (link, at) = (planted.join("old"), |name| {
        planted.join(OsStr::from_bytes(name))
    });
    let (was, now) = (at(b"\xc4\xee\xec"), at(b"\xcc\xe8\xf0"));
    fs::create_dir(&now).unwrap();
    symlink(&was, &link).unwrap();
    grant(&link);
    fs::remove_file(&link).unwrap();
    symlink(&now, &link).unwrap();
    let moved = start("app-64").unwrap_err().to_string();
    let to = r"\\xCC\\xE8\\xF0";
    assert!(
        moved.contains("now leads to") && moved.contains(to),
        "{moved}"
    );
    grant(&planted);
    assert_eq!(start("app-64").unwrap().code, refused);
    let x = apps.join("app-64/home/x");
    let swap = format!("[ \"$1\" = --version ] || {{ /bin/rm -r {x:?}; /bin/ln -s /run {x:?}; }}");
    let helper = "#!/bin/sh\necho planted > /run/sam/planted\n";
    let swapped = stand_in(
        "bwrap",
        &swap,
        &[(helper, &planted.join("sam-jail-inside"))],
    );
    stops(&swapped, "\"/run/sam".into());
    assert!(!planted.join("planted").exists());
    // ~/bin granted read-write is shown read-only (rule 4). A stand-in of
    // Bubblewrap that binds it writable, as a running copy of the app could
    // make Bubblewrap do by swapping a folder for a link right after the
    // bind, before Bubblewrap makes it read-only by its path, and one that
    // binds it elsewhere, in /dev: SAM finds each in the box's mount table.
    let bin = home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    grant(&bin);
    let rewrite = |name, change: &str| {
        let each = format!(
            "[ \"${{a[i]}}\" = --ro-bind-fd ] && [ \"${{a[i+2]}}\" = {bin:?} ] && {change}"
        );
        stand_in(
            name,
            &format!("for i in \"${{!a[@]}}\"; do {each}; done"),
            &[],
        )
    };
    stops(&rewrite("bwrap-rw", "a[i]=--bind-fd"), format!("{bin:?}"));
    stops(&rewrite("bwrap-dev", "a[i+2]=/dev/bin"), format!("{bin:?}"));
    // On a kernel without Landlock, as a program in the helper's place
    // reports it here, SAM tells the person what is lost, and nothing where
    // all of it holds, as in every start above.
    let none = r#"for i in "${!a[@]}"; do [ "${a[i]}" = --report ] && a=("${a[@]:0:i-1}" /bin/sh -c "echo landlock none > /proc/self/fd/${a[i+1]}"); done"#;
    assert!(begin(&stand_in("bwrap-none", none, &[]), "app-64", &args).is_ok());
    let told = told.lock().unwrap().clone();
    assert!(told.starts_with("this kernel lacks Landlock"), "{told}");
    // SAM asked to close while Bubblewrap builds the box, here by a stand-in
    // of it, as its terminal closes: the app never runs, and SAM, still
    // asked, starts no Bubblewrap again, which would leave what the app
    // leaves. A SIGHUP that was ignored before, as by nohup, stays so.
    // SAFETY: signal sets what this test does on one signal.
    let hangup = |how| unsafe { libc::signal(libc::SIGHUP, how) };
    hangup(libc::SIG_IGN);
    run::closes(&[libc::SIGHUP]);
    assert_eq!(hangup(libc::SIG_DFL), libc::SIG_IGN);
    run::closes(&[libc::SIGHUP]);
    let ran = apps.join("app-64/home/said");
    fs::remove_file(&ran).unwrap();
    let asks = format!(
        "[ \"$1\" = --version ] || {{ /bin/mkdir {ran:?}.1 || /bin/touch {ran:?}; kill -HUP $PPID; }}"
    );
    let asks = stand_in("bwrap-asks", &asks, &[]);
    for _ in 0..2 {
        let ended = begin(&asks, "app-64", &args).unwrap();
        let how = (ended.code, ended.success, &ended.summary[..]);
        assert_eq!(how, (143, false, "closed by SAM"));
    }
    assert!(!ran.exists());
    // A link in the place of the folder of starts stops the remove before
    // the app goes, so that it can be asked for again.
    fs::remove_dir(&starts).unwrap();
    symlink(&root, &starts).unwrap();
    run::remove(&home, &home, &runtime, "app-64").unwrap_err();
    fs::remove_file(&starts).unwrap();
    run::remove(&home, &home, &runtime, "app-64").unwrap();
    assert!(!apps.join("app-64").exists() && !starts.exists());
}
