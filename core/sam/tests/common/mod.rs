#![allow(dead_code)] // no test uses all of it

// What the core's tests share: SAM's helper, a fresh folder of a test's own
// with the host for it, an app there, the parts of an AppImage, the scripts
// of a file of rows, each run in a home of its own, and starts of an app with
// a second box beside it. A file of tests that has this module does not start
// beside a desktop (desktop.rs), so each that starts a program has it.

#[path = "../../../tests/desktop.rs"]
mod desktop;

use sam::boxes::Bubblewrap;
use sam::intake::{self, Added, Asked};
use sam::permissions::Permissions;
use sam::places::{judge, Host};
use sam::record::{AppId, Fingerprint, Record};
use sam::run::{start, Start};
use sam::Error;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const INSIDE: &str = env!("CARGO_BIN_EXE_sam-jail-inside");

// A 32-bit x86 program of its own, with no loader: it ends with 0 by the
// 32-bit call exit, and where the filter refuses that call, it reaches an
// instruction only the kernel may run, which ends it with SIGSEGV.
pub const EXIT_32: &str = "7f454c46010101000000000000000000020003000100000054800408340000000000000000000000340020000100000000000000010000000000000000800408008004085e0000005e0000000500000000100000b80100000031dbcd80f4";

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
    let host = host_in(&root);
    (root, host)
}

// The host for the home and the runtime folder in `root`, as they are now.
fn host_in(root: &Path) -> Host {
    let var = |n: &str| match n {
        "HOME" => Some(root.join("home").into()),
        "XDG_RUNTIME_DIR" => Some(root.join("run").into()),
        _ => None,
    };
    Host::new(var).unwrap()
}

// Adds the AppImage `path` on `host` with `asked`, and with the person's yes
// to let it unpack itself or not (`itself`).
pub fn add(host: &Host, path: &Path, asked: Asked, itself: bool) -> Result<Added, Error> {
    let prepared = intake::prepare(host, INSIDE.as_ref(), path, None, itself)?;
    intake::store(prepared, None, asked)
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
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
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

// What SAM takes for an AppImage by its first bytes, as a start does: one for
// no processor in particular, whose DwarFS image holds `text` alone.
pub fn appimage(text: &str) -> Vec<u8> {
    [&starter(0)[..], b"DWARFS", text.as_bytes()].concat()
}

// The socket of an X11 display that never answers. It lies in the computer's
// own folder, as SAM looks for it nowhere else, and goes when this is dropped.
pub struct XServer(PathBuf, UnixListener);

impl Drop for XServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// Stands in for the display `:number`. It replaces a socket that a killed test
// left, but never one of a display that runs.
pub fn x_server(number: u8) -> XServer {
    let at = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    assert!(UnixStream::connect(&at).is_err(), "{at:?} is in use");
    let _ = fs::remove_file(&at);
    let socket = UnixListener::bind(&at).unwrap();
    XServer(at, socket)
}

// The folder of the app `name` with `permissions`, a terminal program whose
// start program is the system's shell, as SAM stores one on `host`.
pub fn shell(host: &Host, name: &str, permissions: &str) -> PathBuf {
    let id = AppId::new(name).unwrap();
    let folder = id.folder(host.home());
    fs::create_dir_all(folder.join("app")).unwrap();
    symlink("/bin/sh", folder.join("app/AppRun")).unwrap();
    let record = Record {
        format: 1,
        check: String::new(),
        id,
        appimage: "/gone".into(),
        fingerprint: Fingerprint::of(&fs::metadata("/").unwrap()),
        x86_32: false,
        terminal: true,
        own_names: Default::default(),
        granted: Default::default(),
        name: Default::default(),
        adding: false,
        proposed: Default::default(),
        changed: Default::default(),
        removed: false,
    };
    fs::write(folder.join("permissions.toml"), permissions).unwrap();
    record.write(&folder, permissions).unwrap();
    folder
}

// The app tells the files it was handed, by name and with what they hold.
const APP: &str = "#!/bin/sh\necho \"$# files\"; for f; do echo \"$f\"; cat \"$f\"; done\n";

// A file of rows: shell code that runs before each script, and for each row,
// by the name of its home, the permissions file, the desktop entry in the
// AppImage, the script, and what it shows, where {root} is the folder that
// holds the homes.
#[derive(serde::Deserialize)]
struct Rows {
    tools: String,
    rows: BTreeMap<String, [String; 4]>,
}

// Runs the scripts of the file of rows `text`, for the test `name`. Each has
// a home of its own, with the row's permissions.toml and an App.AppImage that
// holds the row's entry, a picture and APP; SAM is "$0".
pub fn rows(name: &str, text: &str) {
    let (root, host) = host(name);
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0\0\0\x01\0";
    let x86 = cfg!(target_arch = "x86_64");
    let starter = starter(if x86 { 62 } else { 183 });
    let Rows { tools, rows } = toml::from_str(text).unwrap();
    let shown = rows
        .iter()
        .map(|(name, [permissions, entry, script, want])| {
            let home = root.join(name);
            let files = [
                ("app.desktop", entry.clone().into()),
                ("app.png", png.to_vec()),
                ("AppRun", APP.into()),
            ];
            let image = fs::read(squashfs(&home, &files)).unwrap();
            fs::write(home.join("App.AppImage"), [starter.clone(), image].concat()).unwrap();
            fs::write(home.join("permissions.toml"), permissions).unwrap();
            let mut shell = command("/bin/sh", &home, &host);
            shell
                .args(["-c", &(tools.clone() + script)])
                .arg(env!("CARGO_BIN_EXE_sam-jail"));
            let (shown, ended) = told(&shell.output().unwrap());
            let shown = shown.replace(root.to_str().unwrap(), "{root}");
            [name.clone(), want.clone(), shown, ended]
        });
    compare(&shown.collect::<Vec<_>>());
}

// A program in `home` with the runtime folder of `host`, and with none of the
// caller's variables but PATH: what SAM shows and refuses can hang on others,
// such as GNUPGHOME, SSH_AUTH_SOCK and DISPLAY. A test that needs one sets it.
pub fn command(program: &str, home: &Path, host: &Host) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("LANG", "C.UTF-8")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", host.runtime())
        .current_dir(home);
    command
}

// What a script showed, and how it ended with what it wrote to its errors. A
// byte that is no text stands in words in what it showed: some rows want the
// sign that SAM shows for such a byte, and the byte itself must not pass for it.
pub fn told(out: &Output) -> (String, String) {
    let mut shown = String::new();
    for part in out.stdout.utf8_chunks() {
        shown += part.valid();
        shown.extend(part.invalid().iter().map(|b| format!("<raw byte {b:02x}>")));
    }
    let errors = String::from_utf8_lossy(&out.stderr);
    (shown, format!("{}\n{errors}", out.status))
}

// Fails where a row shows something else than it should, once all have run. A
// row is its name, what it should show, what it showed, and how it ended. The
// message holds only the rows that differ, and of each text 1,500 characters at
// most, from 200 before the first that differs: a text may have 100,000 in all.
// Each line stands in quotes, in which signs that show as nothing are readable.
pub fn compare(rows: &[[String; 4]]) {
    let part = |text: &str, from: usize| {
        let part: String = text.chars().skip(from).take(1500).collect();
        let lines = part.split_inclusive('\n').map(|l| format!("    {l:?}\n"));
        lines.collect::<String>()
    };
    let differs = |[name, want, shown, ended]: &[String; 4]| {
        let both = want.chars().zip(shown.chars());
        let same = both.take_while(|(w, s)| w == s).count();
        let line = 1 + want.chars().take(same).filter(|c| *c == '\n').count();
        let from = same.saturating_sub(200);
        let [want, shown, ended] = [part(want, from), part(shown, from), part(ended, 0)];
        format!(
            "{name}, line {line}, should show\n{want}  and shows\n{shown}  and ended with\n{ended}"
        )
    };
    let wrong = rows.iter().filter(|row| row[1] != row[2]).map(differs);
    let wrong: Vec<_> = wrong.collect();
    let (some, all) = (wrong.len(), rows.len());
    assert!(
        some == 0,
        "{some} of {all} rows differ:\n{}",
        wrong.concat()
    );
}

// Starts the app "app", whose start program is the shell, with "./view" (a
// file in its home, never a program of that name on this computer) and "app"
// for its arguments, once for each `service` of the tables `text`: the
// arguments of the second box beside it, by the start's name. Its Bubblewrap
// is the program `bwrap` in the start's folder. What SAM says, how the app
// ended and what the script `after` shows is what `shown` holds. The script
// `before` makes `bwrap` and the app's files; both run in the start's folder,
// with the Bubblewrap SAM finds as "$0" and EXIT_32. That Bubblewrap is
// {bwrap} in a service's arguments, and {home} the home both boxes show.
// `permissions` may hold more of a start's permissions, by its name, with
// {home} too; SAM takes apps/of/App.AppImage there for the app's AppImage,
// where `before` made it, and an app whose start's name ends with "-32" for a
// 32-bit x86 one. What a start measured, in the file `measured`, goes to the
// test's errors, also where the test passes. A line of `shown` that begins
// with "32-bit" holds on x86_64 alone.
pub fn beside(text: &str) {
    let tables: BTreeMap<String, BTreeMap<String, String>> = toml::from_str(text).unwrap();
    let real = Bubblewrap::find().unwrap();
    let shows = |(name, service): (&String, &String)| {
        let (root, host) = host(name);
        let more = tables.get("permissions").and_then(|t| t.get(name));
        let more = more.map_or("", String::as_str);
        let more = more.replace("{home}", host.home().to_str().unwrap());
        let permissions = format!("format = 1\n{more}");
        shell(&host, "app", &permissions);
        let shell = |script: &str| {
            let out = Command::new("/bin/sh")
                .args(["-c", &tables["script"][script]])
                .arg(real.path())
                .env("EXIT_32", EXIT_32)
                .current_dir(&root)
                .output();
            told(&out.unwrap())
        };
        let (_, before) = shell("before");
        let host = host_in(&root);
        let permissions = Permissions::parse(&permissions).unwrap();
        let granted = judge(&host, &permissions, &[]).unwrap().granted();
        let image = host.home().join("apps/of/App.AppImage");
        let added = |r: &mut Record| {
            (r.x86_32, r.granted) = (name.ends_with("-32"), granted);
            if let Ok(file) = fs::metadata(&image) {
                (r.fingerprint, r.appimage) = (Fingerprint::of(&file), image);
            }
        };
        Record::update(host.home(), &AppId::new("app").unwrap(), added).unwrap();
        let bwrap = Bubblewrap::at(&root.join("bwrap")).unwrap();
        let app = Start {
            id: "app",
            opened: &[],
            args: &["./view", "app"].map(OsString::from),
            to_errors: false,
            portal: |_, _| Ok(()),
            lost: &|_| (),
        };
        let (log, mut said) = (Default::default(), String::new());
        let mut tell = |line: &str| said += line;
        let service = service.replace("{bwrap}", real.path().to_str().unwrap());
        let service = service.replace("{home}", host.home().to_str().unwrap());
        let service: Vec<_> = service.split_whitespace().map(OsString::from).collect();
        let inside = INSIDE.as_ref();
        let ended = start(&host, &bwrap, inside, &app, &log, &mut tell, &service);
        let (code, (shown, after)) = (ended.unwrap().code, shell("after"));
        let measured = fs::read(root.join("measured")).unwrap_or_default();
        io::stderr().write_all(&measured).unwrap();
        let here = |line: &&str| cfg!(target_arch = "x86_64") || !line.starts_with("32-bit");
        let want = tables["shown"][name].split_inclusive('\n').filter(here);
        let shown = format!("{said}\nended with {code}\n{shown}");
        let ended = format!("{before}{after}");
        [name.clone(), want.collect(), shown, ended]
    };
    let names = ["service", "shown"].map(|t| tables[t].keys().collect::<Vec<_>>());
    assert_eq!(names[0], names[1], "each start has what it shows");
    compare(&tables["service"].iter().map(shows).collect::<Vec<_>>());
}

// What the shell's `script` shows in the home of `host`, in a mount namespace
// of its own, where "$0" is SAM. Its output and errors are one socket, as a
// desktop hands an app of its menu the journal's.
pub fn shown(host: &Host, script: &str) -> String {
    let (here, there) = UnixStream::pair().unwrap();
    let there = OwnedFd::from(there);
    // The test's own ends of the socket close with the command.
    let mut child = command("/usr/bin/unshare", host.home(), host)
        .args(["-Urm", "/bin/sh", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sam-jail"))
        .stdin(Stdio::null())
        .stderr(there.try_clone().unwrap())
        .stdout(there)
        .spawn()
        .unwrap();
    let shown = io::read_to_string(here).unwrap();
    child.wait().unwrap();
    shown
}
