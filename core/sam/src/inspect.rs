// What an unpacked app's files tell of what it needs: which libraries its
// programs link, and a few words in its programs and start scripts.
//
// The files are the AppImage's, and any of them may be crafted against what
// reads it. So SAM never does this itself: look() runs in the unpack
// box, as SAM's helper (sam-jail-inside --look), with the unpacked app shown
// read-only, and writes what it found, Facts as JSON, into the box's output
// folder. SAM reads that answer alone (intake.rs, inspected()). A helper
// that a crafted file took over can give a false answer and no more, and an
// AppImage gets the same answer without that by its libraries' names.
//
// In the box a link that leads out of the app leads to nothing of the
// person's, so a start script is read through any link. One that leads to
// what never ends or never answers, as the box's own pipe for errors, costs
// that app alone: SAM reads a part, or ends the box after 60 s and adds the
// app without facts.
//
// The rules are today's SAM's, but for what no permission needs, and with
// two names for X11 in place of 23, as every other library that shows
// windows there loads one of the two.
//
// It reads the start scripts, then goes through the files by their paths,
// sorted, and leaves out what passes a limit, as it leaves out a file goblin
// cannot read: a program file past the first 4,000, what a file holds past
// its first 512 MiB, and what is left after 45 s. Of a larger file goblin
// reads no library's name, as the table of its sections is mostly at its end.
//
// What it did not see is missing among the facts. SAM does not go by them
// yet. The rules that will must keep each missing one on the safe side:
//
// - a card, sound, the network or a web engine not seen: the app gets less;
// - X11 not seen: the app gets no X11;
// - Wayland, the toolkit or Electron's version not seen: the app asks for
//   X11, the greater warning;
// - no display library seen at all: the app asks for the graphics cards;
// - no facts at all, as the look failed: SAM proposes nothing that a fact
//   would have given;
// - what the person is warned of is what the app gets, never what was found.

use crate::intake::HERE;
use goblin::elf::Elf;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// The name of the answer in the box's output folder.
pub const ANSWER: &str = "facts.json";

const FILES: usize = 4_000;
const LARGEST: u64 = 512 << 20;
const TIME: Duration = Duration::from_secs(45);

// The most it reads of a start script.
const SCRIPT: u64 = 256 << 10;

// What the app's files tell. An Electron app counts as using all that
// Electron brings: X11, a card, sound, the network and a web engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    // It links X11, needs it (Java) or sets itself to it.
    pub x11: bool,
    // It can show its windows on Wayland, and does not set itself to X11.
    pub wayland: bool,
    pub gpu: bool,
    pub sound: bool,
    pub network: bool,
    // A web engine, which builds a sandbox of its own.
    pub engine: bool,
    pub java: bool,
    // The toolkit that draws its windows is one SAM knows.
    pub toolkit: bool,
    pub electron: bool,
    // The first two numbers of the oldest Electron its programs name.
    pub electron_version: Option<(u32, u32)>,
    // How many program files it read, libraries among them. With some, and
    // neither X11, Wayland nor a toolkit, no display library is linked.
    pub programs: u64,
}

const X11: &[&str] = &["libX11", "libxcb"];
const WAYLAND: &[&str] = &[
    "libwayland-client.so",
    "libwayland-cursor.so",
    "libwayland-egl.so",
    "libdecor",
];
const GPU: &[&str] = &[
    "libGL.so",
    "libEGL.so",
    "libGLX.so",
    "libGLESv1",
    "libGLESv2.so",
    "libGLdispatch.so",
    "libOpenGL.so",
    "libvulkan.so",
    "libdrm.so",
    // Flutter's engine loads OpenGL while it runs.
    "libflutter_linux_gtk.so",
    "libgbm.so",
    "libnvidia",
    "libva.so",
    "libva-",
    "libvdpau.so",
];
const SOUND: &[&str] = &[
    "libasound.so",
    "libpulse.so",
    "libpulse-simple.so",
    "libpulse-mainloop",
    "libpipewire",
    "libjack.so",
    "libportaudio.so",
    "libopenal.so",
];
const NETWORK: &[&str] = &[
    "libcurl",
    "libssl.so",
    "libnss3.so",
    "libQt5Network.so",
    "libQt6Network.so",
    "libsoup",
    "libgnutls.so",
    "libnghttp2.so",
    "libwebkit",
    "libQt5WebEngine",
    "libQt6WebEngine",
];
const ENGINE: &[&str] = &[
    "libwebkit2gtk",
    "libwebkitgtk",
    "libcef",
    "libQt5WebEngineCore",
    "libQt6WebEngineCore",
];

// The toolkits SAM knows, and whether each shows windows on Wayland by
// itself.
const TOOLKITS: &[(&str, bool)] = &[
    ("libQt5Core.so", false),
    ("libQt6Core.so", true),
    ("libgtk-4.so", true),
    ("libgtk-3.so", true),
    ("libgtk-x11-2.0.so", false),
    ("libSDL2-2.0.so", false),
    ("libSDL3.so", false),
    ("libjvm.so", false),
    ("libwx_", false),
    ("libfltk", false),
];

// Files that only an app built on Electron or Chromium brings.
const ELECTRON: [&str; 4] = [
    "chrome-sandbox",
    "app.asar",
    "libffmpeg.so",
    "v8_context_snapshot.bin",
];

// Graphics libraries that a program names to load them while it runs.
const LOADED: [&str; 4] = ["libEGL.so", "libGL.so", "libGLX.so", "libvulkan.so"];

// The variables that choose a toolkit's display, and their values for X11.
const DISPLAYS: [(&str, &str); 3] = [
    ("GDK_BACKEND", "x11"),
    ("QT_QPA_PLATFORM", "xcb"),
    ("SDL_VIDEODRIVER", "x11"),
];

// The helper's work in the box: what the files of the app `app` tell,
// written into the folder `out`.
pub fn look(app: &Path, out: &Path) -> io::Result<()> {
    fs::write(out.join(ANSWER), serde_json::to_vec(&facts(app))?)
}

fn facts(app: &Path) -> Facts {
    let until = Instant::now() + TIME;
    let files = files(app);
    let named: BTreeSet<String> = files.iter().map(|f| name(f)).collect();
    let mut facts = Facts {
        electron: ELECTRON.iter().any(|f| named.contains(*f)),
        java: named.contains("libjvm.so"),
        ..Facts::default()
    };
    let scripts_x11 = scripts_set_x11(app, until);
    let (mut needed, mut plugin, mut sets_x11) = (BTreeSet::new(), false, false);
    // What a link leads to in the app is a file of its own.
    let programs = files
        .iter()
        .take_while(|_| Instant::now() < until)
        .filter(|f| !f.is_symlink() && start(f, 4) == b"\x7fELF");
    for file in programs.take(FILES) {
        let (name, data) = (name(file), start(file, LARGEST));
        if let Ok(elf) = Elf::parse(&data) {
            facts.programs += 1;
            let names = elf.libraries.iter();
            let names = names.map(|n| n.rsplit('/').next().unwrap_or(n));
            let names: Vec<&str> = names.collect();
            // One built for another C library (musl) or processor is a spare
            // that never runs here.
            let musl = |n: &&str| n.starts_with("libc.musl") || n.starts_with("ld-musl");
            if HERE.contains(&elf.header.e_machine) && !names.iter().any(musl) {
                needed.extend(names.iter().map(|n| (*n).to_owned()));
            }
            // One of Qt's plugins for Wayland, which loads where Qt's library
            // for it is in the app too.
            let client = |n: &&&str| n.starts_with("libQt") && n.contains("WaylandClient");
            plugin |= name.starts_with("libqwayland")
                && names.iter().filter(client).all(|n| named.contains(*n));
        }
        // A library often names every display and card there is.
        if name.contains(".so") || name.ends_with(".node") {
            continue;
        }
        let words = |word: &str| memmem::find(&data, word.as_bytes()).is_some();
        facts.gpu = facts.gpu || LOADED.into_iter().any(words);
        sets_x11 = sets_x11 || sets_qt(&data);
        if facts.electron {
            let versions = [facts.electron_version, electron_version(&data)];
            facts.electron_version = versions.into_iter().flatten().min();
        }
    }
    let bundled = || named.iter().filter(|n| n.contains(".so"));
    let all = || needed.iter().chain(bundled());
    let any = |list: &[&str]| all().any(|n| list.iter().any(|l| n.starts_with(l)));
    let toolkit = all().find_map(|n| TOOLKITS.iter().find(|t| n.starts_with(t.0)));
    // Qt shows windows through its plugins alone.
    let qt_on_x11 = any(&["libqxcb.so"]) && (sets_x11 || !plugin);
    let only_x11 = qt_on_x11 || scripts_x11;
    let electron = facts.electron;
    facts.x11 = any(X11) || only_x11 || facts.java || electron;
    facts.wayland = !only_x11 && (any(WAYLAND) || plugin || toolkit.is_some_and(|t| t.1));
    facts.gpu |= any(GPU) || electron;
    facts.sound = any(SOUND) || electron;
    facts.network = any(NETWORK) || electron;
    facts.engine = any(ENGINE) || electron;
    facts.toolkit = toolkit.is_some() || electron;
    facts
}

// Each file and link in the folder `top` and below it, sorted, with no link
// followed: 200,000 at most, as the cleaning pass let no more through. A
// folder whose path is too long for the kernel is left out.
fn files(top: &Path) -> Vec<PathBuf> {
    let (mut todo, mut found) = (vec![top.to_owned()], Vec::new());
    while let Some(folder) = todo.pop() {
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => todo.push(entry.path()),
                _ => found.push(entry.path()),
            }
        }
    }
    found.sort();
    found
}

fn name(file: &Path) -> String {
    let name = file.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

// The first `most` bytes of the file `file`, none where it cannot be read.
fn start(file: &Path, most: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let read = File::open(file).and_then(|f| f.take(most).read_to_end(&mut bytes));
    read.map_or(Vec::new(), |_| bytes)
}

// Whether the program `data` names a variable of its own for Qt's display,
// as APP_QT_QPA_PLATFORM: it sets Qt to X11 itself unless that variable
// says otherwise.
fn sets_qt(data: &[u8]) -> bool {
    let own = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_';
    memmem::find_iter(data, b"_QT_QPA_PLATFORM\0").any(|at| {
        // Back to the first byte that no variable's name holds: a zero.
        let before = data[..at].iter().rposition(|b| !own(b));
        before.is_some_and(|b| data[b] == 0 && data[b + 1].is_ascii_uppercase())
    })
}

// The first two numbers of the first "Electron/N.N.N" in the program `data`.
fn electron_version(data: &[u8]) -> Option<(u32, u32)> {
    memmem::find_iter(data, b"Electron/").find_map(|at| {
        let text = data[at + 9..].iter().take(20).map(|b| char::from(*b));
        let text: String = text.collect();
        let mut parts = text.split('.');
        let two = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        parts.next().map(|_| two)
    })
}

// Whether AppRun, a file of variables beside it or one of its hooks sets the
// app to X11, as far as it reads them before `until`.
fn scripts_set_x11(top: &Path, until: Instant) -> bool {
    let hooks = fs::read_dir(top.join("apprun-hooks"));
    let hooks = hooks.into_iter().flatten().flatten().map(|e| e.path());
    let scripts = ["AppRun", "AppRun.env", ".env"].map(|s| top.join(s));
    let scripts = scripts.into_iter().chain(hooks);
    let scripts = scripts.take_while(|_| Instant::now() < until);
    let texts = scripts.map(|s| start(&s, SCRIPT));
    let mut texts = texts.filter(|t| !t.starts_with(b"\x7fELF"));
    texts.any(|t| String::from_utf8_lossy(&t).lines().any(line_sets_x11))
}

// Whether a line of a start script sets a display to X11, whole words only:
// VAR=x11, or VAR=${OTHER:-x11}, but not VAR=${VAR:-x11}, which keeps what
// the session chose.
fn line_sets_x11(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    let code = code.replace(['"', '\''], "");
    code.split_whitespace().any(|word| {
        DISPLAYS.iter().any(|(variable, x11)| {
            let other = word.starts_with(&format!("{variable}=${{"))
                && word.ends_with(&format!(":-{x11}}}"));
            word == format!("{variable}={x11}")
                || other && word != format!("{variable}=${{{variable}:-{x11}}}")
        })
    })
}
