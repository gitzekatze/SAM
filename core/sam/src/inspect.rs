// What an unpacked app's files tell of what it needs: which libraries its
// programs link, and a few words in its programs and start scripts; and what
// the app says of itself: its desktop entry and its icon.
//
// The files are the AppImage's, and any of them may be crafted against what
// reads it. So SAM never does this itself: look() runs in the unpack
// box, as SAM's helper (sam-jail-inside --look), with the unpacked app shown
// read-only, and writes what it found, Answer as JSON, and the icon into the
// box's output folder. SAM reads these two alone (intake.rs, inspected()). A
// helper that a crafted file took over can give a false answer and no more,
// and an AppImage gets the same answer without that by its libraries' names
// and its desktop entry.
//
// So SAM trusts neither. Whatever the box answers, SAM itself cleans the
// entry (Entry::cleaned) and judges the icon by the rule by which the box
// picked it (ending()); nothing of SAM's decodes a picture. What is left is
// still the app's own words: an app can take another one's name, so whatever
// shows a name to a person must say that the app calls itself so.
//
// In the box a link that leads out of the app leads to nothing of the
// person's, so a start script is read through any link. One that leads to
// what never ends or never answers, as the box's own pipe for errors, costs
// that app alone: SAM reads a part, or ends the box after 60 s and adds the
// app without facts.
//
// Of the libraries and words in the files it looks only for what a
// permission needs, and for X11 by two names, as every other library that
// shows windows there loads one of the two, and by Avalonia's parts, which
// load them only while the app runs.
//
// It reads the start scripts, among them each file at the app's top that
// begins as a script, then goes through the files by their paths, sorted, and
// leaves out what passes a limit, as it leaves out a file goblin
// cannot read: a program file past the first 4,000, what a file holds past
// its first 512 MiB, and what is left after 45 s. Of a larger file goblin
// reads no library's name, as the table of its sections is mostly at its end.
//
// What it did not see is missing among the facts. The rules that go by them
// (propose.rs) keep each missing one on the safe side:
//
// - a card, sound, the network or a web engine not seen: the app gets less;
// - X11 not seen: the app gets no X11, but where the session has nothing else;
// - Wayland, the toolkit or Electron's version not seen: the app asks for
//   X11, the greater warning;
// - no display library seen at all: the app asks for the graphics cards;
// - no facts at all, as the look failed: SAM proposes nothing that a fact
//   would have given;
// - what the person is warned of is what the app gets, never what was found.

use crate::intake::HERE;
use crate::{log, readable_in};
use goblin::elf::Elf;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// The names of the answer and of the icon in the box's output folder.
pub const ANSWER: &str = "facts.json";
pub const ICON: &str = "icon";

// The largest icon SAM takes, and the most letters of an app's name.
pub const ICON_SIZE: u64 = 1 << 20;
pub const NAME: usize = 128;

const FILES: usize = 4_000;
const LARGEST: u64 = 512 << 20;
const TIME: Duration = Duration::from_secs(45);

// The most it reads of a start script or a desktop file.
const SCRIPT: u64 = 256 << 10;

// What the look answers, the desktop entry as the app gives it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub facts: Facts,
    pub entry: Entry,
}

// What SAM takes of a look, the entry cleaned, and the name of the file it
// keeps the icon in, beside the app: nothing at all where the look failed.
#[derive(Debug, Default)]
pub struct Seen {
    pub facts: Option<Facts>,
    pub entry: Entry,
    pub icon: Option<String>,
}

// The app's desktop entry, each part empty where the app says nothing of it.
// SAM takes no other key: not the command, which SAM writes itself, nor a
// translated name.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub comment: String,
    pub categories: Vec<String>,
    pub file_types: Vec<String>,
    pub wm_class: String,
    // It names a terminal program. Where the look failed, the app counts as
    // none, so a start that ends with a code of its own is a failed one.
    pub terminal: bool,
}

impl Entry {
    // The entry as SAM keeps it and hands it on: each text on one line
    // (clean()), and in the lists, which menu entries hold, only words of
    // plain letters, and only so many.
    pub fn cleaned(mut self) -> Entry {
        let word = |w: &str, marks: &str| {
            let fits = |c: char| c.is_ascii_alphanumeric() || marks.contains(c);
            (1..=127).contains(&w.len()) && w.chars().all(fits)
        };
        self.name = clean(&self.name, NAME);
        self.comment = clean(&self.comment, 300);
        self.wm_class = clean(&self.wm_class, 128);
        self.categories.retain(|c| word(c, "-"));
        self.categories.truncate(32);
        let half = |t: &str| word(t, "-._+");
        self.file_types
            .retain(|t| t.split_once('/').is_some_and(|(a, b)| half(a) && half(b)));
        // So few that the longest menu entry stays within the 64 KiB that a
        // remove reads of it (menu::turn).
        self.file_types.truncate(190);
        self
    }
}

// The first `most` letters of the app's words `text`, as SAM may show them
// and write them down: on one line, without what nobody sees, what turns text
// around or what a terminal obeys (log::seen), and without what could pass
// for markup. Empty where no letter and no digit is left. Cleaned twice, it
// stays the same.
pub fn clean(text: &str, most: usize) -> String {
    let seen = text.chars().filter_map(log::seen).map(|c| match c {
        '<' => '‹',
        '>' => '›',
        c => c,
    });
    let seen: String = seen.collect();
    let words: Vec<&str> = seen.split_whitespace().collect();
    let line: String = words.join(" ").chars().take(most).collect();
    match line.contains(char::is_alphanumeric) {
        true => line.trim_end().to_owned(),
        false => String::new(),
    }
}

// The app's name `name`, as SAM puts it into quotes: with an apostrophe for each
// sign that could seem to end them (QUOTES).
pub fn unquoted(name: &str) -> String {
    name.replace(|c: char| crate::QUOTES.contains(c), "'")
}

// What the app's files tell. An Electron app counts as using all that
// Electron brings: X11, a card, sound, the network and a web engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    // It links X11, needs it (Java, or Avalonia without its part for Wayland) or
    // sets itself to it.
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

// What SAM looks for in the programs themselves, as if it were a file of the app:
// graphics libraries that a program names to load them while it runs, and
// Avalonia's parts, which .NET can put into the app's one program.
const INSIDE: [&str; 6] = [
    "libEGL.so",
    "libGL.so",
    "libGLX.so",
    "libvulkan.so",
    "Avalonia.X11.dll",
    "Avalonia.Wayland.dll",
];

// The variables that choose a toolkit's display, and their values for X11.
// Electron's is not among them: the versions that choose Wayland by themselves
// no longer read it.
const DISPLAYS: [(&str, &str); 3] = [
    ("GDK_BACKEND", "x11"),
    ("QT_QPA_PLATFORM", "xcb"),
    ("SDL_VIDEODRIVER", "x11"),
];

// The helper's work in the box: what the files of the app `app` tell, and
// its icon, written into the folder `out`.
pub fn look(app: &Path, out: &Path) -> io::Result<()> {
    let (entry, named) = entry(app);
    if let Some(bytes) = icon(app, &named) {
        fs::write(out.join(ICON), bytes)?;
    }
    let facts = facts(app);
    let answer = serde_json::to_vec(&Answer { facts, entry })?;
    fs::write(out.join(ANSWER), answer)
}

// What the app's desktop entry says, and the icon it names. SAM
// goes by the first NAME.desktop, by name, at the top or else in
// usr/share/applications, that is a file, and there by the first of each key
// in the entry's own group.
fn entry(app: &Path) -> (Entry, String) {
    let file = ["", "usr/share/applications"].iter().find_map(|folder| {
        let files = fs::read_dir(app.join(folder)).ok()?.flatten();
        let files = files.map(|e| e.path());
        let files = files.filter(|f| f.extension().is_some_and(|e| e == "desktop"));
        files.filter(|f| f.is_file()).min()
    });
    let text = file.map(|f| start(&f, SCRIPT)).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    // Some editors write a byte order mark first.
    let lines = text.trim_start_matches('\u{feff}').lines().map(str::trim);
    let lines = lines.skip_while(|l| *l != "[Desktop Entry]").skip(1);
    let lines = lines.take_while(|l| !l.starts_with('['));
    let keys: Vec<_> = lines.filter_map(|l| l.split_once('=')).collect();
    // At most `most` letters of a value, with the format's codes for white
    // space as spaces. A letter is at most four bytes of the answer, as no
    // code of a terminal's but the tab is left, so all fits into its 64 KiB.
    let get = |key: &str, most: usize| -> String {
        let value = keys.iter().find(|(k, _)| k.trim_end() == key);
        let mut code = false;
        let value = value.map_or("", |(_, v)| v).chars().filter_map(|c| {
            let coded = code;
            code = c == '\\' && !coded;
            match c {
                's' | 'n' | 't' | 'r' if coded => Some(' '),
                c => (!code).then_some(c),
            }
        });
        let value = value.filter(|c| *c >= ' ' || *c == '\t');
        value.take(most).collect::<String>().trim().to_owned()
    };
    let list = |key: &str, most| -> Vec<String> {
        let words = get(key, most);
        let words = words.split(';').map(str::trim).filter(|w| !w.is_empty());
        words.map(str::to_owned).collect()
    };
    let entry = Entry {
        name: get("Name", 1_024),
        comment: get("Comment", 1_024),
        categories: list("Categories", 1_024),
        file_types: list("MimeType", 8_192),
        wm_class: get("StartupWMClass", 1_024),
        terminal: get("Terminal", 8).eq_ignore_ascii_case("true"),
    };
    (entry, get("Icon", 1_024))
}

// The first icon SAM may take (ending()) of those the app has for the name
// `named`, in this order: at its top, by size, and then the one the
// AppImage itself bears.
fn icon(app: &Path, named: &str) -> Option<Vec<u8>> {
    let sizes = "512x512 256x256 scalable 192x192 128x128 96x96 64x64 48x48 32x32";
    let sizes = sizes.split(' ');
    let sizes = sizes.map(|s| format!("usr/share/icons/hicolor/{s}/apps"));
    let folders = [String::new()].into_iter().chain(sizes);
    let folders = folders.chain(["usr/share/pixmaps".to_owned()]);
    let named = name(Path::new(named));
    let files = folders.flat_map(|f| {
        let names = [&named, &format!("{named}.png"), &format!("{named}.svg")];
        names.map(|n| app.join(&f).join(n))
    });
    let files = files.chain([app.join(".DirIcon")]).filter(|f| f.is_file());
    let mut icons = files.map(|f| start(&f, ICON_SIZE + 1));
    icons.find(|i| ending(i).is_some())
}

// The ending for the file of an icon that SAM may hand to the desktop, which
// decodes it; none for any other file. The rule goes by the
// file's start, as the desktop chooses its decoder by it: a PNG of 1 to 1,024
// pixels a side, by its first block, so that no small file asks for the memory
// of a huge picture; or an SVG of at most half the size, a text without a zero
// byte whose first element is `<svg`, after nothing but XML's declaration,
// comments and a document type. It takes none that
// holds, wherever, the word that declares an entity: a few of these, each made
// of the one before, grow to gigabytes. It looks for the plain letters: a file
// that says it is written in another encoding, as UTF-7, can hide the word.
pub fn ending(icon: &[u8]) -> Option<&'static str> {
    if icon.len() as u64 > ICON_SIZE {
        return None;
    }
    if let Some(block) = icon.strip_prefix(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") {
        let sides = u64::from_be_bytes(block.get(..8)?.try_into().ok()?);
        let mut sides = [sides >> 32, sides & 0xffff_ffff].into_iter();
        return sides.all(|s| (1..=1_024).contains(&s)).then_some("png");
    }
    let text = std::str::from_utf8(icon).ok()?;
    if text.len() as u64 > ICON_SIZE / 2 || text.contains('\0') || text.contains("<!ENTITY") {
        return None;
    }
    let space = [' ', '\t', '\r', '\n'];
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    loop {
        rest = rest.trim_start_matches(space);
        if let Some(after) = rest.strip_prefix("<svg") {
            let ends = after.starts_with(space) || after.starts_with(['>', '/']);
            return ends.then_some("svg");
        }
        let parts = [("<?", "?>"), ("<!--", "-->"), ("<!DOCTYPE", ">")];
        let (start, end) = parts.into_iter().find(|p| rest.starts_with(p.0))?;
        rest = rest[start.len()..].split_once(end)?.1;
    }
}

fn facts(app: &Path) -> Facts {
    let until = Instant::now() + TIME;
    let files = files(app);
    let mut named: BTreeSet<String> = files.iter().map(|f| name(f)).collect();
    let electron = ELECTRON.iter().any(|f| named.contains(*f));
    let mut facts = Facts {
        electron,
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
            let names: Vec<&str> = elf
                .libraries
                .iter()
                .map(|n| n.rsplit('/').next().unwrap_or(n))
                .collect();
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
        named.extend(INSIDE.into_iter().filter(|n| words(n)).map(String::from));
        // With a variable of its own for Qt's display, as APP_QT_QPA_PLATFORM, and
        // X11's value it sets Qt to X11 itself, unless that variable says otherwise.
        // Qt's or GTK's plain variable is no sign: programs that run well on Wayland
        // hold it and the value too, to ask for the display or for a special case.
        sets_x11 |= words("_QT_QPA_PLATFORM\0") && words("\0xcb\0");
        if electron {
            let versions = [facts.electron_version, electron_version(&data)];
            facts.electron_version = versions.into_iter().flatten().min();
        }
    }
    let bundled = || named.iter().filter(|n| n.contains(".so"));
    let all = || needed.iter().chain(bundled());
    let any = |list: &[&str]| all().any(|n| list.iter().any(|l| n.starts_with(l)));
    let toolkit = all().find_map(|n| TOOLKITS.iter().find(|t| n.starts_with(t.0)));
    // Avalonia draws on X11, unless the app holds its part for Wayland too, and
    // loads X11 and OpenGL while it runs. In an app built on Electron only a helper
    // does, such as Git's for passwords, and one that just holds Chromium gets X11
    // without this.
    let avalonia =
        !electron && named.contains("Avalonia.X11.dll") && !named.contains("Avalonia.Wayland.dll");
    // Qt shows windows through its plugins alone.
    let qt_on_x11 = any(&["libqxcb.so"]) && (sets_x11 || !plugin);
    let only_x11 = qt_on_x11 || scripts_x11 || avalonia;
    facts.x11 = any(X11) || only_x11 || facts.java || electron;
    facts.wayland = !only_x11 && (any(WAYLAND) || plugin || toolkit.is_some_and(|t| t.1));
    facts.gpu = any(GPU) || avalonia || electron;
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
        for entry in readable_in(&folder) {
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

// The first two numbers of the first "Electron/N.N.N" in the program `data`.
fn electron_version(data: &[u8]) -> Option<(u32, u32)> {
    memmem::find_iter(data, b"Electron/").find_map(|at| {
        let text: String = data[at + 9..]
            .iter()
            .take(20)
            .map(|b| char::from(*b))
            .collect();
        let mut parts = text.split('.');
        let two = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        parts.next().map(|_| two)
    })
}

// Whether AppRun, a file of variables beside it, one of its hooks or another
// script beside it, as Electron's packagers put one before the program, sets
// the app to X11, as far as it reads them before `until`.
fn scripts_set_x11(top: &Path, until: Instant) -> bool {
    let hooks = readable_in(&top.join("apprun-hooks")).map(|e| e.path());
    let beside = readable_in(top).map(|e| e.path());
    // Files alone, as a link to a pipe would hold the look until it is ended.
    let beside = beside.filter(|f| f.is_file() && start(f, 2) == b"#!");
    let scripts = ["AppRun", "AppRun.env", ".env"].map(|s| top.join(s));
    let texts = scripts
        .into_iter()
        .chain(hooks)
        .chain(beside)
        .take_while(|_| Instant::now() < until)
        .map(|s| start(&s, SCRIPT));
    let mut texts = texts.filter(|t| !t.starts_with(b"\x7fELF"));
    texts.any(|t| String::from_utf8_lossy(&t).lines().any(line_sets_x11))
}

// Whether a line of a start script sets a display to X11, whole words only:
// VAR=x11, or VAR=${OTHER:-x11}, but not VAR=${VAR:-x11}, which keeps what
// the session chose. Or whether it starts the program with Electron's option
// for X11. Only a line that is not moved in counts for that: one that is
// mostly stands under a condition, as in scripts that do so in a Snap alone.
fn line_sets_x11(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    let code = code.replace(['"', '\''], "");
    let mut words = code.split_whitespace();
    if code.starts_with("exec ") && words.any(|w| w == "--ozone-platform=x11") {
        return true;
    }
    code.split_whitespace().any(|word| {
        DISPLAYS.iter().any(|(variable, x11)| {
            let other = word.starts_with(&format!("{variable}=${{"))
                && word.ends_with(&format!(":-{x11}}}"));
            word == format!("{variable}={x11}")
                || other && word != format!("{variable}=${{{variable}:-{x11}}}")
        })
    })
}
