// Why an app failed, in one sentence for the person (of()), read from the
// end of what it printed, where SAM passes that on (terminal.rs). What goes
// to a file or a pipe SAM does not see, and says nothing of. A box that could
// not be set up is SAM's own matter, and run.rs says so.
//
// The app wrote those words, so a sentence may be false, and a false one may
// lead the person to a switch the app wants. Therefore:
//
// - each says that it is what the app's output says, never SAM's finding;
// - nothing of the app's words is in it but the name of a library, and only
//   where that looks like one (library());
// - it names a switch only where that is off, and says no more than that: it
//   never advises to turn it on, nor names a command that would;
// - a sign is a phrase of the program or library that failed, not a word of
//   it. The surest reason comes first: a missing library and a browser
//   engine without its sandbox end the program, but it may be a helper alone
//   that found no display;
// - run.rs asks only after a start that failed soon, and by itself.
//
// So SAM often says nothing, which is better than a guess. Of two things it
// always says nothing. Apps that run well without the network print that they
// found none, so that is seldom why one failed. And Chromium prints "GPU
// process isn't usable" only once drawing without a graphics card has failed
// too, so a switch that is off is hardly why.

use crate::permissions::Permissions;

// How many bytes of the app's output may hold a sign, its last ones.
pub(crate) const END: usize = 2048;

// The signs, in small letters: of GTK, GLFW, Qt, Chromium, SDL and Java for a
// display; and of Chromium for its sandbox. Qt lists its plugins, here X11's
// alone, also where one failed. Chromium, and so Electron, ends with the
// sentence of its platform where it can open no display, also an app that
// chooses X11 itself. GTK's has a colon, and SDL's ends its line:
// without that, small helpers print the one, such as setxkbmap, and apps that
// go on with Wayland the other. "Can't open display" and "unable to open
// display" are none, as such helpers print them too, and the app runs on.
const DISPLAY: &[&str] = &[
    "cannot open display:",
    "failed to open display",
    "could not connect to display",
    "could not connect to any x display",
    "available platform plugins are: xcb.",
    "missing x server or $display",
    "the platform failed to initialize.  exiting.",
    "x11 not available\n",
    "no x11 display variable was set",
];
const SANDBOX: &[&str] = &[
    "no usable sandbox!",
    "the suid sandbox helper binary was found, but is not configured correctly",
    "failed to move to new namespace",
];

// Why an app with `permissions` failed whose output ended in `end`, if that
// tells.
pub(crate) fn of(end: &[u8], permissions: &Permissions) -> Option<String> {
    let end = String::from_utf8_lossy(end);
    let says = "The app's output says that";
    if let Some(name) = end.lines().find_map(library) {
        return Some(format!(
            "{says} the library {name} is missing or too old, on this computer or in the app \
             itself."
        ));
    }
    // Each line ends in the same way, the last one too.
    let end = end.to_lowercase().replace('\r', "") + "\n";
    let desktop = &permissions.desktop;
    let nested = permissions.engine.nested_sandboxes;
    // Of an app that may use neither display, SAM names Wayland alone, which
    // is harmless, and X11 is not. One that needs X11 hears so at its next
    // start.
    let display = match desktop.wayland {
        true => "x11",
        false => "wayland",
    };
    let engine = "its browser engine could not start its own sandbox";
    let table = [
        (nested, SANDBOX, engine, "nested_sandboxes"),
        (desktop.x11, DISPLAY, "it could not open a display", display),
    ];
    let (.., what, off) = table
        .into_iter()
        .find(|(on, signs, ..)| !on && signs.iter().any(|s| end.contains(s)))?;
    Some(format!(
        "{says} {what}, and its permissions leave {off} off."
    ))
}

// The name of the library that the system's loader says in `line` it did not
// find, or found in too old a version; none where that is no plain name of
// one, so that no other words of the app's pass for it.
fn library(line: &str) -> Option<&str> {
    let path = match line.split_once("error while loading shared libraries: ") {
        Some((_, rest)) => rest.split_once(": cannot open shared object file")?.0,
        None => {
            let (path, rest) = line.split_once(": version `")?;
            rest.contains("' not found (required by ").then_some(path)?
        }
    };
    let name = path.rsplit('/').next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || ".+-_".contains(c);
    let fits = name.starts_with("lib") && name.contains(".so") && name.len() <= 64;
    (fits && name.chars().all(plain)).then_some(name)
}
