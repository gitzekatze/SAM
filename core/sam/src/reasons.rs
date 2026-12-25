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
//   it. The surest reason comes first: an app that lacks a library may start
//   a helper that finds no display;
// - run.rs asks only after a start that failed soon, and by itself.
//
// So SAM often says nothing, which is better than a guess. Of the network it
// always says nothing: apps that run well without one print that they found
// none, so that is seldom why one failed.

use crate::permissions::Permissions;

// How many bytes of the app's output may hold a sign, its last ones.
pub(crate) const END: usize = 2048;

// The signs, in small letters: of GTK, GLFW, Qt, Chromium, SDL and Java for a
// display; and of Chromium for its sandbox and the graphics cards. Qt lists
// its plugins, here X11's alone, also where one failed. "Can't open display"
// and "unable to open display" are none: small helpers print them, such as
// xmessage, and the app runs on.
const DISPLAY: &[&str] = &[
    "cannot open display",
    "failed to open display",
    "could not connect to display",
    "could not connect to any x display",
    "available platform plugins are: xcb.",
    "missing x server or $display",
    "x11 not available",
    "no x11 display variable was set",
];
const SANDBOX: &[&str] = &[
    "no usable sandbox!",
    "the suid sandbox helper binary was found, but is not configured correctly",
    "failed to move to new namespace",
];
const GRAPHICS: &[&str] = &["gpu process isn't usable"];

// Why an app with `permissions` failed whose output ended in `end`, if that
// tells.
pub(crate) fn of(end: &[u8], permissions: &Permissions) -> Option<String> {
    let end = String::from_utf8_lossy(end);
    let says = "The app's output says that";
    if let Some(name) = end.lines().find_map(library) {
        return Some(format!("{says} the library {name} is missing or too old."));
    }
    let end = end.to_lowercase();
    let desktop = &permissions.desktop;
    let nested = permissions.engine.nested_sandboxes;
    // An app that may use neither needs Wayland rather than X11.
    let displays = match desktop.wayland {
        true => "x11",
        false => "wayland and x11",
    };
    let engine = "its browser engine could not start its own sandbox";
    let card = "it could not use a graphics card";
    let table = [
        (
            desktop.x11,
            DISPLAY,
            "it could not open a display",
            displays,
        ),
        (nested, SANDBOX, engine, "nested_sandboxes"),
        (desktop.gpu, GRAPHICS, card, "gpu"),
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
