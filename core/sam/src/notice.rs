// SAM's desktop notifications.

use crate::{inspect, names};
use std::path::Path;

// Has the desktop show a notification with `title` and `text`, each cleaned
// and cut (inspect::clean), and with a look-alike of `&`, which begins a code
// where the desktop reads markup and is itself where it reads none. A desktop
// may still make a link of what looks like an address, as GNOME does. The
// desktop's notification service gets it through busctl, as SAM asks the bus
// elsewhere (names::bus, with the runtime folder `runtime`). It has 5 s for its
// answer, once the bus lets busctl in; where none comes, nothing comes of it.
// As the words are arguments of busctl's, other users of the computer may read
// them meanwhile (docs/security.md).
pub fn send(runtime: &Path, title: &str, text: &str) {
    let [title, text] = [title, text].map(|t| inspect::clean(t, 600).replace('&', "＆"));
    // The app's name, the notification it replaces (none), the icon, the
    // words, no buttons, no hints, and shown as long as the desktop likes.
    let call = [
        "Notify",
        "susssasa{sv}i",
        "SAM",
        "0",
        "dialog-warning",
        &title,
        &text,
        "0",
        "0",
        "-1",
    ];
    names::bus(
        runtime,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        &call,
    );
}
