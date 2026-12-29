// The cameras that an app's box shows, where its permissions give it them
// (devices.camera), for a program that opens them itself, as browsers and most
// apps for video calls do. The other way to a camera is the desktop's portal,
// for which dbus.rs has the rule.
//
// The kernel has a node /dev/video* for each device that takes pictures in, but
// also for one that puts them out, for one that codes them, and for the data
// beside a camera's picture. udev, the system's device manager, asks each what
// it can do and records it. SAM shows those that capture and put nothing out:
// cameras, and what takes the picture of another device in, as a television
// card does. For a sensor that needs a program to run it by /dev/media*, as in
// some laptops, there is the portal alone.
//
// Nobody is asked anything when an app opens a node, so this permission is the
// whole gate.
//
// Programs find a camera by its name in /dev or by the kernel's list in
// /sys/class/video4linux. So the box shows for each its link in that list and
// its own folder, which holds what it is called. SAM lays them in after the
// second box took its view of the app's, so no room shows a camera (rooms.rs).
//
// SAM looks once, at the start: a camera that comes later the app has by the
// portal, or at its next start. Once one goes, its node opens nothing any more,
// so the app never gets another device by it; pads.rs says why. Bubblewrap takes
// the node by its name, a moment after SAM looked at it. Another device may have
// that name by then, but only one that is a /dev/video* too.

use crate::{boxes::Base, pads::number, read_text};
use std::fs::{self, DirEntry};
use std::path::Path;

// Has the box `b` show each camera that is there.
pub fn show(b: &mut Base) {
    for node in fs::read_dir("/dev").into_iter().flatten().flatten() {
        let _ = add(b, &node);
    }
}

// Has the box `b` show the node `node`, if it is a camera's. A link, and what is
// no device, has the number 0:0, of which udev has no record.
fn add(b: &mut Base, node: &DirEntry) -> Option<()> {
    let name = node.file_name().into_string().ok()?;
    let number = number(&node.metadata().ok()?);
    let udev = read_text(format!("/run/udev/data/c{number}").as_ref(), false).ok()?;
    let mut says = udev.lines();
    let can = says.find_map(|l| l.strip_prefix("E:ID_V4L_CAPABILITIES="))?;
    if !name.starts_with("video") || !can.contains(":capture:") || can.contains(":video_output:") {
        return None;
    }
    let folder = fs::canonicalize(format!("/sys/dev/char/{number}")).ok()?;
    b.device(&node.path());
    b.bind_try(&folder);
    let link = Path::new("/sys/class/video4linux").join(name);
    b.args(["--symlink".into(), folder, link]);
    Some(())
}
