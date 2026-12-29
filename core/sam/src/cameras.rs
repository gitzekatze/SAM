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
use std::fs;

// Has the box `b` show each camera that is there, of the 256 names that the
// kernel has for them. A link, and what is no device, has the number 0:0, of
// which udev has no record. In a record "capture" comes first.
pub fn show(b: &mut Base) {
    for name in (0..256).map(|n| format!("video{n}")) {
        let node = format!("/dev/{name}");
        let number = fs::symlink_metadata(&node).map(|seen| number(&seen));
        let number = number.unwrap_or_default();
        let udev = read_text(format!("/run/udev/data/c{number}").as_ref(), false);
        let camera = |line: &str| {
            line.starts_with("E:ID_V4L_CAPABILITIES=:capture:") && !line.contains(":video_output:")
        };
        let folder = fs::canonicalize(format!("/sys/dev/char/{number}"));
        if let (Ok(folder), true) = (folder, udev.is_ok_and(|u| u.lines().any(camera))) {
            b.device(node.as_ref());
            b.bind_try(&folder);
            let link = format!("/sys/class/video4linux/{name}");
            b.args(["--symlink".into(), folder, link.into()]);
        }
    }
}
