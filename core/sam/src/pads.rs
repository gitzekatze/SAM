// The game controllers that an app's box shows, where its permissions give it
// them (devices.game_controllers): those that are there, also later while it
// runs, each as the nodes event* and js* that the kernel has for it in
// /dev/input. Its other ways to a controller stay out: by hidraw an app could
// send a device any command, and by uinput it could make a keyboard.
//
// A node shows an app all that its device reports, and a keyboard's all that
// the person types. So SAM goes by the device, never by its name (allowed()):
//
// - udev, the system's device manager, calls it a joystick, and no keyboard or
//   pointer (OTHER);
// - its own keys, as the kernel lists them, hold none to type with and no
//   mouse's (TYPED). For udev a device with a few letters beside its buttons is
//   no keyboard;
// - the person may open it. SAM gives nobody a right to a device.
//
// It opens the node first and reads the rest then, so the keys are never those
// of a device that had the number before. udev's record may be, for a moment:
// where a device goes while udev still handles its arrival, udev writes its
// record, and sets the rights by the node's name, when the next device may have
// both. The keys refuse a keyboard and a mouse then too, but no touchscreen.
//
// In the box /dev/input is a folder of SAM's, from the start's own folder and
// read-only, which SAM binds as one, after the second box took its view of the
// app's: so no room shows a controller (rooms.rs). SAM lays the nodes in
// itself, once the box is checked and before anything in it runs
// (run::released), each on an empty file of its own in that folder (Pad::put).
// Later ones follow while SAM waits for the app's end (Pads::watch). SDL reads
// that folder, and not what udev says, where a file says that a container's
// manager runs it, so the box has that file too. By it SDL 3 also keeps the
// screen on through the desktop portal alone, and Godot opens the desktop's file
// dialog, not its own.
//
// Chromium, so Electron too, RetroArch, Dolphin and SDL before 2.0.16 ask udev's
// library instead. For them the box shows, for each controller that is there at
// the start, what that library reads (Pad::describe). A later one they do not
// find: the library listens for no messages in a box, as it finds no
// /run/udev/control there.
//
// Once a controller goes, its node opens nothing any more: before the kernel
// gives its number to another device, it takes the node's rights from all but
// root. That holds for the node itself, so for each handle, mount and copy of
// it that an app may keep. core/sam/tests/uinput.py holds the kernel to that.
// The kernel does so where it makes the nodes itself (devtmpfs), as on every
// system that SAM supports.

use crate::boxes::{identity, Base};
use crate::inspect::{clean, NAME};
use crate::log::Log;
use crate::places::open_file;
use crate::{failed, intake::by, new_private_folder, open_read_only, quoted, read_text, Error};
use crate::{run::process, terminal::ready};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::fs::{major, minor, open, Mode, OFlags, CWD};
use rustix::io::Errno;
use rustix::mount::{move_mount, open_tree, MoveMountFlags as Move, OpenTreeFlags};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::{ffi::CString, io, io::Read, os::fd::AsRawFd, process::Command, thread, time::Duration};

// Where the nodes are, on this computer and in the box.
const AT: &str = "/dev/input";

// What a device may not be beside a joystick, in udev's words.
const OTHER: [&str; 6] = [
    "KEYBOARD",
    "MOUSE",
    "TOUCHPAD",
    "TOUCHSCREEN",
    "TABLET",
    "POINTINGSTICK",
];

// The keys to type with and a mouse's, as bits by their codes, 64 in each: 1 to
// 63 (letters, digits, Enter and their neighbours), 71 to 83 and 96 (the number
// pad), 0x110 to 0x117 (a mouse's buttons), and 0x200 to 0x209 (a telephone's
// digits). A controller may have others, such as arrows and "Home". No
// controller with a stick is lost to the mouse's buttons: udev calls no device
// with ABS_X, ABS_Y and one of them a joystick (udev-builtin-input_id.c, v259).
const TYPED: [u64; 9] = [!1, 0x1_000F_FF80, 0, 0, 0xFF_0000, 0, 0, 0, 0x3FF];

// A node to show: where it is, its device and inode, and what its device is
// called, in quotes.
pub struct Pad {
    pub at: PathBuf,
    pub id: (u64, u64),
    pub called: String,
}

// Who hears why a node is not shown: nobody, as of the computer's own keyboard,
// which the person may not open; the log; or the person.
enum Hears {
    Nobody,
    Log,
    Person,
}

// The number of the device that the node `seen` stands for.
pub fn number(seen: &Metadata) -> String {
    format!("{}:{}", major(seen.rdev()), minor(seen.rdev()))
}

// The node `at`, where an app may have it, or why not. What cannot be read is
// refused.
fn allowed(at: PathBuf) -> Result<Pad, (Hears, String)> {
    let shown = at.display();
    let not = |why: &str| format!("SAM does not show the app {shown}: {why}");
    let log = |e: io::Error| (Hears::Log, not(&e.to_string()));
    let node = File::from(open_file(&at).map_err(log)?);
    let opened = open_read_only(by(&node), libc::O_NONBLOCK | libc::O_NOCTTY);
    let seen = node.metadata().map_err(log)?;
    // What is no device has the number 0:0, of which udev has no record.
    let number = number(&seen);
    let udev = read_text(format!("/run/udev/data/c{number}").as_ref(), false);
    let udev = udev.unwrap_or_default();
    let is = |what| udev.lines().any(|l| l == format!("E:ID_INPUT_{what}=1"));
    let device = |what| format!("/sys/dev/char/{number}/device/{what}");
    let device = |what| read_text(device(what).as_ref(), false);
    let called = quoted(clean(&device("name").unwrap_or_default(), NAME));
    match (is("JOYSTICK"), opened) {
        (true, Ok(_)) => {}
        (true, Err(_)) => {
            let why = "as your account may not open it.";
            let why = format!("SAM does not give the app {called}, {why}");
            return Err((Hears::Person, why));
        }
        (false, Ok(_)) => {
            let why = "udev does not call it a game controller";
            return Err((Hears::Log, not(why)));
        }
        (false, Err(_)) => return Err((Hears::Nobody, String::new())),
    }
    let keys = device("capabilities/key");
    let keys = keys.map_err(|e| (Hears::Person, could_not(&called, &e)))?;
    // 64 keys in each word, the highest first. A word that is none has all.
    let keys = keys.split_whitespace().rev();
    let keys = keys.map(|word| u64::from_str_radix(word, 16).unwrap_or(!0));
    if TYPED.iter().zip(keys).any(|(t, k)| t & k != 0) || OTHER.into_iter().any(is) {
        let why = "as it is also a keyboard or a mouse.";
        let why = format!("SAM does not give the app {called}, {why}");
        return Err((Hears::Person, why));
    }
    let id = (seen.dev(), seen.ino());
    Ok(Pad { at, id, called })
}

// What the person reads where the controller `called` failed with `why`.
pub fn could_not(called: &str, why: &io::Error) -> String {
    format!("SAM could not give the app {called}: {why}.")
}

// The nodes `pads` that the app is to have, in its folder `folder`, once there is
// its box, whose mounts are `space`. `told` is what was said already.
#[derive(Default)]
pub struct Pads {
    folder: PathBuf,
    space: Option<File>,
    pads: Vec<Pad>,
    told: BTreeSet<String>,
}

// Has the box `b` show SAM's folder `folder`, which this makes, and looks which
// nodes go in.
pub fn show(
    b: &mut Base,
    folder: PathBuf,
    log: &Log,
    tell: &mut dyn FnMut(&str),
) -> Result<Pads, Error> {
    let made = new_private_folder(&folder).and_then(|()| open_file(&folder));
    b.bind(made.map_err(|e| failed(&folder, e))?, AT);
    b.data("/run/host/container-manager", "0444", "SAM\n")?;
    let mut pads = Pads {
        folder,
        ..Pads::default()
    };
    pads.look(true, log, tell);
    for pad in &pads.pads {
        pad.describe(b);
    }
    Ok(pads)
}

impl Pads {
    // Lays the nodes into the box of the process `pid`, in which nothing of the
    // app runs yet.
    pub fn enter(&mut self, pid: i32, tell: &mut dyn FnMut(&str)) {
        match File::open(format!("/proc/{pid}/ns/mnt")) {
            Ok(space) => self.space = Some(space),
            Err(e) => tell(&could_not("your game controllers", &e)),
        }
        for pad in std::mem::take(&mut self.pads) {
            if let Err((_, why)) = self.lay(pad) {
                self.once(why, tell);
            }
        }
    }

    // Lays the node `pad` into the box, if there is one, and keeps it. Then SAM
    // sets the rights of the file below it, as a game that heard of the new file
    // looks once more when these change. One that fails leaves nothing behind,
    // so the next look tries it again.
    fn lay(&mut self, pad: Pad) -> Result<(), (Hears, String)> {
        if let Some(space) = &self.space {
            let place = pad.place(&self.folder);
            let rights = |()| fs::set_permissions(&place, Permissions::from_mode(0o400));
            if let Err(e) = pad.put(space, &place).and_then(rights) {
                let _ = fs::remove_file(place);
                return Err((Hears::Person, could_not(&pad.called, &e)));
            }
        }
        self.pads.push(pad);
        Ok(())
    }

    // Has `tell` say `why`, once in a start.
    fn once(&mut self, why: String, tell: &mut dyn FnMut(&str)) {
        if self.told.insert(why.clone()) {
            tell(&why);
        }
    }

    // Takes out each node that is gone, or another one by now, by deleting the
    // file below it, with which the kernel takes the node's mount from every
    // mount namespace. Then it lays in each new one. Why one does not go in,
    // `log` or `tell` gets, once in a start and only where it `speaks`, as for a
    // moment udev has no record of a new device, or nobody the right to it.
    fn look(&mut self, speaks: bool, log: &Log, tell: &mut dyn FnMut(&str)) {
        self.pads.retain(|pad| {
            let there = pad.number().is_some();
            if !there {
                let _ = fs::remove_file(pad.place(&self.folder));
            }
            there
        });
        for node in fs::read_dir(AT).into_iter().flatten().flatten() {
            let name = node.file_name().into_string().unwrap_or_default();
            let known = self.pads.iter().any(|pad| pad.at == node.path());
            if known || !name.starts_with("event") && !name.starts_with("js") {
                continue;
            }
            match allowed(node.path()).and_then(|pad| self.lay(pad)) {
                Err((Hears::Log, why)) if speaks => {
                    self.once(why, &mut |why| log.line("SAM", why.as_bytes()));
                }
                Err((Hears::Person, why)) if speaks => self.once(why, tell),
                _ => {}
            }
        }
    }

    // Looks again at each change in /dev/input until the process `pid` ends, and
    // once more a second after the last one: udev may give a group the right to
    // a node before it writes its record, of which nothing tells. Then SAM waits
    // without an end, as each look opens the nodes that it left out, which can
    // wake a device. The log alone gets what there is to say, as the app may
    // have the terminal. Where the last device of all goes, the kernel deletes
    // the folder /dev/input, and SAM sees none that comes after that.
    //
    // An app can touch its controllers' nodes without a pause, and each time is
    // a change. So SAM looks 20 times a second at most. It speaks a second after
    // the last change, when a new device has its record, and also at each 50th
    // change with no such second before it, so that no app keeps it silent.
    pub fn watch(&mut self, pid: i32, log: &Log) -> io::Result<()> {
        let process = process(pid)?;
        let mut changes = File::from(inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?);
        inotify::add_watch(
            &changes,
            AT,
            WatchFlags::CREATE | WatchFlags::DELETE | WatchFlags::ATTRIB,
        )?;
        // How many pauses of 50 ms passed since the last change, 20 for the
        // second, and how many changes came without that second. A signal ends
        // the wait without an end, but no pause.
        let (mut ended, mut changed, mut quiet, mut count) = (false, true, 0, 0);
        while !ended {
            quiet = if changed { 0 } else { quiet + 1 };
            if changed || quiet == 20 {
                // The late look reads no change, so one that comes right before
                // it gets its own.
                if changed {
                    count += 1;
                    let _ = changes.read(&mut [0; 4096]);
                } else {
                    count = 0;
                }
                self.look(count % 50 == 0, log, &mut |why| {
                    log.line("SAM", why.as_bytes());
                });
            }
            thread::sleep(Duration::from_millis(50));
            let wait = if quiet < 20 { 0 } else { -1 };
            [ended, changed] = ready([process.as_raw_fd(), changes.as_raw_fd()], wait);
        }
        Ok(())
    }
}

impl Pad {
    // The file for the node in SAM's folder `folder`.
    fn place(&self, folder: &Path) -> PathBuf {
        folder.join(self.at.file_name().unwrap_or_default())
    }

    // The number of the node, while it is there and no other one is.
    fn number(&self) -> Option<String> {
        let seen = fs::symlink_metadata(&self.at).ok()?;
        ((seen.dev(), seen.ino()) == self.id).then(|| number(&seen))
    }

    // Shows the box `b` what a program finds the node by that asks udev: the
    // node's link in /sys/class/input, its device's own folder, and udev's mark
    // of a joystick. The record is SAM's own, as udev's may hold more. The folder
    // is the kernel's, as udev's library wants, and lies where it does on this
    // computer. That names the ports and hubs on the way to the controller, but
    // the box's mount table names them wherever the folder lies.
    //
    // The folder is the node's own, as the node is the same before SAM opens
    // it and after. The kernel gives its number to no other device, and empties
    // it once the controller goes, so it never shows another one. The folders
    // above it are Bubblewrap's and hold only what the box shows, so the
    // kernel's links out of it lead to nothing else. Where a controller goes
    // before Bubblewrap mounts its folder, Bubblewrap ends, and the start fails.
    fn describe(&self, b: &mut Base) -> Option<()> {
        let node = self.at.file_name()?;
        let number = self.number()?;
        let folder = fs::canonicalize(format!("/sys/dev/char/{number}/device")).ok()?;
        let opened = open_file(&folder).ok()?;
        self.number()?;
        let link = Path::new("/sys/class/input").join(node);
        b.args(["--symlink".into(), folder.join(node), link]);
        // The event node and the js node have the same, and a graphics card's
        // folder that the box shows would have it in it.
        if !b.shows(&folder) {
            b.bind(opened, folder);
        }
        let record = format!("/run/udev/data/c{number}");
        // Two nodes can have one number, and a second record at one place would
        // stop the start.
        if !b.shows(record.as_ref()) {
            let mark = "E:ID_INPUT=1\nE:ID_INPUT_JOYSTICK=1\n";
            b.data(record, "0444", mark).ok()?;
        }
        Some(())
    }

    // Lays the node into the mounts `space` of a box, on the new empty file
    // `place` that the box shows where this computer has the node. It fails with
    // ENODEV where another node is there by now, and with ESTALE where the box
    // shows another file, which no step here gives else.
    //
    // A process of its own does it, as SAM's user and with no capability on this
    // computer. It enters the user namespace that owns the box's mounts, in
    // which SAM's user is root and which no process of the box is in, and copies
    // the node's mount alone, from mounts of its own. It enters no other
    // namespace of the box, runs no program and ends at once.
    pub fn put(&self, space: &File, place: &Path) -> io::Result<()> {
        let space = space.as_raw_fd();
        let file = identity(&File::create_new(place)?)?.0;
        let at = CString::new(self.at.as_os_str().as_encoded_bytes())?;
        let id = self.id;
        let did = |answer| match answer {
            -1 => Err(io::Error::last_os_error()),
            answer => Ok(answer),
        };
        let steps = move || {
            // SAFETY: these calls take numbers alone.
            unsafe {
                let user = did(libc::ioctl(space, libc::NS_GET_USERNS))?;
                did(libc::setns(user, libc::CLONE_NEWUSER))?;
                did(libc::unshare(libc::CLONE_NEWNS))?;
            }
            let node = open_tree(CWD, &at, OpenTreeFlags::OPEN_TREE_CLONE)?;
            if identity(&node)?.0 != id {
                return Err(Errno::NODEV.into());
            }
            // SAFETY: as above.
            did(unsafe { libc::setns(space, libc::CLONE_NEWNS) })?;
            let place = open(&at, OFlags::PATH, Mode::empty())?;
            if identity(&place)?.0 != file {
                return Err(Errno::STALE.into());
            }
            let both = Move::MOVE_MOUNT_F_EMPTY_PATH | Move::MOVE_MOUNT_T_EMPTY_PATH;
            move_mount(&node, c"", &place, c"", both)?;
            // SAFETY: _exit only ends the process.
            unsafe { libc::_exit(0) }
        };
        let mut command = Command::new("/bin/false");
        // SAFETY: between fork and exec, which never comes, the child makes
        // these calls alone, one system call each, which allocate nothing and
        // take no lock.
        unsafe { command.pre_exec(steps) };
        match command.status()?.success() {
            true => Ok(()),
            false => Err(io::ErrorKind::Interrupted.into()),
        }
    }
}
