// The game controllers that an app's box shows, where its permissions give it
// them (devices.game_controllers): those that are there when it starts, each as
// the nodes event* and js* that the kernel has for it in /dev/input. Its other
// ways to a controller stay out: by hidraw an app could send a device any
// command, and by uinput it could make a keyboard.
//
// A node shows an app all that its device reports, and a keyboard's all that
// the person types. So SAM goes by the device, never by its name (allowed()):
//
// - udev, the system's device manager, calls it a joystick, and no keyboard or
//   pointer (OTHER);
// - its own keys, as the kernel lists them, hold none to type with (TYPED). For
//   udev a device with a few letters beside its buttons is no keyboard;
// - the person may open it. SAM gives nobody a right to a device.
//
// It opens the node first and reads the rest then. udev deletes the record of a
// device that went before it handles the next one of that number, and until
// then a new node belongs to root alone. So who can open a node never reads the
// record of the device before it.
//
// In the box /dev/input is a folder of SAM's, from the start's own folder and
// read-only, which SAM binds as one, after the second box took its view of the
// app's: so no room shows a controller (rooms.rs). SAM lays the nodes in
// itself, once the box is checked and before anything in it runs
// (run::released), each on an empty file of its own in that folder (Pad::put).
// SDL reads that folder, and not what udev says, where a file says that a
// container's manager runs it, so the box has that file too.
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
use rustix::fs::{major, minor, open, Mode, OFlags, CWD};
use rustix::io::Errno;
use rustix::mount::{move_mount, open_tree, MoveMountFlags as Move, OpenTreeFlags};
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{ffi::CString, fs, fs::File, io, os::fd::AsRawFd, process::Command, thread};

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

// The keys to type with, as bits by their codes, from 0 and from 64 on: 1 to 63
// (letters, digits, Enter and their neighbours), and 71 to 83 and 96 (the
// number pad). A controller may have others, such as arrows and "Home".
const TYPED: [u64; 2] = [!1, 0x1_000F_FF80];

// A node to show: where it is, its device and inode, and what its device is
// called, in quotes.
pub struct Pad {
    pub at: PathBuf,
    pub id: (u64, u64),
    pub called: String,
}

// Who hears why a node is not shown: nobody, as of the computer's own keyboard,
// which the person may not open; the log; or the person, where it may be over
// in a moment, or for good.
enum Hears {
    Nobody,
    Log,
    Later,
    Person,
}

// The node `at`, where an app may have it, or why not. What cannot be read is
// refused.
fn allowed(at: PathBuf) -> Result<Pad, (Hears, String)> {
    let log = |e| (Hears::Log, format!("{e}"));
    let node = File::from(open_file(&at).map_err(log)?);
    let opened = open_read_only(by(&node), libc::O_NONBLOCK | libc::O_NOCTTY);
    let seen = node.metadata().map_err(log)?;
    // What is no device has the number 0:0, of which udev has no record.
    let number = format!("{}:{}", major(seen.rdev()), minor(seen.rdev()));
    let udev = read_text(format!("/run/udev/data/c{number}").as_ref(), false);
    let udev = udev.unwrap_or_default();
    let is = |what| udev.lines().any(|l| l == format!("E:ID_INPUT_{what}=1"));
    let device = |what| format!("/sys/dev/char/{number}/device/{what}");
    let device = |what| read_text(device(what).as_ref(), false);
    let called = quoted(clean(&device("name").unwrap_or_default(), NAME));
    match (is("JOYSTICK"), opened) {
        (true, Ok(_)) => {}
        (true, Err(_)) => {
            let why = "so the app cannot use it.";
            let why = format!("Your account may not open the game controller {called}, {why}");
            return Err((Hears::Later, why));
        }
        (false, Ok(_)) => {
            let why = "udev does not call it a game controller";
            return Err((Hears::Log, why.into()));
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

// Has the box `b` show SAM's folder `folder`, which this makes, and gives the
// nodes that go in. Why another one does not, `log` or `tell` gets, the person
// once for each controller, by its event node, as each has one. udev writes its
// record of a device before it gives the person the right to open it, so of one
// that they may not open SAM is sure only after a second.
pub fn show(
    b: &mut Base,
    folder: &Path,
    log: &Log,
    tell: &mut dyn FnMut(&str),
) -> Result<Vec<Pad>, Error> {
    let made = new_private_folder(folder).and_then(|()| open_file(folder));
    b.bind(made.map_err(|e| failed(folder, e))?, AT);
    b.data("/run/host/container-manager", "0444", "SAM\n")?;
    let until = Instant::now() + Duration::from_secs(1);
    let mut pads = Vec::new();
    for node in fs::read_dir(AT).into_iter().flatten().flatten() {
        let name = node.file_name().into_string().unwrap_or_default();
        let event = name.starts_with("event");
        if !event && !name.starts_with("js") {
            continue;
        }
        let pad = loop {
            match allowed(node.path()) {
                Err((Hears::Later, _)) if Instant::now() < until => {
                    thread::sleep(Duration::from_millis(50));
                }
                pad => break pad,
            }
        };
        match pad {
            Ok(pad) => pads.push(pad),
            Err((Hears::Nobody, _)) => {}
            Err((Hears::Log, why)) => {
                let why = format!("SAM does not show the app {AT}/{name}: {why}");
                log.line("SAM", why.as_bytes());
            }
            Err((_, why)) if event => tell(&why),
            Err((_, why)) => log.line("SAM", why.as_bytes()),
        }
    }
    Ok(pads)
}

impl Pad {
    // Lays the node into the box of the process `pid`, on a new empty file in
    // the folder `folder` that the box shows where this computer has the node.
    // It fails with ENODEV where another node is there by now, and with ESTALE
    // where the box shows another file, which no step here gives else.
    //
    // A process of its own does it, with no more rights than SAM has. It enters
    // the user namespace that owns the box's mounts, in which SAM's user is root
    // and which no process of the box is in, and copies the node's mount alone,
    // from mounts of its own. It enters no other namespace of the box, has no
    // right on this computer, runs no program and ends at once.
    pub fn put(&self, pid: i32, folder: &Path) -> io::Result<()> {
        let space = File::open(format!("/proc/{pid}/ns/mnt"))?;
        let file = folder.join(self.at.file_name().unwrap_or_default());
        let file = identity(&File::create_new(file)?)?.0;
        let at = CString::new(self.at.as_os_str().as_encoded_bytes())?;
        let id = self.id;
        let did = |answer| match answer {
            -1 => Err(io::Error::last_os_error()),
            answer => Ok(answer),
        };
        let steps = move || {
            // SAFETY: these calls take numbers alone.
            unsafe {
                let user = did(libc::ioctl(space.as_raw_fd(), libc::NS_GET_USERNS))?;
                did(libc::setns(user, libc::CLONE_NEWUSER))?;
                did(libc::unshare(libc::CLONE_NEWNS))?;
            }
            let node = open_tree(CWD, &at, OpenTreeFlags::OPEN_TREE_CLONE)?;
            if identity(&node)?.0 != id {
                return Err(Errno::NODEV.into());
            }
            // SAFETY: as above.
            did(unsafe { libc::setns(space.as_raw_fd(), libc::CLONE_NEWNS) })?;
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
