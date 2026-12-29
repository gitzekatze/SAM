// The computer's network in an app's box, where its permissions give it that
// (network.access), and the files by which programs find names there.
//
// Two of these files follow the computer's while the app runs (FOLLOWED): with
// another network, or a VPN that comes up, the name servers change, and an app
// that went on with those of before would find no names, or ask past the VPN.
// The programs that change them mostly put a new file in the place of the old
// one, which a mount of the old one never shows. So the box shows a folder of
// SAM's, from the start's own folder and read-only, with a copy of each, and in
// /etc a link to it, as Flatpak does. The C libraries look at these files again
// by their names, and the app's rooms show that folder too (rooms.rs).
//
// SAM renews a copy at each change, by the kernel's word (inotify), and never
// looks without one. It watches the file, each link on the way to it, and the
// folders that these lie in, so it also sees one that comes later or whose link
// leads elsewhere. A mount that is laid over a file later it does not see. Where
// SAM cannot read a file, the app has none: it never goes on with that of before.
//
// The copies end with the start, as the app does where SAM is killed. While SAM
// is stopped, they stay as they are.
//
// No network changes the other files (FIXED), so the box shows each as it is at
// the start.

use crate::intake::by;
use crate::places::{open_file, resolve, Host};
use crate::{boxes::Base, failed, log::Log, new_private_folder, open_read_only, quoted};
use crate::{read_most, replace, terminal::ready, Error};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::{read, Errno};
use std::io::{self, ErrorKind, PipeWriter};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::{fs, sync::Arc, time::Duration};

// The files that follow the computer's, by their names in /etc, and the folder
// in the box that holds the copies.
const FOLLOWED: [&str; 2] = ["resolv.conf", "hosts"];
const AT: &str = "/run/sam/network";

const FIXED: [&str; 4] = [
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/services",
    "/etc/protocols",
];

// The most that SAM copies of a file. Lists of hosts to block take many MiB.
const MOST: u64 = 64 << 20;

// Every way in which what lies in a watched folder can become something else, be
// written or get other rights. A link is watched itself, not where it leads.
const CHANGES: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVE)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::DONT_FOLLOW);

// The copies of the files FOLLOWED in SAM's folder `folder`.
struct Copies {
    folder: PathBuf,
    host: Host,
}

// What renews the copies until this is dropped, which is before their folder
// goes; none where SAM cannot renew them.
pub struct Follows(Option<(PipeWriter, JoinHandle<()>)>);

impl Drop for Follows {
    fn drop(&mut self) {
        if let Some((end, thread)) = self.0.take() {
            drop(end);
            let _ = thread.join();
        }
    }
}

// Gives the box `b` the computer's network, and has it show the files, with a
// new folder for the copies in the start's folder `mine`. While the app runs,
// the log alone gets what there is to say, as the app may have the terminal.
pub fn show(
    b: &mut Base,
    host: &Host,
    mine: &Path,
    log: &Arc<Log>,
    tell: &mut dyn FnMut(&str),
) -> Result<Follows, Error> {
    b.args(["--share-net"]);
    // It holds the socket by which systemd's name service answers programs.
    b.bind_try(Path::new("/run/systemd/resolve"));
    for name in FIXED {
        let file = open_read_only(name, libc::O_NONBLOCK | libc::O_NOCTTY).ok();
        if let Some(file) = file.filter(|f| f.metadata().is_ok_and(|m| m.is_file())) {
            b.bind(file.into(), name);
        }
    }
    let folder = mine.join("network");
    let made = new_private_folder(&folder).and_then(|()| open_file(&folder));
    b.bind(made.map_err(|e| failed(&folder, e))?, AT);
    for name in FOLLOWED {
        // From /etc, so that the link leads there too for who sees the box's root
        // at another place, as Bubblewrap does while it builds a room.
        let (to, link) = (format!("..{AT}/{name}"), format!("/etc/{name}"));
        b.args(["--symlink", &to, &link]);
    }
    let (host, log) = (host.clone(), log.clone());
    let copies = Copies { folder, host };
    let changes = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC);
    let said = copies.look(changes.as_ref().ok());
    said.iter().for_each(|line| tell(line));
    let follows = changes.map_err(io::Error::from).and_then(|changes| {
        let (ended, end) = io::pipe()?;
        let follow = move || copies.follow(&ended, &changes, said, &log);
        Ok((end, thread::Builder::new().spawn(follow)?))
    });
    if let Err(e) = &follows {
        tell(&not_followed(e));
    }
    Ok(Follows(follows.ok()))
}

// What there is to say where SAM cannot renew the copies, for `why`.
fn not_followed(why: &io::Error) -> String {
    format!(
        "SAM cannot follow a later change of the network for this app: {why}. After one, such as \
         a VPN that you turn on, start the app again."
    )
}

impl Copies {
    // Renews the copies at each change that `changes` tells of, until the other
    // end of `ended` closes. The log gets each line once, until what it says is
    // over; `said` is what was said already. SAM looks 20 times a second at most,
    // however often something changes beside a file. A signal ends a wait too.
    fn follow(&self, ended: &impl AsRawFd, changes: &OwnedFd, mut said: Vec<String>, log: &Log) {
        loop {
            match ready([ended.as_raw_fd(), changes.as_raw_fd()], -1) {
                [true, _] => return,
                [_, false] => continue,
                _ => thread::sleep(Duration::from_millis(50)),
            }
            // Read before the look, so that a change during it leads to another.
            let _ = read(changes, &mut [0; 4096]);
            let now = self.look(Some(changes));
            for line in now.iter().filter(|line| !said.contains(line)) {
                log.line("SAM", line.as_bytes());
            }
            said = now;
        }
    }

    // Watches the files with `changes`, and only then renews the copies, so that
    // no change is lost between the two. Returns what there is to say.
    fn look(&self, changes: Option<&OwnedFd>) -> Vec<String> {
        let watched = changes.map(|c| FOLLOWED.iter().try_for_each(|name| watch(c, name)));
        let failed = watched.and_then(Result::err);
        let mut said = Vec::from_iter(failed.map(|e| not_followed(&e.into())));
        for name in FOLLOWED {
            if let Err(e) = self.renew(name) {
                said.push(format!(
                    "SAM cannot show the app /etc/{name}, by which programs find names on the \
                     network: {e}."
                ));
            }
        }
        said
    }

    // Makes the copy of the file `name` what the file is now. A copy that is so
    // already stays, as programs that watch it would look again for nothing. One
    // that cannot be made goes. A file that is not there is no error.
    fn renew(&self, name: &str) -> io::Result<()> {
        let copy = self.folder.join(name);
        let renewed = self.read(name).and_then(|now| {
            if fs::read(&copy).is_ok_and(|old| old == now) {
                return Ok(());
            }
            replace(&copy, now).map_err(io::Error::other)
        });
        if renewed.is_err() {
            let _ = fs::remove_file(copy);
        }
        renewed.or_else(|e| match e.kind() {
            ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        })
    }

    // What the file `name` holds, through links that no app could have made: by
    // one, an app that may change a folder on the way would have SAM show it any
    // file of the person's.
    fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let mut ways = vec![];
        let real = resolve(&Path::new("/etc").join(name), false, &mut ways)?;
        if let Some(link) = self.host.laid(&ways) {
            return Err(io::Error::other(format!(
                "an app could have made the link {}. Check where it leads and make it anew as root",
                quoted(link)
            )));
        }
        // Opened with no link on the way by now.
        read_most(&by(&open_file(&real)?), MOST, true)
    }
}

// Has `changes` tell of each change on the way to the file `name` in /etc: in
// each folder from the root down, as far as they are there, for each link that
// leads there and for the file. It also watches these themselves, as a file that
// is a mount of its own lies in another folder for the kernel. What changes in a
// folder before SAM watches it may change the way, so SAM goes it until it is the
// same twice. The kernel counts no place twice.
fn watch(changes: &OwnedFd, name: &str) -> Result<(), Errno> {
    let mut before = vec![];
    loop {
        let mut places = vec![];
        // Of a loop of links, of which Copies::read tells, it watches the links.
        let real = resolve(&Path::new("/etc").join(name), true, &mut places);
        places.extend(real);
        if places == before {
            return Ok(());
        }
        for place in &places {
            let way: Vec<_> = place.ancestors().collect();
            for at in way.into_iter().rev() {
                match inotify::add_watch(changes, at, CHANGES) {
                    Err(Errno::NOENT | Errno::NOTDIR) => break,
                    // A file that SAM may not read. Its folder tells of its rights.
                    Err(Errno::ACCESS) if at == place => break,
                    watched => watched?,
                };
            }
        }
        before = places;
    }
}
