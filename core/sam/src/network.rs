// The computer's network in an app's box, where its permissions give it that
// (network.access), and the files by which programs find names there (FILES).
//
// These follow the computer's while the app runs: with another network, or a VPN
// that comes up, the name servers change, and an app that went on with those of
// before would find no names, or ask past the VPN. The programs that change them
// mostly put a new file in the place of the old one, which a mount of the old one
// never shows. So the box shows a folder of SAM's, from the start's own folder
// and read-only, with a copy of each, and in /etc a link to it, as Flatpak does.
// The C libraries look at these files again by their names, and the app's rooms
// show that folder too (rooms.rs).
//
// SAM renews a copy at each change, by the kernel's word (inotify), and looks
// without one only while something is wrong, every 5 seconds. It asks for that
// word once, so a start that gets none at all looks so to its end. It watches the
// file, each link on the way to it, and the folders that these lie in, so it also
// sees one that comes later or whose link leads elsewhere. A mount that is laid
// over a file later it does not see. Where SAM cannot read a file, the app has
// none, and for hosts one with the computer's own names (HOSTS): it never goes on
// with that of before.
//
// The copies end with the start, as the app does where SAM is killed. While SAM
// is stopped, they stay as they are.

use crate::intake::by;
use crate::places::{open_file, resolve, Host};
use crate::{boxes::Base, boxes::HOSTS, failed, log::Log, new_private_folder, quoted};
use crate::{read_most, replace, terminal::ready, Error};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::{read, Errno};
use std::io::{self, ErrorKind, PipeWriter};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::{fs, sync::Arc, time::Duration};

// The files, by their names in /etc, and the folder in the box that holds the
// copies.
const FILES: [&str; 6] = [
    "resolv.conf",
    "hosts",
    "gai.conf",
    "host.conf",
    "services",
    "protocols",
];
const AT: &str = "/run/sam/network";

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

// The copies in SAM's folder `folder`, and what tells of changes, or why nothing
// does.
struct Copies {
    folder: PathBuf,
    host: Host,
    changes: Result<OwnedFd, Errno>,
}

// What renews the copies until this is dropped, which is before their folder
// goes.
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
    // The one socket by which programs find names with systemd's name service, as
    // Flatpak shows it. Another in its folder tells what names all programs look
    // up. Where the service makes a new one while the app runs, as at each start
    // of its own up to systemd 257, nobody answers at this one, and the C library
    // goes on with the next way that nsswitch.conf names, at last resolv.conf.
    b.bind_try(Path::new("/run/systemd/resolve/io.systemd.Resolve"));
    let folder = mine.join("network");
    let made = new_private_folder(&folder).and_then(|()| open_file(&folder));
    b.bind(made.map_err(|e| failed(&folder, e))?, AT);
    for name in FILES {
        // From /etc, so that the link leads there too in a room that shows the
        // box's root at another place.
        let (to, link) = (format!("..{AT}/{name}"), format!("/etc/{name}"));
        b.args(["--symlink", &to, &link]);
    }
    let copies = Copies {
        folder,
        host: host.clone(),
        changes: inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC),
    };
    let said = copies.look();
    said.iter().for_each(|line| tell(line));
    let log = log.clone();
    let follows = io::pipe().and_then(|(ended, end)| {
        let follow = move || copies.follow(&ended, said, &log);
        Ok((end, thread::Builder::new().spawn(follow)?))
    });
    let fail = |e| {
        Error::Failed(format!(
            "SAM cannot follow the network for the app ({e}), so SAM does not start the app"
        ))
    };
    Ok(Follows(Some(follows.map_err(fail)?)))
}

impl Copies {
    // Renews the copies at each change, and every 5 seconds while there is
    // something to say, until the other end of `ended` closes. The log gets each
    // line once, until what it says is over; `said` is what was said already. For
    // changes, SAM looks 20 times a second at most, however many there are beside
    // the files.
    fn follow(&self, ended: &impl AsRawFd, mut said: Vec<String>, log: &Log) {
        let changes = self.changes.as_ref().map_or(-1, |c| c.as_raw_fd());
        loop {
            let wait = if said.is_empty() { -1 } else { 5000 };
            let [ended, changed] = ready([ended.as_raw_fd(), changes], wait);
            if ended {
                return;
            }
            if let (true, Ok(changes)) = (changed, &self.changes) {
                thread::sleep(Duration::from_millis(50));
                // Before the look, so that a change during it leads to another.
                let _ = read(changes, &mut [0; 4096]);
            }
            let now = self.look();
            for line in now.iter().filter(|line| !said.contains(line)) {
                log.line("SAM", line.as_bytes());
            }
            said = now;
        }
    }

    // Watches the files, and only then renews the copies, so that no change is
    // lost between the two. Returns what there is to say.
    fn look(&self) -> Vec<String> {
        let changes = self.changes.as_ref().map_err(|e| *e);
        let watched = changes.and_then(|c| FILES.iter().try_for_each(|name| watch(c, name)));
        let mut said = Vec::from_iter(watched.err().map(|e| {
            format!(
                "SAM is not told when the network changes: {}. So it looks every 5 seconds, and \
                 for that long this app may still ask the name servers from before.",
                io::Error::from(e)
            )
        }));
        for name in FILES {
            if let Err(e) = self.renew(name) {
                said.push(format!(
                    "SAM cannot show the app /etc/{name}, which programs on the network read: {e}."
                ));
            }
        }
        said
    }

    // Makes the copy of the file `name` what the file is now. A copy that is so
    // already stays, as programs that watch it would look again for nothing. One
    // that cannot be made goes. A file that is not there is no error.
    fn renew(&self, name: &str) -> io::Result<()> {
        let (copy, now) = (self.folder.join(name), self.read(name));
        let text = match &now {
            Ok(text) => Some(&text[..]),
            // Without one, programs ask the name servers for localhost.
            Err(_) if name == "hosts" => Some(HOSTS.as_bytes()),
            Err(_) => None,
        };
        let made = text.map(|text| match fs::read(&copy) {
            Ok(old) if old == text => Ok(()),
            _ => replace(&copy, text),
        });
        if !matches!(made, Some(Ok(()))) {
            let _ = fs::remove_file(copy);
        }
        made.unwrap_or(Ok(())).map_err(io::Error::other)?;
        match now {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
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
        read_most(&by(&open_file(&real)?), MOST, true)
    }
}

// Has `changes` tell of each change on the way to the file `name` in /etc: in
// each folder from the root down, as far as they are there, for each link that
// leads there and for the file. It also watches these themselves, as a file that
// is a mount of its own lies in another folder for the kernel. What changes in a
// folder before SAM watches it may change the way, so SAM goes it until it is the
// same twice, but not for ever, as an app may change it without a pause. The
// kernel counts no place twice.
fn watch(changes: &OwnedFd, name: &str) -> Result<(), Errno> {
    let mut before = vec![];
    for _ in 0..10 {
        let mut links = vec![];
        // Of a loop of links, of which Copies::read tells, it watches the links.
        let real = resolve(&Path::new("/etc").join(name), true, &mut links);
        let links = links.into_iter().map(|(link, _)| link);
        let places: Vec<_> = links.chain(real).collect();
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
    Err(Errno::AGAIN)
}
