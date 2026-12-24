// The app's sound, where its permissions give it (desktop.sound), through
// SAM's sound relay (relay()).
//
// The person's sound server lets every program that reaches its PulseAudio
// socket load modules into it, which run outside every box, and PipeWire's
// own socket reaches cameras and other apps' screens. So the app gets
// neither: it gets the socket of a relay, which plays and records for it.
//
// The relay is PipeWire's own PulseAudio server, one for each start, run
// only from PIPEWIRE, the copy of the computer's distribution, never from
// PATH, with SAM's settings alone (CONFIG), in which the loading of modules
// is off; PipeWire knows that setting since 1.2, and each distribution SAM
// supports ships a newer one (Debian 13 the oldest, 1.4.2). As the app
// talks to it, it may fall to the app, so it runs in a box of its own, on
// the base of every box (boxes::base) with both layers: the system
// read-only, no variable of the session, no network, no device, no user
// namespace of its own, no home and no folder of SAM's or of an app; only
// the person's PipeWire socket, by its handle, and the relay's folder,
// "sound" in the start's own folder, by its handle at FOLDER, the one place
// it may write, where it listens. The syscall filter is the app's: the
// unpack box's refuses memfd_create, which PipeWire shares sound through.
//
// The app's box shows the relay's socket alone, read-only, by its handle,
// where a session has its PulseAudio server's, and names it in
// PULSE_SERVER; and the system's settings of ALSA and of PulseAudio's
// library (CLIENT). Without the permission it shows nothing of these. A box
// without sound sets SDL's silent sound, without which games end.
//
// Where the relay cannot run, as no PipeWire is installed or none answers,
// the app starts without sound, as today, and SAM says why on its errors,
// before the app runs; it never gets the sound server's own socket instead.
//
// The relay ends when the start drops its Relay, and with SAM however that
// ends, SIGKILL among it, as the app's box does: Bubblewrap ends with the
// thread that started it, which waits for the start (--die-with-parent),
// and SAM's helper, the first process of the relay's box, asks for its own
// end with Bubblewrap after its own start, starts nothing where SAM has
// ended by then, and takes the box with it. The relay is in a process group
// of its own, so Ctrl-C in SAM's terminal does not end it before the app.

use crate::boxes::{self, Base, Bubblewrap};
use crate::intake::open_folder;
use crate::places::{self, Host};
use crate::Error;
use std::fs::{self, DirBuilder};
use std::io::{self, PipeReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PIPEWIRE: &str = "/usr/bin/pipewire";

// In the relay's box: its settings, and its folder.
const SETTINGS: &str = "/run/sam/sound.conf";
const FOLDER: &str = "/run/sam/sound";

// The relay's settings: a PulseAudio server on its socket in FOLDER alone,
// which loads no module for a client and takes no name on a bus.
const CONFIG: &str = r#"context.properties = { }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.*       = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-protocol-pulse args = { } }
]
pulse.properties = {
    server.address = [ "unix:/run/sam/sound/native" ]
    server.dbus-name = ""
    pulse.allow-module-loading = false
}
"#;

// The system's settings an app's sound library reads, today's SAM's list
// without the sound servers' own.
const CLIENT: [&str; 4] = [
    "/etc/pulse",
    "/etc/alsa",
    "/etc/asound.conf",
    "/usr/share/alsa",
];

// A start's relay while it runs. It ends when this is dropped: SAM ends its
// box, waits for Bubblewrap's end and removes the relay's folder.
pub struct Relay {
    bwrap: Child,
    folder: PathBuf,
    // SAM's end of the helper's report: closed, the helper starts nothing.
    _report: PipeReader,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.bwrap.kill();
        let _ = self.bwrap.wait();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

// Gives the app's box `b` its sound where `sound` says so (see the top of
// this file): through a relay for this start of the person `host`, in a box
// of its own of `bwrap` with SAM's helper from `helper`, its folder made in
// the start's folder `mine`; none without the permission, or where the
// relay cannot run.
pub fn relay(
    b: &mut Base,
    sound: bool,
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    mine: &Path,
) -> Option<Relay> {
    let why = match sound.then(|| started(host, bwrap, helper, mine.join("sound"))) {
        Some(Ok((relay, socket))) => {
            let at = format!("{}/pulse/native", boxes::runtime_folder());
            b.args(["--setenv", "PULSE_SERVER", &format!("unix:{at}")]);
            b.bind(socket, at);
            for place in CLIENT {
                b.bind_try(Path::new(place));
            }
            return Some(relay);
        }
        Some(Err(why)) => Some(why),
        None => None,
    };
    for name in ["SDL_AUDIODRIVER", "SDL_AUDIO_DRIVER"] {
        b.args(["--setenv", name, "dummy"]);
    }
    if let Ok(own) = answering(&host.runtime().join("pulse/native")) {
        b.bind(own, format!("{}/pulse/native", boxes::runtime_folder()));
    }
    if let Some(why) = why {
        let _ = writeln!(
            io::stderr(),
            "sam-jail: warning: The app has no sound: SAM's sound relay could not run ({why}). \
             SAM gives it no sound straight from the sound server, which would let the app load \
             code outside its box."
        );
    }
    None
}

// The relay, once it answers, with its folder `folder`, and its socket.
fn started(
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    folder: PathBuf,
) -> Result<(Relay, OwnedFd), Error> {
    let not = |why: &str| Error::Failed(why.into());
    let fail = |e: io::Error| Error::Failed(e.to_string());
    if !Path::new(PIPEWIRE).is_file() {
        return Err(not("PipeWire is not installed"));
    }
    let server = answering(&host.runtime().join("pipewire-0"));
    let server = server.map_err(|e| not(&format!("PipeWire is not running: {e}")))?;
    // What a killed start of the same number left goes first.
    let _ = fs::remove_dir_all(&folder);
    DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(fail)?;
    let own = open_folder(&folder, libc::O_PATH).map_err(fail)?;
    let mut b = boxes::base(bwrap, host, |_| None, helper, false, false, false)?;
    let system = fs::read_to_string("/etc/os-release").unwrap_or_default();
    if system.contains("\nVERSION_ID=44\n") {
        b.args(["--share-net"]);
    } else if system.contains("\nID=fedora\n") {
        let home = open_folder(host.home(), libc::O_PATH).map_err(fail)?;
        b.bind(home.into(), host.home());
    }
    b.data(Path::new(SETTINGS), "0400", CONFIG)?;
    b.bind(server, format!("{}/pipewire-0", boxes::runtime_folder()));
    b.place(own.into(), Path::new(FOLDER), true);
    b.args(["--as-pid-1"]);
    let (report, write) = io::pipe().map_err(fail)?;
    let mut inside = b.helper(write)?;
    let run = ["--stay", "--write", FOLDER, "--", PIPEWIRE, "-c", SETTINGS];
    inside.extend(run.map(Into::into));
    let mut command = b.command(inside);
    // Its messages may quote the app's.
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let child = command.stderr(Stdio::null()).process_group(0).spawn();
    drop(command);
    let mut relay = Relay {
        bwrap: child.map_err(fail)?,
        folder,
        _report: report,
    };
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(socket) = answering(&relay.folder.join("native")) {
            return Ok((relay, socket));
        }
        if let Some(ended) = relay.bwrap.try_wait().map_err(fail)? {
            return Err(not(&format!("it ended at its start: {ended}")));
        }
        if Instant::now() > until {
            return Err(not("it did not open its socket within 10 s"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

// The socket at `path`, with no link on the way, as a handle, where a
// server answers on it. SAM connects through the handle, as a long path
// does not fit a socket's address.
fn answering(path: &Path) -> io::Result<OwnedFd> {
    let socket = places::open_file(path)?;
    UnixStream::connect(format!("/proc/self/fd/{}", socket.as_raw_fd()))?;
    Ok(socket)
}
