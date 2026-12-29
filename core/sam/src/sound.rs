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
// But for the modules, the relay does for the app what a PulseAudio server does
// for any program: it lists the streams of others, records what they play (a
// sink's monitor), and ends or moves them. SAM says so where it names the
// permission (risk.rs). PipeWire's rule block-record-stream would refuse the app
// all recording, the microphone and what others play together. Only to tell the
// two apart, or to keep the app from ending and moving the streams of others,
// for which PipeWire has no such rule, would SAM need a filter of its own.
//
// The app's box shows the relay's socket alone, read-only, by its handle,
// where a session has its PulseAudio server's, and names it in
// PULSE_SERVER; and the system's settings of ALSA and of PulseAudio's
// library (CLIENT). Without the permission it shows nothing of these. A box
// without sound sets SDL's silent sound, without which games end. Every box
// shows the settings PipeWire's package brings (LIBRARY): the app reaches
// no PipeWire, but one that tries its library may crash without them.
//
// Where the relay cannot run, as no PipeWire is installed or none answers,
// the app starts without sound, and SAM tells the person why,
// before the app runs; it never gets the sound server's own socket instead.
// A PipeWire that hangs lets nobody connect once its queue is full, so SAM
// waits ANSWER at most for each connection and OPEN for the relay's socket,
// about 20 seconds in all at worst. A start that is asked to close meanwhile
// ends after these waits.
//
// The relay ends when the start drops it, and with SAM however that
// ends, SIGKILL among it, as the app's box does: Bubblewrap ends with the
// thread that started it, which waits for the start (--die-with-parent),
// and SAM's helper, the first process of the relay's box, asks for its own
// end with Bubblewrap after its own start, ends too once SAM's end of its
// pipe closes (Base::stays), and takes the box with it. The relay is in a
// process group of its own, so Ctrl-C in SAM's terminal does not end it
// before the app.

use crate::boxes::{self, Base, Beside, Bubblewrap};
use crate::intake::{by, open_folder};
use crate::places::{self, Host};
use crate::{display, new_private_folder, Error};
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const PIPEWIRE: &str = "/usr/bin/pipewire";

// How long a server may take to let SAM connect, and the relay to open its
// socket; both take milliseconds.
const ANSWER: Duration = Duration::from_secs(5);
const OPEN: Duration = Duration::from_secs(10);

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

// The system's settings an app's sound library reads, without the sound
// servers' own.
const CLIENT: [&str; 4] = [
    "/etc/pulse",
    "/etc/alsa",
    "/etc/asound.conf",
    "/usr/share/alsa",
];

const LIBRARY: &str = "/usr/share/pipewire";

// Whether this computer has a PipeWire for the relay, without asking whether it
// answers, for which SAM would have to wait.
pub(crate) fn offered(host: &Host) -> bool {
    let socket = display::socket(&host.runtime().join("pipewire-0"));
    socket.is_some() && Path::new(PIPEWIRE).is_file()
}

// Gives the app's box `b` its sound where `sound` says so (see the top of
// this file): through a relay for this start of the person `host`, in a box
// of its own of `bwrap` with SAM's helper from `helper`, its folder made in
// the start's folder `mine`; none without the permission, or where the
// relay cannot run, of which `tell` gets a line for the person.
pub fn relay(
    b: &mut Base,
    sound: bool,
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    mine: &Path,
    tell: &mut dyn FnMut(&str),
) -> Option<Beside> {
    b.bind_try(Path::new(LIBRARY));
    if sound {
        match started(host, bwrap, helper, &mine.join("sound")) {
            Ok((relay, socket)) => {
                b.socket(socket, "pulse/native", "PULSE_SERVER", "unix:");
                for place in CLIENT {
                    b.bind_try(Path::new(place));
                }
                return Some(relay);
            }
            Err(why) => tell(&format!(
                "warning: The app has no sound: SAM's sound relay could not run ({why}). SAM \
                 gives it no sound straight from the sound server, which would let the app load \
                 code outside its box."
            )),
        }
    }
    for name in ["SDL_AUDIODRIVER", "SDL_AUDIO_DRIVER"] {
        b.args(["--setenv", name, "dummy"]);
    }
    None
}

// The relay, once it answers, with its folder `folder`, which goes with the
// start's, and its socket.
pub(crate) fn started(
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    folder: &Path,
) -> Result<(Beside, OwnedFd), Error> {
    let not = |why: &str| Error::Failed(why.into());
    let fail = |e: io::Error| Error::Failed(e.to_string());
    if !Path::new(PIPEWIRE).is_file() {
        return Err(not("PipeWire is not installed"));
    }
    let server = answering(&host.runtime().join("pipewire-0"));
    let server = server.map_err(|e| not(&format!("PipeWire does not answer: {e}")))?;
    // What a killed start of the same number left goes first.
    let _ = fs::remove_dir_all(folder);
    new_private_folder(folder).map_err(fail)?;
    let own = open_folder(folder, libc::O_PATH).map_err(fail)?;
    let kind = boxes::Kind::App {
        nested_sandboxes: false,
        x86_32: false,
        network: false,
        all_of_usr: false,
    };
    let mut b = boxes::base(bwrap, host, |_| None, helper, kind)?;
    b.data(Path::new(SETTINGS), "0400", CONFIG)?;
    b.bind(server, format!("{}/pipewire-0", boxes::runtime_folder()));
    b.place(own.into(), Path::new(FOLDER), true);
    let (report, write) = io::pipe().map_err(fail)?;
    let mut inside = b.helper(write)?;
    let (sam, _) = b.stays(&mut inside, false).map_err(fail)?;
    let run = ["--write", FOLDER, "--", PIPEWIRE, "-c", SETTINGS];
    inside.extend(run.map(Into::into));
    let mut command = b.command(inside);
    // Its messages may quote the app's.
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let child = command.stderr(Stdio::null()).process_group(0).spawn();
    drop(command);
    let mut relay = Beside {
        child: child.map_err(fail)?,
        end: report,
        sam: Some(sam),
    };
    let until = Instant::now() + OPEN;
    loop {
        if let Ok(socket) = answering(&folder.join("native")) {
            return Ok((relay, socket));
        }
        if let Some(ended) = relay.child.try_wait().map_err(fail)? {
            return Err(not(&format!("it ended at its start: {ended}")));
        }
        if Instant::now() > until {
            return Err(not("it did not open its socket within 10 s"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

// The socket at `path`, with no link on the way, as a handle, where a
// server lets SAM connect to it within ANSWER. SAM connects through the
// handle, as a long path does not fit a socket's address, and on a thread
// of its own, as connecting has no limit in Rust's library (display.rs does
// the same); the thread of a server that hangs stays until SAM ends. The SSH
// agent's socket is had by it too (Host::own_socket).
pub(crate) fn answering(path: &Path) -> io::Result<OwnedFd> {
    let socket = places::open_file(path)?;
    let (own, (tx, rx)) = (socket.try_clone()?, mpsc::channel());
    thread::spawn(move || tx.send(UnixStream::connect(by(&own))));
    let late = |_| io::Error::other(format!("no answer within {} seconds", ANSWER.as_secs()));
    rx.recv_timeout(ANSWER).map_err(late)??;
    Ok(socket)
}
