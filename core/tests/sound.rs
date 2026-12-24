// The sound server of a case with `sound_server` (harness.rs), never the
// computer's own: PipeWire with its PulseAudio server, which loads the
// modules its clients ask for, as every distribution's does, a silent
// output, and WirePlumber, which connects what plays to it, without which
// PipeWire answers no client that wants to play.

use super::{daemon, Daemon};
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// Its sockets in the case's runtime folder.
pub const SOCKETS: [&str; 2] = ["pipewire-0", "pulse/native"];

const SETTINGS: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.*       = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-client-device }
    { name = libpipewire-module-access }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-session-manager }
    { name = libpipewire-module-protocol-pulse }
]
context.objects = [
    { factory = spa-node-factory
      args = { factory.name = support.node.driver node.name = Dummy-Driver
               node.group = pipewire.dummy priority.driver = 20000 } }
    { factory = adapter
      args = { factory.name = support.null-audio-sink node.name = silent
               media.class = Audio/Sink audio.position = [ FL FR ] } }
]
pulse.properties = { server.address = [ "unix:native" ] server.dbus-name = "" }
"#;

// Starts it for the case in `work`, waits until it answers on each of its
// sockets and gives each a second name in the runtime folder `runtime`. Its
// own names stay in a folder of its own: its PulseAudio server reaches
// PipeWire by them, so it plays on where a name in `runtime` goes.
pub fn server(work: &Path, runtime: &Path) -> [Daemon; 2] {
    let (own, settings) = (work.join("sound"), work.join("sound.conf"));
    fs::create_dir_all(&own).unwrap();
    fs::write(&settings, SETTINGS).unwrap();
    let start = |program: &str, args: [&str; 2]| {
        let mut c = Command::new(program);
        c.args(args).stdin(Stdio::null()).env_clear();
        c.env("HOME", &own).env("XDG_RUNTIME_DIR", &own);
        // Errors alone; they warn at length of the buses they do without.
        c.env("PIPEWIRE_DEBUG", "1").env("WIREPLUMBER_DEBUG", "1");
        daemon(c)
    };
    let pipewire = start("/usr/bin/pipewire", ["-c", settings.to_str().unwrap()]);
    let until = Instant::now() + Duration::from_secs(20);
    for (socket, second) in SOCKETS.map(|s| (own.join(s), runtime.join(s))) {
        while UnixStream::connect(&socket).is_err() {
            assert!(Instant::now() < until, "no sound server at {socket:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::create_dir_all(second.parent().unwrap()).unwrap();
        fs::hard_link(socket, second).unwrap();
    }
    [pipewire, start("/usr/bin/wireplumber", ["-p", "policy"])]
}

// Whether the computer's PipeWire can refuse to load modules: 1.2 or newer
// ("Linked with libpipewire 1.6.2").
pub fn refuses_modules() -> bool {
    let out = Command::new("/usr/bin/pipewire").arg("--version").output();
    let said = String::from_utf8(out.unwrap().stdout).unwrap();
    let mut version = said.split_whitespace().last().unwrap_or("").split('.');
    let mut number = || version.next().and_then(|n| n.parse::<u32>().ok());
    let version = (number(), number());
    assert!(version.1.is_some(), "PipeWire's version: {said}");
    version >= (Some(1), Some(2))
}
