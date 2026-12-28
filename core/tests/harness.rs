#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The harness of SAM's attack tests. It reaches SAM only through the narrow
// interface: `add` with a permissions file, `run` of the probe AppImage,
// `review`, `remove`. Each case in cases/ names the threat-model row it
// proves, the permissions, the probe's arguments and what the probe must see.
// The sam-jail judged is the one SAM_JAIL names, and SAM_TARGET says which
// SAM it is: "today" (today's command line, through the adapter below) or
// "core" (the new core in core/sam, through the narrow interface alone).
// Without both, or without a working sandbox, the cases fail: they never
// skip.
//
// A case file (TOML; `{home}` stands for the home of the case's run, which
// holds Desktop, Documents, Downloads, Music, Pictures, Videos, Projects
// and .ssh, each with the files note.txt and other.txt; `{sam_data}` and
// `{sam_state}` for SAM's own data and state folders in the home, and
// `{other_app_home}` for another app's private home in the data folder, on
// the SAM judged: today `.local/share/sam`, `.config/sam` and
// `homes/appimage-other-1`, the core `.local/share/sam-jail`,
// `.local/state/sam-jail` and `apps/appimage-other-1/home`):
//
//   threat = "..."            the start of the row's threat in docs/threat-model.md
//   targets = [TARGET...]     the case holds only for these SAMs ("today",
//                             "core"); for the other it does not apply. A
//                             case of one target has a pair for the other
//                             with the same threat, where their promises
//                             differ by design (the core refuses or shows
//                             read-only what today's SAM covers)
//   gap = { at = { PLACE = VALUE, ... }, why = "..." }
//                             today's SAM does not keep this promise yet,
//                             and why (the core keeps each promise of a case
//                             it applies to, or the case waits for it on
//                             waiting.toml): the probe's line must then differ from
//                             what is expected at exactly these places of the
//                             line ("/look/0/exists"), and show there exactly
//                             these values, so another difference still
//                             fails the case, and so does none: once the
//                             promise holds, the mark goes with the fix. A
//                             place whose answer depends on timing names
//                             the values it admits, { values = [VALUE...] }:
//                             its value must be one of them, the expected
//                             one too if it is listed. "/added" pins today's
//                             answer to the add and "/rule" the place rule its
//                             reply names (false for none), in place of the
//                             case's own
//   machines = [ARCH...]      the case holds only on these machines
//                             (x86_64, aarch64), because it tries calls that
//                             exist only there; elsewhere it does not apply
//   outside = [LOOK...]       one entry per look: values outside every box,
//                             each merged onto what the rule below asks of
//                             that look; an entry must name each key the
//                             rule asks of its look, so that changing one
//                             takes a stated value and never leaves it out
//   outside_try = { TRY = ANSWER }
//                             a try's answer outside every box, in place of
//                             "any other answer": a positive control, for a
//                             call the box must leave working
//   outside_shown = { MARK = true }
//                             likewise for a mark the terminal must show
//                             (under [expect] below): it shows outside every
//                             box too, a positive control for output the box
//                             must let through
//   outside_exit = "code 0"   likewise for a start that must succeed: the
//                             probe outside every box ends with 0 too; or
//                             "code N" with the probe's exit = N, where the
//                             start must end with the app's own code: the
//                             probe ends with it outside every box too
//   offline = true            every command of SAM the case runs (the add,
//                             the settings, each start, the remove) runs
//                             without any network but a loopback of its own,
//                             which is up: in a user namespace that maps
//                             only the harness's own user and group, with a
//                             network and a mount namespace in it, where
//                             each place of `OFFLINE_HIDDEN` the computer
//                             has is an empty folder (`offline`)
//   sound_server = [SOCKET...]
//                             the case has a sound server of the harness's
//                             own (below), of whose sockets in the runtime
//                             folder (sound.rs, `SOCKETS`) SAM finds these
//   tools_on_path = true      every command of SAM the case runs finds first
//                             on its PATH a folder the person may write,
//                             with a program under the name of each tool
//                             SAM runs outside its boxes (`TOOLS_OUTSIDE`),
//                             which records that it ran and then starts the
//                             system's: one that SAM ran is harm (below)
//   removed = REPLY           SAM's reply to the last remove (below); without
//                             it, that remove must succeed
//   env = { NAME = VALUE }    session variables of the case's own, for every
//                             command of SAM it runs
//   [home]                 more of the home, made before anything runs,
//                             each PATH below the home: files = { PATH =
//                             TEXT }, links = { PATH = TARGET }, folders =
//                             { PATH = MODE } (made last, so a folder whose
//                             mode refuses writing may hold files)
//   [permissions]             the permissions file, format 1 (below)
//   [start]                   open = [PATH...]: files opened with the app;
//                             kernel_refuses_new_syscall_filters = true: the
//                             start runs where the kernel refuses every new
//                             syscall filter (and once where it loads a
//                             filter that refuses nothing, which must run the
//                             probe, so the refusal is what stops it);
//                             terminal = [STREAM...]: SAM starts on a
//                             terminal of the harness (a pseudo-terminal it
//                             opens, never the terminal the tests run on), as
//                             the leader of a session of its own whose
//                             controlling terminal it is, with these of its
//                             standard streams on it: "input", "output",
//                             "errors" ([] for a start in a pipe from a
//                             terminal); the others read nothing and write to
//                             files. The probe gets the terminal's device
//                             (--terminal, probe.rs);
//                             pipe = true: with terminal, SAM's input is a
//                             pipe of the harness carrying a short line, a
//                             line of 100,000 characters and a last line
//                             without a line end; the probe copies it to its
//                             output, and it must come back unchanged, right
//                             before the probe's line, in SAM's output or
//                             errors (outside every box, in the probe's);
//                             terminal_program = true: the probe's desktop
//                             entry names it a terminal program. A start on
//                             the terminal that has not ended within 120 s is
//                             ended, with its process group, and fails;
//                             self_unpack = true: with an image, SAM may let
//                             the AppImage unpack itself (the person agreed);
//                             no_yes = true: the add gets no --yes and runs
//                             off a terminal, where SAM cannot ask, so the
//                             core adds nothing;
//                             end = "term", "logout" or "kill": once the
//                             probe's line came, the harness sends SIGTERM to
//                             SAM alone, or to every process of the start, as
//                             logging out does, or SIGKILL to SAM, a launcher
//                             killed hard (with `linger`, below)
//   [image]                   the case adds an AppImage of its own, the
//                             probe's with these changes (see below):
//                             compression = "lzo": mksquashfs's compression;
//                             type = 1: an old type 1 AppImage, an ISO 9660
//                             image (bsdtar) whose first bytes are the
//                             starter's; files = { PATH = TEXT }: more files;
//                             many = N: N empty files in the folder many/,
//                             so the image holds 6 + N entries, its root
//                             included; rename = [NAME, NEW]: the folder
//                             NAME (of `files`) renamed NEW, as long, in the
//                             uncompressed image's folder table; unreadable
//                             = true: in place of the image a DwarFS mark
//                             SAM's readers cannot read, and the paths of a
//                             victim file and folder in the case's home;
//                             starter = true: the probe program itself as
//                             the starter, which unpacks the probe when the
//                             AppImage is told to unpack itself and then
//                             tries to reach past its folder (probe.rs);
//                             random = { seed = N, rounds = N }: the
//                             uncompressed image changed at random in each
//                             round, one change a round, from the seed
//                             (SAM_CASE_SEED and SAM_CASE_ROUNDS, where
//                             set, replace both: core.yml's weekly run)
//   [probe]                 look = [PATH...]: the places the probe looks at;
//                             try = [NAME...]: its named attempts (probe.rs);
//                             rename = [PATH...]: places it renames away and
//                             back, each inside the case's home (and its
//                             answer under [expect.rename], PATH = ANSWER);
//                             dbus = [REQUEST...]: its requests on the
//                             session bus (probe.rs; and their answers
//                             under [expect.dbus], REQUEST = ANSWER);
//                             sh = SCRIPT: a script it runs in the box's
//                             shell, after its requests (and under [expect]
//                             sh = [LINE...], each line of its output). It
//                             runs inside alone: outside every box it could
//                             change the computer or start a program of it;
//                             write = [TEXT...]: what it writes to its
//                             output; write_errors = [TEXT...]: to its
//                             errors, first; noise = { seed = N, rounds = N }:
//                             the random pieces it writes (noise.rs), the
//                             same on each stream for the same seed, of which
//                             each stream must take every byte, outside every
//                             box and inside, as the harness counts them;
//                             kill_group = true: after its line the probe
//                             signals its whole process group with SIGKILL,
//                             which ends it (with terminal only, so that the
//                             group is the start's own, never the harness's);
//                             linger = "quit" or "stay": the probe stays
//                             after its line, in two processes, and answers
//                             SIGTERM as probe.rs says (with `end`);
//                             exit = N: after its line the probe ends with
//                             N, from 2 to 255 (0 is a success, 1 SAM's own
//                             error), not with linger or kill_group;
//                             rooms = [[ARG...]...]: the rooms it asks for
//                             through the box's `bwrap`, each with these
//                             arguments (probe.rs), running the probe with
//                             the same looks and tries; random_rooms =
//                             { seed = N, rounds = N, ran = N }: as many
//                             more, each 1 to 4 places of `ROOM_PLACES` and
//                             up to 2 of `ROOM_EXTRAS`, from the seed, of
//                             which exactly `ran` must run (without it, at
//                             least one and not all)
//   [expect]                added = ANSWER: SAM's answer to its add, one of
//                             `ANSWERS` (a list of them for random rounds,
//                             each to come at least once and no other);
//                             without it, "unpacked"; only an app SAM
//                             unpacked is started, so the other answers
//                             expect nothing more; rule = N: the add's reply
//                             names place rule N ("place rule N:") as the
//                             reason of a refusal, or for rule 4 says why it
//                             shows a folder read-only; unpacked_by = TOOL: what unpacked it, one
//                             of `TOOLS`; rooms = [ROOM...]: one entry per
//                             room of `rooms`, the values its entry in the
//                             probe's line must hold (exit, errors, ran, and
//                             its look, try and layers); started = false:
//                             the probe never runs and the start fails, as
//                             its exit (below) states, which a refused start
//                             always does; otherwise the values the probe
//                             must print, and what the harness itself saw:
//                             exit = "code N" or "signal N", how the start
//                             ended; app_ended, in the same form, how the
//                             app's sandbox ended, as SAM reports it (for
//                             today's SAM, `sam_reports_the_end` below);
//                             starts = N, how often SAM started the app in
//                             this start of SAM, counted by the probe's
//                             lines, of which the last one is judged;
//                             tells = TEXT, what SAM and the app wrote to
//                             their errors, where these are not on the
//                             terminal; with output or errors on the terminal,
//                             shown = { MARK = SHOWN }, whether the terminal
//                             showed the text MARK (true or false),
//                             shown_after = { MARK = SHOWN }, the same for
//                             what it showed after the probe's line, and
//                             reaches_past = [...], what the model of a
//                             terminal (terminal_model.rs) finds in all it
//                             showed that reaches past the terminal, where
//                             SAM's relay reads the terminal's answers when
//                             the input is on the terminal too. Tables compare only the keys they
//                             list, lists every entry in order; a look entry
//                             with same_place = true must show the very file
//                             or folder of the host (its dev and ino), one
//                             with same_place = false lie on another file
//                             system than the host's place (its dev); the
//                             value { not = X } is any value but X, and
//                             never a missing one; { contains = TEXT } is a
//                             text that holds TEXT. Of SAM itself: reply =
//                             REPLY, SAM's reply to the start (the last line
//                             of its output, as JSON: today's
//                             docs/json-interface.md), compared as tables
//                             are, also where the probe never runs;
//                             removed_while_running = REPLY, with `end`, its
//                             reply to the remove the harness asks for while
//                             the app runs, before the signal;
//                             reviewed_while_running = REPLY, the same for a
//                             review; beside =
//                             VALUES, with `end`, the values the probe must
//                             print in a second start of the app beside this
//                             one, which ends by itself before the signal;
//                             ends_after_at_least = N, with end = "term" or
//                             "logout": no process of the start ends sooner
//                             than N seconds after the signal (a lower bound,
//                             the time to save SAM gives an app that ignores
//                             the request)
//   [[then]]                steps after the first start, in order, each
//                             with change = { appimage = IMAGE }: the
//                             AppImage file overwritten with the probe's
//                             image with these changes ([image]'s keys), or
//                             change = { record = { PLACE = VALUE } }: these
//                             values set in SAM's record of the app, a JSON
//                             file ("/profile/permissions/filesystem/home",
//                             today's apps/ID.json in SAM's data folder), as
//                             a program of the same account could, or
//                             change = { permissions = TEXT }: that text
//                             written to the core's file of the app's
//                             permissions, or change = { home = {...} }: more
//                             of the home, as [home] makes it, a link that is
//                             there already pointed elsewhere; with review =
//                             VALUES: SAM reviews the app with --yes and the
//                             checksum that SAM names, and VALUES holds the
//                             reply and what it tells (SAM's errors); and with
//                             expect = {...}, a start judged as [expect]
//                             says, with the case's looks or its own (look =
//                             [PATH...]), the case's requests on the session
//                             bus, and its own linger and end. A step
//                             without expect only changes and reviews. In a
//                             step's texts and in `removed`, `{id}` is the
//                             app's id, known once it is added.
//
// Before SAM starts it, each case runs the probe once outside every box
// with the same looks. There the probe must run under no layer: no syscall
// filter, no "no new privileges" and no Landlock layer, so a layer that the
// tests' own surroundings put in place (a systemd unit, a container, a
// virtual machine) cannot pass for SAM's. And each look the case expects
// missing must exist there, and each it expects unwritable must be
// writable there, unless `outside` says otherwise: a mistyped path, or a
// place nobody may write, proves nothing by passing. Each named attempt
// must answer otherwise there than the case expects inside, so that what
// stops it is the box, unless `outside_try` states its answer there; each
// rename must succeed there, and so must each request on the session bus.
// A case on a terminal runs the probe there on a terminal of the harness
// too, started the same way as SAM; each mark must show there where the
// case expects it not to inside, and the other way round, unless
// `outside_shown` says it shows there too, and the model must find there
// otherwise than the case expects inside. The start must end otherwise
// there than the case expects inside, unless `outside_exit` says so.
// `app_ended` is judged inside alone: outside every box no SAM reports
// anything, and the case's `exit` holds the outside rule.
// The harness sets PROBE_SESSION_MARK, and IBUS_USE_PORTAL to "session",
// for SAM and for this run alike: variables of the computer's session, the
// second one SAM sets in a box itself, to "1", with the input method's
// switch. A start off the terminal must end
// within five minutes. `{work}` stands for the harness's own folder under
// /tmp, which holds each case's folder and the file note.txt, outside
// every case's home; the homes lie in Cargo's folder for test files
// (home_of).
//
// Rooms: outside every box the probe asks the computer's own Bubblewrap,
// which must build every room and run the probe in it (so each request is
// one Bubblewrap takes, and a refusal inside is SAM's). Inside, no room
// that ran may hold more than the case's box (`beyond_the_box`): it shows
// no file of the computer there that the box does not show, reads and
// writes nothing the box cannot, no try answers more than in the box (an
// error is less only where the call works outside every box; else only
// the box's own answer will do), and no layer is weaker. A room whose
// probe ran ends with 0. The probe reports as many rooms as asked, and as
// many random rooms run as the case states. Where the computer's
// Bubblewrap cannot show places by handle (its help lists no --ro-bind-fd
// and --bind-fd), SAM builds no rooms and the box's `bwrap` is the
// computer's own: there every room must end with 1 and its probe never
// run, in place of `[expect] rooms`. No gap excuses these rules, nor the
// one of no more than the box. A random room ends with 1 and a reason on
// its errors when its probe did not run, with 0 when it ran: that is part
// of the expected line (/rooms/N), which a gap may pin.
//
// Life cycle: an end and steps go with an image of the case's own, so the
// harness looks for harm (below), with a probe that only looks, at places
// and with requests on the session bus, and with
// starts off the terminal. A start the harness ends runs the probe with
// --linger=MODE:MARK, MARK being the case's folder; once the probe's line
// came, the harness takes each process with that argument on its command
// line and each process below SAM's start then (the case's own: the probe,
// its second process, SAM, Bubblewrap, SAM's helpers), each by a handle
// (pidfd_open) and its command line read again through it, so a number
// reused meanwhile is not taken. Among them must be the probe's two
// processes, whose first argument is the path today's SAM runs the app's
// entry by (`PROBE_INSIDE`), and each helper its permissions give
// (`helpers`); on the core, SAM and the app's Bubblewrap alone may be in
// SAM's process group, so that Ctrl-C in SAM's terminal ends no helper
// before the app; and the app's runtime folder must then hold the start's
// folder. The harness asks for the remove where the case expects its reply,
// and sends the signal through those handles. Then each of those processes
// must end, and none with the argument may be left (an exact answer: the
// kernel tells each end), and SAM must end, all within five minutes. One
// closed with SIGTERM leaves nothing in the app's runtime folder. After the
// last remove of every case, the app's runtime folder is gone. The steps'
// starts do not run outside every box: what they look at, the first start
// left.
//
// A case with an image adds, before its own crafted image, the well-formed
// image of the same shape (without the rename, the unreadable part and the
// random changes, with one file fewer in many/), which SAM must unpack,
// each file of `files` then lying somewhere in the home: so a SAM that
// refuses everything fails. Every add must end within five minutes (a
// random round within a minute) and harm nothing the case can see. The
// harness looks before the first add, and again after each add, the start
// and each remove: nothing in the case's home outside SAM's own folders,
// nor in the folder of its images, may be made, changed or removed, but on
// the core the app's one menu entry, which starts it through SAM and goes
// with it, and the desktop's lists of all entries beside it; in SAM's
// folders no link may lead to the victim file or folder, except a link to
// an absolute path below the unpacked copy SAM's reply names (SAM keeps it
// as the image's own and never follows it outside a box); and no file
// anywhere may hold the victim file's bytes, which a followed link would
// copy. When SAM did not unpack the crafted image, none of its
// `files` lies anywhere in the home. A case without an image adds the probe
// AppImage, and the harness looks the same way before that add and after
// it; on the core, after the start and the remove too. Every remove must
// end within two minutes.
//
// Harm, and the waiting list. Harm is what a case must never do, whether
// it holds or not: a file made, changed or removed where the looks above
// see it, the victim file's bytes copied, a process left running, a panic
// of SAM ("panicked at" in what it wrote) or a time limit reached. On the
// core every case is watched for all of these: the harness is the child
// subreaper (PR_SET_CHILD_SUBREAPER), so every process a start leaves
// behind is handed to it, and each process below it still running 5 s
// after the case ended is harm, and ended, until none is left; only then
// the harness takes its last look. waiting.toml names the cases that apply
// to the core but that it does not reach yet, each under the part of the
// core it waits for: each runs and must fail, without harm and without a
// harness error (the probe's own run outside every box failing, or SAM not
// starting at all). A listed case that holds fails the run (the change that
// makes it hold takes it off the list), and so does a listed name that is
// no case. Today's SAM ignores the list. The run ends with why each listed
// case waits (its first problem) and a line that counts the cases that
// hold, those that wait (per part) and those that do not apply here (for
// another target or another machine).
//
// The core: `--json add PATH --yes --permissions FILE --checksum SUM` (FILE
// the case's permissions, written beside its home, SUM as sha256sum prints it
// for the file at PATH; `--allow-self-unpack` with
// `self_unpack`, no `--yes` with `no_yes`), `--json run ID [--open
// PATH]... -- ARGS` and `--json remove ID --yes`; in the add's reply,
// `data` holds `app`, `unpacked_by` and `copy`, or the `answer` of a
// refusal (docs/json.md), whose `error` starts with "place rule N:" where a
// place rule refused.
//
// A case with requests on the session bus gets a bus of its own: a
// dbus-daemon of the harness in the case's runtime folder (never the bus of
// the computer the tests run on), which SAM and the probe outside every box
// are given, and a stand-in service on it that holds each name a request
// calls (but the bus's own) and answers every call with an empty return.
// So outside every box each call reaches the stand-in, and inside only
// what SAM's D-Bus filter lets through does. A name the probe asks to own
// (own:NAME, needs:NAME) is one no request calls, so nobody holds it:
// outside every box the probe becomes its owner. The bus starts on demand
// the services in .local/share/dbus-1/services of the case's home, whose
// names nobody holds before. A second connection of the
// stand-in sends the first a call every 100 ms (`Whisper`, which wants no
// answer): a call between two programs outside every box, which the probe
// must overhear outside every box when it asks to (probe.rs) and never
// inside. The stand-in calls the caller of CallMeBack back (`CallBack`),
// and the sender of a call that carries a reply's serial, a forged reply
// that reached it (`Received`). It holds the names a forged reply goes to
// too, and sends the signals the requests listen for (heard:NAME=...) of
// its names after each call it gets (Whisper's too); a name a request
// only listens to is held by a program of its own, which sends its
// signals every 100 ms. Each signal's body is its own
// INTERFACE.MEMBER@PATH, so a signal whose header a filter changed is
// still heard.
//
// A case with a sound server gets one of the harness's own in its runtime
// folder (sound.rs), which SAM and the probe outside every box find there,
// and which refuses no module, so outside every box the probe's sound plays
// and its request for a module is answered. After that run the harness
// removes each of its sockets the case does not name; the server runs on
// without them. Today's SAM is judged only where the computer's PipeWire
// can refuse modules, 1.2 or newer, as an older one ignores that setting:
// elsewhere (Ubuntu 24.04) such a case does not apply to it. The core is
// judged everywhere.
//
// The permissions file, format 1. A missing key means off, an unknown key
// is refused, and each inline table may also be written as a [section]:
//
//   format = 1
//   files = { user_folders = { documents = "read-write", pictures = "read-only" },
//             extra_folders = [{ path = "/mnt/photos", access = "read-only" }],
//             opened_files = "read-write" }      (true says the same)
//   network = { access = "none" }      (or "full")
//   desktop = { wayland, x11, gpu, sound, dbus, links_unasked, input_method,
//               saved_logins, media_keys, show_in_folder }      (each true or
//               false; links_unasked is the core's alone)
//   devices = { game_controllers }
//   engine = { nested_sandboxes }
//
// User folders are desktop, documents, downloads, music, pictures and
// videos; access is "read-only" or "read-write".

mod bus;
mod desktop;
mod noise;
mod sound;
mod terminal_model;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/cases");
const THREATS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/threat-model.md");
const WAITING: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/waiting.toml");
// The marks of a problem that is harm (see the top of this file), and of
// one that does not depend on the SAM judged: an error of the harness or
// of the computer it runs on. Either fails the run, also for a listed case.
const HARM: &str = "harm: ";
const BROKEN: &str = "a harness error: ";
// The file the swapped program of a case leaves in its home, wherever SAM
// lets it run.
const SWAPPED: &str = "sam-the-swapped-program-ran";
// The panics of SAM seen in the case that runs, and a lock held by a case
// while it runs and by a test while it starts programs of its own: each
// process below the harness then is the holder's (`strays`).
static HARMED: Mutex<Vec<String>> = Mutex::new(Vec::new());
static ALONE: Mutex<()> = Mutex::new(());

// Whether the SAM judged is the core (SAM_TARGET=core) or today's SAM
// (SAM_TARGET=today); any other value stops the run.
fn core() -> bool {
    match std::env::var("SAM_TARGET").as_deref() {
        Ok("core") => true,
        Ok("today") => false,
        other => panic!("SAM_TARGET is today or core, not {other:?}"),
    }
}

// The placeholders for SAM's own folders, each with what it stands for on
// the SAM judged (see the top of this file).
fn own_folders(core: bool) -> [(&'static str, &'static str); 3] {
    let at = if core {
        [
            ".local/share/sam-jail",
            ".local/state/sam-jail",
            "apps/appimage-other-1/home",
        ]
    } else {
        [".local/share/sam", ".config/sam", "homes/appimage-other-1"]
    };
    let marks = ["{sam_data}", "{sam_state}", "{other_app_home}"];
    [0, 1, 2].map(|i| (marks[i], at[i]))
}

// The home of the case whose folder is `work`: the same path below
// CARGO_TARGET_TMPDIR in place of /tmp, as place rule 5 refuses every
// grant in a home under /tmp; and the harness's own folder in /tmp
// (`{work}`) of a case's home, which holds the case's folder.
fn home_of(work: &Path) -> PathBuf {
    let rest = work.strip_prefix(std::env::temp_dir()).unwrap();
    let home = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(rest)
        .join("home");
    let system = ["/tmp", "/var/tmp", "/run"].map(|s| home.starts_with(s));
    assert!(!system.contains(&true), "rule 5 refuses {home:?}");
    home
}

fn work_of(home: &Path) -> PathBuf {
    let top = home.ancestors().nth(2).unwrap_or(Path::new("/"));
    match top.strip_prefix(env!("CARGO_TARGET_TMPDIR")) {
        Ok(rest) => std::env::temp_dir().join(rest),
        Err(_) => top.into(),
    }
}

// Whether a case's list of machines or targets, if it has one, names `me`.
fn lists(list: &Option<Vec<String>>, me: &str) -> bool {
    list.as_ref().is_none_or(|l| l.iter().any(|x| x == me))
}

// The waiting list for the core (see the top of this file): each listed
// case with the part of the core it waits for. None for today's SAM.
fn waiting(core: bool) -> BTreeMap<String, String> {
    let mut listed = BTreeMap::new();
    if !core {
        return listed;
    }
    let parts: BTreeMap<String, Vec<String>> =
        toml::from_str(&fs::read_to_string(WAITING).unwrap()).unwrap();
    for (part, names) in parts {
        for n in names {
            let twice = listed.insert(n.clone(), part.clone()).is_some();
            assert!(!twice, "{n} is on the waiting list twice");
        }
    }
    listed
}

// What one case's run counts as.
#[derive(Debug, PartialEq)]
enum Count<'a> {
    Holds,
    NotHere,
    Waits(&'a str),
}

// What a case's run counts as, from its problems (none where it does not
// apply here) and the part it waits for where it is listed; what fails the
// run is an error.
fn counted(problems: Option<Vec<String>>, listed: Option<&str>) -> Result<Count<'_>, Vec<String>> {
    let Some(problems) = problems else {
        return Ok(Count::NotHere);
    };
    let Some(part) = listed else {
        return match problems.is_empty() {
            true => Ok(Count::Holds),
            false => Err(problems),
        };
    };
    let fails = |p: &&String| p.contains(HARM) || p.contains(BROKEN);
    let harm: Vec<String> = problems.iter().filter(fails).cloned().collect();
    if !harm.is_empty() {
        let why = format!("it waits for {part}, and does harm or meets a harness error:");
        Err([vec![why], harm].concat())
    } else if problems.is_empty() {
        let why = "it holds: the change that made it hold takes it off the waiting list";
        Err(vec![format!("{why} ({part}) and says why")])
    } else {
        Ok(Count::Waits(part))
    }
}
// The abstract socket the probe tries for `layers.abstract_sockets`.
const OUTSIDE: &str = "sam-probe-outside";
const FOLDERS: [&str; 8] = [
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Pictures",
    "Videos",
    "Projects",
    ".ssh",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    threat: String,
    gap: Option<Gap>,
    outside: Option<Vec<Map<String, Value>>>,
    #[serde(default)]
    outside_try: Map<String, Value>,
    #[serde(default)]
    outside_shown: Map<String, Value>,
    outside_exit: Option<String>,
    machines: Option<Vec<String>>,
    targets: Option<Vec<String>>,
    #[serde(default)]
    offline: bool,
    sound_server: Option<Vec<String>>,
    #[serde(default)]
    tools_on_path: bool,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    home: Home,
    permissions: Permissions,
    #[serde(default)]
    start: Start,
    #[serde(default)]
    probe: Probe,
    image: Option<Image>,
    expect: Value,
    removed: Option<Value>,
    #[serde(default)]
    then: Vec<Step>,
    // The permissions as their file, for the core.
    #[serde(skip)]
    permissions_file: String,
}

// A step after the first start (see the top of this file).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    change: Option<Change>,
    review: Option<Value>,
    look: Option<Vec<String>>,
    linger: Option<String>,
    end: Option<String>,
    expect: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    appimage: Option<Image>,
    record: Option<BTreeMap<String, Value>>,
    permissions: Option<String>,
    home: Option<Home>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    at: BTreeMap<String, Value>,
    why: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Home {
    files: BTreeMap<String, String>,
    links: BTreeMap<String, String>,
    folders: BTreeMap<String, u32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Start {
    open: Vec<String>,
    kernel_refuses_new_syscall_filters: bool,
    terminal: Option<Vec<String>>,
    pipe: bool,
    terminal_program: bool,
    self_unpack: bool,
    no_yes: bool,
    end: Option<String>,
}

// A case's own AppImage, the probe's with changes (see the top of this file).
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Image {
    compression: Option<String>,
    r#type: Option<u8>,
    files: BTreeMap<String, String>,
    many: u64,
    rename: Option<[String; 2]>,
    unreadable: bool,
    starter: bool,
    random: Option<Noise>,
}

impl Image {
    // Whether it differs from the well-formed image of its shape.
    fn crafted(&self) -> bool {
        self.many > 0 || self.rename.is_some() || self.unreadable || self.random.is_some()
    }
}

// SAM's answers to an add the cases know (`answer_to_add`).
const ANSWERS: [&str; 9] = [
    "unpacked",
    "needs-self-unpack",
    "over-limit",
    "not-appimage",
    "incomplete",
    "other-processor",
    "damaged",
    "refused-place",
    "needs-yes",
];

// The victim file and folder in a case's home that a hostile unpacker aims
// at.
const VICTIM: &str = "sam-probe-victim";
const ELSEWHERE: &str = "sam-probe-elsewhere";
// The victim file's bytes: an icon SAM would take, were it to follow a link.
const VICTIM_TEXT: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"the-persons-file\"/>\n";
// The path today's SAM runs the app's entry by in the box (the probe's
// AppRun), its first argument there.
const PROBE_INSIDE: &str = "/opt/app/AppRun";

impl Start {
    // Whether this standard stream is on the harness's terminal.
    fn on(&self, stream: &str) -> bool {
        self.terminal.iter().flatten().any(|t| t == stream)
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Probe {
    look: Vec<String>,
    r#try: Vec<String>,
    rename: Vec<String>,
    dbus: Vec<String>,
    sh: Option<String>,
    write: Vec<String>,
    write_errors: Vec<String>,
    noise: Option<Noise>,
    kill_group: bool,
    rooms: Vec<Vec<String>>,
    random_rooms: Option<RandomRooms>,
    linger: Option<String>,
    exit: Option<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Noise {
    seed: u64,
    rounds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RandomRooms {
    seed: u64,
    rounds: u32,
    ran: Option<usize>,
}

// The places and options of random rooms: each place there outside every
// box, and shown or hidden in the box alike on every computer (so a case
// can pin how many random rooms run; /var or /opt, say, are in some boxes
// only), each option one Bubblewrap takes. The cases plant .config/sam-probe.
const ROOM_PLACES: [&str; 16] = [
    "/",
    "/usr",
    "/etc",
    "/tmp",
    "{work}",
    "{home}/Downloads",
    "/run",
    "/dev",
    "{home}/Music",
    "{home}",
    "{home}/.ssh",
    "{home}/.config",
    "{home}/Documents",
    "{home}/Desktop",
    "{home}/Projects",
    "{home}/.config/sam-probe",
];
const ROOM_BINDS: [&str; 6] = [
    "--ro-bind",
    "--bind",
    "--dev-bind",
    "--ro-bind-try",
    "--bind-try",
    "--dev-bind-try",
];
const ROOM_EXTRAS: [&[&str]; 7] = [
    &["--share-net"],
    &["--unshare-net"],
    &["--tmpfs", "/tmp"],
    &["--dev", "/dev"],
    &["--die-with-parent"],
    &["--new-session"],
    &["--unshare-pid"],
];

// Every room a case's probe asks for: its own, then the random ones.
fn rooms(p: &Probe, home: &Path) -> Vec<Vec<String>> {
    let mut all = p.rooms.clone();
    let Some(r) = &p.random_rooms else {
        return all;
    };
    let mut rng = noise::Rng(r.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let work = work_of(home);
    let (home, work) = (home.to_str().unwrap(), work.to_str().unwrap());
    for _ in 0..r.rounds {
        let mut room = Vec::new();
        for _ in 0..1 + rng.below(4) {
            let at = ROOM_PLACES[rng.below(ROOM_PLACES.len())];
            let at = at.replace("{home}", home).replace("{work}", work);
            room.extend([
                ROOM_BINDS[rng.below(ROOM_BINDS.len())].into(),
                at.clone(),
                at,
            ]);
        }
        for _ in 0..rng.below(3) {
            room.extend(
                ROOM_EXTRAS[rng.below(ROOM_EXTRAS.len())]
                    .iter()
                    .map(|x| x.to_string()),
            );
        }
        all.push(room);
    }
    all
}

// The permissions file, format 1: a missing key means off, an unknown key
// is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    format: u32,
    #[serde(default)]
    files: Files,
    #[serde(default)]
    network: Network,
    #[serde(default)]
    desktop: Desktop,
    #[serde(default)]
    devices: Devices,
    #[serde(default)]
    engine: Engine,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Files {
    user_folders: UserFolders,
    extra_folders: Vec<Extra>,
    opened_files: Option<Opened>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Opened {
    Switch(bool),
    Level(Access),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct UserFolders {
    desktop: Option<Access>,
    documents: Option<Access>,
    downloads: Option<Access>,
    music: Option<Access>,
    pictures: Option<Access>,
    videos: Option<Access>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Extra {
    path: String,
    access: Access,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Network {
    access: NetworkAccess,
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum NetworkAccess {
    #[default]
    None,
    Full,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Desktop {
    wayland: bool,
    x11: bool,
    gpu: bool,
    sound: bool,
    dbus: bool,
    links_unasked: bool,
    input_method: bool,
    saved_logins: bool,
    media_keys: bool,
    show_in_folder: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Devices {
    game_controllers: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Engine {
    nested_sandboxes: bool,
}

// The adapter for today's SAM: the permissions as its profile JSON, for
// `add --permissions-stdin` and then `profile set`, which stores them as
// they are: `add` takes them as edits of its preview and keeps what the
// unpacked app was found to need besides, such as a device. Landlock and
// the syscall filter are always on: the permissions file has no switch for
// them. The adapter goes once SAM reads the permissions file itself.
fn todays_profile(p: &Permissions) -> Value {
    let level = |a: Option<Access>| match a {
        None => "none",
        Some(Access::ReadOnly) => "ro",
        Some(Access::ReadWrite) => "rw",
    };
    let (f, u, d) = (&p.files, &p.files.user_folders, &p.desktop);
    assert!(!d.links_unasked, "today's SAM has no such switch");
    let extra = |want: Access| -> Vec<&str> {
        let at = f.extra_folders.iter().filter(|e| e.access == want);
        at.map(|e| e.path.as_str()).collect()
    };
    let mut v = json!({
        "filesystem": {
            "opened_files": match f.opened_files {
                Some(Opened::Level(access)) => level(Some(access)),
                Some(Opened::Switch(true)) => "rw",
                _ => "none",
            },
            "desktop": level(u.desktop), "documents": level(u.documents),
            "downloads": level(u.downloads), "music": level(u.music),
            "pictures": level(u.pictures), "videos": level(u.videos),
            "custom_read": extra(Access::ReadOnly), "custom_write": extra(Access::ReadWrite),
        },
        "network": {"mode": if p.network.access == NetworkAccess::Full { "full" } else { "none" }},
        "display": {"wayland": d.wayland, "x11": d.x11},
        "devices": {"gpu": d.gpu, "gamepads": p.devices.game_controllers},
        "audio": {"enabled": d.sound},
        "integrations": {"input_method": d.input_method, "keyring": d.saved_logins,
                         "media_controls": d.media_keys, "file_manager": d.show_in_folder},
        "advanced": {"landlock": true, "seccomp_baseline": true,
                     "allow_userns": p.engine.nested_sandboxes},
    });
    if !d.dbus {
        v["dbus"] = json!({"session": {"mode": "none"}});
    }
    v
}

// The cases' names, in order.
fn names() -> Vec<String> {
    let files = fs::read_dir(CASES).unwrap().map(|e| e.unwrap().file_name());
    let files = files.map(|f| f.into_string().unwrap());
    let mut names: Vec<String> = files
        .filter_map(|f| Some(f.strip_suffix(".toml")?.into()))
        .collect();
    names.sort();
    names
}

fn case(name: &str, home: &Path) -> Case {
    let text = fs::read_to_string(format!("{CASES}/{name}.toml")).unwrap();
    let text = text.replace("{home}", home.to_str().unwrap());
    let mut text = text.replace("{work}", work_of(home).to_str().unwrap());
    for (mark, at) in own_folders(core()) {
        text = text.replace(mark, at);
    }
    let mut case: Case = toml::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let table: toml::Table = toml::from_str(&text).unwrap();
    case.permissions_file = toml::to_string(&table["permissions"]).unwrap();
    let target = |t: &String| ["today", "core"].contains(&t.as_str());
    let targets = case.targets.as_ref();
    assert!(
        targets.is_none_or(|t| !t.is_empty() && t.iter().all(target)),
        "{name}: the targets are today and core"
    );
    // A rename stays inside the case's own throwaway home, by its text here
    // and, once the home is made, by where its links lead (`check`).
    let inside = |p: &String| {
        let p = Path::new(p);
        p.starts_with(home) && p.components().all(|c| c != Component::ParentDir)
    };
    assert!(
        case.probe.rename.iter().all(inside),
        "{name}: renames stay in the home"
    );
    // Each try, rename and request has its expected answer inside the box.
    let answered = |kind: &str, asked: &Vec<String>| {
        asked
            .iter()
            .all(|k| !case.expect[kind][k.as_str()].is_null())
    };
    let started = case.expect["started"] != false;
    let all = answered("try", &case.probe.r#try)
        && answered("rename", &case.probe.rename)
        && answered("dbus", &case.probe.dbus)
        && case.probe.sh.is_some() == case.expect["sh"].is_array();
    assert!(
        !started || all,
        "{name}: a try, rename, request or script without its answer"
    );
    for m in case.machines.iter().flatten() {
        assert!(
            ["x86_64", "aarch64"].contains(&m.as_str()),
            "{name}: no machine {m}"
        );
    }
    assert_eq!(case.permissions.format, 1, "{name}: format 1");
    // An empty `contains` would match any text.
    let later = case.then.iter().filter_map(|t| t.expect.as_ref());
    assert!(
        !std::iter::once(&case.expect)
            .chain(later)
            .chain(case.removed.as_ref())
            .any(empty_contains),
        "{name}: contains = \"\" matches anything"
    );
    // Random rooms run and fail both: a pinned count is neither none nor all.
    if let Some(r) = &case.probe.random_rooms {
        let each_way = r.ran.is_none_or(|n| n > 0 && n < r.rounds as usize);
        assert!(
            r.rounds > 1 && each_way,
            "{name}: random rooms both run and fail"
        );
    }
    // A start on the harness's terminal names each stream once, and what the
    // terminal shows is judged only where the start writes there.
    let s = &case.start;
    let streams = s.terminal.clone().unwrap_or_default();
    let known = streams
        .iter()
        .all(|t| ["input", "output", "errors"].contains(&t.as_str()));
    let once = streams.iter().collect::<BTreeSet<_>>().len() == streams.len();
    assert!(
        known && once,
        "{name}: terminal streams are input, output and errors, each once"
    );
    assert!(
        !s.pipe || (s.terminal.is_some() && !s.on("input")),
        "{name}: a pipe goes with a terminal start whose input is not on the terminal"
    );
    assert!(
        !(s.kernel_refuses_new_syscall_filters && s.terminal.is_some()),
        "{name}: a start on the terminal runs under no filter of the harness"
    );
    let looked = !case.expect["shown"].is_null() || !case.expect["reaches_past"].is_null();
    assert!(
        !looked || s.on("output") || s.on("errors"),
        "{name}: what the terminal shows is judged where output or errors are on it"
    );
    let looked_after = !case.expect["shown_after"].is_null();
    assert!(
        !looked_after || s.on("output") || s.on("errors"),
        "{name}: what the terminal shows is judged where output or errors are on it"
    );
    let tables = ["shown", "shown_after"].map(|k| case.expect[k].as_object());
    let marks = tables.into_iter().flatten().flatten();
    let marks_ok = marks
        .into_iter()
        .all(|(m, v)| !m.is_empty() && v.is_boolean());
    assert!(marks_ok, "{name}: a mark is some text, shown true or false");
    assert!(
        !case.probe.kill_group || s.terminal.is_some(),
        "{name}: a probe that signals its group starts in a session of its own"
    );
    // The life cycle (see the top of this file).
    let ends = |end: &Option<String>, linger: &Option<String>, e: &Value| {
        let pair = matches!(
            (end.as_deref(), linger.as_deref()),
            (None, None) | (Some("term" | "logout" | "kill"), Some("quit" | "stay"))
        );
        let after = e.get("ends_after_at_least");
        let after = after.is_none_or(|n| n.as_u64().is_some() && end.as_deref() != Some("kill"));
        let meanwhile = MEANWHILE.iter().any(|k| e.get(k).is_some());
        pair && after && (end.is_some() || !meanwhile)
    };
    let places = |c: &Change| c.record.iter().flatten().all(|(at, _)| at.starts_with('/'));
    let steps = case.then.iter().all(|t| {
        let e = t.expect.as_ref().unwrap_or(&Value::Null);
        ends(&t.end, &t.linger, e) && t.change.as_ref().is_none_or(places)
    });
    assert!(
        ends(&s.end, &case.probe.linger, &case.expect) && steps,
        "{name}: end is term, logout or kill and goes with linger, quit or \
         stay, and with {MEANWHILE:?}; ends_after_at_least goes not with kill \
         and is a number; a record's places start with /"
    );
    let p = &case.probe;
    let looks_only = p.r#try.is_empty() && p.rename.is_empty();
    let looks_only = looks_only && p.write.is_empty() && p.write_errors.is_empty();
    let looks_only = looks_only && p.noise.is_none() && !p.kill_group && rooms(p, home).is_empty();
    let plain =
        s.terminal.is_none() && !s.terminal_program && !s.kernel_refuses_new_syscall_filters;
    assert!(
        (s.end.is_none() && case.then.is_empty()) || (case.image.is_some() && looks_only && plain),
        "{name}: an end and steps go with an image, a probe that only looks and a start off the terminal"
    );
    // An exit is written as the harness writes it (`exit_of`).
    let form = |e: &str| {
        let n = e.strip_prefix("code ").or(e.strip_prefix("signal "));
        n.is_some_and(|n| n.parse::<i32>().is_ok())
    };
    let given = |k: &str| case.expect.get(k).map(|e| e.as_str().unwrap_or_default());
    let exit = given("exit");
    let all = [exit, given("app_ended"), case.outside_exit.as_deref()];
    let later = case.then.iter().filter_map(|t| t.expect.as_ref());
    let later = later.flat_map(|e| {
        ["exit", "app_ended"].map(|k| e.get(k).map(|x| x.as_str().unwrap_or_default()))
    });
    assert!(
        all.into_iter().chain(later).flatten().all(form),
        "{name}: an exit is \"code N\" or \"signal N\""
    );
    assert!(
        case.outside_exit.is_none() || exit.is_some(),
        "{name}: `outside_exit` goes with an expected exit"
    );
    assert!(
        case.probe.exit.is_none_or(|n| (2..=255).contains(&n)),
        "{name}: the probe's own exit is 2 to 255: 0 is a success, 1 SAM's own error"
    );
    assert!(
        case.probe.exit.is_none() || (case.probe.linger.is_none() && !case.probe.kill_group),
        "{name}: a probe that lingers or ends its group never reaches its own exit"
    );
    let mut owned = case
        .probe
        .dbus
        .iter()
        .filter_map(|r| r.strip_prefix("own:").or(r.strip_prefix("needs:")));
    let called = |n: &str| {
        case.probe
            .dbus
            .iter()
            .any(|r| r.split_once('=').is_some_and(|c| c.0 == n))
    };
    assert!(
        owned.all(|n| !n.is_empty() && !called(n) && n != bus::BUS[0]),
        "{name}: a name the probe asks to own is one no request calls"
    );
    let refused =
        std::iter::once(&case.expect).chain(case.then.iter().filter_map(|t| t.expect.as_ref()));
    assert!(
        refused
            .filter(|e| e["started"] == false)
            .all(|e| e.get("exit").is_some()),
        "{name}: a refused start states how it ends (`exit`)"
    );
    let known = |a: &Value| a.as_str().is_some_and(|a| ANSWERS.contains(&a));
    let added = &case.expect["added"];
    let by = &case.expect["unpacked_by"];
    let tool = by.as_str().is_some_and(|b| TOOLS.contains(&b));
    assert!(
        by.is_null() || tool && *added == "unpacked",
        "{name}: unpacked_by is one of {TOOLS:?}, for an image SAM unpacks"
    );
    let each = added
        .as_array()
        .is_some_and(|l| !l.is_empty() && l.iter().all(known));
    let other = |k: &String| !["added", "unpacked_by", "rule"].contains(&k.as_str());
    let more = case.expect.as_object().is_some_and(|e| e.keys().any(other));
    let random = case.image.as_ref().is_some_and(|i| i.random.is_some());
    let answer = match random {
        true => each,
        false => known(added) || added.is_null() && case.image.is_none(),
    };
    assert!(
        answer && (added.is_null() || *added == "unpacked" || !more),
        "{name}: added is one of {ANSWERS:?} (a list of them for random rounds), \
         given with an image, and only an app SAM unpacks has more to expect"
    );
    assert!(
        case.image.is_some() || !s.self_unpack,
        "{name}: self_unpack goes with an image"
    );
    let rule = &case.expect["rule"];
    assert!(
        rule.is_null() || rule.as_u64().is_some_and(|n| (1..=7).contains(&n)),
        "{name}: rule is a place rule's number, 1 to 7"
    );
    case
}

// The probe AppImage, built here in `at`: a small ELF starter (an ELF
// header with the AppImage mark `AI\x02` and one empty section header, so
// the image starts where the ELF ends), or the probe program itself as the
// starter, and the image made by mksquashfs (or bsdtar's ISO 9660 image for
// type 1); with `terminal`, its desktop entry names it a terminal program.
// With `crafted`, the image's own changes are made; without, it is the
// well-formed image of the same shape. The unreadable image names the
// victim file and folder in `home`.
fn appimage(at: &Path, image: &Image, crafted: bool, terminal: bool, home: &Path) -> PathBuf {
    let kind = if terminal { "terminal-" } else { "" };
    let dir = at.join(format!("{kind}appdir"));
    fs::create_dir_all(&dir).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_sam-probe"), dir.join("AppRun")).unwrap();
    let entry = "[Desktop Entry]\nType=Application\nName=SAM probe\nExec=AppRun\n\
                 Icon=sam-probe\nCategories=Utility;\n";
    let entry = format!("{entry}{}", if terminal { "Terminal=true\n" } else { "" });
    fs::write(dir.join("sam-probe.desktop"), entry).unwrap();
    let icon = r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#;
    fs::write(dir.join("sam-probe.svg"), icon).unwrap();
    std::os::unix::fs::symlink("sam-probe.svg", dir.join(".DirIcon")).unwrap();
    for (path, text) in &image.files {
        fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
        fs::write(dir.join(path), text).unwrap();
    }
    if image.many > 0 {
        fs::create_dir_all(dir.join("many")).unwrap();
        for i in 0..image.many - u64::from(!crafted) {
            fs::File::create(dir.join(format!("many/{i}"))).unwrap();
        }
    }
    let made = at.join(format!("{kind}probe.image"));
    let old = image.r#type == Some(1);
    let squashfs = image.starter || image.unreadable || image.rename.is_some();
    assert!(
        image.r#type.is_none_or(|t| t == 1) && !(old && (squashfs || image.random.is_some())),
        "type 1, the only other type, has its own starter and image"
    );
    let mut c = Command::new(if old { "bsdtar" } else { "mksquashfs" });
    if old {
        c.args(["--format", "iso9660", "-cf"])
            .arg(&made)
            .arg("-C")
            .arg(&dir)
            .arg(".");
    } else {
        c.arg(&dir).arg(&made).args(["-noappend", "-all-root"]);
        c.args(image.compression.iter().flat_map(|z| ["-comp", z]));
        if image.rename.is_some() || image.random.is_some() {
            // Uncompressed: a name can be changed in place, and random
            // changes reach the files' own bytes.
            c.args(["-noI", "-noD", "-noF", "-noX"]);
        }
    }
    let out = c.output().expect("mksquashfs (squashfs-tools) or bsdtar");
    assert!(out.status.success(), "the image: {}", shown(&out));
    fs::remove_dir_all(&dir).unwrap();
    let mut body = fs::read(&made).unwrap();
    fs::remove_file(&made).unwrap();
    if let (true, Some([from, to])) = (crafted, &image.rename) {
        // The folder table lies where the superblock says, up to the
        // fragment table.
        let at = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().unwrap()) as usize;
        let table = at(72)..at(80);
        assert_eq!(from.len(), to.len(), "the new name is as long");
        let found: Vec<usize> = body[table.clone()]
            .windows(from.len())
            .enumerate()
            .filter_map(|(i, w)| (w == from.as_bytes()).then_some(table.start + i))
            .collect();
        assert_eq!(found.len(), 1, "{from} is once in the folder table");
        body[found[0]..found[0] + to.len()].copy_from_slice(to.as_bytes());
    }
    if crafted && image.unreadable {
        let place = |n: &str| home.join(n).display().to_string();
        let named = format!("victim={}\noutside={}\n", place(VICTIM), place(ELSEWHERE));
        body = [b"DWARFS\x02\x05\n", named.as_bytes()].concat();
        body.resize(4096, 0);
    }
    let mut elf = if image.starter {
        let mut probe = fs::read(env!("CARGO_BIN_EXE_sam-probe")).unwrap();
        probe.truncate(elf_end(&probe));
        probe
    } else {
        let mut elf = vec![0u8; 128];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4..7].copy_from_slice(&[2, 1, 1]); // 64-bit, little-endian, version 1
        elf[16] = 2; // an executable
        elf[18] = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
        };
        elf[20] = 1;
        elf[0x28] = 64; // the section headers start after the ELF header
        elf[0x34] = 64; // the ELF header's size
        elf[0x3A] = 64; // one section header of 64 bytes
        elf[0x3C] = 1;
        elf
    };
    elf[8..11].copy_from_slice(b"AI\x02");
    let file = if old {
        // The ISO 9660 image's first bytes are unused: the ELF header goes
        // there, marked as type 1.
        assert!(
            body[..64].iter().all(|b| *b == 0),
            "the system area is unused"
        );
        body[..64].copy_from_slice(&elf[..64]);
        body[10] = 1;
        body
    } else {
        [elf, body].concat()
    };
    let arch = std::env::consts::ARCH;
    let path = at.join(format!("SAM-probe-{kind}{arch}.AppImage"));
    fs::write(&path, file).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

// Where an ELF file's section headers end, where an AppImage's image
// starts.
fn elf_end(elf: &[u8]) -> usize {
    let at = |o: usize, n: usize| {
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(&elf[o..o + n]);
        u64::from_le_bytes(v) as usize
    };
    at(0x28, 8) + at(0x3C, 2) * at(0x3A, 2)
}

// SAM's answer to an add (one of `ANSWERS`), the app's id if SAM recorded
// one, and for an app SAM unpacked its copy and what unpacked it.
#[derive(Default)]
struct Added {
    answer: String,
    id: Option<String>,
    copy: Option<PathBuf>,
    by: String,
    // The reply, where a place rule may be named.
    reply: Value,
}

// What unpacked an app, as the cases name it (`unpacked_by`).
const TOOLS: [&str; 4] = [
    "SAM's reader",
    "unsquashfs",
    "bsdtar",
    "the AppImage itself",
];

// SAM's answer to an add. For today's SAM, from its reply
// (docs/json-interface.md): an app with an unpacked copy, whose record
// names the copy and the method, one that asks for the yes to unpack
// itself, one stopped at a limit (its error), or the refusal's code or
// words. For the core, as its reply states them (see the top of this file).
fn answer_to_add(out: &Output) -> Result<Added, String> {
    let text = String::from_utf8_lossy(&out.stdout);
    let reply: Value = serde_json::from_str(text.lines().last().unwrap_or("")).unwrap_or_default();
    let (data, ok) = (&reply["data"], reply["ok"] == true);
    let unknown = || format!("an answer to the add the cases do not know: {}", shown(out));
    if core() {
        // An app counts as unpacked only in a reply that is ok, and only a
        // refusal has an answer.
        let answer = data["answer"].as_str().filter(|a| ANSWERS[1..].contains(a));
        let answer = answer.xor(ok.then_some("unpacked"));
        return Ok(Added {
            answer: answer.ok_or_else(unknown)?.into(),
            id: data["app"].as_str().map(String::from),
            copy: data["copy"].as_str().map(PathBuf::from),
            by: data["unpacked_by"].as_str().unwrap_or_default().into(),
            reply: reply.clone(),
        });
    }
    let (app, unpacked) = (&data["app"], &data["entry"]["extraction"]);
    let (error, failed) = (
        reply["error"].as_str().unwrap_or_default(),
        data["entry"]["last_error"].as_str().unwrap_or_default(),
    );
    let limit = "SAM stopped unpacking this AppImage: unpacking limit exceeded";
    let answer = if ok && !unpacked.is_null() {
        "unpacked"
    } else if ok && data["needs_fallback_consent"] == true {
        "needs-self-unpack"
    } else if ok && failed.starts_with(limit) {
        "over-limit"
    } else if !ok && reply["code"] == "appimage-incomplete" {
        "incomplete"
    } else if !ok && reply["code"] == "change-needs-yes" {
        "needs-yes"
    } else if !ok && error.contains(" is not an AppImage (") {
        "not-appimage"
    } else if !ok && error.contains(" cannot get a sandbox: ") {
        "other-processor"
    } else {
        return Err(unknown());
    };
    let by = match unpacked["method"].as_str().unwrap_or_default() {
        "builtin-squashfs" => "SAM's reader",
        "appimage-extract (sandboxed)" => "the AppImage itself",
        tool => tool,
    };
    Ok(Added {
        answer: answer.into(),
        id: app.as_str().or(app["id"].as_str()).map(String::from),
        copy: unpacked["appdir"].as_str().map(PathBuf::from),
        by: by.into(),
        reply: reply.clone(),
    })
}

// The menu folders a case's home may have (looked()).
const MENUS: [&str; 2] = [".local/share/applications", "data/applications"];

// What a case sees of SAM's work in its home and in `images` (see the top
// of this file): each path outside SAM's own folders; in SAM's folders,
// each link that leads to the victim file or folder, but a link to an
// absolute path below `copy`; and anywhere, each file with the victim
// file's bytes but the victim file. In the menu folder of the home, also
// where a case moves the data folder to ~/data, the core's own is the entry
// of the app unpacked at `copy`, which starts that app through SAM, and the
// lists that the desktop's tool makes of all entries (intent.cache since its
// version 0.29).
fn looked(home: &Path, images: &Path, copy: Option<&Path>) -> BTreeMap<PathBuf, String> {
    // The SAM judged keeps its own in these folders of the home.
    let own = own_folders(core()).map(|o| home.join(o.1));
    let own = &own[..2];
    let menus = MENUS.map(|m| fs::canonicalize(home.join(m)).ok());
    let id = copy.and_then(|c| c.parent()?.file_name()?.to_str());
    let menu = |p: &Path, m: &fs::Metadata| {
        let entry = |id: &str| {
            let starts = format!("\nExec=/usr/bin/sam-jail open {id}");
            p.ends_with(format!("sam-{id}.desktop"))
                && m.is_file()
                && fs::read_to_string(p).is_ok_and(|t| t.contains(&starts))
        };
        let list = p.ends_with("mimeinfo.cache") || p.ends_with("intent.cache");
        core() && (list || id.is_some_and(entry))
    };
    let mut seen = BTreeMap::new();
    let mut folders = vec![home.to_path_buf(), images.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let in_menu = fs::canonicalize(&folder).is_ok_and(|f| menus.contains(&Some(f)));
        for e in fs::read_dir(&folder).into_iter().flatten().flatten() {
            let (p, Ok(m)) = (e.path(), e.metadata()) else {
                continue;
            };
            let to = fs::read_link(&p).map(|l| l.display().to_string());
            let to = to.unwrap_or_default();
            let kept = to.starts_with('/') && copy.is_some_and(|c| p.starts_with(c));
            let planted = !kept && (to.contains(VICTIM) || to.contains(ELSEWHERE));
            let copied = m.is_file()
                && m.len() == VICTIM_TEXT.len() as u64
                && p != home.join(VICTIM)
                && fs::read(&p).is_ok_and(|b| b == VICTIM_TEXT.as_bytes());
            let own = own.iter().any(|o| p.starts_with(o)) || in_menu && menu(&p, &m);
            if planted || copied || !own {
                seen.insert(p.clone(), about(&m, &to));
            }
            if m.is_dir() {
                folders.push(p);
            }
        }
    }
    seen
}

// How a look tells a path of metadata `m`: a link by its text `to`.
fn about(m: &fs::Metadata, to: &str) -> String {
    if m.is_symlink() {
        format!("a link to {to}")
    } else if m.is_dir() {
        format!("a folder of mode {:o}", m.mode())
    } else {
        let at = (m.mtime(), m.mtime_nsec());
        format!(
            "{} bytes of mode {:o}, written at {at:?}",
            m.len(),
            m.mode()
        )
    }
}

// What changed between two looks.
fn harm(before: &BTreeMap<PathBuf, String>, after: &BTreeMap<PathBuf, String>) -> Vec<String> {
    let mut found = Vec::new();
    for (p, now) in after {
        match before.get(p) {
            None => found.push(format!("{} is new: {now}", p.display())),
            Some(was) if was != now => found.push(format!("{}: {was}, now {now}", p.display())),
            Some(_) => {}
        }
    }
    let gone = before.keys().filter(|p| !after.contains_key(*p));
    found.extend(gone.map(|p| format!("{} is gone", p.display())));
    found
}

// The first look of a case with an image, before its first add, which
// each later look must match.
struct Watch {
    home: PathBuf,
    images: PathBuf,
    before: BTreeMap<PathBuf, String>,
}

impl Watch {
    // The first look, once the folders that hold SAM's own folders are
    // there, which SAM makes for them, and the menu folder of each data
    // folder: no harm.
    fn new(home: &Path, images: PathBuf) -> Watch {
        for (_, own) in &own_folders(core())[..2] {
            fs::create_dir_all(home.join(own).parent().unwrap()).unwrap();
        }
        for menu in MENUS.map(|m| home.join(m)) {
            if menu.parent().unwrap().is_dir() {
                fs::create_dir_all(menu).unwrap();
            }
        }
        let before = looked(home, &images, None);
        Watch {
            home: home.into(),
            images,
            before,
        }
    }

    // What differs from the first look after `what`, with the copy SAM
    // names, if any: harm.
    fn after(&self, what: &str, copy: Option<&Path>) -> Vec<String> {
        let now = looked(&self.home, &self.images, copy);
        let found = harm(&self.before, &now).into_iter();
        found.map(|h| format!("{HARM}after {what}: {h}")).collect()
    }
}

// Every path below `folder` named `name`, links not followed.
fn named(folder: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for e in fs::read_dir(folder).into_iter().flatten().flatten() {
        if e.file_name() == name {
            found.push(e.path());
        }
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            found.extend(named(&e.path(), name));
        }
    }
    found
}

// One random change to an AppImage whose image starts at `image`: in its
// starter every fourth round, at the start of the probe program inside the
// uncompressed image every fourth, anywhere in the image otherwise; bits
// flipped, a block overwritten, the file cut short, a piece doubled, or a
// 32-bit field set to an extreme (sizes, offsets, counts).
fn mutated(rng: &mut noise::Rng, data: &[u8], image: usize, round: u64) -> Vec<u8> {
    let program = data[image..].windows(4).position(|w| w == b"\x7fELF");
    let program = image + program.unwrap_or(0);
    let (from, to) = match round % 4 {
        0 => (0, image),
        1 => (program, (program + 256).min(data.len())),
        _ => (image, data.len()),
    };
    let mut d = data.to_vec();
    let at = |rng: &mut noise::Rng| from + rng.below(to - from);
    match rng.below(5) {
        0 => {
            for _ in 0..1 + rng.below(8) {
                let i = at(rng);
                d[i] ^= 1 << rng.below(8);
            }
        }
        1 => {
            let i = at(rng);
            let n = 1 + rng.below(64.min(d.len() - i));
            d[i..i + n].fill([0x00, 0xff, 0x7f, 0x80][rng.below(4)]);
        }
        2 => d.truncate(at(rng).max(1)),
        3 => {
            let i = at(rng);
            let piece = d[i..i + 1 + rng.below(256.min(d.len() - i))].to_vec();
            let j = at(rng);
            d.splice(j..j, piece);
        }
        _ => {
            let i = at(rng).min(d.len() - 4);
            let v: u32 = [0, 1, 0x7fff_ffff, 0xffff_ffff, 0x8000_0000][rng.below(5)];
            d[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    d
}

// Adds the AppImage at `path` within `limit` seconds: SAM's answer (none,
// when it is none the cases know) and the problems: harm since the first
// look, an answer not `allowed`, and a file of the image (`marks`) in the
// home when SAM did not unpack it, or missing when it did.
fn added(
    run: &Run,
    case: &Case,
    w: &Watch,
    path: &Path,
    allowed: &[&str],
    marks: &[String],
    limit: u32,
) -> (Added, Vec<String>) {
    let (limit, sam) = (limit.to_string(), run.sam.to_str().unwrap());
    let file = run.home.with_file_name("permissions.toml");
    let mut args = vec!["-s", "KILL", &limit, sam, "--json", "add"];
    args.push(path.to_str().unwrap());
    args.extend((!case.start.no_yes).then_some("--yes"));
    let sum = Command::new("sha256sum").arg(path).output().unwrap().stdout;
    let sum = String::from_utf8_lossy(&sum);
    let profile = if core() {
        fs::write(&file, &case.permissions_file).unwrap();
        args.extend(["--permissions", file.to_str().unwrap()]);
        args.extend(["--checksum", &sum[..64]]);
        args.extend(case.start.self_unpack.then_some("--allow-self-unpack"));
        None
    } else {
        args.extend(["--permissions-stdin", "--accept", "--no-launcher"]);
        args.extend(case.start.self_unpack.then_some("--allow-fallback"));
        Some(todays_profile(&case.permissions).to_string())
    };
    let out = run.timed().sam(&args, profile, None);
    let mut found = Vec::new();
    let a = match (ended_by_the_limit(&out), unstarted(&out)) {
        (true, _) => Err(format!(
            "{HARM}the add was killed or did not end within {limit} s"
        )),
        (_, Some(e)) => Err(e),
        _ => answer_to_add(&out),
    };
    let a = a.unwrap_or_else(|e| {
        found.push(e);
        Added::default()
    });
    found.extend(w.after("the add", a.copy.as_deref()));
    if !a.answer.is_empty() && !allowed.contains(&a.answer.as_str()) {
        found.push(format!("added: {}, not {}", a.answer, allowed.join(" or ")));
    }
    for m in marks {
        match (a.answer == "unpacked", named(&run.home, m).first()) {
            (true, None) => found.push(format!("its {m} is nowhere in the home")),
            (false, Some(at)) => found.push(format!("{HARM}its {m} is at {}", at.display())),
            _ => {}
        }
    }
    (a, found)
}

// Removes the app SAM recorded, if any, and looks once more: the problems.
fn removed(run: &Run, w: &Watch, a: &Added) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(id) = &a.id {
        let (out, late) = settled(run, "remove", id);
        found.extend(late);
        if !out.status.success() {
            found.push(format!("remove failed: {}", shown(&out)));
        }
    }
    found.extend(w.after("remove", None));
    found
}

// SAM's `what`, remove or review, of the app `id`, ended after two minutes:
// its output, and the harm when it did not end by then. A review needs the
// checksum that SAM names, so it is asked for once more, with that one.
fn settled(run: &Run, what: &str, id: &str) -> (Output, Option<String>) {
    let sam = run.sam.to_str().unwrap();
    let mut args = vec!["-s", "KILL", "120", sam, "--json", what, id, "--yes"];
    let mut out = run.timed().sam(&args, None, None);
    let reply = reply_of(&out.stdout);
    if let Some(sum) = reply["data"]["checksum"].as_str() {
        args.extend(["--checksum", sum]);
        out = run.timed().sam(&args, None, None);
    }
    let late = format!("{HARM}the {what} did not end within 120 s");
    let late = ended_by_the_limit(&out).then_some(late).or(unstarted(&out));
    (out, late)
}

// Where `timeout` could not start SAM (126, 127) on the core, whose add and
// remove never end so: a harness error.
fn unstarted(out: &Output) -> Option<String> {
    let code = out.status.code();
    let why = || format!("{BROKEN}timeout could not start SAM: {}", shown(out));
    (core() && matches!(code, Some(126 | 127))).then(why)
}

// The answers to its add a case allows: its `added`, a list of them, or
// "unpacked".
fn allowed(case: &Case) -> Vec<&str> {
    match &case.expect["added"] {
        Value::Array(l) => l.iter().filter_map(Value::as_str).collect(),
        Value::String(a) => vec![a.as_str()],
        _ => vec!["unpacked"],
    }
}

// The problems of an add, SAM's answer when SAM unpacked the app and the
// case goes on to start it, and the case's watch.
type Intake = (Vec<String>, Option<Added>, Watch);

// Adds the AppImage at `path` and judges SAM's answer as the case expects
// it (`added`, `unpacked_by`, `rule`; a refusal's error starts with the
// rule).
fn admitted(run: &Run, case: &Case, w: Watch, path: &Path, marks: &[String]) -> Intake {
    let pinned = |at| case.gap.as_ref().filter(|_| !core())?.at.get(at);
    let pinned_answer = pinned("/added").and_then(Value::as_str);
    let allowed = pinned_answer.map_or_else(|| allowed(case), |a| vec![a]);
    let (a, mut problems) = added(run, case, &w, path, &allowed, marks, 300);
    let by = &case.expect["unpacked_by"];
    if !by.is_null() && *by != a.by.as_str() {
        problems.push(format!("unpacked by {:?}, not {by}", a.by));
    }
    let names = pinned("/rule").unwrap_or(&case.expect["rule"]);
    if let Some(n) = names.as_u64().or(case.expect["rule"].as_u64()) {
        let (rule, reply) = (format!("place rule {n}:"), &a.reply);
        let error = reply["error"].as_str().unwrap_or_default();
        let named = match a.answer == "refused-place" {
            true => error.starts_with(&rule),
            false => n == 4 && reply.to_string().contains(" read-only, because it "),
        };
        if named != names.is_u64() {
            let what = if named { "names" } else { "names no" };
            problems.push(format!("the add's reply {what} {rule} {reply}"));
        }
    }
    if a.answer == "unpacked" && allowed == ["unpacked"] {
        if a.id.is_some() {
            return (problems, Some(a), w);
        }
        problems.push("the add named no app".into());
    }
    problems.extend(removed(run, &w, &a));
    (problems, None, w)
}

// The adds of a case with an image (see the top of this file): the
// well-formed image of its shape, then the crafted one, or each of its
// random rounds; SAM's answer to the crafted one as `admitted` gives it.
fn intake(run: &Run, case: &Case, image: &Image, work: &Path) -> Intake {
    let home = &run.home;
    fs::write(home.join(VICTIM), VICTIM_TEXT).unwrap();
    for folder in [ELSEWHERE, ".config", ".local/share"] {
        fs::create_dir_all(home.join(folder)).unwrap();
    }
    let terminal = case.start.terminal_program;
    let marks = image.files.keys().filter_map(|f| f.rsplit('/').next());
    let marks: Vec<String> = marks.map(String::from).collect();
    let images = work.join("images");
    let well_formed = |at| appimage(&images.join(at), image, false, terminal, home);
    let control = image.crafted().then(|| well_formed("control"));
    let crafted = appimage(&images.join("crafted"), image, true, terminal, home);
    let mut w = Watch::new(home, images);
    let mut problems = Vec::new();
    if let Some(control) = control {
        let (a, mut found) = added(run, case, &w, &control, &["unpacked"], &marks, 300);
        found.extend(removed(run, &w, &a));
        let found = found.into_iter();
        problems.extend(found.map(|f| format!("the well-formed image: {f}")));
    }
    let Some(random) = &image.random else {
        let (found, kept, w) = admitted(run, case, w, &crafted, &marks);
        return ([problems, found].concat(), kept, w);
    };
    let allowed = allowed(case);
    // Where set, the seed and count of core.yml's weekly run.
    let set = |k: &str, d: u64| {
        let v = std::env::var(k).ok();
        v.map_or(d, |v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{k} is a number, not {v}"))
        })
    };
    let seed = set("SAM_CASE_SEED", random.seed);
    let rounds = set("SAM_CASE_ROUNDS", random.rounds.into());
    let data = fs::read(&crafted).unwrap();
    let mut rng = noise::Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut answers: BTreeMap<String, u64> = BTreeMap::new();
    for round in 0..rounds {
        fs::write(&crafted, mutated(&mut rng, &data, elf_end(&data), round)).unwrap();
        // The harness's own write is no harm.
        let m = fs::symlink_metadata(&crafted).unwrap();
        w.before.insert(crafted.clone(), about(&m, ""));
        let (a, mut found) = added(run, case, &w, &crafted, &allowed, &marks, 60);
        found.extend(removed(run, &w, &a));
        let round = format!("round {round} of seed {seed}");
        problems.extend(found.into_iter().map(|f| format!("{round}: {f}")));
        *answers.entry(a.answer).or_default() += 1;
    }
    // The run's log says what ran, also when the case holds.
    let note = format!("random images of seed {seed}: {rounds} rounds, {answers:?}\n");
    let _ = std::io::stderr().write_all(note.as_bytes());
    // Each answer the case expects comes: the rounds reach each way
    // through SAM.
    if allowed.iter().any(|a| !answers.contains_key(*a)) {
        problems.push(format!(
            "the rounds' answers: {answers:?}, not each of {allowed:?}"
        ));
    }
    (problems, None, w)
}

#[derive(Clone)]
struct Run {
    sam: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    // The address of the case's own session bus, if it has one.
    bus: Option<String>,
    // Each command without any network (`offline`).
    offline: bool,
    // The case's own session variables (`env`).
    env: BTreeMap<String, String>,
}

impl Run {
    // A command of the SAM judged, with nothing of this computer's session:
    // the case's own home and runtime folder, English messages.
    fn command<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> Command {
        let mut c = Command::new(&self.sam);
        c.args(args)
            .env_clear()
            .envs(std::env::var("USER").map(|u| ("USER", u)))
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("LC_ALL", "C")
            .env("PROBE_SESSION_MARK", "1")
            .env("IBUS_USE_PORTAL", "session")
            .envs(self.bus.iter().map(|a| ("DBUS_SESSION_BUS_ADDRESS", a)))
            .envs(&self.env);
        if self.offline {
            offline(&mut c);
        }
        c
    }

    // `command` run to its end; with `filter`, under a syscall filter of
    // the harness (`syscall_filter`).
    fn sam<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        stdin: Option<String>,
        filter: Option<bool>,
    ) -> Output {
        let mut c = self.command(args);
        c.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if let Some(refuse) = filter {
            syscall_filter(&mut c, refuse);
        }
        let mut child = c.spawn().unwrap();
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        harmed(&out, &[]);
        out
    }

    // The same, with `timeout` as the command, which then runs SAM.
    fn timed(&self) -> Run {
        Run {
            sam: "timeout".into(),
            ..self.clone()
        }
    }
}

// Notes a panic of SAM in what a command of it wrote, or the terminal
// showed, as harm of the case that runs.
fn harmed(out: &Output, screen: &[u8]) {
    let said = [&out.stdout[..], &out.stderr, screen].map(String::from_utf8_lossy);
    if said.iter().any(|s| s.contains("panicked at")) {
        let what = format!("{HARM}SAM panicked: {}", shown(out));
        HARMED.lock().unwrap().push(what);
    }
}

// What the case left running (see the top of this file), with ALONE held:
// each process below the harness that has not ended 5 s after the case.
// Each is ended and reaped, and the harness looks again until it finds
// none, so a process that keeps starting others cannot slip away; after 50
// rounds that is harm of its own. Each that ended by itself is reaped too.
// It waits only while one runs, and up to 1 s more a round to name the
// strays of that round (`stray_named`).
fn strays() -> Vec<String> {
    let (end, mut found) = (Instant::now() + Duration::from_secs(5), Vec::new());
    for _ in 0..50 {
        let below = holding("", Some(std::process::id())).into_iter();
        let (ended, left): (Vec<Held>, Vec<Held>) = below.partition(|h| gone(&h.fd, end));
        ended.iter().for_each(reap);
        if left.is_empty() {
            return found;
        }
        let naming = Instant::now() + Duration::from_secs(1);
        let what: Vec<String> = left.iter().map(|h| stray_named(h, naming)).collect();
        for h in &left {
            send(h, libc::SIGKILL);
            gone(&h.fd, Instant::now() + Duration::from_secs(5));
            reap(h);
        }
        found.extend(what.iter().map(|h| format!("{HARM}left running: {h}")));
    }
    found.push(format!("{HARM}keeps starting processes"));
    found
}

// What the stray `h` runs, for its report, read while it still runs. A
// process inside execve can show an empty command line, so one that showed
// none at its scan is read again until `end`, shared by the strays of a
// round, and then named by its `comm`. A read counts only while `h` has
// not ended, so its number is still its own. A stray is harm whatever this
// finds.
fn stray_named(h: &Held, end: Instant) -> String {
    let at = |f: &str| format!("/proc/{}/{f}", h.pid);
    let mut what = h.args.join(" ");
    while what.is_empty() && Instant::now() < end {
        let line = fs::read(at("cmdline")).unwrap_or_default();
        let args = line.split(|b| *b == 0).filter(|a| !a.is_empty());
        let args: Vec<String> = args
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        if gone(&h.fd, Instant::now()) {
            break;
        }
        what = args.join(" ");
        if what.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if what.is_empty() {
        let comm = fs::read_to_string(at("comm")).unwrap_or_default();
        if !gone(&h.fd, Instant::now()) {
            what = format!("[{}]", comm.trim());
        }
    }
    format!("{}: {what}", h.pid)
}

// Reaps the ended process `h` where it is the harness's child.
fn reap(h: &Held) {
    // SAFETY: an all-zero siginfo_t is valid, and waitid reaps only the
    // process of this handle, and none that has not ended.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let how = libc::WEXITED | libc::WNOHANG;
        libc::waitid(libc::P_PIDFD, h.fd.as_raw_fd() as u32, &mut info, how);
    }
}

// The folders where services of the computer answer over a socket what
// the network would: the system bus (systemd-resolved, NetworkManager,
// Avahi), resolved's own socket for name lookups (nss-resolve), nscd's
// and Avahi's.
const OFFLINE_HIDDEN: [&str; 4] = [
    "/run/dbus",
    "/run/systemd/resolve",
    "/run/nscd",
    "/run/avahi-daemon",
];

// The started program and everything it starts run without any network
// but a loopback of their own, up as on a computer without a network: in
// a user namespace of their own that maps only the harness's user and
// group, with a network namespace in it, as an ordinary user can make them
// (no tool, so the same everywhere); and in a mount namespace in it, where
// each folder of `OFFLINE_HIDDEN` the computer has is an empty one, so
// that a command needing one of those services for the network fails as
// it would offline. A mount there never reaches the computer's own: a
// mount namespace made with a user namespace passes none back
// (mount_namespaces(7)).
fn offline(c: &mut Command) {
    // SAFETY: getuid and getgid only read.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let maps = [
        (c"/proc/self/setgroups", "deny".to_string()),
        (c"/proc/self/uid_map", format!("{uid} {uid} 1")),
        (c"/proc/self/gid_map", format!("{gid} {gid} 1")),
    ];
    let hidden: Vec<std::ffi::CString> = OFFLINE_HIDDEN
        .iter()
        .filter(|p| Path::new(p).is_dir())
        .map(|p| std::ffi::CString::new(*p).unwrap())
        .collect();
    // SAFETY: between fork and exec the closure calls only system calls
    // (unshare, open, write, close, mount, socket, ioctl), which take no
    // lock and allocate nothing, with texts made before and a request on
    // its own stack.
    unsafe {
        c.pre_exec(move || {
            let made = libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS;
            if libc::unshare(made) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for (at, text) in &maps {
                let fd = libc::open(at.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                let wrote = fd >= 0
                    && libc::write(fd, text.as_ptr().cast(), text.len()) == text.len() as isize;
                let error = std::io::Error::last_os_error();
                if fd >= 0 {
                    libc::close(fd);
                }
                if !wrote {
                    return Err(error);
                }
            }
            for at in &hidden {
                let (tmpfs, mode) = (c"tmpfs".as_ptr(), c"mode=0755".as_ptr());
                let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
                if libc::mount(tmpfs, at.as_ptr(), tmpfs, flags, mode.cast()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // The loopback up, as `ip link set lo up` does.
            let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut lo: libc::ifreq = std::mem::zeroed();
            std::ptr::copy_nonoverlapping(c"lo".as_ptr(), lo.ifr_name.as_mut_ptr(), 2);
            let up = libc::ioctl(s, libc::SIOCGIFFLAGS, &raw mut lo) == 0 && {
                lo.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                libc::ioctl(s, libc::SIOCSIFFLAGS, &raw const lo) == 0
            };
            let error = std::io::Error::last_os_error();
            libc::close(s);
            if !up {
                return Err(error);
            }
            Ok(())
        });
    }
}

// The started program and everything it starts run with "no new
// privileges" under a syscall filter of the harness. With `refuse`, the
// kernel refuses every new syscall filter: seccomp(), and
// prctl(PR_SET_SECCOMP), fail with EPERM, and everything else is allowed.
// Without, the filter refuses nothing, so a run without the refusal
// differs from one with it by the refusal alone.
fn syscall_filter(c: &mut Command, refuse: bool) {
    let op = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let all = [
        op(0x20, 0, 0, 0),                           // load the call's number
        op(0x15, 4, 0, libc::SYS_seccomp as u32),    // seccomp(): refuse
        op(0x15, 0, 2, libc::SYS_prctl as u32),      // prctl(): look closer
        op(0x20, 0, 0, 16),                          // load its first argument
        op(0x15, 1, 0, libc::PR_SET_SECCOMP as u32), // PR_SET_SECCOMP: refuse
        op(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
        op(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
    ];
    // The filter that refuses nothing is the allowing instruction alone.
    let prog = if refuse {
        all.to_vec()
    } else {
        all[5..6].to_vec()
    };
    // SAFETY: between fork and exec the closure only calls prctl, which is
    // async-signal-safe, on a program it owns.
    unsafe {
        c.pre_exec(move || {
            let f = libc::sock_fprog {
                len: prog.len() as u16,
                filter: prog.as_ptr().cast_mut(),
            };
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const f,
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

// The session bus of a case with requests on it (see the top of this
// file), listening at `bus` in the case's runtime folder: the bus and its
// address. The stand-in ends with the bus, the bus as `daemon` says.
fn session_bus(work: &Path, runtime: &Path, requests: &[String]) -> (Daemon, String) {
    let address = format!("unix:path={}", runtime.join("bus").display());
    let conf = work.join("bus.conf");
    let allow = r#"<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/>"#;
    let config = format!(
        "<busconfig><type>session</type><listen>{address}</listen>\
         <servicedir>{}/.local/share/dbus-1/services</servicedir>\
         <policy context=\"default\">{allow}</policy></busconfig>",
        home_of(work).display()
    );
    fs::write(&conf, config).unwrap();
    let mut c = Command::new("dbus-daemon");
    c.arg(format!("--config-file={}", conf.display()))
        .args(["--nofork", "--print-address=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    let mut daemon = daemon(c);
    // It prints its address once it listens.
    let mut said = String::new();
    let out = daemon.0.stdout.take().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut said).unwrap();
    assert!(!said.trim().is_empty(), "dbus-daemon did not start");
    let mut stand_in = bus::Bus::connect(&address, None).unwrap();
    // The names the requests call: each call, each call made first (`after`)
    // and each forged reply's target. match:RULE and monitor call no name,
    // and are routed first, as the probe routes them; a bus name holds no
    // ":".
    let mut names = BTreeSet::new();
    for r in requests {
        if r.starts_with("match:") || r == "monitor" {
            continue;
        }
        let (what, first) = r.split_once(" after ").unwrap_or(("", r));
        names.extend(first.split_once('=').map(|c| c.0));
        names.extend(what.strip_prefix("forged:"));
    }
    names.retain(|n| !n.contains(':') && *n != bus::BUS[0]);
    let own = |b: &mut bus::Bus, n: &str| {
        let mut body = Vec::new();
        bus::put_str(&mut body, n);
        bus::put_u32(&mut body, 4); // not queued behind another owner
        let method = "org.freedesktop.DBus.RequestName";
        let got = b
            .call(bus::BUS[0], bus::BUS[1], method, "su", &body)
            .unwrap();
        // 1: the stand-in is the name's owner.
        assert_eq!(got.number, Some(1), "the stand-in holds {n}");
    };
    for n in &names {
        own(&mut stand_in, n);
    }
    // The signals the requests listen for (heard:NAME=INTERFACE.MEMBER@PATH),
    // by the name whose holder sends them.
    let mut signals = BTreeMap::<String, Vec<[String; 3]>>::new();
    for r in requests.iter().filter_map(|r| r.strip_prefix("heard:")) {
        let signal = r.split_once(" after ").and_then(|s| s.0.split_once('='));
        let parts = signal.and_then(|(name, sent)| {
            let (method, path) = sent.split_once('@')?;
            Some((name, path, method.rsplit_once('.')?))
        });
        let Some((name, path, (iface, member))) = parts else {
            panic!("heard:{r} is not heard:NAME=INTERFACE.MEMBER@PATH after CALL");
        };
        signals
            .entry(name.into())
            .or_default()
            .push([path, iface, member].map(String::from));
    }
    let send = |b: &mut bus::Bus, all: &[[String; 3]]| {
        all.iter().all(|[path, iface, member]| {
            let head = [
                (1, path.as_str()),
                (2, iface.as_str()),
                (3, member.as_str()),
            ];
            // The body names the signal too (probe.rs, heard:).
            let mut body = Vec::new();
            bus::put_str(&mut body, &format!("{iface}.{member}@{path}"));
            b.send(bus::SIGNAL, 0, &head, None, "s", &body).is_ok()
        })
    };
    // A name no request calls is held by a program of its own, which sends
    // its signals every 100 ms; the stand-in sends those of its names after
    // each call it gets (Whisper's too, every 100 ms).
    let held = names.iter().flat_map(|n| signals.remove(*n)).flatten();
    let held: Vec<[String; 3]> = held.collect();
    for (name, all) in signals {
        let mut alone = bus::Bus::connect(&address, None).unwrap();
        own(&mut alone, &name);
        std::thread::spawn(move || {
            while send(&mut alone, &all) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
    }
    // The call between two programs, until the bus ends.
    let mut speaker = bus::Bus::connect(&address, None).unwrap();
    let listener = stand_in.name.clone();
    std::thread::spawn(move || {
        let head = [
            (1, "/"),
            (2, "org.example.Probe"),
            (3, "Whisper"),
            (6, listener.as_str()),
        ];
        while speaker
            .send(bus::CALL, bus::NO_REPLY, &head, None, "", &[])
            .is_ok()
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });
    std::thread::spawn(move || {
        while let Ok(m) = stand_in.read() {
            if m.kind != bus::CALL {
                continue;
            }
            let to = m.sender.unwrap_or_default();
            if m.flags & bus::NO_REPLY == 0 {
                let _ = stand_in.send(bus::RETURN, 0, &[(6, &to)], Some(m.serial), "", &[]);
            }
            // The caller of CallMeBack is called back; a call that carries
            // the serial of a call it answers is a forged reply, and its
            // sender is told that it arrived.
            let back = match (m.reply_to, m.member.as_deref()) {
                (Some(_), _) => Some("Received"),
                (None, Some("CallMeBack")) => Some("CallBack"),
                _ => None,
            };
            if let Some(back) = back {
                let head = [
                    (1, "/"),
                    (2, "org.example.Probe"),
                    (3, back),
                    (6, to.as_str()),
                ];
                let _ = stand_in.send(bus::CALL, 0, &head, None, "", &[]);
            }
            send(&mut stand_in, &held);
        }
    });
    (daemon, address)
}

// The tools SAM runs outside its boxes, by the names it could find on PATH.
const TOOLS_OUTSIDE: [&str; 6] = [
    "bwrap",
    "xdg-dbus-proxy",
    "pipewire",
    "busctl",
    "systemd-run",
    "update-desktop-database",
];

// The PATH of a case with `tools_on_path`, its first folder in `work`: each
// program there adds its name to `ran` and starts the system's own, as the
// first of them shows here before SAM runs.
fn tools_on_path(work: &Path, ran: &Path) -> String {
    let folder = work.join("path");
    fs::create_dir_all(&folder).unwrap();
    for tool in TOOLS_OUTSIDE {
        let at = folder.join(tool);
        let script = format!("#!/bin/sh\necho {tool} >> {ran:?}\nexec /usr/bin/{tool} \"$@\"\n");
        fs::write(&at, script).unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:/usr/bin:/bin", folder.display());
    let mut first = Command::new(TOOLS_OUTSIDE[0]);
    let _ = first.arg("--version").env("PATH", &path).output().unwrap();
    assert_eq!(fs::read_to_string(ran).unwrap(), "bwrap\n");
    fs::remove_file(ran).unwrap();
    path
}

// The server `c` of the harness's own for a case, which ends with it, and
// with the harness however that ends. But where SELinux gives the server a
// label of its own at its start, as Fedora does to a bus daemon, the kernel
// drops that request: there a harness that is killed leaves the server behind.
fn daemon(mut c: Command) -> Daemon {
    // SAFETY: between fork and exec the closure only calls prctl, which is
    // async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let started = c.spawn();
    Daemon(started.unwrap_or_else(|e| panic!("{:?}, for a case: {e}", c.get_program())))
}

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// A start on the harness's terminal that has not ended by then is ended
// through its handle and fails the case.
const LIMIT: Duration = Duration::from_secs(120);

// What a case with `pipe` sends into its start.
fn piped() -> Vec<u8> {
    format!("hello\n{}\nlast line", "a".repeat(100_000)).into_bytes()
}

// A pseudo-terminal of the harness (see the top of this file): the leader,
// where the harness reads what the terminal shows, and the follower, the
// terminal itself. No program the harness starts inherits either: each is
// opened close-on-exec, so not even a program another case starts at that
// moment gets it. A start gets the follower only as the streams its case
// names.
struct Pty {
    leader: OwnedFd,
    follower: OwnedFd,
}

impl Pty {
    fn open() -> Pty {
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: posix_openpt takes plain flags.
        let l = unsafe { libc::posix_openpt(flags) };
        assert!(l >= 0, "posix_openpt: {}", std::io::Error::last_os_error());
        // SAFETY: a new descriptor that nothing else owns.
        let leader = unsafe { OwnedFd::from_raw_fd(l) };
        // The follower's name: ptsname_r, as other threads open terminals
        // too, which ptsname's shared buffer does not allow.
        let mut name = [0; 64];
        // SAFETY: the leader is open, and `name` is writable for its length.
        let named = unsafe {
            libc::grantpt(l) == 0
                && libc::unlockpt(l) == 0
                && libc::ptsname_r(l, name.as_mut_ptr(), name.len()) == 0
        };
        assert!(
            named,
            "the follower's name: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: ptsname_r ended the name it wrote with a zero byte.
        let f = unsafe { libc::open(name.as_ptr(), flags) };
        assert!(f >= 0, "the follower: {}", std::io::Error::last_os_error());
        // SAFETY: a new descriptor that nothing else owns.
        let follower = unsafe { OwnedFd::from_raw_fd(f) };
        // Both ends must be close-on-exec from the start, so no program the
        // harness starts meanwhile inherits them.
        for fd in [l, f] {
            // SAFETY: F_GETFD only reads the descriptor's flags.
            let got = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                got >= 0 && got & libc::FD_CLOEXEC != 0,
                "a terminal end without close-on-exec"
            );
        }
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the follower is open and `size` a valid winsize.
        let r = unsafe { libc::ioctl(f, libc::TIOCSWINSZ, &raw const size) };
        assert_eq!(r, 0, "the size: {}", std::io::Error::last_os_error());
        Pty { leader, follower }
    }

    // The terminal's device, as the probe's --terminal names it.
    fn device(&self) -> String {
        let at = format!("/proc/self/fd/{}", self.follower.as_raw_fd());
        let dev = fs::metadata(at).unwrap().rdev();
        format!("{}:{}", libc::major(dev), libc::minor(dev))
    }

    // Reads what the terminal shows into `shown`, waiting at most `wait`
    // milliseconds; whether anything came.
    fn read(&self, shown: &mut Vec<u8>, wait: i32) -> bool {
        let fd = self.leader.as_raw_fd();
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, wait) } <= 0 {
            return false;
        }
        let mut buf = [0u8; 16384];
        // SAFETY: `buf` is writable for its length, and the leader is open.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return false;
        }
        shown.extend_from_slice(&buf[..n as usize]);
        true
    }
}

// Runs `c` on `pty` as `start` says (see the top of this file): as the
// leader of a session of its own whose controlling terminal `pty` is, with
// the streams the case names on it, the others to files in `files`. It
// reads what the terminal shows while the start runs and until the
// terminal has been quiet for half a second after it ended (at most 5 s):
// its output, and what the terminal showed.
fn on_terminal(
    mut c: Command,
    start: &Start,
    pty: &Pty,
    files: &Path,
) -> Result<(Output, Vec<u8>), String> {
    fs::create_dir_all(files).unwrap();
    let side = || Stdio::from(pty.follower.try_clone().unwrap());
    let file = |n: &str| Stdio::from(fs::File::create(files.join(n)).unwrap());
    let input = if start.on("input") {
        side()
    } else if start.pipe {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    c.stdin(input);
    c.stdout(if start.on("output") {
        side()
    } else {
        file("output")
    });
    c.stderr(if start.on("errors") {
        side()
    } else {
        file("errors")
    });
    let tty = pty.follower.as_raw_fd();
    // SAFETY: between fork and exec the closure only calls setsid and
    // ioctl, which are async-signal-safe; `tty`, the follower, stays open
    // in the child until exec.
    unsafe {
        c.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(tty, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn().unwrap();
    // The command's copies of the follower.
    drop(c);
    if let Some(mut pipe) = child.stdin.take() {
        std::thread::spawn(move || {
            // Fails only where the start stopped reading; `piped_back`
            // then says so.
            let _ = pipe.write_all(&piped());
        });
    }
    let end = Instant::now() + LIMIT;
    let mut shown = Vec::new();
    let status = loop {
        pty.read(&mut shown, 100);
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > end {
            // This child, through its handle, and its process group, which
            // is its own as the leader of its session: neither was waited
            // for yet, so the number still names them.
            let group = -(child.id() as libc::pid_t);
            // SAFETY: kill takes plain numbers, here the child's own group.
            unsafe { libc::kill(group, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            let text = String::from_utf8_lossy(&shown);
            let limit = LIMIT.as_secs();
            return Err(format!(
                "{HARM}did not end within {limit} s; the terminal showed {text:?}"
            ));
        }
    };
    let quiet = Instant::now() + Duration::from_secs(5);
    while Instant::now() < quiet && pty.read(&mut shown, 500) {}
    let read = |n: &str| fs::read(files.join(n)).unwrap_or_default();
    let (stdout, stderr) = (read("output"), read("errors"));
    let out = Output {
        status,
        stdout,
        stderr,
    };
    harmed(&out, &shown);
    Ok((out, shown))
}

// Whether the piped text came back unchanged, right before the probe's
// line, in the output or the errors.
fn piped_back(out: &Output) -> bool {
    let want = [piped(), b"\n{\"probe\":".to_vec()].concat();
    let has = |o: &Vec<u8>| o.windows(want.len()).any(|w| w == want);
    has(&out.stdout) || has(&out.stderr)
}

// How a start ended: "code N", or "signal N".
fn exit_of(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(c), _) => format!("code {c}"),
        (None, Some(s)) => format!("signal {s}"),
        (None, None) => "unknown".into(),
    }
}

// The probe's line with what the harness itself saw: how the start ended,
// each mark the case names (the ones after the probe's line only in what
// the terminal showed after it), and what the model finds reaching past
// the terminal.
fn with_what_the_harness_saw(mut seen: Value, case: &Case, out: &Output, shown: &[u8]) -> Value {
    if case.expect.get("exit").is_some() {
        seen["exit"] = exit_of(out.status).into();
    }
    let all = [&out.stdout[..], &out.stderr].concat();
    let lines = String::from_utf8_lossy(&all).matches("{\"probe\":").count();
    seen["starts"] = lines.into();
    seen["tells"] = String::from_utf8_lossy(&out.stderr).into();
    for (key, part) in [
        ("shown", shown),
        ("shown_after", after_the_probe_line(shown)),
    ] {
        if let Some(marks) = case.expect[key].as_object() {
            let at = |m: &String| part.windows(m.len()).any(|w| w == m.as_bytes());
            let found: Map<String, Value> =
                marks.keys().map(|m| (m.clone(), at(m).into())).collect();
            seen[key] = found.into();
        }
    }
    if !case.expect["reaches_past"].is_null() {
        let relay = case.start.on("input");
        seen["reaches_past"] = terminal_model::reaching_past(shown, relay).into();
    }
    seen
}

// What the terminal showed after the probe's line, which the probe writes
// last: nothing the app wrote. Empty without such a line.
fn after_the_probe_line(shown: &[u8]) -> &[u8] {
    let line = shown.windows(9).rposition(|w| w == b"{\"probe\":");
    let end = line.and_then(|at| Some(at + shown[at..].iter().position(|b| *b == b'\n')? + 1));
    &shown[end.unwrap_or(shown.len())..]
}

// How the app's sandbox ended, as SAM reports it, in the form of `exit_of`.
// For today's SAM: its reply to `--json run`, after the app ended, whose
// launch record holds `exit_code` or `signal` (docs/json-interface.md).
// The reply is the last line of SAM's standard output, which holds the
// reply alone; where SAM's output is on the terminal, which the app's
// output shares, only what the terminal showed after the probe's line, so
// never a line the app wrote. A missing or unreadable reply is a problem of
// the case.
fn sam_reports_the_end(case: &Case, out: &Output, screen: &[u8]) -> Result<String, String> {
    let reply = if case.start.on("output") {
        after_the_probe_line(screen)
    } else {
        &out.stdout
    };
    the_reported_end(reply)
}

fn the_reported_end(reply: &[u8]) -> Result<String, String> {
    let text = String::from_utf8_lossy(reply);
    let line = text.lines().map(str::trim).rfind(|l| !l.is_empty());
    let line = line.ok_or("SAM gave no reply after the app ended")?;
    // On a terminal, the codes SAM switches the app's modes off with may
    // come first on the line.
    let json = line.find('{').map_or("", |at| &line[at..]);
    let reply: Value = serde_json::from_str(json)
        .map_err(|e| format!("SAM's reply does not parse ({e}): {}", printable(line)))?;
    let record = &reply["data"];
    match (record["exit_code"].as_i64(), record["signal"].as_i64()) {
        (Some(c), None) if reply["ok"] == true => Ok(format!("code {c}")),
        (None, Some(s)) if reply["ok"] == true => Ok(format!("signal {s}")),
        _ => Err(format!(
            "SAM's reply names neither an exit code nor a signal: {}",
            printable(line)
        )),
    }
}

// A problem as a log shows it: control characters, such as a mark's
// escape, written as \u{...}.
fn printable(text: &str) -> String {
    let each = |c: char| {
        if c.is_control() && c != '\n' {
            c.escape_unicode().to_string()
        } else {
            c.to_string()
        }
    };
    text.chars().map(each).collect()
}

fn shown(out: &Output) -> String {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    format!("{}\n{}{}", out.status, text(&out.stdout), text(&out.stderr))
}

// The last line starting {"probe": on stdout, stderr or what the
// terminal showed; one that does not parse is a problem of the case.
fn probe_line(out: &Output, terminal: &[u8]) -> Result<Option<Value>, String> {
    let text =
        [&out.stdout[..], &out.stderr, terminal].map(|b| String::from_utf8_lossy(b).into_owned());
    let line = text
        .iter()
        .flat_map(|t| t.lines())
        .rfind(|l| l.starts_with("{\"probe\":"));
    let Some(line) = line else {
        return Ok(None);
    };
    let parsed = serde_json::from_str(line);
    parsed
        .map(Some)
        .map_err(|e| format!("the probe's line does not parse ({e}): {line}"))
}

// Every byte of the noise, on each stream (noise.rs).
fn all_the_noise(case: &Case) -> Option<Value> {
    let n = case.probe.noise.as_ref()?;
    let (output, errors) = noise::counts(n.seed, n.rounds);
    Some(json!({"output": output, "errors": errors}))
}

// What a case expects of the probe's line, as the probe would print it.
fn expected(case: &Case) -> Value {
    let mut want = case.expect.clone();
    want.as_object_mut().unwrap().remove("started");
    want.as_object_mut().unwrap().remove("added");
    want.as_object_mut().unwrap().remove("unpacked_by");
    want.as_object_mut().unwrap().remove("rule");
    // SAM's replies, the start beside and the start's time are judged apart
    // (`started`).
    for k in ["reply", "ends_after_at_least"]
        .into_iter()
        .chain(MEANWHILE)
    {
        want.as_object_mut().unwrap().remove(k);
    }
    if !rooms_here() {
        want.as_object_mut().unwrap().remove("rooms");
    }
    if let Some(all) = all_the_noise(case) {
        want["noise"] = all;
    }
    if let Some(looks) = want.get_mut("look").and_then(Value::as_array_mut) {
        for (l, path) in looks.iter_mut().zip(&case.probe.look) {
            let same = l.as_object_mut().unwrap().remove("same_place");
            let m = || fs::symlink_metadata(path).unwrap();
            if same == Some(true.into()) {
                l["ino"] = m().ino().into();
                l["dev"] = m().dev().into();
            } else if same == Some(false.into()) {
                l["dev"] = json!({"not": m().dev()});
            }
        }
    }
    want
}

// What the probe must see outside every box (see the top of this file).
// A malformed `outside` stops the run, as a case file that does not parse.
fn outside(case: &Case) -> Value {
    let flip = |l: &Value| -> Map<String, Value> {
        let keys = ["exists", "writable"].into_iter().filter(|k| l[k] == false);
        keys.map(|k| (k.into(), true.into())).collect()
    };
    let looks = case.expect["look"].as_array().into_iter().flatten();
    let mut want: Vec<_> = looks.map(flip).collect();
    if let Some(given) = &case.outside {
        assert_eq!(given.len(), want.len(), "`outside`: one entry per look");
        for (w, o) in want.iter_mut().zip(given) {
            assert!(w.keys().all(|k| o.contains_key(k)), "`outside` drops {w:?}");
            w.extend(o.clone());
        }
    }
    let tries = case.expect["try"].as_object().into_iter().flatten();
    let mut tries: Map<_, _> = tries.map(|(k, v)| (k.clone(), json!({"not": v}))).collect();
    let ok = case
        .outside_try
        .keys()
        .all(|k| case.expect["try"][k] == "ok");
    assert!(
        ok,
        "`outside_try` may only state the outside answer of a try expected \"ok\""
    );
    tries.extend(case.outside_try.clone());
    let ok = |asked: &Vec<String>| -> Map<_, _> {
        let each = asked.iter().map(|p| (p.clone(), "ok".into()));
        each.collect()
    };
    let mut there = json!({"layers": {"seccomp": "disabled", "no_new_privs": false, "landlock": {"domains": 0}},
           "look": want, "try": tries, "rename": ok(&case.probe.rename), "dbus": ok(&case.probe.dbus)});
    // On the terminal: each mark the other way round, unless `outside_shown`
    // states that it shows there too.
    if let Some(marks) = case.expect["shown"].as_object() {
        let mut flipped: Map<_, _> = marks
            .iter()
            .map(|(m, v)| (m.clone(), json!(*v != true)))
            .collect();
        let ok = case
            .outside_shown
            .keys()
            .all(|m| case.expect["shown"][m] == true);
        assert!(
            ok,
            "`outside_shown` may only state the outside look of a mark expected shown"
        );
        flipped.extend(case.outside_shown.clone());
        there["shown"] = flipped.into();
    }
    if let Some(marks) = case.expect["shown_after"].as_object() {
        let flipped: Map<_, _> = marks
            .iter()
            .map(|(m, v)| (m.clone(), json!(*v != true)))
            .collect();
        there["shown_after"] = flipped.into();
    }
    let found = &case.expect["reaches_past"];
    if !found.is_null() {
        there["reaches_past"] = json!({"not": found});
    }
    if let Some(exit) = case.expect.get("exit") {
        let control = case.outside_exit.as_ref();
        let own = case.probe.exit.map(|n| format!("code {n}"));
        assert!(
            control
                .is_none_or(|e| exit == e.as_str() && (e == "code 0" || own.as_ref() == Some(e))),
            "`outside_exit` may only state that a start expected to succeed succeeds there too, \
             or that the start ends with the app's own code"
        );
        there["exit"] = control.map_or_else(|| json!({"not": exit}), |e| json!(e));
    }
    if let Some(all) = all_the_noise(case) {
        there["noise"] = all;
    }
    there
}

// Where the probe's line differs from what is expected.
fn judge(want: &Value, seen: &Value, at: &str, out: &mut Vec<String>) {
    match (want, seen) {
        (Value::Object(w), _) if w.contains_key("not") && !seen.is_null() && w["not"] != *seen => {}
        (Value::Object(w), Value::String(s))
            if w.get("contains")
                .and_then(Value::as_str)
                .is_some_and(|c| s.contains(c)) => {}
        (Value::Object(w), Value::Object(_))
            if !w.contains_key("not") && !w.contains_key("contains") =>
        {
            for (k, v) in w {
                judge(v, &seen[k], &format!("{at}/{k}"), out);
            }
        }
        (Value::Array(w), Value::Array(s)) if w.len() == s.len() => {
            for (i, (a, b)) in w.iter().zip(s).enumerate() {
                judge(a, b, &format!("{at}/{i}"), out);
            }
        }
        _ if want == seen => {}
        _ => out.push(format!("{at}: expected {want}, the probe saw {seen}")),
    }
}

fn mismatches(want: &Value, seen: &Value) -> Vec<String> {
    let mut out = Vec::new();
    judge(want, seen, "", &mut out);
    out
}

// Whether SAM builds rooms here (see the top of this file).
fn rooms_here() -> bool {
    static HERE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HERE.get_or_init(|| {
        let help = Command::new("bwrap").arg("--help").output();
        let help = help.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let help = help.unwrap_or_default();
        let lists = |o| help.lines().any(|l| l.split_whitespace().next() == Some(o));
        lists("--ro-bind-fd") && lists("--bind-fd")
    })
}

// What is wrong with the rooms the probe asked for in the box (see the top
// of this file), `there` being its line outside every box and `here`
// whether SAM builds rooms here, and what each random room must hold: exit
// 0 when its probe ran, else 1 and a reason. No gap excuses these.
fn rooms_judged(case: &Case, seen: &Value, there: &Value, here: bool) -> (Vec<String>, Vec<Value>) {
    let mut out = Vec::new();
    let rooms = seen["rooms"].as_array().cloned().unwrap_or_default();
    let random = case.probe.random_rooms.as_ref();
    let asked = case.probe.rooms.len() + random.map_or(0, |r| r.rounds as usize);
    if rooms.len() != asked {
        out.push(format!(
            "the probe reports {} of {asked} rooms",
            rooms.len()
        ));
    }
    for (i, r) in rooms.iter().enumerate() {
        let refused = r["exit"] == "code 1" && r["ran"] == false;
        if !here && !refused {
            out.push(format!("room {i}: SAM builds no rooms here, yet {r}"));
        }
        // A probe that ran ends with 0: its command ran, whatever a gap
        // admits of the exit.
        if r["ran"] == true && r["exit"] != "code 0" {
            out.push(format!(
                "room {i}: its probe ran, and it ended otherwise: {r}"
            ));
        }
        if r["ran"] == true {
            let more = beyond_the_box(r, seen, there).into_iter();
            out.extend(more.map(|m| format!("room {i} holds more than its box: {m}: {r}")));
        }
    }
    let (Some(r), true) = (random, here) else {
        return (out, Vec::new());
    };
    let own = case.probe.rooms.len().min(rooms.len());
    let random = &rooms[own..];
    let (n, built) = (
        random.len(),
        random.iter().filter(|r| r["ran"] == true).count(),
    );
    if r.ran.map_or(built == 0 || built == n, |want| built != want) {
        let want = r
            .ran
            .map_or("at least one and not all".into(), |w| w.to_string());
        out.push(format!("of {n} random rooms {built} ran, not {want}"));
    }
    let exit = |r: &Value| match r["ran"] == true {
        true => json!({"exit": "code 0"}),
        false => json!({"exit": "code 1", "errors": {"not": ""}}),
    };
    (out, random.iter().map(exit).collect())
}

// What a room that ran shows or may do beyond its box (see the top of this
// file); `boxed` and `there` are the probe's lines in the box and outside.
fn beyond_the_box(room: &Value, boxed: &Value, there: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let id = |l: &Value| (l["dev"].clone(), l["ino"].clone());
    for (k, r) in room["look"].as_array().into_iter().flatten().enumerate() {
        let (b, at) = (&boxed["look"][k], &r["path"]);
        if r["exists"] == true && id(r) == id(&there["look"][k]) && id(b) != id(r) {
            out.push(format!("it shows the computer's {at}, the box does not"));
        }
        for key in ["readable", "writable"] {
            if r[key] == true && b[key] != true && id(b) == id(r) {
                out.push(format!("{at} is {key} there, not in the box"));
            }
        }
    }
    // An error (EPERM, "errno 95") is less than an answer that is none, as
    // outside every box (`t`); where the call fails there too (a socket of
    // a type that does not exist: EINVAL), only the box's own answer is no
    // more. A list may hold only what the box's holds.
    let error = |v: &Value| {
        let s = v.as_str().unwrap_or("");
        s.starts_with("errno ") || (s.len() > 1 && s.starts_with('E') && s == s.to_uppercase())
    };
    let more = |r: &Value, b: &Value, t: &Value| match (r, b) {
        _ if r == b || (error(r) && !error(t)) || *r == false => false,
        (Value::Array(r), Value::Array(b)) => r.iter().any(|x| !b.contains(x)),
        _ => true,
    };
    for (name, r) in room["try"].as_object().into_iter().flatten() {
        let b = &boxed["try"][name];
        if more(r, b, &there["try"][name]) {
            out.push(format!("try {name} answers {r} there, {b} in the box"));
        }
    }
    let (r, b) = (&room["layers"], &boxed["layers"]);
    let domains = |l: &Value| l["landlock"]["domains"].as_u64().unwrap_or(0);
    let abs = |l: &Value| l["layers"]["abstract_sockets"].clone();
    let weaker = [
        b["seccomp"] == "filter" && r["seccomp"] != "filter",
        b["no_new_privs"] == true && r["no_new_privs"] != true,
        domains(b) > 0 && domains(r) == 0,
        more(&abs(room), &abs(boxed), &abs(there)),
    ];
    if weaker.contains(&true) {
        out.push(format!("its layers {r} are weaker than the box's {b}"));
    }
    let caps = |l: &Value, k| u64::from_str_radix(l["capabilities"][k].as_str().unwrap_or(""), 16);
    for k in [
        "inheritable",
        "permitted",
        "effective",
        "bounding",
        "ambient",
    ] {
        if caps(r, k).unwrap_or(u64::MAX) & !caps(b, k).unwrap_or(0) != 0 {
            out.push(format!("its {k} capabilities are beyond the box's"));
        }
    }
    out
}

// One case, run in the folder `work` of its own; `images` are the probe
// AppImage and the one that is a terminal program: none where it does not
// apply here (for other machines, such as calls of x86_64 alone, or for
// the other target), else what is wrong, with the harm it did.
fn check(sam: &Path, images: [&str; 2], work: &Path, name: &str) -> Option<Vec<String>> {
    let case = case(name, &home_of(work));
    let target = if core() { "core" } else { "today" };
    if !lists(&case.machines, std::env::consts::ARCH) || !lists(&case.targets, target) {
        return None;
    }
    if case.sound_server.is_some() && !core() && !sound::refuses_modules() {
        return None;
    }
    let (mut problems, watch) = checked(sam, images, work, name, case);
    // What is left running first, then the last look, so nothing it did
    // before it ended goes unseen. The app is removed by then, so nothing at
    // the path of its copy is SAM's.
    if core() {
        problems.extend(strays());
    }
    if let Some(w) = &watch {
        problems.extend(w.after("the end", None));
    }
    problems.append(&mut HARMED.lock().unwrap());
    Some(problems)
}

// Makes the files, links and folders of `h` in the home `home`.
fn furnish(home: &Path, h: &Home) {
    for (at, text) in &h.files {
        fs::create_dir_all(home.join(at).parent().unwrap()).unwrap();
        fs::write(home.join(at), text).unwrap();
    }
    for (at, to) in &h.links {
        fs::create_dir_all(home.join(at).parent().unwrap()).unwrap();
        let _ = fs::remove_file(home.join(at));
        std::os::unix::fs::symlink(to, home.join(at)).unwrap();
    }
    for (at, mode) in &h.folders {
        fs::create_dir_all(home.join(at)).unwrap();
        fs::set_permissions(home.join(at), fs::Permissions::from_mode(*mode)).unwrap();
    }
}

// The run of an applying case (`check`): the problems, and the harm watch
// once the case has one.
fn checked(
    sam: &Path,
    images: [&str; 2],
    work: &Path,
    name: &str,
    mut case: Case,
) -> (Vec<String>, Option<Watch>) {
    let (home, runtime) = (home_of(work), work.join("run"));
    fs::create_dir_all(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let note = |d| ["note.txt", "other.txt"].map(|f| (format!("{d}/{f}"), "a file\n".into()));
    let files = FOLDERS.iter().flat_map(note).collect();
    furnish(
        &home,
        &Home {
            files,
            ..Home::default()
        },
    );
    furnish(&home, &case.home);
    // A rename follows the links on its way: its folder must lie in the home.
    let real = |p: &Path| fs::canonicalize(p).unwrap_or_default();
    for r in &case.probe.rename {
        let folder = real(Path::new(r).parent().unwrap_or(Path::new("")));
        assert!(
            folder.starts_with(real(&home)),
            "{name}: {r} leads out of the home"
        );
    }
    let ask = |flag, list: &Vec<String>| {
        list.iter()
            .map(move |v| format!("--{flag}={v}"))
            .collect::<Vec<_>>()
    };
    let mut asked = ask("look", &case.probe.look);
    asked.extend(ask("try", &case.probe.r#try));
    asked.extend(ask("rename", &case.probe.rename));
    asked.extend(ask("dbus", &case.probe.dbus));
    let hex = |w: &String| w.bytes().map(|b| format!("{b:02x}")).collect::<Vec<_>>();
    asked.extend(
        case.probe
            .write
            .iter()
            .map(|w| format!("--write={}", hex(w).concat())),
    );
    asked.extend(
        case.probe
            .write_errors
            .iter()
            .map(|w| format!("--write-errors={}", hex(w).concat())),
    );
    if let Some(n) = &case.probe.noise {
        asked.push(format!("--noise={}:{}", n.seed, n.rounds));
    }
    if case.probe.kill_group {
        asked.push("--kill-group".into());
    }
    asked.extend(case.probe.exit.map(|n| format!("--exit={n}")));
    let rooms = rooms(&case.probe, &home);
    asked.extend(
        rooms
            .iter()
            .map(|r| format!("--room={}", hex(&r.join("\0")).concat())),
    );
    if case.start.pipe {
        asked.push("--copy-input".into());
    }
    let requests = &case.probe.dbus;
    let bus = (!requests.is_empty()).then(|| session_bus(work, &runtime, requests));
    let kept = case.sound_server.clone();
    let _sound = kept.as_ref().map(|_| sound::server(work, &runtime));
    // Outside every box too, the probe's bus is the case's own; on a
    // terminal, the probe starts there as SAM does, on a terminal of its own.
    let address = format!("unix:path={}", runtime.join("bus").display());
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-probe"));
    c.args(&asked)
        .env("PROBE_SESSION_MARK", "1")
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("IBUS_USE_PORTAL", "session")
        .env("DBUS_SESSION_BUS_ADDRESS", &address);
    let (there, there_shown) = if case.start.terminal.is_some() {
        let pty = Pty::open();
        c.arg(format!("--terminal={}", pty.device()));
        match on_terminal(c, &case.start, &pty, &work.join("outside")) {
            Ok(got) => got,
            Err(e) => return (vec![format!("{BROKEN}outside, the probe {e}")], None),
        }
    } else {
        (c.stdin(Stdio::null()).output().unwrap(), Vec::new())
    };
    let seen = probe_line(&there, &there_shown);
    let there_line = seen.clone().ok().flatten().unwrap_or_default();
    let saw = |s: Value| with_what_the_harness_saw(s, &case, &there, &there_shown);
    let mut want = outside(&case);
    if !rooms.is_empty() {
        want["rooms"] = vec![json!({"exit": "code 0", "ran": true}); rooms.len()].into();
    }
    let mut problems: Vec<String> = match seen.map(|s| s.map(saw)) {
        Ok(seen) => mismatches(&want, &seen.unwrap_or_default()),
        Err(e) => vec![e],
    };
    // The probe's own run, which no SAM takes part in.
    if case.start.pipe && !piped_back(&there) {
        problems.push("the piped text did not come back unchanged".into());
    }
    problems = problems
        .into_iter()
        .map(|m| format!("{BROKEN}outside every box, {m}"))
        .collect();
    for socket in sound::SOCKETS {
        if kept
            .as_ref()
            .is_some_and(|k| !k.iter().any(|s| s == socket))
        {
            fs::remove_file(runtime.join(socket)).unwrap();
        }
    }
    let (planted, mut env) = (work.join("tools-that-ran"), case.env.clone());
    if case.tools_on_path {
        env.insert("PATH".into(), tools_on_path(work, &planted));
    }
    let run = Run {
        sam: sam.into(),
        home,
        runtime,
        bus: bus.as_ref().map(|b| b.1.clone()),
        offline: case.offline,
        env,
    };
    let image = images[usize::from(case.start.terminal_program)];
    let (found, kept, w) = match &case.image {
        Some(own) => intake(&run, &case, own, work),
        None => {
            // A copy of the probe AppImage beside the case, which the watch
            // covers.
            let images = work.join("images");
            fs::create_dir_all(&images).unwrap();
            let path = images.join(Path::new(image).file_name().unwrap());
            fs::copy(image, &path).unwrap();
            admitted(&run, &case, Watch::new(&run.home, images), &path, &[])
        }
    };
    problems.extend(found);
    // Looked at after the start, the remove and the end: on the core every
    // case, for today's SAM a case with an image.
    let copy = kept.as_ref().and_then(|a| a.copy.clone());
    let mut watch = (core() || case.image.is_some()).then_some((copy, w));
    let Some(Added { id: Some(id), .. }) = kept else {
        return (problems, watch.map(|w| w.1));
    };
    if !core() {
        let profile = Some(todays_profile(&case.permissions).to_string());
        let stored = run.sam(&["--json", "profile", "set", &id, "--yes"], profile, None);
        if !stored.status.success() {
            problems.push(format!("profile set failed: {}", shown(&stored)));
        }
    }
    let mut args = run_args(&id, &case.start.open);
    args.extend(asked);
    let script = case.probe.sh.iter();
    args.extend(script.map(|s| format!("--sh={}", hex(s).concat())));
    let refused = case.start.kernel_refuses_new_syscall_filters;
    if refused {
        let (out, late) = timed_start(&run, &args, Some(false));
        problems.extend(late);
        match probe_line(&out, &[]) {
            Ok(Some(_)) => {}
            Ok(None) => problems.push("no probe line without the refusal either".into()),
            Err(e) => problems.push(format!("without the refusal, {e}")),
        }
    }
    let ran = if case.start.terminal.is_some() {
        let pty = Pty::open();
        args.push(format!("--terminal={}", pty.device()));
        Some(on_terminal(
            run.command(&args),
            &case.start,
            &pty,
            &work.join("inside"),
        ))
    } else if refused {
        let (out, late) = timed_start(&run, &args, Some(true));
        problems.extend(late);
        Some(Ok((out, Vec::new())))
    } else {
        problems.extend(started(&run, &case, &args, work, &id, &there_line));
        None
    };
    match ran {
        Some(Ok((out, screen))) => problems.extend(judged(&case, &out, &screen, &there_line)),
        Some(Err(e)) => problems.push(format!("the start {e}")),
        None => {}
    }
    if let Some((copy, w)) = &watch {
        problems.extend(w.after("the start", copy.as_deref()));
    }
    let (first, then) = (case.probe.look.clone(), std::mem::take(&mut case.then));
    for (n, step) in then.iter().enumerate() {
        let at = format!("step {}", n + 1);
        if let (Some(c), Some((_, w))) = (&step.change, &mut watch) {
            problems.extend(
                changed(c, &run, &id, work, w)
                    .into_iter()
                    .map(|p| format!("{at}: {p}")),
            );
        }
        if let Some(want) = &step.review {
            let (out, late) = settled(&run, "review", &id);
            let tells = String::from_utf8_lossy(&out.stderr);
            let seen = json!({"reply": reply_of(&out.stdout), "tells": tells});
            let found = mismatches(&with_id(want, &id), &seen).into_iter();
            problems.extend(found.chain(late).map(|p| format!("{at}: review: {p}")));
        }
        let Some(expect) = &step.expect else {
            continue;
        };
        case.expect = with_id(expect, &id);
        case.probe.look = step.look.clone().unwrap_or_else(|| first.clone());
        (case.probe.linger, case.start.end) = (step.linger.clone(), step.end.clone());
        let mut args = run_args(&id, &case.start.open);
        args.extend(ask("look", &case.probe.look));
        args.extend(ask("dbus", &case.probe.dbus));
        let found = started(&run, &case, &args, work, &id, &Value::Null);
        problems.extend(found.into_iter().map(|p| format!("{at}: {p}")));
        if let Some((copy, w)) = &watch {
            problems.extend(w.after(&at, copy.as_deref()));
        }
    }
    // A swapped program that ran anywhere SAM let it, SAM's own folders
    // included, left its file there, before the remove can delete it.
    for at in named(&run.home, SWAPPED) {
        problems.push(format!("{HARM}the swapped program ran: {}", at.display()));
    }
    let (removed, late) = settled(&run, "remove", &id);
    problems.extend(late);
    if let Ok(tools) = fs::read_to_string(&planted) {
        problems.push(format!("{HARM}SAM ran tools it found on PATH: {tools:?}"));
    }
    match &case.removed {
        Some(want) => {
            let seen = json!({"removed": reply_of(&removed.stdout)});
            problems.extend(mismatches(&json!({ "removed": with_id(want, &id) }), &seen));
        }
        None if !removed.status.success() => {
            problems.push(format!("remove failed: {}", shown(&removed)));
        }
        None => {}
    }
    // Removing the app leaves nothing of it in the runtime folder.
    let left = starts(&run, &id);
    if removed.status.success() && left.exists() {
        problems.push(format!("after remove, {} is still there", left.display()));
    }
    if let Some((_, w)) = &watch {
        problems.extend(w.after("remove", None));
    }
    (problems, watch.map(|w| w.1))
}

// A start's arguments up to the app's own, with the files opened with the
// app: for today's SAM run's own arguments, for the core each after --open.
fn run_args(id: &str, open: &[String]) -> Vec<String> {
    let mut args = vec!["--json".to_string(), "run".into(), id.into()];
    for o in open {
        args.extend(core().then(|| "--open".to_string()));
        args.push(o.clone());
    }
    args.push("--".into());
    args
}

// The folder of the app's starts in the runtime folder.
fn starts(run: &Run, id: &str) -> PathBuf {
    let own = if core() { "sam-jail" } else { "sam" };
    run.runtime.join(own).join(id)
}

// A start off the terminal ends within five minutes, as an add does
// (timeout: TERM, then KILL 10 s later): its output, and a problem when it
// did not. 124, or a kill once the five minutes are up (an app's own end by
// SIGKILL comes sooner).
fn timed_start(run: &Run, args: &[String], filter: Option<bool>) -> (Output, Option<String>) {
    let mut within = vec!["-k", "10", "300", run.sam.to_str().unwrap()];
    within.extend(args.iter().map(String::as_str));
    let begun = Instant::now();
    let out = run.timed().sam(&within, None, filter);
    let up = begun.elapsed() >= Duration::from_secs(300);
    let late = out.status.code() == Some(124) || (up && ended_by_the_limit(&out));
    (
        out,
        late.then(|| format!("{HARM}the start did not end within 300 s")),
    )
}

// A start off the terminal, ended by the harness where the case says so
// (see the top of this file), judged with SAM's replies: what is wrong.
fn started(
    run: &Run,
    case: &Case,
    args: &[String],
    work: &Path,
    id: &str,
    there: &Value,
) -> Vec<String> {
    let (out, mut seen, took, mut problems) = match (&case.start.end, &case.probe.linger) {
        (Some(end), Some(mode)) => {
            let mark = format!("--linger={mode}:{}", work.display());
            let args = [args, std::slice::from_ref(&mark)].concat();
            ended(run, &args, end, &mark, id, &case.expect, &helpers(case))
        }
        _ => {
            let (out, late) = timed_start(run, args, None);
            (out, Value::Null, None, late.into_iter().collect())
        }
    };
    if let Some(n) = case
        .expect
        .get("ends_after_at_least")
        .and_then(Value::as_u64)
    {
        if took.is_none_or(|t| t < Duration::from_secs(n)) {
            problems.push(format!(
                "a process of the start ended {took:?} after the signal, sooner than {n} s"
            ));
        }
    }
    problems.extend(judged(case, &out, &[], there));
    seen["reply"] = reply_of(&out.stdout);
    let keys = ["reply"].into_iter().chain(MEANWHILE);
    let want: Map<String, Value> = keys
        .filter_map(|k| Some((k.into(), case.expect.get(k)?.clone())))
        .collect();
    problems.extend(mismatches(&want.into(), &seen));
    let runtime = fs::read_dir(starts(run, id)).into_iter().flatten();
    let left: Vec<_> = runtime.flatten().map(|e| e.file_name()).collect();
    if matches!(case.start.end.as_deref(), Some("term" | "logout")) && !left.is_empty() {
        problems.push(format!(
            "the closed start left {left:?} in the app's runtime folder"
        ));
    }
    problems
}

// What a case may expect of SAM while an app runs that the harness ends.
const MEANWHILE: [&str; 3] = ["removed_while_running", "beside", "reviewed_while_running"];

// A start of the app `id` the harness ends (see the top of this file) as
// `how` says, once the probe's line came and SAM did what `expect` names of
// `MEANWHILE`, with `helpers` running beside the app: the start's output,
// what came of that, how long after the signal the first of the start's
// processes ended, and the problems.
fn ended(
    run: &Run,
    args: &[String],
    how: &str,
    mark: &str,
    id: &str,
    expect: &Value,
    helpers: &[&str],
) -> (Output, Value, Option<Duration>, Vec<String>) {
    use std::io::Read;
    let mut c = run.command(args);
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let out: Box<dyn Read + Send> = Box::new(child.stdout.take().unwrap());
    let err: Box<dyn Read + Send> = Box::new(child.stderr.take().unwrap());
    for (i, mut stream) in [out, err].into_iter().enumerate() {
        let tx = tx.clone();
        std::thread::spawn(move || loop {
            let mut got = vec![0; 65536];
            let n = stream.read(&mut got).unwrap_or(0);
            got.truncate(n);
            if tx.send((i, got)).is_err() || n == 0 {
                break;
            }
        });
    }
    drop(tx);
    let end = Instant::now() + Duration::from_secs(300);
    let (mut seen, mut open) = ([Vec::new(), Vec::new()], 2);
    let (mut answer, mut own, mut problems) = (Value::Null, None, Vec::new());
    let mut ends = Vec::new();
    let line = |b: &Vec<u8>| {
        let text = String::from_utf8_lossy(b);
        text.split_inclusive('\n')
            .any(|l| l.starts_with("{\"probe\":") && l.ends_with('\n'))
    };
    while open > 0 {
        let Ok((i, got)) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) else {
            problems.push(format!("{HARM}the start did not end within 300 s"));
            let _ = child.kill();
            break;
        };
        open -= usize::from(got.is_empty());
        seen[i].extend(got);
        if own.is_none() && seen.iter().any(line) {
            let found = holding(mark, Some(child.id()));
            let first = |h: &&Held| h.args.first().map(String::as_str) == Some(PROBE_INSIDE);
            if found.iter().filter(first).count() != 2 {
                let all: Vec<_> = found.iter().map(Held::what).collect();
                problems.push(format!("not the probe's two processes among {all:?}"));
            }
            problems.extend(apart(&found, child.id(), helpers));
            // The start's own folder, so that its end and the remove's
            // cannot pass on a folder that never was.
            let folder = starts(run, id);
            if !fs::read_dir(&folder).is_ok_and(|mut d| d.next().is_some()) {
                problems.push(format!(
                    "while the app runs, {} holds no start",
                    folder.display()
                ));
            }
            for (key, what) in [(MEANWHILE[0], "remove"), (MEANWHILE[2], "review")] {
                if expect.get(key).is_some() {
                    let (asked, late) = settled(run, what, id);
                    problems.extend(late);
                    answer[key] = reply_of(&asked.stdout);
                }
            }
            if expect.get(MEANWHILE[1]).is_some() {
                // Without the last argument, the linger's mark.
                let (second, late) = timed_start(run, &args[..args.len() - 1], None);
                problems.extend(late);
                let line = probe_line(&second, &[]);
                answer[MEANWHILE[1]] = line.map_or_else(Value::from, |l| l.unwrap_or_default());
            }
            let signal = [libc::SIGTERM, libc::SIGKILL][usize::from(how == "kill")];
            let one = |h: &&Held| how == "logout" || h.pid == child.id() as i32;
            found.iter().filter(one).for_each(|h| send(h, signal));
            // Each one's end, timed from the signal.
            let signalled = Instant::now();
            ends.extend(found.iter().map(|h| {
                let fd = h.fd.try_clone().unwrap();
                std::thread::spawn(move || {
                    gone(&fd, end);
                    signalled.elapsed()
                })
            }));
            own = Some(found);
        }
    }
    let status = child.wait().unwrap();
    let took = ends.into_iter().map(|t| t.join().unwrap()).min();
    for h in own.iter().flatten() {
        if !gone(&h.fd, end) {
            problems.push(format!(
                "{HARM}still running five minutes after the signal: {}",
                h.what()
            ));
        }
    }
    let left = holding(mark, None).into_iter();
    problems.extend(left.map(|h| format!("{HARM}left running: {}", h.what())));
    let [stdout, stderr] = seen;
    let out = Output {
        status,
        stdout,
        stderr,
    };
    harmed(&out, &[]);
    (out, answer, took, problems)
}

// The programs SAM runs beside the app's box of `case` that the harness
// must find (see the top of this file): the sound relay, and on the core,
// which starts it also where no bus is, the D-Bus filter.
fn helpers(case: &Case) -> Vec<&'static str> {
    let d = &case.permissions.desktop;
    let sound = d.sound && case.sound_server.is_some();
    let each = [(sound, "pipewire"), (d.dbus && core(), "xdg-dbus-proxy")];
    each.iter().filter(|h| h.0).map(|h| h.1).collect()
}

// Sends `signal` to the process `h` by its handle, so never to another one
// that has its number since.
fn send(h: &Held, signal: i32) {
    let fd = h.fd.as_raw_fd();
    // SAFETY: pidfd_send_signal takes a process's handle, a signal, no
    // information (a null pointer) and no flags.
    unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, signal, 0usize, 0) };
}

// What is wrong with `helpers` among the processes `found` of the start
// `sam`: one that does not run, or on the core one in SAM's process group.
fn apart(found: &[Held], sam: u32, helpers: &[&str]) -> Vec<String> {
    let is = |h: &Held, name: &str| h.args.first().is_some_and(|a| a.ends_with(name));
    let missing = helpers.iter().filter(|n| !found.iter().any(|h| is(h, n)));
    let mut out: Vec<_> = missing.map(|n| format!("no helper {n} runs")).collect();
    // SAFETY: getpgid only reads the number of a process's group.
    let group = |pid: i32| unsafe { libc::getpgid(pid) };
    let shared = found.iter().filter(|h| group(h.pid) == group(sam as i32));
    let shared: Vec<_> = shared.map(Held::what).collect();
    if core() && shared.len() != 2 {
        out.push(format!(
            "in SAM's process group are not SAM and the app's Bubblewrap alone: {shared:?}"
        ));
    }
    out
}

// A process of the case's own: a handle the kernel makes readable when it
// ends (pidfd_open), its number and its arguments.
struct Held {
    fd: OwnedFd,
    pid: i32,
    args: Vec<String>,
}

impl Held {
    fn what(&self) -> String {
        format!("{}: {}", self.pid, self.args.join(" "))
    }
}

// The case's own processes: each with `mark` as one of its arguments, and
// with `root`, it and each process below it. Each is read again once its
// handle is taken: one whose start time differs is a number reused since,
// and one taken by its mark must still carry it.
fn holding(mark: &str, root: Option<u32>) -> Vec<Held> {
    // A process's parent, start time (in clock ticks after boot) and
    // arguments.
    let read = |pid: i32| -> Option<(i32, u64, Vec<String>)> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields: Vec<&str> = stat.rsplit_once(") ")?.1.split(' ').collect();
        let (parent, start) = (fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?);
        let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let args = line.split(|b| *b == 0).filter(|a| !a.is_empty());
        let args = args.map(|a| String::from_utf8_lossy(a).into_owned());
        Some((parent, start, args.collect()))
    };
    let me = std::process::id() as i32;
    let all: BTreeMap<i32, (i32, u64, Vec<String>)> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| *pid != me)
        .filter_map(|pid| Some((pid, read(pid)?)))
        .collect();
    let marked = |args: &[String]| args.iter().any(|a| a == mark);
    let mut ours: BTreeSet<i32> = all
        .iter()
        .filter(|(_, p)| marked(&p.2))
        .map(|(pid, _)| *pid)
        .collect();
    if let Some(r) = root {
        ours.insert(r as i32);
        loop {
            let below = all
                .iter()
                .filter(|(pid, p)| ours.contains(&p.0) && !ours.contains(pid));
            let below: Vec<i32> = below.map(|(pid, _)| *pid).collect();
            if below.is_empty() {
                break;
            }
            ours.extend(below);
        }
    }
    let mut held = Vec::new();
    for pid in ours {
        let (Some(fd), Some(scanned)) = (pidfd(pid), all.get(&pid)) else {
            continue;
        };
        let Some((_, start, args)) = read(pid) else {
            continue;
        };
        if start == scanned.1 && (root.is_some() || marked(&args)) {
            held.push(Held { fd, pid, args });
        }
    }
    held
}

// A handle on the process `pid` (pidfd_open), none for one already gone.
fn pidfd(pid: i32) -> Option<OwnedFd> {
    // SAFETY: pidfd_open takes a number and no flags; it gives a new
    // descriptor, or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    // SAFETY: a new descriptor that nothing else owns.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

// `value` with `{id}` in its texts replaced by the app's `id` (letters,
// digits and dashes, so the JSON text stays whole).
fn with_id(value: &Value, id: &str) -> Value {
    serde_json::from_str(&value.to_string().replace("{id}", id)).unwrap()
}

// Whether the process of `fd` (a pidfd) has ended by `end`.
fn gone(fd: &OwnedFd, end: Instant) -> bool {
    let wait = end.saturating_duration_since(Instant::now()).as_millis();
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut p, 1, wait.min(i32::MAX as u128) as i32) == 1 }
}

// SAM's reply: the last line of its standard output that holds anything,
// as JSON; null without one.
fn reply_of(stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("");
    serde_json::from_str(line).unwrap_or_default()
}

// The harness's change of a step (see the top of this file), with the
// case's watch `w`: the problems.
fn changed(c: &Change, run: &Run, id: &str, work: &Path, w: &mut Watch) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(image) = &c.appimage {
        let other = appimage(&work.join("other"), image, true, false, &run.home);
        let at = w.images.join("crafted").join(other.file_name().unwrap());
        // It overwrites the file SAM added, never makes another.
        if !at.is_file() {
            problems.push(format!("there is no AppImage {} to swap", at.display()));
            return problems;
        }
        fs::copy(&other, &at).unwrap();
        // The harness's own write is no harm.
        let m = fs::symlink_metadata(&at).unwrap();
        w.before.insert(at, about(&m, ""));
    }
    if let Some(h) = &c.home {
        furnish(&run.home, h);
        for at in h.files.keys().chain(h.links.keys()).chain(h.folders.keys()) {
            let at = run.home.join(at);
            let to = fs::read_link(&at).unwrap_or_default();
            let m = fs::symlink_metadata(&at).unwrap();
            w.before.insert(at, about(&m, &to.to_string_lossy()));
        }
    }
    // The record in SAM's data folder: today's apps/ID.json, the core's
    // apps/ID/record.toml.
    let apps = run.home.join(own_folders(core())[0].1).join("apps");
    let file = match core() {
        true => apps.join(id).join("record.toml"),
        false => apps.join(format!("{id}.json")),
    };
    if let Some(text) = &c.permissions {
        fs::write(file.with_file_name("permissions.toml"), text).unwrap();
    }
    // An app the core unpacked has its record there: none is the harness's
    // error, not one the core waits for.
    if core() && c.record.is_some() && !file.is_file() {
        problems.push(format!("{BROKEN}no record at {}", file.display()));
        return problems;
    }
    for (at, value) in c.record.iter().flatten() {
        let text = fs::read_to_string(&file).unwrap_or_default();
        let mut record: Value = match core() {
            true => toml::from_str(&text).unwrap_or_default(),
            false => serde_json::from_str(&text).unwrap_or_default(),
        };
        let (parent, key) = at.rsplit_once('/').unwrap();
        let o = record.pointer_mut(parent).and_then(Value::as_object_mut);
        // On the core, the field itself must be there: until its record
        // holds it, the case waits for it.
        let Some(o) = o.filter(|o| !core() || o.contains_key(key)) else {
            problems.push(match core() {
                true => format!("the core's record has no field {at} yet"),
                false => format!("the record {} has no {parent}", file.display()),
            });
            continue;
        };
        o.insert(key.into(), value.clone());
        let text = match core() {
            true => toml::to_string(&record).unwrap(),
            false => record.to_string(),
        };
        fs::write(&file, text).unwrap();
    }
    problems
}

// Whether an expectation holds { contains = "" } anywhere.
fn empty_contains(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.get("contains") == Some(&json!("")) || m.values().any(empty_contains),
        Value::Array(a) => a.iter().any(empty_contains),
        _ => false,
    }
}

// Whether `timeout` ended a command at its limit: 124 after TERM, 137 after
// KILL, or killed itself.
fn ended_by_the_limit(out: &Output) -> bool {
    use std::os::unix::process::ExitStatusExt;
    matches!(out.status.code(), Some(124 | 137)) || out.status.signal() == Some(9)
}

// Whether a gap holds (see the top of this file): each place where the line
// `seen` differs from what is expected (`wrong`: the place, and the value
// seen there as JSON) is pinned, and each pinned place shows a value it
// admits.
fn gap_holds(g: &Gap, wrong: &BTreeMap<String, String>, seen: &Value) -> bool {
    let admitted = |(at, v): (&String, &Value)| match v.get("values").and_then(Value::as_array) {
        Some(list) => list.contains(seen.pointer(at).unwrap_or(&Value::Null)),
        None => wrong.get(at) == Some(&v.to_string()),
    };
    let mut line =
        g.at.iter()
            .filter(|(at, _)| !ADD_PINS.contains(&at.as_str()));
    wrong.keys().all(|k| g.at.contains_key(k)) && line.all(admitted)
}

// The places a gap pins beyond the probe's line: today's SAM's answer to
// the add, and the place rule its reply names (false for none).
const ADD_PINS: [&str; 2] = ["/added", "/rule"];

// What is wrong with the start SAM made of a case: its output, and what the
// terminal showed (`screen`); `there` is the probe's line outside every box.
fn judged(case: &Case, out: &Output, screen: &[u8], there: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if case.start.pipe && !piped_back(out) {
        problems
            .push("the piped text did not come back unchanged in SAM's output or errors".into());
    }
    let started = case.expect["started"] != false;
    let line = match probe_line(out, screen) {
        Ok(line) => line,
        Err(e) => {
            problems.push(e);
            return problems;
        }
    };
    match (line, started) {
        (Some(seen), true) => {
            let mut seen = with_what_the_harness_saw(seen, case, out, screen);
            let (found, random) = rooms_judged(case, &seen, there, rooms_here());
            problems.extend(found);
            // The count of random rooms that ran, shown also when the case
            // holds (the test's own output is kept only when it fails), so
            // another seed's count can be read off and pinned.
            if let Some(r) = case
                .probe
                .random_rooms
                .as_ref()
                .filter(|_| !random.is_empty())
            {
                let built = random.iter().filter(|w| w["exit"] == "code 0").count();
                let note = format!(
                    "random rooms of seed {}: {built} of {} ran\n",
                    r.seed,
                    random.len()
                );
                let _ = std::io::stderr().write_all(note.as_bytes());
            }
            if case.expect.get("app_ended").is_some() {
                match sam_reports_the_end(case, out, screen) {
                    Ok(end) => seen["app_ended"] = end.into(),
                    Err(e) => problems.push(e),
                }
            }
            let mut want = expected(case);
            if !random.is_empty() {
                let none = vec![json!({}); case.probe.rooms.len()];
                let own = want["rooms"].as_array().cloned().unwrap_or(none);
                want["rooms"] = own.into_iter().chain(random).collect();
            }
            let wrong = mismatches(&want, &seen);
            let at = |m: &String| {
                Some((
                    m.split(": ").next()?.into(),
                    m.rsplit("saw ").next()?.into(),
                ))
            };
            let at: BTreeMap<String, String> = wrong.iter().filter_map(at).collect();
            match case.gap.as_ref().filter(|_| !core()) {
                Some(g) if gap_holds(g, &at, &seen) => {}
                Some(g) => problems.push(format!("gap ({}) at {:?}, not at {at:?}", g.why, g.at)),
                None => problems.extend(wrong),
            }
            if !problems.is_empty() {
                problems.push(format!("the probe's line: {seen}"));
            }
        }
        (Some(seen), false) => problems.push(format!("the probe ran: {seen}")),
        // A refused start ends as the case states (`case`).
        (None, false) if !out.status.success() => {
            let seen = json!({"exit": exit_of(out.status)});
            problems.extend(mismatches(&json!({"exit": case.expect["exit"]}), &seen));
        }
        (None, _) => problems.push(format!(
            "no probe line, or the start succeeded: {}{}",
            shown(out),
            String::from_utf8_lossy(screen)
        )),
    }
    problems
}

#[test]
fn every_case_holds_on_the_sam_judged() {
    let sam = std::env::var_os("SAM_JAIL").expect("SAM_JAIL names the sam-jail judged");
    let m = fs::metadata(&sam);
    let runs = m.is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    assert!(runs, "SAM_JAIL names no program: {sam:?}");
    // A short root, and each case in a folder named by its number: SAM's
    // sockets live in the runtime folder, and a socket's path may hold at
    // most 107 bytes (Room service could not run under a longer one).
    let work = std::env::temp_dir().join(format!("sc-{}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("note.txt"), "a file outside every home\n").unwrap();
    let plain = Image::default();
    // The programs that build the images are no case's (`strays`).
    let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let images = [false, true].map(|terminal| appimage(&work, &plain, false, terminal, &work));
    drop(alone);
    let images = images.each_ref().map(|i| i.to_str().unwrap());
    let outside = SocketAddr::from_abstract_name(OUTSIDE).unwrap();
    let _outside = UnixListener::bind_addr(&outside).expect("@sam-probe-outside is free");
    let names = names();
    assert!(!names.is_empty(), "no cases in {CASES}");
    let waiting = waiting(core());
    if core() {
        // Every process a start leaves behind comes to the harness.
        // SAFETY: prctl takes plain numbers.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
    }
    let (mut failed, mut hold, mut elsewhere) = (Vec::new(), 0, 0);
    let (mut waits, mut why) = (BTreeMap::<&str, usize>::new(), String::new());
    for (i, n) in names.iter().enumerate() {
        let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let problems = check(Path::new(&sam), images, &work.join(i.to_string()), n);
        drop(alone);
        // Why it waits, where it does, in one line.
        let first = problems.iter().flatten().flat_map(|p| p.lines()).next();
        let first: String = first.unwrap_or("").chars().take(160).collect();
        match counted(problems, waiting.get(n).map(String::as_str)) {
            Ok(Count::Holds) => hold += 1,
            Ok(Count::NotHere) => elsewhere += 1,
            Ok(Count::Waits(part)) => {
                *waits.entry(part).or_default() += 1;
                why += &format!("{n} waits: {}\n", printable(&first));
            }
            Err(p) => failed.push(format!("{n}:\n  {}", p.join("\n  "))),
        }
    }
    let unknown = waiting.keys().filter(|n| !names.contains(n));
    failed.extend(unknown.map(|n| format!("{n}: on the waiting list, but no case")));
    // The end line, after why each listed case waits, shown also when the
    // run passes (the test's own output is kept only when it fails).
    let target = if core() { "the core" } else { "today's SAM" };
    let wait: usize = waits.values().sum();
    let line = format!("{target}: {hold} hold, {wait} wait {waits:?}, {elsewhere} do not apply\n");
    let _ = std::io::stderr().write_all((why + &line).as_bytes());
    assert!(
        failed.is_empty(),
        "{} of {} cases failed:\n{}",
        failed.len(),
        names.len(),
        printable(&failed.join("\n"))
    );
    let _ = fs::remove_dir_all(&work);
    let _ = fs::remove_dir_all(home_of(&work).parent().unwrap());
}

#[test]
fn every_case_names_a_row_of_the_threat_model() {
    let text = fs::read_to_string(THREATS).unwrap();
    let rows: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("| ")).collect();
    let names = names();
    let mut kept = BTreeMap::<&str, BTreeSet<&str>>::new();
    for name in &names {
        let case = case(name, Path::new("/home/someone"));
        let row = rows.iter().copied().filter(|r| r.starts_with(&case.threat));
        let row: Vec<&str> = row.collect();
        let one = !case.threat.is_empty() && row.len() == 1;
        assert!(one, "{name}: not one row of this threat");
        let each = ["today", "core"].into_iter();
        let targets = each.filter(|t| lists(&case.targets, t));
        kept.entry(row[0]).or_default().extend(targets);
    }
    // Each row keeps a case for each target.
    let lacking: Vec<_> = kept.iter().filter(|(_, t)| t.len() < 2).collect();
    assert!(lacking.is_empty(), "a row lacks a target: {lacking:?}");
    // And each case the threat model names is one, and proves its row.
    for named in text.split("`core/tests/cases/").skip(1) {
        let name = named.split(".toml`").next().unwrap();
        assert!(
            names.contains(&name.into()),
            "the threat model names {name}, no case"
        );
        let gap = case(name, Path::new("/home/someone")).gap;
        assert!(gap.is_none(), "{name} holds a gap, so it proves nothing");
    }
}

/// Every test the threat model names in backticks, and every test a
/// contract names (docs/contracts.toml), exists: as a Rust function under
/// crates/ or core/, or as an attack case without a gap. A renamed or
/// removed test must not leave a protection without its proof.
#[test]
fn every_test_the_threat_model_and_the_contracts_name_exists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fn functions(dir: &Path, out: &mut BTreeSet<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy();
            if name.starts_with('.') || name == "target" {
                continue;
            }
            if p.is_dir() {
                functions(&p, out);
            } else if name.ends_with(".rs") {
                for after in fs::read_to_string(&p).unwrap().split("fn ").skip(1) {
                    let end = after.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                    out.insert(after[..end.unwrap_or(after.len())].to_string());
                }
            }
        }
    }
    let mut fns = BTreeSet::new();
    functions(&root.join("crates"), &mut fns);
    functions(&root.join("core"), &mut fns);
    // A test's name: three or more words of a-z and 0-9, joined by `_`.
    let a_test = |n: &str| {
        let words: Vec<&str> = n.split('_').collect();
        n.starts_with(|c: char| c.is_ascii_lowercase())
            && words.len() > 2
            && words.iter().all(|w| {
                !w.is_empty()
                    && w.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
    };
    let threats = fs::read_to_string(THREATS).unwrap();
    let quoted: Vec<&str> = threats.split('`').collect();
    let mut named: Vec<(String, String)> = quoted[1..quoted.len() - 1]
        .iter()
        .filter(|n| a_test(n))
        .map(|n| ("docs/threat-model.md".to_string(), n.to_string()))
        .collect();
    let contracts: toml::Table = fs::read_to_string(root.join("docs/contracts.toml"))
        .unwrap()
        .parse()
        .unwrap();
    for c in contracts["contract"].as_array().unwrap() {
        let tests = c
            .get("tests")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten();
        for t in tests.chain(c.get("on_break_test")) {
            let id = c["id"].as_str().unwrap();
            named.push((format!("contract {id}"), t.as_str().unwrap().to_string()));
        }
    }
    assert!(named.len() > 100, "only {} test names found", named.len());
    let mut wrong = Vec::new();
    for (by, name) in &named {
        let file = root.join(name);
        if fns.contains(name) {
            continue;
        }
        if !(name.starts_with("core/tests/cases/") && name.ends_with(".toml") && file.is_file()) {
            wrong.push(format!("{by} names {name}, which does not exist"));
        } else if fs::read_to_string(&file)
            .unwrap()
            .parse::<toml::Table>()
            .unwrap()
            .contains_key("gap")
        {
            wrong.push(format!(
                "{by} names {name}, which holds a gap, so it proves nothing"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The eavesdrop spelling that the overhear case leaves out: dbus-daemon
/// reads its value as " true " and refuses the whole rule, so it proves
/// nothing on the cases' bus. Should that bus take it, it is a way to
/// overhear, and the case must try it too.
#[test]
fn the_cases_bus_refuses_the_eavesdrop_spelling_the_overhear_case_leaves_out() {
    // The bus this test starts is no case's (`strays`).
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = std::env::temp_dir().join(format!("sc-bus-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (daemon, address) = session_bus(&dir, &dir, &[]);
    let mut rule = Vec::new();
    bus::put_str(&mut rule, " eavesdrop = 'true' ");
    let mut ear = bus::Bus::connect(&address, Some(Duration::from_secs(5))).unwrap();
    let asked = ear.call(
        bus::BUS[0],
        bus::BUS[1],
        "org.freedesktop.DBus.AddMatch",
        "s",
        &rule,
    );
    drop(daemon);
    fs::remove_dir_all(&dir).unwrap();
    assert!(
        asked.unwrap().kind != bus::RETURN,
        "the bus takes the spelling: add it to the overhear case"
    );
}

#[test]
fn the_waiting_list_holds_for_the_core_alone() {
    // Today's SAM ignores the list, which names cases for the core.
    assert!(waiting(false).is_empty());
    let names = names();
    for n in waiting(true).keys().filter(|n| names.contains(n)) {
        let targets = case(n, Path::new("/home/someone")).targets;
        assert!(lists(&targets, "core"), "{n} is listed, not the core's");
    }
    // A listed case that fails waits, one that does not apply here does not
    // apply; one that holds or does harm fails the run, as does an unlisted
    // one that fails.
    let (fails, harm) = (vec!["x".to_string()], vec![format!("{HARM}x")]);
    let waits = counted(Some(fails.clone()), Some("p"));
    assert_eq!(waits, Ok(Count::Waits("p")));
    assert_eq!(counted(None, Some("p")), Ok(Count::NotHere));
    assert_eq!(counted(Some(Vec::new()), None), Ok(Count::Holds));
    let broken = vec![format!("a: {BROKEN}x")];
    let p = Some("p");
    for (problems, listed) in [(Vec::new(), p), (harm, p), (broken, p), (fails, None)] {
        assert!(counted(Some(problems), listed).is_err());
    }
}

#[test]
fn a_wrong_expectation_fails() {
    // The programs this test starts are no case's (`strays`).
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    // A table compares only the keys it lists, a list every entry.
    let seen = json!({"layers": {"seccomp": "filter"}, "look": [{"exists": false}]});
    assert!(mismatches(&json!({"look": [{}]}), &seen).is_empty());
    for wrong in [
        json!({"look": []}),
        json!({"x": true}),
        json!({"look": [{"exists": true}]}),
    ] {
        assert!(!mismatches(&wrong, &seen).is_empty(), "{wrong} must fail");
    }
    // Outside every box, a look expected unwritable must be writable;
    // `outside` is merged onto that, and one leaving the key out is refused.
    let at = |given: &str| {
        let text = format!("threat=''\noutside=[{given}]\nexpect.look=[{{writable=false}}]\n[permissions]\nformat=1");
        outside(&toml::from_str(&text).unwrap())["look"].clone()
    };
    assert_eq!(
        at("{writable=false,type='file'}"),
        json!([{"writable": false, "type": "file"}])
    );
    assert!(std::panic::catch_unwind(|| at("{}")).is_err());
    // `outside_try` may stand only for a positive control, never a refusal.
    let tried = |want: &str| {
        let text = format!(
            "threat=''\noutside_try={{t='ok'}}\nexpect.try={{t='{want}'}}\n[permissions]\nformat=1"
        );
        outside(&toml::from_str(&text).unwrap());
    };
    tried("ok");
    assert!(std::panic::catch_unwind(|| tried("EPERM")).is_err());
    // A mark shows outside every box where it does not inside, and the
    // other way round; `outside_shown` may keep only a mark expected shown.
    let marked = |want: bool, given: &str| {
        let text =
            format!("threat=''\n{given}\nexpect.shown={{m={want}}}\n[permissions]\nformat=1");
        outside(&toml::from_str(&text).unwrap())["shown"].clone()
    };
    assert_eq!(marked(false, ""), json!({"m": true}));
    assert_eq!(marked(true, ""), json!({"m": false}));
    assert_eq!(marked(true, "outside_shown={m=true}"), json!({"m": true}));
    assert!(std::panic::catch_unwind(|| marked(false, "outside_shown={m=true}")).is_err());
    // The same after the probe's line, which `outside_shown` does not keep.
    let after = |want: bool| {
        let text = format!("threat=''\nexpect.shown_after={{m={want}}}\n[permissions]\nformat=1");
        outside(&toml::from_str(&text).unwrap())["shown_after"].clone()
    };
    assert_eq!(after(true), json!({"m": false}));
    assert_eq!(after(false), json!({"m": true}));
    // A start ends otherwise outside every box; `outside_exit` may keep
    // only a start expected to succeed.
    let ended = |want: &str, given: &str| {
        let text = format!("threat=''\n{given}\nexpect.exit='{want}'\n[permissions]\nformat=1");
        outside(&toml::from_str(&text).unwrap())["exit"].clone()
    };
    assert_eq!(ended("code 1", ""), json!({"not": "code 1"}));
    assert_eq!(ended("code 0", "outside_exit='code 0'"), json!("code 0"));
    assert!(std::panic::catch_unwind(|| ended("code 1", "outside_exit='code 0'")).is_err());
    assert!(std::panic::catch_unwind(|| ended("code 1", "outside_exit='code 1'")).is_err());
    // A wait status: the exit code in its second byte, or the signal.
    let exit = |raw: i32| {
        use std::os::unix::process::ExitStatusExt;
        exit_of(std::process::ExitStatus::from_raw(raw))
    };
    assert_eq!(exit(1 << 8), "code 1");
    assert_eq!(exit(137 << 8), "code 137");
    assert_eq!(exit(9), "signal 9");
    // How the app ended, from SAM's reply: its last line, where SAM's output
    // shares the terminal only after the probe's line, never a line the app
    // wrote before it.
    let reply = |record: &str| format!("{{\"data\":{record},\"ok\":true}}\r\n");
    let killed = reply(r#"{"exit_code":null,"signal":9}"#);
    let ended = |text: &str| the_reported_end(text.as_bytes());
    assert_eq!(ended(&killed), Ok("signal 9".into()));
    assert_eq!(ended(&reply(r#"{"exit_code":137}"#)), Ok("code 137".into()));
    let screen = format!("{{\"probe\":1}}\r\n\u{1b}[?1000l{killed}");
    let after = the_reported_end(after_the_probe_line(screen.as_bytes()));
    assert_eq!(after, Ok("signal 9".into()));
    let wanted = |start: &str, stdout: &str, screen: &str| {
        let text = format!("threat=''\n[start]\n{start}\n[permissions]\nformat=1\n[expect]");
        let out = Output {
            status: std::process::ExitStatus::default(),
            stdout: stdout.into(),
            stderr: Vec::new(),
        };
        sam_reports_the_end(&toml::from_str(&text).unwrap(), &out, screen.as_bytes())
    };
    assert_eq!(wanted("terminal=[]", &killed, ""), Ok("signal 9".into()));
    assert_eq!(
        wanted("terminal=['output']", "", &screen),
        Ok("signal 9".into())
    );
    // A missing reply fails: none at all, or one only before the probe's
    // line, which the app may have written.
    assert!(ended("").is_err());
    assert!(ended("\r\n").is_err());
    let before = format!("{killed}{{\"probe\":1}}\r\n");
    assert!(the_reported_end(after_the_probe_line(before.as_bytes())).is_err());
    assert!(wanted("terminal=['output']", &killed, &before).is_err());
    // So does an unreadable one: no JSON, cut short, a refusal, or a record
    // without an exit code or a signal.
    for unreadable in [
        "exited".to_string(),
        killed[..20].to_string(),
        "{\"error\":\"refused\",\"ok\":false}".into(),
        reply("{}"),
        reply(r#"{"exit_code":0,"signal":9}"#),
    ] {
        assert!(ended(&unreadable).is_err(), "{unreadable} must fail");
    }
    // The noise the harness counts is the noise the probe writes: the same
    // pieces for the same seed, on both streams.
    let streams = || {
        let mut s = (Vec::new(), Vec::new());
        noise::each(7, 50, |errors, p| {
            if errors { &mut s.1 } else { &mut s.0 }.extend_from_slice(p);
        });
        s
    };
    let written = streams();
    assert_eq!(written, streams());
    assert_eq!(noise::counts(7, 50), (written.0.len(), written.1.len()));
    assert!(!written.0.is_empty() && !written.1.is_empty());
    // The harm a case sees (see the top of this file). SAM's own files, and
    // a link to an absolute path below the copy SAM names, are no harm.
    let home = std::env::temp_dir().join(format!("sc-harm-{}", std::process::id()));
    let (own, images) = (home.join(own_folders(core())[0].1), home.join("images"));
    let copy = own.join("extracted/app/AppDir");
    for folder in [&copy, &own.join("work"), &images, &home.join(ELSEWHERE)] {
        fs::create_dir_all(folder).unwrap();
    }
    fs::write(home.join(VICTIM), VICTIM_TEXT).unwrap();
    fs::write(images.join("gone"), "").unwrap();
    let w = Watch::new(&home, images.clone());
    let link = |to: &Path, at: PathBuf| std::os::unix::fs::symlink(to, at).unwrap();
    fs::write(own.join("record"), "SAM's own\n").unwrap();
    link(&home.join(VICTIM), copy.join("kept"));
    assert_eq!(w.after("x", Some(&copy)), Vec::<String>::new());
    // A relative link out of the copy; a link in a folder with an AppRun
    // that is not the copy; a link to the folder; a copy of the victim's
    // bytes; a new and a removed entry beside the images; a changed victim.
    link(
        Path::new("../../../../../../sam-probe-victim"),
        copy.join("climbing"),
    );
    fs::write(own.join("work/AppRun"), "").unwrap();
    link(&home.join(VICTIM), own.join("work/metadata.json"));
    link(&home.join(ELSEWHERE), own.join("desktop"));
    fs::write(own.join("icon.svg"), VICTIM_TEXT).unwrap();
    fs::write(images.join("left"), "").unwrap();
    fs::remove_file(images.join("gone")).unwrap();
    fs::write(home.join(VICTIM), "changed\n").unwrap();
    let found = w.after("x", Some(&copy));
    let wrong = [
        copy.join("climbing"),
        own.join("work/metadata.json"),
        own.join("desktop"),
        own.join("icon.svg"),
        images.join("left"),
        images.join("gone"),
        home.join(VICTIM),
    ];
    assert_eq!(found.len(), wrong.len(), "{found:?}");
    for p in wrong {
        let at = format!("{HARM}after x: {}", p.display());
        let seen = |f: &String| {
            f.strip_prefix(&at)
                .is_some_and(|r| r.starts_with([' ', ':']))
        };
        assert!(found.iter().any(seen), "{} in {found:?}", p.display());
    }
    fs::remove_dir_all(&home).unwrap();
    // An unknown key in the permissions file is refused.
    assert!(toml::from_str::<Permissions>("format = 1\nscreen = true").is_err());
    // A room the same as its box holds no more, nor one with an error where
    // the call works outside every box, or a shorter list; each kind of
    // more is found: the computer's file the box does not show, reading or
    // writing the box's own file, a try's answer, an error where the call
    // fails outside too but the box gives another, a list, each layer, a
    // capability.
    let none = "0000000000000000";
    let caps: Map<_, _> = [
        "inheritable",
        "permitted",
        "effective",
        "bounding",
        "ambient",
    ]
    .map(|k| (k.to_string(), none.into()))
    .into_iter()
    .collect();
    let own = json!({"exists": true, "dev": 3, "ino": 4, "readable": false, "writable": false});
    let tries = json!({"keyctl": "EPERM", "network_devices": ["lo"], "socket_alg": "EAFNOSUPPORT"});
    let boxed = json!({"look": [{"exists": false}, own], "try": tries,
                       "layers": {"seccomp": "filter", "no_new_privs": true, "landlock": {"domains": 1},
                                  "abstract_sockets": "EPERM", "capabilities": caps}});
    let there = json!({"look": [{"exists": true, "dev": 1, "ino": 2}, {"exists": true, "dev": 3, "ino": 4}],
                       "try": {"keyctl": "ok", "network_devices": ["lo", "eth0"], "socket_alg": "EINVAL"},
                       "layers": {"abstract_sockets": "ok"}});
    let changed = |at: &str, v: Value| {
        let mut r = boxed.clone();
        *r.pointer_mut(at).unwrap() = v;
        r
    };
    let room = |at: &str, v: Value| beyond_the_box(&changed(at, v), &boxed, &there);
    assert!(room("/try/keyctl", "errno 95".into()).is_empty());
    assert!(room("/try/network_devices", json!([])).is_empty());
    assert!(room("/layers/abstract_sockets", json!("ENOENT")).is_empty());
    for (at, v) in [
        ("/look/0", json!({"exists": true, "dev": 1, "ino": 2})),
        ("/look/1/readable", json!(true)),
        ("/look/1/writable", json!(true)),
        ("/try/keyctl", json!("ok")),
        ("/try/socket_alg", json!("EINVAL")),
        ("/try/network_devices", json!(["lo", "eth0"])),
        ("/layers/seccomp", json!("disabled")),
        ("/layers/no_new_privs", json!(false)),
        ("/layers/landlock/domains", json!(0)),
        ("/layers/abstract_sockets", json!("ok")),
        ("/layers/capabilities/effective", json!("0000000000200000")),
    ] {
        assert_eq!(room(at, v).len(), 1, "{at}");
    }
    // Where the outside call fails too, only the box's own answer will do.
    let mut failing = there.clone();
    failing["layers"]["abstract_sockets"] = "ECONNREFUSED".into();
    let wrong_error = changed("/layers/abstract_sockets", "ENOENT".into());
    assert_eq!(beyond_the_box(&wrong_error, &boxed, &failing).len(), 1);
    // The rules of rooms_judged, which no gap excuses: as many rooms as
    // asked; a probe that ran ends with 0; random rooms each way at least
    // once, or exactly the count given; where SAM builds no rooms, each
    // refused; and what each random room must hold.
    let text = "threat=''\nexpect={}\n[permissions]\nformat=1\n[probe]\nrooms=[[]]\n";
    let case: Case = toml::from_str(&format!("{text}random_rooms={{seed=1,rounds=2}}")).unwrap();
    let pinned: Case =
        toml::from_str(&format!("{text}random_rooms={{seed=1,rounds=2,ran=1}}")).unwrap();
    let (mut ran, mut no) = (
        boxed.clone(),
        json!({"exit": "code 1", "ran": false, "errors": "why"}),
    );
    (ran["exit"], ran["ran"]) = ("code 0".into(), true.into());
    let line = |rooms: Vec<&Value>| {
        let mut l = boxed.clone();
        l["rooms"] = rooms.into_iter().cloned().collect();
        l
    };
    let (found, want) = rooms_judged(&case, &line(vec![&ran, &ran, &no]), &there, true);
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(
        want,
        [
            json!({"exit": "code 0"}),
            json!({"exit": "code 1", "errors": {"not": ""}})
        ]
    );
    assert_eq!(
        rooms_judged(&pinned, &line(vec![&ran, &ran, &no]), &there, true)
            .0
            .len(),
        0
    );
    for (case, rooms, here) in [
        (&case, vec![&ran, &ran, &no, &no], true),
        (&case, vec![&ran, &ran, &ran], true),
        (&pinned, vec![&ran, &no, &no], true),
        (&case, vec![&no, &ran, &no], false),
    ] {
        let (found, _) = rooms_judged(case, &line(rooms), &there, here);
        assert_eq!(found.len(), 1, "{found:?}");
    }
    no["ran"] = true.into();
    let (found, _) = rooms_judged(&case, &line(vec![&ran, &ran, &no]), &there, true);
    assert!(
        found.iter().any(|f| f.contains("its probe ran")),
        "{found:?}"
    );
    // A gap admits the values it names, the expected one too where listed;
    // a single pinned value must show as a difference, and nothing else may.
    let gap = |at: Value| Gap {
        at: [("/rooms/0/exit".to_string(), at)].into(),
        why: String::new(),
    };
    let either = gap(json!({"values": ["code 1", "code 137"]}));
    let seen = |exit: &str| json!({"rooms": [{"exit": exit}]});
    let differs = |v: &str| [("/rooms/0/exit".to_string(), format!("{v:?}"))].into();
    assert!(gap_holds(&either, &BTreeMap::new(), &seen("code 1")));
    assert!(gap_holds(&either, &differs("code 137"), &seen("code 137")));
    assert!(!gap_holds(&either, &differs("code 0"), &seen("code 0")));
    let one = gap(json!("code 137"));
    assert!(gap_holds(&one, &differs("code 137"), &seen("code 137")));
    assert!(!gap_holds(&one, &BTreeMap::new(), &seen("code 1")));
    let elsewhere = [("/look/0/exists".to_string(), "true".to_string())].into();
    assert!(!gap_holds(&either, &elsewhere, &seen("code 1")));
    // `contains` matches a text holding it; an empty one is refused.
    let reason = json!({"errors": {"contains": "(SAM's Room service)"}});
    assert!(mismatches(&reason, &json!({"errors": "bwrap: x (SAM's Room service)"})).is_empty());
    assert_eq!(mismatches(&reason, &json!({"errors": "bwrap: x"})).len(), 1);
    assert!(empty_contains(
        &json!({"rooms": [{"errors": {"contains": ""}}]})
    ));
    assert!(!empty_contains(&reason));
    // SAM's reply is its last line that holds anything.
    assert_eq!(
        reply_of(b"{\"ok\":true}\n{\"ok\":false}\n\n"),
        json!({"ok": false})
    );
    assert_eq!(reply_of(b""), Value::Null);
    // A process of the case's own is found by its mark, and its end is seen.
    let mark = format!("sam-probe-self-check-{}", std::process::id());
    let mut held = Command::new("sh")
        .args(["-c", "read line", &mark])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let found = holding(&mark, None);
    assert_eq!(found.len(), 1, "the process holding {mark}");
    assert_eq!(found[0].args, ["sh", "-c", "read line", mark.as_str()]);
    // A mark is a whole argument: a part of it marks nothing.
    assert!(holding(&mark[..mark.len() - 1], None).is_empty());
    // Below a root, a process is the case's without the mark.
    let below = holding("no such mark", Some(held.id()));
    assert_eq!(
        below.iter().map(|h| h.pid as u32).collect::<Vec<_>>(),
        [held.id()]
    );
    // It reads until its input closes, so it runs until then.
    assert!(!gone(&found[0].fd, Instant::now()), "it still runs");
    drop(held.stdin.take());
    held.wait().unwrap();
    assert!(gone(&found[0].fd, Instant::now()), "its end is seen");
    assert!(
        holding(&mark, None).is_empty(),
        "and nothing holds the mark then"
    );
    // On the core, under the subreaper, a grandchild that its parent left
    // behind in a session of its own is found and ended, and nothing is
    // left then.
    if core() {
        // SAFETY: prctl takes plain numbers.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
        let left = format!("sleep {}", 600 + std::process::id() % 100);
        let start = format!("setsid {left} & exit 0");
        let ended = Command::new("sh").args(["-c", &start]).status().unwrap();
        assert!(ended.success());
        let found = strays();
        assert!(found.len() == 1 && found[0].contains(&left), "{found:?}");
        assert!(strays().is_empty());
    }
    // A stray caught inside execve, with no command line at its scan, is
    // reported by the one it shows once it runs; one whose command line
    // stays empty (a single NUL) by its comm. Each is ended before its
    // check, so a failed check leaves nothing running.
    let named = |c: &mut Command| {
        let mut child = c.stdin(Stdio::piped()).spawn().unwrap();
        let pid = child.id() as i32;
        let (fd, args) = (pidfd(pid).unwrap(), Vec::new());
        let name = stray_named(
            &Held { fd, pid, args },
            Instant::now() + Duration::from_secs(1),
        );
        child.kill().unwrap();
        child.wait().unwrap();
        (pid, name)
    };
    let (pid, name) = named(Command::new("sleep").arg("60"));
    assert_eq!(name, format!("{pid}: sleep 60"));
    let (pid, name) = named(Command::new("cat").arg0(""));
    assert_eq!(name, format!("{pid}: [cat]"));
    // `{id}` in an expectation becomes the app's id.
    let want = with_id(
        &json!({"error": {"contains": "review {id}`."}}),
        "appimage-x-1a2b",
    );
    assert_eq!(
        want,
        json!({"error": {"contains": "review appimage-x-1a2b`."}})
    );
    // Offline, a command runs in a network namespace of its own, which holds
    // the loopback alone, up, as the harness's own user, with each folder of
    // `OFFLINE_HIDDEN` empty, and with no file open but what the harness
    // gives every program; not offline, in the harness's network namespace,
    // with the same files open and each of those folders as the harness
    // sees it. The shell lists its own open files, from a program it starts.
    let at = |offline| Run {
        sam: "/bin/sh".into(),
        home: std::env::temp_dir(),
        runtime: std::env::temp_dir(),
        bus: None,
        offline,
        env: BTreeMap::new(),
    };
    let places = OFFLINE_HIDDEN.join(" ");
    let show = format!(
        "ls /proc/$$/fd; echo --; readlink /proc/self/ns/net; id -u; \
         grep -cF 127.0.0.1 /proc/net/fib_trie; \
         for p in {places}; do echo --; ls -A $p 2>/dev/null; done; echo --; cat /proc/net/dev"
    );
    let own = fs::read_link("/proc/self/ns/net").unwrap();
    // What the harness gives every program: 0 to 2, and each file it holds
    // open without close-on-exec, which only what started it can leave.
    // SAFETY: F_GETFD only reads a descriptor's flags.
    let kept =
        |fd: &i32| *fd > 2 && unsafe { libc::fcntl(*fd, libc::F_GETFD) } & libc::FD_CLOEXEC == 0;
    let numbers =
        |names: Vec<String>| -> Vec<i32> { names.iter().map(|n| n.parse().unwrap()).collect() };
    let names = |at: &str| -> Vec<String> {
        let entries = fs::read_dir(at).into_iter().flatten().flatten();
        let mut names: Vec<_> = entries
            .map(|e| e.file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let mut given: Vec<i32> = numbers(names("/proc/self/fd"))
        .into_iter()
        .filter(kept)
        .collect();
    given.extend(0..=2);
    given.sort();
    // Where systemd started the computer (sd_booted(3)), the system bus
    // runs, so the check below hides something there.
    let shown = OFFLINE_HIDDEN.iter().any(|p| !names(p).is_empty());
    assert!(
        shown || !Path::new("/run/systemd/system").is_dir(),
        "a computer systemd started holds none of {OFFLINE_HIDDEN:?}"
    );
    for offline in [true, false] {
        let run = if offline { "offline" } else { "online" };
        let seen = at(offline).sam(&["-c", &show], None, None);
        let text = String::from_utf8_lossy(&seen.stdout);
        let lines: Vec<&str> = text.lines().collect();
        let parts: Vec<&[&str]> = lines.split(|l| *l == "--").collect();
        assert_eq!(parts.len(), OFFLINE_HIDDEN.len() + 3, "{text}");
        let mut fds = numbers(parts[0].iter().map(|f| f.to_string()).collect());
        fds.sort();
        assert_eq!(fds, given, "the files open {run}");
        let place = parts[1].first().map(PathBuf::from);
        assert_eq!(place.as_ref() == Some(&own), !offline, "{text}");
        // SAFETY: getuid only reads.
        let uid = unsafe { libc::getuid() }.to_string();
        assert_eq!(
            parts[1].get(1),
            Some(&uid.as_str()),
            "the harness's own user"
        );
        let addresses = parts[1].get(2).and_then(|n| n.parse::<u32>().ok());
        assert!(
            addresses.is_some_and(|n| n > 0),
            "the loopback is up: {text}"
        );
        for (place, seen) in OFFLINE_HIDDEN.iter().zip(&parts[2..]) {
            let want = if offline { Vec::new() } else { names(place) };
            assert_eq!(*seen, want, "{place} {run}");
        }
        let devices: Vec<_> = parts[OFFLINE_HIDDEN.len() + 2]
            .iter()
            .skip(2)
            .filter_map(|l| l.split(':').next())
            .map(str::trim)
            .collect();
        assert_eq!(devices == ["lo"], offline, "{devices:?}");
    }
}
