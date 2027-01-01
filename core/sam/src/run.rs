// Starting an app SAM added, in its box with both layers (start()), and
// once more where it only lacked its name on the desktop bus (run()).
//
// It reads the app's record and its permissions file in the app's folder
// (record.rs), and starts nothing, with a plain reason, when
//
// - one of the two was changed outside SAM, so that the record's check does
//   not fit them: the person looks at the settings first (review());
// - the AppImage file is not the one SAM unpacked: it holds something else
//   or is no AppImage (same()), as when another program swapped it or changed
//   the record to name another place, so the person adds it again, which keeps
//   the app's settings and home (intake.rs). A file that is gone changes
//   nothing: SAM starts what it unpacked, never the AppImage file;
// - the record holds the mark of such an add that has not ended (record.rs),
//   whatever the AppImage file is by now;
// - a place rule refuses a grant or a file handed in, judged again at each
//   start (places::judge), or files are handed in to an app that may not
//   open any: each with its exact reason;
// - a granted folder, a user folder too, leads elsewhere than the record says
//   it led when the person granted it: another program may have pointed its
//   link elsewhere, or the person moved the folder, so they confirm the new
//   place first (review()). What is compared is the very place judged, whose
//   handle the box binds. A folder that is not there, such as one on a drive
//   not plugged in, is not shown and not compared; once it is back it is.
//   Another folder at the same path, as after a mount, is not noticed;
// - its home or its unpacked app is a link, or its home holds a link or
//   anything but a folder at a folder every home has (HOME_FOLDERS), or on
//   its way: SAM would make that folder through such a link;
// - its home holds a link, or a file for a folder or the other way round, where
//   the box is to show a granted folder, a file handed in or the AppImage, or
//   on the way there;
// - the box Bubblewrap built holds a mount other than SAM asked for
//   (boxes::astray): while it builds the box, Bubblewrap finds each place
//   by its path, also where it makes a bind read-only, so a folder on the
//   way that a running copy of the app swapped for a link meanwhile moves a
//   mount elsewhere in the box, such as a writable grant over SAM's helper,
//   or leaves it writable. SAM reads the box's mount table while Bubblewrap
//   waits after its last mount, before anything in the box runs
//   (--block-fd), lets the box go on only when every mount lies where SAM
//   asked, read-only where asked, with the device and inode of the place
//   it asked for as the box shows it there, and none it asked for is
//   missing, and else kills it (released). Where SAM ends first, the box
//   never goes on unchecked: SAM holds its syscall filter back until then,
//   without which Bubblewrap starts nothing (Base::stays). The check guards
//   a second start of a running app with the same places too, where the pins
//   (below) keep only the folders above a read-only place; a grant that is,
//   holds or lies in APP is refused (places.rs), as Bubblewrap would make
//   APP on this computer.
//
// Otherwise it builds the app's box on the base of every box (boxes::base),
// with the syscall filter of the app's permissions, which holds the calls
// of 32-bit x86 only for an app whose start program is a 32-bit x86
// program, as the record says, and in it:
//
// - the app's private home, home/ in its folder, made 0700 at its first
//   start: writable, at the home's real path, by its handle, with the
//   folders every home has (HOME_FOLDERS), and in .config the user-dirs.dirs
//   that names the granted user folders which this start shows, as the person's
//   own is not there: without it an app saves to its private home, or finds no
//   such folder. Of two starts at once, the later one's names stay. An app that
//   changes the file fools only itself, until the next start;
// - the person's fonts and theme files, but for those in whose place the
//   app's home holds a file or a link, which SAM names, the granted folders as
//   judged, the files handed in that no granted folder holds, as the
//   permissions say, and the AppImage file, read-only, with APPIMAGE naming
//   it, where it is the one SAM unpacked and does not lie in APP, which the
//   unpacked app takes in the box: each by its handle at its real path
//   (the looks at theirs), the shallowest first, so that none hides another.
//   Why a folder or a file that the app may change is read-only all the same,
//   and why the app does not see its AppImage in APP, goes into the start's log
//   alone, as each start would tell the person the same again;
// - with them the pins: each folder between a place the app may write and one
//   in it that it may only read, writable, at its own path, by its handle.
//   The kernel neither renames nor removes a folder with a mount of its own.
//   So the app cannot move one, and the read-only place with it, to where a
//   sandbox of its own or a room shows it without the read-only mount. What
//   the app only reads gets none, as a pin would make it writable.
//   Where such a folder is a link by now, or cannot be opened, the app does
//   not start, as the read-only place could then be moved;
// - the unpacked app at APP, read-only, by its handle: the cleaning pass
//   keeps links that lead nowhere, which only a writable app folder could
//   make lead out;
// - SAM's stand-ins for xdg-open and its relatives, first on the PATH, by
//   which links and files open outside the box, and with the switch for the
//   desktop bus the socket on which these ask SAM, in the start's folder
//   (links.rs);
// - with network.access = "full", the computer's network and the files by
//   which programs find names there, which follow the computer's while the
//   app runs (network.rs);
// - with any switch of the desktop bus on, the session bus through SAM's
//   D-Bus filter, which runs beside the box, its socket in the start's
//   folder, and ends with the start (dbus.rs); with none on, no session
//   bus. The app may own there the names it learned, and learns those this
//   start asked for, once it has ended (names.rs);
// - with desktop.wayland or desktop.x11, the bus of the desktop's screen
//   readers, where it has one, through the same filter (dbus.rs);
// - with desktop.sound, the socket of SAM's sound relay, which runs in a
//   box of its own beside the app's and ends with the start (sound.rs);
// - with desktop.wayland, desktop.x11 and desktop.gpu, the display and the
//   graphics cards (display.rs); without one, nothing of what it gives;
// - with devices.game_controllers, the game controllers that are there, which
//   SAM lays into the box itself, right before it lets the box go on and
//   while the app runs (pads.rs);
// - with devices.camera, the cameras that are there at the start (cameras.rs);
// - with desktop.ssh_agent, the socket of the SSH agent that SSH_AUTH_SOCK names,
//   at a place of the box's own, and nothing that lies beside it: GnuPG's agent,
//   for example, has one for its own commands there. Where nothing answers, or an
//   app could have put another socket there (Host::own_socket), the app starts
//   without an agent, and SAM says why. SAM asks the agent nothing;
// - SAM's helper as the box's first process (Bubblewrap's --as-pid-1, so
//   that the app shares the helper's Landlock domain, which signals within
//   the box need): it lets the app write /dev (devices' own requests need
//   it), /proc, /tmp, /var/tmp, the runtime folder, the home and the
//   places shown writable alone,
//   starts APP/AppRun with the app's launch arguments, `args` and the app's
//   variables, those of the person among them, in its home, reports, and stays
//   until every process in the box has ended, with the app's own exit code
//   (sam-jail-inside.rs);
// - its input, SAM's own, and for its output and its errors SAM's own where
//   that is a file or a pipe, else a pipe to SAM, which passes them on; but
//   never a terminal. Where SAM's input and output are one, the app has a
//   terminal of SAM's instead, which SAM joins to it while the app runs, and
//   what the app prints on one passes SAM's filter first (terminal.rs). What
//   SAM passes on lies in the start's log too, but for what its own terminal
//   shows (log.rs). With `to_errors`, the app's output goes to SAM's errors,
//   so that SAM's output holds its reply alone. The
//   box's end is awaited first, then what SAM passes on, so what the app
//   printed last comes before what SAM has to say, and that on a terminal as
//   it was.
//
// A start holds the app's lock (locked()) shared, from before it reads the
// record until it ends, and a remove (remove()), a review (review()), a change
// of its settings (apps::set) and an add of its changed AppImage
// (intake::Known) hold it alone, so neither begins under the other. An app
// whose settings changed outside SAM starts only after a review, and a review
// and a change refuse while a copy of the app runs, so two copies of an app
// that share this lock never run with different settings.
// While it runs, the start has a folder of its own in the runtime folder,
// sam-jail/ID/PID, which goes when the start ends, and with the app where a
// launcher that was killed left it. By that folder and the lock SAM finds the
// starts that run (running()), to show them and to ask them to close (stop()),
// and there it finds what each lacks of Landlock (lost()): the log holds that
// too, but the last one may be that of a later start.
//
// Until it ends, a start also keeps its own handle of each of the app's
// places (Base::handles), so that the computer refuses to unmount a drive
// that is such a place or holds one, as it does where an app without a box
// has a file open. The box alone does not count for that: its mounts are its
// own, so the unmount would succeed while the drive stays in use, and who
// then unplugs it can lose what is not written yet. A drive mounted below a
// granted folder has no handle: while the app has no file open on it, the box
// lets it go with the unmount, but a room that shows it keeps it until the
// room ends (rooms.rs). A forced unmount (`umount -l`) succeeds all the same.
//
// SAM alone holds the writing end of a pipe to the box (Base::stays). So
// nothing that runs in the box outlives SAM, however SAM ends and at
// whatever point: before the release the box starts nothing, and after it
// the helper ends the box once it reads the pipe's end. Two requests to the
// kernel do the same beside it: Bubblewrap ends with the thread that started
// it, which waits for it (--die-with-parent), and the helper with
// Bubblewrap. The D-Bus filter ends with SAM's process (dbus.rs). Where
// SAM's end reaches Bubblewrap in the instant between making the box's first
// process and letting that go on, that one process of Bubblewrap's waits for
// ever, having built and started nothing: it keeps the granted folders open
// and ignores SIGTERM, and SIGINT, by which Ctrl-C may have ended SAM.
//
// Asked to close, by SIGTERM, as at logout, or by SIGHUP, as when its
// terminal closes (closes()), SAM asks the app to quit through that pipe,
// with the signal's number: the helper gives it 10 seconds, then ends the
// box. While the app has a terminal of SAM's, SIGINT and SIGQUIT ask SAM the
// same, as SAM has the person's terminal to give back. A logout asks every
// process of the start at once, and a terminal SAM's whole group: the app's
// Bubblewrap and the D-Bus filter ignore all of these (boxes::on_closing),
// so the app has its bus and its time all the same; its sound may end. In a
// start without a terminal of SAM's, SIGINT and SIGQUIT end SAM at once, and
// the box with it, as that pipe ends. Before the release SAM looks at the
// request as it waits, and once more right after it, as no byte may count as
// the release: it starts nothing, nor the app once more for a name it
// learned. Either way it was "closed by SAM", and a success only where the
// app ran. Further requests change nothing. A SAM that is stopped, as by
// Ctrl-Z, holds the pipe, so the app runs on.
//
// A second box runs beside the app's, for the service that builds boxes for
// the app's own programs (rooms.rs): with the app's view and never more than
// the app has, but that it may make user namespaces, which the app may only
// with its permission (Base::twin says what differs), and that it holds SAM's
// first program for such a box (rooms::show). Bubblewrap builds
// both at the same time, and the same check of its mounts releases it
// (released()). The app waits for it at no point but for the moment before
// its own release in which SAM makes the second box's command and starts its
// Bubblewrap: SAM looks at the second box once the app runs, only as long as
// the app does (settled()). Where it cannot be had, the app runs on, and SAM
// says so, with a terminal of SAM's only once the app has ended, as that one
// is the app's until then and raw. SAM says nothing where the app ends with 0
// within a second of the box's failure.
// Its input is the socket on which the app's programs ask, in the start's
// folder, which the app's box alone shows; no handle of it stays with SAM, so
// where the second box is not there, nobody has it and each request ends at
// once. Its errors go to the start's log alone. It has no output, no terminal
// and a process group of its own; it ignores what the app's Bubblewrap
// ignores at a logout, and ends after the app's box, and with SAM as that
// does.

use crate::boxes::{self, Base, Beside, Bubblewrap, Expected, Mount};
use crate::dbus::Filter;
use crate::groups;
use crate::inspect;
use crate::intake::{self, by, open_folder, removed, unmounted};
use crate::links::{self, Portal};
use crate::log::{self, Log};
use crate::names;
use crate::permissions::{Access, NetworkAccess};
use crate::places::{self, session_var, Host};
use crate::reasons;
use crate::record::{self, AppId, Fingerprint, Record, STARTS, STATE};
use crate::risk::{always, Question, Yes};
use crate::{
    failed, layers, menu, network, new_private_folder, pads, private_folders, quoted, read_text,
    replace, rooms, terminal, Error,
};
use rustix::io::Errno;
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Read, Seek, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// Where the box shows the unpacked app.
pub const APP: &str = "/opt/app";

// The folders every home has: some apps make their own folder in them with
// a plain mkdir, which fails without them.
const HOME_FOLDERS: [&str; 4] = [".config", ".cache", ".local/share", ".local/state"];

// An app that failed later did not fail for want of its name, nor for what
// its output says of its start, and one the person used and closed does not
// come back.
const START: Duration = Duration::from_secs(60);

// The codes of an app that somebody closed: SIGHUP, SIGINT, SIGKILL or
// SIGTERM ended it.
const BY_SOMEBODY: [i32; 4] = [129, 130, 137, 143];

// How a start ended that SAM was asked to close.
const CLOSED: &str = "closed by SAM";

// The file in a start's folder with what the start lacks of Landlock.
const LOST: &str = "lost";

// Why an app did not run whose box was not set up, or whose start program
// could not be started in it. Bubblewrap and SAM's helper print their errors
// themselves, but not where they hang.
const NO_BOX: &str =
    "SAM could not set up the app's box or start the app in it, so the app did not run: any error \
     printed says why, and `sam-jail doctor` checks this computer";

// Why there is no second box, where no mount of it lay astray. SAM waits up
// to three times for it, a minute each: until Bubblewrap names its process,
// until the box is built, and until its program runs (settled()).
const NO_SECOND: &str = "it was not built within a minute, or ended at its start";

// What to start: the app `id`, handed the files `opened`, with the arguments
// `args`, its output going to SAM's errors where `to_errors` says so, and
// the links and files it hands over to `portal`. Where a part of Landlock
// does not hold, `lost` gets what the person loses, once the app runs; SAM
// hands the app a terminal, and looks for its end, only after that.
pub struct Start<'a> {
    pub id: &'a str,
    pub opened: &'a [PathBuf],
    pub args: &'a [OsString],
    pub to_errors: bool,
    pub portal: Portal,
    pub lost: &'a dyn Fn(&str),
}

// How a start ended, for whoever asked for it to show as it is: the app's
// exit code, or 128 and the number of the signal that ended it; whether the
// start succeeded, which it did with 0 and, for a terminal program, with an
// error code of its own; how it ended in a few words; and the helper's
// report of Landlock ("landlock full, version 7, fence on"). Where the
// helper never reported, the app never ran: `layers` is none, the code 127,
// so that a script never goes on as if it had, and the summary says why. A
// start that SAM was asked to close succeeded, however the app ended; but not
// where SAM never let its box go on: there the code is 143, as for a program
// that SIGTERM ended, and `layers` is empty.
#[derive(Debug)]
pub struct Ended {
    pub code: i32,
    pub success: bool,
    pub summary: String,
    pub layers: Option<String>,
    // Why the app failed, where its output tells (reasons.rs).
    pub reason: Option<String>,
    // Whether the app failed by itself within 10 s of its box's start. One that
    // fails later may have been used and closed: some end with an error
    // whenever their window is closed.
    pub soon: bool,
    // Whether the app failed and SAM learned a name of its own for it on the
    // session bus, so that it may do better in another start.
    again: bool,
}

// Whether SAM was asked to close, and the number of the writing end of the
// pipe to the box that runs, -1 where none does or it was asked already.
pub static ASKED: AtomicBool = AtomicBool::new(false);
static PIPE: AtomicI32 = AtomicI32::new(-1);

// Has each of `signals` ask SAM to close from here on, unless whoever
// started SAM had it ignored, as nohup does.
pub fn closes(signals: &[libc::c_int]) {
    for &signal in signals {
        // SAFETY: the handler uses atomics, write and errno alone, which are
        // async-signal-safe.
        unsafe {
            if libc::signal(signal, asked as *const () as usize) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

// SAM is asked to close, by `signal`, and asks the app in the box that runs,
// if one does, to quit, one time only: whoever takes the pipe's number out of
// PIPE writes the byte, so the pipe never fills and the handler never waits.
pub(crate) extern "C" fn asked(signal: libc::c_int) {
    ASKED.store(true, SeqCst);
    put(PIPE.swap(-1, SeqCst), signal);
}

// Writes `byte` to the pipe of the number `pipe`, or nothing where that is
// -1; also from a signal's handler.
pub(crate) fn put(pipe: i32, byte: libc::c_int) {
    // SAFETY: write reads one byte; the pipe is open, as the start closes it
    // only while PIPE holds its number, and terminal.rs never closes its own.
    // errno, this thread's own, is put back for the code the signal
    // interrupted.
    unsafe {
        let errno = libc::__errno_location();
        let before = *errno;
        libc::write(pipe, [byte as u8].as_ptr().cast(), 1);
        *errno = before;
    }
}

// How a start ends that SAM was asked to close before its app ran.
fn closed() -> Ended {
    Ended {
        code: 128 + libc::SIGTERM,
        success: false,
        summary: CLOSED.into(),
        layers: Some(String::new()),
        reason: None,
        soon: false,
        again: false,
    }
}

// Starts `app` on this computer (start()). A start may teach SAM the app's
// own names on the session bus (names.rs): where the app failed within
// START, as an app does that needs its name, SAM starts it again, one time
// only, and the answer is that second start's. `tell` gets each line for the
// person at once, so what the first start had to tell comes before the
// second one begins, whatever becomes of that. Each start's log (log.rs)
// holds its lines too, and at last how it ended or why it did not begin. The
// last start's log also gets why the app failed, where its output tells
// (reasons.rs), which the person hears from the answer (Ended::reason), and
// `tell` gets if that log lacks something; neither is so of the first start
// where SAM started the app again. What is lost of Landlock `app.lost` gets
// from the first start alone.
pub fn run(helper: &Path, app: &Start, tell: &mut dyn FnMut(&str)) -> Result<Ended, Error> {
    closes(&[libc::SIGTERM, libc::SIGHUP]);
    let log = Arc::new(Log::default());
    let mut tell = |line: &str| {
        log.line("SAM", line.as_bytes());
        tell(line);
    };
    let mut once = |app| {
        let (host, bwrap) = (Host::new(session_var)?, Bubblewrap::find()?);
        let mut service = rooms::SERVICE.map(OsString::from).to_vec();
        service.push(bwrap.path().into());
        let ended = start(&host, &bwrap, helper, app, &log, &mut tell, &service);
        let how = ended.as_ref().map(|e| e.summary.clone());
        log.line("SAM", how.unwrap_or_else(Error::to_string).as_bytes());
        ended
    };
    let mut ended = once(app);
    if ended.as_ref().is_ok_and(|e| e.again) {
        ended = once(&Start {
            lost: &|_| (),
            ..*app
        });
    }
    if let Some(why) = ended.as_ref().ok().and_then(|e| e.reason.as_ref()) {
        log.line("SAM", why.as_bytes());
    }
    if let Some(why) = log.lost() {
        tell(&format!(
            "SAM could not keep the whole log of this start in ~/{STATE}/logs: {why}"
        ));
    }
    ended
}

// Starts `app` on `host` with the Bubblewrap `bwrap` and SAM's helper from
// `helper` (see the top of this file); `log` gets its file here and then what
// the app prints, and `tell` each line for the person. Where `service` is not
// empty, a second box runs beside the app's: it holds what the helper gets
// there, the arguments for its Landlock, "--" and the program, which gets two
// things more, whether the app is a 32-bit x86 one and where it may write.
pub fn start(
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    app: &Start,
    log: &Arc<Log>,
    tell: &mut dyn FnMut(&str),
    service: &[OsString],
) -> Result<Ended, Error> {
    let id = AppId::new(app.id)?;
    let _held = locked(host.runtime(), &id, None)?;
    let folder = id.folder(host.home());
    // No remove would take the log of an app that SAM does not know.
    if folder.exists() {
        log.open(host.home(), &id);
    }
    let (record, permissions, _) = Record::kept(host.home(), &id, true)?;
    if record.removed {
        return Err(again(&record, "you removed it and kept what it saved"));
    }
    if record.adding {
        return Err(again(
            &record,
            "SAM was stopped while it took the changed AppImage",
        ));
    }
    let mut appimage = unpacked(host.home(), &record)?;
    // A folder of the app's own that a rule refuses only now stops each start. What helps
    // comes before the paths, as a notification cuts a long text.
    let judge = |opened| places::judge(host, &permissions, opened);
    let judged = judge(app.opened).map_err(|e| match e {
        Error::Refused { rule, reason } if judge(&[]).is_err() => Error::Refused {
            rule,
            reason: format!("to start the app, switch this folder off for it: {reason}"),
        },
        e => e,
    })?;
    for (i, (s, now)) in judged.shown.iter().zip(judged.granted()).enumerate() {
        let was = record.granted.get(i);
        if s.fd.is_some() && was != Some(&now) {
            let (named, id) = (&s.named, app.id);
            let now = quoted(now);
            let why = match was {
                Some(was) => format!(
                    "SAM did not start {id}: {named} led to {} when you granted it and now leads \
                     to {now}. If you changed it yourself, look at it and confirm it with \
                     `sam-jail review {id}`. If you did not, put it back.",
                    quoted(was)
                ),
                None => format!(
                    "SAM did not start {id}: SAM has not yet remembered where {named} leads; \
                     it leads to {now} now. If that is the folder you mean, confirm it with \
                     `sam-jail review {id}`."
                ),
            };
            let answer = "review";
            return Err(Error::Declined { answer, why });
        }
    }
    let network = permissions.network.access == NetworkAccess::Full;
    let kind = boxes::Kind::App {
        nested_sandboxes: permissions.engine.nested_sandboxes,
        x86_32: record.x86_32,
        network,
        all_of_usr: permissions.files.all_of_usr,
    };
    let mut b = boxes::base(bwrap, host, session_var, helper, kind)?;
    let at = host.home();
    match new_private_folder(folder.join("home")) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(failed(&folder, e)),
        _ => {}
    }
    let home = handle(&folder, "home")?;
    for folder in HOME_FOLDERS {
        let place = at.join(folder);
        made(&home, Path::new(folder)).map_err(|e| {
            Error::Failed(format!(
                "the app's home holds no plain folder at {} ({e}), where its box shows one, so \
                 SAM does not start the app",
                quoted(&place)
            ))
        })?;
    }
    // Where the app's granted folders are, for programs that look there. What
    // the app left in the file's place is replaced, not followed.
    let dirs = judged.user_dirs(&permissions);
    let told = made(&home, Path::new(".config")).map_err(fail);
    let told = told.and_then(|config| {
        let at = by(&config).join("user-dirs.dirs");
        match read_text(&at, false) {
            Ok(there) if there == dirs => Ok(()),
            _ => replace(&at, &dirs),
        }
    });
    if let Err(e) = told {
        let why = format!(
            "SAM did not tell the app where its folders are, in .config/user-dirs.dirs: {e}"
        );
        log.line("SAM", why.as_bytes());
    }
    // Each place shown: its handle, where, whether writable.
    let looks = host.looks()?.into_iter().map(|(fd, p)| (fd, p, false));
    let mut shown: Vec<_> = looks.collect();
    let linked = host.linked_looks(&shown).into_iter();
    let linked: Vec<_> = linked.map(quoted).collect();
    // What the app left in its home where Bubblewrap is to mount `fd` at
    // `place`, or on the way there: a link, a file in a folder's place, or a
    // folder in a file's. Bubblewrap would end there, or mount elsewhere. SAM
    // looks by the home's handle, with no link followed. Where it cannot look, as
    // in a folder without rights, Bubblewrap may still mount.
    let in_the_way = |fd: &OwnedFd, place: &Path| {
        let (inside, dir) = (place.strip_prefix(at).ok()?, boxes::identity(fd).ok()?.3);
        let blocks = |part: &&Path| {
            let dir = dir || *part != inside;
            match places::open_beneath(&home, part).map_err(|e| e.raw_os_error()) {
                Ok(_) => !dir,
                Err(e) => e == Some(libc::ELOOP) || dir && e == Some(libc::ENOTDIR),
            }
        };
        let first = inside.ancestors().filter(blocks).last();
        first.map(|part| quoted(folder.join("home").join(part)))
    };
    // The app keeps what it has in the place of a look, and goes without that.
    let (mut own, mut there) = (vec![], vec![]);
    shown.retain(|(fd, place, _)| {
        if let Some(part) = in_the_way(fd, place) {
            own.push(quoted(place));
            there.push(part);
            return false;
        }
        true
    });
    let holds = format!(
        "the app has a file or a link of its own there. To show them, rename {}.",
        there.join(", ")
    );
    let leads = "a link there leads to a folder that it does not show in that place.";
    for (left_out, why) in [(linked, leads), (own, &holds)] {
        if !left_out.is_empty() {
            let left_out = left_out.join(", ");
            tell(&format!(
                "SAM does not show the app your fonts or theme files at {left_out}, as {why}"
            ));
        }
    }
    for s in judged.shown.into_iter().chain(judged.opened) {
        if let Some(why) = &s.read_only_because {
            log.line("SAM", why.as_bytes());
        }
        let writable = s.access == Access::ReadWrite;
        shown.extend(s.fd.map(|fd| (fd, s.real, writable)));
    }
    if appimage.as_ref().is_some_and(|a| a.1.starts_with(APP)) {
        let why = "The app cannot see its own AppImage, as that lies in /opt/app, where SAM shows \
                   the unpacked app. If the app needs the file, move it to another folder, and \
                   update the app from there.";
        log.line("SAM", why.as_bytes());
        appimage = None;
    }
    let named = appimage.as_ref().map(|a| a.1.clone());
    shown.extend(appimage.map(|(fd, p)| (fd, p, false)));
    // Each folder above a read-only place that the app would see writable, by
    // the innermost place around it.
    let mut pins = vec![];
    for up in shown.iter().filter(|s| !s.2).flat_map(|s| s.1.ancestors()) {
        let seen = shown.iter().chain(&pins).filter(|s| up.starts_with(&s.1));
        if seen.max_by_key(|s| &s.1).is_some_and(|s| s.2 && s.1 != up) {
            pins.push((
                places::open_plain(up).map_err(|e| failed(up, e))?,
                up.into(),
                true,
            ));
        }
    }
    shown.extend(pins);
    shown.sort_by_key(|s| s.1.components().count());
    // Without a granted folder the app would save into its own home unnoticed, and
    // without a file it would miss that, so it does not start. A place inside
    // another shown one lies in that.
    for (fd, place, _) in &shown {
        if shown
            .iter()
            .any(|s| s.1 != *place && place.starts_with(&s.1))
        {
            continue;
        }
        if let Some(part) = in_the_way(fd, place) {
            return Err(Error::Failed(format!(
                "SAM cannot show the app {}, as the app has something of its own in the way. To \
                 start the app, rename {part}.",
                quoted(place)
            )));
        }
    }
    b.place(home, at, true);
    let mut writes = Vec::new();
    for (fd, place, writable) in shown {
        b.place(fd, &place, writable);
        writes.extend(writable.then_some(place));
    }
    b.bind(handle(&folder, "app")?, APP);
    // Until this function returns, both boxes gone, so that nobody unmounts a
    // drive in use; before any pipe or socket is in the box.
    let _in_use = b.handles();
    // Another start of the app that runs may own its names (names.rs). A
    // folder of this start's own number is one a killed start left, and goes
    // before SAM looks. Not earlier: another start that ends while SAM reads a
    // large AppImage would count, and SAM not ask who owns the names by then.
    let mine = Mine(starts(host.runtime(), &id).join(std::process::id().to_string()));
    let _ = fs::remove_dir_all(&mine.0);
    let alone = running(host.runtime(), &id).is_empty();
    private_folders(&mine.0).map_err(|e| failed(&mine.0, e))?;
    let _follows = match network {
        true => Some(network::show(&mut b, host, &mine.0, log, tell)?),
        false => None,
    };
    let links = links::show(&mut b, &permissions, host, &id, &mine.0, app.portal)?;
    let desktop = &permissions.desktop;
    let own = || names::judged(host, &record, desktop, record.own_names.clone(), alone).0;
    let filter = crate::dbus::filter(&mut b, &permissions, &id, own, host, &mine.0, tell)?;
    if ASKED.load(SeqCst) {
        return Ok(closed());
    }
    let _display = crate::display::show(&mut b, desktop, host, &id, &mine.0, session_var, tell)?;
    let _relay = crate::sound::relay(&mut b, desktop.sound, host, bwrap, helper, &mine.0, tell);
    let twin = (!service.is_empty()).then(|| {
        let mut twin = b.twin(record.x86_32)?;
        rooms::show(&mut twin).map(|()| twin)
    });
    // After the twin, so that no room could ask for a room or shows a
    // controller, a camera or the SSH agent.
    let asks = links::socket(&mut b, &mine.0, "rooms")?;
    let mut pads = None;
    if permissions.devices.game_controllers {
        pads = Some(pads::show(&mut b, mine.0.join("input"), log, tell)?);
    }
    if permissions.devices.camera {
        crate::cameras::show(&mut b);
    }
    if desktop.ssh_agent {
        let at = session_var("SSH_AUTH_SOCK").unwrap_or_default();
        match host.own_socket(at.as_ref()) {
            Ok(agent) => b.socket(agent, "ssh-agent.sock", "SSH_AUTH_SOCK", ""),
            Err(_) if at.is_empty() => tell("SAM found no SSH agent, as SSH_AUTH_SOCK is not set"),
            Err(e) => tell(&format!("SAM found no SSH agent at {}: {e}", quoted(&at))),
        }
    }
    let mut inside = Vec::new();
    let errors = io::stderr().as_fd().try_clone_to_owned().map_err(fail)?;
    let output = match app.to_errors {
        true => errors.try_clone(),
        false => io::stdout().as_fd().try_clone_to_owned(),
    };
    let output = output.map_err(fail)?;
    let person = terminal::person(&output).map_err(fail)?;
    let raw = person.is_some();
    inside.extend(raw.then(|| "--terminal".into()));
    let run = boxes::runtime_folder();
    let writable = ["/dev", "/proc", "/tmp", "/var/tmp", run.as_str()].map(OsStr::new);
    let writes = writes.iter().map(|w| w.as_os_str());
    let mut service = service.to_vec();
    service.push(record.x86_32.to_string().into());
    for w in writable.into_iter().chain([at.as_os_str()]).chain(writes) {
        inside.extend(["--write".into(), w.to_owned()]);
        service.push(w.to_owned());
    }
    // The app's variables: where the app is, the
    // AppImage's name, where it starts, its own data and settings first, and
    // an AppImage it starts unpacking itself (the box has no FUSE); and the
    // AppImage file, where shown.
    let shared = format!("{APP}/usr/share:/usr/local/share:/usr/share");
    let settings = format!("{APP}/etc/xdg:/etc/xdg");
    let named = named.iter().map(|n| ("APPIMAGE", n.as_os_str()));
    let variables = [
        ("APPDIR", OsStr::new(APP)),
        ("ARGV0", record.appimage.file_name().unwrap_or_default()),
        ("OWD", at.as_os_str()),
        ("XDG_DATA_DIRS", OsStr::new(&shared)),
        ("XDG_CONFIG_DIRS", OsStr::new(&settings)),
        ("APPIMAGE_EXTRACT_AND_RUN", OsStr::new("1")),
    ];
    let variables: Vec<_> = variables.into_iter().chain(named).collect();
    // The person's variables go the same way, so none acts on Bubblewrap, on the
    // helper before its layers hold, or on another box. Those that SAM sets, here or
    // for the box, name what the app has there, and count.
    let launch = &permissions.launch;
    let given = launch.variables.iter();
    let given = given.map(|(name, value)| (&name[..], OsStr::new(value)));
    let given = given.filter(|(name, _)| {
        let own = b.sets(name) || variables.iter().any(|own| own.0 == *name);
        if own {
            tell(&format!(
                "SAM sets the variable {name} itself, so the app does not get yours"
            ));
        }
        !own
    });
    // In a file and not in the command, which every user of the computer can read.
    let mut set = Vec::new();
    for (name, value) in variables.iter().copied().chain(given) {
        set.extend([name.as_bytes(), b"=", value.as_bytes(), b"\0"].concat());
    }
    let set = crate::sealed(c"sam-variables", &set).map_err(fail)?;
    inside.extend(["--set".into(), b.pass(set).to_string().into()]);
    // Behind the "--" all is the app's: its launch arguments, then this start's.
    inside.extend(["--".into(), format!("{APP}/AppRun").into()]);
    inside.extend(launch.arguments.split_whitespace().map(OsString::from));
    inside.extend(app.args.iter().cloned());
    let (mut command, mut report, held) = boxed(b, &inside, host)?;
    let streams = terminal::streams(&mut command, person, output, errors, log);
    let (mut streams, to_log) = streams.map_err(fail)?;
    // Bubblewrap's end would end the box before the app had its time to quit.
    boxes::on_closing(&mut command, libc::SIG_IGN);
    let begun = Instant::now();
    let started = command.spawn();
    // The box keeps what it was handed; SAM's own copies close now, but for
    // those of its places.
    drop(command);
    let mut said = String::new();
    let ended = started.map(|mut child| {
        // The second box, of which no handle stays with SAM either, but for
        // those of its places, which are the same.
        let beside = twin.map(|b| {
            let (mut command, end, held) = boxed(b?, &service, host)?;
            boxes::on_closing(&mut command, libc::SIG_IGN);
            command.stdin(OwnedFd::from(asks)).stdout(Stdio::null());
            let child = command.stderr(to_log).process_group(0).spawn();
            let (child, sam) = (child.map_err(fail)?, None);
            Ok((Beside { child, end, sam }, held))
        });
        // Only after the release may the handler of SAM's signals write to
        // the pipe, and `links` answers the box from then on, by its root.
        let runs = |go: &PipeWriter, root| {
            PIPE.store(go.as_raw_fd(), SeqCst);
            if let (Some((socket, links)), Ok(root)) = (links, root) {
                links.serve(socket, root);
            }
            // A request since released() looked found no pipe.
            if ASKED.load(SeqCst) {
                self::asked(libc::SIGTERM);
            }
        };
        let last = |pid| {
            if let Some(pads) = &mut pads {
                pads.enter(pid, tell);
            }
        };
        let stop = &mut || ASKED.load(SeqCst);
        let released = released(&mut child, held, NO_BOX, stop, last, runs);
        // The helper closes its report once the app runs, or as it ends. A
        // box that SAM stopped has none, and its first process may hold the
        // report's pipe for ever.
        if let Ok(Some(_)) = released {
            let _ = report.read_to_string(&mut said);
        }
        if let Some(lost) = layers::lost(&said) {
            let at = mine.0.join(LOST);
            if let Err(e) = replace(&at, &lost) {
                // An empty one mostly fits all the same, and lost() then says
                // that SAM cannot read the loss: silence would look safe.
                let _ = File::create_new(at);
                tell(&format!("SAM can say the next only now, not later: {e}"));
            }
            tell(&lost);
            (app.lost)(&lost);
        }
        if !said.is_empty() {
            streams.begins();
        }
        // It ends when this is dropped, after the app's box. Where the app ends
        // with 0 within a second of the second box's failure, SAM takes it that
        // it needed none. One that ends with an error may have.
        let ends = |app: OwnedFd| terminal::ready([app.as_raw_fd()], 1000) == [true];
        let beside = beside.map(|b| match settled(b?, &mut child) {
            Err(_)
                if process(child.id() as i32).is_ok_and(ends)
                    && child.wait().is_ok_and(|s| s.success()) =>
            {
                Ok(None)
            }
            settled => settled,
        });
        // An app that never ran asks for none.
        let mut lacks = || {
            if let (Some(Err(why)), false) = (&beside, said.is_empty()) {
                tell(&format!(
                    "SAM can build no sandboxes for this app's own programs ({why}). A program \
                     that asks for one is refused."
                ));
            }
        };
        // On a raw terminal, which is the app's now, the line would lie
        // across what the app shows.
        if !raw {
            lacks();
        }
        if let (Some(pads), Ok(None)) = (&mut pads, child.try_wait()) {
            if let Err(e) = pads.watch(child.id() as i32, log) {
                let line = pads::could_not("later game controllers", &e);
                log.line("SAM", line.as_bytes());
            }
        }
        let status = child.wait();
        streams.ended(|| ASKED.load(SeqCst));
        if raw {
            lacks();
        }
        (status, released)
    });
    let (status, released) = ended.map_err(fail)?;
    let Some(go) = released? else {
        return Ok(closed());
    };
    // SAM takes the pipe's number back before it closes the pipe. Where the
    // number is gone, SAM was asked to close before the box ended, and a
    // handler on another thread may still be about to write to the pipe, so
    // it stays open until SAM ends.
    let back = PIPE.compare_exchange(go.as_raw_fd(), -1, SeqCst, SeqCst);
    let by_sam = back.is_err() && ASKED.load(SeqCst);
    if by_sam {
        std::mem::forget(go);
    }
    let status = status.map_err(fail)?;
    let asked = filter.map(Filter::ended).unwrap_or_default();
    let code = status.code();
    let code = code.unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    let layers = Some(said.trim().to_owned()).filter(|s| !s.is_empty());
    let code = if layers.is_some() { code } else { 127 };
    // A terminal program that ends with an error code of its own (wrong
    // arguments, nothing found) ran as it should. No code of its own are 126
    // and 127, by which a shell says that it could not start a program, and
    // those that stand for a signal.
    let own = !matches!(code, 126 | 127 | 129..=192);
    let success = layers.is_some() && by_sam || code == 0 || (record.terminal && own);
    // Not an app that did its work, that never ran, or that somebody closed.
    let failed = !success && layers.is_some() && !BY_SOMEBODY.contains(&code);
    let ran = begun.elapsed();
    let failed = failed && ran < START;
    let reason = failed.then(|| reasons::of(&log.end(), &permissions));
    let summary = match code {
        // Bubblewrap could not build the box, or SAM's helper refused it or
        // could not start the app.
        _ if layers.is_none() => NO_BOX.to_owned(),
        _ if by_sam => CLOSED.to_owned(),
        0 => "exited normally".to_owned(),
        c => format!("exited with code {c}"),
    };
    // The app has ended its own way, whatever becomes of its names.
    let names = names::learn(host, &record, desktop, asked, code != 0);
    let (learned, lines) =
        names.unwrap_or_else(|e| (false, vec![format!("SAM keeps no name for the app: {e}")]));
    lines.iter().for_each(|line| tell(line));
    let soon = failed && ran.as_secs() < 10;
    if soon {
        log::fails(host.home(), &id);
    }
    Ok(Ended {
        code,
        success,
        summary,
        layers,
        reason: reason.flatten(),
        soon,
        again: failed && learned,
    })
}

// The folder of a start's own, which goes, with all in it, when this is
// dropped: when the start ends or fails.
struct Mine(PathBuf);

impl Drop for Mine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// The AppImage file SAM unpacked the app of `record` from, as its handle,
// with no link on the way, at its real path; none where it is gone. A file
// that is not the same (same()), or that cannot be looked at, stops the
// start; where SAM was asked to close, it counts as gone.
fn unpacked(home: &Path, record: &Record) -> Result<Option<(OwnedFd, PathBuf)>, Error> {
    let real = places::real_path(&record.appimage);
    let opened = real
        .as_ref()
        .ok()
        .map(|r| places::open_file(r).map(File::from));
    match (opened, real) {
        (Some(Err(e)), _) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        (Some(Ok(f)), Ok(real)) if same(home, record, &f).unwrap_or(false) => {
            Ok(Some((f.into(), real)))
        }
        // SAM did not read the file to its end, and start() stops soon.
        _ if ASKED.load(SeqCst) => Ok(None),
        _ => Err(again(
            record,
            "its AppImage changed since SAM unpacked it, maybe swapped by another program, or \
             cannot be looked at",
        )),
    }
}

// Why SAM did not start the app of `record`, for `why`, where adding its
// AppImage again is the way out. It names no command, as SAM's window has a
// button for that, and a shell may run what somebody wrote into a file's name.
fn again(record: &Record, why: &str) -> Error {
    let why = format!(
        "SAM did not start {}: {why}. Add it again to take the file as it is now: SAM asks first, \
         and keeps the app's settings and private home. The file is {}",
        record.id.as_str(),
        quoted(&record.appimage)
    );
    let answer = "add-again";
    Error::Declined { answer, why }
}

// Whether `file` is the AppImage SAM unpacked the app of `record` from. It is
// a regular file, looked at first, as opening a pipe would wait, and an
// AppImage by the rule of an add (intake::image), for which SAM reads its
// first bytes and those where its image starts: numbers alone would fit any
// place, such as ~/.ssh, that a record changed outside SAM names. And all its
// numbers are the record's, or its size is and, as SAM reads it whole only
// then, by the same handle, its content. The record then gets the file's
// numbers of before that reading, so that the next start need not do it,
// unless the file changed since. A program may show SAM the right content
// once, in a file of its own that a link on the way leads to, and then
// change it: on most file systems it cannot set back the time they hold.
// Not found are a change on FAT with that time set back (Fingerprint), one
// within the clock tick of that time, right after SAM read that part, one
// through a memory mapping made before, and any after the comparison, as the
// box shows the file itself. Where the record cannot be written, the next
// start reads the file again. Two starts at once store the same, or the next
// one reads the file once more.
fn same(home: &Path, record: &Record, file: &File) -> io::Result<bool> {
    let (known, meta) = (&record.fingerprint, file.metadata()?);
    if !meta.is_file() || intake::image(&File::open(by(file))?, &record.appimage).is_err() {
        return Ok(false);
    }
    let mut now = Fingerprint::of(&meta);
    now.sha256 = known.sha256.clone();
    if now == *known {
        return Ok(true);
    }
    let same = now.size == known.size && sha256(&by(file), now.size)? == known.sha256;
    if same {
        let _ = Record::update(home, &record.id, |r| r.fingerprint = now);
    }
    Ok(same)
}

// The SHA-256 of the file at `path`, which has `size` bytes: SAM reads one
// byte more at most, so a file that grows meanwhile has another one and does
// not keep SAM reading. An error once SAM is asked to close, as a large file
// takes a while.
pub fn sha256(path: &Path, size: u64) -> io::Result<String> {
    let mut file = File::open(path)?.take(size + 1);
    let (mut hash, mut bytes) = (Sha256::new(), [0; 65536]);
    while !ASKED.load(SeqCst) {
        match file.read(&mut bytes)? {
            0 => return Ok(record::hex(&hash.finalize())),
            n => hash.update(&bytes[..n]),
        }
    }
    Err(io::Error::other(CLOSED))
}

// Makes the folder `path`, relative, beneath the folder of the handle
// `home`, and each folder on its way, each where it is missing, with no
// link followed (the app may have planted one), and gives its handle; a
// folder there stays as it is.
pub(crate) fn made(home: &OwnedFd, path: &Path) -> io::Result<OwnedFd> {
    let mut at = places::open_beneath(home, Path::new("."))?;
    for part in path.components() {
        match new_private_folder(by(&at).join(part)) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => at = places::open_beneath(&at, Path::new(&part))?,
        }
    }
    Ok(at)
}

// What the system refused SAM as it set up a box.
fn fail(e: io::Error) -> Error {
    Error::Failed(format!("SAM's box: {e}"))
}

// What SAM needs to let a box go on (released()): the pipe on which
// Bubblewrap names its process, the pipe that holds the box with its syscall
// filter (Base::stays), and the mounts it is to hold (Base::expected).
type Held = (PipeReader, (PipeWriter, File), Vec<Expected>);

// Bubblewrap's command for the box `b` of `host`, the app's or the second
// one, which SAM checks before it lets it go on; the pipe the helper reports
// on; and what SAM needs for that check. `rest` is what the helper gets after
// that, and it begins in the person's home as the box shows it.
fn boxed(
    mut b: Base,
    rest: &[OsString],
    host: &Host,
) -> Result<(Command, PipeReader, Held), Error> {
    let (report, write) = io::pipe().map_err(fail)?;
    let mut inside = b.helper(write)?;
    let stays = b.stays(&mut inside, true).map_err(fail)?;
    inside.extend_from_slice(rest);
    b.args([OsStr::new("--chdir"), host.home().as_os_str()]);
    let (info, info_end) = io::pipe().map_err(fail)?;
    let number = b.pass(info_end).to_string();
    b.args(["--info-fd", &number]);
    let expected = b.expected(&host.table);
    Ok((b.command(inside), report, (info, stays, expected)))
}

// Lets the second box go on once it is built as SAM asked, and gives it back
// once its program runs. Where `app` ends before that, for which SAM looks
// while it waits, SAM ends the box at once, and this gives nothing back.
//
// The box can also fail by what the app does: Bubblewrap opens each place by
// the name it had a moment before, so it ends with an error where the app
// moves the place in that moment.
fn settled((mut beside, held): (Beside, Held), app: &mut Child) -> Result<Option<Beside>, Error> {
    let mut over = || !matches!(app.try_wait(), Ok(None));
    let mut runs = waited(&held.0, &mut over);
    if runs {
        let child = &mut beside.child;
        beside.sam = released(child, held, NO_SECOND, &mut over, |_| {}, |_, _| {})?;
        // The helper reports once its program runs.
        runs = waited(&beside.end, &mut over) && matches!(beside.end.read(&mut [0]), Ok(1));
    }
    if runs {
        return Ok(Some(beside));
    }
    // Before `held` goes: Bubblewrap would take the end of its pipe for the
    // release, and write to the log that it has no filter.
    drop(beside);
    match over() {
        true => Ok(None),
        false => Err(Error::Failed(NO_SECOND.into())),
    }
}

// Whether the pipe `end` holds something or has ended, for which SAM waits a
// minute at most, and no longer than until `stop`.
pub(crate) fn waited(end: &PipeReader, stop: &mut dyn FnMut() -> bool) -> bool {
    let mut looks = (0..6000).map(|_| terminal::ready([end.as_raw_fd()], 10) == [true]);
    looks.any(|ready| ready || stop()) && !stop()
}

// Lets the box of Bubblewrap `child` go on (looked_at) once it is built and
// its mount table holds no mount astray of those SAM asked for
// (boxes::astray), and gives the pipe back that holds the box from here on. A
// start whose box ended by itself first ends with Bubblewrap's own code.
// Right before the release `last` gets the number of Bubblewrap's process in
// the box, to add what Bubblewrap could not. Right after it `runs` gets the pipe
// and the box's root, which SAM opens before: afterwards the kernel shows SAM
// the helper's no more.
fn released(
    child: &mut Child,
    (info, stays, mut expected): Held,
    no_box: &str,
    stop: &mut dyn FnMut() -> bool,
    mut last: impl FnMut(i32),
    runs: impl FnOnce(&PipeWriter, io::Result<File>),
) -> Result<Option<PipeWriter>, Error> {
    let mut root = None;
    let look = |pid, points: Vec<Mount>| {
        if !boxes::box_built(&points, boxes::HELPER) {
            return Ok(false);
        }
        root = Some(File::open(format!("/proc/{pid}/root")));
        // Taken out, as a box that is built is judged once.
        match boxes::astray(boxes::shown(pid, points), std::mem::take(&mut expected)) {
            None => {
                last(pid);
                Ok(true)
            }
            Some(place) => Err(Error::Failed(format!(
                "SAM's box did not hold exactly the mounts SAM asked for at {} (one missing, one \
                 not asked for, not read-only where asked, or from another place), so SAM \
                 stopped the box before anything in it ran",
                quoted(place)
            ))),
        }
    };
    let go = looked_at(child, (info, stays), no_box, stop, look)?.map(|(go, _)| go);
    if let (Some(go), Some(root)) = (&go, root) {
        runs(go, root);
    }
    Ok(go)
}

// Lets a box of Bubblewrap `child` go on (its syscall `filter` set back to
// its start, then a byte on `go` for Bubblewrap and one for the helper, see
// Base::stays) once `look` says yes. It gets the number of Bubblewrap's
// process in the box, which that reports on `info`, and the mounts read
// through it, each time they are the same twice. Bubblewrap waits there
// after its last mount, the root made read-only, and after it has dropped
// the root it built the box in, before anything in the box runs
// (boxes::box_built). Until the box is built, `look` says no; then it says
// yes, or why the box must not go on. Such a box, or one not built within a
// minute, is killed, and this fails with why, for the latter with `no_box`.
// It gives `go` back, with a handle of that process, which is gone where the
// box ended by itself first. Once `stop` says so, the box is killed, and this
// gives nothing back.
pub(crate) fn looked_at<E: From<Error>>(
    child: &mut Child,
    (info, (mut go, mut filter)): (PipeReader, (PipeWriter, File)),
    no_box: &str,
    stop: &mut dyn FnMut() -> bool,
    mut look: impl FnMut(i32, Vec<Mount>) -> Result<bool, E>,
) -> Result<Option<(PipeWriter, Option<OwnedFd>)>, E> {
    // Bubblewrap's report: {"child-pid": N, ...}, up to its end.
    let mut said = Vec::new();
    let _ = BufReader::new(info).read_until(b'}', &mut said);
    let said = String::from_utf8_lossy(&said);
    let pid = said.split("\"child-pid\":").nth(1);
    let pid: Option<i32> = pid.and_then(|n| n.split([',', '}']).next()?.trim().parse().ok());
    let held = pid.and_then(|p| process(p).ok());
    // The process of that number, held now, must be Bubblewrap's own child.
    let status = pid.and_then(|p| fs::read_to_string(format!("/proc/{p}/status")).ok());
    let ours = format!("\nPPid:\t{}\n", child.id());
    let held = held.filter(|_| status.is_some_and(|s| s.contains(&ours)));
    let (until, mut last) = (Instant::now() + Duration::from_secs(60), Vec::new());
    let mut asked;
    let no_box = || Some(crate::no_box(no_box.into()).into());
    // Why SAM stops the box, or none where it ended by itself.
    let why = loop {
        asked = stop();
        let (Some(pid), Some(_), false) = (pid, &held, asked) else {
            // Bubblewrap named no process for it, as where it may make no
            // namespaces, or nobody waits for it any more.
            break no_box();
        };
        let table = match (child.try_wait(), fs::read(format!("/proc/{pid}/mountinfo"))) {
            (Ok(None), Ok(table)) => table,
            // It ended, or is ending: Bubblewrap's own end tells why.
            _ => break None,
        };
        if table == last {
            match look(pid, boxes::mount_points(&table)) {
                Ok(false) => {}
                Ok(true) if filter.rewind().is_ok() && go.write_all(b"11").is_ok() => {
                    return Ok(Some((go, held)));
                }
                Ok(true) => break no_box(),
                Err(why) => break Some(why),
            }
        }
        if Instant::now() > until {
            break no_box();
        }
        last = table;
        thread::sleep(Duration::from_millis(2));
    };
    // Bubblewrap's process in the box is killed: it asks to end with its
    // parent only after it has read --block-fd, and one that hangs before
    // that, as it builds the box, never reads the pipe's end.
    held.iter().for_each(kill);
    let Some(why) = why else {
        return Ok(Some((go, held)));
    };
    let _ = child.kill();
    match asked {
        true => Ok(None),
        false => Err(why),
    }
}

// A handle of the process `pid`, which stays this one's where another gets
// its number later, and is ready (terminal::ready) once that has ended.
pub(crate) fn process(pid: i32) -> io::Result<OwnedFd> {
    let pid = Pid::from_raw(pid).ok_or(Errno::INVAL)?;
    Ok(pidfd_open(pid, PidfdFlags::empty())?)
}

// Kills the process of the handle `held`, if it still runs.
pub(crate) fn kill(held: &OwnedFd) {
    let _ = pidfd_send_signal(held, Signal::KILL);
}

// The starts of the app `id` that run now, each as the handle of its process
// and its folder: one whose number names a folder of the app's starts and
// which holds the app's lock open, as a start does from before it makes that
// folder until it ends, and nothing it starts does (locked()). SAM looks at
// that only once it has the handle, so neither a process that got the number
// of a killed start counts, unless it is a remove, a review, a change or an
// add of this very app, nor one that gets it later. It goes by no program's
// name or file, so it finds a start also after an update replaced SAM; and it
// takes no lock, as that would refuse a start of the same instant.
pub fn running(runtime: &Path, id: &AppId) -> Vec<(OwnedFd, PathBuf)> {
    let lock = lock(runtime, id);
    let starts = fs::read_dir(starts(runtime, id)).into_iter().flatten();
    let running = starts.flatten().filter_map(|start| {
        let pid = start.file_name().to_str()?.parse().ok();
        let pid: i32 = pid.filter(|pid| *pid > 0)?;
        let held = process(pid).ok()?;
        let mut open = fs::read_dir(format!("/proc/{pid}/fd")).ok()?.flatten();
        let holds = open.any(|fd| fs::read_link(fd.path()).is_ok_and(|to| to == lock));
        holds.then(|| (held, start.path()))
    });
    running.collect()
}

// What the starts of the app `id` that run now lack of Landlock, each sentence
// once, as each start wrote it into its folder (LOST): right after its app
// began, once the helper's report is there, and before it tells the person. No
// box shows that folder: the app's gets single sockets from there, and the
// sound relay's a folder of its own in it. But the D-Bus filter runs in no
// box, so it could write there, as any program of the person could. So SAM
// reads only a small regular file, follows no link to it and waits for nothing
// (read_text()), shows the text cleaned and cut, and says so where it cannot
// read one or nothing is left of it. Such a program can still take the file
// away; it could as well end SAM. Where a start got the number of one that was
// killed, SAM may name what that one lacked for the moment until the new start
// clears the folder: too much, never too little.
pub(crate) fn lost(runtime: &Path, id: &AppId) -> BTreeSet<String> {
    let starts = running(runtime, id).into_iter();
    let lost = starts.filter_map(|(_, start)| {
        let read = read_text(&start.join(LOST), false).map(|text| inspect::clean(&text, 1000));
        let why = match read {
            Ok(text) if !text.is_empty() => return Some(text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Ok(_) => "it says nothing".into(),
            Err(e) => e.to_string(),
        };
        Some(format!(
            "SAM cannot read which protection this app lacks: {why}"
        ))
    });
    lost.collect()
}

// Asks each start of the app `id` that SAM added below `home` to close, as a
// logout does (closes()), and gives how many it asked: those that run by the
// runtime folder `runtime`. The app gets its time to quit, so it may still run
// for a while.
pub fn stop(home: &Path, runtime: &Path, id: &str) -> Result<usize, Error> {
    let id = AppId::there(home, id)?;
    let running = running(runtime, &id).into_iter();
    let asked = running.filter(|(start, _)| pidfd_send_signal(start, Signal::TERM).is_ok());
    Ok(asked.count())
}

// Asks the starts of the app `id` that run to close (stop()) and waits until
// they gave its lock back, as a remove needs that alone: 30 seconds at most,
// as each start gives its app 10 to quit.
pub fn close(home: &Path, runtime: &Path, id: &AppId) -> Result<(), Error> {
    stop(home, runtime, id.as_str())?;
    let mut tries = 0..600;
    while locked(runtime, id, Some("")).is_err() && tries.next().is_some() {
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

// Removes the app `id` that SAM added below `home`: what hides the menu entries
// of others for it, and says which it cannot bring back; `tell` gets at once
// which are back, as they start the AppImage without SAM, also where the remove
// fails later (menu::shown); its menu entry in the data folder `data`, or says
// why that stays (menu::turn); its folder of starts in the runtime folder
// `runtime` with what a launcher that was killed left there, and its logs, by
// handles, and then the app's own folder (intake::remove), last, as a remove
// that failed can be asked for again as long as that is there; holding the
// app's lock alone throughout (locked()). Where the person keeps the logs on a
// drive that is not there, SAM finds none, and says nothing of them. It looks
// through the app's folder before it deletes anything: where something is
// mounted there, or that folder is a link or cannot be read, the app stays
// whole. One that comes in between stops the remove half-way, but loses nothing
// either (intake::removed). Once it holds the lock it also asks `still` whether
// the app is the one the person's yes was for: while SAM asked, another may have
// got the ID. It says so too where it does not get the lock, as whoever holds
// that is then no concern of theirs. The app leaves every group of the person's, and SAM
// says of which it could not take it out (groups::without).
//
// With `keep` the app's private home stays, with its settings, its record and
// its icon, for a later add (intake::renew). SAM neither changes nor looks into
// that home, so of the mounts only one there does no harm, and the app stays
// whole with one in its program or at the place of its folder. First of all SAM
// marks the record, which also frees the names the app learned: from then on the
// app does not start, whatever a remove that was stopped left of it, and the
// same remove goes on from there; where SAM itself stops at an error, it says
// so. The program goes last, so where that is still there, the remove was
// stopped, or an add that took the files up again was (intake::renew). SAM
// marks no record that it cannot read, or that something else changed, as
// its check would then vouch for that: then it fails, and all stays. Only once
// all else is done SAM deletes its links to the entries that it hid, so that the
// next remove after one that failed still names what stays hidden (menu::shown).
// Where the person turned hiding off, that is a file, which stays for the add.
pub fn remove(
    home: &Path,
    data: &Path,
    runtime: &Path,
    id: &AppId,
    keep: bool,
    still: impl Fn() -> bool,
    tell: impl Fn(&str),
) -> Result<Vec<String>, Error> {
    let held = locked(runtime, id, Some("remove its sandbox"));
    if !still() {
        return Err(Error::Failed(format!(
            "{} changed meanwhile, so SAM left it as it is. Remove it again to see the question for \
             what it is now.",
            id.as_str()
        )));
    }
    let _held = held?;
    let app = id.folder(home);
    let program = app.join("app");
    let whole = open_folder(&app, 0).and_then(|f| match keep && !boxes::identity(&f)?.2 {
        true => open_folder(&program, 0),
        false => Ok(f),
    });
    match whole.and_then(|f| unmounted(&f)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(&app, e)),
        _ => {}
    }
    if keep {
        let (mut record, _, permissions) = Record::kept(home, id, true)?;
        record.removed = true;
        record.own_names.clear();
        record.write(&app, &permissions)?;
    }
    let mut stays = menu::shown(home, id, tell);
    stays.extend(menu::turn(data, id, None));
    menu::refresh(data);
    let starts = starts(runtime, id);
    let logs = home.join(STATE).join("logs").join(id.as_str());
    // log::folder() makes a folder that is missing, so SAM looks first.
    let held = fs::symlink_metadata(&logs).and_then(|_| log::folder(home, id));
    let folders = [(&starts, open_folder(&starts, 0)), (&logs, held)].into_iter();
    let program = keep.then(|| (&program, open_folder(&program, 0)));
    let marked = match keep {
        true => {
            ". SAM counts the app as removed all the same, and kept what it saved. Remove it again \
             to finish that."
        }
        false => "",
    };
    for (folder, held) in folders.chain(program) {
        match held {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            held => held
                .and_then(|f| removed(folder, &f))
                .map_err(|e| failed(folder, format!("{e}{marked}")))?,
        }
    }
    if keep {
        let _ = fs::remove_dir_all(app.join("hidden"));
        // The menu entry's icon goes also where the person changed the entry, so that it
        // stays: its lock says that SAM stands behind the entry, which is over.
        let _ = fs::remove_file(app.join(menu::ICON));
    } else {
        stays.extend(groups::without(home, id.as_str()));
        intake::remove(home, id)?;
    }
    Ok(stays)
}

// Confirms the settings of the app `id` on `host`, as after a change
// outside SAM, and where its granted folders lead now, once `agreed` returns
// the person's yes; it gets the question, which holds in plain words what the
// settings let the app do (Permissions::grants), with where a folder led
// before that leads elsewhere since, as far as the record's check vouches for
// that (Record::kept), and where any other leads
// that is not the place its words name. What the app calls itself is in it
// too, cleaned as an add cleans it (inspect::clean), as something else may
// have written it, and SAM keeps it so. The names the app learned are not
// in it: each start judges them anew, whoever wrote them (names.rs). Each
// file is read once and each folder judged once, and SAM seals what it
// showed: where one changes meanwhile, the next start refuses again. A
// folder that a place rule refuses fails the review with that reason, before
// the question, as the start would refuse it after a yes too. SAM holds the
// app's lock in the runtime folder alone throughout, so no copy of the app
// runs (locked()).
//
// For a script's yes `agreed` also gets the text of the settings, and the check
// that the record gets with a yes. That covers all that a yes confirms, the
// AppImage that the record names and the places too, so it stands for exactly
// this.
pub fn review(
    host: &Host,
    id: &str,
    agreed: impl FnOnce(&Question, &str, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    let id = AppId::new(id)?;
    let _held = locked(host.runtime(), &id, Some("review its settings"))?;
    let (mut record, permissions, text) = Record::kept(host.home(), &id, false)?;
    let judged = places::judge(host, &permissions, &[])?;
    let before = std::mem::replace(&mut record.granted, judged.granted());
    let mut may = always(&record.appimage, record.x86_32);
    may.extend(permissions.grants(host.home(), &before, &record.granted));
    record.name = inspect::clean(&record.name, inspect::NAME);
    // Readable in any script, so not in Rust's form, and with no quote of its
    // own that could seem to end it.
    let called = match inspect::unquoted(&record.name) {
        none if none.is_empty() => none,
        called => format!("SAM's record says that the app calls itself \"{called}\".\n"),
    };
    let says = format!(
        "SAM cannot always tell what was changed outside it, and never by whom. Confirm a change \
         only if you made it yourself or know who did.\n{called}\
         With its settings now, {} may",
        id.as_str()
    );
    let question = Question::new(Yes::Allow, "Confirm Its Settings?", "Confirm", says, may);
    agreed(&question, &text, &record.sealed(&text)?.check)?;
    record.write(&id.folder(host.home()), &text)
}

// The app `id`'s lock in the runtime folder `runtime`, taken shared for a
// start, or alone for what `alone` names, a remove, a review, a change of its
// settings or an add of its changed AppImage, without waiting: while one of
// these holds it, all others refuse, and while a start does, these refuse,
// as the app is running. Its file, sam-jail/.ID.lock, lies
// beside the app's folder of starts, never in it (an id never starts with a
// dot), so that removing that folder never removes it: made 0600, never a
// link, closed in what SAM starts, and never deleted.
pub(crate) fn locked(runtime: &Path, id: &AppId, alone: Option<&str>) -> Result<File, Error> {
    let at = lock(runtime, id);
    let mut open = OpenOptions::new();
    open.write(true).create(true).mode(0o600);
    let file = private_folders(runtime.join(STARTS)).and_then(|()| {
        open.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&at)
    });
    let file = file.map_err(|e| failed(&at, e))?;
    let taken = match alone {
        None => file.try_lock_shared(),
        Some(_) => file.try_lock(),
    };
    let busy = match (taken, alone) {
        (Ok(()), _) => return Ok(file),
        (Err(TryLockError::Error(e)), _) => return Err(failed(&at, e)),
        // What can be shared, only starts hold.
        (_, Some(then)) if file.try_lock_shared().is_ok() => {
            format!("is running (maybe only in the system tray). Close it first, then {then}.")
        }
        _ => "is being changed, removed, reviewed or added again".into(),
    };
    Err(Error::Failed(format!("{} {busy}", id.as_str())))
}

// The file of the app `id`'s lock in the runtime folder `runtime`.
fn lock(runtime: &Path, id: &AppId) -> PathBuf {
    let folder = runtime.join(STARTS);
    folder.join(format!(".{}.lock", id.as_str()))
}

// The folder of the app `id`'s starts in the runtime folder `runtime`.
fn starts(runtime: &Path, id: &AppId) -> PathBuf {
    runtime.join(STARTS).join(id.as_str())
}

// The folder `name` in the app's folder `folder` as a handle: the app's
// folder at its real path, and `name` in it neither a link nor reached by
// one.
fn handle(folder: &Path, name: &str) -> Result<OwnedFd, Error> {
    let apps = places::open_plain(&places::real_path(folder)?).map_err(|e| failed(folder, e))?;
    places::open_beneath(&apps, Path::new(name)).map_err(|e| failed(&folder.join(name), e))
}
