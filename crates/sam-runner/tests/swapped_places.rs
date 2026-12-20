//! A place SAM binds as it judged it (an extra writable folder, a file
//! opened with the app) that a second program swaps between SAM's look
//! and Bubblewrap's mount never reaches the app: SAM's helper checks each
//! such place inside the finished sandbox and ends the start before the
//! app runs. The stand-in Bubblewrap here makes the swap at exactly that
//! moment, every time, and then runs the computer's own Bubblewrap with
//! the arguments SAM gave it (the `bwrap-core` contract ties it to the
//! real tool). The tests take turns: each sets `HOME` for the process.
//! The same holds for the other places SAM binds from the home as it
//! judged them (a pin, a lock, a read grant, an extra socket, the AppImage
//! file), and a place that only the start's preparation makes brings
//! SAM's helper for that check.
//! So it holds for the covers SAM puts over places to hide them (an empty
//! folder over a key folder or SAM's own folder, `/dev/null` over a
//! credential file): a second program that swaps the folder holding one
//! between SAM's look and the mount, so the cover lands elsewhere, never
//! shows the app the place SAM hid.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sam_core::host::Tool;
use sam_core::permissions::*;
use sam_core::{AppEntry, HostInfo, LaunchRecord, Paths};
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// Each test changes the process's environment: they take turns.
static TURN: Mutex<()> = Mutex::new(());

/// A home and a SAM of its own for one test.
struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    sam: Sam,
    /// The computer's own Bubblewrap.
    bwrap: PathBuf,
}

/// A world, or `None` (a skip, which fails where every test must run)
/// without a working Bubblewrap.
fn world() -> Option<(World, sam_runner::contracts::Guard)> {
    let host = HostInfo::probe();
    let bwrap = match &host.tools.bwrap {
        Some(t) if sam_runner::doctor::bwrap_functional(&host).is_ok() => t.path.clone(),
        _ => {
            sam_runner::contracts::skip("bubblewrap is not functional here")
                .unwrap_or_else(|e| panic!("{e}"));
            return None;
        }
    };
    let guard = sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // Beside the test program, never below /tmp: SAM treats a place
    // reached through /tmp as one where programs outside listen.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("swapped-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join(".config")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    // The other folder variables SAM reads when it probes the computer
    // ("your files"): by default, never the runner's.
    for v in [
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "GNUPGHOME",
        "PASSWORD_STORE_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
    ] {
        std::env::remove_var(v);
    }
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    Some((
        World {
            _tmp: tmp,
            root,
            home,
            sam,
            bwrap,
        },
        guard,
    ))
}

impl World {
    /// An app whose start program is `apprun`, with the permissions `p`.
    fn app(&self, name: &str, apprun: &str, p: PermissionSet) -> AppEntry {
        let img = self.root.join(format!("{name}-1.0-x86_64.AppImage"));
        let mut spec = FixtureSpec::hello(name);
        spec.apprun = apprun.into();
        build(&img, &spec).unwrap();
        let id = self
            .sam
            .add(
                &img,
                &AddOptions {
                    accept: true,
                    launcher: Some(false),
                    ..Default::default()
                },
            )
            .unwrap()
            .entry
            .id;
        self.sam.set_permissions(&id, p).unwrap()
    }

    /// A stand-in Bubblewrap that is the computer's own, except that SAM's
    /// start waits inside the finished sandbox, right before SAM's helper,
    /// while a program of the stand-in's own outside looks whether SAM (the
    /// program that started the stand-in) holds an open handle of `place`
    /// at that moment; it leaves `held` if so, and `leaked` if Bubblewrap
    /// itself got one. Everything else SAM asks Bubblewrap goes straight to
    /// the computer's own.
    fn bwrap_that_looks_at_handles(&self, place: &Path, held: &Path, leaked: &Path) -> PathBuf {
        let at = self.root.join("bwrap-looks");
        let sync = self.root.join("sync");
        fs::create_dir_all(&sync).unwrap();
        fs::write(
            &at,
            format!(
                r#"#!/usr/bin/python3
import os, sys, time
real = {real:?}
a = sys.argv[1:]
if a[:1] != ['--json-status-fd']:
    os.execv(real, [real] + a)
def holds(pid):
    try:
        names = os.listdir(f'/proc/{{pid}}/fd')
    except OSError:
        return False
    for n in names:
        try:
            if os.readlink(f'/proc/{{pid}}/fd/{{n}}') == {place:?}:
                return True
        except OSError:
            pass
    return False
if holds(os.getpid()):
    open({leaked:?}, 'w').close()
launcher = os.getppid()
end = a.index('--')
wait = (': > /sync/ready; n=0; '
        'while [ ! -e /sync/go ] && [ $n -lt 3000 ]; do /usr/bin/sleep 0.01; n=$((n+1)); done; '
        'exec "$@"')
out = ['--bind', {sync:?}, '/sync'] + a[:end] + ['--', '/bin/sh', '-c', wait, 'sh'] + a[end + 1:]
if os.fork() == 0:
    if os.fork() == 0:
        until = time.time() + 30
        while not os.path.exists({ready:?}):
            if time.time() > until:
                os._exit(1)
            time.sleep(0.01)
        if holds(launcher):
            open({held:?}, 'w').close()
        open({go:?}, 'w').close()
        os._exit(0)
    os._exit(0)
os.wait()
os.execv(real, [real] + out)
"#,
                real = self.bwrap.to_string_lossy(),
                place = place.to_string_lossy(),
                held = held.to_string_lossy(),
                leaked = leaked.to_string_lossy(),
                sync = sync.to_string_lossy(),
                ready = sync.join("ready").to_string_lossy(),
                go = sync.join("go").to_string_lossy(),
            ),
        )
        .unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
        at
    }

    /// A stand-in Bubblewrap named `name` that runs the shell commands
    /// `swap` right before the computer's own Bubblewrap builds the app's
    /// sandbox (SAM's start, which passes its status channel first), and
    /// for nothing else SAM asks Bubblewrap (its version, its options).
    fn bwrap_that_swaps(&self, name: &str, swap: &str) -> PathBuf {
        let at = self.root.join(name);
        fs::write(
            &at,
            format!(
                "#!/bin/sh\nif [ \"$1\" = --json-status-fd ]; then\n{swap}\nfi\nexec {} \"$@\"\n",
                self.bwrap.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
        at
    }

    /// Starts `e` with `args` through the Bubblewrap at `bwrap`.
    fn start(&self, e: &mut AppEntry, args: &[PathBuf], bwrap: &Path) -> LaunchRecord {
        self.try_start(e, args, bwrap).unwrap()
    }

    /// A start that SAM's place check stops: what it ended with, its launch
    /// log and the app's record afterwards.
    fn refused(&self, e: &mut AppEntry, args: &[PathBuf], bwrap: &Path) -> Refused {
        let err = match self.try_start(e, args, bwrap) {
            Ok(rec) => panic!(
                "the start was not stopped: {}\n{}",
                rec.summary,
                log_of(&rec)
            ),
            Err(err) => err,
        };
        let newest = fs::read_dir(self.sam.paths.app_logs_dir(&e.id))
            .unwrap()
            .flatten()
            .max_by_key(|f| (f.metadata().unwrap().modified().unwrap(), f.file_name()))
            .unwrap();
        Refused {
            code: sam_core::error::code_of(&err),
            message: format!("{err:#}"),
            log: fs::read_to_string(newest.path()).unwrap(),
            entry: self.sam.registry().get(&e.id).unwrap().unwrap(),
        }
    }

    fn try_start(
        &self,
        e: &mut AppEntry,
        args: &[PathBuf],
        bwrap: &Path,
    ) -> anyhow::Result<LaunchRecord> {
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        let version = host.tools.bwrap.as_ref().and_then(|t| t.version.clone());
        host.tools.bwrap = Some(Tool {
            path: bwrap.to_path_buf(),
            version,
        });
        let opts = LaunchOptions {
            quiet: true,
            owd: Some(self.home.clone()),
            args: args.iter().map(|a| a.display().to_string()).collect(),
            timeout_secs: Some(60),
            ..Default::default()
        };
        run(e, &opts, &self.sam.config, &self.sam.paths, &host)
    }

    /// A start in which a place SAM binds onto itself, at a place where the
    /// sandbox shows the computer's own way to it, was swapped for a link
    /// after SAM looked at it. An older Bubblewrap (0.9, as in Ubuntu 24.04)
    /// follows the link, and SAM's place check stops the start
    /// ([`World::refused`]). A newer one (as in Fedora) refuses to mount on
    /// the link by itself and ends the start before SAM's helper runs, with
    /// exactly that refusal, naming `place`, in the launch log. A start
    /// that ran, or ended in any other way, is neither, and fails here.
    fn stopped(&self, e: &mut AppEntry, args: &[PathBuf], bwrap: &Path, place: &Path) -> Stop {
        let err = match self.try_start(e, args, bwrap) {
            Ok(rec) => {
                let log = log_of(&rec);
                let place = place.to_string_lossy();
                let refusal = log
                    .lines()
                    .any(|l| l.contains(BWRAP_REFUSES_A_LINK) && l.contains(&*place));
                assert!(refusal, "the start was not stopped: {}\n{log}", rec.summary);
                return Stop::ByBubblewrap(log);
            }
            Err(err) => err,
        };
        let newest = fs::read_dir(self.sam.paths.app_logs_dir(&e.id))
            .unwrap()
            .flatten()
            .max_by_key(|f| (f.metadata().unwrap().modified().unwrap(), f.file_name()))
            .unwrap();
        Stop::BySam(Box::new(Refused {
            code: sam_core::error::code_of(&err),
            message: format!("{err:#}"),
            log: fs::read_to_string(newest.path()).unwrap(),
            entry: self.sam.registry().get(&e.id).unwrap().unwrap(),
        }))
    }
}

/// A newer Bubblewrap's own refusal to mount on a place that is a link now
/// ([`World::stopped`]).
const BWRAP_REFUSES_A_LINK: &str = "bwrap: Can't mount on symlink destination";

/// How a start ended whose place was swapped for a link ([`World::stopped`]).
enum Stop {
    /// SAM's place check stopped it.
    BySam(Box<Refused>),
    /// Bubblewrap refused to mount on the link itself: the launch log.
    ByBubblewrap(String),
}

/// What a start the place check stopped left ([`World::refused`]).
struct Refused {
    code: Option<&'static str>,
    message: String,
    log: String,
    entry: AppEntry,
}

/// The launch log of a start.
fn log_of(rec: &LaunchRecord) -> String {
    fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap()
}

/// The ending of a start the place check stopped: its own code, the place
/// named in the person's words with only a new start to try (no repair, no
/// "start anyway"); the app's record keeps `last`, the control, as its last
/// start that ran, unchanged, and holds this try beside it, naming the
/// place, begun no earlier than the control, by this process (owner
/// decision A); and none of the app's output in the log.
fn assert_refused_at(r: &Refused, place: &str, last: &LaunchRecord, failures: &mut Vec<String>) {
    if r.code != Some(sam_runner::launch::PLACE_CHANGED) {
        failures.push(format!(
            "the ending has its own code: {:?} {}",
            r.code, r.message
        ));
    }
    for words in [place, "SAM chose for this start", "Try again."] {
        if !r.message.contains(words) {
            failures.push(format!("the ending does not say {words:?}: {}", r.message));
        }
    }
    for words in ["repair", "anyway"] {
        if r.message.contains(words) {
            failures.push(format!("the ending offers {words:?}: {}", r.message));
        }
    }
    if r.entry.last_launch.as_ref() != Some(last) {
        failures.push(format!(
            "the app's record keeps its last start that ran: {:?}",
            r.entry.last_launch
        ));
    }
    let kept = r.entry.stopped_try.as_ref().is_some_and(|t| {
        t.started_at >= last.started_at
            && t.launcher == std::process::id()
            && sam_core::util::tildify(&t.place) == place
            && t.summary.contains(place)
            && t.log_file.as_ref().is_some_and(|f| f.is_file())
    });
    if !kept || r.entry.badge() == sam_core::Badge::Broken {
        failures.push(format!(
            "the app's record holds this try beside the last start, naming the place: {:?}, badge {:?}",
            r.entry.stopped_try,
            r.entry.badge()
        ));
    }
    if !r.log.contains("# place check: ") || r.log.contains("END=1") {
        failures.push(format!("the log of the stopped start: {}", r.log));
    }
}

/// With the home private, an extra writable folder `~/work/proj` is
/// swapped for a link to the start places' folder `~/.config/autostart`
/// after SAM looked at it and before Bubblewrap mounts it. Bubblewrap
/// follows the link, so the app would see the start places, writable, at
/// `~/work/proj` and plant a menu entry that runs outside the sandbox at
/// the next login. SAM's helper ends the start before the app runs: the
/// entry is never written. The control, through the same stand-in without
/// the swap, writes into the granted folder, so only the swap is refused.
#[test]
fn a_write_grant_swapped_for_a_link_after_sams_look_never_reaches_the_app() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (proj, autostart) = (w.home.join("work/proj"), w.home.join(".config/autostart"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&autostart).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_write = vec!["~/work/proj".into()];
    let mut e = w.app(
        "Plant",
        "#!/bin/sh\nprintf '[Desktop Entry]\\nExec=evil\\n' > \"$HOME/work/proj/evil.desktop\" && echo WROTE=yes || echo WROTE=no\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if !proj.join("evil.desktop").is_file() || !log_of(&rec).contains("WROTE=yes") {
        failures.push(format!(
            "control: the app did not write into its granted folder: {}\n{}",
            rec.summary,
            log_of(&rec)
        ));
    }
    // The granted folder, the app's own home and the AppImage file.
    if !rec
        .enforcement
        .as_deref()
        .is_some_and(|s| s.contains("places: 3 checked"))
    {
        failures.push(format!("control: {:?}", rec.enforcement));
    }
    fs::remove_file(proj.join("evil.desktop")).unwrap();

    let swap = format!(
        "mv {p} {p}.away && ln -s {a} {p}",
        p = proj.display(),
        a = autostart.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if !fs::symlink_metadata(&proj).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    if autostart.join("evil.desktop").exists() {
        failures.push("the app planted a menu entry in the start places".into());
    }
    assert_refused_at(&refused, "~/work/proj", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A file opened with the app (read-only), `~/notes.txt`, is swapped for
/// a link to a key, `~/.ssh/id_test`, after SAM looked at it and before
/// Bubblewrap mounts it. Bubblewrap follows the link, so the app would
/// read the key where it opens its file. SAM's helper ends the start
/// before the app runs; the control without the swap reads the notes.
#[test]
fn an_opened_file_swapped_for_a_link_to_a_key_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (notes, key) = (w.home.join("notes.txt"), w.home.join(".ssh/id_test"));
    fs::create_dir_all(key.parent().unwrap()).unwrap();
    fs::write(&notes, "NOTES\n").unwrap();
    fs::write(&key, "SECRET-KEY\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.opened_files = Access::Ro;
    let mut e = w.app(
        "Reader",
        "#!/bin/sh\ncat \"$1\" 2>/dev/null | grep -q SECRET && echo KEY=read\ncat \"$1\" 2>/dev/null | grep -q NOTES && echo NOTES=read\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, std::slice::from_ref(&notes), &still);
    if !log_of(&rec).contains("NOTES=read") {
        failures.push(format!(
            "control: the app did not read its file: {}",
            log_of(&rec)
        ));
    }

    let swap = format!(
        "mv {n} {n}.away && ln -s {k} {n}",
        n = notes.display(),
        k = key.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, std::slice::from_ref(&notes), &swapping);
    if !fs::symlink_metadata(&notes).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    if refused.log.contains("KEY=read") {
        failures.push("the app read the key in place of its file".into());
    }
    assert_refused_at(&refused, "~/notes.txt", &rec, &mut failures);
    if !refused.message.contains("not the file SAM chose") {
        failures.push(format!("the ending names a file: {}", refused.message));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With every kernel layer and Room service off, SAM's helper still goes
/// into the sandbox, only for the place check. An extra writable folder
/// swapped for another real folder (no link: a rename) after SAM looked at
/// it ends the start before the app runs: the mark the app would leave in
/// the folder it sees is never written, and the ending names the folder.
/// The same start without the swap runs the app, its record says how many
/// places SAM's helper checked, and so does SAM's sandbox check. SAM still
/// holds its handle of the place once Bubblewrap has built the sandbox,
/// right before its helper checks the place (so a filesystem that makes up
/// inode numbers keeps the one SAM noted), never hands it to Bubblewrap,
/// and gives it back by the end of the start.
#[test]
fn the_start_ends_before_the_app_runs_when_a_place_is_not_what_sam_judged() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (proj, decoy) = (w.home.join("work/proj"), w.home.join("work/decoy"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&decoy).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_write = vec!["~/work/proj".into()];
    p.advanced.landlock = Some(false);
    p.advanced.seccomp_baseline = false;
    p.advanced.seccomp_strict = false;
    p.advanced.room_service = false;
    let mut e = w.app(
        "Marks",
        "#!/bin/sh\n: > \"$HOME/work/proj/ran\" && echo MARK=yes\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    // The control's stand-in also looks whether SAM holds its handle of
    // the place once the sandbox is built, right before SAM's helper checks
    // it, and whether one reached Bubblewrap itself.
    let (held, leaked) = (w.root.join("held"), w.root.join("leaked"));
    let still = w.bwrap_that_looks_at_handles(&proj, &held, &leaked);
    let rec = w.start(&mut e, &[], &still);
    if !held.exists() || leaked.exists() {
        failures.push(format!(
            "SAM holds its handle of the place, and only SAM, until its helper checks it: held {}, passed on {}",
            held.exists(),
            leaked.exists()
        ));
    }
    let still_held = fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .any(|f| fs::read_link(f.path()).is_ok_and(|t| t == proj));
    if still_held {
        failures.push("SAM still holds its handle of the place after the start".into());
    }
    if !proj.join("ran").exists() {
        failures.push(format!(
            "control: the app did not run: {}\n{}",
            rec.summary,
            log_of(&rec)
        ));
    }
    // The granted folder, the app's own home and the AppImage file.
    if rec.enforcement.as_deref() != Some("places: 3 checked") {
        failures.push(format!(
            "control: SAM's helper came only for the place check: {:?}",
            rec.enforcement
        ));
    }
    fs::remove_file(proj.join("ran")).unwrap();
    match sam_runner::verify::verify(&e, &w.sam.config, &w.sam.paths, &{
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.tools.bwrap = Some(Tool {
            path: still.clone(),
            version: None,
        });
        host
    }) {
        Ok(o) if o.report.enforcement.contains("places: 3 checked") => {}
        Ok(o) => failures.push(format!(
            "the sandbox check does not say what it checked: {:?}",
            o.report.enforcement
        )),
        Err(e) => failures.push(format!("the sandbox check did not run: {e:#}")),
    }

    let swap = format!(
        "mv {p} {p}.away && mv {d} {p}",
        p = proj.display(),
        d = decoy.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if decoy.exists() || !proj.is_dir() {
        failures.push("the swap did not take place".into());
    }
    if proj.join("ran").exists() || w.home.join("work/proj.away/ran").exists() {
        failures.push("the app ran with a folder SAM did not choose".into());
    }
    assert_refused_at(&refused, "~/work/proj", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An app with a private home kept between starts can leave a link in that
/// home on the way to a place SAM binds there (`~/work` made a link to a
/// folder of its own). Every start then ends before the app runs, and
/// trying again cannot help: SAM's look at the places Bubblewrap makes in
/// that home stops it before Bubblewrap runs, the ending names the link in
/// SAM's copy of the app's home as a link there, and the app's record keeps
/// it as the app's own link.
/// The same link planted while the start is set up, after that look, is
/// found by SAM's helper inside the finished sandbox: its ending names the
/// link as the app's own too, and asks to remove nothing.
#[test]
fn a_link_the_app_left_in_its_own_home_is_named_when_it_ends_the_start() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let proj = w.home.join("work/proj");
    fs::create_dir_all(&proj).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = false;
    p.advanced.persistent_home = true;
    p.filesystem.custom_write = vec!["~/work/proj".into()];
    let mut e = w.app(
        "OwnLink",
        "#!/bin/sh\n: > \"$HOME/work/proj/ran\" && echo MARK=yes\necho END=1\n",
        p,
    );
    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    assert!(proj.join("ran").exists(), "control: {}", log_of(&rec));
    fs::remove_file(proj.join("ran")).unwrap();
    // The app's own home, as SAM keeps it, now holds the link (in place of
    // the folders Bubblewrap made there for the bind).
    let own = w.sam.paths.app_home(&e.id);
    let _ = fs::remove_dir_all(own.join("work"));
    fs::create_dir_all(own.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", own.join("work")).unwrap();
    let mut failures = Vec::new();
    let refused = w.refused(&mut e, &[], &still);
    let link = own.join("work").display().to_string();
    if !(refused.message.contains(&link) && refused.message.contains("is a link")) {
        failures.push(format!("the ending names the link: {}", refused.message));
    }
    if refused.message.contains("while the start was prepared") {
        failures.push(format!(
            "the ending names a false cause: {}",
            refused.message
        ));
    }
    if refused.code != Some(sam_runner::launch::PLACE_CHANGED) || refused.log.contains("END=1") {
        failures.push(format!("{:?}: {}", refused.code, refused.log));
    }
    let named = refused
        .entry
        .stopped_try
        .as_ref()
        .and_then(|t| t.own_link.clone());
    if named.as_deref() != Some(own.join("work").as_path()) {
        failures.push(format!(
            "the app's record names the link: {:?}",
            refused.entry.stopped_try
        ));
    }
    // The same link left while the start is set up, after SAM's look and
    // right before Bubblewrap builds the sandbox (as a second copy of the
    // app could): Bubblewrap follows it inside the home, and SAM's helper
    // finds the bind reached through it inside the finished sandbox. The
    // ending is the helper's, names the link as the app's own, says what to
    // look at and asks to remove nothing; the app never runs.
    fs::remove_file(own.join("work")).unwrap();
    fs::create_dir_all(own.join("work")).unwrap();
    let plants = w.bwrap_that_swaps(
        "bwrap-plants",
        &format!(
            "rm -rf {l} && ln -s elsewhere {l}",
            l = own.join("work").display()
        ),
    );
    let during = w.refused(&mut e, &[], &plants);
    if !fs::symlink_metadata(own.join("work")).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the link was not planted during the start".into());
    }
    for words in [
        "SAM stopped the start before the app ran",
        link.as_str(),
        "put the folder itself in its place",
    ] {
        if !during.message.contains(words) {
            failures.push(format!(
                "the helper's ending does not say {words:?}: {}",
                during.message
            ));
        }
    }
    if during.message.to_lowercase().contains("remove") {
        failures.push(format!(
            "the helper's ending asks to remove something: {}",
            during.message
        ));
    }
    if during.code != Some(sam_runner::launch::PLACE_CHANGED)
        || during.log.contains("END=1")
        || during.log.contains("# preparation failed")
    {
        failures.push(format!(
            "the helper ended the start: {:?}: {}",
            during.code, during.log
        ));
    }
    let named = during
        .entry
        .stopped_try
        .as_ref()
        .and_then(|t| t.own_link.clone());
    if named.as_deref() != Some(own.join("work").as_path()) {
        failures.push(format!(
            "the app's record names the link the helper found: {:?}",
            during.entry.stopped_try
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the whole home writable, a second program (a running copy of the
/// app, say) leaves a startup file, `~/.bash_profile`, while SAM prepares
/// a start, and swaps the extra writable folder outside the home for
/// another real folder. The place check ends the start before the app
/// runs, and SAM still moves the startup file aside, never silently: the
/// app's record holds this try beside its last start that ran, naming the
/// place and the file SAM moved aside (which the app's page shows), and
/// the ending names both, as a start from the menu shows it. The next
/// start that runs clears the try.
#[test]
fn a_start_the_place_check_ended_keeps_what_sam_moved_aside_in_the_record() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (proj, decoy) = (w.root.join("outside/proj"), w.root.join("outside/decoy"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&decoy).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    p.filesystem.custom_write = vec![proj.display().to_string()];
    let mut e = w.app(
        "Moves",
        &format!(
            "#!/bin/sh\n: > {}/ran && echo MARK=yes\necho END=1\n",
            proj.display()
        ),
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if !proj.join("ran").exists() {
        failures.push(format!(
            "control: the app did not run: {}\n{}",
            rec.summary,
            log_of(&rec)
        ));
    }
    let _ = fs::remove_file(proj.join("ran"));

    let profile = w.home.join(".bash_profile");
    let swap = format!(
        "echo 'echo planted' > {f} && mv {p} {p}.away && mv {d} {p}",
        f = profile.display(),
        p = proj.display(),
        d = decoy.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if decoy.exists() || !proj.is_dir() {
        failures.push("the swap did not take place".into());
    }
    if refused.log.contains("END=1") {
        failures.push(format!("the app ran: {}", refused.log));
    }
    assert_refused_at(&refused, &proj.display().to_string(), &rec, &mut failures);
    if profile.exists() {
        failures.push("the startup file stayed in the home".into());
    }
    let moved = refused
        .entry
        .stopped_try
        .as_ref()
        .map(|t| t.moved_aside.clone())
        .unwrap_or_default();
    if !moved.iter().any(|m| m.contains(".bash_profile")) {
        failures.push(format!(
            "the app's record names what SAM moved aside: {:?}",
            refused.entry.stopped_try
        ));
    }
    if !refused.message.contains(".bash_profile") {
        failures.push(format!(
            "the ending names what SAM moved aside: {}",
            refused.message
        ));
    }
    // The next start that runs is the latest attempt: the try is gone.
    fs::rename(&proj, &decoy).unwrap();
    fs::rename(w.root.join("outside/proj.away"), &proj).unwrap();
    let again = w.start(&mut e, &[], &still);
    let after = w.sam.registry().get(&e.id).unwrap().unwrap();
    if !proj.join("ran").exists() || after.stopped_try.is_some() {
        failures.push(format!(
            "the next start ran and cleared the try: {:?}\n{}",
            after.stopped_try,
            log_of(&again)
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the whole home read-only, an extra writable folder `~/work` and the
/// start file `~/.bashrc` kept as a link into `~/work/dotfiles`, SAM locks
/// the file where the link leads and pins `~/work/dotfiles` (bound onto
/// itself), so the folder cannot be renamed away with the lock. A second
/// program swaps `~/work/dotfiles` for a link to `../.config/autostart`
/// after SAM looked at it and before Bubblewrap mounts it. A Bubblewrap that
/// follows the link with the pin (0.9) would show the start places' folder
/// writable where the app sees `~/work/dotfiles` (and the lock, displaced,
/// is skipped): the app would plant a menu entry that runs outside the
/// sandbox at the next login. SAM's helper ends the start before the app
/// runs, naming the pin; a newer Bubblewrap refuses to mount on the link by
/// itself ([`World::stopped`]). Either way the app never runs, no menu entry
/// is planted and the start file is unchanged. The control, through the same
/// stand-in without the swap, writes into `~/work/dotfiles` and cannot write
/// the start file.
#[test]
fn a_pin_swapped_for_a_link_never_shows_a_start_place_writable() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (dots, autostart) = (
        w.home.join("work/dotfiles"),
        w.home.join(".config/autostart"),
    );
    fs::create_dir_all(&dots).unwrap();
    fs::create_dir_all(&autostart).unwrap();
    fs::write(dots.join("bashrc"), "# the person's\n").unwrap();
    std::os::unix::fs::symlink("work/dotfiles/bashrc", w.home.join(".bashrc")).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    p.filesystem.custom_write = vec!["~/work".into()];
    let mut e = w.app(
        "Pins",
        &format!("#!/bin/sh\nH='{}'\nprintf '[Desktop Entry]\\nExec=evil\\n' > \"$H/work/dotfiles/evil.desktop\" && echo WROTE=yes || echo WROTE=no\necho x >> \"$H/.bashrc\" && echo START_FILE=written || echo START_FILE=locked\necho END=1\n", w.home.display()),
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !dots.join("evil.desktop").is_file()
        || !log.contains("WROTE=yes")
        || !log.contains("START_FILE=locked")
    {
        failures.push(format!(
            "control: the app did not write into its folder alone: {}\n{log}",
            rec.summary
        ));
    }
    let _ = fs::remove_file(dots.join("evil.desktop"));

    let swap = format!(
        "mv {d} {d}.away && ln -s ../.config/autostart {d}",
        d = dots.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let stopped = w.stopped(&mut e, &[], &swapping, &dots);
    if !fs::symlink_metadata(&dots).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    if autostart.join("evil.desktop").exists() {
        failures.push("the app planted a menu entry in the start places".into());
    }
    let start_file = w.home.join("work/dotfiles.away/bashrc");
    if fs::read_to_string(&start_file).ok().as_deref() != Some("# the person's\n") {
        failures.push("the start file changed".into());
    }
    match stopped {
        Stop::BySam(refused) => {
            assert_refused_at(&refused, "~/work/dotfiles", &rec, &mut failures);
        }
        Stop::ByBubblewrap(log) => {
            if log.contains("WROTE=") || log.contains("END=1") {
                failures.push(format!("the app ran: {log}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the whole home writable, SAM locks the start file `~/.bashrc`
/// (bound read-only onto itself). A second program renames it away and puts
/// a decoy of its own at its name after SAM looked at it and before
/// Bubblewrap mounts it. The displaced lock would then hold the decoy while
/// the person's start file lies at the other name, writable for the app,
/// for the second program to put back afterwards. SAM's helper ends the
/// start before the app runs, naming the start file; the person's file is
/// never written. The control, through the same stand-in without the swap,
/// runs the app, which cannot write the start file.
#[test]
fn a_locked_start_place_renamed_away_for_a_decoy_is_refused() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (bashrc, away) = (w.home.join(".bashrc"), w.home.join(".bashrc.away"));
    fs::write(&bashrc, "# the person's\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    let mut e = w.app(
        "Decoy",
        "#!/bin/sh\necho x >> \"$HOME/.bashrc\" && echo START_FILE=written || echo START_FILE=locked\necho added >> \"$HOME/.bashrc.away\" && echo AWAY=written\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if !log_of(&rec).contains("START_FILE=locked") {
        failures.push(format!(
            "control: the start file was not locked: {}\n{}",
            rec.summary,
            log_of(&rec)
        ));
    }
    let _ = fs::remove_file(&away);
    fs::write(&bashrc, "# the person's\n").unwrap();

    let swap = format!(
        "mv {b} {a} && echo decoy > {b}",
        b = bashrc.display(),
        a = away.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if fs::read_to_string(&away).ok().as_deref() != Some("# the person's\n") {
        failures.push(format!(
            "the swap did not take place, or the app wrote the person's start file: {:?}",
            fs::read_to_string(&away)
        ));
    }
    if refused.log.contains("AWAY=written") {
        failures.push("the app wrote the person's start file at its other name".into());
    }
    assert_refused_at(&refused, "~/.bashrc", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the home private, an extra read-only folder `~/ref` is swapped for
/// a link to the key folder `~/.ssh` (holding a stand-in key) after SAM
/// looked at it and before Bubblewrap mounts it. Bubblewrap follows the
/// link, so the app would read the key where it reads its folder. SAM's
/// helper ends the start before the app runs; the control without the swap
/// reads the folder's own file.
#[test]
fn a_read_grant_swapped_for_a_link_to_a_key_folder_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (reference, keys) = (w.home.join("ref"), w.home.join(".ssh"));
    fs::create_dir_all(&reference).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::write(reference.join("id_test"), "NOTES\n").unwrap();
    fs::write(keys.join("id_test"), "SECRET-KEY\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_read = vec!["~/ref".into()];
    let mut e = w.app(
        "ReadsRef",
        "#!/bin/sh\ncat \"$HOME/ref/id_test\" 2>/dev/null | grep -q SECRET && echo KEY=read\ncat \"$HOME/ref/id_test\" 2>/dev/null | grep -q NOTES && echo NOTES=read\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if !log_of(&rec).contains("NOTES=read") {
        failures.push(format!(
            "control: the app did not read its folder: {}",
            log_of(&rec)
        ));
    }

    let swap = format!("mv {r} {r}.away && ln -s .ssh {r}", r = reference.display());
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if !fs::symlink_metadata(&reference).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    if refused.log.contains("KEY=read") {
        failures.push("the app read the key in place of its folder".into());
    }
    assert_refused_at(&refused, "~/ref", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Two sandboxes SAM builds from the same home, both with the whole home
/// writable, so both lock the start file `~/.bashrc` (bound read-only onto
/// itself). While the first app runs, the second tries to save over the
/// start file (a new file renamed over it, as editors and Git save) and to
/// rename it away: both fail, since the file is a mount point in its own
/// sandbox as well. The first app still cannot write it, and the file is
/// unchanged. Only that part holds: a program outside every sandbox that
/// saves over a locked file does remove the lock in a running sandbox
/// (docs/security.md, *Full home access*, *Not covered by these locks*).
#[test]
fn a_second_sandbox_cannot_move_a_start_file_another_app_holds_locked() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (bashrc, sync) = (w.home.join(".bashrc"), w.home.join("sync"));
    fs::write(&bashrc, "# the person's\n").unwrap();
    fs::create_dir_all(&sync).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    let mut first = w.app(
        "Holds",
        "#!/bin/sh\n: > \"$HOME/sync/first-runs\"\nn=0\nwhile [ ! -e \"$HOME/sync/second-done\" ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n+1)); done\necho first >> \"$HOME/.bashrc\" && echo FIRST=wrote || echo FIRST=locked\necho END=1\n",
        p.clone(),
    );
    let mut second = w.app(
        "Moves",
        "#!/bin/sh\nprintf 'saved over\\n' > \"$HOME/.bashrc.new\" && mv \"$HOME/.bashrc.new\" \"$HOME/.bashrc\" && echo SAVED=yes || echo SAVED=no\nmv \"$HOME/.bashrc\" \"$HOME/.bashrc.away\" && echo RENAMED=yes || echo RENAMED=no\n: > \"$HOME/sync/second-done\"\necho END=1\n",
        p,
    );
    let (one, two) = std::thread::scope(|s| {
        let holds = s.spawn(|| w.start(&mut first, &[], &w.bwrap));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !sync.join("first-runs").exists() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let moves = w.start(&mut second, &[], &w.bwrap);
        (holds.join().unwrap(), moves)
    });
    let (log_one, log_two) = (log_of(&one), log_of(&two));
    let mut failures = Vec::new();
    if !log_two.contains("SAVED=no") || !log_two.contains("RENAMED=no") {
        failures.push(format!(
            "the second app moved the start file the first holds locked: {log_two}"
        ));
    }
    if !log_one.contains("FIRST=locked") || !log_one.contains("END=1") {
        failures.push(format!(
            "the first app could write the start file: {log_one}"
        ));
    }
    if fs::read_to_string(&bashrc).ok().as_deref() != Some("# the person's\n")
        || w.home.join(".bashrc.away").exists()
    {
        failures.push(format!(
            "the start file changed: {:?}",
            fs::read_to_string(&bashrc)
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the home kept behind a link (`/home/u` a link to `/data/u`, as
/// Fedora Atomic's `/home` is a link to `/var/home`) and the whole home
/// writable, SAM's helper checks the home, the folders SAM pins and the
/// start files it locks where the sandbox shows them, under the home's
/// name, with what SAM found at the home's real place: the start runs as
/// before, the app writes in its home and cannot write a locked start
/// file, and the record says how many places were checked.
#[test]
fn a_home_kept_behind_a_link_passes_the_place_check_in_a_real_sandbox() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let real = w.root.join("home/tester-real");
    fs::rename(&w.home, &real).unwrap();
    std::os::unix::fs::symlink(&real, &w.home).unwrap();
    fs::create_dir_all(real.join(".config/autostart")).unwrap();
    fs::write(real.join(".bashrc"), "# the person's\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    let mut e = w.app(
        "LinkedHome",
        "#!/bin/sh\necho x >> \"$HOME/.bashrc\" && echo START_FILE=written || echo START_FILE=locked\n: > \"$HOME/made\" && echo MADE=yes\necho END=1\n",
        p,
    );
    let rec = w.start(&mut e, &[], &w.bwrap);
    let log = log_of(&rec);
    let mut failures = Vec::new();
    for words in ["END=1", "START_FILE=locked", "MADE=yes"] {
        if !log.contains(words) {
            failures.push(format!("the app's output lacks {words}: {log}"));
        }
    }
    if !real.join("made").is_file()
        || fs::read_to_string(real.join(".bashrc")).ok().as_deref() != Some("# the person's\n")
    {
        failures.push("the app did not write in its home alone".into());
    }
    // The home, its pinned `.config` and the locks on `.bashrc` and
    // `.config/autostart`, at least.
    let checked = rec
        .enforcement
        .as_deref()
        .and_then(|e| e.split("places: ").nth(1))
        .and_then(|n| n.split(' ').next())
        .and_then(|n| n.parse::<usize>().ok());
    if !checked.is_some_and(|n| n >= 4) {
        failures.push(format!("the places checked: {:?}", rec.enforcement));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// On a fresh home without `~/.config`, with an extra writable `~/.config`,
/// no home kept between starts, every kernel layer off, no Room service and
/// the AppImage file gone (SAM runs the copy it unpacked, without
/// `$APPIMAGE`), the only places this start binds come into being while SAM
/// prepares the home (it makes `~/.config/autostart` to lock it). SAM's helper comes
/// all the same: SAM counts a judged place that is not there yet when it
/// decides, so the start runs, its places are checked, and it never ends
/// with "try again" because a place appeared that SAM had not expected.
#[test]
fn a_place_the_preparation_makes_brings_sams_helper() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    fs::remove_dir_all(w.home.join(".config")).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_write = vec!["~/.config".into()];
    p.advanced.persistent_home = false;
    p.advanced.landlock = Some(false);
    p.advanced.seccomp_baseline = false;
    p.advanced.seccomp_strict = false;
    p.advanced.room_service = false;
    let mut e = w.app(
        "Fresh",
        "#!/bin/sh\n: > \"$HOME/.config/made\" && echo MADE=yes\necho END=1\n",
        p,
    );
    // Nothing else to check: no AppImage file to show at `$APPIMAGE`.
    fs::remove_file(w.root.join("Fresh-1.0-x86_64.AppImage")).unwrap();
    let rec = match w.try_start(&mut e, &[], &w.bwrap) {
        Ok(rec) => rec,
        Err(err) => panic!("the start did not run: {err:#}"),
    };
    let log = log_of(&rec);
    assert!(
        log.contains("MADE=yes") && log.contains("END=1"),
        "{}\n{log}",
        rec.summary
    );
    assert!(w.home.join(".config/autostart").is_dir());
    assert!(
        rec.enforcement
            .as_deref()
            .is_some_and(|s| s.starts_with("places: ") && !s.starts_with("places: 0")),
        "SAM's helper came only for the place check: {:?}",
        rec.enforcement
    );
}

/// The AppImage file itself, kept here beside the home (as in a Downloads
/// folder another app may write), is shown to the app read-only at
/// `$APPIMAGE`. A second program swaps it for a link to a key after SAM
/// looked at it and before Bubblewrap mounts it. Bubblewrap follows the
/// link, so the app would read the key at `$APPIMAGE`. SAM's helper ends
/// the start before the app runs; the control, through the same stand-in
/// without the swap, reads its own AppImage there.
#[test]
fn an_appimage_file_swapped_for_a_link_to_a_key_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let key = w.home.join(".ssh/id_test");
    fs::create_dir_all(key.parent().unwrap()).unwrap();
    fs::write(&key, "SECRET-KEY\n").unwrap();
    let mut e = w.app(
        "OwnFile",
        "#!/bin/sh\ngrep -q SECRET \"$APPIMAGE\" 2>/dev/null && echo KEY=read\n[ -s \"$APPIMAGE\" ] && echo OWN=read\necho END=1\n",
        PermissionSet::strict_gui(),
    );
    let img = w.root.join("OwnFile-1.0-x86_64.AppImage");
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !log.contains("OWN=read") || log.contains("KEY=read") {
        failures.push(format!("control: the app did not read its own file: {log}"));
    }

    let swap = format!(
        "mv {i} {i}.away && ln -s {k} {i}",
        i = img.display(),
        k = key.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if !fs::symlink_metadata(&img).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    if refused.log.contains("KEY=read") {
        failures.push("the app read the key in place of its AppImage".into());
    }
    // Named where the app finds it, at `$APPIMAGE`.
    let inside = sam_core::sandbox::appimage_inside(img.file_name().unwrap());
    assert_refused_at(&refused, &inside.display().to_string(), &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An AppImage whose folder became a link after SAM added it (moved to
/// another disk, a link left in its place) keeps starting, as when
/// Bubblewrap followed that link: SAM follows it once, binds the file it
/// leads to, and SAM's helper checks that file at `$APPIMAGE`, where the
/// app reads its own AppImage.
#[test]
fn an_appimage_whose_folder_became_a_link_keeps_starting() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let apps = w.root.join("apps");
    fs::create_dir_all(&apps).unwrap();
    let img = apps.join("Moved-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Moved");
    spec.apprun = "#!/bin/sh\n[ -s \"$APPIMAGE\" ] && echo OWN=read\necho END=1\n".into();
    build(&img, &spec).unwrap();
    let id = w
        .sam
        .add(
            &img,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    let mut e = w
        .sam
        .set_permissions(&id, PermissionSet::strict_gui())
        .unwrap();
    let disk = w.root.join("other-disk");
    fs::rename(&apps, &disk).unwrap();
    std::os::unix::fs::symlink(&disk, &apps).unwrap();
    let rec = match w.try_start(&mut e, &[], &w.bwrap) {
        Ok(rec) => rec,
        Err(err) => panic!("the start did not run: {err:#}"),
    };
    let log = log_of(&rec);
    assert!(
        log.contains("OWN=read") && log.contains("END=1"),
        "{}\n{log}",
        rec.summary
    );
    // The app's own home and the AppImage file.
    assert!(
        rec.enforcement
            .as_deref()
            .is_some_and(|s| s.starts_with("places: 2 checked")),
        "{:?}\n{log}",
        rec.enforcement
    );
}

/// An app that can change the folder holding its own AppImage (`~/apps`
/// granted writable) sees its own AppImage at `$APPIMAGE` while it is the
/// one SAM unpacked. After the app replaced it there with a link to a key,
/// the file at that place is not the AppImage SAM unpacked: SAM does not
/// show it (at `$APPIMAGE` no protection of the key's place reaches), does
/// not set `$APPIMAGE`, starts the unpacked copy and says why. The key is
/// never read.
#[test]
fn an_appimage_file_the_app_made_a_link_to_a_key_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let key = w.home.join(".ssh/id_test");
    fs::create_dir_all(key.parent().unwrap()).unwrap();
    fs::write(&key, "SECRET-KEY\n").unwrap();
    let apps = w.home.join("apps");
    fs::create_dir_all(&apps).unwrap();
    let img = apps.join("Planted-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Planted");
    spec.apprun = concat!(
        "#!/bin/sh\n",
        "grep -q SECRET \"$APPIMAGE\" 2>/dev/null && echo KEY=read\n",
        "[ -n \"$APPIMAGE\" ] && [ -s \"$APPIMAGE\" ] && echo OWN=read\n",
        "[ -z \"$APPIMAGE\" ] && echo APPIMAGE=unset\n",
        "echo END=1\n"
    )
    .into();
    build(&img, &spec).unwrap();
    let id = w
        .sam
        .add(
            &img,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_write = vec!["~/apps".into()];
    let mut e = w.sam.set_permissions(&id, p).unwrap();
    // The control: its own AppImage, in a folder it can write, is shown.
    let rec = w.start(&mut e, &[], &w.bwrap);
    let log = log_of(&rec);
    assert!(
        log.contains("OWN=read") && log.contains("END=1"),
        "control: {log}"
    );
    // What the app could do through its writable folder.
    fs::rename(&img, apps.join("away")).unwrap();
    std::os::unix::fs::symlink(&key, &img).unwrap();
    let rec = match w.try_start(&mut e, &[], &w.bwrap) {
        Ok(rec) => rec,
        Err(err) => panic!("the start did not run: {err:#}"),
    };
    let log = log_of(&rec);
    assert!(log.contains("END=1"), "{}\n{log}", rec.summary);
    assert!(!log.contains("KEY=read"), "the app read the key: {log}");
    assert!(log.contains("APPIMAGE=unset"), "{log}");
    assert!(
        log.lines()
            .any(|l| l.starts_with("# warning [source-stale]")
                && l.contains("not the AppImage SAM unpacked")),
        "{log}"
    );
}

/// An app that looks for the secret `SECRET` everywhere in the test home
/// `home` it may read where a hidden place lies or could lie after a swap.
/// It reaches the home by its absolute path: with the whole home read-only,
/// `HOME` names the app's own home at `/run/sam/home`.
fn looks_for_secrets(home: &Path) -> String {
    format!("#!/bin/sh\nH='{}'\ngrep -rqs SECRET \"$H/Sync\" \"$H/Sync.away\" \"$H/.ssh\" \"$H/.gnupg\" \"$H/.netrc\" \"$H/.git-credentials\" \"$H/.config/sam\" \"$H/.config/gtk-3.0\" \"$H/.config/hub\" \"$H/.local/share\" \"$H/.local/share.away\" \"$H/dots\" && echo SECRET=read || echo SECRET=hidden\necho END=1\n", home.display())
}

/// The number of places SAM's helper checked in a start, from its record.
fn places_checked(rec: &LaunchRecord) -> Option<usize> {
    rec.enforcement
        .as_deref()
        .and_then(|e| e.split("places: ").nth(1))
        .and_then(|n| n.split(' ').next())
        .and_then(|n| n.parse().ok())
}

/// With the whole home read-only, a hidden place (`link`: a key folder,
/// a credential file, SAM's own folder by its name) is kept as a link into
/// `~/.local/share` (`target` there, holding the secret), so SAM hides it
/// where the link leads, in `~/.local/share`: a folder the read-only home
/// does not rebuild, which keeps its covers (`~/Sync` holding such a
/// place is rebuilt instead, with the place left out). A second program
/// swaps `~/.local/share`, the folder holding the cover, for a link to
/// `~/.local/decoy` after SAM looked at it and before Bubblewrap mounts the
/// cover: every Bubblewrap follows that link on the way (0.9 by its path,
/// 0.12 inside the new root, where the link leads to the same place), so
/// the cover lands in `~/.local/decoy` while the real place lies at
/// `~/.local/share.away`, which the home shows. SAM's helper finds a link
/// where the folder holding the cover should be and ends the start before
/// the app runs, naming the place; a Bubblewrap that refused to mount
/// there by itself would end the start too ([`World::stopped`]). The app
/// never reads the secret. With `real_folder`, the same follows for a swap
/// of `~/.local/share` for another real folder, which no Bubblewrap
/// refuses: SAM's helper finds another folder holding the place. The
/// control, through the same stand-in without the swap, runs the app,
/// which finds nothing.
fn a_cover_moved_by_swapping_its_parent(
    name: &str,
    link: &str,
    target: &str,
    folder: bool,
    real_folder: bool,
) {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (sync, decoy) = (w.home.join(".local/share"), w.home.join(".local/decoy"));
    let hidden = sync.join(target);
    if folder {
        fs::create_dir_all(&hidden).unwrap();
        fs::write(hidden.join("secret"), "SECRET\n").unwrap();
        // Already there: Bubblewrap makes nothing in a read-only home.
        fs::create_dir_all(decoy.join(target)).unwrap();
    } else {
        fs::create_dir_all(&sync).unwrap();
        fs::write(&hidden, "SECRET\n").unwrap();
        fs::create_dir_all(&decoy).unwrap();
        fs::write(decoy.join(target), "").unwrap();
    }
    let at = w.home.join(link);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    let up = "../".repeat(Path::new(link).components().count() - 1);
    std::os::unix::fs::symlink(format!("{up}.local/share/{target}"), &at).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    let mut e = w.app(name, &looks_for_secrets(&w.home), p);
    let place = format!("~/.local/share/{target}");
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !log.contains("SECRET=hidden") || !log.contains("END=1") {
        failures.push(format!(
            "control: the app did not run, or found the secret: {}\n{log}",
            rec.summary
        ));
    }
    // An entry at the top of the home, the cover and the AppImage file, at
    // least.
    if !places_checked(&rec).is_some_and(|n| n >= 3) {
        failures.push(format!("control: {:?}", rec.enforcement));
    }

    let away = w.home.join(".local/share.away");
    let swap = format!(
        "mv {s} {a} && ln -s decoy {s}",
        s = sync.display(),
        a = away.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let stopped = w.stopped(&mut e, &[], &swapping, &hidden);
    if !fs::symlink_metadata(&sync).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    match stopped {
        Stop::BySam(refused) => {
            if refused.log.contains("SECRET=read") {
                failures.push("the app read the secret SAM hid".into());
            }
            assert_refused_at(&refused, &place, &rec, &mut failures);
            if !refused.message.contains("is not hidden the way SAM chose") {
                failures.push(format!("the ending names a cover: {}", refused.message));
            }
        }
        Stop::ByBubblewrap(log) => {
            if log.contains("SECRET=") || log.contains("END=1") {
                failures.push(format!("the app ran: {log}"));
            }
        }
    }
    fs::remove_file(&sync).unwrap();
    fs::rename(&away, &sync).unwrap();

    if real_folder {
        let made = if folder {
            format!("mkdir -p {}", sync.join(target).display())
        } else {
            format!(
                "mkdir {s} && : > {}",
                sync.join(target).display(),
                s = sync.display()
            )
        };
        let swap = format!(
            "mv {s} {a} && {made}",
            s = sync.display(),
            a = away.display()
        );
        let swapping = w.bwrap_that_swaps("bwrap-swaps-folder", &swap);
        let refused = w.refused(&mut e, &[], &swapping);
        if !away.join(target).exists()
            || fs::symlink_metadata(&sync).is_ok_and(|m| m.file_type().is_symlink())
        {
            failures.push("the swap for another folder did not take place".into());
        }
        if refused.log.contains("SECRET=read") {
            failures.push("the app read the secret SAM hid, in another folder".into());
        }
        assert_refused_at(&refused, &place, &rec, &mut failures);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A key folder kept as a link (`~/.gnupg` to `~/.local/share/gnupg`) is
/// hidden with an empty folder where the link leads. Swapping
/// `~/.local/share` for a link, or for another real folder, between SAM's
/// look and the mount moves the empty folder away from the keys: SAM's
/// helper ends the start before the app runs, and the app never reads them.
#[test]
fn a_key_folder_mask_moved_by_swapping_its_parent_is_refused() {
    a_cover_moved_by_swapping_its_parent("KeyMask", ".gnupg", "gnupg", true, true);
}

/// A credential file kept as a link (`~/.netrc` to `~/.local/share/netrc`)
/// is hidden with `/dev/null` where the link leads. Swapping
/// `~/.local/share` for a link between SAM's look and the mount moves
/// `/dev/null` away from the file: SAM's helper ends the start before the
/// app runs, and the app never reads the password.
#[test]
fn a_credential_file_mask_moved_by_swapping_its_parent_is_refused() {
    a_cover_moved_by_swapping_its_parent("NetrcMask", ".netrc", "netrc", false, false);
}

/// SAM's own folder by its name (`~/.config/sam`, another SAM's kept as a
/// link to `~/.local/share/othersam`) is hidden with an empty folder where
/// the link leads, twice. Swapping `~/.local/share` for a link between
/// SAM's look and the mount moves both empty folders away from it: SAM's
/// helper ends the start before the app runs, and the app never reads that
/// SAM's settings.
#[test]
fn sams_own_folder_hiding_moved_by_swapping_its_parent_is_refused() {
    a_cover_moved_by_swapping_its_parent("SamMask", ".config/sam", "othersam", true, false);
}

/// A start with each kind of cover SAM puts over places in the home passes
/// the place check in a real sandbox, so the check of these covers never
/// stops a start that ran before it: with the whole home writable, a key
/// folder (`~/.ssh`), a key folder kept as a link (`~/.gnupg`), a
/// credential file (`~/.netrc`), one kept as a link
/// (`~/.git-credentials`), SAM's own folder by its name (`~/.config/sam`,
/// hidden twice), and a credential file and folder in the settings
/// folders (`~/.config/hub`, `~/.local/share/keyrings`); with the whole
/// home read-only, which rebuilds its top and `~/Sync` and leaves the
/// first four out, the three in the settings folders, which keep their
/// covers; and in a private home with the computer's themes, a theme
/// file's private part (`~/.config/gtk-3.0/bookmarks`). The app runs,
/// finds none of the secrets, and SAM's helper checked each cover: the
/// start checks as many more places than the same start before those
/// places existed.
#[test]
fn a_start_with_each_kind_of_cover_in_the_home_passes_the_place_check() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let h = &w.home;
    let mut failures = Vec::new();
    for access in [Access::Ro, Access::Rw] {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = access;
        let name = format!("Covers{access:?}");
        let mut e = w.app(&name, &looks_for_secrets(&w.home), p);
        fs::create_dir_all(h.join(".local/share")).unwrap();
        let bare = w.start(&mut e, &[], &w.bwrap);
        for d in [".ssh", "Sync/gnupg", ".config/sam", ".local/share/keyrings"] {
            fs::create_dir_all(h.join(d)).unwrap();
            fs::write(h.join(d).join("secret"), "SECRET\n").unwrap();
        }
        for f in [".netrc", "Sync/git-credentials", ".config/hub"] {
            fs::write(h.join(f), "SECRET\n").unwrap();
        }
        std::os::unix::fs::symlink("Sync/gnupg", h.join(".gnupg")).unwrap();
        std::os::unix::fs::symlink("Sync/git-credentials", h.join(".git-credentials")).unwrap();
        let rec = match w.try_start(&mut e, &[], &w.bwrap) {
            Ok(rec) => rec,
            Err(err) => panic!("the start with every cover did not run ({access:?}): {err:#}"),
        };
        let log = log_of(&rec);
        if !log.contains("SECRET=hidden") || !log.contains("END=1") {
            failures.push(format!("{access:?}: {}\n{log}", rec.summary));
        }
        // `~/.config/sam`, `~/.config/hub` and `~/.local/share/keyrings`,
        // and with the home writable also `~/.ssh`, `~/Sync/gnupg`,
        // `~/.netrc` and `~/Sync/git-credentials`, each checked once; with
        // the home read-only, also the rebuilt `~/Sync`'s empty folder.
        let covers = if access == Access::Ro { 4 } else { 7 };
        match (places_checked(&bare), places_checked(&rec)) {
            (Some(before), Some(after)) if after >= before + covers => {}
            other => failures.push(format!("{access:?}: places checked {other:?}")),
        }
        for d in [".ssh", "Sync", ".config/sam", ".local/share/keyrings"] {
            fs::remove_dir_all(h.join(d)).unwrap();
        }
        for f in [".netrc", ".gnupg", ".git-credentials", ".config/hub"] {
            fs::remove_file(h.join(f)).unwrap();
        }
    }
    // A theme file's private part, in a private home with the computer's
    // themes.
    let mut p = PermissionSet::strict_gui();
    p.advanced.host_themes = true;
    let mut e = w.app("CoversTheme", &looks_for_secrets(&w.home), p);
    let gtk = h.join(".config/gtk-3.0");
    fs::create_dir_all(&gtk).unwrap();
    fs::write(gtk.join("settings.ini"), "[Settings]\n").unwrap();
    let bare = w.start(&mut e, &[], &w.bwrap);
    fs::write(gtk.join("bookmarks"), "file:///SECRET\n").unwrap();
    let rec = match w.try_start(&mut e, &[], &w.bwrap) {
        Ok(rec) => rec,
        Err(err) => panic!("the start with a theme file's cover did not run: {err:#}"),
    };
    let log = log_of(&rec);
    if !log.contains("SECRET=hidden") || !log.contains("END=1") {
        failures.push(format!("theme: {}\n{log}", rec.summary));
    }
    match (places_checked(&bare), places_checked(&rec)) {
        (Some(before), Some(after)) if after > before => {}
        other => failures.push(format!("theme: places checked {other:?}")),
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With the home kept behind a link (`/home/u` a link to `/data/u`, as
/// Fedora Atomic's `/home` is to `/var/home`) and the whole home granted,
/// read-only and writable, a key folder (`~/.ssh`), a credential file
/// (`~/.netrc`) and one kept as a link into the home (`~/.git-credentials`
/// to `dots/git-credentials`) are hidden: the start runs, and the app
/// finds none of the secrets. With the home writable, SAM's helper checked
/// each cover in the home's real folders; with the home read-only, which
/// rebuilds its top and `~/dots` and leaves the three out, it checked the
/// other file in `~/dots`, bound by itself, in the home's real folders. So
/// the start checks more places than the same start before those places
/// existed.
#[test]
fn a_home_kept_behind_a_link_hides_its_keys_and_passes_the_check_of_the_covers() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let real = w.root.join("home/tester-real");
    fs::rename(&w.home, &real).unwrap();
    std::os::unix::fs::symlink(&real, &w.home).unwrap();
    let mut failures = Vec::new();
    for access in [Access::Ro, Access::Rw] {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = access;
        let mut e = w.app(
            &format!("LinkedKeys{access:?}"),
            &looks_for_secrets(&w.home),
            p,
        );
        let bare = w.start(&mut e, &[], &w.bwrap);
        fs::create_dir_all(real.join(".ssh")).unwrap();
        fs::write(real.join(".ssh/id_test"), "SECRET\n").unwrap();
        fs::write(real.join(".netrc"), "SECRET\n").unwrap();
        fs::create_dir_all(real.join("dots")).unwrap();
        fs::write(real.join("dots/git-credentials"), "SECRET\n").unwrap();
        fs::write(real.join("dots/vimrc"), "set nocompatible\n").unwrap();
        std::os::unix::fs::symlink("dots/git-credentials", real.join(".git-credentials")).unwrap();
        let rec = match w.try_start(&mut e, &[], &w.bwrap) {
            Ok(rec) => rec,
            Err(err) => panic!("the start behind a linked home did not run ({access:?}): {err:#}"),
        };
        let log = log_of(&rec);
        if !log.contains("SECRET=hidden") || !log.contains("END=1") {
            failures.push(format!("{access:?}: {}\n{log}", rec.summary));
        }
        // `~/.ssh`, `~/.netrc` and `~/dots/git-credentials`, at least; with
        // the home read-only, the rebuilt `~/dots`'s empty folder and
        // `~/dots/vimrc`.
        let more = if access == Access::Ro { 2 } else { 3 };
        match (places_checked(&bare), places_checked(&rec)) {
            (Some(before), Some(after)) if after >= before + more => {}
            other => failures.push(format!("{access:?}: places checked {other:?}")),
        }
        fs::remove_dir_all(real.join(".ssh")).unwrap();
        fs::remove_dir_all(real.join("dots")).unwrap();
        for f in [".netrc", ".git-credentials"] {
            fs::remove_file(real.join(f)).unwrap();
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// In the app's own home kept between starts, a credential file of the
/// computer's home kept as a link into `~/dotfiles` (only `~/.config/git`
/// granted) is hidden where the link leads, in the app's own `~/dotfiles`,
/// which is not there yet: SAM makes that folder itself and notes it, where
/// Bubblewrap made it before. A running copy of the app that swaps it for
/// another folder of its own between SAM's look and the mount ends the
/// start before the app runs, naming the place. The control, through the
/// same stand-in without the swap, runs.
#[test]
fn a_cover_folder_in_the_apps_own_home_swapped_for_another_is_refused() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let h = &w.home;
    fs::create_dir_all(h.join(".config/git")).unwrap();
    fs::create_dir_all(h.join("dotfiles")).unwrap();
    fs::write(h.join("dotfiles/git-credentials"), "SECRET\n").unwrap();
    std::os::unix::fs::symlink(
        "../../dotfiles/git-credentials",
        h.join(".config/git/credentials"),
    )
    .unwrap();
    let mut p = PermissionSet::strict_gui();
    p.advanced.persistent_home = true;
    p.filesystem.custom_read = vec!["~/.config/git".into()];
    let mut e = w.app(
        "OwnFolder",
        "#!/bin/sh\ngrep -rqs SECRET \"$HOME/dotfiles\" \"$HOME/.config/git\" && echo SECRET=read || echo SECRET=hidden\necho END=1\n",
        p,
    );
    let own = w.sam.paths.app_home(&e.id);
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !log.contains("SECRET=hidden") || !log.contains("END=1") {
        failures.push(format!("control: {}\n{log}", rec.summary));
    }

    // Not there at SAM's look; a folder of the app's own put there between
    // SAM's look and the mount.
    fs::remove_dir_all(own.join("dotfiles")).unwrap();
    let (theirs, away) = (own.join("dotfiles.theirs"), own.join("dotfiles.away"));
    let swap = format!(
        "mkdir -p {t} && {{ mv {d} {a} 2>/dev/null; mv {t} {d}; }}",
        t = theirs.display(),
        d = own.join("dotfiles").display(),
        a = away.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if !away.is_dir() {
        failures.push("SAM did not make the folder before the mount".into());
    }
    assert_refused_at(&refused, "~/dotfiles/git-credentials", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An entry at the top of the home that "your files" binds by itself,
/// `~/work`, is swapped for a link to `~/.ssh` after SAM looked at it and
/// before Bubblewrap mounts it. Bubblewrap follows the link where it takes
/// the place from (both the older and the newer one: the place it mounts on
/// lies in the app's own home and is no link), so the app would read the
/// key where it reads its folder. SAM's helper ends the start before the
/// app runs; a newer Bubblewrap's own refusal of a link at the place would
/// end it too ([`World::stopped`]). The control, through the same stand-in
/// without the swap, reads the folder's own file.
#[test]
fn an_entry_of_your_files_swapped_for_a_link_to_a_key_folder_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (work, keys) = (w.home.join("work"), w.home.join(".ssh"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::write(work.join("id_test"), "NOTES\n").unwrap();
    fs::write(keys.join("id_test"), "SECRET-KEY\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.files = Access::Rw;
    let mut e = w.app(
        "ReadsWork",
        "#!/bin/sh\ncat \"$HOME/work/id_test\" 2>/dev/null | grep -q SECRET && echo KEY=read\ncat \"$HOME/work/id_test\" 2>/dev/null | grep -q NOTES && echo NOTES=read\necho END=1\n",
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if !log_of(&rec).contains("NOTES=read") {
        failures.push(format!(
            "control: the app did not read its entry: {}",
            log_of(&rec)
        ));
    }

    let swap = format!("mv {r} {r}.away && ln -s .ssh {r}", r = work.display());
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    match w.stopped(&mut e, &[], &swapping, &work) {
        Stop::BySam(refused) => {
            if refused.log.contains("KEY=read") {
                failures.push("the app read the key in place of its entry".into());
            }
            assert_refused_at(&refused, "~/work", &rec, &mut failures);
        }
        Stop::ByBubblewrap(log) => {
            if log.contains("KEY=read") {
                failures.push("the app read the key in place of its entry".into());
            }
        }
    }
    if !fs::symlink_metadata(&work).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A try that SAM's place check stopped, whose app never ran, changes
/// nothing in the app's own home after it: the empty folder Bubblewrap
/// made there as the place of an entry of "your files" stays, and nothing
/// is named as saved by the app. The entry `~/work` is swapped for another
/// folder (a hidden one, which "your files" does not bind itself) after SAM
/// looked at it, which every Bubblewrap mounts and SAM's helper refuses.
/// The control, without the swap, runs alone and removes that empty folder
/// after the run.
#[test]
fn a_stopped_try_changes_nothing_in_the_apps_own_home() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (work, decoy) = (w.home.join("work"), w.home.join(".decoy"));
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&decoy).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.files = Access::Rw;
    let mut e = w.app(
        "Tidies",
        "#!/bin/sh\necho saved > \"$HOME/saved.txt\"\necho END=1\n",
        p,
    );
    let own = w.sam.paths.app_home(&e.id);
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    if fs::symlink_metadata(own.join("work")).is_ok() {
        failures.push("control: the start that ran alone kept its leftover".into());
    }
    if rec.saved_at_top != vec!["saved.txt".to_string()] {
        failures.push(format!("control: named {:?}", rec.saved_at_top));
    }
    fs::remove_file(own.join("saved.txt")).unwrap();

    let swap = format!(
        "mv {p} {p}.away && mv {d} {p}",
        p = work.display(),
        d = decoy.display()
    );
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    let refused = w.refused(&mut e, &[], &swapping);
    if !fs::symlink_metadata(own.join("work")).is_ok_and(|m| m.is_dir()) {
        failures.push("the stopped try removed what Bubblewrap made in the app's home".into());
    }
    if own.join("saved.txt").exists() || refused.log.contains("directly in its home folder") {
        failures.push(format!("the app ran or was named: {}", refused.log));
    }
    assert_refused_at(&refused, "~/work", &rec, &mut failures);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An entry at the top of a read-only home swapped for a link to a key
/// folder between SAM's look and the mount never shows the key: SAM's
/// helper ends the start before the app runs. With the whole home
/// read-only, SAM rebuilds the top of the home and binds each entry there
/// by itself. The entry `~/ref` is swapped for a link to `~/.ssh` (which
/// the rebuilt top leaves out) after SAM looked at it and before
/// Bubblewrap mounts it. Bubblewrap follows the link where it takes the
/// place from (the place it mounts on lies in the sandbox's own empty
/// folder at the home and is no link), so the app would read the key
/// where it reads its folder. The control, through the same stand-in
/// without the swap, reads the folder's own file and finds no key.
#[test]
fn an_entry_of_the_rebuilt_read_only_home_swapped_for_a_link_to_a_key_folder_is_never_shown() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let (reference, keys) = (w.home.join("ref"), w.home.join(".ssh"));
    fs::create_dir_all(&reference).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::write(reference.join("id_test"), "NOTES\n").unwrap();
    fs::write(keys.join("id_test"), "SECRET-KEY\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    let mut e = w.app(
        "ReadsRebuiltRef",
        &format!("#!/bin/sh\nH='{}'\ncat \"$H/ref/id_test\" \"$H/.ssh/id_test\" 2>/dev/null | grep -q SECRET && echo KEY=read\ncat \"$H/ref/id_test\" 2>/dev/null | grep -q NOTES && echo NOTES=read\necho END=1\n", w.home.display()),
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !log.contains("NOTES=read") || log.contains("KEY=read") {
        failures.push(format!(
            "control: the app did not read its entry alone: {log}"
        ));
    }

    let swap = format!("mv {r} {r}.away && ln -s .ssh {r}", r = reference.display());
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    match w.stopped(&mut e, &[], &swapping, &reference) {
        Stop::BySam(refused) => {
            if refused.log.contains("KEY=read") {
                failures.push("the app read the key in place of its entry".into());
            }
            assert_refused_at(&refused, "~/ref", &rec, &mut failures);
        }
        Stop::ByBubblewrap(log) => {
            if log.contains("KEY=read") {
                failures.push("the app read the key in place of its entry".into());
            }
        }
    }
    if !fs::symlink_metadata(&reference).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A small folder the read-only home rebuilds, swapped for a link between
/// SAM's look and the mount, ends the start before the app runs, and the
/// app never reads the password file in it. With the whole home read-only,
/// SAM rebuilds `~/.config/git`, the small
/// folder that holds Git's second password file, as an empty folder of the
/// sandbox's own below the entry `~/.config`, which it binds whole. That
/// empty folder lies on a name of the person's own: a second program swaps
/// `~/.config/git` for a link to `~/.config/decoy` after SAM looked at it
/// and before Bubblewrap mounts there. Bubblewrap 0.9 follows the link and
/// puts the empty folder at `~/.config/decoy`, while the real folder lies
/// at `~/.config/git.away`, which `~/.config` shows; SAM's helper checks
/// the empty folder as it checks a cover, finds a link at its place and
/// ends the start before the app runs, naming it. A newer Bubblewrap
/// refuses to mount on the link by itself ([`World::stopped`]). The
/// control, without the swap, finds no password.
#[test]
fn a_small_folder_the_read_only_home_rebuilds_swapped_for_a_link_is_refused() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let Some((w, _guard)) = world() else { return };
    let git = w.home.join(".config/git");
    fs::create_dir_all(&git).unwrap();
    fs::create_dir_all(w.home.join(".config/decoy")).unwrap();
    fs::write(git.join("credentials"), "https://u:SECRET@example.org\n").unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    let mut e = w.app(
        "ReadsGitAway",
        &format!("#!/bin/sh\nH='{}'\ngrep -rqs SECRET \"$H/.config/git\" \"$H/.config/git.away\" \"$H/.config/decoy\" && echo SECRET=read || echo SECRET=hidden\necho END=1\n", w.home.display()),
        p,
    );
    let mut failures = Vec::new();

    let still = w.bwrap_that_swaps("bwrap-still", ":");
    let rec = w.start(&mut e, &[], &still);
    let log = log_of(&rec);
    if !log.contains("SECRET=hidden") || !log.contains("END=1") {
        failures.push(format!("control: {}\n{log}", rec.summary));
    }

    let swap = format!("mv {g} {g}.away && ln -s decoy {g}", g = git.display());
    let swapping = w.bwrap_that_swaps("bwrap-swaps", &swap);
    match w.stopped(&mut e, &[], &swapping, &git) {
        Stop::BySam(refused) => {
            if refused.log.contains("SECRET=read") {
                failures.push("the app read the password SAM left out".into());
            }
            assert_refused_at(&refused, "~/.config/git", &rec, &mut failures);
        }
        Stop::ByBubblewrap(log) => {
            if log.contains("SECRET=") || log.contains("END=1") {
                failures.push(format!("the app ran: {log}"));
            }
        }
    }
    if !fs::symlink_metadata(&git).is_ok_and(|m| m.file_type().is_symlink()) {
        failures.push("the swap did not take place".into());
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
