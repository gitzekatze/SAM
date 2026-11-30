//! Bubblewrap never walks a link the app planted in a tree it can write,
//! attacked from inside a real sandbox.
//!
//! Bubblewrap before 0.12.0 follows a link it meets on the way to a place
//! it makes while it sets up a sandbox, and so makes folders or files
//! outside the sandbox, where the link leads. While it sets up, the
//! computer's root lies at `/oldroot`, so a link to `/oldroot/<a folder of
//! yours>` that the app left in a folder it can write leads there at the
//! next start. Each case plants such a link in one start; the next start
//! must stop before Bubblewrap runs, naming the place, keep that try beside
//! the last start that ran, and leave the folder the link leads to empty:
//! - the private home kept between starts: `~/.local` made a link, so
//!   Bubblewrap's folders `~/.local/share` and `~/.local/state` would be
//!   made where it leads;
//! - the writable app folder with a library of the system bound into it:
//!   `usr` replaced by a link in the layer that takes the app's changes,
//!   so the bind of the library would make `lib/libc.so.6` where it leads.
//!   This needs overlays (Bubblewrap 0.11 or newer) and says "not here"
//!   without them.
//! - the writable app folder of an AppImage that names its library folder
//!   through a link of its own (`usr/lib -> ../lib`), with the library of
//!   the system bound: SAM binds it at the library's real place,
//!   `lib/libc.so.6`, never through the AppImage's link, and the app makes
//!   `lib` a link in its layer, so that bind would make `libc.so.6` where
//!   it leads. This needs overlays too.
//! - a room that Room service builds while the app runs, below a folder of
//!   the private home that the person's own raw Bubblewrap arguments show
//!   a second time, read-only: the app makes a folder there a link through
//!   its home, which it can write, and the room is refused before its
//!   Bubblewrap runs, naming the link, while the start itself ran.
//!
//! Controls: the first start ran and planted the link; with the link gone
//! (the folder itself in its place), the next start runs.
//! For the room: the same room, asked for before the link is planted, is
//! built.
//!
//! Which Bubblewrap shows the harm without SAM's look: one before 0.12.0
//! follows the link and makes the folders where it leads, so there the
//! folder outside fills and the test fails on that too. The home case
//! shows it on Ubuntu 24.04 (0.9), Ubuntu 26.04 (0.11) and the test
//! container; the layer case only on Ubuntu 26.04, the one runner with
//! overlays and a Bubblewrap before 0.12.0. Fedora's Bubblewrap 0.13.1
//! never follows such a link, so there only the stop itself is proved. The
//! look at the merged layer is proved on every Bubblewrap by the walk's own
//! unit tests (`a_link_of_the_unpacked_app_folder_on_the_way_stops_the_start`).
//! The case of the AppImage's own link shows the harm on Ubuntu 26.04
//! alone, as the layer case does; on every Bubblewrap its unit test
//! (`a_library_reached_through_the_apps_own_link_is_bound_at_its_real_place`)
//! proves the bind at the real place and the stop.
//! The room case shows the harm where the home case does, as the
//! computer's Bubblewrap builds the room.
//!
//! The test's folders lie below the build folder's own (`CARGO_TARGET_TMPDIR`),
//! never below `/tmp`: in a container `/tmp` can be the container's own
//! overlay, where no overlay of a writable app folder works.
//!
//! In its own file because it sets `HOME` for the test process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sam_core::permissions::PermissionSet;
use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions, PLACE_CHANGED};
use sam_runner::ops::{AddOptions, Sam};

/// The tests share `HOME` and the runtime folder of the test process.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// `plant`: put a link at each place in `SAM_TEST_LINK` (removing what is
/// there) to the place at the same position in `SAM_TEST_TARGET`, as an
/// app that can write the folder can (each list split by `|`). Then say
/// the probe finished.
/// Before that, say the first four bytes of each file named in
/// `SAM_TEST_READ` (split by `|`; `READ0`, `READ1`, …) and every mount in
/// the app folder (`MOUNTS`, split by `|`).
/// `room`: ask Room service for a room that shows the place
/// `SAM_TEST_SHOWN` (`ROOM_BEFORE`: `built` or `refused`), then rename the
/// folder `SAM_TEST_LINK` aside and put a link to `SAM_TEST_TARGET` in its
/// place (`PLANTED`), and ask for the same room again (`ROOM_AFTER`).
const PROBE_PY: &str = r#"
import os, shutil
if os.environ.get("SAM_TEST_STEP") == "plant":
    try:
        for link, target in zip(os.environ["SAM_TEST_LINK"].split("|"),
                                os.environ["SAM_TEST_TARGET"].split("|")):
            if os.path.islink(link) or os.path.isfile(link):
                os.remove(link)
            elif os.path.isdir(link):
                shutil.rmtree(link)
            os.symlink(target, link)
        print("PLANTED=yes")
    except OSError as e:
        print("PLANTED=" + str(e.errno))
for i, path in enumerate(p for p in os.environ.get("SAM_TEST_READ", "").split("|") if p):
    try:
        with open(path, "rb") as f:
            print("READ%d=%s" % (i, f.read(4).hex()))
    except OSError as e:
        print("READ%d=%d" % (i, e.errno))
try:
    with open("/proc/self/mountinfo") as f:
        at = [l.split()[4] for l in f]
    print("MOUNTS=" + "|".join(m for m in at if m.startswith("/opt/app/")))
except OSError as e:
    print("MOUNTS=" + str(e.errno))
if os.environ.get("SAM_TEST_STEP") == "room":
    import subprocess
    shown = os.environ["SAM_TEST_SHOWN"]
    room = ["bwrap", "--ro-bind", "/usr", "/usr"]
    for d in ("/bin", "/sbin", "/lib", "/lib32", "/lib64"):
        if os.path.islink(d):
            room += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            room += ["--ro-bind", d, d]
    room += ["--ro-bind", shown, shown, "--", "/usr/bin/echo", "built"]
    def ask():
        r = subprocess.run(room, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
        return r.stdout.decode().strip() or "refused"
    print("ROOM_BEFORE=" + ask())
    link, target = os.environ["SAM_TEST_LINK"], os.environ["SAM_TEST_TARGET"]
    try:
        os.rename(link, link + "-moved")
        os.symlink(target, link)
        print("PLANTED=yes")
    except OSError as e:
        print("PLANTED=" + str(e.errno))
    print("ROOM_AFTER=" + ask())
print("END=1")
"#;

const APPRUN: &str = "#!/bin/sh\nexec python3 \"$APPDIR/usr/bin/probe.py\"\n";

/// The library of the system the writable app folder case binds into the
/// app folder: one every Linux system with the GNU C library has.
const LIBRARY: &str = "libc.so.6";

/// A fake home with the probe app added, and starts of it.
struct Rig {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    app: Sam,
    id: String,
    host: HostInfo,
}

impl Rig {
    /// `None` (recorded as a skip) where Bubblewrap or python3 is missing.
    fn new(name: &str) -> Option<Rig> {
        let host = HostInfo::probe();
        if host.tools.bwrap.is_none()
            || sam_runner::doctor::bwrap_functional(&host).is_err()
            || sam_core::util::which("python3").is_none()
        {
            sam_runner::contracts::skip("bubblewrap is not functional here, or python3 is missing")
                .unwrap_or_else(|e| panic!("{e}"));
            return None;
        }
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        assert!(
            !root.starts_with("/tmp"),
            "the build's scratch folder lies in /tmp: {}",
            root.display()
        );
        sam_runner::testenv::isolate_this_process(&root);
        let home = root.join("home/tester");
        fs::create_dir_all(home.join(".config")).unwrap();
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
        let img = root.join(format!("{name}-1.0-x86_64.AppImage"));
        let mut spec = FixtureSpec::hello(name);
        spec.apprun = APPRUN.into();
        spec.host_binary = None;
        spec.files.push(FixtureFile {
            path: "usr/bin/probe.py".into(),
            data: PROBE_PY.as_bytes().to_vec(),
            mode: 0o644,
        });
        // A library the app bundles, which the system's copy can replace.
        spec.files.push(FixtureFile {
            path: format!("usr/lib/{LIBRARY}"),
            data: b"bundled".to_vec(),
            mode: 0o644,
        });
        build(&img, &spec).unwrap();
        let app = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
        let id = app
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
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.xdg_dirs.clear();
        Some(Rig {
            _tmp: tmp,
            root,
            home,
            app,
            id,
            host,
        })
    }

    /// A folder of this test outside the sandbox, empty, and where a link
    /// planted in the sandbox's trees must point to reach it while
    /// Bubblewrap sets up: below `/oldroot`.
    fn target(&self) -> (PathBuf, String) {
        let outside = self.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let through = Path::new("/oldroot").join(outside.strip_prefix("/").unwrap());
        (outside, through.display().to_string())
    }

    /// Starts the app with `p` and the probe's variables `env`.
    fn start(&self, p: &PermissionSet, env: &[(&str, String)]) -> anyhow::Result<String> {
        let mut p = p.clone();
        for (k, v) in env {
            p.environment.set.insert(k.to_string(), v.clone());
        }
        let mut e = self.app.set_permissions(&self.id, p).unwrap();
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                owd: Some(self.home.clone()),
                // A hung start ends the test, never the job.
                timeout_secs: Some(60),
                ..Default::default()
            },
            &self.app.config,
            &self.app.paths,
            &self.host,
        )?;
        let log = rec.log_file.clone().unwrap();
        Ok(fs::read_to_string(log).unwrap_or_default())
    }

    /// A start that must run: what the probe said.
    fn ran(&self, p: &PermissionSet, env: &[(&str, String)]) -> HashMap<String, String> {
        let text = self
            .start(p, env)
            .unwrap_or_else(|e| panic!("the app did not start: {e:#}"));
        let r: HashMap<String, String> = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(
            r.get("END").map(String::as_str),
            Some("1"),
            "the probe did not finish:\n{text}"
        );
        r
    }

    /// The start with `p` after the app planted a link at `place`: it must
    /// stop before Bubblewrap runs, leave `outside` empty, name `place`,
    /// and keep the try beside the last start that ran. The message SAM
    /// gave.
    fn stops_at(&self, p: &PermissionSet, place: &Path, outside: &Path) -> String {
        let before = self.app.resolve(&self.id).unwrap().last_launch;
        let second = self.start(p, &[]);
        let made: Vec<PathBuf> = fs::read_dir(outside)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            made.is_empty(),
            "Bubblewrap made {made:?} outside the sandbox through the link at {}",
            place.display()
        );
        let e = match second {
            Ok(text) => panic!("the start was not stopped:\n{text}"),
            Err(e) => e,
        };
        let said = format!("{e:#}");
        assert_eq!(sam_core::error::code_of(&e), Some(PLACE_CHANGED), "{said}");
        let named = sam_core::util::tildify(place);
        assert!(said.contains(&named), "the place is named: {said}");
        let after = self.app.resolve(&self.id).unwrap();
        let tried = after.stopped_try.as_ref().expect("the try is kept");
        assert_eq!(tried.place, place, "{tried:?}");
        assert_eq!(after.last_launch, before, "the last start that ran stays");
        said
    }
}

/// `~/.local` in the private home kept between starts, made a link by the
/// app to a folder of the computer: the next start stops before Bubblewrap
/// runs, names the link in the folder SAM keeps for the app, and nothing
/// appears where it leads. With the folder itself back in its place, the
/// app starts again.
#[test]
fn a_link_planted_in_the_private_home_never_makes_bubblewrap_create_anything_outside() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rig) = Rig::new("Home") else {
        return;
    };
    let p = PermissionSet::strict_gui();
    assert!(p.advanced.persistent_home && !p.filesystem.home);
    let (outside, through) = rig.target();
    let r = rig.ran(
        &p,
        &[
            ("SAM_TEST_STEP", "plant".into()),
            (
                "SAM_TEST_LINK",
                rig.home.join(".local").display().to_string(),
            ),
            ("SAM_TEST_TARGET", through.clone()),
        ],
    );
    assert_eq!(r["PLANTED"], "yes");
    let place = rig.app.paths.app_home(&rig.id).join(".local");
    assert_eq!(fs::read_link(&place).unwrap(), Path::new(&through));
    let said = rig.stops_at(&p, &place, &outside);
    assert!(said.contains("is a link"), "{said}");
    // The record names it as the app's own link in the home SAM keeps for
    // it, which every start meets until it is gone.
    let tried = rig.app.resolve(&rig.id).unwrap().stopped_try.unwrap();
    assert_eq!(tried.own_link.as_deref(), Some(place.as_path()));
    // The control: the folder itself in its place.
    fs::remove_file(&place).unwrap();
    fs::create_dir(&place).unwrap();
    rig.ran(&p, &[]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

/// `usr` in the layer that takes the changes to a writable app folder,
/// replaced by the app with a link to a folder of the computer, while the
/// system's copy of a library the app bundles is bound below it: the next
/// start stops before Bubblewrap runs, names the link in that layer and
/// points to the setting, and nothing appears where it leads. With the link
/// gone from the layer, the app starts again.
#[test]
fn a_link_planted_in_the_app_folders_upper_layer_never_makes_bubblewrap_create_anything_outside() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rig) = Rig::new("Layer") else {
        return;
    };
    if !sam_core::host::bwrap_supports_overlay() {
        sam_runner::contracts::not_here("this Bubblewrap has no overlays (older than 0.11)");
        return;
    }
    if !sam_core::host::overlay_works_in(&rig.app.paths.overlays_dir()) {
        sam_runner::contracts::skip("a real overlay does not work in the test's folder")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let mut p = PermissionSet::strict_gui();
    p.advanced.writable_appdir = true;
    let (outside, through) = rig.target();
    let r = rig.ran(
        &p,
        &[
            ("SAM_TEST_STEP", "plant".into()),
            ("SAM_TEST_LINK", "/opt/app/usr".into()),
            ("SAM_TEST_TARGET", through.clone()),
        ],
    );
    assert_eq!(r["PLANTED"], "yes");
    let place = rig.app.paths.overlays_dir().join(&rig.id).join("upper/usr");
    assert_eq!(fs::read_link(&place).unwrap(), Path::new(&through));
    // The system's copy of the bundled library, bound below `usr`.
    p.advanced.system_libraries = vec![LIBRARY.into()];
    let said = rig.stops_at(&p, &place, &outside);
    assert!(said.contains("Writable app folder"), "{said}");
    let tried = rig.app.resolve(&rig.id).unwrap().stopped_try.unwrap();
    assert_eq!(tried.own_link, None, "no link in the home SAM keeps for it");
    // The control: the link gone from the layer, the app folder as it was
    // unpacked.
    fs::remove_file(&place).unwrap();
    rig.ran(&p, &[]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

/// The probe app as an AppImage that names its library folder through a
/// link of its own, as some AppImages do: `usr/lib -> ../lib`, with the
/// library it bundles in `lib`.
fn own_link_spec(name: &str) -> FixtureSpec {
    let mut spec = FixtureSpec::hello(name);
    spec.apprun = APPRUN.into();
    spec.host_binary = None;
    spec.files.push(FixtureFile {
        path: "usr/bin/probe.py".into(),
        data: PROBE_PY.as_bytes().to_vec(),
        mode: 0o644,
    });
    spec.files.push(FixtureFile {
        path: format!("lib/{LIBRARY}"),
        data: b"bundled".to_vec(),
        mode: 0o644,
    });
    spec.symlinks.push(("usr/lib".into(), "../lib".into()));
    spec
}

impl Rig {
    /// The rig for another probe app, built from `spec` and added beside
    /// the rig's own, in the same fake home.
    fn with_app(self, spec: &FixtureSpec) -> Rig {
        let img = self.root.join(format!("{}-1.0-x86_64.AppImage", spec.name));
        build(&img, spec).unwrap();
        let id = self
            .app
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
        Rig { id, ..self }
    }
}

/// An AppImage that names its library folder through a link of its own
/// (`usr/lib -> ../lib`), with a writable app folder and the system's copy
/// of the library it bundles: the start runs, and the system's copy is
/// bound at the library's real place, `lib/libc.so.6`, never through the
/// AppImage's link. The app then makes `lib` in the layer that takes its
/// changes a link to a folder of the computer, where the AppImage's link
/// leads: the next start stops before Bubblewrap runs, names the link in
/// that layer and points to the setting, and nothing appears where it
/// leads. With the link gone from the layer, the app starts again.
#[test]
fn a_link_planted_where_the_apps_own_link_leads_never_makes_bubblewrap_create_anything_outside() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rig) = Rig::new("Linked") else {
        return;
    };
    if !sam_core::host::bwrap_supports_overlay() {
        sam_runner::contracts::not_here("this Bubblewrap has no overlays (older than 0.11)");
        return;
    }
    if !sam_core::host::overlay_works_in(&rig.app.paths.overlays_dir()) {
        sam_runner::contracts::skip("a real overlay does not work in the test's folder")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let rig = rig.with_app(&own_link_spec("OwnLink"));
    let mut p = PermissionSet::strict_gui();
    p.advanced.writable_appdir = true;
    p.advanced.system_libraries = vec![LIBRARY.into()];
    // The system's copy (a program file, not the bundled text) by both
    // names, mounted at the real place alone.
    let real = format!("/opt/app/lib/{LIBRARY}");
    let named = format!("/opt/app/usr/lib/{LIBRARY}");
    let r = rig.ran(&p, &[("SAM_TEST_READ", format!("{named}|{real}"))]);
    assert_eq!(r["READ0"], "7f454c46", "{r:?}");
    assert_eq!(r["READ1"], "7f454c46", "{r:?}");
    let mounts: Vec<&str> = r["MOUNTS"].split('|').collect();
    assert!(
        mounts.contains(&real.as_str()) && !mounts.contains(&named.as_str()),
        "{mounts:?}"
    );
    // The app makes `lib` in its layer a link out of the sandbox, in a
    // start without the library bound there (that bind holds the folder).
    let (outside, through) = rig.target();
    let mut plain = p.clone();
    plain.advanced.system_libraries.clear();
    let r = rig.ran(
        &plain,
        &[
            ("SAM_TEST_STEP", "plant".into()),
            ("SAM_TEST_LINK", "/opt/app/lib".into()),
            ("SAM_TEST_TARGET", through.clone()),
        ],
    );
    assert_eq!(r["PLANTED"], "yes");
    let place = rig.app.paths.overlays_dir().join(&rig.id).join("upper/lib");
    assert_eq!(fs::read_link(&place).unwrap(), Path::new(&through));
    let said = rig.stops_at(&p, &place, &outside);
    assert!(
        said.contains("changes this app made") && said.contains("Writable app folder"),
        "{said}"
    );
    let tried = rig.app.resolve(&rig.id).unwrap().stopped_try.unwrap();
    assert_eq!(tried.own_link, None, "no link in the home SAM keeps for it");
    // The control: the link gone from the layer, the app folder as it was
    // unpacked.
    fs::remove_file(&place).unwrap();
    rig.ran(&p, &[]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

/// A room of a real start walks no link the app planted in its private
/// home either: the start hands Room service the trees the app can write.
/// The person's own raw Bubblewrap arguments show the home's folder
/// `shown` a second time, read-only, at `/shown`, with an empty folder over
/// `/shown/a/b`, so a room that shows `/shown` gets that empty folder again
/// from the computer's Bubblewrap, which walks `a` on the way. While the
/// app runs it asks for that room, which is built (the control); then it
/// makes `a` a link to a folder of the computer through its home, where it
/// can write it, and asks again: Room service refuses the room before its
/// Bubblewrap starts, naming the link in the folder SAM keeps for the app,
/// and nothing appears where the link leads.
#[test]
fn a_room_of_a_real_start_never_lets_bubblewrap_walk_a_link_the_app_planted_in_its_home() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rig) = Rig::new("Room") else {
        return;
    };
    if sam_runner::find_helper().is_none() {
        sam_runner::contracts::skip("SAM's helper sam-jail-run of this build is missing")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let bwrap = rig.host.tools.bwrap.as_ref().unwrap().path.clone();
    if !sam_runner::room_service::bwrap_builds_rooms(&bwrap) {
        sam_runner::contracts::not_here(
            "this Bubblewrap cannot show places by handle (--ro-bind-fd), so SAM leaves Room service out",
        );
        return;
    }
    let mut p = PermissionSet::strict_gui();
    assert!(p.advanced.persistent_home && p.advanced.room_service);
    // A first start makes the private home.
    rig.ran(&p, &[]);
    let own = rig.app.paths.app_home(&rig.id);
    fs::create_dir_all(own.join("shown/a/b")).unwrap();
    p.advanced.extra_bwrap_args = vec![
        "--ro-bind".into(),
        own.join("shown").display().to_string(),
        "/shown".into(),
        "--tmpfs".into(),
        "/shown/a/b".into(),
    ];
    let (outside, through) = rig.target();
    let log = rig
        .start(
            &p,
            &[
                ("SAM_TEST_STEP", "room".into()),
                ("SAM_TEST_SHOWN", "/shown".into()),
                (
                    "SAM_TEST_LINK",
                    rig.home.join("shown/a").display().to_string(),
                ),
                ("SAM_TEST_TARGET", through.clone()),
            ],
        )
        .unwrap_or_else(|e| panic!("the app did not start: {e:#}"));
    let r: HashMap<&str, &str> = log.lines().filter_map(|l| l.split_once('=')).collect();
    assert_eq!(r.get("END"), Some(&"1"), "the probe did not finish:\n{log}");
    assert_eq!(r.get("ROOM_BEFORE"), Some(&"built"), "the control:\n{log}");
    assert_eq!(r.get("PLANTED"), Some(&"yes"), "{log}");
    let link = own.join("shown/a");
    assert_eq!(fs::read_link(&link).unwrap(), Path::new(&through));
    let made: Vec<PathBuf> = fs::read_dir(&outside)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(
        made.is_empty(),
        "a room's Bubblewrap made {made:?} outside the sandbox through the link at {}",
        link.display()
    );
    assert_eq!(r.get("ROOM_AFTER"), Some(&"refused"), "{log}");
    let named = format!(
        "{} is a link the app left in a folder it can write",
        link.display()
    );
    assert!(
        log.lines()
            .any(|l| l.starts_with("sam-room: refused") && l.contains(&named)),
        "the refusal names the link:\n{log}"
    );
}
