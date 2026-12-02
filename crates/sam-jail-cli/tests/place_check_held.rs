//! SAM's place check holds the places it opened for a start, the AppImage
//! file among them, only while its helper has still to check them: none of
//! them while the app runs, with the helper or without it (a start made
//! anyway). Room service, off here, keeps handles of its own only on the
//! file systems of the root and of the home. In its own file:
//! it copies SAM's programs and runs them, which a test copying programs at
//! the same time in the same process could make fail ("Text file busy").
//! Skipped where Bubblewrap cannot run (fails where every test must run).
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn bwrap_works() -> bool {
    Command::new("bwrap")
        .args([
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn json(out: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// SAM's place check holds none of the places it opened while the app runs
/// (Room service, which keeps handles of its own, is off here): neither the
/// granted folder nor the AppImage file, with SAM's helper or in a start
/// made anyway without it. A stand-in Bubblewrap makes the start wait twice
/// while a program of its own outside looks whether SAM (the program that
/// started the stand-in) holds an open handle of each place, looking again
/// for up to two seconds, since SAM gives the handles back right after an
/// event (the helper's report, or the start of the sandbox without the
/// helper): first inside the finished sandbox before the helper and the
/// app, then while the app runs. Held after those two seconds, a place is
/// held. The control: with the helper next to SAM, SAM holds both places
/// at the first look, until the helper has checked them.
#[test]
fn a_start_without_sams_helper_holds_no_place_open() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // With SAM installed in /usr, sam-jail finds that helper on the PATH
    // below, so a start without the helper cannot be shown on this computer.
    if ["/usr/bin/sam-jail-run", "/bin/sam-jail-run"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
    {
        sam_runner::contracts::skip(
            "an installed SAM's helper is in /usr/bin, so a start without it cannot be shown here",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // Beside the test program, never below /tmp, where SAM refuses grants.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("held-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    let (bin, tools, sync, seen) = (
        root.join("bin"),
        root.join("tools"),
        root.join("sync"),
        root.join("seen"),
    );
    let home = root.join("home");
    let work = home.join("work");
    for d in [&bin, &tools, &sync, &seen, &root.join("config"), &work] {
        fs::create_dir_all(d).unwrap();
    }
    // sam-jail alone, without sam-jail-run next to it.
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), bin.join("sam-jail")).unwrap();
    let real = sam_core::util::which("bwrap").unwrap();
    let img = root.join("Held-1.0-x86_64.AppImage");
    let stand_in = tools.join("bwrap");
    fs::write(
        &stand_in,
        format!(
            r#"#!/usr/bin/python3
import os, sys, time
real = {real:?}
a = sys.argv[1:]
if a[:1] != ['--json-status-fd']:
    os.execv(real, [real] + a)
places = {{'work': {work:?}, 'appimage': {img:?}}}
def holds(pid, place):
    try:
        names = os.listdir(f'/proc/{{pid}}/fd')
    except OSError:
        return False
    for n in names:
        try:
            if os.readlink(f'/proc/{{pid}}/fd/{{n}}') == place:
                return True
        except OSError:
            pass
    return False
def look(phase):
    for name, place in places.items():
        still = time.time() + 2
        while holds(launcher, place) and time.time() < still:
            time.sleep(0.01)
        if holds(launcher, place):
            open(os.path.join({seen:?}, f'held-{{phase}}-{{name}}'), 'w').close()
    open(os.path.join({seen:?}, f'looked-{{phase}}'), 'w').close()
def wait_for(path):
    until = time.time() + 30
    while not os.path.exists(path):
        if time.time() > until:
            os._exit(1)
        time.sleep(0.01)
launcher = os.getppid()
end = a.index('--')
wait = (': > /sync/ready; n=0; '
        'while [ ! -e /sync/go ] && [ $n -lt 3000 ]; do /usr/bin/sleep 0.01; n=$((n+1)); done; '
        'exec "$@"')
out = ['--bind', {sync:?}, '/sync'] + a[:end] + ['--', '/bin/sh', '-c', wait, 'sh'] + a[end + 1:]
if os.fork() == 0:
    if os.fork() == 0:
        # None of SAM's channels stays open here (the helper's report
        # would never end while this program lives).
        os.closerange(3, 65536)
        wait_for({ready:?})
        look('start')
        open({go:?}, 'w').close()
        wait_for({running:?})
        look('run')
        open({go2:?}, 'w').close()
        os._exit(0)
    os._exit(0)
os.wait()
os.execv(real, [real] + out)
"#,
            real = real.to_string_lossy(),
            work = work.to_string_lossy(),
            img = img.to_string_lossy(),
            seen = seen.to_string_lossy(),
            sync = sync.to_string_lossy(),
            ready = sync.join("ready").to_string_lossy(),
            go = sync.join("go").to_string_lossy(),
            running = work.join("running").to_string_lossy(),
            go2 = work.join("go2").to_string_lossy(),
        ),
    )
    .unwrap();
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).unwrap();
    let env: Vec<(&str, PathBuf)> = vec![
        ("SAM_CONFIG_DIR", root.join("config")),
        ("SAM_DATA_DIR", root.join("data")),
        ("SAM_APPLICATIONS_DIR", root.join("applications")),
        ("HOME", home.clone()),
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("XDG_DATA_HOME", home.join(".local/share")),
        (
            "PATH",
            PathBuf::from(format!("{}:/usr/bin:/bin", tools.display())),
        ),
        ("SAM_TRUST_TOOLS_IN", tools.clone()),
    ];
    let sam = |args: &[&str]| {
        let mut c = Command::new(bin.join("sam-jail"));
        c.args(args);
        sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
        for (k, v) in &env {
            c.env(k, v);
        }
        c.stdin(Stdio::null()).output().unwrap()
    };
    // The app says it runs, then waits for the second look.
    let apprun = root.join("apprun");
    fs::write(
        &apprun,
        concat!(
            "#!/bin/sh\n",
            ": > \"$HOME/work/running\"\n",
            "n=0; while [ ! -e \"$HOME/work/go2\" ] && [ $n -lt 3000 ]; do /usr/bin/sleep 0.01; n=$((n+1)); done\n",
            ": > \"$HOME/work/ran\" && echo RAN=yes\n"
        ),
    )
    .unwrap();
    let made = sam(&[
        "dev",
        "make-fixture",
        "--name",
        "Held",
        "--apprun",
        apprun.to_str().unwrap(),
        img.to_str().unwrap(),
    ]);
    assert!(made.status.success(), "{}", text(&made));
    let added = sam(&["add", img.to_str().unwrap(), "--no-launcher", "--accept"]);
    assert!(added.status.success(), "{}", text(&added));
    let id = json(&sam(&["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    for (key, value) in [
        ("advanced.landlock", "false"),
        ("advanced.seccomp_baseline", "false"),
        ("advanced.seccomp_strict", "false"),
        ("advanced.room_service", "false"),
        ("filesystem.custom_write", work.to_str().unwrap()),
    ] {
        let set = sam(&["set", &id, key, value, "--yes"]);
        assert!(set.status.success(), "{key}: {}", text(&set));
    }
    let reviewed = sam(&["review", &id]);
    assert!(reviewed.status.success(), "{}", text(&reviewed));
    let seen_now = || -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&seen)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    let clear = || {
        for f in [
            work.join("ran"),
            work.join("running"),
            work.join("go2"),
            sync.join("ready"),
            sync.join("go"),
        ] {
            let _ = fs::remove_file(f);
        }
        fs::remove_dir_all(&seen).unwrap();
        fs::create_dir_all(&seen).unwrap();
    };

    // Without the helper, started anyway: the app runs, and SAM holds
    // neither the granted folder nor the AppImage file at either look.
    let anyway = sam(&["run", "--start-anyway", &id]);
    assert!(work.join("ran").exists(), "{}", text(&anyway));
    assert_eq!(
        seen_now(),
        ["looked-run", "looked-start"],
        "without its helper, SAM held a place open: {}",
        text(&anyway)
    );
    clear();

    // With the helper next to SAM: both places are held until the helper
    // has checked them (the control), and neither while the app runs.
    fs::copy(env!("CARGO_BIN_EXE_sam-jail-run"), bin.join("sam-jail-run")).unwrap();
    let run = sam(&["run", &id]);
    assert!(run.status.success(), "{}", text(&run));
    assert!(work.join("ran").exists(), "{}", text(&run));
    assert_eq!(
        seen_now(),
        [
            "held-start-appimage",
            "held-start-work",
            "looked-run",
            "looked-start"
        ],
        "{}",
        text(&run)
    );
}
