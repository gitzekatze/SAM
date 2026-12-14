//! A start from the menu (`sam-jail-run`) has no terminal: when SAM refuses
//! or fails to start the app, or the app stops right after starting, the
//! person hears it through a notification, with a "Show the fix" button
//! that opens SAM at the app's repair page; and the files from the menu
//! reach the app. A stand-in `notify-send` writes down every notice (and
//! answers that the button was clicked), a stand-in SAM window writes down
//! how it was opened. Standard error is a pipe, as from the menu. The
//! starts that need a sandbox are skipped where Bubblewrap cannot run.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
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

fn script(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// SAM's folders under `root`, and the stand-ins in `root/tools`: a
/// `notify-send` that appends its arguments to `root/notices` and answers
/// "open" (the button was clicked), and a SAM window that appends its
/// arguments to `root/window`.
fn setup(root: &Path) {
    for d in ["config", "home", "images", "tools"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    script(
        &root.join("tools/notify-send"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\necho open\n",
            root.join("notices").display()
        ),
    );
    script(
        &root.join("tools/sam-window"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
            root.join("window").display()
        ),
    );
}

fn isolated(program: &str, root: &Path) -> Command {
    let mut c = Command::new(program);
    c.env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env_remove("APPIMAGE")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

fn sam(root: &Path, args: &[&str]) -> Output {
    let o = isolated(env!("CARGO_BIN_EXE_sam-jail"), root)
        .args(args)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "sam-jail {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

/// `sam-jail-run` as the menu starts it, finding the stand-ins first (and
/// trusting them: SAM runs a tool the user can change only from the folder
/// a test names). With `window`, SAM runs from that AppImage file: its
/// runtime sets `$APPIMAGE` and `$APPDIR`, the folder the program lies in.
fn menu_start(root: &Path, args: &[&OsStr], window: Option<&Path>) -> Output {
    let tools = root.join("tools");
    let program = env!("CARGO_BIN_EXE_sam-jail-run");
    let mut c = isolated(program, root);
    c.args(args)
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("SAM_TRUST_TOOLS_IN", &tools)
        .env_remove("APPDIR");
    if let Some(w) = window {
        c.env("APPIMAGE", w)
            .env("APPDIR", Path::new(program).parent().unwrap());
    }
    c.output().unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Writes the stand-in Bubblewrap (`tests/stand-in-bwrap.sh`) as `bwrap`
/// into the folder `tools`: it runs the real Bubblewrap `real`, and plants
/// `words` into the start of an app and into the sandbox check, right
/// before the read-only remounts that end SAM's options. Returns the
/// marker file it writes when it plants them; there is none yet.
fn stand_in_bwrap(tools: &Path, real: &Path, words: &[String]) -> std::path::PathBuf {
    assert!(
        words.iter().all(|w| !w.is_empty() && !w.contains('\n')),
        "the stand-in plants whole lines: {words:?}"
    );
    let quoted = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let marker = tools.join("planted");
    let mut text = STAND_IN_BWRAP.to_string();
    for (name, value) in [
        ("real_bwrap", real.display().to_string()),
        ("marker", marker.display().to_string()),
        ("planted", words.join("\n")),
    ] {
        let empty = format!("\n{name}=''\n");
        assert!(text.contains(&empty), "the stand-in has its setting {name}");
        text = text.replacen(&empty, &format!("\n{name}={}\n", quoted(&value)), 1);
    }
    script(&tools.join("bwrap"), &text);
    let _ = fs::remove_file(&marker);
    marker
}

/// What `path` holds once it contains `needle`. The button is waited for
/// in a process of its own that outlives the start, so its notice and the
/// window come a moment later; fails after a minute without it.
fn wait_for(path: &Path, needle: &str) -> String {
    let start = std::time::Instant::now();
    loop {
        let text = read(path);
        if text.contains(needle) {
            return text;
        }
        if start.elapsed() > std::time::Duration::from_secs(60) {
            panic!("{} never held {needle:?}: {text:?}", path.display());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Makes and adds a confirmed app with this start script; returns its id.
fn add(root: &Path, name: &str, apprun: &str) -> String {
    let s = root.join("apprun");
    script(&s, apprun);
    let img = root
        .join("images")
        .join(format!("{name}-1.0-x86_64.AppImage"));
    let (img_s, s_s) = (img.to_str().unwrap(), s.to_str().unwrap());
    sam(
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            name,
            "--apprun",
            s_s,
            img_s,
        ],
    );
    let o = sam(root, &["--json", "add", img_s, "--no-launcher", "--accept"]);
    let v: serde_json::Value = serde_json::from_slice(
        o.stdout
            .split(|b| *b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap(),
    )
    .unwrap();
    v["data"]["app"]["id"].as_str().unwrap().to_string()
}

/// A start SAM refuses before any sandbox is built (an app it does not
/// know, a file name that is not text) is told in a notice, naming what
/// went wrong; the start still ends with an error. An app SAM does not know
/// has nothing to repair in SAM's window, so that notice does not send the
/// person there; any other refusal does, in a sentence of its own.
#[test]
fn a_refused_menu_start_is_told_in_a_notice() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let run = menu_start(
        root,
        &[OsStr::new("--app-id"), OsStr::new("no-such-app")],
        None,
    );
    assert_eq!(run.status.code(), Some(1));
    let seen = read(&root.join("notices"));
    assert!(
        seen.contains("SAM could not start the app")
            && seen.contains("no-such-app")
            && !seen.contains("Open SAM to repair it."),
        "the notice names the app: {seen:?}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    fs::remove_file(root.join("notices")).unwrap();
    let odd = OsStr::from_bytes(b"/home/j\xffo.txt");
    let run = menu_start(root, &[OsStr::new("--app-id"), OsStr::new("x"), odd], None);
    assert_eq!(run.status.code(), Some(1));
    let seen = read(&root.join("notices"));
    assert!(
        seen.contains("SAM could not start the app") && seen.contains("not valid text"),
        "the notice says why: {seen:?}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    // Any other refusal (here: settings SAM cannot read) sends the person
    // to SAM to repair it. The refusal ends with its function, "(SAM
    // function 19)"; the notice's own sentence starts after a full stop,
    // never run into it: a notice shows no line breaks.
    fs::remove_file(root.join("notices")).unwrap();
    fs::create_dir(root.join("config/config.toml")).unwrap();
    let run = menu_start(root, &[OsStr::new("--app-id"), OsStr::new("x")], None);
    assert_eq!(run.status.code(), Some(1));
    let seen = read(&root.join("notices"));
    assert!(
        seen.contains("SAM could not start the app")
            && seen.contains("(SAM function 19). Open SAM to repair it."),
        "the notice sends the person to SAM: {seen:?}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// An app that fails right after it started gets a notice saying so, and
/// its button opens SAM's window at that app's repair page.
#[test]
fn a_quick_failure_gets_a_notice_with_the_fix_button() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let id = add(root, "Crash", "#!/bin/sh\nexit 1\n");
    let window = root.join("tools/sam-window");
    let run = menu_start(
        root,
        &[OsStr::new("--app-id"), OsStr::new(&id)],
        Some(&window),
    );
    let err = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(1), "{err}");
    let seen = wait_for(&root.join("notices"), "stopped right after starting");
    assert!(seen.contains("Crash"), "{seen:?}");
    let opened = wait_for(&root.join("window"), "--page app-repair");
    assert_eq!(
        opened.trim(),
        format!("--page app-repair --app {id}"),
        "the button opens this app's repair page"
    );
}

/// A start the sandbox check refuses (a setting that does not apply) gets
/// the notice that says where to look: the app's Test.
#[test]
fn a_menu_start_the_sandbox_check_refuses_points_to_test() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    fs::create_dir_all(root.join("home/Documents")).unwrap();
    fs::write(
        root.join("config/config.toml"),
        "[security]\ncheck_before_launch = true\n",
    )
    .unwrap();
    let id = add(root, "Quick", "#!/bin/sh\nexit 0\n");
    // Documents is "No access", but the stand-in Bubblewrap mounts it in
    // the sandbox.
    let docs = root.join("home/Documents").display().to_string();
    let real = sam_core::util::which("bwrap").unwrap();
    let marker = stand_in_bwrap(
        &root.join("tools"),
        &real,
        &["--ro-bind".into(), docs.clone(), docs],
    );
    let run = menu_start(root, &[OsStr::new("--app-id"), OsStr::new(&id)], None);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(
        marker.exists(),
        "the stand-in Bubblewrap planted its words into the check: {err}"
    );
    assert_eq!(run.status.code(), Some(1), "the start stops: {err}");
    let seen = read(&root.join("notices"));
    assert!(
        seen.contains("Quick was not started") && seen.contains(". Open SAM → Quick → Test."),
        "the notice points to Test: {seen:?}\n{err}"
    );
}

/// With *Check the sandbox before each start* on and the check due, a link
/// the app planted in the home SAM keeps for it (`~/.local`, leading out
/// through `/oldroot`, where the computer's root lies while Bubblewrap
/// sets up) is met by the check first, in the preparation it shares with
/// the start, and the start ends as it ends without the check: the menu's
/// launcher with SAM's ending for a stopped try (76), its notice with the
/// stop's own text, which names the link and never points to Test, the
/// command line with its code `place-changed`, and the app's record keeps
/// its last start that ran and holds the try beside it, with the link as
/// the app's own link and the stop's own text, which the window shows.
/// Never a failed check, which offers a repair and keeps no try. The try's
/// log shows that the check ran; nothing appears where the link leads, and
/// the link stays as it is. Control: with the folder itself back in its
/// place, the next menu start passes the check and the app runs.
#[test]
fn a_link_planted_in_the_private_home_that_the_check_meets_first_ends_the_start_as_a_stopped_try() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let root = root.as_path();
    setup(root);
    let id = add(root, "Planted", "#!/bin/sh\necho the app ran\n");
    // The home SAM keeps for the app, shown as its home.
    for (key, value) in [
        ("filesystem.home", "false"),
        ("advanced.persistent_home", "true"),
    ] {
        sam(root, &["set", &id, key, value, "--yes"]);
    }
    let start = || menu_start(root, &[OsStr::new("--app-id"), OsStr::new(&id)], None);
    // The JSON envelope: the last line of standard output.
    let envelope = |o: &Output| {
        let line = o.stdout.split(|b| *b == b'\n').rfind(|l| !l.is_empty());
        serde_json::from_slice::<serde_json::Value>(line.unwrap_or_default()).unwrap_or_default()
    };
    let entry = || envelope(&sam(root, &["--json", "info", &id]))["data"]["entry"].clone();

    // The last start that ran, without the check.
    let ran = start();
    assert!(
        ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("the app ran"),
        "control: the app did not run: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let before = entry();
    assert_eq!(before["last_launch"]["success"], true, "{before}");
    // The app's link, where the start made `~/.local` in its home.
    let local = root.join("data/homes").join(&id).join(".local");
    assert!(
        local.is_dir(),
        "control: the start made {}",
        local.display()
    );
    fs::remove_dir_all(&local).unwrap();
    let outside = root.join("outside");
    fs::create_dir(&outside).unwrap();
    let through = Path::new("/oldroot").join(outside.strip_prefix("/").unwrap());
    std::os::unix::fs::symlink(&through, &local).unwrap();
    // The check on, and due: no check has passed for this app yet.
    fs::write(
        root.join("config/config.toml"),
        "[security]\ncheck_before_launch = true\n",
    )
    .unwrap();
    let link = local.to_str().unwrap();

    let mut failures = Vec::new();
    let menu = start();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&menu.stdout),
        String::from_utf8_lossy(&menu.stderr)
    );
    if menu.status.code() != Some(sam_core::error::EXIT_PLACE_CHANGED)
        || said.contains("the app ran")
        || !said.contains(link)
        || !said.contains("is a link")
    {
        failures.push(format!("menu: {:?}: {said}", menu.status.code()));
    }
    let seen = read(&root.join("notices"));
    // The notice names the link by its path.
    if !seen.contains(link)
        || !seen.contains("is a link")
        || seen.contains("→ Test")
        || seen.contains("was not started")
    {
        failures.push(format!("the menu's notice: {seen:?}"));
    }
    let cli = isolated(env!("CARGO_BIN_EXE_sam-jail"), root)
        .args(["--json", "run", &id])
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    let answer = envelope(&cli);
    if answer["code"] != "place-changed" {
        failures.push(format!(
            "command line: {answer}: {}",
            String::from_utf8_lossy(&cli.stderr)
        ));
    }
    let after = entry();
    let tried = &after["stopped_try"];
    let summary = tried["summary"].as_str().unwrap_or_default();
    if after["last_launch"] != before["last_launch"]
        || after["last_error"] != before["last_error"]
        || tried["place"] != link
        || tried["own_link"] != link
        || tried.get("program_name").is_some()
        || !summary.contains(link)
        || !summary.contains("is a link")
    {
        failures.push(format!("the app's record: {after}"));
    }
    // The try's log shows that the check ran before the start: without
    // the check, the start's own stop would end the same way.
    let log = tried["log_file"]
        .as_str()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    if !log.contains("# the sandbox check before the start") {
        failures.push(format!("the stopped try's log: {log:?}"));
    }
    assert_eq!(
        fs::read_link(&local).ok(),
        Some(through),
        "the link changed"
    );
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "something appeared where the link leads"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // The control: the folder itself in its place.
    fs::remove_file(&local).unwrap();
    fs::create_dir(&local).unwrap();
    let again = start();
    assert!(
        again.status.success() && String::from_utf8_lossy(&again.stdout).contains("the app ran"),
        "control: the app did not run through the check: {}",
        String::from_utf8_lossy(&again.stderr)
    );
}

/// The files from the menu reach the app, without the `--` that may
/// separate them from the id.
#[test]
fn the_files_from_the_menu_reach_the_app() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let id = add(root, "Echo", "#!/bin/sh\necho \"ARGS:$*\"\n");
    for given in [
        vec!["--app-id", &id, "hello", "two words"],
        vec![&id, "--", "hello", "two words"],
    ] {
        let given: Vec<&OsStr> = given.iter().map(OsStr::new).collect();
        let run = menu_start(root, &given, None);
        let out = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && out.lines().any(|l| l == "ARGS:hello two words"),
            "{given:?}: {out}\n{}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
