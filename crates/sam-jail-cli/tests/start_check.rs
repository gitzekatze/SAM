//! *Check the sandbox before each start* holds for every way of starting an
//! app: `sam-jail run` refuses a sandbox whose settings do not apply, as a
//! menu start does. Skipped when Bubblewrap cannot run here.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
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

fn json(out: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap()
}

/// Runs SAM's command line from `root/bin` with its own folders and home.
fn sam(root: &Path, args: &[&str]) -> Output {
    sam_with(root, args, "")
}

/// [`sam`] with `stdin` on its standard input.
fn sam_with(root: &Path, args: &[&str], stdin: &str) -> Output {
    use std::io::Write;
    let mut c = Command::new(root.join("bin/sam-jail"))
        .args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

/// [`sam`] with the stand-in Bubblewrap in the folder `tools`
/// ([`stand_in_bwrap`]) first on `PATH`, which SAM may run from there
/// (`SAM_TRUST_TOOLS_IN`).
fn sam_with_stand_in(root: &Path, tools: &Path, args: &[&str]) -> Output {
    Command::new(root.join("bin/sam-jail"))
        .args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("SAM_TRUST_TOOLS_IN", tools)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Writes the stand-in Bubblewrap (`tests/stand-in-bwrap.sh`) as `bwrap`
/// into the folder `tools`: it runs the real Bubblewrap `real`, and plants
/// `words` into the start of an app and into the sandbox check, right
/// before the read-only remounts that end SAM's options. Returns the
/// marker file it writes when it plants them; there is none yet.
fn stand_in_bwrap(tools: &Path, real: &Path, words: &[String]) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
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
    let bwrap = tools.join("bwrap");
    fs::write(&bwrap, text).unwrap();
    fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(&marker);
    marker
}

#[test]
fn sam_jail_run_refuses_a_sandbox_whose_settings_do_not_apply() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["bin", "run", "config", "home/Documents"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), root.join("bin/sam-jail")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sam-jail-run"),
        root.join("bin/sam-jail-run"),
    )
    .unwrap();
    fs::write(
        root.join("config/config.toml"),
        "[security]\ncheck_before_launch = true\n",
    )
    .unwrap();
    let img = root.join("Quick-1.0-x86_64.AppImage");
    let img_s = img.to_str().unwrap();
    assert!(
        sam(root, &["dev", "make-fixture", "--name", "Quick", img_s])
            .status
            .success()
    );
    assert!(sam(root, &["add", img_s, "--no-launcher", "--accept"])
        .status
        .success());
    let id = json(&sam(root, &["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Documents is "No access".
    let docs = root.join("home/Documents").display().to_string();
    let leak = serde_json::json!(["--ro-bind", docs, docs]).to_string();
    // Raw arguments are no longer supported: `set` refuses them, never
    // applying them silently (audit D-M9: applied silently).
    let refused = sam(
        root,
        &["--json", "set", &id, "advanced.extra_bwrap_args", &leak],
    );
    assert!(!refused.status.success());
    assert_eq!(
        json(&refused)["code"],
        "raw-arguments-removed",
        "{}",
        String::from_utf8_lossy(&refused.stdout)
    );
    // The stand-in Bubblewrap mounts Documents in the sandbox all the same.
    let tools = root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let real = sam_core::util::which("bwrap").unwrap();
    let marker = stand_in_bwrap(&tools, &real, &["--ro-bind".into(), docs.clone(), docs]);
    let run = sam_with_stand_in(root, &tools, &["run", &id]);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(
        marker.exists(),
        "the stand-in Bubblewrap planted its words into the check: {err}"
    );
    assert!(!run.status.success(), "the start stops: {err}");
    assert!(err.contains("sandbox check failed"), "and says why: {err}");
    assert!(err.contains("Documents"), "naming the setting: {err}");
}

/// An app added on the command line without `--accept` has settings nobody
/// has confirmed: SAM chose them partly from what the app says about itself
/// (its name and description pick its category, and with it the network).
/// `sam-jail run` refuses it until `review` (audit U-M11). The refusal
/// comes before any sandbox is built, so it needs no Bubblewrap.
#[test]
fn an_app_nobody_has_confirmed_does_not_start() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["bin", "run", "config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), root.join("bin/sam-jail")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sam-jail-run"),
        root.join("bin/sam-jail-run"),
    )
    .unwrap();
    let img = root.join("Quick-1.0-x86_64.AppImage");
    let img_s = img.to_str().unwrap();
    assert!(
        sam(root, &["dev", "make-fixture", "--name", "Quick", img_s])
            .status
            .success()
    );
    assert!(sam(root, &["add", img_s, "--no-launcher"]).status.success());
    let id = json(&sam(root, &["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // One switch changed, alone, from the window (`profile change`), for
    // a group of apps or undone, confirms nothing about the others, and
    // neither does putting back what SAM chose (review F5: any change
    // marked the app reviewed).
    let loaded = json(&sam(root, &["--json", "get", &id]))["data"].clone();
    let mut edited = loaded.clone();
    edited["devices"]["gamepads"] = true.into();
    let window = serde_json::json!({"from": loaded, "to": edited}).to_string();
    let group = sam(
        root,
        &["--json", "group", "set", "audio.enabled", "false", &id],
    );
    assert!(
        group.status.success(),
        "{}",
        String::from_utf8_lossy(&group.stderr)
    );
    let undo = json(&group)["data"]["undo"].to_string();
    let changes: [(&[&str], &str); 5] = [
        (&["set", &id, "devices.gpu", "true"], ""),
        (&["profile", "change", &id], &window),
        (&["group", "restore"], &undo),
        (&["profile", "reset", &id], ""),
        (&["group", "set", "audio.enabled", "false", &id], ""),
    ];
    for (change, stdin) in changes {
        let o = sam_with(root, change, stdin);
        assert!(
            o.status.success(),
            "{change:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let run = sam(root, &["run", &id]);
        let err = String::from_utf8_lossy(&run.stderr);
        assert!(!run.status.success(), "{change:?}: the start stops: {err}");
        assert!(
            err.contains("have not been confirmed"),
            "{change:?}: and says why: {err}"
        );
        assert!(err.contains("sam-jail review"), "and what to do: {err}");
    }
    assert!(sam(root, &["review", &id]).status.success());
    let again = sam(root, &["run", &id]);
    let err = String::from_utf8_lossy(&again.stderr);
    assert!(
        !err.contains("have not been confirmed"),
        "confirmed once, it is no longer refused for this: {err}"
    );
}

/// A start from the menu or the window (`sam-jail-run`) and from
/// `sam-jail run` is refused at once, saying why, while the app's sandbox
/// is being changed (review L2: a start that met "unpack again" ran the
/// new content without its "look at it first" mark). The refusal comes
/// before any sandbox is built, so it needs no Bubblewrap.
#[test]
fn no_start_while_the_sandbox_is_being_changed() {
    use std::os::fd::AsRawFd;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["bin", "run", "config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), root.join("bin/sam-jail")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_sam-jail-run"),
        root.join("bin/sam-jail-run"),
    )
    .unwrap();
    let img = root.join("Quick-1.0-x86_64.AppImage");
    let img_s = img.to_str().unwrap();
    assert!(
        sam(root, &["dev", "make-fixture", "--name", "Quick", img_s])
            .status
            .success()
    );
    assert!(sam(root, &["add", img_s, "--no-launcher", "--accept"])
        .status
        .success());
    let id = json(&sam(root, &["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // A change of the sandbox holds the app's lock, beside the apps'
    // runtime folders ($XDG_RUNTIME_DIR/sam).
    fs::create_dir_all(root.join("run/sam")).unwrap();
    let lock = fs::File::create(root.join("run/sam").join(format!(".{id}.lock"))).unwrap();
    // SAFETY: `lock` is an open file; flock only takes its descriptor.
    let taken = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(taken, 0);
    let menu = root.join("bin/sam-jail-run");
    let menu = menu.to_str().unwrap();
    for (name, args) in [
        (
            "sam-jail run",
            vec![
                root.join("bin/sam-jail").display().to_string(),
                "run".into(),
                id.clone(),
            ],
        ),
        (
            "sam-jail-run",
            vec![menu.to_string(), "--app-id".into(), id.clone()],
        ),
    ] {
        let t = std::time::Instant::now();
        let out = Command::new(&args[0])
            .args(&args[1..])
            .env("SAM_CONFIG_DIR", root.join("config"))
            .env("SAM_DATA_DIR", root.join("data"))
            .env("SAM_APPLICATIONS_DIR", root.join("applications"))
            .env("HOME", root.join("home"))
            .env("XDG_CONFIG_HOME", root.join("home/.config"))
            .env("XDG_DATA_HOME", root.join("home/.local/share"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("LC_ALL", "C")
            .env_remove("LANGUAGE")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{name}: the start stops: {err}");
        assert!(
            err.contains("is being changed"),
            "{name}: and says why: {err}"
        );
        // From the menu and the window: with its own code, which SAM's
        // window answers as such, without a repair offer.
        if name == "sam-jail-run" {
            assert_eq!(
                out.status.code(),
                Some(sam_core::error::EXIT_APP_BEING_CHANGED),
                "{name}: {err}"
            );
        }
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{name}: at once, not after {:?}",
            t.elapsed()
        );
    }
    drop(lock);
}

/// `sam-jail info` names the review fingerprint of what it shows, and
/// `sam-jail review --seen` confirms only that: settings changed again
/// after it was shown are not confirmed, and the app stays blocked
/// (review L4: a review from an out-of-date page confirmed them unseen).
#[test]
fn a_review_confirms_only_what_was_shown() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["run", "config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    // SAM's command line as built, not a copy: a copy run right after it
    // was written can meet "Text file busy" while other tests here fork.
    let sam = |root: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sam-jail"))
            .args(args)
            .env("SAM_CONFIG_DIR", root.join("config"))
            .env("SAM_DATA_DIR", root.join("data"))
            .env("SAM_APPLICATIONS_DIR", root.join("applications"))
            .env("HOME", root.join("home"))
            .env("XDG_CONFIG_HOME", root.join("home/.config"))
            .env("XDG_DATA_HOME", root.join("home/.local/share"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("LC_ALL", "C")
            .env_remove("LANGUAGE")
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let img = root.join("Quick-1.0-x86_64.AppImage");
    let img_s = img.to_str().unwrap();
    assert!(
        sam(root, &["dev", "make-fixture", "--name", "Quick", img_s])
            .status
            .success()
    );
    assert!(sam(root, &["add", img_s, "--no-launcher", "--accept"])
        .status
        .success());
    let id = json(&sam(root, &["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let record = root.join("data/apps").join(format!("{id}.json"));
    let change = |key: &str| {
        let mut v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&record).unwrap()).unwrap();
        v["profile"]["permissions"]["devices"][key] = true.into();
        fs::write(&record, v.to_string()).unwrap();
    };
    let info = |root: &Path| json(&sam(root, &["--json", "info", &id]))["data"].clone();
    // Changed outside SAM, and shown.
    change("gamepads");
    let shown = info(root)["review_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(shown.len(), 64, "{shown}");
    // The test of the shipped AppImage (tests/shipped/in-container.sh)
    // reads it without a JSON parser, as this exact text.
    let raw = String::from_utf8_lossy(&sam(root, &["--json", "info", &id]).stdout).into_owned();
    assert!(
        raw.contains(&format!("\"review_fingerprint\":\"{shown}\"")),
        "{raw}"
    );
    // Changed again after it was shown.
    change("usb");
    let late = sam(root, &["review", &id, "--seen", &shown]);
    let err = String::from_utf8_lossy(&late.stderr);
    assert!(!late.status.success(), "not confirmed: {err}");
    assert!(
        err.contains("changed since this page showed it"),
        "and says why: {err}"
    );
    assert_eq!(
        info(root)["entry"]["changed_outside"],
        true,
        "still blocked"
    );
    // What is there now, shown and confirmed.
    let now = info(root)["review_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(now, shown);
    let ok = sam(root, &["review", &id, "--seen", &now]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(info(root)["entry"]
        .get("changed_outside")
        .is_none_or(|v| v == false));
}
