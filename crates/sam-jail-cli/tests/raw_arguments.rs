//! Raw Bubblewrap arguments (`advanced.extra_bwrap_args`), a setting SAM
//! no longer supports: settings that still hold them never start, whichever
//! way they got there, and the stop names the setting and the one command
//! that removes them; that command works, and `set` adds none. Through the
//! real `sam-jail` and `sam-jail-run`, with a stand-in `bwrap` that writes
//! down every call and then runs the computer's Bubblewrap, and a stand-in
//! `notify-send` that writes down every notice. Skipped when Bubblewrap
//! cannot run here.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

/// The error code of every refusal for raw Bubblewrap arguments.
const CODE: &str = "raw-arguments-removed";

/// The key of the setting.
const KEY: &str = "advanced.extra_bwrap_args";

/// What the test app says when it runs.
const RAN: &str = "the app ran";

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

/// SAM's folders under `root`, and the stand-ins in `root/tools`: a `bwrap`
/// that appends its arguments to `root/bwrap-calls` and runs the
/// computer's Bubblewrap, and a `notify-send` that appends its arguments to
/// `root/notices`.
fn setup(root: &Path) {
    for d in ["config/presets", "home", "images", "tools"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let real = sam_core::util::which("bwrap").unwrap();
    script(
        &root.join("tools/bwrap"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            root.join("bwrap-calls").display(),
            real.display()
        ),
    );
    script(
        &root.join("tools/notify-send"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
            root.join("notices").display()
        ),
    );
}

/// `program` with SAM's folders under `root`, finding the stand-ins of
/// `root/tools` first and trusting them (SAM runs a tool the user can
/// change only from the folder a test names), with `stdin` on its standard
/// input.
fn sam_at(program: &str, root: &Path, args: &[&str], stdin: &str) -> Output {
    use std::io::Write;
    let tools = root.join("tools");
    let mut c = Command::new(program);
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("SAM_TRUST_TOOLS_IN", &tools)
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    let mut child = c.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// `sam-jail` with `args`.
fn sam(root: &Path, args: &[&str]) -> Output {
    sam_at(env!("CARGO_BIN_EXE_sam-jail"), root, args, "")
}

/// `o`, which must have succeeded.
fn ok(what: &str, o: Output) -> Output {
    assert!(
        o.status.success(),
        "{what}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

/// The JSON envelope of a `--json` answer: the last line of standard output.
fn envelope(o: &Output) -> Value {
    let line = o.stdout.split(|b| *b == b'\n').rfind(|l| !l.is_empty());
    serde_json::from_slice(line.unwrap_or_default()).unwrap_or_default()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// Makes a test AppImage named `name` that says [`RAN`]: its path.
fn fixture(root: &Path, name: &str) -> PathBuf {
    let apprun = root.join("apprun");
    script(&apprun, &format!("#!/bin/sh\necho {RAN}\n"));
    let img = root
        .join("images")
        .join(format!("{name}-1.0-x86_64.AppImage"));
    ok(
        "make-fixture",
        sam(
            root,
            &[
                "dev",
                "make-fixture",
                "--name",
                name,
                "--apprun",
                apprun.to_str().unwrap(),
                img.to_str().unwrap(),
            ],
        ),
    );
    img
}

/// Makes a test AppImage named `name` that says [`RAN`] and adds it, its
/// settings confirmed: the new app's ID.
fn add(root: &Path, name: &str) -> String {
    let img = fixture(root, name);
    let img_s = img.to_str().unwrap();
    let o = ok(
        "add",
        sam(root, &["--json", "add", img_s, "--no-launcher", "--accept"]),
    );
    envelope(&o)["data"]["app"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The app's settings, as `sam-jail profile get` gives them.
fn settings(root: &Path, id: &str) -> Value {
    let o = ok("profile get", sam(root, &["--json", "profile", "get", id]));
    envelope(&o)["data"]["permissions"].clone()
}

/// A preset as SAM 0.1.0 saved it, which SAM still reads: `[preset]` and a
/// table for each group of `[permissions]`; `advanced` holds the raw
/// arguments line.
fn preset(name: &str, advanced: &str) -> String {
    format!(
        "[preset]\nname = \"{name}\"\ndescription = \"\"\nrisk = \"low\"\n\
         created_at = 1762300000\nmodified_at = 1762300000\ncompatibility_notes = \"\"\n\n\
         [permissions.network]\nmode = \"none\"\nallowed_hosts = []\nhost_ports = []\n\
         app_ports = []\n\n[permissions.display]\nwayland = true\nx11 = false\n\n\
         [permissions.advanced]\nhost_runtime = \"minimal\"\npersistent_home = true\n\
         seccomp_strict = false\nseccomp_baseline = true\nallow_userns = false\n\
         host_themes = true\nwritable_appdir = false\n{advanced}"
    )
}

/// Every way of starting the app `id` stops before anything runs, with
/// [`CODE`], naming the setting, the app and the command that removes the
/// arguments; the window's evaluation of its settings shows the same text
/// as a warning on the setting. What went wrong, one line each.
fn stops(root: &Path, case: &str, id: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let _ = fs::remove_file(root.join("bwrap-calls"));
    let _ = fs::remove_file(root.join("notices"));
    let names_it = |said: &str| {
        said.contains("Raw Bubblewrap arguments are no longer supported, and the settings of ")
            && said.contains(" still have 1 of them. SAM does not start the app with them.")
            && said.contains(&format!(
                "Remove them on the app's page, or with `sam-jail set {id} {KEY} '[]'`."
            ))
    };
    let cli = env!("CARGO_BIN_EXE_sam-jail");
    for (what, args) in [
        ("start", vec!["--json", "run", id]),
        ("sandbox check", vec!["--json", "verify", id]),
        ("command", vec!["--json", "command", id]),
    ] {
        let o = sam_at(cli, root, &args, "");
        let v = envelope(&o);
        let said = v["error"].as_str().unwrap_or_default();
        if o.status.success()
            || String::from_utf8_lossy(&o.stdout).contains(RAN)
            || v["code"] != CODE
            || !names_it(said)
        {
            failures.push(format!(
                "{case}, {what}: {:?}: {v} {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr)
            ));
        }
    }
    let menu = sam_at(
        env!("CARGO_BIN_EXE_sam-jail-run"),
        root,
        &["--app-id", id],
        "",
    );
    let seen = read(&root.join("notices"));
    if menu.status.success() || String::from_utf8_lossy(&menu.stdout).contains(RAN) {
        failures.push(format!(
            "{case}, menu start: {:?}: {}",
            menu.status.code(),
            String::from_utf8_lossy(&menu.stderr)
        ));
    }
    if !names_it(&format!("{seen}{}", String::from_utf8_lossy(&menu.stderr))) {
        failures.push(format!(
            "{case}, menu start: the stop is not named: {seen} {}",
            String::from_utf8_lossy(&menu.stderr)
        ));
    }
    // Nothing ran: no Bubblewrap call for the app (each names a folder SAM
    // keeps for it, by its ID).
    let calls = read(&root.join("bwrap-calls"));
    if calls.lines().any(|l| l.contains(id)) {
        failures.push(format!("{case}: Bubblewrap ran for the app:\n{calls}"));
    }
    // The window's evaluation of these settings.
    let o = sam_at(
        cli,
        root,
        &["--json", "evaluate", id],
        &settings(root, id).to_string(),
    );
    let warnings = envelope(&o)["data"]["warnings"].clone();
    let shown = warnings.as_array().into_iter().flatten().any(|w| {
        w["key"] == KEY && w["code"] == CODE && names_it(w["message"].as_str().unwrap_or_default())
    });
    if !shown {
        failures.push(format!("{case}: the window shows no warning: {warnings}"));
    }
    failures
}

/// Settings that still hold raw Bubblewrap arguments never start: the
/// start from the command line and from the menu, the sandbox check and
/// the generated command each stop before any Bubblewrap runs for the app,
/// with the code `raw-arguments-removed`, naming the app, the setting and
/// the command that removes them, and the window shows the same text as a
/// warning on the setting. The arguments get there through an app record
/// changed by hand (and confirmed), a whole set saved through
/// `profile set`, the same as JSON under SAM 0.1.0's name
/// `extra_backend_args`, and a hand-written preset applied to the app, once
/// under `extra_bwrap_args` and once under `extra_backend_args`. Settings
/// checked before an app is added (`verify PATH --permissions-stdin`, also
/// the window's Test there) stop the same way, under either name, and the
/// stop names the settings being checked, since there is no app and no app
/// page yet.
#[test]
fn settings_with_raw_bubblewrap_arguments_do_not_start_and_name_the_setting() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let mut failures = Vec::new();

    // An app record changed by hand, then confirmed with `review`.
    let id = add(root, "ByHand");
    let clean = settings(root, &id);
    let record = sam_core::Paths::rooted(root).app_file(&id);
    let mut v: Value = serde_json::from_str(&read(&record)).unwrap();
    v["profile"]["permissions"]["advanced"]["extra_bwrap_args"] = json!(["--unshare-net"]);
    fs::write(&record, v.to_string()).unwrap();
    let info = envelope(&ok("info", sam(root, &["--json", "info", &id])));
    let seen = info["data"]["review_fingerprint"].as_str().unwrap();
    ok("review", sam(root, &["review", &id, "--seen", seen]));
    failures.extend(stops(root, "a record changed by hand", &id));

    // A whole set saved through `profile set`.
    let id = add(root, "WholeSet");
    let mut p = settings(root, &id);
    p["advanced"]["extra_bwrap_args"] = json!(["--unshare-net"]);
    ok(
        "profile set",
        sam_at(
            env!("CARGO_BIN_EXE_sam-jail"),
            root,
            &["profile", "set", &id, "--yes"],
            &p.to_string(),
        ),
    );
    failures.extend(stops(root, "a whole set through profile set", &id));

    // A whole set as a script written for SAM 0.1.0 hands it in as JSON,
    // under the old name.
    let id = add(root, "OldJson");
    let mut p = settings(root, &id);
    p["advanced"]["extra_backend_args"] = json!(["--unshare-net"]);
    ok(
        "profile set under the old name",
        sam_at(
            env!("CARGO_BIN_EXE_sam-jail"),
            root,
            &["profile", "set", &id, "--yes"],
            &p.to_string(),
        ),
    );
    failures.extend(stops(
        root,
        "a whole set as JSON under extra_backend_args",
        &id,
    ));

    // A hand-written preset applied to the app, under each name.
    for (name, file, line) in [
        (
            "Raw today",
            "raw-today.toml",
            "extra_bwrap_args = [\"--unshare-net\"]\n",
        ),
        (
            "Raw of SAM 0.1.0",
            "raw-of-sam-0-1-0.toml",
            "extra_backend_args = [\"--unshare-net\"]\n",
        ),
    ] {
        fs::write(root.join("config/presets").join(file), preset(name, line)).unwrap();
        let id = add(root, &file.replace(['-', '.'], ""));
        ok(
            "preset apply",
            sam(root, &["preset", "apply", name, &id, "--yes"]),
        );
        failures.extend(stops(root, &format!("the preset {name}"), &id));
    }

    // Settings checked before the app is added (`verify PATH
    // --permissions-stdin`, the call the window's Test makes on the page
    // of an AppImage not yet added), under each name: the check stops
    // before any Bubblewrap runs, naming the settings being checked, never
    // an app ID or an app page, which do not exist yet.
    let img = fixture(root, "NotAdded");
    for name in ["extra_bwrap_args", "extra_backend_args"] {
        let case = format!("settings checked before adding, under {name}");
        let mut p = clean.clone();
        p["advanced"][name] = json!(["--unshare-net"]);
        let _ = fs::remove_file(root.join("bwrap-calls"));
        let o = sam_at(
            env!("CARGO_BIN_EXE_sam-jail"),
            root,
            &[
                "--json",
                "verify",
                img.to_str().unwrap(),
                "--permissions-stdin",
            ],
            &p.to_string(),
        );
        let v = envelope(&o);
        let said = v["error"].as_str().unwrap_or_default();
        if o.status.success()
            || v["code"] != CODE
            || !said.contains("the settings you are checking still have 1 of them")
            || said.contains("sam-check-preview")
            || said.contains("app's page")
        {
            failures.push(format!(
                "{case}: {:?}: {v} {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr)
            ));
        }
        // No Bubblewrap call for the check (each names the scratch folder
        // SAM checks in, `check/` in its data folder, and the scratch
        // app's ID in the folders it keeps for it).
        let calls = read(&root.join("bwrap-calls"));
        if calls
            .lines()
            .any(|l| l.contains("/check/") || l.contains("sam-check-preview"))
        {
            failures.push(format!("{case}: Bubblewrap ran:\n{calls}"));
        }
    }
    // The same check without raw arguments does call Bubblewrap, named as
    // looked for above: the look for calls sees them.
    let _ = fs::remove_file(root.join("bwrap-calls"));
    let control = sam_at(
        env!("CARGO_BIN_EXE_sam-jail"),
        root,
        &[
            "--json",
            "verify",
            img.to_str().unwrap(),
            "--permissions-stdin",
        ],
        &clean.to_string(),
    );
    let calls = read(&root.join("bwrap-calls"));
    if !calls
        .lines()
        .any(|l| l.contains("/check/") || l.contains("sam-check-preview"))
    {
        failures.push(format!(
            "the check before adding without raw arguments: no Bubblewrap call seen: {} {calls}",
            String::from_utf8_lossy(&control.stdout)
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Raw Bubblewrap arguments are removed with the one command the stop
/// names: `sam-jail set <app> advanced.extra_bwrap_args '[]'` succeeds and
/// reads the setting back as an empty list. The app page's *Remove raw
/// arguments* removes them through the call the page makes for every
/// change, `sam-jail profile change <app> --yes` with the settings before
/// and after, the list emptied and nothing else changed (the page's side:
/// `the_page_offers_removing_raw_arguments`). Each way starts from a preset
/// that put the arguments into the app's settings, so that the app stops;
/// afterwards `get` reads an empty list, the settings hold none, and the
/// app starts.
#[test]
fn raw_bubblewrap_arguments_are_removed_with_one_command() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    fs::write(
        root.join("config/presets/raw.toml"),
        preset("Raw", "extra_bwrap_args = [\"--unshare-net\"]\n"),
    )
    .unwrap();
    for (i, way) in ["the command the stop names", "the app page's change"]
        .into_iter()
        .enumerate()
    {
        let id = add(root, &format!("Removed{i}"));
        ok(
            "preset apply",
            sam(root, &["preset", "apply", "Raw", &id, "--yes"]),
        );
        let before = settings(root, &id);
        assert_eq!(
            before["advanced"]["extra_bwrap_args"],
            json!(["--unshare-net"]),
            "{way}: the preset put the arguments into the settings"
        );
        let stopped = sam(root, &["--json", "run", &id]);
        assert_eq!(
            envelope(&stopped)["code"],
            CODE,
            "{way}: the app stops before the removal: {}",
            String::from_utf8_lossy(&stopped.stdout)
        );
        if way == "the command the stop names" {
            let set = ok("set", sam(root, &["--json", "set", &id, KEY, "[]"]));
            assert_eq!(
                envelope(&set)["data"]["value"],
                json!([]),
                "{}",
                String::from_utf8_lossy(&set.stdout)
            );
        } else {
            let mut after = before.clone();
            after["advanced"]["extra_bwrap_args"] = json!([]);
            ok(
                "profile change",
                sam_at(
                    env!("CARGO_BIN_EXE_sam-jail"),
                    root,
                    &["profile", "change", &id, "--yes"],
                    &json!({"from": before, "to": after}).to_string(),
                ),
            );
        }
        let got = ok("get", sam(root, &["--json", "get", &id, KEY]));
        assert_eq!(envelope(&got)["data"], json!([]), "{way}");
        assert!(
            settings(root, &id)["advanced"]
                .get("extra_bwrap_args")
                .is_none_or(|a| a == &json!([])),
            "{way}: {}",
            settings(root, &id)
        );
        let ran = sam(root, &["run", &id]);
        assert!(
            ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains(RAN),
            "{way}: the app starts: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}

/// `set` and `group set` add no raw Bubblewrap arguments, not even with
/// `--yes`: neither through the setting itself nor through the group
/// `advanced` that holds it, also when the group's value names them as SAM
/// 0.1.0 did (`extra_backend_args`), which `set` reads as today's name.
/// Each is refused with the code `raw-arguments-removed`, and the app's
/// record stays byte for byte as it was.
#[test]
fn raw_bubblewrap_arguments_cannot_be_set() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    setup(root);
    let id = add(root, "NotSet");
    let record = sam_core::Paths::rooted(root).app_file(&id);
    let before = fs::read(&record).unwrap();
    let group = settings(root, &id)["advanced"].clone();
    let mut advanced = group.clone();
    advanced["extra_bwrap_args"] = json!(["--unshare-net"]);
    let advanced = advanced.to_string();
    let mut old_name = group;
    old_name["extra_backend_args"] = json!(["--unshare-net"]);
    let old_name = old_name.to_string();
    let mut failures = Vec::new();
    for (what, args) in [
        (
            "the setting",
            vec!["--json", "set", &id, KEY, "[\"--unshare-net\"]", "--yes"],
        ),
        (
            "the group",
            vec!["--json", "set", &id, "advanced", &advanced, "--yes"],
        ),
        (
            "the setting for several apps",
            vec![
                "--json",
                "group",
                "set",
                KEY,
                "[\"--unshare-net\"]",
                &id,
                "--yes",
            ],
        ),
        (
            "the group for several apps",
            vec![
                "--json", "group", "set", "advanced", &advanced, &id, "--yes",
            ],
        ),
        (
            "the group under SAM 0.1.0's name",
            vec!["--json", "set", &id, "advanced", &old_name, "--yes"],
        ),
        (
            "the group for several apps under SAM 0.1.0's name",
            vec![
                "--json", "group", "set", "advanced", &old_name, &id, "--yes",
            ],
        ),
    ] {
        let o = sam(root, &args);
        let v = envelope(&o);
        if o.status.success() || v["code"] != CODE {
            failures.push(format!("{what}: {:?}: {v}", o.status.code()));
        }
        if fs::read(&record).unwrap() != before {
            failures.push(format!("{what}: the record changed"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
