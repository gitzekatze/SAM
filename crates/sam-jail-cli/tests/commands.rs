//! What the commands of the real `sam-jail` binary answer, on the terminal
//! and in JSON, about the apps they work on: whether an AppImage has a
//! sandbox, which menu entries start it outside it, which apps a filter
//! finds, what a change or a hint turns on. Each test here was missing
//! (mutation run 2026-11-23: these answers could be turned around without
//! any test noticing). Nothing here starts an app but the one start that
//! shows what the command preview leaves alone; adding one unpacks it in a
//! sandbox, as in the other command-line tests.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

/// SAM's folders, the home and the menu folders of one test, all in a
/// temporary folder: nothing of the computer's own (the menu entries in
/// /usr/share, the person's desktop session) gets in.
struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        let e = Env {
            tmp: tempfile::tempdir().unwrap(),
        };
        for d in ["config", "home", "apps"] {
            fs::create_dir_all(e.root().join(d)).unwrap();
        }
        e
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        self.run_with(args, stdin, |_| {})
    }

    /// [`Env::run`] with the command changed by `more` first (more
    /// variables, a different PATH).
    fn run_with(
        &self,
        args: &[&str],
        stdin: Option<&str>,
        more: impl FnOnce(&mut Command),
    ) -> Output {
        self.run_program(Path::new(env!("CARGO_BIN_EXE_sam-jail")), args, stdin, more)
    }

    /// [`Env::run_with`] with the program `program` (a copy of `sam-jail`
    /// elsewhere).
    fn run_program(
        &self,
        program: &Path,
        args: &[&str],
        stdin: Option<&str>,
        more: impl FnOnce(&mut Command),
    ) -> Output {
        let r = self.root();
        let mut cmd = Command::new(program);
        more(&mut cmd);
        cmd.args(args)
            .env("SAM_CONFIG_DIR", r.join("config"))
            .env("SAM_DATA_DIR", r.join("data"))
            .env("SAM_APPLICATIONS_DIR", r.join("applications"))
            .env("HOME", r.join("home"))
            .env("XDG_CONFIG_HOME", r.join("home/.config"))
            .env("XDG_DATA_HOME", r.join("home/.local/share"))
            .env("XDG_DATA_DIRS", r.join("system"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // No desktop session of the person, English messages.
        sam_runner::testenv::isolate_command(&mut cmd, &r.join("sam"));
        let mut c = cmd.spawn().unwrap();
        {
            use std::io::Write;
            let mut input = c.stdin.take().unwrap();
            if let Some(s) = stdin {
                input.write_all(s.as_bytes()).unwrap();
            }
        }
        c.wait_with_output().unwrap()
    }

    /// The `data` of a `--json` answer that must succeed.
    fn json(&self, args: &[&str], stdin: Option<&str>) -> Value {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let o = self.run(&a, stdin);
        assert!(
            o.status.success(),
            "{args:?}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        v["data"].clone()
    }

    /// What a command that must succeed prints on the terminal.
    fn text(&self, args: &[&str]) -> String {
        let o = self.run(args, None);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    /// The error of a `--json` command that must fail.
    fn refused(&self, args: &[&str], stdin: Option<&str>) -> String {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let o = self.run(&a, stdin);
        assert!(!o.status.success(), "{args:?} must fail");
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["ok"], false, "{v}");
        v["error"].as_str().unwrap().to_string()
    }

    /// A test AppImage named `name` in `dir`, with these menu categories.
    fn fixture(&self, dir: &str, name: &str, categories: &str) -> PathBuf {
        let d = self.root().join(dir);
        fs::create_dir_all(&d).unwrap();
        let img = d.join(format!("{name}.AppImage"));
        self.json(
            &[
                "dev",
                "make-fixture",
                "--name",
                name,
                "--categories",
                categories,
                img.to_str().unwrap(),
            ],
            None,
        );
        img
    }

    /// Adds an AppImage (confirmed with `accept`); its id.
    fn add(&self, img: &Path, accept: bool) -> String {
        let mut args = vec!["add", img.to_str().unwrap(), "--no-launcher"];
        if accept {
            args.push("--accept");
        }
        self.json(&args, None)["entry"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Changes an app's record as SAM would save it (with its checksum),
    /// for what a test cannot otherwise arrange quickly: the time it was
    /// added or last started, its description.
    fn edit_record(&self, id: &str, change: impl FnOnce(&mut sam_core::AppEntry)) {
        let file = self.root().join(format!("data/apps/{id}.json"));
        let mut e: sam_core::AppEntry =
            serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        change(&mut e);
        e.integrity = Some(sam_storage::integrity_of(&e).unwrap());
        fs::write(&file, serde_json::to_string_pretty(&e).unwrap()).unwrap();
    }

    /// The ids of `list` with these filters, in order.
    fn list(&self, filters: &[&str]) -> Vec<String> {
        let mut args = vec!["list"];
        args.extend_from_slice(filters);
        self.json(&args, None)
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap().to_string())
            .collect()
    }
}

/// The line of `text` about the file `name`.
fn line_of<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find(|l| l.contains(name))
        .unwrap_or_else(|| panic!("no line about {name} in\n{text}"))
}

/// `scan` and `discover` on the terminal say of each AppImage whether it
/// has a sandbox (and which), is a moved copy of a sandboxed one, or has
/// none: a sandboxed app is never shown as new or unprotected, a new one
/// never as sandboxed.
#[test]
fn scan_and_discover_say_which_appimages_have_a_sandbox() {
    let e = Env::new();
    let kept = e.fixture("apps", "Kept", "Utility;");
    let kept_id = e.add(&kept, true);
    let moved = e.fixture("apps", "Moved", "Utility;");
    let moved_id = e.add(&moved, true);
    let fresh = e.fixture("apps", "Fresh", "Utility;");
    // The sandboxed file moves elsewhere: the same content in another place.
    fs::create_dir_all(e.root().join("elsewhere")).unwrap();
    fs::rename(&moved, e.root().join("elsewhere/Moved.AppImage")).unwrap();
    let (apps, elsewhere) = (e.root().join("apps"), e.root().join("elsewhere"));

    let scan = e.text(&["scan", apps.to_str().unwrap(), elsewhere.to_str().unwrap()]);
    let l = line_of(&scan, "Kept.AppImage");
    assert!(l.contains(&format!("registered as {kept_id}")), "{l}");
    let l = line_of(&scan, "Moved.AppImage");
    assert!(l.contains(&format!("moved copy of {moved_id}")), "{l}");
    let l = line_of(&scan, "Fresh.AppImage");
    assert!(l.contains("new") && !l.contains("registered"), "{l}");
    assert!(fresh.exists());

    fs::write(
        e.root().join("config/config.toml"),
        format!(
            "[general]\nscan_directories = [\"{}\", \"{}\"]\n",
            apps.display(),
            elsewhere.display()
        ),
    )
    .unwrap();
    let found = e.text(&["discover"]);
    let l = line_of(&found, "Kept.AppImage");
    assert!(l.contains(&format!("sandboxed ({kept_id})")), "{l}");
    assert!(!l.contains("not sandboxed"), "{l}");
    let l = line_of(&found, "Moved.AppImage");
    assert!(l.contains(&format!("moved copy of {moved_id}")), "{l}");
    let l = line_of(&found, "Fresh.AppImage");
    assert!(l.contains("not sandboxed"), "{l}");
}

/// `hints APP --apply ID` applies exactly the hint asked for: "files"
/// grants Downloads and leaves the network off, although the game is also
/// offered the network; an id that is not offered changes nothing.
#[test]
fn a_hint_applies_only_what_was_asked_for() {
    let e = Env::new();
    let game = e.fixture("apps", "Game", "Game;");
    let id = e.add(&game, true);
    let offered: Vec<String> = e.json(&["hints", &id], None)["hints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        offered.contains(&"network".to_string()) && offered.contains(&"files".to_string()),
        "a game without network or folders is offered both: {offered:?}"
    );
    let before = e.json(&["get", &id], None);
    let err = e.refused(&["hints", &id, "--apply", "nothing-like-it"], None);
    assert!(err.contains("no hint"), "{err}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    e.json(&["hints", &id, "--apply", "files"], None);
    assert_eq!(e.json(&["get", &id, "filesystem.downloads"], None), "rw");
    assert_eq!(
        e.json(&["get", &id, "network.mode"], None),
        "none",
        "the network stays off"
    );
}

/// `hints APP --apply ID` applies a hint rated Think twice or Dangerous
/// only with --yes, as `set` does: without it the network hint is refused
/// with `hint-needs-yes`, names the hint and changes nothing; with it the
/// network is on. A Medium hint ("files") needs no --yes (owner decision
/// 13 of 2026-11-23: one command gave the app the network unasked).
#[test]
fn a_risky_hint_is_applied_only_with_yes() {
    let e = Env::new();
    let game = e.fixture("apps", "Racer", "Game;");
    let id = e.add(&game, true);
    let network = e.json(&["hints", &id], None)["hints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "network")
        .cloned()
        .expect("a game without network is offered it");
    assert!(
        network["risk"] == "high" || network["risk"] == "dangerous",
        "{network}"
    );
    let before = e.json(&["get", &id], None);
    let o = e.run(&["--json", "hints", &id, "--apply", "network"], None);
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "hint-needs-yes", "{v}");
    let msg = v["error"].as_str().unwrap();
    assert!(
        msg.contains(network["title"].as_str().unwrap()) && msg.contains("--yes"),
        "{msg}"
    );
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    e.json(&["hints", &id, "--apply", "files"], None);
    assert_eq!(e.json(&["get", &id, "filesystem.downloads"], None), "rw");
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "none");

    e.json(&["hints", &id, "--apply", "network", "--yes"], None);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "full");
}

/// A risky first-run hint needs --yes through `repair --apply` as well:
/// `repair APP --apply network` found the hint and applied it unasked
/// (review of owner decision 13 of 2026-11-23). Without --yes it is
/// refused with `hint-needs-yes` and nothing changes; with it the network
/// is on.
#[test]
fn a_risky_hint_needs_yes_through_repair_too() {
    let e = Env::new();
    let game = e.fixture("apps", "Kart", "Game;");
    let id = e.add(&game, true);
    let before = e.json(&["get", &id], None);
    let o = e.run(&["--json", "repair", &id, "--apply", "network"], None);
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "hint-needs-yes", "{v}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    e.json(&["repair", &id, "--apply", "network", "--yes"], None);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "full");
}

/// A step the app's own output raised stays the app's request when SAM
/// has a first-run hint of the same name. The hint was found first,
/// without the mark (independent review of 2026-11-27):
/// - `gpu` (Some access): the app printed a graphics error, and `repair
///   --next` turned on the GPU with no --yes at all;
/// - `network` (Think twice): `repair --next` asked for SAM's hint
///   (`hint-needs-yes`) instead, and a script that confirms SAM's own
///   hints granted the network on the app's word.
///
/// Now `repair --next` and `repair --apply ID` refuse both with
/// `repair-needs-yes`, as any step from the app's output, and nothing
/// changes; with --yes they apply.
#[test]
fn a_step_the_apps_output_raised_stays_its_request_under_a_hints_name() {
    use sam_core::model::{FixAction, LaunchRecord, Suggestion};
    use sam_core::risk::RiskLevel;
    let e = Env::new();
    for (name, step, key, value, risk) in [
        ("Glider", "gpu", "devices.gpu", "true", RiskLevel::Medium),
        ("Rover", "network", "network.mode", "full", RiskLevel::High),
    ] {
        let id = e.add(&e.fixture("apps", name, "Game;"), true);
        e.edit_record(&id, |a| {
            // What makes SAM offer its own `gpu` hint: a windowed app with
            // programs and no toolkit or display found.
            let d = a.detection.get_or_insert_with(Default::default);
            d.elf_count = d.elf_count.max(1);
            d.requirements.toolkit.clear();
            d.requirements.wayland = false;
            d.requirements.x11 = false;
            a.metadata.terminal = false;
            a.profile.permissions.devices.gpu = false;
            a.last_launch = Some(LaunchRecord {
                findings: vec![Suggestion {
                    id: step.into(),
                    title: "The app printed an error".into(),
                    explanation: "From the app's output.".into(),
                    action: FixAction::Set {
                        key: key.into(),
                        value: value.into(),
                    },
                    risk,
                    from_app_output: true,
                }],
                ..Default::default()
            });
        });
        let hints = e.json(&["hints", &id], None)["hints"].clone();
        assert!(
            hints.as_array().unwrap().iter().any(|h| h["id"] == step),
            "{step}: SAM offers its own hint of that name: {hints}"
        );
        let steps = e.json(&["repair", &id], None)["steps"].clone();
        assert_eq!(steps[0]["id"], step, "the finding comes first: {steps}");
        let before = e.json(&["get", &id], None);
        for args in [
            &["--json", "repair", &id, "--next"][..],
            &["--json", "repair", &id, "--apply", step][..],
        ] {
            let o = e.run(args, None);
            assert!(!o.status.success(), "{args:?} refused without --yes");
            let v: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(v["code"], "repair-needs-yes", "{args:?}: {v}");
            assert_eq!(e.json(&["get", &id], None), before, "{step}: unchanged");
        }

        e.json(&["repair", &id, "--next", "--yes"], None);
        assert_ne!(e.json(&["get", &id], None), before, "{step}: applied");
    }
}

/// `repair APP --apply ID` applies a repair step rated Think twice or
/// Dangerous only with --yes, as `set` and risky hints do: without it
/// turning off the syscall filter is refused with `step-needs-yes`, names
/// the step and changes nothing; with it the filter is off. A step rated
/// Some access ("full-usr") needs no --yes (owner decision A of
/// 2026-11-25: one command turned off the filter unasked).
#[test]
fn a_risky_repair_step_is_applied_only_with_yes() {
    let e = Env::new();
    let game = e.fixture("apps", "Rally", "Game;");
    let id = e.add(&game, true);
    let steps = e.json(&["repair", &id], None)["steps"]
        .as_array()
        .unwrap()
        .clone();
    let step = |sid: &str| {
        steps
            .iter()
            .find(|s| s["id"] == sid)
            .cloned()
            .unwrap_or_else(|| panic!("{sid} offered: {steps:?}"))
    };
    let seccomp = step("seccomp-baseline");
    assert_eq!(seccomp["risk"], "high", "{seccomp}");
    assert_eq!(step("full-usr")["risk"], "medium");

    let before = e.json(&["get", &id], None);
    let o = e.run(
        &["--json", "repair", &id, "--apply", "seccomp-baseline"],
        None,
    );
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "step-needs-yes", "{v}");
    let msg = v["error"].as_str().unwrap();
    assert!(
        msg.contains(seccomp["title"].as_str().unwrap()) && msg.contains("--yes"),
        "{msg}"
    );
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    e.json(&["repair", &id, "--apply", "full-usr"], None);
    assert_eq!(e.json(&["get", &id, "advanced.host_runtime"], None), "full");
    assert_eq!(
        e.json(&["get", &id, "advanced.seccomp_baseline"], None),
        true
    );

    e.json(
        &["repair", &id, "--apply", "seccomp-baseline", "--yes"],
        None,
    );
    assert_eq!(
        e.json(&["get", &id, "advanced.seccomp_baseline"], None),
        false
    );
}

/// `repair APP` offers "Undo repairs" (`can_undo` in its JSON and the hint
/// on the terminal) while a step is listed: also a step that SAM 0.1.0
/// listed only by name, in a record whose copy from before the first step
/// an older SAM dropped. A newer step applied then (`--apply full-usr`) saves
/// no copy, so `repair --undo` puts SAM's recommendation in place with
/// `--no-sandbox` off, says so, and offers no more undo. Before, the
/// command line asked for that copy only: it offered nothing to undo while
/// `--no-sandbox` was still on, and `--undo` refused; and a newer step
/// saved a copy with `--no-sandbox` in it, which the undo put back.
#[test]
fn repair_offers_undo_while_a_step_is_listed() {
    let e = Env::new();
    let img = e.fixture("apps", "Older", "Utility;");
    let id = e.add(&img, true);
    e.edit_record(&id, |r| {
        r.profile.args = vec!["--no-sandbox".into()];
        r.repairs_applied = vec!["chromium-no-sandbox".into()];
        r.applied_repairs.clear();
        r.repair_backup = None;
    });
    let what = "a record listing chromium-no-sandbox only by name, with no copy from before the first step";
    let hint = format!("Undo all repairs: sam-jail repair {id} --undo");
    let v = e.json(&["repair", &id], None);
    assert_eq!(v["can_undo"], true, "{what}, repair: can_undo: {v}");
    let text = e.text(&["repair", &id]);
    assert!(
        text.contains(&hint),
        "{what}, repair: the hint to undo is missing:\n{text}"
    );
    e.json(&["repair", &id, "--apply", "full-usr", "--yes"], None);
    let v = e.json(&["repair", &id, "--undo"], None);
    assert!(
        v["note"]
            .as_str()
            .is_some_and(|n| n.contains("SAM put its recommended settings in place")),
        "{what}, repair --undo: its note does not say that the recommendation took the copy's place: {v}"
    );
    let text = e.text(&["repair", &id]);
    assert!(
        !text.contains(&hint),
        "{what}, after repair --undo: the hint to undo stays:\n{text}"
    );
    let record: sam_core::AppEntry = serde_json::from_str(
        &fs::read_to_string(e.root().join(format!("data/apps/{id}.json"))).unwrap(),
    )
    .unwrap();
    assert!(
        !record.profile.args.iter().any(|a| a == "--no-sandbox"),
        "{what}, after repair --undo: --no-sandbox stays on"
    );
    let v = e.json(&["repair", &id], None);
    assert_eq!(
        v["can_undo"], false,
        "{what}, after repair --undo: can_undo stays: {v}"
    );
    // The same record again: on the terminal, the note is printed.
    e.edit_record(&id, |r| {
        r.profile.args = vec!["--no-sandbox".into()];
        r.repairs_applied = vec!["chromium-no-sandbox".into()];
        r.applied_repairs.clear();
        r.repair_backup = None;
    });
    let text = e.text(&["repair", &id, "--undo"]);
    assert!(
        text.contains("SAM put its recommended settings in place"),
        "{what}, repair --undo on the terminal: the note is not printed:\n{text}"
    );
}

/// `repair APP --undo-step compat`, where switching off the compatibility
/// mode step puts back a writable folder taken out while it was on (rated
/// Think twice), is refused without `--yes` (code `change-needs-yes`); a
/// yes with another fingerprint than `info`'s `switch_off` for the step is
/// refused with `review-out-of-date`; with that fingerprint and `--yes` the
/// step is switched off and the folder is back. Nothing changes when it is
/// refused. Before, nothing tested that `--undo-step` passes the yes and
/// the fingerprint on.
#[test]
fn repair_undo_step_asks_and_takes_only_the_fingerprint_shown() {
    let e = Env::new();
    let img = e.fixture("apps", "Older", "Utility;");
    let id = e.add(&img, true);
    e.edit_record(&id, |r| {
        let mut before = r.profile.permissions.clone();
        before.filesystem.custom_write = vec!["~/Projects".into()];
        r.repair_backup = Some(r.profile.clone());
        r.profile.before_compat = Some(before);
        r.profile.compatibility_mode = true;
        r.repairs_applied = vec!["compat".into()];
        r.applied_repairs = vec![sam_core::model::AppliedRepair {
            step: Some(sam_runner::repair::compat_step()),
            ..Default::default()
        }];
    });
    let what =
        "a record with the compatibility mode step, a writable folder taken out while it is on";
    let before = e.json(&["get", &id], None);
    let shown = e.json(&["info", &id], None)["switch_off"]["steps"]["compat"].clone();
    assert!(
        shown["adds"].as_array().is_some_and(|a| !a.is_empty()),
        "{what}, info: switching off the step names nothing it turns on: {shown}"
    );
    let fingerprint = shown["fingerprint"].as_str().unwrap().to_string();
    let refused = |args: &[&str], code: &str| {
        let mut a = vec!["--json", "repair", &id, "--undo-step", "compat"];
        a.extend_from_slice(args);
        let o = e.run(&a, None);
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["code"], code, "{what}, repair --undo-step {args:?}: {v}");
        assert_eq!(
            e.json(&["get", &id], None),
            before,
            "{what}, repair --undo-step {args:?}: something changed"
        );
    };
    refused(&["--expect", &fingerprint], "change-needs-yes");
    refused(&["--expect", "0000", "--yes"], "review-out-of-date");
    e.json(
        &[
            "repair",
            &id,
            "--undo-step",
            "compat",
            "--expect",
            &fingerprint,
            "--yes",
        ],
        None,
    );
    assert_eq!(
        e.json(&["get", &id, "filesystem.custom_write"], None),
        serde_json::json!(["~/Projects"]),
        "{what}, repair --undo-step --yes: the folder from before the step is not back"
    );
}

/// `repair APP --undo` of a record that lists a step of SAM 0.1.0, whose
/// copy from before the first step had the whole network on (switched off
/// since), is refused without `--yes` (code `change-needs-yes`) and changes
/// nothing. `info` names what it turns on and the fingerprint a page sends
/// back (`switch_off`); a yes with another fingerprint is refused with
/// `review-out-of-date`; with the one shown and `--yes` the copy comes
/// back, with no note. Before, the copy came back with no question.
#[test]
fn repair_undo_asks_before_the_copy_turns_something_on() {
    let e = Env::new();
    let img = e.fixture("apps", "Older", "Utility;");
    let id = e.add(&img, true);
    e.edit_record(&id, |r| {
        let mut copy = r.profile.clone();
        copy.permissions.network.mode = sam_core::permissions::NetworkMode::Full;
        r.profile.permissions.network.mode = sam_core::permissions::NetworkMode::None;
        r.profile.permissions.advanced.allow_userns = true;
        r.repair_backup = Some(copy);
        r.repairs_applied = vec!["userns".into()];
        r.applied_repairs.clear();
    });
    let what = "a record listing userns only by name, whose copy from before the first step has the whole network";
    let before = e.json(&["get", &id], None);
    let o = e.run(&["--json", "repair", &id, "--undo"], None);
    assert!(!o.status.success(), "{what}, repair --undo: no yes asked");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "change-needs-yes", "{what}, repair --undo: {v}");
    assert_eq!(
        e.json(&["get", &id], None),
        before,
        "{what}, repair --undo without --yes: something changed"
    );
    let shown = e.json(&["info", &id], None)["switch_off"]["all"].clone();
    assert!(
        shown["adds"].as_array().is_some_and(|a| !a.is_empty()),
        "{what}, info: switching off all steps names nothing it turns on: {shown}"
    );
    let fingerprint = shown["fingerprint"].as_str().unwrap().to_string();
    let o = e.run(
        &[
            "--json", "repair", &id, "--undo", "--expect", "0000", "--yes",
        ],
        None,
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["code"], "review-out-of-date",
        "{what}, repair --undo with a yes for something else: {v}"
    );
    let v = e.json(
        &["repair", &id, "--undo", "--expect", &fingerprint, "--yes"],
        None,
    );
    assert!(v["note"].is_null(), "{what}, repair --undo --yes: {v}");
    assert_eq!(
        e.json(&["get", &id, "network.mode"], None),
        "full",
        "{what}, repair --undo --yes: the copy was not put back"
    );
}

/// `repair APP --undo` of a record listing a step of SAM 0.1.0, with
/// compatibility mode on now and in the copy from before the first step,
/// where the settings the copy keeps for compatibility mode
/// (`before_compat`) have the whole network and those kept now do not:
/// putting the copy back turns on nothing that is on now, but turning
/// compatibility mode off afterwards, which asks nothing, would turn the
/// network on. So `info` names it for the switch-off, which is refused
/// without `--yes` (code `change-needs-yes`) and changes nothing; with
/// `--yes` the copy comes back, and turning compatibility mode off then
/// gives the network the yes was for. Before, nothing was named or asked,
/// and the person's own compatibility switch turned the network on later
/// (review 3 of the repair-steps change, J).
#[test]
fn repair_undo_names_what_compatibility_mode_keeps_in_the_copy() {
    use sam_core::permissions::NetworkMode;
    let e = Env::new();
    let img = e.fixture("apps", "Older", "Utility;");
    let id = e.add(&img, true);
    e.edit_record(&id, |r| {
        let mut kept_now = r.profile.permissions.clone();
        kept_now.network.mode = NetworkMode::None;
        let mut kept_wide = kept_now.clone();
        kept_wide.network.mode = NetworkMode::Full;
        let mut copy = r.profile.clone();
        copy.compatibility_mode = true;
        copy.before_compat = Some(kept_wide.clone());
        copy.permissions = sam_profile::compatibility_profile(&kept_wide);
        r.profile.compatibility_mode = true;
        r.profile.before_compat = Some(kept_now.clone());
        r.profile.permissions = sam_profile::compatibility_profile(&kept_now);
        r.profile.permissions.advanced.allow_userns = true;
        r.repair_backup = Some(copy);
        r.repairs_applied = vec!["userns".into()];
        r.applied_repairs.clear();
    });
    let what = "a record listing userns only by name, in compatibility mode now and in the copy, whose copy keeps the whole network for when compatibility mode is turned off";
    let before = e.json(&["get", &id], None);
    let shown = e.json(&["info", &id], None)["switch_off"]["all"].clone();
    assert!(
        shown["adds"].as_array().is_some_and(|a| a
            .iter()
            .any(|x| x.as_str().is_some_and(|s| s.contains("Full network")
                && s.contains("compatibility mode")))),
        "{what}, info: switching off all steps does not name the network compatibility mode keeps: {shown}"
    );
    let o = e.run(&["--json", "repair", &id, "--undo"], None);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "change-needs-yes", "{what}, repair --undo: {v}");
    assert_eq!(
        e.json(&["get", &id], None),
        before,
        "{what}, repair --undo without --yes: something changed"
    );
    e.json(&["repair", &id, "--undo", "--yes"], None);
    e.json(&["compat", &id, "off"], None);
    assert_eq!(
        e.json(&["get", &id, "network.mode"], None),
        "full",
        "{what}, repair --undo --yes, then compatibility mode off: not the copy's kept settings"
    );
}

/// What turning compatibility mode off would give after switching off
/// repair steps counts as turned on, measured against what turning it off
/// gives now (re-check 2 of lane B's batch, S2 and N3). Three records list a
/// step of SAM 0.1.0, so `repair --undo` puts back the copy from before the
/// first step, which has compatibility mode on: (a) compatibility mode on
/// now and keeping no settings (turning it off now gives the
/// recommendation, without the whole network), the copy keeping the whole
/// network; (b) compatibility mode off now, the copy keeping a writable
/// folder that the settings now lack and the recommendation has; (c) the
/// copy keeping no settings, so turning compatibility mode off gives the
/// recommendation, which an update widened to the whole network, while the
/// settings kept now lack it. Each time `info` names it ("once
/// compatibility mode is turned off"), `repair --undo` refuses without
/// `--yes` (code `change-needs-yes`) and changes nothing, a yes with the
/// fingerprint shown is refused once the recommendation changed since (code
/// `review-out-of-date`), and with `--yes` and then compatibility mode off
/// the setting is on, as the yes was for. Before, (a) was measured against
/// SAM's strictest settings, (c) was not looked at, and the fingerprint did
/// not cover the recommendation.
#[test]
fn repair_undo_names_what_turning_compatibility_mode_off_would_give() {
    use sam_core::permissions::NetworkMode;
    use sam_profile::compatibility_profile;
    type Edit = fn(&mut sam_core::AppEntry);
    let cases: [(&str, Edit, &str, &str, Value); 3] = [
        (
            "(a) compatibility mode on now, keeping nothing; the copy keeps the whole network",
            |r| {
                let mut base = r.profile.permissions.clone();
                base.network.mode = NetworkMode::None;
                let mut wide = base.clone();
                wide.network.mode = NetworkMode::Full;
                let mut copy = r.profile.clone();
                copy.compatibility_mode = true;
                copy.before_compat = Some(wide.clone());
                copy.permissions = compatibility_profile(&wide);
                r.recommended = base.clone();
                r.profile.compatibility_mode = true;
                r.profile.before_compat = None;
                r.profile.permissions = compatibility_profile(&base);
                r.repair_backup = Some(copy);
            },
            "Full network",
            "network.mode",
            serde_json::json!("full"),
        ),
        (
            "(b) compatibility mode off now; the copy keeps a writable folder the recommendation has",
            |r| {
                let mut base = r.profile.permissions.clone();
                base.network.mode = NetworkMode::None;
                base.filesystem.custom_write = Vec::new();
                let mut kept = base.clone();
                kept.filesystem.custom_write = vec!["~/Projects".into()];
                let mut copy = r.profile.clone();
                copy.compatibility_mode = true;
                copy.before_compat = Some(kept.clone());
                copy.permissions = compatibility_profile(&base);
                r.recommended = kept;
                r.profile.compatibility_mode = false;
                r.profile.before_compat = None;
                r.profile.permissions = base;
                r.repair_backup = Some(copy);
            },
            "~/Projects",
            "filesystem.custom_write",
            serde_json::json!(["~/Projects"]),
        ),
        (
            "(c) the copy keeps nothing, and the recommendation has the whole network",
            |r| {
                let mut base = r.profile.permissions.clone();
                base.network.mode = NetworkMode::None;
                let mut copy = r.profile.clone();
                copy.compatibility_mode = true;
                copy.before_compat = None;
                copy.permissions = compatibility_profile(&base);
                r.recommended = base.clone();
                r.recommended.network.mode = NetworkMode::Full;
                r.profile.compatibility_mode = true;
                r.profile.before_compat = Some(base.clone());
                r.profile.permissions = compatibility_profile(&base);
                r.repair_backup = Some(copy);
            },
            "Full network",
            "network.mode",
            serde_json::json!("full"),
        ),
    ];
    for (what, edit, names, key, then) in cases {
        let e = Env::new();
        let img = e.fixture("apps", "Older", "Utility;");
        let id = e.add(&img, true);
        e.edit_record(&id, |r| {
            edit(r);
            r.repairs_applied = vec!["userns".into()];
            r.applied_repairs.clear();
        });
        let before = e.json(&["get", &id], None);
        let shown = e.json(&["info", &id], None)["switch_off"]["all"].clone();
        assert!(
            shown["adds"].as_array().is_some_and(|a| a.iter().any(|x| x
                .as_str()
                .is_some_and(|s| s.contains(names)
                    && s.contains("once compatibility mode is turned off")))),
            "{what}, info: switching off all steps does not name {names} for when compatibility mode is turned off: {shown}"
        );
        let o = e.run(&["--json", "repair", &id, "--undo"], None);
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["code"], "change-needs-yes", "{what}, repair --undo: {v}");
        assert_eq!(
            e.json(&["get", &id], None),
            before,
            "{what}, repair --undo without --yes: something changed"
        );
        // The yes covers the recommendation it was shown with: changed
        // since (an update, say), the fingerprint shown is refused.
        let fingerprint = shown["fingerprint"].as_str().unwrap().to_string();
        e.edit_record(&id, |r| {
            r.recommended
                .filesystem
                .custom_write
                .push("~/Elsewhere".into())
        });
        let o = e.run(
            &[
                "--json",
                "repair",
                &id,
                "--undo",
                "--expect",
                &fingerprint,
                "--yes",
            ],
            None,
        );
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(
            v["code"], "review-out-of-date",
            "{what}, repair --undo with the fingerprint shown before the recommendation changed: {v}"
        );
        e.json(&["repair", &id, "--undo", "--yes"], None);
        e.json(&["compat", &id, "off"], None);
        assert_eq!(
            e.json(&["get", &id, key], None),
            then,
            "{what}, repair --undo --yes, then compatibility mode off"
        );
    }
}

/// `repair APP --expect FINGERPRINT` belongs to switching steps off:
/// without `--undo` or `--undo-step` it is refused by the command line
/// (exit status 2, saying that one of them is needed), and `--expect` with
/// `--apply` or `--next` is refused as a pair that cannot go together;
/// nothing changes. Before, `--expect` alone listed the steps and ignored
/// the fingerprint, and nothing tested the refusals beside `--apply` and
/// `--next` (batch review 1 of lane B, finding 9).
#[test]
fn repair_expect_goes_only_with_switching_steps_off() {
    let e = Env::new();
    let img = e.fixture("apps", "Expecting", "Utility;");
    let id = e.add(&img, true);
    let before = e.json(&["get", &id], None);
    for (args, says) in [
        (&["--expect", "0000"][..], ["--undo", "--undo-step"]),
        (
            &["--expect", "0000", "--apply", "compat"][..],
            ["cannot be used with", "--apply"],
        ),
        (
            &["--expect", "0000", "--next"][..],
            ["cannot be used with", "--next"],
        ),
    ] {
        let mut a = vec!["--json", "repair", &id];
        a.extend_from_slice(args);
        let o = e.run(&a, None);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "repair {args:?}: {err}");
        assert!(
            err.contains("--expect") && says.iter().all(|s| err.contains(s)),
            "repair {args:?}: the refusal does not say {says:?}: {err}"
        );
        assert_eq!(
            e.json(&["get", &id], None),
            before,
            "repair {args:?}: something changed"
        );
    }
}

/// `menu list` on the terminal names an unsandboxed menu entry that starts
/// the app, and after `menu hide` the hidden one; it says that no other
/// entry starts the app only when there is none.
#[test]
fn the_menu_command_names_every_entry_that_starts_the_app_outside() {
    let e = Env::new();
    let img = e.fixture("apps", "Kept", "Utility;");
    let id = e.add(&img, true);
    let none = "No other menu entries";
    assert!(e.text(&["menu", "list", &id]).contains(none));
    let apps_dir = e.root().join("applications");
    fs::create_dir_all(&apps_dir).unwrap();
    let dup = apps_dir.join("kept-unsandboxed.desktop");
    fs::write(
        &dup,
        format!(
            "[Desktop Entry]\nType=Application\nName=Kept\nExec={} %U\n",
            img.display()
        ),
    )
    .unwrap();

    let listed = e.text(&["menu", "list", &id]);
    assert!(
        listed.contains("visible") && listed.contains("kept-unsandboxed.desktop"),
        "{listed}"
    );
    assert!(!listed.contains(none), "{listed}");
    let hidden = e.text(&["menu", "hide", &id]);
    assert!(
        hidden.contains("hidden") && hidden.contains("kept-unsandboxed.desktop"),
        "{hidden}"
    );
    assert!(!hidden.contains(none), "{hidden}");
    let restored = e.text(&["menu", "restore", &id]);
    assert!(restored.contains("visible"), "back in the menu: {restored}");
}

/// `list` finds apps by name or by id alone, by badge and by category, and
/// sorts by the last start or by when they were added.
#[test]
fn list_filters_and_sorts_the_apps() {
    let e = Env::new();
    let tool = e.add(&e.fixture("apps", "My Tool", "Utility;"), true);
    let game = e.add(&e.fixture("apps", "Other", "Game;"), false);
    // Only the name and the id are searched here, not the description.
    e.edit_record(&tool, |a| a.metadata.comment = "Edits pictures".into());
    assert!(tool.contains("my-tool"), "{tool}");

    assert_eq!(e.list(&["--search", "my t"]), vec![tool.clone()], "by name");
    assert_eq!(
        e.list(&["--search", "my-tool"]),
        vec![tool.clone()],
        "by id"
    );
    assert_eq!(e.list(&["--search", "pictures"]), vec![tool.clone()]);

    let all = e.json(&["list"], None);
    let badge = |id: &str| {
        all.as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == id)
            .unwrap()["badge"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(badge(&game), "needs-review");
    assert_ne!(badge(&tool), "needs-review");
    assert_eq!(e.list(&["--badge", "needs-review"]), vec![game.clone()]);
    assert_eq!(e.list(&["--badge", &badge(&tool)]), vec![tool.clone()]);
    assert_eq!(e.list(&["--category", "game"]), vec![game.clone()]);
    assert_eq!(e.list(&["--category", "utility"]), vec![tool.clone()]);
    assert!(e.list(&["--category", "office"]).is_empty());

    // The second in name order was added and started last: first in both.
    let names = e.list(&[]);
    assert_eq!(names, [tool.clone(), game.clone()], "by name");
    e.edit_record(&tool, |a| {
        a.added_at = 1_000;
        a.last_launched = Some(4_000);
    });
    e.edit_record(&game, |a| {
        a.added_at = 2_000;
        a.last_launched = Some(5_000);
    });
    assert_eq!(e.list(&["--sort", "recent"]), [game.clone(), tool.clone()]);
    assert_eq!(e.list(&["--sort", "added"]), [game.clone(), tool.clone()]);
}

/// `info` names what compatibility mode turns on, and still names it
/// while the mode is on (computed from the settings before it).
#[test]
fn info_names_what_compatibility_mode_turns_on_while_it_is_on() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let off = e.json(&["info", &id], None)["compat_changes"].clone();
    assert!(!off.as_array().unwrap().is_empty(), "{off}");
    e.json(&["compat", &id, "on", "--yes"], None);
    let on = e.json(&["info", &id], None)["compat_changes"].clone();
    assert_eq!(on, off);
}

/// `set` on the terminal shows the warnings about the setting just
/// changed, and only those.
#[test]
fn set_shows_the_warnings_about_the_changed_setting() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    // Something else to warn about: X11.
    e.json(&["set", &id, "display.x11", "true", "--yes"], None);
    let all = e.json(&["set", &id, "filesystem.home", "true", "--yes"], None)["warnings"].clone();
    let (own, other): (Vec<&Value>, Vec<&Value>) = all
        .as_array()
        .unwrap()
        .iter()
        .partition(|w| w["key"] == "filesystem.home");
    assert!(!own.is_empty(), "the full home is warned about: {all}");
    assert!(
        other.iter().any(|w| w["key"] == "display.x11"),
        "and X11: {all}"
    );
    let shown = e.text(&["set", &id, "filesystem.home", "true", "--yes"]);
    for w in own {
        assert!(shown.contains(w["message"].as_str().unwrap()), "{shown}");
    }
    for w in other {
        assert!(!shown.contains(w["message"].as_str().unwrap()), "{shown}");
    }
}

/// `add` on the terminal reminds to confirm the settings of an app that
/// is not confirmed yet (it does not start before), and not of one added
/// with --accept.
#[test]
fn add_reminds_to_confirm_unconfirmed_settings() {
    let e = Env::new();
    let img = e.fixture("apps", "Kept", "Utility;");
    let said = e.text(&["add", img.to_str().unwrap(), "--no-launcher"]);
    let id = e.list(&[])[0].clone();
    assert!(said.contains(&format!("sam-jail review {id}")), "{said}");
    let other = e.fixture("apps", "Other", "Utility;");
    let said = e.text(&["add", other.to_str().unwrap(), "--no-launcher", "--accept"]);
    assert!(!said.contains("sam-jail review"), "{said}");
}

/// `add --progress` prints the progress for the window as JSON lines on
/// standard error: the first step and the end always.
#[test]
fn add_with_progress_reports_from_the_first_step_to_the_end() {
    let e = Env::new();
    let img = e.fixture("apps", "Kept", "Utility;");
    let o = e.run(
        &[
            "--json",
            "add",
            img.to_str().unwrap(),
            "--no-launcher",
            "--accept",
            "--progress",
        ],
        None,
    );
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    let lines: Vec<Value> = err
        .lines()
        .filter(|l| l.starts_with("{\"progress\""))
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["progress"].clone())
        .collect();
    assert!(lines.len() >= 2, "{err}");
    assert_eq!(lines[0]["step"], 1, "{err}");
    assert_eq!(lines[0]["steps"], 5, "{err}");
    let last = lines.last().unwrap();
    assert_eq!(last["step"], 5, "{err}");
    assert_eq!(last["fraction"], 1.0, "{err}");
    let fractions: Vec<f64> = lines
        .iter()
        .map(|p| p["fraction"].as_f64().unwrap())
        .collect();
    assert!(fractions.windows(2).all(|w| w[0] <= w[1]), "{fractions:?}");
}

/// `uninstall` without --yes only says what it would remove; with --yes it
/// removes the sandboxes, and the AppImage stays.
#[test]
fn uninstall_removes_only_with_yes() {
    let e = Env::new();
    let img = e.fixture("apps", "Kept", "Utility;");
    let id = e.add(&img, true);
    let record = e.root().join(format!("data/apps/{id}.json"));
    let preview = e.json(&["uninstall"], None);
    assert_eq!(preview["done"], false);
    assert_eq!(preview["apps"][0], "Kept", "{preview}");
    assert_eq!(e.list(&[]), vec![id.clone()], "still there");
    assert!(record.exists());
    let done = e.json(&["uninstall", "--yes"], None);
    assert_eq!(done["done"], true);
    assert!(e.list(&[]).is_empty());
    assert!(!record.exists());
    assert!(img.exists(), "the AppImage stays");
}

/// `command APP -- ARGS` shows the command that `run` would start, with
/// the arguments given at its end.
#[test]
fn the_command_preview_ends_with_the_arguments_given() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let pv = e.json(&["command", &id, "--", "--hello", "world"], None);
    let argv: Vec<&str> = pv["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(argv[argv.len() - 2..], ["--hello", "world"], "{argv:?}");
}

/// `command APP`, the preview the app page shows each time it is opened,
/// changes nothing in the home outside SAM's own folders, also for an app
/// that may write the whole home and the folder of SAM's programs: on a
/// fresh home it makes no
/// start place or start file and no empty file at a name of SAM's
/// programs, keeps no record of the home, and settles nothing: a file a
/// launch whose launcher is gone left in a start place stays where it is,
/// with that launch's record. The command shows that folder of SAM's
/// programs writable, and a start of the same app on the same home then
/// does each of these, so the preview does not leave them alone because
/// nothing would be made anyway.
#[test]
fn a_command_preview_creates_nothing_in_the_home() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    // SAM's programs in a folder of their own, which the app may write,
    // beside the test program (never below /tmp).
    let progs = tempfile::Builder::new()
        .prefix("progs-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let progs = fs::canonicalize(progs.path()).unwrap();
    let sam = progs.join("sam-jail");
    for (from, to) in [
        (env!("CARGO_BIN_EXE_sam-jail"), &sam),
        (
            env!("CARGO_BIN_EXE_sam-jail-run"),
            &progs.join("sam-jail-run"),
        ),
    ] {
        if fs::hard_link(from, to).is_err() {
            fs::copy(from, to).unwrap();
        }
    }
    e.edit_record(&id, |r| {
        let fsp = &mut r.profile.permissions.filesystem;
        fsp.home = true;
        fsp.home_access = sam_core::permissions::Access::Rw;
        fsp.custom_write = vec![progs.display().to_string()];
    });
    // A launch whose launcher is gone, and what its app left in a start
    // place it watched as empty: a start's look moves it aside.
    let home = e.root().join("home");
    let records = e.root().join("data/home-watch");
    fs::create_dir_all(&records).unwrap();
    let hex = |p: &Path| -> String {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let record = records.join("l1-0-gone");
    fs::write(
        &record,
        format!(
            "sam-home-watch 1\nboot {}\nsince 1\naside {}\nhome {}\nabsent {}\n",
            boot.trim(),
            hex(&e.root().join("data/moved-aside/gone")),
            hex(&home),
            hex(Path::new(".bash_profile"))
        ),
    )
    .unwrap();
    fs::write(home.join(".bash_profile"), "left behind").unwrap();
    let files = |dir: &Path| -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for f in fs::read_dir(&d).unwrap().flatten() {
                if f.file_type().unwrap().is_dir() {
                    todo.push(f.path());
                }
                out.push(f.path());
            }
        }
        out.sort();
        out
    };
    let before = (files(&home), files(&progs), files(&records));
    let o = e.run_program(&sam, &["--json", "command", &id], None, |_| {});
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let pv: Value = serde_json::from_slice(&o.stdout).unwrap();
    let argv: Vec<&str> = pv["data"]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let p = progs.to_str().unwrap();
    assert!(
        argv.windows(3).any(|w| w == ["--bind-try", p, p]),
        "the folder of SAM's programs is shown writable: {argv:?}"
    );
    assert!(!home.join(".config").exists(), "no start place made");
    assert!(!home.join(".bashrc").exists(), "no start file made");
    assert_eq!(files(&progs), before.1, "no name of SAM's programs made");
    assert_eq!(
        fs::read_to_string(home.join(".bash_profile")).unwrap(),
        "left behind",
        "nothing settled"
    );
    assert!(!e.root().join("data/moved-aside").exists(), "nothing moved");
    assert_eq!(files(&records), before.2, "no record kept or settled");
    assert_eq!(files(&home), before.0, "nothing else in the home");

    // The positive control: a start of the same app makes each of them,
    // whatever the app then does.
    let started = e.run_program(&sam, &["run", "--start-anyway", &id], None, |_| {});
    let said = String::from_utf8_lossy(&started.stderr);
    assert!(
        home.join(".config/autostart").is_dir(),
        "a start makes the start places: {said}"
    );
    assert!(
        home.join(".bashrc").is_file(),
        "and the start files: {said}"
    );
    assert!(
        progs.join("sam-jail-gui").is_file(),
        "and the missing names of SAM's programs: {said}"
    );
    assert!(
        !home.join(".bash_profile").exists(),
        "and settles what a gone launch left: {said}"
    );
    assert!(!record.exists(), "and that launch's record: {said}");
}

/// `logs APP --file F` shows exactly that log of the app, and refuses a
/// file that is not one of its logs.
#[test]
fn logs_shows_the_log_asked_for_and_nothing_else() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let dir = e.root().join(format!("config/logs/{id}"));
    fs::create_dir_all(&dir).unwrap();
    let (first, second) = (
        dir.join("launch-20260101-000000.log"),
        dir.join("launch-20260102-000000.log"),
    );
    fs::write(&first, "first start\n").unwrap();
    fs::write(&second, "second start\n").unwrap();
    for (f, text) in [(&first, "first start"), (&second, "second start")] {
        let v = e.json(&["logs", &id, "--file", f.to_str().unwrap()], None);
        assert_eq!(v["file"], f.to_str().unwrap());
        assert!(v["text"].as_str().unwrap().contains(text), "{v}");
    }
    let foreign = e.root().join("launch-20260103-000000.log");
    fs::write(&foreign, "not this app's\n").unwrap();
    let err = e.refused(&["logs", &id, "--file", foreign.to_str().unwrap()], None);
    assert!(err.contains("not a log file of this app"), "{err}");
}

/// `verify --permissions-stdin` is for AppImages without a sandbox: for a
/// sandboxed app it is refused instead of checking other settings than
/// the ones given.
#[test]
fn verify_with_given_settings_is_refused_for_a_sandboxed_app() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let perms = e.json(&["get", &id], None).to_string();
    let err = e.refused(&["verify", &id, "--permissions-stdin"], Some(&perms));
    assert!(err.contains("already has a sandbox"), "{err}");
}

/// `desktop APP install` and `remove` put the app's launcher in the menu
/// and take it out; `desktop all refresh` renews every launcher; other
/// actions are refused.
#[test]
fn desktop_installs_removes_and_refreshes_launchers() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let installed = e.json(&["desktop", &id, "install"], None);
    let launcher = PathBuf::from(installed["desktop_entry"].as_str().unwrap());
    assert!(launcher.exists(), "{installed}");
    assert!(launcher.starts_with(e.root().join("applications")));
    let refreshed = e.json(&["desktop", "all", "refresh"], None);
    assert!(refreshed["refreshed"].as_u64().is_some(), "{refreshed}");
    let err = e.refused(&["desktop", &id, "refresh"], None);
    assert!(err.contains("unknown action"), "{err}");
    let removed = e.json(&["desktop", &id, "remove"], None);
    assert!(removed["desktop_entry"].is_null(), "{removed}");
    assert!(!launcher.exists());
}

/// `onboarding` answers whether the first-start tour is done without
/// changing it; `done` and `reset` change it.
#[test]
fn onboarding_is_changed_only_by_done_and_reset() {
    let e = Env::new();
    let done = |args: &[&str]| e.json(args, None)["done"].as_bool().unwrap();
    assert!(!done(&["onboarding"]));
    assert!(!done(&["onboarding"]), "asking changes nothing");
    assert!(done(&["onboarding", "done"]));
    assert!(done(&["onboarding"]), "asking changes nothing");
    assert!(!done(&["onboarding", "reset"]));
    assert!(!done(&["onboarding"]));
}

/// `update APP --decline-key-change` (the window's answer "no" to an
/// update signed differently) deletes the download that waited for that
/// answer, and only that one; the app stays as it was. Before, it stayed
/// in SAM's folder until the app's next update.
#[test]
fn declining_an_update_deletes_the_download_that_waited() {
    let e = Env::new();
    let img = e.fixture("apps", "Kept", "Utility;");
    let id = e.add(&img, true);
    let before = fs::read(&img).unwrap();
    let consent = e.root().join("data/update-consent");
    for app in [id.as_str(), "appimage-other-1234"] {
        fs::create_dir_all(consent.join(app)).unwrap();
        fs::write(consent.join(app).join("download"), "the update").unwrap();
        fs::write(consent.join(app).join("waiting.json"), "{}").unwrap();
    }
    let answer = e.text(&["update", &id, "--decline-key-change"]);
    assert!(answer.contains("was deleted"), "{answer}");
    assert!(!consent.join(&id).exists(), "the waiting download is gone");
    assert!(
        consent.join("appimage-other-1234/download").exists(),
        "another app's waiting download stays"
    );
    assert_eq!(fs::read(&img).unwrap(), before, "the AppImage is unchanged");
    assert_eq!(e.list(&[]), vec![id.clone()]);
    // Nothing waits any more: it says so.
    let again = e.json(&["update", &id, "--decline-key-change"], None);
    assert_eq!(again["id"], id.as_str(), "{again}");
    assert_eq!(again["deleted"], false, "{again}");
    assert!(e
        .text(&["update", &id, "--decline-key-change"])
        .contains("No update of"));
}

/// `config set` turns Landlock or the syscall filter off for every app
/// only with --yes, as the window asks first: without it the change is
/// refused with `config-needs-yes`, names what goes off and nothing is
/// saved. Turning them on, and other settings, need no --yes (one pasted
/// line turned a protection off for all apps unasked).
#[test]
fn turning_a_protection_off_for_every_app_needs_yes() {
    let e = Env::new();
    let file = e.root().join("config/config.toml");
    for (key, name) in [
        ("security.experimental_landlock", "Landlock"),
        ("security.baseline_seccomp", "syscall filter"),
    ] {
        let before = e.json(&["config", "show"], None);
        let saved = fs::read(&file).ok();
        let o = e.run(&["--json", "config", "set", key, "false"], None);
        assert!(!o.status.success(), "{key}: refused without --yes");
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["code"], "config-needs-yes", "{v}");
        let msg = v["error"].as_str().unwrap();
        assert!(msg.contains(name) && msg.contains("--yes"), "{msg}");
        assert_eq!(e.json(&["config", "show"], None), before, "{key}");
        assert_eq!(fs::read(&file).ok(), saved, "{key}: nothing saved");

        e.json(&["config", "set", key, "false", "--yes"], None);
        assert_eq!(e.json(&["config", "get", key], None), false, "{key}");
        // Already off: setting it off again turns nothing off.
        e.json(&["config", "set", key, "false"], None);
        e.json(&["config", "set", key, "true"], None);
        assert_eq!(e.json(&["config", "get", key], None), true, "{key}");
    }
    e.json(&["config", "set", "security.warn_x11", "false"], None);
    assert_eq!(e.json(&["config", "get", "security.warn_x11"], None), false);
}

/// `config put` saves a configuration that turns the syscall filter off
/// for every app only with --yes (code `config-needs-yes`, nothing
/// saved); one that changes something else needs none.
#[test]
fn putting_a_configuration_that_turns_a_protection_off_needs_yes() {
    let e = Env::new();
    let before = e.json(&["config", "show"], None);
    let mut other = before.clone();
    other["security"]["warn_x11"] = Value::Bool(false);
    e.json(&["config", "put"], Some(&other.to_string()));
    let before = e.json(&["config", "show"], None);
    assert_eq!(before["security"]["warn_x11"], false);

    let mut off = before.clone();
    off["security"]["baseline_seccomp"] = Value::Bool(false);
    let o = e.run(&["--json", "config", "put"], Some(&off.to_string()));
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "config-needs-yes", "{v}");
    let msg = v["error"].as_str().unwrap();
    assert!(
        msg.contains("syscall filter") && msg.contains("--yes"),
        "{msg}"
    );
    assert_eq!(e.json(&["config", "show"], None), before, "nothing saved");

    e.json(&["config", "put", "--yes"], Some(&off.to_string()));
    assert_eq!(
        e.json(&["config", "get", "security.baseline_seccomp"], None),
        false
    );
}

/// `set` refuses a new grant of /tmp also with --yes, with the code
/// `tmp-grant-refused`, changes nothing, and names the folder of the app's
/// own and the command that grants it instead; that command works (owner
/// decision 10 of 2026-11-23).
#[test]
fn set_refuses_tmp_even_with_yes_and_names_a_folder_of_its_own() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Shares", "Utility;"), true);
    let o = e.run(
        &[
            "--json",
            "set",
            &id,
            "filesystem.custom_read",
            "/tmp",
            "--yes",
        ],
        None,
    );
    assert!(!o.status.success());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "tmp-grant-refused", "{v}");
    let text = v["error"].as_str().unwrap();
    let own = format!("/tmp/sam-{id}");
    let command = format!("sam-jail set {id} filesystem.custom_read {own}");
    assert!(text.contains(&command), "{text}");
    assert_eq!(
        e.json(&["get", &id, "filesystem.custom_read"], None),
        serde_json::json!([]),
        "nothing changed"
    );
    e.json(&["set", &id, "filesystem.custom_read", &own], None);
    assert_eq!(
        e.json(&["get", &id, "filesystem.custom_read"], None),
        serde_json::json!([own])
    );
}

/// `profile reset` waits for --yes when the recommendation adds something
/// rated Think twice or Dangerous. After an update SAM keeps the app's
/// settings and stores what the new version recommends; a reset then puts
/// that recommendation in place. Here the record has no network and the
/// recommendation the whole network, as a new version may ask for: without
/// --yes the reset is refused with `change-needs-yes` and nothing changes;
/// with it the network is on. A reset that only takes away needs no --yes.
#[test]
fn profile_reset_waits_for_a_yes_when_the_recommendation_adds_a_risk() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Calculator", "Utility;"), true);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "none");
    e.edit_record(&id, |a| {
        a.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
    });
    let before = e.json(&["get", &id], None);
    let o = e.run(&["--json", "profile", "reset", &id], None);
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "change-needs-yes", "{v}");
    assert!(v["error"].as_str().unwrap().contains("--yes"), "{v}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    e.json(&["profile", "reset", &id, "--yes"], None);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "full");

    e.edit_record(&id, |a| {
        a.recommended.network.mode = sam_core::permissions::NetworkMode::None;
    });
    e.json(&["profile", "reset", &id], None);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "none");
}

/// `self-update` updates only SAM's own AppImage: a `$APPIMAGE` inherited
/// from another AppImage (this program does not lie inside its `$APPDIR`)
/// names a program that is not SAM. SAM says it does not run from an
/// AppImage and reads nothing of that file, so it never asks the server
/// that file names.
#[test]
fn self_update_ignores_an_appimage_that_is_not_sams() {
    let e = Env::new();
    let other = e.root().join("apps/Dock.AppImage");
    fs::write(&other, "not SAM").unwrap();
    for appdir in [None, Some(e.root().join("apps"))] {
        let o = e.run_with(&["--json", "self-update", "--check"], None, |c| {
            c.env("APPIMAGE", &other);
            match &appdir {
                Some(d) => c.env("APPDIR", d),
                None => c.env_remove("APPDIR"),
            };
        });
        assert!(!o.status.success(), "{appdir:?}");
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        let msg = v["error"].as_str().unwrap();
        assert!(
            msg.contains("not running from an AppImage"),
            "{appdir:?}: {msg}"
        );
    }
}

/// `cleanup --list` lists the unpacked copies no app uses, as `cleanup`
/// would remove them, and removes nothing; `cleanup` then removes exactly
/// those. The app's own copy and a temporary folder younger than an hour
/// (another SAM may still be unpacking into it) are neither listed nor
/// removed.
#[test]
fn cleanup_lists_what_it_would_remove_and_then_removes_it() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let root = e.root().join("data/extracted");
    assert!(root.join(&id).is_dir(), "the app's copy is where expected");
    let orphan = root.join("appimage-gone-1a2b");
    let old_tmp = root.join(".unpack-old");
    let new_tmp = root.join(".unpack-new");
    for d in [&orphan, &old_tmp, &new_tmp] {
        fs::create_dir_all(d.join("usr")).unwrap();
    }
    let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
    fs::File::open(&old_tmp)
        .unwrap()
        .set_modified(two_hours_ago)
        .unwrap();
    // The folders' names: each must lie in the unpack folder.
    let paths = |v: &Value| -> Vec<String> {
        let mut p: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let p = Path::new(p.as_str().unwrap());
                assert!(p.parent().unwrap().ends_with("data/extracted"), "{p:?}");
                p.file_name().unwrap().to_string_lossy().into_owned()
            })
            .collect();
        p.sort();
        p
    };
    let expected = [".unpack-old", "appimage-gone-1a2b"];

    assert_eq!(paths(&e.json(&["cleanup", "--list"], None)), expected);
    let text = e.text(&["cleanup", "--list"]);
    assert!(
        text.contains("Would remove 2 unused unpacked copies"),
        "{text}"
    );
    assert!(text.contains("appimage-gone-1a2b"), "{text}");
    for d in [&orphan, &old_tmp, &new_tmp] {
        assert!(d.is_dir(), "a listing removes nothing: {}", d.display());
    }

    assert_eq!(paths(&e.json(&["cleanup"], None)), expected);
    assert!(!orphan.exists() && !old_tmp.exists());
    assert!(new_tmp.is_dir() && root.join(&id).is_dir());
    assert!(e
        .json(&["cleanup", "--list"], None)
        .as_array()
        .unwrap()
        .is_empty());
}

/// `compat APP on` without --yes is refused with `compat-needs-yes` and
/// leaves compatibility mode off: its whole session bus is a way out of
/// the sandbox. The refusal is made on the command line, so this test
/// fails when that check is left out.
#[test]
fn compat_on_without_yes_is_refused_and_changes_nothing() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let before = e.json(&["get", &id], None);
    let o = e.run(&["--json", "compat", &id, "on"], None);
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "compat-needs-yes", "{v}");
    let info = e.json(&["info", &id], None);
    assert_eq!(
        info["entry"]["profile"]["compatibility_mode"], false,
        "{info}"
    );
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");
}

/// `profile set APP` with a whole set that adds the whole home folder
/// (rated Dangerous) without --yes is refused with `change-needs-yes`, and
/// the settings stay as they were; with --yes the set is stored.
#[test]
fn profile_set_adding_a_risk_needs_yes() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let before = e.json(&["get", &id], None);
    let mut asked = before.clone();
    asked["filesystem"]["home"] = true.into();
    asked["filesystem"]["home_access"] = "rw".into();
    let o = e.run(&["--json", "profile", "set", &id], Some(&asked.to_string()));
    assert!(!o.status.success(), "refused without --yes");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "change-needs-yes", "{v}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");
    e.json(&["profile", "set", &id, "--yes"], Some(&asked.to_string()));
    assert_eq!(e.json(&["get", &id, "filesystem.home"], None), true);
}

/// `preset apply NAME APP --yes --expect FINGERPRINT` applies only the
/// preset as it was checked: one changed since (here it also gives the
/// whole network) is refused even with --yes, and nothing is applied.
/// The window relies on this when it applies a preset after its question.
/// The preset as it was checked is applied with that fingerprint.
#[test]
fn a_preset_changed_since_its_fingerprint_is_not_applied() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let mut p = e.json(&["preset", "template"], None);
    p["name"] = "With camera".into();
    p["permissions"]["devices"]["webcam"] = true.into();
    e.json(&["preset", "put"], Some(&p.to_string()));
    // Not applied without --yes (the webcam is rated Think twice), but
    // checked: the reply names the preset as checked.
    let o = e.run(&["--json", "preset", "apply", "With camera", &id], None);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["data"]["applied"], false, "{v}");
    let fingerprint = v["data"]["fingerprint"].as_str().unwrap().to_string();
    assert!(!fingerprint.is_empty());
    let checked = p.clone();
    p["permissions"]["network"]["mode"] = "full".into();
    e.json(&["preset", "put"], Some(&p.to_string()));
    let before = e.json(&["get", &id], None);
    let o = e.run(
        &[
            "--json",
            "preset",
            "apply",
            "With camera",
            &id,
            "--yes",
            "--expect",
            &fingerprint,
        ],
        None,
    );
    assert!(!o.status.success(), "a changed preset is refused");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing applied");
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "none");
    // The preset as it was checked again: applied with that fingerprint.
    e.json(&["preset", "put"], Some(&checked.to_string()));
    let applied = e.json(
        &[
            "preset",
            "apply",
            "With camera",
            &id,
            "--yes",
            "--expect",
            &fingerprint,
        ],
        None,
    );
    assert_eq!(applied["applied"], true, "{applied}");
    assert_eq!(e.json(&["get", &id, "devices.webcam"], None), true);
}

/// A preset that turns "your files" on is not applied without `--yes`, and
/// its question says, as every question before "your files" does, that it
/// also shows places outside the home: in the reply's `check` and in the
/// text the command prints. A preset that adds only the webcam says no
/// such thing.
#[test]
fn a_preset_that_turns_on_your_files_names_places_outside_the_home() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    let mut p = e.json(&["preset", "template"], None);
    p["name"] = "With your files".into();
    p["permissions"]["filesystem"]["files"] = "rw".into();
    e.json(&["preset", "put"], Some(&p.to_string()));
    let o = e.run(&["--json", "preset", "apply", "With your files", &id], None);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["data"]["applied"], false, "{v}");
    assert_eq!(v["data"]["check"]["shows_places_outside_home"], true, "{v}");
    let o = e.run(&["preset", "apply", "With your files", &id], None);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("outside your home folder"), "{text}");
    assert_eq!(e.json(&["get", &id, "filesystem.files"], None), "none");
    let mut cam = e.json(&["preset", "template"], None);
    cam["name"] = "Camera only".into();
    cam["permissions"]["devices"]["webcam"] = true.into();
    e.json(&["preset", "put"], Some(&cam.to_string()));
    let o = e.run(&["preset", "apply", "Camera only", &id], None);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(!text.contains("outside your home folder"), "{text}");
}

/// `list` refuses a filter word it does not know (exit status 2, naming
/// the words that work) instead of matching nothing, so a misspelt badge
/// never reads as "no app has it". When apps are registered but none
/// matches, it says so, not that no app is registered.
#[test]
fn list_refuses_unknown_filter_words_and_says_when_none_matches() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Kept", "Utility;"), true);
    for (flag, word, named) in [
        ("--badge", "usafe", "protection-missing"),
        ("--sort", "recnt", "recent"),
        ("--risk", "risky", "think-twice"),
    ] {
        let o = e.run(&["--json", "list", flag, word], None);
        assert_eq!(o.status.code(), Some(2), "{flag} {word}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(named), "{flag} {word}: {err}");
    }
    assert_eq!(
        e.list(&["--badge", "changed-outside"]),
        Vec::<String>::new()
    );
    assert_eq!(e.list(&["--risk", "think twice"]), Vec::<String>::new());
    let text = e.text(&["list", "--badge", "unsafe"]);
    assert!(text.contains("No app matches these filters."), "{text}");
    assert!(!text.contains("No apps are registered"), "{text}");
    assert!(!text.contains(&id), "{text}");
}

/// `profile reset --expect` takes the `recommended_fingerprint` that
/// `info` showed: when the recommendation changed since (an update stored
/// a wider one), the reset is refused with `review-out-of-date` even with
/// --yes, and nothing changes. With the fingerprint as it is now, the
/// reset is made.
#[test]
fn profile_reset_of_a_recommendation_no_longer_shown_is_refused() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Calculator", "Utility;"), true);
    e.edit_record(&id, |a| {
        a.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
    });
    let shown = e.json(&["info", &id], None)["recommended_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    e.edit_record(&id, |a| a.recommended.display.x11 = true);
    let before = e.json(&["get", &id], None);
    let o = e.run(
        &[
            "--json", "profile", "reset", &id, "--yes", "--expect", &shown,
        ],
        None,
    );
    assert!(!o.status.success(), "refused");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], "review-out-of-date", "{v}");
    assert_eq!(e.json(&["get", &id], None), before, "nothing changed");

    let now = e.json(&["info", &id], None)["recommended_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(now, shown);
    e.json(&["profile", "reset", &id, "--yes", "--expect", &now], None);
    assert_eq!(e.json(&["get", &id, "network.mode"], None), "full");
    assert_eq!(e.json(&["get", &id, "display.x11"], None), true);
}

/// `remove APP` without --yes removes nothing: it lists what it would
/// remove (the app's private home with its size among it), says that
/// --yes removes it, and the app, its record and its private home stay.
/// With --yes the app and its private home are removed. `remove APP
/// --keep-data` removes the sandbox without --yes and keeps the private
/// home.
#[test]
fn remove_deletes_the_private_home_only_with_yes() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Notes", "Utility;"), true);
    let home = e.root().join("data/homes").join(&id);
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("notes.txt"), "kept until a yes").unwrap();

    let listed = e.json(&["remove", &id], None);
    assert_eq!(listed["done"], false, "{listed}");
    assert_eq!(listed["id"], id.as_str(), "{listed}");
    assert_eq!(
        Path::new(listed["private_home"].as_str().unwrap()),
        home,
        "{listed}"
    );
    assert!(
        listed["private_home_size"].as_u64().unwrap() > 0,
        "{listed}"
    );
    let dirs: Vec<&str> = listed["dirs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap())
        .collect();
    assert!(dirs.contains(&home.to_str().unwrap()), "{listed}");
    let text = e.text(&["remove", &id]);
    assert!(text.contains("This would remove"), "{text}");
    assert!(text.contains("--yes"), "{text}");
    assert!(home.join("notes.txt").is_file(), "the private home stays");
    assert_eq!(e.json(&["info", &id], None)["app"]["id"], id.as_str());

    let removed = e.json(&["remove", &id, "--yes"], None);
    assert_eq!(removed["done"], true, "{removed}");
    assert_eq!(removed["removed"], id.as_str(), "{removed}");
    assert!(!home.exists(), "removed with --yes");
    assert!(e.list(&[]).is_empty(), "no app left");

    let other = e.add(&e.fixture("apps", "Diary", "Utility;"), true);
    let kept = e.root().join("data/homes").join(&other);
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join("diary.txt"), "kept").unwrap();
    let removed = e.json(&["remove", &other, "--keep-data"], None);
    assert_eq!(removed["done"], true, "{removed}");
    assert!(e.list(&[]).is_empty(), "the sandbox is removed");
    assert!(kept.join("diary.txt").is_file(), "its private home is kept");
}

/// `cleanup --data` without --yes deletes nothing: it lists the private
/// data that apps removed with --keep-data left behind and says that
/// --yes deletes it; with --list it deletes nothing even with --yes. With
/// --yes the data is deleted.
#[test]
fn cleanup_deletes_kept_data_only_with_yes() {
    let e = Env::new();
    let id = e.add(&e.fixture("apps", "Notes", "Utility;"), true);
    let home = e.root().join("data/homes").join(&id);
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("notes.txt"), "kept until a yes").unwrap();
    e.json(&["remove", &id, "--keep-data"], None);

    let listed = e.json(&["cleanup", "--data"], None);
    assert_eq!(listed["done"], false, "{listed}");
    assert_eq!(listed["removed"], false, "{listed}");
    assert_eq!(listed["apps"][0]["id"], id.as_str(), "{listed}");
    let text = e.text(&["cleanup", "--data"]);
    assert!(text.contains("--yes"), "{text}");
    let listed = e.json(&["cleanup", "--data", "--list", "--yes"], None);
    assert_eq!(listed["done"], false, "--list never deletes: {listed}");
    assert!(home.join("notes.txt").is_file(), "the kept data stays");

    let deleted = e.json(&["cleanup", "--data", "--yes"], None);
    assert_eq!(deleted["done"], true, "{deleted}");
    assert_eq!(deleted["apps"][0]["id"], id.as_str(), "{deleted}");
    assert!(!home.exists(), "deleted with --yes");
}

/// The code of a `--json` command that must be refused.
fn refusal_code(e: &Env, args: &[&str], stdin: Option<&str>) -> String {
    let mut a = vec!["--json"];
    a.extend_from_slice(args);
    let o = e.run(&a, stdin);
    assert!(!o.status.success(), "{args:?} must be refused");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["ok"], false, "{v}");
    v["code"].as_str().unwrap_or_default().to_string()
}

/// Whether SAM kept anything of an add: a record, or an unpacked copy (or
/// a half-made one) in its unpack folder.
fn anything_added(e: &Env) -> bool {
    let entries = |d: &str| -> Vec<String> {
        fs::read_dir(e.root().join(d))
            .map(|rd| {
                rd.flatten()
                    .map(|x| x.file_name().to_string_lossy().into_owned())
                    .filter(|n| n != ".sam-unpack-folder")
                    .collect()
            })
            .unwrap_or_default()
    };
    !entries("data/apps").is_empty() || !entries("data/extracted").is_empty()
}

/// `add --permissions-stdin` with settings that add the whole home folder,
/// writable (rated Dangerous), to SAM's recommendation is refused with
/// `change-needs-yes` before anything is unpacked: no record and no
/// unpacked copy are left. With --yes the app is added with those
/// settings. The recommendation itself, handed in unchanged, needs no yes.
#[test]
fn add_with_settings_riskier_than_the_recommendation_needs_yes() {
    let e = Env::new();
    let img = e.fixture("apps", "Notes", "Utility;");
    let img = img.to_str().unwrap();
    let recommended = e.json(&["preview", img], None)["recommended"].clone();
    let mut asked = recommended.clone();
    asked["filesystem"]["home"] = true.into();
    asked["filesystem"]["home_access"] = "rw".into();
    let args = ["add", img, "--no-launcher", "--permissions-stdin"];
    assert_eq!(
        refusal_code(&e, &args, Some(&asked.to_string())),
        "change-needs-yes"
    );
    assert!(!anything_added(&e), "nothing is unpacked or saved");

    let added = e.json(
        &["add", img, "--no-launcher", "--permissions-stdin", "--yes"],
        Some(&asked.to_string()),
    );
    let id = added["entry"]["id"].as_str().unwrap().to_string();
    assert_eq!(e.json(&["get", &id, "filesystem.home"], None), true);
    assert_eq!(e.json(&["get", &id, "filesystem.home_access"], None), "rw");

    let other = e.fixture("apps", "Diary", "Utility;");
    let other = other.to_str().unwrap();
    let recommended = e.json(&["preview", other], None)["recommended"].clone();
    e.json(
        &["add", other, "--no-launcher", "--permissions-stdin"],
        Some(&recommended.to_string()),
    );
}

/// `add --preset NAME` with a preset that adds the webcam (rated Think
/// twice) to SAM's recommendation is refused with `change-needs-yes`
/// before anything is unpacked, and added with --yes. A preset with SAM's
/// strictest settings needs no yes. An unknown preset is refused before
/// anything is unpacked as well.
#[test]
fn add_with_a_preset_riskier_than_the_recommendation_needs_yes() {
    let e = Env::new();
    let mut strict = e.json(&["preset", "template"], None);
    strict["name"] = "My strictest".into();
    e.json(&["preset", "put"], Some(&strict.to_string()));
    let mut camera = strict.clone();
    camera["name"] = "With camera".into();
    camera["permissions"]["devices"]["webcam"] = true.into();
    e.json(&["preset", "put"], Some(&camera.to_string()));
    let img = e.fixture("apps", "Notes", "Utility;");
    let img = img.to_str().unwrap();

    let args = ["add", img, "--no-launcher", "--preset", "With camera"];
    assert_eq!(refusal_code(&e, &args, None), "change-needs-yes");
    assert!(!anything_added(&e), "nothing is unpacked or saved");
    let unknown = ["add", img, "--no-launcher", "--preset", "No such preset"];
    refusal_code(&e, &unknown, None);
    assert!(!anything_added(&e), "nothing is unpacked or saved");

    let added = e.json(
        &[
            "add",
            img,
            "--no-launcher",
            "--preset",
            "With camera",
            "--yes",
        ],
        None,
    );
    let id = added["entry"]["id"].as_str().unwrap().to_string();
    assert_eq!(e.json(&["get", &id, "devices.webcam"], None), true);

    let other = e.fixture("apps", "Diary", "Utility;");
    e.json(
        &[
            "add",
            other.to_str().unwrap(),
            "--no-launcher",
            "--preset",
            "My strictest",
        ],
        None,
    );
}
