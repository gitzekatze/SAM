//! Real starts through SAM's command line with places SAM's helper checks
//! before the app runs: many files opened with the app, more than the
//! number of files a program may open by default, are each held and
//! checked, while the app keeps the limit it would have had. Skipped where
//! Bubblewrap cannot run (fails where every test must run).
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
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

/// SAM's programs of this build, with a home and SAM's folders beside the
/// test program (never below /tmp, where SAM refuses grants), and one app.
/// The programs are not copied: a copy made while the other test of this
/// file starts a program can be busy for writing when it is run.
struct Setup {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    env: Vec<(&'static str, PathBuf)>,
    id: String,
}

impl Setup {
    /// `None` (a skip, which fails where every test must run) without a
    /// working Bubblewrap.
    fn new(apprun: &str) -> Option<(Setup, sam_runner::contracts::Guard)> {
        if !bwrap_works() {
            sam_runner::contracts::skip("bubblewrap cannot run here")
                .unwrap_or_else(|e| panic!("{e}"));
            return None;
        }
        let guard = sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
        let exe = std::env::current_exe().unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("place-starts-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        assert!(!root.starts_with("/tmp"), "{}", root.display());
        let home = root.join("home");
        for d in [root.join("config"), home.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        let env = vec![
            ("SAM_CONFIG_DIR", root.join("config")),
            ("SAM_DATA_DIR", root.join("data")),
            ("SAM_APPLICATIONS_DIR", root.join("applications")),
            ("HOME", home.clone()),
            ("XDG_CONFIG_HOME", home.join(".config")),
            ("XDG_DATA_HOME", home.join(".local/share")),
        ];
        let mut s = Setup {
            _tmp: tmp,
            root,
            home,
            env,
            id: String::new(),
        };
        let script = s.root.join("apprun");
        fs::write(&script, apprun).unwrap();
        let img = s.root.join("Many-1.0-x86_64.AppImage");
        let made = s.sam(&[
            "dev",
            "make-fixture",
            "--name",
            "Many",
            "--apprun",
            script.to_str().unwrap(),
            img.to_str().unwrap(),
        ]);
        assert!(made.status.success(), "{}", text(&made));
        let added = s.sam(&["add", img.to_str().unwrap(), "--no-launcher", "--accept"]);
        assert!(added.status.success(), "{}", text(&added));
        s.id = json(&s.sam(&["--json", "list"]))["data"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        Some((s, guard))
    }

    /// The command for SAM's program `name` with this setup's folders.
    fn command(&self, name: &str) -> Command {
        self.command_at(Path::new(match name {
            "sam-jail-run" => env!("CARGO_BIN_EXE_sam-jail-run"),
            _ => env!("CARGO_BIN_EXE_sam-jail"),
        }))
    }

    /// The command for the program at `program` with this setup's folders.
    fn command_at(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env("PATH", "/usr/bin:/bin");
        sam_runner::testenv::isolate_command(&mut c, &self.root.join("sam"));
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c.stdin(Stdio::null());
        c
    }

    fn sam(&self, args: &[&str]) -> Output {
        self.command("sam-jail").args(args).output().unwrap()
    }

    /// Sets each `(key, value)` of the app's settings and confirms them.
    fn set(&self, settings: &[(&str, &str)]) {
        for (key, value) in settings {
            let set = self.sam(&["set", &self.id, key, value, "--yes"]);
            assert!(set.status.success(), "{key}: {}", text(&set));
        }
        let reviewed = self.sam(&["review", &self.id]);
        assert!(reviewed.status.success(), "{}", text(&reviewed));
    }
}

/// `sam-jail` with `args`, started with the soft limit of open files
/// `soft` and the hard limit `hard` (the computer's own when `None`).
fn sam_limited(s: &Setup, args: &[&str], soft: u64, hard: Option<u64>) -> Output {
    let mut c = s.command("sam-jail");
    c.args(args);
    // SAFETY: between fork and exec only getrlimit and setrlimit, which are
    // async-signal-safe, on a struct of this closure's own.
    unsafe {
        c.pre_exec(move || {
            let mut lim: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            lim.rlim_cur = soft;
            if let Some(h) = hard {
                lim.rlim_max = h;
            }
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    c.output().unwrap()
}

/// `n` files in `dir`, each named on the command line.
fn files(dir: &Path, n: usize) -> Vec<String> {
    fs::create_dir_all(dir).unwrap();
    (0..n)
        .map(|i| {
            let f = dir.join(format!("f{i}.txt"));
            fs::write(&f, "x\n").unwrap();
            f.to_str().unwrap().to_string()
        })
        .collect()
}

/// SAM holds one handle per checked place while the sandbox is built, so a
/// start that opens more files with the app than SAM may hold by default
/// (here 120 files under a soft limit of 64) raises SAM's own soft limit
/// toward the hard one: each file is bound and checked, and the app still
/// gets the soft limit SAM was started with. When even the hard limit is
/// too small, the start ends with a plain message before anything runs,
/// never with a place left unchecked.
#[test]
fn a_start_with_more_opened_files_than_the_soft_limit_checks_each_of_them() {
    let Some((s, _guard)) = Setup::new(
        "#!/bin/sh\necho \"LIMIT=$(ulimit -n)\"\nn=0\nfor f in \"$@\"; do [ -r \"$f\" ] && n=$((n+1)); done\necho \"READ=$n\"\n",
    ) else {
        return;
    };
    s.set(&[("filesystem.opened_files", "ro")]);
    let names = files(&s.home.join("many"), 120);
    let mut args: Vec<&str> = vec!["run", &s.id, "--"];
    args.extend(names.iter().map(String::as_str));
    let run = sam_limited(&s, &args, 64, None);
    let said = text(&run);
    assert!(run.status.success(), "{said}");
    assert!(said.contains("READ=120"), "every file is shared: {said}");
    assert!(
        said.contains("LIMIT=64"),
        "the app keeps the soft limit: {said}"
    );
    let last = json(&s.sam(&["--json", "info", &s.id]))["data"]["entry"]["last_launch"].clone();
    // The 120 files, the app's own home kept between starts and the
    // AppImage file.
    assert!(
        last["enforcement"]
            .as_str()
            .is_some_and(|e| e.contains("places: 122 checked")),
        "{last}"
    );

    // The hard limit too small for the handles: a plain refusal.
    let mut json_args = vec!["--json"];
    json_args.extend(args.iter().copied());
    let refused = sam_limited(&s, &json_args, 64, Some(64));
    let said = text(&refused);
    assert!(!refused.status.success(), "{said}");
    let why = json(&refused)["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        why.contains("122 files and folders") && why.contains("(64)"),
        "{why}"
    );
    assert!(!said.contains("READ="), "the app did not run: {said}");
}

/// A start whose granted folder another program swaps for a link to the
/// start places while SAM prepares it ends before the app runs, and every
/// way SAM tells it offers only a new start: from the menu (`sam-jail-run`)
/// a plain notification without a button, naming the folder, and an exit
/// code of its own (how SAM's window answers it, from the app's record:
/// `the_window_answers_a_start_from_sams_record_not_from_the_exit_code`);
/// on the command line the message without a hint to repair, and with
/// `--json` its own code. The app's record keeps its last start that ran
/// and holds the try beside it, naming the folder, so the app list shows
/// no *Broken* badge and names no problem. A stand-in Bubblewrap makes the
/// swap right before the computer's own Bubblewrap runs.
#[test]
fn a_place_that_changed_during_the_start_offers_only_to_try_again() {
    let Some((s, _guard)) = Setup::new("#!/bin/sh\n: > \"$HOME/work/proj/ran\" && echo RAN=yes\n")
    else {
        return;
    };
    let (proj, autostart) = (s.home.join("work/proj"), s.home.join(".config/autostart"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&autostart).unwrap();
    s.set(&[("filesystem.custom_write", proj.to_str().unwrap())]);
    // The control: an ordinary start, now the app's last start.
    let ok = s.sam(&["run", &s.id]);
    assert!(
        ok.status.success() && proj.join("ran").exists(),
        "{}",
        text(&ok)
    );
    fs::remove_file(proj.join("ran")).unwrap();
    let real = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap();
    let tools = s.root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let notices = s.root.join("notices");
    for (name, script) in [
        (
            "bwrap",
            format!(
                "#!/bin/sh\nif [ \"$1\" = --json-status-fd ]; then mv {p} {p}.away && ln -s {a} {p}; fi\nexec {real} \"$@\"\n",
                p = proj.display(),
                a = autostart.display()
            ),
        ),
        (
            "notify-send",
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> {}\n", notices.display()),
        ),
    ] {
        let at = tools.join(name);
        fs::write(&at, script).unwrap();
        fs::set_permissions(&at, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let with_tools = |name: &str, args: &[&str]| {
        let mut c = s.command(name);
        c.args(args)
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
            .env("SAM_TRUST_TOOLS_IN", &tools);
        c.output().unwrap()
    };
    let put_back = || {
        fs::remove_file(&proj).unwrap();
        fs::rename(s.home.join("work/proj.away"), &proj).unwrap();
    };
    let mut failures = Vec::new();
    let offers_more = |said: &str| {
        ["repair", "anyway", "Fix", "try: "]
            .into_iter()
            .find(|w| said.contains(w))
    };

    // From the menu.
    let menu = with_tools("sam-jail-run", &["--app-id", &s.id]);
    put_back();
    let said = text(&menu);
    if menu.status.code() != Some(sam_core::error::EXIT_PLACE_CHANGED) {
        failures.push(format!("menu: exit code {:?}: {said}", menu.status.code()));
    }
    let shown = fs::read_to_string(&notices).unwrap_or_default();
    if !(shown.contains("~/work/proj") && shown.contains("Try again.")) {
        failures.push(format!(
            "menu: the notification names the folder: {shown:?}"
        ));
    }
    if shown.contains("--action") || offers_more(&shown).is_some() {
        failures.push(format!(
            "menu: the notification offers more than trying again: {shown:?}"
        ));
    }
    if autostart.join("ran").exists() || said.contains("RAN=yes") {
        failures.push(format!("menu: the app ran: {said}"));
    }

    // On the command line, and with --json.
    let cli = with_tools("sam-jail", &["run", &s.id]);
    put_back();
    let said = text(&cli);
    if cli.status.success() || !said.contains("~/work/proj") || !said.contains("Try again.") {
        failures.push(format!("command line: {said}"));
    }
    if let Some(w) = offers_more(&said) {
        failures.push(format!("command line: the message offers {w:?}: {said}"));
    }
    let answer = json(&with_tools("sam-jail", &["--json", "run", &s.id]));
    put_back();
    if answer["code"] != "place-changed" {
        failures.push(format!("--json: {answer}"));
    }

    // The app's record keeps the control as its last start that ran and
    // holds the try beside it, with the place (owner decision A).
    let info = json(&s.sam(&["--json", "info", &s.id]));
    let entry = &info["data"]["entry"];
    if entry["last_launch"]["success"] != true
        || entry["stopped_try"]["place"] != proj.to_str().unwrap()
        || info["data"]["app"]["badge"] == "broken"
        || !info["data"]["app"]["last_problem"].is_null()
    {
        failures.push(format!("the app's record: {info}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A try the place check stops never takes the place of the last start
/// that ran (owner decision A of 2026-11-30). After a real start without
/// SAM's helper, started anyway, so without the syscall filter, the place
/// check and Landlock where the kernel has it (the syscall filter SAM wants
/// on every kernel), a try with the helper whose granted folder another
/// program swaps for another folder is stopped; the app's record still
/// holds that start with its missing layers, so the list's badge stays
/// *Protection missing* (as the page's header, which reads the same
/// record, stays amber), the list names no problem, and the try is kept
/// beside it with its place.
#[test]
fn a_stopped_try_keeps_the_verdicts_of_the_last_start_that_ran() {
    let Some((s, _guard)) = Setup::new("#!/bin/sh\n: > \"$HOME/work/proj/ran\" && echo RAN=yes\n")
    else {
        return;
    };
    // With SAM installed in /usr, sam-jail finds that helper on the PATH,
    // so a start without it cannot be shown on this computer.
    if ["/usr/bin/sam-jail-run", "/bin/sam-jail-run"]
        .iter()
        .any(|p| Path::new(p).exists())
    {
        sam_runner::contracts::skip(
            "an installed SAM's helper is in /usr/bin, so a start without it cannot be shown here",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let (proj, decoy) = (s.home.join("work/proj"), s.home.join("work/decoy"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&decoy).unwrap();
    s.set(&[("filesystem.custom_write", proj.to_str().unwrap())]);
    // SAM's command line without its helper beside it: a hard link, never
    // a copy, which can be busy for writing when it is run.
    let alone = s.root.join("alone");
    fs::create_dir_all(&alone).unwrap();
    fs::hard_link(env!("CARGO_BIN_EXE_sam-jail"), alone.join("sam-jail")).unwrap();
    let first = s
        .command_at(&alone.join("sam-jail"))
        .args(["run", "--start-anyway", &s.id])
        .output()
        .unwrap();
    assert!(
        first.status.success() && proj.join("ran").exists(),
        "{}",
        text(&first)
    );
    fs::remove_file(proj.join("ran")).unwrap();
    let before = json(&s.sam(&["--json", "info", &s.id]));
    let lacking = before["data"]["entry"]["last_launch"].clone();
    assert!(
        lacking["missing_layers"]
            .as_array()
            .is_some_and(|m| m.iter().any(|l| l == "seccomp")),
        "{before}"
    );
    assert_eq!(
        before["data"]["app"]["badge"], "protection-missing",
        "{before}"
    );

    let real = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap();
    let tools = s.root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let bwrap = tools.join("bwrap");
    fs::write(
        &bwrap,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --json-status-fd ]; then mv {p} {p}.away && mv {d} {p}; fi\nexec {real} \"$@\"\n",
            p = proj.display(),
            d = decoy.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&bwrap, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let tried = s
        .command("sam-jail")
        .args(["run", &s.id])
        .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
        .env("SAM_TRUST_TOOLS_IN", &tools)
        .output()
        .unwrap();
    let said = text(&tried);
    assert!(
        !tried.status.success() && said.contains("~/work/proj") && !said.contains("RAN=yes"),
        "the try is stopped: {said}"
    );

    let after = json(&s.sam(&["--json", "info", &s.id]));
    let mut failures = Vec::new();
    if after["data"]["entry"]["last_launch"] != lacking {
        failures.push(format!("the last start that ran is kept: {after}"));
    }
    if after["data"]["app"]["badge"] != "protection-missing" {
        failures.push(format!(
            "the badge stays: {}",
            after["data"]["app"]["badge"]
        ));
    }
    if !after["data"]["app"]["last_problem"].is_null() {
        failures.push(format!(
            "the list names a problem: {}",
            after["data"]["app"]
        ));
    }
    if after["data"]["entry"]["stopped_try"]["place"] != proj.to_str().unwrap() {
        failures.push(format!("the try is kept beside it: {after}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An extra folder another program pointed elsewhere since the person
/// granted it stops the start before the app runs (decision 7 of
/// 2026-11-23), read-only or writable, also a plain folder replaced by a
/// link and a writable folder whose link now leads to a start place: the
/// app never runs; from the menu (as SAM's window starts it) the start
/// ends with the exit code of a place that changed and a notification
/// naming both places, and with `--json` with its code; the try is kept
/// with both places, which `info` lists; with the link put back the start
/// works again and the try is gone; a confirmation with `review --seen`
/// stores the places the try recorded, and the next start shows the new
/// places, the writable folder now leading to a start place
/// (`~/.config/autostart`) read-only. Re-pointed while the start is being
/// built, after SAM's one look, the link is never followed: the new place
/// is never bound.
#[test]
fn an_extra_folder_pointed_elsewhere_since_it_was_granted_stops_the_start() {
    // The app lists what it sees of each place (a file named after the
    // place lies in it) and tries to leave a file in the start place.
    let Some((s, _guard)) = Setup::new(
        "#!/bin/sh\nfor d in music docs notes other; do ls \"$HOME/../places/$d\" 2>/dev/null; done\nls \"$HOME/.config/autostart\" 2>/dev/null\n( : > \"$HOME/.config/autostart/planted\" ) 2>/dev/null\necho RAN=yes\n",
    ) else {
        return;
    };
    let places = s.root.join("places");
    for d in ["music", "docs", "notes", "other"] {
        fs::create_dir_all(places.join(d)).unwrap();
        fs::write(places.join(d).join(format!("in-{d}")), "").unwrap();
    }
    fs::create_dir_all(s.home.join("work")).unwrap();
    let autostart = s.home.join(".config/autostart");
    fs::create_dir_all(&autostart).unwrap();
    fs::write(autostart.join("in-autostart"), "").unwrap();
    let repoint = |at: &Path, to: &Path| {
        let _ = fs::remove_file(at);
        std::os::unix::fs::symlink(to, at).unwrap();
    };
    repoint(&s.home.join("Music"), &places.join("music"));
    repoint(&s.home.join("Notes"), &places.join("notes"));
    // Written with a trailing `/` and with `/./`: stored cleaned.
    s.set(&[
        ("filesystem.custom_write", "~/Music/,~/./work"),
        ("filesystem.custom_read", "~/Notes"),
    ]);
    let info = || json(&s.sam(&["--json", "info", &s.id]))["data"].clone();
    let shown = info();
    let entry = &shown["entry"];
    assert_eq!(
        entry["profile"]["permissions"]["filesystem"]["custom_write"],
        serde_json::json!(["~/Music", "~/work"]),
        "{shown}"
    );
    let place = |d: &str| places.join(d).to_str().unwrap().to_string();
    assert_eq!(entry["folder_places"]["~/Music"], place("music"), "{shown}");
    assert_eq!(entry["folder_places"]["~/Notes"], place("notes"), "{shown}");
    // What the app saw: the places it listed.
    let saw = |o: &Output, d: &str| String::from_utf8_lossy(&o.stdout).contains(&format!("in-{d}"));
    let ok = s.sam(&["run", &s.id]);
    assert!(
        ok.status.success() && saw(&ok, "music") && saw(&ok, "notes") && !saw(&ok, "docs"),
        "{}",
        text(&ok)
    );

    // Stand-ins in a folder SAM is told to trust: a notification that
    // writes down what it shows, and later a Bubblewrap.
    let tools = s.root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let notices = s.root.join("notices");
    let tool = |name: &str, script: String| {
        let at = tools.join(name);
        fs::write(&at, script).unwrap();
        fs::set_permissions(&at, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    };
    tool(
        "notify-send",
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> {}\n",
            notices.display()
        ),
    );
    let with_tools = |name: &str, args: &[&str]| {
        s.command(name)
            .args(args)
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
            .env("SAM_TRUST_TOOLS_IN", &tools)
            .output()
            .unwrap()
    };

    // Pointed elsewhere by another program: stopped, nothing ran. From the
    // menu (as SAM's window starts it) with the exit code of a place that
    // changed and a notification naming both places; on the command line
    // with both places and, with `--json`, the code of a place that
    // changed. Nothing offers to start anyway.
    repoint(&s.home.join("Music"), &places.join("docs"));
    let menu = with_tools("sam-jail-run", &["--app-id", &s.id]);
    let said = text(&menu);
    assert_eq!(
        menu.status.code(),
        Some(sam_core::error::EXIT_PLACE_CHANGED),
        "{said}"
    );
    assert!(!said.contains("RAN=yes"), "the app ran: {said}");
    let note = fs::read_to_string(&notices).unwrap_or_default();
    assert!(
        note.contains("~/Music") && note.contains(&place("docs")) && !note.contains("--action"),
        "{note:?}"
    );
    let answer = json(&s.sam(&["--json", "run", &s.id]));
    assert_eq!(answer["code"], "place-changed", "{answer}");
    let stopped = s.sam(&["run", &s.id]);
    let said = text(&stopped);
    assert!(
        !stopped.status.success() && !said.contains("RAN=yes"),
        "the app ran: {said}"
    );
    assert!(
        said.contains("~/Music") && said.contains(&place("docs")) && !said.contains("anyway"),
        "{said}"
    );
    let shown = info();
    let moved = &shown["entry"]["stopped_try"]["moved_folders"];
    assert_eq!(moved[0]["folder"], "~/Music", "{shown}");
    assert_eq!(moved[0]["was"], place("music"), "{shown}");
    assert_eq!(moved[0]["now"], place("docs"), "{shown}");
    assert_eq!(
        shown["moved_folders"].as_array().map(Vec::len),
        Some(1),
        "{shown}"
    );
    let human = text(&s.sam(&["info", &s.id]));
    assert!(human.contains("lead somewhere else now"), "{human}");

    // Put back: the start works and the try is gone.
    repoint(&s.home.join("Music"), &places.join("music"));
    let ok = s.sam(&["run", &s.id]);
    assert!(
        ok.status.success() && saw(&ok, "music") && !saw(&ok, "docs"),
        "{}",
        text(&ok)
    );
    assert!(info()["entry"]["stopped_try"].is_null());

    // Three at once: the read-only one, a plain folder made a link, and
    // the writable one now leading to a start place.
    repoint(&s.home.join("Notes"), &places.join("other"));
    fs::remove_dir(s.home.join("work")).unwrap();
    repoint(&s.home.join("work"), &places.join("docs"));
    repoint(&s.home.join("Music"), &autostart);
    let stopped = s.sam(&["run", &s.id]);
    let said = text(&stopped);
    assert!(
        !stopped.status.success() && !said.contains("RAN=yes"),
        "{said}"
    );
    assert!(said.contains("2 more extra folders"), "{said}");
    let shown = info();
    let mut moved: Vec<String> = shown["entry"]["stopped_try"]["moved_folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["folder"].as_str().unwrap().to_string())
        .collect();
    moved.sort();
    assert_eq!(moved, ["~/Music", "~/Notes", "~/work"], "{shown}");
    // Confirmed as shown: the places the try recorded.
    let seen = shown["review_fingerprint"].as_str().unwrap().to_string();
    let confirmed = s.sam(&["review", &s.id, "--seen", &seen]);
    let said = text(&confirmed);
    assert!(confirmed.status.success(), "{said}");
    assert!(
        said.contains("From now on") && said.contains(&place("docs")),
        "{said}"
    );
    let shown = info();
    assert!(shown["entry"]["stopped_try"].is_null(), "{shown}");
    assert_eq!(
        shown["entry"]["folder_places"]["~/Notes"],
        place("other"),
        "{shown}"
    );
    assert_eq!(
        shown["entry"]["folder_places"]["~/work"],
        place("docs"),
        "{shown}"
    );
    assert_eq!(
        shown["entry"]["folder_places"]["~/Music"],
        fs::canonicalize(&autostart).unwrap().to_str().unwrap(),
        "{shown}"
    );
    let ok = s.sam(&["run", &s.id]);
    assert!(
        ok.status.success() && saw(&ok, "docs") && saw(&ok, "other") && !saw(&ok, "music"),
        "{}",
        text(&ok)
    );
    // The start place is shown, read-only: the app cannot leave a file
    // there.
    assert!(saw(&ok, "autostart"), "{}", text(&ok));
    assert!(!autostart.join("planted").exists(), "{}", text(&ok));

    // Re-pointed while Bubblewrap starts, after SAM's one look: the new
    // place is never bound.
    let real = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap();
    tool(
        "bwrap",
        format!(
            "#!/bin/sh\nif [ \"$1\" = --json-status-fd ]; then rm {w} && ln -s {d} {w}; fi\nexec {real} \"$@\"\n",
            w = s.home.join("work").display(),
            d = places.join("notes").display()
        ),
    );
    let swapped = with_tools("sam-jail", &["run", &s.id]);
    assert!(
        fs::read_link(s.home.join("work")).unwrap() == places.join("notes"),
        "the swap ran: {}",
        text(&swapped)
    );
    assert!(
        !saw(&swapped, "notes"),
        "the new place was bound: {}",
        text(&swapped)
    );
}
