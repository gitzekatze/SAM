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
        let program = match name {
            "sam-jail-run" => env!("CARGO_BIN_EXE_sam-jail-run"),
            _ => env!("CARGO_BIN_EXE_sam-jail"),
        };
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
    assert!(
        last["enforcement"]
            .as_str()
            .is_some_and(|e| e.contains("places: 120 checked")),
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
        why.contains("120 files and folders") && why.contains("(64)"),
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
/// `--json` its own code. The app's record holds the start as one the
/// place check ended, naming the folder, with nothing to repair, so the
/// app list shows no *Broken* badge. A stand-in Bubblewrap makes the swap
/// right before the computer's own Bubblewrap runs.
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

    // The app's record names the place, with nothing to repair.
    let info = json(&s.sam(&["--json", "info", &s.id]));
    let last = &info["data"]["entry"]["last_launch"];
    if last["place_changed"]["place"] != proj.to_str().unwrap()
        || last["sandbox_failure"] != false
        || last["findings"] != serde_json::json!([])
        || info["data"]["app"]["badge"] == "broken"
    {
        failures.push(format!("the app's record: {info}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
