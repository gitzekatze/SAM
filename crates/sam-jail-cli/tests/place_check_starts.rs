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

/// SAM and its helper side by side in a folder of their own, with a home
/// and SAM's folders beside the test program (never below /tmp, where SAM
/// refuses grants), and one app.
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
        for d in [root.join("bin"), root.join("config"), home.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        fs::copy(env!("CARGO_BIN_EXE_sam-jail"), root.join("bin/sam-jail")).unwrap();
        fs::copy(
            env!("CARGO_BIN_EXE_sam-jail-run"),
            root.join("bin/sam-jail-run"),
        )
        .unwrap();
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
        let mut c = Command::new(self.root.join("bin").join(name));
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
