//! What SAM's other parts answer about the files of a start, for the
//! starts of sam-sandbox's `tests/start_answers/scenarios.rs`, recorded in
//! `start_answers.golden` next to this file: the sandbox check's file
//! checks (`verify::plan`), the places Landlock lets the app write
//! (`kernel::landlock_spec`), a terminal app's start line
//! (`terminal_banner`) and the app page's warnings about files
//! (`sam_core::warnings::evaluate`, with the answers of the page's own
//! plan, `page_plan`). sam-sandbox's own record holds what
//! the sandbox gives for the same starts. Declared inside `launch`, so the
//! test calls the launcher's own functions as they are.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sam_core::warnings::{evaluate, WarningContext};
use sam_core::{AppEntry, Config};

use crate::probe::ProbeTest;

#[cfg(test)]
#[path = "../../sam-sandbox/tests/start_answers/scenarios.rs"]
mod scenarios;

use scenarios::{Norm, Record, Scenario};

/// The record this test holds the answers to.
const RECORDED: &str = include_str!("start_answers.golden");

/// Set for the run of this test in a process of its own.
const CHILD: &str = "SAM_START_ANSWERS_CHILD";

/// This test's full name, for that run.
const NAME: &str = "launch::start_answers_tests::every_consumer_answer_stays_as_recorded";

/// Every answer the sandbox check, Landlock, a terminal app's start line
/// and the app page's warnings give about the files of each recorded start
/// stays exactly as recorded in `start_answers.golden`, for the same
/// starts as sam-sandbox's record of the sandbox itself. The record holds,
/// for each start: the app page's warnings about files and the sandbox
/// check's file checks (both asked before the start prepares anything, as
/// `verify` and `prepare` ask them), then the places Landlock lets the app
/// write and a terminal app's start line (asked after the home protection
/// was prepared, as `prepare` and the start ask them). The answers about
/// the computer's devices, network and desktop are left out: they differ
/// from computer to computer.
///
/// It runs in a process of its own (this test program, started for this
/// one test), because each start sets `HOME`, `XDG_CONFIG_HOME`,
/// `XDG_DATA_HOME`, `SAM_CONFIG_DIR`, `SAM_DATA_DIR` and the current folder,
/// which the other tests of this program, running at the same time, read.
/// That process is ended, and the test fails, when it is not done within
/// ten minutes (it takes about ten seconds).
///
/// A change that alters any of these answers fails here with the first
/// line that differs, and the whole new record is written to the build
/// folder's `tmp` (`target/tmp/sam-runner-start_answers.golden`). When the
/// change is meant, copy that file over `start_answers.golden`; the pull
/// request then names each changed line and why it changed.
#[test]
fn every_consumer_answer_stays_as_recorded() {
    if std::env::var_os(CHILD).is_none() {
        own_process::run(NAME, CHILD);
        return;
    }
    let base = build_tmp();
    let (_keep, root) = scenarios::start_folder(&base);
    let record: String = scenarios::all(&root)
        .iter()
        .map(|s| answers(s, &Norm::new(s)))
        .collect();
    scenarios::compare(
        RECORDED,
        &record,
        &base.join("sam-runner-start_answers.golden"),
    );
}

/// The build folder's `tmp` (cargo's `CARGO_TARGET_TMPDIR`, which it gives
/// only to integration tests): this program lies below the build folder's
/// `debug`, the profile of every test build. Never `/tmp`, where a place
/// reached through a link counts as one where programs outside the sandbox
/// listen.
fn build_tmp() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let target = exe
        .ancestors()
        .find(|a| a.file_name().is_some_and(|n| n == "debug"))
        .and_then(Path::parent)
        .unwrap_or_else(|| exe.parent().unwrap());
    target.join("tmp")
}

/// The answers of the start `s`.
fn answers(s: &Scenario, norm: &Norm) -> String {
    s.enter();
    let ctx = &s.ctx;
    let perms = &ctx.permissions;
    let host = &ctx.host;
    let cfg = Config::default();
    let mut r = Record::start(s.name);
    let running = s.running();
    // Before the start: the app page (and `prepare`, first of all) and
    // the sandbox check (before it prepares its start).
    let sam_runtime = super::sam_runtime_folders(&s.paths);
    // The page's own plan, decided as a preview decides it, of the start
    // without what only a start adds for itself (the files named on the
    // command line, SAM's own binds), as `page_plan` makes it.
    let mut look = ctx.clone();
    look.args.clear();
    look.extra_binds.clear();
    let answers = sam_sandbox::page_answers::page_answers_of(
        &look,
        &sam_sandbox::plan::StartPlan::decide(&look, sam_sandbox::plan::Mode::Look),
    );
    let page = WarningContext {
        app_needs_network: None,
        host: Some(host),
        warn_x11: cfg.security.warn_x11,
        warn_full_home: cfg.security.warn_full_home,
        terminal_program: s.terminal,
        sam_dirs: &ctx.sam_dirs,
        sam_runtime: &sam_runtime,
        folder_places: Some(&ctx.folder_places),
        plan: Some(&answers),
    };
    r.list(
        "warnings about files",
        evaluate(perms, &page)
            .into_iter()
            .filter(|w| {
                w.key
                    .as_deref()
                    .is_some_and(|k| k.starts_with("filesystem."))
                    || ["own-place-links", "secrets-exposed", "terminal-program"]
                        .contains(&w.code.as_str())
            })
            .map(|w| {
                norm.text(&format!(
                    "{:?} {} {}: {}: {}",
                    w.severity,
                    w.code,
                    w.key.as_deref().unwrap_or("-"),
                    w.title,
                    w.message
                ))
            }),
    );
    // The places the start's checks may name by identity: its own folder
    // and what lies below it, and the places outside it it names itself.
    let mut known = scenarios::identities(&s.root);
    for p in s.exact.iter().chain(&s.below) {
        if let Some(id) = crate::probe::identity(p) {
            known.entry(id).or_insert_with(|| p.clone());
        }
    }
    // The sandbox check planned before the start, as `verify` plans it,
    // and run as the start's plan has it ([`crate::verify::at_the_start`]).
    let checks = crate::verify::plan(perms, &cfg, &s.paths, host);
    // The start, as `prepare` runs it: the home protection made first
    // (the home watch and the other answers before Landlock's places only
    // read), then Landlock's places; the start line comes after it.
    let plan = sam_sandbox::plan::StartPlan::decide(ctx, sam_sandbox::plan::Mode::Hold);
    r.list(
        "sandbox check",
        crate::verify::at_the_start(checks, &plan, perms, &cfg, &s.paths, host)
            .checks
            .iter()
            .flat_map(|c| check(&c.id, &c.title, &c.test, &known, norm)),
    );
    if let Err(e) = sam_sandbox::prepare_home_protection_alongside(ctx, &plan, &running) {
        r.line("the home protection stops the start", format!("{e:#}"));
    }
    let landlock = crate::kernel::landlock_spec(
        perms,
        host,
        &format!("/run/user/{}", host.uid),
        &sam_sandbox::writable_user_folders(ctx, &plan),
        &sam_sandbox::writable_extra_folders(&plan),
        &super::launch_writable_paths(ctx, &plan),
    );
    r.list("landlock reads", landlock.read.iter().map(|p| norm.path(p)));
    r.list(
        "landlock writes",
        landlock.write.iter().map(|p| norm.path(p)),
    );
    let app = AppEntry {
        name: ctx.app_name.clone(),
        ..Default::default()
    };
    r.line(
        "start line",
        norm.text(&super::terminal_banner_of(&app, ctx, &plan)),
    );
    r.end()
}

/// The ids of the sandbox check's checks about files, the app's own home
/// apart from the home (the whole home's reading kind) and that it is not
/// the home among them.
const FILE_CHECKS: &[&str] = &[
    "home",
    crate::file_checks::OWN_HOME_ID,
    crate::file_checks::OWN_HOME_NOT_HOME_ID,
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "desktop",
    "custom",
    "keys",
    "persist",
    "socket",
];

/// A check of the sandbox check about the start's files, as the record
/// writes it; nothing for the other checks. A folder check gets a second
/// line naming the place whose identity it expects (its device and inode,
/// which differ at each run, are written as that place): the place in
/// `known` with it, `none`, or a place outside the start.
fn check(
    id: &str,
    title: &str,
    test: &ProbeTest,
    known: &BTreeMap<(u64, u64), PathBuf>,
    norm: &Norm,
) -> Vec<String> {
    if !FILE_CHECKS.contains(&id) {
        return Vec::new();
    }
    let identity = match test {
        ProbeTest::Folder {
            host_id: Some(id), ..
        } => Some(
            known
                .get(id)
                .map_or("a place outside the start".to_string(), |p| norm.path(p)),
        ),
        ProbeTest::Folder { host_id: None, .. } => Some("none".to_string()),
        _ => None,
    };
    let (what, path): (String, &Path) = match test {
        ProbeTest::Folder { path, expect, .. } => {
            (format!("folder, expects {expect:?}"), path.as_path())
        }
        ProbeTest::NotWritable { path } => ("not writable".into(), path.as_path()),
        ProbeTest::Unreadable { path } => ("unreadable".into(), path.as_path()),
        ProbeTest::Present { path, expect } => (format!("present: {expect}"), path.as_path()),
        _ => return Vec::new(),
    };
    std::iter::once(norm.text(&format!("{id} ({title}): {} {what}", path.display())))
        .chain(identity.map(|i| format!("  identity: {i}")))
        .collect()
}

/// The run of a test in a process of its own (also the sandbox check's
/// test of user folders under another config folder). Test code only, as
/// the whole module; marked here as well, so SAM's checks of its program
/// code read it as test code.
#[cfg(test)]
pub(crate) mod own_process {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// How long that run may take (it takes about ten seconds).
    const DEADLINE: Duration = Duration::from_secs(600);

    /// How long its output may still take once it has ended: a process it
    /// started could hold the pipes open (none does).
    const OUTPUT_DEADLINE: Duration = Duration::from_secs(10);

    /// Runs the test named exactly `name` alone, in a new process of this
    /// test program with the variable `var` set. Fails with the first line
    /// of its failure when it fails, and ends it and fails when it is not
    /// done by the deadline.
    pub fn run(name: &str, var: &str) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact"])
            .env(var, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Read while it runs, so a full pipe never holds it up.
        let read = |mut from: Box<dyn Read + Send>| {
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = from.read_to_string(&mut text);
                text
            })
        };
        let out = read(Box::new(child.stdout.take().unwrap()));
        let err = read(Box::new(child.stderr.take().unwrap()));
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if start.elapsed() > DEADLINE {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let ended = Instant::now();
        while !(out.is_finished() && err.is_finished()) && ended.elapsed() < OUTPUT_DEADLINE {
            std::thread::sleep(Duration::from_millis(50));
        }
        let take = |reader: std::thread::JoinHandle<String>| {
            if reader.is_finished() {
                reader.join().unwrap_or_default()
            } else {
                "(its output was still held open by another process)".to_string()
            }
        };
        let said = take(out) + &take(err);
        let Some(status) = status else {
            panic!(
                "the run of this test in a process of its own was not done after {} s and was ended:\n{said}",
                DEADLINE.as_secs()
            );
        };
        let first = said
            .lines()
            .skip_while(|l| !l.contains("panicked at"))
            .nth(1)
            .unwrap_or("the run of this test in a process of its own failed");
        assert!(
            status.success() && said.contains("1 passed"),
            "{first}\n\nThe run in a process of its own ended with {status}:\n{said}"
        );
    }
}
