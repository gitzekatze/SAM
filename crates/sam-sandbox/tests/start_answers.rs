//! Every answer SAM's per-start code gives, for the starts of
//! `start_answers/scenarios.rs`, recorded in `start_answers.golden`, so a
//! later change shows exactly which answers it changes. In its own file
//! because it sets `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
//! `SAM_CONFIG_DIR`, `SAM_DATA_DIR` and the current folder of the test
//! process for each start.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

#[path = "start_answers/scenarios.rs"]
mod scenarios;

use std::path::{Path, PathBuf};

use sam_sandbox::plan::{Mode, StartPlan};
use sam_sandbox::{Bubblewrap, HomeWatch};
use scenarios::{Norm, Record, Scenario};

/// The record this test holds the answers to.
const RECORDED: &str = include_str!("start_answers.golden");

/// Every answer SAM's per-start code gives about the files of each recorded
/// start stays exactly as recorded in `start_answers.golden`. The record
/// holds, for
/// each start, in the order a start asks them (sam-runner's `prepare`):
/// whether it can write a start place, what preparing the home protection
/// made, the home watch (`HomeWatch::to_lines`, its paths decoded), the
/// sandbox's mounts and settings that name the start's files (each option
/// with its values, in the order Bubblewrap gets them; also any that names
/// exactly a folder above the start's own, such as `/`) or the reason it
/// refuses, its notes, and the lists the start line and the sandbox check
/// take (`opened_paths`, `withheld_opened_paths`, `shown_extra_folders`,
/// `shown_user_folders`, `sams_folders`). Mounts of the computer's own
/// system, its devices and sockets, and forwarded variables are left out:
/// they differ from computer to computer.
///
/// A change that alters any of these answers fails here with the first
/// line that differs, and the whole new record is written to
/// `CARGO_TARGET_TMPDIR` (`target/tmp/sam-sandbox-start_answers.golden`).
/// When the change is meant, copy that file over `start_answers.golden`;
/// the pull request then names each changed line and why it changed.
#[test]
fn every_start_answer_stays_as_recorded() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let (_keep, root) = scenarios::start_folder(&base);
    let record: String = scenarios::all(&root)
        .iter()
        .map(|s| answers(s, &Norm::new(s)))
        .collect();
    scenarios::compare(
        RECORDED,
        &record,
        &base.join("sam-sandbox-start_answers.golden"),
    );
}

/// The answers of the start `s`, asked in the order sam-runner's
/// `prepare` asks them: the start's one plan decided first and holding its
/// places, then whether the start can write a start place, the home
/// protection made before the start, the home watch taken after it ("so
/// they do not count as new"), and the command built last, all from that
/// plan.
fn answers(s: &Scenario, norm: &Norm) -> String {
    s.enter();
    let ctx = &s.ctx;
    let mut r = Record::start(s.name);
    let running = s.running();
    let before = scenarios::files(&s.root);
    let mut plan = StartPlan::decide(ctx, Mode::Hold);
    plan.hold();
    r.line("writes start places", plan.writes_start_places());
    // Only in a start with one: every other start's record stays as it was.
    let moved = plan.moved_folders();
    if !moved.is_empty() {
        r.list(
            "extra folders that lead elsewhere than when granted (the start stops)",
            moved.iter().map(|m| {
                norm.text(&format!(
                    "{} ({}): was {}, now {}",
                    m.folder,
                    if m.write { "writable" } else { "read-only" },
                    m.was.as_deref().unwrap_or("not remembered"),
                    m.now.as_deref().unwrap_or("not text"),
                ))
            }),
        );
    }
    if let Err(e) = sam_sandbox::prepare_home_protection_alongside(ctx, &plan, &running) {
        r.line("the home protection stops the start", format!("{e:#}"));
    }
    let prepared = scenarios::files(&s.root);
    r.list(
        "made by the home protection",
        scenarios::made(&before, &prepared, norm),
    );
    match HomeWatch::before_alongside(ctx, &plan, &running) {
        Some(w) => r.list(
            "home watch",
            w.to_lines().iter().map(|l| norm.text(&decoded(l))),
        ),
        None => r.line("home watch", "none"),
    }
    let built = Bubblewrap.build_from(ctx, &plan);
    plan.release();
    match built {
        Ok(cmd) => {
            r.line("command", "built");
            r.list(
                "mounts and settings",
                groups(&cmd.args)
                    .into_iter()
                    .filter(|g| g[1..].iter().any(|v| norm.names(v)))
                    .map(|g| norm.text(&g.join(" "))),
            );
            r.list("notes", cmd.notes.iter().map(|n| norm.text(n)));
        }
        Err(e) => r.line(
            "command",
            format!("refused: {}", norm.text(&format!("{e:#}"))),
        ),
    }
    r.list(
        "opened paths",
        sam_sandbox::opened_paths(ctx)
            .iter()
            .map(|(p, rw)| format!("{} {}", norm.path(p), access(*rw))),
    );
    r.list(
        "withheld opened paths",
        sam_sandbox::withheld_opened_paths(ctx)
            .iter()
            .map(|p| norm.path(p)),
    );
    r.list(
        "shown extra folders",
        sam_sandbox::shown_extra_folders(ctx)
            .iter()
            .map(|f| norm.text(f)),
    );
    r.list(
        "shown user folders",
        sam_sandbox::shown_user_folders(ctx)
            .iter()
            .map(|p| norm.path(p)),
    );
    r.list(
        "SAM's folders",
        sam_sandbox::sams_folders(ctx).iter().map(|p| norm.path(p)),
    );
    // Building the command and the lists has no effect on disk, but for the
    // folders SAM makes in the app's own home kept between starts, where a
    // cover lies in a folder not there yet (`settle_covers`).
    r.list(
        "made after the home protection",
        scenarios::made(&prepared, &scenarios::files(&s.root), norm),
    );
    r.end()
}

fn access(rw: bool) -> &'static str {
    if rw {
        "read-write"
    } else {
        "read-only"
    }
}

/// The arguments as Bubblewrap reads them: each option with its values;
/// everything from `--` on (the program and its arguments) as one group.
fn groups(args: &[String]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            out.push(args[i..].to_vec());
            break;
        }
        let end = (i + 1 + sam_core::sandbox::bwrap_arity(&args[i])).min(args.len());
        out.push(args[i..end].to_vec());
        i = end;
    }
    out
}

/// A line of `HomeWatch::to_lines` with its hex-written paths decoded.
fn decoded(line: &str) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut words = line.split(' ');
    let kind = words.next().unwrap_or_default();
    let paths: Vec<String> = words
        .map(|hex| {
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Path::new(std::ffi::OsStr::from_bytes(&bytes))
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    format!("{kind} {}", paths.join(" -> "))
}
