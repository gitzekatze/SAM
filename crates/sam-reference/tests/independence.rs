//! The reference model stays independent of SAM's file decisions, and no
//! shipped program depends on it. Its independence is the point of the
//! copy, so the build and these scans enforce it instead of care.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Names that make a file decision in SAM: the sandbox, the runner and the
/// deciders sam-core still holds.
const FORBIDDEN: &[&str] = &[
    "places::",
    "PROTECTED",
    "SENSITIVE_DOTFILES",
    "expand_home",
    "resolve",
    "sams_folder",
    "is_sams_name",
    "shown_folders",
    "user_folder_place",
    "start_place_of",
    "protected_place",
    "write_grant_in",
    "inside_sams",
    // Methods of the settings types whose answers the sandbox, its check
    // and the warnings read: decisions, not data.
    "ssh_given",
    "gnupg_given",
    "hidden_files_given",
    "xdg_access",
    "HostInfo",
    "host::",
    "util::",
    "sam_sandbox",
    "sam-sandbox",
    "sam_runner",
    "sam-runner",
    "sam_core as",
    "extern crate",
    "include!",
    "#[path",
];

/// The only parts of sam-core the model may name: the settings types and
/// `Paths`, as plain data.
const ALLOWED_FROM_SAM_CORE: &[&str] = &[
    "sam_core::FilesystemPerms",
    "sam_core::PermissionSet",
    "sam_core::permissions::Access",
    "sam_core::Access",
    "sam_core::Paths",
];

/// The test files that must name SAM's lists or the forbidden words: this
/// scan itself, and the one test that compares the lists.
const SCAN_EXEMPT: &[&str] = &["tests/independence.rs", "tests/lists_agree.rs"];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace() -> PathBuf {
    fs::canonicalize(crate_dir().join("../..")).unwrap()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `word` starts a name somewhere in `line`: what comes before it is no
/// part of a name. So `sams_folders(` is found, and a test named
/// `..._named_like_sams_folder` is not.
fn starts_a_name(line: &str, word: &str) -> bool {
    line.match_indices(word).any(|(i, _)| {
        !line[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// The words in `text` that this scan refuses, one line each.
fn refused_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        for w in FORBIDDEN {
            if starts_a_name(line, w) {
                out.push(format!("line {}: `{w}` in `{}`", n + 1, line.trim()));
            }
        }
        let mut rest = line;
        while let Some(i) = rest.find("sam_core") {
            let here = &rest[i..];
            let ok = ALLOWED_FROM_SAM_CORE.iter().any(|a| {
                here.starts_with(a)
                    && !here[a.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':')
            });
            if !ok {
                out.push(format!(
                    "line {}: sam_core is named other than by one of {ALLOWED_FROM_SAM_CORE:?} in `{}`",
                    n + 1,
                    line.trim()
                ));
            }
            rest = &here["sam_core".len()..];
        }
    }
    out
}

/// The model reaches sam-core only, and inside it only the settings types
/// and `Paths`: `cargo metadata` shows sam-core as its only SAM
/// dependency (its tests also list the test guard), and a scan of its source refuses every name of SAM's file
/// deciders.
#[test]
fn the_reference_model_uses_none_of_sams_deciders() {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
            "--manifest-path",
        ])
        .arg(workspace().join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let packages = meta["packages"].as_array().unwrap();
    let ours: Vec<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    assert!(
        ours.contains(&"sam-sandbox") && ours.contains(&"sam-core"),
        "{ours:?}"
    );
    let model = packages
        .iter()
        .find(|p| p["name"] == "sam-reference")
        .expect("sam-reference is a workspace member");
    let mut sams: Vec<String> = model["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| ours.contains(&d["name"].as_str().unwrap_or_default()))
        .map(|d| {
            format!(
                "{} ({})",
                d["name"].as_str().unwrap(),
                d["kind"].as_str().unwrap_or("normal")
            )
        })
        .collect();
    // The test guard, which every crate's tests list, stops a release
    // build of tests and decides nothing: allowed for the tests only.
    sams.retain(|d| d != "sam-test-guard (dev)");
    sams.sort();
    assert_eq!(
        sams,
        ["sam-core (normal)"],
        "the reference model may depend on sam-core only (and its tests on the test guard)"
    );
    // Under its own name: a renamed sam-core would let the source scan
    // miss every path through it.
    let renamed: Vec<String> = model["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| !d["rename"].is_null())
        .map(|d| format!("{} as {}", d["name"], d["rename"]))
        .collect();
    assert!(
        renamed.is_empty(),
        "the reference model renames a dependency: {renamed:?}"
    );

    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    rust_files(&crate_dir().join("tests"), &mut files);
    assert!(
        files.len() >= 4,
        "the scan found the model's files: {files:?}"
    );
    let mut refused = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(crate_dir()).unwrap();
        if SCAN_EXEMPT.iter().any(|e| rel == Path::new(e)) {
            continue;
        }
        for r in refused_in(&fs::read_to_string(f).unwrap()) {
            refused.push(format!("{}: {r}", rel.display()));
        }
    }
    assert!(
        refused.is_empty(),
        "the reference model names SAM's deciders:\n{}",
        refused.join("\n")
    );
}

/// The scan itself refuses what it should: a call of a decider, a renamed
/// import and a grouped import are each found.
#[test]
fn the_source_scan_finds_a_decider_call() {
    for (text, why) in [
        ("let r = sam_core::places::resolve(p);", "a decider call"),
        ("use sam_core as core;", "a renamed import"),
        ("use sam_core::{Paths, HostInfo};", "a grouped import"),
        ("use sam_core::Paths2;", "a lookalike name"),
        (
            "let x = sam_core::util::expand_home(s);",
            "the home expansion",
        ),
        (
            "let v = sams_folders(&home, &own, &shown);",
            "an imported decider",
        ),
        (
            "if inside_sams_folders(&p, &dirs) {",
            "another imported decider",
        ),
        (
            "let a = s.xdg_access(\"documents\");",
            "a deciding settings method",
        ),
        ("if s.ssh_given() {", "the ssh answer of the settings"),
    ] {
        assert!(
            !refused_in(text).is_empty(),
            "{why} passes the scan: {text}"
        );
    }
    assert!(refused_in(
        "use sam_core::Paths;\nuse sam_core::permissions::Access;\nfn a_link_named_like_sams_folder() {}"
    )
    .is_empty());
}

/// Where in a manifest `sam-reference` may be named.
fn allowed_at(file: &Path, path: &[String]) -> bool {
    path.iter().any(|k| k == "dev-dependencies")
        || path.first().is_some_and(|k| k == "workspace")
            && path.get(1).is_some_and(|k| k == "members")
        || file.ends_with("crates/sam-reference/Cargo.toml") && path == ["package", "name"]
}

fn walk(file: &Path, path: &mut Vec<String>, v: &toml::Value, wrong: &mut Vec<String>) {
    let named = |s: &str| s.contains("sam-reference") || s.contains("sam_reference");
    match v {
        toml::Value::String(s) if named(s) && !allowed_at(file, path) => {
            wrong.push(format!("{}: {} = {s:?}", file.display(), path.join(".")));
        }
        toml::Value::Table(t) => {
            for (k, v) in t {
                path.push(k.clone());
                if named(k) && !allowed_at(file, path) {
                    wrong.push(format!("{}: [{}]", file.display(), path.join(".")));
                }
                walk(file, path, v, wrong);
                path.pop();
            }
        }
        toml::Value::Array(a) => {
            for v in a {
                walk(file, path, v, wrong);
            }
        }
        _ => {}
    }
}

fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            if name != "target" && !name.starts_with('.') {
                manifests(&p, out);
            }
        } else if name == "Cargo.toml" {
            out.push(p);
        }
    }
}

/// No shipped program can call the reference model: every `Cargo.toml` in
/// the workspace names `sam-reference` only under `[dev-dependencies]`, as
/// a workspace member, or as its own name.
#[test]
fn only_test_code_depends_on_the_reference_model() {
    let mut files = Vec::new();
    manifests(&workspace(), &mut files);
    assert!(
        files.len() >= 11,
        "the scan found the workspace's manifests: {files:?}"
    );
    let mut wrong = Vec::new();
    for f in &files {
        let v: toml::Value = toml::from_str(&fs::read_to_string(f).unwrap()).unwrap();
        walk(f, &mut Vec::new(), &v, &mut wrong);
    }
    assert!(
        wrong.is_empty(),
        "sam-reference is named outside [dev-dependencies]:\n{}",
        wrong.join("\n")
    );
}
