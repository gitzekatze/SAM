//! The relations between SAM's parts, checked against the rules of the C4
//! overview (docs/architecture.md). A part that starts to depend on one it
//! must not, or a diagram that no longer shows the real dependencies, fails
//! here.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Each SAM part and the SAM parts it depends on (normal dependencies, as
/// written in its Cargo.toml).
fn dependencies() -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(root().join("crates")).unwrap().flatten() {
        let Ok(text) = fs::read_to_string(e.path().join("Cargo.toml")) else {
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        let mut deps = BTreeSet::new();
        let mut in_deps = false;
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                in_deps = l == "[dependencies]";
                continue;
            }
            if in_deps {
                if let Some(dep) = l
                    .split(['.', ' ', '='])
                    .next()
                    .filter(|d| d.starts_with("sam-"))
                {
                    deps.insert(dep.to_string());
                }
            }
        }
        out.insert(name, deps);
    }
    out
}

fn deps_of(name: &str) -> BTreeSet<String> {
    dependencies()
        .remove(name)
        .unwrap_or_else(|| panic!("no part {name}"))
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The permission model is the base: it depends on no other SAM part, so
/// every other part can use it without creating a cycle.
#[test]
fn the_permission_model_depends_on_no_other_part() {
    assert!(deps_of("sam-core").is_empty(), "{:?}", deps_of("sam-core"));
}

/// The window contains no sandbox logic: it depends only on the permission
/// model and reaches everything else through `sam-jail --json`, so the
/// window and the command line always behave the same.
#[test]
fn the_window_reaches_sam_only_through_the_command_line() {
    assert_eq!(deps_of("sam-gtk"), set(&["sam-core"]));
}

/// The parts that handle untrusted AppImage content or build the sandbox
/// depend only on the parts below them, never on the operations layer, the
/// command line or the window.
#[test]
fn lower_parts_never_depend_on_higher_ones() {
    let higher = set(&["sam-runner", "sam-jail-cli", "sam-gtk"]);
    for part in [
        "sam-core",
        "sam-detect",
        "sam-intake",
        "sam-profile",
        "sam-sandbox",
        "sam-storage",
    ] {
        let bad: Vec<_> = deps_of(part).intersection(&higher).cloned().collect();
        assert!(bad.is_empty(), "{part} depends on {bad:?}");
    }
    assert!(
        !deps_of("sam-runner").contains("sam-jail-cli")
            && !deps_of("sam-runner").contains("sam-gtk")
    );
    assert!(!deps_of("sam-jail-cli").contains("sam-gtk"));
}

/// The sandbox command builder depends only on the permission model, so
/// what it builds follows from the permissions alone.
#[test]
fn the_sandbox_builder_depends_only_on_the_permission_model() {
    assert_eq!(deps_of("sam-sandbox"), set(&["sam-core"]));
}

/// The component diagram in docs/architecture.md shows exactly the real
/// dependencies between the parts: no arrow is missing and none is invented.
#[test]
fn the_component_diagram_shows_the_real_dependencies() {
    let doc = fs::read_to_string(root().join("docs/architecture.md")).unwrap();
    let start = doc
        .find("## Level 3: Components")
        .expect("component section");
    let block = &doc[start..];
    let block = &block[block.find("```mermaid").unwrap()..];
    let block = &block[..block[3..].find("```").unwrap() + 3];
    // Diagram names: short ids mapped to parts.
    let ids: BTreeMap<&str, &str> = [
        ("gtk", "sam-gtk"),
        ("clic", "sam-jail-cli"),
        ("runner", "sam-runner"),
        ("intake", "sam-intake"),
        ("detect", "sam-detect"),
        ("profile", "sam-profile"),
        ("sandbox", "sam-sandbox"),
        ("storage", "sam-storage"),
        ("core", "sam-core"),
        ("reference", "sam-reference"),
    ]
    .into();
    let mut drawn: BTreeSet<(String, String)> = BTreeSet::new();
    for line in block.lines() {
        let l = line.trim();
        if l.contains("-->|JSON|") {
            continue; // the window talks to the command line, not a Cargo dependency
        }
        if let Some((a, b)) = l.split_once("-->") {
            let (a, b) = (a.trim(), b.trim());
            if let (Some(a), Some(b)) = (ids.get(a), ids.get(b)) {
                drawn.insert((a.to_string(), b.to_string()));
            }
        }
    }
    let real: BTreeSet<(String, String)> = dependencies()
        .into_iter()
        .flat_map(|(p, ds)| ds.into_iter().map(move |d| (p.clone(), d)))
        .collect();
    let missing: Vec<_> = real.difference(&drawn).collect();
    let invented: Vec<_> = drawn.difference(&real).collect();
    assert!(
        missing.is_empty() && invented.is_empty(),
        "diagram lacks {missing:?}, diagram invents {invented:?}"
    );
}

/// Every box and arrow label in the documents' diagrams is quoted, so
/// GitHub draws them: unquoted brackets or semicolons inside a label are a
/// parse error there (the component diagram once failed that way).
#[test]
fn diagram_labels_are_quoted_so_github_draws_them() {
    let mut bad = Vec::new();
    for entry in fs::read_dir(root().join("docs")).unwrap().flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let doc = fs::read_to_string(&path).unwrap();
        let mut in_diagram = false;
        for line in doc.lines() {
            let l = line.trim();
            if l.starts_with("```") {
                in_diagram = l == "```mermaid";
                continue;
            }
            if !in_diagram || l.is_empty() || l == "end" || l.starts_with("flowchart") {
                continue;
            }
            // A node: id[...], id(...), id{...}, optionally after "subgraph".
            let node = l.strip_prefix("subgraph ").unwrap_or(l);
            let opens = node
                .find(['[', '(', '{'])
                .filter(|&i| i > 0 && node[..i].chars().all(|c| c.is_alphanumeric() || c == '_'));
            if let Some(i) = opens {
                let label = node[i..].trim_start_matches(['[', '(', '{']);
                if !label.starts_with('"') {
                    bad.push(format!("{}: {l}", path.display()));
                }
            }
            // An arrow label: -->|...|, except the plain word JSON.
            if let Some(i) = l.find("|") {
                let rest = &l[i + 1..];
                if !rest.starts_with('"') && !rest.starts_with("JSON|") {
                    bad.push(format!("{}: {l}", path.display()));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "quote these diagram labels:\n{}",
        bad.join("\n")
    );
}

/// SHA-1 and MD4 are broken as protection against tampering. SAM uses them
/// only where the zsync update format prescribes them (the published file's
/// SHA-1, the blocks' MD4), and there only against damaged downloads: an
/// update's authenticity comes from its signature. This keeps them from
/// spreading to anything that must resist tampering.
#[test]
fn the_weak_hashes_stay_in_the_zsync_update_code() {
    let allowed = [
        "crates/sam-runner/src/updates.rs",
        "crates/sam-runner/src/zsync.rs",
        // This test names them to look for them.
        "crates/sam-jail-cli/tests/architecture.rs",
    ];
    let mut offenders = Vec::new();
    let mut stack = vec![root().join("crates")];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n != "target") {
                    stack.push(p);
                }
                continue;
            }
            let rel = p
                .strip_prefix(root())
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap_or_default();
            let uses = if rel.ends_with(".rs") {
                text.contains("sha1::") || text.contains("md4::")
            } else if rel.ends_with("Cargo.toml") && rel != "crates/sam-runner/Cargo.toml" {
                text.lines()
                    .any(|l| l.starts_with("sha1") || l.starts_with("md4"))
            } else {
                false
            };
            if uses && !allowed.contains(&rel.as_str()) {
                offenders.push(rel);
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "SHA-1 or MD4 used outside the zsync update code: {offenders:?}"
    );
}

fn rust_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() && !p.ends_with("target") {
            out.extend(rust_files(&p));
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    out
}

/// Everything SAM prints goes through one place that removes escape codes
/// and hidden characters from it (`sam_core::terminal::for_screen`, audit
/// G-F5): the plain print macros are refused by the code check
/// (clippy.toml), and in SAM's program code only that one file may allow
/// them. Tests (`tests/` folders) may: their notes go to the developer.
#[test]
fn every_printed_line_goes_through_the_screen_filter() {
    let conf = fs::read_to_string(root().join("clippy.toml")).unwrap();
    for m in [
        "std::println",
        "std::eprintln",
        "std::print\"",
        "std::eprint\"",
    ] {
        assert!(conf.contains(m), "clippy.toml no longer refuses {m}");
    }
    let allowed = root().join("crates/sam-core/src/terminal.rs");
    // In two halves, so this file does not name it.
    let lint = ["clippy::disallowed", "_macros"].concat();
    let mut bypass = Vec::new();
    for f in rust_files(&root().join("crates")) {
        if f.components().any(|c| c.as_os_str() == "tests") {
            continue;
        }
        let text = fs::read_to_string(&f).unwrap();
        if f != allowed && text.contains(&lint) {
            bypass.push(f.display().to_string());
        }
    }
    assert!(
        bypass.is_empty(),
        "printing past the screen filter: {bypass:?}"
    );
}

/// Every code a refusal carries is named in docs/json-interface.md, which
/// promises that errors a program may need to recognize carry a code: each
/// code SAM's program code hands to `CodedError::new`, written there or
/// kept in a constant. The places that pass a code from a variable are
/// listed here with the codes they pass, so a new one fails this test until
/// it is listed (and its codes documented).
/// The codes `code_of` gives to errors by their type (`older-format`,
/// `newer-format`) count as well.
/// So does every code its body writes out as text.
#[test]
fn every_error_code_is_named_in_the_json_interface() {
    let doc = fs::read_to_string(root().join("docs/json-interface.md")).unwrap();
    // In two halves, so this file does not name it.
    let call = ["CodedError", "::new("].concat();
    let sources: Vec<(PathBuf, String)> = rust_files(&root().join("crates"))
        .into_iter()
        .filter(|f| !f.components().any(|c| c.as_os_str() == "tests"))
        .map(|f| {
            let text = fs::read_to_string(&f).unwrap();
            (f, text)
        })
        .collect();
    // Codes kept in constants: `const NAME: &str = "code";`.
    let mut consts = BTreeMap::new();
    for (_, text) in &sources {
        for line in text.lines() {
            let Some((_, rest)) = line.split_once("const ") else {
                continue;
            };
            if let Some((name, value)) = rest.split_once(": &str = \"") {
                if let Some((value, _)) = value.split_once('"') {
                    consts.insert(name.trim().to_string(), value.to_string());
                }
            }
        }
    }
    let from_variables: BTreeMap<&str, &[&str]> = BTreeMap::from([
        (
            "crates/sam-runner/src/gate.rs",
            &["hint-needs-yes", "step-needs-yes"][..],
        ),
        (
            "crates/sam-runner/src/ops/maintain.rs",
            &[
                "signing-key-changed",
                "signature-unchecked",
                "signing-time-unknown",
            ][..],
        ),
    ]);
    let mut codes = BTreeSet::new();
    let mut variable_sites = BTreeSet::new();
    for (f, text) in &sources {
        let rel = f
            .strip_prefix(root())
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for (at, _) in text.match_indices(&call) {
            let arg = text[at + call.len()..]
                .trim_start()
                .split(',')
                .next()
                .unwrap()
                .trim();
            if let Some(code) = arg.strip_prefix('"') {
                codes.insert(code.trim_end_matches('"').to_string());
            } else if let Some(code) = consts.get(arg.rsplit("::").next().unwrap()) {
                codes.insert(code.clone());
            } else {
                variable_sites.insert(rel.clone());
            }
        }
    }
    let listed: BTreeSet<String> = from_variables.keys().map(|k| k.to_string()).collect();
    assert_eq!(
        variable_sites, listed,
        "places that pass a code from a variable"
    );
    codes.extend(
        from_variables
            .values()
            .flat_map(|c| c.iter().map(|c| c.to_string())),
    );
    // Codes that `code_of` gives to errors by their type (a file of an older
    // or a newer format), not through `CodedError`: every constant its body
    // names by its path (`crate::format::OLDER_FORMAT`; its comments name
    // none that way).
    let error_rs = fs::read_to_string(root().join("crates/sam-core/src/error.rs")).unwrap();
    let body = error_rs
        .split_once("pub fn code_of(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .map(|(body, _)| body)
        .expect("sam-core's error.rs has `code_of`");
    let by_type: BTreeSet<String> = body
        .split("::")
        .skip(1)
        .filter_map(|after| {
            let name = after
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()?;
            consts.get(name).cloned()
        })
        .collect();
    assert!(
        !by_type.is_empty(),
        "no code that `code_of` gives by the error's type was found"
    );
    codes.extend(by_type);
    // And every code `code_of` would give as written (`.map(|_| "a-code")`):
    // each string in its body, which holds no other string.
    codes.extend(body.split('"').skip(1).step_by(2).map(str::to_string));
    assert!(codes.len() > 10, "{codes:?}");
    let missing: Vec<&String> = codes
        .iter()
        .filter(|c| !doc.contains(&format!("`{c}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "codes not named in docs/json-interface.md: {missing:?}"
    );
}
