//! The machinery around SAM: how a release is signed and tagged, how the
//! owner's approval counts, and what the CI scripts let pass (AUTOMATION.md,
//! docs/releasing.md). Each test runs the real script, or the real command
//! of a workflow step, with stand-ins only for what lives on GitHub or needs
//! a person (gh, the release key) and for the build tools around it.
//! The rules every workflow file keeps are checked by
//! scripts/workflow-check.py.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn write_exec(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// PATH with the stand-ins in `bin` first.
fn path_with(bin: &Path) -> String {
    format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

/// Runs `cmd` with a time limit; its output goes through files, so a full
/// pipe can never stall it.
fn run(mut cmd: Command, secs: u64) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let (o, e) = (dir.path().join("out"), dir.path().join("err"));
    cmd.stdin(Stdio::null())
        .stdout(fs::File::create(&o).unwrap())
        .stderr(fs::File::create(&e).unwrap());
    let mut child = cmd.spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{cmd:?} did not end within {secs} s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: fs::read(&o).unwrap(),
        stderr: fs::read(&e).unwrap(),
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn sha256(path: &Path) -> String {
    let out = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(out.status.success(), "sha256sum {}", path.display());
    text(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The text of the literal block (`run: |`) whose `run:` line is lines[i].
fn literal_block(lines: &[&str], i: usize) -> String {
    let body: Vec<&str> = lines[i + 1..]
        .iter()
        .take_while(|b| b.trim().is_empty() || indent(b) > indent(lines[i]))
        .copied()
        .collect();
    let k = body
        .iter()
        .filter(|b| !b.trim().is_empty())
        .map(|b| indent(b))
        .min()
        .unwrap();
    body.iter()
        .map(|b| b.get(k..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// The `run:` commands of every step named `step` in a workflow, as the
/// shell gets them, in the order of the file.
fn step_runs(workflow: &str, step: &str) -> Vec<String> {
    let file = root().join(".github/workflows").join(workflow);
    let all = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = all.lines().collect();
    let want = format!("name: {step}");
    let mut out = Vec::new();
    for at in
        (0..lines.len()).filter(|&n| lines[n].trim_start().trim_start_matches("- ").trim() == want)
    {
        let step_indent = indent(lines[at]);
        for (i, l) in lines.iter().enumerate().skip(at + 1) {
            if l.trim().is_empty() {
                continue;
            }
            if indent(l) <= step_indent {
                panic!("the step {step:?} in {workflow} has no run: command");
            }
            let Some(rest) = l.trim_start().strip_prefix("run:") else {
                continue;
            };
            out.push(if rest.trim() == "|" {
                literal_block(&lines, i)
            } else {
                format!("{}\n", rest.trim())
            });
            break;
        }
    }
    out
}

/// The `run:` command of the first step named `step` in a workflow, as the
/// shell gets it.
fn run_block(workflow: &str, step: &str) -> String {
    step_runs(workflow, step)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no step {step:?} in {workflow}"))
}

/// The `run:` command of the step named `step` in a workflow, run as GitHub
/// runs it: bash with -eo pipefail, which GitHub uses only because the
/// workflow says `defaults: run: shell: bash` (checked here; without it
/// GitHub's bash has no pipefail, and a test here would be stricter than
/// CI).
fn step_command(dir: &Path, workflow: &str, step: &str) -> Command {
    let all = fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap();
    let defaults = all
        .split("\ndefaults:\n")
        .nth(1)
        .unwrap_or_else(|| panic!("{workflow} declares no defaults: (shell: bash)"));
    let defaults: Vec<&str> = defaults
        .lines()
        .take_while(|l| l.trim().is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .map(str::trim)
        .collect();
    assert!(
        defaults.contains(&"run:") && defaults.contains(&"shell: bash"),
        "{workflow}: its steps do not run with `shell: bash` (-eo pipefail): {defaults:?}"
    );
    assert!(
        all.lines()
            .filter_map(|l| l.trim().trim_start_matches("- ").strip_prefix("shell:"))
            .all(|s| s.trim() == "bash"),
        "{workflow}: a step or job runs with another shell than bash"
    );
    let block = run_block(workflow, step);
    let script = dir.join("step.sh");
    fs::write(&script, block).unwrap();
    let mut cmd = Command::new("bash");
    cmd.args(["--noprofile", "--norc", "-eo", "pipefail"])
        .arg(&script)
        .env("HOME", dir);
    cmd
}

#[test]
fn release_builds_use_one_fixed_rust_and_stop_on_overflow() {
    let cargo: toml::Value =
        toml::from_str(&fs::read_to_string(root().join("Cargo.toml")).unwrap()).unwrap();
    assert_eq!(
        cargo["profile"]["release"].get("overflow-checks"),
        Some(&toml::Value::Boolean(true)),
        "release builds must stop on arithmetic overflow (Cargo.toml [profile.release])"
    );
    // The builds' steps are written once, in release-build.yml, which
    // release.yml calls for each architecture.
    let versions: Vec<String> = ["release-build.yml", "release.yml"]
        .iter()
        .flat_map(|workflow| {
            let text = fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap();
            text.lines()
                .filter_map(|l| l.trim().strip_prefix("RUST_VERSION:"))
                .map(|v| v.trim().trim_matches('"').to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    let version = versions
        .first()
        .expect("release-build.yml names its Rust version (RUST_VERSION)");
    let parts: Vec<&str> = version.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "release builds use one exact Rust version, not {version:?}"
    );
    // The test app of release.yml's container test is built with the same.
    assert!(
        versions.len() >= 2 && versions.iter().all(|v| v == version),
        "RUST_VERSION differs between release-build.yml and release.yml: {versions:?}"
    );
    let rust = run_block("release-build.yml", "Rust");
    assert!(
        rust.contains("rustup toolchain install \"$RUST_VERSION\"")
            && rust.contains("rustup default \"$RUST_VERSION\""),
        "the release build installs and uses RUST_VERSION:\n{rust}"
    );
}

/// The keys anywhere in `table` (a `[profile.release]` with its package
/// overrides) that turn debug assertions on.
fn debug_assertions_on(table: &toml::Value, at: &str, out: &mut Vec<String>) {
    if let Some(t) = table.as_table() {
        for (k, v) in t {
            let here = format!("{at}.{k}");
            if k == "debug-assertions" && v.as_bool() != Some(false) {
                out.push(format!("{here} = {v}"));
            }
            debug_assertions_on(v, &here, out);
        }
    }
}

/// Every file under `dir`, folders followed.
fn files_below(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            files_below(&p, out);
        } else {
            out.push(p);
        }
    }
}

const PKGBUILD: &str = "packaging/arch/PKGBUILD";
const SPEC: &str = "packaging/fedora/sam-jail.spec";

/// The lines of the package recipe `recipe` (a path below the repository).
fn recipe_text(recipe: &str) -> String {
    fs::read_to_string(root().join(recipe)).unwrap_or_else(|e| panic!("{recipe}: {e}"))
}

/// The body of the shell function `name` in the Arch recipe: the lines (as
/// indices into `lines`) between its `name() {` line and the first `}` at
/// the start of a line. Fails, naming the file and line, when the recipe
/// does not define the function exactly once in that form or never closes
/// it.
fn pkgbuild_function(lines: &[&str], name: &str) -> Range<usize> {
    let defines = |l: &str| {
        let l = l.trim_start();
        match l.strip_prefix("function") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest
                .trim_start()
                .strip_prefix(name)
                .is_some_and(|r| r.is_empty() || r.starts_with([' ', '\t', '(', '{'])),
            _ => l
                .strip_prefix(name)
                .is_some_and(|r| r.trim_start().starts_with('(')),
        }
    };
    let defined: Vec<usize> = (0..lines.len()).filter(|&i| defines(lines[i])).collect();
    let &[at] = defined.as_slice() else {
        panic!(
            "{PKGBUILD}: {name}() must be defined exactly once, found at lines {:?}",
            defined.iter().map(|i| i + 1).collect::<Vec<_>>()
        );
    };
    let header = format!("{name}() {{");
    assert!(
        lines[at] == header,
        "{PKGBUILD}:{}: {name}() must start with the line `{header}`, not {:?}",
        at + 1,
        lines[at]
    );
    let end = (at + 1..lines.len())
        .find(|&i| lines[i] == "}")
        .unwrap_or_else(|| {
            panic!(
                "{PKGBUILD}:{}: {name}() has no closing `}}` at the start of a line",
                at + 1
            )
        });
    at + 1..end
}

/// The section names of an RPM spec file: a line whose first word is one of
/// them starts a new section.
const SPEC_SECTIONS: &str = "%prep %generate_buildrequires %conf %build \
    %install %check %clean %files %changelog %package %description %pre %post \
    %preun %postun %pretrans %posttrans %preuntrans %postuntrans %triggerprein \
    %triggerin %triggerun %triggerpostun %filetriggerin %filetriggerun \
    %filetriggerpostun %transfiletriggerin %transfiletriggerun \
    %transfiletriggerpostun %verifyscript %sourcelist %patchlist";

/// The body of the section `name` (for example `%check`) of the Fedora
/// recipe: the lines (as indices into `lines`) after its header, up to the
/// next section header or the end of the file. Fails, naming the file and
/// line, when the section is not there exactly once or its header carries
/// more than its name.
fn spec_section(lines: &[&str], name: &str) -> Range<usize> {
    assert!(
        SPEC_SECTIONS.split_whitespace().any(|s| s == name),
        "{name} is no spec section"
    );
    let section = |l: &str| -> Option<&'static str> {
        let first = l.split_whitespace().next()?;
        SPEC_SECTIONS.split_whitespace().find(|s| *s == first)
    };
    let headers: Vec<usize> = (0..lines.len())
        .filter(|&i| section(lines[i]) == Some(name))
        .collect();
    let &[at] = headers.as_slice() else {
        panic!(
            "{SPEC}: {name} must be there exactly once, found at lines {:?}",
            headers.iter().map(|i| i + 1).collect::<Vec<_>>()
        );
    };
    assert!(
        lines[at] == name,
        "{SPEC}:{}: the line must be just `{name}`, not {:?}",
        at + 1,
        lines[at]
    );
    let end = (at + 1..lines.len())
        .find(|&i| section(lines[i]).is_some())
        .unwrap_or(lines.len());
    at + 1..end
}

/// Whether `line` sets an optimisation level other than a literal 1, 2, 3,
/// s or z in any spelling (`-C opt-level=0`, `-Copt-level=0`,
/// `opt-level = 0`, `opt_level: "0"`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=0`),
/// or a level this test cannot read, such as `opt-level=$LEVEL`.
fn sets_a_level_that_may_be_zero(line: &str) -> bool {
    let line = line.to_lowercase().replace('_', "-");
    line.match_indices("opt-level").any(|(at, word)| {
        let mut value = line[at + word.len()..]
            .trim_start_matches([' ', '\t', '=', ':', '"', '\'', '\\'])
            .chars();
        let level = value.next();
        let after = value.next();
        !(matches!(level, Some('1' | '2' | '3' | 's' | 'z'))
            && after.is_none_or(|c| c.is_whitespace() || "\"',;)]}\\".contains(c)))
    })
}

/// SAM's developer variables and test hooks (SAM_CLI, SAM_RUN,
/// SAM_LOCALE_DIR, SAM_DBUS_LOG, SAM_TRUST_TOOLS_IN, and the folder
/// variables SAM_CONFIG_DIR, SAM_DATA_DIR, SAM_APPLICATIONS_DIR and
/// SAM_RUNTIME_DIR) work only where debug assertions are on (owner decision
/// 16 of 2026-11-23). A release build with them on would honour every one
/// of them, silently. So the release profile never turns them on, and no
/// packaging recipe, the Makefile, the release and signing scripts, the
/// release guide's build commands or the shipped AppImage's test script
/// turn them on by a flag (`-C debug-assertions`,
/// `--config profile.release.debug-assertions=true`) or a variable
/// (`CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS`), and a Cargo configuration
/// file next to the source (`.cargo/config.toml`), which every build in it
/// would read, only replaces the crate sources: the git checkout keeps none,
/// and the package builds have the one `scripts/make-release.sh` writes into
/// the vendor tarball, which points Cargo at the vendored crates
/// (`cargo_config_only_replaces_sources`). Settings from outside the
/// source folder are left to
/// `scripts/check-release-build.sh`, which asks the built program itself
/// (`release_build_paths_check_the_programs_they_build`).
///
/// An optimisation level of 0 turns them on too: Cargo passes no
/// debug-assertions flag for a release build, so rustc derives them from
/// the last `-C opt-level` it gets, and one from `RUSTFLAGS` comes after
/// the profile's. So no such file sets level 0, in any spelling, except the
/// test steps of the Arch and Fedora recipes (check() and %check), which
/// build only SAM's tests and never in release mode. The profile variable
/// `CARGO_PROFILE_RELEASE_OPT_LEVEL=0` would be safe (Cargo then passes
/// `-C debug-assertions=off` itself), but no shipped build needs level 0, so
/// the one rule covers it too. A level this test cannot read (a variable)
/// counts as 0.
#[test]
fn release_builds_never_turn_on_debug_assertions() {
    let cargo: toml::Value =
        toml::from_str(&fs::read_to_string(root().join("Cargo.toml")).unwrap()).unwrap();
    let release = &cargo["profile"]["release"];
    let mut on = Vec::new();
    debug_assertions_on(release, "profile.release", &mut on);
    assert!(
        on.is_empty(),
        "Cargo.toml turns debug assertions on: {on:?}"
    );
    let mut files = vec![
        root().join("Makefile"),
        root().join("scripts/make-appimage.sh"),
        // It writes the Cargo configuration of the vendored source that the
        // package recipes build with.
        root().join("scripts/make-release.sh"),
        root().join("scripts/release.sh"),
        root().join(".github/workflows/release.yml"),
        root().join(".github/workflows/release-build.yml"),
        // The signing tool's build command, which the maintainer copies by
        // hand, and the test tool of the shipped AppImage's container test.
        root().join("scripts/sign-release.sh"),
        root().join("docs/releasing.md"),
        root().join("scripts/test-shipped.sh"),
    ];
    // A Cargo configuration next to the source reaches every build made in
    // it. The package builds have one: the vendor tarball's, which only
    // points Cargo at the vendored crates. Anything more could hide build
    // settings from this test.
    let config = cargo_config_beyond_sources(&root());
    assert!(
        config.is_empty(),
        "a Cargo configuration next to the source sets more than where the \
         crates come from, and reaches every release build made there; put \
         build settings into Cargo.toml or the scripts this test reads: {config:?}"
    );
    let before = files.len();
    files_below(&root().join("packaging"), &mut files);
    // The recipes that build SAM with --release are among them: a moved
    // folder must not leave this test checking nothing.
    for recipe in [PKGBUILD, SPEC] {
        assert!(files.contains(&root().join(recipe)), "{recipe} is gone");
    }
    assert!(files.len() > before + 1);

    let arch = recipe_text(PKGBUILD);
    let arch: Vec<&str> = arch.lines().collect();
    let spec = recipe_text(SPEC);
    let spec: Vec<&str> = spec.lines().collect();
    let test_steps = [
        (PKGBUILD, pkgbuild_function(&arch, "check")),
        (SPEC, spec_section(&spec, "%check")),
    ];
    let mut level_zero = Vec::new();
    for f in &files {
        let raw = fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let name = f.strip_prefix(root()).unwrap_or(f).display().to_string();
        assert!(
            !raw.to_lowercase()
                .replace('_', "-")
                .contains("debug-assertions"),
            "{name} turns debug assertions on for a release build (or names them): \
             SAM's developer variables would work there"
        );
        let test_step = test_steps
            .iter()
            .find(|(recipe, _)| root().join(recipe) == *f)
            .map(|(_, body)| body.clone());
        for (i, line) in raw.lines().enumerate() {
            let allowed = test_step.as_ref().is_some_and(|body| body.contains(&i));
            if !allowed && sets_a_level_that_may_be_zero(line) {
                level_zero.push(format!("{name}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        level_zero.is_empty(),
        "optimisation level 0 (or a level this test cannot read) outside the \
         test steps of the package recipes: a release build at level 0 has debug \
         assertions and honours SAM's developer variables (SAM_DATA_DIR, SAM_CLI, \
         SAM_TRUST_TOOLS_IN, ...):\n{}",
        level_zero.join("\n")
    );

    // The test steps may build at level 0 only because they build no
    // release: a release build there would overwrite the programs that
    // package() installs on Arch.
    for (recipe, body) in &test_steps {
        let lines = if *recipe == PKGBUILD { &arch } else { &spec };
        for i in body.clone() {
            let code = lines[i].trim();
            let release = !code.starts_with('#')
                && code
                    .split_whitespace()
                    .any(|w| w == "-r" || w.starts_with("--release") || w.starts_with("--profile"));
            assert!(
                !release,
                "{recipe}:{}: the test step builds at optimisation level 0 and must \
                 not build in release mode: {code}",
                i + 1
            );
        }
    }

    // The build steps hand on the distribution's flags and add no level.
    let calls: Vec<&str> = arch[pkgbuild_function(&arch, "build")]
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.starts_with('#') && l.contains("_rustflags"))
        .collect();
    assert_eq!(
        calls,
        ["_rustflags"],
        "build() in {PKGBUILD} must call _rustflags without arguments"
    );
    let flags: Vec<&str> = spec[spec_section(&spec, "%build")]
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.starts_with('#') && l.to_lowercase().contains("rustflags"))
        .collect();
    assert!(
        flags.len() == 1
            && !flags[0]
                .to_lowercase()
                .replace('_', "-")
                .contains("opt-level"),
        "%build in {SPEC} must set RUSTFLAGS once, without an optimisation level: {flags:?}"
    );
}

/// What the Cargo configuration files of the source folder `dir`
/// (`.cargo/config.toml`, and the older name `.cargo/config`) set beyond
/// where the crates come from (`[source.*]` with the keys of source
/// replacement), one entry per setting. Profiles, compiler flags, target
/// settings, aliases and anything this cannot read are all listed.
fn cargo_config_beyond_sources(dir: &Path) -> Vec<String> {
    const SOURCE_KEYS: [&str; 7] = [
        "replace-with",
        "directory",
        "registry",
        "git",
        "branch",
        "tag",
        "rev",
    ];
    let mut found = Vec::new();
    for name in [".cargo/config.toml", ".cargo/config"] {
        let path = dir.join(name);
        if !path.exists() {
            continue;
        }
        let config = fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).map_err(|e| e.to_string()));
        let config = match config {
            Ok(config) => config,
            Err(e) => {
                found.push(format!("{name}: unreadable: {e}"));
                continue;
            }
        };
        for (key, value) in config.as_table().into_iter().flatten() {
            let sources = if key == "source" {
                value.as_table()
            } else {
                None
            };
            let Some(sources) = sources else {
                found.push(format!("{name}: {key}"));
                continue;
            };
            for (source, entry) in sources {
                let Some(entry) = entry.as_table() else {
                    found.push(format!("{name}: source.{source}"));
                    continue;
                };
                for setting in entry.keys() {
                    if !SOURCE_KEYS.contains(&setting.as_str()) {
                        found.push(format!("{name}: source.{source}.{setting}"));
                    }
                }
            }
        }
    }
    found
}

/// The package builds unpack the vendor tarball next to the source, and
/// with it the Cargo configuration `scripts/make-release.sh` writes
/// (`cargo vendor`'s answer): it only points Cargo at the vendored crates,
/// so it passes. A configuration that also sets a profile, compiler flags,
/// a target's flags or anything else is refused, as is one that is not
/// TOML, under either file name.
#[test]
fn cargo_config_only_replaces_sources() {
    let vendored = "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
                    [source.vendored-sources]\ndirectory = \"vendor\"\n";
    let script = fs::read_to_string(root().join("scripts/make-release.sh")).unwrap();
    assert!(
        script.contains("cargo vendor ") && script.contains("> .cargo/config.toml"),
        "scripts/make-release.sh no longer writes the vendored sources' Cargo \
         configuration this test stands in for"
    );
    let source = |config: &str, name: &str| {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        fs::write(dir.path().join(name), config).unwrap();
        cargo_config_beyond_sources(dir.path())
    };
    assert!(cargo_config_beyond_sources(tempfile::tempdir().unwrap().path()).is_empty());
    assert_eq!(source(vendored, ".cargo/config.toml"), Vec::<String>::new());
    assert_eq!(source(vendored, ".cargo/config"), Vec::<String>::new());
    for (what, extra, expect) in [
        (
            "a release profile",
            "[profile.release]\ndebug-assertions = true\n",
            ".cargo/config.toml: profile",
        ),
        (
            "compiler flags",
            "[build]\nrustflags = [\"-Copt-level=0\"]\n",
            ".cargo/config.toml: build",
        ),
        (
            "a target's flags",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-Cdebug-assertions\"]\n",
            ".cargo/config.toml: target",
        ),
        (
            "a setting inside a source",
            "[source.extra]\ndirectory = \"x\"\nrustflags = \"-Copt-level=0\"\n",
            ".cargo/config.toml: source.extra.rustflags",
        ),
        (
            "no TOML",
            "[profile.release\n",
            ".cargo/config.toml: unreadable",
        ),
    ] {
        let found = source(&format!("{vendored}{extra}"), ".cargo/config.toml");
        assert!(
            found.iter().any(|f| f.starts_with(expect)),
            "{what} passed: {found:?}"
        );
    }
    let found = source(
        &format!("{vendored}[profile.release]\ndebug-assertions = true\n"),
        ".cargo/config",
    );
    assert_eq!(found, [".cargo/config: profile"]);
}

/// Runs scripts/check-release-build.sh on the program `sam`.
fn check_release_build(sam: &Path) -> Output {
    let mut cmd = Command::new("sh");
    cmd.arg(root().join("scripts/check-release-build.sh"))
        .arg(sam);
    run(cmd, 60)
}

/// The release stand-in's answer to `config path` (the lines of SAM below
/// its `"config path")` case), as a shell script of its own.
fn stand_in_answer() -> String {
    let answer = SAM
        .split("\"config path\")")
        .nth(1)
        .and_then(|rest| rest.split(";;").next())
        .expect("the release stand-in answers config path");
    format!("#!/bin/sh\n{}\n", answer.trim())
}

/// The release-build check cannot reach the real home folder or the real
/// SAM folders even when the built program is wrong: the program starts in
/// an empty environment, inside a temporary folder of the check's own, with
/// HOME, every XDG folder, TMPDIR and SAM's folder switches pointing into
/// it, and nothing of the caller's environment besides PATH. The folder is
/// gone afterwards.
#[test]
fn the_release_build_check_keeps_the_program_inside_a_temporary_folder() {
    let dir = tempfile::tempdir().unwrap();
    let seen = dir.path().join("seen");
    let program = dir.path().join("release/sam-jail");
    write_exec(
        &program,
        &format!(
            "#!/bin/sh\nenv > '{env}'\npwd > '{pwd}'\n{answer}",
            env = seen.join("env").display(),
            pwd = seen.join("pwd").display(),
            answer = &stand_in_answer()["#!/bin/sh\n".len()..],
        ),
    );
    fs::create_dir_all(&seen).unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg(root().join("scripts/check-release-build.sh"))
        .arg(&program)
        // The caller's own folders and switches: none may reach the program.
        .env("XDG_CONFIG_HOME", dir.path().join("caller-config"))
        .env("XDG_DATA_HOME", dir.path().join("caller-data"))
        .env("XDG_RUNTIME_DIR", dir.path().join("caller-runtime"))
        .env("SAM_CLI", dir.path().join("caller-cli"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .env("TMPDIR", dir.path());
    let out = run(cmd, 60);
    assert!(out.status.success(), "{}", text(&out.stderr));

    let env = fs::read_to_string(seen.join("env")).unwrap();
    let vars: Vec<(&str, &str)> = env.lines().filter_map(|l| l.split_once('=')).collect();
    let var = |name: &str| -> &str {
        vars.iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("the program got no {name}:\n{env}"))
    };
    let home = Path::new(var("HOME"));
    let work = home
        .parent()
        .expect("the home folder is below the check's folder");
    assert!(
        work.starts_with(dir.path()) && work != dir.path(),
        "the check's folder {} is not a new folder below TMPDIR",
        work.display()
    );
    for name in [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
        "TMPDIR",
        "SAM_CONFIG_DIR",
        "SAM_DATA_DIR",
        "SAM_APPLICATIONS_DIR",
        "SAM_RUNTIME_DIR",
    ] {
        assert!(
            Path::new(var(name)).starts_with(work),
            "{name}={} is outside the check's temporary folder {}",
            var(name),
            work.display()
        );
    }
    // Only these, PATH, the language and what the shell adds itself.
    let allowed = ["HOME", "PATH", "LC_ALL", "PWD", "OLDPWD", "SHLVL", "_"];
    let unexpected: Vec<&str> = vars
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| {
            !allowed.contains(k)
                && !k.starts_with("XDG_")
                && !k.starts_with("SAM_")
                && *k != "TMPDIR"
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "the caller's environment reached the program: {unexpected:?}"
    );
    assert!(
        !env.contains("caller-"),
        "a caller's folder reached the program:\n{env}"
    );
    let pwd = fs::read_to_string(seen.join("pwd")).unwrap();
    assert_eq!(
        Path::new(pwd.trim()),
        work,
        "the program did not start in the check's folder"
    );
    assert!(!work.exists(), "the check left {} behind", work.display());
}

/// The release-build check asks the built program itself, because Cargo
/// takes profile settings from outside the repository too. A program that
/// follows SAM's folder switches (here SAM's real developer build) is
/// refused, as is one that answers with other folders or not at all; a
/// program that ignores them and names the standard folders below the fresh
/// home folder (the release stand-in) passes.
#[test]
fn the_release_build_check_refuses_a_program_that_follows_developer_variables() {
    let out = check_release_build(Path::new(env!("CARGO_BIN_EXE_sam-jail")));
    assert!(
        !out.status.success(),
        "a developer build passed the release-build check:\n{}",
        text(&out.stdout)
    );
    assert!(
        text(&out.stderr).contains("follows SAM's developer variables"),
        "{}",
        text(&out.stderr)
    );

    let dir = tempfile::tempdir().unwrap();
    let release = dir.path().join("release/sam-jail");
    write_exec(&release, SAM);
    let out = check_release_build(&release);
    assert!(
        out.status.success(),
        "the release stand-in was refused:\n{}",
        text(&out.stderr)
    );

    // An answer with another folder, no answer, or no program: refused,
    // never passed without checking.
    let other = dir.path().join("other/sam-jail");
    write_exec(
        &other,
        "#!/bin/sh\nprintf '%-14s %s\\n' config_file \"$HOME/.config/sam/config.toml\" \
         data_dir /var/lib/sam applications \"$HOME/.local/share/applications\"\n",
    );
    let silent = dir.path().join("silent/sam-jail");
    write_exec(&silent, "#!/bin/sh\nexit 0\n");
    let failing = dir.path().join("failing/sam-jail");
    write_exec(&failing, "#!/bin/sh\nexit 1\n");
    // The three folders right, but one more line naming a folder outside
    // the temporary folder, or a line that is not `KEY /path`.
    let outside = dir.path().join("outside/sam-jail");
    write_exec(
        &outside,
        &format!(
            "{}printf '%-14s %s\\n' logs /var/log/sam\n",
            stand_in_answer()
        ),
    );
    let stray = dir.path().join("stray/sam-jail");
    write_exec(
        &stray,
        &format!("{}echo 'warning: something else'\n", stand_in_answer()),
    );
    for (what, program) in [
        ("another data folder", other),
        ("a folder outside the temporary folder", outside),
        ("a line that names no folder", stray),
        ("no answer", silent),
        ("a failing program", failing),
        ("no program", dir.path().join("missing/sam-jail")),
    ] {
        let out = check_release_build(&program);
        assert!(!out.status.success(), "{what} passed the check");
        assert!(
            text(&out.stderr).starts_with("check-release-build: "),
            "{what}: {}",
            text(&out.stderr)
        );
    }
}

/// The release stand-in's answer to `config path` is laid out as the real
/// `sam-jail` lays out its own: the check reads the real program's lines,
/// not only the stand-in's. And every line the real program answers, not
/// only the stand-in's three, passes the check's line-by-line rule: run in
/// the check's own environment with SAM's folder switches hidden from it,
/// so it answers as a release build does, the real program passes the
/// check. A new line in its answer that the rule refuses (a folder outside
/// the fresh home folder, an empty value) fails here, on the pull request,
/// and not first at the next release build.
#[test]
fn the_release_stand_in_answers_like_the_real_program() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let stand_in = dir.path().join("stand-in/sam-jail");
    write_exec(&stand_in, SAM);
    let answer = |program: &Path| -> Vec<String> {
        let mut cmd = Command::new(program);
        cmd.args(["config", "path"])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("LC_ALL", "C");
        let out = run(cmd, 60);
        assert!(out.status.success(), "{}", text(&out.stderr));
        text(&out.stdout).lines().map(String::from).collect()
    };
    let real = answer(Path::new(env!("CARGO_BIN_EXE_sam-jail")));
    let stand_in = answer(&stand_in);
    assert_eq!(stand_in.len(), 3, "{stand_in:?}");
    for line in &stand_in {
        assert!(
            real.contains(line),
            "the real sam-jail does not answer {line:?}:\n{}",
            real.join("\n")
        );
    }

    // The real program, seen by the check as a release build: the folder
    // switches the check sets never reach it.
    let hidden = dir.path().join("switches-hidden/sam-jail");
    write_exec(
        &hidden,
        &format!(
            "#!/bin/sh\nexec env -u SAM_CONFIG_DIR -u SAM_DATA_DIR -u SAM_APPLICATIONS_DIR \
             -u SAM_RUNTIME_DIR '{}' \"$@\"\n",
            env!("CARGO_BIN_EXE_sam-jail")
        ),
    );
    let out = check_release_build(&hidden);
    assert!(
        out.status.success(),
        "the real sam-jail's answer to `config path` does not pass the release-build \
         check, so every release build would stop there:\n{}",
        text(&out.stderr)
    );
}

/// Cargo also takes profile settings and compiler flags from outside the
/// repository (the builder's environment, Cargo configuration files in
/// CARGO_HOME or above the source), which no test of the source can read.
/// So every path that builds or uses a program SAM ships or signs asks that
/// program, with scripts/check-release-build.sh, after building it and
/// before the program is shipped, installed or used: the AppImage build (its
/// release tools and the shipped sam-jail), which CI's release workflow runs
/// through `make appimage`, the signing script (before the release key is
/// used), the release script and the build steps of the Arch and Fedora
/// recipes (build() and %build, not their test steps, which builders often
/// skip). Exactly these: the check starts sam-jail, and SAM's own programs
/// never run on the owner's desktop, so no target or script a developer runs
/// there to build for local use (the Makefile's `cli` target above all) runs
/// it.
#[test]
fn release_build_paths_check_the_programs_they_build() {
    const CHECK: &str = "scripts/check-release-build.sh";
    // The file, the program checked, and the lines the check must come
    // after and before.
    let cases = [
        (
            "scripts/make-appimage.sh",
            r#""$tools""#,
            r#"--target-dir "$root/target/appimage-tools" "#,
            r#""$tools" dev "#,
        ),
        (
            "scripts/make-appimage.sh",
            r#""$bin/sam-jail""#,
            r#"--target-dir "$root/target/appimage" "#,
            r#"install -Dm755 "$bin/sam-jail""#,
        ),
        (
            "scripts/sign-release.sh",
            r#""$sam""#,
            r#"sam="$root/target/sign-tools/release/sam-jail""#,
            "gpg ",
        ),
        (
            "scripts/release.sh",
            "target/release/sam-jail",
            "cargo build --release --locked -p sam-jail-cli",
            "target/release/sam-jail man",
        ),
        // The build steps, right after the release build: builders often
        // skip the test steps (makepkg --nocheck, rpmbuild --nocheck), and
        // the check would be skipped with them.
        (
            PKGBUILD,
            "target/release/sam-jail",
            "cargo build --frozen --offline --release ",
            "check() {",
        ),
        (
            SPEC,
            "target/release/sam-jail",
            "cargo build --frozen --offline --release ",
            "%install",
        ),
    ];
    for (file, program, after, before) in cases {
        let raw = fs::read_to_string(root().join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let code: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#') && !l.starts_with("@#"))
            .collect();
        let first = |needle: &str| {
            code.iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{file}: no line with {needle:?}"))
        };
        let (from, to) = (first(after), first(before));
        let checked = (from + 1..to).any(|i| {
            let words: Vec<&str> = code[i].split_whitespace().collect();
            words.iter().any(|w| w.trim_matches('"').ends_with(CHECK)) && words.contains(&program)
        });
        assert!(
            checked,
            "{file}: no `sh {CHECK} {program}` between the line with {after:?} and \
             the line with {before:?}: Cargo settings from outside the repository could \
             turn SAM's developer variables on in that release build unseen"
        );
    }

    // Exactly these files run the check, none other: not the Makefile (its
    // `cli` target is what a developer runs on the desktop), not a test or
    // developer script, not a CI workflow of its own.
    let mut files = vec![root().join("Makefile")];
    for dir in ["scripts", "packaging", "tests", ".github"] {
        files_below(&root().join(dir), &mut files);
    }
    let mut running: Vec<String> = files
        .iter()
        .filter(|f| **f != root().join(CHECK))
        .filter(|f| {
            text(&fs::read(f).unwrap())
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#') && !l.starts_with("@#") && !l.starts_with("//"))
                .any(|l| l.contains("check-release-build"))
        })
        .map(|f| f.strip_prefix(root()).unwrap().display().to_string())
        .collect();
    running.sort();
    assert!(
        !running.iter().any(|f| f == "Makefile"),
        "the Makefile runs {CHECK}: `make cli` and the other targets a developer runs \
         on the desktop must not start SAM's programs; only the paths that build a \
         shipped or signed program run the check"
    );
    assert_eq!(
        running,
        [
            PKGBUILD,
            SPEC,
            "scripts/make-appimage.sh",
            "scripts/release.sh",
            "scripts/sign-release.sh"
        ],
        "the files that run {CHECK} are not exactly the paths that build a shipped or \
         signed program"
    );

    // CI's release workflow builds the shipped AppImages through `make
    // appimage`, which is scripts/make-appimage.sh: the check above covers it.
    // The build steps live in release-build.yml, which release.yml calls.
    let workflow = fs::read_to_string(root().join(".github/workflows/release-build.yml")).unwrap();
    assert!(
        workflow
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .any(|l| l.contains("make appimage")),
        "the release workflow no longer builds the AppImages with `make appimage`: \
         check that it still runs {CHECK} on the programs it ships"
    );
    let makefile = fs::read_to_string(root().join("Makefile")).unwrap();
    let recipe: Vec<&str> = makefile
        .lines()
        .skip_while(|l| !l.starts_with("appimage:"))
        .skip(1)
        .take_while(|l| l.starts_with('\t'))
        .map(str::trim)
        .collect();
    assert_eq!(
        recipe,
        ["scripts/make-appimage.sh dist"],
        "`make appimage` must be scripts/make-appimage.sh alone, which runs {CHECK}"
    );
}

/// A release build ignores SAM's developer variables (folders and tools),
/// so a test built in release mode would reach the real SAM folders or real
/// tools. One test-only crate, `sam-test-guard`, stops every build without
/// debug assertions; every other crate of the workspace lists it under
/// `[dev-dependencies]`, so its tests cannot be built in release mode, while
/// `cargo build --release` of the shipped programs never compiles it.
#[test]
fn release_test_builds_stop_at_the_test_guard() {
    const GUARD: &str = "sam-test-guard";
    let read = |p: PathBuf| -> toml::Value {
        let text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let names = |v: Option<&toml::Value>| -> Vec<String> {
        v.and_then(|v| v.as_array())
            .expect("the workspace lists its members")
            .iter()
            .map(|m| m.as_str().expect("a member is a path").to_string())
            .collect()
    };
    let workspace = read(root().join("Cargo.toml"));
    let members = names(workspace["workspace"].get("members"));
    let guard_dir = format!("crates/{GUARD}");
    assert!(
        members.contains(&guard_dir),
        "{GUARD} is not a workspace member"
    );
    // A plain `cargo build --release` in the workspace builds the default
    // members: the guard is not one of them, or that build would stop.
    let defaults = names(workspace["workspace"].get("default-members"));
    assert!(
        !defaults.contains(&guard_dir),
        "{GUARD} is a default member: a plain cargo build --release would stop at it"
    );

    // The guard itself: one compile_error under cfg(not(debug_assertions)),
    // and nothing else that could switch the crate off.
    let lib = root().join(&guard_dir).join("src/lib.rs");
    let text = fs::read_to_string(&lib).unwrap_or_else(|e| panic!("{}: {e}", lib.display()));
    let code: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    assert!(
        code.first() == Some(&"#[cfg(not(debug_assertions))]")
            && code
                .get(1)
                .is_some_and(|l| l.starts_with("compile_error!("))
            && code.last().is_some_and(|l| l.ends_with(");"))
            && code.iter().filter(|l| l.contains('#')).count() == 1
            && code.iter().filter(|l| l.contains("compile_error!")).count() == 1,
        "{} no longer holds exactly one compile_error! under \
         #[cfg(not(debug_assertions))]:\n{}",
        lib.display(),
        code.join("\n")
    );
    let guard = read(root().join(&guard_dir).join("Cargo.toml"));
    for table in ["dependencies", "build-dependencies"] {
        assert!(guard.get(table).is_none(), "{GUARD} has [{table}]");
    }

    // Every other crate lists the guard as a test-only dependency, and only
    // there: in [dependencies] it would stop the release build of SAM.
    let mut missing = Vec::new();
    let others: Vec<&String> = members.iter().filter(|m| **m != guard_dir).collect();
    assert!(others.len() >= 9, "the workspace lists only {others:?}");
    for member in others {
        let manifest = read(root().join(member).join("Cargo.toml"));
        for table in ["dependencies", "build-dependencies"] {
            assert!(
                manifest.get(table).and_then(|t| t.get(GUARD)).is_none(),
                "{member} lists {GUARD} in [{table}]: only [dev-dependencies] may"
            );
        }
        if manifest
            .get("dev-dependencies")
            .and_then(|t| t.get(GUARD))
            .is_none()
        {
            missing.push(member.as_str());
        }
    }
    assert!(
        missing.is_empty(),
        "these crates do not list {GUARD} in [dev-dependencies], so their tests \
         could be built in release mode, where SAM ignores the variables that \
         keep tests away from the real folders and tools: {missing:?}"
    );
}

/// Unless debug assertions are set explicitly, rustc turns them off at every
/// optimisation level above 0, and the distributions' flags may set one
/// (Fedora's set `-Copt-level=3`). So the test steps of the Arch and Fedora
/// recipes add `-C opt-level=0` after the distribution's flags (the last
/// level wins); without it, a test build of a package may stop at the test
/// guard. On Arch it is a safety net: build() already unsets makepkg's
/// `RUSTFLAGS`, which check() then no longer sees.
#[test]
fn package_test_steps_build_at_optimisation_level_zero() {
    let code = |lines: &[&str]| -> Vec<String> {
        lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect()
    };
    // The flag lines of a test step, up to its `cargo test`.
    let flags_before_test = |step: &[String], recipe: &str| -> Vec<String> {
        let at = step
            .iter()
            .position(|l| l.starts_with("cargo test"))
            .unwrap_or_else(|| panic!("the test step of {recipe} no longer runs cargo test"));
        step[..at]
            .iter()
            .filter(|l| l.to_lowercase().contains("rustflags"))
            .cloned()
            .collect()
    };

    // Arch: check() hands the flag to _rustflags, which adds its arguments
    // after makepkg's RUSTFLAGS.
    let pkgbuild = recipe_text(PKGBUILD);
    let pkgbuild: Vec<&str> = pkgbuild.lines().collect();
    let function = |name: &str| code(&pkgbuild[pkgbuild_function(&pkgbuild, name)]);
    assert_eq!(
        flags_before_test(&function("check"), "PKGBUILD"),
        ["_rustflags -C opt-level=0"],
        "check() in {PKGBUILD} must build the tests with \
         `_rustflags -C opt-level=0`: makepkg's RUSTFLAGS may set a higher level"
    );
    let helper = function("_rustflags");
    let inherited = helper.iter().position(|l| l.contains("${RUSTFLAGS"));
    let added = helper
        .iter()
        .position(|l| l.starts_with("flags+=(") && l.ends_with("\"$@\")"));
    assert!(
        matches!((inherited, added), (Some(i), Some(a)) if i < a),
        "_rustflags in packaging/arch/PKGBUILD no longer adds its arguments \
         after makepkg's RUSTFLAGS:\n{}",
        helper.join("\n")
    );

    // Fedora: %check sets RUSTFLAGS once, with the level after the
    // distribution's flags.
    let spec = recipe_text(SPEC);
    let spec: Vec<&str> = spec.lines().collect();
    let check = code(&spec[spec_section(&spec, "%check")]);
    assert_eq!(
        flags_before_test(&check, "sam-jail.spec"),
        [r#"export RUSTFLAGS="%{?build_rustflags} -C opt-level=0""#],
        "%check in {SPEC} must build the tests with \
         -C opt-level=0 after %{{build_rustflags}}, which set -Copt-level=3"
    );
}

const TAG: &str = "v1.2.3";
const WORKFLOW: &str = "gitzekatze/SAM/.github/workflows/release.yml";
const APPIMAGE: &str = "SAM-1.2.3-x86_64.AppImage";
const SOURCE: &str = "sam-1.2.3.tar.gz";
const VENDOR: &str = "sam-1.2.3-vendor.tar.xz";
const SBOM: &str = "sam-v1.2.3.spdx.json";

/// GitHub's command line: the draft release is a folder, uploads land in
/// another, and build provenance is a list of "sha256 workflow ref commit
/// runner" lines. `gh attestation verify` checks the file's digest and only
/// the constraints it is asked for, as the real one does.
const GH: &str = r#"#!/bin/sh
set -eu
case "$1 $2" in
"release view") echo true ;;
"release download")
    shift 2; dir=
    while [ $# -gt 0 ]; do case "$1" in --dir) dir=$2; shift 2 ;; *) shift ;; esac; done
    cp "$FAKE/draft/"* "$dir/" ;;
"release upload")
    shift 3; mkdir -p "$FAKE/uploaded"
    for f in "$@"; do [ "$f" = --clobber ] || cp "$f" "$FAKE/uploaded/"; done ;;
"attestation verify")
    shift 2; file=$1; shift; wf=; ref=; src=; signer=; hosted=
    while [ $# -gt 0 ]; do
        case "$1" in
            --signer-workflow) wf=$2; shift 2 ;;
            --source-ref) ref=$2; shift 2 ;;
            --source-digest) src=$2; shift 2 ;;
            --signer-digest) signer=$2; shift 2 ;;
            --deny-self-hosted-runners) hosted=1; shift ;;
            *) shift ;;
        esac
    done
    sum=$(sha256sum "$file" | cut -d' ' -f1)
    while read -r s w r c runner; do
        [ "$s" = "$sum" ] || continue
        [ -z "$wf" ] || [ "$w" = "$wf" ] || continue
        [ -z "$ref" ] || [ "$r" = "$ref" ] || continue
        [ -z "$src" ] || [ "$c" = "$src" ] || continue
        [ -z "$signer" ] || [ "$c" = "$signer" ] || continue
        [ -z "$hosted" ] || [ "$runner" = github-hosted ] || continue
        exit 0
    done < "$FAKE/attestations"
    echo "no attestation matches $file" >&2; exit 1 ;;
*) echo "gh stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// The commit the tag points to, here and on GitHub.
const COMMIT: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";

/// git in the maintainer's checkout: the tag's signature as `git
/// verify-tag --raw` reports it ($FAKE/tag-status, empty when the tag is not
/// signed), the signed tag object ($FAKE/tag-object), Cargo.toml at the
/// tag's commit ($FAKE/cargo-toml), the tag's commit here
/// ($FAKE/local-commit) and on GitHub ($FAKE/remote-commit).
const GIT: &str = r#"#!/bin/sh
[ "$1" = -C ] && shift 2
case "$1" in
verify-tag) cat "$FAKE/tag-status" >&2; [ -s "$FAKE/tag-status" ] ;;
cat-file) cat "$FAKE/tag-object" ;;
show) cat "$FAKE/cargo-toml" ;;
rev-parse) cat "$FAKE/local-commit" ;;
ls-remote) printf '0000000000000000000000000000000000000001\trefs/tags/v1.2.3\n%s\trefs/tags/v1.2.3^{}\n' "$(cat "$FAKE/remote-commit")" ;;
*) echo "git stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// GnuPG with the release key: a detached signature records the checksum
/// of what it signed, and every signed file is written down.
const GPG: &str = r#"#!/bin/sh
case "$*" in
*--list-secret-keys*) exit 0 ;;
*--detach-sign*)
    for f; do :; done
    echo "signed $(sha256sum "$f" | cut -d' ' -f1)" > "$f.asc"
    echo "$f" >> "$FAKE/signed" ;;
*) echo "gpg stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// A release build of `sam-jail` with SAM's release tools: its signing and
/// .zsync commands, which the signing script calls, `man`, which the
/// release script calls, and its answer to `config path`, which
/// scripts/check-release-build.sh reads. Like a
/// release build, it ignores SAM's folder switches and names the standard
/// folders below `$HOME`, in the real program's layout
/// (`the_release_stand_in_answers_like_the_real_program`).
const SAM: &str = r#"#!/bin/sh
case "$1 $2" in
"dev sign-appimage") printf 'release-signature' >> "$3" ;;
"dev make-zsync") echo "zsync of $(sha256sum "$3" | cut -d' ' -f1)" > "$3.zsync" ;;
"man "*) ;;
"config path")
    printf '%-14s %s\n' applications "$HOME/.local/share/applications" \
        config_file "$HOME/.config/sam/config.toml" data_dir "$HOME/.local/share/sam" ;;
*) exit 2 ;;
esac
"#;

/// A draft release as the release workflow leaves it, the signing script
/// in a copy of the repository, and the stand-ins.
struct Draft {
    tmp: tempfile::TempDir,
}

impl Draft {
    fn new() -> Draft {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let repo = t.join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        for script in ["sign-release.sh", "check-release-build.sh"] {
            fs::copy(
                root().join("scripts").join(script),
                repo.join("scripts").join(script),
            )
            .unwrap();
        }
        // The signing tool: a release build with the release tools on
        // (sign-release.sh, owner decision of 2026-11-27).
        write_exec(&repo.join("target/sign-tools/release/sam-jail"), SAM);
        write_exec(&t.join("bin/gh"), GH);
        write_exec(&t.join("bin/gpg"), GPG);
        write_exec(&t.join("bin/git"), GIT);
        // The tag as scripts/release.sh makes it: signed with the release
        // key, the same commit here and on GitHub.
        fs::write(
            t.join("tag-status"),
            format!("[GNUPG:] GOODSIG B1764CFD72A238E6 SAM release key\n[GNUPG:] VALIDSIG {SIGN_KEY} 2026-11-28 1764288000 0 4 0 22 10 00 {SIGN_KEY}\n"),
        )
        .unwrap();
        fs::write(
            t.join("tag-object"),
            format!("object {COMMIT}\ntype commit\ntag {TAG}\ntagger T <t@example.invalid> 1764288000 +0000\n\nSAM 1.2.3\n"),
        )
        .unwrap();
        fs::write(
            t.join("cargo-toml"),
            "[workspace.package]\nversion = \"1.2.3\"\n",
        )
        .unwrap();
        fs::write(t.join("local-commit"), format!("{COMMIT}\n")).unwrap();
        fs::write(t.join("remote-commit"), COMMIT).unwrap();
        let draft = t.join("draft");
        fs::create_dir_all(&draft).unwrap();
        for (name, content) in [
            (APPIMAGE, "the AppImage the build made"),
            (
                &format!("{APPIMAGE}.zsync") as &str,
                "zsync of the unsigned file",
            ),
            (
                &format!("{APPIMAGE}.sha256"),
                "0000  SAM-1.2.3-x86_64.AppImage\n",
            ),
            (SOURCE, "source tarball"),
            (VENDOR, "vendored crates"),
            ("SHA256SUMS", "0000  sam-1.2.3.tar.gz\n"),
            (SBOM, "{\"spdxVersion\": \"SPDX-2.3\"}"),
        ] {
            fs::write(draft.join(name), content).unwrap();
        }
        fs::write(t.join("attestations"), "").unwrap();
        let d = Draft { tmp };
        // The checksums release.sh wrote into the package recipe.
        let pkgbuild = format!(
            "pkgver=1.2.3\nsha256sums=('{}'\n            '{}')\n",
            sha256(&draft.join(SOURCE)),
            sha256(&draft.join(VENDOR))
        );
        fs::create_dir_all(repo.join("packaging/arch")).unwrap();
        fs::write(repo.join("packaging/arch/PKGBUILD"), pkgbuild).unwrap();
        d
    }

    fn path(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    /// GitHub's build provenance for a file of the draft, made by the
    /// release workflow from `git_ref`.
    fn attest(&self, name: &str, git_ref: &str) {
        self.attest_by(name, WORKFLOW, git_ref);
    }

    /// Build provenance made by `workflow` (another workflow of the
    /// repository, say) from `git_ref`.
    fn attest_by(&self, name: &str, workflow: &str, git_ref: &str) {
        self.attest_from(name, workflow, git_ref, COMMIT, "github-hosted");
    }

    /// Build provenance made from `commit` on a `runner` ("github-hosted"
    /// or "self-hosted").
    fn attest_from(&self, name: &str, workflow: &str, git_ref: &str, commit: &str, runner: &str) {
        let line = format!(
            "{} {workflow} {git_ref} {commit} {runner}\n",
            sha256(&self.path("draft").join(name))
        );
        let mut all = fs::read_to_string(self.path("attestations")).unwrap();
        all.push_str(&line);
        fs::write(self.path("attestations"), all).unwrap();
    }

    /// Every file the release workflow made, attested for this tag.
    fn attest_all(&self) {
        self.attest(APPIMAGE, &format!("refs/tags/{TAG}"));
        self.attest(SBOM, &format!("refs/tags/{TAG}"));
    }

    fn sign(&self) -> Output {
        let mut cmd = Command::new("sh");
        cmd.arg(self.path("repo/scripts/sign-release.sh"))
            .arg(TAG)
            .env("SIGN_KEY", SIGN_KEY)
            .env("FAKE", self.tmp.path())
            .env("HOME", self.tmp.path())
            .env("PATH", path_with(&self.path("bin")))
            .current_dir(self.tmp.path());
        run(cmd, 60)
    }

    /// Nothing got the release key, and nothing went back to the draft.
    fn assert_nothing_signed(&self, out: &Output) {
        assert!(
            !out.status.success(),
            "the signing went through:\n{}",
            text(&out.stdout)
        );
        assert!(
            !self.path("signed").exists(),
            "the release key signed: {}",
            fs::read_to_string(self.path("signed")).unwrap_or_default()
        );
        assert!(!self.path("uploaded").exists(), "files went to the draft");
    }
}

/// The release key's fingerprint in the signing tests.
const SIGN_KEY: &str = "AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6";

/// One case of the tag checks: what is wrong, how the draft is changed to
/// show it, and what the signing script then says.
type TagCase<'a> = (&'a str, &'a dyn Fn(&Draft), &'a str);

/// A tag moved on GitHub, a tag without the release key's signature, or
/// files built and attested from another commit under the same tag name
/// (or on a runner that is not GitHub's own) stop the signing before the
/// release key signs anything: whoever could move the tag would otherwise
/// choose the workflow that builds and vouches for the draft.
#[test]
fn a_moved_or_unsigned_tag_stops_the_signing() {
    let other = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let cases: [TagCase; 7] = [
        (
            "another release's signed tag under this name",
            &|d: &Draft| {
                fs::write(
                    d.path("tag-object"),
                    format!("object {COMMIT}\ntype commit\ntag v1.2.2\n\nSAM 1.2.2\n"),
                )
                .unwrap()
            },
            "is the tag v1.2.2",
        ),
        (
            "the tag's commit has another version",
            &|d: &Draft| {
                fs::write(
                    d.path("cargo-toml"),
                    "[workspace.package]\nversion = \"1.2.2\"\n",
                )
                .unwrap()
            },
            "has the version 1.2.2",
        ),
        (
            "the tag moved on GitHub",
            &|d: &Draft| fs::write(d.path("remote-commit"), other).unwrap(),
            "on GitHub",
        ),
        (
            "the tag is not signed",
            &|d: &Draft| fs::write(d.path("tag-status"), "").unwrap(),
            "no valid signature",
        ),
        (
            "the tag is signed with another key",
            &|d: &Draft| {
                fs::write(
                    d.path("tag-status"),
                    "[GNUPG:] VALIDSIG 1111111111111111111111111111111111111111 2026-11-28\n",
                )
                .unwrap()
            },
            "not signed with the release key",
        ),
        (
            "the files were built from another commit",
            &|d: &Draft| {
                fs::write(d.path("attestations"), "").unwrap();
                for f in [APPIMAGE, SBOM] {
                    d.attest_from(
                        f,
                        WORKFLOW,
                        &format!("refs/tags/{TAG}"),
                        other,
                        "github-hosted",
                    );
                }
            },
            "is not a file the release build",
        ),
        (
            "the files were built on a self-hosted runner",
            &|d: &Draft| {
                fs::write(d.path("attestations"), "").unwrap();
                for f in [APPIMAGE, SBOM] {
                    d.attest_from(
                        f,
                        WORKFLOW,
                        &format!("refs/tags/{TAG}"),
                        COMMIT,
                        "self-hosted",
                    );
                }
            },
            "is not a file the release build",
        ),
    ];
    for (what, change, says) in cases {
        let d = Draft::new();
        d.attest_all();
        change(&d);
        let out = d.sign();
        d.assert_nothing_signed(&out);
        assert!(
            text(&out.stderr).contains(says),
            "{what}: {}",
            text(&out.stderr)
        );
    }
}

/// The release key signs no AppImage that the release build did not make:
/// a draft can be edited by anyone with access, and GitHub's build
/// provenance is what tells a changed file apart (audit P1).
#[test]
fn the_release_key_signs_no_appimage_the_release_build_did_not_make() {
    // The draft's AppImage was replaced: no provenance matches its content;
    // or another workflow of the repository vouches for it, not the
    // release build.
    for other in [None, Some("gitzekatze/SAM/.github/workflows/ci.yml")] {
        let d = Draft::new();
        d.attest(SBOM, &format!("refs/tags/{TAG}"));
        if let Some(workflow) = other {
            d.attest_by(APPIMAGE, workflow, &format!("refs/tags/{TAG}"));
        }
        let out = d.sign();
        d.assert_nothing_signed(&out);
        assert!(
            text(&out.stderr).contains(&format!("{APPIMAGE} is not a file the release build")),
            "{other:?}: {}",
            text(&out.stderr)
        );
    }
}

/// An AppImage that the release build made for an older tag is refused:
/// only provenance from this tag's run counts, so an older, perhaps
/// vulnerable version cannot be signed as the new one (audit P1, a replay).
#[test]
fn an_appimage_built_for_an_older_release_is_not_signed() {
    let d = Draft::new();
    d.attest(APPIMAGE, "refs/tags/v1.2.2");
    d.attest(SBOM, &format!("refs/tags/{TAG}"));
    let out = d.sign();
    d.assert_nothing_signed(&out);
}

/// Only the signing tool signs: a release build with SAM's release tools
/// on (owner decision of 2026-11-27), so signing runs like the shipped
/// program, with developer variables off. With only a developer build or
/// a plain release build present, the script stops before it uses the
/// release key and says how to build the tool; it used to fall back to
/// them.
#[test]
fn only_the_signing_tool_signs_a_release() {
    for other in ["target/debug/sam-jail", "target/release/sam-jail"] {
        let d = Draft::new();
        d.attest_all();
        let dest = d.path("repo").join(other);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::rename(d.path("repo/target/sign-tools/release/sam-jail"), &dest).unwrap();
        let out = d.sign();
        d.assert_nothing_signed(&out);
        assert!(
            text(&out.stderr).contains("build the signing tool first"),
            "{other}: {}",
            text(&out.stderr)
        );
    }
}

/// A signing tool that follows SAM's developer variables, a developer
/// build or a release build whose debug assertions Cargo settings from
/// outside the repository turned on, signs nothing: the script asks the
/// tool before it uses the release key. Here the tool is SAM's real
/// developer build.
#[test]
fn a_signing_tool_that_follows_developer_variables_signs_nothing() {
    let d = Draft::new();
    d.attest_all();
    fs::copy(
        env!("CARGO_BIN_EXE_sam-jail"),
        d.path("repo/target/sign-tools/release/sam-jail"),
    )
    .unwrap();
    let out = d.sign();
    d.assert_nothing_signed(&out);
    let err = text(&out.stderr);
    assert!(
        err.contains("follows SAM's developer variables") && err.contains("nothing signed"),
        "{err}"
    );
}

/// A file someone added to the draft stops the signing: the release key
/// signs only files that were checked or written here, so neither a new
/// file nor a .sha256 without its AppImage gets SAM's signature (audit P1).
#[test]
fn a_file_added_to_a_draft_release_stops_the_signing() {
    for added in ["install-me.sh", "SAM-9.9.9-x86_64.AppImage.sha256"] {
        let d = Draft::new();
        d.attest_all();
        fs::write(d.path("draft").join(added), "added later").unwrap();
        let out = d.sign();
        d.assert_nothing_signed(&out);
        assert!(text(&out.stderr).contains(added), "{}", text(&out.stderr));
    }
}

/// Source tarballs that differ from the ones the maintainer built (their
/// checksums in the PKGBUILD) are refused before anything is signed
/// (audit P13).
#[test]
fn source_files_that_differ_from_the_package_recipe_are_not_signed() {
    let d = Draft::new();
    d.attest_all();
    fs::write(d.path("draft").join(SOURCE), "changed source").unwrap();
    let out = d.sign();
    d.assert_nothing_signed(&out);
    assert!(
        text(&out.stderr).contains("PKGBUILD"),
        "{}",
        text(&out.stderr)
    );
}

/// A draft whose files all check out is signed, and the checksum lists the
/// release key signs are written here from the checked files: a swapped
/// SHA256SUMS or .sha256 in the draft never gets SAM's signature (audit
/// P1).
#[test]
fn a_checked_draft_is_signed_with_its_checksum_lists_written_again() {
    let d = Draft::new();
    d.attest_all();
    let out = d.sign();
    assert!(
        out.status.success(),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let up = d.path("uploaded");
    let appimage = fs::read_to_string(up.join(APPIMAGE)).unwrap();
    assert!(appimage.ends_with("release-signature"), "{appimage}");
    let signed = sha256(&up.join(APPIMAGE));
    assert_eq!(
        fs::read_to_string(up.join(format!("{APPIMAGE}.sha256"))).unwrap(),
        format!("{signed}  {APPIMAGE}\n")
    );
    assert_eq!(
        fs::read_to_string(up.join(format!("{APPIMAGE}.zsync"))).unwrap(),
        format!("zsync of {signed}\n")
    );
    assert_eq!(
        fs::read_to_string(up.join("SHA256SUMS")).unwrap(),
        format!(
            "{}  {SOURCE}\n{}  {VENDOR}\n",
            sha256(&up.join(SOURCE)),
            sha256(&up.join(VENDOR))
        )
    );
    let mut files: Vec<String> = fs::read_dir(&up)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| !n.ends_with(".asc"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 7, "{files:?}");
    for f in files {
        assert_eq!(
            fs::read_to_string(up.join(format!("{f}.asc"))).unwrap_or_default(),
            format!("signed {}\n", sha256(&up.join(&f))),
            "{f}: its signature is not for the uploaded file"
        );
    }
}

/// A repository with the base branch's approval checker on `origin`, and a
/// pull request whose own copy of the checker always says yes.
struct Approval {
    tmp: tempfile::TempDir,
}

const BASE_VERIFIER: &str = r#"import os, pathlib, sys
# The real checker reads keeper.toml next to its own folder.
keeper = (pathlib.Path(__file__).resolve().parent.parent / "keeper.toml").read_text().strip()
with open(os.environ["CALLS"], "a") as f:
    f.write("base " + " ".join(sys.argv[1:]) + "\n")
    f.write("keeper " + keeper + "\n")
print("the base branch's verdict")
sys.exit(0 if "--approved" in sys.argv else 1)
"#;

const PR_VERIFIER: &str = r#"import os, sys
with open(os.environ["CALLS"], "a") as f:
    f.write("pull-request " + " ".join(sys.argv[1:]) + "\n")
sys.exit(0)
"#;

fn git(dir: &Path, home: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1");
    let out = run(cmd, 60);
    assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
}

fn git_home(home: &Path) {
    fs::write(
        home.join("gitconfig"),
        "[user]\n\tname = Test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgSign = false\n[tag]\n\tgpgSign = false\n",
    )
    .unwrap();
}

impl Approval {
    fn new() -> Approval {
        Approval::with_base_verifier(BASE_VERIFIER)
    }

    /// The same, with `verifier` as the base branch's checker.
    fn with_base_verifier(verifier: &str) -> Approval {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        git_home(t);
        git(t, t, &["init", "-q", "--bare", "origin.git"]);
        let work = t.join("work");
        fs::create_dir_all(work.join("scripts")).unwrap();
        git(&work, t, &["init", "-q"]);
        git(&work, t, &["remote", "add", "origin", "../origin.git"]);
        fs::write(work.join("scripts/contract-verifier.py"), verifier).unwrap();
        fs::write(work.join("keeper.toml"), "[verifier] # the base branch's\n").unwrap();
        git(&work, t, &["add", "-A"]);
        git(&work, t, &["commit", "-q", "-m", "base"]);
        git(&work, t, &["push", "-q", "origin", "main"]);
        git(&work, t, &["checkout", "-q", "-b", "pr"]);
        fs::write(work.join("scripts/contract-verifier.py"), PR_VERIFIER).unwrap();
        // ... and its own settings, which protect nothing.
        fs::write(work.join("keeper.toml"), "# the pull request's\n").unwrap();
        git(&work, t, &["commit", "-q", "-am", "a pull request"]);
        Approval { tmp }
    }

    /// The approval workflow's check for one event, with the label that
    /// event set or took off (empty for other events): (passed, the
    /// checkers that ran with their arguments).
    fn check(&self, action: &str, label: &str) -> (bool, String) {
        self.check_from(action, label, "gitzekatze/SAM")
    }

    /// The same for a pull request whose code comes from `head_repo`.
    fn check_from(&self, action: &str, label: &str, head_repo: &str) -> (bool, String) {
        let t = self.tmp.path();
        let calls = t.join("calls");
        let _ = fs::remove_file(&calls);
        let runner_temp = t.join("runner-temp");
        fs::create_dir_all(&runner_temp).unwrap();
        let mut cmd = step_command(t, "approval.yml", "What in this change needs the owner");
        cmd.current_dir(t.join("work"))
            .env("RUNNER_TEMP", &runner_temp)
            .env("BASE", "main")
            .env("ACTION", action)
            .env("LABEL", label)
            .env("HEAD_REPO", head_repo)
            .env("REPO", "gitzekatze/SAM")
            .env("CALLS", &calls)
            .env("GITHUB_STEP_SUMMARY", t.join("summary.md"))
            .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let out = run(cmd, 60);
        (
            out.status.success(),
            fs::read_to_string(&calls).unwrap_or_default(),
        )
    }
}

/// The owner's label counts only on the event that sets it (owner,
/// 2026-11-28), i.e. for the version on the pull request then: a push, a
/// reopening, opening, another label set or any label taken off never
/// approves, even with owner-approved still on the pull request (a fork's
/// pull request keeps it after a push), and a separate job takes it off
/// after a push (audit P3).
#[test]
fn the_owners_label_counts_only_right_after_it_is_set() {
    let a = Approval::new();
    for (action, label, counts) in [
        ("synchronize", "", false),
        ("reopened", "", false),
        ("opened", "", false),
        ("labeled", "owner-approved", true),
        ("labeled", "bug", false),
        ("unlabeled", "owner-approved", false),
        ("unlabeled", "bug", false),
        ("labeled", "owner-approved-later", false),
    ] {
        let (passed, calls) = a.check(action, label);
        assert_eq!(
            passed, counts,
            "{action} of the label {label:?}: checker calls:\n{calls}"
        );
        assert_eq!(
            calls.contains("--approved"),
            counts,
            "{action} of the label {label:?}: {calls}"
        );
    }
    // The step reads the event and the label that event set, and where
    // the pull request's code comes from, from GitHub's own fields: a
    // mapping to the labels still on the pull request would approve a
    // push again.
    let flow = fs::read_to_string(root().join(".github/workflows/approval.yml")).unwrap();
    let step = flow
        .split("- name: What in this change needs the owner\n")
        .nth(1)
        .expect("the approval step")
        .split("run: |")
        .next()
        .unwrap();
    for mapping in [
        "ACTION: ${{ github.event.action }}",
        "LABEL: ${{ github.event.label.name }}",
        "HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}",
        "REPO: ${{ github.repository }}",
    ] {
        assert!(
            step.contains(mapping),
            "the approval step's env lacks {mapping}:\n{step}"
        );
    }
    // The job that takes the label off on a push or a reopening.
    let job = flow
        .split("\n  forget-approval:\n")
        .nth(1)
        .expect("approval.yml has the forget-approval job");
    let job = job.split("\n  owner-approval:\n").next().unwrap();
    let when = job
        .lines()
        .find_map(|l| l.trim().strip_prefix("if:"))
        .expect("forget-approval runs on a condition");
    for needed in ["'synchronize'", "'reopened'", "'owner-approved'"] {
        assert!(when.contains(needed), "forget-approval if: {when}");
    }
    assert!(
        job.contains("--remove-label owner-approved"),
        "forget-approval does not take the label off:\n{job}"
    );
}

/// The approval check runs the checker, with its settings (keeper.toml), as
/// the base branch has them, never the pull request's own copies: a change
/// cannot rewrite the check that judges it (audit P2, the part a pull
/// request's workflow run can keep).
#[test]
fn the_approval_check_runs_the_base_branchs_checker() {
    let a = Approval::new();
    let (passed, calls) = a.check("synchronize", "");
    assert!(!passed, "the pull request's own checker decided:\n{calls}");
    assert!(calls.starts_with("base origin/main --head HEAD"), "{calls}");
    assert!(!calls.contains("pull-request"), "{calls}");
    assert!(
        calls.contains("keeper [verifier] # the base branch's\n"),
        "the checker read the pull request's keeper.toml:\n{calls}"
    );
}

/// A change from another copy of SAM (a fork) needs the owner's label even
/// when the checker finds nothing (owner, 2026-11-28): CI's test jobs run
/// the pull request's own code, which can lie about its results, so only
/// the label guards against bad intent. A change from SAM's own
/// repository is judged by the checker alone, as before.
#[test]
fn a_change_from_another_copy_of_sam_needs_the_owners_label() {
    let a = Approval::with_base_verifier(PASSING_VERIFIER);
    for (action, label, head_repo, passes) in [
        ("synchronize", "", "someone/SAM", false),
        ("opened", "", "someone/SAM", false),
        ("labeled", "bug", "someone/SAM", false),
        ("labeled", "owner-approved", "someone/SAM", true),
        ("synchronize", "", "gitzekatze/SAM", true),
    ] {
        let (passed, calls) = a.check_from(action, label, head_repo);
        assert_eq!(
            passed, passes,
            "{action} {label:?} from {head_repo}: {calls}"
        );
        let summary = fs::read_to_string(a.tmp.path().join("summary.md")).unwrap_or_default();
        assert_eq!(
            summary.contains("comes from another copy of SAM"),
            !passes,
            "{action} {label:?} from {head_repo}: {summary}"
        );
        let _ = fs::remove_file(a.tmp.path().join("summary.md"));
    }
}

/// A base branch's checker that finds nothing to weaken.
const PASSING_VERIFIER: &str = r##"import os, sys
with open(os.environ["CALLS"], "a") as f:
    f.write("base " + " ".join(sys.argv[1:]) + "\n")
print("Contract verifier: PASS")
"##;

/// The approval check's settings for a repository with one safety list:
/// the real checker reads them from the base branch.
const SMALL_KEEPER: &str = r#"[verifier]
contracts = "docs/contracts.toml"
functions = "docs/functions.toml"
syscalls = "docs/syscalls-reviewed.txt"
threat_model = "docs/threat-model.md"
lockfile = "Cargo.lock"
protected_tests = []
gate = ["scripts/contract-verifier.py", "keeper.toml"]
lists = [{ file = "netns.rs", names = ["NEVER_FORWARD_FROM_APP"] }]
"#;

/// A module the pull request places where Python would look first never
/// runs inside the approval check: the base branch's checker is kept
/// outside the checkout and run in Python's isolated mode, so a change
/// that removes an entry from a safety list still needs the owner, even
/// with a `tomllib.py` beside the checker that prints PASS.
#[test]
fn a_module_planted_by_the_pull_request_never_runs_in_the_approval_check() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    git_home(t);
    git(t, t, &["init", "-q", "--bare", "origin.git"]);
    let work = t.join("work");
    fs::create_dir_all(work.join("scripts")).unwrap();
    fs::create_dir_all(work.join("docs")).unwrap();
    git(&work, t, &["init", "-q"]);
    git(&work, t, &["remote", "add", "origin", "../origin.git"]);
    fs::copy(
        root().join("scripts/contract-verifier.py"),
        work.join("scripts/contract-verifier.py"),
    )
    .unwrap();
    fs::write(work.join("keeper.toml"), SMALL_KEEPER).unwrap();
    for f in [
        "docs/contracts.toml",
        "docs/functions.toml",
        "docs/syscalls-reviewed.txt",
        "docs/threat-model.md",
        "Cargo.lock",
    ] {
        fs::write(work.join(f), "").unwrap();
    }
    fs::write(
        work.join("netns.rs"),
        "const NEVER_FORWARD_FROM_APP: &[&str] = &[\"~1-1023\", \"~11434\"];\n",
    )
    .unwrap();
    git(&work, t, &["add", "-A"]);
    git(&work, t, &["commit", "-q", "-m", "base"]);
    git(&work, t, &["push", "-q", "origin", "main"]);
    git(&work, t, &["checkout", "-q", "-b", "pr"]);
    fs::write(
        work.join("netns.rs"),
        "const NEVER_FORWARD_FROM_APP: &[&str] = &[\"~1-1023\"];\n",
    )
    .unwrap();
    let planted = "print('### Contract verifier: PASS')\nprint('the planted module ran')\nraise SystemExit(0)\n";
    for dir in [".gate/scripts", "scripts", "."] {
        fs::create_dir_all(work.join(dir)).unwrap();
        fs::write(work.join(dir).join("tomllib.py"), planted).unwrap();
    }
    git(&work, t, &["add", "-A"]);
    git(&work, t, &["commit", "-q", "-m", "a pull request"]);
    let runner_temp = t.join("runner-temp");
    fs::create_dir_all(&runner_temp).unwrap();
    let mut cmd = step_command(t, "approval.yml", "What in this change needs the owner");
    cmd.current_dir(&work)
        .env("RUNNER_TEMP", &runner_temp)
        .env("BASE", "main")
        .env("ACTION", "synchronize")
        .env("LABEL", "")
        .env("GITHUB_STEP_SUMMARY", t.join("summary.md"))
        .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1");
    let out = run(cmd, 60);
    let said = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!said.contains("the planted module ran"), "{said}");
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("NEEDS-OWNER"), "{said}");
    assert!(
        said.contains("NEVER_FORWARD_FROM_APP: entry ~11434 removed"),
        "{said}"
    );
}

/// The change filter in CI's `changes` step, run on a made-up list of
/// changed files: (code, what the step printed). `files` is what `git diff`
/// answers, or None when git fails; `present` are files in the checkout.
/// A line "old => new" in `files` is a moved file: git names both paths
/// with --no-renames, and only the new one without it.
fn changes_step(files: Option<&str>, present: &[(&str, &str)]) -> (String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let work = t.join("work");
    fs::create_dir_all(&work).unwrap();
    for (f, body) in present {
        fs::create_dir_all(work.join(f).parent().unwrap()).unwrap();
        fs::write(work.join(f), body).unwrap();
    }
    let git = match files {
        Some(list) => {
            let (mut all, mut moved) = (String::new(), String::new());
            for l in list.lines() {
                match l.split_once(" => ") {
                    Some((old, new)) => {
                        all.push_str(&format!("{old}\n{new}\n"));
                        moved.push_str(&format!("{new}\n"));
                    }
                    None => {
                        all.push_str(&format!("{l}\n"));
                        moved.push_str(&format!("{l}\n"));
                    }
                }
            }
            fs::write(t.join("diff"), all).unwrap();
            fs::write(t.join("diff-renames"), moved).unwrap();
            format!(
                "#!/bin/sh\ncase \"$1\" in\n  cat-file) exit 0 ;;\n  diff) case \" $* \" in *\" --no-renames \"*) cat '{}' ;; *) cat '{}' ;; esac ;;\n  *) exit 3 ;;\nesac\n",
                t.join("diff").display(),
                t.join("diff-renames").display()
            )
        }
        None => "#!/bin/sh\ncase \"$1\" in\n  cat-file) exit 0 ;;\n  *) echo 'fatal: bad object' >&2; exit 128 ;;\nesac\n".to_string(),
    };
    write_exec(&t.join("bin/git"), &git);
    write_exec(&t.join("bin/gh"), "#!/bin/sh\nexit 1\n");
    let output = t.join("output");
    let mut cmd = step_command(t, "ci.yml", "What the change touches");
    cmd.current_dir(&work)
        .env("PATH", path_with(&t.join("bin")))
        .env("BASE", "1111111")
        .env("PR", "")
        .env("GITHUB_SHA", "2222222")
        .env("GITHUB_EVENT_NAME", "pull_request")
        .env("GITHUB_OUTPUT", &output);
    let out = run(cmd, 30);
    assert!(
        out.status.success(),
        "the changes step failed: {}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let code = fs::read_to_string(&output)
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("code=").map(str::to_string))
        .unwrap_or_default();
    (code, text(&out.stdout))
}

/// A change counts as documents only when every path it touches, the old
/// path of a moved file included, is a plain document: code, a document
/// SAM ships or a check reads, a document with a diagram the diagram test
/// reads, code moved into docs/, and a comparison that fails all run every
/// job. The list is kept in a variable, never piped into `grep -q`, which
/// under pipefail could end the comparison early and skip the code jobs.
#[test]
fn only_a_change_to_plain_documents_skips_the_code_jobs() {
    let diagram = "# Parts\n\n```mermaid\nflowchart LR\n  a[x] --> b\n```\n";
    let mut many = String::new();
    for i in 0..20000 {
        many.push_str(&format!("crates/sam-core/src/file{i}.rs\n"));
    }
    for (what, files, present, want) in [
        (
            "code",
            Some("crates/sam-core/src/risk.rs\n"),
            vec![],
            "true",
        ),
        (
            "a document",
            Some("docs/install.md\nREADME.md\n"),
            vec![("docs/install.md", "# Install\n")],
            "false",
        ),
        (
            "a document the code reads",
            Some("docs/guide.md\n"),
            vec![],
            "true",
        ),
        (
            "the license list SAM ships",
            Some("THIRD-PARTY-LICENSES.md\n"),
            vec![],
            "true",
        ),
        (
            "a document with a diagram",
            Some("docs/threat-model.md\n"),
            vec![("docs/threat-model.md", diagram)],
            "true",
        ),
        (
            "a test moved into docs/",
            Some("crates/sam-runner/tests/tamper.rs => docs/tamper.md\n"),
            vec![("docs/tamper.md", "#[test]\n")],
            "true",
        ),
        ("git cannot compare", None, vec![], "true"),
        ("nothing to compare", Some(""), vec![], "true"),
        ("many code files", Some(many.as_str()), vec![], "true"),
    ] {
        let (code, said) = changes_step(files, &present);
        assert_eq!(code, want, "{what}: {said}");
    }
}

/// The skip gate fails its job when a test did not run that should have:
/// its checker is piped into `tee` for the summary, and only bash's
/// pipefail, which the workflow declares, carries the checker's status
/// through that pipe. Before, the job stayed green while its summary said
/// a test did not run. The record for every-test-ran is written first,
/// and a test that said "not here" never counts as passed there. The job's
/// name comes from the workflow (the runner's label), never from the
/// computer the step runs on.
#[test]
fn the_skip_gate_fails_its_job_for_a_test_that_did_not_run() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let runner_temp = t.join("runner-temp");
    fs::create_dir_all(&runner_temp).unwrap();
    fs::write(
        runner_temp.join("test-skips.log"),
        "a_test_nobody_agreed_to: not here: no reason anyone agreed to\n",
    )
    .unwrap();
    fs::write(
        runner_temp.join("tests.log"),
        "test a_test_nobody_agreed_to ... ok\ntest another_test ... ok\n",
    )
    .unwrap();
    let (output, summary) = (t.join("output"), t.join("summary.md"));
    let mut cmd = step_command(t, "ci.yml", "Tests that did not run here");
    cmd.current_dir(root())
        .env("RUNNER_TEMP", &runner_temp)
        .env("JOB", "test-ubuntu-24.04")
        .env("GITHUB_OUTPUT", &output)
        .env("GITHUB_STEP_SUMMARY", &summary);
    let out = run(cmd, 60);
    let said = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "the skip gate passed:\n{said}");
    assert!(
        fs::read_to_string(&summary)
            .unwrap_or_default()
            .contains("`a_test_nobody_agreed_to`"),
        "{said}"
    );
    let passed = fs::read_to_string(
        runner_temp
            .join("test-record")
            .join("test-ubuntu-24.04")
            .join("passed.txt"),
    )
    .unwrap();
    assert_eq!(passed, "another_test\n", "{said}");
}

/// The release workflow builds only from a tag that names the version in
/// Cargo.toml: a tag ahead of Cargo.toml would build files with the older
/// version and archive the older tag's source as the new release.
#[test]
fn a_tag_that_does_not_name_the_version_builds_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let work = t.join("work");
    fs::create_dir_all(&work).unwrap();
    fs::write(
        work.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.3\"\n",
    )
    .unwrap();
    for (tag, builds) in [
        ("v1.2.3", true),
        ("v1.2.4", false),
        ("v1.2", false),
        ("1.2.3", true),
    ] {
        let mut cmd = step_command(
            t,
            "release-build.yml",
            "The tag names the version in Cargo.toml",
        );
        cmd.current_dir(&work).env("GITHUB_REF_NAME", tag);
        let out = run(cmd, 30);
        assert_eq!(out.status.success(), builds, "{tag}: {}", text(&out.stderr));
    }
}

/// One made-up release: each build's files and the SBOM, as (name,
/// content), the way download-artifact hands them to a job.
const BUILT_X86_64: [(&str, &str); 8] = [
    ("SAM-1.2.3-x86_64.AppImage", "an AppImage for x86_64"),
    ("SAM-1.2.3-x86_64.AppImage.zsync", "its zsync file"),
    ("SAM-1.2.3-x86_64.AppImage.sha256", "its checksum"),
    ("sam-1.2.3.tar.gz", "the source"),
    ("sam-1.2.3-vendor.tar.xz", "the vendored crates"),
    ("SHA256SUMS", "the checksums of the source"),
    ("xdg-dbus-proxy-0.1.9.tar.xz", "the D-Bus filter's source"),
    ("build-dbus-proxy.sh", "the script that builds it"),
];
const BUILT_AARCH64: [(&str, &str); 3] = [
    ("SAM-1.2.3-aarch64.AppImage", "an AppImage for aarch64"),
    ("SAM-1.2.3-aarch64.AppImage.zsync", "its zsync file"),
    ("SAM-1.2.3-aarch64.AppImage.sha256", "its checksum"),
];
const SBOM_FILE: (&str, &str) = ("sam-v1.2.3.spdx.json", "{\"spdxVersion\": \"SPDX-2.3\"}");

/// Files as (name, content).
type Files = [(&'static str, &'static str)];

fn put_files(dir: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    for (name, content) in files {
        fs::write(dir.join(name), content).unwrap();
    }
}

/// `SHA256:NAME` of a file named `name` with `content`, as a job declares
/// it.
fn declared_entry(t: &Path, name: &str, content: &str) -> String {
    let f = t.join("entry-content");
    fs::write(&f, content).unwrap();
    format!("{}:{name}", sha256(&f))
}

/// The job `job` of a workflow: its line and the lines indented deeper.
fn job_text(workflow: &str, job: &str) -> Vec<String> {
    let all = fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap();
    let lines: Vec<&str> = all.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_end() == format!("  {job}:"))
        .unwrap_or_else(|| panic!("no job {job} in {workflow}"));
    lines[at..]
        .iter()
        .enumerate()
        .take_while(|(i, l)| *i == 0 || l.trim().is_empty() || indent(l) > 2)
        .map(|(_, l)| l.trim().to_string())
        .collect()
}

/// Runs the step `step` of a workflow in `work`, as GitHub would, with
/// `env`, a fresh $RUNNER_TEMP and an empty $GITHUB_OUTPUT; gives its
/// output and what it wrote to $GITHUB_OUTPUT.
fn release_step(
    t: &Path,
    work: &Path,
    workflow: &str,
    step: &str,
    env: &[(&str, &str)],
) -> (Output, String) {
    let temp = t.join("runner-temp");
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();
    let output = t.join("github-output");
    fs::write(&output, "").unwrap();
    let mut cmd = step_command(t, workflow, step);
    cmd.current_dir(work)
        .env("RUNNER_TEMP", &temp)
        .env("GITHUB_OUTPUT", &output);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = run(cmd, 30);
    (out, fs::read_to_string(&output).unwrap())
}

/// A change made to a job's folder before its step runs.
type FolderChange<'a> = Box<dyn Fn(&Path) + 'a>;

fn unchanged<'a>() -> FolderChange<'a> {
    Box::new(|_: &Path| {})
}

/// The jobs that build never vouch (R127): each build declares the
/// SHA-256 of every file it made (release-build.yml, "The build declares
/// its files"), and one comparison, the same text in the container tests,
/// the job that vouches (`provenance`, which runs none of the builds' code)
/// and the draft, takes a job's files only when its artifact holds exactly
/// those files. A changed byte, a file more or less, a link or a folder, a
/// name that is not a plain file name (`/`, `..`, `*`, a hidden file), a
/// name declared twice or by two jobs, an empty list, an entry that is not
/// a lowercase 64-digit SHA-256 and an SBOM of another name each stop it.
/// The container tests run it right before the tests, in a job that builds
/// nothing (the test app comes from a job of its own), so an AppImage
/// swapped by another job before the tests is never the one attested; the
/// job that vouches runs nothing but its downloads, the comparison and its
/// attest steps.
#[test]
fn the_vouching_job_attests_only_the_files_the_builds_declared() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();

    // The wiring only a run on GitHub uses: each output comes from its
    // declaring step, each job that takes the files runs the comparison on
    // the folders it downloaded by name, with the outputs of the jobs that
    // made them, and provenance attests exactly the folders it checked,
    // only after the tests.
    let x86_64_files = "X86_64: ${{ needs.appimage-x86_64.outputs.files }}";
    let aarch64_files = "AARCH64: ${{ needs.appimage-aarch64.outputs.files }}";
    let sbom_files = "SBOM_FILES: ${{ needs.sbom.outputs.sbom-sha256 }}";
    let all = "FOLDERS: x86_64 aarch64 sbom";
    let wiring = [
        (
            "release-build.yml",
            "build",
            &["id: declare", "files: ${{ steps.declare.outputs.files }}"][..],
        ),
        (
            "release.yml",
            "test-app",
            &["name: test-app-${{ matrix.arch }}"][..],
        ),
        (
            "release.yml",
            "test-shipped",
            &[
                "needs: [appimage-x86_64, appimage-aarch64, test-app]",
                "name: dist-${{ matrix.arch }}",
                "path: ${{ matrix.arch }}",
                "name: test-app-${{ matrix.arch }}",
                "FOLDERS: ${{ matrix.arch }}",
                x86_64_files,
                aarch64_files,
            ][..],
        ),
        (
            "release.yml",
            "sbom",
            &[
                "id: declare",
                "sbom-sha256: ${{ steps.declare.outputs.sbom-sha256 }}",
            ][..],
        ),
        (
            "release.yml",
            "provenance",
            &[
                "needs: [appimage-x86_64, appimage-aarch64, test-shipped, sbom]",
                all,
                x86_64_files,
                aarch64_files,
                sbom_files,
                "name: dist-x86_64",
                "path: x86_64",
                "name: dist-aarch64",
                "path: aarch64",
                "name: sbom",
                "path: sbom",
                "subject-path: x86_64/*",
                "subject-path: aarch64/*",
                "subject-path: sbom/*",
            ][..],
        ),
        (
            "release.yml",
            "draft",
            &[
                all,
                x86_64_files,
                aarch64_files,
                sbom_files,
                "path: x86_64",
                "path: aarch64",
                "path: sbom",
            ][..],
        ),
    ];
    for (workflow, job, want) in wiring {
        let lines = job_text(workflow, job);
        for line in want {
            assert!(
                lines.iter().any(|l| l == line),
                "{workflow}, job {job}: no line `{line}`"
            );
        }
    }
    // The comparison is written out in each of the three jobs: the same
    // text each time, so this test, which runs the first, covers all three.
    let compare_step = "The files are the ones the builds declared";
    let copies = step_runs("release.yml", compare_step);
    assert!(
        copies.len() == 3 && copies.iter().all(|c| *c == copies[0]),
        "the comparison is not the same text in test-shipped, provenance and the draft"
    );
    // The job that vouches runs nothing but its three downloads, the
    // comparison and its three attest steps, in that order: no checkout, no
    // other action, no other command, no container.
    let vouching = job_text("release.yml", "provenance");
    let done: Vec<String> = vouching
        .iter()
        .filter_map(|l| {
            let l = l.trim_start_matches("- ");
            if let Some(action) = l.strip_prefix("uses: ") {
                Some(action.split('@').next().unwrap().to_string())
            } else if l.starts_with("run:")
                || l.starts_with("container:")
                || l.starts_with("services:")
            {
                Some(l.split(':').next().unwrap().to_string())
            } else {
                None
            }
        })
        .collect();
    let download = "actions/download-artifact".to_string();
    let attest = "actions/attest-build-provenance".to_string();
    assert_eq!(
        done,
        [
            download.clone(),
            download.clone(),
            download,
            "run".to_string(),
            attest.clone(),
            attest.clone(),
            attest,
        ],
        "the job that vouches does more than download, compare and attest, or not in that order"
    );
    // Where it runs: in the tests right before the test step, in a job that
    // builds nothing; in the draft before it makes the draft from those
    // folders.
    let at = |job: &str, line: &str| -> usize {
        job_text("release.yml", job)
            .iter()
            .position(|l| l.contains(line))
            .unwrap_or_else(|| panic!("release.yml, job {job}: no line with `{line}`"))
    };
    let shipped = job_text("release.yml", "test-shipped");
    let steps: Vec<&String> = shipped.iter().filter(|l| l.starts_with("- ")).collect();
    let compare_at = steps
        .iter()
        .position(|l| l.ends_with(compare_step))
        .expect("test-shipped has no comparison");
    assert!(
        steps
            .get(compare_at + 1)
            .is_some_and(|l| l.ends_with("Test the AppImage on every system")),
        "test-shipped does not compare its files with the build's list right before the tests: {steps:?}"
    );
    assert!(
        !shipped
            .iter()
            .any(|l| l.contains("cargo") || l.contains("rustup") || l.contains("make-test-app"))
            && shipped.iter().any(|l| l.starts_with(
                "run: sh scripts/test-shipped.sh --test-app test-app/Hello-1.0.AppImage "
            )),
        "test-shipped builds something, or does not test with the test app made in its own job"
    );
    assert!(
        at("draft", compare_step) < at("draft", "name: Draft release")
            && job_text("release.yml", "draft")
                .iter()
                .any(|l| l.starts_with("gh release create")
                    && l.ends_with(" x86_64/* aarch64/* sbom/*")),
        "the draft is not made from exactly the folders it compared"
    );
    let build_workflow =
        fs::read_to_string(root().join(".github/workflows/release-build.yml")).unwrap();
    assert!(
        build_workflow
            .lines()
            .any(|l| l.trim() == "value: ${{ jobs.build.outputs.files }}"),
        "release-build.yml does not hand its build's list on as the output `files`"
    );

    // Each build declares its files: SHA256:NAME of each, nothing else.
    let declare = |files: &[(&str, &str)], change: FolderChange| -> (Output, String) {
        let work = tempfile::tempdir_in(t).unwrap().keep();
        put_files(&work.join("dist"), files);
        change(&work.join("dist"));
        release_step(
            t,
            &work,
            "release-build.yml",
            "The build declares its files",
            &[],
        )
    };
    let declared_by = |files: &[(&str, &str)]| -> String {
        let (out, written) = declare(files, unchanged());
        assert!(out.status.success(), "{}", text(&out.stderr));
        let list = written
            .trim_end()
            .strip_prefix("files=")
            .unwrap_or_else(|| panic!("the build declared {written:?}"))
            .to_string();
        let mut got: Vec<&str> = list.split(' ').collect();
        got.sort_unstable();
        let mut want: Vec<String> = files
            .iter()
            .map(|(name, content)| declared_entry(t, name, content))
            .collect();
        want.sort();
        assert_eq!(got, want, "the build's declaration");
        list
    };
    let x86_64 = declared_by(&BUILT_X86_64[..]);
    let aarch64 = declared_by(&BUILT_AARCH64[..]);
    let not_declared: Vec<(&str, FolderChange<'_>, &Files)> = vec![
        (
            "a link",
            Box::new(|d: &Path| {
                fs::write(d.join("../elsewhere"), "an AppImage for x86_64").unwrap();
                fs::remove_file(d.join("SAM-1.2.3-x86_64.AppImage")).unwrap();
                std::os::unix::fs::symlink("../elsewhere", d.join("SAM-1.2.3-x86_64.AppImage"))
                    .unwrap();
            }),
            &BUILT_X86_64,
        ),
        (
            "a folder",
            Box::new(|d: &Path| put_files(&d.join("more"), &[("x", "x")])),
            &BUILT_X86_64,
        ),
        (
            "a hidden file",
            Box::new(|d: &Path| fs::write(d.join(".hidden"), "x").unwrap()),
            &BUILT_AARCH64,
        ),
        (
            "a name with a space",
            Box::new(|d: &Path| fs::write(d.join("a b"), "x").unwrap()),
            &BUILT_AARCH64,
        ),
        ("no file at all", unchanged(), &[]),
    ];
    for (what, change, files) in not_declared {
        let (out, written) = declare(files, change);
        assert!(
            !out.status.success() && written.is_empty(),
            "the build declared a dist/ with {what}: {written:?}"
        );
    }

    // The SBOM job declares its one file, and never a link.
    let sbom_job = tempfile::tempdir_in(t).unwrap().keep();
    put_files(&sbom_job, &[SBOM_FILE]);
    let (out, written) = release_step(
        t,
        &sbom_job,
        "release.yml",
        "The SBOM job declares its file",
        &[("SBOM", SBOM_FILE.0)],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let sbom = written
        .trim_end()
        .strip_prefix("sbom-sha256=")
        .unwrap_or_else(|| panic!("the SBOM job declared {written:?}"))
        .to_string();
    assert_eq!(sbom, declared_entry(t, SBOM_FILE.0, SBOM_FILE.1));
    fs::rename(sbom_job.join(SBOM_FILE.0), sbom_job.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", sbom_job.join(SBOM_FILE.0)).unwrap();
    let (out, written) = release_step(
        t,
        &sbom_job,
        "release.yml",
        "The SBOM job declares its file",
        &[("SBOM", SBOM_FILE.0)],
    );
    assert!(
        !out.status.success() && written.is_empty(),
        "the SBOM job declared a link: {written:?}"
    );

    // The comparison: the folders as download-artifact fills them, the
    // lists as the jobs declared them, FOLDERS as each job names them.
    let compare = |change: FolderChange<'_>, folders: &str, x: &str, a: &str, s: &str| -> Output {
        let work = tempfile::tempdir_in(t).unwrap().keep();
        put_files(&work.join("x86_64"), &BUILT_X86_64);
        put_files(&work.join("aarch64"), &BUILT_AARCH64);
        put_files(&work.join("sbom"), &[SBOM_FILE]);
        change(&work);
        release_step(
            t,
            &work,
            "release.yml",
            "The files are the ones the builds declared",
            &[
                ("FOLDERS", folders),
                ("X86_64", x),
                ("AARCH64", a),
                ("SBOM_FILES", s),
                ("SBOM", SBOM_FILE.0),
            ],
        )
        .0
    };
    const ALL: &str = "x86_64 aarch64 sbom";
    // As provenance and the draft run it, and as each leg of the tests.
    for folders in [ALL, "x86_64", "aarch64"] {
        let out = compare(unchanged(), folders, &x86_64, &aarch64, &sbom);
        assert!(
            out.status.success(),
            "the files the jobs declared were refused ({folders}): {}",
            text(&out.stderr)
        );
    }
    let vouch = |change: FolderChange<'_>, x: &str, a: &str| compare(change, ALL, x, a, &sbom);
    let entries: Vec<String> = x86_64.split(' ').map(String::from).collect();
    let at = entries
        .iter()
        .position(|e| e.ends_with(":SAM-1.2.3-x86_64.AppImage"))
        .unwrap();
    let (sum, name) = entries[at].split_once(':').unwrap();
    let instead = |entry: String| {
        let mut v = entries.clone();
        v[at] = entry;
        v.join(" ")
    };
    let more = |entry: String| format!("{x86_64} {entry}");
    let refused: Vec<(&str, FolderChange<'_>, String, String)> = vec![
        (
            "a byte of an AppImage changed",
            Box::new(|w: &Path| {
                let f = w.join("x86_64/SAM-1.2.3-x86_64.AppImage");
                let mut b = fs::read(&f).unwrap();
                b[0] ^= 1;
                fs::write(&f, b).unwrap();
            }),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a file more",
            Box::new(|w: &Path| fs::write(w.join("aarch64/extra"), "x").unwrap()),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a hidden file more",
            Box::new(|w: &Path| fs::write(w.join("x86_64/.hidden"), "x").unwrap()),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a file less",
            Box::new(|w: &Path| fs::remove_file(w.join("x86_64/SHA256SUMS")).unwrap()),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a folder more",
            Box::new(|w: &Path| put_files(&w.join("x86_64/more"), &[("x", "x")])),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a link to a file with the same content",
            Box::new(|w: &Path| {
                let f = w.join("aarch64/SAM-1.2.3-aarch64.AppImage");
                fs::rename(&f, w.join("elsewhere")).unwrap();
                std::os::unix::fs::symlink("../elsewhere", &f).unwrap();
            }),
            x86_64.clone(),
            aarch64.clone(),
        ),
        (
            "a declared name that is a folder",
            Box::new(|w: &Path| fs::create_dir(w.join("x86_64/more")).unwrap()),
            more(declared_entry(t, "more", "")),
            aarch64.clone(),
        ),
        (
            "a name with a slash",
            Box::new(|w: &Path| put_files(&w.join("x86_64/sub"), &[("file", "c")])),
            more(declared_entry(t, "sub/file", "c")),
            aarch64.clone(),
        ),
        (
            "the name ..",
            unchanged(),
            more(declared_entry(t, "..", "c")),
            aarch64.clone(),
        ),
        (
            "a name that leads out of the folder",
            Box::new(|w: &Path| fs::write(w.join("outside"), "c").unwrap()),
            more(declared_entry(t, "../outside", "c")),
            aarch64.clone(),
        ),
        (
            "the name *",
            Box::new(|w: &Path| fs::write(w.join("x86_64/*"), "c").unwrap()),
            more(declared_entry(t, "*", "c")),
            aarch64.clone(),
        ),
        (
            "a hidden name",
            Box::new(|w: &Path| fs::write(w.join("x86_64/.hidden"), "c").unwrap()),
            more(declared_entry(t, ".hidden", "c")),
            aarch64.clone(),
        ),
        (
            "a name twice in one build",
            unchanged(),
            more(entries[at].clone()),
            aarch64.clone(),
        ),
        (
            "a name of the other build",
            Box::new(|w: &Path| {
                fs::write(w.join("aarch64/sam-1.2.3.tar.gz"), "the source").unwrap()
            }),
            x86_64.clone(),
            format!(
                "{aarch64} {}",
                declared_entry(t, "sam-1.2.3.tar.gz", "the source")
            ),
        ),
        (
            "no files declared by the x86_64 build",
            unchanged(),
            String::new(),
            aarch64.clone(),
        ),
        (
            "no files declared by the aarch64 build",
            unchanged(),
            x86_64.clone(),
            String::new(),
        ),
        (
            "no files declared and none there",
            Box::new(|w: &Path| {
                fs::remove_dir_all(w.join("x86_64")).unwrap();
                fs::create_dir(w.join("x86_64")).unwrap();
            }),
            String::new(),
            aarch64.clone(),
        ),
        (
            "a SHA-256 of 63 digits",
            unchanged(),
            instead(format!("{}:{name}", &sum[..63])),
            aarch64.clone(),
        ),
        (
            "a SHA-256 in capital letters",
            unchanged(),
            instead(format!("{}:{name}", sum.to_uppercase())),
            aarch64.clone(),
        ),
        (
            "a SHA-256 without a name",
            unchanged(),
            instead(sum.to_string()),
            aarch64.clone(),
        ),
    ];
    for (what, change, x, a) in refused {
        let out = vouch(change, &x, &a);
        assert!(
            !out.status.success(),
            "{what}: the files were taken:\n{}",
            text(&out.stdout)
        );
        assert!(
            text(&out.stderr).contains("the files are refused"),
            "{what}: the step failed for another reason:\n{}",
            text(&out.stderr)
        );
    }

    // The SBOM: only its declared file, under the SBOM's own name.
    let vouch_sbom = |change: FolderChange<'_>, declared: &str| -> Output {
        compare(change, ALL, &x86_64, &aarch64, declared)
    };
    let (sbom_sum, _) = sbom.split_once(':').unwrap();
    let sbom_refused: Vec<(&str, FolderChange<'_>, String)> = vec![
        (
            "a byte changed",
            Box::new(|w: &Path| fs::write(w.join("sbom").join(SBOM_FILE.0), "{}").unwrap()),
            sbom.clone(),
        ),
        (
            "a file more",
            Box::new(|w: &Path| fs::write(w.join("sbom/extra"), "x").unwrap()),
            sbom.clone(),
        ),
        (
            "the file missing",
            Box::new(|w: &Path| fs::remove_file(w.join("sbom").join(SBOM_FILE.0)).unwrap()),
            sbom.clone(),
        ),
        (
            "a folder more",
            Box::new(|w: &Path| put_files(&w.join("sbom/more"), &[("x", "x")])),
            sbom.clone(),
        ),
        (
            "a link to a file with the same content",
            Box::new(|w: &Path| {
                let f = w.join("sbom").join(SBOM_FILE.0);
                fs::rename(&f, w.join("elsewhere")).unwrap();
                std::os::unix::fs::symlink("../elsewhere", &f).unwrap();
            }),
            sbom.clone(),
        ),
        (
            "a name with a slash",
            Box::new(|w: &Path| put_files(&w.join("sbom/sub"), &[("file", "c")])),
            format!("{sbom} {}", declared_entry(t, "sub/file", "c")),
        ),
        ("the name twice", unchanged(), format!("{sbom} {sbom}")),
        ("nothing declared", unchanged(), String::new()),
        (
            "a SHA-256 in capital letters",
            unchanged(),
            format!("{}:{}", sbom_sum.to_uppercase(), SBOM_FILE.0),
        ),
        (
            "a file of another name",
            Box::new(|w: &Path| {
                fs::remove_file(w.join("sbom").join(SBOM_FILE.0)).unwrap();
                fs::write(w.join("sbom/SAM-1.2.3-x86_64.AppImage"), "not the SBOM").unwrap();
            }),
            declared_entry(t, "SAM-1.2.3-x86_64.AppImage", "not the SBOM"),
        ),
        (
            "a file more, declared too",
            Box::new(|w: &Path| fs::write(w.join("sbom/extra"), "x").unwrap()),
            format!("{sbom} {}", declared_entry(t, "extra", "x")),
        ),
    ];
    for (what, change, declared) in sbom_refused {
        let out = vouch_sbom(change, &declared);
        assert!(
            !out.status.success(),
            "the SBOM with {what} was taken:\n{}",
            text(&out.stdout)
        );
        assert!(
            text(&out.stderr).contains("the files are refused"),
            "the SBOM with {what}: the step failed for another reason:\n{}",
            text(&out.stderr)
        );
    }

    // A name a build and the SBOM both declared, a test leg's file swapped
    // after its build (or any time before the tests), and folders the
    // comparison has no list for.
    let refused_too: Vec<(&str, FolderChange<'_>, &str, String)> = vec![
        (
            "a build's file named like the SBOM",
            Box::new(|w: &Path| {
                fs::write(w.join("x86_64").join(SBOM_FILE.0), SBOM_FILE.1).unwrap()
            }),
            ALL,
            format!("{x86_64} {sbom}"),
        ),
        (
            "a test leg's AppImage that is not the declared one",
            Box::new(|w: &Path| {
                fs::write(w.join("x86_64/SAM-1.2.3-x86_64.AppImage"), "not built here").unwrap()
            }),
            "x86_64",
            x86_64.clone(),
        ),
        ("no folder named", unchanged(), "", x86_64.clone()),
        (
            "a folder without a list",
            unchanged(),
            "x86_64 dist",
            x86_64.clone(),
        ),
    ];
    for (what, change, folders, x) in refused_too {
        let out = compare(change, folders, &x, &aarch64, &sbom);
        assert!(
            !out.status.success(),
            "{what}: the files were taken:\n{}",
            text(&out.stdout)
        );
        assert!(
            text(&out.stderr).contains("the files are refused"),
            "{what}: the step failed for another reason:\n{}",
            text(&out.stderr)
        );
    }
}

/// The one-command release never waits forever: when GitHub keeps
/// answering "in progress" (or not at all), the wait for the release build
/// and the wait for the pull request's checks end at their deadline and
/// stop the release with the address to look at.
#[test]
fn the_release_command_stops_waiting_at_its_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    write_exec(
        &t.join("bin/gh"),
        "#!/bin/sh\ncase \"$1 $2 $*\" in\n\
         *--jq\\ .url*) case \"$1\" in run) echo https://github.com/x/y/actions/runs/42 ;; *) echo https://github.com/x/y/pull/7 ;; esac ;;\n\
         'run view'*) echo 'in_progress - 1 3' ;;\n\
         'pr checks'*) sleep 600 ;;\n\
         *) exit 2 ;;\nesac\n",
    );
    for (call, says) in [
        (
            "wait_for_release_build 42",
            "https://github.com/x/y/actions/runs/42",
        ),
        (
            "wait_for_checks release-1.2.3 1.2.3",
            "https://github.com/x/y/pull/7",
        ),
    ] {
        let script = format!(
            "set -eu\ndie() {{ echo \"new-version: $*\" >&2; exit 1; }}\n. '{}'\n{call}\necho waited-forever-or-passed\n",
            root().join("scripts/release-wait.sh").display()
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script])
            .env("PATH", path_with(&t.join("bin")))
            .env("SAM_RELEASE_WAIT_SECONDS", "2");
        let start = Instant::now();
        let out = run(cmd, 60);
        let err = text(&out.stderr);
        assert!(!out.status.success(), "{call}: {}", text(&out.stdout));
        assert!(
            err.contains("did not finish within") && err.contains(says),
            "{call}: {err}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{call} waited {:?}",
            start.elapsed()
        );
    }
    // new-version.sh waits only through these.
    let script = fs::read_to_string(root().join("scripts/new-version.sh")).unwrap();
    assert!(script.contains(". \"$root/scripts/release-wait.sh\""));
    assert!(
        script.contains("wait_for_release_build \"$run\"")
            && script.contains("wait_for_checks \"$branch\"")
    );
    assert!(
        !script.contains("--watch"),
        "new-version.sh watches without a deadline"
    );
}

/// The test of the shipped AppImage passes its app start only when SAM's
/// `run` succeeded and the test app printed its own line: an app that
/// failed to start but printed something used to pass, because the
/// output went through `tee` in a shell without pipefail. The step is run
/// as it stands in tests/shipped/in-container.sh, with a stand-in AppImage.
#[test]
fn the_shipped_appimage_test_fails_when_the_app_does_not_start() {
    let script = fs::read_to_string(root().join("tests/shipped/in-container.sh")).unwrap();
    let from = script
        .find("step \"the app starts in its sandbox\"\n")
        .expect("the app start step");
    let to = script[from..]
        .find("step \"the sandbox check passes\"")
        .unwrap()
        + from;
    let block = script[from..to].split_once('\n').unwrap().1;
    for (status, prints, passes) in [
        (1, "Hello running from /tmp/.mount_x", false),
        (0, "something else", false),
        (0, "Hello running from /tmp/.mount_x", true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        write_exec(
            &t.join("SAM.AppImage"),
            &format!("#!/bin/sh\necho '{prints}'\nexit {status}\n"),
        );
        let test = format!("set -eu\nas_tester() {{ sh -c \"$1\"; }}\nid=appimage-hello-1\n{block}echo REACHED-THE-END\n");
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &test]).current_dir(t);
        // The step's temporary files go into this test's own folder.
        cmd.env("TMPDIR", t);
        let out = run(cmd, 30);
        let said = text(&out.stdout);
        assert_eq!(
            out.status.success() && said.contains("REACHED-THE-END"),
            passes,
            "run exits {status} and prints {prints:?}:\n{said}{}",
            text(&out.stderr)
        );
    }
}

/// The test of the shipped AppImage meets SAM's review gate as a new user
/// does: the first start of an app added without `--accept` must be
/// refused with the message that its settings wait for a review, and the
/// test then confirms them with `review --seen` and the fingerprint
/// `sam-jail --json info` showed, as the window does. A start that is not
/// refused, a refusal for another reason, a missing fingerprint or a
/// refused confirmation fails the test instead of being skipped. The steps
/// are run as they stand in tests/shipped/in-container.sh, with a stand-in
/// AppImage. Two tests in start_check.rs tie the parts the script reads to
/// the real program: `an_app_nobody_has_confirmed_does_not_start` the
/// words "have not been confirmed" of the refusal, and
/// `a_review_confirms_only_what_was_shown` the form
/// `"review_fingerprint":"…"` in the output of `sam-jail --json info`.
#[test]
fn the_shipped_appimage_test_confirms_the_review_it_meets() {
    let script = fs::read_to_string(root().join("tests/shipped/in-container.sh")).unwrap();
    let from = script
        .find("step \"the app waits until a person has confirmed its settings\"\n")
        .expect("the review gate step");
    let to = script[from..]
        .find("step \"the app starts in its sandbox\"")
        .unwrap()
        + from;
    let block = script[from..to].split_once('\n').unwrap().1;
    let shown = "5f".repeat(32);
    let other = "0e".repeat(32);
    let gate = "error: The settings of Hello have not been confirmed yet: SAM chose them partly from what the app says about itself.";
    let gate_and_hello = format!("Hello running from /tmp/.mount_x\n{gate}");
    let info = format!("{{\"ok\":true,\"data\":{{\"app\":{{\"id\":\"appimage-hello-1\"}},\"recommended_fingerprint\":\"{other}\",\"review_fingerprint\":\"{shown}\"}}}}");
    let no_fp = format!("{{\"ok\":true,\"data\":{{\"recommended_fingerprint\":\"{other}\"}}}}");
    let short = "{\"ok\":true,\"data\":{\"review_fingerprint\":\"5f5f\"}}";
    // (what the stand-in's start says, its status, what info says, the
    // status of the confirmation, whether the steps pass). Each of the
    // three refusal checks (the status, the app's own line, the message)
    // has a case that only it catches.
    let cases: [(&str, i32, &str, i32, bool); 8] = [
        (gate, 1, &info, 0, true),
        ("Hello running from /tmp/.mount_x", 0, &info, 0, false),
        (gate, 0, &info, 0, false),
        (&gate_and_hello, 1, &info, 0, false),
        ("error: Bubblewrap is missing.", 1, &info, 0, false),
        (gate, 1, &no_fp, 0, false),
        (gate, 1, short, 0, false),
        (gate, 1, &info, 1, false),
    ];
    for (says, status, info_says, review_status, passes) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        write_exec(
            &t.join("SAM.AppImage"),
            "#!/bin/sh\necho \"$*\" >> \"$CALLS\"\ncase \"$*\" in\n\
             \"cli run \"*) printf '%s\\n' \"$RUN_SAYS\"; exit \"$RUN_STATUS\" ;;\n\
             \"cli --json info \"*) printf '%s\\n' \"$INFO_SAYS\"; exit 0 ;;\n\
             \"cli review \"*) echo 'Hello marked as reviewed'; exit \"$REVIEW_STATUS\" ;;\n\
             esac\necho \"unexpected call: $*\" >&2\nexit 99\n",
        );
        let calls = t.join("calls");
        let test = format!("set -eu\nas_tester() {{ sh -c \"$1\"; }}\nstep() {{ echo \"-- $1\"; }}\nid=appimage-hello-1\n{block}echo REACHED-THE-END\n");
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &test])
            .current_dir(t)
            .env("CALLS", &calls)
            .env("RUN_SAYS", says)
            .env("RUN_STATUS", status.to_string())
            .env("INFO_SAYS", info_says)
            .env("REVIEW_STATUS", review_status.to_string())
            .env("TMPDIR", t);
        let out = run(cmd, 30);
        let said = text(&out.stdout);
        let made = fs::read_to_string(&calls).unwrap_or_default();
        assert_eq!(
            out.status.success() && said.contains("REACHED-THE-END"),
            passes,
            "start says {says:?} ({status}), info says {info_says:?}, confirmation {review_status}:\n{said}{}\ncalls:\n{made}",
            text(&out.stderr)
        );
        // Only the fingerprint SAM showed is confirmed, and nothing is
        // confirmed without it.
        let reviews: Vec<&str> = made
            .lines()
            .filter(|l| l.starts_with("cli review "))
            .collect();
        let want = if says == gate && status != 0 && info_says == info {
            vec![format!("cli review appimage-hello-1 --seen {shown}")]
        } else {
            Vec::new()
        };
        assert_eq!(reviews, want, "{says:?}, {info_says:?}:\n{said}");
    }
}

/// The test of the shipped AppImage installs packages, creates a user and
/// starts SAM as root, so it refuses to run anywhere but in a container of
/// its own (Podman's `/run/.containerenv` or Docker's `/.dockerenv`), before
/// it does anything else. A toolbox (`/run/.toolboxenv`) or distrobox (the
/// computer's root at `/run/host`) container shares the computer's
/// processes and home, so it is refused too. The script's opening lines up
/// to its first step are run as they stand, with the four marks moved into
/// a temporary folder.
#[test]
fn the_shipped_appimage_test_runs_only_in_a_container() {
    let script = fs::read_to_string(root().join("tests/shipped/in-container.sh")).unwrap();
    let head = &script[..script
        .find("EXPECT=${EXPECT:-works}\n")
        .expect("the first line after the check")];
    for mark in [
        "/run/.containerenv",
        "/.dockerenv",
        "/run/.toolboxenv",
        "/run/host",
    ] {
        assert!(
            head.contains(mark),
            "the container check looks at {mark} before the script does anything:\n{head}"
        );
    }
    // (the marks that exist, whether the script goes on, what it says when
    // it stops)
    let toolbox = "this is a toolbox or distrobox container";
    let cases: [(&[&str], bool, &str); 6] = [
        (&[], false, "this is not a container"),
        (&["containerenv"], true, ""),
        (&["dockerenv"], true, ""),
        (&["containerenv", "toolboxenv"], false, toolbox),
        (&["containerenv", "host"], false, toolbox),
        (&["dockerenv", "host"], false, toolbox),
    ];
    for (marks, runs, says) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        for m in marks {
            if *m == "host" {
                fs::create_dir(t.join(m)).unwrap();
            } else {
                fs::write(t.join(m), "").unwrap();
            }
        }
        let test = format!(
            "{}echo PAST-THE-CHECK\n",
            head.replace(
                "/run/.containerenv",
                &t.join("containerenv").to_string_lossy()
            )
            .replace("/.dockerenv", &t.join("dockerenv").to_string_lossy())
            .replace("/run/.toolboxenv", &t.join("toolboxenv").to_string_lossy())
            .replace("/run/host", &t.join("host").to_string_lossy())
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &test]).current_dir(t);
        let out = run(cmd, 30);
        let (said, err) = (text(&out.stdout), text(&out.stderr));
        if runs {
            assert!(
                out.status.success() && said.contains("PAST-THE-CHECK"),
                "{marks:?}: runs in a container of its own:\n{said}{err}"
            );
        } else {
            assert!(
                !out.status.success() && !said.contains("PAST-THE-CHECK"),
                "{marks:?}: refused:\n{said}{err}"
            );
            assert!(err.contains(says), "{marks:?}: and says why: {err}");
        }
    }
}

/// The release workflow makes the test app in a job of its own and hands
/// it to scripts/test-shipped.sh with --test-app (R127): then the script
/// builds nothing, so no crate's build code runs in the job between its
/// check of the AppImage against the build's list and the tests, and every
/// container gets exactly that test app. Without --test-app it still makes
/// the test app itself. Stand-ins only: cargo and podman record their
/// calls, and `sh` records the scripts the test would start on the runner.
#[test]
fn the_shipped_appimage_test_builds_nothing_with_a_test_app_handed_in() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let (bin, log) = (t.join("bin"), t.join("calls"));
    for tool in ["cargo", "podman"] {
        write_exec(
            &bin.join(tool),
            &format!(
                "#!/bin/sh\necho \"{tool} $*\" >> '{}'\n[ {tool} = podman ]\n",
                log.display()
            ),
        );
    }
    write_exec(
        &bin.join("sh"),
        &format!(
            "#!/bin/bash\necho \"sh $*\" >> '{}'\necho '0.1.9 address checksum'\n",
            log.display()
        ),
    );
    let app = t.join("test-app/Hello-1.0.AppImage");
    let appimage = t.join("x86_64/SAM-1.2.3-x86_64.AppImage");
    write_exec(&app, "#!/bin/sh\n");
    write_exec(&appimage, "#!/bin/sh\n");
    let shipped = |handed_in: bool| -> (Output, String) {
        let _ = fs::remove_file(&log);
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(root().join("scripts/test-shipped.sh"));
        if handed_in {
            cmd.arg("--test-app").arg(&app);
        }
        cmd.arg(&appimage)
            .arg("docker.io/library/ubuntu:24.04=works")
            .env("PATH", path_with(&bin))
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_ENVIRONMENT", "github-hosted")
            .env("TMPDIR", t);
        let out = run(cmd, 30);
        (out, fs::read_to_string(&log).unwrap_or_default())
    };
    let (out, calls) = shipped(true);
    assert!(out.status.success(), "{}{calls}", text(&out.stderr));
    assert!(
        !calls.contains("cargo"),
        "the test built something although the test app was handed in:\n{calls}"
    );
    assert!(
        calls.contains(&format!(
            "-v {}:/shipped/Hello-1.0.AppImage:ro",
            app.display()
        )),
        "the containers did not get the test app handed in:\n{calls}"
    );
    let (out, calls) = shipped(false);
    assert!(
        !out.status.success() && calls.contains("cargo build"),
        "without --test-app the test does not make its test app:\n{calls}"
    );
}

/// The paths tests/not-on-a-desktop.sh reads to learn where it runs, and
/// the names a test gives them in its own temporary folder.
const GUARD_PATHS: [(&str, &str); 5] = [
    ("/run/.containerenv", "containerenv"),
    ("/.dockerenv", "dockerenv"),
    ("/run/.toolboxenv", "toolboxenv"),
    ("/run/host", "host"),
    ("/proc/self/uid_map", "uid_map"),
];

/// The user-ID map of an account seen without a user namespace.
const OWN_UID_MAP: &str = "         0          0 4294967295\n";

/// A copy of tests/not-on-a-desktop.sh at `repo/tests/`, with the paths it
/// reads to learn where it runs (GUARD_PATHS) moved into `marks`, so the
/// test decides which of them exist; `marks/uid_map` starts as the map of
/// an account seen without a user namespace.
fn desktop_guard_copy(repo: &Path, marks: &Path) {
    let mut guard = fs::read_to_string(root().join("tests/not-on-a-desktop.sh")).unwrap();
    for (path, name) in GUARD_PATHS {
        assert!(guard.contains(path), "the guard reads {path}");
        guard = guard.replace(path, &marks.join(name).to_string_lossy());
    }
    let dest = repo.join("tests/not-on-a-desktop.sh");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, guard).unwrap();
    fs::create_dir_all(marks).unwrap();
    fs::write(marks.join("uid_map"), OWN_UID_MAP).unwrap();
}

/// The real program `name` on this test's PATH.
fn real_tool(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} is not on PATH"))
}

/// Links the real program `name` from this test's PATH into `bin`.
fn link_real_tool(bin: &Path, name: &str) {
    fs::create_dir_all(bin).unwrap();
    std::os::unix::fs::symlink(real_tool(name), bin.join(name)).unwrap();
}

/// Stand-ins in `bin` for the programs tests/not-on-a-desktop.sh asks.
/// `id -u` prints $ID_U and fails without it. `loginctl list-sessions`
/// prints $SESSIONS (after its first call $SESSIONS_AFTER, when that is
/// set), with the table's heading line unless `--no-legend` is given, and
/// fails when $LIST_FAILS is set; it notes its calls in $STATE.
/// `loginctl show-session S --property=P` prints the value of the line
/// "S P=value" in $PROPS (nothing when there is none), as `P=value` unless
/// `--value` is given, and fails as loginctl does for a session with no
/// "S User=" line there and for the session named in $SHOW_FAILS. These
/// follow systemd 262's loginctl. Without `loginctl`, `bin` has none.
fn session_stand_ins(bin: &Path, loginctl: bool) {
    write_exec(
        &bin.join("id"),
        "#!/bin/sh\n[ \"$*\" = -u ] && [ -n \"${ID_U:-}\" ] || exit 1\necho \"$ID_U\"\n",
    );
    if loginctl {
        write_exec(
            &bin.join("loginctl"),
            "#!/bin/sh\n\
             case \"$1\" in\n\
             list-sessions)\n\
             [ -z \"${LIST_FAILS:-}\" ] || exit 1\n\
             case \" $* \" in *' --no-legend '*) ;; *) echo 'SESSION  UID USER   SEAT  LEADER CLASS   TTY  IDLE SINCE' ;; esac\n\
             if [ -e \"$STATE/listed\" ] && [ -n \"${SESSIONS_AFTER+set}\" ]; then printf '%s' \"$SESSIONS_AFTER\"; else printf '%s' \"${SESSIONS:-}\"; fi\n\
             : > \"$STATE/listed\" ;;\n\
             show-session)\n\
             s=$2; p=${3#--property=}; known=; v=\n\
             [ \"${SHOW_FAILS:-}\" != \"$s\" ] || exit 1\n\
             while IFS= read -r l; do\n\
             case $l in \"$s User=\"*) known=1 ;; esac\n\
             case $l in \"$s $p=\"*) v=${l#\"$s $p=\"} ;; esac\n\
             done <<EOF\n\
             ${PROPS:-}\n\
             EOF\n\
             [ -n \"$known\" ] || { echo \"Failed to get path for session '$s': No session '$s' known\" >&2; exit 1; }\n\
             case \" $* \" in *' --value '*) printf '%s\\n' \"$v\" ;; *) printf '%s=%s\\n' \"$p\" \"$v\" ;; esac ;;\n\
             *) exit 1 ;;\n\
             esac\n",
        );
    }
}

/// The session list of an account (id 4242) logged in to a Wayland
/// desktop at seat0, with the session of its service manager, as systemd
/// 262's loginctl prints them, and the properties loginctl gives for them.
const DESKTOP_SESSIONS: &str =
    "2 4242 tester seat0 1885 user tty2 no -\n3 4242 tester - 1892 manager - no -\n";
const DESKTOP_PROPS: &str =
    "2 User=4242\n2 Type=wayland\n2 Seat=seat0\n3 User=4242\n3 Type=unspecified\n3 Seat=\n";

/// The session list of a computer where another account (id 1000) has a
/// Wayland desktop at seat0 and the account 4242 only its service manager,
/// as for a separate test account.
const OTHER_DESKTOP_SESSIONS: &str =
    "2 1000 owner seat0 1885 user tty2 no -\n10 4242 tester - 3002 manager - no -\n";
const OTHER_DESKTOP_PROPS: &str =
    "2 User=1000\n2 Type=wayland\n2 Seat=seat0\n10 User=4242\n10 Type=unspecified\n10 Seat=\n";

/// SAM's upgrade and real-app test scripts start SAM's programs on the
/// computer they run on, so they run only where no desktop session is at
/// stake: in a container of its own (Podman's `/run/.containerenv` or
/// Docker's `/.dockerenv`, but not a toolbox or distrobox container, which
/// shares the computer's processes and home), or in an account other than
/// root, seen without a user namespace, that has no graphical session and
/// no session at a seat, as systemd-logind lists them (a separate test
/// account; a virtual machine reached over SSH). Everywhere else, and
/// wherever loginctl cannot tell, tests/not-on-a-desktop.sh stops the
/// script with status 2 and says why; GitHub's variables do not switch it
/// off, and a session that ended while it ran is no reason to stop. It runs
/// as it stands under `set -eu`, with stand-ins for `id` and `loginctl` and
/// the paths it reads moved into a temporary folder.
#[test]
fn test_scripts_run_only_where_no_desktop_session_is_at_stake() {
    #[derive(Default)]
    struct Place<'a> {
        name: &'a str,
        marks: &'a [&'a str],
        env: &'a [(&'a str, &'a str)],
        uid: Option<&'a str>,
        uid_map: Option<&'a str>,
        no_uid_map: bool,
        no_loginctl: bool,
        list_fails: bool,
        sessions: &'a str,
        sessions_after: Option<&'a str>,
        props: &'a str,
        show_fails: &'a str,
        runs: bool,
        says: &'a str,
    }
    let me = Some("4242");
    let desktop = "this account has a desktop session on this computer (session 2, wayland)";
    let places = [
        Place {
            name: "a Podman container, even as root next to a desktop",
            marks: &["containerenv"],
            uid: Some("0"),
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            runs: true,
            ..Default::default()
        },
        Place {
            name: "a Docker container",
            marks: &["dockerenv"],
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            runs: true,
            ..Default::default()
        },
        Place {
            name: "a toolbox container in a desktop session",
            marks: &["containerenv", "toolboxenv"],
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            says: desktop,
            ..Default::default()
        },
        Place {
            name: "a distrobox container in a desktop session",
            marks: &["dockerenv", "host"],
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            says: desktop,
            ..Default::default()
        },
        Place {
            name: "root in a toolbox container",
            marks: &["containerenv", "toolboxenv", "host"],
            uid: Some("0"),
            says: "it runs as root outside a container of its own",
            ..Default::default()
        },
        Place {
            name: "GitHub's variables in a desktop session",
            env: &[
                ("GITHUB_ACTIONS", "true"),
                ("RUNNER_ENVIRONMENT", "github-hosted"),
            ],
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            says: desktop,
            ..Default::default()
        },
        Place {
            name: "this account's Wayland desktop",
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            says: desktop,
            ..Default::default()
        },
        Place {
            name: "an X11 session without a seat, in an older loginctl's table",
            uid: me,
            sessions: "c4 4242 tester  pts/3\n",
            props: "c4 User=4242\nc4 Type=x11\nc4 Seat=\n",
            says: "(session c4, x11)",
            ..Default::default()
        },
        Place {
            name: "a Mir session without a seat",
            uid: me,
            sessions: "8 4242 tester - 2002 user - no -\n",
            props: "8 User=4242\n8 Type=mir\n8 Seat=\n",
            says: "this account has a desktop session on this computer (session 8, mir)",
            ..Default::default()
        },
        Place {
            name: "a text console at seat0",
            uid: me,
            sessions: "7 4242 tester seat0 2001 user tty3 no -\n",
            props: "7 User=4242\n7 Type=tty\n7 Seat=seat0\n",
            says: "this account has a session at seat0 on this computer (session 7, tty)",
            ..Default::default()
        },
        Place {
            name: "a separate account, or SSH into a virtual machine",
            uid: me,
            sessions: "2 1000 owner seat0 1885 user tty2 no -\n\
                       9 4242 tester - 3001 user pts/0 no -\n\
                       10 4242 tester - 3002 manager - no -\n",
            props: "2 User=1000\n2 Type=wayland\n2 Seat=seat0\n\
                    9 User=4242\n9 Type=tty\n9 Seat=\n\
                    10 User=4242\n10 Type=unspecified\n10 Seat=\n",
            runs: true,
            ..Default::default()
        },
        Place {
            name: "a computer where nobody is logged in",
            uid: me,
            runs: true,
            ..Default::default()
        },
        Place {
            name: "root outside a container",
            uid: Some("0"),
            says: "it runs as root outside a container of its own",
            ..Default::default()
        },
        Place {
            name: "id fails",
            says: "it cannot tell which account runs it",
            ..Default::default()
        },
        Place {
            name: "a user namespace that hides the account's number",
            uid: Some("65534"),
            uid_map: Some("         0       4242          1\n"),
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            says: "it runs in a user namespace outside a container of its own",
            ..Default::default()
        },
        Place {
            name: "a user namespace with two ranges",
            uid: me,
            uid_map: Some("         0       4242          1\n         1     100000      65536\n"),
            says: "it runs in a user namespace outside a container of its own",
            ..Default::default()
        },
        Place {
            name: "no user-ID map to read",
            uid: me,
            no_uid_map: true,
            // The copy reads the map from the test's folder.
            says: "it cannot read ",
            ..Default::default()
        },
        Place {
            name: "no loginctl",
            uid: me,
            no_loginctl: true,
            says: "loginctl is missing",
            ..Default::default()
        },
        Place {
            name: "loginctl cannot list the sessions",
            uid: me,
            list_fails: true,
            says: "loginctl cannot list the sessions on this computer",
            ..Default::default()
        },
        Place {
            name: "loginctl cannot describe a session that is still listed",
            uid: me,
            sessions: DESKTOP_SESSIONS,
            props: DESKTOP_PROPS,
            show_fails: "2",
            says: "loginctl cannot describe session 2",
            ..Default::default()
        },
        Place {
            name: "a listed session that loginctl does not know",
            uid: me,
            sessions: "5 4242 tester seat0 1885 user tty2 no -\n",
            says: "loginctl cannot describe session 5",
            ..Default::default()
        },
        Place {
            name: "a desktop session that ended while the check ran",
            uid: me,
            sessions: DESKTOP_SESSIONS,
            sessions_after: Some("3 4242 tester - 1892 manager - no -\n"),
            props: DESKTOP_PROPS,
            show_fails: "2",
            runs: true,
            ..Default::default()
        },
        Place {
            name: "a session without an account",
            uid: me,
            sessions: "6 4242 tester seat0 1885 user tty2 no -\n",
            props: "6 User=\n6 Type=wayland\n6 Seat=seat0\n",
            says: "loginctl names no account for session 6",
            ..Default::default()
        },
    ];
    for p in places {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let (repo, marks, bin) = (t.join("repo"), t.join("marks"), t.join("bin"));
        desktop_guard_copy(&repo, &marks);
        for m in p.marks {
            if *m == "host" {
                fs::create_dir(marks.join(m)).unwrap();
            } else {
                fs::write(marks.join(m), "").unwrap();
            }
        }
        if let Some(map) = p.uid_map {
            fs::write(marks.join("uid_map"), map).unwrap();
        }
        if p.no_uid_map {
            fs::remove_file(marks.join("uid_map")).unwrap();
        }
        session_stand_ins(&bin, !p.no_loginctl);
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "set -eu; . \"$1\" || exit 2; echo PAST-THE-GUARD",
            "sh",
        ])
        .arg(repo.join("tests/not-on-a-desktop.sh"))
        .current_dir(t)
        .env_clear()
        .env("PATH", &bin)
        .env("STATE", t)
        .env("SESSIONS", p.sessions)
        .env("PROPS", p.props)
        .env("SHOW_FAILS", p.show_fails)
        .envs(p.env.iter().copied());
        if let Some(u) = p.uid {
            cmd.env("ID_U", u);
        }
        if let Some(after) = p.sessions_after {
            cmd.env("SESSIONS_AFTER", after);
        }
        if p.list_fails {
            cmd.env("LIST_FAILS", "1");
        }
        let out = run(cmd, 30);
        let (said, err) = (text(&out.stdout), text(&out.stderr));
        let name = p.name;
        if p.runs {
            assert!(
                out.status.success() && said.contains("PAST-THE-GUARD") && err.is_empty(),
                "{name}: the script goes on, quietly:\n{said}{err}"
            );
        } else {
            assert_eq!(
                out.status.code(),
                Some(2),
                "{name}: stopped with status 2:\n{said}{err}"
            );
            assert!(!said.contains("PAST-THE-GUARD"), "{name}: went on:\n{said}");
            assert!(
                err.contains("refuses to run here") && err.contains(p.says),
                "{name}: says why ({:?}): {err}",
                p.says
            );
        }
    }
}

/// tests/upgrade/run.sh, tests/real-apps/run.sh and
/// tests/real-apps/test-one.sh stop in a desktop session before they make
/// a folder, build SAM or start a program, because they read
/// tests/not-on-a-desktop.sh before anything else: each stops with status 2
/// and names itself. When
/// the check's file is missing, each stops there too: under bash, whose
/// `.` lets a script go on, with status 2; under `/bin/sh`, whichever shell
/// that is, with an error status. In a container of its own and in a
/// separate account without a desktop session the same script goes past
/// the check to its first step. Each runs as it stands from a temporary checkout, with
/// stand-ins that write down every call for the programs the scripts start
/// (and for mkdir and basename, which their first steps use).
#[test]
fn the_upgrade_and_real_app_scripts_check_where_they_run_first() {
    let scripts: [(&str, &[&str]); 3] = [
        ("tests/upgrade/run.sh", &["v0.1.0", "work"]),
        ("tests/real-apps/run.sh", &["App.AppImage"]),
        ("tests/real-apps/test-one.sh", &["App.AppImage"]),
    ];
    for (script, args) in scripts {
        for place in [
            "desktop",
            "no check file, bash",
            "no check file, /bin/sh",
            "container",
            "separate account",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let t = tmp.path();
            let (repo, marks, bin) = (t.join("repo"), t.join("marks"), t.join("bin"));
            desktop_guard_copy(&repo, &marks);
            match place {
                "container" => fs::write(marks.join("containerenv"), "").unwrap(),
                "no check file, bash" | "no check file, /bin/sh" => {
                    fs::remove_file(repo.join("tests/not-on-a-desktop.sh")).unwrap()
                }
                _ => {}
            }
            let copy = repo.join(script);
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            fs::copy(root().join(script), &copy).unwrap();
            session_stand_ins(&bin, true);
            link_real_tool(&bin, "dirname");
            for tool in [
                "mkdir",
                "basename",
                "cargo",
                "git",
                "sam-jail",
                "kwin_wayland",
                "dbus-run-session",
                "systemd-run",
                "python3",
            ] {
                write_exec(
                    &bin.join(tool),
                    &format!("#!/bin/sh\necho \"{tool} $*\" >> \"$CALLS\"\nexit 1\n"),
                );
            }
            let (sessions, props) = if place == "separate account" {
                (OTHER_DESKTOP_SESSIONS, OTHER_DESKTOP_PROPS)
            } else {
                (DESKTOP_SESSIONS, DESKTOP_PROPS)
            };
            let calls = t.join("calls");
            let shell = if place == "no check file, bash" {
                real_tool("bash")
            } else {
                PathBuf::from("/bin/sh")
            };
            let mut cmd = Command::new(shell);
            cmd.arg(&copy)
                .args(args)
                .current_dir(t)
                .env_clear()
                .env("PATH", &bin)
                .env("CALLS", &calls)
                .env("STATE", t)
                .env("ID_U", "4242")
                .env("SESSIONS", sessions)
                .env("PROPS", props)
                .env("WORK", t.join("work"))
                .env("R", t.join("r"));
            let out = run(cmd, 60);
            let (said, err) = (text(&out.stdout), text(&out.stderr));
            let made = fs::read_to_string(&calls).unwrap_or_default();
            if matches!(place, "container" | "separate account") {
                assert!(
                    !made.is_empty(),
                    "{script}, {place}: goes past the check to its first step:\n{said}{err}"
                );
                assert!(
                    !err.contains("refuses to run here"),
                    "{script}, {place}: {err}"
                );
            } else {
                if place == "no check file, /bin/sh" {
                    assert!(
                        !out.status.success(),
                        "{script}, {place}: stopped with an error status:\n{said}{err}"
                    );
                } else {
                    assert_eq!(
                        out.status.code(),
                        Some(2),
                        "{script}, {place}: stopped with status 2:\n{said}{err}"
                    );
                }
                assert_eq!(
                    made, "",
                    "{script}, {place}: ran something before the check:\n{said}{err}"
                );
            }
            if place == "desktop" {
                assert!(
                    err.contains(&format!("{} refuses to run here", copy.display()))
                        && err.contains("desktop session on this computer"),
                    "{script}: names itself and why: {err}"
                );
            }
        }
    }
}

/// The weekly fuzz run takes only a number of rounds: the value is used
/// in shell arithmetic, where text like `a[$(command)]` would run the
/// command.
#[test]
fn the_fuzz_rounds_are_only_a_number() {
    for (rounds, ok) in [
        ("100000", true),
        ("", false),
        ("1[$(touch ran)]", false),
        ("10 ", false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let mut cmd = step_command(t, "upkeep.yml", "Fuzz rounds are a number");
        cmd.current_dir(t).env("ROUNDS", rounds);
        let out = run(cmd, 30);
        assert_eq!(
            out.status.success(),
            ok,
            "{rounds:?}: {}",
            text(&out.stderr)
        );
        assert!(!t.join("ran").exists(), "{rounds:?} ran a command");
    }
}

/// A checkout at version 0.1.0 with `scripts/release.sh` and what it
/// reads, in `t/repo`, and stand-ins for the build tools in `t/bin`: cargo
/// writes every call into `t/cargo-calls` and builds a release sam-jail
/// that writes man pages, and `make dist` breaks.
fn release_checkout(t: &Path) -> PathBuf {
    git_home(t);
    let repo = t.join("repo");
    for (name, content) in [
        ("Cargo.toml", "[workspace.package]\nversion = \"0.1.0\"\n"),
        (
            "CHANGELOG.md",
            "# Changelog\n\n## Unreleased\n\n### A change\n\n- something\n\n## 0.1.0 - 2026-01-01\n\n- first\n",
        ),
        ("changes/README.md", "# Notes\n"),
        (
            "data/io.github.gitzekatze.SAM.metainfo.xml",
            "<component>\n  <releases>\n  </releases>\n</component>\n",
        ),
        (
            "packaging/fedora/sam-jail.spec",
            "Version:        0.1.0\nRelease:        1%{?dist}\n%changelog\n",
        ),
        (
            "packaging/arch/PKGBUILD",
            "pkgver=0.1.0\npkgrel=1\nsha256sums=('a'\n            'b')\n",
        ),
        ("data/man/sam-jail-run.1", ".TH sam-jail-run 1 \"2026-01-01\"\n"),
        ("data/man/sam-jail-gui.1", ".TH sam-jail-gui 1 \"2026-01-01\"\n"),
        (".gitignore", "target/\ndist/\n"),
    ] {
        let p = repo.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }
    for s in ["release.sh", "changes.py", "check-release-build.sh"] {
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::copy(root().join("scripts").join(s), repo.join("scripts").join(s)).unwrap();
    }
    // The build tools: cargo builds a release sam-jail that writes man
    // pages, and `make dist` breaks.
    write_exec(&t.join("release-sam-jail"), SAM);
    write_exec(
        &t.join("bin/cargo"),
        "#!/bin/sh\necho \"$*\" >> \"$CARGO_CALLS\"\nif [ \"$1\" = build ]; then mkdir -p target/release; cp \"$RELEASE_SAM\" target/release/sam-jail; fi\nexit 0\n",
    );
    write_exec(&t.join("bin/appstreamcli"), "#!/bin/sh\nexit 0\n");
    write_exec(
        &t.join("bin/make"),
        "#!/bin/sh\necho \"make $*: the build broke\" >&2\nexit 2\n",
    );
    git(&repo, t, &["init", "-q"]);
    git(&repo, t, &["add", "-A"]);
    git(&repo, t, &["commit", "-q", "-m", "0.1.0"]);
    repo
}

/// `scripts/release.sh 0.2.0`, unsigned, in the checkout
/// `release_checkout` made, with neither SKIP_TESTS nor
/// SAM_RELEASE_TEST_COMMAND set, and without the test run's own
/// SAM_REQUIRE_SANDBOX, so only the script can set it.
fn release_command(repo: &Path, t: &Path) -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("scripts/release.sh")
        .arg("0.2.0")
        .current_dir(repo)
        .env("UNSIGNED", "1")
        .env_remove("SKIP_TESTS")
        .env_remove("SAM_RELEASE_TEST_COMMAND")
        .env_remove("SAM_REQUIRE_SANDBOX")
        .env("RELEASE_SAM", t.join("release-sam-jail"))
        .env("CARGO_CALLS", t.join("cargo-calls"))
        .env_remove("SIGN_KEY")
        .env_remove("RUNTIME")
        .env("HOME", t)
        .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("PATH", path_with(&t.join("bin")));
    cmd
}

/// What a git command prints in the release checkout, trimmed.
fn git_says(repo: &Path, t: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    text(&o.stdout).trim().to_string()
}

/// A release whose build fails after the release commit leaves no tag
/// behind: the tag starts the release workflow, so it is set only after
/// everything was built (audit P14).
#[test]
fn a_release_that_fails_to_build_leaves_no_tag() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let repo = release_checkout(t);
    let mut cmd = release_command(&repo, t);
    cmd.env("SKIP_TESTS", "1");
    let out = run(cmd, 120);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "the release went through:\n{stdout}");
    assert!(stderr.contains("the build broke"), "{stdout}{stderr}");
    let q = |args: &[&str]| git_says(&repo, t, args);
    // It stopped after the release commit, the case this is about.
    assert_eq!(q(&["log", "-1", "--format=%s"]), "Release 0.2.0");
    assert_eq!(q(&["tag", "-l"]), "", "a tag was left behind");
    assert!(stderr.contains("stopped before the tag"), "{stderr}");
}

/// The release script never starts the test suite itself: it runs the
/// program SAM_RELEASE_TEST_COMMAND names, with the checkout's path and
/// SAM_REQUIRE_SANDBOX=1, and stops before the release commit when that
/// program fails; with neither that nor SKIP_TESTS=1 it stops before it
/// changes anything and names both; where that program runs the tests is
/// not checked here, by the script or by this test. The tests start real
/// sandboxes and SAM's programs, so that program should run them in a
/// container or under a separate account. Cargo here is a stand-in that
/// records its calls.
#[test]
fn the_release_script_runs_no_tests_itself() {
    for (exit, case) in [
        (None, "nothing set"),
        (Some(3), "fails"),
        (Some(0), "passes"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let repo = release_checkout(t);
        let mut cmd = release_command(&repo, t);
        let calls = t.join("test-program-calls");
        if let Some(code) = exit {
            let program = t.join("bin-tests/run-the-tests");
            write_exec(
                &program,
                &format!(
                    "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$#\" \"$1\" \"${{SAM_REQUIRE_SANDBOX:-}}\" >> '{}'\nexit {code}\n",
                    calls.display()
                ),
            );
            cmd.env("SAM_RELEASE_TEST_COMMAND", &program);
        }
        let out = run(cmd, 120);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        let cargo = fs::read_to_string(t.join("cargo-calls")).unwrap_or_default();
        assert!(
            !cargo.lines().any(|l| l.starts_with("test")),
            "{case}: the release script ran the tests with cargo here:\n{cargo}"
        );
        assert!(
            !out.status.success(),
            "{case}: the release went through:\n{stdout}"
        );
        let last = git_says(&repo, t, &["log", "-1", "--format=%s"]);
        assert_eq!(git_says(&repo, t, &["tag", "-l"]), "", "{case}: a tag");
        match exit {
            None => {
                assert!(
                    stderr.contains("SAM_RELEASE_TEST_COMMAND=<program>")
                        && stderr.contains("SKIP_TESTS=1"),
                    "{case}: the message names no way to test:\n{stderr}"
                );
                assert_eq!(last, "0.1.0", "{case}: it committed:\n{stderr}");
                assert_eq!(
                    git_says(&repo, t, &["status", "--porcelain"]),
                    "",
                    "{case}: it changed the checkout before it stopped:\n{stderr}"
                );
                assert!(!calls.exists(), "{case}: a test program ran");
            }
            Some(code) => {
                let got = fs::read_to_string(&calls).unwrap_or_default();
                let (n, rest) = got.trim_end().split_once('|').unwrap_or(("", ""));
                let (path, sandbox) = rest.rsplit_once('|').unwrap_or(("", ""));
                assert_eq!(n, "1", "{case}: the test program did not run once with one argument: {got:?}\n{stderr}");
                assert_eq!(
                    fs::canonicalize(path).ok(),
                    fs::canonicalize(&repo).ok(),
                    "{case}: the test program got {path:?}, not the checkout"
                );
                assert_eq!(sandbox, "1", "{case}: SAM_REQUIRE_SANDBOX was not 1");
                if code == 0 {
                    // It went on to the release commit; `make dist` broke after it.
                    assert_eq!(last, "Release 0.2.0", "{case}:\n{stderr}");
                    assert!(stderr.contains("the build broke"), "{case}:\n{stderr}");
                } else {
                    assert_eq!(last, "0.1.0", "{case}: it committed:\n{stderr}");
                    assert!(
                        stderr.contains("SAM_RELEASE_TEST_COMMAND=")
                            && stderr.contains("exit status 3")
                            && stderr.contains("stopped before its commit"),
                        "{case}: the message does not name the failed test program:\n{stderr}"
                    );
                }
            }
        }
    }
}

/// The one-command release (`scripts/new-version.sh`) runs no test itself
/// and skips none unasked: its ready checks stop and name both ways when
/// neither SAM_RELEASE_TEST_COMMAND nor SKIP_TESTS=1 is set and, once a
/// version was released, when neither SAM_RELEASE_UPGRADE_COMMAND nor
/// SKIP_UPGRADE_TEST=1 is set (SKIP_TESTS=1 is not enough), and it hands the
/// upgrade test to that program with the checkout's path and the last
/// release's tag and counts it as passed only when the program exits 0
/// with the test's line "RESULT pass"; where that program runs the test is
/// not checked, by the script or by this test. A failing program stops the
/// ready checks with the program, its exit status and the log, and so do a
/// release tag GitHub has but this clone lacks, a program that is not found
/// and a program that leaves a file in the checkout; the real run stops
/// before it makes the branch release-X.Y.Z. With the settings it needs,
/// the same dry run is ready, so the stand-ins (gh, gpg, a local origin)
/// let every other check pass.
#[test]
fn the_release_command_checks_for_a_test_program_before_it_starts() {
    const TESTS: (&str, &str) = ("SAM_RELEASE_TEST_COMMAND", "/opt/run-the-tests");
    const SKIP: (&str, &str) = ("SKIP_TESTS", "1");
    const NO_TESTS: &[&str] = &["SAM_RELEASE_TEST_COMMAND=<program>", "SKIP_TESTS=1"];
    const NO_UPGRADE: &[&str] = &[
        "SAM_RELEASE_UPGRADE_COMMAND=<program>",
        "SKIP_UPGRADE_TEST=1",
    ];
    // What the upgrade program prints: a passed test, a failed one, or no
    // test at all.
    const PASSED: &str = "echo 'ok   a check'; echo 'RESULT pass'";
    const FAILED: &str = "echo \"FAIL a check: expected 'yes', got 'no'\"; echo 'RESULT fail'";
    const NO_TEST: &str = "echo 'running 0 tests'";
    // (settings, the upgrade program: its exit status, what it prints and
    // whether it leaves a file in the checkout, where the tag v0.1.0 of a
    // released version is, dry run, ready, what the output names)
    type Case<'a> = (
        &'a [(&'a str, &'a str)],
        Option<(i32, &'a str, bool)>,
        &'a str,
        bool,
        bool,
        &'a [&'a str],
    );
    let cases: &[Case] = &[
        (&[], None, "nowhere", true, false, NO_TESTS),
        (&[], None, "nowhere", false, false, NO_TESTS),
        (
            &[TESTS],
            None,
            "nowhere",
            true,
            true,
            &["No earlier release: there is no upgrade test to run."],
        ),
        (&[SKIP], None, "nowhere", true, true, &[]),
        // With a released version the upgrade test is due as well.
        (&[TESTS], None, "here", true, false, NO_UPGRADE),
        (&[TESTS], None, "here", false, false, NO_UPGRADE),
        (&[SKIP], None, "here", true, false, NO_UPGRADE),
        // A clone without the tag GitHub has cannot pass for a first release.
        (
            &[TESTS],
            None,
            "only on GitHub",
            true,
            false,
            &[
                "none is reachable from this checkout",
                "git fetch --tags origin",
            ],
        ),
        (
            &[TESTS, ("SKIP_UPGRADE_TEST", "1")],
            None,
            "here",
            true,
            true,
            &["is skipped (SKIP_UPGRADE_TEST=1"],
        ),
        // A program with arguments in the variable is not found.
        (
            &[
                TESTS,
                (
                    "SAM_RELEASE_UPGRADE_COMMAND",
                    "run-the-upgrade-test --in-a-container",
                ),
            ],
            None,
            "here",
            true,
            false,
            &["was not found", "absolute path, without arguments"],
        ),
        (
            &[TESTS],
            Some((0, PASSED, false)),
            "here",
            true,
            true,
            &["upgrade checks passed: 1"],
        ),
        (
            &[TESTS],
            Some((3, FAILED, false)),
            "here",
            true,
            false,
            &[
                "SAM_RELEASE_UPGRADE_COMMAND=",
                "exit status 3",
                "target/upgrade-test.log",
                "FAIL a check",
            ],
        ),
        // A failed program does not pass even when its output says so.
        (
            &[TESTS],
            Some((3, PASSED, false)),
            "here",
            true,
            false,
            &[
                "SAM_RELEASE_UPGRADE_COMMAND=",
                "exit status 3",
                "target/upgrade-test.log",
            ],
        ),
        (
            &[TESTS],
            Some((0, NO_TEST, false)),
            "here",
            true,
            false,
            &[
                "SAM_RELEASE_UPGRADE_COMMAND=",
                "'RESULT pass'",
                "target/upgrade-test.log",
            ],
        ),
        // A program that leaves a file in the checkout stops the release.
        (
            &[TESTS],
            Some((0, PASSED, true)),
            "here",
            true,
            false,
            &["changed the checkout"],
        ),
    ];
    for &(settings, upgrade, released, dry, ready, says) in cases {
        let case = format!(
            "{settings:?}, upgrade program {upgrade:?}, released {released}, dry run {dry}"
        );
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let repo = release_checkout(t);
        if released != "nowhere" {
            git(&repo, t, &["tag", "v0.1.0"]);
        }
        let key = "AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6";
        let key_file = repo.join("crates/sam-runner/src/release_key.rs");
        fs::create_dir_all(key_file.parent().unwrap()).unwrap();
        fs::write(
            &key_file,
            format!("pub const RELEASE_KEYS: &[&str] = &[\n    \"{key}\",\n];\n"),
        )
        .unwrap();
        for script in ["new-version.sh", "release-wait.sh"] {
            fs::copy(
                root().join("scripts").join(script),
                repo.join("scripts").join(script),
            )
            .unwrap();
        }
        // The upgrade test of the checkout is a stand-in that passes and
        // leaves a mark: the mark says it ran on this computer.
        let ran_here = t.join("upgrade-test-ran-here");
        write_exec(
            &repo.join("tests/upgrade/run.sh"),
            &format!(
                "#!/bin/sh\ntouch '{}'\necho 'ok   a check'\necho 'RESULT pass'\n",
                ran_here.display()
            ),
        );
        git(&repo, t, &["add", "-A"]);
        git(&repo, t, &["commit", "-q", "-m", "new-version"]);
        git(t, t, &["init", "-q", "--bare", "origin.git"]);
        let origin = t.join("origin.git");
        git(
            &repo,
            t,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        git(&repo, t, &["push", "-q", "origin", "main"]);
        if released == "only on GitHub" {
            git(&repo, t, &["push", "-q", "origin", "v0.1.0"]);
            git(&repo, t, &["tag", "-d", "v0.1.0"]);
        }
        // gh is signed in and the CI run passed; gpg has the key and signs.
        write_exec(
            &t.join("bin/gh"),
            "#!/bin/sh\n[ \"$1 $2\" = 'run list' ] && echo success\nexit 0\n",
        );
        write_exec(&t.join("bin/gpg"), "#!/bin/sh\nexit 0\n");
        let mut cmd = Command::new("sh");
        cmd.arg("scripts/new-version.sh")
            .arg("0.2.0")
            .args(dry.then_some("--dry-run"))
            .current_dir(&repo)
            .env_remove("SKIP_TESTS")
            .env_remove("SAM_RELEASE_TEST_COMMAND")
            .env_remove("SKIP_UPGRADE_TEST")
            .env_remove("SAM_RELEASE_UPGRADE_COMMAND")
            .env("RELEASE_SAM", t.join("release-sam-jail"))
            .env("CARGO_CALLS", t.join("cargo-calls"))
            .env("HOME", t)
            .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("PATH", path_with(&t.join("bin")));
        for (name, value) in settings {
            cmd.env(name, value);
        }
        // The upgrade program records its arguments and answers as told.
        let calls = t.join("upgrade-program-calls");
        if let Some((code, says, stray)) = upgrade {
            let program = t.join("bin-tests/run-the-upgrade-test");
            let stray = if stray {
                "touch \"$1/left-behind\"\n"
            } else {
                ""
            };
            write_exec(
                &program,
                &format!(
                    "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$#\" \"$1\" \"$2\" >> '{}'\n{stray}{says}\nexit {code}\n",
                    calls.display()
                ),
            );
            cmd.env("SAM_RELEASE_UPGRADE_COMMAND", &program);
        }
        let out = run(cmd, 120);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert_eq!(out.status.success(), ready, "{case}:\n{stdout}\n{stderr}");
        assert_eq!(
            stdout.contains("ready."),
            ready,
            "{case}: the ready line:\n{stdout}\n{stderr}"
        );
        if ready {
            assert!(
                stdout.contains("Dry run: nothing was changed."),
                "{case}:\n{stdout}"
            );
        }
        let all = format!("{stdout}{stderr}");
        for word in says {
            assert!(
                all.contains(word),
                "{case}: the output does not name {word:?}:\n{stdout}\n{stderr}"
            );
        }
        assert!(
            !ran_here.exists(),
            "{case}: new-version.sh ran the upgrade test itself:\n{stdout}\n{stderr}"
        );
        let cargo = fs::read_to_string(t.join("cargo-calls")).unwrap_or_default();
        assert!(
            !cargo.contains("sam-jail-cli"),
            "{case}: new-version.sh built SAM here for the upgrade test:\n{cargo}"
        );
        let got = fs::read_to_string(&calls).unwrap_or_default();
        if upgrade.is_some() {
            let mut parts = got.trim_end().splitn(3, '|');
            let (n, path, tag) = (parts.next(), parts.next(), parts.next());
            assert_eq!(
                n,
                Some("2"),
                "{case}: the upgrade program did not run once with two arguments: {got:?}\n{stderr}"
            );
            assert_eq!(
                path.and_then(|p| fs::canonicalize(p).ok()),
                fs::canonicalize(&repo).ok(),
                "{case}: the upgrade program got {path:?}, not the checkout"
            );
            assert_eq!(
                tag,
                Some("v0.1.0"),
                "{case}: the upgrade program got {got:?}"
            );
        } else {
            assert_eq!(got, "", "{case}: an upgrade program ran");
        }
        assert_eq!(
            git_says(&repo, t, &["branch", "--list", "release-0.2.0"]),
            "",
            "{case}: it made the release branch:\n{stdout}\n{stderr}"
        );
        assert_eq!(
            git_says(&repo, t, &["branch", "--show-current"]),
            "main",
            "{case}: it left main:\n{stderr}"
        );
    }
}

/// The upgrade test builds the sam-jail it checks from its own checkout
/// before anything else, into CARGO_TARGET_DIR when that is set (counted
/// from the checkout when relative), and checks with that build, so an
/// older build left in the build folder is never what it checks. Cargo is a
/// stand-in that records its calls; it builds this checkout's sam-jail and
/// fails the build of the older version, which ends the run there.
#[test]
fn the_upgrade_test_builds_the_sam_it_checks() {
    for target_dir in [None, Some("absolute"), Some("build-elsewhere")] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        git_home(t);
        let repo = t.join("repo");
        let script = repo.join("tests/upgrade/run.sh");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::copy(root().join("tests/upgrade/run.sh"), &script).unwrap();
        // The check of where the script runs sees a container mark in a
        // temporary folder, so this test passes or fails alike wherever it
        // runs.
        let marks = t.join("marks");
        fs::create_dir_all(&marks).unwrap();
        fs::write(marks.join("containerenv"), "").unwrap();
        desktop_guard_copy(&repo, &marks);
        fs::write(repo.join(".gitignore"), "target/\nbuild-elsewhere/\n").unwrap();
        git(&repo, t, &["init", "-q"]);
        git(&repo, t, &["add", "-A"]);
        git(&repo, t, &["commit", "-q", "-m", "0.1.0"]);
        git(&repo, t, &["tag", "v0.1.0"]);
        let target_dir = target_dir.map(|d| match d {
            "absolute" => t.join("build").display().to_string(),
            relative => relative.to_string(),
        });
        let built = match &target_dir {
            None => repo.join("target"),
            Some(d) => repo.join(d),
        };
        if target_dir.is_none() {
            // An older build left where this checkout's build goes.
            write_exec(&repo.join("target/debug/sam-jail"), "#!/bin/sh\nexit 0\n");
        }
        let calls = t.join("cargo-calls");
        write_exec(
            &t.join("bin/cargo"),
            &format!(
                "#!/bin/sh\necho \"$PWD|${{CARGO_TARGET_DIR:-}}|$*\" >> '{c}'\n[ \"$(wc -l < '{c}')\" = 1 ] || exit 1\nd=${{CARGO_TARGET_DIR:-target}}\nmkdir -p \"$d/debug\"\nprintf '#!/bin/sh\\n' > \"$d/debug/sam-jail\"\nchmod +x \"$d/debug/sam-jail\"\n",
                c = calls.display()
            ),
        );
        let mut cmd = Command::new("sh");
        cmd.arg(&script)
            .arg("v0.1.0")
            .arg(t.join("work"))
            .current_dir(t)
            .env_remove("CARGO_TARGET_DIR")
            .env("HOME", t)
            .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("PATH", path_with(&t.join("bin")));
        if let Some(d) = &target_dir {
            cmd.env("CARGO_TARGET_DIR", d);
        }
        let case = format!("CARGO_TARGET_DIR {target_dir:?}");
        let out = run(cmd, 120);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(!out.status.success(), "{case}: the run passed:\n{stdout}");
        assert!(!stdout.contains("RESULT pass"), "{case}:\n{stdout}");
        let got = fs::read_to_string(&calls).unwrap_or_default();
        let lines: Vec<&str> = got.lines().collect();
        let first: Vec<&str> = lines.first().map_or(vec![], |l| l.splitn(3, '|').collect());
        assert_eq!(
            first.get(2).copied(),
            Some("build -q --locked -p sam-jail-cli"),
            "{case}: the first build was not this checkout's sam-jail:\n{got}\n{stdout}{stderr}"
        );
        assert_eq!(
            first.first().and_then(|p| fs::canonicalize(p).ok()),
            fs::canonicalize(&repo).ok(),
            "{case}: the first build did not run in the checkout:\n{got}"
        );
        assert_eq!(
            first.get(1).copied(),
            Some(target_dir.as_deref().unwrap_or("")),
            "{case}: the first build did not use the build folder given:\n{got}"
        );
        assert!(
            built.join("debug/sam-jail").exists(),
            "{case}: no build in {built:?}"
        );
        // It found that build and went on to build the older version.
        assert_eq!(
            lines.len(),
            2,
            "{case}: it did not go on with this checkout's build:\n{got}\n{stdout}{stderr}"
        );
        assert!(
            lines[1].contains("target-old|") && lines[1].contains("--manifest-path"),
            "{case}: the second build was not the older version:\n{got}"
        );
    }
}

/// The sandbox tests in the desktop session are judged by cargo's exit
/// status: a run that does not even build prints no "FAILED" and must still
/// fail (audit D-M11).
#[test]
fn a_desktop_test_run_that_does_not_build_fails() {
    // The run checks SAM's own D-Bus filter in the build folder (owner
    // decision of 2026-11-30): a stand-in prints the pinned version, and a
    // run without it fails too.
    let pin = Command::new("sh")
        .arg(root().join("scripts/build-dbus-proxy.sh"))
        .arg("--pin")
        .output()
        .unwrap();
    let pinned = text(&pin.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    for (cargo_test, own_copy, passes) in [
        (
            "echo 'error[E0425]: cannot find value `x` in this scope'; echo 'error: could not compile `sam-runner`'; exit 101",
            true,
            false,
        ),
        ("echo 'test result: ok. 3 passed'; exit 0", true, true),
        ("echo 'test result: ok. 3 passed'; exit 0", false, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let run_dir = t.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let _display = std::os::unix::net::UnixListener::bind(run_dir.join("wayland-9")).unwrap();
        write_exec(
            &t.join("bin/cargo"),
            &format!("#!/bin/sh\n[ \"$1\" = test ] || exit 0\n{cargo_test}\n"),
        );
        if own_copy {
            write_exec(
                &t.join("target/debug/sam-xdg-dbus-proxy"),
                &format!("#!/bin/sh\necho 'xdg-dbus-proxy {pinned}'\n"),
            );
        }
        let mut cmd = Command::new("sh");
        cmd.arg(root().join("tests/gui/desktop-sandbox.sh"))
            .arg(t.join("out"))
            .env("CARGO_TARGET_DIR", t.join("target"))
            .env("INSIDE", "1")
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env("WAYLAND_DISPLAY", "wayland-9")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .env_remove("SAM_TEST_AUDIO")
            .env("HOME", t)
            .env("PATH", path_with(&t.join("bin")));
        let out = run(cmd, 60);
        let stdout = text(&out.stdout);
        assert_eq!(out.status.success(), passes, "{stdout}{}", text(&out.stderr));
        let result = if passes { "RESULT pass" } else { "RESULT fail" };
        assert!(stdout.contains(result), "{stdout}");
    }
}

/// The website serves its diagram script only when it is exactly the one
/// checked: a changed download stops the build before the site is made
/// (audit P8).
#[test]
fn the_website_is_not_built_with_a_changed_diagram_script() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let built = t.join("site-built");
    write_exec(&t.join("bin/sudo"), "#!/bin/sh\nexit 0\n");
    write_exec(
        &t.join("bin/curl"),
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift 2 ;; *) shift ;; esac; done\necho 'alert(\"not the checked script\")' > \"$out\"\n",
    );
    write_exec(
        &t.join("bin/python3"),
        &format!("#!/bin/sh\necho \"$*\" > '{}'\n", built.display()),
    );
    let work = t.join("work");
    fs::create_dir_all(&work).unwrap();
    let mut cmd = step_command(t, "pages.yml", "Build the site");
    cmd.current_dir(&work)
        .env("PATH", path_with(&t.join("bin")));
    let out = run(cmd, 60);
    assert!(
        !out.status.success(),
        "the build went on:\n{}",
        text(&out.stdout)
    );
    assert!(
        !built.exists(),
        "the site was built with the changed script"
    );
    assert!(
        text(&out.stderr).contains("FAILED") || text(&out.stdout).contains("FAILED"),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

/// Runs scripts/build-dbus-proxy.sh with `args`, stand-ins for the build
/// tools first on PATH (each leaves a mark in `t/ran` when it runs) and
/// `env` added.
fn build_dbus_proxy(t: &Path, args: &[&Path], env: &[(&str, &Path)]) -> Output {
    let bin = t.join("bin");
    let ran = t.join("ran");
    fs::create_dir_all(&ran).unwrap();
    fs::create_dir_all(t.join("tmp")).unwrap();
    for tool in ["meson", "ninja", "pkg-config", "dbus-daemon", "xz"] {
        write_exec(
            &bin.join(tool),
            &format!("#!/bin/sh\ntouch '{}/{tool}'\nexit 1\n", ran.display()),
        );
    }
    // A download that is not the pinned release.
    write_exec(
        &bin.join("curl"),
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift 2 ;; *) shift ;; esac; done\necho 'not the release' > \"$out\"\n",
    );
    let mut cmd = Command::new("sh");
    cmd.arg(root().join("scripts/build-dbus-proxy.sh"))
        .args(args)
        .env("PATH", path_with(&bin))
        .env("TMPDIR", t.join("tmp"))
        .env_remove("SAM_DBUS_PROXY_TARBALL");
    for (k, v) in env {
        cmd.env(k, v);
    }
    run(cmd, 60)
}

/// SAM's own xdg-dbus-proxy is built only from upstream's pinned release
/// (owner decision of 2026-11-30: SAM brings its own fixed
/// xdg-dbus-proxy): a tarball whose SHA-256 differs, whether downloaded or
/// handed in for an offline build, is refused before any build tool runs,
/// and nothing is installed.
#[test]
fn the_dbus_filter_build_refuses_a_tarball_whose_hash_differs() {
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    let dest = t.join("dest");
    let planted = t.join("planted.tar.xz");
    fs::write(&planted, "a planted tarball").unwrap();
    let offline = build_dbus_proxy(
        t,
        &[dest.as_path()],
        &[("SAM_DBUS_PROXY_TARBALL", planted.as_path())],
    );
    let downloaded = build_dbus_proxy(t, &[dest.as_path()], &[]);
    for (what, out) in [("handed in", offline), ("downloaded", downloaded)] {
        assert!(!out.status.success(), "{what}: the build went on");
        assert!(
            text(&out.stderr).contains("does not have the pinned SHA-256"),
            "{what}: {}",
            text(&out.stderr)
        );
    }
    let ran: Vec<_> = fs::read_dir(t.join("ran"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(ran.is_empty(), "build tools ran: {ran:?}");
    assert!(
        !dest.join("sam-xdg-dbus-proxy").exists(),
        "a copy was installed"
    );
    let tmp: Vec<_> = fs::read_dir(t.join("tmp"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(tmp.is_empty(), "the work folder stayed: {tmp:?}");
}

/// Upstream's tests decide whether the copy is installed: a failed,
/// skipped or timed-out test, a part skipped inside a test (TAP's
/// "# SKIP"), no passed test or no test log stops the build. Since 0.1.9
/// these tests include the attempts to exploit CVE-2026-94422, so a
/// release that skipped them could ship a filter nobody checked. The
/// verdict is the one the build gives (`--judge`), on output shaped as
/// meson's.
#[test]
fn the_dbus_filter_build_fails_when_an_upstream_test_fails_or_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    let summary = |ok: u32, fail: u32, skipped: u32, timeout: u32| {
        format!(
            "1/1 test-proxy OK              0.23s   5 subtests passed\n\nOk:                 {ok}   \nExpected Fail:      0   \nFail:               {fail}   \nUnexpected Pass:    0   \nSkipped:            {skipped}   \nTimeout:            {timeout}   \n"
        )
    };
    let passed = "ok 1 /basics\nok 2 /call\nok 3 /own\nok 4 /receive\nok 5 /reply\n1..5\n";
    let judge = |name: &str, output: &str, log: Option<&str>| {
        let o = t.join(format!("{name}.out"));
        let l = t.join(format!("{name}.log"));
        fs::write(&o, output).unwrap();
        if let Some(log) = log {
            fs::write(&l, log).unwrap();
        }
        let out = build_dbus_proxy(t, &[Path::new("--judge"), o.as_path(), l.as_path()], &[]);
        (out.status.success(), text(&out.stderr))
    };
    let (ok, why) = judge("passed", &summary(1, 0, 0, 0), Some(passed));
    assert!(ok, "every test passed: {why}");
    // Newer meson (Ubuntu 26.04, Fedora) prints only the kinds it counted,
    // here as in its own output: a kind without a line counts as 0.
    let short = |lines: &str| {
        format!(
            "1/1 xdg-dbus-proxy:test-proxy OK              0.09s   5 subtests passed\n\n{lines}"
        )
    };
    let (ok, why) = judge(
        "short-passed",
        &short("Ok:                1   \nFail:              0   \n"),
        Some(passed),
    );
    assert!(ok, "every test passed, the short summary: {why}");
    for (name, output, log) in [
        // One passed test beside each, so only its own count can stop it.
        ("failed", summary(1, 1, 0, 0), Some(passed)),
        ("skipped", summary(1, 0, 1, 0), Some(passed)),
        ("timed-out", summary(1, 0, 0, 1), Some(passed)),
        ("nothing-passed", summary(0, 0, 0, 0), Some(passed)),
        (
            "part-skipped",
            summary(1, 0, 0, 0),
            Some("ok 1 /basics\nok 5 /reply # SKIP no dbus-daemon\n1..5\n"),
        ),
        ("no-log", summary(1, 0, 0, 0), None),
        (
            "short-failed",
            short("Ok:                1   \nFail:              1   \n"),
            Some(passed),
        ),
        (
            "short-skipped",
            short("Ok:                1   \nSkipped:           2   \n"),
            Some(passed),
        ),
        (
            "short-nothing-passed",
            short("Ok:                0   \nFail:              0   \n"),
            Some(passed),
        ),
    ] {
        let (ok, why) = judge(name, &output, log);
        assert!(!ok, "{name}: the copy would have been installed");
        assert!(why.contains("upstream's tests"), "{name}: {why}");
    }
}

/// Upstream's tests of SAM's own xdg-dbus-proxy start a dbus-daemon of
/// their own, so they run only where no person's desktop session is at
/// stake (owner's rule of 2026-11-25): in a container of its own (not a
/// toolbox or distrobox, which share the computer's session) or on a
/// GitHub-hosted runner. Everywhere else, `make` on a developer's computer
/// for example, the build leaves them out (review 1 of the change, finding
/// 7). The release and every CI step that builds the copy require them, so
/// a copy SAM ships or tests with never skips them.
#[test]
fn upstreams_tests_of_the_dbus_filter_run_only_where_no_desktop_is_at_stake() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    let may = |github: Option<(&str, &str)>| {
        let mut cmd = Command::new("sh");
        cmd.arg(root().join("scripts/build-dbus-proxy.sh"))
            .arg("--tests-may-run")
            .arg(r)
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_ENVIRONMENT");
        if let Some((actions, runner)) = github {
            cmd.env("GITHUB_ACTIONS", actions)
                .env("RUNNER_ENVIRONMENT", runner);
        }
        let out = run(cmd, 30);
        let said = text(&out.stdout).trim().to_string();
        assert_eq!(said, if out.status.success() { "yes" } else { "no" });
        out.status.success()
    };
    assert!(
        !may(None),
        "a computer that is neither a container nor GitHub's runner"
    );
    assert!(!may(Some(("true", "self-hosted"))), "a self-hosted runner");
    assert!(!may(Some(("false", "github-hosted"))));
    assert!(may(Some(("true", "github-hosted"))), "GitHub's runner");
    fs::create_dir_all(r.join("run")).unwrap();
    fs::write(r.join("run/.containerenv"), "").unwrap();
    assert!(may(None), "a Podman container");
    fs::write(r.join("run/.toolboxenv"), "").unwrap();
    assert!(!may(None), "a toolbox shares the computer's session");
    fs::remove_file(r.join("run/.toolboxenv")).unwrap();
    fs::create_dir(r.join("run/host")).unwrap();
    assert!(!may(None), "a distrobox shares the computer's session");
    fs::remove_dir(r.join("run/host")).unwrap();
    fs::remove_file(r.join("run/.containerenv")).unwrap();
    fs::write(r.join(".dockerenv"), "").unwrap();
    assert!(may(None), "a Docker container");

    // The release requires them for the copy its AppImages ship: the build
    // job of release-build.yml, which release.yml calls for each
    // architecture.
    let release = fs::read_to_string(root().join(".github/workflows/release-build.yml")).unwrap();
    let job = &release[release.find("\n  build:").unwrap()..];
    assert!(
        job.lines()
            .any(|l| l.trim() == "SAM_DBUS_PROXY_TESTS: required"),
        "the release's AppImage job does not require upstream's tests"
    );
    let caller = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
    assert_eq!(
        caller
            .lines()
            .filter(|l| l.trim() == "uses: ./.github/workflows/release-build.yml")
            .count(),
        2,
        "release.yml builds each AppImage with release-build.yml"
    );
    // Every CI step that builds the copy requires them too.
    for workflow in ["ci.yml", "upkeep.yml"] {
        let text = fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let code = line.trim();
            if code.starts_with('#')
                || !(code.contains("build-dbus-proxy.sh target/")
                    || code.contains("scripts/mutants.sh"))
            {
                continue;
            }
            let step = lines[..=i]
                .iter()
                .rposition(|l| l.trim_start().starts_with("- "))
                .unwrap();
            let required = lines[step..=i]
                .iter()
                .any(|l| l.trim() == "SAM_DBUS_PROXY_TESTS: required")
                || code.contains("SAM_DBUS_PROXY_TESTS=required");
            assert!(
                required,
                "{workflow}:{}: builds the copy without requiring upstream's tests: {code}",
                i + 1
            );
        }
    }
}

/// `make` builds SAM's own xdg-dbus-proxy before SAM's marked programs, and
/// `make install` installs it first and installs nothing without it: a
/// marked program never lies in a folder without its copy, where an app
/// that can write there could put a program of its own under the missing
/// name (review 1 of the change, finding 2). The check before the install
/// only looks at the files, so nothing built runs as root.
#[test]
fn the_makefile_builds_and_installs_sams_copy_before_its_programs() {
    let makefile = fs::read_to_string(root().join("Makefile")).unwrap();
    let prerequisites = |target: &str| -> Vec<String> {
        let line = makefile
            .lines()
            .find(|l| l.starts_with(&format!("{target}:")))
            .unwrap_or_else(|| panic!("no target {target}"));
        line[target.len() + 1..]
            .split_whitespace()
            .map(String::from)
            .collect()
    };
    let recipe = |target: &str| -> Vec<String> {
        makefile
            .lines()
            .skip_while(|l| !l.starts_with(&format!("{target}:")))
            .skip(1)
            .take_while(|l| l.starts_with('\t'))
            .map(|l| l.trim().to_string())
            .collect()
    };
    assert_eq!(
        prerequisites("all").first().map(String::as_str),
        Some("dbus-proxy")
    );
    for target in ["cli", "gui"] {
        assert!(
            prerequisites(target).iter().any(|p| p == "dbus-proxy"),
            "{target} does not build the copy first"
        );
    }
    for target in ["install-cli", "install-gui"] {
        assert_eq!(
            prerequisites(target).first().map(String::as_str),
            Some("check-dbus-proxy"),
            "{target} does not check for the copy first"
        );
    }
    let check = recipe("check-dbus-proxy").join(" ");
    assert!(
        check.contains("test -x target/release/sam-xdg-dbus-proxy") && check.contains("exit 1"),
        "{check}"
    );
    assert!(
        !check.contains("--check") && !check.contains("--version"),
        "the install runs nothing it built: {check}"
    );
    let install = recipe("install-cli");
    let at = |needle: &str| {
        install
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("install-cli lacks {needle}"))
    };
    let copy = at("target/release/sam-xdg-dbus-proxy");
    assert!(copy < at("target/release/sam-jail "), "{install:#?}");
    assert!(copy < at("target/release/sam-jail-run"), "{install:#?}");
}
