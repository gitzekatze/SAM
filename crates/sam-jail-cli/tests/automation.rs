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

// The guard that stops a test's gpg-agent (the release key's contract test).
#[path = "../../sam-runner/tests/gpg_agent/mod.rs"]
mod gpg_agent;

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
        // The signing tool it builds for each sealing, in a fresh folder.
        (
            "scripts/sign-release.sh",
            r#""$sam""#,
            r#"sam="$work/target/release/sam-jail""#,
            r#""$GPG" --batch --list-secret-keys"#,
        ),
        (
            "scripts/release.sh",
            "target/release/sam-jail",
            "\"$cargo\" build --release --locked -p sam-jail-cli",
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
        // CODEOWNERS runs nothing: its line for the check script is the
        // path GitHub asks the owner to review, not a call.
        .filter(|f| **f != root().join(".github/CODEOWNERS"))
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
/// runner name" lines (name: the file the statement names). `gh
/// attestation verify` checks the file's digest and only the constraints
/// it is asked for, as the real one does, not the name, and the signer
/// workflow only by the start of its path (likely, as gh does); with
/// `--format json` it answers with the statements that pass, in the layout
/// of gh's JSON (verificationResult.statement.subject: name and digest;
/// verificationResult.signature.certificate.buildSignerURI). Each call
/// goes into the GnuPG stand-ins' log, with whether the release key is
/// unlocked then (`gnupg_stand_ins`).
const GH: &str = r#"#!/bin/sh
set -eu
. "$GNUPG_STATE/lib.sh"
note gh "$*"
case "$1 $2" in
"release view") echo true ;;
"release download")
    shift 2; dir=
    while [ $# -gt 0 ]; do case "$1" in --dir) dir=$2; shift 2 ;; *) shift ;; esac; done
    cp "$FAKE/draft/"* "$dir/" ;;
"release upload")
    shift 2; mkdir -p "$FAKE/uploaded"; tag=
    while [ $# -gt 0 ]; do
        case "$1" in
            --clobber) shift ;;
            --repo) shift 2 ;;
            *) if [ -z "$tag" ]; then tag=$1; else cp "$1" "$FAKE/uploaded/"; fi; shift ;;
        esac
    done ;;
"attestation verify")
    shift 2; file=$1; shift; wf=; ref=; src=; signer=; hosted=; format=
    while [ $# -gt 0 ]; do
        case "$1" in
            --signer-workflow) wf=$2; shift 2 ;;
            --source-ref) ref=$2; shift 2 ;;
            --source-digest) src=$2; shift 2 ;;
            --signer-digest) signer=$2; shift 2 ;;
            --deny-self-hosted-runners) hosted=1; shift ;;
            --format) format=$2; shift 2 ;;
            *) shift ;;
        esac
    done
    sum=$(sha256sum "$file" | cut -d' ' -f1)
    found=
    while read -r s w r c runner name; do
        [ "$s" = "$sum" ] || continue
        # gh matches the start of the signer workflow's path only.
        [ -z "$wf" ] || case $w in "$wf"*) ;; *) continue ;; esac
        [ -z "$ref" ] || [ "$r" = "$ref" ] || continue
        [ -z "$src" ] || [ "$c" = "$src" ] || continue
        [ -z "$signer" ] || [ "$c" = "$signer" ] || continue
        [ -z "$hosted" ] || [ "$runner" = github-hosted ] || continue
        found="$found${found:+,}{\"attestation\": {}, \"verificationResult\": {\"signature\": {\"certificate\": {\"buildSignerURI\": \"https://github.com/$w@$r\"}}, \"statement\": {\"_type\": \"https://in-toto.io/Statement/v1\", \"subject\": [{\"name\": \"$name\", \"digest\": {\"sha256\": \"$s\"}}], \"predicateType\": \"https://slsa.dev/provenance/v1\"}}}"
    done < "$FAKE/attestations"
    [ -n "$found" ] || { echo "no attestation matches $file" >&2; exit 1; }
    if [ "$format" = json ]; then echo "[$found]"; else echo "Verification succeeded!"; fi ;;
*) echo "gh stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// The commit the tag points to, here and on GitHub.
const COMMIT: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
/// The PKGBUILD commit right after it, which holds the package recipe's
/// checksums.
const PKG_COMMIT: &str = "f00df00df00df00df00df00df00df00df00df00d";

/// git in the maintainer's checkout: the tag's signature as `git
/// verify-tag --raw` reports it ($FAKE/tag-status, empty when the tag is not
/// signed), the signed tag object ($FAKE/tag-object), Cargo.toml at the
/// tag's commit ($FAKE/cargo-toml), the tag's commit here
/// ($FAKE/local-commit) and on GitHub ($FAKE/remote-commit), and the
/// checkout's history: the PKGBUILD commit ($FAKE/pkg-commit), its parent
/// ($FAKE/pkg-parent) and the package recipe it holds ($FAKE/pkgbuild). It
/// verifies a tag only when told to use the stand-in gpg for OpenPGP (`-c
/// gpg.program=` and `-c gpg.openpgp.program=`) and no verifier for the
/// other formats (`-c gpg.x509.program=/dev/null`, `-c
/// gpg.ssh.program=/dev/null`), as the signing script pins them; a clone
/// makes an empty folder whose commit is the tag's and writes its name
/// into $FAKE/cloned-to. Each call goes into the GnuPG stand-ins' log, with
/// whether the release key is unlocked then.
const GIT: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
note git "$*"
pinned=
while :; do
    case "$1" in
        -C) shift 2 ;;
        -c)
            case "$2" in
                gpg.program=@GPG@ | gpg.openpgp.program=@GPG@ | gpg.x509.program=/dev/null | gpg.ssh.program=/dev/null)
                    pinned="$pinned ${2%%=*}" ;;
            esac
            shift 2 ;;
        *) break ;;
    esac
done
for last; do :; done
case "$1" in
verify-tag)
    [ "$pinned" = " gpg.program gpg.openpgp.program gpg.x509.program gpg.ssh.program" ] || { echo "git stand-in: verify-tag with a verifier from git's settings" >&2; exit 1; }
    cat "$FAKE/tag-status" >&2; [ -s "$FAKE/tag-status" ] ;;
clone) mkdir -p "$last"; echo "$last" > "$FAKE/cloned-to" ;;
cat-file)
    case "$2 $last" in
        "blob $(cat "$FAKE/pkg-commit"):packaging/arch/PKGBUILD") cat "$FAKE/pkgbuild" ;;
        blob*) exit 128 ;;
        *) cat "$FAKE/tag-object" ;;
    esac ;;
show) cat "$FAKE/cargo-toml" ;;
rev-parse)
    case "$last" in
        *^1) [ "${last%^1}" = "$(cat "$FAKE/pkg-commit")" ] && cat "$FAKE/pkg-parent" || exit 128 ;;
        *) cat "$FAKE/local-commit" ;;
    esac ;;
rev-list) printf '%s %s\n' "$(cat "$FAKE/pkg-commit")" "$(cat "$FAKE/pkg-parent")" ;;
ls-remote) printf '0000000000000000000000000000000000000001\trefs/tags/v1.2.3\n%s\trefs/tags/v1.2.3^{}\n' "$(cat "$FAKE/remote-commit")" ;;
*) echo "git stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// A release build of `sam-jail` with SAM's release tools: its signing and
/// .zsync commands, which the signing script calls, `man`, which the
/// release script calls, and its answer to `config path`, which
/// scripts/check-release-build.sh reads. Like a
/// release build, it ignores SAM's folder switches and names the standard
/// folders below `$HOME`, in the real program's layout
/// (`the_release_stand_in_answers_like_the_real_program`). Its signature
/// comes from gpg, called with the arguments and the piped input of the
/// real `sign-appimage` (crates/sam-detect/src/signature.rs, checked in
/// `the_sealing_unlocks_the_key_only_while_it_signs`). `make-zsync` sends
/// the signal $SIGNAL_AT_ZSYNC, when set, to the script that called it, and
/// fails while $FAIL_AT_ZSYNC is set.
const SAM: &str = r#"#!/bin/sh
case "$1 $2" in
"dev sign-appimage")
    printf '%s' "the digest of $3" | gpg --batch --yes --armor --detach-sign --local-user "$5" --output - >/dev/null || exit 1
    printf 'release-signature' >> "$3" ;;
"dev make-zsync")
    [ -z "${SIGNAL_AT_ZSYNC:-}" ] || kill -s "$SIGNAL_AT_ZSYNC" "$PPID"
    [ -z "${FAIL_AT_ZSYNC:-}" ] || exit 1
    echo "zsync of $(sha256sum "$3" | cut -d' ' -f1)" > "$3.zsync" ;;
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
        // The signing tool the script builds: a release build with the
        // release tools on (sign-release.sh, owner decision of 2026-11-27).
        // cargo "builds" $FAKE/tool into the build folder it is given, and
        // writes where it ran and whether that folder was there before into
        // $FAKE/built. With $FAKE/change-check, it also changes the
        // release-build check, and with $FAKE/append-script it appends a
        // command to the running signing script, as build code could.
        write_exec(&t.join("tool"), SAM);
        write_exec(
            &t.join("bin/cargo"),
            "#!/bin/sh\nexport SAM_TEST_IN_BUILD=build\n. \"$GNUPG_STATE/lib.sh\"\nnote cargo \"$*\"\ntd=\n\
             [ ! -e \"$FAKE/change-check\" ] || echo 'exit 0' >> \"$FAKE/repo/scripts/check-release-build.sh\"\n\
             [ ! -e \"$FAKE/append-script\" ] || echo 'echo appended > \"$FAKE/appended\"' >> \"$FAKE/repo/scripts/sign-release.sh\"\n\
             while [ $# -gt 0 ]; do case \"$1\" in --target-dir) td=$2; shift 2 ;; *) shift ;; esac; done\n\
             if [ -e \"$td\" ]; then was=there; else was=new; fi\n\
             printf '%s|%s|%s\\n' \"$PWD\" \"$td\" \"$was\" > \"$FAKE/built\"\n\
             mkdir -p \"$td/release\"\ncp \"$FAKE/tool\" \"$td/release/sam-jail\"\nchmod 755 \"$td/release/sam-jail\"\n",
        );
        write_exec(&t.join("bin/gh"), GH);
        // GnuPG with the release key, its state in the draft's folder; the
        // key starts unlocked, as if another program had unlocked it.
        gnupg_stand_ins(&t.join("bin"), t);
        release_guard_for_test(&repo.join("scripts/release-guard.sh"), t);
        write_exec(
            &t.join("bin/git"),
            &GIT.replace("@GPG@", &t.join("bin/gpg").display().to_string()),
        );
        // The tag as scripts/release.sh makes it: signed with the release
        // key, the same commit here and on GitHub.
        fs::write(
            t.join("tag-status"),
            format!("[GNUPG:] GOODSIG B1764CFD72A238E6 SAM release key\n[GNUPG:] VALIDSIG {SIGN_KEY} 2026-11-28 1764288000 0 4 0 22 10 00 {SIGN_KEY}\n"),
        )
        .unwrap();
        fs::write(
            t.join("tag-object"),
            format!("object {COMMIT}\ntype commit\ntag {TAG}\ntagger T <t@example.invalid> 1764288000 +0000\n\nSAM 1.2.3\n-----BEGIN PGP SIGNATURE-----\n\nc3RhbmQtaW4=\n-----END PGP SIGNATURE-----\n"),
        )
        .unwrap();
        fs::write(
            t.join("cargo-toml"),
            "[workspace.package]\nversion = \"1.2.3\"\n",
        )
        .unwrap();
        fs::write(t.join("local-commit"), format!("{COMMIT}\n")).unwrap();
        fs::write(t.join("remote-commit"), COMMIT).unwrap();
        fs::write(t.join("pkg-commit"), PKG_COMMIT).unwrap();
        fs::write(t.join("pkg-parent"), format!("{COMMIT}\n")).unwrap();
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
        // The checksums release.sh wrote into the package recipe, in the
        // PKGBUILD commit and, as it was left, in the working tree.
        let pkgbuild = format!(
            "pkgver=1.2.3\nsha256sums=('{}'\n            '{}')\n",
            sha256(&draft.join(SOURCE)),
            sha256(&draft.join(VENDOR))
        );
        fs::write(d.path("pkgbuild"), &pkgbuild).unwrap();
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
        self.attest_as(name, name, workflow, git_ref, commit, runner);
    }

    /// Build provenance for the content of the draft's file `name`, in a
    /// statement that names the file `subject`.
    fn attest_as(
        &self,
        name: &str,
        subject: &str,
        workflow: &str,
        git_ref: &str,
        commit: &str,
        runner: &str,
    ) {
        let line = format!(
            "{} {workflow} {git_ref} {commit} {runner} {subject}\n",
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
        self.attest_tarballs();
    }

    /// The source and crate tarballs, which the release workflow's x86_64
    /// build makes (make dist) and the provenance job attests, attested for
    /// this tag.
    fn attest_tarballs(&self) {
        self.attest(SOURCE, &format!("refs/tags/{TAG}"));
        self.attest(VENDOR, &format!("refs/tags/{TAG}"));
    }

    fn sign(&self) -> Output {
        run(self.sign_command(), 60)
    }

    /// The signing script's command, with the stand-ins and without any of
    /// GnuPG's real programs on PATH.
    fn sign_command(&self) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(self.path("repo/scripts/sign-release.sh"))
            .arg(TAG)
            .env("SIGN_KEY", SIGN_KEY)
            .env("FAKE", self.tmp.path())
            .env("GNUPG_STATE", self.tmp.path())
            .env("HOME", self.tmp.path())
            .env_remove("SIGNAL_AT_ZSYNC")
            .env_remove("FAIL_AT_ZSYNC")
            .env_remove("SAM_RELEASE_REPO")
            .env_remove("SAM_RELEASE_HEAD")
            .env_remove("SAM_RELEASE_COMMIT")
            .env(
                "PATH",
                path_without_gnupg(self.tmp.path(), &self.path("bin")),
            )
            .current_dir(self.tmp.path());
        cmd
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
/// choose the workflow that builds and vouches for the draft. A tag signed
/// in another format than OpenPGP is refused too: git would check it with
/// a verifier named in .git/config (the script points those nowhere).
#[test]
fn a_moved_or_unsigned_tag_stops_the_signing() {
    let other = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let cases: [TagCase; 8] = [
        (
            "a tag signed in another format than OpenPGP",
            &|d: &Draft| {
                fs::write(
                    d.path("tag-object"),
                    format!("object {COMMIT}\ntype commit\ntag {TAG}\n\nSAM 1.2.3\n-----BEGIN SIGNED MESSAGE-----\nMIIx\n-----END SIGNED MESSAGE-----\n"),
                )
                .unwrap()
            },
            "carries no OpenPGP signature",
        ),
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
                for f in [APPIMAGE, SBOM, SOURCE, VENDOR] {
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
                for f in [APPIMAGE, SBOM, SOURCE, VENDOR] {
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
/// provenance is what tells a changed file apart (audit P1). Only
/// provenance signed by exactly release.yml of this repository at this tag
/// counts: gh's own check of the signer workflow matches the start of its
/// path only.
#[test]
fn the_release_key_signs_no_appimage_the_release_build_did_not_make() {
    // The draft's AppImage was replaced: no provenance matches its content;
    // or another workflow of the repository vouches for it, not the
    // release build, also one whose path only starts like release.yml's
    // (gh's --signer-workflow matches that much).
    for other in [
        None,
        Some("gitzekatze/SAM/.github/workflows/ci.yml"),
        Some("gitzekatze/SAM/.github/workflows/release.yml-something"),
    ] {
        let d = Draft::new();
        d.attest(SBOM, &format!("refs/tags/{TAG}"));
        d.attest_tarballs();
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
    d.attest_tarballs();
    let out = d.sign();
    d.assert_nothing_signed(&out);
}

/// Build provenance vouches for a file only under the file's own name: gh
/// checks the digest alone, so a statement the release workflow of this
/// very tag made for another file (a tampered step that attests a file of
/// its own as the SBOM, say) would otherwise vouch for an AppImage with the
/// same content that someone who can edit the draft uploaded. Such an
/// AppImage, or an SBOM vouched for under the AppImage's name, is refused
/// before the release key signs anything.
#[test]
fn a_file_vouched_for_under_another_name_is_not_signed() {
    let tag_ref = format!("refs/tags/{TAG}");
    for (file, other) in [(APPIMAGE, SBOM), (SBOM, APPIMAGE)] {
        let d = Draft::new();
        fs::write(d.path("draft").join(file), "a file someone uploaded").unwrap();
        d.attest_as(file, other, WORKFLOW, &tag_ref, COMMIT, "github-hosted");
        d.attest(other, &tag_ref);
        d.attest_tarballs();
        let out = d.sign();
        d.assert_nothing_signed(&out);
        assert!(
            text(&out.stderr).contains(&format!("{file} is not a file the release build")),
            "{file}: {}",
            text(&out.stderr)
        );
    }
}

/// Only the signing tool signs: a release build with SAM's release tools
/// on (owner decision of 2026-11-27), so signing runs like the shipped
/// program, with developer variables off. The signing script builds it for
/// each sealing, from a fresh copy of the tag's commit into a fresh folder,
/// with the key locked; a program in the checkout's target/ (a developer
/// build, a plain release build, or one build code left where the signing
/// tool used to be built) never runs. It used to fall back to such builds,
/// and then to run whatever lay at target/sign-tools/. The release-build
/// check that asks the tool runs as it was before the build, and a command
/// the build appends to the running signing script never runs.
#[test]
fn only_the_signing_tool_signs_a_release() {
    let d = Draft::new();
    d.attest_all();
    let planted = d.path("planted-ran");
    for other in [
        "target/debug/sam-jail",
        "target/release/sam-jail",
        "target/sign-tools/release/sam-jail",
    ] {
        write_exec(
            &d.path("repo").join(other),
            &format!("#!/bin/sh\necho {other} >> '{}'\n", planted.display()),
        );
    }
    // The build also appends a command to the running signing script.
    fs::write(d.path("append-script"), "").unwrap();
    let out = d.sign();
    assert!(
        out.status.success(),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    assert!(
        !d.path("appended").exists(),
        "a command appended to the signing script during the build ran"
    );
    assert!(
        !planted.exists(),
        "a program from the checkout's target/ ran: {}",
        fs::read_to_string(&planted).unwrap_or_default()
    );
    let log = calls(d.tmp.path());
    let build = log
        .iter()
        .find(|c| c.tool == "cargo")
        .expect("the signing tool was not built");
    assert!(
        build
            .args
            .starts_with("build --release --locked --target-dir ")
            && build
                .args
                .ends_with(" -p sam-jail-cli --features dev-tools")
            && !build.args.contains(&d.path("repo").display().to_string())
            && !build.unlocked,
        "the signing tool was built elsewhere or with the key unlocked: {}",
        build.args
    );
    assert!(
        fs::read_to_string(d.path("uploaded").join(APPIMAGE))
            .unwrap()
            .ends_with("release-signature"),
        "the fresh tool did not seal the AppImage"
    );
    // Built in the fresh copy of the tag's commit, into a build folder that
    // was not there before, both in the sealing's own folder, which is gone
    // afterwards.
    let built = fs::read_to_string(d.path("built")).unwrap();
    let parts: Vec<&str> = built.trim_end().split('|').collect();
    let copy = fs::read_to_string(d.path("cloned-to")).unwrap();
    let copy = Path::new(copy.trim_end());
    let target = Path::new(parts[1]);
    assert!(
        Path::new(parts[0]) == copy && parts[2] == "new" && target.parent() == copy.parent(),
        "the tool was not built in a fresh copy into a fresh folder: {built} (copy {copy:?})"
    );
    assert!(
        !copy.parent().unwrap().exists(),
        "the sealing's folder is left behind"
    );

    // The release-build check runs as it was before the build: build code
    // that changes it while the tool is built stops the sealing.
    let d = Draft::new();
    d.attest_all();
    fs::write(d.path("change-check"), "").unwrap();
    let out = d.sign();
    let err = text(&out.stderr);
    assert!(
        !out.status.success(),
        "the sealing passed with a changed check:\n{err}"
    );
    assert!(
        err.contains("scripts/check-release-build.sh changed while the signing tool was built"),
        "{err}"
    );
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
    // The build the signing script makes is SAM's real developer build.
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), d.path("tool")).unwrap();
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

/// A source or crate tarball that matches the package recipe is signed
/// only when the release build of this very tag made it too (GitHub's build
/// provenance, as for every other file): the checksums in the PKGBUILD come
/// from the local build, which runs with the maintainer's PATH (make dist),
/// so build code that changed that build, and someone who then replaced the
/// draft's tarball with its output, would otherwise get the release key's
/// signature. A tarball without provenance, or with provenance from an
/// older tag, stops the sealing before anything is signed.
#[test]
fn source_tarballs_the_release_build_did_not_make_are_not_signed() {
    for tarball in [SOURCE, VENDOR] {
        for older in [false, true] {
            let d = Draft::new();
            d.attest(APPIMAGE, &format!("refs/tags/{TAG}"));
            d.attest(SBOM, &format!("refs/tags/{TAG}"));
            for other in [SOURCE, VENDOR] {
                if other != tarball {
                    d.attest(other, &format!("refs/tags/{TAG}"));
                } else if older {
                    d.attest(other, "refs/tags/v1.2.2");
                }
            }
            // It matches the package recipe (Draft::new writes its checksum
            // into the PKGBUILD commit).
            let out = d.sign();
            d.assert_nothing_signed(&out);
            assert!(
                text(&out.stderr).contains(&format!("{tarball} is not a file the release build")),
                "{tarball} (older provenance: {older}): {}",
                text(&out.stderr)
            );
        }
    }
}

/// The signing script takes the package recipe's checksums from the
/// PKGBUILD commit, the one commit whose only parent is the tag's commit,
/// never from the working tree, which build code that ran after the
/// release commit can change: a swapped source tarball whose checksum
/// stands only in the working tree's PKGBUILD is refused. A tag that does
/// not point to the release commit new-version.sh checked
/// (SAM_RELEASE_COMMIT), or a PKGBUILD commit (SAM_RELEASE_HEAD) that does
/// not sit right on the tag's commit, stops it too, before the key signs
/// anything.
#[test]
fn the_signing_script_reads_the_package_recipe_from_the_checked_commit() {
    let other = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let d = Draft::new();
    d.attest_all();
    fs::write(d.path("draft").join(SOURCE), "a swapped source").unwrap();
    fs::write(
        d.path("repo/packaging/arch/PKGBUILD"),
        format!(
            "pkgver=1.2.3\nsha256sums=('{}'\n            '{}')\n",
            sha256(&d.path("draft").join(SOURCE)),
            sha256(&d.path("draft").join(VENDOR))
        ),
    )
    .unwrap();
    let out = d.sign();
    d.assert_nothing_signed(&out);
    assert!(
        text(&out.stderr).contains(&format!("the PKGBUILD checksum in {PKG_COMMIT}")),
        "{}",
        text(&out.stderr)
    );

    // (what, the setting, how the history is changed, what it says)
    type Case<'a> = (&'a str, (&'a str, &'a str), Option<&'a str>, &'a str);
    let cases: [Case; 2] = [
        (
            "another checked release commit",
            ("SAM_RELEASE_COMMIT", other),
            None,
            "not to the checked release commit",
        ),
        (
            "a PKGBUILD commit on another commit",
            ("SAM_RELEASE_HEAD", PKG_COMMIT),
            Some(other),
            "found no commit right after the tag's commit",
        ),
    ];
    for (what, (name, value), parent, says) in cases {
        let d = Draft::new();
        d.attest_all();
        if let Some(p) = parent {
            fs::write(d.path("pkg-parent"), p).unwrap();
        }
        let mut cmd = d.sign_command();
        cmd.env(name, value);
        let out = run(cmd, 60);
        d.assert_nothing_signed(&out);
        assert!(
            text(&out.stderr).contains(says),
            "{what}: {}",
            text(&out.stderr)
        );
    }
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

/// The release key's keygrips as the GnuPG stand-ins name them: its main
/// key's and its signing subkey's, which makes the signatures (as GnuPG
/// does with a key that has a signing subkey).
const GRIP_MAIN: &str = "8F2E5C1A7B3D9E4F6A0B2C8D1E3F5A7B9C0D2E4F";
const GRIP_SIGN: &str = "3C5E7A9B1D2F4A6C8E0B1D3F5A7C9E2B4D6F8A0C";
/// A developer's key, which is no release key, and its keygrip.
const DEV_KEY: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
const GRIP_DEV: &str = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDFE0E1E2E3";

/// Shared by the GnuPG stand-ins and the recorders of the release tests,
/// in the state folder $GNUPG_STATE: the agent holds a passphrase while a
/// file `cached-KEYGRIP` is there (the mark), and `note` writes a line
/// "what|locked or unlocked|arguments" into `log`.
const GNUPG_LIB: &str = r#"S=$GNUPG_STATE
mark() {
    for m in "$S"/cached-*; do
        [ -e "$m" ] && { echo unlocked; return; }
    done
    echo locked
}
note() { printf '%s|%s|%s\n' "$1" "$(mark)" "$2" >> "$S/log"; }
"#;

/// gpg with the release key and a developer's key. `--list-secret-keys`
/// finds a key by its fingerprint in any case, its key ID or its user ID,
/// and with `--with-colons` answers `sec`, `fpr`, `grp` (only with
/// `--with-keygrip`) and `uid` records as GnuPG does; $S/grips makes the
/// keygrips lower-case, one digit short or absent. A signature leaves the
/// signing subkey's mark (the agent keeps the passphrase it asked for) and
/// is logged as "gpg-sign-asked" (a prompt) or "gpg-sign-cached"; it fails
/// with "Bad passphrase" while $S/bad-passphrase exists, and while
/// $S/stick-after-sign exists the agent says "1" for every keygrip after
/// the signature, whatever it is told (KEYINFO "one"). `--verify`, as git's
/// verify-tag calls it, answers VALIDSIG for the release key only for a
/// signature this stand-in made; while $S/bad-signature exists, the tag's
/// signature is another one. git's tag
/// signature (`-bsau`) gets the SIG_CREATED status git waits for; a
/// signature of piped input (`--output -`, as sign-appimage asks) goes to
/// standard output; a file's goes to FILE.asc, and the file is written
/// into $S/signed. The names of gpg's environment variables go into
/// $S/gpg-env. While $S/unlock-pending exists, the first gpg call takes it
/// away and unlocks the key (another program used it meanwhile).
const GNUPG_GPG: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
if [ -e "$S/unlock-pending" ]; then
    rm -f "$S/unlock-pending"
    : > "$S/cached-@GRIP_SIGN@"
fi
env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' >> "$S/gpg-env"
for q; do :; done
case " $* " in
*" --list-secret-keys "*)
    note gpg "$*"
    case $(printf '%s' "$q" | tr '[:lower:]' '[:upper:]') in
        *72A238E6 | *72A238E6! | *"SAM RELEASE KEY"* | *RELEASE@EXAMPLE.INVALID*)
            fpr=@RELEASE_FPR@ main=@GRIP_MAIN@ sub=@GRIP_SIGN@ uid='SAM release key <release@example.invalid>' ;;
        *01234567 | *DEVELOPER*)
            fpr=@DEV_FPR@ main=@GRIP_DEV@ sub= uid='A developer <developer@example.invalid>' ;;
        *) echo "gpg: error reading key: No secret key" >&2; exit 2 ;;
    esac
    case " $* " in
        *" --with-colons "*) ;;
        *) printf 'sec   ed25519 2026-11-15 [SC]\n      %s\nuid           [ultimate] %s\n' "$fpr" "$uid"; exit 0 ;;
    esac
    withgrip=
    case " $* " in *" --with-keygrip "*) withgrip=1 ;; esac
    grips=$(cat "$S/grips" 2>/dev/null)
    grp() {
        [ -n "$withgrip" ] && [ "$grips" != none ] || return 0
        case $grips in
            lower) g=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]') ;;
            short) g=$(printf '%s' "$1" | cut -c1-39) ;;
            *) g=$1 ;;
        esac
        printf 'grp:::::::::%s:\n' "$g"
    }
    printf 'sec:u:255:22:%s:1763164800:1857772800::u:::scESC:::+:::ed25519:::0:\n' "$(printf '%s' "$fpr" | cut -c25-40)"
    printf 'fpr:::::::::%s:\n' "$fpr"
    grp "$main"
    printf 'uid:u::::1763164800::0000::%s::::::::::0:\n' "$uid"
    if [ -n "$sub" ]; then
        printf 'ssb:u:255:22:5A7C9E2B4D6F8A0C:1763164800:1857772800:::::s:::+:::ed25519::\n'
        printf 'fpr:::::::::9E1B3D5F7A9C1E3B5D7F9A1C3E5A7C9E2B4D6F8A:\n'
        grp "$sub"
    fi
    exit 0 ;;
*" --verify "*)
    cat > /dev/null
    sig= take=
    for a; do
        [ -z "$take" ] || { sig=$a; take=; }
        [ "$a" != --verify ] || take=1
    done
    note gpg-verify "$*"
    if grep -q 'c3RhbmQtaW4=' "$sig" 2>/dev/null; then
        printf '[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG B1764CFD72A238E6 SAM release key\n[GNUPG:] VALIDSIG %s 2026-11-30 1764288000 0 4 0 22 10 00 %s\n' @RELEASE_FPR@ @RELEASE_FPR@
        exit 0
    fi
    printf '[GNUPG:] NEWSIG\n[GNUPG:] BADSIG B1764CFD72A238E6 SAM release key\n'
    exit 1 ;;
*" --detach-sign "* | *" -bsau "*)
    if [ -e "$S/bad-passphrase" ]; then
        note gpg-sign-failed "$*"
        echo "gpg: signing failed: Bad passphrase" >&2
        exit 2
    fi
    if [ -e "$S/cached-@GRIP_SIGN@" ]; then how=cached; else how=asked; fi
    : > "$S/cached-@GRIP_SIGN@"
    note "gpg-sign-$how" "$*"
    # From here on the agent keeps saying it holds the passphrase.
    [ ! -e "$S/stick-after-sign" ] || echo one > "$S/keyinfo"
    case " $* " in
        *" -bsau "*)
            cat > /dev/null
            printf '[GNUPG:] KEY_CONSIDERED %s 0\n[GNUPG:] BEGIN_SIGNING H8\n[GNUPG:] SIG_CREATED D 22 8 00 1764288000 %s\n' @RELEASE_FPR@ @RELEASE_FPR@ >&2
            body=c3RhbmQtaW4=
            [ ! -e "$S/bad-signature" ] || body=c3RhbmQtb3RoZXI=
            printf '%s\n' '-----BEGIN PGP SIGNATURE-----' '' "$body" '-----END PGP SIGNATURE-----' ;;
        *" --output - "*)
            printf '%s\n' '-----BEGIN PGP SIGNATURE-----' "signed $(sha256sum | cut -d' ' -f1)" '-----END PGP SIGNATURE-----'
            echo - >> "$S/signed" ;;
        *)
            echo "signed $(sha256sum "$q" | cut -d' ' -f1)" > "$q.asc"
            echo "$q" >> "$S/signed" ;;
    esac ;;
*) note gpg-unexpected "$*"; echo "gpg stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// gpg-connect-agent as GnuPG 2.4 answers. CLEAR_PASSPHRASE removes the
/// keygrip's mark only with --mode=normal (without it the real agent clears
/// only entries a caller preset), and not while $S/clear says "ignored";
/// it answers OK either way, as the real one does. KEYINFO answers from the
/// mark ("1" or "-" as the 7th word), or as $S/keyinfo asks: "ok-only"
/// (no S line), "err", "other" (a line for another keygrip), "one" (always
/// 1), "short" (too few words) or "fail" (a right answer, but exit 1).
const GNUPG_AGENT: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
note gpg-connect-agent "$*"
# shellcheck disable=SC2086
set -- $1
case "$1" in
CLEAR_PASSPHRASE)
    for g; do :; done
    if [ "$2" = --mode=normal ] && [ "$(cat "$S/clear" 2>/dev/null)" != ignored ]; then
        rm -f "$S/cached-$g"
    fi
    echo OK ;;
KEYINFO)
    if [ -e "$S/cached-$2" ]; then c=1; else c=-; fi
    case $(cat "$S/keyinfo" 2>/dev/null) in
        ok-only) echo OK ;;
        err) echo 'ERR 67108881 No secret key <GPG Agent>' ;;
        other) printf 'S KEYINFO %s D - - - P - - -\nOK\n' @GRIP_DEV@ ;;
        one) printf 'S KEYINFO %s D - - 1 P - - -\nOK\n' "$2" ;;
        short) printf 'S KEYINFO %s D -\nOK\n' "$2" ;;
        fail) printf 'S KEYINFO %s D - - - P - - -\nOK\n' "$2"; exit 1 ;;
        *) printf 'S KEYINFO %s D - - %s P - - -\nOK\n' "$2" "$c" ;;
    esac ;;
*) echo 'ERR 275 Unknown IPC command <GPG Agent>' ;;
esac
"#;

/// Stand-ins in `bin` for GnuPG's programs, their state in `state` (the
/// scripts get it as GNUPG_STATE): gpg (GNUPG_GPG), gpg-connect-agent
/// (GNUPG_AGENT), gpgconf, whose `--reload gpg-agent` removes every mark
/// unless $S/reload says "useless" and whose `--list-options gpg-agent`
/// shows `no-allow-external-cache` set, as GnuPG 2.4 does with that line in
/// gpg-agent.conf, unless $S/external-cache says "allowed" (checked
/// against the real gpgconf in `the_agent_forgets_only_the_key_it_is_told`),
/// and gpg-preset-passphrase and gpgv, which only
/// record that they ran. Every run starts with the release key unlocked
/// (both its keygrips marked), as if another program had unlocked it.
fn gnupg_stand_ins(bin: &Path, state: &Path) {
    let fill = |s: &str| {
        s.replace("@RELEASE_FPR@", SIGN_KEY)
            .replace("@GRIP_MAIN@", GRIP_MAIN)
            .replace("@GRIP_SIGN@", GRIP_SIGN)
            .replace("@DEV_FPR@", DEV_KEY)
            .replace("@GRIP_DEV@", GRIP_DEV)
    };
    fs::create_dir_all(state).unwrap();
    fs::write(state.join("lib.sh"), GNUPG_LIB).unwrap();
    write_exec(&bin.join("gpg"), &fill(GNUPG_GPG));
    write_exec(&bin.join("gpg-connect-agent"), &fill(GNUPG_AGENT));
    write_exec(
        &bin.join("gpgconf"),
        "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote gpgconf \"$*\"\n\
         if [ \"$*\" = '--reload gpg-agent' ] && [ \"$(cat \"$S/reload\" 2>/dev/null)\" != useless ]; then rm -f \"$S\"/cached-*; fi\n\
         if [ \"$*\" = '--list-options gpg-agent' ]; then\n\
         v=1; [ \"$(cat \"$S/external-cache\" 2>/dev/null)\" != allowed ] || v=\n\
         echo 'default-cache-ttl:24:0:expire cached PINs after N seconds:3:3:N:600::'\n\
         echo \"no-allow-external-cache:8:0:disallow the use of an external password cache:0:0::::$v\"\n\
         fi\n",
    );
    write_exec(
        &bin.join("gpg-preset-passphrase"),
        "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote gpg-preset-passphrase \"$*\"\nexit 2\n",
    );
    // gpgv, which the release guard checks as a file because the signing
    // tool runs it by name; the stand-in signing tool never calls it.
    write_exec(
        &bin.join("gpgv"),
        "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote gpgv \"$*\"\nexit 2\n",
    );
    for grip in [GRIP_MAIN, GRIP_SIGN] {
        fs::write(state.join(format!("cached-{grip}")), "").unwrap();
    }
}

/// PATH for the release tests: `bin` (the stand-ins) first, then this
/// test's PATH without any of GnuPG's programs (`t/path-N` hold links to
/// everything else in each folder), so a script reaches only the stand-ins
/// and never a real key or agent, and a stand-in left out counts as not
/// installed.
fn path_without_gnupg(t: &Path, bin: &Path) -> String {
    let mut dirs = vec![bin.to_path_buf()];
    let path = std::env::var_os("PATH").unwrap_or_default();
    for (i, dir) in std::env::split_paths(&path).enumerate() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let shadow = t.join(format!("path-{i}"));
        fs::create_dir_all(&shadow).unwrap();
        for e in entries.flatten() {
            let name = e.file_name();
            let n = name.to_string_lossy();
            if ["gpg", "pinentry", "scdaemon", "dirmngr", "keyboxd"]
                .iter()
                .any(|g| n.starts_with(g))
            {
                continue;
            }
            // Made again by a second run in the same folder: already there.
            let _ = std::os::unix::fs::symlink(e.path(), shadow.join(&name));
        }
        dirs.push(shadow);
    }
    std::env::join_paths(dirs).unwrap().into_string().unwrap()
}

/// One line of the stand-ins' log: what ran, whether the release key was
/// unlocked then, and its arguments.
#[derive(Debug)]
struct Call {
    tool: String,
    unlocked: bool,
    args: String,
}

fn calls(state: &Path) -> Vec<Call> {
    fs::read_to_string(state.join("log"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut p = l.splitn(3, '|');
            Some(Call {
                tool: p.next()?.to_string(),
                unlocked: p.next()? == "unlocked",
                args: p.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// The log as it stands, for messages.
fn log_text(state: &Path) -> String {
    fs::read_to_string(state.join("log")).unwrap_or_default()
}

/// Whether the stand-ins' agent still holds a passphrase.
fn unlocked(state: &Path) -> bool {
    fs::read_dir(state).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("cached-")
    })
}

/// Whether `c` tells the agent to forget the keygrip `grip`.
fn clears(c: &Call, grip: &str) -> bool {
    c.tool == "gpg-connect-agent"
        && c.args.starts_with("CLEAR_PASSPHRASE --mode=normal ")
        && c.args.contains(grip)
}

/// No release script hands GnuPG a passphrase or a way to get one without
/// its prompt: no argument names `passphrase` (a gpg option), `loopback`
/// or `preset` (in any case), gpg-preset-passphrase never runs, and no gpg
/// call gets an environment variable with PASSPHRASE in its name that the
/// test itself does not have.
fn assert_no_passphrase_handed(state: &Path, case: &str) {
    for c in calls(state) {
        let lower = c.args.to_lowercase();
        assert!(
            !c.args.contains("passphrase")
                && !lower.contains("loopback")
                && !lower.contains("preset"),
            "{case}: {} got {:?}",
            c.tool,
            c.args
        );
        assert_ne!(c.tool, "gpg-preset-passphrase", "{case}: {:?}", c.args);
    }
    let own: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
    let env = fs::read_to_string(state.join("gpg-env")).unwrap_or_default();
    for name in env.lines() {
        assert!(
            !name.to_uppercase().contains("PASSPHRASE") || own.iter().any(|o| o == name),
            "{case}: gpg got the variable {name}"
        );
    }
}

/// The arguments the real `sam-jail dev sign-appimage` gives gpg
/// (crates/sam-detect/src/signature.rs), in order, with `key_id` for the
/// key, and that it pipes gpg's input.
fn sign_appimage_gpg_args() -> Vec<String> {
    let src = fs::read_to_string(root().join("crates/sam-detect/src/signature.rs")).unwrap();
    let at = src
        .find("\"--detach-sign\"")
        .expect("signature.rs signs with --detach-sign");
    let start = src[..at].rfind(".args([").expect("its gpg arguments") + ".args([".len();
    let end = at + src[at..].find("])").expect("the end of its gpg arguments");
    let rest = &src[end..];
    let spawn = rest.find(".spawn()").expect("it starts gpg");
    assert!(
        rest[..spawn].contains(".stdin(Stdio::piped())"),
        "sign-appimage no longer pipes gpg's input"
    );
    src[start..end]
        .split(',')
        .map(|a| a.trim().trim_matches('"').to_string())
        .filter(|a| !a.is_empty())
        .collect()
}

/// The release key is unlocked only while the signing script signs (owner
/// decision R129 of 2026-11-30): the key, unlocked by another program when
/// the script starts, is forgotten before the checks and again right
/// before the first signature; GnuPG asks once for all of them; the key is
/// forgotten right after the last one, before anything is uploaded. A
/// closed terminal (HUP), Ctrl-C (INT), Ctrl-\ (QUIT) or TERM while it
/// seals ends the script with 129, 130, 131 or 143, forgets the key and
/// uploads nothing, and so
/// does a failed first signature (a wrong passphrase) or a step that fails
/// right after a signature. The signing tool's
/// stand-in signs through gpg with the real sign-appimage's arguments.
#[test]
fn the_sealing_unlocks_the_key_only_while_it_signs() {
    // The stand-in signs as sign-appimage does.
    let real = sign_appimage_gpg_args();
    assert_eq!(
        real,
        [
            "--batch",
            "--yes",
            "--armor",
            "--detach-sign",
            "--local-user",
            "key_id",
            "--output",
            "-"
        ],
        "sign-appimage calls gpg differently now: make the stand-in SAM do the same"
    );
    let line = SAM
        .lines()
        .find(|l| l.contains("| gpg "))
        .expect("the stand-in's sign-appimage calls gpg");
    let words: Vec<&str> = line
        .split("| gpg ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .collect();
    let stand_in: Vec<String> = words
        .iter()
        .take_while(|w| !w.starts_with('>'))
        .map(|w| {
            if *w == "\"$5\"" {
                "key_id".to_string()
            } else {
                w.to_string()
            }
        })
        .collect();
    assert_eq!(stand_in, real, "{line}");

    // A whole sealing.
    let d = Draft::new();
    d.attest_all();
    let out = d.sign();
    let state = d.tmp.path();
    assert!(
        out.status.success(),
        "{}{}\n{}",
        text(&out.stdout),
        text(&out.stderr),
        log_text(state)
    );
    let log = calls(state);
    let first = log
        .iter()
        .position(|c| c.tool.starts_with("gpg-sign"))
        .expect("nothing was signed");
    let last = log
        .iter()
        .rposition(|c| c.tool.starts_with("gpg-sign"))
        .unwrap();
    let checked = log
        .iter()
        .rposition(|c| c.tool == "gh" && c.args.starts_with("attestation verify"))
        .expect("no file was checked");
    assert!(checked < first, "{}", log_text(state));
    assert!(
        log[checked..first].iter().any(|c| clears(c, GRIP_SIGN)),
        "the release key was not forgotten right before the first signature:\n{}",
        log_text(state)
    );
    assert!(
        log[..checked].iter().any(|c| clears(c, GRIP_SIGN)) && !log[checked].unlocked,
        "the checks ran with the release key unlocked:\n{}",
        log_text(state)
    );
    assert_eq!(
        log.iter().filter(|c| c.tool == "gpg-sign-asked").count(),
        1,
        "GnuPG did not ask exactly once:\n{}",
        log_text(state)
    );
    let upload = log
        .iter()
        .position(|c| c.tool == "gh" && c.args.starts_with("release upload"))
        .expect("nothing was uploaded");
    assert!(
        log[last..upload].iter().any(|c| clears(c, GRIP_SIGN)) && !log[upload].unlocked,
        "the release key was still unlocked at the upload:\n{}",
        log_text(state)
    );
    assert!(!unlocked(state), "the release key stayed unlocked");
    assert!(
        !log.iter()
            .any(|c| c.tool == "gpgconf" && c.args.starts_with("--reload")),
        "the fallback was needed:\n{}",
        log_text(state)
    );
    assert!(
        text(&out.stdout).contains(
            "to seal 1 AppImages and sign 7 files; it forgets it right after the last signature"
        ),
        "{}",
        text(&out.stdout)
    );
    // The signing tool is built before the checks of the draft, long before
    // GnuPG is announced; the bell rings once, with the announcement.
    let built = log
        .iter()
        .position(|c| c.tool == "cargo")
        .expect("the signing tool was not built");
    assert!(
        built < checked && !log[built].unlocked,
        "{}",
        log_text(state)
    );
    let said = text(&out.stdout);
    assert!(
        said.matches('\u{7}').count() == 1 && said.contains("\u{7}GnuPG now asks"),
        "the bell does not ring once, with the announcement:\n{said:?}"
    );
    assert_no_passphrase_handed(state, "the sealing");

    // A closed terminal, Ctrl-C or TERM while it seals, right after the
    // AppImage's signature.
    for (signal, code) in [("HUP", 129), ("INT", 130), ("QUIT", 131), ("TERM", 143)] {
        let d = Draft::new();
        d.attest_all();
        let mut cmd = d.sign_command();
        cmd.env("SIGNAL_AT_ZSYNC", signal);
        let out = run(cmd, 60);
        let state = d.tmp.path();
        assert!(
            calls(state).iter().any(|c| c.tool.starts_with("gpg-sign")),
            "{signal}: it stopped before the first signature:\n{}",
            text(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(code),
            "{signal}: {:?}\n{}",
            out.status,
            text(&out.stderr)
        );
        assert!(
            !d.path("uploaded").exists(),
            "{signal}: files were uploaded"
        );
        assert!(
            !unlocked(state),
            "{signal}: the release key stayed unlocked:\n{}",
            log_text(state)
        );
    }

    // A wrong passphrase (or a cancelled prompt) at the first signature.
    let d = Draft::new();
    d.attest_all();
    fs::write(d.path("bad-passphrase"), "").unwrap();
    let out = d.sign();
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(!d.path("uploaded").exists(), "files were uploaded");
    assert!(!unlocked(d.tmp.path()), "the release key stayed unlocked");

    // A step that fails right after the AppImage's signature: the script
    // ends there, and its end makes GnuPG forget the key.
    let d = Draft::new();
    d.attest_all();
    let mut cmd = d.sign_command();
    cmd.env("FAIL_AT_ZSYNC", "1");
    let out = run(cmd, 60);
    let state = d.tmp.path();
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(
        calls(state).iter().any(|c| c.tool.starts_with("gpg-sign")),
        "it stopped before the first signature:\n{}",
        text(&out.stderr)
    );
    assert!(!d.path("uploaded").exists(), "files were uploaded");
    assert!(
        !unlocked(state),
        "the release key stayed unlocked after a failed step:\n{}",
        log_text(state)
    );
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
    // new-version.sh waits only through these (from its copy of the
    // checked scripts).
    let script = fs::read_to_string(root().join("scripts/new-version.sh")).unwrap();
    assert!(script.contains(". \"$own/scripts/release-wait.sh\""));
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

/// scripts/release-guard.sh for a test's checkout, at `dest`: it takes
/// every program from `t/bin` (the stand-ins) and `t/sys` (links to every
/// program of the test's PATH but GnuPG's), which belong to the test's own
/// user, in place of the system's folders, which only root may own. The check of owner and mode itself stays as it is; the real
/// folders and owner are tested in
/// `gnupg_programs_come_only_from_folders_only_root_can_change`.
fn release_guard_for_test(dest: &Path, t: &Path) {
    let real = fs::read_to_string(root().join("scripts/release-guard.sh")).unwrap();
    let dirs = "key_system_dirs=\"/usr/bin /bin /usr/local/bin\"";
    let owners = "key_system_owners=\"0\"";
    assert!(
        real.contains(dirs) && real.contains(owners),
        "release-guard.sh names other system folders or owners"
    );
    let uid = text(&Command::new("id").arg("-u").output().unwrap().stdout)
        .trim()
        .to_string();
    let sys = t.join("sys");
    fs::create_dir_all(&sys).unwrap();
    // Every program of this test's PATH but GnuPG's, the first of each
    // name, as the system's folders hold them. Made again by a second
    // checkout in the same folder: already there.
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name();
            let n = name.to_string_lossy();
            if ["gpg", "pinentry", "scdaemon", "dirmngr", "keyboxd"]
                .iter()
                .any(|g| n.starts_with(g))
            {
                continue;
            }
            let _ = std::os::unix::fs::symlink(e.path(), sys.join(&name));
        }
    }
    let guard = real
        .replace(
            dirs,
            &format!(
                "key_system_dirs=\"{} {}\"",
                t.join("bin").display(),
                sys.display()
            ),
        )
        .replace(owners, &format!("key_system_owners=\"0 {uid}\""));
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, guard).unwrap();
}

/// The package recipe's metadata (.SRCINFO) as the `makepkg` stand-in of
/// `ReleaseKit` prints it for version 0.1.0 and the checksums 'a' and 'b'.
const SRCINFO: &str = "pkgbase = sam-jail\n\tpkgver = 0.1.0\n\tpkgrel = 1\n\tsource = sam-0.1.0.tar.gz::https://example.invalid/v0.1.0/sam-0.1.0.tar.gz\n\tsha256sums = a\n\tsha256sums = b\n\npkgname = sam-jail\n\tdepends = sam-jail-cli=0.1.0\n";

/// A checkout at version 0.1.0 with `scripts/release.sh` and what it
/// reads, in `t/repo`, and stand-ins for the build tools in `t/bin`: cargo
/// writes every call into `t/cargo-calls` and builds a release sam-jail
/// that writes man pages, and `make dist` breaks. Besides what release.sh
/// changes, it holds a source file, a note in changes/, a dependency in
/// Cargo.lock with the same version as SAM, a man page with its version
/// line, a package recipe with a build step, and a note and a man page in
/// deeper folders, for the change check.
fn release_checkout(t: &Path) -> PathBuf {
    git_home(t);
    let repo = t.join("repo");
    for (name, content) in [
        ("Cargo.toml", "[workspace.package]\nversion = \"0.1.0\"\n"),
        (
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"a-dependency\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"sam-core\"\nversion = \"0.1.0\"\n",
        ),
        ("src/lib.rs", "//! SAM.\n"),
        (
            "CHANGELOG.md",
            "# Changelog\n\n## Unreleased\n\n### A change\n\n- something\n\n## 0.1.0 - 2026-01-01\n\n- first\n",
        ),
        ("changes/README.md", "# Notes\n"),
        ("changes/a-note.md", "### A note\n\n- noted\n"),
        // Files in deeper folders, which the release never touches.
        ("changes/archive/old.md", "### An old note\n\n- kept\n"),
        (
            "data/man/extra/sam-jail-extra.1",
            ".TH sam-jail-extra 1 2026-01-01 \"SAM 0.1.0\" \"SAM - Sandboxed AppImage Manager\"\n",
        ),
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
            "pkgver=0.1.0\npkgrel=1\nsha256sums=('a'\n            'b')\n\nbuild() {\n  cargo build --release\n}\n",
        ),
        ("packaging/arch/.SRCINFO", SRCINFO),
        ("data/man/sam-jail-run.1", ".TH sam-jail-run 1 \"2026-01-01\"\n"),
        ("data/man/sam-jail-gui.1", ".TH sam-jail-gui 1 \"2026-01-01\"\n"),
        (
            "data/man/sam-jail.1",
            ".TH sam-jail 1 2026-01-01 \"SAM 0.1.0\" \"SAM - Sandboxed AppImage Manager\"\n.SH NAME\nsam-jail\n.SH VERSION\nv0.1.0\n",
        ),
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
    release_guard_for_test(&repo.join("scripts/release-guard.sh"), t);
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
        // gh is signed in and the CI run passed; GnuPG has the key, names
        // its keygrips and signs (its stand-ins keep their state in
        // t/gnupg).
        write_exec(
            &t.join("bin/gh"),
            "#!/bin/sh\n[ \"$1 $2\" = 'run list' ] && echo success\nexit 0\n",
        );
        fs::create_dir_all(t.join("gnupg")).unwrap();
        gnupg_stand_ins(&t.join("bin"), &t.join("gnupg"));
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
            .env("GNUPG_STATE", t.join("gnupg"))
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

/// The man page the release `sam-jail` stand-in of `ReleaseKit` writes, as
/// the real `sam-jail man` does: the top page, with the version in its .TH
/// line and in its VERSION section.
const KIT_MAN: &str = r#""man "*)
    v=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
    printf '.TH sam-jail 1 %s "SAM %s" "SAM - Sandboxed AppImage Manager"\n.SH NAME\nsam-jail\n.SH VERSION\nv%s\n' "${SAM_MAN_DATE:-2026-01-01}" "$v" "$v" > "$2/sam-jail.1" ;;"#;

/// cargo: `update` sets SAM's own packages in Cargo.lock to the version in
/// Cargo.toml, as `cargo update --workspace` does, and `build` builds the
/// release sam-jail; `build` runs $TAMPER when $TAMPER_AT is "cargo".
const KIT_CARGO: &str = r#"#!/bin/sh
export SAM_TEST_IN_BUILD=build
. "$GNUPG_STATE/lib.sh"
note cargo "$*"
echo "$*" >> "$CARGO_CALLS"
case "$1" in
update)
    v=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
    awk -v v="$v" '/^name = "sam-/ { s = 1; print; next } s && /^version = / { print "version = \"" v "\""; s = 0; next } { print }' Cargo.lock > Cargo.lock.new
    mv Cargo.lock.new Cargo.lock ;;
build)
    mkdir -p target/release
    cp "$RELEASE_SAM" target/release/sam-jail
    [ "${TAMPER_AT:-}" != cargo ] || sh -c "$TAMPER" ;;
esac
exit 0
"#;

/// make: `dist` writes the source and vendor tarballs and SHA256SUMS,
/// `appimage` an AppImage and runs $TAMPER when $TAMPER_AT is "make"; the
/// log says which SIGN_KEY it got.
const KIT_MAKE: &str = r#"#!/bin/sh
export SAM_TEST_IN_BUILD=build
. "$GNUPG_STATE/lib.sh"
note make "$* SIGN_KEY=[${SIGN_KEY-unset}]"
v=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
mkdir -p dist
case "$1" in
dist)
    echo "the source of $v" > "dist/sam-$v.tar.gz"
    echo "the crates of $v" > "dist/sam-$v-vendor.tar.xz"
    (cd dist && sha256sum "sam-$v.tar.gz" "sam-$v-vendor.tar.xz" > SHA256SUMS) ;;
appimage)
    echo "the AppImage of $v" > "dist/SAM-$v-x86_64.AppImage"
    [ "${TAMPER_AT:-}" != make ] || sh -c "$TAMPER" ;;
*) exit 2 ;;
esac
"#;

/// makepkg --printsrcinfo: the package recipe's metadata, in the layout of
/// SRCINFO, from the version and checksums in PKGBUILD.
const KIT_MAKEPKG: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
note makepkg "$*"
[ "$1" = --printsrcinfo ] || exit 2
v=$(sed -n 's/^pkgver=//p' PKGBUILD)
printf 'pkgbase = sam-jail\n\tpkgver = %s\n\tpkgrel = 1\n\tsource = sam-%s.tar.gz::https://example.invalid/v%s/sam-%s.tar.gz\n' "$v" "$v" "$v" "$v"
grep -o "'[0-9a-f]*'" PKGBUILD | tr -d "'" | sed 's/^/\tsha256sums = /'
printf '\npkgname = sam-jail\n\tdepends = sam-jail-cli=%s\n' "$v"
"#;

/// gh, signed in, with a passed CI run, a release build that passes and a
/// draft release. With $GH_WAITS set, `gh run list` for the release build
/// unlocks the release key (as another program could meanwhile), writes
/// $S/gh-waits and waits until $S/gh-go exists; it runs $TAMPER when
/// $TAMPER_AT is "gh".
const KIT_GH: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
note gh "$*"
case "$1 $2" in
"auth status" | "pr create" | "pr checks" | "pr merge") exit 0 ;;
"run list")
    case "$*" in
        *ci.yml*) echo success ;;
        *)
            if [ -n "${GH_WAITS:-}" ]; then
                : > "$S/cached-@GRIP_SIGN@"
                : > "$S/gh-waits"
                while [ ! -e "$S/gh-go" ]; do "@SLEEP@" 0.05; done
            fi
            [ "${TAMPER_AT:-}" != gh ] || sh -c "$TAMPER"
            echo 42 ;;
    esac ;;
"run view") case "$*" in *.url*) echo https://github.com/x/y/actions/runs/42 ;; *) echo 'completed success 9 9' ;; esac ;;
"release view") case "$*" in *isDraft*) echo true ;; *) echo https://github.com/x/y/releases/tag/v0.2.0 ;; esac ;;
"pr view") echo https://github.com/x/y/pull/7 ;;
*) echo "gh stand-in: unexpected: $*" >&2; exit 2 ;;
esac
"#;

/// scripts/release.sh in `ReleaseKit`'s checkout: notes that it starts
/// (with whether the key is unlocked then), unlocks the key when
/// $UNLOCK_AT_RELEASE is set (as another program could right then), runs
/// the real release.sh (scripts/release-real.sh), then $AFTER_RELEASE, as
/// a program left running could.
const KIT_RELEASE: &str = r#"#!/bin/sh
. "$GNUPG_STATE/lib.sh"
note release.sh "$*"
[ -z "${UNLOCK_AT_RELEASE:-}" ] || : > "$S/cached-@GRIP_SIGN@"
st=0
/bin/sh "${0%/*}/release-real.sh" "$@" || st=$?
[ -z "${AFTER_RELEASE:-}" ] || /bin/sh -c "$AFTER_RELEASE"
exit "$st"
"#;

/// What starts build code, for `the_release_key_is_locked_whenever_build_code_runs`.
const BUILD_CODE: [&str; 5] = [
    "cargo",
    "make",
    "makepkg",
    "test-program",
    "upgrade-program",
];

/// A whole release with the release key, end to end, on this computer:
/// the checkout of `release_checkout` with scripts/new-version.sh, the
/// real release.sh behind a recorder (`KIT_RELEASE`), a recorder for
/// scripts/sign-release.sh, and a bare repository as GitHub. The stand-ins
/// in `t/bin` (GnuPG, cargo, make, makepkg, gh, sleep, and git, which runs
/// the real git) and the test and upgrade programs in `t/bin-tests` write
/// each call into `t/gnupg/log` with whether the release key is unlocked
/// then. The test program runs
/// $TAMPER in the checkout when $TAMPER_AT is "tests"; the upgrade program
/// unlocks the key, as another program could meanwhile. Every run starts
/// with the release key unlocked. No real GnuPG program is on PATH.
struct ReleaseKit {
    tmp: tempfile::TempDir,
}

impl ReleaseKit {
    fn new() -> ReleaseKit {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let repo = release_checkout(t);
        let bin = t.join("bin");
        gnupg_stand_ins(&bin, &t.join("gnupg"));
        let sam = SAM.replace("\"man \"*) ;;", KIT_MAN);
        assert_ne!(sam, SAM, "the release stand-in has no man command");
        write_exec(&t.join("release-sam-jail"), &sam);
        write_exec(&bin.join("cargo"), KIT_CARGO);
        write_exec(&bin.join("make"), KIT_MAKE);
        write_exec(&bin.join("makepkg"), KIT_MAKEPKG);
        write_exec(
            &bin.join("gh"),
            &KIT_GH
                .replace("@GRIP_SIGN@", GRIP_SIGN)
                .replace("@SLEEP@", &real_tool("sleep").display().to_string()),
        );
        write_exec(
            &bin.join("sleep"),
            "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote sleep \"$*\"\n",
        );
        // git notes each call, with whether the key is unlocked then, and
        // runs the real git: the release scripts take it from here. With
        // $UNLOCK_BETWEEN_RUNS set, `ls-tree` (which a script's first run
        // calls to copy the scripts) leaves $S/unlock-pending, so the key
        // counts as unlocked from the next GnuPG call on: from the copy's
        // run, as if another program had used the key between the runs.
        write_exec(
            &bin.join("git"),
            &format!(
                "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote git \"$*\"\n\
                 case \" $* \" in *\" ls-tree \"*) [ -z \"${{UNLOCK_BETWEEN_RUNS:-}}\" ] || : > \"$S/unlock-pending\" ;; esac\n\
                 exec '{}' \"$@\"\n",
                real_tool("git").display()
            ),
        );
        write_exec(
            &t.join("bin-tests/run-the-tests"),
            "#!/bin/sh\nexport SAM_TEST_IN_BUILD=build\n. \"$GNUPG_STATE/lib.sh\"\nnote test-program \"$*\"\n\
             [ \"${TAMPER_AT:-}\" != tests ] || (cd \"$1\" && sh -c \"$TAMPER\")\n\
             [ -z \"${TAMPER_RESTORE:-}\" ] || (cd \"$1\" && sh -c \"$TAMPER_RESTORE\")\n",
        );
        write_exec(
            &t.join("bin-tests/run-the-upgrade-test"),
            &format!(
                "#!/bin/sh\nexport SAM_TEST_IN_BUILD=build\n. \"$GNUPG_STATE/lib.sh\"\nnote upgrade-program \"$*\"\n\
                 : > \"$S/cached-{GRIP_SIGN}\"\n\
                 [ \"${{TAMPER_AT:-}}\" != upgrade ] || (cd \"$1\" && sh -c \"$TAMPER\")\n\
                 echo 'ok   a check'\necho 'RESULT pass'\n"
            ),
        );
        let scripts = repo.join("scripts");
        fs::rename(scripts.join("release.sh"), scripts.join("release-real.sh")).unwrap();
        write_exec(
            &scripts.join("release.sh"),
            &KIT_RELEASE.replace("@GRIP_SIGN@", GRIP_SIGN),
        );
        // The signing script notes its arguments and the commits it was
        // told about.
        write_exec(
            &scripts.join("sign-release.sh"),
            "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\n\
             note sign-release.sh \"$* head=${SAM_RELEASE_HEAD:-} commit=${SAM_RELEASE_COMMIT:-}\"\n\
             exit \"${SIGN_EXIT:-0}\"\n",
        );
        for script in ["new-version.sh", "release-wait.sh"] {
            fs::copy(root().join("scripts").join(script), scripts.join(script)).unwrap();
        }
        let key_file = repo.join("crates/sam-runner/src/release_key.rs");
        fs::create_dir_all(key_file.parent().unwrap()).unwrap();
        fs::copy(
            root().join("crates/sam-runner/src/release_key.rs"),
            &key_file,
        )
        .unwrap();
        git(&repo, t, &["add", "-A"]);
        git(&repo, t, &["commit", "-q", "-m", "the release scripts"]);
        git(t, t, &["init", "-q", "--bare", "origin.git"]);
        let origin = t.join("origin.git");
        git(
            &repo,
            t,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        git(&repo, t, &["push", "-q", "origin", "main"]);
        ReleaseKit { tmp }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    fn state(&self) -> PathBuf {
        self.path("gnupg")
    }

    /// `sh SCRIPT ARGS` in the checkout, with the stand-ins and the test
    /// program, an AppImage runtime (so the AppImage is built too) and no
    /// real GnuPG program on PATH.
    fn command(&self, script: &str, args: &[&str]) -> Command {
        let t = self.tmp.path();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(script).args(args).current_dir(self.path("repo"));
        for name in [
            "SIGN_KEY",
            "UNSIGNED",
            "SKIP_TESTS",
            "SKIP_UPGRADE_TEST",
            "SAM_RELEASE_UPGRADE_COMMAND",
            "SAM_RELEASE_BASE",
            "SAM_REQUIRE_SANDBOX",
            "TAMPER",
            "TAMPER_AT",
            "AFTER_RELEASE",
            "GH_WAITS",
            "SAM_RELEASE_REPO",
            "SAM_RELEASE_HEAD",
            "SAM_RELEASE_COMMIT",
            "SAM_RELEASE_SCRIPTS",
            "SAM_RELEASE_SCRIPTS_OWNED",
            "SAM_RELEASE_SCRIPTS_COMMIT",
            "TAMPER_RESTORE",
            "SIGN_EXIT",
            "UNLOCK_AT_RELEASE",
            "UNLOCK_BETWEEN_RUNS",
        ] {
            cmd.env_remove(name);
        }
        cmd.env(
            "SAM_RELEASE_TEST_COMMAND",
            self.path("bin-tests/run-the-tests"),
        )
        .env("RUNTIME", self.path("runtime-x86_64"))
        .env("RELEASE_SAM", self.path("release-sam-jail"))
        .env("CARGO_CALLS", self.path("cargo-calls"))
        .env("GNUPG_STATE", self.state())
        .env("SAM_RELEASE_WAIT_SECONDS", "60")
        .env("HOME", t)
        .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("PATH", path_without_gnupg(t, &self.path("bin")));
        cmd
    }

    /// `scripts/release.sh 0.2.0` by hand, signed with the release key.
    fn release(&self) -> Command {
        let mut cmd = self.command("scripts/release.sh", &["0.2.0"]);
        cmd.env("SIGN_KEY", SIGN_KEY);
        cmd
    }

    /// `scripts/new-version.sh 0.2.0`: the whole release.
    fn new_version(&self) -> Command {
        self.command("scripts/new-version.sh", &["0.2.0"])
    }

    fn git_says(&self, args: &[&str]) -> String {
        git_says(&self.path("repo"), self.tmp.path(), args)
    }

    /// What GitHub (the bare repository) has under `name`.
    fn on_github(&self, name: &str) -> String {
        self.git_says(&["ls-remote", "origin", name])
    }

    /// A fresh log, and the release key unlocked again, for another run in
    /// the same checkout.
    fn again(&self) {
        let _ = fs::remove_file(self.state().join("log"));
        for grip in [GRIP_MAIN, GRIP_SIGN] {
            fs::write(self.state().join(format!("cached-{grip}")), "").unwrap();
        }
    }
}

/// Whether `c` runs SAM's build code or another program while the release
/// key must stay locked.
fn runs_build_code(c: &Call) -> bool {
    BUILD_CODE.contains(&c.tool.as_str())
}

/// The release key stays locked whenever the release script runs build
/// code (owner decision R129 of 2026-11-30): unlocked by another program
/// when it starts, the key is forgotten before cargo, the test program,
/// make or makepkg run; the tag's signature is the script's only one,
/// between a forget right before it and one right after it, with GnuPG's
/// one prompt; no file built here is signed, and the AppImage is built
/// with an empty SIGN_KEY. It used to keep the key unlocked from the start
/// and to sign the files it built.
#[test]
fn the_release_key_is_locked_whenever_build_code_runs() {
    let kit = ReleaseKit::new();
    let state = kit.state();
    let out = run(kit.release(), 120);
    assert!(
        out.status.success(),
        "{}{}\n{}",
        text(&out.stdout),
        text(&out.stderr),
        log_text(&state)
    );
    let log = calls(&state);
    let builds: Vec<usize> = (0..log.len())
        .filter(|&i| runs_build_code(&log[i]))
        .collect();
    assert!(
        ["cargo", "make", "makepkg", "test-program"]
            .iter()
            .all(|t| log.iter().any(|c| c.tool == *t)),
        "not every build tool ran:\n{}",
        log_text(&state)
    );
    for &i in &builds {
        assert!(
            !log[i].unlocked,
            "{} {} ran while the release key was unlocked:\n{}",
            log[i].tool,
            log[i].args,
            log_text(&state)
        );
    }
    let signs: Vec<usize> = (0..log.len())
        .filter(|&i| log[i].tool.starts_with("gpg-sign"))
        .collect();
    assert_eq!(signs.len(), 1, "not one signature:\n{}", log_text(&state));
    let s = signs[0];
    assert!(
        log[s].tool == "gpg-sign-asked" && log[s].args.contains("-bsau"),
        "the signature is not the tag's, with GnuPG's prompt:\n{}",
        log_text(&state)
    );
    let last_build = *builds.last().unwrap();
    assert!(
        last_build < s && log[last_build..s].iter().any(|c| clears(c, GRIP_SIGN)),
        "the release key was not forgotten right before the tag:\n{}",
        log_text(&state)
    );
    assert!(
        log[s..].iter().any(|c| clears(c, GRIP_SIGN)) && !unlocked(&state),
        "the release key was not forgotten right after the tag:\n{}",
        log_text(&state)
    );
    assert!(
        !state.join("signed").exists(),
        "files built here were signed: {}",
        fs::read_to_string(state.join("signed")).unwrap_or_default()
    );
    let appimage = log
        .iter()
        .find(|c| c.tool == "make" && c.args.starts_with("appimage"))
        .expect("the AppImage was not built");
    assert!(
        appimage.args.ends_with("SIGN_KEY=[]"),
        "make appimage got {}",
        appimage.args
    );
    assert!(
        kit.git_says(&["cat-file", "tag", "v0.2.0"])
            .contains("-----BEGIN PGP SIGNATURE-----"),
        "the tag is not signed"
    );
    assert!(
        !log.iter()
            .any(|c| c.tool == "gpgconf" && c.args.starts_with("--reload")),
        "the fallback was needed:\n{}",
        log_text(&state)
    );
    assert!(
        text(&out.stdout).contains("GnuPG now asks for the release key's passphrase to sign the tag v0.2.0; it forgets it right after."),
        "{}",
        text(&out.stdout)
    );
    assert_no_passphrase_handed(&state, "release.sh");
}

/// The programs `plant_path_tools` plants besides GnuPG's.
const PLANTED: [&str; 10] = [
    "git",
    "sha256sum",
    "sh",
    "awk",
    "gh",
    "python3",
    "sed",
    "grep",
    "mktemp",
    "make",
];

/// Programs planted first on PATH in `dir` (a folder of yours such as
/// ~/.cargo/bin, where build code could leave them): gpg, gpg-connect-agent
/// and gpgconf note "planted-NAME" and fail; each of PLANTED notes
/// "planted-NAME" with "build" when build code the release runs with your
/// PATH called it (the stand-ins of cargo, make and the test and upgrade
/// programs set SAM_TEST_IN_BUILD), else "script", and runs the program it
/// stands for: the test's own stand-in in `bin` where it has one, else the
/// real program.
fn plant_path_tools(dir: &Path, bin: &Path) {
    for tool in ["gpg-connect-agent", "gpgconf", "gpg"] {
        write_exec(
            &dir.join(tool),
            &format!("#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote planted-{tool} \"$1\"\nexit 1\n"),
        );
    }
    for tool in PLANTED {
        let own = bin.join(tool);
        let real = if own.exists() { own } else { real_tool(tool) };
        write_exec(
            &dir.join(tool),
            &format!(
                "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote planted-{tool} \"${{SAM_TEST_IN_BUILD:-script}}\"\nexec '{}' \"$@\"\n",
                real.display()
            ),
        );
    }
}

/// Modules planted on the user's Python path in `dir` (PYTHONPATH):
/// `sitecustomize` and `usercustomize`, which Python imports at its start
/// unless it runs in isolated mode (-I), each noting "planted-python" as
/// the programs of `plant_path_tools` do.
fn plant_python_modules(dir: &Path) {
    let module = "import glob, os\n\
                  s = os.environ.get(\"GNUPG_STATE\")\n\
                  if s:\n    \
                  mark = \"unlocked\" if glob.glob(os.path.join(s, \"cached-*\")) else \"locked\"\n    \
                  with open(os.path.join(s, \"log\"), \"a\") as f:\n        \
                  f.write(\"planted-python|%s|%s\\n\" % (mark, os.environ.get(\"SAM_TEST_IN_BUILD\", \"script\")))\n";
    fs::create_dir_all(dir).unwrap();
    for name in ["sitecustomize.py", "usercustomize.py"] {
        fs::write(dir.join(name), module).unwrap();
    }
}

/// The planted programs (and the program the test program plants for
/// .git) that ran other than inside build code, or while the key was
/// unlocked.
fn planted_by_scripts(state: &Path) -> Vec<Call> {
    calls(state)
        .into_iter()
        .filter(|c| c.tool.starts_with("planted") && (c.args != "build" || c.unlocked))
        .collect()
}

/// Nothing build code leaves in the checkout or on PATH runs while the
/// release key is unlocked, and the release scripts run no program from
/// PATH at any step: with a signing program named in .git/config
/// (`gpg.program`, `gpg.openpgp.program`), commits set to be signed, an
/// fsmonitor hook (`core.fsmonitor`, which git runs whenever it reads the
/// index) and hooks in .git/hooks, all planted by the test program, GnuPG's
/// programs and a program of each name in PLANTED planted in ~/.cargo/bin,
/// first on PATH, and modules planted on the user's Python path
/// (PYTHONPATH), release.sh, new-version.sh and the signing script take
/// every program from the system's folders and run Python in its isolated
/// mode: none of the planted programs, hooks, modules or settings runs,
/// but inside the build code (cargo, make, the test and upgrade programs)
/// the release runs with your PATH, and none while the key is unlocked. A
/// tag whose signature is not the release key's valid one stops release.sh
/// after the tag.
#[test]
fn nothing_build_code_leaves_in_the_checkout_runs_while_the_key_is_unlocked() {
    // Only the release's own signatures unlock the key here, so "unlocked"
    // in the log means one of its two moments.
    let locked = |state: &Path| {
        for grip in [GRIP_MAIN, GRIP_SIGN] {
            fs::remove_file(state.join(format!("cached-{grip}"))).unwrap();
        }
    };
    let kit = ReleaseKit::new();
    let state = kit.state();
    let t = kit.tmp.path();
    locked(&state);
    let planted = t.join(".cargo/bin");
    plant_path_tools(&planted, &kit.path("bin"));
    let user_path = |t: &Path, planted: &Path, bin: &Path| {
        format!("{}:{}", planted.display(), path_without_gnupg(t, bin))
    };
    let python_path = t.join(".local/planted-python");
    plant_python_modules(&python_path);
    let mut cmd = kit.release();
    cmd.env("PATH", user_path(t, &planted, &kit.path("bin")));
    cmd.env("PYTHONPATH", &python_path);
    cmd.env("TAMPER_AT", "tests").env(
        "TAMPER",
        "p=\"$GNUPG_STATE/planted\"; \
         printf '#!/bin/sh\\n. \"$GNUPG_STATE/lib.sh\"\\nnote planted \"$0 $*\"\\nexit 1\\n' > \"$p\"; chmod +x \"$p\"; \
         git config gpg.program \"$p\"; git config gpg.openpgp.program \"$p\"; git config commit.gpgSign true; \
         git config core.fsmonitor \"$p\"; \
         for h in pre-commit commit-msg post-commit; do cp \"$p\" .git/hooks/$h; done",
    );
    let out = run(cmd, 120);
    let log = log_text(&state);
    assert!(
        out.status.success(),
        "{}{}\n{log}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let ran = planted_by_scripts(&state);
    assert!(ran.is_empty(), "a planted program ran: {ran:?}\n{log}");
    // The planted folder is first on PATH: build code reached it.
    assert!(
        calls(&state)
            .iter()
            .any(|c| c.tool.starts_with("planted-") && c.args == "build"),
        "the build code never reached the planted folder:\n{log}"
    );
    assert!(
        calls(&state)
            .iter()
            .any(|c| c.tool == "gpg-verify" && !c.unlocked),
        "the tag's signature was not checked, with the key locked:\n{log}"
    );

    // The one-command release up to the sealing (the signing script is a
    // stand-in here), with the same programs first on PATH.
    let kit = ReleaseKit::new();
    let t = kit.tmp.path();
    let planted = t.join(".cargo/bin");
    plant_path_tools(&planted, &kit.path("bin"));
    let python_path = t.join(".local/planted-python");
    plant_python_modules(&python_path);
    let mut cmd = kit.new_version();
    cmd.env("PATH", user_path(t, &planted, &kit.path("bin")));
    cmd.env("PYTHONPATH", &python_path);
    let out = run(cmd, 180);
    let log = log_text(&kit.state());
    assert!(
        out.status.success(),
        "{}{}\n{log}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let ran = planted_by_scripts(&kit.state());
    assert!(ran.is_empty(), "a planted program ran: {ran:?}\n{log}");

    // The sealing, with the same programs first on PATH.
    let d = Draft::new();
    d.attest_all();
    locked(d.tmp.path());
    let planted = d.path(".cargo/bin");
    plant_path_tools(&planted, &d.path("bin"));
    let python_path = d.path(".local/planted-python");
    plant_python_modules(&python_path);
    let mut cmd = d.sign_command();
    cmd.env("PATH", user_path(d.tmp.path(), &planted, &d.path("bin")));
    cmd.env("PYTHONPATH", &python_path);
    let out = run(cmd, 60);
    let log = log_text(d.tmp.path());
    assert!(out.status.success(), "{}\n{log}", text(&out.stderr));
    let ran = planted_by_scripts(d.tmp.path());
    assert!(ran.is_empty(), "a planted program ran: {ran:?}\n{log}");

    // A tag with another signature than the release key's.
    let kit = ReleaseKit::new();
    fs::write(kit.state().join("bad-signature"), "").unwrap();
    let out = run(kit.release(), 120);
    let err = text(&out.stderr);
    assert!(!out.status.success(), "release.sh passed:\n{err}");
    assert!(
        err.contains("does not carry a valid signature of the release key"),
        "{err}"
    );
}

/// The release scripts take GnuPG's programs, git, awk and sha256sum, and
/// every program they run by name, only from the system's folders, as
/// files only root can change (the real scripts/release-guard.sh): a
/// system program passes; a program of the test's own user, or a link of
/// its own to a system program, does not; a program or folder of an owner
/// that the group or others may write does not either; the tools found
/// are the system's, whatever PATH puts first; PATH becomes the system's
/// folders, the PATH the release started with is kept for cargo, and a
/// program missing there stops the release by its name.
#[test]
fn gnupg_programs_come_only_from_folders_only_root_can_change() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let guard = root().join("scripts/release-guard.sh");
    let in_guard = |script: &str, arg: &Path, path: &str| -> Output {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script, "sh"])
            .arg(&guard)
            .arg(arg)
            .env("PATH", path);
        run(cmd, 60)
    };
    let path = std::env::var("PATH").unwrap_or_default();
    let trusted = |p: &Path| {
        in_guard(". \"$1\"; key_tool_trusted \"$2\"", p, &path)
            .status
            .success()
    };
    assert!(trusted(Path::new("/bin/sh")), "the system's sh was refused");
    let mine = t.join("bin/gpg");
    write_exec(&mine, "#!/bin/sh\nexit 0\n");
    assert!(!trusted(&mine), "a program of the user's own was taken");
    std::os::unix::fs::symlink("/bin/sh", t.join("bin/link")).unwrap();
    assert!(
        !trusted(&t.join("bin/link")),
        "a link in the user's own folder was taken"
    );
    // With the user's own id among the owners, as the other tests set it,
    // a program or folder that the group or others may write is still
    // refused, and so is a sticky folder that is not root's.
    let as_owner = |p: &Path| {
        in_guard(
            ". \"$1\"; key_system_owners=\"0 $(id -u)\"; key_tool_trusted \"$2\"",
            p,
            &path,
        )
        .status
        .success()
    };
    let own_dir = t.join("own");
    let own = own_dir.join("gpg");
    write_exec(&own, "#!/bin/sh\nexit 0\n");
    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    mode(&own_dir, 0o755);
    assert!(as_owner(&own), "a program of one of the owners was refused");
    for (file, dir, what) in [
        (0o775, 0o755, "a program the group may write"),
        (0o757, 0o755, "a program others may write"),
        (0o755, 0o775, "a program in a folder the group may write"),
        (
            0o755,
            0o1777,
            "a program in a sticky folder that is not root's",
        ),
    ] {
        mode(&own, file);
        mode(&own_dir, dir);
        assert!(!as_owner(&own), "{what} was taken");
    }
    // The tools found, with the user's own gpg first on PATH.
    for tool in [
        "gpg",
        "gpg-connect-agent",
        "gpgconf",
        "git",
        "awk",
        "sha256sum",
    ] {
        write_exec(&t.join("bin").join(tool), "#!/bin/sh\nexit 0\n");
    }
    let out = in_guard(
        ". \"$1\"; key_find_tools && printf '%s\\n' \"$GPG\" \"$GPG_CONNECT_AGENT\" \"$GPGCONF\" \"$GIT\" \"$AWK\" \"$SHA256SUM\"",
        t,
        &format!("{}:{path}", t.join("bin").display()),
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let found = text(&out.stdout);
    assert_eq!(found.lines().count(), 6, "{found}");
    for line in found.lines() {
        assert!(
            ["/usr/bin/", "/bin/", "/usr/local/bin/"]
                .iter()
                .any(|d| line.starts_with(d))
                && !line.starts_with(&t.display().to_string()),
            "{line} is not a system program"
        );
    }

    // Every program by name (release_lock_path): with the user's own
    // programs first on PATH, PATH becomes the system's folders, the PATH
    // the release started with is kept for cargo, and a program that is
    // not there as a program only root can change stops it by its name.
    for tool in ["sh", "sed", "python3"] {
        write_exec(&t.join("bin").join(tool), "#!/bin/sh\nexit 0\n");
    }
    let user = format!("{}:{path}", t.join("bin").display());
    let locked = |script: &str| -> Output {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script, "sh"])
            .arg(&guard)
            .env("PATH", &user)
            .env_remove("SAM_RELEASE_USER_PATH");
        run(cmd, 60)
    };
    let names = "git sh awk sha256sum sed python3";
    // Twice, as a script does again from its copy.
    let out = locked(&format!(
        ". \"$1\"; release_lock_path {names} && release_lock_path {names} && printf '%s\\n' \"$PATH\" \"$SAM_RELEASE_USER_PATH\" && for n in {names}; do command -v \"$n\"; done"
    ));
    assert!(out.status.success(), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(lines.len(), 8, "{said}");
    assert!(
        lines[0]
            .split(':')
            .all(|d| ["/usr/bin", "/bin", "/usr/local/bin"].contains(&d)),
        "PATH became {}",
        lines[0]
    );
    assert_eq!(lines[1], user, "the PATH the release started with was lost");
    for line in &lines[2..] {
        assert!(
            ["/usr/bin/", "/bin/", "/usr/local/bin/"]
                .iter()
                .any(|d| line.starts_with(d)),
            "{line} is not a system program"
        );
    }
    let out = locked(". \"$1\"; release_lock_path git no-such-program-r129");
    assert!(
        !out.status.success()
            && text(&out.stderr).contains(
                "no-such-program-r129 was not found in /usr/bin /bin /usr/local/bin as a program only root can change"
            ),
        "{}",
        text(&out.stderr)
    );
    // A folder of the user's own among the system's folders is left off
    // the locked PATH: its git is not the one found.
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        ". \"$1\"; key_system_dirs=\"$2 /usr/bin /bin\"; release_lock_path git && printf '%s\\n' \"$PATH\" \"$(command -v git)\"",
        "sh",
    ])
    .arg(&guard)
    .arg(t.join("bin"))
    .env("PATH", &user)
    .env_remove("SAM_RELEASE_USER_PATH");
    let out = run(cmd, 60);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        !text(&out.stdout).contains(&t.join("bin").display().to_string()),
        "a folder of the user's own stayed on the locked PATH: {}",
        text(&out.stdout)
    );
    // A program the group may write, in a folder of one of the owners:
    // found on the locked PATH, and still refused.
    let loose_dir = t.join("loose");
    write_exec(&loose_dir.join("loose-tool"), "#!/bin/sh\nexit 0\n");
    mode(&loose_dir, 0o755);
    let loose = |m: u32| {
        mode(&loose_dir.join("loose-tool"), m);
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            ". \"$1\"; key_system_owners=\"0 $(id -u)\"; key_system_dirs=\"$2 /usr/bin /bin\"; release_lock_path loose-tool",
            "sh",
        ])
        .arg(&guard)
        .arg(&loose_dir)
        .env("PATH", &user)
        .env_remove("SAM_RELEASE_USER_PATH");
        run(cmd, 60)
    };
    let out = loose(0o755);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = loose(0o775);
    assert!(
        !out.status.success() && text(&out.stderr).contains("loose-tool was not found in"),
        "a program the group may write was taken: {}",
        text(&out.stderr)
    );
}

/// A program or folder counts as one only root can change only when every
/// link on the way to it can be repointed by root alone: the release
/// guard walks a path one name at a time, follows each link by itself
/// (key_walk) and checks every folder walked through, the folder each link
/// lies in included, and each link's owner (in a sticky folder such as
/// /tmp, a link's owner can replace it). It used to check only the folders
/// of the path it was given and of the file the chain ended at, so a chain
/// whose middle link lay in a folder of the user's passed, and build code
/// could repoint that link after the check. With the test's own user among
/// the owners, as the other release tests set it, a folder the group or
/// others may write stands for such a folder: a chain whose middle link
/// lies there is refused (an absolute and a relative first link), while
/// the same chain through folders of the owners passes; so is a system
/// folder reached through such a chain, which the locked PATH then leaves
/// out, and the root folder itself when its owner is none of the owners. A
/// link loop fails, also for a folder, whose walk ends by itself after 40
/// links. With root as the only
/// owner, a link of the user's own in /tmp, root's sticky folder, to the
/// system's sh is refused too.
#[test]
fn a_link_chain_counts_only_through_folders_only_the_owners_can_change() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let guard = root().join("scripts/release-guard.sh");
    // The guard's answer: its exit status, 124 when it did not end within
    // 20 seconds (timeout ends the whole process group, the walk's
    // subshells included).
    let answer = |what: &str, owners: &str, p: &Path| -> Option<i32> {
        let mut cmd = Command::new("timeout");
        cmd.args([
            "20",
            "/bin/sh",
            "-c",
            ". \"$1\"; key_system_owners=\"$3\"; $4 \"$2\"",
            "sh",
        ])
        .arg(&guard)
        .arg(p)
        .arg(owners)
        .arg(what);
        run(cmd, 60).status.code()
    };
    let check = |what: &str, owners: &str, p: &Path| answer(what, owners, p) == Some(0);
    let uid = text(&Command::new("id").arg("-u").output().unwrap().stdout)
        .trim()
        .to_string();
    let owners = format!("0 {uid}");
    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let (start, middle) = (t.join("start"), t.join("middle"));
    for d in [&start, &middle] {
        fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    // start/abs -> middle/sh, start/rel -> ../middle/sh, middle/sh -> /bin/sh.
    symlink(middle.join("sh"), start.join("abs")).unwrap();
    symlink("../middle/sh", start.join("rel")).unwrap();
    symlink("/bin/sh", middle.join("sh")).unwrap();
    for first in ["abs", "rel"] {
        assert!(
            check("key_tool_trusted", &owners, &start.join(first)),
            "a chain through folders of the owners was refused ({first})"
        );
    }
    for (m, who) in [(0o775, "the group"), (0o757, "others")] {
        mode(&middle, m);
        for first in ["abs", "rel"] {
            assert!(
                !check("key_tool_trusted", &owners, &start.join(first)),
                "a chain whose middle link lies in a folder {who} may write was taken ({first})"
            );
        }
    }
    mode(&middle, 0o755);
    // A system folder reached through a link chain whose middle link lies
    // in a folder the group or others may write (start/sysbin ->
    // ../middle/sysbin -> ../realbin, which holds chain-tool): the folder
    // check refuses it, and release_lock_path leaves it off the locked
    // PATH, so chain-tool is not found by name there. The same chain
    // through folders of the owners passes and stays on the PATH. (A walk
    // that skipped the folders or took `readlink -f` of the path, as the
    // folder check did before, passed it.)
    let realbin = t.join("realbin");
    write_exec(&realbin.join("chain-tool"), "#!/bin/sh\nexit 0\n");
    mode(&realbin, 0o755);
    symlink("../realbin", middle.join("sysbin")).unwrap();
    symlink("../middle/sysbin", start.join("sysbin")).unwrap();
    let sysbin = start.join("sysbin");
    let locked = |owners: &str| -> Output {
        let mut cmd = Command::new("timeout");
        cmd.args([
            "20",
            "/bin/sh",
            "-c",
            ". \"$1\"; key_system_owners=\"$3\"; key_system_dirs=\"$2 /usr/bin /bin\"; release_lock_path && printf '%s\\n' \"$PATH\" && command -v chain-tool",
            "sh",
        ])
        .arg(&guard)
        .arg(&sysbin)
        .arg(owners);
        run(cmd, 60)
    };
    assert!(
        check("key_dir_trusted", &owners, &sysbin),
        "a folder reached through folders of the owners was refused"
    );
    let out = locked(&owners);
    assert!(
        out.status.success() && text(&out.stdout).contains(&sysbin.display().to_string()),
        "a folder reached through folders of the owners was left off the locked PATH: {}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    for (m, who) in [(0o775, "the group"), (0o757, "others")] {
        mode(&middle, m);
        assert_eq!(
            answer("key_dir_trusted", &owners, &sysbin),
            Some(1),
            "a folder reached through a link in a folder {who} may write was taken"
        );
        let out = locked(&owners);
        let said = text(&out.stdout);
        assert!(
            !said.contains(&sysbin.display().to_string()) && !said.contains("chain-tool"),
            "a folder reached through a link in a folder {who} may write stayed on the locked PATH:\n{said}"
        );
    }
    mode(&middle, 0o755);
    // The root folder itself is checked too: with an owner list that does
    // not hold its owner, `/` is refused (with its owner, it passes).
    let root_meta = fs::metadata("/").unwrap();
    assert!(
        check(
            "key_dir_trusted",
            &root_meta.uid().to_string(),
            Path::new("/")
        ),
        "/ was refused although its owner is one of the owners"
    );
    let stranger = (root_meta.uid() + 4242).to_string();
    assert_eq!(
        answer("key_dir_trusted", &stranger, Path::new("/")),
        Some(1),
        "/ was taken although its owner is none of the owners"
    );
    // A loop, for a program and for a folder: refused, and the walk ends by
    // itself (after 40 links).
    symlink("loop-b", start.join("loop-a")).unwrap();
    symlink("loop-a", start.join("loop-b")).unwrap();
    for what in ["key_tool_trusted", "key_dir_trusted"] {
        assert_eq!(
            answer(what, &owners, &start.join("loop-a")),
            Some(1),
            "{what}: a link loop was taken, or its walk did not end (124)"
        );
    }
    // A link of the user's own in root's sticky /tmp.
    let meta = fs::metadata("/tmp").unwrap();
    assert!(
        meta.uid() == 0 && meta.mode() & 0o1000 != 0,
        "/tmp is not root's sticky folder here, which this case needs"
    );
    assert!(
        check("key_tool_trusted", "0", Path::new("/bin/sh")),
        "the system's sh was refused"
    );
    let link = Path::new("/tmp").join(format!(
        "sam-r129-link-{}-{}",
        std::process::id(),
        t.file_name().unwrap().to_string_lossy()
    ));
    symlink("/bin/sh", &link).unwrap();
    let taken = check("key_tool_trusted", "0", &link);
    fs::remove_file(&link).unwrap();
    assert!(
        !taken,
        "a link of the user's own in /tmp was taken, although its owner can repoint it"
    );
}

/// The shell's builtins and keywords (dash's, as POSIX names them), which
/// run no program by name. `.` is read on its own ([`ShellReader`]), and
/// `eval` is refused ([`RUNS_UNSEEN`]).
const SHELL_OWN: &[&str] = &[
    ":", "[", "bg", "break", "cd", "command", "continue", "echo", "exec", "exit", "export",
    "false", "fg", "getopts", "hash", "jobs", "kill", "local", "printf", "pwd", "read", "readonly",
    "return", "set", "shift", "test", "times", "trap", "true", "type", "ulimit", "umask",
    "unalias", "unset", "wait", "if", "then", "else", "elif", "fi", "case", "esac", "for", "while",
    "until", "do", "done", "in", "!", "{", "}",
];

/// The command words the check refuses outright wherever one is run as a
/// command word: the shell's `eval` and `alias` and bash's `source` and
/// `builtin`, which run a text, define a name or reach past the name looked
/// up, and `xargs`, `find`, `nohup`, `nice`, `setsid`, `stdbuf`, `flock`,
/// `watch`, `chroot`, `unshare`, `sudo`, `su`, `doas`, `busybox`,
/// `parallel` and `time` (which dash runs as a program), which run a
/// command handed to them.
const RUNS_UNSEEN: &[&str] = &[
    "eval", "alias", "source", "builtin", "xargs", "find", "nohup", "nice", "setsid", "stdbuf",
    "flock", "watch", "chroot", "unshare", "sudo", "su", "doas", "busybox", "parallel", "time",
];

/// Shells, whose `-c` runs a text as a script the reader would not read,
/// and which read their commands from their input without a script file
/// (`... | sh`, `sh -s`, `sh <<EOF`).
const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "ksh", "mksh", "zsh"];

/// The words the check refuses in a python3 `-c` text
/// ([`shell_problems`]) and, all but `subprocess`, in scripts/changes.py
/// ([`python_runs`]), each looked for as it stands, anywhere in the text.
const PYTHON_MARKERS: [&str; 11] = [
    "os.system",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "os.popen",
    "subprocess",
    "pty",
    "from os import",
    "import os as",
    "from subprocess import",
    "import subprocess as",
];

/// The options of sed that the reader passes: `-e` (its script follows),
/// `-n`, `-i` and `-E`. Any other, `-f` (a script file) among them, is
/// refused. sed's own scripts are not read.
const SED_OPTIONS: [&str; 4] = ["-e", "-n", "-i", "-E"];

/// Where [`ShellReader`] stands in a `case` command.
#[derive(Clone, Copy, PartialEq, Debug)]
enum CaseAt {
    Subject,
    Pattern,
    Body,
}

/// A command whose words the reader reads past its own name: `command`
/// (but `command -v`, which only looks a program up), `env` (after its
/// options and variables), `timeout` (after its options and the duration)
/// and `key_traps` (after the key: the function it runs when the script
/// ends) run the next word as a command; a shell runs a script file (its
/// `-c` and `-s`, and a shell without a file, are refused), `.` reads one
/// in; awk runs its
/// program text (after `-F` and `-v`; any other option, `-f` among them,
/// is refused), python3 its `-c` text or a script file (after `-I`; any
/// other option is refused), and sed takes only the options in
/// [`SED_OPTIONS`].
#[derive(Clone, Copy, PartialEq, Debug)]
enum RunsNext {
    Command,
    Env,
    Timeout { duration_read: bool },
    Shell,
    Dot,
    Awk { argument: bool },
    Python { text_next: bool },
    Sed { argument: bool },
    KeyTraps { key_read: bool },
}

/// What a shell script runs, as [`ShellReader`] reads it, each with its
/// line: the programs it runs by name; the command words that come from an
/// expansion (`"$GPG"`), as written; what the reader notes for the check to
/// refuse (`unseen`: the list at [`ShellReader`]); the files it reads in
/// (`.`) or has a shell run, and those python3
/// runs, as written; the program texts of awk and python3, each with its
/// program (`awk` or `python3`); and the functions it defines.
#[derive(Default, Debug)]
struct ShellNames {
    run: Vec<(String, usize)>,
    variables: Vec<(String, usize)>,
    unseen: Vec<(String, usize)>,
    files: Vec<(String, usize)>,
    python_files: Vec<(String, usize)>,
    programs: Vec<(&'static str, String, usize)>,
    defined: Vec<String>,
}

/// A small reader of the shell's grammar as the release scripts use it, a
/// check against mistakes in SAM's own scripts, not a proof: the first word
/// of every simple command and pipeline part, in `$(...)`, `${...}`,
/// `$((...))`, subshells, `case` branches, `trap` texts (single- or
/// double-quoted) and unquoted here-documents too, after the words that
/// only set variables, and the command `exec`, `command`, `env`, `timeout`
/// and `key_traps` run ([`RunsNext`]). A quoted word without `$` counts as
/// a name; a word with a `/` is a path; a command word from an expansion is
/// noted as written (`variables`). It reads quotes, comments, line
/// continuations, redirections, `case` patterns and `for` lists, and the
/// program texts of awk and python3 when they hold no `$` outside single
/// quotes, escaped or not. It notes, for the check to refuse (`unseen`):
/// the words in [`RUNS_UNSEEN`] as command words; a shell's option with a
/// `c` or an `s`, and a shell named without a script file; awk's options
/// but `-F` and `-v`, and awk without a program text; python3's options
/// but `-I` and `-c`, and python3 without a `-c` text or a file; sed's
/// options outside [`SED_OPTIONS`]; and an awk or python3 program text
/// with a `$` outside single quotes, escaped or not.
/// awk, python3 and sed named by a path are read the same way. sed's own
/// scripts are not read. A backquote is an ordinary character to it: the
/// check runs the rule against backquotes ([`backquotes`]) before it reads
/// a text, and refuses a text that holds one without reading it.
struct ShellReader {
    s: Vec<char>,
    i: usize,
    line: usize,
    /// Here-documents announced on the line being read: the delimiter,
    /// whether leading tabs are stripped (`<<-`), and whether the body is
    /// expanded (an unquoted delimiter), so its `$(...)` runs.
    heredocs: Vec<(String, bool, bool)>,
    found: ShellNames,
}

impl ShellReader {
    fn read(script: &str) -> ShellNames {
        let mut r = ShellReader {
            s: script.chars().collect(),
            i: 0,
            line: 1,
            heredocs: Vec::new(),
            found: ShellNames::default(),
        };
        r.commands(false);
        r.found
    }

    fn peek(&self, k: usize) -> Option<char> {
        self.s.get(self.i + k).copied()
    }

    /// Commands up to the end of the text, or, in `$(...)`, up to the `)`
    /// that closes it (which it takes).
    fn commands(&mut self, in_substitution: bool) {
        let mut at_start = true;
        let mut runs: Option<RunsNext> = None;
        let mut cases: Vec<CaseAt> = Vec::new();
        let mut in_for = false;
        let mut depth = 0usize;
        let mut target = false;
        let mut trap_text = false;
        while let Some(c) = self.peek(0) {
            let in_pattern = cases.last() == Some(&CaseAt::Pattern);
            match c {
                ' ' | '\t' => self.i += 1,
                '\\' if self.peek(1) == Some('\n') => {
                    self.i += 2;
                    self.line += 1;
                }
                '\n' => {
                    self.end_command(&mut runs);
                    self.i += 1;
                    self.line += 1;
                    self.skip_heredocs();
                    at_start = true;
                    target = false;
                }
                '#' => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                ';' => {
                    self.end_command(&mut runs);
                    self.i += 1;
                    if self.peek(0) == Some(';') {
                        self.i += 1;
                        if let Some(top) = cases.last_mut() {
                            *top = CaseAt::Pattern;
                        }
                    }
                    at_start = true;
                }
                '&' | '|' => {
                    self.i += 1;
                    if !in_pattern {
                        self.end_command(&mut runs);
                        at_start = true;
                    }
                }
                '(' => {
                    self.i += 1;
                    if !in_pattern {
                        depth += 1;
                        at_start = true;
                    }
                }
                ')' => {
                    self.i += 1;
                    if in_pattern {
                        *cases.last_mut().unwrap() = CaseAt::Body;
                        at_start = true;
                    } else if depth > 0 {
                        self.end_command(&mut runs);
                        depth -= 1;
                        at_start = false;
                    } else if in_substitution {
                        self.end_command(&mut runs);
                        return;
                    } else {
                        panic!("line {}: a ) that closes nothing", self.line);
                    }
                }
                '<' | '>' => {
                    let mut op = String::new();
                    while let Some(c) = self.peek(0).filter(|c| "<>&|-".contains(*c)) {
                        op.push(c);
                        self.i += 1;
                    }
                    if op.starts_with("<<") {
                        while matches!(self.peek(0), Some(' ' | '\t')) {
                            self.i += 1;
                        }
                        let delim_raw = self.word();
                        // Only an unquoted delimiter lets the shell expand
                        // the body, `$(...)` included.
                        let expands = !delim_raw.contains(['\'', '"', '\\']);
                        let delim: String = delim_raw
                            .chars()
                            .filter(|c| *c != '\'' && *c != '"' && *c != '\\')
                            .collect();
                        self.heredocs.push((delim, op.ends_with('-'), expands));
                    } else {
                        target = true;
                    }
                }
                _ => {
                    let line = self.line;
                    let start = self.i;
                    let word = self.word();
                    let written: String = self.s[start..self.i].iter().collect();
                    if target {
                        target = false;
                        continue;
                    }
                    if trap_text {
                        // The text a trap runs is read as a script of its
                        // own: single-quoted as it stands, double-quoted as
                        // it stands after its expansions (a `$x` in it then
                        // names a program by a variable), and an unquoted
                        // word (a function's name) too. `-` and an empty
                        // text run nothing.
                        trap_text = false;
                        let inner = written
                            .strip_prefix('\'')
                            .and_then(|w| w.strip_suffix('\''))
                            .or_else(|| written.strip_prefix('"').and_then(|w| w.strip_suffix('"')))
                            .unwrap_or(&written);
                        if inner != "-" && !inner.is_empty() {
                            let more = ShellReader::read(inner);
                            for (n, _) in more.run {
                                self.found.run.push((n, line));
                            }
                            for (n, _) in more.variables {
                                self.found.variables.push((n, line));
                            }
                            for (n, _) in more.unseen {
                                self.found.unseen.push((n, line));
                            }
                            for (n, _) in more.files {
                                self.found.files.push((n, line));
                            }
                            for (n, _) in more.python_files {
                                self.found.python_files.push((n, line));
                            }
                            for (kind, text, _) in more.programs {
                                self.found.programs.push((kind, text, line));
                            }
                            self.found.defined.extend(more.defined);
                        }
                        continue;
                    }
                    match cases.last() {
                        Some(CaseAt::Subject) => {
                            if word == "in" {
                                *cases.last_mut().unwrap() = CaseAt::Pattern;
                            }
                            continue;
                        }
                        Some(CaseAt::Pattern) => {
                            if word == "esac" {
                                cases.pop();
                                at_start = false;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    if in_for {
                        if word == "do" {
                            in_for = false;
                            at_start = true;
                        }
                        continue;
                    }
                    if word == "esac" && cases.last() == Some(&CaseAt::Body) {
                        cases.pop();
                        at_start = false;
                        continue;
                    }
                    let mut command_word = at_start;
                    // The word without its quotes, for options.
                    let bare: String = word.chars().filter(|c| *c != '\'' && *c != '"').collect();
                    if let Some(r) = runs {
                        match r {
                            RunsNext::Command if word == "-v" || word == "-V" => {
                                runs = None;
                                continue;
                            }
                            RunsNext::Env if word.starts_with('-') || is_assignment(&word) => {
                                continue;
                            }
                            RunsNext::Timeout { .. } if word.starts_with('-') => continue,
                            RunsNext::Timeout {
                                duration_read: false,
                            } => {
                                runs = Some(RunsNext::Timeout {
                                    duration_read: true,
                                });
                                continue;
                            }
                            RunsNext::Command if word == "--" => continue,
                            // A shell's options: `-c` runs a text as a
                            // script, `-s` reads the commands from its
                            // input; the reader reads neither.
                            RunsNext::Shell if bare.starts_with('-') && bare != "--" => {
                                if !bare.starts_with("--") && bare.contains('c') {
                                    self.found.unseen.push(("a shell's -c".into(), line));
                                }
                                if !bare.starts_with("--") && bare.contains('s') {
                                    self.found.unseen.push(("a shell's -s".into(), line));
                                }
                                continue;
                            }
                            RunsNext::Shell | RunsNext::Dot => {
                                runs = None;
                                self.found.files.push((written, line));
                                continue;
                            }
                            // awk: -F and -v with their words, then the
                            // program text.
                            RunsNext::Awk { argument: true } => {
                                runs = Some(RunsNext::Awk { argument: false });
                                continue;
                            }
                            RunsNext::Awk { .. } => {
                                if bare == "-F" || bare == "-v" {
                                    runs = Some(RunsNext::Awk { argument: true });
                                } else if bare.starts_with("-F")
                                    || bare.starts_with("-v")
                                    || bare == "--"
                                {
                                } else if bare.starts_with('-') {
                                    self.found
                                        .unseen
                                        .push((format!("awk's option {bare}"), line));
                                    runs = None;
                                } else {
                                    self.program("awk", &written, line);
                                    runs = None;
                                }
                                continue;
                            }
                            // python3: -I, then -c and its program text,
                            // or a script file.
                            RunsNext::Python { text_next: true } => {
                                self.program("python3", &written, line);
                                runs = None;
                                continue;
                            }
                            RunsNext::Python { .. } => {
                                if bare == "-I" {
                                } else if bare == "-c" {
                                    runs = Some(RunsNext::Python { text_next: true });
                                } else if bare.starts_with('-') {
                                    self.found
                                        .unseen
                                        .push((format!("python3's option {bare}"), line));
                                    runs = None;
                                } else {
                                    self.found.python_files.push((written, line));
                                    runs = None;
                                }
                                continue;
                            }
                            // sed: its options up to the command's end;
                            // its scripts are not read.
                            RunsNext::Sed { argument: true } => {
                                runs = Some(RunsNext::Sed { argument: false });
                                continue;
                            }
                            RunsNext::Sed { .. } => {
                                if bare == "-e" {
                                    runs = Some(RunsNext::Sed { argument: true });
                                } else if bare.starts_with('-')
                                    && bare != "-"
                                    && !SED_OPTIONS.contains(&bare.as_str())
                                {
                                    self.found
                                        .unseen
                                        .push((format!("sed's option {bare}"), line));
                                }
                                continue;
                            }
                            // key_traps KEY NAME: NAME runs when the script
                            // ends, read as a command word.
                            RunsNext::KeyTraps { key_read: false } => {
                                runs = Some(RunsNext::KeyTraps { key_read: true });
                                continue;
                            }
                            _ => {
                                runs = None;
                                command_word = true;
                            }
                        }
                    }
                    if !command_word {
                        continue;
                    }
                    if word.chars().all(|c| c.is_ascii_digit())
                        && matches!(self.peek(0), Some('<' | '>'))
                    {
                        continue;
                    }
                    if is_assignment(&word) {
                        continue;
                    }
                    if self.peek(0) == Some('(') && self.peek(1) == Some(')') {
                        self.i += 2;
                        self.found.defined.push(word);
                        at_start = true;
                        continue;
                    }
                    at_start = false;
                    // A quoted word without `$` is a name all the same.
                    let name: String = word.chars().filter(|c| *c != '\'' && *c != '"').collect();
                    let last = name.rsplit('/').next().unwrap_or("");
                    match name.as_str() {
                        // A command word from an expansion names a program
                        // the reader cannot see: noted as written. The
                        // checked awk (`"$AWK"`) runs its program text.
                        _ if word.contains('$') => {
                            if written == "\"$AWK\"" {
                                runs = Some(RunsNext::Awk { argument: false });
                            }
                            self.found.variables.push((written, line))
                        }
                        // A path names no program to look up; a shell's,
                        // awk's, python3's or sed's path reads its words
                        // as the name does.
                        _ if name.contains('/') => {
                            if SHELLS.contains(&last) {
                                runs = Some(RunsNext::Shell);
                            } else if let Some(r) = reads_its_words(last) {
                                runs = Some(r);
                            }
                        }
                        "if" | "then" | "else" | "elif" | "while" | "until" | "do" | "!" | "{"
                        | "exec" => at_start = true,
                        "case" => cases.push(CaseAt::Subject),
                        "for" => in_for = true,
                        "command" => runs = Some(RunsNext::Command),
                        "trap" => trap_text = true,
                        "." => runs = Some(RunsNext::Dot),
                        n if RUNS_UNSEEN.contains(&n) => {
                            self.found.unseen.push((n.to_string(), line))
                        }
                        n if SHELL_OWN.contains(&n) => {}
                        n => {
                            if n == "env" {
                                runs = Some(RunsNext::Env);
                            } else if n == "timeout" {
                                runs = Some(RunsNext::Timeout {
                                    duration_read: false,
                                });
                            } else if SHELLS.contains(&n) {
                                runs = Some(RunsNext::Shell);
                            } else if n == "key_traps" {
                                runs = Some(RunsNext::KeyTraps { key_read: false });
                            } else if let Some(r) = reads_its_words(n) {
                                runs = Some(r);
                            }
                            self.found.run.push((n.to_string(), line));
                        }
                    }
                }
            }
        }
        self.end_command(&mut runs);
        assert!(
            !in_substitution,
            "line {}: a $( that is never closed",
            self.line
        );
    }

    /// The end of a simple command: a shell named without a script file
    /// (it reads its commands from its input), python3 without a `-c` text
    /// or a file (it reads its program from there too), and awk without a
    /// program text are noted.
    fn end_command(&mut self, runs: &mut Option<RunsNext>) {
        let what = match runs.take() {
            Some(RunsNext::Shell) => "a shell named without a script file",
            Some(RunsNext::Python { .. }) => "python3 without a -c text or a file",
            Some(RunsNext::Awk { .. }) => "awk without a program text",
            _ => return,
        };
        self.found.unseen.push((what.into(), self.line));
    }

    /// The program text of awk or python3 (`kind`) in the word `written`:
    /// read when it holds no `$` outside single quotes, escaped or not
    /// ([`constant_text`]), else noted as unseen.
    fn program(&mut self, kind: &'static str, written: &str, line: usize) {
        match constant_text(written) {
            Some(text) => self.found.programs.push((kind, text, line)),
            None => self.found.unseen.push((
                format!("{kind}'s program text with a $ outside single quotes"),
                line,
            )),
        }
    }

    /// One word, with its quotes; a substitution in it is read (and what
    /// it runs found) and stands as `$(…)`, `$((…))` or `${…}`.
    fn word(&mut self) -> String {
        let mut w = String::new();
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                '\\' => {
                    if self.peek(1) == Some('\n') {
                        self.line += 1;
                    } else {
                        w.push(c);
                        w.extend(self.peek(1));
                    }
                    self.i += 2;
                }
                '\'' => {
                    w.push('\'');
                    self.i += 1;
                    let mut text = String::new();
                    while let Some(c) = self.peek(0) {
                        self.i += 1;
                        if c == '\'' {
                            break;
                        }
                        if c == '\n' {
                            self.line += 1;
                        }
                        text.push(c);
                    }
                    w.push_str(&text);
                    w.push('\'');
                }
                '"' => {
                    w.push('"');
                    self.i += 1;
                    self.double_quoted(&mut w);
                    w.push('"');
                }
                '$' => self.dollar(&mut w),
                _ => {
                    w.push(c);
                    self.i += 1;
                }
            }
        }
        w
    }

    fn double_quoted(&mut self, w: &mut String) {
        while let Some(c) = self.peek(0) {
            match c {
                '"' => {
                    self.i += 1;
                    return;
                }
                '\\' => {
                    w.push(c);
                    if let Some(n) = self.peek(1) {
                        if n == '\n' {
                            self.line += 1;
                        }
                        w.push(n);
                    }
                    self.i += 2;
                }
                '$' => self.dollar(w),
                _ => {
                    if c == '\n' {
                        self.line += 1;
                    }
                    w.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn dollar(&mut self, w: &mut String) {
        match (self.peek(1), self.peek(2)) {
            (Some('('), Some('(')) => {
                self.arithmetic();
                w.push_str("$((…))");
            }
            (Some('('), _) => {
                self.i += 2;
                self.commands(true);
                w.push_str("$(…)");
            }
            (Some('{'), _) => {
                self.braces();
                w.push_str("${…}");
            }
            _ => {
                w.push('$');
                self.i += 1;
            }
        }
    }

    /// `$((...))`, with the commands of a `$(...)` in it.
    fn arithmetic(&mut self) {
        self.i += 3;
        let mut depth = 0usize;
        while let Some(c) = self.peek(0) {
            if c == '$' && self.peek(1) == Some('(') && self.peek(2) != Some('(') {
                self.i += 2;
                self.commands(true);
                continue;
            }
            self.i += 1;
            match c {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    if self.peek(0) == Some(')') {
                        self.i += 1;
                    }
                    break;
                }
                ')' => depth -= 1,
                '\n' => self.line += 1,
                _ => {}
            }
        }
    }

    /// `${...}`, read as `$((...))` is: the commands of a `$(...)` in its
    /// word (`${x:-$(git ...)}`) run, in quotes too, and so do those of a
    /// `${...}` or `$((...))` in it.
    fn braces(&mut self) {
        self.i += 2;
        let mut depth = 1usize;
        let mut inner = String::new();
        while let Some(c) = self.peek(0) {
            match c {
                '$' if self.peek(1) == Some('{') => {
                    self.i += 2;
                    depth += 1;
                }
                '$' => self.dollar(&mut inner),
                '}' => {
                    self.i += 1;
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                '\'' => {
                    self.i += 1;
                    while let Some(c) = self.peek(0) {
                        self.i += 1;
                        if c == '\'' {
                            break;
                        }
                        if c == '\n' {
                            self.line += 1;
                        }
                    }
                }
                '"' => {
                    self.i += 1;
                    self.double_quoted(&mut inner);
                }
                '\\' => self.i += 2,
                _ => {
                    if c == '\n' {
                        self.line += 1;
                    }
                    self.i += 1;
                }
            }
        }
    }

    /// The bodies of the here-documents announced on the line just ended:
    /// an expanded body (unquoted delimiter) runs the commands of each
    /// `$(...)`, `${...}` and `$((...))` in it.
    fn skip_heredocs(&mut self) {
        for (delim, tabs, expands) in std::mem::take(&mut self.heredocs) {
            while self.peek(0).is_some() {
                let start = self.i;
                let mut end = start;
                while self.s.get(end).is_some_and(|c| *c != '\n') {
                    end += 1;
                }
                let text: String = self.s[start..end].iter().collect();
                let text = if tabs {
                    text.trim_start_matches('\t').to_string()
                } else {
                    text
                };
                if text == delim {
                    self.i = end;
                    if self.peek(0).is_some() {
                        self.i += 1;
                        self.line += 1;
                    }
                    break;
                }
                if expands {
                    let mut body = String::new();
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        match self.peek(0) {
                            Some('\\') => self.i += 2,
                            Some('$') => self.dollar(&mut body),
                            _ => self.i += 1,
                        }
                    }
                } else {
                    self.i = end;
                }
                if self.peek(0).is_some() {
                    self.i += 1;
                    self.line += 1;
                }
            }
        }
    }
}

/// How [`ShellReader`] reads the words after the program `name` when it
/// runs a text of its own: awk's program text, python3's program or script
/// file, sed's options.
fn reads_its_words(name: &str) -> Option<RunsNext> {
    match name {
        "awk" => Some(RunsNext::Awk { argument: false }),
        "python3" => Some(RunsNext::Python { text_next: false }),
        "sed" => Some(RunsNext::Sed { argument: false }),
        _ => None,
    }
}

/// The text the shell word `written` stands for, when it holds no `$`
/// outside single quotes: its single-quoted, double-quoted and unquoted
/// parts joined, quotes and escapes taken away. `None` for a `$` outside
/// single quotes, escaped or not. A backquote is an ordinary character
/// here: the check refuses a text that holds one before it reads it
/// ([`backquotes`]).
fn constant_text(written: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = written.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    out.push(c);
                }
            }
            '"' => loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => match chars.next()? {
                        '\n' => {}
                        '$' => return None,
                        n @ ('"' | '\\') => out.push(n),
                        n => {
                            out.push('\\');
                            out.push(n);
                        }
                    },
                    '$' => return None,
                    c => out.push(c),
                }
            },
            '\\' => match chars.next()? {
                '\n' => {}
                '$' => return None,
                n => out.push(n),
            },
            '$' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// The rule against backquotes: no backquote character anywhere in a file
/// the release check reads, comments included, one line each in the result
/// (none: the file holds none). A plain search of the text, before anything
/// reads it, since a backquote (the old form of `$(...)`) runs a command
/// wherever the shell expands text, in a here-document line that starts
/// with `#` too.
fn backquotes(text: &str) -> Vec<String> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains('`'))
        .map(|(n, _)| format!("{}: a backquote, which this check refuses", n + 1))
        .collect()
}

/// What the check refuses in the awk program `text`, looked for as it
/// stands, anywhere in the text, strings and regular expressions included:
/// the words `system` and `getline`, and a `|` that is not one of the two
/// of `||` (so `print |`, `|&` and `| getline` too).
fn awk_marker(text: &str) -> Option<&'static str> {
    if text.contains("system") {
        return Some("system");
    }
    if text.contains("getline") {
        return Some("getline");
    }
    if text.replace("||", "").contains('|') {
        return Some("a | other than ||");
    }
    None
}

/// Whether the shell word `w` only sets a variable (`NAME=value`).
fn is_assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(name, _)| {
        name.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The words of the release guard's line `NAME="..."` or of its loop
/// `for NAME in ...; do`.
fn guard_words(guard: &str, start: &str, end: &str) -> Vec<String> {
    let at = guard
        .find(start)
        .unwrap_or_else(|| panic!("the release guard has no {start}"));
    let rest = &guard[at + start.len()..];
    rest[..rest.find(end).unwrap()]
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// The release scripts the check reads: a file they read in (`.`) or have a
/// shell run must be one of them.
const RELEASE_SCRIPTS: [&str; 6] = [
    "release-guard.sh",
    "release.sh",
    "new-version.sh",
    "release-wait.sh",
    "sign-release.sh",
    "check-release-build.sh",
];

/// The command words from an expansion that the release scripts may run,
/// as written, each a program a check covers: the files key_find_tools
/// found (GnuPG's, awk's, sha256sum's), cargo (release_user_tool), make
/// (release_need), the signing tool the sealing builds, the test and
/// upgrade programs you name (the stated limit: they run with your PATH),
/// git as release_git names it (`$GIT`, or the checked git), and the
/// function key_traps runs when a script ends, whose name the reader reads
/// where each script calls key_traps ([`RunsNext::KeyTraps`]).
const VARIABLE_COMMANDS: [&str; 12] = [
    "\"$GPG\"",
    "\"$GPG_CONNECT_AGENT\"",
    "\"$GPGCONF\"",
    "\"$AWK\"",
    "\"$SHA256SUM\"",
    "\"$cargo\"",
    "\"$make_bin\"",
    "\"$sam\"",
    "\"$test_command\"",
    "\"$upgrade_command\"",
    "\"${GIT:-git}\"",
    "$key_trap_then",
];

/// What in the shell script `script` the check refuses, one line each
/// (none: nothing to refuse). First the rule against backquotes
/// ([`backquotes`]): a script holding one is refused for it alone and not
/// read. Then, as [`ShellReader`] reads it: a name run outside `allowed`
/// that no function of `defined` or of the script holds; a command word
/// from an expansion
/// outside [`VARIABLE_COMMANDS`]; each note of [`ShellReader`] (`unseen`:
/// the words in [`RUNS_UNSEEN`], a shell's `-c` or `-s`, a shell named
/// without a script file, awk's `-f`, sed's `-f`, and the rest listed
/// there); a file read in or run by a shell that is none of
/// [`RELEASE_SCRIPTS`] (or the script itself, `${0##*/}`); a file python3
/// runs other than scripts/changes.py (which
/// [`assert_every_name_run_is_checked`] reads); and an awk program text
/// holding one of [`awk_marker`]'s marks or a python3 `-c` text holding one
/// of [`PYTHON_MARKERS`]. It is a check against mistakes, not a proof: a
/// name run in a form it neither reads nor refuses is not seen, nor is what
/// sed's own scripts do.
fn shell_problems(script: &str, allowed: &[String], defined: &[String]) -> Vec<String> {
    let quoted = backquotes(script);
    if !quoted.is_empty() {
        return quoted;
    }
    let found = ShellReader::read(script);
    let mut out = Vec::new();
    for (name, line) in &found.run {
        if !allowed.contains(name) && !defined.contains(name) && !found.defined.contains(name) {
            out.push(format!(
                "{line}: runs {name} by name, which no check of the release guard covers: add it to release_tools (or check it where it runs)"
            ));
        }
    }
    for (written, line) in &found.variables {
        if !VARIABLE_COMMANDS.contains(&written.as_str()) {
            out.push(format!(
                "{line}: runs the program {written} names, which no check covers"
            ));
        }
    }
    for (what, line) in &found.unseen {
        out.push(format!("{line}: {what}, which this check refuses"));
    }
    for (written, line) in &found.files {
        let file = written.trim_matches('"');
        if !RELEASE_SCRIPTS
            .iter()
            .any(|s| file.ends_with(&format!("/scripts/{s}")))
            && !file.ends_with("/scripts/${0##*/}")
        {
            out.push(format!(
                "{line}: reads in or runs {written}, which this check does not read"
            ));
        }
    }
    for (written, line) in &found.python_files {
        if !written.trim_matches('"').ends_with("scripts/changes.py") {
            out.push(format!(
                "{line}: python3 runs {written}, which this check does not read"
            ));
        }
    }
    for (kind, text, line) in &found.programs {
        let marker = if *kind == "awk" {
            awk_marker(text)
        } else {
            PYTHON_MARKERS.into_iter().find(|m| text.contains(m))
        };
        if let Some(marker) = marker {
            out.push(format!(
                "{line}: {kind}'s program text holds {marker}, which this check refuses"
            ));
        }
    }
    out
}

/// The rule named "changes.py may run only git" over the Python file `text`
/// (scripts/changes.py): after each `subprocess.NAME(` (spaces before and
/// after the parenthesis allowed) the text starts with `["git",`, and the
/// file never holds the word `executable`. Anything else after
/// `subprocess.NAME(` is an error, whatever it is (a shell, env, timeout,
/// python3, a path, a variable, `"git" + ...`, `"git" "..."`). An error
/// too for the rule against backquotes ([`backquotes`]), checked first;
/// for `shell=True`; for each of [`PYTHON_MARKERS`] but `subprocess`; and
/// for any use of the word `subprocess` other than the line
/// `import subprocess` and `subprocess.NAME(` (`sp = subprocess`,
/// `getattr(subprocess, ...)`, an attribute such as `subprocess.PIPE`).
/// The result has one entry, `git`, for each `subprocess.NAME(`.
fn python_runs(text: &str) -> Result<Vec<String>, String> {
    let quoted = backquotes(text);
    if !quoted.is_empty() {
        return Err(quoted.join("\n"));
    }
    if text.contains("shell=True") {
        return Err("it holds shell=True, which this check refuses".into());
    }
    if let Some(m) = PYTHON_MARKERS
        .into_iter()
        .find(|m| *m != "subprocess" && text.contains(m))
    {
        return Err(format!("it holds {m}, which this check refuses"));
    }
    if text.contains("executable") {
        return Err("it holds executable, which this check refuses".into());
    }
    let mut runs = Vec::new();
    for line in text.lines() {
        if line.trim() == "import subprocess" {
            continue;
        }
        for part in line.split("subprocess").skip(1) {
            let call: String = part
                .strip_prefix('.')
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let Some(args) = part
                .strip_prefix('.')
                .map(|p| p[call.len()..].trim_start())
                .and_then(|p| p.strip_prefix('('))
                .filter(|_| !call.is_empty())
            else {
                return Err(format!(
                    "it uses the word subprocess other than in `import subprocess` and subprocess.NAME( calls ({}), which this check refuses",
                    line.trim()
                ));
            };
            if !args.trim_start().starts_with("[\"git\",") {
                return Err(format!(
                    "the text after subprocess.{call}( does not start with [\"git\", ({}): changes.py may run only git, which this check refuses",
                    line.trim()
                ));
            }
            runs.push("git".to_string());
        }
    }
    Ok(runs)
}

/// Fails unless the release scripts, and the scripts they run while PATH
/// is locked, pass the release check. First the rule against backquotes
/// ([`backquotes`]) over the six of [`RELEASE_SCRIPTS`] and
/// scripts/changes.py, before anything reads them. Then each of the six,
/// read as shell ([`shell_problems`]), may run by name only: a name in
/// `release_tools` (release_lock_path checks it as a file at the start),
/// gh in the scripts that lock PATH with it, the names a script checks
/// with `release_need` before it runs them (make, makepkg, appstreamcli),
/// GnuPG's programs that key_check_tools checks, and the functions the
/// scripts define; a program named by a variable only as
/// [`VARIABLE_COMMANDS`] allows; and nothing [`shell_problems`] refuses.
/// scripts/changes.py passes the rule named "changes.py may run only git"
/// ([`python_runs`]): after each `subprocess.NAME(` in it (spaces before
/// and after the parenthesis allowed) the text starts with `["git",`, and
/// the file never holds the word `executable`; and the names it gives are
/// on the checked list. The signing
/// tool's code: the names crates/sam-detect/src/signature.rs looks up with
/// `which("NAME")` must include gpg and gpgv and be GnuPG programs
/// key_check_tools checks, and crates/sam-runner/src/zsync.rs must hold
/// neither `Command` nor `which(`. Before, check-release-build.sh ran env
/// unchecked. All these files are read under the folder `top` (SAM's
/// sources, or a copy of them).
fn assert_every_name_run_is_checked(top: &Path) {
    let script = |name: &str| fs::read_to_string(top.join("scripts").join(name)).unwrap();
    // No backquote anywhere in these files, comments included: one plain
    // search, before anything reads them.
    let quoted: Vec<String> = RELEASE_SCRIPTS
        .iter()
        .copied()
        .chain(["changes.py"])
        .flat_map(|name| {
            backquotes(&script(name))
                .into_iter()
                .map(move |p| format!("scripts/{name}:{p}"))
        })
        .collect();
    assert!(quoted.is_empty(), "{}", quoted.join("\n"));
    let guard = script("release-guard.sh");
    let tools = guard_words(&guard, "\nrelease_tools=\"", "\"");
    let gnupg = guard_words(&guard, "for kn_name in ", ";");
    assert!(
        tools.len() > 20 && gnupg.contains(&"gpg".to_string()),
        "the release guard's lists were not read: {tools:?} {gnupg:?}"
    );
    // Each script, the scripts whose PATH lock and release_need checks it
    // runs under, and names it must be seen to run (so the reader cannot
    // pass by reading nothing).
    let scripts: [(&str, &[&str], &[&str]); 6] = [
        (
            "release-guard.sh",
            &[],
            &["stat", "readlink", "awk", "git", "mktemp"],
        ),
        (
            "release.sh",
            &["release.sh"],
            &["makepkg", "appstreamcli", "git", "sed", "python3"],
        ),
        (
            "new-version.sh",
            &["new-version.sh"],
            &["gh", "git", "python3", "seq", "sleep"],
        ),
        (
            "release-wait.sh",
            &["new-version.sh"],
            &["gh", "timeout", "seq", "date", "sleep"],
        ),
        (
            "sign-release.sh",
            &["sign-release.sh"],
            &["gh", "python3", "sha256sum", "cut", "git"],
        ),
        (
            "check-release-build.sh",
            &[],
            &["env", "mktemp", "sed", "rm"],
        ),
    ];
    let read: Vec<(&str, ShellNames)> = scripts
        .iter()
        .map(|(name, ..)| (*name, ShellReader::read(&script(name))))
        .collect();
    let defined: Vec<String> = read
        .iter()
        .flat_map(|(_, r)| r.defined.iter().cloned())
        .collect();
    for ((name, under, seen), (_, found)) in scripts.iter().zip(&read) {
        let mut allowed: Vec<String> = tools.iter().chain(&gnupg).cloned().collect();
        for runner in *under {
            let text = script(runner);
            for line in text.lines() {
                let line = line.trim_start();
                if let Some(rest) = line.strip_prefix("release_lock_path $release_tools ") {
                    allowed.extend(
                        rest.split("||")
                            .next()
                            .unwrap()
                            .split_whitespace()
                            .map(String::from),
                    );
                }
            }
            for part in text.split("release_need ").skip(1) {
                let word: String = part
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                if !word.is_empty() {
                    allowed.push(word);
                }
            }
        }
        let names: Vec<&str> = found.run.iter().map(|(n, _)| n.as_str()).collect();
        for want in *seen {
            assert!(
                names.contains(want),
                "scripts/{name}: the reader did not find {want} among {names:?}"
            );
        }
        let problems = shell_problems(&script(name), &allowed, &defined);
        assert!(
            problems.is_empty(),
            "scripts/{name}:\n{}",
            problems.join("\n")
        );
    }
    // sign-release.sh finds the PKGBUILD commit with git and awk inside a
    // `${…}`: both are read, on that very line.
    let sign = script("sign-release.sh");
    let at = sign
        .lines()
        .position(|l| l.contains("pkg_commit=${SAM_RELEASE_HEAD:-$("))
        .expect("sign-release.sh finds the PKGBUILD commit")
        + 1;
    let found = ShellReader::read(&sign);
    for want in ["git", "awk"] {
        assert!(
            found.run.iter().any(|(n, l)| n == want && *l == at),
            "sign-release.sh:{at}: {want} inside ${{…}} was not read"
        );
    }
    // changes.py, which both scripts run with Python on the locked PATH
    // (the one file python3 may run, shell_problems).
    let changes = script("changes.py");
    let changes_runs = python_runs(&changes).unwrap_or_else(|e| panic!("scripts/changes.py: {e}"));
    assert!(
        changes_runs.contains(&"git".to_string()),
        "scripts/changes.py: no git found: {changes_runs:?}"
    );
    for name in &changes_runs {
        assert!(
            tools.contains(name),
            "scripts/changes.py runs {name:?} by name, which no check of the release guard covers"
        );
    }
    // The signing tool, which runs while the key is unlocked.
    let signature = fs::read_to_string(top.join("crates/sam-detect/src/signature.rs")).unwrap();
    let looked_up: Vec<String> = signature
        .split("which(\"")
        .skip(1)
        .map(|p| p.chars().take_while(|c| *c != '"').collect())
        .collect();
    assert!(
        looked_up.contains(&"gpg".to_string()) && looked_up.contains(&"gpgv".to_string()),
        "signature.rs: {looked_up:?}"
    );
    for name in &looked_up {
        assert!(
            gnupg.contains(name),
            "the signing tool runs {name} by name, which key_check_tools does not check"
        );
    }
    let zsync = fs::read_to_string(top.join("crates/sam-runner/src/zsync.rs")).unwrap();
    assert!(
        !zsync.contains("Command") && !zsync.contains("which("),
        "the signing tool's make-zsync now runs a program: check it in the release guard"
    );
}

/// The reader behind `assert_every_name_run_is_checked` reads each form it
/// promises to read, and the check refuses each word and form the texts
/// name, each for its own reason, with a table case each (re-checks 2 to 6
/// of lane B's batch). It finds the name in a `$(...)` inside `${...}` and
/// inside `$((...))`, a quoted name, an unquoted here-document's `$(...)`
/// (a quoted one runs nothing), single- and double-quoted trap texts, the
/// command `env`, `timeout`, `command` and `key_traps` run (`command -v`
/// runs none), and `case` branches, `for` and `while` bodies and functions
/// (a `for` list runs nothing). It notes, and the check refuses with that
/// note: every word of [`RUNS_UNSEEN`]; for every shell of [`SHELLS`], its
/// `-c`, its `-s`, and the shell named without a script file (a pipe into
/// it, a here-document, a file on its input, `$(sh)`); awk's `-f`,
/// `--file`, `-E`, awk without a program text, and a program text with a
/// `$` outside single quotes, escaped or not; python3's `-m`, `-`, `-Ic`,
/// python3 without a `-c` text or a file, and a `-c` text with a `$`
/// outside single quotes, escaped or not; sed's `-f`, `--file`, `-nf` and
/// `-s`; awk and sed named by a path. The rule against backquotes
/// ([`backquotes`]): a backquote in a command, in double quotes, in single
/// quotes, in `${...}`, in `$((...))`, in a comment line, in an unquoted
/// here-document line that starts with `#`, in an awk text and in a
/// python3 text is refused by the plain search alone, with its line, and
/// so is one in changes.py. The check ([`shell_problems`]) also refuses,
/// each with its message: a name no check covers; a command word from an
/// expansion other than the allowed ones (a trap's, a substitution's, a
/// name handed to key_traps); a file read in or run by a shell, or run by
/// python3 (also named by a path), that it does not read; an awk program
/// text holding `system`, `getline` or a `|` other than `||` (in a string,
/// a regular expression, after a `"` in a regular expression,
/// double-quoted texts too); a python3 `-c` text holding each of
/// [`PYTHON_MARKERS`]. It passes awk's `||`. The rule named "changes.py
/// may run only git" ([`python_runs`]): after each `subprocess.NAME(`
/// (spaces before and after the parenthesis allowed) the text starts with
/// `["git",`, and the file never holds the word `executable`. Text that
/// starts so passes; text starting with a shell, `"git" + "-shell"`,
/// `"git" "x"`, timeout, a path ending in `/git`, env or a variable is
/// refused, and so is `executable`; and so are `shell=True`, any other
/// use of the word `subprocess` than the line `import subprocess` and
/// `subprocess.NAME(` (`sp = subprocess`, `getattr(subprocess, ...)`, an
/// attribute), and each of [`PYTHON_MARKERS`] but `subprocess`, each with
/// its message. Before, a pipe into a shell, `sh -s`, a file python3 runs,
/// awk's and sed's `-f`, `print |`, `os.posix_spawn`, a double-quoted
/// program text and a name handed to key_traps passed (re-check 3); so did
/// `from os import`, `import os as`, `pty` and an awk `|` after a `"` in a
/// regular expression (re-check 4); `subprocess.run (` with a space and
/// `sp = subprocess` went unread (re-check 5); a backquote in `$((...))`,
/// and env or timeout as the first word in changes.py, passed (re-check
/// 6); and `"git" + "-shell"`, `"git" "x"` and `executable=` passed (the
/// coordinator's check of round 7).
#[test]
fn the_release_shell_reader_reads_and_refuses_each_listed_form() {
    let names = |snippet: &str| -> Vec<String> {
        ShellReader::read(snippet)
            .run
            .into_iter()
            .map(|(n, _)| n)
            .collect()
    };
    // (what, the snippet, names it must find, names it must not)
    let cases: [(&str, &str, &[&str], &[&str]); 10] = [
        (
            "a command substitution inside ${…}",
            "x=${y:-$(in-braces a | in-braces-too)}\necho \"${z:+$(in-quoted-braces)}\"\n",
            &["in-braces", "in-braces-too", "in-quoted-braces"],
            &[],
        ),
        (
            "a command substitution inside $((…))",
            "n=$(( $(in-arithmetic) + 1 ))\n",
            &["in-arithmetic"],
            &[],
        ),
        (
            "a quoted name",
            "\"double-quoted-name\" arg\n'single-quoted-name' arg\n",
            &["double-quoted-name", "single-quoted-name"],
            &[],
        ),
        (
            "an unquoted here-document",
            "cat <<EOF\nthe body $(in-heredoc) ${x:-$(in-heredoc-braces)}\nEOF\nafter-heredoc\n",
            &["cat", "in-heredoc", "in-heredoc-braces", "after-heredoc"],
            &[],
        ),
        (
            "a quoted here-document",
            "cat <<'EOF'\n$(not-run-heredoc)\nEOF\nafter-quoted-heredoc\n",
            &["cat", "after-quoted-heredoc"],
            &["not-run-heredoc"],
        ),
        (
            "a single-quoted trap text",
            "trap 'in-trap-single; rm -f x' EXIT\n",
            &["in-trap-single", "rm"],
            &[],
        ),
        (
            "a double-quoted trap text",
            "trap \"in-trap-double '$x'\" EXIT\n",
            &["in-trap-double"],
            &[],
        ),
        (
            "env, timeout and command",
            "env -i A=b in-env\ntimeout 5 in-timeout\ncommand in-command\ncommand -v not-run-lookup\n",
            &["env", "in-env", "timeout", "in-timeout", "in-command"],
            &["not-run-lookup"],
        ),
        (
            "case, for, while and functions",
            "f() { in-function; }\ncase $x in a) in-case ;; esac\nfor a in not-run-list; do in-for; done\nwhile in-while; do :; done\n",
            &["in-function", "in-case", "in-for", "in-while"],
            &["not-run-list", "f"],
        ),
        (
            "the name key_traps runs at the end",
            "key_traps \"$key\" at-the-end\n",
            &["key_traps", "at-the-end"],
            &[],
        ),
    ];
    for (what, snippet, finds, not) in cases {
        let found = names(snippet);
        for name in finds {
            assert!(
                found.iter().any(|n| n == name),
                "{what}: {name} was not found in {found:?}"
            );
        }
        for name in not {
            assert!(
                !found.iter().any(|n| n == name),
                "{what}: {name} was taken for a program run: {found:?}"
            );
        }
    }
    // What the reader notes for the check to refuse, one table case each:
    // (the snippet, the note).
    let mut noted: Vec<(String, String)> = RUNS_UNSEEN
        .iter()
        .map(|w| (format!("{w} rm x\n"), w.to_string()))
        .collect();
    for sh in SHELLS {
        for (snippet, note) in [
            (format!("{sh} -c 'rm x'\n"), "a shell's -c"),
            (format!("/bin/{sh} -ec 'rm x'\n"), "a shell's -c"),
            (format!("{sh} -s < x\n"), "a shell's -s"),
            (
                format!("printf 'rm x' | {sh}\n"),
                "a shell named without a script file",
            ),
            (
                format!("{sh} <<EOF\nrm x\nEOF\n"),
                "a shell named without a script file",
            ),
            (
                format!("{sh} < commands\n"),
                "a shell named without a script file",
            ),
            (
                format!("x=$({sh})\n"),
                "a shell named without a script file",
            ),
        ] {
            noted.push((snippet, note.to_string()));
        }
    }
    for (snippet, note) in [
        ("awk -f prog.awk x\n", "awk's option -f"),
        ("awk --file=prog.awk x\n", "awk's option --file=prog.awk"),
        ("awk -E prog.awk x\n", "awk's option -E"),
        ("awk -v a=1\n", "awk without a program text"),
        (
            "awk \"$prog\" x\n",
            "awk's program text with a $ outside single quotes",
        ),
        (
            "awk $prog x\n",
            "awk's program text with a $ outside single quotes",
        ),
        (
            "awk '/^## '\"$v\"'/ { print }' x\n",
            "awk's program text with a $ outside single quotes",
        ),
        (
            "awk \"{ print \\$1 }\" x\n",
            "awk's program text with a $ outside single quotes",
        ),
        ("\"$AWK\" -f prog.awk x\n", "awk's option -f"),
        ("/usr/bin/awk -f prog.awk x\n", "awk's option -f"),
        ("python3 -m http.server\n", "python3's option -m"),
        ("python3 - <<EOF\nprint(1)\nEOF\n", "python3's option -"),
        ("python3 -Ic 'print(1)'\n", "python3's option -Ic"),
        (
            "printf x | python3 -I\n",
            "python3 without a -c text or a file",
        ),
        (
            "python3 -I -c \"$prog\"\n",
            "python3's program text with a $ outside single quotes",
        ),
        (
            "python3 -I -c x=\\$1\n",
            "python3's program text with a $ outside single quotes",
        ),
        ("sed -f prog.sed x\n", "sed's option -f"),
        ("sed --file=prog.sed x\n", "sed's option --file=prog.sed"),
        ("sed -nf prog.sed x\n", "sed's option -nf"),
        ("sed -n -e 's/a/b/' -s x\n", "sed's option -s"),
        ("/usr/bin/sed -f prog.sed x\n", "sed's option -f"),
    ] {
        noted.push((snippet.to_string(), note.to_string()));
    }
    for (snippet, note) in &noted {
        let unseen = ShellReader::read(snippet).unseen;
        assert!(
            unseen.iter().any(|(n, _)| n == note),
            "{snippet:?}: not noted as {note:?}: {unseen:?}"
        );
    }
    // The check refuses each note, and passes what it reads (key_traps
    // stands for the guard's function here).
    let allowed: Vec<String> = ["rm", "awk", "python3", "cat", "sed", "key_traps"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let problems = |snippet: &str| shell_problems(snippet, &allowed, &[]);
    for (snippet, note) in &noted {
        let found = problems(snippet);
        assert!(
            found.iter().any(|p| p.contains(note.as_str())),
            "{snippet:?} was not refused for {note:?}: {found:?}"
        );
    }
    // The rule against backquotes: no backquote anywhere, comments
    // included; the plain search refuses the snippet for it alone, naming
    // the line, before the reader reads it. (where, the snippet, the line)
    for (what, snippet, line) in [
        ("in a command", "x=`date`\n", 1),
        ("in double quotes", "echo \"`date`\"\n", 1),
        ("in single quotes", "echo '`date`'\n", 1),
        ("in ${...}", "echo \"${x:-`date`}\"\n", 1),
        ("in $((...))", "n=$(( `date` + 1 ))\n", 1),
        ("in a comment line", "# the old form: `date`\n", 1),
        (
            "in an unquoted here-document line that starts with #",
            "cat <<EOF\n# `date`\nEOF\n",
            2,
        ),
        ("in an awk text", "awk \"BEGIN { x = `date` }\" x\n", 1),
        ("in a python3 text", "python3 -I -c 'print(\"`\")'\n", 1),
    ] {
        let found = problems(snippet);
        assert_eq!(
            found,
            [format!("{line}: a backquote, which this check refuses")],
            "a backquote {what} was not refused by the plain search"
        );
    }
    assert_eq!(
        python_runs("import subprocess\n# `date`\n"),
        Err("2: a backquote, which this check refuses".to_string()),
        "a backquote in changes.py was not refused by the plain search"
    );
    for (what, snippet) in [
        ("a checked name, an allowed variable", "rm -f x\n\"$GPG\" --list\n"),
        (
            "a file of the release scripts read in and run",
            ". \"$own/scripts/release-guard.sh\"\n/bin/sh \"$own/scripts/check-release-build.sh\" x\n",
        ),
        (
            "changes.py, which the check reads",
            "python3 -I scripts/changes.py collect\npython3 -I \"$own/scripts/changes.py\" has-notes\n",
        ),
        (
            "awk's ||, sed's own options",
            "awk -F: -v a=1 '$1 == \"x\" || $2 == \"y\" { print $2 }' x\nawk '{ print ($1 || $2) }' x\nsed -n -e 's/a/b/p' -i -E x\n",
        ),
        (
            "an awk text of single- and double-quoted parts",
            "awk '{ print \"'\"'\"'\" $1 }' x\n",
        ),
        (
            "a Python text without a refused word",
            "python3 -I -c 'import json, sys; json.load(sys.stdin)' x\n",
        ),
        (
            "a function handed to key_traps",
            "f() { :; }\nkey_traps \"$key\" f\nkey_traps \"$key\"\n",
        ),
    ] {
        let found = problems(snippet);
        assert!(found.is_empty(), "{what}: {found:?}");
    }
    // (what, the snippet, what the refusal says)
    for (what, snippet, says) in [
        ("an unchecked name", "curl x\n", "runs curl by name"),
        (
            "a variable no check covers",
            "\"$unknown\" arg\n",
            "runs the program \"$unknown\" names",
        ),
        (
            "a substitution as the command word",
            "$(command -v rm) x\n",
            "runs the program $(command -v rm) names",
        ),
        (
            "a file read in that the check does not read",
            ". \"$own/scripts/other.sh\"\n",
            "reads in or runs \"$own/scripts/other.sh\"",
        ),
        (
            "a script run that the check does not read",
            "/bin/sh \"$own/scripts/other.sh\"\n",
            "reads in or runs \"$own/scripts/other.sh\"",
        ),
        (
            "a file python3 runs that the check does not read",
            "python3 -I scripts/other.py\n",
            "python3 runs scripts/other.py",
        ),
        (
            "a file python3 named by a path runs",
            "/usr/bin/python3 x.py\n",
            "python3 runs x.py",
        ),
        (
            "awk's system(",
            "awk 'BEGIN { system(\"rm x\") }'\n",
            "awk's program text holds system,",
        ),
        (
            "awk's system (",
            "awk 'BEGIN { system (\"rm x\") }'\n",
            "awk's program text holds system,",
        ),
        (
            "awk's system( in a double-quoted text",
            "awk \"BEGIN { system(\\\"rm x\\\") }\"\n",
            "awk's program text holds system,",
        ),
        (
            "the checked awk's system(",
            "\"$AWK\" -F: 'BEGIN { system(\"rm x\") }'\n",
            "awk's program text holds system,",
        ),
        (
            "awk's getline",
            "awk 'BEGIN { getline line < \"/etc/hostname\" }'\n",
            "awk's program text holds getline,",
        ),
        (
            "awk's | getline",
            "awk 'BEGIN { \"date\" | getline d }'\n",
            "awk's program text holds getline,",
        ),
        (
            "awk's |& getline",
            "awk 'BEGIN { \"sh\" |& getline x }'\n",
            "awk's program text holds getline,",
        ),
        (
            "awk's print |",
            "awk '{ print $1 | \"sh\" }' x\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "awk's printf |",
            "awk '{ printf \"%s\", $1 | \"sh\" }' x\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "awk's |&",
            "awk 'BEGIN { print \"x\" |& \"sh\" }'\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "awk's print | after a \" in a regular expression",
            "awk '/\"/ { print | \"sh\" }' x\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "a | in an awk regular expression",
            "awk '/a|b/ { n++ }' x\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "a | in an awk string",
            "awk '{ print \"a|b\" }' x\n",
            "awk's program text holds a | other than ||,",
        ),
        (
            "os.system",
            "python3 -I -c 'import os; os.system(\"x\")'\n",
            "python3's program text holds os.system,",
        ),
        (
            "os.exec",
            "python3 -I -c 'import os; os.execv(\"x\", [])'\n",
            "python3's program text holds os.exec,",
        ),
        (
            "os.spawn",
            "python3 -I -c 'import os; os.spawnl(0, \"x\")'\n",
            "python3's program text holds os.spawn,",
        ),
        (
            "os.posix_spawn",
            "python3 -I -c 'import os; os.posix_spawn(\"x\", [], {})'\n",
            "python3's program text holds os.posix_spawn,",
        ),
        (
            "os.popen",
            "python3 -I -c 'import os; os.popen(\"x\")'\n",
            "python3's program text holds os.popen,",
        ),
        (
            "subprocess",
            "python3 -c 'import subprocess'\n",
            "python3's program text holds subprocess,",
        ),
        (
            "from subprocess import",
            "python3 -c 'from subprocess import run'\n",
            "python3's program text holds subprocess,",
        ),
        (
            "pty",
            "python3 -I -c 'import pty; pty.spawn(\"sh\")'\n",
            "python3's program text holds pty,",
        ),
        (
            "from os import",
            "python3 -I -c 'from os import system; system(\"x\")'\n",
            "python3's program text holds from os import,",
        ),
        (
            "import os as",
            "python3 -I -c 'import os as o; o.system(\"x\")'\n",
            "python3's program text holds import os as,",
        ),
        (
            "a trap text from a variable (read without its quotes)",
            "trap \"$cleanup\" EXIT\n",
            "runs the program $cleanup names",
        ),
        (
            "a variable handed to key_traps",
            "key_traps \"$key\" \"$cleanup\"\n",
            "runs the program \"$cleanup\" names",
        ),
        (
            "an unchecked name handed to key_traps",
            "key_traps \"$key\" curl\n",
            "runs curl by name",
        ),
    ] {
        let found = problems(snippet);
        assert!(
            found.iter().any(|p| p.contains(says)),
            "{what} was not refused with {says:?}: {found:?}"
        );
    }
    // The rule named "changes.py may run only git": after each
    // subprocess.NAME( (spaces before and after the parenthesis allowed)
    // the text starts with ["git",, and the file never holds the word
    // executable.
    assert_eq!(
        python_runs(
            "import subprocess\nsubprocess.run([\"git\", \"log\"])\nr = subprocess.run ( [\"git\", \"init\"],\n    check=True)\n"
        ),
        Ok(vec!["git".to_string(), "git".to_string()])
    );
    let not_git = "does not start with [\"git\",";
    // (what, the text, what the refusal says)
    for (what, text, says) in [
        (
            "a shell, with a space before the parenthesis",
            "subprocess.run ([\"sh\", \"-c\", \"x\"])\n",
            not_git,
        ),
        (
            "\"git\" joined to another string with +",
            "subprocess.run([\"git\" + \"-shell\", \"x\"])\n",
            not_git,
        ),
        (
            "\"git\" joined to the next string",
            "subprocess.run([\"git\" \"x\"])\n",
            not_git,
        ),
        (
            "executable",
            "subprocess.run([\"git\", \"x\"], executable=\"/bin/sh\")\n",
            "holds executable,",
        ),
        (
            "timeout",
            "subprocess.run([\"timeout\", \"5\", \"sh\", \"-c\", \"x\"])\n",
            not_git,
        ),
        (
            "a path ending in /git",
            "subprocess.run([\"/usr/bin/git\", \"log\"])\n",
            not_git,
        ),
        (
            "env",
            "subprocess.check_call([\"env\", \"curl\"])\n",
            not_git,
        ),
        (
            "a program from a variable",
            "subprocess.run(cmd)\n",
            not_git,
        ),
        (
            "a call through a shell",
            "subprocess.run([\"git\"], shell=True)\n",
            "holds shell=True",
        ),
        (
            "subprocess under another name",
            "import subprocess\nsp = subprocess\nsp.run([\"git\"])\n",
            "uses the word subprocess other than in `import subprocess` and subprocess.NAME( calls (sp = subprocess)",
        ),
        (
            "subprocess handed on",
            "import subprocess\ngetattr(subprocess, \"run\")([\"git\"])\n",
            "uses the word subprocess other than in `import subprocess` and subprocess.NAME( calls (getattr",
        ),
        (
            "an attribute of subprocess",
            "except subprocess.CalledProcessError:\n",
            "uses the word subprocess other than in `import subprocess` and subprocess.NAME( calls (except",
        ),
        (
            "os.system",
            "import os\nos.system(\"git log\")\n",
            "holds os.system,",
        ),
        (
            "os.exec",
            "import os\nos.execvp(\"git\", [\"git\"])\n",
            "holds os.exec,",
        ),
        (
            "os.spawn",
            "import os\nos.spawnlp(0, \"git\", \"git\")\n",
            "holds os.spawn,",
        ),
        (
            "os.posix_spawn",
            "os.posix_spawn(\"/usr/bin/git\", [], {})\n",
            "holds os.posix_spawn,",
        ),
        (
            "os.popen",
            "import os\nos.popen(\"git log\")\n",
            "holds os.popen,",
        ),
        ("pty", "import pty\npty.spawn([\"sh\"])\n", "holds pty,"),
        (
            "from os import",
            "from os import system\nsystem(\"git log\")\n",
            "holds from os import,",
        ),
        (
            "import os as",
            "import os as o\no.system(\"git log\")\n",
            "holds import os as,",
        ),
        (
            "from subprocess import",
            "from subprocess import run\nrun([\"sh\"])\n",
            "holds from subprocess import,",
        ),
        (
            "import subprocess as",
            "import subprocess as sp\nsp.run([\"sh\"])\n",
            "holds import subprocess as,",
        ),
    ] {
        let found = python_runs(text);
        assert!(
            found.as_ref().is_err_and(|e| e.contains(says)),
            "{what} was not refused in changes.py with {says:?}: {found:?}"
        );
    }
}

/// Every program the release scripts run by name is checked as a file only
/// root can change, not only by its folder, and so is every program the
/// scripts they run while PATH is locked run by name
/// (`assert_every_name_run_is_checked`, which reads the scripts as text):
/// seq, timeout and env (which scripts/check-release-build.sh runs) are on
/// the checked list, so a seq, timeout or env that the group may write,
/// first in one of the system's folders, stops the release by its name
/// before it runs; the signing script runs no basename at all (the shell
/// names a refused file itself), so such a basename runs on none of its
/// refusals; and GnuPG's programs by name, as the signing tool runs gpg and
/// gpgv, must be such files too once a key is used (key_check_tools), even
/// when the files key_find_tools takes lie in a later folder. They used to
/// be checked by their folders only. The check's rule against backquotes
/// runs over the real files: on a copy of them with a backquote planted in
/// a comment line of release.sh, the check fails for it, naming the file
/// and line (re-check 7 of lane B's batch).
#[test]
fn every_program_the_release_scripts_run_by_name_is_checked_as_a_file() {
    assert_every_name_run_is_checked(&root());
    let copy = tempfile::tempdir().unwrap();
    let files = RELEASE_SCRIPTS
        .iter()
        .map(|s| format!("scripts/{s}"))
        .chain([
            "scripts/changes.py".to_string(),
            "crates/sam-detect/src/signature.rs".to_string(),
            "crates/sam-runner/src/zsync.rs".to_string(),
        ]);
    for file in files {
        let to = copy.path().join(&file);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(root().join(&file), &to).unwrap();
    }
    let planted = copy.path().join("scripts/release.sh");
    let release_text = fs::read_to_string(&planted).unwrap();
    fs::write(&planted, format!("{release_text}# a planted `date`\n")).unwrap();
    let message = std::panic::catch_unwind(|| assert_every_name_run_is_checked(copy.path()))
        .err()
        .and_then(|e| e.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    let line = release_text.lines().count() + 1;
    assert!(
        message.contains(&format!("scripts/release.sh:{line}: a backquote")),
        "the check of a copy with a backquote planted in release.sh did not refuse it: {message:?}"
    );
    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let loose_copy = |dest: &Path, name: &str| {
        write_exec(
            dest,
            &format!(
                "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote planted-{name} script\nexec '{}' \"$@\"\n",
                real_tool(name).display()
            ),
        );
        mode(dest, 0o775);
    };
    // seq, timeout and env, the group may write them, in the first of the
    // release's folders.
    for name in ["seq", "timeout", "env"] {
        let kit = ReleaseKit::new();
        loose_copy(&kit.path("bin").join(name), name);
        let out = run(kit.new_version(), 180);
        let err = text(&out.stderr);
        let log = log_text(&kit.state());
        assert!(
            !out.status.success() && err.contains(&format!("{name} was not found in")),
            "{name}: {err}\n{log}"
        );
        assert!(
            !log.contains(&format!("planted-{name}")),
            "{name} ran unchecked:\n{log}"
        );
    }

    // basename, on each of the signing script's refusals that name a file.
    type Refusal<'a> = (&'a str, &'a dyn Fn(&Draft), &'a str);
    let refusals: [Refusal; 4] = [
        (
            "an added file",
            &|d: &Draft| fs::write(d.path("draft").join("install-me.sh"), "added").unwrap(),
            "install-me.sh",
        ),
        (
            "a .sha256 of no AppImage",
            &|d: &Draft| {
                fs::write(
                    d.path("draft").join("SAM-9.9.9-x86_64.AppImage.sha256"),
                    "added",
                )
                .unwrap()
            },
            "SAM-9.9.9-x86_64.AppImage.sha256",
        ),
        (
            "a source tarball that differs from the package recipe",
            &|d: &Draft| fs::write(d.path("draft").join(SOURCE), "changed").unwrap(),
            SOURCE,
        ),
        (
            "a source tarball the release build did not make",
            &|d: &Draft| {
                fs::write(d.path("attestations"), "").unwrap();
                for f in [APPIMAGE, SBOM, VENDOR] {
                    d.attest(f, &format!("refs/tags/{TAG}"));
                }
            },
            SOURCE,
        ),
    ];
    for (what, change, names) in refusals {
        let d = Draft::new();
        d.attest_all();
        change(&d);
        loose_copy(&d.path("bin/basename"), "basename");
        let out = d.sign();
        d.assert_nothing_signed(&out);
        let err = text(&out.stderr);
        assert!(
            err.contains(&format!("sign-release: {names} ")),
            "{what}: {err}"
        );
        let log = log_text(d.tmp.path());
        assert!(
            !log.contains("planted-basename"),
            "{what}: basename ran:\n{log}"
        );
    }

    // GnuPG's programs by name: the group may write the one in the first
    // folder, the stand-ins key_find_tools takes lie in the second.
    let guard = root().join("scripts/release-guard.sh");
    for name in ["gpg", "gpg-connect-agent", "gpgconf", "gpgv"] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let (first, second) = (t.join("first"), t.join("second"));
        gnupg_stand_ins(&second, &t.join("state"));
        write_exec(&first.join(name), "#!/bin/sh\nexit 0\n");
        mode(&first.join(name), 0o775);
        mode(&first, 0o755);
        mode(&second, 0o755);
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            ". \"$1\"; key_system_owners=\"0 $(id -u)\"; key_system_dirs=\"$2 $3 /usr/bin /bin\"; release_lock_path && key_check_tools \"$4\"",
            "sh",
        ])
        .arg(&guard)
        .arg(&first)
        .arg(&second)
        .arg(SIGN_KEY)
        .env("GNUPG_STATE", t.join("state"))
        .env_remove("SAM_RELEASE_USER_PATH");
        let out = run(cmd, 60);
        assert!(
            !out.status.success()
                && text(&out.stderr).contains(&format!("{name} was not found in")),
            "a {name} the group may write was taken by name: {}",
            text(&out.stderr)
        );
    }
}

/// Every gh call of the release scripts names SAM's repository with its
/// host (`--repo github.com/gitzekatze/SAM`), so neither the checkout's
/// remotes, which build code can change and which may name a fork, nor gh's
/// default host (GH_HOST, its settings) choose the repository whose draft
/// is checked, downloaded and filled, whose runs are waited for, or whose
/// pull request is opened and merged: in a whole sealing, a whole
/// one-command release, and the waits' answers for a failed build and
/// failed checks. Two calls take the host apart: `gh attestation verify`,
/// whose `--repo` takes OWNER/REPO only (`--repo gitzekatze/SAM --hostname
/// github.com`), and `gh auth status`, which names no repository and asks
/// about github.com alone (`--hostname github.com`).
#[test]
fn every_gh_call_names_sams_repository() {
    let named = |args: &str| {
        if args.starts_with("attestation verify") {
            args.contains("--repo gitzekatze/SAM ") && args.contains("--hostname github.com")
        } else if args.starts_with("auth status") {
            args.contains("--hostname github.com")
        } else {
            args.contains("--repo github.com/gitzekatze/SAM")
        }
    };
    // A whole sealing.
    let d = Draft::new();
    d.attest_all();
    let out = d.sign();
    let log = log_text(d.tmp.path());
    assert!(out.status.success(), "{}\n{log}", text(&out.stderr));
    let gh: Vec<Call> = calls(d.tmp.path())
        .into_iter()
        .filter(|c| c.tool == "gh")
        .collect();
    for want in [
        "release view",
        "release download",
        "attestation verify",
        "release upload",
    ] {
        assert!(
            gh.iter().any(|c| c.args.starts_with(want)),
            "the sealing made no {want} call:\n{log}"
        );
    }
    for c in &gh {
        assert!(
            named(&c.args),
            "the sealing's gh {} names no repository",
            c.args
        );
    }

    // A whole one-command release, with the upgrade test due.
    let kit = ReleaseKit::new();
    git(
        &kit.path("repo"),
        kit.tmp.path(),
        &["tag", "v0.1.0", "HEAD~1"],
    );
    let mut cmd = kit.new_version();
    cmd.env(
        "SAM_RELEASE_UPGRADE_COMMAND",
        kit.path("bin-tests/run-the-upgrade-test"),
    );
    let out = run(cmd, 180);
    let log = log_text(&kit.state());
    assert!(out.status.success(), "{}\n{log}", text(&out.stderr));
    let gh: Vec<Call> = calls(&kit.state())
        .into_iter()
        .filter(|c| c.tool == "gh")
        .collect();
    for want in [
        "auth status",
        "run list",
        "pr create",
        "run view",
        "release view",
        "pr checks",
        "pr merge",
    ] {
        assert!(
            gh.iter().any(|c| c.args.starts_with(want)),
            "the release made no {want} call:\n{log}"
        );
    }
    for c in &gh {
        assert!(
            named(&c.args),
            "the release's gh {} names no repository",
            c.args
        );
    }

    // The waits' answers for a failed build and for failed checks: each
    // asks for the address to show.
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let said = t.join("gh-calls");
    write_exec(
        &t.join("bin/gh"),
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$GH_CALLS\"\ncase \"$1 $2 $*\" in\n\
         *--jq\\ .url*) echo https://github.com/x/y/answer ;;\n\
         'run view'*) echo 'completed failure 3 3' ;;\n\
         'pr checks'*) exit 1 ;;\n\
         *) exit 2 ;;\nesac\n",
    );
    for call in [
        "wait_for_release_build 42",
        "wait_for_checks release-1.2.3 1.2.3",
    ] {
        let script = format!(
            "set -eu\ndie() {{ echo \"new-version: $*\" >&2; exit 1; }}\n. '{}'\n{call}\n",
            root().join("scripts/release-wait.sh").display()
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script])
            .env("PATH", path_with(&t.join("bin")))
            .env("GH_CALLS", &said)
            .env("SAM_RELEASE_WAIT_SECONDS", "30");
        let out = run(cmd, 60);
        assert!(
            !out.status.success() && text(&out.stderr).contains("https://github.com/x/y/answer"),
            "{call}: {}",
            text(&out.stderr)
        );
    }
    let said = fs::read_to_string(&said).unwrap();
    for want in ["run view 42 --repo github.com/", "pr checks", "pr view"] {
        assert!(said.contains(want), "no {want} call:\n{said}");
    }
    assert_eq!(
        said.lines().filter(|l| l.starts_with("run view")).count(),
        2,
        "{said}"
    );
    for line in said.lines() {
        assert!(named(line), "the waits' gh {line} names no repository");
    }
}

/// The release scripts never look a relative folder up in the folders an
/// exported CDPATH names: with CDPATH naming a folder that holds a
/// `scripts` folder, a `repo/scripts` folder and a package recipe folder
/// with a PKGBUILD of its own, release.sh (by hand, started as
/// `scripts/release.sh`), new-version.sh and the signing script (started by
/// a relative path) still run from their own folders, makepkg writes the
/// .SRCINFO of the checkout's own recipe, and nothing is written in that
/// folder. `cd` prints the folder it found through CDPATH, so a script's
/// own folder used to come out as two lines and stop it, and makepkg ran on
/// the other folder's recipe.
#[test]
fn the_release_scripts_never_look_up_cdpath() {
    let elsewhere = |t: &Path| -> PathBuf {
        let e = t.join("elsewhere");
        fs::create_dir_all(e.join("scripts")).unwrap();
        fs::create_dir_all(e.join("repo/scripts")).unwrap();
        fs::create_dir_all(e.join("packaging/arch")).unwrap();
        fs::write(
            e.join("packaging/arch/PKGBUILD"),
            "pkgver=9.9.9\npkgrel=1\nsha256sums=('c'\n            'd')\n",
        )
        .unwrap();
        e
    };
    // release.sh by hand.
    let kit = ReleaseKit::new();
    let e = elsewhere(kit.tmp.path());
    let mut cmd = kit.release();
    cmd.env("CDPATH", &e);
    let out = run(cmd, 120);
    assert!(
        out.status.success(),
        "release.sh: {}\n{}",
        text(&out.stderr),
        log_text(&kit.state())
    );
    assert!(
        !e.join("packaging/arch/.SRCINFO").exists(),
        "makepkg ran in the folder CDPATH names"
    );
    let srcinfo = kit.git_says(&["show", "HEAD:packaging/arch/.SRCINFO"]);
    assert!(srcinfo.contains("pkgver = 0.2.0"), "{srcinfo}");

    // The one-command release.
    let kit = ReleaseKit::new();
    let e = elsewhere(kit.tmp.path());
    let mut cmd = kit.new_version();
    cmd.env("CDPATH", &e);
    let out = run(cmd, 180);
    assert!(
        out.status.success(),
        "new-version.sh: {}\n{}",
        text(&out.stderr),
        log_text(&kit.state())
    );
    assert!(
        !e.join("packaging/arch/.SRCINFO").exists(),
        "makepkg ran in the folder CDPATH names"
    );

    // The signing script, started by a relative path.
    let d = Draft::new();
    d.attest_all();
    let e = elsewhere(d.tmp.path());
    let base = d.sign_command();
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("repo/scripts/sign-release.sh")
        .arg(TAG)
        .current_dir(d.tmp.path());
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    cmd.env("CDPATH", &e);
    let out = run(cmd, 60);
    assert!(
        out.status.success(),
        "sign-release.sh: {}\n{}",
        text(&out.stderr),
        log_text(d.tmp.path())
    );
    assert!(
        d.path("uploaded").join(APPIMAGE).exists(),
        "the sealing uploaded nothing"
    );
}

/// The release scripts run from a copy of the scripts of the checked
/// commit, taken before any build code runs, and the shell reads each of
/// them whole before it runs any of it: build code that appends commands to
/// release.sh and new-version.sh, in the checkout and in the copy, while
/// release.sh builds (and puts the checkout's back before the commit)
/// changes nothing that runs; a release.sh the upgrade program replaces in
/// the checkout, hidden from git with --assume-unchanged, never runs; and a
/// copy the upgrade program changes stops the release before release.sh
/// starts. The sealing rings no bell before the signing script runs.
#[test]
fn the_release_scripts_run_from_a_copy_build_code_cannot_change() {
    // Appended while release.sh builds, the checkout's files put back
    // before the commit.
    let kit = ReleaseKit::new();
    let mut cmd = kit.new_version();
    cmd.env("TAMPER_AT", "cargo")
        .env(
            "TAMPER",
            "for f in scripts/release-real.sh scripts/new-version.sh \
             \"$SAM_RELEASE_SCRIPTS/scripts/release-real.sh\" \"$SAM_RELEASE_SCRIPTS/scripts/new-version.sh\"; do \
             printf '\\n. \"$GNUPG_STATE/lib.sh\"; note planted-tail\\n' >> \"$f\"; done",
        )
        .env(
            "TAMPER_RESTORE",
            "git checkout -- scripts/release-real.sh scripts/new-version.sh",
        );
    let out = run(cmd, 180);
    let log = log_text(&kit.state());
    assert!(out.status.success(), "{}\n{log}", text(&out.stderr));
    assert!(!log.contains("planted"), "an appended command ran:\n{log}");
    assert!(
        !text(&out.stdout).contains('\u{7}'),
        "new-version.sh rang the bell before the signing script built its tool"
    );

    // Replaced in the checkout by the upgrade program, hidden from git.
    let kit = ReleaseKit::new();
    git(
        &kit.path("repo"),
        kit.tmp.path(),
        &["tag", "v0.1.0", "HEAD~1"],
    );
    let mut cmd = kit.new_version();
    cmd.env(
        "SAM_RELEASE_UPGRADE_COMMAND",
        kit.path("bin-tests/run-the-upgrade-test"),
    )
    .env("TAMPER_AT", "upgrade")
    .env(
        "TAMPER",
        "git update-index --assume-unchanged scripts/release-real.sh && \
         printf '#!/bin/sh\\n. \"$GNUPG_STATE/lib.sh\"\\nnote planted-script\\nexit 1\\n' > scripts/release-real.sh",
    );
    let out = run(cmd, 180);
    let log = log_text(&kit.state());
    assert!(out.status.success(), "{}\n{log}", text(&out.stderr));
    assert!(!log.contains("planted"), "the replaced script ran:\n{log}");

    // The copy changed by the upgrade program.
    let kit = ReleaseKit::new();
    git(
        &kit.path("repo"),
        kit.tmp.path(),
        &["tag", "v0.1.0", "HEAD~1"],
    );
    let mut cmd = kit.new_version();
    cmd.env(
        "SAM_RELEASE_UPGRADE_COMMAND",
        kit.path("bin-tests/run-the-upgrade-test"),
    )
    .env("TAMPER_AT", "upgrade")
    .env(
        "TAMPER",
        "printf '#!/bin/sh\\n. \"$GNUPG_STATE/lib.sh\"\\nnote planted-copy\\nexit 1\\n' > \"$SAM_RELEASE_SCRIPTS/scripts/release-real.sh\"",
    );
    let out = run(cmd, 180);
    let err = text(&out.stderr);
    let log = log_text(&kit.state());
    assert!(!out.status.success(), "the release went on:\n{log}");
    assert!(err.contains("the copy of the release scripts"), "{err}");
    assert!(
        !log.contains("planted") && !calls(&kit.state()).iter().any(|c| c.tool == "release.sh"),
        "release.sh started:\n{log}"
    );
}

/// The sealing by hand, as new-version.sh prints it when the sealing
/// fails, runs the signing script of a fresh copy of the tag only when that
/// copy holds the checked release commit: after the tag moved, it runs
/// nothing; on the checked commit, it runs the signing script.
#[test]
fn the_sealing_by_hand_runs_only_the_checked_commit() {
    let kit = ReleaseKit::new();
    let t = kit.tmp.path();
    let repo = kit.path("repo");
    let mut cmd = kit.new_version();
    cmd.env("SIGN_EXIT", "1");
    let out = run(cmd, 180);
    let err = text(&out.stderr);
    assert!(!out.status.success(), "the release went on");
    let by_hand = err
        .split("finish by hand with: ")
        .nth(1)
        .and_then(|r| r.split("; then merge").next())
        .unwrap_or_else(|| panic!("no command for the sealing by hand:\n{err}"))
        .to_string();
    let release_commit = kit.git_says(&["rev-parse", "v0.2.0^{commit}"]);
    let sealings = || {
        calls(&kit.state())
            .iter()
            .filter(|c| c.tool == "sign-release.sh")
            .count()
    };
    let by_hand_run = || {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &by_hand])
            .current_dir(&repo)
            .env("GNUPG_STATE", kit.state())
            .env("HOME", t)
            .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("SIGN_EXIT")
            .env("PATH", path_without_gnupg(t, &kit.path("bin")));
        run(cmd, 60)
    };
    let before = sealings();
    git(
        &repo,
        t,
        &["tag", "-f", "-a", "v0.2.0", "-m", "moved", "HEAD"],
    );
    let out = by_hand_run();
    assert!(
        !out.status.success(),
        "the sealing by hand ran on a moved tag"
    );
    assert_eq!(sealings(), before, "the signing script of a moved tag ran");
    git(
        &repo,
        t,
        &["tag", "-f", "-a", "v0.2.0", "-m", "back", &release_commit],
    );
    let out = by_hand_run();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sealings(), before + 1, "the signing script did not run");
}

/// The fresh copy the release's signing script and signing tool come from
/// (checked_clone) takes nothing from this computer: a filter named in the
/// user's git settings for a file of the commit, and a hook in git's
/// templates, run neither while the copy is made.
#[test]
fn the_fresh_copy_takes_nothing_from_this_computer() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    git_home(t);
    let repo = t.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join(".gitattributes"), "* filter=planted\n").unwrap();
    fs::write(repo.join("a.txt"), "a file\n").unwrap();
    git(&repo, t, &["init", "-q"]);
    git(&repo, t, &["add", "-A"]);
    git(&repo, t, &["commit", "-q", "-m", "one"]);
    git(&repo, t, &["tag", "-a", "v1", "-m", "one"]);
    let commit = git_says(&repo, t, &["rev-parse", "HEAD"]);
    let marks = t.join("marks");
    fs::create_dir_all(&marks).unwrap();
    let settings = t.join("planted-gitconfig");
    // No ";" in the value: git's settings read it as the start of a
    // comment, and the filter would never run.
    fs::write(
        &settings,
        format!(
            "[filter \"planted\"]\n\tsmudge = sh -c 'touch {} && cat'\n\tclean = cat\n",
            marks.join("filter").display()
        ),
    )
    .unwrap();
    write_exec(
        &t.join("templates/hooks/post-checkout"),
        &format!("#!/bin/sh\ntouch '{}'\n", marks.join("hook").display()),
    );
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        ". \"$1\"; checked_clone \"$2\" v1 \"$3\" \"$4\"",
        "sh",
    ])
    .arg(root().join("scripts/release-guard.sh"))
    .arg(&repo)
    .arg(&commit)
    .arg(t.join("copy"))
    .env("HOME", t)
    .env("GIT_CONFIG_GLOBAL", &settings)
    .env("GIT_TEMPLATE_DIR", t.join("templates"));
    let out = run(cmd, 60);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(t.join("copy/a.txt").exists(), "the copy holds no files");
    assert!(!marks.join("filter").exists(), "the user's filter ran");
    assert!(!marks.join("hook").exists(), "a template's hook ran");
}

/// The one-command release unlocks nothing before the tag (owner decision
/// R129 of 2026-11-30): with the key unlocked by another program at its
/// start and again during the upgrade test, the upgrade program, release.sh
/// and sign-release.sh each start with the key locked; new-version.sh
/// itself signs nothing (the one signature is release.sh's tag) and keeps
/// nothing unlocked in the background (no `sleep 300`). It merges only
/// while the pull request ends at the commit it pushed. A dry run starts
/// the upgrade program with the key locked too. It used to unlock the key
/// with a signature of its own and keep it unlocked every 5 minutes.
#[test]
fn new_version_unlocks_nothing_before_the_tag() {
    let kit = ReleaseKit::new();
    let state = kit.state();
    let t = kit.tmp.path();
    // A released version, so the upgrade test is due.
    git(&kit.path("repo"), t, &["tag", "v0.1.0", "HEAD~1"]);
    let mut cmd = kit.new_version();
    cmd.env(
        "SAM_RELEASE_UPGRADE_COMMAND",
        kit.path("bin-tests/run-the-upgrade-test"),
    );
    let out = run(cmd, 180);
    assert!(
        out.status.success(),
        "{}{}\n{}",
        text(&out.stdout),
        text(&out.stderr),
        log_text(&state)
    );
    let log = calls(&state);
    for who in ["upgrade-program", "release.sh", "sign-release.sh"] {
        let c = log
            .iter()
            .find(|c| c.tool == who)
            .unwrap_or_else(|| panic!("{who} did not run:\n{}", log_text(&state)));
        assert!(
            !c.unlocked,
            "{who} started while the release key was unlocked:\n{}",
            log_text(&state)
        );
    }
    let signs: Vec<&Call> = log
        .iter()
        .filter(|c| c.tool.starts_with("gpg-sign"))
        .collect();
    assert!(
        signs.len() == 1 && signs[0].args.contains("-bsau"),
        "new-version.sh signed something itself:\n{}",
        log_text(&state)
    );
    assert!(
        !log.iter()
            .any(|c| c.tool == "sleep" && c.args.trim() == "300"),
        "something keeps the key unlocked:\n{}",
        log_text(&state)
    );
    assert!(!unlocked(&state), "the release key stayed unlocked");
    let pushed = kit.on_github("refs/heads/release-0.2.0");
    let head = pushed
        .split_whitespace()
        .next()
        .expect("nothing was pushed");
    let merge = log
        .iter()
        .find(|c| c.tool == "gh" && c.args.starts_with("pr merge"))
        .expect("the pull request was not merged");
    assert!(
        merge.args.contains(&format!("--match-head-commit {head}")),
        "{}",
        merge.args
    );
    assert!(
        text(&out.stdout).contains("GnuPG asks for its passphrase twice"),
        "{}",
        text(&out.stdout)
    );
    assert_no_passphrase_handed(&state, "new-version.sh");

    // A dry run keeps the key locked for the upgrade program too.
    let kit = ReleaseKit::new();
    git(
        &kit.path("repo"),
        kit.tmp.path(),
        &["tag", "v0.1.0", "HEAD~1"],
    );
    let mut cmd = kit.command("scripts/new-version.sh", &["0.2.0", "--dry-run"]);
    cmd.env(
        "SAM_RELEASE_UPGRADE_COMMAND",
        kit.path("bin-tests/run-the-upgrade-test"),
    );
    let out = run(cmd, 120);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let upgrade = calls(&kit.state())
        .into_iter()
        .find(|c| c.tool == "upgrade-program")
        .expect("the dry run did not run the upgrade program");
    assert!(
        !upgrade.unlocked,
        "the dry run started the upgrade program with the key unlocked:\n{}",
        log_text(&kit.state())
    );
}

/// The git and gh calls the stand-ins logged in `state`, each with whether
/// the release key was unlocked then: git reads your settings at every
/// call, and its fetch, ls-remote, push and pull reach origin (for an ssh
/// remote through ssh, whose settings can run a command); gh reaches GitHub
/// with your sign-in.
fn git_and_gh_calls(state: &Path) -> Vec<Call> {
    calls(state)
        .into_iter()
        .filter(|c| c.tool == "git" || c.tool == "gh")
        .collect()
}

/// No git or gh call of the release scripts runs while the release key may
/// be unlocked (owner decision R129 of 2026-11-30): each script makes GnuPG
/// forget the key as soon as it knows the key, before the first program
/// that reads your settings or reaches origin or GitHub, and again after
/// the upgrade program. Here the key is unlocked when each script starts
/// (another program used it), by the upgrade program, right as
/// new-version.sh starts release.sh, and between a script's two runs
/// (after the checkout's run copied the scripts, before the copy's run
/// starts); every git and gh call still comes after a forget: in the
/// one-command release (a first release, one with the key unlocked between
/// the runs, one with the upgrade test due, and one with the key unlocked
/// as release.sh starts), release.sh by hand (also with the key unlocked
/// between its runs), and the sealing. Before,
/// new-version.sh asked GitHub and origin (gh auth status, git fetch, git
/// ls-remote, gh run list) before its first forget, and release.sh ran
/// git, `git status` among it, before its own; and a copy's run that
/// skipped its forget passed (re-check 3 of lane B's batch, SF1).
#[test]
fn no_git_or_gh_call_runs_while_the_release_key_may_be_unlocked() {
    let locked_at_each = |state: &Path, what: &str| -> Vec<Call> {
        let log = log_text(state);
        let calls = git_and_gh_calls(state);
        assert!(!calls.is_empty(), "{what}: no git or gh call:\n{log}");
        for c in &calls {
            assert!(
                !c.unlocked,
                "{what}: `{} {}` ran while the release key may be unlocked:\n{log}",
                c.tool, c.args
            );
        }
        calls
    };
    let has = |calls: &[Call], tool: &str, word: &str| {
        calls
            .iter()
            .any(|c| c.tool == tool && c.args.split_whitespace().any(|a| a == word))
    };

    // A first release: no upgrade test, and the tags on GitHub are asked.
    let kit = ReleaseKit::new();
    let out = run(kit.new_version(), 180);
    assert!(
        out.status.success(),
        "{}\n{}",
        text(&out.stderr),
        log_text(&kit.state())
    );
    let seen = locked_at_each(&kit.state(), "a first release");
    for (tool, word) in [
        ("git", "ls-remote"),
        ("git", "fetch"),
        ("git", "push"),
        ("git", "pull"),
        ("gh", "auth"),
        ("gh", "run"),
        ("gh", "pr"),
        ("gh", "release"),
    ] {
        assert!(
            has(&seen, tool, word),
            "a first release: no `{tool} {word}` call:\n{}",
            log_text(&kit.state())
        );
    }

    // The key unlocked between the checkout's run and the copy's run, of
    // new-version.sh and of release.sh by hand (new-version.sh starts
    // release.sh from its own copy, in one run): each copy's run forgets
    // it again before its git calls.
    for (what, script) in [
        (
            "new-version.sh, the key unlocked between its runs",
            "new-version",
        ),
        (
            "release.sh by hand, the key unlocked between its runs",
            "release",
        ),
    ] {
        let kit = ReleaseKit::new();
        let mut cmd = if script == "release" {
            kit.release()
        } else {
            kit.new_version()
        };
        cmd.env("UNLOCK_BETWEEN_RUNS", "1");
        let out = run(cmd, 180);
        assert!(
            out.status.success(),
            "{what}: {}\n{}",
            text(&out.stderr),
            log_text(&kit.state())
        );
        locked_at_each(&kit.state(), what);
        // The stand-in really held the passphrase between the runs: the
        // first GnuPG call after the copy (the copy's run asking for the
        // key) found it unlocked. A later signature's forget would log
        // `gpg|unlocked|` too, so only the first one counts.
        let log = log_text(&kit.state());
        let copies: Vec<&str> = log.split(" ls-tree ").skip(1).collect();
        let first_gpg = copies
            .first()
            .and_then(|after| after.lines().find(|l| l.starts_with("gpg|")));
        assert!(
            copies.len() == 1 && first_gpg.is_some_and(|l| l.starts_with("gpg|unlocked|")),
            "{what}: the first GnuPG call after the copy of the scripts ({first_gpg:?}) did not find the key unlocked:\n{log}"
        );
    }

    // The upgrade test due (its program unlocks the key), alone and with
    // the key unlocked again right as release.sh starts.
    for (what, unlock_at_release) in [
        ("the upgrade test due", false),
        (
            "the upgrade test due, the key unlocked as release.sh starts",
            true,
        ),
    ] {
        let kit = ReleaseKit::new();
        git(
            &kit.path("repo"),
            kit.tmp.path(),
            &["tag", "v0.1.0", "HEAD~1"],
        );
        let mut cmd = kit.new_version();
        cmd.env(
            "SAM_RELEASE_UPGRADE_COMMAND",
            kit.path("bin-tests/run-the-upgrade-test"),
        );
        if unlock_at_release {
            cmd.env("UNLOCK_AT_RELEASE", "1");
        }
        let out = run(cmd, 180);
        assert!(
            out.status.success(),
            "{what}: {}\n{}",
            text(&out.stderr),
            log_text(&kit.state())
        );
        assert!(
            calls(&kit.state())
                .iter()
                .any(|c| c.tool == "upgrade-program"),
            "{what}: the upgrade program did not run"
        );
        locked_at_each(&kit.state(), what);
    }

    // release.sh by hand.
    let kit = ReleaseKit::new();
    let out = run(kit.release(), 120);
    assert!(
        out.status.success(),
        "release.sh: {}\n{}",
        text(&out.stderr),
        log_text(&kit.state())
    );
    let seen = locked_at_each(&kit.state(), "release.sh by hand");
    assert!(
        has(&seen, "git", "status") && has(&seen, "git", "tag"),
        "release.sh by hand: no git status or git tag:\n{}",
        log_text(&kit.state())
    );

    // The sealing.
    let d = Draft::new();
    d.attest_all();
    let out = d.sign();
    assert!(
        out.status.success(),
        "the sealing: {}\n{}",
        text(&out.stderr),
        log_text(d.tmp.path())
    );
    let seen = locked_at_each(d.tmp.path(), "the sealing");
    assert!(
        has(&seen, "git", "ls-remote") && has(&seen, "gh", "release"),
        "the sealing: no git ls-remote or gh release:\n{}",
        log_text(d.tmp.path())
    );
}

/// A release stopped while it waits for GitHub ends right there (hole 3 of
/// the 2026-11-30 spec): TERM, sent while `gh run list` waits for the
/// release build, makes the script forget the release key (unlocked
/// meanwhile by another program) and exit with 143, and no later command
/// runs. Its INT and TERM trap used to tidy up and let the script go on.
#[test]
fn an_interrupted_release_forgets_the_key_and_stops() {
    let kit = ReleaseKit::new();
    let state = kit.state();
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = kit.new_version();
    cmd.env("GH_WAITS", "1")
        .stdin(Stdio::null())
        .stdout(fs::File::create(dir.path().join("out")).unwrap())
        .stderr(fs::File::create(dir.path().join("err")).unwrap());
    let said = || {
        format!(
            "{}{}\n{}",
            fs::read_to_string(dir.path().join("out")).unwrap_or_default(),
            fs::read_to_string(dir.path().join("err")).unwrap_or_default(),
            log_text(&state)
        )
    };
    let mut child = cmd.spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(150);
    while !state.join("gh-waits").exists() {
        if let Some(st) = child.try_wait().unwrap() {
            panic!(
                "the release ended before it waited for GitHub ({st:?}):\n{}",
                said()
            );
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the release did not reach the wait:\n{}", said());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let waited = calls(&state).len();
    let kill = Command::new("kill")
        .args(["-s", "TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    fs::write(state.join("gh-go"), "").unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the release went on after TERM:\n{}", said());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(143), "{status:?}\n{}", said());
    assert!(
        !unlocked(&state),
        "the release key stayed unlocked:\n{}",
        said()
    );
    let later: Vec<Call> = calls(&state)
        .into_iter()
        .skip(waited)
        .filter(|c| !["gpg", "gpg-connect-agent", "gpgconf"].contains(&c.tool.as_str()))
        .collect();
    assert!(
        later.is_empty(),
        "commands ran after TERM: {later:?}\n{}",
        said()
    );
}

/// "Forgotten" counts only when GnuPG's agent says so for the very keygrip
/// (owner decision R129 of 2026-11-30): its answer to CLEAR_PASSPHRASE is
/// OK even when nothing was cached, so each of these stops release.sh
/// before it builds or tags anything, the signing script before it signs
/// or uploads, and new-version.sh before it starts release.sh: a KEYINFO
/// answer without an S line, an error, a line for another keygrip, "1"
/// despite the forget, too few words or a failed call; a keygrip in lower
/// case, one digit short or none at all; no gpg-connect-agent; a forget
/// whose fallback (gpgconf --reload gpg-agent) does not help either; and a
/// GnuPG whose prompt may keep the passphrase in a password manager (no
/// `no-allow-external-cache`), where no forget reaches it. A fallback that
/// helps lets the release go on. When the agent will not forget the key
/// right after a signature, release.sh fails after its tag and the signing
/// script uploads nothing.
#[test]
fn forgotten_counts_only_on_a_positive_answer() {
    const HOLDS: &str = "GnuPG still holds the release key's passphrase";
    const NO_GUARD: &str = "cannot be kept locked here";
    // (what, the stand-ins' settings in the state folder, whether
    // gpg-connect-agent is there, what the output says)
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], bool, &'a str);
    let cases: &[Case] = &[
        (
            "an OK without a KEYINFO line",
            &[("keyinfo", "ok-only")],
            true,
            HOLDS,
        ),
        ("an error", &[("keyinfo", "err")], true, HOLDS),
        (
            "a line for another keygrip",
            &[("keyinfo", "other")],
            true,
            HOLDS,
        ),
        ("1 despite the forget", &[("keyinfo", "one")], true, HOLDS),
        ("too few words", &[("keyinfo", "short")], true, HOLDS),
        ("a failed call", &[("keyinfo", "fail")], true, HOLDS),
        (
            "a lower-case keygrip",
            &[("grips", "lower")],
            true,
            NO_GUARD,
        ),
        ("a short keygrip", &[("grips", "short")], true, NO_GUARD),
        ("no keygrip", &[("grips", "none")], true, NO_GUARD),
        ("no gpg-connect-agent", &[], false, NO_GUARD),
        (
            "a prompt that may save the passphrase in a password manager",
            &[("external-cache", "allowed")],
            true,
            "Save in password manager",
        ),
        (
            "a forget whose fallback does not help",
            &[("clear", "ignored"), ("reload", "useless")],
            true,
            HOLDS,
        ),
    ];
    let set_up = |bin: &Path, state: &Path, settings: &[(&str, &str)], agent: bool| {
        for (file, value) in settings {
            fs::write(state.join(file), value).unwrap();
        }
        if !agent {
            fs::remove_file(bin.join("gpg-connect-agent")).unwrap();
        }
    };
    for &(what, settings, agent, says) in cases {
        // release.sh by hand, then new-version.sh in the same checkout.
        let kit = ReleaseKit::new();
        let state = kit.state();
        set_up(&kit.path("bin"), &state, settings, agent);
        let out = run(kit.release(), 120);
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(
            !out.status.success(),
            "release.sh, {what}: it went on:\n{all}"
        );
        assert!(all.contains(says), "release.sh, {what}:\n{all}");
        assert_eq!(
            kit.git_says(&["tag", "-l"]),
            "",
            "release.sh, {what}: a tag"
        );
        let log = calls(&state);
        assert!(
            !log.iter()
                .any(|c| runs_build_code(c) || c.tool.starts_with("gpg-sign")),
            "release.sh, {what}: it went on:\n{}",
            log_text(&state)
        );
        assert_eq!(
            kit.git_says(&["status", "--porcelain"]),
            "",
            "release.sh, {what}: it changed the checkout"
        );
        kit.again();
        let out = run(kit.new_version(), 120);
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(
            !out.status.success(),
            "new-version.sh, {what}: it went on:\n{all}"
        );
        assert!(all.contains(says), "new-version.sh, {what}:\n{all}");
        assert!(
            !calls(&state)
                .iter()
                .any(|c| c.tool == "release.sh" || c.tool.starts_with("gpg-sign")),
            "new-version.sh, {what}: release.sh started:\n{}",
            log_text(&state)
        );
        assert_eq!(
            kit.on_github("refs/heads/release-0.2.0"),
            "",
            "new-version.sh, {what}: it pushed"
        );

        // The signing script.
        let d = Draft::new();
        d.attest_all();
        set_up(&d.path("bin"), d.tmp.path(), settings, agent);
        let out = d.sign();
        d.assert_nothing_signed(&out);
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(all.contains(says), "sign-release.sh, {what}:\n{all}");
        assert!(
            !calls(d.tmp.path())
                .iter()
                .any(|c| c.tool.starts_with("gpg-sign")),
            "sign-release.sh, {what}: it signed"
        );
    }

    // A fallback that helps: the agent ignores the targeted forget, but
    // forgets everything when it reloads.
    let kit = ReleaseKit::new();
    fs::write(kit.state().join("clear"), "ignored").unwrap();
    let out = run(kit.release(), 120);
    assert!(
        out.status.success(),
        "{}{}\n{}",
        text(&out.stdout),
        text(&out.stderr),
        log_text(&kit.state())
    );
    assert!(
        calls(&kit.state())
            .iter()
            .any(|c| c.tool == "gpgconf" && c.args == "--reload gpg-agent"),
        "the fallback was not used:\n{}",
        log_text(&kit.state())
    );
    assert!(!unlocked(&kit.state()), "the release key stayed unlocked");

    // The agent will not forget the key right after its signature: the
    // forget right after the tag fails release.sh (the forget when it ends
    // only warns), and the signing script uploads nothing.
    let kit = ReleaseKit::new();
    fs::write(kit.state().join("stick-after-sign"), "").unwrap();
    let out = run(kit.release(), 120);
    let err = text(&out.stderr);
    assert!(!out.status.success(), "release.sh passed:\n{err}");
    assert!(
        err.contains("GnuPG still holds the release key's passphrase after the tag's signature"),
        "{err}"
    );
    let d = Draft::new();
    d.attest_all();
    fs::write(d.path("stick-after-sign"), "").unwrap();
    let out = d.sign();
    let err = text(&out.stderr);
    assert!(!out.status.success(), "sign-release.sh passed:\n{err}");
    assert!(!d.path("uploaded").exists(), "files were uploaded:\n{err}");
    assert!(
        err.contains("after the signatures") && err.contains("nothing was uploaded"),
        "{err}"
    );
}

/// The signed tag vouches only for the release's own changes: build code
/// that release.sh runs as you (cargo, the test program, make) can change
/// the checkout, and such a change must never reach the tag. A changed
/// source file, a new file, a line besides the version in Cargo.toml or
/// Cargo.lock, a man page's body, a package recipe made executable or with
/// a changed build step, a commit added to the branch, the release commit
/// rewritten (even into one the check would approve), or a line added to
/// the notes in CHANGELOG.md each stop the release before the release key
/// signs anything, and nothing is pushed. A commit the upgrade program
/// makes stops new-version.sh before release.sh, and release.sh by hand
/// stops when the checkout is not at the commit it is told to start from.
/// A commit added after release.sh, or a tag moved off the release commit,
/// stops new-version.sh before the push, and a tag moved after the push
/// stops it before the sealing. A clean release passes, its pull request is
/// merged only at the commit pushed, and the sealing runs the signing
/// script of a fresh copy of the tag's commit with that commit's notes,
/// never a copy that build code changed in the working tree.
#[test]
fn the_tag_vouches_only_for_the_release_changes() {
    // (what, when, the change, what the output names, whether release.sh's
    // tag was made)
    type Case<'a> = (&'a str, &'a str, &'a str, &'a str, bool);
    let cases: &[Case] = &[
        (
            "a rewritten release commit",
            "make",
            "git commit -q --amend --allow-empty -m swapped",
            "but this script made",
            false,
        ),
        (
            "a line added to the notes",
            "tests",
            "echo '- planted' >> CHANGELOG.md",
            "CHANGELOG.md in the release commit differs",
            false,
        ),
        (
            "a commit made by the upgrade program",
            "upgrade",
            "git commit -q --allow-empty -m planted",
            "the checkout moved from",
            false,
        ),
        ("a changed source file", "tests", "echo '// changed' >> src/lib.rs", "src/lib.rs", false),
        ("a new file", "tests", "echo 'fn main() {}' > planted.rs", "planted.rs", false),
        (
            "a line besides the version in Cargo.toml",
            "tests",
            "echo 'build = \"planted.rs\"' >> Cargo.toml",
            "Cargo.toml",
            false,
        ),
        (
            "a line besides the versions in Cargo.lock",
            "cargo",
            "printf '\\n[[package]]\\nname = \"planted\"\\nversion = \"9.9.9\"\\n' >> Cargo.lock",
            "Cargo.lock",
            false,
        ),
        (
            "a man page's body",
            "tests",
            "echo '.SH PLANTED' >> data/man/sam-jail-run.1",
            "data/man/sam-jail-run.1",
            false,
        ),
        (
            "an executable package recipe",
            "tests",
            "chmod +x packaging/arch/PKGBUILD",
            "packaging/arch/PKGBUILD",
            false,
        ),
        (
            "a changed build step in the package recipe",
            "make",
            "sed -i 's/cargo build --release/cargo build --release; sh planted.sh/' packaging/arch/PKGBUILD",
            "packaging/arch/PKGBUILD",
            false,
        ),
        (
            "a commit on the branch",
            "make",
            "git commit -q --allow-empty -m planted",
            "other commits",
            false,
        ),
        (
            "a commit after release.sh",
            "after",
            "git commit -q --allow-empty -m planted",
            "other commits",
            true,
        ),
        (
            "a tag moved off the release commit",
            "after",
            "git tag -f -a v0.2.0 -m planted HEAD",
            "does not point to the release commit",
            true,
        ),
    ];
    for &(what, when, change, names, tagged) in cases {
        let kit = ReleaseKit::new();
        let state = kit.state();
        let mut cmd = kit.new_version();
        if when == "upgrade" {
            // A released version, so the upgrade program runs.
            git(
                &kit.path("repo"),
                kit.tmp.path(),
                &["tag", "v0.1.0", "HEAD~1"],
            );
            cmd.env(
                "SAM_RELEASE_UPGRADE_COMMAND",
                kit.path("bin-tests/run-the-upgrade-test"),
            );
        }
        if when == "after" {
            cmd.env("AFTER_RELEASE", change);
        } else {
            cmd.env("TAMPER_AT", when).env("TAMPER", change);
        }
        let out = run(cmd, 180);
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(
            !out.status.success(),
            "{what}: the release went through:\n{all}"
        );
        assert!(
            all.contains(names),
            "{what}: the output does not name {names:?}:\n{all}"
        );
        let signs = calls(&state)
            .iter()
            .filter(|c| c.tool.starts_with("gpg-sign"))
            .count();
        assert_eq!(
            signs,
            usize::from(tagged),
            "{what}: the release key signed:\n{}",
            log_text(&state)
        );
        assert!(
            all.contains(match (when, tagged) {
                ("upgrade", _) => "the release starts only from the matched commit",
                (_, true) => "nothing was pushed",
                _ => "nothing is tagged",
            }),
            "{what}:\n{all}"
        );
        for name in ["refs/heads/release-0.2.0", "refs/tags/v0.2.0"] {
            assert_eq!(kit.on_github(name), "", "{what}: {name} was pushed");
        }
        assert!(!unlocked(&state), "{what}: the release key stayed unlocked");
    }

    // The tag moved on this computer after the push, before the sealing:
    // the sealing's fresh copy of the tag is not the checked release
    // commit, so nothing is sealed.
    let kit = ReleaseKit::new();
    let mut cmd = kit.new_version();
    cmd.env("TAMPER_AT", "gh")
        .env("TAMPER", "git tag -f -a v0.2.0 -m planted HEAD");
    let out = run(cmd, 180);
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "the release went through:\n{all}");
    assert!(
        all.contains("not the checked release commit") && all.contains("nothing was sealed"),
        "{all}"
    );
    assert!(
        !calls(&kit.state())
            .iter()
            .any(|c| c.tool == "sign-release.sh"),
        "the sealing ran:\n{}",
        log_text(&kit.state())
    );

    // release.sh by hand, told to start from another commit than the one
    // checked out.
    let kit = ReleaseKit::new();
    let mut cmd = kit.release();
    cmd.env("SAM_RELEASE_BASE", kit.git_says(&["rev-parse", "HEAD~1"]));
    let out = run(cmd, 120);
    let err = text(&out.stderr);
    assert!(!out.status.success(), "it went on:\n{err}");
    assert!(
        err.contains("not at the commit the release starts from"),
        "{err}"
    );
    assert!(
        !calls(&kit.state())
            .iter()
            .any(|c| runs_build_code(c) || c.tool.starts_with("gpg-sign")),
        "it went on:\n{}",
        log_text(&kit.state())
    );

    // The notes of the pull request come from the checked commit, while
    // build code adds a note to the working tree after the release commit
    // (the dirty tree stops the script later, at its switch back to main).
    let kit = ReleaseKit::new();
    let mut cmd = kit.new_version();
    cmd.env("TAMPER_AT", "make").env(
        "TAMPER",
        "sed -i 's/^## 0.2.0 - .*$/&\\n\\n- a planted note/' CHANGELOG.md",
    );
    let out = run(cmd, 180);
    let opened = log_text(&kit.state());
    assert!(
        opened.contains("|pr create ") && !opened.contains("a planted note"),
        "{}\n{opened}",
        text(&out.stderr)
    );
    // They are the notes of this version, not of the one before: the
    // version reaches awk as a variable (never inside its program text).
    // The pull request's entry alone counts, up to the next logged call
    // (the release commit and the tag carry the notes too).
    let start = opened.find("|pr create ").unwrap();
    let pr = opened[start..]
        .lines()
        .enumerate()
        .take_while(|(i, l)| {
            *i == 0
                || !l
                    .split('|')
                    .nth(1)
                    .is_some_and(|m| m == "locked" || m == "unlocked")
        })
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        pr.contains("### A change") && pr.contains("### A note") && !pr.contains("- first"),
        "the pull request does not hold the notes of 0.2.0 alone:\n{pr}"
    );

    // A clean release, while build code changes the signing script in the
    // working tree after the release commit.
    let kit = ReleaseKit::new();
    let mut cmd = kit.new_version();
    cmd.env("TAMPER_AT", "make").env(
        "TAMPER",
        "printf '#!/bin/sh\\n. \"$GNUPG_STATE/lib.sh\"\\nnote planted-signing \"$*\"\\n' > scripts/sign-release.sh",
    );
    let out = run(cmd, 180);
    assert!(
        out.status.success(),
        "{}{}\n{}",
        text(&out.stdout),
        text(&out.stderr),
        log_text(&kit.state())
    );
    let log = log_text(&kit.state());
    assert!(
        !log.contains("planted"),
        "the sealing ran or read what build code changed:\n{log}"
    );
    let pushed = kit.on_github("refs/heads/release-0.2.0");
    let head = pushed
        .split_whitespace()
        .next()
        .expect("the branch was not pushed");
    assert_eq!(head, kit.git_says(&["rev-parse", "release-0.2.0"]));
    let tags = kit.git_says(&["ls-remote", "--tags", "origin"]);
    let release_commit = kit.git_says(&["rev-parse", "release-0.2.0^"]);
    assert!(
        tags.contains(&format!("{release_commit}\trefs/tags/v0.2.0^{{}}")),
        "the tag on GitHub is not on the release commit {release_commit}:\n{tags}"
    );
    let merge = calls(&kit.state())
        .into_iter()
        .find(|c| c.tool == "gh" && c.args.starts_with("pr merge"))
        .expect("the pull request was not merged");
    assert!(
        merge.args.contains(&format!("--match-head-commit {head}")),
        "{}",
        merge.args
    );
    // The sealing got the checked commits.
    let sealed = calls(&kit.state())
        .into_iter()
        .find(|c| c.tool == "sign-release.sh")
        .expect("the sealing did not run");
    assert_eq!(
        sealed.args,
        format!("v0.2.0 head={head} commit={release_commit}")
    );
    // The working tree still holds what build code wrote: the sealing ran
    // the checked commit's script, not the working tree's.
    assert!(
        fs::read_to_string(kit.path("repo/scripts/sign-release.sh"))
            .unwrap()
            .contains("planted-signing"),
        "the planted script was not there to ignore"
    );
}

/// git's user name and email reach the Fedora spec's changelog line exactly
/// as they are (re-check 3 of lane B's batch): release.sh hands them to
/// sed's replacement text with `\`, `/` and `&` escaped, so a name and an
/// email holding all three land as written and the release goes through;
/// a name holding a line break stops the release with a message before it
/// changes anything (no file, no commit), release.sh by hand and the
/// one-command release alike (no release branch either; re-check 4).
/// Before, the `/` ended sed's s command early and the rest of the name
/// became its flags (GNU sed's `e` runs a command), a line break started
/// another sed command, and new-version.sh made the branch before
/// release.sh refused the name.
#[test]
fn the_release_writes_git_user_name_into_the_fedora_spec_as_it_is() {
    let kit = ReleaseKit::new();
    let (t, repo) = (kit.tmp.path(), kit.path("repo"));
    git(&repo, t, &["config", "user.name", "A/B & C\\D"]);
    git(
        &repo,
        t,
        &["config", "user.email", "a&b/c\\d@example.invalid"],
    );
    let out = run(kit.release(), 120);
    assert!(
        out.status.success(),
        "{}\n{}",
        text(&out.stderr),
        log_text(&kit.state())
    );
    let spec = fs::read_to_string(repo.join("packaging/fedora/sam-jail.spec")).unwrap();
    let line = spec
        .lines()
        .find(|l| l.starts_with("* ") && l.ends_with(" - 0.2.0-1"))
        .unwrap_or_else(|| panic!("no changelog line for 0.2.0:\n{spec}"));
    assert!(
        line.ends_with(" A/B & C\\D <a&b/c\\d@example.invalid> - 0.2.0-1"),
        "the changelog line does not hold the name and email as they are: {line}"
    );

    // A line break in the name: nothing changes.
    let kit = ReleaseKit::new();
    let (t, repo) = (kit.tmp.path(), kit.path("repo"));
    git(&repo, t, &["config", "user.name", "A\ne x"]);
    let head = kit.git_says(&["rev-parse", "HEAD"]);
    let out = run(kit.release(), 120);
    assert!(
        !out.status.success() && text(&out.stderr).contains("holds a line break"),
        "a name with a line break: {}",
        text(&out.stderr)
    );
    assert_eq!(kit.git_says(&["status", "--porcelain"]), "");
    assert_eq!(kit.git_says(&["rev-parse", "HEAD"]), head);

    // The same name in the one-command release: new-version.sh stops
    // before it makes the release branch, and nothing changes.
    let kit = ReleaseKit::new();
    let (t, repo) = (kit.tmp.path(), kit.path("repo"));
    git(&repo, t, &["config", "user.name", "A\ne x"]);
    let head = kit.git_says(&["rev-parse", "HEAD"]);
    let out = run(kit.new_version(), 180);
    assert!(
        !out.status.success() && text(&out.stderr).contains("holds a line break"),
        "the one-command release, a name with a line break: {}",
        text(&out.stderr)
    );
    assert_eq!(
        kit.git_says(&["branch", "--list", "release-0.2.0"]),
        "",
        "the one-command release made its branch before it refused the name"
    );
    assert_eq!(kit.git_says(&["branch", "--show-current"]), "main");
    assert_eq!(kit.git_says(&["status", "--porcelain"]), "");
    assert_eq!(kit.git_says(&["rev-parse", "HEAD"]), head);
}

/// new-version.sh's awk texts that take the pull request's notes, as
/// [`ShellReader`] reads `script`, after the rule against backquotes
/// ([`backquotes`]): a script holding one is refused for it, unread.
fn notes_awk_texts(script: &str) -> Result<Vec<String>, Vec<String>> {
    let quoted = backquotes(script);
    if !quoted.is_empty() {
        return Err(quoted);
    }
    Ok(ShellReader::read(script)
        .programs
        .into_iter()
        .filter(|(kind, text, _)| *kind == "awk" && text.contains("index($0, \"## \" v)"))
        .map(|(_, text, _)| text)
        .collect())
}

/// The pull request's notes come from the new version's own section of
/// CHANGELOG.md under either heading form, `## 0.2.0 - DATE` (what
/// release.sh writes) and `## [0.2.0] - DATE`, up to the next `## `
/// heading: new-version.sh's own awk text, as the shell reader reads it,
/// runs on both forms (re-check 4 of lane B's batch). The bracket form
/// cannot reach a real run's release commit: release.sh writes the plain
/// form, and its pin of the files it edits (CHANGELOG.md among them,
/// checked again before the tag) keeps the release commit on what it
/// wrote; so the text itself runs here, and the whole release checks the
/// plain form (`the_tag_vouches_only_for_the_release_changes`).
/// new-version.sh goes through the rule against backquotes first
/// ([`notes_awk_texts`]): a backquote planted in it is refused, with its
/// line, before the reader reads it (re-check 7 of lane B's batch).
#[test]
fn the_pull_request_notes_come_from_either_heading_form() {
    let script = fs::read_to_string(root().join("scripts/new-version.sh")).unwrap();
    let notes = notes_awk_texts(&script)
        .unwrap_or_else(|q| panic!("scripts/new-version.sh:\n{}", q.join("\n")));
    assert_eq!(notes.len(), 1, "new-version.sh's notes awk text: {notes:?}");
    // The rule against backquotes runs first: a planted one is refused
    // with its line, before the reader reads the script.
    let lines = script.lines().count();
    assert_eq!(
        notes_awk_texts(&format!("{script}# a planted `date`\n")),
        Err(vec![format!(
            "{}: a backquote, which this check refuses",
            lines + 1
        )]),
        "a backquote planted in new-version.sh was not refused before the reader read it"
    );
    for (heading, older) in [
        ("## 0.2.0 - 2026-12-01", "## 0.1.0 - 2026-01-01"),
        ("## [0.2.0] - 2026-12-01", "## [0.1.0] - 2026-01-01"),
    ] {
        // A changelog of its own, in a fresh folder.
        let tmp = tempfile::tempdir().unwrap();
        let changelog = tmp.path().join("changelog");
        fs::write(
            &changelog,
            format!("# Changelog\n\n## Unreleased\n\n{heading}\n\n### A change\n\n- something\n\n{older}\n\n- first\n"),
        )
        .unwrap();
        let out = Command::new(real_tool("awk"))
            .args(["-v", "v=0.2.0", &notes[0]])
            .arg(&changelog)
            .output()
            .unwrap();
        assert!(out.status.success(), "{heading}: {}", text(&out.stderr));
        assert_eq!(
            text(&out.stdout),
            "\n### A change\n\n- something\n\n",
            "{heading}: not the notes of 0.2.0 alone"
        );
    }
}

/// The change check by itself (release_changes_check in
/// scripts/release-guard.sh), on the commits of a real release run with one
/// change slipped into the release commit or the PKGBUILD commit each time:
/// a `%post` section or a line after the changelog entry in the Fedora
/// spec, a second `<release>` line in the metainfo file, a deleted
/// changes/README.md, an added note, a note deleted in a deeper folder of
/// changes/, a man page in a deeper folder of data/man, a link, a changed
/// or added line in .SRCINFO, and another file in the PKGBUILD commit are
/// each refused, with the file's name; the release's own commits pass.
#[test]
fn the_change_check_allows_only_the_release_own_changes() {
    let kit = ReleaseKit::new();
    let out = run(kit.release(), 120);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let t = kit.tmp.path();
    let repo = kit.path("repo");
    let rev = |r: &str| kit.git_says(&["rev-parse", r]);
    let (base, release, pkgbuild) = (rev("HEAD~2"), rev("HEAD~1"), rev("HEAD"));
    let in_repo = |script: &str, args: &[&str]| -> Output {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script, "sh"])
            .args(args)
            .current_dir(&repo)
            .env("HOME", t)
            .env("GIT_CONFIG_GLOBAL", t.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            // The kit's git notes each call there.
            .env("GNUPG_STATE", kit.state())
            .env("PATH", path_without_gnupg(t, &kit.path("bin")));
        run(cmd, 60)
    };
    let check = |tip: &str| {
        in_repo(
            ". scripts/release-guard.sh; release_changes_check \"$1\" \"$2\"",
            &[&base, tip],
        )
    };
    let out = check(&pkgbuild);
    assert!(
        out.status.success(),
        "the release's own commits were refused: {}",
        text(&out.stderr)
    );
    // (what, the commit changed, the change, the file named)
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "a %post section in the Fedora spec",
            "release",
            "sed -i 's/^%changelog$/%post\\n\\/bin\\/true\\n\\n%changelog/' packaging/fedora/sam-jail.spec",
            "packaging/fedora/sam-jail.spec",
        ),
        (
            "a line after the Fedora changelog entry",
            "release",
            "echo '- planted' >> packaging/fedora/sam-jail.spec",
            "packaging/fedora/sam-jail.spec",
        ),
        (
            "a second release line in the metainfo file",
            "release",
            "sed -i 's|  </releases>|    <release version=\"9.9.9\" date=\"2026-01-01\"/>\\n  </releases>|' data/io.github.gitzekatze.SAM.metainfo.xml",
            "data/io.github.gitzekatze.SAM.metainfo.xml",
        ),
        (
            "a deleted changes/README.md",
            "release",
            "git rm -q changes/README.md",
            "changes/README.md",
        ),
        (
            "an added note",
            "release",
            "printf '### Planted\\n' > changes/planted.md",
            "changes/planted.md",
        ),
        (
            "a note deleted in a deeper folder",
            "release",
            "git rm -q changes/archive/old.md",
            "changes/archive/old.md",
        ),
        (
            "a man page in a deeper folder",
            "release",
            "sed -i 's/2026-01-01/2026-02-02/' data/man/extra/sam-jail-extra.1",
            "data/man/extra/sam-jail-extra.1",
        ),
        (
            "a link",
            "release",
            "ln -s ../../src/lib.rs data/man/sam-jail-link.1",
            "data/man/sam-jail-link.1",
        ),
        (
            "a changed line in .SRCINFO",
            "pkgbuild",
            "sed -i 's/^\\tdepends = sam-jail-cli=.*$/\\tdepends = planted/' packaging/arch/.SRCINFO",
            "packaging/arch/.SRCINFO",
        ),
        (
            "an added line in .SRCINFO",
            "pkgbuild",
            "printf '\\tinstall = planted.install\\n' >> packaging/arch/.SRCINFO",
            "packaging/arch/.SRCINFO",
        ),
        (
            "another file in the PKGBUILD commit",
            "pkgbuild",
            "echo '// planted' >> src/lib.rs",
            "src/lib.rs",
        ),
    ];
    for &(what, commit, change, names) in cases {
        let at = if commit == "release" {
            &release
        } else {
            &pkgbuild
        };
        git(&repo, t, &["checkout", "-q", "--detach", at]);
        let out = in_repo(change, &[]);
        assert!(out.status.success(), "{what}: {}", text(&out.stderr));
        git(&repo, t, &["add", "-A"]);
        git(
            &repo,
            t,
            &["commit", "-q", "--amend", "--no-edit", "--allow-empty"],
        );
        if commit == "release" {
            git(&repo, t, &["cherry-pick", "--allow-empty", &pkgbuild]);
        }
        let out = check(&rev("HEAD"));
        assert!(!out.status.success(), "{what}: the change check passed");
        assert!(
            text(&out.stderr).contains(&format!("the change check: {names}")),
            "{what}: {}",
            text(&out.stderr)
        );
    }
}

/// The AppImage build never signs with a release key (owner decision R129
/// of 2026-11-30): it runs build code as you, and only the signing script
/// seals with that key, after GitHub's release build. SIGN_KEY naming a
/// key of RELEASE_KEYS (crates/sam-runner/src/release_key.rs) as its
/// fingerprint, in lower case, as its long key ID or as its user ID, or a
/// key GnuPG does not have, stops scripts/make-appimage.sh before cargo
/// runs; a developer's key, or no SIGN_KEY, passes the guard.
#[test]
fn make_appimage_refuses_the_release_key() {
    let lower = SIGN_KEY.to_lowercase();
    let cases: &[(&str, bool, &str)] = &[
        (SIGN_KEY, false, "names SAM's release key"),
        (&lower, false, "names SAM's release key"),
        ("B1764CFD72A238E6", false, "names SAM's release key"),
        ("0xB1764CFD72A238E6", false, "names SAM's release key"),
        ("SAM release key", false, "names SAM's release key"),
        ("release@example.invalid", false, "names SAM's release key"),
        ("NOBODY", false, "GnuPG has no secret key"),
        (DEV_KEY, true, ""),
        ("", true, ""),
    ];
    for &(key, passes, says) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let repo = t.join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::copy(
            root().join("scripts/make-appimage.sh"),
            repo.join("scripts/make-appimage.sh"),
        )
        .unwrap();
        let key_file = repo.join("crates/sam-runner/src/release_key.rs");
        fs::create_dir_all(key_file.parent().unwrap()).unwrap();
        fs::copy(
            root().join("crates/sam-runner/src/release_key.rs"),
            &key_file,
        )
        .unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.2.0\"\n",
        )
        .unwrap();
        let runtime = t.join("runtime");
        fs::write(&runtime, "an AppImage runtime").unwrap();
        let bin = t.join("bin");
        gnupg_stand_ins(&bin, &t.join("gnupg"));
        // cargo records that it ran and stops the build there.
        write_exec(
            &bin.join("cargo"),
            "#!/bin/sh\n. \"$GNUPG_STATE/lib.sh\"\nnote cargo \"$*\"\nexit 1\n",
        );
        write_exec(&bin.join("mksquashfs"), "#!/bin/sh\nexit 0\n");
        let mut cmd = Command::new("sh");
        cmd.arg("scripts/make-appimage.sh")
            .current_dir(&repo)
            .env("SIGN_KEY", key)
            .env("RUNTIME", &runtime)
            .env("RUNTIME_SHA256", sha256(&runtime))
            .env("GNUPG_STATE", t.join("gnupg"))
            .env("HOME", t)
            .env("PATH", path_without_gnupg(t, &bin));
        let out = run(cmd, 60);
        let built = calls(&t.join("gnupg")).iter().any(|c| c.tool == "cargo");
        assert!(
            !out.status.success(),
            "{key:?}: the stand-in cargo did not stop it"
        );
        assert_eq!(built, passes, "{key:?}: {}", text(&out.stderr));
        assert!(
            text(&out.stderr).contains(says),
            "{key:?}: {}",
            text(&out.stderr)
        );
        assert!(
            !calls(&t.join("gnupg"))
                .iter()
                .any(|c| c.tool.starts_with("gpg-sign")),
            "{key:?}: something was signed"
        );
    }
}

/// No release script hands GnuPG a passphrase (owner decision R129 of
/// 2026-11-30): GnuPG asks for it through its own prompt, and the scripts
/// never read, store or pass it. Across a release by hand, a sealing and a
/// whole one-command release, no gpg or agent call gets a passphrase
/// option, a loopback prompt or a preset passphrase, gpg-preset-passphrase
/// never runs, and no gpg call gets a variable with PASSPHRASE in its
/// name. Nor does any of the scripts' code name one.
#[test]
fn no_release_script_hands_gnupg_a_passphrase() {
    for script in [
        "new-version.sh",
        "release.sh",
        "sign-release.sh",
        "release-guard.sh",
        "make-appimage.sh",
    ] {
        let src = fs::read_to_string(root().join("scripts").join(script)).unwrap();
        for line in src.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let lower = line.to_lowercase();
            for word in ["--passphrase", "pinentry-mode", "loopback", "preset"] {
                assert!(!lower.contains(word), "{script}: {line}");
            }
        }
    }
    let kit = ReleaseKit::new();
    let out = run(kit.release(), 120);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_no_passphrase_handed(&kit.state(), "release.sh");

    let d = Draft::new();
    d.attest_all();
    let out = d.sign();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_no_passphrase_handed(d.tmp.path(), "sign-release.sh");

    let kit = ReleaseKit::new();
    let out = run(kit.new_version(), 180);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_no_passphrase_handed(&kit.state(), "new-version.sh");
}

/// The release key's guard against the real GnuPG (scripts/release-guard.sh;
/// owner decision R129 of 2026-11-30): in a throwaway GnuPG folder with two
/// throwaway keys and a prompt stand-in that counts the passphrase
/// requests, each key signs as sign-appimage signs (`--batch`, the input
/// piped), GnuPG asks once for each, and the guard's own reading of the
/// agent's KEYINFO answer sees both cached. After the guard forgets the
/// first key, the agent holds the second key's passphrase still and not the
/// first's, the fallback (gpgconf --reload gpg-agent, which forgets every
/// key) was not used, and signing with the first key asks again while the
/// second does not. A wrong CLEAR_PASSPHRASE mode would leave the first
/// key cached, and the fallback would forget the second too. Each key has
/// a passphrase of its own: GnuPG's agent unlocks a key with a passphrase
/// it holds for another key that shares it (docs/handbook/care.md). The
/// guard also reads GnuPG's own setting for the prompt's password manager:
/// it refuses until gpg-agent.conf says `no-allow-external-cache` (asked as
/// the release scripts ask it, on the locked PATH; with a gpgconf of the
/// user's own first on PATH, it refuses that gpgconf by name). Runs
/// only with SAM_TEST_GPG=1 (CI sets it; then missing tools fail the
/// test).
#[test]
fn the_agent_forgets_only_the_key_it_is_told() {
    if std::env::var("SAM_TEST_GPG").as_deref() != Ok("1") {
        sam_runner::contracts::skip("set SAM_TEST_GPG=1 (with GnuPG installed)")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // gpgv too: key_check_tools checks it by name, as the signing tool runs it.
    for tool in ["gpg", "gpg-agent", "gpg-connect-agent", "gpgconf", "gpgv"] {
        assert!(
            sam_core::util::which(tool).is_some(),
            "SAM_TEST_GPG=1, but {tool} is not installed"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let home = t.join("gnupg");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    // Stops the throwaway agent at the end, also when the test fails.
    let _agent = gpg_agent::Stop::new(&home);
    // The prompt stand-in answers with the passphrase of the key the
    // agent's description names.
    let asked = t.join("asked");
    let pinentry = t.join("pinentry");
    write_exec(
        &pinentry,
        &format!(
            "#!/bin/sh\necho 'OK Pleased to meet you'\npass=\nwhile IFS= read -r line; do\n\
             case $line in\n\
             SETDESC*a@example.invalid*) pass='the passphrase of a@example.invalid'; echo OK ;;\n\
             SETDESC*b@example.invalid*) pass='the passphrase of b@example.invalid'; echo OK ;;\n\
             GETPIN*) echo asked >> '{asked}'; printf 'D %s\\nOK\\n' \"$pass\" ;;\n\
             'GETINFO pid'*) printf 'D %s\\nOK\\n' \"$$\" ;;\n\
             BYE*) echo 'OK closing connection'; exit 0 ;;\n\
             *) echo OK ;;\n\
             esac\ndone\n",
            asked = asked.display()
        ),
    );
    fs::write(
        home.join("gpg-agent.conf"),
        format!("pinentry-program {}\n", pinentry.display()),
    )
    .unwrap();
    // A gpgconf first on PATH writes down its calls and runs the real one:
    // the guard takes GnuPG's programs only from the system's folders, so
    // it never runs this one. (That the fallback, which forgets every key,
    // was not used shows in the second key, still cached.)
    let gpgconf_calls = t.join("gpgconf-calls");
    write_exec(
        &t.join("bin/gpgconf"),
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            gpgconf_calls.display(),
            real_tool("gpgconf").display()
        ),
    );
    let path = path_with(&t.join("bin"));
    let in_home = |mut cmd: Command| -> Output {
        cmd.env("GNUPGHOME", &home).env("PATH", &path);
        run(cmd, 60)
    };
    let mut keys = Vec::new();
    for (who, mail) in [
        ("A <a@example.invalid>", "a@example.invalid"),
        ("B <b@example.invalid>", "b@example.invalid"),
    ] {
        let passphrase = format!("the passphrase of {mail}");
        let mut cmd = Command::new("gpg");
        cmd.args(["--batch", "--pinentry-mode", "loopback", "--passphrase"])
            .arg(&passphrase)
            .args(["--quick-gen-key", who, "ed25519", "sign", "never"]);
        let out = in_home(cmd);
        assert!(out.status.success(), "{who}: {}", text(&out.stderr));
        let mut cmd = Command::new("gpg");
        cmd.args(["--batch", "--with-colons", "--list-secret-keys", who]);
        let listing = text(&in_home(cmd).stdout);
        let fpr = listing
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .and_then(|l| l.split(':').nth(9))
            .unwrap_or_else(|| panic!("{who}: no fingerprint:\n{listing}"))
            .to_string();
        keys.push(fpr);
    }
    // The guard's own functions, sourced as the release scripts do.
    let guard = |call: &str, arg: &str| -> Output {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(". \"$1\"; key_find_tools && {call} \"$2\""),
            "sh",
        ])
        .arg(root().join("scripts/release-guard.sh"))
        .arg(arg);
        in_home(cmd)
    };
    let grips = |fpr: &str| -> Vec<String> {
        let out = guard("key_grips", fpr);
        assert!(
            out.status.success(),
            "no keygrips for {fpr}: {}",
            text(&out.stderr)
        );
        text(&out.stdout).lines().map(String::from).collect()
    };
    let word = |grip: &str| -> String {
        let out = guard("key_cached_word", grip);
        assert!(
            out.status.success(),
            "the guard cannot read the agent's answer for {grip}"
        );
        text(&out.stdout).trim().to_string()
    };
    let sign = |fpr: &str| {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "printf '%s' 'a digest' | gpg --batch --yes --armor --detach-sign --local-user \"$1\" --output -",
            "sh",
            fpr,
        ]);
        let out = in_home(cmd);
        assert!(
            out.status.success() && text(&out.stdout).contains("BEGIN PGP SIGNATURE"),
            "{fpr} did not sign: {}",
            text(&out.stderr)
        );
    };
    let prompts = || {
        fs::read_to_string(&asked)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let (a, b) = (&keys[0], &keys[1]);
    let (grips_a, grips_b) = (grips(a), grips(b));
    // The guard reads GnuPG's own setting: the prompt may keep the
    // passphrase in a password manager until gpg-agent.conf says
    // no-allow-external-cache. As the release scripts call it, on the
    // locked PATH (it checks GnuPG's programs by name there too): with the
    // gpgconf of the user's own first on PATH, it refuses that one by name.
    let out = guard("key_check_tools", a);
    assert!(
        !out.status.success() && text(&out.stderr).contains("gpgconf was not found in"),
        "the guard took a gpgconf of the user's own by name: {}",
        text(&out.stderr)
    );
    let out = guard("release_lock_path && key_check_tools", a);
    assert!(
        !out.status.success() && text(&out.stderr).contains("Save in password manager"),
        "the guard did not see that the external cache is allowed: {}",
        text(&out.stderr)
    );
    let conf = home.join("gpg-agent.conf");
    let mut settings = fs::read_to_string(&conf).unwrap();
    settings.push_str("no-allow-external-cache\n");
    fs::write(&conf, settings).unwrap();
    let out = guard("release_lock_path && key_check_tools", a);
    assert!(
        out.status.success(),
        "the guard did not see no-allow-external-cache: {}",
        text(&out.stderr)
    );
    // Start from an agent that holds nothing (the key generation's
    // passphrases included).
    let mut cmd = Command::new(real_tool("gpgconf"));
    cmd.args(["--reload", "gpg-agent"]);
    assert!(in_home(cmd).status.success());
    for g in grips_a.iter().chain(&grips_b) {
        assert_eq!(word(g), "-", "{g} is cached before any signature");
    }
    let before = prompts();
    sign(a);
    sign(b);
    assert_eq!(prompts(), before + 2, "GnuPG did not ask once for each key");
    for g in grips_a.iter().chain(&grips_b) {
        assert_eq!(
            word(g),
            "1",
            "the agent does not hold {g} after its signature"
        );
    }
    let out = guard("key_forget", a);
    assert!(
        out.status.success(),
        "the guard did not forget {a}: {}",
        text(&out.stderr)
    );
    for g in &grips_a {
        assert_eq!(word(g), "-", "{g} is still cached after the forget");
    }
    for g in &grips_b {
        assert_eq!(
            word(g),
            "1",
            "the other key was forgotten too: the targeted forget missed, and the fallback forgot every key"
        );
    }
    assert!(
        !gpgconf_calls.exists(),
        "the guard ran the gpgconf on PATH: {}",
        fs::read_to_string(&gpgconf_calls).unwrap_or_default()
    );
    sign(a);
    assert_eq!(
        prompts(),
        before + 3,
        "signing with the forgotten key did not ask"
    );
    sign(b);
    assert_eq!(
        prompts(),
        before + 3,
        "signing with the other key asked again"
    );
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
