//! sam-runner: the orchestration layer shared by the CLI and the GUI.
//!
//! * [`ops`]: the [`ops::SAM`] facade: add, re-extract, stale handling,
//!   permissions, presets, scanning
//! * [`bwrap`]: checks that Bubblewrap can run here
//! * [`launch`]: building and running sandboxes, logs and crash capture
//! * [`dbus_proxy`]: filtered session bus through xdg-dbus-proxy
//! * [`kernel`]: Landlock and seccomp
//! * [`doctor`]: environment checks, diagnostics and bug reports
//! * [`diagnose`]: dynamic dependency fallback via strace

// The privacy check (crates/sam-jail-cli/tests/network_use.rs): every way
// this program could reach the network or start a program is an #[expect]
// listed there (clippy.toml: disallowed-methods, disallowed-types).
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::disallowed_types))]

pub mod app_lock;
pub mod bwrap;
pub mod contracts;
pub mod dbus_check;
pub mod dbus_proxy;
pub mod device_watch;
pub mod diagnose;
pub mod doctor;
pub mod file_checks;
pub mod gate;
pub mod home_live;
pub mod home_shared;
pub mod keeper;
pub mod kernel;
pub mod launch;
pub mod link_probe;
pub mod netns;
pub mod ops;
pub mod own_names;
mod page_plan;
mod place_checks;
pub mod probe;
pub mod progress;
pub mod pty;
mod read_only_places;
pub mod release_key;
pub mod repair;
pub mod room_rules;
pub mod room_service;
pub mod same_plan;
pub mod sound_relay;
pub mod testenv;
pub mod updates;
pub mod verify;
pub mod wayland_ctx;
pub mod zsync;

/// Locate the `sam-jail-run` helper (used for desktop launchers and as the
/// in-sandbox Landlock helper): this program, the one next to it, the one
/// of the same Cargo build, or the first on `PATH`. Tests run from inside
/// Cargo's build folder (`target/<profile>/…`, marked by `.cargo-lock`),
/// with the helper at its top; without that step, a test (or a mutation
/// run) that needs the helper skipped itself unless `PATH` was set by hand.
/// A program of a Cargo build never takes a helper from `PATH`: that would
/// be an installed SAM or another build, so a test would check a different
/// version than the one it was built with.
pub fn find_helper() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok();
    helper_from(exe.as_deref(), || sam_core::util::which("sam-jail-run"))
}

/// find_helper's rule, with the lookup on `PATH` given.
fn helper_from(
    exe: Option<&std::path::Path>,
    on_path: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    if let Some(exe) = exe {
        if let Some(h) = helper_for(exe) {
            return Some(h);
        }
        if cargo_build_of(exe).is_some() {
            return None;
        }
    }
    on_path()
}

/// The profile folder (`target/<profile>`) when `exe` belongs to a Cargo build.
fn cargo_build_of(exe: &std::path::Path) -> Option<&std::path::Path> {
    exe.parent()?
        .ancestors()
        .take(6)
        .find(|d| d.join(".cargo-lock").is_file())
}

/// The helper for the program `exe`, without looking at `PATH`. Next to
/// the program and in its Cargo build, only a program that can run
/// ([`sam_core::util::beside_program`]): the empty file a start makes at
/// a missing `sam-jail-run` beside SAM's program, so that an app cannot
/// put a program of its own there, counts as missing: no start fails at
/// running it, and doctor never reports it as the helper.
fn helper_for(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    if exe.file_name().is_some_and(|n| n == "sam-jail-run") {
        return Some(exe.to_path_buf());
    }
    let dir = exe.parent()?;
    if let Some(next_to) = sam_core::util::beside_program(dir, "sam-jail-run") {
        return Some(next_to);
    }
    cargo_build_of(exe).and_then(|d| sam_core::util::beside_program(d, "sam-jail-run"))
}

#[cfg(test)]
mod helper_tests {
    use super::{helper_for, helper_from};
    use std::fs;
    use std::path::PathBuf;

    /// A program of a Cargo build whose helper is not built gets none, even
    /// when one is on PATH (an installed SAM or another build): the test then
    /// says it cannot run, instead of checking a different version. An
    /// installed program still finds a helper on PATH.
    #[test]
    fn a_build_never_takes_a_helper_from_path() {
        let t = tempfile::tempdir().unwrap();
        let profile = t.path().join("target/debug");
        fs::create_dir_all(profile.join("deps")).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        let installed = PathBuf::from("/usr/bin/sam-jail-run");
        let on_path = || Some(installed.clone());
        assert_eq!(
            helper_from(Some(&profile.join("deps/layers-0123")), on_path),
            None
        );
        let bin = t.path().join("opt/bin");
        fs::create_dir_all(&bin).unwrap();
        assert_eq!(
            helper_from(Some(&bin.join("sam-jail")), on_path),
            Some(installed.clone())
        );
        assert_eq!(helper_from(None, on_path), Some(installed.clone()));
    }

    /// A test program inside Cargo's build folder finds the helper of its
    /// own build, so tests that need it run instead of skipping; an
    /// installed program never looks above its own folder.
    #[test]
    fn tests_find_the_helper_of_their_own_build() {
        let t = tempfile::tempdir().unwrap();
        let profile = t.path().join("target/debug");
        let out = profile.join("build/sam-runner/0123abcd/out");
        fs::create_dir_all(&out).unwrap();
        fs::write(profile.join("sam-jail-run"), b"").unwrap();
        runnable(&profile.join("sam-jail-run"));
        let test_program = out.join("verify-0123abcd");
        assert_eq!(
            helper_for(&test_program),
            None,
            "no build marker: not a Cargo build"
        );
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        assert_eq!(
            helper_for(&test_program),
            Some(profile.join("sam-jail-run"))
        );
        // Next to the program comes first, as in an installation.
        let bin = t.path().join("usr/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("sam-jail-run"), b"").unwrap();
        runnable(&bin.join("sam-jail-run"));
        assert_eq!(
            helper_for(&bin.join("sam-jail")),
            Some(bin.join("sam-jail-run"))
        );
        assert_eq!(
            helper_for(&t.path().join("usr/sam-jail")),
            None,
            "never above"
        );
    }

    /// `p` made a program that can run, as a build or an installation
    /// leaves SAM's helper.
    fn runnable(p: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The empty, read-only file a start makes at a missing `sam-jail-run`
    /// beside SAM's program, so that an app cannot put a program of its
    /// own there, is never taken for SAM's helper, nor a link at that
    /// name: an installed program takes the one on PATH instead, and a
    /// program of a Cargo build the one of its build, so a start never
    /// runs nothing, or a program an app pointed the link at, as its helper.
    #[test]
    fn the_empty_file_at_the_helpers_name_is_no_helper() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let installed = PathBuf::from("/usr/bin/sam-jail-run");
        let bin = t.path().join("home/.cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        let empty = bin.join("sam-jail-run");
        fs::write(&empty, b"").unwrap();
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o444)).unwrap();
        let exe = bin.join("sam-jail");
        assert_eq!(helper_for(&exe), None, "the empty file is no helper");
        assert_eq!(
            helper_from(Some(&exe), || Some(installed.clone())),
            Some(installed.clone())
        );
        fs::remove_file(&empty).unwrap();
        let elsewhere = t.path().join("elsewhere");
        fs::write(&elsewhere, b"#!/bin/sh\n").unwrap();
        runnable(&elsewhere);
        std::os::unix::fs::symlink(&elsewhere, &empty).unwrap();
        assert_eq!(helper_for(&exe), None, "a link is no helper");
        // In a Cargo build: neither the empty file beside the test program
        // nor one at the build's own helper (a start of the build's
        // `sam-jail` with the home writable makes it there while the
        // helper is not built) is a helper; the built helper is.
        let profile = t.path().join("target/debug");
        let deps = profile.join("deps");
        fs::create_dir_all(&deps).unwrap();
        fs::write(profile.join(".cargo-lock"), b"").unwrap();
        for p in [deps.join("sam-jail-run"), profile.join("sam-jail-run")] {
            fs::write(&p, b"").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
        }
        let test_program = deps.join("layers-0123");
        assert_eq!(helper_for(&test_program), None, "neither is a helper");
        fs::remove_file(profile.join("sam-jail-run")).unwrap();
        fs::write(profile.join("sam-jail-run"), b"#!/bin/sh\n").unwrap();
        runnable(&profile.join("sam-jail-run"));
        assert_eq!(
            helper_for(&test_program),
            Some(profile.join("sam-jail-run"))
        );
    }
}
