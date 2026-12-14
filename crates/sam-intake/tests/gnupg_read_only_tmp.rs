//! A guard for review S5-1's change: the unpack sandbox lost its writable
//! `/tmp` and `/dev/shm` (`TMPDIR` points into the one folder it may
//! write), and SAM runs GnuPG in that sandbox to check an AppImage's
//! signature (`isolated_program`). The real `gpg` and `gpgv`, started that
//! way, still find a signature valid. It passes before and after the
//! change; it fails if GnuPG ever needs a writable temporary folder there.
//!
//! Runs only with SAM_TEST_GPG=1 (CI sets it; then missing tools fail the
//! test), and needs a working Bubblewrap (with SAM_REQUIRE_SANDBOX=1 a
//! missing one fails the test). Needs gpg, gpgv and objcopy.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sam_detect::signature::{check, sign_for_test, GnuPg};
use sam_intake::extract::{isolated_program, Isolation};

fn bwrap_works() -> Option<PathBuf> {
    let bwrap = sam_core::util::which("bwrap")?;
    Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "true"])
        .status()
        .ok()?
        .success()
        .then_some(bwrap)
}

fn gpg(home: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("gpg")
        .arg("--homedir")
        .arg(home)
        .args([
            "--batch",
            "--quiet",
            "--passphrase",
            "",
            "--pinentry-mode",
            "loopback",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "gpg {} failed", args[0]);
    out.stdout
}

/// The throwaway GnuPG folder's agent is stopped at the end.
struct Agent<'a>(&'a Path);
impl Drop for Agent<'_> {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.0)
            .args(["--kill", "all"])
            .status();
    }
}

#[test]
fn gnupg_checks_a_signature_with_read_only_tmp() {
    if std::env::var("SAM_TEST_GPG").as_deref() != Ok("1") {
        eprintln!("skipping: set SAM_TEST_GPG=1 (with gpg, gpgv and objcopy installed)");
        return;
    }
    assert!(
        ["gpg", "gpgv", "objcopy"]
            .iter()
            .all(|t| sam_core::util::which(t).is_some()),
        "SAM_TEST_GPG=1, but gpg, gpgv or objcopy is not installed"
    );
    let Some(bwrap) = bwrap_works() else {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but Bubblewrap does not work here"
        );
        eprintln!("skipped: Bubblewrap does not work here");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("gnupg");
    fs::create_dir(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let _agent = Agent(&home);
    gpg(
        &home,
        &[
            "--quick-gen-key",
            "Signer <signer@example.org>",
            "ed25519",
            "sign",
            "never",
        ],
    );
    let listing = String::from_utf8(gpg(
        &home,
        &[
            "--with-colons",
            "--fingerprint",
            "--list-keys",
            "signer@example.org",
        ],
    ))
    .unwrap();
    let fpr = listing
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .and_then(|l| l.split(':').nth(9))
        .unwrap()
        .to_string();
    let img = root.join("Signed-1.0-x86_64.AppImage");
    let mut spec = sam_intake::testkit::FixtureSpec::hello("Signed");
    spec.signature_sections = true;
    sam_intake::testkit::build(&img, &spec).unwrap();
    sign_for_test(&img, &home, &fpr).unwrap();

    let iso = Isolation {
        bwrap,
        self_exe: std::env::current_exe().unwrap(),
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    let sig = check(
        &img,
        &GnuPg::Sandboxed(&|program, home| isolated_program(&iso, home, program)),
    );
    assert_eq!(
        sig.state,
        sam_core::model::SignatureState::Valid,
        "the real GnuPG checked it in the unpack sandbox: {sig:?}"
    );
    assert_eq!(sig.fingerprint.as_deref(), Some(fpr.as_str()), "{sig:?}");
}
