//! The overview reads the name and icon of every AppImage in the scanned
//! folders before anyone agreed to anything, so it reads them in a sandbox
//! with limits (audit I-F7). Here stand-ins play a reader that a crafted
//! image has gone wrong in: one wants more memory than allowed, one hangs,
//! one hands back an icon that is a decode bomb. Each comes to nothing,
//! and SAM itself carries on. Fails instead of skipping where CI must test
//! the sandbox (SAM_REQUIRE_SANDBOX=1).
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sam_intake::extract::Isolation;
use sam_intake::peek::peek_isolated;

fn bwrap_works() -> Option<PathBuf> {
    let bwrap = sam_core::util::which("bwrap")?;
    Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "true"])
        .status()
        .ok()?
        .success()
        .then_some(bwrap)
}

/// The preview sandbox with `reader` in place of SAM's own reader.
fn sandbox(bwrap: PathBuf, reader: &Path) -> Isolation {
    Isolation {
        bwrap,
        self_exe: reader.to_path_buf(),
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    }
}

/// A stand-in reader: a shell script; it answers on its standard output,
/// one line of JSON, then the icon.
fn reader(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

const ANSWER: &str = r#"printf '{"metadata":{"name":"Answered"},"icon":"png"}\n'"#;

#[test]
fn a_reader_gone_wrong_comes_to_nothing() {
    let Some(bwrap) = bwrap_works() else {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but Bubblewrap does not work here"
        );
        eprintln!("skipped: Bubblewrap does not work here");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let image = d.join("Some.AppImage");
    fs::write(&image, b"not really").unwrap();

    // A well-behaved stand-in: its answer comes back, a long description
    // cut to the 300 characters an unpacked app's description keeps.
    let long = "x".repeat(3000);
    let fine = reader(
        d,
        "fine",
        &format!(
            r#"printf '{{"metadata":{{"name":"Answered","comment":"{long}"}},"icon":null}}\n'"#
        ),
    );
    let p = peek_isolated(&sandbox(bwrap.clone(), &fine), &image).unwrap();
    assert_eq!(p.metadata.name, "Answered");
    assert_eq!(p.metadata.comment, format!("{}…", "x".repeat(300)));

    // It needs 1.5 GiB before it answers: more than the sandbox may use.
    // python3 must really run in the sandbox, or the case proves nothing:
    // a reader that asks for 64 MiB first answers.
    if sam_core::util::which("python3").is_none() {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but python3 is missing for the memory case"
        );
        eprintln!("skipped the memory case: python3 is missing here");
    } else {
        let modest = reader(
            d,
            "modest",
            &format!("python3 -c 'x = b\"x\" * (64 * 1024 * 1024)' || exit 1\n{ANSWER}"),
        );
        let p = peek_isolated(&sandbox(bwrap.clone(), &modest), &image)
            .expect("python3 did not run in the preview sandbox");
        assert_eq!(p.metadata.name, "Answered");
        let greedy = reader(
            d,
            "greedy",
            &format!("python3 -c 'x = b\"x\" * (1536 * 1024 * 1024)' || exit 1\n{ANSWER}"),
        );
        assert!(
            peek_isolated(&sandbox(bwrap.clone(), &greedy), &image).is_err(),
            "a reader that used 1.5 GiB was let through"
        );
    }

    // It never ends: it is stopped at the time limit.
    let slow = reader(d, "slow", "sleep 300");
    let started = Instant::now();
    assert!(peek_isolated(&sandbox(bwrap.clone(), &slow), &image).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );

    // It answers with an icon whose header asks for 65535×65535 pixels:
    // the name comes back, the icon does not.
    let bomb = reader(
        d,
        "bomb",
        &format!(
            "{ANSWER}\nprintf '\\211PNG\\r\\n\\032\\n\\000\\000\\000\\rIHDR\\000\\000\\377\\377\\000\\000\\377\\377\\010\\006\\000\\000\\000'"
        ),
    );
    let p = peek_isolated(&sandbox(bwrap, &bomb), &image).unwrap();
    assert_eq!(p.metadata.name, "Answered");
    assert!(p.icon.is_none(), "the decode bomb came back as an icon");
}

/// The preview's reader has no writable folder: it cannot leave a file
/// anywhere, in memory or on disk, so nothing a crafted image makes it
/// write grows outside the limits (spec B1-1, review S5-1). It answers on
/// its standard output, and SAM reads no more of that than an answer may
/// hold: a reader that writes on without end is cut off at once instead of
/// running to the time limit.
#[test]
fn the_preview_writes_no_file() {
    let Some(bwrap) = bwrap_works() else {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but Bubblewrap does not work here"
        );
        eprintln!("skipped: Bubblewrap does not work here");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let image = d.join("Some.AppImage");
    fs::write(&image, b"not really").unwrap();

    // It tries every folder it could reach, its arguments' too, and says
    // in its answer where a file could be made. An older SAM handed it a
    // writable folder as its fourth argument and read `peek.json` there, so
    // the answer goes there as well when that folder takes it.
    let prober = reader(
        d,
        "prober",
        r#"wrote=""
for f in / /tmp /var/tmp /dev /dev/shm /run /proc "$HOME" "$PWD" "$TMPDIR" "$4" "$(dirname "$3")"; do
  if [ -n "$f" ] && [ -d "$f" ] && ( : > "$f/.sam-probe" ) 2>/dev/null; then wrote="$wrote $f"; fi
done
answer="{\"metadata\":{\"name\":\"Answered\",\"comment\":\"wrote:$wrote\"},\"icon\":null}"
if [ -n "$4" ]; then printf '%s' "$answer" > "$4/peek.json"; fi
printf '%s\n' "$answer""#,
    );
    let p = peek_isolated(&sandbox(bwrap.clone(), &prober), &image).unwrap();
    assert_eq!(p.metadata.name, "Answered");
    assert_eq!(
        p.metadata.comment, "wrote:",
        "the preview's reader could make a file"
    );

    // It answers, then writes on without end. SAM stops reading at the
    // largest answer allowed, which ends the reader, long before the
    // preview's time limit of 15 seconds.
    let endless = reader(d, "endless", &format!("{ANSWER}\nexec cat /dev/zero"));
    let started = Instant::now();
    assert!(
        peek_isolated(&sandbox(bwrap, &endless), &image).is_err(),
        "an answer larger than allowed was taken"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "SAM read on past the answer's limit: {:?}",
        started.elapsed()
    );
}
