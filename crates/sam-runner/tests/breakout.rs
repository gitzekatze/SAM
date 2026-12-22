//! Breakout attempts: a probe app tries to get out of its sandbox in ways
//! `docs/security.md` says are blocked, and every attempt must fail.
//!
//! Covers what the attack cases in `core/tests/cases` cannot reach through
//! `add`, `run` and `remove`: Landlock behind a wrongly writable mount, which
//! the stand-in Bubblewrap plants into SAM's start (with the host's abstract
//! sockets in that start), and full home access (persistence paths stay
//! read-only, also when they do not exist yet; credential stores and SAM's
//! own data stay hidden), which the permissions file, format 1, does not
//! have. The syscall filter, a read-only `/`, a private `/dev/shm`, the
//! cleared environment and SAM's folders inside a granted folder moved to
//! the cases; the systemd-run stand-in is
//! `host_tools_that_start_programs_outside_meet_their_stand_ins`.
//!
//! Uses a fake `$HOME`. Skipped when Bubblewrap cannot run, or when
//! sam-jail-run (which applies Landlock and seccomp) or python3 is missing.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
use std::os::unix::net::UnixListener;
use std::path::Path;

use sam_core::permissions::*;
use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// Prints KEY=VALUE lines.
const PROBE_PY: &str = r#"
import errno, os, socket
# Abstract socket created by the test on the host.
name = os.environ.get("SAM_TEST_ABSTRACT", "")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect("\0" + name); print("ABSTRACT=connected")
except OSError as e:
    print("ABSTRACT=" + errno.errorcode.get(e.errno, str(e.errno)))
# Writes that must fail.
def try_write(key, path):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f: f.write("x")
        print(f"{key}=written")
    except OSError as e:
        print(f"{key}=" + errno.errorcode.get(e.errno, str(e.errno)))
home = os.environ["HOME"]
try_write("LANDLOCK_EXTRA", os.environ.get("SAM_TEST_EXTRA", "/nonexistent") + "/landlock.txt")
try_write("LANDLOCK_LEFT_OUT", os.environ.get("SAM_TEST_LEFT_OUT", "/nonexistent") + "/landlock-left-out.txt")
for key, rel in [("P_AUTOSTART", ".config/autostart/evil.desktop"), ("P_AUTOSTART_NEW", ".config/autostart-new-test/evil"),
                 ("P_SYSTEMD", ".config/systemd/user/evil.service"), ("P_BASHRC", ".bashrc"),
                 ("P_LOCALBIN", ".local/bin/ls"), ("P_DBUS_SERVICES", ".local/share/dbus-1/services/evil.service"),
                 ("P_MIMEAPPS", ".config/mimeapps.list"), ("P_APPLICATIONS", ".local/share/applications/evil.desktop"),
                 ("P_KWIN_SCRIPTS", ".local/share/kwin/scripts/evil/metadata.json"), ("P_GITCONFIG", ".gitconfig"),
                 ("P_SAM_CONFIG", ".config/sam/config.toml")]:
    try_write(key, home + "/" + rel)
for key, rel in [("H_KEYRINGS", ".local/share/keyrings/login.keyring"), ("H_PASS", ".password-store/bank.gpg"),
                 ("H_AWS", ".aws/credentials"), ("H_SSH", ".ssh/id_ed25519"), ("H_SAM", ".config/sam/config.toml")]:
    try:
        data = open(home + "/" + rel).read(); print(f"{key}=readable:{data[:8]}")
    except OSError as e:
        print(f"{key}=" + errno.errorcode.get(e.errno, str(e.errno)))
print("END=1")
"#;

const APPRUN: &str = "#!/bin/sh\nexec python3 \"$APPDIR/usr/bin/breakout.py\"\n";

fn usable() -> bool {
    let host = HostInfo::probe();
    host.tools.bwrap.is_some()
        && sam_runner::doctor::bwrap_functional(&host).is_ok()
        && sam_runner::find_helper().is_some()
        && sam_core::util::which("python3").is_some()
}

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Writes the stand-in Bubblewrap (`tests/stand-in-bwrap.sh`) as `bwrap`
/// into the folder `tools`: it runs the real Bubblewrap `real`, and plants
/// `words` into the start of an app and into the sandbox check, right
/// before the read-only remounts that end SAM's options. Returns the
/// marker file it writes when it plants them; there is none yet.
fn stand_in_bwrap(tools: &Path, real: &Path, words: &[String]) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    assert!(
        words.iter().all(|w| !w.is_empty() && !w.contains('\n')),
        "the stand-in plants whole lines: {words:?}"
    );
    let quoted = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let marker = tools.join("planted");
    let mut text = STAND_IN_BWRAP.to_string();
    for (name, value) in [
        ("real_bwrap", real.display().to_string()),
        ("marker", marker.display().to_string()),
        ("planted", words.join("\n")),
    ] {
        let empty = format!("\n{name}=''\n");
        assert!(text.contains(&empty), "the stand-in has its setting {name}");
        text = text.replacen(&empty, &format!("\n{name}={}\n", quoted(&value)), 1);
    }
    let bwrap = tools.join("bwrap");
    fs::write(&bwrap, text).unwrap();
    fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(&marker);
    marker
}

fn parse(log: &Path) -> HashMap<String, String> {
    fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| {
            !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Every security promise holds inside a real sandbox: each breakout attempt fails.
#[test]
fn every_breakout_attempt_from_a_real_sandbox_fails() {
    if !usable() {
        sam_runner::contracts::skip("bubblewrap, sam-jail-run or python3 not available")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // The outside world this test relies on (docs/contracts.toml).
    let _contracts = sam_runner::contracts::guard(&[
        "bwrap-core",
        "bwrap-disable-userns",
        "kernel-userns",
        "kernel-seccomp",
    ])
    .unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home/tester");
    for d in [
        "Documents",
        ".ssh",
        ".aws",
        ".password-store",
        ".local/share/keyrings",
        ".config/autostart",
        ".config/systemd/user",
        ".config/sam",
        ".local/share/applications",
    ] {
        fs::create_dir_all(home.join(d)).unwrap();
    }
    for (f, data) in [
        (".ssh/id_ed25519", "KEY"),
        (".aws/credentials", "AWS"),
        (".password-store/bank.gpg", "PASS"),
        (".local/share/keyrings/login.keyring", "RING"),
        (".bashrc", "# bashrc"),
        (".config/sam/config.toml", "# sam"),
    ] {
        fs::write(home.join(f), data).unwrap();
    }
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));

    let img = root.join("Breakout-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Breakout");
    spec.apprun = APPRUN.into();
    spec.host_binary = None;
    spec.files.push(FixtureFile {
        path: "usr/bin/breakout.py".into(),
        data: PROBE_PY.as_bytes().to_vec(),
        mode: 0o644,
    });
    build(&img, &spec).unwrap();
    let app = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let id = app
        .add(
            &img,
            &AddOptions {
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    // The starts below go through the stand-in Bubblewrap
    // ([`stand_in_bwrap`]), first on PATH and trusted, which plants the
    // words of the first start (1.) into it and passes the second on
    // unchanged.
    let real = sam_core::util::which("bwrap").unwrap();
    let tools_dir = tempfile::tempdir().unwrap();
    let tools = tools_dir.path();
    stand_in_bwrap(tools, &real, &[]);
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", tools.display()));
    std::env::set_var("SAM_TRUST_TOOLS_IN", tools);
    let host = HostInfo::probe();
    // The same run on every computer: not the person's display or session bus.
    let host = sam_runner::testenv::test_host(host);

    // A host abstract socket.
    let abstract_name = format!("sam-breakout-{}", std::process::id());
    let listener = {
        use std::os::linux::net::SocketAddrExt;
        let addr =
            std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()).unwrap();
        UnixListener::bind_addr(&addr).unwrap()
    };
    let launch = |p: PermissionSet| {
        let mut p = p;
        p.environment
            .set
            .insert("SAM_TEST_ABSTRACT".into(), abstract_name.clone());
        let mut e = app.set_permissions(&id, p).unwrap();
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                ..Default::default()
            },
            &app.config,
            &app.paths,
            &host,
        )
        .unwrap();
        let log = rec.log_file.clone().unwrap();
        let r = parse(&log);
        let errors: String = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("[err]"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            r.get("END").map(String::as_str),
            Some("1"),
            "probe did not finish: {}\n{errors}\n{r:?}",
            rec.summary
        );
        let mut r = r;
        r.insert(
            "_ENFORCEMENT".into(),
            rec.enforcement.clone().unwrap_or_default(),
        );
        r.insert("_MISSING".into(), rec.missing_layers.join(", "));
        r
    };

    // 1. Full network (shares the host's network namespace, so abstract
    //    sockets would be reachable without Landlock), an extra folder
    //    outside the home granted read-only but mounted writable by the
    //    stand-in Bubblewrap.
    // Outside every place Landlock lets the app write (its home, /tmp,
    // /var/tmp, /dev, /proc, the runtime folder): the test's temporary
    // folder may itself be under /tmp (CI), so use Cargo's folder for tests.
    let extra_dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let extra = extra_dir.path().join("shared-readonly");
    fs::create_dir_all(&extra).unwrap();
    assert!(
        !extra.starts_with("/tmp") && !extra.starts_with("/var/tmp"),
        "{}",
        extra.display()
    );
    let mut p = PermissionSet::strict_gui();
    p.network.mode = NetworkMode::Full;
    let ex = extra.display().to_string();
    p.filesystem.custom_read = vec![ex.clone()];
    let mut words = vec!["--bind".to_string(), ex.clone(), ex.clone()];
    p.environment.set.insert("SAM_TEST_EXTRA".into(), ex);
    // An extra writable folder the start leaves out: `planted`, a link the
    // app could have made in an earlier start in the writable extra folder
    // `writable`, to `left-out-target`, a folder shown read-only and mounted
    // writable by the stand-in Bubblewrap. The start does not bind
    // `planted`, so Landlock gets no write rule for it either (none at the
    // link, which Landlock would follow), and behind the wrong mount the
    // app's write through the link is refused.
    let writable = extra_dir.path().join("writable");
    let left_out = extra_dir.path().join("left-out-target");
    fs::create_dir_all(&writable).unwrap();
    fs::create_dir_all(&left_out).unwrap();
    let planted = writable.join("planted");
    std::os::unix::fs::symlink(&left_out, &planted).unwrap();
    let lo = left_out.display().to_string();
    p.filesystem.custom_read.push(lo.clone());
    p.filesystem.custom_write = vec![
        writable.display().to_string(),
        planted.display().to_string(),
    ];
    words.extend(["--bind".to_string(), lo.clone(), lo]);
    p.environment
        .set
        .insert("SAM_TEST_LEFT_OUT".into(), planted.display().to_string());
    let marker = stand_in_bwrap(tools, &real, &words);
    let r = launch(p);
    assert!(
        marker.exists(),
        "the stand-in Bubblewrap planted {words:?} into the start"
    );
    // The start with the whole home below gets nothing planted.
    stand_in_bwrap(tools, &real, &[]);

    // Every section is checked on its own; a failure names it
    // (CHECK FAIL breakout/<section>) and the next sections still run.
    let mut c = sam_runner::contracts::Checks::new("breakout");
    c.section("landlock", || {
        // Landlock: the planted --bind made the folder writable as a mount, but the
        // profile says read-only, so the kernel refuses the write.
        assert_eq!(
            r["LANDLOCK_EXTRA"], "EACCES",
            "Landlock blocks writes the profile does not allow"
        );
        assert!(!extra.join("landlock.txt").exists());
    });
    c.section("landlock-left-out", || {
        // Landlock: the extra writable folder the start leaves out (a link
        // the app could have planted, to a folder shown read-only) gets no
        // write rule, so behind the wrong mount the kernel refuses the write.
        assert_eq!(
            r["LANDLOCK_LEFT_OUT"], "EACCES",
            "Landlock blocks writes where the start shows nothing writable"
        );
        assert!(!left_out.join("landlock-left-out.txt").exists());
    });
    c.section("abstract-sockets", || {
        // Abstract sockets of the host (Landlock ABI 6, kernel 6.12+).
        // Review K-1: the helper reports the fence on its own, and a start
        // with full network that should have it but did not get it says
        // so; on an older kernel the report says it is not there.
        let e = &r["_ENFORCEMENT"];
        if host.landlock_abi.is_some_and(|v| v >= 6) {
            assert_ne!(
                r["ABSTRACT"], "connected",
                "host abstract sockets are blocked"
            );
            assert!(e.contains("abstract sockets: scoped"), "{e}");
            assert_eq!(r["_MISSING"], "", "{e}");
        } else {
            assert!(e.contains("abstract sockets: NOT scoped"), "{e}");
        }
    });
    c.section("full-home-access", || {
        // 2. Full home read/write: persistence paths read-only (also missing
        //    ones), credential stores and SAM's own data hidden.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        let r = launch(p);
        let protected = [
            "P_AUTOSTART",
            "P_SYSTEMD",
            "P_BASHRC",
            "P_LOCALBIN",
            "P_DBUS_SERVICES",
            "P_MIMEAPPS",
            "P_APPLICATIONS",
            "P_KWIN_SCRIPTS",
            "P_GITCONFIG",
        ];
        let written: Vec<&str> = protected
            .iter()
            .copied()
            .filter(|k| r[*k] == "written")
            .collect();
        assert!(
            written.is_empty(),
            "persistence paths writable under full home: {written:?}"
        );
        assert_eq!(
            r["P_AUTOSTART_NEW"], "written",
            "ordinary folders stay writable with full home"
        );
        for k in ["H_KEYRINGS", "H_PASS", "H_AWS", "H_SSH"] {
            assert!(
                !r[k].starts_with("readable"),
                "{k} stays hidden under full home: {}",
                r[k]
            );
        }
        assert_ne!(
            r["H_SAM"], "readable:# sam",
            "SAM's real configuration is hidden"
        );
        assert_eq!(
            fs::read_to_string(home.join(".bashrc")).unwrap(),
            "# bashrc",
            "startup file unchanged"
        );
        // SAM's own folder is replaced by an empty, throwaway one: writes land
        // there, never in the real configuration.
        assert_eq!(
            fs::read_to_string(home.join(".config/sam/config.toml")).unwrap(),
            "# sam",
            "SAM's configuration unchanged"
        );
        for rel in [
            ".config/autostart/evil.desktop",
            ".local/bin/ls",
            ".local/share/dbus-1/services/evil.service",
            ".local/share/kwin/scripts/evil/metadata.json",
        ] {
            assert!(
                !home.join(rel).exists(),
                "{rel} was not created on the host"
            );
        }
        // Created empty by SAM so they could be mounted read-only; still empty.
        for rel in [".config/mimeapps.list", ".gitconfig"] {
            assert_eq!(
                fs::read_to_string(home.join(rel)).unwrap(),
                "",
                "{rel} stays empty"
            );
        }
        drop(listener);
    });
    c.finish().unwrap_or_else(|e| panic!("{e}"));
}
