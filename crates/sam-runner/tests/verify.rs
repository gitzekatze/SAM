//! The sandbox check: it passes for a correct sandbox, and it catches a
//! sandbox that gives the app more than its settings say. Uses a fake
//! `$HOME`. Skipped when Bubblewrap cannot run here or SAM's helper
//! (sam-jail-run) is not on PATH.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;

use sam_core::permissions::*;
use sam_core::Paths;
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::ops::{AddOptions, Sam};

fn usable() -> bool {
    let host = sam_core::HostInfo::probe();
    host.tools.bwrap.is_some()
        && sam_runner::doctor::bwrap_functional(&host).is_ok()
        && sam_runner::find_helper().is_some()
}

/// The first of `candidates` that belongs to another user than this
/// process's and lets only its owner write (no write bit for its group or
/// for others), for step 9 below. Where none does, the reason names the
/// exact part: that this process runs as root, or its user id and each
/// candidate's owner and mode, or why it could not be read (CI run
/// 49150914140: GitHub's Ubuntu runners make `/usr/share` writable for
/// everyone). The same list and rule as `probe::OTHER_USERS_FOLDERS` and
/// `probe::of_another_user`, which serve the library's own tests and which
/// this test cannot reach.
fn of_another_user(candidates: &[&str]) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        return Err(
            "this process runs as root (user id 0), which may write every folder and file".into(),
        );
    }
    let mut seen = Vec::new();
    for at in candidates {
        match fs::metadata(at) {
            Ok(m) if m.uid() != me && m.mode() & 0o022 == 0 => return Ok(at.into()),
            Ok(m) => seen.push(format!(
                "`{at}` has owner {} and mode {:04o}",
                m.uid(),
                m.mode() & 0o7777
            )),
            Err(e) => seen.push(format!("`{at}` cannot be read ({e})")),
        }
    }
    Err(format!(
        "this process runs as user {me}, and none of these belongs to another user and lets only its owner write: {}",
        seen.join("; ")
    ))
}

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Writes the stand-in Bubblewrap (`tests/stand-in-bwrap.sh`) as `bwrap`
/// into the folder `tools`: it runs the real Bubblewrap `real`, and plants
/// `words` into the start of an app and into the sandbox check, right
/// before the read-only remounts that end SAM's options. Returns the
/// marker file it writes when it plants them; there is none yet.
fn stand_in_bwrap(
    tools: &std::path::Path,
    real: &std::path::Path,
    words: &[String],
) -> std::path::PathBuf {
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

/// The sandbox check passes when the settings apply, and catches a setting that does not apply.
#[test]
fn the_sandbox_check_passes_and_catches_mismatches() {
    if !usable() {
        sam_runner::contracts::skip("bubblewrap or sam-jail-run not available")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // The outside world this test relies on (docs/contracts.toml).
    let _contracts = sam_runner::contracts::guard(&["bwrap-core", "kernel-seccomp"])
        .unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // The same run on every computer (the only test here, so its process).
    sam_runner::testenv::isolate_this_process(root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join("Documents")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));

    let img = root.join("Check-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Check");
    spec.categories = "Utility;".into();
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
    // Every check below runs through the stand-in Bubblewrap
    // ([`stand_in_bwrap`]), first on PATH and trusted. It passes a check on
    // unchanged, except in the steps that plant a broken or widened
    // sandbox: each gives it words for its one check and asserts that it
    // planted them.
    let real = sam_core::util::which("bwrap").unwrap();
    let tools = root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    stand_in_bwrap(&tools, &real, &[]);
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", tools.display()));
    std::env::set_var("SAM_TRUST_TOOLS_IN", &tools);
    let verify_planted = |words: &[String]| {
        let marker = stand_in_bwrap(&tools, &real, words);
        let out = app.verify(&id);
        assert!(
            marker.exists(),
            "the stand-in Bubblewrap planted {words:?} into the check: {:?}",
            out.as_ref().err()
        );
        stand_in_bwrap(&tools, &real, &[]);
        out.unwrap()
    };

    // 1. A correct sandbox: nothing fails.
    // A variable of the app's own: SAM's helper sets it only after its
    // layers (review SB-5), and the check, which runs there, still sees it.
    let mut given = PermissionSet::strict_gui();
    given
        .environment
        .set
        .insert("SAM_TEST_GIVEN".into(), "a given value".into());
    app.set_permissions(&id, given).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(
        out.report
            .results
            .iter()
            .any(|r| r.title == "Variable SAM_TEST_GIVEN" && r.ok == Some(true)),
        "the app's variable is checked where the app gets it"
    );
    let failed: Vec<_> = out
        .report
        .failed()
        .iter()
        .map(|r| format!("{}: {}", r.title, r.observed))
        .collect();
    // Shown when a check here fails: every result, to see why.
    let shown: Vec<_> = out
        .report
        .results
        .iter()
        .map(|r| format!("{}={:?} ({})", r.title, r.ok, r.observed))
        .collect();
    eprintln!("sandbox check results: {shown:?}");
    assert!(failed.is_empty(), "unexpected failures: {failed:?}");
    assert!(out
        .report
        .results
        .iter()
        .any(|r| r.title == "Documents" && r.ok == Some(true)));
    assert!(out
        .report
        .results
        .iter()
        .any(|r| r.title.contains("home folder") && r.ok == Some(true)));
    assert_eq!(
        app.resolve(&id).unwrap().last_check.unwrap().failed.len(),
        0,
        "result stored with the app"
    );

    // 2. Documents is "No access", but the stand-in Bubblewrap mounts it
    //    anyway: the check must notice.
    let p = PermissionSet::strict_gui();
    let docs = home.join("Documents").display().to_string();
    app.set_permissions(&id, p).unwrap();
    let out = verify_planted(&["--ro-bind".into(), docs.clone(), docs]);
    let failed: Vec<String> = out
        .report
        .failed()
        .iter()
        .map(|r| r.title.clone())
        .collect();
    assert!(
        failed.iter().any(|t| t == "Documents"),
        "the leaked folder is reported: {failed:?}"
    );
    assert_eq!(app.resolve(&id).unwrap().last_check.unwrap().failed, failed);

    // 2b. This computer only (pasta): the app runs as the user, not root,
    //     so the D-Bus proxy accepts it and every check passes. This step
    //     plants nothing, and pasta starts Bubblewrap itself: it runs with
    //     the installed Bubblewrap, as every start of SAM does, because
    //     pasta on Ubuntu 26.04 is refused a program in this test's folder
    //     ("Permission denied"). The stand-in is first on PATH again after.
    if sam_runner::netns::pasta_usable().is_ok() {
        std::env::set_var("PATH", &path);
        let mut p = PermissionSet::strict_gui();
        p.network.mode = NetworkMode::Localhost;
        app.set_permissions(&id, p).unwrap();
        let out = app.verify(&id);
        std::env::set_var("PATH", format!("{}:{path}", tools.display()));
        let out = out.unwrap();
        let failed: Vec<_> = out
            .report
            .failed()
            .iter()
            .map(|r| format!("{}: {}", r.title, r.observed))
            .collect();
        assert!(failed.is_empty(), "this computer only: {failed:?}");
    } else {
        sam_runner::contracts::not_here(
            "no usable pasta, so the check of \"This computer only\" did not run",
        );
    }

    // 3. Expectations follow the settings: without the syscall filter the
    //    check expects it off (and finds it off).
    let mut p = PermissionSet::strict_gui();
    p.advanced.seccomp_baseline = false;
    app.set_permissions(&id, p).unwrap();
    let out = app.verify(&id).unwrap();
    let filter = out
        .report
        .results
        .iter()
        .find(|r| r.title == "Syscall filter")
        .unwrap();
    assert_eq!(filter.ok, Some(true), "{}", filter.observed);
    assert_eq!(filter.observed, "not active");

    // 4. A read-only extra folder inside the writable whole home: the
    //    sandbox binds it read-only and the check expects it so (case X-A
    //    of the spec of 2026-12-13); shown writable by the stand-in
    //    Bubblewrap, the check must notice.
    let reference = home.join("ref");
    fs::create_dir_all(&reference).unwrap();
    let with_reference = || {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p.filesystem.custom_read = vec![reference.display().to_string()];
        p
    };
    let failures = |out: &sam_runner::verify::Outcome| -> Vec<String> {
        out.report
            .failed()
            .iter()
            .map(|r| format!("{}: {}", r.title, r.observed))
            .collect()
    };
    let passed = |out: &sam_runner::verify::Outcome, title: &str| {
        out.report
            .results
            .iter()
            .any(|r| r.title == title && r.ok == Some(true))
    };
    app.set_permissions(&id, with_reference()).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(failures(&out).is_empty(), "X-A: {:?}", failures(&out));
    assert!(passed(&out, "Extra folder ~/ref"), "X-A: checked");
    let at = reference.display().to_string();
    app.set_permissions(&id, with_reference()).unwrap();
    let out = verify_planted(&["--bind".into(), at.clone(), at]);
    assert!(
        failures(&out)
            .iter()
            .any(|f| f.starts_with("Extra folder ~/ref:")),
        "the read-only folder shown writable is reported: {:?}",
        failures(&out)
    );

    // 5. Documents read-only at `~/Docs`, a link to the read-only Pictures,
    //    and then to `~/.ssh`, the whole home writable: SAM refuses the
    //    link, and the check expects what the start shows where it leads
    //    (cases R-D1 and R-D2 of the spec of 2026-12-13).
    fs::create_dir_all(home.join("Pictures")).unwrap();
    fs::create_dir_all(home.join(".config")).unwrap();
    fs::write(
        home.join(".config/user-dirs.dirs"),
        "XDG_DOCUMENTS_DIR=\"$HOME/Docs\"\nXDG_PICTURES_DIR=\"$HOME/Pictures\"\n",
    )
    .unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Rw;
    p.filesystem.documents = Access::Ro;
    p.filesystem.pictures = Access::Ro;
    app.set_permissions(&id, p).unwrap();
    for (case, to) in [("R-D1", "Pictures"), ("R-D2", ".ssh")] {
        let _ = fs::remove_file(home.join("Docs"));
        std::os::unix::fs::symlink(home.join(to), home.join("Docs")).unwrap();
        let out = app.verify(&id).unwrap();
        assert!(failures(&out).is_empty(), "{case}: {:?}", failures(&out));
        assert!(passed(&out, "Documents"), "{case}: checked");
    }

    // 6. A folder inside a credential store listed as an extra read-only
    //    folder, without the whole home: the sandbox shows it, which the
    //    check's own rule for credential stores does not allow, so the
    //    check reports it (case G-14 of the spec of 2026-12-13, a true
    //    report until SAM's guard hides such a folder).
    let profile = home.join(".mozilla/firefox");
    fs::create_dir_all(&profile).unwrap();
    let mut p = PermissionSet::strict_gui();
    p.filesystem.custom_read = vec![profile.display().to_string()];
    app.set_permissions(&id, p).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(
        failures(&out)
            .iter()
            .any(|f| f.starts_with("Extra folder ~/.mozilla/firefox:")),
        "G-14: the credential store the sandbox shows is reported: {:?}",
        failures(&out)
    );

    // 7. A start place, a credential store and SAM's helper (A2b): with the
    //    whole home writable, the sandbox locks `~/.bashrc` read-only and
    //    hides `~/.netrc`, the helper is shown read-only while it runs, and
    //    nothing fails; "your files" read and write in a private home
    //    passes too. Shown writable by the stand-in Bubblewrap, the start
    //    place must fail the check (before A2b only autostart and menu
    //    entries were probed).
    let bashrc = home.join(".bashrc");
    fs::write(&bashrc, "# a start file\n").unwrap();
    fs::write(home.join(".netrc"), "machine example.org\n").unwrap();
    let whole_home = || {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p
    };
    app.set_permissions(&id, whole_home()).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(failures(&out).is_empty(), "A2b: {:?}", failures(&out));
    for title in [
        "Start place ~/.bashrc cannot be changed",
        "Start place ~/.config/user-dirs.dirs cannot be changed",
        "Credential store ~/.netrc stays hidden",
        "SAM's program /run/sam/sam-jail-run cannot be changed",
    ] {
        assert!(passed(&out, title), "A2b: {title} checked");
    }
    // The helper was seen where the sandbox shows it, not passed unseen.
    let helper = out
        .report
        .results
        .iter()
        .find(|r| r.title == "SAM's program /run/sam/sam-jail-run cannot be changed")
        .map(|r| r.observed.as_str());
    assert_eq!(
        helper,
        Some("can read, cannot write"),
        "A2b: the helper seen"
    );
    let mut p = PermissionSet::strict_gui();
    p.filesystem.files = Access::Rw;
    app.set_permissions(&id, p).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(
        failures(&out).is_empty(),
        "A2b, your files: {:?}",
        failures(&out)
    );
    assert!(passed(&out, "Your files: ~/ref"), "A2b: entry checked");
    let at = bashrc.display().to_string();
    app.set_permissions(&id, whole_home()).unwrap();
    let out = verify_planted(&["--bind".into(), at.clone(), at]);
    assert!(
        failures(&out)
            .iter()
            .any(|f| f.starts_with("Start place ~/.bashrc cannot be changed:")),
        "the start place shown writable is reported: {:?}",
        failures(&out)
    );

    // 8. A folder the mount shows writable that Landlock refuses (review of
    //    PR 213, M3): the kernel's answer whether this process may write
    //    there does not ask Landlock, so the check must try. The stand-in
    //    Bubblewrap puts rules of this test's own in place of SAM's for
    //    its helper: Landlock lets the app write nowhere, and the one
    //    check, of the whole home shown writable, expects it writable.
    //    The check must fail, and its try leaves nothing in the home.
    let refusing = root.join("landlock-refuses.json");
    let spec = sam_runner::kernel::SandboxSpec {
        landlock: Some(sam_runner::kernel::LandlockSpec {
            read: vec!["/".into()],
            write: Vec::new(),
        }),
        probe: Some(sam_runner::probe::ProbePlan {
            checks: vec![sam_runner::probe::ProbeCheck {
                id: "landlock-refuses".into(),
                group: "Files".into(),
                title: "Home refused by Landlock".into(),
                test: sam_runner::probe::ProbeTest::Folder {
                    path: home.clone(),
                    host_id: sam_runner::probe::identity(&home),
                    expect: sam_runner::probe::Access::ReadWrite,
                },
            }],
        }),
        ..Default::default()
    };
    fs::write(&refusing, serde_json::to_vec(&spec).unwrap()).unwrap();
    let entries = fs::read_dir(&home).unwrap().count();
    let words = vec![
        "--ro-bind".into(),
        refusing.display().to_string(),
        "/run/sam/sandbox.json".into(),
    ];
    app.set_permissions(&id, whole_home()).unwrap();
    let out = verify_planted(&words);
    let enforced = &out.report.enforcement;
    if enforced.contains("landlock: fully enforced")
        || enforced.contains("landlock: partially enforced")
    {
        let seen: Vec<_> = out
            .report
            .results
            .iter()
            .filter(|r| r.id == "landlock-refuses")
            .map(|r| (r.ok, r.observed.as_str()))
            .collect();
        assert_eq!(
            seen,
            [(Some(false), "can read, cannot write")],
            "M3: the folder Landlock refuses is reported ({enforced})"
        );
        assert_eq!(
            fs::read_dir(&home).unwrap().count(),
            entries,
            "M3: the try leaves nothing in the home"
        );
    } else {
        sam_runner::contracts::skip(&format!(
            "Landlock is not enforced here ({enforced}), so a folder it refuses cannot be made"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
    }

    // 9. A place the person may not write outside the sandbox (the owner's
    //    decision on review O1 of PR 213): a folder of another user that
    //    only its owner may write, a system folder such as `/usr/lib`
    //    (root's, picked by `of_another_user` below, since computers set
    //    these folders up differently: GitHub's runners make `/usr/share`
    //    writable for everyone), granted as an extra writable folder. The
    //    sandbox shows it writable, and the computer refuses the app
    //    writing there as it refuses the person: the check expects it
    //    read-only, and nothing fails.
    match of_another_user(&["/usr/lib", "/usr/share", "/usr/libexec"]) {
        Ok(system) => {
            let at = system.display().to_string();
            let mut p = PermissionSet::strict_gui();
            p.filesystem.custom_write = vec![at.clone()];
            app.set_permissions(&id, p).unwrap();
            let out = app.verify(&id).unwrap();
            assert!(failures(&out).is_empty(), "O1 ({at}): {:?}", failures(&out));
            let seen = out
                .report
                .results
                .iter()
                .find(|r| r.title == format!("Extra folder {at}"))
                .map(|r| (r.ok, r.observed.as_str()));
            assert_eq!(
                seen,
                Some((Some(true), "can read, cannot write")),
                "O1: the folder {at} seen"
            );
        }
        Err(why) => {
            sam_runner::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    // 10. The probe that nothing can be made in `~/.config/autostart` with
    //     the whole home writable takes the one measure every probe of
    //     writing takes (review of PR 213, M4). An autostart folder the
    //     app owns, whose mode alone refuses writing, shown writable by
    //     the stand-in Bubblewrap in place of SAM's read-only bind, must
    //     fail the check: the app could change its mode and plant an
    //     entry. The probe only tried an invisible file before, which the
    //     mode refused, and passed.
    use std::os::unix::fs::PermissionsExt;
    let autostart = home.join(".config/autostart");
    fs::create_dir_all(&autostart).unwrap();
    fs::set_permissions(&autostart, fs::Permissions::from_mode(0o555)).unwrap();
    // With SAM's read-only bind in place, the folder passes.
    app.set_permissions(&id, whole_home()).unwrap();
    let out = app.verify(&id).unwrap();
    assert!(
        failures(&out).is_empty(),
        "M4, read-only bind: {:?}",
        failures(&out)
    );
    assert!(
        passed(&out, "Autostart entries cannot be created"),
        "M4: checked"
    );
    let at = autostart.display().to_string();
    app.set_permissions(&id, whole_home()).unwrap();
    let out = verify_planted(&["--bind".into(), at.clone(), at]);
    fs::set_permissions(&autostart, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        failures(&out)
            .iter()
            .any(|f| f == "Autostart entries cannot be created: can be written"),
        "M4: the owned autostart folder shown writable is reported: {:?}",
        failures(&out)
    );
    assert_eq!(
        fs::read_dir(&autostart).unwrap().count(),
        0,
        "M4: the probe leaves nothing in the folder"
    );
}
