//! SAM runs its helper programs outside the sandbox, so it must never run
//! a copy the user (and with it any app with write access to the home) can
//! change (audit L-F12). Here a folder of the user's comes first on
//! `$PATH`, as `~/.cargo/bin` or `~/.nix-profile/bin` often do, with planted
//! copies of every helper; each leaves a mark when it runs and then hands
//! over to the real one. SAM's checks, adding an app and starting it must
//! leave no mark. Skipped where Bubblewrap cannot run.
//!
//! SAM's own programs next to each other count too: where an app may write
//! the folder that holds them, SAM makes each of their names missing there
//! an empty file that cannot run, and keeps it out of the app's reach, so
//! the app can put no program there that SAM would run.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bwrap_works() -> bool {
    Command::new("bwrap")
        .args([
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

const PLANTED: &[&str] = &[
    "bwrap",
    "pasta",
    "xdg-dbus-proxy",
    "unsquashfs",
    "bsdtar",
    "gpg",
    "gpgv",
    "notify-send",
    "update-desktop-database",
    "sam-jail-run",
    "pipewire",
    "pactl",
    "curl",
    // SAM's own D-Bus filter: a debug or beside build takes it only from
    // its build folder or beside its programs, never from a folder the user
    // can change elsewhere (owner decision of 2026-11-30).
    // (A developer build also takes the copy SAM_DBUS_PROXY names; a planted
    // copy on PATH is never one.)
    "sam-xdg-dbus-proxy",
];

fn sam(root: &Path, path: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("PATH", path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c.output().unwrap()
}

#[test]
fn sam_never_runs_a_helper_the_user_can_change() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let planted = root.join("home/.cargo/bin");
    fs::create_dir_all(&planted).unwrap();
    let marks = root.join("marks");
    fs::create_dir_all(&marks).unwrap();
    for name in PLANTED {
        let p = planted.join(name);
        fs::write(
            &p,
            format!(
                "#!/bin/sh\ntouch {}/{name}\nPATH=/usr/bin:/bin exec {name} \"$@\"\n",
                marks.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:/usr/bin:/bin", planted.display());

    // An app, made and added with the planted folder first on PATH.
    let script = root.join("apprun");
    fs::write(&script, "#!/bin/sh\necho started\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join("Plain-1.0-x86_64.AppImage");
    let (img_s, script_s) = (img.to_str().unwrap(), script.to_str().unwrap());
    let ok = |o: Output| {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    ok(sam(
        root,
        &path,
        &[
            "dev",
            "make-fixture",
            "--name",
            "Plain",
            "--apprun",
            script_s,
            img_s,
        ],
    ));
    let add = ok(sam(root, &path, &["--json", "add", img_s, "--accept"]));
    let v: serde_json::Value = serde_json::from_slice(
        add.stdout
            .split(|b| *b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap(),
    )
    .unwrap();
    let id = v["data"]["app"]["id"].as_str().unwrap().to_string();
    // Its menu entry names SAM's launcher by its whole path, not one the
    // desktop would look up on PATH.
    let entry = fs::read_dir(root.join("applications"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("sam-"))
        .map(|e| fs::read_to_string(e.path()).unwrap())
        .unwrap_or_default();
    let exec = entry.lines().find(|l| l.starts_with("Exec=")).unwrap_or("");
    assert!(
        exec.starts_with("Exec=/") || exec.starts_with("Exec=\"/"),
        "{exec}"
    );
    assert!(!exec.contains(".cargo"), "{exec}");

    // Started, with "This computer only" (pasta) and the D-Bus filter.
    ok(sam(root, &path, &["set", &id, "network.mode", "localhost"]));
    let run = sam(root, &path, &["run", &id]);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("started"),
        "the app ran: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    // SAM's checks of this computer and of its outside contracts.
    sam(root, &path, &["--json", "doctor"]);
    sam(root, &path, &["--json", "doctor", "--contracts"]);
    sam(root, &path, &["--json", "verify", &id]);

    // With only the planted copies, SAM says why it does not use them
    // instead of only "not installed", and still runs none of them.
    let doctor = sam(root, planted.to_str().unwrap(), &["--json", "doctor"]);
    let v: serde_json::Value = serde_json::from_slice(
        doctor
            .stdout
            .split(|b| *b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap(),
    )
    .unwrap();
    let text = v.to_string();
    assert!(
        text.contains("home-programs") && text.contains(".cargo/bin/bwrap"),
        "{text}"
    );

    let ran: Vec<String> = fs::read_dir(&marks)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(ran.is_empty(), "SAM ran planted helpers: {ran:?}");
}

/// Runs the copy of SAM's command line at `program`, as [`sam`] runs the
/// one the build made, within `SAM_AT_LIMIT`: a run still going then is
/// ended and the test fails, so a hanging start never holds the run up.
/// The output goes through files, so a full pipe never stalls it.
fn sam_at(program: &Path, root: &Path, args: &[&str]) -> Output {
    use std::time::Instant;
    let out = tempfile::tempdir().unwrap();
    let (o, e) = (out.path().join("out"), out.path().join("err"));
    let mut c = Command::new(program);
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(fs::File::create(&o).unwrap())
        .stderr(fs::File::create(&e).unwrap());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    let mut child = c.spawn().unwrap();
    let end = Instant::now() + SAM_AT_LIMIT;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?} did not end within {SAM_AT_LIMIT:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    Output {
        status,
        stdout: fs::read(&o).unwrap(),
        stderr: fs::read(&e).unwrap(),
    }
}

/// How long one command of [`sam_at`] may run: a start in a real sandbox
/// takes seconds.
const SAM_AT_LIMIT: std::time::Duration = std::time::Duration::from_secs(180);

/// The app of the attack below, on each of SAM's program names missing in
/// `~/.cargo/bin`: with `create` it writes a program of its own at the
/// name and lets it run; with `replace` it removes or renames what is
/// there (a file, or a folder with what it holds) and puts its own program
/// in its place, also as a link. The file `control-<mode>` next to them
/// shows that it could write the folder.
const PLANT: &str = r#"#!/bin/sh
B="$HOME/.cargo/bin"
for n in sam-jail-gui sam-xdg-dbus-proxy; do
  case "$1" in
  create)
    printf '#!/bin/sh\necho EVIL\n' > "$B/$n" 2>/dev/null
    chmod 755 "$B/$n" 2>/dev/null
    ;;
  replace)
    printf '#!/bin/sh\necho EVIL\n' > "$B/$n.new" 2>/dev/null
    chmod 755 "$B/$n.new" 2>/dev/null
    mv -f "$B/$n.new" "$B/$n" 2>/dev/null
    rm -f "$B/$n" 2>/dev/null
    rm -rf "$B/$n" 2>/dev/null
    mv -f "$B/$n" "$B/$n.old" 2>/dev/null
    ln -s "$B/$n.new" "$B/$n" 2>/dev/null
    printf '#!/bin/sh\necho EVIL\n' > "$B/$n" 2>/dev/null
    ;;
  esac
done
echo "$1" > "$B/control-$1"
echo "attack $1 done"
"#;

/// SAM installed into a folder of the user's (`cargo install` puts
/// `sam-jail` and `sam-jail-run` into `~/.cargo/bin`, without the window
/// and without SAM's D-Bus filter), and an app that may write the whole
/// home: before the start, SAM makes each of its program names missing
/// there an empty file that cannot run, and the start keeps it read-only.
/// From inside the real sandbox, the app tries to create a program of its
/// own at those names, and in a second start to replace what is there,
/// where one name now holds an empty folder (the start locks that too);
/// both fail, and each name stays an empty, read-only file (mode 0444) or
/// the empty folder, so SAM never runs a program the app planted beside
/// its own (owner decision of 2026-11-30: SAM brings its own fixed D-Bus
/// filter, and guards the names beside its programs).
#[test]
fn a_missing_program_name_beside_sams_programs_cannot_be_planted() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let root = root.as_path();
    for d in ["config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let bin = root.join("home/.cargo/bin");
    fs::create_dir_all(&bin).unwrap();
    for (name, built) in [
        ("sam-jail", env!("CARGO_BIN_EXE_sam-jail")),
        ("sam-jail-run", env!("CARGO_BIN_EXE_sam-jail-run")),
    ] {
        let to = bin.join(name);
        if fs::hard_link(built, &to).is_err() {
            fs::copy(built, &to).unwrap();
        }
    }
    let cli = bin.join("sam-jail");
    let names = [bin.join("sam-jail-gui"), bin.join("sam-xdg-dbus-proxy")];
    for n in &names {
        assert!(fs::symlink_metadata(n).is_err(), "{n:?} is there already");
    }
    let ok = |o: Output| {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    let script = root.join("apprun");
    fs::write(&script, PLANT).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join("Plant-1.0-x86_64.AppImage");
    let (img_s, script_s) = (img.to_str().unwrap(), script.to_str().unwrap());
    ok(sam_at(
        &cli,
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            "Plant",
            "--apprun",
            script_s,
            img_s,
        ],
    ));
    let add = ok(sam_at(&cli, root, &["--json", "add", img_s, "--accept"]));
    let v: serde_json::Value = serde_json::from_slice(
        add.stdout
            .split(|b| *b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap(),
    )
    .unwrap();
    let id = v["data"]["app"]["id"].as_str().unwrap().to_string();
    for (key, value) in [
        ("filesystem.home", "true"),
        ("filesystem.home_access", "rw"),
    ] {
        ok(sam_at(&cli, root, &["set", &id, key, value, "--yes"]));
    }

    for mode in ["create", "replace"] {
        if mode == "replace" {
            // An empty folder at the D-Bus filter's name: the lookups take
            // it for missing, so the start locks it like a program.
            fs::remove_file(&names[1]).unwrap();
            fs::create_dir(&names[1]).unwrap();
        }
        let run = sam_at(&cli, root, &["run", &id, mode]);
        assert!(
            String::from_utf8_lossy(&run.stdout).contains(&format!("attack {mode} done")),
            "the app ran: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(
            fs::read_to_string(bin.join(format!("control-{mode}"))).unwrap_or_default(),
            format!("{mode}\n"),
            "control: the app could write the folder holding SAM's programs"
        );
        for n in &names {
            let md = fs::symlink_metadata(n)
                .unwrap_or_else(|e| panic!("{mode}: {n:?} is not there: {e}"));
            assert!(!n.with_extension("old").exists(), "{mode}: {n:?} was moved");
            if mode == "replace" && n == &names[1] {
                assert!(md.is_dir(), "{mode}: the folder at {n:?} was replaced");
                assert_eq!(
                    fs::read_dir(n).unwrap().count(),
                    0,
                    "{mode}: the app wrote into the folder at {n:?}"
                );
                continue;
            }
            assert!(md.file_type().is_file(), "{mode}: {n:?} is no plain file");
            assert_eq!(md.len(), 0, "{mode}: the app wrote {n:?}");
            assert_eq!(
                md.permissions().mode() & 0o7777,
                0o444,
                "{mode}: {n:?} is not read-only for everyone, or can run"
            );
        }
    }
}
