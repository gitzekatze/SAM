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

/// The app of the starts below: it only says that it ran.
const SAYS_IT_RAN: &str = "#!/bin/sh\necho \"the app ran\"\n";

/// The last line of `o`'s output, read as JSON (`--json`).
fn last_json(o: &Output) -> serde_json::Value {
    let line = o
        .stdout
        .split(|b| *b == b'\n')
        .rfind(|l| !l.is_empty())
        .unwrap_or_else(|| panic!("no output: {}", String::from_utf8_lossy(&o.stderr)));
    serde_json::from_slice(line).unwrap()
}

/// SAM installed into a folder of the user's (`~/.cargo/bin`, with the
/// command line and the launcher), and at the window's name `sam-jail-gui`
/// there a link to a program elsewhere, which no way of installing SAM
/// makes. A real start that shows that folder writable (the whole home,
/// read and write) does not start the app: SAM cannot lock the link, so
/// the app could replace it with a program of its own. The start ends as
/// a stopped try, names the link and what to do, and leaves the link as it
/// is; the app's record keeps its last start that ran and holds the try
/// beside it, marked as stopped at a program's name. The menu's launcher,
/// the sandbox check and the preview of the start stop the same way. A
/// start that does not show the folder writable (the home read-only) runs
/// the app and leaves the link as it is (owner decision of 2026-11-30: a
/// link there stops the start).
#[test]
fn a_link_at_a_program_name_stops_a_real_start_and_is_left_as_it_is() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let root = root.as_path();
    for d in ["config", "home/elsewhere"] {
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
    let target = root.join("home/elsewhere/sam-jail-gui");
    fs::write(&target, "#!/bin/sh\necho elsewhere\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    let link = bin.join("sam-jail-gui");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let left_as_it_is = |when: &str| {
        assert_eq!(
            fs::read_link(&link).ok(),
            Some(target.clone()),
            "{when}: the link changed"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "#!/bin/sh\necho elsewhere\n",
            "{when}: where the link leads changed"
        );
    };
    let cli = bin.join("sam-jail");
    let ok = |o: Output| {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    let script = root.join("apprun");
    fs::write(&script, SAYS_IT_RAN).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join("Says-1.0-x86_64.AppImage");
    let (img_s, script_s) = (img.to_str().unwrap(), script.to_str().unwrap());
    ok(sam_at(
        &cli,
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            "Says",
            "--apprun",
            script_s,
            img_s,
        ],
    ));
    let added = last_json(&ok(sam_at(
        &cli,
        root,
        &["--json", "add", img_s, "--accept"],
    )));
    let id = added["data"]["app"]["id"].as_str().unwrap().to_string();
    let set = |key: &str, value: &str| {
        ok(sam_at(&cli, root, &["set", &id, key, value, "--yes"]));
    };
    set("filesystem.home", "true");

    // The home read-only: the folder is not shown writable, the app runs.
    set("filesystem.home_access", "ro");
    let ran = sam_at(&cli, root, &["run", &id]);
    assert!(
        ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("the app ran"),
        "control: the app did not run with the home read-only: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    left_as_it_is("the home read-only");

    // The home writable: no start, from any of SAM's ways.
    set("filesystem.home_access", "rw");
    let mut failures = Vec::new();
    let names_it = |said: &str| {
        said.contains("~/.cargo/bin/sam-jail-gui")
            && said.contains("Remove the link")
            && said.contains("take back the app's write access to ~/.cargo/bin")
    };
    for (what, program, args) in [
        ("command line", &cli, vec!["run", id.as_str()]),
        (
            "menu",
            &bin.join("sam-jail-run"),
            vec!["--app-id", id.as_str()],
        ),
        ("sandbox check", &cli, vec!["verify", id.as_str()]),
        ("preview", &cli, vec!["command", id.as_str()]),
    ] {
        let o = sam_at(program, root, &args);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if o.status.success() || said.contains("the app ran") || !names_it(&said) {
            failures.push(format!("{what}: {:?}: {said}", o.status.code()));
        }
        if what == "menu" && o.status.code() != Some(sam_core::error::EXIT_PLACE_CHANGED) {
            failures.push(format!("{what}: exit code {:?}", o.status.code()));
        }
        left_as_it_is(what);
    }
    let answer = last_json(&sam_at(&cli, root, &["--json", "run", &id]));
    if answer["code"] != "place-changed" {
        failures.push(format!("--json: {answer}"));
    }
    left_as_it_is("--json");
    let info = last_json(&ok(sam_at(&cli, root, &["--json", "info", &id])));
    let entry = &info["data"]["entry"];
    if entry["last_launch"]["success"] != true
        || entry["stopped_try"]["place"] != link.to_str().unwrap()
        || entry["stopped_try"]["program_name"] != true
    {
        failures.push(format!("the app's record: {entry}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// SAM's command line and launcher in `~/.cargo/bin` of the home in
/// `root`, as `cargo install` puts them there: that folder.
fn sam_in_cargo_bin(root: &Path) -> std::path::PathBuf {
    let bin = root.join("home/.cargo/bin");
    for d in [root.join("config"), bin.clone()] {
        fs::create_dir_all(d).unwrap();
    }
    for (name, built) in [
        ("sam-jail", env!("CARGO_BIN_EXE_sam-jail")),
        ("sam-jail-run", env!("CARGO_BIN_EXE_sam-jail-run")),
    ] {
        let to = bin.join(name);
        if fs::hard_link(built, &to).is_err() {
            fs::copy(built, &to).unwrap();
        }
    }
    bin
}

/// The id of the app `name` whose AppImage runs `script`, added with the
/// command line `cli` and its settings confirmed, with the whole home
/// shown at `home_access`.
fn added_app(cli: &Path, root: &Path, name: &str, script: &str, home_access: &str) -> String {
    let ok = |o: Output| {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    let apprun = root.join(format!("{name}.apprun"));
    fs::write(&apprun, script).unwrap();
    fs::set_permissions(&apprun, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join(format!("{name}-1.0-x86_64.AppImage"));
    let (img_s, apprun_s) = (img.to_str().unwrap(), apprun.to_str().unwrap());
    ok(sam_at(
        cli,
        root,
        &[
            "dev",
            "make-fixture",
            "--name",
            name,
            "--apprun",
            apprun_s,
            img_s,
        ],
    ));
    let added = last_json(&ok(sam_at(
        cli,
        root,
        &["--json", "add", img_s, "--accept"],
    )));
    let id = added["data"]["app"]["id"].as_str().unwrap().to_string();
    for (key, value) in [
        ("filesystem.home", "true"),
        ("filesystem.home_access", home_access),
    ] {
        ok(sam_at(cli, root, &["set", &id, key, value, "--yes"]));
    }
    id
}

/// With *Check the sandbox before each start* on and the check due (the
/// settings changed since the last start, which ran without it), the
/// check meets the stop at a link at one of SAM's program names first, in
/// the preparation it shares with the start, and the start ends as it
/// ends without the check: the menu's launcher with SAM's ending for a
/// stopped try (76), which the window answers without "Fix It", the
/// command line with its code `place-changed`, and the app's record keeps
/// its last start that ran and holds the try beside it, marked as stopped
/// at a program's name. Never a failed check, whose notice says to open
/// SAM and repair it, and which keeps no try. The link stays as it is.
/// The stopped try's log shows that the check ran before the start.
#[test]
fn a_stop_the_check_before_each_start_meets_first_ends_the_start_as_a_stopped_try() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let root = root.as_path();
    let bin = sam_in_cargo_bin(root);
    let cli = bin.join("sam-jail");
    let target = root.join("home/elsewhere/sam-jail-gui");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, "#!/bin/sh\necho elsewhere\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    let link = bin.join("sam-jail-gui");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let id = added_app(&cli, root, "Checked", SAYS_IT_RAN, "ro");

    // The last start that ran: the home read-only, without the check.
    let ran = sam_at(&cli, root, &["run", &id]);
    assert!(
        ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("the app ran"),
        "control: the app did not run with the home read-only: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    // The check on, and due: the home writable now.
    fs::write(
        root.join("config/config.toml"),
        "[security]\ncheck_before_launch = true\n",
    )
    .unwrap();
    let set = sam_at(
        &cli,
        root,
        &["set", &id, "filesystem.home_access", "rw", "--yes"],
    );
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );

    let mut failures = Vec::new();
    let menu = sam_at(&bin.join("sam-jail-run"), root, &["--app-id", &id]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&menu.stdout),
        String::from_utf8_lossy(&menu.stderr)
    );
    if menu.status.code() != Some(sam_core::error::EXIT_PLACE_CHANGED)
        || said.contains("the app ran")
        || !said.contains("~/.cargo/bin/sam-jail-gui")
        || !said.contains("Remove the link")
    {
        failures.push(format!("menu: {:?}: {said}", menu.status.code()));
    }
    let answer = last_json(&sam_at(&cli, root, &["--json", "run", &id]));
    if answer["code"] != "place-changed" {
        failures.push(format!("command line: {answer}"));
    }
    let info = last_json(&sam_at(&cli, root, &["--json", "info", &id]));
    let entry = &info["data"]["entry"];
    if entry["last_launch"]["success"] != true
        || entry["stopped_try"]["place"] != link.to_str().unwrap()
        || entry["stopped_try"]["program_name"] != true
    {
        failures.push(format!("the app's record: {entry}"));
    }
    // The stopped try's log shows that the check ran before the start:
    // without the check, the start's own stop would end the same way.
    let log = entry["stopped_try"]["log_file"]
        .as_str()
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    if !log.contains("# the sandbox check before the start") {
        failures.push(format!("the stopped try's log: {log:?}"));
    }
    assert_eq!(fs::read_link(&link).ok(), Some(target), "the link changed");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The app of the start below: it says the umask it was started with.
const SAYS_ITS_UMASK: &str = "#!/bin/sh\necho \"umask $(umask)\"\n";

/// With a strict umask (077, which some people set so that their files
/// are their own), the empty files a real start makes at SAM's missing
/// program names are still read-only for everyone, exactly mode 0444,
/// never 0400: SAM sets the mode on each open file after making it, which
/// the umask does not change. The app says the umask it got, which shows
/// that SAM ran with it.
#[test]
fn the_empty_files_at_missing_program_names_are_0444_whatever_the_umask() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let root = root.as_path();
    let bin = sam_in_cargo_bin(root);
    let cli = bin.join("sam-jail");
    let id = added_app(&cli, root, "Umask", SAYS_ITS_UMASK, "rw");
    let names = [bin.join("sam-jail-gui"), bin.join("sam-xdg-dbus-proxy")];
    for n in &names {
        let _ = fs::remove_file(n);
        assert!(fs::symlink_metadata(n).is_err(), "control: {n:?} is there");
    }
    let run = sam_at(
        Path::new("/bin/sh"),
        root,
        &[
            "-c",
            "umask 077; exec \"$0\" \"$@\"",
            cli.to_str().unwrap(),
            "run",
            &id,
        ],
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("umask 0077"),
        "control: the app did not run with the umask 077: {}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    for n in &names {
        let md = fs::symlink_metadata(n).unwrap_or_else(|e| panic!("{n:?} is not there: {e}"));
        assert!(md.file_type().is_file(), "{n:?} is no plain file");
        assert_eq!(md.len(), 0, "{n:?} is not empty");
        assert_eq!(
            md.permissions().mode() & 0o7777,
            0o444,
            "{n:?} is not read-only for everyone"
        );
    }
}
