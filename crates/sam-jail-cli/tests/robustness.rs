//! SAM's files from older, newer and broken SAMs: the real `sam-jail` binary
//! must still read settings and presets of an older format (keeping the
//! settings file's original), leave app records of an older format and
//! files from a newer SAM untouched, move damaged ones aside and carry on,
//! and never panic on mangled data. What only an older SAM read (a flat
//! preset, an old theme name) is not read: the preset is moved aside as
//! damaged, the theme is reset, and SAM names both.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

struct Env {
    _tmp: tempfile::TempDir,
    config: std::path::PathBuf,
    data: std::path::PathBuf,
    apps: std::path::PathBuf,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path().to_path_buf();
    let e = Env {
        config: r.join("config"),
        data: r.join("data"),
        apps: r.join("applications"),
        _tmp: tmp,
    };
    fs::create_dir_all(e.data.join("apps")).unwrap();
    fs::create_dir_all(e.config.join("presets")).unwrap();
    fs::create_dir_all(&e.data).unwrap();
    e
}

fn sam(e: &Env, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sam-jail"))
        .args(args)
        .env("SAM_CONFIG_DIR", &e.config)
        .env("SAM_DATA_DIR", &e.data)
        .env("SAM_APPLICATIONS_DIR", &e.apps)
        // English, whatever language the computer running the tests uses.
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .output()
        .unwrap()
}

fn no_panic(o: &Output, what: &str) {
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.code() != Some(101) && !err.contains("panicked"),
        "{what}: panic\n{err}"
    );
}

fn damaged_in(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".damaged-"))
        .count()
}

/// An app record as SAM 0.1.0 saved it: without a format number (format 0).
const RECORD: &str =
    r#"{"id": "appimage-demo-1234", "name": "Demo", "source_path": "/nonexistent/Demo.AppImage"}"#;

/// An app record of format 0 is left untouched and not read; a preset and
/// the settings file of an older format are still read, and the settings
/// file is backed up once.
#[test]
fn an_older_record_stays_untouched_while_older_settings_and_presets_are_read() {
    let e = env();
    // Format 0 everywhere: no `format`.
    let cfg = "[compatibility]\nbehavior = \"never\"\n";
    fs::write(e.config.join("config.toml"), cfg).unwrap();
    let preset_file = e.config.join("presets/old-preset.toml");
    let preset =
        "[preset]\nname = \"Old preset\"\ndescription = \"From an older SAM\"\n\n[permissions]\n";
    fs::write(&preset_file, preset).unwrap();
    let record = e.data.join("apps/appimage-demo-1234.json");
    fs::write(&record, RECORD).unwrap();
    let older = "was saved by an older version of SAM, which this version no longer reads";

    let o = sam(&e, &["--json", "list"]);
    no_panic(&o, "list");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("appimage-demo-1234"),
        "the record was read"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(&record.display().to_string()) && err.contains(older),
        "list does not name the record: {err}"
    );
    let o = sam(&e, &["--json", "preset", "list"]);
    no_panic(&o, "preset list");
    assert!(
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("Old preset"),
        "the preset was not read: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    // A change saves the settings in the current format and keeps the
    // original once; a change to the record is refused and saves nothing.
    assert!(
        sam(&e, &["config", "set", "general.scan_downloads", "true"])
            .status
            .success()
    );
    let o = sam(
        &e,
        &["set", "appimage-demo-1234", "network.mode", "full", "--yes"],
    );
    no_panic(&o, "set");
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains(older),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let saved = fs::read_to_string(e.config.join("config.toml")).unwrap();
    assert!(
        saved.contains(&format!("format = {}", sam_core::format::CURRENT))
            && saved.contains("behavior = \"never\""),
        "{saved}"
    );
    assert_eq!(
        fs::read_to_string(e.config.join("config.toml.format0.bak")).unwrap(),
        cfg
    );
    assert_eq!(
        fs::read_to_string(&record).unwrap(),
        RECORD,
        "record changed"
    );
    assert!(
        !e.data
            .join("apps/appimage-demo-1234.json.format0.bak")
            .exists(),
        "a copy of the record was written"
    );
    assert_eq!(
        fs::read_to_string(&preset_file).unwrap(),
        preset,
        "preset changed"
    );
}

/// Files from a newer SAM are never changed by an older one.
#[test]
fn newer_formats_are_left_untouched() {
    let e = env();
    let newer_cfg = "format = 99\n[general]\ntheme = \"dark\"\nsomething_new = true\n";
    fs::write(e.config.join("config.toml"), newer_cfg).unwrap();
    let o = sam(&e, &["config", "set", "general.scan_downloads", "true"]);
    no_panic(&o, "config set");
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("newer SAM"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        fs::read_to_string(e.config.join("config.toml")).unwrap(),
        newer_cfg,
        "not overwritten"
    );

    let e = env();
    let newer_rec =
        r#"{"format": 99, "id": "appimage-new-1234", "name": "New", "future_field": [1, 2]}"#;
    fs::write(e.data.join("apps/appimage-new-1234.json"), newer_rec).unwrap();
    let o = sam(&e, &["--json", "list"]);
    no_panic(&o, "list");
    assert!(o.status.success());
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("appimage-new-1234"),
        "not shown"
    );
    let o = sam(&e, &["set", "appimage-new-1234", "network.mode", "full"]);
    assert!(!o.status.success());
    assert_eq!(
        fs::read_to_string(e.data.join("apps/appimage-new-1234.json")).unwrap(),
        newer_rec,
        "not overwritten"
    );
    assert_eq!(
        damaged_in(&e.data.join("apps")),
        0,
        "a newer record is not damaged"
    );
}

/// A settings file of an older format is still read: one without a format
/// number and one of the format before the current one. Its settings stay
/// in force, a change saves the file in the current format with them, and
/// the original is kept once beside it as `config.toml.format<N>.bak`; a
/// second change leaves that copy as it is.
#[test]
fn a_settings_file_of_an_older_format_is_still_read() {
    let current = sam_core::format::CURRENT;
    let settings = "[compatibility]\nbehavior = \"never\"\n[extraction]\nmax_files = 1234\n";
    for (found, text) in [
        (0, settings.to_string()),
        (current - 1, format!("format = {}\n{settings}", current - 1)),
    ] {
        let e = env();
        let file = e.config.join("config.toml");
        fs::write(&file, &text).unwrap();
        let o = sam(&e, &["--json", "config", "show"]);
        no_panic(&o, "config show");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(
            v["data"]["compatibility"]["behavior"], "never",
            "format {found}: {v}"
        );
        assert_eq!(
            v["data"]["extraction"]["max_files"], 1234,
            "format {found}: {v}"
        );
        let o = sam(&e, &["config", "set", "general.scan_downloads", "true"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let saved = fs::read_to_string(&file).unwrap();
        assert!(
            saved.contains(&format!("format = {current}"))
                && saved.contains("behavior = \"never\"")
                && saved.contains("max_files = 1234")
                && saved.contains("scan_downloads = true"),
            "format {found}: {saved}"
        );
        let kept = e.config.join(format!("config.toml.format{found}.bak"));
        assert_eq!(fs::read_to_string(&kept).unwrap(), text, "format {found}");
        let o = sam(&e, &["config", "set", "general.scan_downloads", "false"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(
            fs::read_to_string(&kept).unwrap(),
            text,
            "format {found}: the copy was written again"
        );
    }
}

/// A theme name that only an older SAM knew, such as the names of the
/// window before SAM 0.1.0 (`breeze-dark`), is no theme of this SAM: the
/// window follows the system's theme instead, SAM says so and names the
/// settings file, and the other settings in the file stay in force.
#[test]
fn a_theme_name_only_an_older_sam_knew_falls_back_to_system_and_says_so() {
    for theme in [
        "breeze-light",
        "breeze-dark",
        "cachyos-neon",
        "breeze-high-contrast",
    ] {
        let e = env();
        let file = e.config.join("config.toml");
        // Without a format number, as SAM 0.1.0 read its settings file.
        fs::write(
            &file,
            format!("[general]\ntheme = \"{theme}\"\n[compatibility]\nbehavior = \"never\"\n"),
        )
        .unwrap();
        let o = sam(&e, &["--json", "config", "show"]);
        no_panic(&o, theme);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{theme}: {err}");
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["data"]["general"]["theme"], "system", "{theme}: {v}");
        assert_eq!(
            v["data"]["compatibility"]["behavior"], "never",
            "{theme}: the other settings stay: {v}"
        );
        assert!(
            err.contains(&file.display().to_string())
                && err.contains(&format!("unknown theme '{theme}'"))
                && err.contains("that setting was reset"),
            "{theme}: SAM does not say so: {err}"
        );
        assert!(file.exists(), "{theme}: the settings file was moved aside");
    }
}

/// A preset whose permissions are written flat (`network = "full"`, or
/// `ssh = true` alone), a form SAM 0.1.0 also accepted, is no longer read:
/// SAM moves it aside as damaged and names it, and never lists or applies
/// it. A preset of format 1 in the form SAM writes is still read. Each case
/// is checked to its end, so a failure names every case that fails.
#[test]
fn a_flat_preset_is_moved_aside_as_damaged_and_named() {
    let failed: Vec<String> = ["network = \"full\"\n", "ssh = true\n"]
        .into_iter()
        .filter_map(|flat| flat_preset_is_refused(flat).err())
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// One case of `a_flat_preset_is_moved_aside_as_damaged_and_named`: the
/// preset whose `[permissions]` table holds only `flat`.
fn flat_preset_is_refused(flat: &str) -> Result<(), String> {
    fn ensure(ok: bool, why: impl FnOnce() -> String) -> Result<(), String> {
        if ok {
            Ok(())
        } else {
            Err(why())
        }
    }
    let e = env();
    let presets = e.config.join("presets");
    fs::write(
        presets.join("structured.toml"),
        "[preset]\nformat = 1\nname = \"Structured\"\n\n[permissions.network]\nmode = \"full\"\n",
    )
    .unwrap();
    let file = presets.join("flat.toml");
    let text = format!("[preset]\nformat = 1\nname = \"Flat\"\n\n[permissions]\n{flat}");
    fs::write(&file, &text).unwrap();
    // An app of today's SAM to apply the preset to.
    let paths = sam_core::Paths::rooted(e.config.parent().unwrap());
    let mut app = sam_core::AppEntry {
        id: "appimage-demo-1234".into(),
        name: "Demo".into(),
        ..Default::default()
    };
    sam_storage::Registry::new(&paths).save(&mut app).unwrap();
    let record = paths.app_file("appimage-demo-1234");
    let saved = fs::read(&record).unwrap();

    let o = sam(&e, &["--json", "preset", "list"]);
    no_panic(&o, flat);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    ensure(o.status.success(), || format!("{flat}: {err}"))?;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let listed = v["data"].as_array().cloned().unwrap_or_default();
    let named = |name: &str| listed.iter().find(|p| p["name"] == name);
    ensure(
        named("Structured").map(|p| &p["permissions"]["network"]["mode"])
            == Some(&serde_json::json!("full")),
        || format!("{flat}: the preset of format 1 in the form SAM writes is not read: {v}"),
    )?;
    ensure(named("Flat").is_none(), || {
        format!("{flat}: the flat preset is listed: {v}")
    })?;
    ensure(
        err.contains(&file.display().to_string())
            && err.contains("could not be read")
            && err.contains("flat form"),
        || format!("{flat}: the preset is not named with the reason: {err}"),
    )?;
    ensure(!file.exists() && damaged_in(&presets) == 1, || {
        format!("{flat}: the flat preset was not moved aside")
    })?;

    // Put back, it is never applied either: it is moved aside again.
    fs::write(&file, &text).unwrap();
    let o = sam(
        &e,
        &["preset", "apply", "Flat", "appimage-demo-1234", "--yes"],
    );
    no_panic(&o, flat);
    let err = String::from_utf8_lossy(&o.stderr);
    ensure(
        !o.status.success() && err.contains("unknown preset 'Flat'"),
        || format!("{flat}: {err}"),
    )?;
    ensure(err.contains(&file.display().to_string()), || {
        format!("{flat}: the preset is not named: {err}")
    })?;
    ensure(!file.exists(), || {
        format!("{flat}: the flat preset was not moved aside")
    })?;
    ensure(fs::read(&record).unwrap() == saved, || {
        format!("{flat}: the flat preset was applied")
    })
}

/// Damaged files are moved aside and reported, and SAM carries on. An app
/// record of the current format whose network says "filtered", a word only
/// SAM 0.1.0 wrote, counts as damaged too.
#[test]
fn damaged_files_are_moved_aside_and_reported() {
    let e = env();
    fs::write(e.config.join("config.toml"), "[general\ntheme = = \x01").unwrap();
    fs::write(e.data.join("apps/appimage-demo-1234.json"), &RECORD[..30]).unwrap();
    fs::write(e.config.join("presets/broken.toml"), "[preset\nname=").unwrap();
    let o = sam(&e, &["--json", "list"]);
    no_panic(&o, "list");
    assert!(
        o.status.success(),
        "SAM carries on: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = sam(&e, &["--json", "preset", "list"]);
    no_panic(&o, "preset list");
    assert_eq!(damaged_in(&e.config), 1, "config moved aside");
    assert_eq!(damaged_in(&e.data.join("apps")), 1, "record moved aside");
    assert_eq!(
        damaged_in(&e.config.join("presets")),
        1,
        "preset moved aside"
    );
    let o = sam(&e, &["doctor"]);
    no_panic(&o, "doctor");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("Damaged files") && out.contains(".damaged-"),
        "{out}"
    );
    // An app record whose format number is no whole number, or that is no
    // JSON object at all, is damaged too: it is moved aside, not named as
    // saved by an older version of SAM. So is a record of the current
    // format whose network says "filtered", a word only SAM 0.1.0 wrote,
    // which SAM no longer reads as "none".
    let filtered = format!(
        r#"{{"format": {}, "id": "appimage-demo-1234", "name": "Demo", "profile": {{"permissions": {{"network": {{"mode": "filtered"}}}}}}}}"#,
        sam_core::format::CURRENT
    );
    for record in [
        r#"{"format": 1.0, "id": "appimage-demo-1234", "name": "Demo"}"#,
        r#"{"format": "2", "id": "appimage-demo-1234", "name": "Demo"}"#,
        "[]",
        filtered.as_str(),
    ] {
        let e = env();
        fs::write(e.data.join("apps/appimage-demo-1234.json"), record).unwrap();
        let o = sam(&e, &["--json", "list"]);
        no_panic(&o, record);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{record}: SAM carries on: {err}");
        assert_eq!(
            damaged_in(&e.data.join("apps")),
            1,
            "{record}: not moved aside: {err}"
        );
        assert!(!err.contains("older version"), "{record}: {err}");
    }
    // A single invalid value is reset, not the whole file.
    let e = env();
    fs::write(
        e.config.join("config.toml"),
        "[general]\nscan_downloads = true\n[extraction]\nlocation = \"relative/dir\"\n",
    )
    .unwrap();
    let o = sam(&e, &["--json", "config", "show"]);
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["data"]["general"]["scan_downloads"], true,
        "other settings kept"
    );
    assert_eq!(
        v["data"]["extraction"]["location"], "",
        "invalid value reset"
    );
    assert_eq!(damaged_in(&e.config), 0);
}

/// Mangled files never make SAM crash.
#[test]
fn mangled_files_never_crash() {
    let cfg = "format = 1\n[general]\ntheme = \"dark\"\nscan_directories = [\"~/Applications\"]\n[security]\nwarn_x11 = true\n[extraction]\nmax_files = 1000\n";
    // A record of the current format: one SAM reads, so each mangled copy
    // reaches the reader.
    let rec = r#"{"format": CURRENT, "id": "appimage-demo-1234", "name": "Demo", "source_path": "/x/Demo.AppImage", "profile": {"permissions": {"network": {"mode": "full", "host_ports": ["11434"]}, "filesystem": {"documents": "rw"}}, "args": ["--a"]}, "last_launch": {"started_at": 1, "finished_at": 2, "success": true}}"#
        .replace("CURRENT", &sam_core::format::CURRENT.to_string());
    let mut cases: Vec<(String, String)> = Vec::new();
    // Truncated at many lengths, and with single bytes changed.
    for n in (0..rec.len()).step_by(17) {
        cases.push((cfg.to_string(), rec[..n].to_string()));
    }
    for n in (0..cfg.len()).step_by(13) {
        cases.push((cfg[..n].to_string(), rec.to_string()));
    }
    for (i, b) in [b'{', b'"', b'1', b']', b'\0', b'\n', 0xff]
        .iter()
        .enumerate()
    {
        let mut r = rec.as_bytes().to_vec();
        let at = (i * 37 + 11) % r.len();
        r[at] = *b;
        cases.push((cfg.to_string(), String::from_utf8_lossy(&r).into_owned()));
    }
    for (c, r) in cases {
        let e = env();
        fs::write(e.config.join("config.toml"), &c).unwrap();
        fs::write(e.data.join("apps/appimage-demo-1234.json"), &r).unwrap();
        for args in [
            &["--json", "list"][..],
            &["doctor"][..],
            &["--json", "info", "appimage-demo-1234"][..],
        ] {
            no_panic(
                &sam(&e, args),
                &format!("{args:?} with config {c:?} and record {r:?}"),
            );
        }
    }
}

/// `sam-jail version` answers with the JSON interface version even when the configuration cannot be read.
#[test]
fn version_reports_the_json_interface() {
    let e = env();
    // Answers even when SAM's configuration cannot be read.
    fs::write(e.config.join("config.toml"), "format = 99\n").unwrap();
    let o = sam(&e, &["--json", "version"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains(&format!("\"interface\":{}", sam_core::JSON_INTERFACE)),
        "{out}"
    );
    assert!(out.contains(env!("CARGO_PKG_VERSION")), "{out}");
}

/// Signing a file that has no AppImage signature sections is refused with
/// a clear message, before GnuPG is asked anything, and the file stays as
/// it was.
#[test]
fn signing_a_file_without_signature_sections_is_refused() {
    let e = env();
    let f = e.config.join("NotSignable.AppImage");
    fs::write(&f, b"\x7fELF not really a runtime").unwrap();
    let before = fs::read(&f).unwrap();
    let o = sam(
        &e,
        &[
            "--json",
            "dev",
            "sign-appimage",
            f.to_str().unwrap(),
            "--key",
            "AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6",
        ],
    );
    assert!(!o.status.success());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("no signature sections"), "{out}");
    assert_eq!(fs::read(&f).unwrap(), before, "the file is unchanged");
}

/// `dev sign-appimage` (the release scripts sign with it) signs with the
/// key named by its full fingerprint and says so; when the signature it
/// made does not check out as that fingerprint's, here because the key
/// was named by its shorter id, it refuses instead of reporting success.
/// With the real GnuPG (SAM_TEST_GPG=1, as CI sets it).
#[test]
fn signing_succeeds_only_with_the_named_fingerprint() {
    if std::env::var("SAM_TEST_GPG").as_deref() != Ok("1") {
        sam_runner::contracts::skip("set SAM_TEST_GPG=1 (with gpg, gpgv and objcopy installed)")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    assert!(
        ["gpg", "gpgv", "objcopy"]
            .iter()
            .all(|t| sam_core::util::which(t).is_some()),
        "SAM_TEST_GPG=1, but gpg, gpgv or objcopy is not installed"
    );
    let e = env();
    let gnupg = e.config.join("gnupg");
    fs::create_dir(&gnupg).unwrap();
    fs::set_permissions(&gnupg, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    // The agent this starts is stopped at the end, also when the test fails,
    // and its socket folder (outside the test's folder, in the computer's
    // runtime folder) is removed with it.
    struct Agent(std::path::PathBuf);
    impl Drop for Agent {
        fn drop(&mut self) {
            for what in [&["--kill", "all"][..], &["--remove-socketdir"][..]] {
                let _ = Command::new("gpgconf")
                    .arg("--homedir")
                    .arg(&self.0)
                    .args(what)
                    .status();
            }
        }
    }
    let socket_dir = Command::new("gpgconf")
        .arg("--homedir")
        .arg(&gnupg)
        .args(["--list-dirs", "socketdir"])
        .output()
        .unwrap();
    let socket_dir = std::path::PathBuf::from(String::from_utf8(socket_dir.stdout).unwrap().trim());
    let agent = Agent(gnupg.clone());
    let gpg = |args: &[&str]| {
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(&gnupg)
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
        assert!(o.status.success(), "gpg {args:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    gpg(&[
        "--quick-gen-key",
        "SAM test <test@example.invalid>",
        "ed25519",
        "sign",
        "never",
    ]);
    let fpr = gpg(&["--with-colons", "--fingerprint", "--list-keys"])
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .and_then(|l| l.split(':').nth(9))
        .unwrap()
        .to_string();
    let image = |name: &str| {
        let mut spec = sam_intake::testkit::FixtureSpec::hello(name);
        spec.signature_sections = true;
        let f = e.config.join(format!("{name}.AppImage"));
        sam_intake::testkit::build(&f, &spec).unwrap();
        f
    };
    let sign = |f: &Path, key: &str| {
        Command::new(env!("CARGO_BIN_EXE_sam-jail"))
            .args([
                "--json",
                "dev",
                "sign-appimage",
                f.to_str().unwrap(),
                "--key",
                key,
            ])
            .env("SAM_CONFIG_DIR", &e.config)
            .env("SAM_DATA_DIR", &e.data)
            .env("SAM_APPLICATIONS_DIR", &e.apps)
            .env("GNUPGHOME", &gnupg)
            .env("LC_ALL", "C")
            .env_remove("LANGUAGE")
            .output()
            .unwrap()
    };

    let signed = image("Signed");
    let o = sign(&signed, &fpr);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(o.status.success(), "{v}");
    assert_eq!(v["data"]["fingerprint"], fpr.as_str(), "{v}");
    // The test's own file: checked as the user (GnuPg::Direct).
    let sig = sam_detect::signature::check(&signed, &sam_detect::signature::GnuPg::Direct);
    assert_eq!(sig.state, sam_core::model::SignatureState::Valid);

    let short = &fpr[fpr.len() - 16..];
    let o = sign(&image("ShortId"), short);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(!o.status.success(), "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("does not check out"),
        "{v}"
    );

    // Nothing of the test stays behind in the runtime folder (without
    // /run/user, GnuPG keeps its sockets in the test's own folder).
    assert!(socket_dir.is_absolute(), "{socket_dir:?}");
    drop(agent);
    if socket_dir != gnupg {
        assert!(!socket_dir.exists(), "{socket_dir:?} stays behind");
    }
}
