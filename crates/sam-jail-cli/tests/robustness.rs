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

/// Presets of a newer SAM whose `[preset]` table holds a value this SAM's
/// types cannot read: a new risk word, a date where this SAM keeps a
/// number, a name written as a table. Only the format number tells such a
/// file from a damaged one.
const NEWER_PRESETS: [&str; 3] = [
    "[preset]\nformat = 99\nname = \"Later\"\nrisk = \"critical\"\n\n\
     [permissions.network]\nmode = \"none\"\n",
    "[preset]\nformat = 99\nname = \"Later\"\ncreated_at = 2031-01-02T03:04:05Z\n\n\
     [permissions.network]\nmode = \"none\"\n",
    "[preset]\nformat = 99\nname = { text = \"Later\" }\n\n\
     [permissions.network]\nmode = \"none\"\n",
];

/// Files from a newer SAM are never changed by an older one. A preset of a
/// newer SAM is named as such and stays as it is, also when its `[preset]`
/// table holds a value this SAM cannot read: `preset list`, `show`,
/// `delete`, `import` and `put` each name it as a newer SAM's, and none
/// moves, changes or deletes it. Each step of each preset is checked to its
/// end.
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

    let mut failed = Vec::new();
    for text in NEWER_PRESETS {
        for step in ["list", "show", "delete", "import", "put"] {
            let e = env();
            let presets = e.config.join("presets");
            let file = presets.join("later.toml");
            fs::write(&file, text).unwrap();
            let outside = e.config.parent().unwrap().join("later-to-import.toml");
            fs::write(&outside, text).unwrap();
            let before = toml_files(&presets);
            let o = match step {
                "list" => sam(&e, &["--json", "preset", "list"]),
                "show" => sam(&e, &["preset", "show", "Later"]),
                "delete" => sam(&e, &["preset", "delete", "Later"]),
                "import" => sam(&e, &["preset", "import", outside.to_str().unwrap()]),
                _ => sam_with_input(&e, &["preset", "put"], text),
            };
            let what = format!("{step} of {text:?}");
            no_panic(&o, &what);
            let err = String::from_utf8_lossy(&o.stderr);
            let out = String::from_utf8_lossy(&o.stdout);
            // `list` carries on without the preset; every other step is
            // about this preset and fails.
            let (ok, listed) = match step {
                "list" => (o.status.success(), out.contains("Later")),
                _ => (!o.status.success(), false),
            };
            if !ok || listed {
                failed.push(format!("{what}: answered {}: {out}{err}", o.status));
            }
            // The file the step reads is named; standard input has no name.
            let named = match step {
                "import" => err.contains(&outside.display().to_string()),
                "put" => true,
                _ => err.contains(&file.display().to_string()),
            };
            if !(named && err.contains("newer SAM")) {
                failed.push(format!("{what}: not named as a newer SAM's preset: {err}"));
            }
            if step == "delete" && !err.contains("nothing was deleted") {
                failed.push(format!(
                    "{what}: does not say that nothing was deleted: {err}"
                ));
            }
            if fs::read_to_string(&file).ok().as_deref() != Some(text) {
                failed.push(format!("{what}: the file did not stay as it was"));
            }
            if toml_files(&presets) != before || damaged_in(&presets) != 0 {
                failed.push(format!(
                    "{what}: the presets folder changed: {:?} before, {:?} after, {} moved aside",
                    before,
                    toml_files(&presets),
                    damaged_in(&presets)
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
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
/// `ssh = true` alone), a form SAM 0.1.0 also accepted, is no longer read,
/// and neither is one that holds a single setting written flat beside its
/// tables (`ssh = true` beside `[permissions.network]`), nor one whose
/// `permissions` is no table at all (`permissions = "x"`,
/// `[[permissions]]`): SAM moves it aside as damaged and names it with the
/// setting and the reason, never lists or applies it, refuses to import
/// it, moves it aside and names it instead of deleting it unread, and moves
/// it aside and names it before it saves a preset into its file. A preset
/// of format 1 in the form SAM writes is still read. Each
/// step of each case is checked to its end, so a failure names every step
/// that fails.
#[test]
fn a_flat_preset_is_moved_aside_as_damaged_and_named() {
    const FLAT: &str = "flat form";
    const NO_TABLE: &str = "not a table";
    let failed: Vec<String> = [
        ("[permissions]\nnetwork = \"full\"\n", FLAT, "network"),
        ("[permissions]\nssh = true\n", FLAT, "ssh"),
        (
            "[permissions]\nssh = true\n\n[permissions.network]\nmode = \"none\"\n",
            FLAT,
            "ssh",
        ),
        ("permissions = \"x\"\n", NO_TABLE, "permissions"),
        ("[[permissions]]\nssh = true\n", NO_TABLE, "permissions"),
    ]
    .into_iter()
    .flat_map(|(permissions, reason, key)| flat_preset_is_refused(permissions, reason, key))
    .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The `.toml` files in `dir`, sorted: the presets SAM would read there.
fn toml_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".toml"))
        .collect();
    names.sort();
    names
}

/// One case of `a_flat_preset_is_moved_aside_as_damaged_and_named`: the
/// preset whose permissions are written as `permissions`, refused for
/// `reason`, naming the setting `key`. Every step that fails.
fn flat_preset_is_refused(permissions: &str, reason: &str, key: &str) -> Vec<String> {
    let flat = permissions;
    let mut failed = Vec::new();
    let mut ensure = |ok: bool, why: String| {
        if !ok {
            failed.push(why);
        }
    };
    // The reason, and the setting in backticks, as the message names it.
    let setting = format!("`{key}`");
    let with_reason = |err: &str| err.contains(reason) && err.contains(&setting);
    let e = env();
    let presets = e.config.join("presets");
    fs::write(
        presets.join("structured.toml"),
        "[preset]\nformat = 1\nname = \"Structured\"\n\n[permissions.network]\nmode = \"full\"\n",
    )
    .unwrap();
    let file = presets.join("flat.toml");
    // The permissions first: `permissions = "x"` below `[preset]` would be
    // a value of `[preset]`.
    let text = format!("{permissions}\n[preset]\nformat = 1\nname = \"Flat\"\n");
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
    ensure(o.status.success(), format!("{flat}: list: {err}"));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
    let listed = v["data"].as_array().cloned().unwrap_or_default();
    let named = |name: &str| listed.iter().find(|p| p["name"] == name);
    ensure(
        named("Structured").map(|p| &p["permissions"]["network"]["mode"])
            == Some(&serde_json::json!("full")),
        format!("{flat}: the preset of format 1 in the form SAM writes is not read: {v}"),
    );
    ensure(
        named("Flat").is_none(),
        format!("{flat}: the flat preset is listed: {v}"),
    );
    ensure(
        err.contains(&file.display().to_string())
            && err.contains("could not be read")
            && with_reason(&err),
        format!("{flat}: list: the preset is not named with the setting and the reason: {err}"),
    );
    ensure(
        !file.exists() && damaged_in(&presets) == 1,
        format!("{flat}: list: the flat preset was not moved aside"),
    );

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
        format!("{flat}: apply: {err}"),
    );
    ensure(
        err.contains(&file.display().to_string()),
        format!("{flat}: apply: the preset is not named: {err}"),
    );
    ensure(
        !file.exists(),
        format!("{flat}: apply: the flat preset was not moved aside"),
    );
    ensure(
        fs::read(&record).unwrap() == saved,
        format!("{flat}: the flat preset was applied"),
    );

    // Imported, it is refused with the reason, and no preset is made.
    let outside = e.config.parent().unwrap().join("flat-to-import.toml");
    fs::write(&outside, &text).unwrap();
    let before = toml_files(&presets);
    let o = sam(&e, &["preset", "import", outside.to_str().unwrap()]);
    no_panic(&o, flat);
    let err = String::from_utf8_lossy(&o.stderr);
    ensure(
        !o.status.success() && with_reason(&err),
        format!("{flat}: import is not refused with the setting and the reason: {err}"),
    );
    ensure(
        toml_files(&presets) == before,
        format!(
            "{flat}: import made a preset: {:?} before, {:?} after",
            before,
            toml_files(&presets)
        ),
    );

    // Deleted by name, it is moved aside and named instead of deleted
    // unread, and no preset of that name was there.
    let clear_damaged = || {
        for d in fs::read_dir(&presets).unwrap().flatten() {
            if d.file_name().to_string_lossy().contains(".damaged-") {
                fs::remove_file(d.path()).unwrap();
            }
        }
    };
    clear_damaged();
    fs::write(&file, &text).unwrap();
    let o = sam(&e, &["preset", "delete", "Flat"]);
    no_panic(&o, flat);
    let err = String::from_utf8_lossy(&o.stderr);
    ensure(
        !o.status.success()
            && err.contains("no user preset named 'Flat'")
            && err.contains(&file.display().to_string())
            && with_reason(&err),
        format!("{flat}: delete: not named with the setting and the reason: {err}"),
    );
    let kept = |presets: &Path| {
        fs::read_dir(presets)
            .unwrap()
            .flatten()
            .filter(|d| d.file_name().to_string_lossy().contains(".damaged-"))
            .any(|d| fs::read_to_string(d.path()).ok().as_deref() == Some(text.as_str()))
    };
    ensure(
        !file.exists() && kept(&presets),
        format!("{flat}: delete: no .damaged- copy keeps the flat preset"),
    );

    // A preset saved under the same name moves it aside and names it
    // first, instead of writing over it without a word.
    fs::write(&file, &text).unwrap();
    clear_damaged();
    let o = sam(&e, &["preset", "save", "appimage-demo-1234", "Flat"]);
    no_panic(&o, flat);
    let err = String::from_utf8_lossy(&o.stderr);
    ensure(o.status.success(), format!("{flat}: save: {err}"));
    ensure(
        err.contains(&file.display().to_string())
            && err.contains("could not be read")
            && with_reason(&err),
        format!("{flat}: save: the preset it moved aside is not named with the setting and the reason: {err}"),
    );
    ensure(
        kept(&presets),
        format!("{flat}: save: no .damaged- copy keeps the flat preset"),
    );
    ensure(
        sam_storage::read_preset_file(&file).is_ok_and(|p| p.name == "Flat"),
        format!("{flat}: save: the saved preset is not in its file"),
    );
    failed
}

/// Saving a preset writes into its file only when the file is missing,
/// holds the same preset, or holds text SAM cannot parse as a preset, which
/// is moved aside first. Every other file there is left as it is, and
/// nothing is saved: a preset of a newer SAM, also one whose `[preset]`
/// table holds a value this SAM cannot read, and a flat one or one whose
/// text is not UTF-8 in a presets folder where it cannot be moved aside.
/// SAM names the file and says that nothing was saved. Deleting the preset
/// of that name leaves each of these files as it is too, names it and says
/// that nothing was deleted, and moves nothing aside. Each case is checked
/// to its end.
#[test]
fn saving_a_preset_never_writes_over_a_file_sam_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let newer =
        NEWER_PRESETS.map(|text| ("Later", "later.toml", text.as_bytes(), "newer SAM", false));
    let cases: [(&str, &str, &[u8], &str, bool); 3] = [
        (
            "Work",
            "work.toml",
            b"[preset]\nformat = 99\nname = \"Work\"\nsomething_new = true\n\n\
              [permissions.network]\nmode = \"none\"\n",
            "newer SAM",
            false,
        ),
        (
            "My Browser",
            "my-browser.toml",
            // "café" in Latin-1: the byte 0xE9 is no UTF-8.
            b"[preset]\nformat = 1\nname = \"My Browser\"\ndescription = \"caf\xe9\"\n\n\
              [permissions.network]\nmode = \"none\"\n",
            "UTF-8",
            true,
        ),
        (
            "Flat",
            "flat.toml",
            b"[preset]\nformat = 1\nname = \"Flat\"\n\n[permissions]\nnetwork = \"full\"\n",
            "could not be moved aside",
            true,
        ),
    ];
    let mut failed = Vec::new();
    for (name, file_name, bytes, reason, read_only) in cases.into_iter().chain(newer) {
        let e = env();
        let paths = sam_core::Paths::rooted(e.config.parent().unwrap());
        let mut app = sam_core::AppEntry {
            id: "appimage-demo-1234".into(),
            name: "Demo".into(),
            ..Default::default()
        };
        sam_storage::Registry::new(&paths).save(&mut app).unwrap();
        let presets = e.config.join("presets");
        let file = presets.join(file_name);
        fs::write(&file, bytes).unwrap();
        let before = toml_files(&presets);
        for (step, args, nothing) in [
            (
                "save",
                vec!["preset", "save", "appimage-demo-1234", name],
                "nothing was saved",
            ),
            (
                "delete",
                vec!["preset", "delete", name],
                "nothing was deleted",
            ),
        ] {
            let locked = read_only && {
                fs::set_permissions(&presets, fs::Permissions::from_mode(0o555)).unwrap();
                fs::File::create(presets.join("probe")).is_err()
            };
            let o = sam(&e, &args);
            fs::set_permissions(&presets, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                locked, read_only,
                "a read-only folder must lock: run as a normal user"
            );
            no_panic(&o, name);
            let err = String::from_utf8_lossy(&o.stderr);
            if o.status.success() {
                failed.push(format!("{name}: {step}: done: {err}"));
            }
            // In a folder where it cannot be moved aside, the message says
            // so.
            let unmoved = !read_only || err.contains("could not be moved aside");
            if !(err.contains(&file.display().to_string())
                && err.contains(reason)
                && unmoved
                && err.contains(nothing))
            {
                failed.push(format!(
                    "{name}: {step}: the file, the reason ({reason}) and that {nothing} are not named: {err}"
                ));
            }
            if fs::read(&file).ok().as_deref() != Some(bytes) {
                failed.push(format!("{name}: {step}: the file did not stay as it was"));
            }
            if toml_files(&presets) != before || damaged_in(&presets) != 0 {
                failed.push(format!(
                    "{name}: {step}: the presets folder changed: {:?} before, {:?} after, {} moved aside",
                    before,
                    toml_files(&presets),
                    damaged_in(&presets)
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A preset as SAM 0.1.0 saved it: no format number, `[preset]` and a table
/// for each group of `[permissions]`, the host list of its network mode
/// `filtered`, and its raw Bubblewrap arguments under their old name
/// `extra_backend_args`, which `advanced` here holds.
fn preset_of_sam_0_1_0(name: &str, network: &str, advanced: &str) -> String {
    format!(
        "[preset]\nname = \"{name}\"\ndescription = \"\"\nrisk = \"low\"\n\
         created_at = 1762300000\nmodified_at = 1762300000\ncompatibility_notes = \"\"\n\n\
         [permissions.network]\nmode = \"{network}\"\nallowed_hosts = []\nhost_ports = []\n\
         app_ports = []\n\n[permissions.display]\nwayland = true\nx11 = false\n\n\
         [permissions.advanced]\nhost_runtime = \"minimal\"\npersistent_home = true\n\
         seccomp_strict = false\nseccomp_baseline = true\nallow_userns = false\n\
         host_themes = true\nwritable_appdir = false\n{advanced}"
    )
}

/// A preset SAM 0.1.0 saved is still read with what it holds: its raw
/// Bubblewrap arguments under their old name `extra_backend_args` stay
/// (`--unshare-net` keeps the app off the network), an empty list stays
/// empty, and where both names hold a list both lists stay, the old one
/// first; its network mode `filtered`, which SAM 0.1.0 enforced as no
/// network, is read as no network. Each such preset is listed and stays in
/// place, never moved aside. Each case is checked to its end.
#[test]
fn a_preset_saved_by_sam_0_1_0_keeps_its_raw_arguments_and_reads_filtered_as_no_network() {
    use serde_json::json;
    let e = env();
    let presets = e.config.join("presets");
    let cases = [
        (
            "Old raw",
            "full",
            "extra_backend_args = [\"--unshare-net\"]\n",
            "full",
            json!(["--unshare-net"]),
        ),
        (
            "Old filtered",
            "filtered",
            "extra_backend_args = []\n",
            "none",
            json!([]),
        ),
        (
            "Old empty",
            "full",
            "extra_backend_args = []\n",
            "full",
            json!([]),
        ),
        (
            "Old both",
            "full",
            "extra_backend_args = [\"--unshare-net\"]\nextra_bwrap_args = [\"--unshare-ipc\"]\n",
            "full",
            json!(["--unshare-net", "--unshare-ipc"]),
        ),
    ];
    let mut files = Vec::new();
    for (name, network, advanced, _, _) in &cases {
        let file = presets.join(format!("{}.toml", name.to_lowercase().replace(' ', "-")));
        let text = preset_of_sam_0_1_0(name, network, advanced);
        fs::write(&file, &text).unwrap();
        files.push((file, text));
    }

    let o = sam(&e, &["--json", "preset", "list"]);
    no_panic(&o, "preset list");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let listed = v["data"].as_array().cloned().unwrap_or_default();
    let mut failed = Vec::new();
    for ((name, _, _, mode, args), (file, text)) in cases.iter().zip(&files) {
        let Some(p) = listed.iter().find(|p| p["name"] == *name) else {
            failed.push(format!("{name}: not listed: {err}"));
            continue;
        };
        if p["permissions"]["network"]["mode"] != *mode {
            failed.push(format!(
                "{name}: network {}, not {mode}",
                p["permissions"]["network"]["mode"]
            ));
        }
        // An empty list may be left out of the JSON.
        let got = match &p["permissions"]["advanced"]["extra_bwrap_args"] {
            serde_json::Value::Null => json!([]),
            got => got.clone(),
        };
        if got != *args {
            failed.push(format!("{name}: raw arguments {got}, not {args}"));
        }
        if fs::read_to_string(file).ok().as_deref() != Some(text.as_str()) {
            failed.push(format!("{name}: the file did not stay as it was"));
        }
    }
    if damaged_in(&presets) != 0 {
        failed.push(format!("a preset was moved aside: {err}"));
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// `sam-jail` with `input` on its standard input.
fn sam_with_input(e: &Env, args: &[&str], input: &str) -> Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_sam-jail"))
        .args(args)
        .env("SAM_CONFIG_DIR", &e.config)
        .env("SAM_DATA_DIR", &e.data)
        .env("SAM_APPLICATIONS_DIR", &e.apps)
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// A permission set or a preset handed to `sam-jail` as JSON, as a script
/// written for SAM 0.1.0 sends it, is read like a preset SAM 0.1.0 saved:
/// raw Bubblewrap arguments under their old name `extra_backend_args` stay
/// (where both names hold a list, both lists stay, the old one first), and
/// the network mode `filtered` is read as no network. Checked for
/// `profile set`, `profile change`, `group restore`, `preset put` and
/// `evaluate`, and for a group's value given to `set` and `group set`
/// (also `filtered` given as `network.mode`); each case to its end.
/// `group set` answers with the value it stored, `none`, in its text and
/// in its JSON. The key SAM 0.1.0 named the raw arguments by,
/// `advanced.extra_backend_args`, is refused by `set` and `get` with the
/// key's new name, and nothing is saved.
#[test]
fn json_input_written_for_sam_0_1_0_keeps_its_raw_arguments_and_reads_filtered_as_no_network() {
    use serde_json::json;
    let id = "appimage-demo-1234";
    let mut failed = Vec::new();
    let old_args = r#"{"extra_backend_args": ["--unshare-net"]}"#;
    let filtered = r#"{"mode": "filtered"}"#;
    // (command, input, the app's network mode before it, network mode and
    // raw arguments expected after it)
    let cases = [
        (
            vec!["profile", "set", id, "--yes"],
            json!({"network": {"mode": "full"},
                   "advanced": {"extra_backend_args": ["--unshare-net"],
                                "extra_bwrap_args": ["--unshare-ipc"]}}),
            "none",
            "full",
            json!(["--unshare-net", "--unshare-ipc"]),
        ),
        (
            vec!["profile", "set", id, "--yes"],
            json!({"network": {"mode": "filtered"}}),
            "none",
            "none",
            json!([]),
        ),
        (
            vec!["profile", "change", id, "--yes"],
            json!({"from": {},
                   "to": {"advanced": {"extra_backend_args": ["--unshare-net"]}}}),
            "none",
            "none",
            json!(["--unshare-net"]),
        ),
        (
            vec!["group", "restore", "--yes"],
            json!({id: {"from": {},
                        "to": {"advanced": {"extra_backend_args": ["--unshare-net"]}}}}),
            "none",
            "none",
            json!(["--unshare-net"]),
        ),
        (
            vec!["preset", "put"],
            json!({"name": "Old JSON",
                   "permissions": {"network": {"mode": "filtered"},
                                   "advanced": {"extra_backend_args": ["--unshare-net"]}}}),
            "none",
            "none",
            json!(["--unshare-net"]),
        ),
        // A group's value, on the command line: no standard input.
        (
            vec!["set", id, "advanced", old_args, "--yes"],
            json!(null),
            "none",
            "none",
            json!(["--unshare-net"]),
        ),
        (
            vec!["set", id, "network", filtered, "--yes"],
            json!(null),
            "full",
            "none",
            json!([]),
        ),
        (
            vec!["group", "set", "advanced", old_args, id, "--yes"],
            json!(null),
            "none",
            "none",
            json!(["--unshare-net"]),
        ),
        (
            vec!["group", "set", "network", filtered, id, "--yes"],
            json!(null),
            "full",
            "none",
            json!([]),
        ),
        (
            vec!["set", id, "network.mode", "filtered", "--yes"],
            json!(null),
            "full",
            "none",
            json!([]),
        ),
        (
            vec!["group", "set", "network.mode", "filtered", id, "--yes"],
            json!(null),
            "full",
            "none",
            json!([]),
        ),
    ];
    let app_with_network = |e: &Env, mode: &str| {
        let paths = sam_core::Paths::rooted(e.config.parent().unwrap());
        let mut app = sam_core::AppEntry {
            id: id.into(),
            name: "Demo".into(),
            ..Default::default()
        };
        if mode == "full" {
            app.profile.permissions.network.mode = sam_core::NetworkMode::Full;
        }
        sam_storage::Registry::new(&paths).save(&mut app).unwrap();
        paths.app_file(id)
    };
    for (args, input, start, mode, raw) in cases {
        let e = env();
        app_with_network(&e, start);
        let (what, input) = match input {
            serde_json::Value::Null => (args.join(" "), String::new()),
            input => (
                format!("{} with {input}", args.join(" ")),
                input.to_string(),
            ),
        };
        let o = sam_with_input(&e, &args, &input);
        no_panic(&o, &what);
        if !o.status.success() {
            failed.push(format!(
                "{what}: refused: {}",
                String::from_utf8_lossy(&o.stderr)
            ));
            continue;
        }
        // What SAM saved: the app's settings, or the preset.
        let saved = if args[0] == "preset" {
            let o = sam(&e, &["--json", "preset", "show", "Old JSON"]);
            let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
            v["data"]["permissions"].clone()
        } else {
            let o = sam(&e, &["--json", "profile", "get", id]);
            let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
            v["data"]["permissions"].clone()
        };
        if saved["network"]["mode"] != mode {
            failed.push(format!(
                "{what}: network {}, not {mode}",
                saved["network"]["mode"]
            ));
        }
        // An empty list may be left out of the JSON.
        let got = match &saved["advanced"]["extra_bwrap_args"] {
            serde_json::Value::Null => json!([]),
            got => got.clone(),
        };
        if got != raw {
            failed.push(format!("{what}: raw arguments {got}, not {raw}"));
        }
    }

    // `evaluate` reads the set and changes nothing: a network `filtered`
    // is judged as no network.
    let e = env();
    let o = sam_with_input(
        &e,
        &["--json", "evaluate"],
        &json!({"network": {"mode": "filtered"}}).to_string(),
    );
    no_panic(&o, "evaluate");
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
    let items = v["data"]["risk"]["items"].as_array().cloned();
    if !o.status.success() || items.is_none() {
        // With `--json`, the error is on standard output.
        failed.push(format!(
            "evaluate with a network filtered: refused: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ));
    } else if items
        .unwrap_or_default()
        .iter()
        .any(|i| i["key"] == "network.mode")
    {
        failed.push(format!(
            "evaluate with a network filtered: judged with a network: {v}"
        ));
    }

    // The key SAM 0.1.0 named the raw arguments by is refused with its new
    // name, and the app's settings stay as they were.
    let e = env();
    let record = app_with_network(&e, "none");
    let saved = fs::read(&record).unwrap();
    let o = sam(
        &e,
        &[
            "set",
            id,
            "advanced.extra_backend_args",
            r#"["--unshare-net"]"#,
            "--yes",
        ],
    );
    no_panic(&o, "set advanced.extra_backend_args");
    let err = String::from_utf8_lossy(&o.stderr);
    if o.status.success() || !err.contains("'advanced.extra_bwrap_args'") {
        failed.push(format!(
            "set advanced.extra_backend_args: not refused with the key's new name: {}: {err}",
            o.status
        ));
    }
    if fs::read(&record).unwrap() != saved {
        failed.push("set advanced.extra_backend_args: the app's settings changed".into());
    }
    let o = sam(&e, &["get", id, "advanced.extra_backend_args"]);
    no_panic(&o, "get advanced.extra_backend_args");
    let err = String::from_utf8_lossy(&o.stderr);
    if o.status.success() || !err.contains("'advanced.extra_bwrap_args'") {
        failed.push(format!(
            "get advanced.extra_backend_args: not answered with the key's new name: {}: {err}",
            o.status
        ));
    }

    // `group set` names the value it stored, as `set` does: `filtered`
    // is stored as `none`.
    for json in [false, true] {
        let e = env();
        app_with_network(&e, "full");
        let mut args = vec!["group", "set", "network.mode", "filtered", id, "--yes"];
        if json {
            args.insert(0, "--json");
        }
        let o = sam(&e, &args);
        no_panic(&o, "group set network.mode filtered");
        let out = String::from_utf8_lossy(&o.stdout);
        let named = if json {
            let last = out.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("");
            let v: serde_json::Value = serde_json::from_str(last).unwrap_or_default();
            v["data"]["value"] == "none"
        } else {
            out.contains("to none for 1 app") && !out.contains("filtered")
        };
        if !o.status.success() || !named {
            failed.push(format!(
                "{}: does not name the stored value none: {out}",
                args.join(" ")
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Damaged files are moved aside and reported, and SAM carries on. An app
/// record of the current format whose network says "filtered", a word only
/// SAM 0.1.0 wrote, counts as damaged too, and so does a preset whose text
/// is not UTF-8.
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
        if record == filtered {
            assert!(
                err.contains("unknown variant `filtered`"),
                "{record}: the reason does not name `filtered`: {err}"
            );
        }
    }
    // A preset whose text is not UTF-8 is damaged too: TOML is UTF-8, and
    // no SAM writes anything else. `preset list`, `save` and `delete` each
    // move it aside and name it, and `doctor` lists it.
    let latin1: &[u8] = b"[preset]\nformat = 1\nname = \"My Browser\"\n\
        description = \"caf\xe9\"\n\n[permissions.network]\nmode = \"none\"\n";
    let mut failed = Vec::new();
    for (args, done) in [
        (vec!["preset", "list"], true),
        (
            vec!["preset", "save", "appimage-demo-1234", "My Browser"],
            true,
        ),
        (vec!["preset", "delete", "My Browser"], false),
    ] {
        let what = args.join(" ");
        let e = env();
        let paths = sam_core::Paths::rooted(e.config.parent().unwrap());
        let mut app = sam_core::AppEntry {
            id: "appimage-demo-1234".into(),
            name: "Demo".into(),
            ..Default::default()
        };
        sam_storage::Registry::new(&paths).save(&mut app).unwrap();
        let presets = e.config.join("presets");
        let file = presets.join("my-browser.toml");
        fs::write(&file, latin1).unwrap();
        let o = sam(&e, &args);
        no_panic(&o, &what);
        let err = String::from_utf8_lossy(&o.stderr);
        if o.status.success() != done {
            failed.push(format!("{what}: {}: {err}", o.status));
        }
        if !(err.contains(&file.display().to_string())
            && err.contains("UTF-8")
            && err.contains("it was moved to"))
        {
            failed.push(format!("{what}: not named as moved aside: {err}"));
        }
        let kept = fs::read_dir(&presets)
            .unwrap()
            .flatten()
            .filter(|d| d.file_name().to_string_lossy().contains(".damaged-"))
            .any(|d| fs::read(d.path()).ok().as_deref() == Some(latin1));
        if !kept || fs::read(&file).ok().as_deref() == Some(latin1) {
            failed.push(format!("{what}: not moved aside"));
        }
        let o = sam(&e, &["doctor"]);
        let out = String::from_utf8_lossy(&o.stdout);
        if !out.contains("my-browser.toml.damaged-") {
            failed.push(format!("{what}: doctor does not list it: {out}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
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
