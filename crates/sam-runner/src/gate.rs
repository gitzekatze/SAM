//! SAM's one gate for changes that wait for a yes. A change rated Think
//! twice or Dangerous, one that turns on compatibility mode, one suggested
//! by what the app printed, and one that turns off a protection for every
//! app is made only after the person said yes; every front end hands its
//! change in here, and the window confirms for the command line exactly
//! when it asked: by [`sam_core::risk::waits_for_yes`] for settings,
//! compatibility mode, hints and repair steps, and by
//! `Config::protections_turned_off` for the protections of every app.
//!
//! The refusals keep their own codes, part of the JSON interface:
//! `change-needs-yes`, `compat-needs-yes`, `config-needs-yes`,
//! `repair-needs-yes`, `hint-needs-yes` and `step-needs-yes`.
//!
//! Two refusals no yes lifts ([`refuse_tmp_grants`], owner decision 10 of
//! 2026-11-23): a new grant of `/tmp` or of a known socket folder in it,
//! code `tmp-grant-refused`, and a new extra folder written relative, code
//! `relative-grant-refused`.

use anyhow::Result;
use sam_core::error::CodedError;
use sam_core::i18n::{tr, trf};
use sam_core::permissions::{turns_on_your_files, PermissionSet};
use sam_core::risk::{new_risks, waits_for_yes, RiskItem, RiskLevel};
use sam_core::{AppEntry, Config, FixAction, Paths, Suggestion};

use crate::repair::{apply_step, effect, first_run_hints, ladder, level_added};

/// A change, as a front end hands it to [`confirm`].
pub enum Change<'a> {
    /// One app's settings, before and after (`set`, `profile set`,
    /// `profile change`).
    Settings {
        before: &'a PermissionSet,
        after: &'a PermissionSet,
    },
    /// Several apps' settings at once, each before and after (`group set`,
    /// `group restore`): one question, each item named once.
    Group(&'a [(PermissionSet, PermissionSet)]),
    /// Compatibility mode of an app turned on (`true`) or off.
    Compat { on: bool },
    /// SAM's configuration for every app, before and after.
    Config { old: &'a Config, new: &'a Config },
    /// A hint, finding or repair step as it was found, before the app's
    /// record is looked at: whether it comes from what the app printed.
    Found(&'a Suggestion),
    /// A hint, finding or repair step applied to the app's record `e`:
    /// judged on that record, so a page drawn before a change cannot apply
    /// it with an older, lower label.
    Apply {
        e: &'a AppEntry,
        cfg: &'a Config,
        paths: &'a Paths,
        sug: &'a Suggestion,
    },
}

/// Lets `change` through when the person confirmed it (`confirmed`) or it
/// does not wait for a yes; refuses it otherwise with its coded refusal,
/// which names what it adds or turns off and the two ways to say yes.
pub fn confirm(change: &Change<'_>, confirmed: bool) -> Result<()> {
    // Before the yes: no yes lifts this refusal.
    match *change {
        Change::Settings { before, after } => refuse_tmp_grants(None, before, after)?,
        Change::Group(pairs) => {
            for (before, after) in pairs {
                refuse_tmp_grants(None, before, after)?;
            }
        }
        _ => {}
    }
    if confirmed {
        return Ok(());
    }
    match *change {
        Change::Settings { before, after } => settings(
            &new_risks(before, after),
            turns_on_your_files(&before.filesystem, &after.filesystem),
        ),
        Change::Group(pairs) => {
            let mut added: Vec<RiskItem> = Vec::new();
            for (before, after) in pairs {
                for i in new_risks(before, after) {
                    if !added.iter().any(|x| x.title == i.title) {
                        added.push(i);
                    }
                }
            }
            let places = pairs
                .iter()
                .any(|(b, a)| turns_on_your_files(&b.filesystem, &a.filesystem));
            settings(&added, places)
        }
        Change::Compat { on } => compat(on),
        Change::Config { old, new } => config(&old.protections_turned_off(new)),
        Change::Found(sug) => app_output(sug),
        Change::Apply { e, cfg, paths, sug } => {
            app_output(sug)?;
            confirm_hint(e, sug, false)?;
            confirm_step(e, cfg, paths, sug, false)
        }
    }
}

/// Refuses a change of the settings `before` to `after` that gives an app
/// a new grant of `/tmp` or of a known socket folder in it (tmux, SSH, the X server …) ([`sam_core::places::new_tmp_grants`]), with the code
/// `tmp-grant-refused`; no yes lifts it. Connecting to a terminal session,
/// an SSH connection or the X server there needs no write access, and runs
/// commands outside the sandbox (owner decision 10 of 2026-11-23). With
/// the app `app`, the refusal names the folder of its own SAM offers
/// instead and the command that grants it. An older grant may stay.
///
/// A new extra folder written relative
/// ([`sam_core::places::new_relative_grants`]) is refused first, with the
/// code `relative-grant-refused`: it names a different place at each
/// start, so `../../../../tmp` reaches `/tmp` from any folder.
pub fn refuse_tmp_grants(
    app: Option<&AppEntry>,
    before: &PermissionSet,
    after: &PermissionSet,
) -> Result<()> {
    let home = sam_core::util::home_dir();
    if let Some(path) = sam_core::places::new_relative_grants(before, after, &home)
        .into_iter()
        .next()
    {
        let path = sam_core::util::display_safe(&path, 200);
        let text = match app {
            Some(e) => trf(
                "SAM does not give {app} {path}: a folder written without a leading / or ~ names a different place at each start. Nothing was changed. Write the folder's full path instead.",
                &[
                    ("app", &sam_core::util::display_safe(e.display_name(), 80)),
                    ("path", &path),
                ],
            ),
            None => trf(
                "SAM does not give an app {path}: a folder written without a leading / or ~ names a different place at each start. Nothing was changed. Write the folder's full path instead.",
                &[("path", &path)],
            ),
        };
        return Err(CodedError::new("relative-grant-refused", text).into());
    }
    let Some(path) = sam_core::places::new_tmp_grants(before, after, &home)
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    let f = &after.filesystem;
    // The list the new grant is in (writable ones are named first).
    let (key, list) = if f.custom_write.contains(&path) {
        ("filesystem.custom_write", &f.custom_write)
    } else {
        ("filesystem.custom_read", &f.custom_read)
    };
    let path = sam_core::util::display_safe(&path, 200);
    let text = match app {
        Some(e) => {
            let folder = sam_core::places::own_tmp_folder(&e.id)
                .to_string_lossy()
                .into_owned();
            let value = sam_core::places::with_own_tmp_folder(list, &folder, &home);
            let value = if value.iter().any(|p| p.contains(',')) {
                serde_json::to_string(&value)?
            } else {
                value.join(", ")
            };
            // A writable folder is rated Think twice, so its command asks
            // for the yes.
            let yes = if key == "filesystem.custom_write" {
                " --yes"
            } else {
                ""
            };
            let command = format!(
                "sam-jail set {} {key} {}{yes}",
                e.id,
                sam_core::util::shell_quote(&value)
            );
            trf(
                "SAM does not give {app} {path}: programs outside the sandbox listen there, such as terminal sessions, SSH connections and the X server, and the app could use them to run commands outside its sandbox, even with read-only access. Nothing was changed. Give the app a folder of its own instead, {folder}: {command}. SAM makes that folder at each start, for you only.",
                &[
                    ("app", &sam_core::util::display_safe(e.display_name(), 80)),
                    ("path", &path),
                    ("folder", &folder),
                    ("command", &sam_core::util::display_safe(&command, 400)),
                ],
            )
        }
        None => trf(
            "SAM does not give an app {path}: programs outside the sandbox listen there, such as terminal sessions, SSH connections and the X server, and the app could use them to run commands outside its sandbox, even with read-only access. Nothing was changed. Give each app a folder of its own in /tmp instead; SAM offers one on the app's page.",
            &[("path", &path)],
        ),
    };
    Err(CodedError::new("tmp-grant-refused", text).into())
}

/// A change that adds something rated Think twice or Dangerous (`added`,
/// from [`new_risks`]) is made only with `--yes`, as the window asks
/// before it (audit D-M9, G-F2, G-F11: `set` applied raw Bubblewrap
/// arguments silently). `places`: the change turns "your files" on or
/// raises it ([`turns_on_your_files`]), so the refusal names the places
/// outside the home it shows.
fn settings(added: &[RiskItem], places: bool) -> Result<()> {
    if added.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = added
        .iter()
        .map(|i| format!("{} ({})", i.title, i.level.words()))
        .collect();
    let mut text = trf(
        "This change adds {items}. Look at it, then repeat it with --yes, or make it in SAM's window, which asks.",
        &[("items", &list.join(", "))],
    );
    // "Your files" turned on or raised: the refusal says, as every question
    // before it does, that it also shows places outside the home (owner
    // decision D1 of 2026-12-03).
    if places {
        text.push(' ');
        text.push_str(&sam_core::permissions::your_files_outside_home_note());
    }
    Err(CodedError::new("change-needs-yes", text).into())
}

/// Compatibility mode is turned on only with `--yes`: the whole session bus
/// in it is a way out (audit D-H5), as the window says before it asks.
fn compat(on: bool) -> Result<()> {
    if !waits_for_yes(RiskLevel::Low, on, false) {
        return Ok(());
    }
    Err(CodedError::new(
        "compat-needs-yes",
        tr("Compatibility mode gives the app the network, all of /usr, X11, the GPU, sound and the whole session bus. Through the whole session bus it can ask desktop services to run programs outside its sandbox, so this is a way out. Turn it on only for apps you trust: add --yes."),
    )
    .into())
}

/// A change that turns off a protection for every app (`off`: Landlock,
/// the syscall filter) is saved only with `--yes`, as the window asks
/// before it (audit G-F11): one pasted line or a script turned it off
/// unasked.
fn config(off: &[&str]) -> Result<()> {
    if off.is_empty() {
        return Ok(());
    }
    let exposed: Vec<String> = off
        .iter()
        .map(|key| match *key {
            "security.experimental_landlock" => tr("Landlock: apps lose its write protection and the block on abstract sockets outside the sandbox (such as XWayland's), so they can reach more of this computer than their settings say."),
            "security.baseline_seccomp" => tr("The syscall filter: apps can use kernel interfaces no desktop app needs (modules, BPF, perf, keyrings, io_uring, terminal injection), which attacks on the kernel use."),
            other => other.to_string(),
        })
        .collect();
    Err(CodedError::new(
        "config-needs-yes",
        trf(
            "This change turns off a protection for every sandboxed app. {protections} Nothing was saved. Look at it, then repeat it with --yes, or make it in SAM's window, which asks.",
            &[("protections", &exposed.join(" "))],
        ),
    )
    .into())
}

/// A hint or repair step suggested by what the app printed is applied
/// only with `--yes`: the app controls that text, and could ask for the
/// keyring or a service this way (audit U-M2; the window asks, and so must
/// the command line).
fn app_output(sug: &Suggestion) -> Result<()> {
    if !waits_for_yes(RiskLevel::Low, false, sug.from_app_output) {
        return Ok(());
    }
    Err(CodedError::new(
        "repair-needs-yes",
        trf(
            "\"{title}\" comes from what the app printed, which the app controls: {explanation} Look at it, then apply it with --yes, or in SAM's window.",
            &[("title", &sug.title), ("explanation", &sug.explanation)],
        ),
    )
    .into())
}

/// Applying a first-run hint rated Think twice or Dangerous, or one that
/// turns on compatibility mode, waits for a yes (`confirmed`): `hints
/// --apply` and `repair --apply` alike, however the hint was found, and
/// judged on the settings `e` it is applied to. Refused with
/// `hint-needs-yes`, naming the hint, what it turns on and what it adds
/// (owner decision 13 of 2026-11-23). Other repair steps are judged by
/// [`confirm_step`].
pub(crate) fn confirm_hint(e: &AppEntry, sug: &Suggestion, confirmed: bool) -> Result<()> {
    if confirmed {
        return Ok(());
    }
    let Some(hint) = first_run_hints(e).into_iter().find(|h| h.id == sug.id) else {
        return Ok(());
    };
    let compat = matches!(hint.action, FixAction::Compat);
    judge(e, sug, hint.risk, compat, "hint-needs-yes")
}

/// Applying any other repair step rated Think twice or Dangerous, or one
/// that turns on compatibility mode, waits for a yes (`confirmed`) as
/// well: a step of the ladder, also one reached with `repair --next`, and
/// a finding of the last start (owner decision A of 2026-11-25: `repair
/// --apply seccomp-baseline` turned off the syscall filter unasked).
/// Judged like a hint, by its label in the ladder SAM offers now, so a
/// lower label handed in for a step SAM lists cannot skip the yes (the
/// command line and the window hand in SAM's own copy, found by id).
/// Refused with `step-needs-yes`. First-run hints are left to
/// [`confirm_hint`].
pub(crate) fn confirm_step(
    e: &AppEntry,
    cfg: &Config,
    paths: &Paths,
    sug: &Suggestion,
    confirmed: bool,
) -> Result<()> {
    if confirmed || first_run_hints(e).iter().any(|h| h.id == sug.id) {
        return Ok(());
    }
    let listed = ladder(e, cfg, paths)
        .into_iter()
        .find(|s| s.id == sug.id)
        .map_or(RiskLevel::Low, |s| s.risk);
    judge(e, sug, listed, false, "step-needs-yes")
}

/// The one judgement of a hint or repair step: the highest of the label
/// SAM gives it now (`listed`), the label handed in and what applying it
/// to `e` adds; compatibility mode asks whatever that level, also where it
/// adds nothing rated Think twice to settings that are wide already.
fn judge(
    e: &AppEntry,
    sug: &Suggestion,
    listed: RiskLevel,
    listed_compat: bool,
    code: &'static str,
) -> Result<()> {
    let level = listed.max(sug.risk).max(level_added(e, sug));
    let compat = listed_compat || matches!(sug.action, FixAction::Compat);
    if !waits_for_yes(level, compat, false) {
        return Ok(());
    }
    Err(needs_yes(e, sug, level, code))
}

/// The refusal for a hint or repair step that waits for a yes: names it,
/// its level, what it turns on or off and what it adds, and the two ways
/// to say yes.
fn needs_yes(
    e: &AppEntry,
    sug: &Suggestion,
    level: RiskLevel,
    code: &'static str,
) -> anyhow::Error {
    let mut after = e.clone();
    let added = match apply_step(&mut after, sug, &mut Default::default()) {
        Ok(()) => new_risks(&e.profile.permissions, &after.profile.permissions),
        Err(_) => Vec::new(),
    };
    let level_words = level.words();
    let effect = effect(sug, &e.profile.permissions);
    let text = if added.is_empty() {
        trf(
            "SAM applies \"{title}\" ({level}) only after a yes. {effect} Look at it, then apply it with --yes, or in SAM's window, which asks.",
            &[("title", &sug.title), ("level", &level_words), ("effect", &effect)],
        )
    } else {
        let items: Vec<String> = added
            .iter()
            .map(|i| format!("{} ({})", i.title, i.level.words()))
            .collect();
        trf(
            "SAM applies \"{title}\" ({level}) only after a yes. {effect} It adds {items}. Look at it, then apply it with --yes, or in SAM's window, which asks.",
            &[
                ("title", &sug.title),
                ("level", &level_words),
                ("effect", &effect),
                ("items", &items.join(", ")),
            ],
        )
    };
    CodedError::new(code, text).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::error::code_of;

    fn code(r: Result<()>) -> Option<&'static str> {
        r.err().and_then(|e| code_of(&e))
    }

    /// A new grant of /tmp or of a known socket folder in it is refused
    /// with its own code also after a yes, for one app and for several; an
    /// older grant may stay. With the app, the refusal names its own folder
    /// and the command that grants it, with --yes for a writable one. A new
    /// folder written relative is refused with a code of its own (owner
    /// decision 10 of 2026-11-23).
    #[test]
    fn the_gate_refuses_a_new_tmp_grant_even_after_a_yes() {
        let before = PermissionSet::strict_gui();
        let mut tmp = before.clone();
        tmp.filesystem.custom_read = vec!["/a".into(), "/tmp/".into()];
        let mut x11 = before.clone();
        x11.filesystem.custom_write = vec!["/tmp/.X11-unix".into()];
        for yes in [false, true] {
            let settings = Change::Settings {
                before: &before,
                after: &tmp,
            };
            assert_eq!(code(confirm(&settings, yes)), Some("tmp-grant-refused"));
            let pairs = [
                (before.clone(), before.clone()),
                (before.clone(), x11.clone()),
            ];
            assert_eq!(
                code(confirm(&Change::Group(&pairs), yes)),
                Some("tmp-grant-refused")
            );
        }
        // An older grant stays through another change.
        let mut kept = tmp.clone();
        kept.devices.gpu = true;
        let older = Change::Settings {
            before: &tmp,
            after: &kept,
        };
        assert!(confirm(&older, true).is_ok());
        let e = AppEntry {
            id: "appimage-grants-1a2b".into(),
            name: "Grants".into(),
            ..Default::default()
        };
        let err = refuse_tmp_grants(Some(&e), &before, &tmp).unwrap_err();
        assert_eq!(code_of(&err), Some("tmp-grant-refused"));
        let text = err.to_string();
        assert!(
            text.contains(
                "sam-jail set appimage-grants-1a2b filesystem.custom_read '/a, /tmp/sam-appimage-grants-1a2b'"
            ),
            "{text}"
        );
        assert!(text.contains("Grants /tmp/"), "{text}");
        // A writable folder of its own asks for the yes.
        let text = refuse_tmp_grants(Some(&e), &before, &x11)
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("filesystem.custom_write /tmp/sam-appimage-grants-1a2b --yes"),
            "{text}"
        );
        // A new folder written relative is refused by its own code, also
        // after a yes; an older one stays.
        let mut rel = before.clone();
        rel.filesystem.custom_read = vec!["../../../../tmp".into()];
        for yes in [false, true] {
            let settings = Change::Settings {
                before: &before,
                after: &rel,
            };
            assert_eq!(
                code(confirm(&settings, yes)),
                Some("relative-grant-refused")
            );
        }
        assert!(refuse_tmp_grants(Some(&e), &rel, &rel).is_ok());
    }

    /// One gate for every change: a change of settings that adds Think
    /// twice or Dangerous, also for several apps at once (each item named
    /// once), compatibility mode turned on, a protection turned off for
    /// every app and a step from what the app printed are each refused
    /// with their own code until the person says yes; a Some access
    /// change, turning compatibility mode off and turning a protection on
    /// go through unasked.
    #[test]
    fn one_gate_refuses_each_change_that_waits_with_its_own_code() {
        let before = PermissionSet::strict_gui();
        let mut x11 = before.clone();
        x11.display.x11 = true;
        let mut gpu = before.clone();
        gpu.devices.gpu = true;
        let settings = Change::Settings {
            before: &before,
            after: &x11,
        };
        assert_eq!(code(confirm(&settings, false)), Some("change-needs-yes"));
        assert!(confirm(&settings, true).is_ok());
        // Turning "your files" on: the refusal also names, as every question
        // before it does, the places outside the home it shows; X11 does not.
        let note = sam_core::permissions::your_files_outside_home_note();
        let mut files = before.clone();
        files.filesystem.files = sam_core::permissions::Access::Ro;
        let err = confirm(
            &Change::Settings {
                before: &before,
                after: &files,
            },
            false,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains(&note), "{err:#}");
        let err = confirm(&settings, false).unwrap_err();
        assert!(!format!("{err:#}").contains(&note), "{err:#}");
        // Several apps at once say it too; lowering "your files" (which
        // still asks, as its title changes) does not.
        let group = [(before.clone(), files.clone())];
        let err = confirm(&Change::Group(&group), false).unwrap_err();
        assert!(format!("{err:#}").contains(&note), "{err:#}");
        let mut rw = before.clone();
        rw.filesystem.files = sam_core::permissions::Access::Rw;
        let err = confirm(
            &Change::Settings {
                before: &rw,
                after: &files,
            },
            false,
        )
        .expect_err("lowering your files is judged and asks (its title changes)");
        assert_eq!(code_of(&err), Some("change-needs-yes"));
        assert!(!format!("{err:#}").contains(&note), "lowered: {err:#}");
        let harmless = Change::Settings {
            before: &before,
            after: &gpu,
        };
        assert!(confirm(&harmless, false).is_ok(), "Some access");

        let pairs = [(before.clone(), x11.clone()), (before.clone(), x11.clone())];
        let err = confirm(&Change::Group(&pairs), false).unwrap_err();
        assert_eq!(code_of(&err), Some("change-needs-yes"));
        assert_eq!(format!("{err:#}").matches("X11").count(), 1, "{err:#}");
        assert!(confirm(&Change::Group(&[(before.clone(), gpu)]), false).is_ok());

        assert_eq!(
            code(confirm(&Change::Compat { on: true }, false)),
            Some("compat-needs-yes")
        );
        assert!(confirm(&Change::Compat { on: true }, true).is_ok());
        assert!(confirm(&Change::Compat { on: false }, false).is_ok());

        let old = Config::default();
        let mut off = old.clone();
        off.set_key("security.baseline_seccomp", "false").unwrap();
        let err = confirm(
            &Change::Config {
                old: &old,
                new: &off,
            },
            false,
        )
        .unwrap_err();
        assert_eq!(code_of(&err), Some("config-needs-yes"));
        assert!(format!("{err:#}").contains("syscall filter"), "{err:#}");
        assert!(confirm(
            &Change::Config {
                old: &old,
                new: &off
            },
            true
        )
        .is_ok());
        assert!(confirm(
            &Change::Config {
                old: &off,
                new: &old
            },
            false
        )
        .is_ok());

        let mut found = crate::repair::compat_step();
        found.action = FixAction::Set {
            key: "devices.gpu".into(),
            value: "true".into(),
        };
        found.risk = RiskLevel::Low;
        assert!(confirm(&Change::Found(&found), false).is_ok(), "SAM's own");
        found.from_app_output = true;
        assert_eq!(
            code(confirm(&Change::Found(&found), false)),
            Some("repair-needs-yes")
        );
        assert!(confirm(&Change::Found(&found), true).is_ok());
    }

    /// A hint or repair step applied to an app's record goes through the
    /// same gate, in a fixed order: what the app printed first (also under
    /// the name of a risky hint of SAM's own), then a first-run hint by its
    /// rating, then any other step by its rating in the ladder; a lower
    /// label handed in skips nothing, and a Some access step applies.
    #[test]
    fn one_gate_judges_an_applied_step_in_one_order() {
        let mut game = AppEntry {
            category: "game".into(),
            ..Default::default()
        };
        game.profile.permissions = PermissionSet::strict_gui();
        let tmp = tempfile::tempdir().unwrap();
        let (cfg, paths) = (Config::default(), Paths::rooted(tmp.path()));
        let apply = |sug: &Suggestion, yes: bool| {
            let change = Change::Apply {
                e: &game,
                cfg: &cfg,
                paths: &paths,
                sug,
            };
            confirm(&change, yes)
        };
        let mut network = first_run_hints(&game)
            .into_iter()
            .find(|h| h.id == "network")
            .expect("offered");
        network.risk = RiskLevel::Low;
        assert_eq!(code(apply(&network, false)), Some("hint-needs-yes"));
        network.from_app_output = true;
        assert_eq!(code(apply(&network, false)), Some("repair-needs-yes"));
        assert!(apply(&network, true).is_ok());

        let step = |id: &str| {
            ladder(&game, &cfg, &paths)
                .into_iter()
                .find(|s| s.id == id)
                .unwrap_or_else(|| panic!("{id} offered"))
        };
        let mut seccomp = step("seccomp-baseline");
        seccomp.risk = RiskLevel::Low;
        assert_eq!(code(apply(&seccomp, false)), Some("step-needs-yes"));
        assert!(apply(&seccomp, true).is_ok());
        assert!(apply(&step("full-usr"), false).is_ok(), "Some access");
        assert_eq!(code(apply(&step("compat"), false)), Some("step-needs-yes"));
    }
}
