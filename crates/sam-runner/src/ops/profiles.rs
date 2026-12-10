//! Settings of a sandbox: permissions, compatibility mode, sandbox check,
//! launch arguments, repair steps, review and presets.

use super::*;

/// What a change of an app's settings changes, for
/// [`Sam::save_profile`]: every writer names it, so none merges a whole
/// set by mistake.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SetChange {
    /// Some switches: only those are written, a switch another SAM process
    /// saved meanwhile stays.
    Switches,
    /// The whole set, chosen as one (a preset, the compatibility mode, a
    /// whole set the person confirmed): written as one value. A reset (SAM's
    /// recommendation, also written as one value) and an undo of the repair
    /// steps are made on the record as it is under the lock instead
    /// ([`Sam::reset_profile`], [`Sam::undo_repairs`]).
    WholeSet,
}

/// Whether a change of an app's settings may hold a grant of `/tmp` or of
/// a known socket folder in it (tmux, SSH, the X server …) that the
/// record did not hold before, for [`Sam::save_profile`]: every writer
/// names it, so none lets such a grant in by mistake (owner decision 10
/// of 2026-11-23).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Grants {
    /// Refused with the code `tmp-grant-refused`
    /// ([`crate::gate::refuse_tmp_grants`]): every change the person or a
    /// step makes.
    Refused,
    /// Not checked here: the change puts back what the record held
    /// (turning compatibility mode off, an undo of repair steps) or takes
    /// SAM's recommendation, which names no extra folder (a reset is
    /// judged by the gate first, in [`Sam::reset_profile`]). Refusing
    /// these would keep an app in compatibility mode or its steps applied.
    PutBack,
}

/// Makes `folder`, a folder of an app's own directly in `base`, for the
/// account `uid` only, and checks it. `base` must be a real folder owned
/// by `base_owner` (root for `/tmp`) with the sticky bit, so no other
/// account can rename or remove a folder this account owns there. The
/// folder is made with mode 0700 and never through a link (an existing
/// one is kept); then it must be a real folder, owned by `uid`, that no
/// other account can open, and each of the app's grants of it (`grants`,
/// `~` written out) must lead there as the sandbox resolves it
/// ([`sam_core::places::resolve`]), not through a link on the way to
/// another place. Otherwise the start stops with the code
/// `own-tmp-folder-unsafe` and nothing is changed or removed. `app` is
/// the app's name for the message.
pub(crate) fn make_own_tmp_folder_in(
    base: &Path,
    base_owner: u32,
    uid: u32,
    folder: &Path,
    grants: &[PathBuf],
    app: &str,
) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let app = sam_core::util::display_safe(app, 80);
    let shown = folder.display().to_string();
    let unsafe_base = || -> anyhow::Error {
        sam_core::error::CodedError::new(
            "own-tmp-folder-unsafe",
            sam_core::i18n::trf(
                "SAM did not start {app}: /tmp does not keep each user's folders apart on this computer, so the app's folder {folder} cannot be kept safe there. Take {folder} out of the app's folders, then start the app again.",
                &[("app", &app), ("folder", &shown)],
            ),
        )
        .into()
    };
    let base_ok = fs::symlink_metadata(base)
        .is_ok_and(|m| m.file_type().is_dir() && m.uid() == base_owner && m.mode() & 0o1000 != 0);
    if !base_ok || folder.parent() != Some(base) {
        return Err(unsafe_base());
    }
    match fs::DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(e)
                .with_context(|| sam_core::i18n::trf("making {folder}", &[("folder", &shown)]))
        }
    }
    let found = fs::symlink_metadata(folder).ok();
    // Another account's folder cannot be removed by you in a sticky /tmp:
    // a message of its own says what helps.
    if found.as_ref().is_some_and(|m| m.uid() != uid) {
        return Err(sam_core::error::CodedError::new(
            "own-tmp-folder-unsafe",
            sam_core::i18n::trf(
                "SAM did not start {app}: its folder {folder} belongs to another account, which may have made it to stop the app or to see its files. Take {folder} out of the app's folders, or ask the computer's administrator to remove it, then start the app again.",
                &[("app", &app), ("folder", &shown)],
            ),
        )
        .into());
    }
    let own = found.is_some_and(|m| m.file_type().is_dir() && m.mode() & 0o077 == 0);
    if !own {
        return Err(sam_core::error::CodedError::new(
            "own-tmp-folder-unsafe",
            sam_core::i18n::trf(
                "SAM did not start {app}: its folder {folder} is not a folder, is a link or others can open it, so another program may have made or changed it. Remove {folder}, or take it out of the app's folders, then start the app again.",
                &[("app", &app), ("folder", &shown)],
            ),
        )
        .into());
    }
    // The place the sandbox mounts for each grant is the folder checked
    // here: `/tmp/x/../sam-<id>` with `/tmp/x` a link leads elsewhere.
    if let Some(g) = grants
        .iter()
        .find(|g| sam_core::places::resolve(g) != folder)
    {
        return Err(sam_core::error::CodedError::new(
            "own-tmp-folder-unsafe",
            sam_core::i18n::trf(
                "SAM did not start {app}: the folder {grant} does not lead to the app's own folder {folder}. Take {grant} out of the app's folders and give it {folder} instead.",
                &[
                    ("app", &app),
                    ("grant", &sam_core::util::display_safe(&g.display().to_string(), 200)),
                    ("folder", &shown),
                ],
            ),
        )
        .into());
    }
    Ok(())
}

/// The moment between a writer's read and its save, where a test lets
/// another SAM process save; outside tests nothing happens here. A function
/// of its own, so the translation collector skips only it as test code.
fn before_save() {
    #[cfg(test)]
    record_lock_tests::before_save();
}

impl Sam {
    // ---------------------------------------------------------- profiles

    /// Saves the change of an app's settings that `entry` holds, made on
    /// the copy `read`: under the record lock, only what the change
    /// changed is written onto the record as it is now, so what another
    /// SAM process saved meanwhile (an "unpack again", an update and their
    /// "look at it first" marks and notices) stays. With
    /// [`SetChange::WholeSet`] the settings are written as one value, so
    /// the saved set is exactly the one the writer chose (before, a switch
    /// saved meanwhile was merged into a preset or a confirmed set, which
    /// then held a set nobody chose). `entry` becomes the record as saved.
    pub(super) fn save_profile(
        &self,
        read: &AppEntry,
        entry: &mut AppEntry,
        kind: SetChange,
        grants: Grants,
    ) -> Result<()> {
        let id = entry.id.clone();
        let saved = self.change_profile(&id, grants, |now| {
            sam_storage::apply_changes(now, read, entry)?;
            if kind == SetChange::WholeSet {
                // A preset, the compatibility mode or a whole set the
                // person confirmed:
                // a switch another process saved meanwhile is replaced
                // too, never mixed in. The later save wins, as for any
                // one setting two saves change.
                now.profile.permissions = entry.profile.permissions.clone();
            }
            Ok(())
        })?;
        *entry = saved;
        Ok(())
    }

    /// Makes `change` on the record of `id` as it is under the record lock,
    /// then saves it as every change of an app's settings is saved; returns
    /// the record as saved. For a change that must see the record as it is
    /// now: a repair step changes switches and the list of applied steps
    /// together, so another process's step saved meanwhile stays in both
    /// (merged field by field, a switch and the list that names its step
    /// could come from two different saves). With [`Grants::Refused`], a
    /// change that gives the app a new grant of `/tmp` is refused and
    /// nothing is saved, judged on the record as it is under the lock; and
    /// SAM remembers where each extra folder new in the change leads now
    /// ([`sam_core::places::remember_new_folders`], decision 7 of
    /// 2026-11-23: "when you confirmed it"). A put-back remembers nothing:
    /// it brings back a folder the person granted before, which keeps the
    /// place remembered then.
    fn change_profile(
        &self,
        id: &str,
        grants: Grants,
        change: impl FnOnce(&mut AppEntry) -> Result<()>,
    ) -> Result<AppEntry> {
        before_save();
        let saved = self.registry().try_update(id, |now| {
            let before = now.profile.permissions.clone();
            change(now)?;
            if grants == Grants::Refused {
                crate::gate::refuse_tmp_grants(Some(&*now), &before, &now.profile.permissions)?;
                sam_core::places::remember_new_folders(
                    Some(&before),
                    &now.profile.permissions,
                    &mut now.folder_places,
                );
            }
            now.profile.user_modified = now.profile.permissions != now.recommended;
            // The note of an update's needs keeps what is not granted yet: a
            // changed switch is not the person seeing it (review L5).
            settle_update_note(now, NoteEvent::SettingsChanged);
            // A changed switch is no confirmation that the person looked at a
            // record or file changed outside SAM: only `mark_reviewed` clears
            // those marks. Nor that they looked at the settings SAM chose from
            // what the app says about itself (`reviewed`): one switch changed
            // on the command line, in the window or for a group of apps leaves
            // the others unconfirmed (review F5). Only flows that set the whole
            // set confirm it: `mark_reviewed`, a preset, `set_permissions`.
            now.clear_launch_failure();
            Ok(())
        })?;
        saved.with_context(|| sam_core::i18n::trf("no registered app '{id}'", &[("id", &id)]))
    }

    /// The settings `perms` with the setting `key` set to `value`, as the
    /// `set` command sets it: an extra folder new to its list cleaned
    /// ([`cleaned_folders`]). The command asks its question about exactly this set
    /// and stores it.
    pub fn planned_set(
        &self,
        perms: &PermissionSet,
        key: &str,
        value: &str,
    ) -> Result<PermissionSet> {
        let mut after = perms.clone();
        after.set_key(key, value)?;
        Ok(cleaned_folders(perms, after))
    }

    /// Changes one setting. Leaves the app unconfirmed when it was. An
    /// extra folder new to its list is stored cleaned ([`cleaned_folders`]).
    pub fn set_permission(&self, query: &str, key: &str, value: &str) -> Result<AppEntry> {
        let mut e = self.resolve(query)?;
        let read = e.clone();
        e.profile.permissions = self.planned_set(&read.profile.permissions, key, value)?;
        e.profile.preset = None;
        self.save_profile(&read, &mut e, SetChange::Switches, Grants::Refused)?;
        Ok(e)
    }

    /// Replaces the whole set with one the person chose (`profile set`):
    /// none of SAM's choices is left unconfirmed, so this confirms them. An
    /// extra folder new to its list is stored cleaned ([`cleaned_folders`]); the
    /// command cleans the set before its question, and cleaning a cleaned
    /// set changes nothing.
    pub fn set_permissions(&self, query: &str, perms: PermissionSet) -> Result<AppEntry> {
        let now = self.resolve(query)?.profile.permissions;
        self.store_permissions(query, cleaned_folders(&now, perms), true)
    }

    /// Stores settings worked out from a change of some of them (the
    /// window's `profile change`, a group undo, SAM's own fixes): leaves the
    /// app unconfirmed when it was.
    pub fn change_permissions(&self, query: &str, perms: PermissionSet) -> Result<AppEntry> {
        self.store_permissions(query, perms, false)
    }

    fn store_permissions(
        &self,
        query: &str,
        perms: PermissionSet,
        confirms: bool,
    ) -> Result<AppEntry> {
        let mut e = self.resolve(query)?;
        let read = e.clone();
        e.profile.permissions = perms;
        e.profile.preset = None;
        e.reviewed |= confirms;
        let kind = if confirms {
            SetChange::WholeSet
        } else {
            SetChange::Switches
        };
        self.save_profile(&read, &mut e, kind, Grants::Refused)?;
        Ok(e)
    }

    /// [`Sam::plan_change`] for an edit the person made (`profile change`
    /// from the window's settings): an extra folder new to its list cleaned
    /// ([`cleaned_folders`]), before the command's question. A group undo puts back
    /// what was there before with [`Sam::plan_change`] itself and keeps
    /// each text as it was.
    pub fn plan_edit(
        &self,
        query: &str,
        change: &PermissionChange,
    ) -> Result<(AppEntry, PermissionSet)> {
        let (e, merged) = self.plan_change(query, change)?;
        let merged = cleaned_folders(&e.profile.permissions, merged);
        Ok((e, merged))
    }

    /// The app's settings with `change` applied to what it has now: only
    /// what the change changes (audit G-F4: the window wrote back the whole
    /// set it had loaded, undoing changes made since). A setting changed
    /// elsewhere meanwhile to another value is refused with the code
    /// `changed-meanwhile`. Not saved: the caller checks the risk first.
    pub fn plan_change(
        &self,
        query: &str,
        change: &PermissionChange,
    ) -> Result<(AppEntry, PermissionSet)> {
        let e = self.resolve(query)?;
        match sam_profile::apply_change(&e.profile.permissions, &change.from, &change.to)? {
            Ok(merged) => Ok((e, merged)),
            Err(settings) => Err(sam_core::error::CodedError::new(
                "changed-meanwhile",
                sam_core::i18n::trf(
                    "{settings} of {app} changed elsewhere in the meantime. Nothing was changed: look at the settings as they are now and make the change again.",
                    &[
                        ("settings", &settings.join(", ")),
                        ("app", &e.display_name()),
                    ],
                ),
            )
            .into()),
        }
    }

    /// Puts SAM's recommended settings back and forgets the repair steps,
    /// on the record as it is under the record lock. It also takes off each
    /// argument that a listed step added
    /// ([`crate::repair::arguments_added_by_steps`]): `--no-sandbox` of a
    /// step with its own record, and of the step `chromium-no-sandbox` that
    /// a record saved by SAM 0.1.0 lists by name only, unless it was set
    /// before the first step (owner decision C of 2026-11-30).
    ///
    /// The recommendation may come from a newer version of the AppImage
    /// (an update keeps the settings and only stores what it recommends),
    /// so a reset that adds something rated Think twice or Dangerous waits
    /// for a yes (`confirmed`) like any other change of settings, code
    /// `change-needs-yes`. It is judged here, on the record under the lock,
    /// so every front end must ask. A reset that only takes away needs no
    /// yes.
    ///
    /// With `expect` (the [`sam_storage::fingerprint`] of the
    /// recommendation a page showed), a recommendation changed since is
    /// refused with the code `review-out-of-date` and nothing changes, so a
    /// yes given on a page never covers a recommendation it did not show.
    pub fn reset_profile(
        &self,
        query: &str,
        confirmed: bool,
        expect: Option<&str>,
    ) -> Result<AppEntry> {
        let id = self.resolve(query)?.id;
        self.change_profile(&id, Grants::PutBack, |e| {
            if let Some(shown) = expect {
                if sam_storage::fingerprint(&e.recommended)? != shown {
                    return Err(sam_core::error::CodedError::new(
                        "review-out-of-date",
                        sam_core::i18n::trf(
                            "The recommended settings of {app} changed since they were shown. Nothing was changed: look at them again, then reset.",
                            &[("app", &sam_core::util::display_safe(e.display_name(), 80))],
                        ),
                    )
                    .into());
                }
            }
            crate::gate::confirm(
                &crate::gate::Change::Settings {
                    before: &e.profile.permissions,
                    after: &e.recommended,
                },
                confirmed,
            )?;
            let added_args = crate::repair::arguments_added_by_steps(e);
            e.profile.args.retain(|a| !added_args.contains(a));
            e.profile.permissions = e.recommended.clone();
            e.profile.compatibility_mode = false;
            e.repairs_applied.clear();
            e.applied_repairs.clear();
            e.repair_backup = None;
            e.profile.preset = None;
            Ok(())
        })
    }

    pub fn set_compat(&self, query: &str, on: bool) -> Result<AppEntry> {
        if on && self.config.compatibility.behavior == sam_core::config::CompatBehavior::Never {
            bail!(
                "{}",
                sam_core::i18n::tr(
                    "compatibility mode is disabled in settings (compatibility.behavior = never)"
                )
            );
        }
        let mut e = self.resolve(query)?;
        if on == e.profile.compatibility_mode {
            return Ok(e);
        }
        let read = e.clone();
        if on {
            e.profile.before_compat = Some(e.profile.permissions.clone());
            e.profile.permissions = compatibility_profile(&e.profile.permissions);
        } else {
            // Back to the settings from before, or the recommendation.
            e.profile.permissions = e
                .profile
                .before_compat
                .take()
                .unwrap_or_else(|| e.recommended.clone());
        }
        e.profile.compatibility_mode = on;
        // Turning it off puts back the settings from before.
        let grants = if on { Grants::Refused } else { Grants::PutBack };
        self.save_profile(&read, &mut e, SetChange::WholeSet, grants)?;
        Ok(e)
    }

    /// Runs the sandbox check and stores its result with the app.
    pub fn verify(&self, query: &str) -> Result<crate::verify::Outcome> {
        let mut e = self.resolve(query)?;
        self.ensure_unpacked(&mut e)?;
        self.verify_unpacked(&e)
    }

    /// [`Sam::verify`] of `e` as it is, without unpacking it again first:
    /// a start has done that before it took its lock (`app_lock`), and
    /// unpacking under its own start lock would wait for itself.
    fn verify_unpacked(&self, e: &AppEntry) -> Result<crate::verify::Outcome> {
        let out = crate::verify::verify(e, &self.config, &self.paths, &self.host())?;
        self.registry()
            .update(&e.id, |fresh| fresh.last_check = Some(out.record.clone()))?;
        Ok(out)
    }

    /// *Preferences → Check the sandbox before each start*: runs the sandbox
    /// check when the settings, SAM or this computer changed since the last
    /// passing check, and stops the start (code `sandbox-check-failed`)
    /// when a setting does not apply. Every way of starting an app (menu,
    /// window, `sam-jail run`) calls this, so none can skip it. A stop of
    /// the start itself that the check meets first, in the preparation it
    /// shares with the start (a place that changed, a name of SAM's
    /// programs SAM cannot guard), ends the start as the start ends it
    /// ([`crate::launch::end_stopped_check`]): the try kept beside the last
    /// start that ran, never a failed check that offers a repair.
    pub fn check_before_start(&self, entry: &mut AppEntry, host: &HostInfo) -> Result<()> {
        self.make_own_tmp_folder(entry)?;
        if !self.config.security.check_before_launch {
            return Ok(());
        }
        let key = crate::verify::check_key(entry, &self.config, &self.paths, host);
        let fresh = entry
            .last_check
            .as_ref()
            .is_some_and(|c| c.key == key && c.failed.is_empty());
        if fresh {
            return Ok(());
        }
        let started_at = now();
        let out = match self.verify_unpacked(entry) {
            Ok(out) => out,
            Err(e) if sam_core::error::changed_place_of(&e).is_some() => {
                return Err(crate::launch::end_stopped_check(
                    entry,
                    e,
                    started_at,
                    &self.paths,
                ));
            }
            Err(e) => {
                return Err(e.context(sam_core::i18n::tr("checking the sandbox before starting")))
            }
        };
        if !out.record.failed.is_empty() {
            let list = out.record.failed.join(", ");
            return Err(sam_core::error::CodedError::new(
                "sandbox-check-failed",
                sam_core::i18n::trf("sandbox check failed: {list}", &[("list", &list)]),
            )
            .into());
        }
        entry.last_check = Some(out.record);
        Ok(())
    }

    /// Makes the folder of the app's own in `/tmp`
    /// ([`sam_core::places::own_tmp_folder`]) when its extra folders name
    /// it, at each start before the sandbox is set up, as
    /// [`make_own_tmp_folder_in`] makes it in `/tmp` for this account. A
    /// folder that is no folder, is a link, belongs to another account or
    /// others can open, or a grant of it that leads elsewhere through a
    /// link, stops the start (code `own-tmp-folder-unsafe`); nothing is changed or
    /// removed (owner decision 10 of 2026-11-23). `sam-jail selftest` calls
    /// it too.
    pub fn make_own_tmp_folder(&self, e: &AppEntry) -> Result<()> {
        let folder = sam_core::places::own_tmp_folder(&e.id);
        let home = sam_core::util::home_dir();
        // Every grant that names it as written (`/tmp/x/../sam-<id>` too);
        // each must lead to the folder checked, as the sandbox resolves it.
        let grants: Vec<PathBuf> =
            sam_core::places::own_tmp_folder_grants(&e.profile.permissions, &folder, &home)
                .iter()
                .map(|g| sam_core::util::expand_home(g))
                .collect();
        if grants.is_empty() {
            return Ok(());
        }
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        make_own_tmp_folder_in(
            Path::new("/tmp"),
            0,
            uid,
            &folder,
            &grants,
            e.display_name(),
        )
    }

    /// Sandbox check for an AppImage that has no sandbox yet, with the
    /// settings it would get (`perms`, or SAM's recommendation). Runs the
    /// same sandbox as a real start, but around an empty stand-in app folder
    /// and a throwaway private home; the AppImage is neither unpacked nor
    /// run, and nothing is stored.
    pub fn verify_preview(
        &self,
        path: &Path,
        perms: Option<PermissionSet>,
    ) -> Result<crate::verify::Outcome> {
        let path = fs::canonicalize(path).with_context(|| {
            sam_core::i18n::trf("{file} does not exist", &[("file", &path.display())])
        })?;
        if !path.is_file() {
            bail!(
                "{}",
                sam_core::i18n::trf("{file} is not a file", &[("file", &path.display())])
            );
        }
        let md = self
            .peek_file(&path)
            .map(|p| p.metadata)
            .unwrap_or_default();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rec = recommend(&md, &file_name, None);
        let permissions = perms.unwrap_or_else(|| rec.permissions.clone());

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = remove_tree(&self.0);
                if let Some(parent) = self.0.parent() {
                    let _ = fs::remove_dir(parent); // only when empty
                }
            }
        }
        let root =
            self.paths
                .data_dir
                .join("check")
                .join(format!("{}-{}", std::process::id(), now()));
        let scratch = Scratch(root.clone());
        let appdir = root.join("AppDir");
        fs::create_dir_all(&appdir)?;
        fs::write(appdir.join("AppRun"), "#!/bin/sh\n")?;
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(appdir.join("AppRun"), fs::Permissions::from_mode(0o755))?;
        }
        let paths = Paths {
            data_dir: root.join("data"),
            ..self.paths.clone()
        };
        let entry = AppEntry {
            id: "sam-check-preview".into(),
            name: if md.name.is_empty() {
                file_name.clone()
            } else {
                md.name.clone()
            },
            source_path: path,
            metadata: md,
            extraction: Some(ExtractionInfo {
                root: root.clone(),
                appdir,
                entry: "AppRun".into(),
                ..Default::default()
            }),
            recommended: rec.permissions,
            profile: SandboxProfile {
                permissions,
                ..Default::default()
            },
            // Nothing of the app runs here, only SAM's stand-in above and its
            // test program, with the settings the person is looking at. The
            // start gate for unconfirmed settings (audit U-M11) keeps the
            // app's own code from running; for this scratch record nobody
            // could confirm it, so it refused every check before adding.
            reviewed: true,
            ..Default::default()
        };
        let out = crate::verify::verify(&entry, &self.config, &paths, &self.host());
        drop(scratch);
        out
    }

    /// Replaces the extra arguments always passed to the app.
    pub fn set_args(&self, query: &str, args: Vec<String>) -> Result<AppEntry> {
        let e = self.resolve(query)?;
        let args: Vec<String> = args
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        for a in &args {
            if a.contains('\0') || a.len() > 4096 {
                bail!("invalid argument {a:?}");
            }
        }
        self.update_record(&e.id, |f| f.profile.args = args)
    }

    // ------------------------------------------------------------ repair

    /// Apply a first-run hint, log finding or repair step. Repair steps
    /// (`as_repair`) are remembered so "Undo repairs" can revert them all.
    /// One rated Think twice or Dangerous, one that turns on compatibility
    /// mode, or one from what the app printed needs `confirmed` (the person
    /// said yes), judged by SAM's one gate on the record that is changed
    /// and saved, so no caller can skip it (owner decisions 13 of
    /// 2026-11-23 and A of 2026-11-25, audit U-M2).
    pub fn apply_suggestion(
        &self,
        query: &str,
        sug: &Suggestion,
        as_repair: bool,
        confirmed: bool,
    ) -> Result<AppEntry> {
        let id = self.resolve(query)?.id;
        // Judged, applied and listed on the record as it is under the
        // record lock: a step another SAM process applied meanwhile stays
        // in the switches and in the list of applied steps, so every
        // switch a step turned off can be undone by name. The gate reads
        // the record and this computer's settings; its one slower check
        // (whether overlays work here, a short Bubblewrap run) is made
        // once per process.
        self.change_profile(&id, Grants::Refused, |e| {
            crate::gate::confirm(
                &crate::gate::Change::Apply {
                    e: &*e,
                    cfg: &self.config,
                    paths: &self.paths,
                    sug,
                },
                confirmed,
            )?;
            // The copy from before the first step, taken once. Never while
            // a step of SAM 0.1.0 is listed: the settings now hold its
            // changes, and a copy of them would keep those on when it is
            // put back. Without a copy, switching off all steps puts SAM's
            // recommendation in place (owner decision C of 2026-11-30).
            if as_repair && e.repair_backup.is_none() && crate::repair::old_steps(e).is_empty() {
                e.repair_backup = Some(e.profile.clone());
            }
            // A step that replaces a grant SAM no longer gives is a safety
            // step, judged at once: never on trial, so a failed start
            // neither undoes it nor reports it undone (owner decision 10 of
            // 2026-11-23; its undo never brings the grant back).
            let safety = matches!(sug.action, FixAction::Replace { .. });
            let mut undo = sam_core::model::AppliedRepair {
                step: Some(sug.clone()),
                on_trial: as_repair && !safety,
                ..Default::default()
            };
            let before = (
                e.profile.permissions.clone(),
                e.profile.args.clone(),
                e.profile.compatibility_mode,
            );
            crate::repair::apply_step(e, sug, &mut undo)?;
            e.profile.preset = None;
            if as_repair {
                let changed = (
                    &e.profile.permissions,
                    &e.profile.args,
                    e.profile.compatibility_mode,
                ) != (&before.0, &before.1, before.2);
                if !e.repairs_applied.contains(&sug.id) {
                    e.repairs_applied.push(sug.id.clone());
                    e.applied_repairs.push(undo);
                } else if changed && crate::repair::has_record(e, &sug.id) {
                    // A step applied again for another folder, service or
                    // argument gets a record of its own, so switching the
                    // step off and "Undo repairs" take that back too:
                    // without it, the second folder stayed writable with no
                    // step left to switch it off. A step listed with no
                    // record of its own (saved by SAM 0.1.0) gets none: a
                    // record would make it a newer step, and switching that
                    // off would leave the 0.1.0 change on with no step
                    // listed. It stays listed by name, so "Undo repairs"
                    // puts back the whole copy from before the first step,
                    // which covers this apply too, also beside newer steps
                    // (owner decision C of 2026-11-30).
                    e.applied_repairs.push(undo);
                }
            }
            Ok(())
        })
    }

    /// Find a suggestion by id among the app's hints, findings and repair steps.
    ///
    /// A step that the app's own output raised at its last start counts as
    /// the app's request, whichever copy is found: a first-run hint or a
    /// ladder step with the same id (`network`, `keyring`, `x11`, `gpu`)
    /// was found first and carried no mark, so `repair --next` applied a
    /// step the app's printed text had put first with no yes, or asked for
    /// it as SAM's own hint (independent review of 2026-11-27; audit U-M2:
    /// what the app prints never grants access unasked).
    pub fn find_suggestion(&self, e: &AppEntry, id: &str) -> Option<Suggestion> {
        let raised_by_app = e
            .last_launch
            .iter()
            .flat_map(|l| &l.findings)
            .any(|f| f.id == id && f.from_app_output);
        let mut found = crate::repair::first_run_hints(e)
            .into_iter()
            .chain(crate::repair::ladder(e, &self.config, &self.paths))
            .chain(e.last_launch.iter().flat_map(|l| l.findings.clone()))
            .find(|s| s.id == id)?;
        found.from_app_output |= raised_by_app;
        Some(found)
    }

    /// Switches off one applied repair step ([`Sam::switch_off_steps`]) as
    /// a call that has no yes: refused (`change-needs-yes`) when that turns
    /// on something that waits for one. The record as saved.
    pub fn undo_repair_step(&self, query: &str, step_id: &str) -> Result<AppEntry> {
        self.switch_off_steps(query, Some(step_id), false, None)
            .map(|(e, _)| e)
    }

    /// Switches off every repair step ([`Sam::switch_off_steps`]); the
    /// record as saved.
    pub fn undo_repairs(&self, query: &str, confirmed: bool) -> Result<AppEntry> {
        self.switch_off_steps(query, None, confirmed, None)
            .map(|(e, _)| e)
    }

    /// Switches off repair steps of the app, as [`crate::repair::switch_off`]
    /// does on the record as it is under the record lock: one step (`step`,
    /// every record of it), or all of them. Each takes back only what it
    /// changed, so a change the person made since stays (audit G-F4), except
    /// that the compatibility mode step puts back all settings from before
    /// it, as turning that mode off does; steps of SAM 0.1.0 are switched
    /// off together, by putting back the copy from before the first step or
    /// SAM's recommendation (owner decision C of 2026-11-30).
    ///
    /// What this turns on that is rated Think twice or Dangerous compared
    /// with the settings now ([`crate::repair::turned_on`]: compatibility
    /// mode, the whole network, a grant switched off since, an argument
    /// such as `--no-sandbox`) waits for a yes (`confirmed`), code
    /// `change-needs-yes`, as a reset to the recommendation and applying a
    /// step or a hint do: owner decisions 13 of 2026-11-23 and A of
    /// 2026-11-25 ask before such a change, and SAM extends them here to
    /// switching steps off, the copy and the recommendation of SAM 0.1.0's
    /// steps included. With `expect` (the fingerprint a page showed,
    /// [`crate::repair::switch_off_preview`]), settings changed since are
    /// refused with the code `review-out-of-date`, so a yes given on a page
    /// never covers what it did not show. Both are judged here, before
    /// anything is written. Turning compatibility mode off with its own
    /// switch is not a repair step: the person does it directly
    /// ([`Sam::set_compat`]), and a failed start takes back steps on trial
    /// by itself ([`crate::repair::judge_trials`]); neither asks.
    /// Returns the record as saved and how the steps were switched off.
    pub fn switch_off_steps(
        &self,
        query: &str,
        step: Option<&str>,
        confirmed: bool,
        expect: Option<&str>,
    ) -> Result<(AppEntry, crate::repair::SwitchOffAll)> {
        let id = self.resolve(query)?.id;
        let mut how = crate::repair::SwitchOffAll::OneByOne;
        // On the record as it is under the record lock, as for applying a
        // step: a step another SAM process applied meanwhile, with its own
        // record, is turned back too, and keeps its entry in the list.
        let saved = self.change_profile(&id, Grants::PutBack, |e| {
            let mut after = e.clone();
            how = crate::repair::switch_off(&mut after, step)?;
            let app = sam_core::util::display_safe(e.display_name(), 80);
            if let Some(shown) = expect {
                if crate::repair::switch_off_fingerprint(&e.profile, &after.profile, &e.recommended)?
                    != shown
                {
                    return Err(sam_core::error::CodedError::new(
                        "review-out-of-date",
                        sam_core::i18n::trf(
                            "The repair steps of {app}, its settings, or what turning compatibility mode off would restore (the settings it keeps, or SAM's recommended settings) changed since they were shown. Nothing was changed: look at them again, then switch the steps off.",
                            &[("app", &app)],
                        ),
                    )
                    .into());
                }
            }
            let added =
                crate::repair::turned_on(&e.profile, &after.profile, &e.recommended).join(", ");
            if !added.is_empty() && !confirmed {
                let mut text = match step {
                    Some(s) => sam_core::i18n::trf(
                        "Switching off the repair step '{step}' of {app} turns on {items}. Look at it, then repeat it with --yes, or switch it off in SAM's window, which asks.",
                        &[("step", &s), ("app", &app), ("items", &added)],
                    ),
                    None => sam_core::i18n::trf(
                        "Switching off the repair steps of {app} turns on {items}. Look at it, then repeat it with --yes, or switch them off in SAM's window, which asks.",
                        &[("app", &app), ("items", &added)],
                    ),
                };
                // "Your files" turned on or raised by putting settings back:
                // said as in every question before it (owner decision D1 of
                // 2026-12-03).
                if crate::repair::raises_your_files(&e.profile, &after.profile, &e.recommended) {
                    text.push(' ');
                    text.push_str(&sam_core::permissions::your_files_outside_home_note());
                }
                return Err(sam_core::error::CodedError::new("change-needs-yes", text).into());
            }
            *e = after;
            Ok(())
        })?;
        Ok((saved, how))
    }

    pub fn mark_reviewed(&self, query: &str) -> Result<AppEntry> {
        self.mark_reviewed_as_shown(query, None)
    }

    /// [`Sam::mark_reviewed_as_shown`] that also returns the extra folders
    /// whose new place it confirmed, as the stopped try recorded them
    /// (decision 7 of 2026-11-23), for `sam-jail review` to name.
    pub fn confirm_as_shown(
        &self,
        query: &str,
        seen: Option<&str>,
    ) -> Result<(AppEntry, Vec<sam_core::model::MovedFolder>)> {
        let mut confirmed = Vec::new();
        let e = self.confirm_with(query, seen, &mut confirmed)?;
        Ok((e, confirmed))
    }

    /// [`Sam::mark_reviewed`] from a page that showed the app with the
    /// review fingerprint `seen` (`sam_storage::review_fingerprint`). When
    /// the app changed since (a mark, a notice, a setting or the AppImage),
    /// nothing is confirmed and the error says to look again (code
    /// `review-out-of-date`): no button may confirm what its page never
    /// showed (review L4). Without `seen` (a person at the terminal), what
    /// is there now is confirmed.
    ///
    /// A try stopped because extra folders lead somewhere else now
    /// (decision 7 of 2026-11-23) is confirmed too: each folder's place as
    /// that try recorded it, the very lines the page and `sam-jail info`
    /// showed, becomes its remembered place, never a new look; then that
    /// try is cleared. A try stopped for another reason keeps its line. A
    /// place whose name is not text cannot be remembered and stops the
    /// next start again.
    pub fn mark_reviewed_as_shown(&self, query: &str, seen: Option<&str>) -> Result<AppEntry> {
        self.confirm_with(query, seen, &mut Vec::new())
    }

    /// [`Sam::mark_reviewed_as_shown`], with the extra folders whose new
    /// place it confirmed added to `confirmed`.
    fn confirm_with(
        &self,
        query: &str,
        seen: Option<&str>,
        confirmed: &mut Vec<sam_core::model::MovedFolder>,
    ) -> Result<AppEntry> {
        let id = self.resolve(query)?.id;
        before_save();
        // Checked against `seen` and confirmed on the record as it is under
        // the record lock: a mark or notice another SAM process saved after
        // the page was drawn is never cleared unseen. Without `seen`, what
        // is there when the lock is taken is confirmed.
        let saved = self.registry().update_confirmed(&id, |e| {
            if let Some(seen) = seen {
                if sam_storage::review_fingerprint(e)? != seen {
                    return Err(sam_core::error::CodedError::new(
                        "review-out-of-date",
                        sam_core::i18n::trf(
                            "{app} changed since this page showed it. Look at it again, then confirm.",
                            &[("app", &sam_core::util::display_safe(e.display_name(), 80))],
                        ),
                    )
                    .into());
                }
            }
            e.reviewed = true;
            settle_update_note(e, NoteEvent::Seen);
            // The one place that confirms changes made outside SAM.
            e.changed_outside = false;
            e.content_changed_outside = false;
            // And the new places of moved extra folders, as recorded.
            if let Some(t) = e.stopped_try.take() {
                if t.moved_folders.is_empty() {
                    e.stopped_try = Some(t);
                } else {
                    for m in t.moved_folders {
                        if let Some(now) = &m.now {
                            e.folder_places.insert(m.folder.clone(), now.clone());
                            confirmed.push(m);
                        }
                    }
                }
            }
            Ok(())
        })?;
        saved.with_context(|| sam_core::i18n::trf("no registered app '{id}'", &[("id", &id)]))
    }

    /// Applies a preset; asks (returns it not applied) when it removes
    /// what the app needs or adds risk, unless `confirm`. With `expect`,
    /// only the preset as it was when the question was asked is applied:
    /// the window asks, then applies by name, and a preset changed in
    /// between would otherwise be applied unseen (audit G-F12/13).
    pub fn apply_preset(
        &self,
        query: &str,
        preset_name: &str,
        confirm: bool,
        expect: Option<&str>,
    ) -> Result<PresetApply> {
        let mut e = self.resolve(query)?;
        let read = e.clone();
        let preset = find_preset(&self.paths, preset_name)?
            .with_context(|| format!("unknown preset '{preset_name}'"))?;
        // An extra folder of the preset that is new to the app's list is
        // applied cleaned (decision 7 of 2026-11-23), judged, asked about
        // and applied as cleaned once here. The fingerprint is of that set:
        // where cleaning would give another text when the yes comes (a
        // link on the way to a `..` changed meanwhile), the yes is refused
        // like a preset changed since the question.
        let wanted = cleaned_folders(&e.profile.permissions, preset.permissions.clone());
        let fingerprint = sam_storage::fingerprint(&wanted)?;
        if expect.is_some_and(|x| x != fingerprint) {
            bail!(
                "{}",
                sam_core::i18n::trf(
                    "the preset “{preset}”, or what it changes for this app, changed after it was checked; nothing was applied. Check it again.",
                    &[("preset", &preset.name)]
                )
            );
        }
        // Refused before any question: no yes lifts it.
        crate::gate::refuse_tmp_grants(Some(&e), &e.profile.permissions, &wanted).with_context(
            || {
                sam_core::i18n::trf(
                    "applying the preset “{preset}”",
                    &[("preset", &preset.name)],
                )
            },
        )?;
        let check = check_change(&e, &wanted);
        if check.needs_confirmation() && !confirm {
            return Ok(PresetApply {
                preset: preset.name,
                check,
                applied: false,
                fingerprint,
            });
        }
        e.profile.permissions = wanted;
        e.profile.preset = Some(preset.name.clone());
        // The whole set is the preset the person picked.
        e.reviewed = true;
        self.save_profile(&read, &mut e, SetChange::WholeSet, Grants::Refused)?;
        Ok(PresetApply {
            preset: preset.name,
            check,
            applied: true,
            fingerprint,
        })
    }

    pub fn save_preset_from_app(
        &self,
        query: &str,
        name: &str,
        description: &str,
    ) -> Result<Preset> {
        let e = self.resolve(query)?;
        let mut p = Preset {
            name: name.into(),
            description: description.into(),
            permissions: e.profile.permissions.clone(),
            compatibility_notes: format!("Created from {}", e.display_name()),
            ..Default::default()
        };
        PresetStore::new(&self.paths).save(&mut p)?;
        Ok(p)
    }

    // ---------------------------------------------------------- groups

    /// All sandboxed apps with their permissions and tags, for the
    /// Permissions page.
    pub fn permission_overview(&self) -> Result<Vec<OverviewApp>> {
        Ok(self
            .registry()
            .list()?
            .into_iter()
            .map(|e| {
                let summary = AppSummary::from_entry(&e);
                OverviewApp {
                    tags: sam_profile::tags::permission_tags(&e.profile.permissions),
                    running: !self.running(&e.id).is_empty(),
                    needs_review: !e.reviewed,
                    may_not_start: summary.last_problem.is_some()
                        || matches!(
                            summary.badge,
                            Badge::Broken | Badge::Missing | Badge::ChangedOutside
                        ),
                    permissions: e.profile.permissions.clone(),
                    summary,
                }
            })
            .collect())
    }

    /// Sets one permission to the same value for several apps. With
    /// `dry_run`, only reports what SAM's analysis says each app would lose;
    /// otherwise saves the apps whose value changes and returns their
    /// settings from before, so the whole change can be undone at once.
    pub fn group_change(
        &self,
        key: &str,
        value: &str,
        ids: &[String],
        dry_run: bool,
    ) -> Result<GroupChange> {
        self.group_change_asked(key, value, ids, dry_run, |_| Ok(()))
    }

    /// [`Sam::group_change`] that asks `confirm` about the change of every
    /// app whose value changes, as one change for SAM's one gate
    /// ([`crate::gate`]), before anything is saved (not for a dry run). The
    /// question and the save take the same settings, worked out once: an
    /// extra folder new to an app's list is cleaned there (decision 7 of
    /// 2026-11-23), and a second look could clean it into another text.
    pub fn group_change_asked(
        &self,
        key: &str,
        value: &str,
        ids: &[String],
        dry_run: bool,
        confirm: impl FnOnce(&crate::gate::Change<'_>) -> Result<()>,
    ) -> Result<GroupChange> {
        let mut out = GroupChange {
            key: key.into(),
            value: value.into(),
            applied: !dry_run,
            apps: Vec::new(),
            previous: Default::default(),
            undo: Default::default(),
        };
        let mut entries = Vec::new();
        for id in ids {
            let e = self.resolve(id)?;
            let new = self.planned_set(&e.profile.permissions, key, value)?;
            // All apps or none: refused before the first one is saved, and
            // shown by a dry run as well.
            crate::gate::refuse_tmp_grants(Some(&e), &e.profile.permissions, &new)?;
            entries.push((e, new));
        }
        if !dry_run {
            let pairs: Vec<(PermissionSet, PermissionSet)> = entries
                .iter()
                .filter(|(e, new)| *new != e.profile.permissions)
                .map(|(e, new)| (e.profile.permissions.clone(), new.clone()))
                .collect();
            confirm(&crate::gate::Change::Group(&pairs))?;
        }
        for (mut e, new) in entries {
            let changed = new != e.profile.permissions;
            out.apps.push(GroupApp {
                id: e.id.clone(),
                name: e.display_name().to_string(),
                check: check_change(&e, &new),
                running: !self.running(&e.id).is_empty(),
                changed,
            });
            if changed && !dry_run {
                out.undo.insert(
                    e.id.clone(),
                    PermissionChange {
                        from: new.clone(),
                        to: e.profile.permissions.clone(),
                    },
                );
                let read = e.clone();
                out.previous.insert(
                    e.id.clone(),
                    std::mem::replace(&mut e.profile.permissions, new),
                );
                e.profile.preset = None;
                self.save_profile(&read, &mut e, SetChange::Switches, Grants::Refused)?;
            }
        }
        Ok(out)
    }

    /// Takes back a group change (its `undo`): only the setting it
    /// changed, so later changes to the apps stay (audit G-F4: the whole
    /// sets from before were written back). `confirm` sees the undo as one
    /// change of all its apps, for SAM's one gate ([`crate::gate`]), which
    /// the old whole-set restore passed by. All apps or none: a setting
    /// changed meanwhile refuses the whole undo.
    pub fn group_restore(
        &self,
        undo: BTreeMap<String, PermissionChange>,
        confirm: impl FnOnce(&crate::gate::Change<'_>) -> Result<()>,
    ) -> Result<usize> {
        let mut planned = Vec::new();
        let mut pairs = Vec::new();
        for (id, change) in &undo {
            let (e, merged) = self.plan_change(id, change)?;
            pairs.push((e.profile.permissions, merged.clone()));
            planned.push((e.id, merged));
        }
        confirm(&crate::gate::Change::Group(&pairs))?;
        let n = planned.len();
        for (id, perms) in planned {
            self.change_permissions(&id, perms)?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod update_note_tests {
    use super::*;

    /// An app whose update asked for the network and sound, which its
    /// settings do not give yet.
    fn updated_app(sam: &Sam) -> AppEntry {
        let mut e = AppEntry {
            id: "appimage-noted-1a2b".into(),
            pending_changes: vec!["network".into(), "audio".into()],
            ..Default::default()
        };
        e.recommended.network.mode = NetworkMode::Full;
        e.recommended.audio.enabled = true;
        e.profile.permissions.network.mode = NetworkMode::None;
        e.profile.permissions.audio.enabled = false;
        e.profile.permissions.devices.gpu = false;
        sam.registry().save(&mut e).unwrap();
        e
    }

    fn note(sam: &Sam, e: &AppEntry) -> Vec<String> {
        sam.registry().get(&e.id).unwrap().unwrap().pending_changes
    }

    /// A switch the note does not name, changed on the app's page or the
    /// command line, keeps the note: the person has not seen it by that
    /// (review L5; before, any change cleared it).
    #[test]
    fn a_switch_change_unrelated_to_the_note_keeps_it() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let e = updated_app(&sam);
        sam.set_permission(&e.id, "devices.gpu", "true").unwrap();
        assert_eq!(note(&sam, &e), ["network", "audio"]);
    }

    /// A change for a group of apps on the permissions page keeps the
    /// note of what it does not grant (review L5).
    #[test]
    fn a_group_change_from_the_permissions_page_keeps_the_note() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let e = updated_app(&sam);
        let done = sam
            .group_change("devices.gpu", "true", std::slice::from_ref(&e.id), false)
            .unwrap();
        assert!(done.apps[0].changed, "the group change saved the app");
        assert_eq!(note(&sam, &e), ["network", "audio"]);
    }

    /// Granting what the note asked for takes exactly that need off the
    /// note; the others stay.
    #[test]
    fn granting_exactly_the_requested_need_removes_it_from_the_note() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let e = updated_app(&sam);
        sam.set_permission(&e.id, "network.mode", "full").unwrap();
        assert_eq!(note(&sam, &e), ["audio"]);
        sam.set_permission(&e.id, "audio.enabled", "true").unwrap();
        assert!(note(&sam, &e).is_empty(), "both needs granted");
    }

    /// A folder need counts as granted only at the level the
    /// recommendation asks for: read access does not grant read and write.
    #[test]
    fn a_folder_need_is_granted_only_at_the_level_asked() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let mut e = updated_app(&sam);
        e.pending_changes = vec!["downloads folder".into()];
        e.recommended.filesystem.downloads = Access::Rw;
        e.profile.permissions.filesystem.downloads = Access::None;
        sam.registry().save(&mut e).unwrap();
        sam.set_permission(&e.id, "filesystem.downloads", "ro")
            .unwrap();
        assert_eq!(note(&sam, &e), ["downloads folder"]);
        sam.set_permission(&e.id, "filesystem.downloads", "rw")
            .unwrap();
        assert!(note(&sam, &e).is_empty());
    }

    /// The note kept through a change goes with its own "Got It" (the
    /// app's review), even with nothing granted.
    #[test]
    fn a_note_kept_through_a_change_goes_with_got_it() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let e = updated_app(&sam);
        sam.set_permission(&e.id, "devices.gpu", "true").unwrap();
        assert_eq!(note(&sam, &e), ["network", "audio"], "kept by the change");
        sam.mark_reviewed(&e.id).unwrap();
        assert!(note(&sam, &e).is_empty(), "cleared by Got It");
    }

    /// Reading the app again (an update, Unpack Again) adds what it newly
    /// asks for and keeps what an earlier update asked for and nobody saw;
    /// before, the new list replaced the note, so a second Unpack Again
    /// emptied it.
    #[test]
    fn reading_the_app_again_keeps_an_unseen_need() {
        let mut e = AppEntry {
            pending_changes: vec!["network".into()],
            ..Default::default()
        };
        e.recommended.network.mode = NetworkMode::Full;
        e.recommended.devices.gpu = true;
        e.profile.permissions.network.mode = NetworkMode::None;
        e.profile.permissions.devices.gpu = false;
        settle_update_note(&mut e, NoteEvent::Asked(Vec::new()));
        assert_eq!(e.pending_changes, ["network"]);
        settle_update_note(
            &mut e,
            NoteEvent::Asked(vec!["GPU".into(), "network".into()]),
        );
        assert_eq!(e.pending_changes, ["network", "GPU"]);
    }

    /// The note names the needs as before the one list (GPU, audio,
    /// network, X11, folders), only those newly asked for and missing.
    #[test]
    fn the_note_names_new_needs_the_settings_lack() {
        let old = PermissionSet::default();
        let mut new = old.clone();
        new.devices.gpu = true;
        new.audio.enabled = true;
        new.network.mode = NetworkMode::Full;
        new.display.x11 = true;
        new.filesystem.music = Access::Ro;
        new.filesystem.downloads = Access::Rw;
        let mut cur = old.clone();
        cur.audio.enabled = true;
        cur.filesystem.downloads = Access::Ro;
        cur.devices.gpu = false;
        cur.network.mode = NetworkMode::None;
        cur.display.x11 = false;
        cur.filesystem.music = Access::None;
        assert_eq!(
            new_requirements(&old, &new, &cur),
            ["GPU", "network", "X11", "downloads folder", "music folder"]
        );
    }

    /// A need the old recommendation already asked for is not new: when
    /// the person switched it off (the GPU) or gave less (the downloads
    /// folder read-only instead of read and write), the note after an
    /// update or Unpack Again does not name it again as if the app newly
    /// asked for it. Only what the app newly asks for (sound) is named.
    #[test]
    fn the_note_leaves_out_a_need_the_old_recommendation_already_asked_for() {
        let mut old = PermissionSet::default();
        old.devices.gpu = true;
        old.filesystem.downloads = Access::Rw;
        old.audio.enabled = false;
        let mut new = old.clone();
        new.audio.enabled = true;
        let mut cur = old.clone();
        cur.devices.gpu = false;
        cur.filesystem.downloads = Access::Ro;
        cur.audio.enabled = false;
        assert_eq!(new_requirements(&old, &new, &cur), ["audio"]);
    }

    /// The mark that the person changed an app's settings, which `sam
    /// profile get` shows, says whether they differ from SAM's
    /// recommendation after each change: set when a switch leaves it, and
    /// cleared when the switch goes back. Read from the saved record, not
    /// after reading the app again, which works the mark out anew.
    #[test]
    fn a_changed_switch_marks_the_profile_as_changed_and_undoing_it_clears_the_mark() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let mut e = AppEntry {
            id: "appimage-modified-1a2b".into(),
            ..Default::default()
        };
        e.recommended.devices.gpu = false;
        e.profile.permissions.devices.gpu = false;
        sam.registry().save(&mut e).unwrap();
        let changed = |sam: &Sam| {
            sam.registry()
                .get(&e.id)
                .unwrap()
                .unwrap()
                .profile
                .user_modified
        };
        sam.set_permission(&e.id, "devices.gpu", "true").unwrap();
        assert!(
            changed(&sam),
            "a switch that differs from the recommendation is saved as changed"
        );
        sam.set_permission(&e.id, "devices.gpu", "false").unwrap();
        assert!(
            !changed(&sam),
            "back on the recommendation is no longer changed"
        );
    }
}

#[cfg(test)]
mod record_lock_tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// What another SAM process saves between a writer's read and its
        /// save ([`meanwhile`]).
        static BEFORE_SAVE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Called by a change of the settings (`save_profile`, a repair step)
    /// and by a confirmation before they take the record lock: the moment
    /// a save by another process can land between the writer's read and
    /// its save.
    pub(super) fn before_save() {
        if let Some(h) = BEFORE_SAVE.with(|h| h.borrow_mut().take()) {
            h();
        }
    }

    /// The next `save_profile` on this thread first runs `f`.
    fn meanwhile(f: impl FnOnce() + 'static) {
        BEFORE_SAVE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    /// Grants a folder through another SAM process, as `sam-jail set`
    /// from a terminal does while the window saves.
    fn grant_meanwhile(paths: &Paths, id: &'static str) {
        let paths = paths.clone();
        meanwhile(move || {
            Sam::with_paths(paths)
                .unwrap()
                .update_record(id, |f| {
                    f.profile
                        .permissions
                        .filesystem
                        .custom_write
                        .push("~/Granted meanwhile".into())
                })
                .unwrap();
        });
    }

    fn granted_meanwhile(e: &AppEntry) -> bool {
        e.profile
            .permissions
            .filesystem
            .custom_write
            .iter()
            .any(|p| p.contains("meanwhile"))
    }

    /// Every writer that replaces the whole set (a whole set the person
    /// confirmed, a preset, a reset, the compatibility mode, an undo of
    /// the repair steps of an older record that lists no step of its own and
    /// goes back to the copy from before the first step) saves exactly the
    /// set it chose, also when another
    /// SAM process granted a folder between the writer's read and its
    /// save. Before, each setting the writer left as it read it kept the
    /// value on disk, so the saved set held a grant nobody chose while it
    /// counted as confirmed or carried the preset's name.
    #[test]
    fn a_whole_set_is_saved_as_chosen_when_a_switch_was_saved_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let base = PermissionSet::strict_gui();
        let mut start = base.clone();
        start.devices.gpu = !base.devices.gpu;
        let mut preset = Preset {
            name: "Offline".into(),
            permissions: base.clone(),
            ..Default::default()
        };
        PresetStore::new(&paths).save(&mut preset).unwrap();
        const ID: &str = "appimage-whole-1a2b";
        type Writer = Box<dyn Fn(&Sam)>;
        let writers: Vec<(&str, PermissionSet, Writer)> = vec![
            (
                "a whole set confirmed",
                base.clone(),
                Box::new(|s| {
                    s.set_permissions(ID, PermissionSet::strict_gui()).unwrap();
                }),
            ),
            (
                "a preset",
                base.clone(),
                Box::new(|s| {
                    assert!(s.apply_preset(ID, "Offline", true, None).unwrap().applied);
                }),
            ),
            (
                "a reset",
                base.clone(),
                Box::new(|s| {
                    s.reset_profile(ID, true, None).unwrap();
                }),
            ),
            (
                "the compatibility mode",
                compatibility_profile(&start),
                Box::new(|s| {
                    s.set_compat(ID, true).unwrap();
                }),
            ),
            (
                "an undo of the repair steps",
                base.clone(),
                Box::new(|s| {
                    s.undo_repairs(ID, false).unwrap();
                }),
            ),
        ];
        for (what, chosen, write) in writers {
            let mut e = AppEntry {
                id: ID.into(),
                name: "Whole".into(),
                recommended: base.clone(),
                repair_backup: Some(SandboxProfile {
                    permissions: base.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            e.profile.permissions = start.clone();
            sam.registry().save_confirmed(&mut e).unwrap();
            grant_meanwhile(&paths, ID);
            write(&sam);
            let back = sam.resolve(ID).unwrap();
            assert!(
                !granted_meanwhile(&back),
                "{what}: a folder nobody chose was mixed into the saved set"
            );
            assert_eq!(back.profile.permissions, chosen, "{what}");
        }
    }

    /// A writer that changes one switch still saves only that switch: a
    /// folder another SAM process granted between its read and its save
    /// stays.
    #[test]
    fn one_switch_changed_keeps_a_grant_saved_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let sam = Sam::with_paths(paths.clone()).unwrap();
        const ID: &str = "appimage-switch-1a2b";
        let mut e = AppEntry {
            id: ID.into(),
            name: "Switch".into(),
            ..Default::default()
        };
        e.profile.permissions.devices.gpu = false;
        sam.registry().save_confirmed(&mut e).unwrap();
        grant_meanwhile(&paths, ID);
        sam.set_permission(ID, "devices.gpu", "true").unwrap();
        let back = sam.resolve(ID).unwrap();
        assert!(back.profile.permissions.devices.gpu, "the switch is saved");
        assert!(granted_meanwhile(&back), "the grant saved meanwhile stays");
    }

    /// A change of the settings made on a copy read before an "unpack
    /// again" or an update saved its result saves only the change: the
    /// new unpacked copy, the notice of a changed signing key and the
    /// "look at it first" mark that step saved stay (before, the whole
    /// copy was written back, and the next start ran the new content
    /// without the notice).
    #[test]
    fn a_settings_change_keeps_what_an_unpack_saved_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let mut e = AppEntry {
            id: "appimage-overlap-1a2b".into(),
            extraction: Some(Default::default()),
            ..Default::default()
        };
        e.profile.permissions.devices.gpu = false;
        sam.registry().save(&mut e).unwrap();
        let read = sam.resolve(&e.id).unwrap();
        // Saved by an "unpack again" while the settings change was made.
        sam.update_record(&e.id, |f| {
            f.content_changed_outside = true;
            f.signing_key_changed = Some("the earlier key".into());
            f.source.sha256 = "1".repeat(64);
            f.extraction.as_mut().unwrap().appdir = "/unpacked/again".into();
        })
        .unwrap();
        let mut changed = read.clone();
        changed.profile.permissions.devices.gpu = true;
        sam.save_profile(&read, &mut changed, SetChange::Switches, Grants::Refused)
            .unwrap();
        let back = sam.registry().get(&e.id).unwrap().unwrap();
        assert!(back.profile.permissions.devices.gpu, "the change is saved");
        assert!(back.profile.user_modified);
        assert_eq!(
            back.signing_key_changed.as_deref(),
            Some("the earlier key"),
            "the notice of a changed signing key stays"
        );
        assert_eq!(back.source.sha256, "1".repeat(64), "the new file stays");
        assert_eq!(
            back.extraction.unwrap().appdir,
            Path::new("/unpacked/again"),
            "the new unpacked copy stays"
        );
        assert!(back.content_changed_outside, "the mark stays");
        assert_eq!(changed.signing_key_changed, back.signing_key_changed);
    }

    /// A repair step that sets one switch, as SAM's ladder offers them.
    fn step(id: &str, key: &str, value: &str) -> Suggestion {
        Suggestion {
            id: id.into(),
            title: id.into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: key.into(),
                value: value.into(),
            },
            risk: RiskLevel::High,
            from_app_output: false,
        }
    }

    fn seccomp_off() -> Suggestion {
        step("seccomp-baseline", "advanced.seccomp_baseline", "false")
    }

    fn userns_on() -> Suggestion {
        step("userns", "advanced.allow_userns", "true")
    }

    /// The steps the record lists as applied, by id.
    fn listed(e: &AppEntry) -> Vec<String> {
        e.applied_repairs
            .iter()
            .filter_map(|r| r.step.as_ref())
            .map(|s| s.id.clone())
            .collect()
    }

    /// A record with SAM's strict settings for a window app, confirmed.
    fn strict_app(sam: &Sam, id: &str) {
        let mut e = AppEntry {
            id: id.into(),
            name: "Steps".into(),
            recommended: PermissionSet::strict_gui(),
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        sam.registry().save_confirmed(&mut e).unwrap();
    }

    /// A reset to a recommendation that adds something rated Think twice
    /// (here the whole network, as an updated AppImage may ask for) waits
    /// for a yes in SAM's own code, whichever front end asks for it:
    /// without one it is refused with `change-needs-yes` and nothing
    /// changes; with one it is made. A reset that only takes away needs no
    /// yes.
    #[test]
    fn a_reset_that_adds_a_risk_waits_for_a_yes() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-reset-1a2b";
        strict_app(&sam, ID);
        let mut e = sam.resolve(ID).unwrap();
        e.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
        sam.registry().save_confirmed(&mut e).unwrap();
        let refused = sam.reset_profile(ID, false, None).unwrap_err();
        assert_eq!(
            sam_core::error::code_of(&refused),
            Some("change-needs-yes"),
            "{refused:#}"
        );
        let kept = sam.resolve(ID).unwrap();
        assert_eq!(kept.profile.permissions, PermissionSet::strict_gui());
        let reset = sam.reset_profile(ID, true, None).unwrap();
        assert_eq!(
            reset.profile.permissions.network.mode,
            sam_core::permissions::NetworkMode::Full
        );
        // Back to a narrower recommendation: no yes needed.
        let mut e = sam.resolve(ID).unwrap();
        e.recommended = PermissionSet::strict_gui();
        sam.registry().save_confirmed(&mut e).unwrap();
        let narrowed = sam.reset_profile(ID, false, None).unwrap();
        assert_eq!(narrowed.profile.permissions, PermissionSet::strict_gui());
    }

    /// A reset tied to the recommendation a page showed (its fingerprint)
    /// is refused with `review-out-of-date` once the recommendation
    /// changed since, even with a yes, and nothing changes: the yes was
    /// given for what the page showed. With the fingerprint of the
    /// recommendation as it is now, the reset is made.
    #[test]
    fn a_reset_for_a_recommendation_no_longer_shown_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-shown-reset-1a2b";
        strict_app(&sam, ID);
        let mut e = sam.resolve(ID).unwrap();
        e.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
        sam.registry().save_confirmed(&mut e).unwrap();
        let shown = sam_storage::fingerprint(&e.recommended).unwrap();
        // Meanwhile an update stores a wider recommendation.
        e.recommended.display.x11 = true;
        sam.registry().save_confirmed(&mut e).unwrap();
        let refused = sam.reset_profile(ID, true, Some(&shown)).unwrap_err();
        assert_eq!(
            sam_core::error::code_of(&refused),
            Some("review-out-of-date"),
            "{refused:#}"
        );
        assert_eq!(
            sam.resolve(ID).unwrap().profile.permissions,
            PermissionSet::strict_gui()
        );
        let now = sam_storage::fingerprint(&e.recommended).unwrap();
        let reset = sam.reset_profile(ID, true, Some(&now)).unwrap();
        assert_eq!(reset.profile.permissions, e.recommended);
    }

    /// Undoing the compatibility step after compatibility mode was turned
    /// off leaves the settings as they are: turning it off put the
    /// settings from before back already. Never the recommendation, which
    /// after an update comes from the new version: neither a failed start
    /// that judges the step on trial nor "Undo repairs" gives the network
    /// such a recommendation asks for.
    #[test]
    fn undoing_the_compatibility_step_after_it_was_turned_off_keeps_the_settings() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-compat-off-1a2b";
        strict_app(&sam, ID);
        sam.apply_suggestion(ID, &crate::repair::compat_step(), true, true)
            .unwrap();
        sam.set_compat(ID, false).unwrap();
        let mut e = sam.resolve(ID).unwrap();
        assert!(!e.profile.compatibility_mode);
        assert!(e.repairs_applied.iter().any(|r| r == "compat"), "{e:?}");
        e.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
        sam.registry().save_confirmed(&mut e).unwrap();
        let settings = PermissionSet::strict_gui();
        assert_eq!(e.profile.permissions, settings);

        let mut judged = sam.resolve(ID).unwrap();
        let undone = crate::repair::judge_trials(&mut judged, false);
        assert!(!undone.is_empty(), "the step was on trial");
        assert_eq!(judged.profile.permissions, settings, "a failed start");

        let back = sam.undo_repairs(ID, false).unwrap();
        assert_eq!(back.profile.permissions, settings, "Undo repairs");
    }

    /// The offer of "your files" read-only for a file directly in the home
    /// changes nothing without the person's yes (`repair --apply` without
    /// `--yes`, or the window's question answered with Cancel, which never
    /// sends it), and with the yes turns on only "your files" read-only.
    #[test]
    fn the_your_files_offer_changes_nothing_without_a_yes() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-your-files-1a2b";
        strict_app(&sam, ID);
        let before = sam.resolve(ID).unwrap().profile.permissions;
        // A fixed home: the runner's own may hold characters where the
        // reading of the app's line ends.
        let home = std::path::Path::new("/home/sam-test-home");
        let offer = crate::repair::analyze_in(
            "EACCES: permission denied, open '/home/sam-test-home/notes.txt'",
            &before,
            None,
            false,
            home,
        )
        .into_iter()
        .find(|s| s.id == "your-files")
        .expect("offered");
        let err = sam.apply_suggestion(ID, &offer, true, false).unwrap_err();
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("repair-needs-yes"),
            "{err:#}"
        );
        assert_eq!(
            sam.resolve(ID).unwrap().profile.permissions,
            before,
            "changed without a yes"
        );
        let after = sam.apply_suggestion(ID, &offer, true, true).unwrap();
        let mut want = before.clone();
        want.filesystem.files = sam_core::permissions::Access::Ro;
        assert_eq!(after.profile.permissions, want);
    }

    /// Switching off the `your-files` step after it lowered "your files"
    /// (it was set read and write by hand before the step was applied)
    /// raises it again: the window's preview marks it and the command
    /// line's refusal without `--yes` says, as every question before "your
    /// files" is raised does, that it also shows places outside the home;
    /// nothing changes before the yes.
    #[test]
    fn switching_off_the_your_files_step_names_places_outside_the_home() {
        use sam_core::permissions::Access;
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-your-files-off-1a2b";
        strict_app(&sam, ID);
        let strict = sam.resolve(ID).unwrap().profile.permissions;
        let offer = crate::repair::analyze_in(
            "EACCES: permission denied, open '/home/sam-test-home/notes.txt'",
            &strict,
            None,
            false,
            std::path::Path::new("/home/sam-test-home"),
        )
        .into_iter()
        .find(|s| s.id == "your-files")
        .expect("offered");
        let mut rw = strict.clone();
        rw.filesystem.files = Access::Rw;
        sam.set_permissions(ID, rw).unwrap();
        let lowered = sam.apply_suggestion(ID, &offer, true, true).unwrap();
        assert_eq!(lowered.profile.permissions.filesystem.files, Access::Ro);
        let preview = crate::repair::switch_off_preview(&lowered, Some("your-files"))
            .expect("the step can be switched off");
        assert!(preview.shows_places_outside_home, "{preview:?}");
        let note = sam_core::permissions::your_files_outside_home_note();
        for step in [Some("your-files"), None] {
            let err = sam.switch_off_steps(ID, step, false, None).unwrap_err();
            assert_eq!(
                sam_core::error::code_of(&err),
                Some("change-needs-yes"),
                "{err:#}"
            );
            assert!(format!("{err:#}").contains(&note), "{step:?}: {err:#}");
            assert_eq!(
                sam.resolve(ID)
                    .unwrap()
                    .profile
                    .permissions
                    .filesystem
                    .files,
                Access::Ro,
                "changed without a yes"
            );
        }
        let (back, _) = sam
            .switch_off_steps(ID, Some("your-files"), true, None)
            .unwrap();
        assert_eq!(back.profile.permissions.filesystem.files, Access::Rw);
        assert!(
            !crate::repair::raises_your_files(&back.profile, &lowered.profile, &back.recommended),
            "lowering is no raise"
        );
    }

    /// Switching off all repair steps by putting back the copy from before
    /// the first step, with compatibility mode on now and in the copy, does
    /// not change "your files" directly; but the copy keeps settings from
    /// before compatibility mode with "your files" read and write where the
    /// settings kept now have none, so turning compatibility mode off later
    /// raises it. The preview marks that and the refusal without `--yes`
    /// says the sentence of every question before "your files" is raised.
    #[test]
    fn switching_off_steps_that_raise_your_files_after_compatibility_mode_names_places() {
        use sam_core::permissions::Access;
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        const ID: &str = "appimage-your-files-compat-1a2b";
        strict_app(&sam, ID);
        let mut e = sam.resolve(ID).unwrap();
        let strict = e.profile.permissions.clone();
        let wide = compatibility_profile(&strict);
        let mut kept_rw = strict.clone();
        kept_rw.filesystem.files = Access::Rw;
        e.profile.permissions = wide.clone();
        e.profile.compatibility_mode = true;
        e.profile.before_compat = Some(strict.clone());
        let mut copy = e.profile.clone();
        copy.before_compat = Some(kept_rw);
        e.repair_backup = Some(copy);
        // A step of SAM 0.1.0, listed by name only: all steps go back to the
        // copy.
        e.repairs_applied = vec!["network".into()];
        sam.registry().save_confirmed(&mut e).unwrap();
        let e = sam.resolve(ID).unwrap();
        assert_eq!(
            crate::repair::switch_off_all(&e),
            Some(crate::repair::SwitchOffAll::Copy)
        );
        let preview = crate::repair::switch_off_preview(&e, None).expect("can switch off");
        assert!(preview.shows_places_outside_home, "{preview:?}");
        let note = sam_core::permissions::your_files_outside_home_note();
        let err = sam.switch_off_steps(ID, None, false, None).unwrap_err();
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("change-needs-yes"),
            "{err:#}"
        );
        assert!(format!("{err:#}").contains(&note), "{err:#}");
        assert_eq!(
            sam.resolve(ID).unwrap().profile,
            e.profile,
            "changed without a yes"
        );
    }

    /// Two repair steps applied at the same time (the window and
    /// `sam-jail repair` from a terminal) are both applied and both
    /// listed. Before, the switches were saved one by one but the list of
    /// applied steps as one value: the later save's list replaced the
    /// earlier one, and the syscall filter stayed off with no record of the
    /// step that turned it off.
    #[test]
    fn two_repair_steps_applied_at_once_are_both_listed() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let sam = Sam::with_paths(paths.clone()).unwrap();
        const ID: &str = "appimage-steps-1a2b";
        strict_app(&sam, ID);
        let other = paths.clone();
        meanwhile(move || {
            Sam::with_paths(other)
                .unwrap()
                .apply_suggestion(ID, &userns_on(), true, true)
                .unwrap();
        });
        sam.apply_suggestion(ID, &seccomp_off(), true, true)
            .unwrap();
        let back = sam.resolve(ID).unwrap();
        let p = &back.profile.permissions.advanced;
        assert!(!p.seccomp_baseline && p.allow_userns, "both steps applied");
        assert_eq!(
            listed(&back),
            ["userns", "seccomp-baseline"],
            "a switch a step changed is not listed as that step"
        );
        assert_eq!(back.repairs_applied, ["userns", "seccomp-baseline"]);
        let undone = sam.undo_repairs(ID, false).unwrap();
        let p = &undone.profile.permissions.advanced;
        assert!(
            p.seccomp_baseline && !p.allow_userns,
            "\"Undo repairs\" turns every step back"
        );
    }

    /// Undoing one repair step while another SAM process applies another
    /// step keeps that other step applied and listed. Before, the undo
    /// saved its list without the new step, while the new step's switch
    /// (the syscall filter off) stayed.
    #[test]
    fn undoing_one_repair_step_keeps_a_step_applied_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let sam = Sam::with_paths(paths.clone()).unwrap();
        const ID: &str = "appimage-undo-1a2b";
        strict_app(&sam, ID);
        sam.apply_suggestion(ID, &userns_on(), true, true).unwrap();
        let other = paths.clone();
        meanwhile(move || {
            Sam::with_paths(other)
                .unwrap()
                .apply_suggestion(ID, &seccomp_off(), true, true)
                .unwrap();
        });
        sam.undo_repair_step(ID, "userns").unwrap();
        let back = sam.resolve(ID).unwrap();
        let p = &back.profile.permissions.advanced;
        assert!(!p.allow_userns, "the undone step is undone");
        assert!(!p.seccomp_baseline, "the step applied meanwhile stays");
        assert_eq!(
            listed(&back),
            ["seccomp-baseline"],
            "the step applied meanwhile is no longer listed"
        );
        let undone = sam.undo_repair_step(ID, "seccomp-baseline").unwrap();
        assert!(undone.profile.permissions.advanced.seccomp_baseline);
    }

    /// "Undo repairs" and a reset made while another SAM process applies a
    /// repair step that adds an argument (`--no-sandbox`, which turns off
    /// the app's own Chromium sandbox) also take off that step's argument.
    /// Before, both worked on a copy read before that step was saved: the
    /// argument on disk stayed, and the lists that named the step were
    /// saved empty.
    #[test]
    fn undoing_repairs_or_a_reset_turns_back_an_argument_a_step_added_meanwhile() {
        let no_sandbox = || Suggestion {
            action: FixAction::AddArg {
                value: "--no-sandbox".into(),
            },
            ..step("chromium-no-sandbox", "", "")
        };
        type Writer = fn(&Sam, &str) -> Result<AppEntry>;
        let writers: [(&str, Writer); 2] = [
            ("\"Undo repairs\"", |s, id| s.undo_repairs(id, false)),
            ("a reset", |s, id| s.reset_profile(id, true, None)),
        ];
        for (what, write) in writers {
            let t = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(t.path());
            let sam = Sam::with_paths(paths.clone()).unwrap();
            const ID: &str = "appimage-args-1a2b";
            strict_app(&sam, ID);
            sam.apply_suggestion(ID, &userns_on(), true, true).unwrap();
            let other = paths.clone();
            let step = no_sandbox();
            meanwhile(move || {
                Sam::with_paths(other)
                    .unwrap()
                    .apply_suggestion(ID, &step, true, true)
                    .unwrap();
            });
            write(&sam, ID).unwrap();
            let back = sam.resolve(ID).unwrap();
            assert!(
                !back.profile.args.iter().any(|a| a == "--no-sandbox"),
                "{what}: --no-sandbox stays on; the steps still listed: {:?}",
                listed(&back)
            );
            assert!(
                back.applied_repairs.is_empty() && back.repairs_applied.is_empty(),
                "{what}"
            );
            assert!(!back.profile.permissions.advanced.allow_userns, "{what}");
        }
    }

    /// Confirming from the app's page (`sam-jail review --seen`) checks
    /// what the page showed on the record as it is under the record lock:
    /// a "look at it first" mark another SAM process saves after the page
    /// was drawn and before the confirmation takes the lock makes the
    /// confirmation fail with `review-out-of-date`, and the mark stays.
    /// Checked before the lock was taken, the confirmation cleared a mark
    /// nobody saw.
    #[test]
    fn a_confirmation_from_the_page_never_clears_a_mark_saved_before_its_lock() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let sam = Sam::with_paths(paths.clone()).unwrap();
        const ID: &str = "appimage-shown-1a2b";
        let mut e = AppEntry {
            id: ID.into(),
            name: "Shown".into(),
            ..Default::default()
        };
        sam.registry().save_confirmed(&mut e).unwrap();
        let shown = sam_storage::review_fingerprint(&sam.resolve(ID).unwrap()).unwrap();
        let other = paths.clone();
        meanwhile(move || {
            Sam::with_paths(other)
                .unwrap()
                .update_record(ID, |f| f.content_changed_outside = true)
                .unwrap();
        });
        let err = sam
            .mark_reviewed_as_shown(ID, Some(&shown))
            .expect_err("a mark the page never showed was confirmed");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("review-out-of-date"),
            "{err:#}"
        );
        let back = sam.resolve(ID).unwrap();
        assert!(back.content_changed_outside, "the mark stays");
        assert!(!back.reviewed, "nothing is confirmed");
    }
}

#[cfg(test)]
mod tmp_grant_tests {
    use super::*;
    use sam_core::error::code_of;

    const ID: &str = "appimage-grants-1a2b";

    /// A confirmed record with SAM's strict settings and these extra
    /// folders, saved as an older record would be (no check on the way).
    fn app(sam: &Sam, read: &[&str], write: &[&str]) -> AppEntry {
        let mut e = AppEntry {
            id: ID.into(),
            name: "Grants".into(),
            recommended: PermissionSet::strict_gui(),
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        let f = &mut e.profile.permissions.filesystem;
        f.custom_read = read.iter().map(|x| x.to_string()).collect();
        f.custom_write = write.iter().map(|x| x.to_string()).collect();
        sam.registry().save_confirmed(&mut e).unwrap();
        sam.resolve(ID).unwrap()
    }

    fn refused<T: std::fmt::Debug>(what: &str, r: Result<T>) {
        let err = r.expect_err(what);
        assert_eq!(code_of(&err), Some("tmp-grant-refused"), "{what}: {err:#}");
    }

    fn with_tmp(p: &PermissionSet, path: &str) -> PermissionSet {
        let mut p = p.clone();
        p.filesystem.custom_read.push(path.into());
        p
    }

    /// Every way to change an app's settings refuses a new grant of /tmp
    /// or of a known socket folder in it (tmux, SSH, the X server …),
    /// also after a yes, and changes nothing: one setting, a whole set, a
    /// change of some, several apps at once and their undo, a preset, a
    /// hint, and adding an app with adjusted settings or a preset (owner
    /// decision 10 of 2026-11-23).
    #[test]
    fn every_way_to_change_settings_refuses_a_new_tmp_grant() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let e = app(&sam, &["/a"], &[]);
        let start = e.profile.permissions.clone();
        let unchanged = |what: &str| {
            assert_eq!(
                sam.resolve(ID).unwrap().profile.permissions,
                start,
                "{what}"
            );
        };
        refused(
            "set",
            sam.set_permission(ID, "filesystem.custom_read", "/a, /tmp"),
        );
        unchanged("set");
        refused(
            "profile set",
            sam.set_permissions(ID, with_tmp(&start, "/tmp/.X11-unix")),
        );
        unchanged("profile set");
        refused(
            "profile change",
            sam.change_permissions(ID, with_tmp(&start, "//tmp")),
        );
        unchanged("profile change");
        refused(
            "group set",
            sam.group_change(
                "filesystem.custom_write",
                "/tmp/tmux-1000",
                &[ID.into()],
                false,
            ),
        );
        refused(
            "group set, dry run",
            sam.group_change(
                "filesystem.custom_write",
                "/tmp/tmux-1000",
                &[ID.into()],
                true,
            ),
        );
        unchanged("group set");
        let mut undo = BTreeMap::new();
        undo.insert(
            ID.to_string(),
            PermissionChange {
                from: start.clone(),
                to: with_tmp(&start, "/tmp"),
            },
        );
        refused("group restore", sam.group_restore(undo.clone(), |_| Ok(())));
        refused(
            "group restore after a yes",
            sam.group_restore(undo, |c| crate::gate::confirm(c, true)),
        );
        unchanged("group restore");
        let preset = Preset {
            name: "Shares tmp".into(),
            permissions: with_tmp(&start, "/tmp"),
            ..Default::default()
        };
        fs::create_dir_all(sam.paths.presets_dir()).unwrap();
        fs::write(
            sam.paths.presets_dir().join("shares-tmp.toml"),
            sam_storage::preset_to_toml(&preset).unwrap(),
        )
        .unwrap();
        let err = sam.apply_preset(ID, "Shares tmp", true, None).unwrap_err();
        assert_eq!(code_of(&err), Some("tmp-grant-refused"), "{err:#}");
        assert!(format!("{err:#}").contains("Shares tmp"), "{err:#}");
        unchanged("preset apply");
        let hint = Suggestion {
            id: "folder".into(),
            title: "folder".into(),
            explanation: String::new(),
            action: FixAction::Add {
                key: "filesystem.custom_read".into(),
                value: "/tmp".into(),
            },
            risk: RiskLevel::Dangerous,
            from_app_output: false,
        };
        refused("a hint", sam.apply_suggestion(ID, &hint, true, true));
        unchanged("a hint");
        let missing = t.path().join("New.AppImage");
        let adjusted = AddOptions {
            permissions: Some(with_tmp(&PermissionSet::strict_gui(), "/tmp")),
            ..Default::default()
        };
        refused("add with settings", sam.add(&missing, &adjusted));
        let with_preset = AddOptions {
            preset: Some("Shares tmp".into()),
            ..Default::default()
        };
        refused("add with a preset", sam.add(&missing, &with_preset));
        assert_eq!(sam.registry().list().unwrap().len(), 1, "nothing added");
        // A new folder written relative is refused by its own code.
        let err = sam
            .set_permission(ID, "filesystem.custom_read", "/a, ../../../../tmp")
            .unwrap_err();
        assert_eq!(code_of(&err), Some("relative-grant-refused"), "{err:#}");
        unchanged("a relative folder");
        // Another folder in /tmp is no such grant.
        sam.set_permission(ID, "filesystem.custom_read", "/a, /tmp/exchange")
            .unwrap();
    }

    /// An older grant of /tmp stays through every change that puts back
    /// what the record held: compatibility mode on and off (also when the
    /// grant was taken out while it was on, by the switch or as a repair
    /// step undone), a repair step and its undo, an undo of all steps (also
    /// of an older record that keeps only its whole profile), and another
    /// setting changed. A reset takes SAM's recommendation, which names no
    /// extra folder.
    #[test]
    fn turning_compatibility_off_and_undoing_keep_an_older_tmp_grant() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, &["/tmp"], &[]);
        let still = |what: &str| {
            let back = sam.resolve(ID).unwrap();
            assert!(
                back.profile
                    .permissions
                    .filesystem
                    .custom_read
                    .contains(&"/tmp".to_string()),
                "{what}: {:?}",
                back.profile.permissions.filesystem
            );
        };
        sam.set_compat(ID, true).unwrap();
        still("compatibility mode on");
        sam.set_compat(ID, false).unwrap();
        still("compatibility mode off");
        // Taken out while compatibility mode is on, the grant comes back
        // with the settings from before when it is turned off: that is no
        // new grant, and refusing it would keep the app in that mode.
        sam.set_compat(ID, true).unwrap();
        sam.set_permission(ID, "filesystem.custom_read", "")
            .unwrap();
        sam.set_compat(ID, false).unwrap();
        still("the settings from before compatibility mode");
        sam.set_permission(ID, "devices.gpu", "true").unwrap();
        still("another setting");
        let step = Suggestion {
            id: "userns".into(),
            title: "userns".into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: "advanced.allow_userns".into(),
                value: "true".into(),
            },
            risk: RiskLevel::Medium,
            from_app_output: false,
        };
        sam.apply_suggestion(ID, &step, true, true).unwrap();
        sam.undo_repair_step(ID, "userns").unwrap();
        still("one step undone");
        sam.apply_suggestion(ID, &step, true, true).unwrap();
        sam.undo_repairs(ID, false).unwrap();
        still("all steps undone");
        // Compatibility mode as a repair step, the grant taken out while it
        // is on, then that step undone: the settings from before come back,
        // with a yes, since the grant it brings back is rated Dangerous.
        sam.apply_suggestion(ID, &crate::repair::compat_step(), true, true)
            .unwrap();
        sam.set_permission(ID, "filesystem.custom_read", "")
            .unwrap();
        sam.switch_off_steps(ID, Some("compat"), true, None)
            .unwrap();
        still("the compatibility step undone");
        // An older record that keeps only its whole profile from before the
        // first step: undoing all steps puts it back, with a yes, since
        // the grant it brings back is rated Dangerous (switching repair
        // steps off asks before it loosens something rated Think twice or
        // Dangerous, owner decisions 13 of 2026-11-23 and A of 2026-11-25).
        let mut e = sam.resolve(ID).unwrap();
        e.repair_backup = Some(e.profile.clone());
        e.applied_repairs.clear();
        e.repairs_applied.clear();
        e.profile.permissions.filesystem.custom_read.clear();
        sam.registry().save_confirmed(&mut e).unwrap();
        sam.undo_repairs(ID, true).unwrap();
        still("an older record's undo of all steps");
        let back = sam.reset_profile(ID, true, None).unwrap();
        let f = &back.profile.permissions.filesystem;
        assert!(
            f.custom_read.is_empty() && f.custom_write.is_empty(),
            "{f:?}"
        );
        let rec = sam_profile::recommend(&Default::default(), "New.AppImage", None).permissions;
        assert!(rec.filesystem.custom_read.is_empty() && rec.filesystem.custom_write.is_empty());
    }

    /// Once an older grant of /tmp is replaced by the folder of the app's
    /// own, no undo brings it back: not the step's own undo, not an undo of
    /// all steps (also of an older record), not a failed start (the step is
    /// never on trial, and nothing is reported undone), and not turning
    /// compatibility mode off.
    #[test]
    fn no_undo_brings_tmp_back() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let own = sam_core::places::own_tmp_folder(ID)
            .to_string_lossy()
            .into_owned();
        let check = |e: &AppEntry, what: &str| {
            let f = &e.profile.permissions.filesystem;
            assert_eq!(f.custom_write, vec![own.clone()], "{what}");
        };
        let replace = |sam: &Sam| {
            let e = sam.resolve(ID).unwrap();
            let hint = crate::repair::first_run_hints(&e)
                .into_iter()
                .find(|h| h.id == "tmp-own-folder")
                .expect("the hint");
            sam.apply_suggestion(ID, &hint, true, true).unwrap()
        };
        app(&sam, &[], &["/tmp"]);
        replace(&sam);
        check(
            &sam.undo_repair_step(ID, "tmp-own-folder").unwrap(),
            "its undo",
        );
        app(&sam, &[], &["/tmp"]);
        replace(&sam);
        check(&sam.undo_repairs(ID, false).unwrap(), "undo of all steps");
        app(&sam, &[], &["/tmp"]);
        let mut e = replace(&sam);
        assert!(
            e.applied_repairs.iter().all(|r| !r.on_trial),
            "a safety step is never on trial"
        );
        assert!(
            crate::repair::judge_trials(&mut e, false).is_empty(),
            "a failed start reports nothing undone"
        );
        check(&e, "a failed start");
        app(&sam, &[], &["/tmp"]);
        sam.set_compat(ID, true).unwrap();
        replace(&sam);
        check(
            &sam.set_compat(ID, false).unwrap(),
            "compatibility mode off",
        );
        // An older record in compatibility mode that keeps only its whole
        // profile from before the first step: the hint replaces the grant
        // there too, so undoing all steps and then turning compatibility
        // mode off bring nothing back.
        app(&sam, &[], &["/tmp"]);
        sam.set_compat(ID, true).unwrap();
        let mut e = sam.resolve(ID).unwrap();
        e.repair_backup = Some(e.profile.clone());
        sam.registry().save_confirmed(&mut e).unwrap();
        let hint = crate::repair::first_run_hints(&e)
            .into_iter()
            .find(|h| h.id == "tmp-own-folder")
            .unwrap();
        sam.apply_suggestion(ID, &hint, false, true).unwrap();
        sam.undo_repairs(ID, false).unwrap();
        check(
            &sam.set_compat(ID, false).unwrap(),
            "an older record's undo, then compatibility mode off",
        );
    }

    /// The folder of an app's own is made for this account only (mode
    /// 0700) in a base folder with the sticky bit; one that is there and
    /// only this account can open is kept with what it holds.
    #[test]
    fn the_folder_of_its_own_is_made_for_you_only_at_each_start() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let t = tempfile::tempdir().unwrap();
        // Where links on the way are resolved already, as the sandbox
        // resolves a grant.
        let base = fs::canonicalize(t.path()).unwrap().join("tmp");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let folder = base.join("sam-appimage-grants-1a2b");
        make_own_tmp_folder_in(
            &base,
            uid,
            uid,
            &folder,
            std::slice::from_ref(&folder),
            "Grants",
        )
        .unwrap();
        let m = fs::symlink_metadata(&folder).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.mode() & 0o7777, 0o700);
        assert_eq!(m.uid(), uid);
        fs::write(folder.join("kept"), "x").unwrap();
        make_own_tmp_folder_in(
            &base,
            uid,
            uid,
            &folder,
            std::slice::from_ref(&folder),
            "Grants",
        )
        .unwrap();
        assert!(folder.join("kept").exists(), "an existing folder is kept");
    }

    /// Every start makes the folder of the app's own in /tmp (the
    /// container's own) when the app's folders name it in any form, for
    /// this account only, before the sandbox check; an app that does not
    /// name it gets none.
    #[test]
    fn every_start_makes_the_folder_of_its_own_in_tmp() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        let mut sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        sam.config.security.check_before_launch = false;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = format!("appimage-starts-{}-{nanos}", std::process::id());
        let own = sam_core::places::own_tmp_folder(&id);
        let mut e = AppEntry {
            id: id.clone(),
            name: "Starts".into(),
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        e.profile.permissions.filesystem.custom_read = vec!["/tmp/exchange".into()];
        let host = sam_core::sandbox::sample_context().host;
        sam.check_before_start(&mut e, &host).unwrap();
        assert!(!own.exists(), "an app that does not name it gets none");
        e.profile.permissions.filesystem.custom_write = vec![format!("/tmp//./sam-{id}/")];
        sam.check_before_start(&mut e, &host).unwrap();
        let m = fs::symlink_metadata(&own).unwrap();
        fs::remove_dir(&own).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.mode() & 0o7777, 0o700);
        // SAFETY: getuid has no preconditions and cannot fail.
        assert_eq!(m.uid(), unsafe { libc::getuid() });
    }

    /// A folder of the app's own that other accounts can open, one that is
    /// a link, a grant of it that leads elsewhere through a link on the
    /// way, one owned by another account, and a base folder without the
    /// sticky bit or owned by another account each stop the start, and
    /// nothing is changed or removed.
    #[test]
    fn a_folder_of_its_own_that_others_can_open_or_that_is_a_link_stops_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        // Where links on the way are resolved already, as the sandbox
        // resolves a grant.
        let base = fs::canonicalize(t.path()).unwrap().join("tmp");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let folder = base.join("sam-appimage-grants-1a2b");
        let stops = |base_owner: u32, uid: u32, what: &str| {
            let err = make_own_tmp_folder_in(&base, base_owner, uid, &folder, &[], "Grants")
                .expect_err(what);
            assert_eq!(
                code_of(&err),
                Some("own-tmp-folder-unsafe"),
                "{what}: {err:#}"
            );
            err.to_string()
        };
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        let text = stops(uid, uid, "others can open it");
        assert!(text.contains(&folder.display().to_string()), "{text}");
        assert_eq!(
            fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o755,
            "left as it was"
        );
        fs::remove_dir(&folder).unwrap();
        let elsewhere = t.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        stops(uid, uid, "a link");
        assert!(fs::symlink_metadata(&folder)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&folder).unwrap();
        // A grant of it through a link on the way that leads elsewhere
        // (`base/x/../sam-<id>` with `x` a link to a folder outside base):
        // the sandbox would mount another place than the folder checked.
        let deep = elsewhere.join("deep");
        fs::create_dir(&deep).unwrap();
        std::os::unix::fs::symlink(&deep, base.join("x")).unwrap();
        let through = base.join("x/../sam-appimage-grants-1a2b");
        let err = make_own_tmp_folder_in(&base, uid, uid, &folder, &[through], "Grants")
            .expect_err("a grant through a link");
        assert_eq!(code_of(&err), Some("own-tmp-folder-unsafe"), "{err:#}");
        assert!(
            err.to_string()
                .contains("does not lead to the app's own folder"),
            "{err}"
        );
        // The same folder named plainly is fine.
        make_own_tmp_folder_in(
            &base,
            uid,
            uid,
            &folder,
            std::slice::from_ref(&folder),
            "Grants",
        )
        .unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::remove_file(base.join("x")).unwrap();
        let text = stops(uid, uid.wrapping_add(1), "another account's folder");
        assert!(text.contains("belongs to another account"), "{text}");
        fs::remove_dir(&folder).unwrap();
        stops(uid.wrapping_add(1), uid, "a base folder of another account");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
        let text = stops(uid, uid, "a base folder without the sticky bit");
        assert!(
            text.contains("does not keep each user's folders apart"),
            "{text}"
        );
        assert!(!folder.exists(), "nothing made");
    }
}

#[cfg(test)]
mod repeated_step_tests {
    use super::*;

    const ID: &str = "appimage-again-1a2b";

    /// The two steps that add one more entry each time they are applied:
    /// the id, the list they add to, an entry the person had before the
    /// first step, and the two entries two failed starts asked for.
    const STEPS: [(&str, &str, [&str; 3]); 2] = [
        (
            "grant-folder",
            "filesystem.custom_write",
            ["~/Before", "~/Projects/A", "~/Projects/B"],
        ),
        (
            "dbus-name",
            "dbus.session.allow",
            ["org.example.Before", "org.example.One", "org.example.Two"],
        ),
    ];

    /// The step as a finding from what the app printed offers it.
    fn add(id: &str, key: &str, value: &str) -> Suggestion {
        Suggestion {
            id: id.into(),
            title: id.into(),
            explanation: String::new(),
            action: FixAction::Add {
                key: key.into(),
                value: value.into(),
            },
            risk: RiskLevel::High,
            from_app_output: true,
        }
    }

    fn list(e: &AppEntry, key: &str) -> Vec<String> {
        serde_json::from_value(e.profile.permissions.get_key(key).unwrap()).unwrap()
    }

    /// A confirmed record with SAM's strict settings plus `before` in `key`.
    fn app(sam: &Sam, key: &str, before: &str) {
        let mut e = AppEntry {
            id: ID.into(),
            name: "Again".into(),
            recommended: PermissionSet::strict_gui(),
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        e.profile
            .permissions
            .set_key(key, &serde_json::to_string(&[before]).unwrap())
            .unwrap();
        sam.registry().save_confirmed(&mut e).unwrap();
    }

    /// The step applied for the first entry, then again for the second, as
    /// two failed starts in a row offer it (the window's finding row, or
    /// `sam-jail repair --apply`).
    fn applied_twice(sam: &Sam, (id, key, [before, one, two]): (&str, &str, [&str; 3])) {
        app(sam, key, before);
        sam.apply_suggestion(ID, &add(id, key, one), true, true)
            .unwrap();
        sam.apply_suggestion(ID, &add(id, key, two), true, true)
            .unwrap();
        let e = sam.resolve(ID).unwrap();
        assert!(list(&e, key).iter().any(|x| x == two), "{id}: applied");
    }

    /// "Undo repairs" after a step was applied for a second folder or
    /// service takes back both, and keeps what was there before the first
    /// step. Before, the second apply wrote no record: the undo took back
    /// the first folder only, and the second stayed writable with no step
    /// listed to switch it off.
    #[test]
    fn undo_repairs_takes_back_a_step_applied_again_for_another_folder_or_service() {
        for step in STEPS {
            let (id, key, [before, one, two]) = step;
            let t = tempfile::tempdir().unwrap();
            let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
            applied_twice(&sam, step);
            let back = sam.undo_repairs(ID, false).unwrap();
            let now = list(&back, key);
            assert!(
                !now.iter().any(|x| x == one || x == two),
                "{id}: still granted after \"Undo repairs\": {now:?}"
            );
            assert!(now.iter().any(|x| x == before), "{id}: {now:?}");
            assert!(back.repairs_applied.is_empty() && back.applied_repairs.is_empty());
        }
    }

    /// Switching off a step applied for two folders or services takes back
    /// both; the step is no longer listed, and what was there before the
    /// first step stays. Before, only the first apply was taken back.
    #[test]
    fn switching_off_a_step_applied_twice_takes_back_both_folders_or_services() {
        for step in STEPS {
            let (id, key, [before, one, two]) = step;
            let t = tempfile::tempdir().unwrap();
            let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
            applied_twice(&sam, step);
            let back = sam.undo_repair_step(ID, id).unwrap();
            let now = list(&back, key);
            assert!(
                !now.iter().any(|x| x == one || x == two),
                "{id}: still granted after switching the step off: {now:?}"
            );
            assert!(now.iter().any(|x| x == before), "{id}: {now:?}");
            assert!(
                !back.repairs_applied.iter().any(|r| r == id) && back.applied_repairs.is_empty(),
                "{id}: still listed: {:?}",
                back.repairs_applied
            );
        }
    }

    /// A failed start with a step applied twice on trial takes back both
    /// applies and leaves nothing listed, as SAM's trial of repair steps
    /// promises for a step that did not help.
    #[test]
    fn a_failed_start_undoes_both_applies_of_a_step_on_trial() {
        let step = STEPS[0];
        let (_, key, [before, one, two]) = step;
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        applied_twice(&sam, step);
        let mut e = sam.resolve(ID).unwrap();
        let undone = crate::repair::judge_trials(&mut e, false);
        assert_eq!(undone, ["grant-folder"], "named once");
        let now = list(&e, key);
        assert!(!now.iter().any(|x| x == one || x == two), "{now:?}");
        assert!(now.iter().any(|x| x == before), "{now:?}");
        assert!(e.repairs_applied.is_empty() && e.applied_repairs.is_empty());
    }

    /// When the start after the first apply worked (the step is kept) and
    /// the step applied again for another folder fails its trial, only the
    /// second apply is taken back: the first folder stays and the step
    /// stays listed, so its switch and the list agree. The step is still
    /// on, so it is neither named as switched off nor marked as tried.
    #[test]
    fn a_step_applied_again_that_fails_its_trial_keeps_the_first_apply_listed() {
        let (id, key, [before, one, two]) = STEPS[0];
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, key, before);
        sam.apply_suggestion(ID, &add(id, key, one), true, true)
            .unwrap();
        let mut e = sam.resolve(ID).unwrap();
        crate::repair::judge_trials(&mut e, true);
        sam.registry().save_confirmed(&mut e).unwrap();
        sam.apply_suggestion(ID, &add(id, key, two), true, true)
            .unwrap();
        let mut e = sam.resolve(ID).unwrap();
        let undone = crate::repair::judge_trials(&mut e, false);
        let now = list(&e, key);
        assert!(!now.iter().any(|x| x == two), "{now:?}");
        assert!(now.iter().any(|x| x == one), "the kept apply: {now:?}");
        assert_eq!(e.repairs_applied, [id], "still listed");
        assert_eq!(e.applied_repairs.len(), 1);
        assert!(undone.is_empty(), "named as switched off: {undone:?}");
        assert!(e.tried_repairs.is_empty(), "{:?}", e.tried_repairs);
    }

    /// Compatibility mode keeps the settings from before it, and turning it
    /// off puts them back. A folder a step added and that was taken back
    /// meanwhile (switching the step off, "Undo repairs", a failed start)
    /// is taken out of that kept copy too, so turning compatibility mode
    /// off later brings neither folder back. Before, both came back, with
    /// no step left to switch them off. The same with the compatibility
    /// step applied between the two applies.
    #[test]
    fn turning_compatibility_mode_off_after_an_undo_brings_no_folder_back() {
        type Undo = fn(&Sam, &str);
        let undos: [(&str, Undo); 3] = [
            ("\"Undo repairs\"", |s, _| {
                s.undo_repairs(ID, false).unwrap();
            }),
            ("switching the step off", |s, id| {
                s.undo_repair_step(ID, id).unwrap();
            }),
            ("a failed start", |s, _| {
                let mut e = s.resolve(ID).unwrap();
                crate::repair::judge_trials(&mut e, false);
                s.registry().save_confirmed(&mut e).unwrap();
            }),
        ];
        let (id, key, [before, one, two]) = STEPS[0];
        for (what, undo) in undos {
            let t = tempfile::tempdir().unwrap();
            let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
            applied_twice(&sam, STEPS[0]);
            sam.set_compat(ID, true).unwrap();
            undo(&sam, id);
            let back = sam.set_compat(ID, false).unwrap();
            let now = list(&back, key);
            assert!(
                !now.iter().any(|x| x == one || x == two),
                "{what}: back after compatibility mode was turned off: {now:?}"
            );
            assert!(now.iter().any(|x| x == before), "{what}: {now:?}");
        }
        // The compatibility step between the two applies.
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, key, before);
        sam.apply_suggestion(ID, &add(id, key, one), true, true)
            .unwrap();
        sam.apply_suggestion(ID, &crate::repair::compat_step(), true, true)
            .unwrap();
        sam.apply_suggestion(ID, &add(id, key, two), true, true)
            .unwrap();
        sam.undo_repair_step(ID, id).unwrap();
        let back = sam.undo_repair_step(ID, "compat").unwrap();
        let now = list(&back, key);
        assert!(!now.iter().any(|x| x == one || x == two), "{now:?}");
        assert!(now.iter().any(|x| x == before), "{now:?}");
    }

    /// A step that sets one switch (here X11) and is taken back while
    /// compatibility mode is on, by switching the step off or by "Undo
    /// repairs", is taken back in the settings kept for compatibility mode
    /// too: turning compatibility mode off afterwards leaves the switch as
    /// it was before the step. Before, turning it off put the kept copy
    /// back, with X11 on and no step left to switch it off.
    #[test]
    fn turning_compatibility_mode_off_after_an_undo_brings_no_setting_back() {
        let x11 = Suggestion {
            id: "x11".into(),
            title: "x11".into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: "display.x11".into(),
                value: "true".into(),
            },
            risk: RiskLevel::High,
            from_app_output: false,
        };
        type Undo = fn(&Sam);
        let undos: [(&str, Undo); 2] = [
            ("switching the step off", |s| {
                s.undo_repair_step(ID, "x11").unwrap();
            }),
            ("\"Undo repairs\"", |s| {
                s.undo_repairs(ID, false).unwrap();
            }),
        ];
        for (what, undo) in undos {
            let t = tempfile::tempdir().unwrap();
            let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
            app(&sam, STEPS[0].1, STEPS[0].2[0]);
            assert!(!sam.resolve(ID).unwrap().profile.permissions.display.x11);
            sam.apply_suggestion(ID, &x11, true, true).unwrap();
            sam.set_compat(ID, true).unwrap();
            undo(&sam);
            let back = sam.set_compat(ID, false).unwrap();
            assert!(
                !back.profile.permissions.display.x11,
                "{what}: X11 is back after compatibility mode was turned off"
            );
        }
    }

    /// Compatibility mode applied as a repair step keeps the settings from
    /// before it, and switching that step off, alone or with "Undo
    /// repairs", puts them all back while the mode is still on, as turning
    /// compatibility mode off does: a folder taken out while it was on is
    /// writable again. This is the one exception to "each step takes back
    /// only what it changed", which the page, the command line's help and
    /// the guide name. A writable folder is rated Think twice, so switching
    /// the step off waits for a yes, as switching repair steps off does for
    /// whatever it turns on that is rated Think twice or Dangerous: without
    /// it, nothing changes (code `change-needs-yes`). Turning compatibility
    /// mode off with its own switch does not ask. Before, the folder came
    /// back with no question.
    #[test]
    fn switching_off_compatibility_mode_as_a_step_puts_back_the_settings_from_before_it() {
        let (_, key, [before, ..]) = STEPS[0];
        for (what, step) in [
            ("switching the step off", Some("compat")),
            ("\"Undo repairs\"", None),
        ] {
            let t = tempfile::tempdir().unwrap();
            let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
            app(&sam, key, before);
            sam.apply_suggestion(ID, &crate::repair::compat_step(), true, true)
                .unwrap();
            sam.set_permission(ID, key, "").unwrap();
            let err = sam
                .switch_off_steps(ID, step, false, None)
                .expect_err("the folder came back without a yes");
            assert_eq!(
                sam_core::error::code_of(&err),
                Some("change-needs-yes"),
                "{what} without a yes: {err:#}"
            );
            let kept = sam.resolve(ID).unwrap();
            assert!(
                kept.profile.compatibility_mode && list(&kept, key).is_empty(),
                "{what} without a yes: something changed"
            );
            let (back, _) = sam.switch_off_steps(ID, step, true, None).unwrap();
            assert_eq!(
                list(&back, key),
                [before],
                "{what} with a yes: the folder taken out while compatibility mode was on"
            );
            assert!(!back.profile.compatibility_mode, "{what}");
        }
    }

    /// Switching off repair steps with the fingerprint a page showed
    /// ([`crate::repair::switch_off_preview`]) switches them off as shown;
    /// once the settings changed since, the same fingerprint is refused
    /// with `review-out-of-date` and nothing changes, also with a yes, so a
    /// yes given on a page never covers what it did not show. The preview
    /// names what the switch-off then refuses without a yes.
    #[test]
    fn a_yes_to_switch_off_steps_covers_only_what_the_page_showed() {
        let (_, key, [before, ..]) = STEPS[0];
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, key, before);
        sam.apply_suggestion(ID, &crate::repair::compat_step(), true, true)
            .unwrap();
        sam.set_permission(ID, key, "").unwrap();
        let shown = crate::repair::switch_off_preview(&sam.resolve(ID).unwrap(), Some("compat"))
            .expect("a preview of switching off the compatibility mode step");
        assert!(
            shown.adds.iter().any(|a| a.contains(before)),
            "the preview does not name the folder that comes back: {:?}",
            shown.adds
        );
        // Meanwhile the person switches the network off.
        sam.set_permission(ID, "network.mode", "none").unwrap();
        let read = sam.resolve(ID).unwrap();
        let err = sam
            .switch_off_steps(ID, Some("compat"), true, Some(&shown.fingerprint))
            .expect_err("a yes for what the page showed covered settings changed since");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("review-out-of-date"),
            "{err:#}"
        );
        assert_eq!(
            sam.resolve(ID).unwrap().profile,
            read.profile,
            "a refused switch-off changed something"
        );
        let now = crate::repair::switch_off_preview(&read, Some("compat")).unwrap();
        let (back, _) = sam
            .switch_off_steps(ID, Some("compat"), true, Some(&now.fingerprint))
            .unwrap();
        assert_eq!(list(&back, key), [before], "switched off as shown");
    }

    /// A record saved by SAM 0.1.0 lists a step by id with no record of
    /// its own, and while it is listed, "Undo repairs" puts back the copy
    /// from before the first step.
    /// Applying the step again there writes no record either, so the undo
    /// still puts back that copy and no folder outlives it. A record of
    /// the second apply alone would switch the undo to taking back that
    /// record only, and the folder the 0.1.0 step added would stay. The
    /// same beside a newer step with a record of its own:
    /// `old_record_tests::a_step_of_sam_0_1_0_applied_again_beside_a_newer_step_goes_with_the_copy`.
    #[test]
    fn a_step_listed_by_sam_0_1_0_and_applied_again_is_still_undone_from_the_copy() {
        let (id, key, [before, one, two]) = STEPS[0];
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, key, before);
        let mut e = sam.resolve(ID).unwrap();
        e.repair_backup = Some(e.profile.clone());
        e.profile
            .permissions
            .set_key(key, &serde_json::to_string(&[before, one]).unwrap())
            .unwrap();
        e.repairs_applied = vec![id.into()];
        e.applied_repairs.clear();
        sam.registry().save_confirmed(&mut e).unwrap();

        sam.apply_suggestion(ID, &add(id, key, two), true, true)
            .unwrap();
        let e = sam.resolve(ID).unwrap();
        assert!(e.applied_repairs.is_empty(), "{:?}", e.applied_repairs);
        assert_eq!(e.repairs_applied, [id]);
        let back = sam.undo_repairs(ID, false).unwrap();
        let now = list(&back, key);
        assert_eq!(now, [before], "the copy from before the first step");
    }

    /// Applying a step for a folder it already granted changes nothing and
    /// adds no second record: the step has one record, and switching it
    /// off takes the folder back once.
    #[test]
    fn applying_the_same_folder_twice_adds_no_second_record() {
        let (id, key, [before, one, _]) = STEPS[0];
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        app(&sam, key, before);
        sam.apply_suggestion(ID, &add(id, key, one), true, true)
            .unwrap();
        sam.apply_suggestion(ID, &add(id, key, one), true, true)
            .unwrap();
        let e = sam.resolve(ID).unwrap();
        assert_eq!(e.applied_repairs.len(), 1, "{:?}", e.applied_repairs);
        assert_eq!(e.repairs_applied, [id]);
    }
}

/// Records saved by SAM 0.1.0, which listed an applied repair step only by
/// its id (`repairs_applied`) next to one copy of the settings from before
/// the first step (`repair_backup`), with nothing about what each step
/// changed: their steps are switched off together, by putting that copy
/// back, also beside newer steps (owner decision C of 2026-11-30). The
/// records are written as raw JSON in the shape SAM 0.1.0 wrote.
#[cfg(test)]
mod old_record_tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "appimage-older-1a2b";
    const NO_SANDBOX: &str = "--no-sandbox";

    /// SAM's strict settings for a window app, as a profile.
    fn strict() -> SandboxProfile {
        SandboxProfile {
            permissions: PermissionSet::strict_gui(),
            ..Default::default()
        }
    }

    /// A profile as SAM 0.1.0 wrote it (`v0.1.0:crates/sam-core/src/model.rs`):
    /// `before_compat` only when it is set.
    fn profile_json(p: &SandboxProfile) -> serde_json::Value {
        let mut v = json!({
            "permissions": p.permissions,
            "preset": p.preset,
            "compatibility_mode": p.compatibility_mode,
            "args": p.args,
            "user_modified": p.user_modified,
        });
        if let Some(kept) = &p.before_compat {
            v["before_compat"] = json!(kept);
        }
        v
    }

    /// A new SAM whose apps folder holds the app as SAM 0.1.0 saved it: no
    /// format, no checksum, no step records; the copy from before the first
    /// step (`before`) as a profile or null, the steps `ids` listed by name,
    /// the profile `now` after them, and SAM's strict recommendation.
    fn sam_with_old(
        before: Option<&SandboxProfile>,
        now: &SandboxProfile,
        ids: &[&str],
    ) -> (tempfile::TempDir, Sam) {
        let record = json!({
            "id": ID,
            "name": "Older",
            "source_path": format!("/home/u/Apps/{ID}.AppImage"),
            "appimage_type": "type2",
            "added_at": 1_763_100_000,
            "updated_at": 1_763_100_000,
            "last_launched": null,
            "state": "ready",
            "category": "utility",
            "recommended": PermissionSet::strict_gui(),
            "recommendation_notes": [],
            "profile": profile_json(now),
            "reviewed": true,
            "pending_changes": [],
            "last_launch": null,
            "desktop_entry": null,
            "last_error": null,
            "repair_backup": before.map(profile_json),
            "repairs_applied": ids,
            "hidden_entries": [],
        });
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        fs::create_dir_all(paths.apps_dir()).unwrap();
        fs::write(
            paths.app_file(ID),
            serde_json::to_string_pretty(&record).unwrap(),
        )
        .unwrap();
        (t, Sam::with_paths(paths).unwrap())
    }

    /// A repair step of this version that sets one switch.
    fn set_step(id: &str, key: &str, value: &str) -> Suggestion {
        Suggestion {
            id: id.into(),
            title: id.into(),
            explanation: String::new(),
            action: FixAction::Set {
                key: key.into(),
                value: value.into(),
            },
            risk: RiskLevel::Medium,
            from_app_output: false,
        }
    }

    /// A newer step, with its own record: GPU acceleration.
    fn gpu() -> Suggestion {
        set_step("gpu", "devices.gpu", "true")
    }

    fn no_sandbox(e: &AppEntry) -> bool {
        e.profile.args.iter().any(|a| a == NO_SANDBOX)
    }

    /// Nested namespaces and `--no-sandbox`, both added to SAM's strict
    /// settings by SAM 0.1.0's steps `userns` and `chromium-no-sandbox`.
    fn userns_and_no_sandbox() -> SandboxProfile {
        let mut now = strict();
        now.permissions.advanced.allow_userns = true;
        now.args = vec![NO_SANDBOX.into()];
        now
    }

    const OLD: [&str; 2] = ["userns", "chromium-no-sandbox"];

    /// "Switch off all repair steps" of a record saved by SAM 0.1.0
    /// (`userns`, `chromium-no-sandbox`) puts back the whole copy from
    /// before the first step: nested namespaces and `--no-sandbox` go,
    /// and so does a change made after the first step (X11 turned on
    /// later), alone and beside a newer step with its own record (GPU),
    /// which goes too. Nothing stays listed and the copy is dropped.
    /// Before, beside a newer step only the records were taken back, and
    /// both old steps' changes stayed on with no step listed.
    #[test]
    fn switching_off_all_steps_puts_back_the_copy_while_a_step_of_sam_0_1_0_is_listed() {
        for newer in [false, true] {
            let what = if newer {
                "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox, then a newer GPU step with its own record"
            } else {
                "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox"
            };
            let (_t, sam) = sam_with_old(Some(&strict()), &userns_and_no_sandbox(), &OLD);
            if newer {
                sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
            }
            sam.set_permission(ID, "display.x11", "true").unwrap();
            let back = sam
                .undo_repairs(ID, false)
                .unwrap_or_else(|err| panic!("{what}, \"Undo repairs\": refused: {err:#}"));
            let p = &back.profile.permissions;
            assert!(
                !no_sandbox(&back),
                "{what}, \"Undo repairs\": --no-sandbox stayed on"
            );
            assert!(
                !p.advanced.allow_userns,
                "{what}, \"Undo repairs\": nested namespaces stayed on"
            );
            assert!(
                !p.devices.gpu,
                "{what}, \"Undo repairs\": GPU acceleration stayed on"
            );
            assert!(
                !p.display.x11,
                "{what}, \"Undo repairs\": X11 turned on after the first step stayed on, so the copy from before it was not put back"
            );
            assert_eq!(
                back.profile,
                strict(),
                "{what}, \"Undo repairs\": the settings from before the first step"
            );
            assert!(
                back.repairs_applied.is_empty()
                    && back.applied_repairs.is_empty()
                    && back.repair_backup.is_none(),
                "{what}, \"Undo repairs\": steps still listed: {:?}, copy kept: {}",
                back.repairs_applied,
                back.repair_backup.is_some()
            );
        }
        // A record with only the copy and no step listed: the copy comes
        // back, as before.
        let what = "a record with only the copy from before the first step";
        let (_t, sam) = sam_with_old(Some(&strict()), &userns_and_no_sandbox(), &[]);
        let back = sam
            .undo_repairs(ID, false)
            .unwrap_or_else(|err| panic!("{what}, \"Undo repairs\": refused: {err:#}"));
        assert_eq!(
            back.profile,
            strict(),
            "{what}, \"Undo repairs\": the copy was not put back"
        );
        assert!(
            back.repair_backup.is_none(),
            "{what}, \"Undo repairs\": the copy stays"
        );
    }

    /// A step applied by this SAM to a record of SAM 0.1.0 whose copy from
    /// before the first step is missing saves no new copy: the settings now
    /// hold the old steps' changes (nested namespaces, `--no-sandbox`), and
    /// a copy of them would keep those on. So "Switch off all repair steps"
    /// and a reset put SAM's recommendation in place and take
    /// `--no-sandbox` off. Before, the newer step saved such a copy, and
    /// both stayed on with no step listed.
    #[test]
    fn a_newer_step_on_a_record_of_sam_0_1_0_without_the_copy_saves_no_copy() {
        type Writer = fn(&Sam) -> Result<AppEntry>;
        let writers: [(&str, Writer); 2] = [
            ("\"Undo repairs\"", |s| s.undo_repairs(ID, false)),
            ("a reset", |s| s.reset_profile(ID, true, None)),
        ];
        for (writer, write) in writers {
            let what = "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox with no copy from before the first step, then a newer GPU step";
            let (_t, sam) = sam_with_old(None, &userns_and_no_sandbox(), &OLD);
            let applied = sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
            assert!(
                applied.repair_backup.is_none(),
                "{what}: the newer step saved a copy that holds the old steps' changes"
            );
            let back =
                write(&sam).unwrap_or_else(|err| panic!("{what}, {writer}: refused: {err:#}"));
            assert!(
                !no_sandbox(&back),
                "{what}, {writer}: --no-sandbox stayed on"
            );
            assert_eq!(
                back.profile.permissions,
                PermissionSet::strict_gui(),
                "{what}, {writer}: nested namespaces or GPU acceleration stayed on"
            );
            assert!(
                back.repairs_applied.is_empty() && back.applied_repairs.is_empty(),
                "{what}, {writer}: steps still listed"
            );
        }
    }

    /// Putting back the copy from before the first step asks for a yes when
    /// it turns on something rated Think twice or Dangerous compared with
    /// now, as every way of switching off repair steps does (owner decisions
    /// 13 of 2026-11-23 and A of 2026-11-25): the whole network that was on before
    /// the first step and switched off since. Without the yes it is refused
    /// with `change-needs-yes`, names the network and the way to say yes,
    /// and nothing changes; with it, the copy comes back. Before, the copy
    /// came back with no question.
    #[test]
    fn putting_back_the_copy_asks_before_it_turns_something_on() {
        let what = "a record saved by SAM 0.1.0 listing userns, the whole network on before the first step and off since, then a newer GPU step";
        let mut before = strict();
        before.permissions.network.mode = sam_core::permissions::NetworkMode::Full;
        let mut now = strict();
        now.permissions.advanced.allow_userns = true;
        let (_t, sam) = sam_with_old(Some(&before), &now, &["userns"]);
        sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
        let read = sam.resolve(ID).unwrap();
        let err = sam
            .undo_repairs(ID, false)
            .expect_err("the copy turned the whole network on without a yes");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("change-needs-yes"),
            "{what}, \"Undo repairs\" without a yes: {err:#}"
        );
        assert!(
            err.to_string().contains("--yes"),
            "{what}, \"Undo repairs\" without a yes: the refusal does not say how to say yes: {err}"
        );
        let after = sam.resolve(ID).unwrap();
        assert_eq!(
            (&after.profile, &after.repairs_applied, &after.repair_backup),
            (&read.profile, &read.repairs_applied, &read.repair_backup),
            "{what}, \"Undo repairs\" without a yes: something changed"
        );
        let back = sam
            .undo_repairs(ID, true)
            .unwrap_or_else(|err| panic!("{what}, \"Undo repairs\" with a yes: refused: {err:#}"));
        assert_eq!(
            back.profile.permissions, before.permissions,
            "{what}, \"Undo repairs\" with a yes: the copy from before the first step"
        );
    }

    /// An argument that putting back the copy brings back counts like a
    /// setting rated Dangerous: `--no-sandbox` set before the first step
    /// and taken off since (it turns off the app's own sandbox) waits for a
    /// yes, named in the refusal, and nothing changes without it; with it,
    /// the copy comes back. Before, the copy brought it back unasked.
    #[test]
    fn an_argument_the_copy_brings_back_waits_for_a_yes() {
        let what = "a record saved by SAM 0.1.0 listing userns, --no-sandbox set before the first step and taken off since";
        let mut before = strict();
        before.args = vec![NO_SANDBOX.into()];
        let mut now = strict();
        now.permissions.advanced.allow_userns = true;
        let (_t, sam) = sam_with_old(Some(&before), &now, &["userns"]);
        let err = sam
            .undo_repairs(ID, false)
            .expect_err("--no-sandbox came back without a yes");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("change-needs-yes"),
            "{what}, \"Undo repairs\" without a yes: {err:#}"
        );
        assert!(
            err.to_string().contains(NO_SANDBOX),
            "{what}, \"Undo repairs\" without a yes: --no-sandbox is not named: {err}"
        );
        assert!(
            !no_sandbox(&sam.resolve(ID).unwrap()),
            "{what}, \"Undo repairs\" without a yes: --no-sandbox is on"
        );
        let back = sam.undo_repairs(ID, true).unwrap();
        assert!(
            no_sandbox(&back) && !back.profile.permissions.advanced.allow_userns,
            "{what}, \"Undo repairs\" with a yes: the copy from before the first step"
        );
    }

    /// Compatibility mode as it was before the first step comes back with
    /// the copy, beside a newer step with its own record: (a) listed as a
    /// step of SAM 0.1.0 that turned it on, it is turned off and the
    /// settings from before it come back; (b) on before the first step and
    /// turned off since, it is on again with the settings it keeps, so
    /// turning it off then gives the settings from before it, without the
    /// old step; turning it back on this way waits for a yes (code
    /// `change-needs-yes`, naming it), as switching repair steps off does
    /// for whatever it turns on that is rated Think twice or Dangerous.
    /// Before, beside a newer step only the records were taken back:
    /// compatibility mode stayed on in (a), and the old step stayed on with
    /// no step listed in (b).
    #[test]
    fn switching_off_all_steps_of_sam_0_1_0_puts_compatibility_mode_back_as_it_was() {
        let what =
            "(a) a record saved by SAM 0.1.0 listing compat, then a newer seccomp-baseline step";
        let mut on = strict();
        on.compatibility_mode = true;
        on.before_compat = Some(PermissionSet::strict_gui());
        on.permissions = compatibility_profile(&PermissionSet::strict_gui());
        let (_t, sam) = sam_with_old(Some(&strict()), &on, &["compat"]);
        sam.apply_suggestion(
            ID,
            &set_step("seccomp-baseline", "advanced.seccomp_baseline", "false"),
            true,
            true,
        )
        .unwrap();
        let back = sam.undo_repairs(ID, false).unwrap();
        assert!(
            !back.profile.compatibility_mode,
            "{what}, \"Undo repairs\": compatibility mode stayed on"
        );
        assert_eq!(
            back.profile.permissions,
            PermissionSet::strict_gui(),
            "{what}, \"Undo repairs\": the settings from before the first step"
        );

        let what = "(b) a record saved by SAM 0.1.0 in compatibility mode before its first step (userns), turned off since, then a newer x11 step";
        let mut now = strict();
        now.permissions.advanced.allow_userns = true;
        let (_t, sam) = sam_with_old(Some(&on), &now, &["userns"]);
        sam.apply_suggestion(ID, &set_step("x11", "display.x11", "true"), true, true)
            .unwrap();
        let err = sam
            .undo_repairs(ID, false)
            .expect_err("compatibility mode came back on without a yes");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("change-needs-yes"),
            "{what}, \"Undo repairs\" without a yes: {err:#}"
        );
        assert!(
            err.to_string().contains("Compatibility mode"),
            "{what}, \"Undo repairs\" without a yes: compatibility mode is not named: {err}"
        );
        assert!(
            !sam.resolve(ID).unwrap().profile.compatibility_mode,
            "{what}, \"Undo repairs\" without a yes: compatibility mode is on"
        );
        let back = sam.undo_repairs(ID, true).unwrap();
        assert!(
            back.profile.compatibility_mode,
            "{what}, \"Undo repairs\": compatibility mode from before the first step did not come back"
        );
        assert_eq!(
            back.profile.before_compat,
            Some(PermissionSet::strict_gui()),
            "{what}, \"Undo repairs\": the settings compatibility mode keeps"
        );
        let off = sam.set_compat(ID, false).unwrap();
        assert_eq!(
            off.profile.permissions,
            PermissionSet::strict_gui(),
            "{what}, \"Undo repairs\", then compatibility mode off: nested namespaces or X11 stayed on"
        );
    }

    /// Steps of SAM 0.1.0 whose copy from before the first step is missing
    /// (an older SAM dropped it while a step stayed listed): "Undo repairs"
    /// puts SAM's recommendation in place, with compatibility mode and
    /// `--no-sandbox` off, and nothing stays listed. A recommendation that
    /// adds something rated Think twice (here the whole network, as an
    /// update may ask for) waits for a yes (`change-needs-yes`) and nothing
    /// changes without it, as for a reset. Before, "Undo repairs" refused
    /// with "no repair steps to undo" and `--no-sandbox` stayed on.
    #[test]
    fn without_the_copy_steps_of_sam_0_1_0_are_switched_off_to_the_recommendation() {
        let what = "a record saved by SAM 0.1.0 listing userns, chromium-no-sandbox and compat, with no copy from before the first step";
        let mut now = userns_and_no_sandbox();
        now.before_compat = Some(now.permissions.clone());
        now.permissions = compatibility_profile(&now.permissions);
        now.compatibility_mode = true;
        let ids = ["userns", "chromium-no-sandbox", "compat"];
        let (_t, sam) = sam_with_old(None, &now, &ids);
        let back = sam
            .undo_repairs(ID, false)
            .unwrap_or_else(|err| panic!("{what}, \"Undo repairs\": refused: {err:#}"));
        assert_eq!(
            back.profile.permissions,
            PermissionSet::strict_gui(),
            "{what}, \"Undo repairs\": not SAM's recommendation"
        );
        assert!(
            !back.profile.compatibility_mode && back.profile.before_compat.is_none(),
            "{what}, \"Undo repairs\": compatibility mode stayed on"
        );
        assert!(
            !no_sandbox(&back),
            "{what}, \"Undo repairs\": --no-sandbox stayed on"
        );
        assert!(
            back.repairs_applied.is_empty() && back.repair_backup.is_none(),
            "{what}, \"Undo repairs\": steps still listed: {:?}",
            back.repairs_applied
        );
        // `--no-sandbox` with no step listed that added it (SAM 0.1.0's
        // hint applies it without listing it): with no copy, SAM cannot
        // tell whether it was set before the first step, and takes it off.
        let what = "a record saved by SAM 0.1.0 listing userns, with --no-sandbox and no copy from before the first step";
        let (_t, sam) = sam_with_old(None, &userns_and_no_sandbox(), &["userns"]);
        let back = sam.undo_repairs(ID, false).unwrap();
        assert!(
            !no_sandbox(&back),
            "{what}, \"Undo repairs\": --no-sandbox stayed on"
        );

        let what = "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox, with no copy from before the first step and a recommendation that adds the whole network";
        let (_t, sam) = sam_with_old(None, &userns_and_no_sandbox(), &OLD);
        let mut e = sam.resolve(ID).unwrap();
        e.recommended.network.mode = sam_core::permissions::NetworkMode::Full;
        sam.registry().save_confirmed(&mut e).unwrap();
        let before = sam.resolve(ID).unwrap();
        let err = sam
            .undo_repairs(ID, false)
            .expect_err("a recommendation that adds the network was put in place without a yes");
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("change-needs-yes"),
            "{what}: {err:#}"
        );
        assert!(
            err.to_string().contains("--yes"),
            "{what}: the refusal does not say how to say yes: {err}"
        );
        let after = sam.resolve(ID).unwrap();
        assert_eq!(
            (&after.profile, &after.repairs_applied),
            (&before.profile, &before.repairs_applied),
            "{what}: something changed"
        );
        let back = sam
            .undo_repairs(ID, true)
            .unwrap_or_else(|err| panic!("{what}, with a yes: refused: {err:#}"));
        assert_eq!(
            (&back.profile.permissions, no_sandbox(&back)),
            (&e.recommended, false),
            "{what}, with a yes: not SAM's recommendation without --no-sandbox"
        );
    }

    /// A step that a record saved by SAM 0.1.0 lists only by name cannot be
    /// switched off alone: SAM refuses with a message that names "Switch
    /// off all repair steps", and nothing changes. A newer step beside it is
    /// still switched off on its own; the old steps stay listed and the copy
    /// from before the first step stays, so "Switch off all repair steps"
    /// is still offered and switches the old steps off. Before, the refusal
    /// said only that the step was not applied, and switching off the newer
    /// step dropped the copy, after which "Undo repairs" was no longer
    /// offered while `--no-sandbox` stayed on.
    #[test]
    fn a_step_of_sam_0_1_0_is_switched_off_only_together_with_the_others() {
        let what = "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox, then a newer GPU step";
        let (_t, sam) = sam_with_old(Some(&strict()), &userns_and_no_sandbox(), &OLD);
        sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
        let before = sam.resolve(ID).unwrap();
        for old in OLD {
            let err = sam
                .undo_repair_step(ID, old)
                .expect_err("a step of SAM 0.1.0 was switched off alone");
            let text = err.to_string();
            assert!(
                text.contains("SAM 0.1.0") && text.contains("Switch off all repair steps"),
                "{what}, switching off {old}: the refusal does not point to switching off all steps: {text}"
            );
            let after = sam.resolve(ID).unwrap();
            assert_eq!(
                (&after.profile, &after.repairs_applied),
                (&before.profile, &before.repairs_applied),
                "{what}, switching off {old}: something changed"
            );
        }
        let back = sam
            .undo_repair_step(ID, "gpu")
            .unwrap_or_else(|err| panic!("{what}, switching off gpu: refused: {err:#}"));
        assert!(
            !back.profile.permissions.devices.gpu,
            "{what}, switching off gpu: GPU acceleration stayed on"
        );
        assert!(
            no_sandbox(&back) && back.profile.permissions.advanced.allow_userns,
            "{what}, switching off gpu: an old step was taken back alone"
        );
        assert_eq!(
            back.repairs_applied, OLD,
            "{what}, switching off gpu: the old steps are no longer listed"
        );
        assert_eq!(
            back.repair_backup.as_ref(),
            Some(&strict()),
            "{what}, switching off gpu: the copy from before the first step was dropped"
        );
        assert!(
            crate::repair::can_undo_repairs(&back),
            "{what}, switching off gpu: \"Undo repairs\" is no longer offered"
        );
        let back = sam.undo_repairs(ID, false).unwrap_or_else(|err| {
            panic!("{what}, switching off gpu, then \"Undo repairs\": refused: {err:#}")
        });
        assert_eq!(
            back.profile,
            strict(),
            "{what}, switching off gpu, then \"Undo repairs\": --no-sandbox or nested namespaces stayed on"
        );
    }

    /// "Switch off all repair steps" is offered (`can_undo_repairs`, which
    /// the command line's `can_undo` and its hint use) while a step is
    /// listed, also by name only with no copy from before the first step,
    /// while a step has a record, and while that copy is kept; not for a
    /// record with none of these. Before, the command line asked for the
    /// copy only.
    #[test]
    fn switching_off_all_steps_is_offered_while_a_step_is_listed() {
        let cases: [(&str, AppEntry, bool); 4] = [
            (
                "a step of SAM 0.1.0 listed by name, with no copy",
                AppEntry {
                    repairs_applied: vec!["chromium-no-sandbox".into()],
                    ..Default::default()
                },
                true,
            ),
            (
                "a newer step with its record, with no copy",
                AppEntry {
                    repairs_applied: vec!["gpu".into()],
                    applied_repairs: vec![sam_core::model::AppliedRepair {
                        step: Some(gpu()),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                true,
            ),
            (
                "only the copy from before the first step",
                AppEntry {
                    repair_backup: Some(strict()),
                    ..Default::default()
                },
                true,
            ),
            ("no step and no copy", AppEntry::default(), false),
        ];
        for (what, e, offered) in cases {
            assert_eq!(
                crate::repair::can_undo_repairs(&e),
                offered,
                "{what}: \"Undo repairs\" offered"
            );
        }
    }

    /// A folder or service step of SAM 0.1.0 (`grant-folder`, `dbus-name`)
    /// applied again for another folder or service, beside a newer step
    /// with its own record, gets no record of its own: it stays a step of
    /// SAM 0.1.0, and "Switch off all repair steps" puts back the copy from
    /// before the first step, so neither the first nor the second folder or
    /// service stays. A record would make it a newer step, and switching
    /// that off would leave the first one on with no step listed. Before,
    /// beside a newer step only the records were taken back, and both
    /// stayed.
    #[test]
    fn a_step_of_sam_0_1_0_applied_again_beside_a_newer_step_goes_with_the_copy() {
        let steps = [
            (
                "grant-folder",
                "filesystem.custom_write",
                ["~/Before", "~/Projects/A", "~/Projects/B"],
            ),
            (
                "dbus-name",
                "dbus.session.allow",
                ["org.example.Before", "org.example.One", "org.example.Two"],
            ),
        ];
        for (id, key, [first, one, two]) in steps {
            let what = format!(
                "a record saved by SAM 0.1.0 listing {id}, then a newer GPU step, then {id} again"
            );
            let list = |e: &AppEntry| -> Vec<String> {
                serde_json::from_value(e.profile.permissions.get_key(key).unwrap()).unwrap()
            };
            let mut before = strict();
            before
                .permissions
                .set_key(key, &serde_json::to_string(&[first]).unwrap())
                .unwrap();
            let mut now = before.clone();
            now.permissions
                .set_key(key, &serde_json::to_string(&[first, one]).unwrap())
                .unwrap();
            let (_t, sam) = sam_with_old(Some(&before), &now, &[id]);
            sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
            let again = Suggestion {
                action: FixAction::Add {
                    key: key.into(),
                    value: two.into(),
                },
                from_app_output: true,
                ..set_step(id, key, "")
            };
            sam.apply_suggestion(ID, &again, true, true).unwrap();
            let e = sam.resolve(ID).unwrap();
            assert!(list(&e).iter().any(|x| x == two), "{what}: not applied");
            assert!(
                !crate::repair::has_record(&e, id) && crate::repair::old_steps(&e) == [id],
                "{what}: the step got a record of its own and is no longer switched off with the copy: {:?}",
                e.applied_repairs
            );
            let back = sam.undo_repairs(ID, false).unwrap();
            assert_eq!(
                list(&back),
                [first],
                "{what}, \"Undo repairs\": a folder or service stayed"
            );
            assert!(
                !back.profile.permissions.devices.gpu,
                "{what}, \"Undo repairs\": GPU acceleration stayed on"
            );
        }
    }

    /// A reset of a record saved by SAM 0.1.0 that lists
    /// `chromium-no-sandbox` takes off `--no-sandbox`, which that step
    /// added, alone, beside a newer step, and with no copy from before the
    /// first step; `--no-sandbox` set before the first step (the copy has
    /// it) stays. Before, a reset took off only the arguments of steps with
    /// a record of their own, and `--no-sandbox` stayed with no step listed.
    #[test]
    fn a_reset_takes_off_no_sandbox_that_a_step_of_sam_0_1_0_added() {
        let mut had = strict();
        had.args = vec![NO_SANDBOX.into()];
        let cases: [(&str, Option<&SandboxProfile>, bool, bool); 4] = [
            ("alone", Some(&strict()), false, false),
            ("beside a newer GPU step", Some(&strict()), true, false),
            (
                "with no copy from before the first step",
                None,
                false,
                false,
            ),
            (
                "--no-sandbox set before the first step",
                Some(&had),
                false,
                true,
            ),
        ];
        for (case, copy, newer, stays) in cases {
            let what = format!(
                "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox, {case}"
            );
            let (_t, sam) = sam_with_old(copy, &userns_and_no_sandbox(), &OLD);
            if newer {
                sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
            }
            let back = sam
                .reset_profile(ID, true, None)
                .unwrap_or_else(|err| panic!("{what}, a reset: refused: {err:#}"));
            assert_eq!(
                no_sandbox(&back),
                stays,
                "{what}, a reset: --no-sandbox on: {:?}",
                back.profile.args
            );
            assert_eq!(
                back.profile.permissions,
                PermissionSet::strict_gui(),
                "{what}, a reset"
            );
            assert!(
                back.repairs_applied.is_empty() && back.repair_backup.is_none(),
                "{what}, a reset: steps still listed"
            );
        }
    }

    /// A failed start after a newer step on trial takes back only that
    /// step, through its record: the steps of SAM 0.1.0 stay on and listed,
    /// and the copy from before the first step stays, so "Switch off all
    /// repair steps" still switches them off. Before, the copy was dropped
    /// with the newer step's record, and "Undo repairs" refused while
    /// `--no-sandbox` stayed on.
    #[test]
    fn a_failed_trial_of_a_newer_step_keeps_the_steps_of_sam_0_1_0_and_the_copy() {
        let what = "a record saved by SAM 0.1.0 listing userns and chromium-no-sandbox, then a newer GPU step on trial, then a failed start";
        let (_t, sam) = sam_with_old(Some(&strict()), &userns_and_no_sandbox(), &OLD);
        sam.apply_suggestion(ID, &gpu(), true, true).unwrap();
        let mut undone = Vec::new();
        sam.registry()
            .update(ID, |e| undone = crate::repair::judge_trials(e, false))
            .unwrap();
        assert_eq!(undone, ["gpu"], "{what}: the steps named as undone");
        let judged = sam.resolve(ID).unwrap();
        assert!(
            !judged.profile.permissions.devices.gpu,
            "{what}: the newer step stayed on"
        );
        assert!(
            no_sandbox(&judged) && judged.profile.permissions.advanced.allow_userns,
            "{what}: an old step was taken back as if it were on trial"
        );
        assert_eq!(
            judged.repairs_applied, OLD,
            "{what}: the old steps are no longer listed"
        );
        assert_eq!(
            judged.repair_backup.as_ref(),
            Some(&strict()),
            "{what}: the copy from before the first step was dropped"
        );
        let back = sam
            .undo_repairs(ID, false)
            .unwrap_or_else(|err| panic!("{what}, then \"Undo repairs\": refused: {err:#}"));
        assert_eq!(
            back.profile,
            strict(),
            "{what}, then \"Undo repairs\": --no-sandbox or nested namespaces stayed on"
        );
    }
}

/// Decision 7 of 2026-11-23: where SAM remembers where an extra folder
/// leads, where it cleans a folder's text, and what a confirmation stores.
#[cfg(test)]
mod folder_place_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const ID: &str = "appimage-places-1a2b";

    /// A scratch folder beside the test program, outside `/tmp`, where SAM
    /// refuses every grant.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("places-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        assert!(!root.starts_with("/tmp"), "{}", root.display());
        (t, root)
    }

    /// SAM with its folders in `t`, and a confirmed record with SAM's strict
    /// settings and these extra writable folders, saved as an older record
    /// would be (nothing remembered, no check on the way).
    fn sam_with(t: &Path, write: &[String], recommended: PermissionSet) -> Sam {
        let sam = Sam::with_paths(Paths::rooted(t)).unwrap();
        let mut e = AppEntry {
            id: ID.into(),
            name: "Places".into(),
            recommended,
            ..Default::default()
        };
        e.profile.permissions = PermissionSet::strict_gui();
        e.profile.permissions.filesystem.custom_write = write.to_vec();
        sam.registry().save_confirmed(&mut e).unwrap();
        sam
    }

    fn text(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    /// The folder `p` as SAM stores a new one: from `~` where it lies in
    /// the home (the test program may lie in the home).
    fn stored(p: &str) -> String {
        sam_core::places::clean_folder_text(p, &sam_core::util::home_dir())
    }

    fn places(sam: &Sam) -> BTreeMap<String, String> {
        sam.resolve(ID).unwrap().folder_places
    }

    fn writes(sam: &Sam) -> Vec<String> {
        sam.resolve(ID)
            .unwrap()
            .profile
            .permissions
            .filesystem
            .custom_write
    }

    /// A change the person makes remembers where each extra folder new in
    /// it leads (a missing target where its way ends); a later change
    /// remembers nothing new for a folder already listed, a folder of an
    /// older record listed without a place is never remembered by an
    /// unrelated change, and no entry is dropped.
    #[test]
    fn a_change_the_person_makes_remembers_where_new_folders_lead() {
        let (_t, root) = scratch();
        let t = tempfile::tempdir().unwrap();
        for d in ["data/music", "data/docs", "data/old", "x"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        symlink(root.join("data/music"), root.join("Music")).unwrap();
        symlink(root.join("data/old"), root.join("Old")).unwrap();
        symlink(root.join("drive/films"), root.join("Films")).unwrap();
        let sam = sam_with(
            t.path(),
            &[text(&root.join("Old"))],
            PermissionSet::strict_gui(),
        );
        let (music, old) = (text(&root.join("Music")), text(&root.join("Old")));
        sam.set_permission(ID, "filesystem.custom_write", &format!("{old},{music}"))
            .unwrap();
        let music_key = stored(&music);
        assert_eq!(
            places(&sam).get(&music_key),
            Some(&text(&root.join("data/music")))
        );
        assert!(!places(&sam).contains_key(&old), "{:?}", places(&sam));
        // Pointed elsewhere, then another setting changed: kept as granted.
        fs::remove_file(root.join("Music")).unwrap();
        symlink(root.join("data/docs"), root.join("Music")).unwrap();
        sam.set_permission(ID, "filesystem.custom_read", &text(&root.join("x")))
            .unwrap();
        assert_eq!(
            places(&sam).get(&music_key),
            Some(&text(&root.join("data/music")))
        );
        assert_eq!(
            places(&sam).get(&stored(&text(&root.join("x")))),
            Some(&text(&root.join("x")))
        );
        // A whole set with a folder whose drive is not there.
        let mut p = sam.resolve(ID).unwrap().profile.permissions;
        p.filesystem.custom_write.push(text(&root.join("Films")));
        sam.set_permissions(ID, p).unwrap();
        assert_eq!(
            places(&sam).get(&stored(&text(&root.join("Films")))),
            Some(&text(&root.join("drive/films")))
        );
        // Taken out: the entry stays, and a folder brought back is compared
        // with the place first confirmed.
        sam.set_permission(ID, "filesystem.custom_write", "")
            .unwrap();
        assert!(writes(&sam).is_empty());
        sam.set_permission(ID, "filesystem.custom_write", &music)
            .unwrap();
        assert_eq!(
            places(&sam).get(&music_key),
            Some(&text(&root.join("data/music")))
        );
        assert!(!places(&sam).contains_key(&old));
    }

    /// A put-back remembers nothing: a reset to SAM's recommendation that
    /// names a folder, and compatibility mode turned off, which brings
    /// back a folder of an older record taken out while it was on.
    #[test]
    fn a_put_back_remembers_nothing() {
        let (_t, root) = scratch();
        let t = tempfile::tempdir().unwrap();
        for d in ["rec", "old"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut recommended = PermissionSet::strict_gui();
        recommended.filesystem.custom_write = vec![text(&root.join("rec"))];
        let old = text(&root.join("old"));
        let sam = sam_with(t.path(), std::slice::from_ref(&old), recommended);
        sam.set_compat(ID, true).unwrap();
        sam.set_permission(ID, "filesystem.custom_write", "")
            .unwrap();
        sam.set_compat(ID, false).unwrap();
        assert_eq!(writes(&sam), [old]);
        assert!(places(&sam).is_empty(), "{:?}", places(&sam));
        sam.reset_profile(ID, true, None).unwrap();
        assert_eq!(writes(&sam), [text(&root.join("rec"))]);
        assert!(places(&sam).is_empty(), "{:?}", places(&sam));
    }

    /// Each way a folder text enters SAM's settings stores it cleaned:
    /// `set`, a whole set, a change of some, a preset, a group change, the
    /// diagnose fixes' set and the value of the step that grants a folder
    /// the app could not open (`//` in it: switched off, it leaves no
    /// grant). A text the list held already keeps its text, also when a
    /// group's undo brings it back.
    #[test]
    fn every_way_a_folder_enters_stores_it_cleaned() {
        let (_t, root) = scratch();
        let t = tempfile::tempdir().unwrap();
        for d in ["a/b", "c", "data/music", "data/other", "e", "f", "old"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        symlink(root.join("data/music"), root.join("Music")).unwrap();
        let r = text(&root);
        let unclean_old = format!("{r}/old//");
        let sam = sam_with(
            t.path(),
            std::slice::from_ref(&unclean_old),
            PermissionSet::strict_gui(),
        );
        let has = |want: &str| writes(&sam).iter().any(|w| w == want);
        sam.set_permission(
            ID,
            "filesystem.custom_write",
            &format!("{unclean_old},{r}/a/./b/,{r}/Music/../other"),
        )
        .unwrap();
        assert_eq!(
            writes(&sam),
            [
                unclean_old.clone(),
                stored(&format!("{r}/a/b")),
                stored(&format!("{r}/data/other"))
            ]
        );
        let mut p = sam.resolve(ID).unwrap().profile.permissions;
        p.filesystem.custom_write.push(format!("{r}//c"));
        sam.set_permissions(ID, p).unwrap();
        assert!(has(&stored(&format!("{r}/c"))), "{:?}", writes(&sam));
        let p = sam.resolve(ID).unwrap().profile.permissions;
        let mut to = p.clone();
        to.filesystem.custom_write.push(format!("{r}/e/"));
        let change = PermissionChange {
            from: p.clone(),
            to,
        };
        let (_, merged) = sam.plan_edit(ID, &change).unwrap();
        assert!(
            merged
                .filesystem
                .custom_write
                .contains(&stored(&format!("{r}/e"))),
            "{:?}",
            merged.filesystem.custom_write
        );
        // A preset, asked about and applied as cleaned.
        let mut preset_perms = PermissionSet::strict_gui();
        preset_perms.filesystem.custom_write = vec![unclean_old.clone(), format!("{r}/f//")];
        let preset = Preset {
            name: "Folders".into(),
            permissions: preset_perms.clone(),
            ..Default::default()
        };
        fs::create_dir_all(sam.paths.presets_dir()).unwrap();
        fs::write(
            sam.paths.presets_dir().join("folders.toml"),
            sam_storage::preset_to_toml(&preset).unwrap(),
        )
        .unwrap();
        let raw = sam_storage::fingerprint(&preset_perms).unwrap();
        assert!(sam.apply_preset(ID, "Folders", true, Some(&raw)).is_err());
        let asked = sam.apply_preset(ID, "Folders", false, None).unwrap();
        sam.apply_preset(ID, "Folders", true, Some(&asked.fingerprint))
            .unwrap();
        let f = stored(&format!("{r}/f"));
        assert_eq!(writes(&sam), [unclean_old.clone(), f.clone()]);
        // A group change, then its undo: the text from before comes back.
        let g = sam
            .group_change(
                "filesystem.custom_write",
                &format!("{r}/./e"),
                &[ID.into()],
                false,
            )
            .unwrap();
        assert_eq!(writes(&sam), [stored(&format!("{r}/e"))]);
        sam.group_restore(g.undo, |_| Ok(())).unwrap();
        assert_eq!(writes(&sam), [unclean_old.clone(), f.clone()]);
        // The step that grants a folder the app could not open.
        let home = sam_core::util::home_dir().display().to_string();
        let p = sam.resolve(ID).unwrap().profile.permissions;
        let found = crate::repair::analyze(
            &format!("EACCES: permission denied, open '{home}//Projects//x.txt'"),
            &p,
            None,
        );
        let step = found.iter().find(|s| s.id == "grant-folder").unwrap();
        assert!(
            matches!(&step.action, FixAction::Add { value, .. } if value == "~/Projects"),
            "{step:?}"
        );
        sam.apply_suggestion(ID, step, true, true).unwrap();
        assert!(has("~/Projects"), "{:?}", writes(&sam));
        sam.switch_off_steps(ID, Some("grant-folder"), true, None)
            .unwrap();
        assert_eq!(writes(&sam), [unclean_old.clone(), f]);
    }

    /// The confirmation stores, for each moved folder, the place the
    /// stopped try recorded, never a new look, and clears only a stop that
    /// holds moved folders; a page that showed another state is refused
    /// (`review-out-of-date`) and stores nothing; a place whose name is not
    /// text is not stored.
    #[test]
    fn the_confirmation_stores_the_places_the_stop_recorded() {
        let t = tempfile::tempdir().unwrap();
        let sam = sam_with(
            t.path(),
            &["/w".into(), "/odd".into()],
            PermissionSet::strict_gui(),
        );
        let stopped = |moved: Vec<sam_core::model::MovedFolder>| {
            sam.registry()
                .update(ID, |e| {
                    e.stopped_try = Some(sam_core::StoppedTry {
                        started_at: 5,
                        place: PathBuf::from("/w"),
                        moved_folders: moved.clone(),
                        ..Default::default()
                    });
                })
                .unwrap();
        };
        let moved = vec![
            sam_core::model::MovedFolder {
                folder: "/w".into(),
                write: true,
                was: Some("/data/w".into()),
                now: Some("/recorded/place".into()),
            },
            sam_core::model::MovedFolder {
                folder: "/odd".into(),
                write: true,
                was: None,
                now: None,
            },
        ];
        stopped(moved.clone());
        let shown = sam_storage::review_fingerprint(&sam.resolve(ID).unwrap()).unwrap();
        // Another stop recorded since the page was drawn: refused.
        let mut other = moved.clone();
        other[0].now = Some("/somewhere/else".into());
        stopped(other);
        let err = sam.confirm_as_shown(ID, Some(&shown)).unwrap_err();
        assert_eq!(
            sam_core::error::code_of(&err),
            Some("review-out-of-date"),
            "{err:#}"
        );
        assert!(places(&sam).is_empty());
        stopped(moved);
        let shown = sam_storage::review_fingerprint(&sam.resolve(ID).unwrap()).unwrap();
        let (e, confirmed) = sam.confirm_as_shown(ID, Some(&shown)).unwrap();
        assert_eq!(confirmed.len(), 1, "{confirmed:?}");
        assert_eq!(
            e.folder_places.get("/w").map(String::as_str),
            Some("/recorded/place")
        );
        assert!(!e.folder_places.contains_key("/odd"));
        assert!(e.stopped_try.is_none());
        // A stop of another kind keeps its line.
        sam.registry()
            .update(ID, |e| {
                e.stopped_try = Some(sam_core::StoppedTry {
                    started_at: 6,
                    place: PathBuf::from("/x"),
                    program_name: true,
                    ..Default::default()
                });
            })
            .unwrap();
        let e = sam.mark_reviewed(ID).unwrap();
        assert!(e.stopped_try.is_some_and(|t| t.program_name));
    }
}
