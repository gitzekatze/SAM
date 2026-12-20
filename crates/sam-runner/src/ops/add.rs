//! Creating a sandbox: unpack, detect, recommend, write the record.

use super::*;
use sam_core::error::InFunctionExt;

/// Numbers the copies that adds running at the same time work from.
static ADDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A folder of SAM's own that is removed when this goes, on every way out.
struct RemovedAtEnd(PathBuf);
impl Drop for RemovedAtEnd {
    fn drop(&mut self) {
        let _ = remove_tree(&self.0);
    }
}

/// The moment after the AppImage was unpacked and before its settings are
/// written into the record, where a test lets another SAM process change
/// a preset; outside tests nothing happens here.
fn after_unpacking() {
    #[cfg(test)]
    tests::after_unpacking();
}

/// The settings of an app added with settings the person adjusted in the
/// preview: the edits the person made there, from `seen` (the preview's
/// recommendation, which knew only the metadata) to `edited`, made step by
/// step on `full` (the recommendation that also knows what the unpacked app
/// links: GPU, audio, X11 …). Each edit wins where `full` says otherwise
/// ([`sam_profile::Clash::Mine`]); everything else comes from `full`, also
/// inside a list the person edited.
pub(super) fn with_preview_edits(
    seen: &PermissionSet,
    edited: &PermissionSet,
    full: &PermissionSet,
) -> Result<PermissionSet> {
    sam_profile::SettingsChange::between(seen, edited)?.apply(full, sam_profile::Clash::Mine)
}

impl Sam {
    // ------------------------------------------------------------------ add

    /// Refuses, before anything is unpacked or saved, to add an app with
    /// settings (adjusted or a preset) that give it `/tmp` or a known
    /// socket folder in it (code `tmp-grant-refused`) or an extra folder
    /// written relative (code `relative-grant-refused`), owner decision 10
    /// of 2026-11-23. `preset` is the one copy `add` read.
    fn refuse_tmp_grants_at_add(
        &self,
        path: &Path,
        preset: Option<&Preset>,
        opts: &AddOptions,
    ) -> Result<()> {
        let mut asked: Vec<PermissionSet> = Vec::new();
        asked.extend(preset.map(|p| p.permissions.clone()));
        asked.extend(opts.permissions.clone());
        let home = sam_core::util::home_dir();
        let none = PermissionSet::default();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for p in &asked {
            if let Some(grant) = sam_core::places::new_relative_grants(&none, p, &home).first() {
                return Err(sam_core::error::CodedError::new(
                    "relative-grant-refused",
                    sam_core::i18n::trf(
                        "SAM does not add {app} with {path}: a folder written without a leading / or ~ names a different place at each start. Nothing was added. Write the folder's full path instead.",
                        &[
                            ("app", &sam_core::util::display_safe(&name, 80)),
                            ("path", &sam_core::util::display_safe(grant, 200)),
                        ],
                    ),
                )
                .into());
            }
            if let Some(grant) = sam_core::places::new_tmp_grants(&none, p, &home).first() {
                return Err(sam_core::error::CodedError::new(
                    "tmp-grant-refused",
                    sam_core::i18n::trf(
                        "SAM does not add {app} with {path}: programs outside the sandbox listen there, and the app could use them to run commands outside its sandbox. Nothing was added. Add the app without it, then give it a folder of its own on its page.",
                        &[
                            ("app", &sam_core::util::display_safe(&name, 80)),
                            ("path", &sam_core::util::display_safe(grant, 200)),
                        ],
                    ),
                )
                .into());
            }
        }
        Ok(())
    }

    /// SAM's recommendation for the AppImage `source` from its metadata
    /// alone (nothing is unpacked), as `preview` shows it: what settings
    /// handed in (`opts.permissions`, `opts.preset`) are compared with.
    /// Each set that adds something rated Think twice or Dangerous to it
    /// is refused with `change-needs-yes` unless `opts.yes`, through the
    /// one gate, as `profile set` is (owner decision A of 2026-11-29).
    /// `preset` is the one copy `add` read. Called before anything is
    /// unpacked or written, so a refusal leaves no record and no unpacked
    /// copy. `None` when no settings were handed in: SAM's own
    /// recommendation needs no yes.
    fn confirm_settings_at_add(
        &self,
        source: &Path,
        preset: Option<&Preset>,
        opts: &AddOptions,
    ) -> Result<Option<PermissionSet>> {
        if opts.permissions.is_none() && preset.is_none() {
            return Ok(None);
        }
        let md = self
            .peek_file(source)
            .map(|p| p.metadata)
            .unwrap_or_default();
        let file_name = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let seen = sam_profile::recommend(&md, &file_name, None).permissions;
        let mut asked: Vec<PermissionSet> = Vec::new();
        asked.extend(preset.map(|p| p.permissions.clone()));
        asked.extend(opts.permissions.clone());
        for after in &asked {
            crate::gate::confirm(
                &crate::gate::Change::Settings {
                    before: &seen,
                    after,
                },
                opts.yes,
            )?;
        }
        Ok(Some(seen))
    }

    pub fn add(&self, path: &Path, opts: &AddOptions) -> Result<AddOutcome> {
        // The preset is read once, before anything is unpacked: the
        // refusals, the yes and the record all use this copy, so a preset
        // changed while the app is unpacked (`preset put` from another SAM)
        // is never applied unchecked. An unknown one is refused at once.
        let preset = match &opts.preset {
            Some(name) => Some(
                find_preset(&self.paths, name)?
                    .with_context(|| format!("unknown preset '{name}'"))?,
            ),
            None => None,
        };
        // Each extra folder of the settings handed in (a preset, the
        // settings adjusted before adding) cleaned once, before the
        // refusals, the question and the record, which all take this copy
        // (decision 7 of 2026-11-23).
        let none = PermissionSet::default();
        let preset = preset.map(|mut p| {
            p.permissions = cleaned_folders(&none, p.permissions);
            p
        });
        let cleaned_opts;
        let opts = match &opts.permissions {
            Some(p) => {
                cleaned_opts = AddOptions {
                    permissions: Some(cleaned_folders(&none, p.clone())),
                    ..opts.clone()
                };
                &cleaned_opts
            }
            None => opts,
        };
        self.refuse_tmp_grants_at_add(path, preset.as_ref(), opts)?;
        let source = fs::canonicalize(path).with_context(|| {
            sam_core::i18n::trf("{file} does not exist", &[("file", &path.display())])
        })?;
        if !source.is_file() {
            bail!(
                "{}",
                sam_core::i18n::trf("{file} is not a file", &[("file", &source.display())])
            );
        }
        let pr = &opts.progress;
        let file_size = fs::metadata(&source).map(|m| m.len()).unwrap_or(0);
        let reg = self.registry();
        let all = reg.list()?;
        if let Some(existing) = all.iter().find(|a| a.source_path == source) {
            bail!(
                "{}",
                sam_core::i18n::trf(
                    "{file} is already registered as '{app}' ({id})",
                    &[
                        ("file", &tildify(&source)),
                        ("app", &existing.display_name()),
                        ("id", &existing.id)
                    ]
                )
            );
        }
        let seen = self.confirm_settings_at_add(&source, preset.as_ref(), opts)?;
        pr.step(
            ADD_STEPS,
            0,
            0.0,
            sam_core::i18n::trf(
                "{size} AppImage: format, checksum and signature",
                &[("size", &progress::size(file_size))],
            ),
        );
        // Everything below reads one copy in SAM's own folder: the file was
        // checksummed, its signature checked and then opened again for
        // unpacking, so another program could swap it in between, and SAM
        // recorded one file and unpacked another (audit I-F6).
        let work = self.download_folder(&format!(
            "add-{}-{}",
            std::process::id(),
            ADDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))?;
        let _work = RemovedAtEnd(work.clone());
        let copy = work.join("app.AppImage");
        let fp = fingerprint::copy_with_fingerprint(&source, &copy, 0o700)?;
        // Recognizing the file is function 2; unpacking (below) is function 3.
        let info = (|| -> Result<_> {
            let info = inspect(&copy)?;
            if !info.is_appimage() {
                bail!(
                    "{}",
                    sam_core::i18n::trf(
                        "{file} is not an AppImage ({why})",
                        &[("file", &tildify(&source)), ("why", &info.notes.join("; "))]
                    )
                );
            }
            if let Some(why) = sam_detect::appimage::wrong_processor(&info) {
                bail!(
                    "{}",
                    sam_core::i18n::trf(
                        "{file} cannot get a sandbox: {why}",
                        &[("file", &tildify(&source)), ("why", &why)]
                    )
                );
            }
            // A download that broke off: no sandbox for half a file, and letting
            // it unpack itself would not help either.
            if let Some((have, need)) = info.incomplete() {
                return Err(sam_core::error::CodedError::new(
                    "appimage-incomplete",
                    sam_core::i18n::trf(
                        "{file} is incomplete: it has {have} of the {need} its contents need, so the download probably broke off. Download it again.",
                        &[
                            ("file", &tildify(&source)),
                            ("have", &crate::progress::size(have)),
                            ("need", &crate::progress::size(need)),
                        ],
                    ),
                )
                .into());
            }
            Ok(info)
        })()
        .in_function(2)?;

        // Same content as what SAM unpacked for a registered app whose file
        // went missing: the app's file was moved, so it follows the file.
        // Handed in onto the record as it is now, not saved on the copy read
        // before the file was copied and checked, which can take a while:
        // saving that copy would undo a change made meanwhile, such as a
        // switch turned off in the window (review B2 S6, R96). Every other
        // field and mark of the record stays as it is.
        for cand in all.iter().filter(|a| is_moved_copy(a, &fp.sha256)) {
            use super::facts::Facts;
            let mut followed = false;
            let seen = super::facts::SourceSeen::at_new_place(
                cand,
                super::facts::Seen::Touched(fp.clone()),
                &source,
            );
            let moved = reg.update(&cand.id, |moved| {
                // Still the app's moved file, at the place it was missing
                // from: the record may have changed.
                if !is_moved_copy(moved, &fp.sha256) || !seen.hold_for(moved) {
                    return;
                }
                followed = true;
                // The file is again the one SAM unpacked: what Missing and
                // Stale said (no file, or a file that differs) is over, as
                // in `refresh`.
                seen.apply_to(moved);
            })?;
            if let (true, Some(entry)) = (followed, moved) {
                return Ok(AddOutcome {
                    entry,
                    created: false,
                    relocated: true,
                    needs_fallback_consent: false,
                    missing_tool: None,
                    warnings: vec![],
                });
            }
        }

        let t = now();
        let mut entry = AppEntry {
            source_path: source.clone(),
            appimage_type: info.kind,
            source: fp.clone(),
            added_at: t,
            signature: Some(self.check_signature(&copy, false)),
            ..Default::default()
        };
        // Extract into a temporary root; the final id depends on metadata.
        let root_base = self.unpack_root()?;
        let incoming = root_base.join(format!(".incoming-{}", &fp.sha256[..12]));
        if incoming.exists() {
            fs::remove_dir_all(&incoming)?;
        }
        let mut log = Vec::new();
        let req = ExtractRequest {
            source: &copy,
            info: &info,
            root: &incoming,
            limits: self.limits(),
            allow_fallback: opts.consent_fallback && self.config.extraction.allow_fallback,
            isolation: self.extract_isolation()?,
        };
        pr.step(ADD_STEPS, 1, 0.0, "");
        // How much is unpacked so far. The final size is unknown until the
        // end; AppImages unpack to about 2.5 times their file size, so the
        // bar moves by that estimate and waits at 95 % if it is bigger.
        let sink = pr.clone();
        let expected = (file_size as f64 * 2.5).max(1.0);
        let extracted = progress::watch_bytes(
            &incoming,
            move |b| {
                sink.step(
                    ADD_STEPS,
                    1,
                    (b as f64 / expected).min(0.95),
                    format!("{} unpacked", progress::size(b)),
                )
            },
            || extract(&req, &mut log),
        );
        let md = match &extracted {
            Ok(out) => metadata::read_metadata(&out.appdir).unwrap_or_default(),
            Err(_) => AppImageMetadata::default(),
        };
        entry.id = id::generate_id(&md.name, &source, &fp.sha256, |cand| {
            reg.exists(cand) || self.kept_for_another(cand, &fp.sha256)
        });
        // Its own kept data is handed back now; the note is no longer needed.
        let _ = fs::remove_file(self.paths.data_dir.join("kept").join(&entry.id));
        entry.name = if md.name.is_empty() {
            id::slug_from_filename(&source)
        } else {
            md.name.clone()
        };
        entry.metadata = md;

        let mut needs_consent = false;
        match extracted {
            Ok(out) => {
                let root = root_base.join(&entry.id);
                if root.exists() {
                    fs::remove_dir_all(&root)?;
                }
                fs::rename(&incoming, &root)?;
                let appdir = root.join("AppDir");
                entry.extraction = Some(self.extraction_info(&root, &appdir, &out, &info, &fp));
                self.finish_intake(&mut entry, &log, pr)?
                    .set_on_new(&mut entry);
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&incoming);
                needs_consent = e.downcast_ref::<NeedsFallbackConsent>().is_some();
                entry.unpack_failed = true;
                entry.last_error = Some(format!("{e:#}"));
                log.extend(format!("[extract] FAILED: {e:#}\n").bytes());
                self.write_log(&entry.id, LogKind::Extract, &log);
            }
        }

        after_unpacking();
        if let Some(p) = &preset {
            entry.profile.permissions = p.permissions.clone();
            entry.profile.preset = Some(p.name.clone());
        }
        if let (Some(p), Some(seen)) = (&opts.permissions, &seen) {
            // `p` is the preview the user adjusted. The preview only knew the
            // metadata; the full recommendation also knows what the unpacked
            // app links (GPU, audio, X11, …). Keep every change the user made
            // and take the full recommendation for everything else. `seen`
            // is the preview's recommendation the gate above compared `p`
            // with, so what is kept is what was confirmed.
            entry.profile.permissions = with_preview_edits(seen, p, &entry.recommended)?;
            entry.profile.preset = None;
            entry.profile.user_modified = entry.profile.permissions != entry.recommended;
        }
        entry.reviewed = opts.accept;
        // Where each extra folder the person gave the new app leads now,
        // remembered as for a change the person makes (decision 7 of
        // 2026-11-23); SAM's own recommendation names none.
        sam_core::places::remember_new_folders(
            None,
            &entry.profile.permissions,
            &mut entry.folder_places,
        );
        pr.step(ADD_STEPS, 4, 0.0, "");
        if entry.extraction.is_some()
            && opts
                .launcher
                .unwrap_or(self.config.general.desktop_integration)
        {
            match desktop::install_launcher(&self.paths, &entry) {
                Ok(p) => entry.desktop_entry = Some(p),
                Err(e) => entry.last_error = Some(format!("launcher: {e:#}")),
            }
        }
        if opts.hide_duplicates && entry.desktop_entry.is_some() {
            for h in self.hide_menu_entries(&entry) {
                menu::merge_hidden(&mut entry.hidden_entries, h);
            }
        }
        // A new record: refused when another SAM process added an app
        // under the same ID meanwhile, whose record stays as it is.
        super::facts::before_hand_in();
        if let Err(e) = reg.create(&mut entry) {
            // No record lists the menu entries this add hid, so removing an
            // app would never put them back: they are put back now. This
            // add alone hid each of them: an add passes over the entries
            // SAM hid already.
            for h in &entry.hidden_entries {
                if let Err(r) = menu::restore(h, &entry.id) {
                    errln!(
                        "sam-jail: {}",
                        sam_core::i18n::trf(
                            "could not restore the menu entry {entry}: {error}",
                            &[
                                ("entry", &h.original.display()),
                                ("error", &format!("{r:#}")),
                            ],
                        )
                    );
                }
            }
            return Err(e);
        }
        let warnings = self.app_warnings(&entry, &self.host());
        pr.step(ADD_STEPS, 4, 1.0, "");
        let missing_tool = (needs_consent && info.payload == sam_detect::PayloadFormat::Dwarfs)
            .then_some("dwarfs");
        Ok(AddOutcome {
            entry,
            created: true,
            relocated: false,
            needs_fallback_consent: needs_consent,
            missing_tool,
            warnings,
        })
    }

    pub(super) fn extraction_info(
        &self,
        root: &Path,
        appdir: &Path,
        out: &sam_intake::extract::ExtractOutcome,
        info: &sam_detect::AppImageInfo,
        fp: &Fingerprint,
    ) -> ExtractionInfo {
        let mut warnings = Vec::new();
        let suspicious = out.report.all_suspicious();
        if !suspicious.is_empty() {
            warnings.push(Warning::warn(
                "suspicious-payload",
                "Unusual files in the AppImage",
                sam_core::i18n::trn(
                    "{n} item was made safe while unpacking: {items}",
                    "{n} items were made safe while unpacking: {items}",
                    suspicious.len() as u64,
                    &[(
                        "items",
                        &suspicious
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("; "),
                    )],
                ),
            ));
        }
        if out.method.contains("appimage-extract") {
            warnings.push(Warning::info(
                "fallback-extraction",
                "The AppImage unpacked itself",
                "The AppImage unpacked itself inside a restricted sandbox.",
            ));
        }
        ExtractionInfo {
            root: root.to_path_buf(),
            appdir: appdir.to_path_buf(),
            entry: "AppRun".into(),
            method: out.method.clone(),
            compression: info.compression.clone().unwrap_or_else(|| {
                if info.kind == AppImageType::Type1 {
                    "iso9660".into()
                } else {
                    "unknown".into()
                }
            }),
            file_count: out.report.file_count,
            total_size: out.report.total_size,
            extracted_at: now(),
            source: fp.clone(),
            suspicious,
            warnings,
        }
    }

    /// Metadata, icon, dependency detection and recommendation for an
    /// extracted entry: sets the first two on `entry` (the copy being
    /// worked on) and returns what the analysis found, for the caller to
    /// hand in ([`super::facts::DetectFacts`]).
    pub(super) fn finish_intake(
        &self,
        entry: &mut AppEntry,
        extract_log: &[u8],
        pr: &ProgressSink,
    ) -> Result<super::facts::DetectFacts> {
        pr.step(ADD_STEPS, 2, 0.0, "");
        let mut x = entry
            .extraction
            .clone()
            .context(sam_core::i18n::tr("the AppImage has not been unpacked yet; unpack it with Unpack Again (sam-jail reextract APP)"))?;
        if !x.appdir.join("AppRun").exists() {
            // Some AppImages ship without AppRun; fall back to the desktop Exec.
            if let Some(c) = entry_from_exec(&x.appdir, &entry.metadata.exec) {
                x.entry = c.display().to_string();
                entry.extraction = Some(x.clone());
            }
        }
        entry.metadata.icon_path = metadata::cache_icon(
            &x.appdir,
            &entry.metadata.icon_name,
            &entry.id,
            &self.paths.icons_dir(),
            &x.root,
        )
        .ok()
        .flatten();
        if (entry.name.is_empty() || entry.name == id::slug_from_filename(&entry.source_path))
            && !entry.metadata.name.is_empty()
        {
            entry.name = entry.metadata.name.clone();
        }
        // Written outside any sandbox, so never through a link that might
        // be there (audit I-F2). These three copies (the metadata, the
        // unpack tools' messages, the menu entry as the app ships it) are
        // for people looking into the unpacked folder; nothing in SAM reads
        // them, so one that cannot be written (refused because the unpack
        // left something in its place) is left out rather than stopping the
        // add. The record and the logs SAM reads are written with errors
        // checked.
        let _ = sam_core::util::write_new(
            &x.root.join("metadata.json"),
            &serde_json::to_vec_pretty(&entry.metadata)?,
        );
        // The unpack tools' messages name files from the AppImage: only
        // their text is kept (audit I-F11).
        let extract_log = sam_core::terminal::plain_text(extract_log);
        let _ = sam_core::util::write_new(&x.root.join("extraction.log"), extract_log.as_bytes());
        self.write_log(&entry.id, LogKind::Extract, extract_log.as_bytes());
        if let Some(df) = &entry.metadata.desktop_file {
            if let Some(src) = sam_intake::normalize::safe_resolve(&x.appdir, Path::new(df)) {
                let desktop = x.root.join("desktop");
                if sam_core::util::real_dir(&desktop).is_ok() {
                    if let Ok(data) = fs::read(&src) {
                        let _ = sam_core::util::write_new(
                            &desktop.join(Path::new(df).file_name().unwrap_or_default()),
                            &data,
                        );
                    }
                }
            }
        }
        self.analyse(entry, pr)
    }

    /// Analyses the unpacked copy `entry` names and works out SAM's
    /// recommendation from what it finds. Changes no record: what it found
    /// is handed in by the caller ([`super::facts::DetectFacts`]).
    pub(super) fn analyse(
        &self,
        entry: &AppEntry,
        pr: &ProgressSink,
    ) -> Result<super::facts::DetectFacts> {
        let x = entry
            .extraction
            .clone()
            .context(sam_core::i18n::tr("the AppImage has not been unpacked yet; unpack it with Unpack Again (sam-jail reextract APP)"))?;
        let mut failed = None;
        let report = if self.config.dependencies.static_analysis {
            let opts = AnalyzeOptions {
                entry: x.entry.clone(),
                exec_hint: (!entry.metadata.exec.is_empty()).then(|| entry.metadata.exec.clone()),
                ..Default::default()
            };
            pr.step(
                ADD_STEPS,
                3,
                0.0,
                sam_core::i18n::tr("Looking for the app's programs and libraries"),
            );
            let report = |n: usize, total: usize| {
                pr.step(
                    ADD_STEPS,
                    3,
                    n as f64 / total.max(1) as f64,
                    sam_core::i18n::trn(
                        "{done} of {n} program file read",
                        "{done} of {n} program files read",
                        total as u64,
                        &[("done", &n)],
                    ),
                )
            };
            match analyze_appdir_with(&x.appdir, &opts, &report) {
                Ok(r) => Some(r),
                Err(e) => {
                    failed = Some(sam_core::i18n::trf(
                        "dependency detection failed: {error}",
                        &[("error", &format!("{e:#}"))],
                    ));
                    None
                }
            }
        } else {
            None
        };
        if let Some(r) = &report {
            let mut log = String::new();
            log += &format!(
                "entry binary: {:?} (script: {})\nELF files: {}  bundled libraries: {}  arch: {}\n",
                r.entry_binary, r.entry_is_script, r.elf_count, r.bundled_libraries, r.arch
            );
            log += &format!(
                "requirements: {:?}\ncompatibility: {:?}  verdict: {:?}\n",
                r.requirements, r.compatibility, r.verdict
            );
            for m in &r.missing {
                log += &format!(
                    "needs {} [{:?}] host={} (by {})\n",
                    m.name,
                    m.class,
                    m.host_available,
                    m.needed_by.join(", ")
                );
            }
            for w in &r.warnings {
                log += &format!("warning: {}\n", w.message);
            }
            for n in &r.notes {
                log += &format!("note: {n}\n");
            }
            self.write_log(&entry.id, LogKind::Detect, log.as_bytes());
        }
        let file_name = entry
            .source_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rec = recommend(&entry.metadata, &file_name, report.as_ref());
        // The recommendation becomes the profile only when the app is added
        // (`DetectFacts::set_on_new`); afterwards what it asks for more is
        // only noted, worked out on the record as it is when the facts are
        // handed in (`DetectFacts::apply_to`).
        Ok(super::facts::DetectFacts {
            analysed: x.source.sha256.clone(),
            detection: report,
            recommended: rec.permissions,
            recommendation_notes: rec.notes,
            category: rec.category.as_str().into(),
            failed,
        })
    }

    /// Logs hold text from the app and its files: only that text is
    /// written, never escape codes for a terminal that shows the log
    /// (audit I-F11, L-F3).
    pub(super) fn write_log(&self, id: &str, kind: LogKind, data: &[u8]) {
        let logs = Logs::new(&self.paths);
        if let Ok((_, mut f)) = logs.create(id, kind) {
            let _ =
                std::io::Write::write_all(&mut f, sam_core::terminal::plain_text(data).as_bytes());
            let _ = logs.prune(id, kind, 5);
        }
    }
}

/// Whether a file with this checksum is `app`'s moved AppImage: the app's
/// file is gone and the checksum is that of what SAM unpacked for it. Not
/// the file's last seen checksum: the change check records a swapped file
/// there, and once the swapping app moved it elsewhere, adding it took the
/// swapped content for the unpacked one, which the update check and the
/// update then trusted (review B2 S6, R96). An app that was never unpacked
/// is not matched: its file is added as an app of its own.
pub(super) fn is_moved_copy(app: &AppEntry, sha256: &str) -> bool {
    !app.source_path.exists() && is_unpacked_content(app, sha256)
}

/// Whether a file with this checksum has the content SAM unpacked for
/// `app`; never for an app that was not unpacked.
pub(super) fn is_unpacked_content(app: &AppEntry, sha256: &str) -> bool {
    app.extraction
        .as_ref()
        .is_some_and(|x| x.source.sha256 == sha256)
}

/// The program to start for an app without `AppRun`: the first word of its
/// menu entry's `Exec`, looked up in `usr/bin`, the app's top folder and
/// `bin`, and only a file inside the app: `Exec=/usr/bin/x` or `../../x`
/// never becomes the entry point (audit I-F9).
fn entry_from_exec(appdir: &Path, exec: &str) -> Option<PathBuf> {
    let exec = exec.split_whitespace().next().filter(|e| !e.is_empty())?;
    ["usr/bin", "", "bin"]
        .iter()
        .map(|d| Path::new(d).join(exec))
        .find(|p| sam_intake::normalize::safe_resolve(appdir, p).is_some_and(|r| r.is_file()))
}

#[cfg(test)]
mod entry_tests {
    use super::entry_from_exec;
    use std::fs;
    use std::path::Path;

    /// An app without AppRun starts the program its menu entry names, found
    /// inside the app; a name that points outside it is never used.
    #[test]
    fn the_entry_from_exec_stays_inside_the_app() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("AppDir");
        fs::create_dir_all(app.join("usr/bin")).unwrap();
        fs::write(app.join("usr/bin/tool"), "#!/bin/sh\n").unwrap();
        fs::write(app.join("top"), "#!/bin/sh\n").unwrap();
        fs::write(tmp.path().join("outside"), "#!/bin/sh\n").unwrap();
        assert_eq!(
            entry_from_exec(&app, "tool %F").as_deref(),
            Some(Path::new("usr/bin/tool"))
        );
        assert_eq!(
            entry_from_exec(&app, "top").as_deref(),
            Some(Path::new("top"))
        );
        for bad in [
            "/usr/bin/sh",
            "../outside",
            "usr/bin/../../outside",
            "",
            "   ",
        ] {
            assert_eq!(entry_from_exec(&app, bad), None, "{bad:?}");
        }
        fs::create_dir(app.join("usr/bin/folder")).unwrap();
        assert_eq!(
            entry_from_exec(&app, "folder"),
            None,
            "a folder is no program"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// What another SAM process does after the AppImage was unpacked
        /// and before its settings are written into the record.
        static AFTER_UNPACKING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Called by `add` right before it writes the settings into the record.
    pub(super) fn after_unpacking() {
        if let Some(h) = AFTER_UNPACKING.with(|h| h.borrow_mut().take()) {
            h();
        }
    }

    /// `add --preset NAME` writes into the record the preset it checked
    /// before unpacking: when another SAM process replaces the preset with
    /// one that gives the whole home writable while the app is unpacked,
    /// the new sandbox still gets the settings that were checked, not the
    /// replacement, which no one confirmed.
    #[test]
    fn add_applies_the_preset_it_checked_even_when_it_changes_meanwhile() {
        if crate::doctor::bwrap_functional(&HostInfo::probe()).is_err() {
            crate::contracts::skip(
                "bubblewrap is not functional here (SAM unpacks inside a sandbox)",
            )
            .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        use sam_intake::testkit::{build, FixtureSpec};
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("Tool.AppImage");
        build(&img, &FixtureSpec::hello("Tool")).unwrap();
        let paths = Paths::rooted(&t.path().join("sam"));
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let mut preset = sam_profile::preset_template();
        preset.name = "Work".into();
        let file = paths.presets_dir().join("work.toml");
        fs::create_dir_all(paths.presets_dir()).unwrap();
        fs::write(&file, sam_storage::preset_to_toml(&preset).unwrap()).unwrap();
        let mut wider = preset.clone();
        wider.permissions.filesystem.home = true;
        wider.permissions.filesystem.home_access = sam_core::permissions::Access::Rw;
        let replacement = sam_storage::preset_to_toml(&wider).unwrap();
        AFTER_UNPACKING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || fs::write(&file, replacement).unwrap()))
        });
        let added = sam
            .add(
                &img,
                &AddOptions {
                    launcher: Some(false),
                    preset: Some("Work".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            AFTER_UNPACKING.with(|h| h.borrow().is_none()),
            "the preset was replaced while the app was unpacked"
        );
        let stored = sam.resolve(&added.entry.id).unwrap();
        assert_eq!(
            stored.profile.permissions, preset.permissions,
            "the checked preset is applied, not the replacement"
        );
    }

    use crate::ops::facts::tests::bwrap_works;

    /// The ID of the app being added from the AppImage SAM unpacked into
    /// `root` (the folder is named by it).
    fn unpacked_id(root: &Path) -> String {
        fs::read_dir(root)
            .unwrap()
            .flatten()
            .map(|d| d.file_name().to_string_lossy().into_owned())
            .find(|n| n.starts_with("appimage-"))
            .expect("nothing unpacked")
    }

    /// Adding an app saves a new record and refuses when the apps folder
    /// holds one of its ID by then: another SAM process added an app under
    /// the same ID while this one unpacked (two adds of the same AppImage).
    /// That record stays as it was, byte for byte, and the add says why.
    /// Before, the add saved its own record over the other one.
    #[test]
    fn create_refuses_an_existing_record() {
        if !bwrap_works() {
            return;
        }
        use sam_intake::testkit::{build, FixtureSpec};
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("Tool.AppImage");
        build(&img, &FixtureSpec::hello("Tool")).unwrap();
        let paths = Paths::rooted(&t.path().join("sam"));
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let root = sam.extracted_root();
        /// The record the other SAM process saved, and its bytes.
        type Planted = Option<(PathBuf, Vec<u8>)>;
        let planted: std::rc::Rc<RefCell<Planted>> = Default::default();
        let plant = planted.clone();
        AFTER_UNPACKING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let mut other = AppEntry {
                    id: unpacked_id(&root),
                    name: "Added By The Other SAM".into(),
                    reviewed: true,
                    ..Default::default()
                };
                other.profile.permissions.network.mode = NetworkMode::Full;
                let reg = Registry::new(&paths);
                reg.save_confirmed(&mut other).unwrap();
                let file = paths.app_file(&other.id);
                *plant.borrow_mut() = Some((file.clone(), fs::read(&file).unwrap()));
            }))
        });
        let err = sam
            .add(
                &img,
                &AddOptions {
                    launcher: Some(false),
                    ..Default::default()
                },
            )
            .expect_err("the add saved its record over the other one");
        let (file, bytes) = planted.borrow_mut().take().expect("nothing was planted");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("another SAM process added an app under the same ID meanwhile"),
            "{msg}"
        );
        assert_eq!(fs::read(&file).unwrap(), bytes, "the other record changed");
    }

    /// An add that cannot save its record, because another SAM process
    /// added an app under the same ID meanwhile, puts back the menu entries
    /// it hid, exactly as they were: no record lists them, so nothing would
    /// ever put them back. Before, they stayed hidden for good.
    #[test]
    fn a_refused_add_puts_back_the_menu_entries_it_hid() {
        if !bwrap_works() {
            return;
        }
        use sam_intake::testkit::{build, FixtureSpec};
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("Tool.AppImage");
        build(&img, &FixtureSpec::hello("Tool")).unwrap();
        let img = fs::canonicalize(&img).unwrap();
        let paths = Paths::rooted(&t.path().join("sam"));
        fs::create_dir_all(&paths.applications_dir).unwrap();
        // An unsandboxed menu entry of the same AppImage, as another
        // launcher writes it.
        let foreign = paths.applications_dir.join("tool.desktop");
        let foreign_text = format!(
            "[Desktop Entry]\nType=Application\nName=Tool\nExec=\"{}\" %U\n",
            img.display()
        );
        fs::write(&foreign, &foreign_text).unwrap();
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let root = sam.extracted_root();
        AFTER_UNPACKING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let mut other = AppEntry {
                    id: unpacked_id(&root),
                    name: "Added By The Other SAM".into(),
                    ..Default::default()
                };
                Registry::new(&paths).save_confirmed(&mut other).unwrap();
            }))
        });
        // Right before the add saves its record, the menu entry is hidden:
        // what the test sees afterwards is the entry put back, not an entry
        // the add never hid.
        let hidden = foreign.clone();
        crate::ops::facts::tests::at_hand_in(move || {
            let text = fs::read_to_string(&hidden).unwrap();
            assert!(
                text.contains("X-SAM-HiddenBy="),
                "the add did not hide the menu entry before saving its record: {text}"
            );
        });
        sam.add(
            &img,
            &AddOptions {
                launcher: Some(true),
                hide_duplicates: true,
                ..Default::default()
            },
        )
        .expect_err("the add saved its record over the other one");
        assert!(
            AFTER_UNPACKING.with(|h| h.borrow().is_none()),
            "nothing was planted"
        );
        assert!(
            crate::ops::facts::tests::hand_in_came(),
            "the add never came to saving its record"
        );
        assert_eq!(
            fs::read_to_string(&foreign).unwrap(),
            foreign_text,
            "the menu entry the add hid stays hidden"
        );
    }

    /// An add stopped after it unpacked the AppImage, or right before it
    /// saves the new record, leaves no record; the add run again adds the
    /// app, Ready.
    #[test]
    fn an_add_stopped_before_its_record_is_saved_leaves_no_record() {
        if !bwrap_works() {
            return;
        }
        use crate::ops::facts::tests::stopped_at_hand_in;
        use sam_intake::testkit::{build, FixtureSpec};
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("Tool.AppImage");
        build(&img, &FixtureSpec::hello("Tool")).unwrap();
        let sam = Sam::with_paths(Paths::rooted(&t.path().join("sam"))).unwrap();
        let opts = AddOptions {
            accept: true,
            launcher: Some(false),
            ..Default::default()
        };
        let add = || sam.add(&img, &opts);
        let no_record = |case: &str| {
            assert!(
                sam.registry().list().unwrap().is_empty(),
                "{case}: a record was saved"
            );
        };
        AFTER_UNPACKING.with(|h| {
            *h.borrow_mut() = Some(Box::new(|| {
                std::panic::resume_unwind(Box::new("stopped after unpacking"))
            }))
        });
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(add));
        assert!(
            ran.is_err() && AFTER_UNPACKING.with(|h| h.borrow().is_none()),
            "the add never unpacked"
        );
        no_record("after unpacking");
        stopped_at_hand_in(add);
        no_record("right before the record is saved");
        let added = add().unwrap();
        assert!(added.created);
        assert_eq!(
            sam.resolve(&added.entry.id).unwrap().state(),
            AppState::Ready
        );
    }

    /// An app added with the settings the person adjusted, and one added
    /// with a preset, store each extra folder cleaned (decision 7 of
    /// 2026-11-23: `..` taken back after a link from where the link leads,
    /// no trailing `/`) and remember where each leads, as a change the
    /// person makes does.
    #[test]
    fn an_app_added_with_settings_stores_its_folders_cleaned_and_remembered() {
        if crate::doctor::bwrap_functional(&HostInfo::probe()).is_err() {
            crate::contracts::skip(
                "bubblewrap is not functional here (SAM unpacks inside a sandbox)",
            )
            .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        use sam_intake::testkit::{build, FixtureSpec};
        // Beside the test program, outside `/tmp`, where SAM refuses every
        // grant.
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("added-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        for d in ["data/music", "data/other"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("data/music"), root.join("Music")).unwrap();
        let img = root.join("Tool.AppImage");
        build(&img, &FixtureSpec::hello("Tool")).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let r = root.display();
        let mut perms = PermissionSet::strict_gui();
        perms.filesystem.custom_write = vec![format!("{r}/Music/"), format!("{r}/Music/../other")];
        let home = sam_core::util::home_dir();
        let stored = |p: &str| sam_core::places::clean_folder_text(p, &home);
        let (music, other) = (
            stored(&format!("{r}/Music")),
            stored(&format!("{r}/data/other")),
        );
        let real = |d: &str| root.join(d).to_string_lossy().into_owned();
        let check = |id: &str| {
            let e = sam.resolve(id).unwrap();
            assert_eq!(
                e.profile.permissions.filesystem.custom_write,
                [music.clone(), other.clone()]
            );
            assert_eq!(e.folder_places.get(&music), Some(&real("data/music")));
            assert_eq!(e.folder_places.get(&other), Some(&real("data/other")));
        };
        let added = sam
            .add(
                &img,
                &AddOptions {
                    launcher: Some(false),
                    accept: true,
                    yes: true,
                    permissions: Some(perms.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        check(&added.entry.id);
        let img = root.join("Other.AppImage");
        build(&img, &FixtureSpec::hello("Other")).unwrap();
        let mut preset = sam_profile::preset_template();
        preset.name = "Folders".into();
        preset.permissions = perms;
        fs::create_dir_all(paths.presets_dir()).unwrap();
        fs::write(
            paths.presets_dir().join("folders.toml"),
            sam_storage::preset_to_toml(&preset).unwrap(),
        )
        .unwrap();
        let added = sam
            .add(
                &img,
                &AddOptions {
                    launcher: Some(false),
                    accept: true,
                    yes: true,
                    preset: Some("Folders".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        check(&added.entry.id);
    }
}
