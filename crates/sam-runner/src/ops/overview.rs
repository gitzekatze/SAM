//! Queries and the overview: warnings, discovery of AppImages, previews,
//! other tools' menu entries and scanning.

use super::*;

impl Sam {
    // ----------------------------------------------------------- queries

    pub fn evaluate(
        &self,
        perms: &PermissionSet,
        app: Option<&AppEntry>,
        host: &HostInfo,
    ) -> Evaluation {
        self.evaluate_as(perms, app, app.is_some_and(|a| a.metadata.terminal), host)
    }

    /// `terminal_program`: for an AppImage without a sandbox, from its metadata.
    fn evaluate_as(
        &self,
        perms: &PermissionSet,
        app: Option<&AppEntry>,
        terminal_program: bool,
        host: &HostInfo,
    ) -> Evaluation {
        // Where SAM keeps its own folders, so the page decides about an
        // extra folder in them as the sandbox does.
        let own_dirs = self.paths.sam_dirs(&self.config.extraction.location);
        // And where SAM's helpers listen, so it names a user folder that
        // leads there as the sandbox leaves it out.
        let sam_runtime = crate::launch::sam_runtime_folders(&self.paths);
        // What a start with these settings would not show of the user
        // folders and the extra read-only folders, from the start's own
        // plan, decided as a preview decides it: the page says what the
        // start does, also for a user folder set to a system folder or a
        // read grant inside SAM's own folders.
        let plan = crate::page_plan::page_answers(app, perms, &self.config, &self.paths, host);
        let ctx = WarningContext {
            app_needs_network: app.map(app_needs_network),
            host: Some(host),
            warn_x11: self.config.security.warn_x11,
            warn_full_home: self.config.security.warn_full_home,
            terminal_program,
            sam_dirs: &own_dirs,
            sam_runtime: &sam_runtime,
            folder_places: app.map(|a| &a.folder_places),
            plan: Some(&plan),
        };
        let mut warnings = evaluate(perms, &ctx);
        // Raw Bubblewrap arguments stop every start: the page says so with
        // the stop's own words, and its button removes them.
        if let Some(stop) = app.and_then(|a| crate::launch::raw_arguments_stop_of(a, perms)) {
            warnings.push(
                Warning::danger(
                    sam_core::permissions::RAW_ARGUMENTS_REMOVED,
                    "Raw Bubblewrap arguments",
                    stop.message,
                )
                .with_key(sam_core::permissions::RAW_ARGUMENTS_KEY),
            );
        }
        // A 32-bit start program's filter has the socketcall gap; no setting
        // causes or closes it, so it is information, not a warning.
        if app.is_some_and(|a| crate::launch::socket_limit_incomplete(a, perms, &self.config, host))
        {
            warnings.push(Warning::info(
                "socket-limit-32-bit",
                "Socket limit incomplete (32-bit)",
                "This app starts a 32-bit program. SAM's syscall filter limits its 32-bit calls as it limits 64-bit ones, with one gap, as in Flatpak: through the old socketcall call the app can open sockets of families the filter would refuse, because the family sits where no filter can read it. These include virtual-machine and kernel-crypto sockets and, when the app has full network access, Bluetooth sockets even with its Bluetooth switch off.",
            ));
        }
        Evaluation {
            risk: assess(perms),
            tags: sam_profile::tags::permission_tags(perms),
            warnings,
        }
    }

    /// All warnings relevant to an app: permissions, extraction, detection, state.
    pub fn app_warnings(&self, e: &AppEntry, host: &HostInfo) -> Vec<Warning> {
        let mut w = self
            .evaluate(&e.profile.permissions, Some(e), host)
            .warnings;
        if let Some(x) = &e.extraction {
            w.extend(x.warnings.iter().cloned());
        }
        if let Some(d) = &e.detection {
            w.extend(d.warnings.iter().cloned());
            if let Some(v) = d.verdict {
                let sev = match v {
                    IsolationVerdict::UnsafeToSandbox => Severity::Danger,
                    IsolationVerdict::LikelyBroken => Severity::Warning,
                    IsolationVerdict::WeaklyIsolated => Severity::Info,
                };
                w.push(Warning::new(
                    "isolation-verdict",
                    sev,
                    "Isolation assessment",
                    v.message(),
                ));
            }
        }
        match e.state() {
            AppState::Stale => {
                w.push(Warning::warn("stale", "AppImage changed", "The AppImage changed since SAM last recorded unpacking it. Unpack it again so that SAM starts this file and its record describes it."))
            }
            AppState::Missing => w.push(Warning::warn(
                "missing",
                "AppImage missing",
                "The AppImage no longer exists. You can still run the unpacked copy, point SAM at the moved file, or remove the app.",
            )),
            AppState::Broken => {
                w.push(Warning::danger("broken", "Not runnable", e.last_error.clone().unwrap_or_else(|| sam_core::i18n::tr("Unpacking or starting failed."))))
            }
            _ => {}
        }
        if !e.pending_changes.is_empty() {
            w.push(Warning::warn(
                "new-permissions",
                "Update needs new permissions",
                sam_core::i18n::trf(
                    "The updated AppImage likely needs: {needs}. Your own settings were kept; review them and grant access if needed.",
                    &[("needs", &e.pending_changes.join(", "))],
                ),
            ));
        }
        if e.profile.compatibility_mode {
            w.push(Warning::warn(
                "compat-mode",
                "Compatibility mode",
                sam_profile::COMPAT_WARNING,
            ));
        }
        if let Some(before) = &e.signing_key_changed {
            w.push(Warning::danger(
                "signing-key-changed",
                "Signed differently than before",
                sam_core::i18n::trf("The previous version was {before}. The current file is {now}. An update from the same developer normally keeps its key: make sure the file comes from where you expect.", &[("before", &before), ("now", &e.signature.as_ref().map(sig_words).unwrap_or_else(|| sam_core::i18n::tr("not checked")))]),
            ));
        }
        if e.signature
            .as_ref()
            .is_some_and(|s| s.state == sam_core::model::SignatureState::Invalid)
        {
            w.push(Warning::danger(
                "signature-invalid",
                "Signature does not match",
                e.signature
                    .as_ref()
                    .map(|s| s.detail.clone())
                    .unwrap_or_default(),
            ));
        }
        w
    }

    /// The sandbox an AppImage is unpacked in: Bubblewrap, running SAM's CLI
    /// (`sam-jail`, which provides the built-in reader as a subcommand). The
    /// CLI is this program or the `sam-jail` next to it, so a menu start
    /// (`sam-jail-run`) that unpacks again after *Free space* is isolated too.
    /// SAM never unpacks without it (threat model: "SAM's own unpacker …
    /// run in a sandbox"), whatever its program is called; only a
    /// developer build of a program that is not SAM's (a test) may.
    pub(super) fn extract_isolation(&self) -> Result<Option<sam_intake::extract::Isolation>> {
        let exe = std::env::current_exe()?;
        let host = self.host();
        let bwrap = host
            .tools
            .bwrap
            .as_ref()
            .filter(|_| host.userns.usable())
            .map(|b| b.path.clone());
        unpack_isolation(&exe, bwrap, &host)
    }

    /// The signature embedded in `path`, checked with GnuPG inside the
    /// unpack sandbox: the key and the signature are the file's, so a bug
    /// in GnuPG's packet parsing would otherwise run an attacker's code as
    /// the user (review 2026-11-23, F6; audit I-F18). Where SAM can build
    /// no sandbox, the signature counts as not checked, which asks before
    /// an update; only SAM's own update (`own_update`) is then checked as
    /// before, so SAM can still update itself there. Only a developer build
    /// of a program that is not SAM's (a test) runs GnuPG directly.
    pub(crate) fn check_signature(
        &self,
        path: &Path,
        own_update: bool,
    ) -> sam_core::model::SignatureInfo {
        use sam_detect::signature::{check, GnuPg};
        match self.extract_isolation() {
            Ok(Some(iso)) => check(
                path,
                &GnuPg::Sandboxed(&|program, home| {
                    sam_intake::extract::isolated_program(&iso, home, program)
                }),
            ),
            Ok(None) => check(path, &GnuPg::Direct),
            Err(_) if own_update => check(path, &GnuPg::Direct),
            Err(e) => sam_core::model::SignatureInfo {
                state: sam_core::model::SignatureState::Unchecked,
                fingerprint: None,
                detail: format!("{e:#}"),
                signed_at: None,
            },
        }
    }

    /// An AppImage's name and icon, read in the preview sandbox (audit
    /// I-F7). Where SAM can build no sandbox, nothing is read: the file
    /// name has to do. Only a developer build of a program that is not
    /// SAM's (a test) reads in its own process.
    pub(crate) fn peek_file(&self, path: &Path) -> Option<peek::Peek> {
        match self.extract_isolation() {
            Ok(Some(iso)) => peek::peek_isolated(&iso, path).ok(),
            Ok(None) => peek::peek(path).ok(),
            Err(_) => None,
        }
    }

    // ---------------------------------------------------------- overview

    /// Folders the overview searches: configured ones, plus Downloads when
    /// `general.scan_downloads` is on.
    pub fn default_scan_dirs(&self) -> Vec<PathBuf> {
        let downloads = sam_core::host::xdg_user_dirs(&sam_core::util::home_dir())
            .get("downloads")
            .cloned();
        self.config.scan_dirs(downloads.as_deref())
    }

    /// Every AppImage in the scanned folders or started by a menu entry,
    /// with name and icon read without unpacking. Nothing is executed.
    pub fn discover(&self) -> Result<Vec<DiscoveredApp>> {
        let scanned = self.scan(None)?;
        let foreign = menu::foreign_entries(&self.paths.applications_dir);
        let apps = self.registry().list()?;
        // (path, found via menu entry, added by hand)
        let mut paths: Vec<(PathBuf, bool, bool)> = scanned
            .iter()
            .map(|s| (s.path.clone(), false, false))
            .collect();
        let add = |p: PathBuf, menu: bool, manual: bool, paths: &mut Vec<(PathBuf, bool, bool)>| {
            if p.is_file() && !paths.iter().any(|(q, _, _)| q == &p) {
                paths.push((p, menu, manual));
            }
        };
        for f in &self.config.general.scan_files {
            let p = fs::canonicalize(sam_core::util::expand_home(f))
                .unwrap_or_else(|_| sam_core::util::expand_home(f));
            if looks_like_appimage(&p) {
                add(p, false, true, &mut paths);
            }
        }
        for f in &foreign {
            add(f.appimage.clone(), true, false, &mut paths);
        }
        // Sandboxed apps whose files live outside the scanned locations.
        for a in &apps {
            add(a.source_path.clone(), false, false, &mut paths);
        }
        let previews_dir = self.paths.data_dir.join("previews");
        let mut out = Vec::new();
        for (path, from_menu, manual) in paths {
            let meta = fs::metadata(&path).ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let p = self.cached_preview(&path, meta.as_ref(), &previews_dir);
            let md = AppImageMetadata {
                name: p.name.clone(),
                comment: p.comment.clone(),
                categories: p.categories.clone(),
                ..Default::default()
            };
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let category = sam_profile::infer_category(&md, &file_name, None);
            let scan = scanned.iter().find(|s| s.path == path);
            let menu_entries = foreign
                .iter()
                .filter(|f| f.appimage == path && f.hidden_by.is_none() && !f.hidden_elsewhere)
                .map(|f| MenuEntryInfo {
                    file: f.file.clone(),
                    name: f.name.clone(),
                    system: !f.file.starts_with(&self.paths.applications_dir),
                })
                .collect();
            out.push(DiscoveredApp {
                name: if p.name.is_empty() {
                    id::slug_from_filename(&path)
                } else {
                    p.name
                },
                comment: p.comment,
                version: p.version,
                categories: p.categories,
                category: category.as_str().to_string(),
                category_label: category.label().to_string(),
                icon: p.icon,
                sandboxed: apps
                    .iter()
                    .find(|a| a.source_path == path)
                    .map(|a| a.id.clone()),
                moved_from: scan.and_then(|s| s.moved_from.clone()),
                menu_entries,
                from_menu,
                manual,
                size,
                path,
            });
        }
        out.sort_by_key(|d| d.name.to_lowercase());
        Ok(out)
    }

    pub(super) fn cached_preview(
        &self,
        path: &Path,
        meta: Option<&fs::Metadata>,
        dir: &Path,
    ) -> Preview {
        let mtime = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = format!(
            "{}|{}|{mtime}",
            path.display(),
            meta.map(|m| m.len()).unwrap_or(0)
        );
        let stem = fingerprint::short_hash(path.to_string_lossy().as_bytes());
        let cache = dir.join(format!("{stem}.json"));
        if let Some(p) = fs::read(&cache)
            .ok()
            .and_then(|b| serde_json::from_slice::<Preview>(&b).ok())
        {
            if p.key == key {
                return cleaned(p);
            }
        }
        let mut p = Preview {
            key,
            ..Default::default()
        };
        if let Some(pk) = self.peek_file(path) {
            p.name = pk.metadata.name;
            p.comment = pk.metadata.comment;
            p.version = pk.metadata.version;
            p.categories = pk.metadata.categories;
            if let Some((data, fmt)) = pk.icon {
                let icon = dir.join(format!("{stem}.{}", fmt.ext()));
                if fs::create_dir_all(dir).is_ok()
                    && sam_core::util::atomic_write(&icon, &data).is_ok()
                {
                    p.icon = Some(icon);
                }
            }
        }
        if fs::create_dir_all(dir).is_ok() {
            let _ =
                sam_core::util::atomic_write(&cache, &serde_json::to_vec(&p).unwrap_or_default());
        }
        p
    }
}

/// A preview taken from the cache, cleaned again by the rule for an
/// AppImage's metadata: a cache written before the preview's answer was
/// cleaned, perhaps by a reader a crafted image took over, shows only
/// cleaned text too (review of #229, N3). Cleaning a cleaned preview
/// changes nothing.
fn cleaned(p: Preview) -> Preview {
    let md = sam_intake::metadata::clean_metadata(sam_core::model::AppImageMetadata {
        name: p.name,
        comment: p.comment,
        version: p.version,
        categories: p.categories,
        ..Default::default()
    });
    Preview {
        name: md.name,
        comment: md.comment,
        version: md.version,
        categories: md.categories,
        ..p
    }
}

/// The moment between a hide's read of the record and its save, where a
/// test lets another SAM process hide an entry; outside tests nothing
/// happens here. A function of its own, so the translation collector skips
/// only it as test code.
fn before_hidden_entries_are_saved() {
    #[cfg(test)]
    menu_entry_tests::before_save();
}

impl Sam {
    /// The settings SAM would use for an AppImage that has no sandbox yet,
    /// from its metadata only (nothing is unpacked or run). `perms` evaluates
    /// the user's adjusted settings instead.
    pub fn preview(&self, path: &Path, perms: Option<PermissionSet>) -> Result<serde_json::Value> {
        let path = fs::canonicalize(path).with_context(|| {
            sam_core::i18n::trf("{file} does not exist", &[("file", &path.display())])
        })?;
        let md = self
            .peek_file(&path)
            .map(|p| p.metadata)
            .unwrap_or_default();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rec = sam_profile::recommend(&md, &file_name, None);
        let permissions = perms.unwrap_or_else(|| rec.permissions.clone());
        let host = self.host();
        let selection = crate::bwrap::check(&host).ok();
        let ev = self.evaluate_as(&permissions, None, md.terminal, &host);
        Ok(serde_json::json!({
            "category": rec.category.as_str(),
            "category_label": rec.category.label(),
            "recommended": rec.permissions,
            "permissions": permissions,
            "notes": rec.notes,
            "selection": selection,
            "risk": ev.risk,
            "tags": ev.tags,
            "warnings": ev.warnings,
        }))
    }

    /// Unsandboxed menu entries that start this app's AppImage.
    pub fn menu_duplicates(&self, entry: &AppEntry) -> Vec<menu::ForeignEntry> {
        menu::foreign_entries(&self.paths.applications_dir)
            .into_iter()
            .filter(|f| {
                f.appimage == entry.source_path && f.hidden_by.is_none() && !f.hidden_elsewhere
            })
            .collect()
    }

    /// Hides this app's unsandboxed duplicate menu entries and returns
    /// what it hid, for the app's list of hidden entries
    /// ([`menu::merge_hidden`]).
    pub(super) fn hide_menu_entries(&self, entry: &AppEntry) -> Vec<sam_core::model::HiddenEntry> {
        let mut hid = Vec::new();
        for f in self.menu_duplicates(entry) {
            match menu::hide(&f.file, &self.paths.applications_dir, &entry.id) {
                Ok(h) => hid.push(h),
                Err(e) => errln!(
                    "sam-jail: {}",
                    sam_core::i18n::trf(
                        "could not hide the menu entry {file}: {error}",
                        &[("file", &f.file.display()), ("error", &format!("{e:#}"))]
                    )
                ),
            }
        }
        hid
    }

    /// Hide this app's unsandboxed duplicate menu entries now. The entries
    /// it hid are added to the app's list as it is when it is saved, so an
    /// entry another SAM process hid meanwhile stays in it.
    pub fn hide_duplicates(&self, query: &str) -> Result<AppEntry> {
        let e = self.resolve(query)?;
        let hid = self.hide_menu_entries(&e);
        before_hidden_entries_are_saved();
        self.update_record(&e.id, |f| {
            for h in hid {
                menu::merge_hidden(&mut f.hidden_entries, h);
            }
        })
    }

    /// Put back the menu entries SAM hid for this app. Exactly the entries
    /// it put back are taken out of the app's list as it is when it is
    /// saved, so an entry another SAM process hid meanwhile stays in it;
    /// when one entry cannot be put back, the entries put back before it
    /// are taken out of the list before the error is returned.
    pub fn restore_menu_entries(&self, query: &str) -> Result<AppEntry> {
        let e = self.resolve(query)?;
        let mut restored = Vec::new();
        let mut failed = None;
        for h in &e.hidden_entries {
            match menu::restore(h, &e.id) {
                Ok(()) => restored.push(h),
                Err(err) => {
                    failed = Some(err);
                    break;
                }
            }
        }
        let saved = self.update_record(&e.id, |f| {
            // The whole entry is compared, not only its file: an entry whose
            // record another SAM process changed meanwhile to other values
            // stays listed, so SAM can still put it back. An entry hidden
            // again meanwhile with the same values (putting an entry back
            // writes its values from before back, and the record of an
            // override file never changes) is taken out, as with a
            // comparison by its file alone. One
            // that stays listed although its file was put back here leaves
            // the list at the next restore, which finds no mark of SAM's in
            // the file and leaves the file alone.
            f.hidden_entries.retain(|h| !restored.contains(&h));
        })?;
        match failed {
            Some(err) => Err(err),
            None => Ok(saved),
        }
    }

    pub fn scan(&self, dirs: Option<Vec<PathBuf>>) -> Result<Vec<ScanItem>> {
        let dirs = dirs.unwrap_or_else(|| self.default_scan_dirs());
        let apps = self.registry().list()?;
        let mut out: Vec<ScanItem> = Vec::new();
        fn walk(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                let Ok(m) = fs::metadata(&p) else { continue };
                if m.is_dir() {
                    if depth > 0 && !e.file_name().to_string_lossy().starts_with('.') {
                        walk(&p, depth - 1, found);
                    }
                } else if m.is_file() && m.len() > 4096 && looks_like_appimage(&p) {
                    found.push(p);
                }
            }
        }
        let mut found = Vec::new();
        for d in &dirs {
            walk(d, 2, &mut found);
        }
        found.sort();
        found.dedup();
        for p in found {
            let canon = fs::canonicalize(&p).unwrap_or(p.clone());
            let size = fs::metadata(&canon).map(|m| m.len()).unwrap_or(0);
            let registered = apps
                .iter()
                .find(|a| a.source_path == canon)
                .map(|a| a.id.clone());
            let mut moved_from = None;
            if registered.is_none() {
                // Offered as moved only with what SAM unpacked for the app,
                // as adding it then relocates (review B2 S6, R96).
                let cands: Vec<&AppEntry> = apps
                    .iter()
                    .filter(|a| {
                        !a.source_path.exists()
                            && a.extraction.as_ref().is_some_and(|x| x.source.size == size)
                    })
                    .collect();
                if !cands.is_empty() {
                    if let Ok(sha) = fingerprint::sha256_file(&canon) {
                        moved_from = cands
                            .iter()
                            .find(|a| super::add::is_moved_copy(a, &sha))
                            .map(|a| a.id.clone());
                    }
                }
            }
            out.push(ScanItem {
                path: canon,
                registered,
                moved_from,
                size,
            });
        }
        Ok(out)
    }
}

/// SAM's own programs. They unpack AppImages only inside a sandbox, also
/// in a developer build.
const SAM_PROGRAMS: &[&str] = &["sam-jail", "sam-jail-run", "sam-jail-gui"];

/// The unpack sandbox for the program `exe`, given the Bubblewrap that can
/// run here (`None` when it cannot). The reader is `exe` itself when it is
/// SAM's CLI, else the `sam-jail` next to it. Without either, every
/// release build refuses with a coded error, whatever the program is
/// called; only a developer build of a program that is not SAM's (the
/// tests) unpacks in its own process. Packages may rename SAM's programs
/// (Nix calls a wrapped one `.sam-jail-wrapped`), so the name alone must
/// never let SAM unpack or run GnuPG without a sandbox (review B2 S6,
/// R93). Nothing that runs a release build relies on unpacking without a
/// sandbox here: the benchmark (`sam-jail dev bench`) unpacks an image it
/// built itself with `isolation: None`, not through this function, and the
/// tests are developer builds. The same rule as SAM's developer variables
/// (decision 16 of 2026-11-23). SAM's own update is the one documented
/// exception for GnuPG: `check_signature` still checks it directly where
/// no sandbox can be built (docs/security.md).
fn unpack_isolation(
    exe: &Path,
    bwrap: Option<PathBuf>,
    host: &sam_core::HostInfo,
) -> Result<Option<sam_intake::extract::Isolation>> {
    // Known untested line: every test is a developer build, so no test
    // sees this switch in a release build (a release-build check is a
    // follow-up).
    isolation_for(exe, bwrap, host, cfg!(debug_assertions))
}

/// unpack_isolation's rule, with the build mode as a parameter so both
/// modes can be tested in a developer build. The `sam-jail` next to the
/// program counts only as a program that can run
/// ([`sam_core::util::beside_program`]): the empty file a start makes at
/// that name where it is missing, so that an app cannot put a program of
/// its own there, counts as missing, and SAM then says what is missing
/// instead of failing inside the sandbox.
fn isolation_for(
    exe: &Path,
    bwrap: Option<PathBuf>,
    host: &sam_core::HostInfo,
    developer_build: bool,
) -> Result<Option<sam_intake::extract::Isolation>> {
    let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let reader = if name == "sam-jail" {
        Some(exe.to_path_buf())
    } else {
        exe.parent()
            .and_then(|d| sam_core::util::beside_program(d, "sam-jail"))
    };
    match (bwrap, reader) {
        (Some(bwrap), Some(self_exe)) => {
            // The same system and the same baseline filter as an app; no
            // nested sandboxes, no Bluetooth (audit I-F17); and no memory
            // files or System V shared memory, which the address-space
            // limit does not count (spec B1-1).
            let filter = crate::kernel::filter_bytes(&crate::kernel::SeccompSpec {
                strict: false,
                allow_userns: false,
                bluetooth: false,
                i386: false,
                unpacking: true,
            })?;
            Ok(Some(sam_intake::extract::Isolation {
                bwrap,
                self_exe,
                system: sam_sandbox::helper_system_args(host),
                filter: Some(filter),
            }))
        }
        (bwrap, _) if !developer_build || SAM_PROGRAMS.contains(&name) => {
            let why = if bwrap.is_none() {
                sam_core::i18n::tr("Bubblewrap cannot run on this computer")
            } else {
                sam_core::i18n::tr("SAM's command line (sam-jail) is not next to this program")
            };
            Err(sam_core::error::CodedError::new(
                "unpack-needs-sandbox",
                sam_core::i18n::trf(
                    "SAM unpacks AppImages only inside a sandbox, and none can be built here: {reason}. Diagnostics (sam-jail doctor) says what is missing.",
                    &[("reason", &why)],
                ),
            )
            .into())
        }
        _ => Ok(None),
    }
}

/// What the app page says about the computer's files, read from the start
/// plan of the app being looked at.
#[cfg(test)]
#[path = "overview_page_tests.rs"]
mod page_tests;

#[cfg(test)]
mod preview_cache_tests {
    use super::*;

    /// A preview cached before the preview's answer was cleaned, with
    /// markup, hidden characters and an overlong name in it, is shown
    /// cleaned: the cache is cleaned again when it is read (review of
    /// #229, N3).
    #[test]
    fn a_cached_preview_is_cleaned_when_it_is_read() {
        let root = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(&root.path().join("sam"))).unwrap();
        let file = root.path().join("Old.AppImage");
        fs::write(&file, b"not read: the cache answers").unwrap();
        let meta = fs::metadata(&file).unwrap();
        let mtime = meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let dir = root.path().join("previews");
        fs::create_dir_all(&dir).unwrap();
        let stem = fingerprint::short_hash(file.to_string_lossy().as_bytes());
        let old = serde_json::json!({
            "key": format!("{}|{}|{mtime}", file.display(), meta.len()),
            "name": format!("<b>Evil</b>\u{202e}{}", "n".repeat(200)),
            "comment": "a\u{200B}b",
            "version": "1\n2",
            "categories": ["\u{200B} Game", "\u{202E}"],
        });
        fs::write(dir.join(format!("{stem}.json")), old.to_string()).unwrap();

        let p = sam.cached_preview(&file, Some(&meta), &dir);
        assert_eq!(p.name, format!("‹b›Evil‹/b›{}…", "n".repeat(117)));
        assert_eq!(p.comment, "ab");
        assert_eq!(p.version, "12");
        assert_eq!(p.categories, vec!["Game"]);
    }
}

#[cfg(test)]
pub(super) mod menu_entry_tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// What another SAM process does between a hide's read of the
        /// record and its save ([`meanwhile`]).
        static BEFORE_SAVE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Called by a hide of menu entries after it hid them and before it
    /// saves the record.
    pub(super) fn before_save() {
        if let Some(h) = BEFORE_SAVE.with(|h| h.borrow_mut().take()) {
            h();
        }
    }

    /// The next hide of menu entries on this thread first runs `f` before
    /// it saves.
    pub(in crate::ops) fn meanwhile(f: impl FnOnce() + 'static) {
        BEFORE_SAVE.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    const ID: &str = "appimage-tool-1a2b";

    /// SAM's folders in a scratch folder, an AppImage file and a record of
    /// it; the record's AppImage is the file's real place, as menu entries
    /// name it.
    fn app() -> (tempfile::TempDir, Paths, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(&t.path().join("sam"));
        fs::create_dir_all(&paths.applications_dir).unwrap();
        let img = t.path().join("Tool.AppImage");
        fs::write(&img, b"not read").unwrap();
        let img = fs::canonicalize(&img).unwrap();
        let mut e = AppEntry {
            id: ID.into(),
            name: "Tool".into(),
            source_path: img.clone(),
            ..Default::default()
        };
        Sam::with_paths(paths.clone())
            .unwrap()
            .registry()
            .save_confirmed(&mut e)
            .unwrap();
        (t, paths, img)
    }

    /// An unsandboxed menu entry `name` that starts `img`, as another
    /// launcher would write it.
    fn foreign_entry(paths: &Paths, name: &str, img: &Path) -> PathBuf {
        let file = paths.applications_dir.join(name);
        fs::write(
            &file,
            format!(
                "[Desktop Entry]\nType=Application\nName=Tool\nExec=\"{}\" %U\n",
                img.display()
            ),
        )
        .unwrap();
        file
    }

    fn hidden(sam: &Sam) -> Vec<PathBuf> {
        sam.resolve(ID)
            .unwrap()
            .hidden_entries
            .iter()
            .map(|h| h.original.clone())
            .collect()
    }

    /// A menu entry that another SAM process hides between this hide's
    /// read of the record and its save stays in the app's list of hidden
    /// entries, beside the one this hide adds (before, this hide wrote the
    /// list it had read back, so the entry hidden meanwhile was dropped
    /// from the record, and putting the entries back missed it).
    #[test]
    fn hiding_a_menu_entry_keeps_one_hidden_meanwhile() {
        let (_t, paths, img) = app();
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let a = foreign_entry(&paths, "a-tool.desktop", &img);
        let b = paths.applications_dir.join("b-tool.desktop");
        let other = paths.clone();
        meanwhile(move || {
            foreign_entry(&other, "b-tool.desktop", &img);
            let e = Sam::with_paths(other).unwrap().hide_duplicates(ID).unwrap();
            assert_eq!(e.hidden_entries.len(), 1, "B hidden by the other process");
        });
        sam.hide_duplicates(ID).unwrap();
        let listed = hidden(&sam);
        assert!(listed.contains(&a), "the entry this hide hid: {listed:?}");
        assert!(
            listed.contains(&b),
            "the entry hidden meanwhile stays: {listed:?}"
        );
        assert_eq!(listed.len(), 2, "{listed:?}");
    }

    /// Putting an app's menu entries back takes exactly the entries put
    /// back out of its list: when one entry cannot be put back, the ones
    /// put back before it are taken out of the list before the error is
    /// returned, and the one that failed stays listed, so the next try puts
    /// back only that one (before, the whole list stayed, naming entries
    /// already put back).
    #[test]
    fn restoring_menu_entries_forgets_those_put_back_before_a_failure() {
        let (_t, paths, img) = app();
        let sam = Sam::with_paths(paths.clone()).unwrap();
        let a = foreign_entry(&paths, "a-tool.desktop", &img);
        let b = foreign_entry(&paths, "b-tool.desktop", &img);
        sam.hide_duplicates(ID).unwrap();
        assert_eq!(hidden(&sam), [a.clone(), b.clone()]);
        // B cannot be written back: the name of the file SAM writes it
        // through first is taken by a folder.
        let blocker = paths
            .applications_dir
            .join(format!(".b-tool.desktop.tmp-{}", std::process::id()));
        fs::create_dir(&blocker).unwrap();
        sam.restore_menu_entries(ID)
            .expect_err("B cannot be put back");
        assert_eq!(
            hidden(&sam),
            std::slice::from_ref(&b),
            "A was put back, B was not"
        );
        let e = sam.resolve(ID).unwrap();
        let shown: Vec<PathBuf> = sam
            .menu_duplicates(&e)
            .into_iter()
            .map(|f| f.file)
            .collect();
        assert_eq!(shown, [a], "A is in the menu again");
        // With the way free again, the rest is put back.
        fs::remove_dir(&blocker).unwrap();
        sam.restore_menu_entries(ID).unwrap();
        assert!(hidden(&sam).is_empty());
    }
}

#[cfg(test)]
mod unpack_isolation_tests {
    use super::{isolation_for, unpack_isolation};
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn a_menu_start_unpacks_in_a_sandbox_with_the_cli_next_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("sam-jail");
        fs::write(&cli, b"").unwrap();
        runnable(&cli);
        let run = dir.path().join("sam-jail-run");
        let iso = unpack_isolation(
            &run,
            Some(PathBuf::from("/usr/bin/bwrap")),
            &sam_core::HostInfo::default(),
        )
        .unwrap()
        .expect("sam-jail-run unpacks in a sandbox");
        assert_eq!(iso.self_exe, cli, "the reader is the sam-jail next to it");
        // The same system view and baseline filter as an app (audit I-F17),
        // with the unpack sandboxes' own rows on top (spec B1-1).
        assert!(iso
            .system
            .windows(3)
            .any(|w| w == ["--ro-bind", "/usr", "/usr"]));
        let filter = iso
            .filter
            .expect("the unpack sandbox has the syscall filter");
        assert_eq!(
            filter,
            crate::kernel::filter_bytes(&crate::kernel::SeccompSpec {
                unpacking: true,
                ..Default::default()
            })
            .unwrap()
        );
    }

    /// `p` made a program that can run, as an installation leaves SAM's
    /// command line.
    fn runnable(p: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The empty, read-only file a start makes at a missing `sam-jail`
    /// beside SAM's program, so that an app cannot put a program of its
    /// own there, is never taken for the command line that unpacks
    /// AppImages in a sandbox, nor a link at that name: SAM refuses to
    /// unpack and says that `sam-jail` is not next to the program, rather
    /// than unpack with a program an app pointed the link at.
    #[test]
    fn the_empty_file_at_the_command_lines_name_unpacks_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("sam-jail");
        fs::write(&cli, b"").unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o444)).unwrap();
        let run = dir.path().join("sam-jail-run");
        let bwrap = || Some(PathBuf::from("/usr/bin/bwrap"));
        let host = sam_core::HostInfo::default();
        let refused = |what: &str| {
            let err = isolation_for(&run, bwrap(), &host, false).unwrap_err();
            assert_eq!(
                sam_core::error::code_of(&err),
                Some("unpack-needs-sandbox"),
                "{what}: {err:#}"
            );
            assert!(
                format!("{err:#}").contains("is not next to this program"),
                "{what}: {err:#}"
            );
        };
        refused("the empty file");
        fs::remove_file(&cli).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"#!/bin/sh\n").unwrap();
        runnable(&elsewhere);
        std::os::unix::fs::symlink(&elsewhere, &cli).unwrap();
        refused("a link");
        // Control: the real command line there is taken.
        fs::remove_file(&cli).unwrap();
        fs::write(&cli, b"#!/bin/sh\n").unwrap();
        runnable(&cli);
        let iso = isolation_for(&run, bwrap(), &host, false).unwrap();
        assert_eq!(iso.map(|i| i.self_exe), Some(cli));
    }

    #[test]
    fn sams_programs_never_unpack_without_a_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["sam-jail", "sam-jail-run", "sam-jail-gui"] {
            let exe = dir.path().join(name);
            let err = unpack_isolation(&exe, None, &sam_core::HostInfo::default()).unwrap_err();
            assert_eq!(
                sam_core::error::code_of(&err),
                Some("unpack-needs-sandbox"),
                "{name} without Bubblewrap refuses: {err:#}"
            );
        }
        // Bubblewrap works, but no sam-jail next to sam-jail-run.
        let err = unpack_isolation(
            &dir.path().join("sam-jail-run"),
            Some(PathBuf::from("/usr/bin/bwrap")),
            &sam_core::HostInfo::default(),
        )
        .unwrap_err();
        assert_eq!(sam_core::error::code_of(&err), Some("unpack-needs-sandbox"));
    }

    /// A release build of SAM refuses to unpack without a sandbox whatever
    /// its program is called, and the refusal names what is missing. A
    /// packaged SAM may call its program something else (Nix:
    /// `.sam-jail-wrapped`); only a developer build of a test program
    /// unpacks in its own process (review B2 S6, R93).
    #[test]
    fn a_release_build_of_any_name_never_unpacks_without_a_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let host = sam_core::HostInfo::default();
        for name in [".sam-jail-wrapped", "sam", "sandbox-0123abcd"] {
            let exe = dir.path().join(name);
            let err = isolation_for(&exe, None, &host, false).unwrap_err();
            assert_eq!(
                sam_core::error::code_of(&err),
                Some("unpack-needs-sandbox"),
                "{name} in a release build without Bubblewrap refuses: {err:#}"
            );
            let text = format!("{err:#}");
            assert!(
                text.contains("Bubblewrap cannot run"),
                "the refusal says Bubblewrap is missing: {text}"
            );
            assert!(
                !text.contains("is not next to this program"),
                "the refusal names only what is missing: {text}"
            );
            // Bubblewrap works, but no sam-jail next to the program.
            let err = isolation_for(&exe, Some(PathBuf::from("/usr/bin/bwrap")), &host, false)
                .unwrap_err();
            assert_eq!(sam_core::error::code_of(&err), Some("unpack-needs-sandbox"));
            let text = format!("{err:#}");
            assert!(
                text.contains("is not next to this program"),
                "the refusal says sam-jail is missing: {text}"
            );
            assert!(
                !text.contains("Bubblewrap cannot run"),
                "the refusal names only what is missing: {text}"
            );
        }
        // The same test program as a developer build still unpacks in its
        // own process.
        let test_binary = dir.path().join("sandbox-0123abcd");
        assert!(isolation_for(&test_binary, None, &host, true)
            .unwrap()
            .is_none());
    }

    /// SAM's own programs refuse to unpack without a sandbox in every
    /// build, developer builds included.
    #[test]
    fn sams_programs_refuse_without_a_sandbox_in_every_build() {
        let dir = tempfile::tempdir().unwrap();
        let host = sam_core::HostInfo::default();
        for developer_build in [true, false] {
            for name in ["sam-jail", "sam-jail-run", "sam-jail-gui"] {
                let exe = dir.path().join(name);
                let err = isolation_for(&exe, None, &host, developer_build).unwrap_err();
                assert_eq!(
                    sam_core::error::code_of(&err),
                    Some("unpack-needs-sandbox"),
                    "{name} (developer build: {developer_build}) refuses: {err:#}"
                );
            }
        }
    }

    #[test]
    fn tests_and_benchmarks_may_unpack_in_their_own_process() {
        let dir = tempfile::tempdir().unwrap();
        let test_binary = dir.path().join("sandbox-0123abcd");
        assert!(
            unpack_isolation(&test_binary, None, &sam_core::HostInfo::default())
                .unwrap()
                .is_none()
        );
    }
}
