//! What a long job learned, handed in at its end (plan decision 10).
//!
//! Unpacking, the analysis of an unpacked copy and the change check take a
//! while, and the app's record can change meanwhile: a switch changed in
//! the window, a confirmation, another job. So no long job saves the copy
//! of the record it read at its start. It collects only the facts it
//! learned, in one of the bundles here, and hands them in at its end, in
//! one [`Registry::update`] of the record as it is then. What follows from
//! the facts and from the rest of the record (the note of new needs, a
//! changed signing key, the app's name) is worked out there, on that
//! record. When what the facts were learned about no longer holds (the
//! record names another unpacked copy or another file), nothing is saved,
//! and the job says so and names the app ([`ChangedMeanwhile`]).

use super::*;

/// The moment a long job has done its work and hands in what it learned,
/// right before the one save of the record; a test stops the job here or
/// lets another SAM process change the record. Outside tests nothing
/// happens here. A function of its own, so the translation collector skips
/// only it as test code.
pub(super) fn before_hand_in() {
    #[cfg(test)]
    tests::before_hand_in();
}

/// The facts a long job learned, as one bundle handed in with [`hand_in`].
pub(super) trait Facts {
    /// Whether what the facts were learned about still holds for the
    /// record as it is now.
    fn hold_for(&self, fresh: &AppEntry) -> bool;
    /// Sets the facts, and what follows from them, on the record as it is
    /// now.
    fn apply_to(self, fresh: &mut AppEntry);
}

/// Hands in `facts` for the app `id`: in one update of its record as it is
/// now, under the record lock, when they still hold for it. `None` when
/// the record is gone: an app removed meanwhile stays removed. An error
/// ([`ChangedMeanwhile`]) when they no longer hold; nothing is saved then.
/// The marks that ask the person to look at the app first stay as they are
/// ([`Registry::update`]).
pub(super) fn hand_in(reg: &Registry, id: &str, facts: impl Facts) -> Result<Option<AppEntry>> {
    before_hand_in();
    reg.try_update(id, |fresh| {
        if !facts.hold_for(fresh) {
            return Err(ChangedMeanwhile::of(fresh).into());
        }
        facts.apply_to(fresh);
        handed_in(fresh);
        Ok(())
    })
}

/// The moment a long job's facts are set on the record as it is now, under
/// the record lock, right before the record is saved; a test notes there in
/// which order the jobs handed in what. Outside tests nothing happens here.
/// A function of its own, so the translation collector skips only it as
/// test code.
fn handed_in(_fresh: &AppEntry) {
    #[cfg(test)]
    tests::handed_in(_fresh);
}

/// A long job's facts no longer hold for the app's record, so nothing was
/// saved: the record names another unpacked copy or another file than the
/// job looked at.
#[derive(Debug)]
pub(super) struct ChangedMeanwhile {
    app: String,
}

impl ChangedMeanwhile {
    /// For the app whose record is `fresh`.
    pub(super) fn of(fresh: &AppEntry) -> Self {
        ChangedMeanwhile {
            app: sam_core::util::display_safe(fresh.display_name(), 80),
        }
    }
}

impl std::fmt::Display for ChangedMeanwhile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&sam_core::i18n::trf(
            "{app} changed while SAM looked at it; nothing was saved. Try again.",
            &[("app", &self.app)],
        ))
    }
}

impl std::error::Error for ChangedMeanwhile {}

/// What the analysis of an unpacked copy found (the analysis on its own, or
/// a part of [`UnpackFacts`]): the analysis report and SAM's
/// recommendation from it. Handed in on its own only while the record
/// still names the unpacked copy that was analysed.
pub(super) struct DetectFacts {
    /// The checksum of the AppImage whose unpacked copy was analysed.
    pub(super) analysed: String,
    pub(super) detection: Option<DependencyReport>,
    pub(super) recommended: PermissionSet,
    pub(super) recommendation_notes: Vec<String>,
    pub(super) category: String,
    /// Why the analysis failed, when it did.
    pub(super) failed: Option<String>,
}

impl DetectFacts {
    /// Sets what the analysis found on the record of an app being added:
    /// SAM's recommendation becomes its settings.
    pub(super) fn set_on_new(self, entry: &mut AppEntry) {
        entry.category = self.category;
        entry.recommendation_notes = self.recommendation_notes;
        entry.recommended = self.recommended;
        entry.profile.permissions = entry.recommended.clone();
        settle_update_note(entry, NoteEvent::SettingsChanged);
        if let Some(e) = self.failed {
            entry.last_error = Some(e);
        }
        // Its verdict is what makes the app Unsafe (`AppEntry::state`).
        entry.detection = self.detection;
    }
}

impl Facts for DetectFacts {
    fn hold_for(&self, fresh: &AppEntry) -> bool {
        fresh
            .extraction
            .as_ref()
            .is_some_and(|x| x.source.sha256 == self.analysed)
    }

    /// The recommendation becomes the settings only when the app is added
    /// ([`DetectFacts::set_on_new`]). Afterwards (an update, Unpack Again)
    /// it is read from a file that may have been replaced, so what it asks
    /// for more is only noted, never granted: an update keeps the sandbox
    /// it had (regression, audit U-H3: v2 of a calculator could declare
    /// Categories=Network and got the network without a question). What is
    /// new is worked out from the recommendation and the settings as the
    /// record has them now, so a need granted or a note seen meanwhile is
    /// not noted again.
    fn apply_to(self, fresh: &mut AppEntry) {
        let asked = new_requirements(
            &fresh.recommended,
            &self.recommended,
            &fresh.profile.permissions,
        );
        fresh.category = self.category;
        fresh.recommendation_notes = self.recommendation_notes;
        fresh.recommended = self.recommended;
        // What an earlier update asked for and the person has not seen
        // stays in the note (review L5).
        settle_update_note(fresh, NoteEvent::Asked(asked));
        fresh.profile.user_modified = fresh.profile.permissions != fresh.recommended;
        if let Some(e) = self.failed {
            fresh.last_error = Some(e);
        }
        // Its verdict is what makes the app Unsafe (`AppEntry::state`).
        fresh.detection = self.detection;
    }
}

/// What *Unpack Again* learned, also inside an update or a go back. Handed
/// in under the app's change lock, which keeps relocating, updating, going
/// back, removing the app, freeing its space and another *Unpack Again*
/// away. The change check and the analysis, which run beside it, hand in
/// only their own checked facts, so it needs no check of its own. Adding
/// the app's moved file can still move the app meanwhile: it follows a
/// missing file without the change lock, and the record then names the
/// new place with what this unpacking found.
pub(super) enum UnpackFacts {
    Unpacked(Box<Unpacked>),
    /// The unpacking failed, with this error; the AppImage's file is there.
    Failed(String),
}

/// A finished unpacking: the new unpacked copy and what was read from it.
pub(super) struct Unpacked {
    pub(super) appimage_type: AppImageType,
    /// The file that was unpacked, with the details of the file in the
    /// AppImage's folder.
    pub(super) source: Fingerprint,
    pub(super) extraction: ExtractionInfo,
    /// Its metadata; the icon's name is the earlier one when the new
    /// metadata names none.
    pub(super) metadata: AppImageMetadata,
    /// Only when the content changed.
    pub(super) new_content: Option<NewContent>,
    pub(super) detect: DetectFacts,
    /// The app's menu entry, installed for the new content before the
    /// facts are handed in; `None` when none was installed.
    pub(super) launcher: Option<Option<PathBuf>>,
}

/// What changes with new content.
pub(super) struct NewContent {
    pub(super) signature: sam_core::model::SignatureInfo,
    /// The new content must be looked at before it starts: it did not come
    /// from SAM's own update or going back. The mark is set, never cleared.
    pub(super) mark: bool,
}

impl Facts for UnpackFacts {
    fn hold_for(&self, _fresh: &AppEntry) -> bool {
        true
    }

    fn apply_to(self, fresh: &mut AppEntry) {
        let u = match self {
            UnpackFacts::Failed(error) => {
                // The file is there (checked before unpacking), so the app
                // is Broken for its failed unpacking, not Missing.
                fresh.unpack_failed = true;
                fresh.source_missing = false;
                fresh.last_error = Some(error);
                return;
            }
            UnpackFacts::Unpacked(u) => *u,
        };
        fresh.appimage_type = u.appimage_type;
        if let Some(new) = u.new_content {
            fresh.signing_key_changed =
                signing_key_change(fresh.signature.as_ref(), &new.signature);
            fresh.signature = Some(new.signature);
            if new.mark {
                fresh.content_changed_outside = true;
            }
        }
        fresh.source = u.source;
        fresh.extraction = Some(u.extraction);
        let icon_name = std::mem::take(&mut fresh.metadata.icon_name);
        fresh.metadata = u.metadata;
        if fresh.metadata.icon_name.is_empty() {
            fresh.metadata.icon_name = icon_name;
        }
        if (fresh.name.is_empty() || fresh.name == id::slug_from_filename(&fresh.source_path))
            && !fresh.metadata.name.is_empty()
        {
            fresh.name = fresh.metadata.name.clone();
        }
        // The unpacking worked, and the file is where the record says: a
        // failed unpacking or a missing file noted before is over. A
        // failed analysis says so again below.
        fresh.unpack_failed = false;
        fresh.source_missing = false;
        fresh.last_error = None;
        u.detect.apply_to(fresh);
        if let Some(launcher) = u.launcher {
            fresh.desktop_entry = launcher;
        }
    }
}

/// What the change check found about the AppImage's file (also relocate,
/// and an added file that is an app's moved one). Only the facts are
/// handed in; the app's state is worked out from them (`AppEntry::state`).
pub(super) struct SourceSeen {
    /// Where the file was looked at: the record's AppImage path then.
    path: PathBuf,
    /// The checksum the file was compared with: of what SAM unpacked, or,
    /// for an app with nothing unpacked, of the file last seen.
    compared_with: String,
    seen: Seen,
    /// The app's new place, for relocate and a moved file.
    moved_to: Option<PathBuf>,
}

/// What the file at the app's place is.
pub(super) enum Seen {
    /// The file compared with, this one.
    Unchanged(Fingerprint),
    /// Its details changed, its content is the same.
    Touched(Fingerprint),
    /// Its content changed.
    Changed(Fingerprint),
    Missing,
}

impl SourceSeen {
    /// What was seen at the place `app`'s record names.
    pub(super) fn new(app: &AppEntry, seen: Seen) -> Self {
        SourceSeen {
            path: app.source_path.clone(),
            compared_with: super::maintain::unpacked_sha256(app).to_string(),
            seen,
            moved_to: None,
        }
    }

    /// What was seen at `to`, the new place of `app`, which is then
    /// recorded too.
    pub(super) fn at_new_place(app: &AppEntry, seen: Seen, to: &Path) -> Self {
        SourceSeen {
            moved_to: Some(to.to_path_buf()),
            ..Self::new(app, seen)
        }
    }
}

impl Facts for SourceSeen {
    /// The record still names the place looked at and, when the file
    /// matched, still the content it matched: a file found missing at a
    /// place the app has left, or found matching content that is no longer
    /// the unpacked one, says nothing about the app now.
    fn hold_for(&self, fresh: &AppEntry) -> bool {
        fresh.source_path == self.path
            && match self.seen {
                Seen::Unchanged(_) | Seen::Touched(_) => {
                    super::maintain::unpacked_sha256(fresh) == self.compared_with
                }
                Seen::Changed(_) | Seen::Missing => true,
            }
    }

    fn apply_to(self, fresh: &mut AppEntry) {
        if let Some(to) = self.moved_to {
            fresh.source_path = to;
        }
        match self.seen {
            Seen::Unchanged(fp) => {
                // The file is the one compared with: the one SAM unpacked,
                // or, for an app with nothing unpacked, the one last seen.
                // A file swapped and swapped back is noted as back.
                fresh.source = fp;
                fresh.source_missing = false;
            }
            Seen::Touched(fp) => {
                fresh.source = fp.clone();
                if let Some(x) = fresh.extraction.as_mut() {
                    x.source = fp;
                }
                fresh.source_missing = false;
            }
            Seen::Changed(fp) => {
                // The app's last error stays: an app whose unpacking failed
                // still says why.
                super::maintain::note_seen_file(fresh, fp);
                fresh.source_missing = false;
            }
            Seen::Missing => fresh.source_missing = true,
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// What happens when a long job hands in its facts, right before
        /// it saves the record: another SAM process changes the record, or
        /// the job stops there.
        static AT_HAND_IN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// What notes each hand-in on this thread, under the record lock,
        /// with the record as the job's facts left it.
        static HANDED_IN: RefCell<Option<Note>> = const { RefCell::new(None) };
    }

    /// What [`note_every_hand_in`] is given.
    type Note = Box<dyn FnMut(&AppEntry)>;

    /// Called by [`hand_in`] under the record lock, once the facts are set
    /// on the record and before it is saved.
    pub(in crate::ops) fn handed_in(fresh: &AppEntry) {
        HANDED_IN.with(|h| {
            if let Some(note) = h.borrow_mut().as_mut() {
                note(fresh);
            }
        });
    }

    /// Makes `note` see every hand-in on this thread from now on, under the
    /// record lock: the order in which it sees them is the order in which
    /// the records were saved.
    pub(in crate::ops) fn note_every_hand_in(note: impl FnMut(&AppEntry) + 'static) {
        HANDED_IN.with(|h| *h.borrow_mut() = Some(Box::new(note)));
    }

    /// Called by [`hand_in`] right before the one update of the record, and
    /// by `add` right before it creates the record.
    pub(in crate::ops) fn before_hand_in() {
        if let Some(h) = AT_HAND_IN.with(|h| h.borrow_mut().take()) {
            h();
        }
    }

    /// Makes `f` happen at the next hand-in on this thread.
    pub(in crate::ops) fn at_hand_in(f: impl FnOnce() + 'static) {
        AT_HAND_IN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    /// Whether the hand-in set with [`at_hand_in`] came.
    pub(in crate::ops) fn hand_in_came() -> bool {
        AT_HAND_IN.with(|h| h.borrow().is_none())
    }

    /// Runs `job` as if SAM stopped right before the job hands in what it
    /// learned (the program ended, the computer went off): the job ends
    /// there, and nothing after that point runs. A job that ends anywhere
    /// else, also by a panic before it gets there, fails the test.
    pub(in crate::ops) fn stopped_at_hand_in<T>(job: impl FnOnce() -> T) {
        at_hand_in(|| std::panic::resume_unwind(Box::new("stopped right before the hand-in")));
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        assert!(
            ran.is_err() && hand_in_came(),
            "the job never reached its hand-in"
        );
    }

    /// The record of `id` on disk, without what every save renews (its
    /// checksum and the time of the save).
    pub(in crate::ops) fn record_as_saved(sam: &Sam, id: &str) -> serde_json::Value {
        let mut v: serde_json::Value =
            serde_json::from_slice(&fs::read(sam.paths.app_file(id)).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("integrity");
        o.remove("updated_at");
        v
    }

    /// The record of `id` loads, and its checksum matches: nothing looks
    /// changed outside SAM.
    pub(in crate::ops) fn loads_unmarked(sam: &Sam, id: &str, case: &str) {
        let e = sam
            .registry()
            .get(id)
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: no record"));
        assert!(
            !e.changed_outside,
            "{case}: the record's checksum does not match"
        );
    }

    /// Whether SAM can unpack here (inside a sandbox); where it cannot,
    /// the test says so through `contracts::skip`, which fails on CI.
    pub(in crate::ops) fn bwrap_works() -> bool {
        if crate::doctor::bwrap_functional(&HostInfo::probe()).is_err() {
            crate::contracts::skip(
                "bubblewrap is not functional here (SAM unpacks inside a sandbox)",
            )
            .unwrap_or_else(|e| panic!("{e}"));
            return false;
        }
        true
    }

    /// An app added from `img`, built as `spec`, looked at by the person.
    fn added(sam: &Sam, img: &Path, spec: &sam_intake::testkit::FixtureSpec) -> String {
        sam_intake::testkit::build(img, spec).unwrap();
        let id = sam
            .add(
                img,
                &AddOptions {
                    accept: true,
                    launcher: Some(false),
                    ..Default::default()
                },
            )
            .unwrap()
            .entry
            .id;
        sam.mark_reviewed(&id).unwrap();
        id
    }

    fn with_categories(categories: &str) -> sam_intake::testkit::FixtureSpec {
        let mut spec = sam_intake::testkit::FixtureSpec::hello("Tool");
        spec.categories = categories.into();
        spec.comment = format!("Tool as {categories}");
        spec
    }

    /// A need the person grants while *Unpack Again* reads a new version
    /// that asks for it is not noted as new: what is new is worked out
    /// from the settings as the record has them when the unpack hands in
    /// what it learned. Before, it was worked out from the copy read at the
    /// start, and the note named the network although it was granted.
    #[test]
    fn a_need_granted_during_unpack_is_not_noted_as_new() {
        if !bwrap_works() {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(&t.path().join("sam"))).unwrap();
        let img = t.path().join("Tool.AppImage");
        let id = added(&sam, &img, &with_categories("Utility;"));
        sam_intake::testkit::build(&img, &with_categories("Network;Chat;")).unwrap();
        let (granting, paths) = (id.clone(), sam.paths.clone());
        at_hand_in(move || {
            let other = Sam::with_paths(paths).unwrap();
            other
                .set_permission(&granting, "network.mode", "full")
                .unwrap();
        });
        sam.reextract(&id, false).unwrap();
        assert!(hand_in_came(), "the unpack handed in nothing");
        let e = sam.resolve(&id).unwrap();
        assert_eq!(e.profile.permissions.network.mode, NetworkMode::Full);
        assert!(
            !e.pending_changes.iter().any(|n| n == "network"),
            "a need granted meanwhile is noted as new: {:?}",
            e.pending_changes
        );
        assert!(
            e.pending_changes.iter().any(|n| n == "downloads folder"),
            "what the new version asks for and lacks is noted: {:?}",
            e.pending_changes
        );
    }

    /// A note of new needs the person confirms while *Unpack Again* reads
    /// another version does not come back: the unpack adds to the note as
    /// the record has it then only what this version newly asks for.
    /// Before, the note read at the start was saved back, with what the
    /// person had just seen.
    #[test]
    fn a_note_confirmed_during_unpack_does_not_come_back() {
        if !bwrap_works() {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(&t.path().join("sam"))).unwrap();
        let img = t.path().join("Tool.AppImage");
        let id = added(&sam, &img, &with_categories("Utility;"));
        sam_intake::testkit::build(&img, &with_categories("Game;")).unwrap();
        sam.reextract(&id, false).unwrap();
        // What a game asks for more than the tool: sound, and the GPU
        // unless the tool's analysis already recommended it.
        let first = sam.resolve(&id).unwrap().pending_changes;
        assert!(first.iter().any(|n| n == "audio"), "{first:?}");
        sam_intake::testkit::build(&img, &with_categories("Network;Chat;")).unwrap();
        let (seeing, paths) = (id.clone(), sam.paths.clone());
        at_hand_in(move || {
            Sam::with_paths(paths)
                .unwrap()
                .mark_reviewed(&seeing)
                .unwrap();
        });
        sam.reextract(&id, false).unwrap();
        assert!(hand_in_came(), "the unpack handed in nothing");
        let e = sam.resolve(&id).unwrap();
        assert_eq!(
            e.pending_changes,
            ["network", "downloads folder"],
            "the note the person saw came back"
        );
        assert!(
            e.content_changed_outside,
            "the new content asks to be looked at first"
        );
    }

    /// An app planted with an unpacked copy of `content` at `at`.
    fn planted(sam: &Sam, id: &str, at: &Path, content: &[u8]) -> AppEntry {
        fs::write(at, content).unwrap();
        let fp = fingerprint::compute(at).unwrap();
        let mut e = AppEntry {
            id: id.into(),
            name: "Moved".into(),
            source_path: at.to_path_buf(),
            source: fp.clone(),
            extraction: Some(ExtractionInfo {
                source: fp,
                ..Default::default()
            }),
            reviewed: true,
            ..Default::default()
        };
        sam.registry().save_confirmed(&mut e).unwrap();
        e
    }

    /// The change check never marks an app that was moved while it looked
    /// as missing, nor its new file as the one it found at the old place:
    /// what it learned is handed in only while the record still names the
    /// place it looked at. Here the app is moved (relocate) right before
    /// the check hands in. Before, it saved "missing" over the moved app,
    /// and the old file's details over the new one, so a moved app whose
    /// new file differs looked *Ready*.
    #[test]
    fn a_change_check_never_marks_a_moved_app_missing() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();

        // Missing at the old place, the same content at the new one.
        let (old, new) = (root.join("Old.AppImage"), root.join("New.AppImage"));
        let id = "appimage-moved-1a2b";
        planted(&sam, id, &old, b"the app");
        fs::rename(&old, &new).unwrap();
        let (moving, paths, to) = (id.to_string(), sam.paths.clone(), new.clone());
        at_hand_in(move || {
            Sam::with_paths(paths)
                .unwrap()
                .relocate(&moving, &to)
                .unwrap();
        });
        sam.refresh(Some(id), false).unwrap();
        assert!(hand_in_came(), "the check handed in nothing");
        let e = sam.resolve(id).unwrap();
        assert_eq!(e.source_path, new);
        assert!(!e.source_missing, "the moved app is marked missing");
        assert_eq!(e.state(), AppState::Ready);

        // Touched at the old place, other content at the new one.
        let (old, new) = (root.join("Kept.AppImage"), root.join("Other.AppImage"));
        let id = "appimage-touched-3c4d";
        planted(&sam, id, &old, b"the app");
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400))
            .unwrap();
        fs::write(&new, b"another app").unwrap();
        let (moving, paths, to) = (id.to_string(), sam.paths.clone(), new.clone());
        at_hand_in(move || {
            Sam::with_paths(paths)
                .unwrap()
                .relocate(&moving, &to)
                .unwrap();
        });
        sam.refresh(Some(id), false).unwrap();
        assert!(hand_in_came(), "the check handed in nothing");
        let e = sam.resolve(id).unwrap();
        assert_eq!(e.source_path, new);
        assert_eq!(
            e.state(),
            AppState::Stale,
            "the old file's details were saved over the new file's"
        );
        assert_eq!(e.source.sha256, fingerprint::sha256_file(&new).unwrap());
    }

    /// An app the change check could not check, because it was moved
    /// while the check looked at its file, is in the check's list with the
    /// reason, so no one takes it for unchanged (the window counts the
    /// list). Before, it was left out: a check of that app alone gave an
    /// empty list.
    #[test]
    fn a_change_check_lists_an_app_that_changed_while_it_looked() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
        let (old, new) = (root.join("Old.AppImage"), root.join("New.AppImage"));
        let id = "appimage-moved-5e6f";
        planted(&sam, id, &old, b"the app");
        fs::rename(&old, &new).unwrap();
        let (moving, paths, to) = (id.to_string(), sam.paths.clone(), new.clone());
        at_hand_in(move || {
            Sam::with_paths(paths)
                .unwrap()
                .relocate(&moving, &to)
                .unwrap();
        });
        let items = sam.refresh(Some(id), false).unwrap();
        assert!(hand_in_came(), "the check handed in nothing");
        let [item] = &items[..] else {
            panic!("the app is not listed once: {items:?}");
        };
        assert_eq!(
            (item.id.as_str(), item.status.as_str()),
            (id, "changed-meanwhile")
        );
        assert!(
            item.reasons
                .iter()
                .any(|r| r.contains("Moved changed while SAM looked at it; nothing was saved")),
            "{:?}",
            item.reasons
        );
    }

    /// The change check goes on with the other apps when the record of one
    /// is damaged while the check looks at its file: that app is listed
    /// with the reason, which names its record and where it went, and the
    /// next app is checked. Before, the whole check stopped there with an
    /// error, and the apps after it went unchecked.
    #[test]
    fn a_change_check_goes_on_past_a_record_damaged_while_it_looked() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
        let (first, second) = ("appimage-first-7a8b", "appimage-second-9c0d");
        for (id, name) in [(first, "First"), (second, "Second")] {
            let mut e = planted(&sam, id, &root.join(format!("{name}.AppImage")), b"an app");
            e.name = name.into();
            sam.registry().save_confirmed(&mut e).unwrap();
        }
        // The apps are checked by name: "First" comes first.
        let damaged = sam.paths.app_file(first);
        let file = damaged.clone();
        at_hand_in(move || fs::write(&file, b"{ damaged").unwrap());
        let items = sam
            .refresh(None, false)
            .expect("the check stopped at the damaged record");
        assert!(hand_in_came(), "the check handed in nothing");
        let status: Vec<(&str, &str)> = items
            .iter()
            .map(|i| (i.id.as_str(), i.status.as_str()))
            .collect();
        assert_eq!(
            status,
            [(first, "changed-meanwhile"), (second, "unchanged")],
            "{items:?}"
        );
        let reason = items[0].reasons.join("; ");
        assert!(
            reason.contains(&damaged.display().to_string()) && reason.contains("nothing was saved"),
            "{reason}"
        );
    }

    /// What an analysis found, as a test hands it in.
    fn detect_facts(analysed: &str) -> DetectFacts {
        DetectFacts {
            analysed: analysed.into(),
            detection: None,
            recommended: PermissionSet::default(),
            recommendation_notes: vec![],
            category: "game".into(),
            failed: Some("dependency detection failed: checked".into()),
        }
    }

    /// A long job hands in only what it learned: what others saved
    /// meanwhile in other fields stays, an "unpack again"'s new unpacked
    /// copy of the same file, its marks and notices and a switch changed in
    /// the window included (before, the whole copy was written back). Here
    /// the job is an analysis; its own facts (the category, the failed
    /// analysis) are saved. An app removed meanwhile stays removed.
    #[test]
    fn a_save_of_changes_keeps_what_others_saved_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let reg = sam.registry();
        let id = "appimage-x-9";
        let mut e = AppEntry {
            id: id.into(),
            name: "X".into(),
            extraction: Some(Default::default()),
            ..Default::default()
        };
        e.extraction.as_mut().unwrap().source.sha256 = "unpacked".into();
        e.profile.permissions.network.mode = NetworkMode::Full;
        reg.save_confirmed(&mut e).unwrap();
        let facts = detect_facts("unpacked");
        // Saved by others while this job worked.
        reg.update(id, |f| {
            f.content_changed_outside = true;
            f.signing_key_changed = Some("old key".into());
            f.extraction.as_mut().unwrap().appdir = "/unpacked/again".into();
            f.profile.permissions.network.mode = NetworkMode::None;
        })
        .unwrap();
        let saved = hand_in(&reg, id, facts).unwrap().unwrap();
        let back = reg.get(id).unwrap().unwrap();
        assert!(back.content_changed_outside, "the mark stays");
        assert_eq!(
            back.signing_key_changed.as_deref(),
            Some("old key"),
            "the notice of a changed signing key stays"
        );
        assert_eq!(
            back.extraction.as_ref().unwrap().appdir,
            Path::new("/unpacked/again"),
            "the new unpacked copy stays"
        );
        assert_eq!(
            back.profile.permissions.network.mode,
            NetworkMode::None,
            "the switch changed meanwhile stays"
        );
        assert_eq!(back.category, "game", "the job's own fact");
        assert_eq!(
            back.last_error.as_deref(),
            Some("dependency detection failed: checked")
        );
        assert_eq!(saved.signing_key_changed, back.signing_key_changed);
        assert!(!back.changed_outside, "nothing looks changed outside SAM");
        // Removed meanwhile: not written back.
        reg.remove(id).unwrap();
        assert!(hand_in(&reg, id, detect_facts("unpacked"))
            .unwrap()
            .is_none());
        assert!(!reg.exists(id), "a removed app stays removed");
    }

    /// An analysis of an unpacked copy the record no longer names (the app
    /// was unpacked again from another file meanwhile) hands in nothing,
    /// and says so.
    #[test]
    fn an_analysis_of_an_unpacked_copy_replaced_meanwhile_saves_nothing() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let reg = sam.registry();
        let id = "appimage-x-11";
        let mut e = AppEntry {
            id: id.into(),
            name: "Replaced Meanwhile".into(),
            extraction: Some(Default::default()),
            ..Default::default()
        };
        e.extraction.as_mut().unwrap().source.sha256 = "unpacked again".into();
        reg.save_confirmed(&mut e).unwrap();
        let before = fs::read(sam.paths.app_file(id)).unwrap();
        let err = hand_in(&reg, id, detect_facts("unpacked first")).unwrap_err();
        assert!(err.downcast_ref::<ChangedMeanwhile>().is_some(), "{err:#}");
        assert!(
            format!("{err:#}").contains("Replaced Meanwhile changed while SAM looked at it"),
            "{err:#}"
        );
        assert_eq!(fs::read(sam.paths.app_file(id)).unwrap(), before);
    }

    /// An "unpack again" of new content that read the record with the
    /// "look at it first" marks already set keeps the content mark when the
    /// person confirms the older content while it unpacks: the mark is one
    /// of the facts it hands in, set on the record as it is then. The
    /// settings mark is not one of them, so the confirmation the person
    /// made meanwhile stays in force for the settings.
    #[test]
    fn a_mark_set_again_for_new_content_survives_a_confirmation_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let sam = Sam::with_paths(Paths::rooted(t.path())).unwrap();
        let reg = sam.registry();
        let id = "appimage-x-10";
        let mut e = AppEntry {
            id: id.into(),
            name: "X".into(),
            extraction: Some(Default::default()),
            ..Default::default()
        };
        e.source.sha256 = "first swapped file".into();
        e.content_changed_outside = true;
        e.changed_outside = true;
        reg.save_confirmed(&mut e).unwrap();
        // The unpack of a second swapped file.
        let fp = Fingerprint {
            sha256: "second swapped file".into(),
            ..Default::default()
        };
        let facts = UnpackFacts::Unpacked(Box::new(Unpacked {
            appimage_type: AppImageType::Type2,
            source: fp.clone(),
            extraction: ExtractionInfo {
                appdir: "/unpacked/second".into(),
                source: fp,
                ..Default::default()
            },
            metadata: AppImageMetadata::default(),
            new_content: Some(NewContent {
                signature: Default::default(),
                mark: true,
            }),
            detect: detect_facts("second swapped file"),
            launcher: None,
        }));
        // Meanwhile the person confirms the page of the first file.
        reg.update_confirmed(id, |f| {
            f.content_changed_outside = false;
            f.changed_outside = false;
            Ok(())
        })
        .unwrap();
        let saved = hand_in(&reg, id, facts).unwrap().unwrap();
        let back = reg.get(id).unwrap().unwrap();
        assert_eq!(back.source.sha256, "second swapped file");
        assert_eq!(
            back.extraction.as_ref().unwrap().appdir,
            Path::new("/unpacked/second")
        );
        assert!(
            back.content_changed_outside,
            "the new content still asks to be looked at first"
        );
        assert!(
            !back.changed_outside,
            "the confirmation of the settings made meanwhile was undone"
        );
        assert!(
            saved.content_changed_outside,
            "the job's copy is the record as saved"
        );
    }
}
