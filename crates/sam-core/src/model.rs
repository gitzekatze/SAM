//! Core data types: AppEntry, AppImageMetadata,
//! SandboxProfile, Preset, Warning, DiagnosticReport, ...

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::permissions::PermissionSet;
use crate::risk::{RiskAssessment, RiskLevel};
use crate::warnings::Warning;

/// Lifecycle state, worked out from the record's facts
/// ([`AppEntry::state`]); never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppState {
    Ready,
    Stale,
    Broken,
    Unsafe,
    Missing,
}

/// User-facing badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Badge {
    Ready,
    NeedsReview,
    /// Compatibility mode is on: the app has broad access so that it works.
    CompatibilityMode,
    /// The dependency analysis found the app may not start in its sandbox
    /// (e.g. it relies on system libraries), and it has not started yet.
    CompatibilityRisk,
    Stale,
    Broken,
    Unsafe,
    Missing,
    /// The record was changed by something other than SAM; the app does not
    /// start until the user confirms the settings.
    ChangedOutside,
    /// The last start lacked a protection layer its settings ask for
    /// (Landlock or seccomp).
    ProtectionMissing,
}

impl Badge {
    pub fn label(self) -> &'static str {
        match self {
            Badge::Ready => "Ready",
            Badge::NeedsReview => "Needs Review",
            Badge::CompatibilityMode => "Compatibility Mode",
            Badge::CompatibilityRisk => "May Not Start",
            Badge::Stale => "Stale",
            Badge::Broken => "Broken",
            Badge::Unsafe => "Unsafe",
            Badge::Missing => "Missing",
            Badge::ChangedOutside => "Changed Outside SAM",
            Badge::ProtectionMissing => "Protection Missing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AppImageType {
    #[serde(rename = "type1")]
    Type1,
    #[serde(rename = "type2")]
    Type2,
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
}

impl AppImageType {
    pub fn label(self) -> &'static str {
        match self {
            AppImageType::Type1 => "Type 1 (ISO 9660)",
            AppImageType::Type2 => "Type 2 (SquashFS)",
            AppImageType::Unknown => "Unknown",
        }
    }
}

/// Identity of the source file, used for staleness detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Fingerprint {
    pub size: u64,
    pub mtime: i64,
    pub inode: u64,
    pub device: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppImageMetadata {
    pub name: String,
    pub comment: String,
    pub icon_name: String,
    /// Cached icon path in SAM's icon cache.
    pub icon_path: Option<PathBuf>,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    /// Relative path of the .desktop file inside the AppDir.
    pub desktop_file: Option<String>,
    pub exec: String,
    pub version: String,
    pub terminal: bool,
    pub startup_wm_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ExtractionInfo {
    /// Directory containing `AppDir/`, `metadata.json`, `extraction.log`, ...
    pub root: PathBuf,
    /// The extracted payload root.
    pub appdir: PathBuf,
    /// Entry point relative to the AppDir (usually `AppRun`).
    pub entry: String,
    pub method: String,
    pub compression: String,
    pub file_count: u64,
    pub total_size: u64,
    pub extracted_at: i64,
    /// Fingerprint of the source at extraction time.
    pub source: Fingerprint,
    pub suspicious: Vec<String>,
    pub warnings: Vec<Warning>,
}

/// How a library or host resource is classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum ResourceClass {
    /// Read-only shared data, granted automatically.
    Safe,
    /// Granted only if the matching permission is enabled.
    Controlled,
    /// GPU stack resources. Medium risk, often required.
    Graphics,
    /// Expected from the host by AppImage convention (glibc & friends).
    System,
    /// ABI-sensitive host libraries that are never silently exposed.
    Dangerous,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingLibrary {
    pub name: String,
    pub class: ResourceClass,
    pub host_available: bool,
    /// Which binaries need it (capped).
    pub needed_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Requirements {
    pub gpu: bool,
    pub audio: bool,
    pub network: bool,
    pub x11: bool,
    pub wayland: bool,
    pub fonts: bool,
    pub certificates: bool,
    pub dbus: bool,
    pub electron: bool,
    pub java: bool,
    /// Starts its own sandbox with namespaces: Chromium engines (CEF, Qt
    /// WebEngine) and WebKitGTK (which runs Bubblewrap itself).
    #[serde(default)]
    pub nested_sandbox: bool,
    pub toolkit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResource {
    pub resource: String,
    pub class: ResourceClass,
    pub reason: String,
    /// True when this was granted automatically as a low-risk fix.
    pub auto: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Compatibility {
    #[default]
    Good,
    Risk,
    LikelyBroken,
}

/// Unsafe-handling outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationVerdict {
    /// "This app can run, but meaningful isolation is limited."
    WeaklyIsolated,
    /// "This app probably cannot run correctly inside a sandbox."
    LikelyBroken,
    /// "This app requires access that cannot be safely sandboxed."
    UnsafeToSandbox,
}

impl IsolationVerdict {
    /// In the user's language.
    pub fn message(self) -> String {
        crate::i18n::tr(match self {
            IsolationVerdict::WeaklyIsolated => crate::i18n::n_("This app can run, but meaningful isolation is limited."),
            IsolationVerdict::LikelyBroken => crate::i18n::n_("This app probably cannot run correctly inside a sandbox."),
            IsolationVerdict::UnsafeToSandbox => {
                crate::i18n::n_("This app requires access that cannot be safely sandboxed (it asks for administrator rights).")
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DependencyReport {
    pub analyzed_at: i64,
    pub entry_binary: Option<String>,
    pub entry_is_script: bool,
    pub elf_count: u64,
    pub bundled_libraries: u64,
    pub arch: String,
    pub missing: Vec<MissingLibrary>,
    pub requirements: Requirements,
    pub resources: Vec<HostResource>,
    pub compatibility: Compatibility,
    pub verdict: Option<IsolationVerdict>,
    pub warnings: Vec<Warning>,
    pub notes: Vec<String>,
}

impl DependencyReport {
    /// The program the app starts is a 32-bit x86 program itself, not a
    /// script: only then does its syscall filter take 32-bit calls (review
    /// K-3). The architecture of an app started by a script is that of
    /// most of its files, so 32-bit decoys next to a 64-bit program would
    /// otherwise open the 32-bit kernel interface to it (audit M5/I-F4).
    pub fn starts_32_bit_program(&self) -> bool {
        self.arch == "i686" && !self.entry_is_script && self.entry_binary.is_some()
    }
}

/// Outcome of a sandbox check: the sandbox was started with a probe
/// instead of the app, and from inside the check compared the home and the
/// folders with what the start decided, within the settings and SAM's own
/// rules, and the network, display, sound, device, D-Bus, socket,
/// environment and protection-layer settings with the settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CheckRecord {
    pub at: i64,
    /// Settings, SAM version and relevant host state the check applied to;
    /// a different key means the check is out of date.
    pub key: String,
    pub passed: usize,
    /// Titles of the checks that failed.
    pub failed: Vec<String>,
    /// Checks that could not run on this computer.
    pub skipped: usize,
    /// Notes SAM adds to the check ([`CHECK_NOTE_IDS`]): neither passed
    /// nor failed, and not counted as checks that could not run. Not
    /// written while 0, so records saved before this count existed load
    /// with 0 and keep their checksum (no app looks changed outside SAM).
    #[serde(skip_serializing_if = "is_zero")]
    pub notes: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The results SAM adds to a sandbox check as notes: they name a limit of
/// the sandbox that no test program can try, so they are neither passed
/// nor failed. Today only the incomplete socket limit of a 32-bit app.
pub const CHECK_NOTE_IDS: &[&str] = &[SOCKET_NOTE_ID];

/// The id of the check's note that the socket limit of a 32-bit app is
/// incomplete.
pub const SOCKET_NOTE_ID: &str = "seccomp-32-bit-sockets";

/// Per-app sandbox settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SandboxProfile {
    pub permissions: PermissionSet,
    /// Name of the preset last applied, if any.
    pub preset: Option<String>,
    pub compatibility_mode: bool,
    /// Extra arguments always passed to the app.
    pub args: Vec<String>,
    /// The profile differs from the recommendation because the user changed it.
    pub user_modified: bool,
    /// Permissions from before compatibility mode was turned on; restored
    /// when it is turned off again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_compat: Option<PermissionSet>,
}

/// A suggested change that may make an app work (first-run hint, log
/// finding or repair step), with what applying it does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    /// Stable id, e.g. `x11`, `network`, `libs-missing`.
    pub id: String,
    pub title: String,
    pub explanation: String,
    pub action: FixAction,
    pub risk: crate::risk::RiskLevel,
    /// Derived from the app's own output (which the app controls): always
    /// needs confirmation and is labelled as the app's request.
    #[serde(default)]
    pub from_app_output: bool,
}

/// A repair step that was applied, and what undoing exactly this step
/// needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppliedRepair {
    pub step: Option<Suggestion>,
    /// Permission values from before the step (key, JSON value).
    pub before: Vec<(String, serde_json::Value)>,
    /// The step added this list entry or argument (so undo removes it).
    pub added: Option<String>,
    /// Applied as a repair and not yet judged: the next start decides. It
    /// worked → kept; it failed → SAM undoes the step (owner decision of
    /// 2026-11-18; night run N3: steps that did not help stayed, and an app
    /// gave up X11, all of /usr and nested namespaces for nothing). Not
    /// written while off, so older records keep their checksum.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub on_trial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum FixAction {
    /// Set one permission key.
    Set { key: String, value: String },
    /// Add a value to a list permission (folder, bus name).
    Add { key: String, value: String },
    /// Turn on compatibility mode.
    Compat,
    /// Always pass this argument to the app (e.g. `--no-sandbox`).
    AddArg { value: String },
    /// Replace one value in a list permission with another (an older grant
    /// of `/tmp` with a folder of the app's own); `from` is dropped when
    /// `to` is in the list already.
    Replace {
        key: String,
        from: String,
        to: String,
    },
    /// Nothing SAM can change (explanation only).
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LaunchRecord {
    pub started_at: i64,
    pub finished_at: i64,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub success: bool,
    /// Failure looked like a sandbox setup problem rather than the app exiting.
    pub sandbox_failure: bool,
    /// Bubblewrap reported that the sandbox could not be built (its status
    /// channel never announced the app's process). App output never sets this.
    pub setup_failed: bool,
    /// What SAM's helper actually enforced inside the sandbox, e.g.
    /// "landlock: fully enforced; seccomp: baseline loaded".
    pub enforcement: Option<String>,
    /// Protection layers this start should have had but did not get
    /// ("Landlock", "seccomp"): shown as a warning, never silent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_layers: Vec<String>,
    /// Things the app left in places that make the computer run something
    /// (a new `.bash_profile`, a replaced link to a protected folder): SAM
    /// moved them aside after the start. "place → where it is now".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moved_aside: Vec<String>,
    /// Bus names the app asked to own, learned from the D-Bus filter's
    /// record and allowed from now on (nobody on this computer uses them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub learned_names: Vec<String>,
    /// Bus names the app asked to own that SAM did not allow: "name: why".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_names: Vec<String>,
    /// Repair steps this start proved did not help, which SAM undid.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undone_repairs: Vec<String>,
    pub log_file: Option<PathBuf>,
    pub summary: String,
    /// What the app's output suggests went wrong, with fixes.
    pub findings: Vec<Suggestion>,
    /// With "your files" and the app's own home kept between starts: each
    /// visible file or folder the app saved directly at the top of its home
    /// folder in this start, which lands in its own home, not in yours
    /// (named after the run; older records have none). At most
    /// [`crate::places::SAVED_AT_TOP_KEPT`] names; the rest are counted in
    /// `saved_at_top_more`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved_at_top: Vec<String>,
    /// How many more files or folders the app saved there than
    /// `saved_at_top` names.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub saved_at_top_more: usize,
}

/// A try to start the app that SAM's helper stopped before the app ran,
/// because a place the start binds was not the one SAM chose, or that SAM
/// stopped because it could not guard a name of its programs in a folder
/// the start would let the app write ([`StoppedTry::program_name`]), or
/// that SAM's look before the sandbox is set up stopped: a place the
/// sandbox builder would make inside a folder of the app is a link, or
/// could not be looked at, or has a part `.` or `..`, or the Bubblewrap
/// command SAM built cannot be read as Bubblewrap reads it (owner decision
/// of 2026-11-30, part B) ([`AppEntry::stopped_try`]). It is kept beside the record of the
/// last start that ran, never in its place (owner decision A of
/// 2026-11-30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StoppedTry {
    /// When the try began (seconds since 1970).
    pub started_at: i64,
    /// The process id of SAM's program that made the try: the window that
    /// started it knows this try by it.
    pub launcher: u32,
    /// The place SAM named: an extra writable folder, or a file or folder
    /// opened with the app; for a stop of the look before setup, the link
    /// or the folder it could not look at in a folder of the app, or the
    /// place with a part `.` or `..`, and empty where the Bubblewrap
    /// arguments cannot be read.
    pub place: PathBuf,
    /// A link the app left in the home SAM keeps for it, on the way to the
    /// place: every try ends there until it is removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub own_link: Option<PathBuf>,
    /// `place` is a name of SAM's programs beside its own, in a folder the
    /// start would let the app write, that SAM could not guard: a link lies
    /// there, or SAM could not make its empty file there. Every try ends
    /// there until the person removes the link, fixes what the error names,
    /// or takes back the app's write access to that folder; `summary` says
    /// which.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub program_name: bool,
    /// What SAM moved aside during the try ("place → where it is now").
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub moved_aside: Vec<String>,
    /// The extra folders this try found leading somewhere else than where
    /// they led when the person granted them, each with both places
    /// (decision 7 of 2026-11-23). The app's page and `sam-jail info` show
    /// these lines, never a new look, and the confirmation stores exactly
    /// the places named here ([`AppEntry::folder_places`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub moved_folders: Vec<MovedFolder>,
    /// What SAM told the person.
    pub summary: String,
    pub log_file: Option<PathBuf>,
}

/// An extra folder that a start found leading somewhere else than where it
/// led when the person granted it (decision 7 of 2026-11-23): SAM did not
/// start the app, and asks ([`StoppedTry::moved_folders`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MovedFolder {
    /// The extra folder as the person wrote it.
    pub folder: String,
    /// Granted writable (`filesystem.custom_write`); read-only otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
    /// Where it led when it was granted, as SAM remembered it; `None`
    /// where SAM had not remembered it yet (a record from before decision
    /// 7): then the start compared it with where it is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was: Option<String>,
    /// Where it leads now, as the start found it; `None` for a place whose
    /// name is not text, which SAM cannot remember, so it counts as moved
    /// at every start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
}

/// The name of a protection layer the record lists as missing
/// ([`LaunchRecord::missing_layers`]), as SAM shows it to the person: the
/// check of the places a start binds in the person's language; Landlock,
/// seccomp and the others by their names, as recorded.
pub fn layer_shown(layer: &str) -> String {
    match layer {
        PLACE_CHECK_LAYER => crate::i18n::tr("place check"),
        other => other.to_string(),
    }
}

/// How a record names the check of the places a start binds when it is
/// missing (never translated in the record: programs read it).
pub const PLACE_CHECK_LAYER: &str = "place check";

impl LaunchRecord {
    /// The app ended with a failure within ten seconds of its start: the
    /// sandbox is likely missing something, so a menu start says so and
    /// points to the repair steps. An app that ends fine, or fails after it
    /// ran for a while, is not reported this way.
    pub fn stopped_right_after_start(&self) -> bool {
        !self.success && self.finished_at - self.started_at <= 10
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppEntry {
    /// File format (see `format`); written as the current one.
    pub format: u32,
    pub id: String,
    pub name: String,
    pub source_path: PathBuf,
    pub appimage_type: AppImageType,
    pub source: Fingerprint,
    pub added_at: i64,
    pub updated_at: i64,
    pub last_launched: Option<i64>,
    /// The change check found no file where the app's AppImage was. Set
    /// only by the change check; cleared by any job that sees the file
    /// there again (the change check, *Unpack Again*, following a moved
    /// file). Not written while off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub source_missing: bool,
    /// The last unpacking failed (when the app was added or by *Unpack
    /// Again*); `last_error` names the reason when it has one (a start's
    /// failure in the sandbox setup replaces it). Cleared by an unpacking
    /// that works and by a start that ran without a failure in the sandbox
    /// setup while the app had an unpacked copy. Not written while off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unpack_failed: bool,
    pub category: String,
    pub metadata: AppImageMetadata,
    pub extraction: Option<ExtractionInfo>,
    pub detection: Option<DependencyReport>,
    pub recommended: PermissionSet,
    pub recommendation_notes: Vec<String>,
    pub profile: SandboxProfile,
    /// The user has looked at (or accepted) the current profile.
    pub reviewed: bool,
    /// Permissions newly requested after an update that need confirmation.
    /// Only sam-runner's `settle_update_note` changes it: it stays until the
    /// person has seen it or the settings grant a need (review L5).
    pub pending_changes: Vec<String>,
    /// Result of the last sandbox check (`sam-jail verify`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check: Option<CheckRecord>,
    pub last_launch: Option<LaunchRecord>,
    /// The latest try to start the app, when SAM's place check stopped it
    /// before the app ran; the next start that is recorded clears it.
    /// `last_launch` stays the last start that ran, with its verdicts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_try: Option<StoppedTry>,
    /// Where each extra folder led when the person granted it, by the
    /// folder as written (`filesystem.custom_read` and `custom_write`): its
    /// real place, links followed, as text (decision 7 of 2026-11-23). A
    /// start compares the place it binds with it and stops where they
    /// differ; a folder without an entry is compared with where it is
    /// written. Kept in the record, not in the settings, so presets and
    /// profile files stay as they are. Entries are never dropped: a folder
    /// that comes back is compared with the place first confirmed. Not
    /// written while empty, so older records keep their checksum.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub folder_places: std::collections::BTreeMap<String, String>,
    pub desktop_entry: Option<PathBuf>,
    pub last_error: Option<String>,
    /// Repair step ids already applied (the ladder skips them), each once.
    pub repairs_applied: Vec<String>,
    /// Checksum SAM writes with every save of this record (see
    /// sam_storage::integrity_of). Records without one predate the check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    /// Something other than SAM changed this record: found when loading (it
    /// does not match the checksum SAM wrote, or the checksum is missing).
    /// Saved with the record and kept through every save, so the next start,
    /// a changed switch or a check SAM runs cannot confirm it by accident
    /// (regression: every save cleared it, and the refused start itself
    /// saved). Only confirming clears it (`sam-jail review`, or the button
    /// on the app's page). Not written while off, so records without it
    /// keep their checksum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changed_outside: bool,
    /// The AppImage file was replaced by something other than a SAM update
    /// (found when it was unpacked again). It keeps its settings, but does
    /// not start until the person has looked at it (`sam-jail review`, or
    /// confirming on its page). Not written while off, so records without it
    /// keep their checksum.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub content_changed_outside: bool,
    /// The applied repair steps with what each changed, so each one can be
    /// switched off on its own. A step applied again for another folder or
    /// service has a record for each time, under the same id; switching the
    /// step off takes back all of them.
    pub applied_repairs: Vec<AppliedRepair>,
    /// Repair steps tried that did not help, so SAM undid them; the ladder
    /// does not offer them again (until "Undo repairs").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tried_repairs: Vec<String>,
    /// Unsandboxed menu entries for this AppImage (made by AppImageLauncher,
    /// Gear Lever, ...) that SAM hid when the sandbox was created.
    pub hidden_entries: Vec<HiddenEntry>,
    /// The AppImage's embedded signature, checked when it was unpacked.
    pub signature: Option<SignatureInfo>,
    /// Set when the current file is signed with another key than the one
    /// before (or no longer signed): what the earlier signature was.
    pub signing_key_changed: Option<String>,
    /// Result of the last update check (`sam-jail updates`).
    pub update: Option<UpdateStatus>,
    /// The version an update replaced, kept in SAM's data folder so the
    /// update can be undone (`sam-jail update APP --undo`).
    pub update_backup: Option<UpdateBackup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateBackup {
    /// The kept file (in `<data>/update-backups/<id>/`, directly or in a
    /// folder of its own there).
    pub file: PathBuf,
    /// Where it was before the update. Shown only: going back puts the
    /// kept file into the app's current folder under the kept file's name,
    /// never where a record changed outside SAM points (audit U-L10).
    pub original_path: PathBuf,
    /// When the update ran (Unix seconds).
    pub replaced_at: i64,
    /// SHA-256 of the kept file, checked by SAM in its own folder when it
    /// kept it. Going back to a file without it (kept by an older SAM, or
    /// changed since) asks for a review like any file SAM did not check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// SHA-256 of the version SAM put in the AppImage's place when it kept
    /// this one. Going back accepts that file also when unpacking it failed
    /// (then the sandbox still holds the kept version).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placed_sha256: Option<String>,
    /// An update or a go back that is recorded but not finished: the
    /// version it puts in the AppImage's place and unpacks. Written before
    /// the record names the new state and cleared once the version is
    /// unpacked; a stop in between is finished from SAM's own copy at the
    /// next update or go back (review B2 S6, R86, R89).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placing: Option<Placing>,
}

/// The version an unfinished update or go back puts in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Placing {
    /// SAM's own checked copy of it, in SAM's data folder.
    pub file: PathBuf,
    /// SHA-256 of that copy.
    pub sha256: String,
    /// The AppImage's path it goes to.
    pub to: PathBuf,
    /// SAM checked it as its own (an update, or a kept version with its
    /// recorded checksum); otherwise it is unpacked like a changed file.
    pub checked: bool,
    /// A go back, not an update.
    pub going_back: bool,
}

/// Whether a newer version of an AppImage is published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateState {
    /// The AppImage names no update source SAM knows.
    #[default]
    Unsupported,
    /// The published file is the one on this computer.
    Current,
    /// A different file is published.
    Available,
    /// The check did not get an answer (offline, server error, …).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateStatus {
    pub state: UpdateState,
    /// Release or file name of the newest version, when known.
    pub latest: Option<String>,
    /// Where people can download it (https only).
    pub download_page: Option<String>,
    /// One sentence for people.
    pub detail: String,
    /// When the check ran (Unix seconds).
    pub checked_at: i64,
}

/// State of an AppImage's embedded signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignatureState {
    #[default]
    Unsigned,
    /// Matches the file (with the key that came in the file).
    Valid,
    /// Does not match: the file was changed after signing, or the key is unreadable.
    Invalid,
    /// Signed, but could not be checked (GnuPG missing, unreadable file).
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SignatureInfo {
    pub state: SignatureState,
    /// Fingerprint of the signer's key, when it could be read.
    pub fingerprint: Option<String>,
    /// One sentence for people.
    pub detail: String,
    /// When the signature was made (seconds since 1970), as GnuPG reports
    /// it for a valid signature. An update signed earlier than the installed
    /// version is an older version and is refused (audit U-M6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<i64>,
}

/// A foreign menu entry SAM hid, with what is needed to restore it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HiddenEntry {
    /// The original desktop file.
    pub original: PathBuf,
    /// The file SAM wrote: the original itself (user-level entries) or an
    /// override with the same name in the user's applications folder.
    pub modified: PathBuf,
    pub created_override: bool,
    /// `NoDisplay=` value before SAM changed it, if there was one.
    pub previous_nodisplay: Option<String>,
    /// `Hidden=` value before SAM changed it, if there was one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_hidden: Option<String>,
}

impl AppEntry {
    /// Forget that the last launch failed in the sandbox setup. Called when the
    /// profile changes, since the next launch will be different.
    /// The record and its log stay; only the "Broken" verdict is dropped.
    pub fn clear_launch_failure(&mut self) {
        if let Some(l) = self.last_launch.as_mut().filter(|l| l.sandbox_failure) {
            l.sandbox_failure = false;
            self.last_error = None;
        }
    }

    /// The app's lifecycle state, worked out from what the record holds
    /// (plan decision 10); nothing is read from disk, and no job stores it.
    /// In this order: the change check found no file
    /// ([`Self::source_missing`]): Missing; nothing is unpacked, or the last
    /// unpacking failed ([`Self::unpack_failed`]): Broken; the file last
    /// seen is not the one SAM unpacked: Stale; the analysis found the app
    /// unsafe to sandbox: Unsafe; otherwise Ready.
    pub fn state(&self) -> AppState {
        if self.source_missing {
            return AppState::Missing;
        }
        let Some(unpacked) = &self.extraction else {
            return AppState::Broken;
        };
        if self.unpack_failed {
            return AppState::Broken;
        }
        if self.source.sha256 != unpacked.source.sha256 {
            return AppState::Stale;
        }
        if matches!(&self.detection, Some(d) if d.verdict == Some(IsolationVerdict::UnsafeToSandbox))
        {
            return AppState::Unsafe;
        }
        AppState::Ready
    }

    /// Compute the badge shown in the UI.
    pub fn badge(&self) -> Badge {
        if self.changed_outside || self.content_changed_outside {
            return Badge::ChangedOutside;
        }
        match self.state() {
            AppState::Missing => return Badge::Missing,
            AppState::Broken => return Badge::Broken,
            AppState::Unsafe => return Badge::Unsafe,
            AppState::Stale => return Badge::Stale,
            AppState::Ready => {}
        }
        if matches!(&self.last_launch, Some(l) if l.sandbox_failure) {
            return Badge::Broken;
        }
        if matches!(&self.last_launch, Some(l) if !l.missing_layers.is_empty()) {
            return Badge::ProtectionMissing;
        }
        if !self.reviewed || !self.pending_changes.is_empty() {
            return Badge::NeedsReview;
        }
        if self.profile.compatibility_mode {
            return Badge::CompatibilityMode;
        }
        // A warning from the analysis, until the app has shown it starts.
        if matches!(&self.detection, Some(d) if d.compatibility != Compatibility::Good)
            && !self.started_fine()
        {
            return Badge::CompatibilityRisk;
        }
        Badge::Ready
    }

    /// The last start got the app running: it exited normally, was closed by
    /// SAM, or ran for more than ten seconds.
    pub fn started_fine(&self) -> bool {
        self.last_launch
            .as_ref()
            .is_some_and(|l| !l.sandbox_failure && !l.stopped_right_after_start())
    }

    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// A reusable permission template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Preset {
    pub name: String,
    pub description: String,
    pub permissions: PermissionSet,
    pub risk: RiskLevel,
    pub created_at: i64,
    pub modified_at: i64,
    pub compatibility_notes: String,
}

/// Summary of a backend's availability on this machine.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiagnosticReport {
    pub generated_at: i64,
    pub sam_version: String,
    pub checks: Vec<DiagnosticCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub label: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl DiagnosticCheck {
    pub fn new(id: &str, label: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        DiagnosticCheck {
            id: id.into(),
            label: label.into(),
            status,
            detail: detail.into(),
            hint: None,
        }
    }
    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.hint = Some(h.into());
        self
    }
}

/// Per-app view used by the GUI/CLI: entry plus derived fields.
#[derive(Debug, Clone, Serialize)]
pub struct AppSummary {
    pub id: String,
    pub name: String,
    pub comment: String,
    pub icon_path: Option<PathBuf>,
    pub source_path: PathBuf,
    pub state: AppState,
    pub badge: Badge,
    pub badge_label: &'static str,
    pub category: String,
    pub risk: RiskAssessment,
    pub last_launched: Option<i64>,
    pub added_at: i64,
    /// The last start failed: the likely cause, or the exit summary.
    pub last_problem: Option<String>,
    /// A terminal program (`Terminal=true`): started in a terminal window.
    pub terminal: bool,
}

impl AppSummary {
    pub fn from_entry(e: &AppEntry) -> Self {
        let badge = e.badge();
        AppSummary {
            id: e.id.clone(),
            name: e.display_name().to_string(),
            comment: e.metadata.comment.clone(),
            icon_path: e.metadata.icon_path.clone(),
            source_path: e.source_path.clone(),
            state: e.state(),
            badge,
            badge_label: badge.label(),
            category: e.category.clone(),
            risk: crate::risk::assess(&e.profile.permissions),
            last_launched: e.last_launched,
            added_at: e.added_at,
            last_problem: e
                .last_launch
                .as_ref()
                .filter(|l| !l.success && !matches!(l.signal, Some(9) | Some(15)))
                .map(|l| {
                    l.findings
                        .first()
                        .map(|f| f.title.clone())
                        .unwrap_or_else(|| l.summary.clone())
                }),
            terminal: e.metadata.terminal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Changing an app's settings clears the record of a failed start, so the app is no longer shown as broken.
    #[test]
    fn profile_change_clears_broken_launch() {
        let mut a = AppEntry {
            last_launch: Some(LaunchRecord {
                sandbox_failure: true,
                ..Default::default()
            }),
            last_error: Some("backend not available".into()),
            ..Default::default()
        };
        a.clear_launch_failure();
        assert!(!a.last_launch.as_ref().unwrap().sandbox_failure);
        assert!(a.last_error.is_none());
    }

    /// An AppImage file swapped outside SAM shows as changed outside SAM;
    /// while the mark is off it is not written, so every record saved before
    /// it existed keeps its checksum (no app looks changed after an update).
    #[test]
    fn a_swapped_appimage_file_is_marked_and_old_records_stay_unchanged() {
        let mut e = AppEntry {
            reviewed: true,
            extraction: Some(Default::default()),
            ..Default::default()
        };
        let before = serde_json::to_value(&e).unwrap();
        assert!(
            before.get("content_changed_outside").is_none(),
            "not written while off"
        );
        assert_ne!(e.badge(), Badge::ChangedOutside);
        e.content_changed_outside = true;
        assert_eq!(e.badge(), Badge::ChangedOutside);
        assert_eq!(
            serde_json::to_value(&e).unwrap()["content_changed_outside"],
            true
        );
    }
}

#[cfg(test)]
mod old_record_tests {
    use super::*;

    /// A record whose last sandbox check was saved before the check counted
    /// notes (no `notes` key) reads with no notes and writes back exactly as
    /// it was, so its checksum holds and the app does not look changed
    /// outside SAM after an update. A note count is written and read back.
    #[test]
    fn a_check_from_before_the_note_count_keeps_its_checksum() {
        let e = AppEntry {
            reviewed: true,
            extraction: Some(Default::default()),
            last_check: Some(CheckRecord {
                at: 1,
                key: "k".into(),
                passed: 20,
                skipped: 1,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut old = serde_json::to_value(&e).unwrap();
        if let Some(c) = old["last_check"].as_object_mut() {
            c.remove("notes");
        }
        let read: AppEntry = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(read.last_check.as_ref().map(|c| c.notes), Some(0));
        assert_eq!(serde_json::to_value(&read).unwrap(), old);
        let mut noted = read;
        if let Some(c) = noted.last_check.as_mut() {
            c.notes = 1;
        }
        let v = serde_json::to_value(&noted).unwrap();
        assert_eq!(v["last_check"]["notes"], 1);
        let back: AppEntry = serde_json::from_value(v).unwrap();
        assert_eq!(back.last_check.map(|c| c.notes), Some(1));
    }

    /// A record saved before Room service existed (no `room_service` key)
    /// reads with Room service on and writes back exactly as it was, so its
    /// checksum holds and no app looks changed outside SAM after an update.
    /// Turned off, the switch is written and read back.
    #[test]
    fn a_record_from_before_room_service_keeps_its_checksum() {
        let e = AppEntry {
            reviewed: true,
            extraction: Some(Default::default()),
            ..Default::default()
        };
        let old = serde_json::to_value(&e).unwrap();
        assert!(
            old["profile"]["permissions"]["advanced"]
                .get("room_service")
                .is_none(),
            "not written while on"
        );
        let read: AppEntry = serde_json::from_value(old.clone()).unwrap();
        assert!(read.profile.permissions.advanced.room_service);
        assert_eq!(serde_json::to_value(&read).unwrap(), old);
        let mut off = read;
        off.profile
            .permissions
            .set_key("advanced.room_service", "false")
            .unwrap();
        let v = serde_json::to_value(&off).unwrap();
        assert_eq!(
            v["profile"]["permissions"]["advanced"]["room_service"],
            false
        );
        let back: AppEntry = serde_json::from_value(v).unwrap();
        assert!(!back.profile.permissions.advanced.room_service);
        let mut on = back;
        on.profile
            .permissions
            .set_key("advanced.room_service", "true")
            .unwrap();
        assert!(on.profile.permissions.advanced.room_service);
        assert_eq!(
            on.profile
                .permissions
                .get_key("advanced.room_service")
                .unwrap(),
            serde_json::json!(true)
        );
    }
}

#[cfg(test)]
mod badge_tests {
    use super::*;

    /// An app with compatibility risk carries a warning badge until it has started successfully once.
    #[test]
    fn apps_with_compatibility_risk_are_marked_until_they_start() {
        let mut e = AppEntry {
            extraction: Some(ExtractionInfo::default()),
            reviewed: true,
            ..Default::default()
        };
        e.detection = Some(DependencyReport {
            compatibility: Compatibility::Risk,
            ..Default::default()
        });
        assert_eq!(
            e.badge(),
            Badge::CompatibilityRisk,
            "warning until it has started"
        );
        e.last_launch = Some(LaunchRecord {
            started_at: 0,
            finished_at: 3,
            success: false,
            ..Default::default()
        });
        assert_eq!(
            e.badge(),
            Badge::CompatibilityRisk,
            "a crash right away keeps it"
        );
        // Real start times: a crash right away is a crash, whenever it was.
        let failed_after = |secs: i64| {
            Some(LaunchRecord {
                started_at: 1_700_000_000,
                finished_at: 1_700_000_000 + secs,
                success: false,
                ..Default::default()
            })
        };
        e.last_launch = failed_after(3);
        assert_eq!(e.badge(), Badge::CompatibilityRisk, "a crash after 3 s");
        e.last_launch = failed_after(10);
        assert_eq!(
            e.badge(),
            Badge::CompatibilityRisk,
            "ten seconds are not more than ten"
        );
        e.last_launch = failed_after(11);
        assert_eq!(e.badge(), Badge::Ready, "ran for more than ten seconds");
        e.last_launch = Some(LaunchRecord {
            started_at: 0,
            finished_at: 60,
            success: false,
            ..Default::default()
        });
        assert_eq!(e.badge(), Badge::Ready, "ran for a minute: it starts");
        e.profile.compatibility_mode = true;
        assert_eq!(e.badge(), Badge::CompatibilityMode);
    }

    /// Only a failure within the first ten seconds counts as "stopped right
    /// after starting" (the menu start's notice with a likely fix): not a
    /// clean end, however quick, and not a failure after the app ran for a
    /// while. Real start times (Unix seconds), so a sum or a quotient of
    /// the two times can not pass for their difference.
    #[test]
    fn only_a_quick_failure_counts_as_stopped_right_after_start() {
        let start = 1_700_000_000;
        for (success, ran_for, quick) in [
            (false, 3, true),
            (false, 10, true),
            (false, 11, false),
            (false, 60, false),
            (true, 3, false),
            (true, 60, false),
        ] {
            let rec = LaunchRecord {
                started_at: start,
                finished_at: start + ran_for,
                success,
                ..Default::default()
            };
            assert_eq!(
                rec.stopped_right_after_start(),
                quick,
                "success {success}, ran for {ran_for} s"
            );
        }
    }

    #[test]
    fn a_start_without_a_wanted_protection_layer_is_marked() {
        let mut e = AppEntry {
            extraction: Some(ExtractionInfo::default()),
            reviewed: true,
            ..Default::default()
        };
        e.last_launch = Some(LaunchRecord {
            success: true,
            missing_layers: vec!["Landlock".into()],
            ..Default::default()
        });
        assert_eq!(
            e.badge(),
            Badge::ProtectionMissing,
            "even when the app ran fine"
        );
        e.last_launch = Some(LaunchRecord {
            success: true,
            ..Default::default()
        });
        assert_eq!(e.badge(), Badge::Ready, "the next full start clears it");
    }

    /// A record SAM marked broken, stale or unsafe shows that badge
    /// whatever else is true of it: a re-unpacking that failed keeps the
    /// old unpacked folder, a changed AppImage file keeps its record, and
    /// an app that asks for administrator rights stays Unsafe even after a
    /// start that failed in the sandbox setup (which alone shows Broken).
    /// The marks are the facts the state is worked out from: the failed
    /// unpacking, the file last seen, the missing file and the analysis's
    /// verdict.
    #[test]
    fn a_marked_state_decides_the_badge() {
        let ready = AppEntry {
            extraction: Some(ExtractionInfo::default()),
            reviewed: true,
            ..Default::default()
        };
        assert_eq!(ready.state(), AppState::Ready);
        assert_eq!(ready.badge(), Badge::Ready);
        let changed_file = Fingerprint {
            sha256: "another file".into(),
            ..Default::default()
        };
        let unsafe_verdict = Some(DependencyReport {
            verdict: Some(IsolationVerdict::UnsafeToSandbox),
            ..Default::default()
        });
        let failed_setup = Some(LaunchRecord {
            sandbox_failure: true,
            ..Default::default()
        });
        for (what, e, state, badge) in [
            (
                "a re-unpacking that failed",
                AppEntry {
                    unpack_failed: true,
                    ..ready.clone()
                },
                AppState::Broken,
                Badge::Broken,
            ),
            (
                "nothing unpacked",
                AppEntry {
                    extraction: None,
                    ..ready.clone()
                },
                AppState::Broken,
                Badge::Broken,
            ),
            (
                "a changed AppImage file",
                AppEntry {
                    source: changed_file.clone(),
                    ..ready.clone()
                },
                AppState::Stale,
                Badge::Stale,
            ),
            (
                "an app unsafe to sandbox",
                AppEntry {
                    detection: unsafe_verdict.clone(),
                    ..ready.clone()
                },
                AppState::Unsafe,
                Badge::Unsafe,
            ),
            (
                "its file gone",
                AppEntry {
                    source_missing: true,
                    ..ready.clone()
                },
                AppState::Missing,
                Badge::Missing,
            ),
            (
                "a re-unpacking that failed, then a changed file",
                AppEntry {
                    unpack_failed: true,
                    source: changed_file.clone(),
                    ..ready.clone()
                },
                AppState::Broken,
                Badge::Broken,
            ),
            (
                "a changed file of an app unsafe to sandbox",
                AppEntry {
                    source: changed_file.clone(),
                    detection: unsafe_verdict.clone(),
                    ..ready.clone()
                },
                AppState::Stale,
                Badge::Stale,
            ),
            (
                "a failed re-unpacking whose file is gone",
                AppEntry {
                    unpack_failed: true,
                    source_missing: true,
                    ..ready.clone()
                },
                AppState::Missing,
                Badge::Missing,
            ),
            (
                "an app unsafe to sandbox after a failed setup",
                AppEntry {
                    detection: unsafe_verdict.clone(),
                    last_launch: failed_setup.clone(),
                    ..ready.clone()
                },
                AppState::Unsafe,
                Badge::Unsafe,
            ),
            (
                "a failed setup alone",
                AppEntry {
                    last_launch: failed_setup.clone(),
                    ..ready.clone()
                },
                AppState::Ready,
                Badge::Broken,
            ),
        ] {
            assert_eq!(e.state(), state, "{what}");
            assert_eq!(e.badge(), badge, "{what}");
        }
    }

    /// The facts the state is worked out from are written only while they
    /// hold, so a record without them keeps its checksum, and the state
    /// itself is never written.
    #[test]
    fn the_state_is_never_written_and_its_facts_only_while_they_hold() {
        let ready = AppEntry {
            extraction: Some(ExtractionInfo::default()),
            ..Default::default()
        };
        let written = serde_json::to_value(&ready).unwrap();
        for key in ["state", "source_missing", "unpack_failed"] {
            assert!(written.get(key).is_none(), "{key} written: {written}");
        }
        let marked = AppEntry {
            source_missing: true,
            unpack_failed: true,
            ..ready
        };
        let written = serde_json::to_value(&marked).unwrap();
        assert_eq!(written["source_missing"], true);
        assert_eq!(written["unpack_failed"], true);
        assert!(written.get("state").is_none(), "{written}");
        assert_eq!(serde_json::from_value::<AppEntry>(written).unwrap(), marked);
    }

    /// A try the place check stopped is a field of its own (owner decision
    /// A of 2026-11-30): a record without it (no try was ever stopped)
    /// loads with none and is written back as it was; beside a
    /// last start that lacked a protection layer, or failed in the sandbox
    /// setup, a stopped try leaves that start's badge.
    #[test]
    fn a_stopped_try_is_its_own_field_and_leaves_the_last_starts_badge() {
        let from_main = r#"{"format": CURRENT, "id": "appimage-x-1", "reviewed": true,
            "extraction": {"root": "/r", "appdir": "/r/a", "entry": "AppRun"},
            "last_launch": {"started_at": 5, "finished_at": 9, "success": true,
                "sandbox_failure": false, "setup_failed": false,
                "missing_layers": ["Landlock"], "summary": "exited normally", "findings": []}}"#
            .replace("CURRENT", &crate::format::RECORD.to_string());
        let read: AppEntry = serde_json::from_str(&from_main).unwrap();
        assert_eq!(read.stopped_try, None);
        let written = serde_json::to_value(&read).unwrap();
        assert!(written.get("stopped_try").is_none(), "{written}");
        assert_eq!(serde_json::from_value::<AppEntry>(written).unwrap(), read);
        assert_eq!(read.badge(), Badge::ProtectionMissing);
        let tried = AppEntry {
            stopped_try: Some(StoppedTry {
                started_at: 20,
                launcher: 42,
                place: "/home/u/work/proj".into(),
                summary: "SAM stopped the start before the app ran".into(),
                ..Default::default()
            }),
            ..read.clone()
        };
        assert_eq!(tried.badge(), Badge::ProtectionMissing);
        let broken = AppEntry {
            last_launch: Some(LaunchRecord {
                sandbox_failure: true,
                ..Default::default()
            }),
            ..tried.clone()
        };
        assert_eq!(broken.badge(), Badge::Broken);
        let again: AppEntry =
            serde_json::from_value(serde_json::to_value(&tried).unwrap()).unwrap();
        assert_eq!(again, tried);
        // A try stopped at a name of SAM's programs says so; any other
        // writes no such field.
        let written = serde_json::to_value(&tried).unwrap();
        assert!(written["stopped_try"].get("program_name").is_none());
        let at_name = AppEntry {
            stopped_try: tried.stopped_try.clone().map(|t| StoppedTry {
                program_name: true,
                ..t
            }),
            ..tried.clone()
        };
        let written = serde_json::to_value(&at_name).unwrap();
        assert_eq!(written["stopped_try"]["program_name"], true);
        assert_eq!(
            serde_json::from_value::<AppEntry>(written).unwrap(),
            at_name
        );
    }

    /// Every badge has its own name, the one the command line shows and
    /// the JSON interface gives scripts in `badge_label` next to the code
    /// in `badge`: a warning badge never reads as another or as nothing.
    #[test]
    fn every_badge_is_named_for_people_and_scripts() {
        let all = [
            (Badge::Ready, "Ready", "ready"),
            (Badge::NeedsReview, "Needs Review", "needs-review"),
            (
                Badge::CompatibilityMode,
                "Compatibility Mode",
                "compatibility-mode",
            ),
            (
                Badge::CompatibilityRisk,
                "May Not Start",
                "compatibility-risk",
            ),
            (Badge::Stale, "Stale", "stale"),
            (Badge::Broken, "Broken", "broken"),
            (Badge::Unsafe, "Unsafe", "unsafe"),
            (Badge::Missing, "Missing", "missing"),
            (
                Badge::ChangedOutside,
                "Changed Outside SAM",
                "changed-outside",
            ),
            (
                Badge::ProtectionMissing,
                "Protection Missing",
                "protection-missing",
            ),
        ];
        for (b, label, code) in all {
            assert_eq!(b.label(), label);
            assert_eq!(serde_json::to_value(b).unwrap(), code);
        }
        let e = AppEntry {
            extraction: Some(ExtractionInfo::default()),
            detection: Some(DependencyReport {
                verdict: Some(IsolationVerdict::UnsafeToSandbox),
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = serde_json::to_value(AppSummary::from_entry(&e)).unwrap();
        assert_eq!(json["state"], "unsafe");
        assert_eq!(json["badge"], "unsafe");
        assert_eq!(json["badge_label"], "Unsafe");
    }

    /// Each isolation verdict tells the person why, in words of its own
    /// (shown as the app's warning and in `info`).
    #[test]
    fn every_isolation_verdict_says_why() {
        for (v, words) in [
            (IsolationVerdict::WeaklyIsolated, "isolation is limited"),
            (
                IsolationVerdict::LikelyBroken,
                "cannot run correctly inside a sandbox",
            ),
            (
                IsolationVerdict::UnsafeToSandbox,
                "cannot be safely sandboxed (it asks for administrator rights)",
            ),
        ] {
            let m = v.message();
            assert!(m.contains(words), "{v:?}: {m}");
        }
    }

    /// The last problem names a start that failed by itself: the first
    /// finding, or else the exit summary. A start that went well, or one
    /// that SAM or the person ended (SIGKILL, SIGTERM), has none; any other
    /// signal is a crash.
    #[test]
    fn only_a_failed_start_leaves_a_last_problem() {
        let problem = |l: LaunchRecord| {
            AppSummary::from_entry(&AppEntry {
                last_launch: Some(l),
                ..Default::default()
            })
            .last_problem
        };
        let failed = LaunchRecord {
            success: false,
            summary: "exited with code 1".into(),
            ..Default::default()
        };
        assert_eq!(problem(failed.clone()), Some("exited with code 1".into()));
        assert_eq!(
            problem(LaunchRecord {
                success: true,
                summary: "exited normally".into(),
                ..Default::default()
            }),
            None
        );
        for sig in [9, 15] {
            assert_eq!(
                problem(LaunchRecord {
                    signal: Some(sig),
                    ..failed.clone()
                }),
                None,
                "ended by signal {sig}"
            );
        }
        assert_eq!(
            problem(LaunchRecord {
                signal: Some(11),
                summary: "killed by signal 11".into(),
                ..failed.clone()
            }),
            Some("killed by signal 11".into())
        );
        let finding = Suggestion {
            id: "libs-missing".into(),
            title: "A library is missing".into(),
            explanation: String::new(),
            action: FixAction::None,
            risk: crate::risk::RiskLevel::Low,
            from_app_output: false,
        };
        assert_eq!(
            problem(LaunchRecord {
                findings: vec![finding],
                ..failed
            }),
            Some("A library is missing".into())
        );
        assert_eq!(
            AppSummary::from_entry(&AppEntry::default()).last_problem,
            None
        );
    }
}
