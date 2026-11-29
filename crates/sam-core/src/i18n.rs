//! Translations for every part of SAM, through gettext (text domain `sam`).
//!
//! Texts for people are marked with [`tr`] (plain text), [`trf`] (text with
//! named placeholders such as `{name}`, which a translation may move) or
//! [`trn`] (text that depends on a number, with the language's plural
//! forms). `make pot` collects them into `po/sam.pot`; `make mo` compiles
//! the translations in `po/*.po`. Without a translation for the user's
//! language, or before [`init`] is called (as in tests), the English text
//! is used.
//!
//! Codes, keys and anything a program reads stay untranslated; programs
//! decide by codes ([`crate::error::CodedError`]), never by a message.

use std::ffi::{CStr, CString};
use std::fmt::Display;
use std::path::{Path, PathBuf};

pub const DOMAIN: &str = "sam";

unsafe extern "C" {
    fn dgettext(domain: *const libc::c_char, msgid: *const libc::c_char) -> *mut libc::c_char;
    fn dngettext(
        domain: *const libc::c_char,
        msgid: *const libc::c_char,
        plural: *const libc::c_char,
        n: libc::c_ulong,
    ) -> *mut libc::c_char;
    fn bindtextdomain(domain: *const libc::c_char, dir: *const libc::c_char) -> *mut libc::c_char;
    fn bind_textdomain_codeset(
        domain: *const libc::c_char,
        codeset: *const libc::c_char,
    ) -> *mut libc::c_char;
}

/// The languages SAM speaks, each with its name in its own language. The
/// setting `general.language` is one of the codes, or empty to follow the
/// system.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English"),
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
];

/// Set by SAM's window when it shows a language of its own: the system's
/// `LANGUAGE` from before (empty when it had none). Apps get that one, so
/// SAM's language setting never changes the language of the apps.
///
/// Every build reads it, a release build too: it is no developer variable
/// ([`crate::util::DeveloperVars`]) but the way SAM's window hands the
/// system's language to the sandbox, so ignoring it would give apps SAM's
/// language. A stray value only changes the language an app sees inside
/// its sandbox.
pub const SYSTEM_LANGUAGE_VAR: &str = "SAM_SYSTEM_LANGUAGE";

/// Sets up translations. `set_locale` is for programs without GTK (the
/// command line); GTK sets the locale itself when it starts. Call once at
/// the start, before other threads exist.
pub fn init(set_locale: bool) {
    let (Ok(domain), Ok(dir)) = (
        CString::new(DOMAIN),
        CString::new(locale_dir().as_os_str().as_encoded_bytes()),
    ) else {
        return;
    };
    // SAFETY: valid NUL-terminated strings; called once at start, before any
    // other thread exists; glibc copies both values.
    unsafe {
        if set_locale {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            // Numbers and dates in a fixed form: SAM writes them into files
            // and JSON, and only the texts are translated.
            libc::setlocale(libc::LC_NUMERIC, c"C".as_ptr());
        }
        bindtextdomain(domain.as_ptr(), dir.as_ptr());
        bind_textdomain_codeset(domain.as_ptr(), c"UTF-8".as_ptr());
    }
}

/// Where the compiled translations are: `SAM_LOCALE_DIR` (developer builds
/// only), a folder next to the program that no app can change (also inside
/// SAM's AppImage), a source checkout's `target/locale` for a developer
/// build, or the system's ([`locale_dir_in`]).
pub fn locale_dir() -> PathBuf {
    locale_dir_in(&crate::util::DeveloperVars::of_this_build())
}

/// The system's folder of compiled translations, which SAM takes when no
/// folder next to the program may be used and it passes the same check.
const SYSTEM_LOCALE_DIR: &str = "/usr/share/locale";

/// Where SAM points gettext when no folder of translations may be used, so
/// that every text stays English: a device file, under which no one can
/// make a folder, so no catalogue can ever be found there.
const NO_CATALOGUES: &str = "/dev/null";

/// [`locale_dir`] with the developer variables `dev`. A release build never
/// takes `SAM_LOCALE_DIR`: a variable planted in the desktop's environment
/// would otherwise give SAM's questions an attacker's wording (owner
/// decision 16 of 2026-11-23).
///
/// A folder next to the program is used only when no app can change it,
/// as apps run as the user (owner decision of 2026-11-29): the user cannot
/// change the folder, any language folder in it, their `LC_MESSAGES`
/// folders, SAM's catalogues there, or any folder above them, links
/// resolved ([`crate::util::unchanged_by_user`], the check SAM's programs
/// pass), or it lies inside SAM's own AppImage on a read-only file system.
/// A catalogue in `~/.local/share/locale` or `~/.cargo/share/locale`, next
/// to a SAM installed into the home, could be an app's, rewording SAM's
/// questions and refusals. Otherwise SAM takes the next folder, at the end
/// the system's when it passes the same check, else none (English). A
/// source checkout's
/// `target/locale` is used without the check only by a developer build
/// that cargo built there; a release build there goes through the rule
/// like any other.
fn locale_dir_in(dev: &crate::util::DeveloperVars) -> PathBuf {
    if let Some(d) = dev.get("SAM_LOCALE_DIR") {
        return d.into();
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    // `$APPDIR` counts only when this program lies inside it
    // (`own_appimage`), so a value inherited from another AppImage, or one
    // planted in the environment, names no folder SAM trusts.
    let appdir = crate::util::own_appimage()
        .and(std::env::var_os("APPDIR"))
        .and_then(|d| std::fs::canonicalize(d).ok());
    locale_dir_for(dev, exe_dir.as_deref(), appdir.as_deref())
}

/// [`locale_dir_in`] for a program in `exe_dir` and SAM's own AppImage
/// mounted at `appdir` (links resolved), with the real checks.
fn locale_dir_for(
    dev: &crate::util::DeveloperVars,
    exe_dir: Option<&Path>,
    appdir: Option<&Path>,
) -> PathBuf {
    let candidates = exe_dir
        .map(|d| candidates_beside(d, dev.developer_build()))
        .unwrap_or_default();
    let unchanged = |d: &Path| every_catalogue_place(d, &crate::util::unchanged_by_user);
    let read_only = |d: &Path| {
        appdir
            .is_some_and(|a| every_catalogue_place(d, &|p| p.starts_with(a) && on_read_only_fs(p)))
    };
    choose_locale_dir(
        &candidates,
        appdir,
        &CatalogueChecks {
            has_catalogs: &has_catalogs,
            unchanged_by_user: &unchanged,
            read_only: &read_only,
        },
    )
}

/// A folder next to the program where SAM's translations may lie, as it
/// really is (links resolved).
struct Candidate {
    dir: PathBuf,
    /// A source checkout's `target/locale` next to a developer build that
    /// cargo built there: used without the check.
    developer_checkout: bool,
}

/// The candidates of [`program_locale_dirs`] that exist, in order, links
/// resolved; the checkout's `target/locale` is marked only for a
/// `developer_build`.
fn candidates_beside(dir: &Path, developer_build: bool) -> Vec<Candidate> {
    let checkout =
        (developer_build && built_by_cargo(dir)).then(|| dir.join("../../target/locale"));
    program_locale_dirs(dir)
        .into_iter()
        .filter_map(|c| {
            let developer_checkout = checkout.as_ref() == Some(&c);
            std::fs::canonicalize(&c).ok().map(|dir| Candidate {
                dir,
                developer_checkout,
            })
        })
        .collect()
}

/// The checks [`choose_locale_dir`] makes of a candidate: the real ones in
/// SAM, stand-ins in tests.
struct CatalogueChecks<'a> {
    /// Whether the folder holds a compiled SAM translation.
    has_catalogs: &'a dyn Fn(&Path) -> bool,
    /// Whether the user can change nothing in the folder that gettext reads.
    unchanged_by_user: &'a dyn Fn(&Path) -> bool,
    /// Whether everything in the folder that gettext reads lies on a
    /// read-only file system inside SAM's AppImage.
    read_only: &'a dyn Fn(&Path) -> bool,
}

/// The first of `candidates` that holds SAM's translations and may be used
/// ([`locale_dir_in`]): a developer checkout, a folder the user cannot
/// change, or one inside SAM's AppImage mounted at `appdir` on a read-only
/// file system. Without one, the system's folder when the user cannot
/// change it either, else [`NO_CATALOGUES`].
fn choose_locale_dir(
    candidates: &[Candidate],
    appdir: Option<&Path>,
    checks: &CatalogueChecks,
) -> PathBuf {
    let system = Path::new(SYSTEM_LOCALE_DIR);
    // The system's folder is often the first candidate (SAM in /usr/bin):
    // its answer is kept, so the folder is walked once.
    let mut system_unchanged = None;
    for c in candidates {
        if !(checks.has_catalogs)(&c.dir) {
            continue;
        }
        if c.developer_checkout {
            return c.dir.clone();
        }
        let unchanged = (checks.unchanged_by_user)(&c.dir);
        if c.dir == system {
            system_unchanged = Some(unchanged);
        }
        if unchanged || (appdir.is_some_and(|a| c.dir.starts_with(a)) && (checks.read_only)(&c.dir))
        {
            return c.dir.clone();
        }
    }
    if system_unchanged.unwrap_or_else(|| (checks.unchanged_by_user)(system)) {
        system.to_path_buf()
    } else {
        PathBuf::from(NO_CATALOGUES)
    }
}

/// Whether `ok` holds for the catalogue folder `dir` and for everything in
/// it that gettext may read: each language folder, its `LC_MESSAGES` folder
/// and SAM's catalogue there, each as it really is (links resolved). What
/// is missing passes, as its folder (which passed) keeps it from being
/// made; a link that leads nowhere fails, as what it names could be made
/// later.
fn every_catalogue_place(dir: &Path, ok: &dyn Fn(&Path) -> bool) -> bool {
    // The place as it really is when it passes, `None` when it is missing.
    let passes = |p: &Path| -> Result<Option<PathBuf>, ()> {
        match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
            Ok(_) => match std::fs::canonicalize(p) {
                Ok(real) if ok(&real) => Ok(Some(real)),
                _ => Err(()),
            },
        }
    };
    let walk = || -> Result<(), ()> {
        let Some(dir) = passes(dir)? else {
            return Err(());
        };
        for entry in std::fs::read_dir(&dir).map_err(|_| ())? {
            let Some(lang) = passes(&entry.map_err(|_| ())?.path())? else {
                return Err(());
            };
            if !lang.is_dir() {
                continue;
            }
            if let Some(msgs) = passes(&lang.join("LC_MESSAGES"))? {
                if msgs.is_dir() {
                    passes(&msgs.join(format!("{DOMAIN}.mo")))?;
                }
            }
        }
        Ok(())
    };
    walk().is_ok()
}

/// Whether `p` lies on a file system mounted read-only.
fn on_read_only_fs(p: &Path) -> bool {
    let Ok(c) = CString::new(p.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path and `st` a writable
    // statvfs that statvfs fills in; both live for the call.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        libc::statvfs(c.as_ptr(), &mut st) == 0 && st.f_flag & libc::ST_RDONLY != 0
    }
}

/// Where translations may lie next to a program in `dir`. A source
/// checkout's `target/locale` only for a program that cargo built there
/// (`target/debug`, `target/release`): an installed SAM in ~/.local/bin
/// read `~/target/locale`, a folder any program with access to the home
/// could fill with its own wording for SAM's questions (audit U-L11).
fn program_locale_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.join("../share/locale"), dir.join("../locale")];
    if built_by_cargo(dir) {
        out.push(dir.join("../../target/locale"));
    }
    out
}

/// Whether `dir` is a folder cargo builds programs into
/// (`target/debug`, `target/release`).
fn built_by_cargo(dir: &Path) -> bool {
    dir.file_name()
        .is_some_and(|n| n == "debug" || n == "release")
        && dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "target")
}

/// Whether `dir` holds at least one compiled SAM translation.
fn has_catalogs(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|l| {
            l.path()
                .join("LC_MESSAGES")
                .join(format!("{DOMAIN}.mo"))
                .is_file()
        })
    })
}

/// Marks a text for translation where no translation can run, such as a
/// constant table; it is translated with [`tr`] where it is shown.
pub const fn n_(s: &'static str) -> &'static str {
    s
}

/// The translation of `s`, or `s` itself.
pub fn tr(s: &str) -> String {
    let (Ok(domain), Ok(id)) = (CString::new(DOMAIN), CString::new(s)) else {
        return s.to_string();
    };
    // SAFETY: both strings are NUL-terminated and live until the result is
    // copied; dgettext returns either `id` or a string from the loaded
    // catalogue, both valid NUL-terminated strings.
    let out = unsafe { CStr::from_ptr(dgettext(domain.as_ptr(), id.as_ptr())) };
    out.to_string_lossy().into_owned()
}

/// The translation of `s` with its `{name}` placeholders filled in.
pub fn trf(s: &str, args: &[(&str, &dyn Display)]) -> String {
    fill(&tr(s), args)
}

/// The singular or plural translation for `n`, with `{n}` and the other
/// placeholders filled in.
pub fn trn(singular: &str, plural: &str, n: u64, args: &[(&str, &dyn Display)]) -> String {
    let mut all: Vec<(&str, &dyn Display)> = vec![("n", &n)];
    all.extend_from_slice(args);
    let (Ok(d), Ok(s1), Ok(p1)) = (
        CString::new(DOMAIN),
        CString::new(singular),
        CString::new(plural),
    ) else {
        return fill(if n == 1 { singular } else { plural }, &all);
    };
    // SAFETY: all strings are NUL-terminated and live until the result is
    // copied; dngettext returns one of them or a catalogue string.
    let text = unsafe {
        CStr::from_ptr(dngettext(
            d.as_ptr(),
            s1.as_ptr(),
            p1.as_ptr(),
            n as libc::c_ulong,
        ))
    }
    .to_string_lossy()
    .into_owned();
    fill(&text, &all)
}

/// Replaces `{name}` with the value given for `name`, in one pass: a value
/// is never read for placeholders itself. Filling them one after another
/// filled a `{other}` inside a value (a file name, an app's own name)
/// again (audit U-L11). An unknown `{…}` stays as written.
fn fill(text: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let value = after.find('}').and_then(|close| {
            let name = &after[..close];
            args.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (v.to_string(), close))
        });
        match value {
            Some((v, close)) => {
                out.push_str(&v);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a translation, texts come back as written, placeholders are
    /// filled in by name (so a translation may reorder them), and the
    /// plural form follows the number.
    /// Every language with a translation (po/LINGUAS) can be chosen, and
    /// English, which needs none.
    #[test]
    fn every_translated_language_can_be_chosen() {
        let linguas =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../po/LINGUAS"))
                .unwrap();
        for l in linguas.split_whitespace() {
            assert!(
                LANGUAGES.iter().any(|(c, _)| *c == l),
                "{l} is translated but cannot be chosen"
            );
        }
        assert!(LANGUAGES.iter().any(|(c, _)| *c == "en"));
    }

    /// A folder counts as holding SAM's translations only with a compiled
    /// catalogue for at least one language: an empty folder, or one with
    /// language folders but no `sam.mo` (another program's), is passed
    /// over for the next place to look.
    #[test]
    fn only_a_folder_with_a_compiled_catalogue_holds_translations() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        assert!(!has_catalogs(&d.join("missing")));
        assert!(!has_catalogs(d), "empty");
        let msgs = d.join("de/LC_MESSAGES");
        std::fs::create_dir_all(&msgs).unwrap();
        assert!(!has_catalogs(d), "no catalogue");
        std::fs::write(msgs.join("other.mo"), b"x").unwrap();
        assert!(!has_catalogs(d), "another program's catalogue");
        std::fs::create_dir(msgs.join("sam.mo")).unwrap();
        assert!(!has_catalogs(d), "a folder named like one");
        std::fs::remove_dir(msgs.join("sam.mo")).unwrap();
        std::fs::write(msgs.join("sam.mo"), b"x").unwrap();
        assert!(has_catalogs(d));
    }

    /// Regression (audit U-L11): placeholders were filled one after
    /// another, so a value holding `{other}` (a file or app name from
    /// outside) was filled again with the next value. Each value now goes
    /// in as it is; a name without a value stays as written.
    #[test]
    fn a_value_is_never_filled_in_again() {
        assert_eq!(
            trf(
                "{app} cannot open {file}",
                &[("app", &"Evil {file}"), ("file", &"notes.txt")]
            ),
            "Evil {file} cannot open notes.txt"
        );
        assert_eq!(
            trn(
                "{n} file in {dir}",
                "{n} files in {dir}",
                2,
                &[("dir", &"{n}")]
            ),
            "2 files in {n}"
        );
        assert_eq!(fill("{a} {b} {", &[("a", &"{b}")]), "{b} {b} {");
        assert_eq!(fill("{{a}}", &[("a", &"x")]), "{x}");
    }

    /// Regression (audit U-L11): every build also looked for translations
    /// in `../../target/locale` next to the program, so SAM installed in
    /// ~/.local/bin read `~/target/locale`. Only a program cargo built in
    /// a source checkout looks there now.
    #[test]
    fn only_a_program_cargo_built_reads_a_checkouts_translations() {
        let installed = program_locale_dirs(Path::new("/home/ann/.local/bin"));
        assert!(
            !installed.iter().any(|d| d.ends_with("target/locale")),
            "{installed:?}"
        );
        assert!(installed.contains(&PathBuf::from("/home/ann/.local/bin/../share/locale")));
        let built = program_locale_dirs(Path::new("/src/sam/target/debug"));
        assert!(built.contains(&PathBuf::from("/src/sam/target/debug/../../target/locale")));
    }

    /// A release build takes its translations only from where SAM's
    /// translations are installed, never from a folder `SAM_LOCALE_DIR`
    /// names; a developer build takes that folder (owner decision 16 of
    /// 2026-11-23). The variable is a stand-in's.
    #[test]
    fn a_release_build_ignores_a_translation_folder_from_the_environment() {
        use crate::util::DeveloperVars;
        let planted = PathBuf::from("/home/ann/planted-locale");
        let env = |name: &str| (name == "SAM_LOCALE_DIR").then(|| planted.clone().into());
        let release = locale_dir_in(&DeveloperVars::new(false, &env));
        assert_ne!(release, planted, "a release build read SAM_LOCALE_DIR");
        assert_eq!(locale_dir_in(&DeveloperVars::new(true, &env)), planted);
    }

    /// Stand-in checks for [`choose_locale_dir`]: folders under `/sys`
    /// and the system's folder count as unchanged by the user, folders
    /// under `/ro` as read-only, and every folder holds translations unless
    /// it ends in `empty`.
    fn stand_in_checks<'a>() -> CatalogueChecks<'a> {
        CatalogueChecks {
            has_catalogs: &|d| !d.ends_with("empty"),
            unchanged_by_user: &|d| d.starts_with("/sys") || d == Path::new(SYSTEM_LOCALE_DIR),
            read_only: &|d| d.starts_with("/ro"),
        }
    }

    /// When the user can change the system's folder of translations too
    /// (one language folder in it would do), SAM points gettext at a place
    /// that can never hold a catalogue and speaks English; it never falls
    /// back to a folder it has refused.
    #[test]
    fn a_system_folder_the_user_can_change_is_not_used_either() {
        let refused = CatalogueChecks {
            has_catalogs: &|_| true,
            unchanged_by_user: &|d| d.starts_with("/sys"),
            read_only: &|_| false,
        };
        for candidates in [
            vec![],
            vec![installed(SYSTEM_LOCALE_DIR)],
            vec![installed("/home/ann/.local/share/locale")],
        ] {
            assert_eq!(
                choose_locale_dir(&candidates, None, &refused),
                PathBuf::from(NO_CATALOGUES),
                "{:?}",
                candidates.iter().map(|c| &c.dir).collect::<Vec<_>>()
            );
        }
        assert_eq!(
            choose_locale_dir(&[], None, &stand_in_checks()),
            PathBuf::from(SYSTEM_LOCALE_DIR),
            "a system folder the user cannot change"
        );
        assert!(!has_catalogs(Path::new(NO_CATALOGUES)));
        assert!(std::fs::symlink_metadata(Path::new(NO_CATALOGUES).join("de")).is_err());
    }

    fn installed(dir: &str) -> Candidate {
        Candidate {
            dir: dir.into(),
            developer_checkout: false,
        }
    }

    /// SAM takes the first folder next to its program that holds its
    /// translations and that the user (and so every app) cannot change: a
    /// folder with translations that the user can change is passed over,
    /// as is one without translations, and without any such folder SAM
    /// takes the system's.
    #[test]
    fn the_first_folder_with_translations_no_app_can_change_is_used() {
        let checks = stand_in_checks();
        let found = choose_locale_dir(
            &[
                installed("/sys/empty"),
                installed("/home/ann/.local/share/locale"),
                installed("/sys/a/locale"),
                installed("/sys/b/locale"),
            ],
            None,
            &checks,
        );
        assert_eq!(found, PathBuf::from("/sys/a/locale"));
        let none = choose_locale_dir(
            &[
                installed("/home/ann/.local/share/locale"),
                installed("/sys/empty"),
            ],
            None,
            &checks,
        );
        assert_eq!(none, PathBuf::from(SYSTEM_LOCALE_DIR));
    }

    /// A folder the user owns on a read-only file system counts only inside
    /// SAM's own AppImage, where the read-only mount keeps every app from
    /// changing it; outside it, or without SAM's AppImage, it is passed
    /// over, and inside it a folder that is not read-only is too.
    #[test]
    fn a_read_only_folder_counts_only_inside_sams_own_appimage() {
        let checks = stand_in_checks();
        let mount = Path::new("/ro/.mount_SAM");
        let inside = [installed("/ro/.mount_SAM/usr/share/locale")];
        assert_eq!(
            choose_locale_dir(&inside, Some(mount), &checks),
            PathBuf::from("/ro/.mount_SAM/usr/share/locale")
        );
        let system = PathBuf::from(SYSTEM_LOCALE_DIR);
        assert_eq!(
            choose_locale_dir(&inside, None, &checks),
            system,
            "no AppImage"
        );
        assert_eq!(
            choose_locale_dir(&inside, Some(Path::new("/ro/.mount_other")), &checks),
            system,
            "outside SAM's AppImage"
        );
        let writable = [installed("/tmp/.mount_SAM/usr/share/locale")];
        assert_eq!(
            choose_locale_dir(&writable, Some(Path::new("/tmp/.mount_SAM")), &checks),
            system,
            "not read-only"
        );
    }

    /// A source checkout's `target/locale` is used without the check only
    /// by a developer build that cargo built there; a release build that
    /// cargo built in `target/release` goes through the rule like any
    /// other, and so does every other folder of a developer build.
    #[test]
    fn only_a_developer_build_skips_the_check_for_its_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in [
            "target/debug",
            "target/release",
            "target/locale",
            "share/locale",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let checkout = root.join("target/locale");
        let marked = |dir: &str, developer: bool| -> Vec<PathBuf> {
            candidates_beside(&root.join(dir), developer)
                .into_iter()
                .filter(|c| c.developer_checkout)
                .map(|c| c.dir)
                .collect()
        };
        assert_eq!(
            marked("target/debug", true),
            std::slice::from_ref(&checkout)
        );
        assert_eq!(marked("target/release", true), [checkout]);
        assert!(
            marked("target/release", false).is_empty(),
            "a release build"
        );
        assert!(marked("target/debug", false).is_empty(), "a release build");
        assert!(marked("bin", true).is_empty(), "not built by cargo");
        let checks = stand_in_checks();
        let found = choose_locale_dir(
            &[Candidate {
                dir: "/home/ann/src/sam/target/locale".into(),
                developer_checkout: true,
            }],
            None,
            &checks,
        );
        assert_eq!(found, PathBuf::from("/home/ann/src/sam/target/locale"));
    }

    /// Translations in a temporary folder the test's user can change,
    /// next to a program installed there, are refused by the real rule:
    /// SAM takes the system's instead (or none, where the system's fails
    /// the check too), in a release build, in a developer build that cargo
    /// did not build there, and with SAM's AppImage named at that folder,
    /// which is not read-only. The test needs that folder to be one the
    /// user can change (owned by a user who is not root, or below a folder
    /// such as /tmp that others may write) and fails when it is not.
    #[test]
    fn translations_in_a_folder_the_user_owns_are_never_used() {
        use crate::util::DeveloperVars;
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        assert!(
            !crate::util::unchanged_by_user(&root),
            "the test needs a temporary folder its user can change, not {}",
            root.display()
        );
        let bin = root.join("bin");
        let msgs = root.join("share/locale/de/LC_MESSAGES");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&msgs).unwrap();
        std::fs::write(msgs.join("sam.mo"), b"planted").unwrap();
        assert!(has_catalogs(&root.join("share/locale")));
        let none = |_: &str| None;
        let elsewhere =
            |d: &Path| d == Path::new(SYSTEM_LOCALE_DIR) || d == Path::new(NO_CATALOGUES);
        for developer in [false, true] {
            let dev = DeveloperVars::new(developer, &none);
            let found = locale_dir_for(&dev, Some(&bin), None);
            assert!(elsewhere(&found), "{developer}: {}", found.display());
            let found = locale_dir_for(&dev, Some(&bin), Some(&root));
            assert!(
                elsewhere(&found),
                "as an AppImage, {developer}: {}",
                found.display()
            );
        }
    }

    /// A language folder, an `LC_MESSAGES` folder or a catalogue that is a
    /// link into a folder the user can change is refused, even where the
    /// catalogue folder itself passes: gettext follows the link. A link
    /// that leads nowhere is refused too; a plain file beside the language
    /// folders, and a link to a place that passes, are not. The folder
    /// `system` stands in for one the user cannot change; the real check
    /// judges everything else, so the test needs its temporary folder to
    /// be one the user can change (owned by a user who is not root, or
    /// below a folder such as /tmp that others may write) and fails when
    /// it is not.
    #[test]
    fn a_link_into_a_folder_the_user_can_change_is_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        assert!(
            !crate::util::unchanged_by_user(&root),
            "the test needs a temporary folder its user can change, not {}",
            root.display()
        );
        let system = root.join("system");
        let ok = |p: &Path| p.starts_with(&system) || crate::util::unchanged_by_user(p);
        let home = root.join("home/msgs");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("sam.mo"), b"planted").unwrap();
        let fresh = |name: &str| {
            let dir = system.join(name);
            std::fs::create_dir_all(dir.join("fr/LC_MESSAGES")).unwrap();
            std::fs::write(dir.join("fr/LC_MESSAGES/sam.mo"), b"x").unwrap();
            std::fs::write(dir.join("locale.alias"), b"x").unwrap();
            std::fs::create_dir(dir.join("de")).unwrap();
            dir
        };
        let good = fresh("good");
        symlink(good.join("fr"), good.join("fr_FR")).unwrap();
        assert!(every_catalogue_place(&good, &ok), "every place passes");
        let msgs_link = fresh("msgs-link");
        symlink(&home, msgs_link.join("de/LC_MESSAGES")).unwrap();
        assert!(!every_catalogue_place(&msgs_link, &ok), "LC_MESSAGES");
        let lang_link = fresh("lang-link");
        symlink(root.join("home"), lang_link.join("es")).unwrap();
        assert!(!every_catalogue_place(&lang_link, &ok), "a language folder");
        let mo_link = fresh("mo-link");
        std::fs::create_dir(mo_link.join("de/LC_MESSAGES")).unwrap();
        symlink(home.join("sam.mo"), mo_link.join("de/LC_MESSAGES/sam.mo")).unwrap();
        assert!(!every_catalogue_place(&mo_link, &ok), "a catalogue");
        let dangling = fresh("dangling");
        symlink(root.join("home/later"), dangling.join("de/LC_MESSAGES")).unwrap();
        assert!(!every_catalogue_place(&dangling, &ok), "a link to nowhere");
        assert!(!every_catalogue_place(&system.join("missing"), &ok));
    }

    #[test]
    fn texts_without_a_translation_come_back_with_their_values() {
        assert_eq!(tr("Create Sandbox"), "Create Sandbox");
        assert_eq!(
            trf(
                "{app} needs {what}.",
                &[("what", &"the network"), ("app", &"Krita")]
            ),
            "Krita needs the network."
        );
        assert_eq!(trn("{n} app", "{n} apps", 1, &[]), "1 app");
        assert_eq!(
            trn(
                "{n} app in {folder}",
                "{n} apps in {folder}",
                3,
                &[("folder", &"Downloads")]
            ),
            "3 apps in Downloads"
        );
    }
}
