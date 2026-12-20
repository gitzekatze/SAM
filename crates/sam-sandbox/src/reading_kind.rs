//! The whole home's reading kind ([`FilesystemPerms::reading_kind`]): the
//! person's home shown read-only at its place, as before, and a home of
//! the app's own, writable at [`OWN_HOME_INSIDE`], where `HOME` and the
//! passwd entry lead. The own home is the folder SAM keeps for the app
//! without the whole home (`homes/<app>`), so an app moved between the two
//! keeps its settings, or an empty folder of the sandbox's own where that
//! home is not kept between starts. SAM binds nothing into it but its
//! copy of `user-dirs.dirs` ([`user_dirs_text`]): file dialogs then offer
//! the person's user folders at their real places, read-only there unless
//! a setting grants one.
//!
//! [`FilesystemPerms::reading_kind`]: sam_core::permissions::FilesystemPerms::reading_kind

use std::path::{Path, PathBuf};

use sam_core::permissions::PermissionSet;
use sam_core::sandbox::OWN_HOME_INSIDE;
use sam_core::{HostInfo, LaunchContext};

use crate::plan::{Origin, StartPlan};
use crate::{MountAt, HOME_FOLDERS};

/// The name of SAM's copy of `user-dirs.dirs` in the start's runtime
/// folder, where [`crate::write_identity_files`] writes it.
pub const USER_DIRS_FILE: &str = "user-dirs.dirs";

/// Where a start with the permissions `p` shows the app's own home apart
/// from the home: [`OWN_HOME_INSIDE`] for the whole home's reading kind.
/// `None` for every other start: without the whole home the app's own home
/// is shown at the home itself, and the whole home writable has none.
pub fn own_home_apart(p: &PermissionSet) -> Option<PathBuf> {
    p.filesystem
        .reading_kind()
        .then(|| PathBuf::from(OWN_HOME_INSIDE))
}

/// The app's home inside the sandbox of a start with the permissions `p`
/// on `host`: the own home apart from the home ([`own_home_apart`]), or
/// else the home's own place. `HOME`, the passwd entry and the folder the
/// app starts in when it cannot see the one it was started from read this
/// one answer.
pub fn home_inside(p: &PermissionSet, host: &HostInfo) -> PathBuf {
    own_home_apart(p).unwrap_or_else(|| host.home.clone())
}

/// Where the app finds SAM's copy of `user-dirs.dirs` in its own home at
/// `own_home`: below `.config`, where the app's own programs look for it
/// with `XDG_CONFIG_HOME` unset.
pub fn user_dirs_inside(own_home: &Path) -> PathBuf {
    own_home.join(".config").join(USER_DIRS_FILE)
}

/// The mounts of the app's own home apart from the home, where the start's
/// `plan` shows one, each added with `mount` at its place: the own home at
/// its own place, writable, the folder SAM keeps for the app, checked by
/// SAM's helper as the one without the whole home is bound at the home, or
/// an empty folder of the sandbox's own there where that home is not kept
/// between starts; the folders every home has made in it
/// ([`HOME_FOLDERS`]); and SAM's copy of `user-dirs.dirs` bound read-only
/// in it, checked by SAM's helper. Nothing else: no font, font setting or
/// theme is bound into it (the owner's choice B for HOME-E). It lies
/// outside the home, so the home's own mounts never reach it and it
/// reaches none of them. Without such an own home, nothing.
pub(crate) fn mount_own_home(plan: &StartPlan, mount: &mut MountAt<'_>) {
    let Some(own_at) = &plan.own_home_at else {
        return;
    };
    match plan.grants_from(Origin::OwnHome).next() {
        Some(g) => {
            let own = &g.source;
            mount(own_at, &|m| {
                if !g.held() && std::fs::symlink_metadata(own).is_err() {
                    m.op2(g.op(), own, own_at);
                } else {
                    m.bind_grant(plan, g);
                }
            });
        }
        None => mount(own_at, &|m| m.op1("--tmpfs", own_at)),
    }
    for d in HOME_FOLDERS {
        let dir = own_at.join(d);
        mount(&dir, &|m| {
            m.push("--dir").path(&dir);
        });
    }
    // Written by the launcher before the command is built
    // ([`crate::write_identity_files`]); in a command built without it (the
    // golden record, a test), bound as before, and Bubblewrap ends a start
    // that runs it, naming it.
    for g in plan.grants_from(Origin::SamFile) {
        let file = &g.source;
        mount(&g.dest, &|m| {
            if !g.held() && std::fs::symlink_metadata(file).is_err() {
                m.op2(g.op(), file, &g.dest);
            } else {
                m.bind_grant(plan, g);
            }
        });
    }
}

/// The keys of the xdg-user-dirs format, in the order its own tool writes
/// them: each with SAM's key for the user folder where SAM grants it
/// (`None`: Templates and Public, which no setting grants), and its name
/// below the home where the person's file does not set it.
const USER_DIR_KEYS: [(&str, Option<&str>, &str); 8] = [
    ("DESKTOP", Some("desktop"), "Desktop"),
    ("DOWNLOAD", Some("downloads"), "Downloads"),
    ("TEMPLATES", None, "Templates"),
    ("PUBLICSHARE", None, "Public"),
    ("DOCUMENTS", Some("documents"), "Documents"),
    ("MUSIC", Some("music"), "Music"),
    ("PICTURES", Some("pictures"), "Pictures"),
    ("VIDEOS", Some("videos"), "Videos"),
];

/// SAM's copy of `user-dirs.dirs` for the computer `host`, whose person's
/// own file holds `own_text`: every key of the format, each set to the
/// real place of its folder as an absolute path, since `$HOME` inside the
/// sandbox names the app's own home. The six user folders SAM grants are
/// where SAM found them ([`HostInfo::xdg_dir`]), so the place the copy names
/// is the place a grant shows; one set to the home itself is the home's
/// path. Templates and Public are where the person's file sets them, else
/// at their usual names below the home. A place that is no absolute path,
/// or whose name the file's quotes cannot hold as it is (a `"`, `\`, `$`,
/// a backquote, a control character, a name that is not text), is written
/// as the home's path; where the home's own name cannot be written either,
/// the key is left out. What a folder shows, and whether it is writable,
/// the sandbox decides; this file only names the places.
pub fn user_dirs_text(host: &HostInfo, own_text: &str) -> String {
    let home = &host.home;
    let mut out = String::from(
        "# Written by SAM for this app's sandbox: the user folders at their real places.\n",
    );
    for (var, key, usual) in USER_DIR_KEYS {
        let place = match key {
            Some(k) => host
                .xdg_dir(k)
                .map_or_else(|| home.clone(), Path::to_path_buf),
            None => sam_core::host::user_dir_entry(own_text, home, var)
                .unwrap_or_else(|| home.join(usual)),
        };
        let written = [place, home.clone()]
            .into_iter()
            .find_map(|p| quotable(&p).map(str::to_string));
        if let Some(p) = written {
            out.push_str(&format!("XDG_{var}_DIR=\"{p}\"\n"));
        }
    }
    out
}

/// `p` as the text of a value in quotes of `user-dirs.dirs`, where it is
/// an absolute path whose name needs no escape there: shells read the file
/// as theirs, and other programs read it without undoing escapes.
fn quotable(p: &Path) -> Option<&str> {
    let text = p.to_str()?;
    let odd = |c: char| matches!(c, '"' | '\\' | '$' | '`') || c.is_control();
    (p.is_absolute() && !text.chars().any(odd)).then_some(text)
}

/// Writes SAM's copy of `user-dirs.dirs` ([`user_dirs_text`]) into the
/// runtime folder of the start of `ctx` when it shows the whole home in
/// its reading kind; for every other start, nothing. The person's own file
/// is read as SAM reads it for the user folders it grants
/// ([`sam_core::host::own_user_dirs_text`]), with the variables read with
/// the computer's other facts, so every key of the copy comes from the
/// same file, read by the same rule.
pub(crate) fn write_user_dirs(ctx: &LaunchContext) -> std::io::Result<()> {
    if own_home_apart(&ctx.permissions).is_none() {
        return Ok(());
    }
    let own = sam_core::host::own_user_dirs_text(&ctx.host.home, &ctx.host.folder_vars);
    std::fs::write(
        ctx.runtime_dir.join(USER_DIRS_FILE),
        user_dirs_text(&ctx.host, &own),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bubblewrap;
    use sam_core::permissions::Access;
    use std::fs;

    /// A scratch folder outside `/tmp`, beside the test program: anything
    /// in `/tmp` counts as a place where programs outside the sandbox
    /// listen.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("reading-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = fs::canonicalize(t.path()).unwrap();
        assert!(!real.starts_with("/tmp"), "{}", real.display());
        (t, real)
    }

    /// A start with the whole home's reading kind in a home of the test's
    /// own below `root` (`root/home`, with Documents and the person's own
    /// `user-dirs.dirs`), the folder SAM keeps for the app made, and the
    /// files the launcher writes before the command is built written.
    fn reading_start(root: &Path) -> LaunchContext {
        let home = root.join("home");
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::write(
            home.join(".config/user-dirs.dirs"),
            "XDG_TEMPLATES_DIR=\"$HOME/Vorlagen\"\n",
        )
        .unwrap();
        let mut c = sam_core::sandbox::sample_context();
        c.host.home = home.clone();
        c.host.xdg_dirs = [("documents".to_string(), home.join("Documents"))]
            .into_iter()
            .collect();
        c.owd = home.clone();
        c.private_home = root.join("sam/homes/app");
        c.runtime_dir = root.join("run/app");
        fs::create_dir_all(&c.private_home).unwrap();
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = Access::Ro;
        crate::write_identity_files(&c).unwrap();
        c
    }

    fn text(p: &Path) -> String {
        p.to_str().unwrap().to_string()
    }

    /// Where the option `seq` stands in the command `a`, with its values.
    fn at(a: &[String], seq: &[&str]) -> usize {
        a.windows(seq.len())
            .position(|w| w.iter().zip(seq).all(|(x, y)| x == y))
            .unwrap_or_else(|| panic!("{seq:?} is not in {a:?}"))
    }

    /// The options of the command `a` that make something at or below
    /// `/run/sam/home` (a mount, a folder, a file, a link), each with its
    /// values.
    fn made_in_own_home(a: &[String]) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < a.len() && a[i] != "--" {
            let end = (i + 1 + sam_core::sandbox::bwrap_arity(&a[i])).min(a.len());
            let g = &a[i..end];
            let makes = !matches!(
                g[0].as_str(),
                "--setenv" | "--unsetenv" | "--chdir" | "--remount-ro" | "--perms"
            );
            if makes
                && g.last()
                    .is_some_and(|d| Path::new(d).starts_with(OWN_HOME_INSIDE))
            {
                out.push(g.to_vec());
            }
            i = end;
        }
        out
    }

    /// With the whole home's reading kind the app's own home, the folder
    /// SAM keeps for it, is bound writable at `/run/sam/home`, with the
    /// folders every home has made in it, and SAM's copy of
    /// `user-dirs.dirs` bound read-only below it, in that order; both are
    /// checked by SAM's helper there. `HOME` and the passwd entry name
    /// `/run/sam/home`, and the home itself is bound writable nowhere (spec
    /// HOME-E 3.1, test T1).
    #[test]
    fn the_reading_kind_binds_its_own_home_writable_at_run_sam_home() {
        let (_t, root) = scratch();
        let c = reading_start(&root);
        let cmd = Bubblewrap.build(&c).unwrap();
        let a = &cmd.args;
        let file = text(&c.runtime_dir.join(USER_DIRS_FILE));
        let own = at(a, &["--bind", &text(&c.private_home), "/run/sam/home"]);
        let config = at(a, &["--dir", "/run/sam/home/.config"]);
        for d in [".local/share", ".local/state", ".cache"] {
            assert!(at(a, &["--dir", &format!("/run/sam/home/{d}")]) > own);
        }
        let dirs = at(
            a,
            &["--ro-bind", &file, "/run/sam/home/.config/user-dirs.dirs"],
        );
        assert!(own < config && config < dirs, "{a:?}");
        at(a, &["--setenv", "HOME", "/run/sam/home"]);
        // The user's entry comes first, newline included, as in
        // `write_identity_files`' own test in lib.rs.
        assert_eq!(
            fs::read_to_string(c.runtime_dir.join("passwd"))
                .unwrap()
                .split_inclusive('\n')
                .next(),
            Some("sam-sample:x:65530:65531:sam-sample:/run/sam/home:/bin/sh\n")
        );
        let home = text(&c.host.home);
        assert!(
            !a.windows(3)
                .any(|w| matches!(w[0].as_str(), "--bind" | "--bind-try") && w[2] == home),
            "the home is bound writable: {a:?}"
        );
        let checked: Vec<&Path> = cmd.checked_places.iter().map(|p| p.at.as_path()).collect();
        for p in ["/run/sam/home", "/run/sam/home/.config/user-dirs.dirs"] {
            assert!(
                checked.contains(&Path::new(p)),
                "{p} unchecked: {checked:?}"
            );
        }
        // SAM's copy names the person's own Templates folder, and the
        // build lists it among the files it made.
        let written = fs::read_to_string(&file).unwrap();
        assert!(
            written.contains(&format!("XDG_TEMPLATES_DIR=\"{home}/Vorlagen\"\n")),
            "{written}"
        );
        assert!(cmd.generated_files.contains(&PathBuf::from(&file)));
    }

    /// With the whole home's reading kind and no home kept between starts,
    /// `/run/sam/home` is an empty folder of the sandbox's own, writable,
    /// with the folders every home has and SAM's copy of `user-dirs.dirs`;
    /// the folder SAM keeps for the app is bound nowhere (spec HOME-E,
    /// test T1b).
    #[test]
    fn without_a_home_kept_the_reading_kind_has_an_empty_own_home() {
        let (_t, root) = scratch();
        let mut c = reading_start(&root);
        c.permissions.advanced.persistent_home = false;
        let a = Bubblewrap.build(&c).unwrap().args;
        let empty = at(&a, &["--tmpfs", "/run/sam/home"]);
        assert!(at(&a, &["--dir", "/run/sam/home/.config"]) > empty);
        let own = text(&c.private_home);
        assert!(!a.contains(&own), "{a:?}");
        let made: Vec<String> = made_in_own_home(&a).iter().map(|g| g.join(" ")).collect();
        let file = text(&c.runtime_dir.join(USER_DIRS_FILE));
        // In the order of the mounts, the shallower places first.
        assert_eq!(
            made,
            vec![
                "--tmpfs /run/sam/home".to_string(),
                "--dir /run/sam/home/.config".to_string(),
                "--dir /run/sam/home/.cache".to_string(),
                "--dir /run/sam/home/.local/share".to_string(),
                "--dir /run/sam/home/.local/state".to_string(),
                format!("--ro-bind {file} /run/sam/home/.config/user-dirs.dirs"),
            ]
        );
    }

    /// No folder or file of the person's home is bound at or below
    /// `/run/sam/home`: no font folder, font setting or theme file, even
    /// with all of them in the home and host themes on, with the own home
    /// kept between starts or made new at each (the owner's choice B for
    /// HOME-E; spec test T2b, a guard, which holds before the reading kind
    /// too, when nothing is made there).
    #[test]
    fn nothing_of_the_persons_is_bound_into_the_reading_kinds_own_home() {
        let (_t, root) = scratch();
        let mut c = reading_start(&root);
        c.permissions.advanced.host_themes = true;
        let home = c.host.home.clone();
        for d in [
            ".fonts",
            ".local/share/fonts",
            ".config/fontconfig",
            ".config/gtk-3.0",
            ".icons",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            ".config/fontconfig/fonts.conf",
            ".config/gtk-3.0/settings.ini",
            ".gtkrc-2.0",
        ] {
            fs::write(home.join(f), "x").unwrap();
        }
        for kept in [true, false] {
            c.permissions.advanced.persistent_home = kept;
            let a = Bubblewrap.build(&c).unwrap().args;
            let from_the_home: Vec<Vec<String>> = made_in_own_home(&a)
                .into_iter()
                .filter(|g| g[1..].iter().any(|v| Path::new(v).starts_with(&home)))
                .collect();
            assert!(from_the_home.is_empty(), "kept {kept}: {from_the_home:?}");
        }
    }

    /// With the whole home's reading kind, the app starts in its own home
    /// where it cannot see the folder it was started from, since the home
    /// is read-only there; started from a folder it sees, it starts there
    /// (spec HOME-E 3.1, other cases).
    #[test]
    fn the_reading_kind_starts_in_its_own_home_where_it_cannot_see_the_start_folder() {
        let (_t, root) = scratch();
        let mut c = reading_start(&root);
        let a = Bubblewrap.build(&c).unwrap().args;
        at(&a, &["--chdir", &text(&c.host.home)]);
        c.owd = root.join("elsewhere");
        fs::create_dir_all(&c.owd).unwrap();
        let a = Bubblewrap.build(&c).unwrap().args;
        at(&a, &["--chdir", "/run/sam/home"]);
        at(&a, &["--setenv", "OWD", "/run/sam/home"]);
    }

    /// A bind of SAM's own into the reading kind's own home is checked by
    /// SAM's helper there: SAM's look at the places Bubblewrap makes in
    /// the folder it keeps for the app stops the start at a link, so the
    /// sandbox reaches such a place without one, as in the own home at the
    /// home itself.
    #[test]
    fn a_bind_of_sams_own_into_the_reading_kinds_own_home_is_checked() {
        let (_t, root) = scratch();
        let mut c = reading_start(&root);
        let diag = root.join("diag");
        fs::create_dir_all(&diag).unwrap();
        c.extra_binds = vec![(diag.clone(), PathBuf::from("/run/sam/home/diag"), true)];
        let cmd = Bubblewrap.build(&c).unwrap();
        let own = at(
            &cmd.args,
            &["--bind", &text(&c.private_home), "/run/sam/home"],
        );
        assert!(at(&cmd.args, &["--bind", &text(&diag), "/run/sam/home/diag"]) > own);
        assert!(
            cmd.checked_places
                .iter()
                .any(|p| p.at == Path::new("/run/sam/home/diag")),
            "{:?}",
            cmd.checked_places
        );
    }

    /// A computer whose home is `/home/ann`, Documents moved to
    /// `/data/Documents`, Desktop set to the home itself (so SAM found none)
    /// and the other user folders at their usual names.
    fn moved_documents() -> HostInfo {
        let mut h = sam_core::sandbox::sample_context().host;
        h.home = PathBuf::from("/home/ann");
        h.xdg_dirs = [
            ("documents", "/data/Documents"),
            ("downloads", "/home/ann/Downloads"),
            ("music", "/home/ann/Music"),
            ("pictures", "/home/ann/Pictures"),
            ("videos", "/home/ann/Videos"),
        ]
        .iter()
        .map(|(k, p)| (k.to_string(), PathBuf::from(p)))
        .collect();
        h
    }

    /// SAM's copy of `user-dirs.dirs` for the whole home's reading kind
    /// holds every key of the format, in its order, each an absolute path
    /// to the folder's real place: a moved Documents where it is, Desktop
    /// set to the home as the home's path, Templates and Public where the
    /// person's file sets them or at their usual names, never `$HOME`,
    /// which names the app's own home inside the sandbox (spec HOME-E,
    /// test T3).
    #[test]
    fn the_copy_of_user_dirs_names_every_user_folder_at_its_real_place() {
        let h = moved_documents();
        let own = "XDG_DESKTOP_DIR=\"$HOME\"\nXDG_TEMPLATES_DIR=\"$HOME/Vorlagen\"\nXDG_DOCUMENTS_DIR=\"/data/Documents\"\n";
        assert_eq!(
            user_dirs_text(&h, own),
            "# Written by SAM for this app's sandbox: the user folders at their real places.\n\
             XDG_DESKTOP_DIR=\"/home/ann\"\n\
             XDG_DOWNLOAD_DIR=\"/home/ann/Downloads\"\n\
             XDG_TEMPLATES_DIR=\"/home/ann/Vorlagen\"\n\
             XDG_PUBLICSHARE_DIR=\"/home/ann/Public\"\n\
             XDG_DOCUMENTS_DIR=\"/data/Documents\"\n\
             XDG_MUSIC_DIR=\"/home/ann/Music\"\n\
             XDG_PICTURES_DIR=\"/home/ann/Pictures\"\n\
             XDG_VIDEOS_DIR=\"/home/ann/Videos\"\n"
        );
        // Without a file of the person's: Templates and Public at their
        // usual names.
        let text = user_dirs_text(&h, "");
        assert!(text.contains("XDG_TEMPLATES_DIR=\"/home/ann/Templates\"\n"));
        assert!(text.contains("XDG_PUBLICSHARE_DIR=\"/home/ann/Public\"\n"));
        assert!(!text.contains("$HOME"), "{text}");
    }

    /// A place the file's quotes cannot hold as it is, or one that is no
    /// absolute path, is written as the home's path: a shell that reads
    /// the file never runs a part of a folder's name, and no program reads
    /// a place relative to where it runs. Where the home's own name cannot
    /// be written either, the key is left out.
    #[test]
    fn a_place_the_copy_cannot_write_as_it_is_is_named_as_the_home() {
        let mut h = moved_documents();
        for odd in [
            "/data/a\"b",
            "/data/a$(touch x)",
            "/data/a`id`",
            "/data/a\\b",
            "/data/a\nb",
            "Documents",
        ] {
            h.xdg_dirs.insert("documents".into(), PathBuf::from(odd));
            let text = user_dirs_text(&h, "");
            assert!(
                text.contains("XDG_DOCUMENTS_DIR=\"/home/ann\"\n"),
                "{odd:?}: {text}"
            );
            assert_eq!(text.lines().count(), 9, "{odd:?}: one line a key: {text}");
        }
        h.home = PathBuf::from("/home/a\"nn");
        h.xdg_dirs
            .insert("documents".into(), PathBuf::from("/data/x\"y"));
        let text = user_dirs_text(&h, "");
        assert!(!text.contains("XDG_DOCUMENTS_DIR"), "{text}");
        assert!(
            text.contains("XDG_MUSIC_DIR=\"/home/ann/Music\"\n"),
            "{text}"
        );
    }

    /// Only the whole home's reading kind has a home of its own apart from
    /// the home, at `/run/sam/home`, where `HOME` leads; without the whole
    /// home and with the whole home writable, `HOME` stays the home's own
    /// place.
    #[test]
    fn only_the_reading_kind_has_its_own_home_apart() {
        let h = moved_documents();
        let mut p = PermissionSet::strict_gui();
        assert_eq!(own_home_apart(&p), None);
        assert_eq!(home_inside(&p, &h), h.home);
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        assert_eq!(own_home_apart(&p), None);
        assert_eq!(home_inside(&p, &h), h.home);
        p.filesystem.home_access = Access::Ro;
        assert_eq!(own_home_apart(&p), Some(PathBuf::from("/run/sam/home")));
        assert_eq!(home_inside(&p, &h), PathBuf::from("/run/sam/home"));
        assert_eq!(
            user_dirs_inside(Path::new(OWN_HOME_INSIDE)),
            PathBuf::from("/run/sam/home/.config/user-dirs.dirs")
        );
    }
}
