//! Places in the home folder that SAM treats specially, shared by the
//! sandbox (which hides or locks them) and the risk words (which call a
//! grant of them dangerous), so both always mean the same places.

use std::path::{Component, Path, PathBuf};

use crate::host::HostInfo;
use crate::permissions::{Access, PermissionSet, XDG_DIR_KEYS};

/// Sensitive dotfiles hidden when full home access is granted with
/// `hidden_files = false`.
pub const SENSITIVE_DOTFILES: &[&str] = &[
    ".password-store",
    ".local/share/keyrings",
    ".pki",
    ".aws",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".azure",
    ".netrc",
    ".git-credentials",
    // git-credential-store's other default file, passwords in plain text
    // (`$XDG_CONFIG_HOME/git/credentials`, found there too by
    // [`sensitive_places`]). `~/.config/git` is a start place kept only
    // read-only, so the app could still read it.
    ".config/git/credentials",
    ".config/keepassxc",
    ".mozilla",
    ".config/chromium",
    ".config/google-chrome",
    ".config/BraveSoftware",
    ".thunderbird",
    ".local/share/kwalletd",
    // More browsers, password managers, developer and cloud logins, and the
    // data of apps installed as Flatpak or Snap (their browser profiles and
    // logins), hidden as well (audit 2026-11-18: the list had 17 places).
    ".config/google-chrome-beta",
    ".config/google-chrome-unstable",
    ".config/vivaldi",
    ".config/microsoft-edge",
    ".config/opera",
    ".librewolf",
    ".waterfox",
    ".floorp",
    ".zen",
    ".config/epiphany",
    ".local/share/epiphany",
    ".config/falkon",
    ".var/app",
    "snap",
    ".config/Bitwarden",
    ".config/1Password",
    ".config/op",
    ".config/rbw",
    ".local/share/keepassxc",
    ".authinfo",
    ".authinfo.gpg",
    ".config/gh",
    ".config/hub",
    ".config/glab-cli",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".config/rclone",
    ".s3cfg",
    ".boto",
    ".config/doctl",
    ".terraform.d/credentials.tfrc.json",
    ".vault-token",
    ".config/hcloud",
    ".oci",
    // Key agents' sockets in the home: a read-only home still lets the
    // app connect to them and use your unlocked keys (owner decision 11 of
    // 2026-11-23). OpenSSH's `~/.ssh/agent` is hidden with `~/.ssh`.
    ".1password",
    ".bitwarden-ssh-agent.sock",
];

/// Paths kept read-only even with full home read/write: common
/// persistence vectors, and SAM's own folders by name (`.config/sam`,
/// `.local/share/sam`), which the sandbox hides instead unless hiding them
/// would cover too much ([`sams_folder_by_name`]).
pub const PROTECTED_RO: &[&str] = &[
    ".config/sam",
    ".local/share/sam",
    ".local/share/applications",
    ".config/autostart",
    ".config/systemd",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".config/fish",
    ".config/environment.d",
    ".config/plasma-workspace",
    ".xinitrc",
    ".xprofile",
    // Programs on $PATH, D-Bus services the session bus starts outside the
    // sandbox, default apps for files and links, desktop scripting and
    // service menus, and configs that can run commands (git hooks, editors).
    ".local/bin",
    "bin",
    ".local/share/dbus-1",
    ".config/mimeapps.list",
    // Where Documents, Downloads and the other user folders are: changed, it
    // would point other apps' folder grants at any folder.
    ".config/user-dirs.dirs",
    ".local/share/kwin",
    ".local/share/plasma",
    ".local/share/kservices5",
    ".local/share/kio/servicemenus",
    ".local/share/nautilus/scripts",
    ".gitconfig",
    ".config/git",
    ".vimrc",
    ".config/nvim",
    ".pam_environment",
    // More files that run commands at login, logout, in a shell, an X
    // session, an editor, a terminal multiplexer or a version control tool.
    ".bash_login",
    ".bash_logout",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".xsessionrc",
    ".xsession",
    ".gvimrc",
    ".exrc",
    ".tmux.conf",
    ".config/tmux",
    ".screenrc",
    ".hgrc",
    // Services, sound-server and compositor settings that start programs
    // (audit S-F6): `systemd --user` units under ~/.local/share, PipeWire's
    // `context.exec`, shell additions, and the start files of Wayland and X
    // compositors and window managers.
    ".local/share/systemd",
    ".config/pipewire",
    ".config/wireplumber",
    ".bash_aliases",
    ".bash_completion",
    ".config/autostart-scripts",
    ".config/sway",
    ".config/hypr",
    ".config/i3",
    ".config/niri",
    ".config/labwc",
    ".config/river",
    ".config/wayfire.ini",
    ".config/openbox",
];

/// The protected places that follow `XDG_CONFIG_HOME` also where it names
/// the home itself, to the top of the home: the file SAM reads the user
/// folders from (`~/user-dirs.dirs` then, [`crate::host::own_user_dirs_file`]).
/// Unlocked there, an app with the whole home writable rewrote it, and at
/// its next start SAM showed other folders as its Documents or Downloads.
/// The start places do not follow there ([`sensitive_places`] says why).
const PROTECTED_AT_HOME_TOO: &[&str] = &[".config/user-dirs.dirs"];

/// The protected places relative to the home: `PROTECTED_RO`, and the same
/// places under `XDG_CONFIG_HOME` and `XDG_DATA_HOME` when those point to
/// other folders inside the home (desktops and programs follow them, so
/// `~/cfg/autostart` starts programs as `~/.config/autostart` does; audit
/// S-F6), and `~/user-dirs.dirs` when `XDG_CONFIG_HOME` names the home
/// itself ([`PROTECTED_AT_HOME_TOO`]). Shared by the sandbox, which locks
/// them, the warnings, which say when a grant inside one is shown
/// read-only, and the files opened for a start, which never share them
/// ([`RefusedForOpened`]).
pub fn protected_places(home: &Path) -> Vec<String> {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    protected_places_with(home, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`protected_places`] with the two variables given.
pub fn protected_places_with(
    home: &Path,
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> Vec<String> {
    places_following(PROTECTED_RO, home, config, data, PROTECTED_AT_HOME_TOO)
}

/// The credential stores relative to the home: `SENSITIVE_DOTFILES`, and
/// the same places under `XDG_CONFIG_HOME` and `XDG_DATA_HOME` when those
/// point to other folders inside the home, as [`protected_places`] finds
/// them. Programs keep their secrets where those variables say: with
/// `XDG_CONFIG_HOME=~/cfg`, git-credential-store keeps its passwords in
/// `~/cfg/git/credentials`, and only the fixed `~/.config/git/credentials`
/// was hidden, so an app with the whole home could read them (`~/cfg/git`
/// is only locked read-only). Unlike the start places, the stores also
/// follow a variable that names the home itself: with
/// `XDG_CONFIG_HOME=$HOME`, Git keeps its passwords in `~/git/credentials`
/// and the GitHub tool its token in `~/gh`, which an app with the whole
/// home read while only the usual places were hidden. Hiding more is the
/// safe side; locking the start places at the top of the home too would
/// lock folders such as `~/autostart` that the person may use otherwise,
/// so of the protected places only the file SAM reads the user folders
/// from follows there ([`PROTECTED_AT_HOME_TOO`]).
/// Shared by the sandbox, which hides them, and the files opened for a
/// start, which never share them ([`RefusedForOpened`]).
pub fn sensitive_places(home: &Path) -> Vec<String> {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    sensitive_places_with(home, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`sensitive_places`] with the two variables given.
pub fn sensitive_places_with(
    home: &Path,
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> Vec<String> {
    places_following(SENSITIVE_DOTFILES, home, config, data, SENSITIVE_DOTFILES)
}

/// `list`, and each of its places under `.config/` or `.local/share/`
/// again under `config` and `data` where those are other folders inside
/// the home, and those of them in `at_home` also where they are the home
/// itself (the places then sit at the top of the home: `git/credentials`).
fn places_following(
    list: &[&str],
    home: &Path,
    config: Option<PathBuf>,
    data: Option<PathBuf>,
    at_home: &[&str],
) -> Vec<String> {
    let mut out: Vec<String> = list.iter().map(|p| p.to_string()).collect();
    // Compared as written and by where they lead: the variable may name
    // the home's real place (`/home/u` a link to `/data/u`), and a link on
    // the way (`~/cfg` to `~/dotfiles/cfg`) must stay watched as well as
    // the folder it leads to, since the desktop follows the name (review
    // B2 R53). A name that is not text or holds `..` stops the start (the
    // sandbox's `odd_config_folder`).
    let homes = [home.to_path_buf(), resolve(home)];
    for (dir, default) in [(config, ".config/"), (data, ".local/share/")] {
        let Some(dir) = dir else {
            continue;
        };
        let mut rels: Vec<String> = Vec::new();
        for d in [dir.clone(), resolve(&dir)] {
            for h in &homes {
                let Some(r) = d
                    .strip_prefix(h)
                    .ok()
                    .filter(|r| r.components().all(|c| matches!(c, Component::Normal(_))))
                    .and_then(Path::to_str)
                else {
                    continue;
                };
                let r = r.trim_end_matches('/').to_string();
                if format!("{r}/") != default && !rels.contains(&r) {
                    rels.push(r);
                }
            }
        }
        for rel in rels {
            for p in list {
                if rel.is_empty() && !at_home.contains(p) {
                    continue;
                }
                if let Some(rest) = p.strip_prefix(default) {
                    let alt = if rel.is_empty() {
                        rest.to_string()
                    } else {
                        format!("{rel}/{rest}")
                    };
                    if !out.contains(&alt) {
                        out.push(alt);
                    }
                }
            }
        }
    }
    out
}

thread_local! {
    /// How many times this thread asked the kernel where a path really is.
    static RESOLVED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many times this thread asked the kernel where a path really is
/// ([`resolve`], one call per try): SAM's tests count it to keep the work
/// of the sandbox check growing with the entries of the home, not faster.
pub fn resolves_so_far() -> u64 {
    RESOLVED.with(|c| c.get())
}

/// `p` with links resolved as far as it exists (the rest appended).
pub fn resolve(p: &Path) -> PathBuf {
    RESOLVED.with(|c| c.set(c.get() + 1));
    if let Ok(r) = std::fs::canonicalize(p) {
        return r;
    }
    resolve_missing(p)
}

/// [`resolve`] for a `p` that `canonicalize` did not find: its folder
/// resolved, its name appended.
fn resolve_missing(p: &Path) -> PathBuf {
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(name)) if parent != p => resolve(parent).join(name),
        _ => p.to_path_buf(),
    }
}

/// Where a path really is, found by one call ([`real_place`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealPlace {
    /// The place a start binds for it: [`resolve`]'s answer, links
    /// resolved as far as the path exists.
    pub resolved: PathBuf,
    /// `canonicalize` found the place in this same call, so `resolved` is
    /// the real place itself; otherwise `resolved` is the path's own place
    /// (a link whose target is missing, a folder not made yet).
    pub found: bool,
}

/// Where the path `p` really is, in one call: the place a start binds and
/// whether `canonicalize` found it, from the same look, so no second look
/// can see another place (decision 7 of 2026-11-23; independent review of
/// spec A0, M1 and M5). [`resolve`] alone cannot tell a found place from a
/// path whose target is missing. A start compares `resolved` alone, and
/// only where it was found; where a folder leads when it is granted is
/// [`leads_to`], read only then.
pub fn real_place(p: &Path) -> RealPlace {
    match std::fs::canonicalize(p) {
        Ok(r) => RealPlace {
            resolved: r,
            found: true,
        },
        Err(_) => RealPlace {
            resolved: resolve_missing(p),
            found: false,
        },
    }
}

/// Where the path `p` leads now, as SAM remembers an extra folder when it
/// is granted (decision 7 of 2026-11-23): its real place, or, where that
/// is not there, where Linux would end up, every link followed also to a
/// target that does not exist yet ([`follow`]): an extra folder granted
/// while its drive is unplugged still remembers `/data/music`.
pub fn leads_to(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| follow(p).leads)
}

/// The extra folder `text` as SAM stores it when it enters the settings
/// (decision 7 of 2026-11-23): without `.` parts and doubled or trailing
/// `/`, each `..` taken back the way Linux reads it (the path up to the
/// last `..` followed, [`follow`], the rest appended: after a link, `..`
/// goes back from where the link leads), and written with `~` where it lies
/// in the home `home` or in the home's real place. A path written relative
/// (no leading `/`, `~` or `$HOME`) comes back as it is: SAM refuses it as
/// a new grant (`relative-grant-refused`). So does one whose way leads to a
/// name that is not text. Cleaning a cleaned text changes nothing.
pub fn clean_folder_text(text: &str, home: &Path) -> String {
    let full = if text == "~" || text == "$HOME" {
        home.to_path_buf()
    } else if let Some(rest) = text
        .strip_prefix("~/")
        .or_else(|| text.strip_prefix("$HOME/"))
    {
        home.join(rest)
    } else if text.starts_with('/') {
        PathBuf::from(text)
    } else {
        return text.to_string();
    };
    let parts: Vec<&std::ffi::OsStr> = full
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            Component::ParentDir => Some(std::ffi::OsStr::new("..")),
            _ => None,
        })
        .collect();
    let place = match parts.iter().rposition(|n| *n == "..") {
        None => parts.iter().fold(PathBuf::from("/"), |p, n| p.join(n)),
        Some(last) => {
            let up_to: PathBuf = parts[..=last]
                .iter()
                .fold(PathBuf::from("/"), |p, n| p.join(n));
            parts[last + 1..]
                .iter()
                .fold(follow(&up_to).leads, |p, n| p.join(n))
        }
    };
    let Some(place_text) = place.to_str() else {
        return text.to_string();
    };
    if home != Path::new("/") {
        for h in [home.to_path_buf(), resolve(home)] {
            match place.strip_prefix(&h).ok().and_then(Path::to_str) {
                Some("") => return "~".to_string(),
                Some(rest) => return format!("~/{rest}"),
                None => {}
            }
        }
    }
    place_text.to_string()
}

/// Cleans each extra folder text of `after` that is new to its list, not
/// in the same list of `before` ([`clean_folder_text`], home `home`), where
/// a folder text enters SAM: before the question, the refusals and every
/// record that names it. A text the list held already keeps its text, also
/// one an undo or a put-back brings back: SAM never changes settings
/// silently. A cleaned text the list already holds is dropped.
pub fn clean_new_folders(before: &PermissionSet, after: &mut PermissionSet, home: &Path) {
    let lists = [
        (
            &before.filesystem.custom_read,
            &mut after.filesystem.custom_read,
        ),
        (
            &before.filesystem.custom_write,
            &mut after.filesystem.custom_write,
        ),
    ];
    for (was, list) in lists {
        let kept: Vec<String> = list.iter().filter(|c| was.contains(c)).cloned().collect();
        let mut out: Vec<String> = Vec::with_capacity(list.len());
        for c in list.drain(..) {
            if was.contains(&c) {
                out.push(c);
                continue;
            }
            let cleaned = clean_folder_text(&c, home);
            if !kept.contains(&cleaned) && !out.contains(&cleaned) {
                out.push(cleaned);
            }
        }
        *list = out;
    }
}

/// Remembers, in `places`, where each extra folder of `after` that is new
/// in this change leads now: a text in neither list of `before` (`None`:
/// a new app, where every text is new) that has no entry yet (decision 7
/// of 2026-11-23, "SAM remembers where a granted link pointed when you
/// confirmed it"). Its real place, links followed ([`leads_to`]), also
/// for a target that is missing now. A folder listed before without an
/// entry (a record from before decision 7) is never remembered by an
/// unrelated change: it is compared with where it is written until a
/// confirmation stores its place. No entry is ever dropped. A text written
/// relative is refused as a new grant and gets none; neither does a place
/// whose name is not text, which then counts as moved at every start.
pub fn remember_new_folders(
    before: Option<&PermissionSet>,
    after: &PermissionSet,
    places: &mut std::collections::BTreeMap<String, String>,
) {
    let listed = |c: &String| {
        before.is_some_and(|b| {
            b.filesystem.custom_read.contains(c) || b.filesystem.custom_write.contains(c)
        })
    };
    let f = &after.filesystem;
    for c in f.custom_read.iter().chain(&f.custom_write) {
        if listed(c) || places.contains_key(c) {
            continue;
        }
        let named = crate::util::expand_home(c);
        if !named.is_absolute() {
            continue;
        }
        if let Some(leads) = leads_to(&named).to_str() {
            places.insert(c.clone(), leads.to_string());
        }
    }
}

/// Whether the extra folder written `written` (`named`: `~` expanded)
/// moved, as a start's plan decides it once (decision 7 of 2026-11-23):
/// `place` is the one look that gave the place the start binds, compared
/// with where the person granted it (`remembered`) or, where SAM has not
/// remembered that, with where it is written (a relative text: in the
/// start's own folder), in the home's real place where it lies in the home
/// `home`. Never a second look at the link: a
/// link changed after that look stops the start when the place is bound,
/// as the bind opens it without following links. A place that look did
/// not find is not compared at this start (owner decision B of
/// 2026-12-09): the start binds nothing there, and the first start that
/// finds it compares it. `write`: the folder is granted writable.
pub fn moved_folder(
    written: &str,
    named: &Path,
    write: bool,
    place: &RealPlace,
    remembered: Option<&str>,
    home: &Path,
) -> Option<crate::model::MovedFolder> {
    if !place.found {
        return None;
    }
    let now = place.resolved.as_path();
    let same = match remembered {
        Some(was) => Path::new(was) == now,
        None => {
            // A text written relative (refused as a new grant since owner
            // decision 10 of 2026-11-23, so only in an older record) names
            // the place in the start's own folder, as the start binds it.
            let named = if named.is_relative() {
                match std::env::current_dir() {
                    Ok(here) => here.join(named),
                    Err(_) => named.to_path_buf(),
                }
            } else {
                named.to_path_buf()
            };
            let expected = match named.strip_prefix(home) {
                Ok(rest) => resolve(home).join(rest),
                Err(_) => named,
            };
            expected == now
        }
    };
    (!same && std::env::consts::OS != "linux").then(|| crate::model::MovedFolder {
        folder: written.to_string(),
        write,
        was: remembered.map(str::to_string),
        now: now.to_str().map(str::to_string),
    })
}

/// A place a moved extra folder names ([`crate::model::MovedFolder`]),
/// as SAM shows it: from the home as `~`, and as text only, since another
/// program chose a link's target.
fn shown_place(p: &str) -> String {
    crate::util::display_safe(&crate::util::tildify(Path::new(p)), 200)
}

/// What SAM says when it did not start the app `app` (its id `id`)
/// because extra folders lead somewhere else than where they led when the
/// person granted them (`moved`, at least one): the first by name, both
/// places, and what helps; how many more there are (decision 7 of
/// 2026-11-23).
pub fn moved_folders_message(app: &str, id: &str, moved: &[crate::model::MovedFolder]) -> String {
    use crate::i18n::trf;
    let app = crate::util::display_safe(app, 80);
    let Some(m) = moved.first() else {
        return String::new();
    };
    let folder = shown_place(&m.folder);
    let mut text = match (&m.was, &m.now) {
        (_, None) => trf(
            "SAM did not start {app}: the extra folder {folder} now leads to a place whose name is not text, so SAM cannot remember it. Rename that place, or put the link back.",
            &[("app", &app), ("folder", &folder)],
        ),
        (Some(was), Some(now)) => trf(
            "SAM did not start {app}: the extra folder {folder} led to {was} when you granted it and now leads to {now}. If you changed it yourself, open the app in SAM and confirm the new place, or look with sam-jail info {id} and confirm with sam-jail review {id}. If you did not, put the link back.",
            &[
                ("app", &app),
                ("folder", &folder),
                ("was", &shown_place(was)),
                ("now", &shown_place(now)),
                ("id", &id),
            ],
        ),
        (None, Some(now)) => trf(
            "SAM did not start {app}: SAM has not yet remembered where the extra folder {folder} leads, and it now leads to {now}. If you changed it yourself, open the app in SAM and confirm the new place, or look with sam-jail info {id} and confirm with sam-jail review {id}. If you did not, put the link back.",
            &[
                ("app", &app),
                ("folder", &folder),
                ("now", &shown_place(now)),
                ("id", &id),
            ],
        ),
    };
    if moved.len() > 1 {
        text.push(' ');
        text.push_str(&crate::i18n::trn(
            "{n} more extra folder leads somewhere else too; sam-jail info {id} lists it.",
            "{n} more extra folders lead somewhere else too; sam-jail info {id} lists them.",
            (moved.len() - 1) as u64,
            &[("id", &id)],
        ));
    }
    text
}

/// The line the app's page and `sam-jail info` show for the moved extra
/// folder `m`, from the record of the stopped try, never from a new look:
/// both places and the risk words of the new place, rated by its own path
/// in the home `home` ([`crate::risk::grant_risk_in`]), as the rating of
/// the folder as written does not follow links (decision 7 of 2026-11-23).
pub fn moved_folder_line(m: &crate::model::MovedFolder, home: &Path) -> String {
    use crate::i18n::trf;
    let folder = shown_place(&m.folder);
    let Some(now) = &m.now else {
        return trf(
            "{folder} now leads to a place whose name is not text; SAM cannot remember it.",
            &[("folder", &folder)],
        );
    };
    let risk = crate::risk::grant_risk_in(now, m.write, home).words();
    match &m.was {
        Some(was) => trf(
            "{folder} led to {was} when you granted it and now leads to {now} ({risk}).",
            &[
                ("folder", &folder),
                ("was", &shown_place(was)),
                ("now", &shown_place(now)),
                ("risk", &risk),
            ],
        ),
        None => trf(
            "SAM has not yet remembered where {folder} leads; it now leads to {now} ({risk}).",
            &[
                ("folder", &folder),
                ("now", &shown_place(now)),
                ("risk", &risk),
            ],
        ),
    }
}

/// `p` without `.`, and with each `..` taking back the folder before it,
/// as written (never above `/`).
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The start place an extra writable folder lies in, found by
/// [`start_place_of_write_grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPlaceGrant {
    /// The protected place, relative to the home (`.config/fish`).
    pub place: String,
    /// The folder lies inside the place; `false`: it is the place itself
    /// (as named or where the place really is).
    pub inside: bool,
    /// The place really is the home or a folder above it, links resolved
    /// (`~/.config/sam` planted as a link to the home): every folder there
    /// counts as part of it, and SAM's words say where the place leads.
    /// Called "inside ~/.config/sam", a grant of `~/work` puzzled the
    /// person (independent review of decision 9).
    pub home_or_above: bool,
}

/// Whether a place under `home` that really is at `real` (links resolved)
/// is the home or a folder above it, compared with the home as named and
/// where it really is (`real_home`). Such a place holds everything in the
/// home: SAM never hides it as one of its own folders by name
/// ([`sams_folder_by_name`]), and its words say where it leads
/// ([`StartPlaceGrant::home_or_above`]).
fn is_home_or_above(home: &Path, real_home: &Path, real: &Path) -> bool {
    real_home.starts_with(real) || home.starts_with(real)
}

/// Whether the extra writable folder `grant` (with `~` already expanded)
/// is a protected start place, lies inside one, or is where one really
/// is: then the sandbox shows it read-only, with or without the whole
/// home (owner decision 9 of 2026-11-23). Without the whole home the
/// place itself was not shown, so nothing locked it, and a writable
/// `~/.config/fish/conf.d` let an app plant `conf.d/evil.fish`, run at the
/// next shell outside the sandbox.
///
/// Compared as named and as reached: the grant as written, with `..` taken
/// back and with links resolved; each place under the home as named, under
/// the home's real place, and where it really leads (`~/.config/fish` a
/// link to `~/dotfiles/fish` makes `~/dotfiles/fish/conf.d` count), also
/// under `XDG_CONFIG_HOME` and `XDG_DATA_HOME` ([`protected_places`]).
pub fn start_place_of_write_grant(grant: &Path, home: &Path) -> Option<StartPlaceGrant> {
    start_place_of_bound_write_grant(grant, &resolve(grant), home)
}

/// [`start_place_of_write_grant`] for a grant whose links the caller has
/// resolved once (`bound`, the place it binds): the sandbox decides on
/// exactly the path it mounts, never on a second look an app running
/// alongside could change in between (independent review of decision 9).
pub fn start_place_of_bound_write_grant(
    written: &Path,
    bound: &Path,
    home: &Path,
) -> Option<StartPlaceGrant> {
    start_place_of_write_grant_in(written, bound, home, &protected_places(home))
}

/// [`start_place_of_bound_write_grant`] for the protected places `places`.
pub fn start_place_of_write_grant_in(
    written: &Path,
    bound: &Path,
    home: &Path,
    places: &[String],
) -> Option<StartPlaceGrant> {
    let mut grants = vec![written.to_path_buf(), lexical(written), bound.to_path_buf()];
    grants.dedup();
    let real_home = resolve(home);
    let mut found: Option<StartPlaceGrant> = None;
    for rel in places {
        let at = home.join(rel);
        let real = resolve(&at);
        let home_or_above = is_home_or_above(home, &real_home, &real);
        let spots = [real, real_home.join(rel), at];
        for g in &grants {
            for s in &spots {
                if !g.starts_with(s) {
                    continue;
                }
                let inside = g != s;
                // The place itself wins over a place it lies in: the
                // note then names the grant as what it is.
                if found.as_ref().is_none_or(|f| f.inside && !inside) {
                    found = Some(StartPlaceGrant {
                        place: rel.clone(),
                        inside,
                        home_or_above,
                    });
                }
            }
        }
    }
    found
}

/// What SAM says about an extra writable folder (`shown`, as the person
/// wrote it) that it shows read-only for lying in a start place, or being
/// one: the launch note and the warning on the app page and in `sam-jail
/// info`. Also for a place named like SAM's folders that SAM keeps
/// read-only instead of hiding it ([`sams_folder_by_name`]), so the words
/// never say a folder is not shown that the app sees. Where the place
/// really is the home or a folder above it, the words say where it leads,
/// since everything there counts as part of it (independent review of
/// decision 9).
pub fn start_place_note(shown: &str, found: &StartPlaceGrant) -> String {
    if found.home_or_above {
        crate::i18n::trf(
            "SAM shows {path} read-only to this app because {place}, a folder SAM protects, is not a real folder but a shortcut to your home folder or a folder above it. Another app may have made this shortcut. If you did not make it yourself, delete the shortcut {place}; your files stay where they are. In a file manager, Ctrl+H shows hidden folders, whose names begin with a dot.",
            &[("path", &shown), ("place", &format!("~/{}", found.place))],
        )
    } else if found.inside {
        crate::i18n::trf(
            "{path} is inside {place}, which SAM protects because changing it can make your computer run programs or change what SAM does; SAM shows it read-only.",
            &[("path", &shown), ("place", &format!("~/{}", found.place))],
        )
    } else {
        crate::i18n::trf(
            "{path} is a place SAM protects because changing it can make your computer run programs or change what SAM does; SAM shows it read-only.",
            &[("path", &shown)],
        )
    }
}

/// Whether the protected place `place` (relative to the home, as
/// [`protected_places`] names it) is named like SAM's own folders:
/// `.config/sam`, `.local/share/sam`, and the same under `XDG_CONFIG_HOME`
/// or `XDG_DATA_HOME` (`cfg/sam`). Whether a start hides such a place as
/// SAM's is [`sams_folder_by_name`].
pub fn is_sams_name(place: &str) -> bool {
    Path::new(place).file_name() == Some("sam".as_ref())
}

/// The places SAM never shares as a file or folder named on the command
/// line or opened with the app (docs/security.md, *Files named on the
/// command line*): one list, asked once per path on its one walk
/// ([`follow`]); the sandbox then binds the path it judged
/// ([`RefusedForOpened::refuses`]). Bubblewrap follows that path again
/// when it mounts it; a second program that swaps a part of the way for a
/// link in between ends the start before the app runs, as SAM's helper
/// checks each such place first (docs/security.md).
///
/// The places are named, never resolved: the key folders, start places
/// and credential stores ([`PROTECTED_RO`], [`SENSITIVE_DOTFILES`], also
/// where `XDG_CONFIG_HOME` and `XDG_DATA_HOME` put them inside the home,
/// [`protected_places_with`], [`sensitive_places_with`]) and the folders
/// `~/.config` and `~/.local`, under the home as named and where it really
/// is; the same start places and stores under the folder each variable
/// names when it is absolute, also outside the home, and at the top of the
/// home when it names the home itself; and those folders as a whole,
/// unless one is the home or a folder above it. A variable folder is taken
/// as written and in the folder that really holds it, not where a link at
/// its own name leads. Besides, where each key folder, start place and
/// credential store really leads (`~/.bashrc` a link to
/// `~/dotfiles/bashrc`); one that leads to the home or a folder above it
/// refuses all of it (`~/.config/fish` or `~/.oci` a link to the home
/// refuses every file in the home).
#[derive(Debug, Clone)]
pub struct RefusedForOpened {
    home: PathBuf,
    /// The home where it really is ([`follow`]).
    real_home: PathBuf,
    /// The links on the way to the home: a home kept behind a link in a
    /// system folder (`/home` a link to `/var/home`) passes them on every
    /// path, so they never refuse a path for a system folder.
    home_way: Vec<PathBuf>,
    /// Every named place, sorted, with no duplicates.
    named: Vec<PathBuf>,
    /// Where each named key folder, start place and credential store
    /// really leads, sorted; one made a link to the home refuses all of
    /// it.
    led_to: Vec<PathBuf>,
    /// `/`; a test judges the system folders below a scratch folder.
    root: PathBuf,
}

/// The places SAM refuses for files opened in a start with the home
/// `home`, with `XDG_CONFIG_HOME` and `XDG_DATA_HOME` of SAM's own
/// environment ([`RefusedForOpened`]).
pub fn refused_for_opened(home: &Path) -> RefusedForOpened {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    refused_for_opened_with(home, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`refused_for_opened`] with the two variables given.
pub fn refused_for_opened_with(
    home: &Path,
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> RefusedForOpened {
    let home_way = follow(home);
    let real_home = home_way.leads;
    let mut homes = vec![home.to_path_buf(), real_home.clone()];
    homes.dedup();
    // The places relative to the home, as the sandbox locks and hides
    // them (a variable folder inside the home included), and the folders
    // refused as a whole there (the `~/` entries of the risk list): the
    // key folders and start places (`keys`) and the credential stores
    // (`stores`).
    let keys_in_home: Vec<String> = protected_places_with(home, config.clone(), data.clone())
        .into_iter()
        .chain([".ssh".to_string(), ".gnupg".to_string()])
        .collect();
    let stores_in_home = sensitive_places_with(home, config.clone(), data.clone());
    let whole_in_home: Vec<&str> = crate::risk::SENSITIVE_PATHS
        .iter()
        .filter_map(|s| s.strip_prefix("~/"))
        .collect();
    let mut keys: Vec<PathBuf> = Vec::new();
    let mut stores: Vec<PathBuf> = Vec::new();
    let mut named: Vec<PathBuf> = Vec::new();
    for h in &homes {
        keys.extend(keys_in_home.iter().map(|rel| h.join(rel)));
        stores.extend(stores_in_home.iter().map(|rel| h.join(rel)));
        named.extend(whole_in_home.iter().map(|rel| h.join(rel)));
    }
    for (dir, default) in [(config, ".config/"), (data, ".local/share/")] {
        for base in variable_folder(dir) {
            keys.extend(moved_places(&base, default, PROTECTED_RO));
            stores.extend(moved_places(&base, default, SENSITIVE_DOTFILES));
            if !is_home_or_above(home, &real_home, &base) {
                named.push(base);
            }
        }
    }
    // Where each place really leads. One that leads to the home or a
    // folder above it refuses all of it, as SAM always did: with
    // `~/.config/fish` a link to the home, fish reads `~/config.fish` and
    // `~/conf.d/*.fish` outside the sandbox, so a writable `~/conf.d` would
    // let the app plant a file that runs at the next shell; with `~/.oci`
    // a link to the home, the OCI tool reads `~/config`.
    let mut led_to: Vec<PathBuf> = keys.iter().chain(&stores).map(|p| resolve(p)).collect();
    led_to.sort();
    led_to.dedup();
    named.extend(keys);
    named.extend(stores);
    named.sort();
    named.dedup();
    RefusedForOpened {
        home: home.to_path_buf(),
        real_home,
        home_way: home_way.links,
        named,
        led_to,
        root: PathBuf::from("/"),
    }
}

/// The folder `XDG_CONFIG_HOME` or `XDG_DATA_HOME` names (`dir`), as
/// written (with `..` taken back) and in the folder that really holds it,
/// never where a link at its own name leads (`/data` a link to
/// `/disk/data` makes `XDG_CONFIG_HOME=/data/cfg` also `/disk/data/cfg`).
/// Where the start places and stores in it really lead is added by
/// [`refused_for_opened_with`]. For `/` itself (also written `//` or `/.`)
/// just `/`: programs then keep their start places and stores at the top
/// of the root (`/autostart`, `/gh`). Nothing for a value that is relative
/// or ends in `..` (the sandbox does not start with a `..` in either
/// variable): the XDG Base Directory specification has programs ignore a
/// relative one (a relative one inside the home still counts as the
/// sandbox's locks take it, [`protected_places_with`]).
fn variable_folder(dir: Option<PathBuf>) -> Vec<PathBuf> {
    let Some(dir) = dir.filter(|d| d.is_absolute()) else {
        return Vec::new();
    };
    if dir
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::CurDir))
    {
        return vec![PathBuf::from("/")];
    }
    let (Some(parent), Some(Component::Normal(name))) =
        (dir.parent(), dir.components().next_back())
    else {
        return Vec::new();
    };
    let mut out = vec![lexical(&dir), resolve(parent).join(name)];
    out.sort();
    out.dedup();
    out
}

/// The places under `.config/` or `.local/share/` (`default`) of the list
/// `list` (the start places or the credential stores), again under `base`:
/// where a program puts them when `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is
/// `base`.
fn moved_places<'a>(
    base: &'a Path,
    default: &'a str,
    list: &'a [&'a str],
) -> impl Iterator<Item = PathBuf> + 'a {
    list.iter()
        .filter_map(move |p| p.strip_prefix(default).map(|rest| base.join(rest)))
}

/// Whether `p` is or lies inside one of the sorted paths `list`.
fn inside_any(list: &[PathBuf], p: &Path) -> bool {
    p.ancestors()
        .any(|a| list.binary_search_by(|n| n.as_path().cmp(a)).is_ok())
}

impl RefusedForOpened {
    /// Whether SAM refuses to share the file or folder named `written` on
    /// the command line, whose way is `way` (`follow(written)`):
    /// - the way does not end (a loop of links, one it cannot read);
    /// - it leads to the home or a folder above it;
    /// - it leads into a system folder ([`crate::risk::is_system_folder`]),
    ///   or a link on its way lies in one, outside the home (as named and
    ///   as it really is) and not on the way to the home; with the home at
    ///   `/`, nothing counts as in the home;
    /// - as written (with `..` taken back), where it leads, or at a link on
    ///   its way, it is or lies inside a named place;
    /// - where it leads, or at a link on its way, it is or lies inside the
    ///   place a key folder, start place or credential store really leads
    ///   to.
    pub fn refuses(&self, written: &Path, way: &Way) -> bool {
        if way.stuck || is_home_or_above(&self.home, &self.real_home, &way.leads) {
            return true;
        }
        let in_home = |p: &Path| {
            [&self.home, &self.real_home]
                .iter()
                .any(|h| h.as_path() != Path::new("/") && p.starts_with(h))
        };
        let system = std::iter::once(&way.leads)
            .chain(way.links.iter().filter(|l| !self.home_way.contains(l)))
            .any(|p| !in_home(p) && self.system(p));
        if system {
            return true;
        }
        let as_written = lexical(&match written.is_absolute() {
            true => written.to_path_buf(),
            false => std::env::current_dir().unwrap_or_default().join(written),
        });
        let walked = || std::iter::once(&way.leads).chain(&way.links);
        inside_any(&self.named, &as_written)
            || walked().any(|p| inside_any(&self.named, p))
            || walked().any(|p| inside_any(&self.led_to, p))
    }

    /// Whether the folder `dir` (where it really is) holds the home, a named
    /// place or where a listed place leads: such a folder is not shared.
    pub fn holds(&self, dir: &Path) -> bool {
        [&self.home, &self.real_home]
            .into_iter()
            .chain(&self.named)
            .chain(&self.led_to)
            .any(|n| n.starts_with(dir))
    }

    /// Whether `p` is a system folder or lies in one, below `root`.
    fn system(&self, p: &Path) -> bool {
        p.strip_prefix(&self.root)
            .is_ok_and(|rest| crate::risk::is_system_folder(&Path::new("/").join(rest)))
    }

    /// These places with the system folders judged below `root`, so a test
    /// builds them in a scratch folder whatever the computer's own layout.
    #[cfg(test)]
    fn under_root(mut self, root: PathBuf) -> Self {
        self.root = root;
        self
    }
}

/// Where a user folder (Documents, Downloads, …) set to `dir` is shown:
/// where it really is (links resolved), unless that would show more than a
/// user folder: the home, a folder above it, a system folder, a key or
/// credential store, a start place (`user-dirs.dirs` is a plain text
/// file, audit S-F11), or a folder in `/tmp` where programs outside the
/// sandbox listen (`/tmp` itself, `/tmp/tmux-1000`): bound over the
/// sandbox's own `/tmp`, it handed the app the host's terminal
/// multiplexers, SSH agents and X server, read-only too, since connecting
/// to a socket needs no write access. The sandbox also refuses one inside
/// SAM's own folders; that is left to the caller, since which folders
/// count as SAM's depends on what the start shows ([`shown_folders`]).
/// Whether the way there holds a link the app could have put there is
/// [`user_folder_shown`].
pub fn user_folder_place(dir: &Path, home: &Path) -> Option<PathBuf> {
    let real = resolve(dir);
    let text = real.to_string_lossy();
    let real_home = resolve(home);
    let refused = real_home.starts_with(&real)
        || crate::risk::is_sensitive_path_in(&text, home)
        || crate::risk::is_sensitive_path_in(&text, &real_home)
        || crate::risk::shows_host_sockets(&text);
    (!refused).then_some(real)
}

/// Where the user folder set to `dir` is shown in a start with the
/// permissions `p` ([`user_folder_place`]), unless the way there holds a
/// link the app could have put there ([`user_folder_link_the_app_can_change`]).
/// The answer the sandbox, its check and the list of what a start shows
/// take.
pub fn user_folder_shown(p: &PermissionSet, host: &HostInfo, dir: &Path) -> Option<PathBuf> {
    if user_folder_link_the_app_can_change(p, host, dir).is_some() {
        return None;
    }
    user_folder_place(dir, &host.home)
}

/// The first link on the way to the user folder set to `dir` that lies in
/// a folder the permissions `p` let the app change (the writable whole
/// home, a writable extra folder, a writable user folder), if any. The app
/// could have put that link there in an earlier start (`mv ~/Downloads
/// ~/D; ln -s /tmp ~/Downloads`), so where it leads is not where the
/// person put the folder: shown there, a writable home let the app pick
/// any place on the computer as its Downloads (`user-dirs.dirs` stays
/// locked, but the folder it names did not). A link SAM cannot tell from
/// one the person made is refused as well; the start says so.
///
/// A folder counts as one the app can change when any writable grant
/// shows it, also where a read-only grant lies in between (Documents
/// read-only under the writable home): the app may have written there in
/// an earlier start, before the folder was set read-only or existed, and a
/// read-only user folder the sandbox refuses (one that is itself a link in
/// the writable home) is not mounted at all, so the home shows it
/// writable. Taken as read-only there, a link the app planted inside it
/// was followed and its target bound writable (review of finding R63).
/// Judged from the permissions alone, so the sandbox, its check and the
/// app page take one answer: a writable grant counts also where the
/// sandbox shows it read-only (inside a start place) or not at all, which
/// refuses more, never less. "Your files" read and write counts in every
/// entry at the top of the home it binds by itself ([`visible_top_entry`],
/// whatever its rule), never at the top itself, where what the app saves
/// lands in its own home.
pub fn user_folder_link_the_app_can_change(
    p: &PermissionSet,
    host: &HostInfo,
    dir: &Path,
) -> Option<PathBuf> {
    let fs = &p.filesystem;
    let mut writable: Vec<PathBuf> = Vec::new();
    if fs.home && fs.home_access == Access::Rw {
        writable.push(host.home.clone());
        writable.push(resolve(&host.home));
    }
    for key in XDG_DIR_KEYS {
        if fs.user_folder(key) == Access::Rw {
            if let Some(real) = host
                .xdg_dir(key)
                .and_then(|d| user_folder_place(d, &host.home))
            {
                writable.push(real);
            }
        }
    }
    for c in &fs.custom_write {
        writable.push(resolve(&crate::util::expand_home(c)));
    }
    let can_change = |d: &Path| {
        writable.iter().any(|g| d.starts_with(g))
            || (fs.files == Access::Rw && visible_top_entry(host, d).is_some())
    };
    links_on_the_way(dir)
        .into_iter()
        .find(|l| l.parent().is_some_and(can_change))
}

/// The access at which a start shows the user folder `key`: its own,
/// unless another granted user folder is shown at the same place
/// ([`user_folder_shown`]; Music read and write, Pictures read-only, both
/// set to `~/Media`) at a stricter one. Then the stricter one decides for
/// all of them, whatever their order: read-only wins (owner decision of
/// 2026-11-27, as "read-only means read-only"). The sandbox's mounts and
/// views, its check, a terminal app's start line and the app page take
/// this one answer, so none expects one folder at two accesses. A user
/// folder not set on its own takes the access of "your files"
/// ([`crate::permissions::FilesystemPerms::user_folder`]) by the rule of
/// "your files" for it ([`files_user_folder_rule`], with SAM's folders and
/// the hidden links at the top of `this` start): read-only where it is,
/// holds or lies in a start place or a folder above one, or holds a hidden
/// setting kept there, and, with the whole home, as the home shows it
/// where that rule restricts a folder in the home. It counts as set to
/// that access here too: with "your files" read-only and Music read and
/// write at `~/Media`, Pictures, also set to `~/Media`, makes the place
/// read-only. One that rule leaves out ([`user_folder_refused`]) is
/// read-only here and counts for no other.
pub fn user_folder_access(
    p: &PermissionSet,
    host: &HostInfo,
    key: &str,
    this: &ThisStart,
) -> Access {
    user_folder_accesses(p, host, this)
        .into_iter()
        .find(|(k, _)| *k == key)
        .map_or(Access::None, |(_, a)| a)
}

/// [`user_folder_access`] for every granted user folder, in the order of
/// [`XDG_DIR_KEYS`], with the rules of "your files" worked out once.
pub fn user_folder_accesses(
    p: &PermissionSet,
    host: &HostInfo,
    this: &ThisStart,
) -> Vec<(&'static str, Access)> {
    let own = own_user_folders(p, host, this);
    let shown: Vec<Option<PathBuf>> = own
        .iter()
        .map(|(k, o)| match o {
            OwnFolder::At(_) => shown_user_folder(p, host, k),
            _ => None,
        })
        .collect();
    own.iter()
        .zip(&shown)
        .map(|((k, o), real)| {
            let acc = match o {
                OwnFolder::At(a) => *a,
                OwnFolder::AsTheHome => p.filesystem.home_access,
                OwnFolder::LeftOut(_) => Access::Ro,
            };
            let stricter_at_same_place = real.is_some()
                && own.iter().zip(&shown).any(|((_, o2), r2)| {
                    *o2 == OwnFolder::At(Access::Ro) && r2.as_ref() == real.as_ref()
                });
            (
                *k,
                if stricter_at_same_place {
                    Access::Ro
                } else {
                    acc
                },
            )
        })
        .collect()
}

/// How a granted user folder is shown on its own, before two at one place
/// are compared ([`own_user_folders`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnFolder {
    /// At this access: its own switch, or "your files" by its rule.
    At(Access),
    /// Only "your files" grants it, its rule restricts it, and the whole
    /// home shows it: as the home shows it, like an entry at the top.
    AsTheHome,
    /// Only "your files" grants it, and the rule for passwords, keys and
    /// SAM's folders leaves it out.
    LeftOut(TopEntry),
}

/// Each granted user folder, in the order of [`XDG_DIR_KEYS`], and how it
/// is shown on its own: at its own switch's access where that is set;
/// otherwise by the rule of "your files" for it ([`files_user_folder_rules`]):
/// at the access of "your files" where it shows the folder as an entry,
/// as the home shows it where the whole home shows a folder in the home
/// that the rule restricts, read-only where it is, holds or lies in a
/// start place or a folder above one, or holds a hidden setting kept there,
/// and left out where it is, holds or lies in a place that holds
/// passwords, keys, other programs' settings or SAM's folders.
fn own_user_folders(
    p: &PermissionSet,
    host: &HostInfo,
    this: &ThisStart,
) -> Vec<(&'static str, OwnFolder)> {
    let fs = &p.filesystem;
    let rules = files_user_folder_rules(p, host, this);
    XDG_DIR_KEYS
        .iter()
        .filter(|k| fs.user_folder(k).is_granted())
        .map(|k| {
            let rule = rules.iter().find(|(r, _)| r == k).map(|(_, r)| r);
            let in_the_home = || host.xdg_dir(k).is_some_and(|d| in_home(host, &resolve(d)));
            let o = match rule {
                None | Some(TopEntry::Shown) => OwnFolder::At(fs.user_folder(k)),
                Some(_) if fs.home && in_the_home() => OwnFolder::AsTheHome,
                Some(TopEntry::ReadOnly { .. } | TopEntry::Setting { .. }) => {
                    OwnFolder::At(Access::Ro)
                }
                Some(r) => OwnFolder::LeftOut(r.clone()),
            };
            (*k, o)
        })
        .collect()
}

/// The rule of "your files" for the user folder `key` when only "your
/// files" grants it (its own switch is not set): its place judged by the
/// rules of an entry at the top of the home ([`TopRules::folder`]),
/// wherever it is, with SAM's folders and the hidden links at the top of
/// `this` start. The rule for passwords, keys and SAM's folders leaves it
/// out (outside what the whole home shows, [`user_folder_refused`]), and
/// the rule for start places and a hidden setting kept there show it
/// read-only ([`user_folder_access`]). With `~/.gnupg` a link to
/// `~/Documents/gnupg`, Documents not set and "your files" read and write,
/// Documents was shown writable with the keys in it. `None` where its own
/// switch is set (its own rules decide), "your files" is not granted or
/// the folder is not set.
pub fn files_user_folder_rule(
    p: &PermissionSet,
    host: &HostInfo,
    key: &str,
    this: &ThisStart,
) -> Option<TopEntry> {
    files_user_folder_rules(p, host, this)
        .into_iter()
        .find(|(k, _)| *k == key)
        .map(|(_, r)| r)
}

/// [`files_user_folder_rule`] for every user folder, with the rules worked
/// out once. A folder that shows more than a user folder (the home, a
/// folder above it, a system folder, [`user_folder_place`]) gets no rule:
/// it is refused before, without a note for one only "your files" grants
/// (`XDG_DESKTOP_DIR=$HOME` where no Desktop folder exists).
pub fn files_user_folder_rules(
    p: &PermissionSet,
    host: &HostInfo,
    this: &ThisStart,
) -> Vec<(&'static str, TopEntry)> {
    let fs = &p.filesystem;
    if !fs.files.is_granted() {
        return Vec::new();
    }
    let dirs: Vec<(&'static str, &Path)> = XDG_DIR_KEYS
        .iter()
        .filter(|k| !fs.xdg_access(k).is_granted())
        .filter_map(|k| host.xdg_dir(k).map(|d| (*k, d)))
        .filter(|(_, d)| user_folder_place(d, &host.home).is_some())
        .collect();
    if dirs.is_empty() {
        return Vec::new();
    }
    let rules = TopRules::for_start(host, this);
    dirs.into_iter()
        .map(|(k, d)| (k, rules.folder(d)))
        .collect()
}

/// Where the granted user folder `key` is shown ([`user_folder_shown`]),
/// if it is granted, on its own or by "your files", and shown.
fn shown_user_folder(p: &PermissionSet, host: &HostInfo, key: &str) -> Option<PathBuf> {
    host.xdg_dir(key)
        .filter(|_| p.filesystem.user_folder(key).is_granted())
        .and_then(|d| user_folder_shown(p, host, d))
}

/// Every place where granted user folders set to it differ in access
/// (Music read and write, Pictures read-only, both `~/Media`), with those
/// folders in the order of [`XDG_DIR_KEYS`]: all of them are shown
/// read-only there ([`user_folder_access`]), and the start, the app page
/// and `sam-jail info` say so ([`user_folders_at_one_place_note`]).
pub fn user_folders_at_one_place(
    p: &PermissionSet,
    host: &HostInfo,
) -> Vec<(PathBuf, Vec<&'static str>)> {
    let mut out: Vec<(PathBuf, Vec<&'static str>)> = Vec::new();
    for key in XDG_DIR_KEYS {
        let Some(real) = shown_user_folder(p, host, key) else {
            continue;
        };
        match out.iter_mut().find(|(r, _)| *r == real) {
            Some((_, keys)) => keys.push(key),
            None => out.push((real, vec![key])),
        }
    }
    out.retain(|(_, keys)| {
        let acc = |k: &&str| p.filesystem.user_folder(k);
        keys.iter().map(acc).any(|a| a == Access::Rw)
            && keys.iter().map(acc).any(|a| a == Access::Ro)
    });
    out
}

/// What a start, the app page and `sam-jail info` say about the user
/// folders `keys` set to the one place `place` with different access
/// ([`user_folders_at_one_place`]): the folders, the rule and the way out.
pub fn user_folders_at_one_place_note(keys: &[&str], place: &Path) -> String {
    crate::i18n::trf(
        "The {keys} folders are all set to {path}, some read and write, some read-only. The stricter setting wins: the app sees {path} read-only. To let it write there, set each of these folders to read and write, or give them places of their own.",
        &[
            ("keys", &keys.join(", ")),
            ("path", &crate::util::tildify(place)),
        ],
    )
}

/// What a start says about the user folder `key` set to `dir`, a folder in
/// `/tmp` where programs outside the sandbox listen, which it does not
/// show; also the app page and `sam-jail info`, before the start. The app
/// then sees its own empty `/tmp` there, so what it saves there is gone
/// when it quits (`XDG_DOWNLOAD_DIR=/tmp`, set so downloads clear
/// themselves).
pub fn user_folder_sockets_note(key: &str, dir: &Path) -> String {
    crate::i18n::trf(
        "{key} folder is set to {path}, where programs outside the sandbox listen; not bound. The app sees its own empty /tmp there instead, and what it saves there is gone when it quits. Set the folder to one of its own, such as /tmp/{key}, to keep what the app saves.",
        &[("key", &key), ("path", &dir.display())],
    )
}

/// What a start says about the user folder `key` set to `dir` whose way
/// holds the link `link` in a folder the app can change, which it does not
/// show ([`user_folder_link_the_app_can_change`]); also the app page and
/// `sam-jail info`, before the start.
pub fn user_folder_link_note(key: &str, dir: &Path, link: &Path) -> String {
    crate::i18n::trf(
        "{key} folder is set to {path}, whose way leads through the link {link} in a folder the app can change, so the app may have put it there; not bound",
        &[
            ("key", &key),
            ("path", &dir.display()),
            ("link", &link.display()),
        ],
    )
}

/// Every link on the way to the absolute path `p`, in the order the system
/// follows them, each named in the folder that really holds it (the links
/// before it resolved), also the links inside a link's target. A part
/// that does not exist ends the walk. At most 40 links, as the kernel
/// follows.
pub fn links_on_the_way(p: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !p.is_absolute() {
        return out;
    }
    let mut todo: std::collections::VecDeque<std::ffi::OsString> = p
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut at = PathBuf::from("/");
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&c);
        let Ok(m) = std::fs::symlink_metadata(&next) else {
            break;
        };
        if !m.file_type().is_symlink() {
            at = next;
            continue;
        }
        if out.len() == 40 {
            break;
        }
        let Ok(target) = std::fs::read_link(&next) else {
            break;
        };
        out.push(next);
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        for t in target.components().rev() {
            match t {
                Component::Normal(n) => todo.push_front(n.to_os_string()),
                Component::ParentDir => todo.push_front("..".into()),
                _ => {}
            }
        }
    }
    out
}

/// Every folder the permissions `p` show in a start, where it really is
/// (links resolved): the whole home, the user folders the sandbox shows
/// ([`user_folder_place`]) and the extra folders, read-only and writable,
/// before any of SAM's own folders are taken out. It decides which
/// folders named like SAM's count as SAM's ([`sams_folder_by_name`]), so
/// the sandbox, its check and the app page decide from the same list.
///
/// "Your files" counts as showing the whole home here: which entries at
/// the top it shows depends on SAM's folders ([`TopRules`]), so judged
/// entry by entry this list would ask itself. Counted whole, a folder named
/// like SAM's that a visible entry holds counts as SAM's and is hidden,
/// which hides more, never less, and the home is not listed again.
pub fn shown_folders(p: &PermissionSet, host: &HostInfo) -> Vec<PathBuf> {
    let fs = &p.filesystem;
    let mut out = Vec::new();
    if fs.home || fs.files.is_granted() {
        out.push(resolve(&host.home));
    }
    for key in XDG_DIR_KEYS {
        if fs.user_folder(key).is_granted() {
            if let Some(real) = host
                .xdg_dir(key)
                .and_then(|d| user_folder_shown(p, host, d))
            {
                out.push(real);
            }
        }
    }
    // As the sandbox binds them (`~` from `HOME`), links resolved.
    for c in fs.custom_read.iter().chain(&fs.custom_write) {
        out.push(resolve(&crate::util::expand_home(c)));
    }
    out
}

/// Whether the protected place `rel` (relative to `home`) counts as one of
/// SAM's own folders in a start that shows the folders `shown`
/// ([`shown_folders`], each with its links resolved): the sandbox then
/// hides it wherever the app reaches it, links followed, also where a
/// grant shows only something inside it, and a writable grant inside it
/// is not bound.
///
/// Where this SAM keeps its own (`own`: [`crate::Paths::sam_dirs`]) always
/// counts, wherever it leads. Any other place named like SAM's folders
/// ([`is_sams_name`]) counts as well, also as a link: another SAM may keep
/// its settings in `~/Sync/sam` with `~/.local/share/sam` a link there, and
/// with the whole home or a grant of `~/Sync` the app read them and its
/// apps' private homes (independent review of decision 9: every link had
/// counted as an ordinary start place). Such a place is kept read-only
/// like a start place instead only where hiding it would cover too much:
/// - where it really is the home or a folder above it;
/// - where it leads elsewhere through a link, the start shows a folder
///   inside the place it leads to, and nothing the start shows holds that
///   place itself.
///
/// An app that can write `~/.config` could otherwise plant `~/.config/sam`
/// as a link to the home, or to `~/work` holding a grant, and make later
/// starts cover the home or that grant with an empty folder. Where the
/// start shows the place a link leads to itself (the whole home, `~/Sync`
/// or exactly that folder), a planted link cannot be told from another
/// SAM's folder kept elsewhere, and the place stays hidden as before:
/// nothing that was hidden becomes visible.
pub fn sams_folder_by_name(home: &Path, rel: &str, own: &[PathBuf], shown: &[PathBuf]) -> bool {
    is_sams_name(rel) && counts_as_sams(home, &home.join(rel), own, shown)
}

/// Whether the folder `at`, named like SAM's folders or named by one of
/// SAM's folder switches, counts as one of SAM's own folders in a start
/// that shows the folders `shown`: the rules of [`sams_folder_by_name`],
/// whatever the folder's name. Where this SAM keeps its own (`own`) always
/// counts; the home or a folder above it never does; a folder reached
/// through a link does not where the start shows only folders inside the
/// place it leads to. A link on the way to the home itself (`/home` a
/// link to `/var/home`) is no such link.
fn counts_as_sams(home: &Path, at: &Path, own: &[PathBuf], shown: &[PathBuf]) -> bool {
    let real = resolve(at);
    if own
        .iter()
        .any(|d| d.as_path() == at || real.starts_with(resolve(d)))
    {
        return true;
    }
    let real_home = resolve(home);
    if is_home_or_above(home, &real_home, &real) {
        return false;
    }
    // Where it would be without a link on the way: below the home's real
    // place when it lies in the home, else as written with `..` taken
    // back.
    let unlinked = at
        .strip_prefix(home)
        .map_or_else(|_| lexical(at), |rel| real_home.join(rel));
    let through_link = real != unlinked;
    let shown_whole = shown.iter().any(|s| real.starts_with(s));
    let shown_inside = shown.iter().any(|s| s.starts_with(&real));
    !(through_link && shown_inside && !shown_whole)
}

/// SAM's own folders in a start that shows the folders `shown`
/// ([`shown_folders`]): where this SAM keeps its own (`own`:
/// [`crate::Paths::sam_dirs`]), the protected places named like them that
/// count as SAM's ([`sams_folder_by_name`]), and the folders SAM's folder
/// switches `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name
/// ([`crate::paths::folders_named_by_switches`]) that count by the same
/// rules: a release build never keeps anything there, yet an installed SAM
/// may once have kept its app records and the other apps' private homes
/// there. The sandbox hides them, its check expects them hidden, and the
/// start line and the app page leave them out, all from this one list.
pub fn sams_folders(home: &Path, own: &[PathBuf], shown: &[PathBuf]) -> Vec<PathBuf> {
    sams_folders_in(
        home,
        own,
        shown,
        &protected_places(home),
        &crate::paths::folders_named_by_switches(),
    )
}

/// [`sams_folders`] among the protected places `places`, with the folders
/// that SAM's folder switches name `switched`.
pub fn sams_folders_in(
    home: &Path,
    own: &[PathBuf],
    shown: &[PathBuf],
    places: &[String],
    switched: &[PathBuf],
) -> Vec<PathBuf> {
    let mut out = own.to_vec();
    for rel in places {
        let at = home.join(rel);
        if !out.contains(&at) && sams_folder_by_name(home, rel, own, shown) {
            out.push(at);
        }
    }
    for at in switched {
        if !out.contains(at) && counts_as_sams(home, at, own, shown) {
            out.push(at.clone());
        }
    }
    out
}

/// Whether `real` (a path with its links resolved) is one of SAM's own
/// folders (`sam_dirs`, the list of [`sams_folders`]) or lies inside one.
/// The sandbox hides what lies there, and SAM's sandbox check and start
/// texts ask this same question, so they never expect a folder the
/// sandbox does not show (independent review of decision 9: SAM's data
/// kept in `~/Games/sam`).
pub fn inside_sams_folders(real: &Path, sam_dirs: &[PathBuf]) -> bool {
    sam_dirs
        .iter()
        .map(|d| resolve(d))
        .any(|d| real.starts_with(&d))
}

/// Whether the sandbox leaves out the extra writable folder bound at
/// `bound` (its links resolved once) for lying in SAM's own folders
/// (`sam_dirs`, the list of [`sams_folders`]): in one of them, or in a
/// start place (`place`, what [`start_place_of_bound_write_grant`] found
/// under `home`) that is one of them. A start place named like SAM's
/// folders that SAM only keeps read-only is not in that list: the grant
/// is shown read-only, never left out. The sandbox decides each writable
/// grant with this, and the sandbox check and the app page say what it
/// says.
pub fn write_grant_in_sams_folders(
    bound: &Path,
    place: Option<&StartPlaceGrant>,
    sam_dirs: &[PathBuf],
    home: &Path,
) -> bool {
    inside_sams_folders(bound, sam_dirs)
        || place.is_some_and(|f| sam_dirs.contains(&home.join(&f.place)))
}

/// What SAM says about an extra folder (`shown`, as the person wrote it)
/// inside SAM's own folders, which it does not show.
pub fn inside_sams_folders_note(shown: &str) -> String {
    crate::i18n::trf(
        "{path} lies inside SAM's own folders, which apps never see; SAM does not show it.",
        &[("path", &shown)],
    )
}

/// The protected place (relative to `home`) that really is the home,
/// links resolved, in a start whose own folders are `sams`
/// ([`sams_folders`]), if any: `~/.config/sam` planted as a link to the
/// home, which hiding would cover the whole home with an empty folder
/// ([`sams_folder_by_name`]), or any other start place leading there. The
/// sandbox locks each protected place it does not hide read-only where the
/// app reaches it, so with the whole home writable that lock lands on the
/// home, and the app sees the whole home read-only (its keys and SAM's own
/// folders still hidden). The sandbox's note, its check and the app page
/// take this one answer, so the check expects the home read-only where the
/// sandbox shows it so (independent review of decision 9: it expected the
/// home writable and failed). One that the start hides as SAM's is not
/// named: that hiding lands on the home instead.
pub fn protected_place_at_home(home: &Path, sams: &[PathBuf]) -> Option<String> {
    protected_place_at_home_in(home, sams, &protected_places(home))
}

/// [`protected_place_at_home`] among the protected places `places`.
pub fn protected_place_at_home_in(
    home: &Path,
    sams: &[PathBuf],
    places: &[String],
) -> Option<String> {
    let real_home = resolve(home);
    places
        .iter()
        .find(|rel| {
            let at = home.join(rel);
            !sams.contains(&at) && resolve(&at) == real_home
        })
        .cloned()
}

/// What SAM says when the whole home is shown read-only because the
/// protected place `place` (relative to the home) leads to it
/// ([`protected_place_at_home`]): the launch note and the warning on the
/// app page and in `sam-jail info`.
pub fn home_read_only_note(place: &str) -> String {
    crate::i18n::trf(
        "SAM shows your home folder read-only to this app because {place}, a folder SAM protects, is not a real folder but a shortcut to your whole home folder. Another app may have made this shortcut. If you did not make it yourself, delete the shortcut {place}; your files stay where they are. In a file manager, Ctrl+H shows hidden folders, whose names begin with a dot.",
        &[("place", &format!("~/{place}"))],
    )
}

/// Where a path leads, followed as Linux follows it ([`follow`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Way {
    /// Where it leads, every link followed, also one whose target does not
    /// exist yet (the rest of the path appended): a bind made a moment
    /// later shows that place if it appears in between.
    pub leads: PathBuf,
    /// Every link on the way, in the order Linux follows them, each named
    /// in the folder that really holds it (the links before it followed).
    pub links: Vec<PathBuf>,
    /// The way ends at the last link of `links`, which Linux would not
    /// follow: one too many (more than 40, a loop) or one that cannot be
    /// read.
    pub stuck: bool,
}

/// The way to `p`, part after part as Linux reads a path: a link is
/// followed where it lies, `..` goes back from where the way really is. A
/// relative path counts from the current folder.
pub fn follow(p: &Path) -> Way {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    let names = |p: &Path| -> Vec<OsString> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    };
    let p = match p.is_absolute() {
        true => p.to_path_buf(),
        false => std::env::current_dir().unwrap_or_default().join(p),
    };
    let mut todo: VecDeque<OsString> = names(&p).into();
    let mut at = PathBuf::from("/");
    let mut links: Vec<PathBuf> = Vec::new();
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&c);
        if !std::fs::symlink_metadata(&next).is_ok_and(|m| m.file_type().is_symlink()) {
            at = next;
            continue;
        }
        let target = std::fs::read_link(&next).ok().filter(|_| links.len() < 40);
        links.push(next.clone());
        let Some(target) = target else {
            let leads = todo.iter().fold(next, |l, n| l.join(n));
            return Way {
                leads,
                links,
                stuck: true,
            };
        };
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        for n in names(&target).into_iter().rev() {
            todo.push_front(n);
        }
    }
    Way {
        leads: at,
        links,
        stuck: false,
    }
}

/// The first link on `way` that lies in a folder `can_change` names (asked
/// with the folder's real place), or the link where the way is stuck: the
/// app could have put it there, pointing anywhere. SAM cannot tell such a
/// link from one the person made.
pub fn link_the_app_could_plant(way: &Way, can_change: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    let last = way.links.len().saturating_sub(1);
    way.links
        .iter()
        .enumerate()
        .find(|(i, l)| (way.stuck && *i == last) || l.parent().is_some_and(can_change))
        .map(|(_, l)| l.clone())
}

/// What one start adds to its permissions for the places SAM binds where
/// their links lead ([`linked_place_left_out`]). SAM's sandbox check passes
/// SAM's runtime folders and nothing writable: its start opens no folder,
/// and SAM adds no bind of its own to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThisStart {
    /// The folders this start shows writable besides the permissions: the
    /// folders opened with the app when opened files are writable, SAM's
    /// own writable binds, and the places outside the home that "your
    /// files" shows writable where a link at the top of the home leads. A
    /// link in one of them may be the app's too, as a link in a writable
    /// grant.
    pub writable: Vec<PathBuf>,
    /// SAM's runtime folders, wherever they are (with the D-Bus proxy's
    /// socket and the sound relay's): programs outside the sandbox listen
    /// there ([`leads_to_host_services`]).
    pub sam_runtime: Vec<PathBuf>,
    /// SAM's own folders in this start ([`sams_folders`]): an entry at the
    /// top of the home that holds one is not shown by "your files"
    /// ([`TopRules`]), so a place there counts as not shown.
    pub sams: Vec<PathBuf>,
    /// The hidden names at the top of the home that are links, as the
    /// start's one listing of the top found them ([`hidden_links_among`]):
    /// a hidden setting kept in a visible folder makes that folder
    /// read-only under "your files" ([`TopRules::with_hidden_links`]).
    pub hidden_links: Vec<PathBuf>,
}

/// The hidden names among `names` (one listing of the top of the home
/// `home`) that are links: each a setting kept somewhere else
/// ([`TopRules::with_hidden_links`]).
pub fn hidden_links_among(home: &Path, names: &[std::ffi::OsString]) -> Vec<PathBuf> {
    names
        .iter()
        .filter(|n| n.to_string_lossy().starts_with('.'))
        .map(|n| home.join(n))
        .filter(|at| std::fs::symlink_metadata(at).is_ok_and(|m| m.file_type().is_symlink()))
        .collect()
}

/// [`hidden_links_among`] with the top of the home listed here, for a
/// question outside a start (the sandbox check), which has no listing of
/// its own.
pub fn hidden_links_at_top(home: &Path) -> Vec<PathBuf> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(home)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    names.sort();
    hidden_links_among(home, &names)
}

/// Whether a place reached through a link holds what programs outside the
/// sandbox listen on, as far as SAM can tell:
/// - the whole computer;
/// - anything in `/tmp` or `/var/tmp`, or a folder holding one: any program
///   may put its socket there, directly (`/tmp/.s.PGSQL.5432`) or in a
///   folder of its own (`/tmp/tmate-1000`), so no list of names is
///   complete ([`crate::risk::shows_host_sockets`] keeps its list for
///   rating a grant by its name). Not a place in the home when the home
///   itself lies there (a guest session's home in `/tmp`): the home holds
///   the person's files, judged by the other rules;
/// - the host's runtime folder (`XDG_RUNTIME_DIR`, with the session bus,
///   systemd's and GnuPG's sockets) and SAM's runtime folders
///   (`this.sam_runtime`) wherever they are (`/mnt/wslg/runtime-dir`, one
///   under `/tmp`), or a folder holding one; not one that holds the home
///   (a container's `XDG_RUNTIME_DIR=/tmp`, which the rule for `/tmp`
///   covers);
/// - anything under `/run` (the system bus, Docker's socket) except drives
///   under `/run/media`, and `/proc` and `/dev` (`/dev/log`, `/dev/shm`).
///
/// Connecting to a socket needs no write access, so a read-only bind of
/// such a place hands them over: through tmux's socket the app runs
/// commands outside the sandbox.
pub fn leads_to_host_services(real: &Path, host: &HostInfo, this: &ThisStart) -> bool {
    host_services_at(real, host, this, true)
}

/// Whether the link `place`, on the way to a bind, lies where programs
/// outside the sandbox listen: in `/tmp` or `/var/tmp` (not in a home kept
/// there), in the host's or SAM's runtime folders, or under `/proc` and
/// `/dev`, as [`leads_to_host_services`] counts them; not in a folder that
/// only holds one (a link in `/` or `/mnt`).
///
/// Where the way ends is not all: any program may make a link in `/tmp`,
/// pointing wherever it likes, also to a place SAM does not know as one
/// where programs listen. On WSLg the host's `/tmp/.X11-unix` is a link
/// to `/mnt/wslg/.X11-unix`, and `~/.fonts` made a link to
/// `/tmp/.X11-unix` bound the X server's socket folder there. A link in
/// `/proc` (`/proc/<pid>/root`) leads into another program's view of the
/// computer. Only root makes links in the rest of `/run`, to the system's
/// own places: NixOS's `/run/current-system` leads to the fonts and themes
/// in `/nix/store`, and that way stays open.
pub fn passes_host_services(place: &Path, host: &HostInfo, this: &ThisStart) -> bool {
    host_services_at(place, host, this, false)
}

/// [`leads_to_host_services`] (`holds`: also a folder holding such a place)
/// and [`passes_host_services`] (only what lies in one).
fn host_services_at(real: &Path, host: &HostInfo, this: &ThisStart, holds: bool) -> bool {
    let under = |d: &str| real.starts_with(d);
    let at_or_holds = |d: &Path| real.starts_with(d) || (holds && d.starts_with(real));
    let homes = [host.home.clone(), resolve(&host.home)];
    let in_home_kept_in = |t: &Path| {
        homes
            .iter()
            .any(|h| h.starts_with(t) && h != t && real.starts_with(h))
    };
    let temp = ["/tmp", "/var/tmp"]
        .iter()
        .map(Path::new)
        .any(|t| at_or_holds(t) && !in_home_kept_in(t));
    let runtime = host
        .runtime_dir
        .iter()
        .chain(&this.sam_runtime)
        .flat_map(|r| [r.clone(), resolve(r)])
        .filter(|r| r.is_absolute() && !homes.iter().any(|h| h.starts_with(r)))
        .any(|r| at_or_holds(&r));
    let system = real == Path::new("/") || (under("/run") && !under("/run/media"));
    (holds && system)
        || crate::risk::shows_host_sockets(&real.to_string_lossy())
        || temp
        || runtime
        || under("/proc")
        || under("/dev")
}

/// Why SAM leaves out a place it would bind where its links lead: an extra
/// folder (`filesystem.custom_read`, `custom_write`) or a user folder.
/// The places of the home SAM shows on its own (the fonts, the fonts
/// settings, the theme files) follow no link at all
/// ([`own_place_decision`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeftOut {
    /// The way there holds this link, in a folder the app can change, and
    /// leads out of what the app is shown: the app may have made the link
    /// in an earlier start (`ln -s /tmp/tmux-1000 ~/.fonts`).
    Link(PathBuf),
    /// Through a link it leads to this place, or passes it on the way,
    /// where programs outside the sandbox listen ([`leads_to_host_services`],
    /// [`passes_host_services`]), whoever made the link.
    HostServices(PathBuf),
}

/// The folders the app can change in a start with the permissions `p`,
/// each where it really is: the whole home when writable (as named and as
/// reached), the writable user folders, the writable extra folders and
/// the folders `this` start shows writable besides them (writable opened
/// folders, SAM's writable binds); never the user folder `without`
/// (judged for itself, [`user_folder_left_out`]). Judged from the
/// permissions alone, so the sandbox, its check and the app page take one
/// answer: a writable extra folder counts writable also where the sandbox
/// shows it read-only (inside a start place), which leaves out more,
/// never less. A user folder in a writable home counts as one the app can
/// change whatever its own switch says: the app may have changed it
/// through the home in an earlier start, before it was set read-only, and
/// one the sandbox refuses is shown through the home, writable (with the
/// home writable and Downloads read-only, a link the app made in
/// `~/Downloads` was followed out of what it is shown). Whether a place
/// is shown writable is another question, which [`shows_writable`]
/// answers as the sandbox mounts it: there a read-only user folder is
/// read-only, also under a writable home.
///
/// A read-only grant never makes a folder one the app cannot change: it
/// may lead there through a link the app planted itself. With the whole
/// home writable and `~/x` an extra read-only folder, the app made `~/x` a
/// link to `~/.local/share` and `~/.local/share/fonts` a link to a folder
/// it is not shown; counted read-only by `~/x`, `~/.local/share` hid the
/// second link, and the next start bound that folder as the fonts.
///
/// "Your files" read and write counts in every entry at the top of the home
/// it binds by itself ([`visible_top_entry`]), whatever the entry's own
/// rule says, but never at the top itself: what the app saves there lands
/// in its own home, so a link at the top is the person's. The entries are
/// asked for one folder at a time, never listed again.
fn writable_grants<'a>(
    p: &PermissionSet,
    host: &'a HostInfo,
    without: Option<&str>,
    this: &ThisStart,
) -> Changeable<'a> {
    use crate::permissions::Access;
    let fs = &p.filesystem;
    let home_rw = fs.home && fs.home_access == Access::Rw;
    let mut grants: Vec<PathBuf> = Vec::new();
    if home_rw {
        grants.push(host.home.clone());
        grants.push(resolve(&host.home));
    }
    for key in XDG_DIR_KEYS.iter().filter(|k| Some(**k) != without) {
        let acc = fs.user_folder(key);
        if acc.is_granted() {
            if let Some(real) = host
                .xdg_dir(key)
                .and_then(|d| user_folder_place(d, &host.home))
            {
                if acc == Access::Rw || (home_rw && in_home(host, &real)) {
                    grants.push(real);
                }
            }
        }
    }
    for c in &fs.custom_write {
        grants.push(resolve(&crate::util::expand_home(c)));
    }
    grants.extend(this.writable.iter().map(|w| resolve(w)));
    Changeable {
        grants,
        top: (fs.files == Access::Rw).then_some(host),
    }
}

/// The folders the app can change in a start ([`writable_grants`]).
struct Changeable<'a> {
    /// Each grant that shows a folder writable, where it really is.
    grants: Vec<PathBuf>,
    /// The computer, where "your files" read and write lets the app change
    /// each entry at the top of its home ([`visible_top_entry`]).
    top: Option<&'a HostInfo>,
}

impl Changeable<'_> {
    /// Whether the app can change the folder `d` (its real place).
    fn holds(&self, d: &Path) -> bool {
        self.grants.iter().any(|g| d.starts_with(g))
            || self
                .top
                .is_some_and(|host| visible_top_entry(host, d).is_some())
    }
}

/// Whether `real` lies in the home of `host`, as named or where it really
/// is.
fn in_home(host: &HostInfo, real: &Path) -> bool {
    real.starts_with(&host.home) || real.starts_with(resolve(&host.home))
}

/// Whether the whole home, or "your files" ([`files_shows`], with SAM's
/// folders of `this` start), shows `leads` at all, as a read-only bind
/// there needs it.
fn home_shows(p: &PermissionSet, host: &HostInfo, leads: &Path, this: &ThisStart) -> bool {
    (p.filesystem.home && in_home(host, leads)) || files_shows(p, host, leads, this).is_some()
}

/// Whether a start with the permissions `p` shows `leads` writable, as a
/// writable bind there needs it: the deepest of the places the sandbox
/// shows that holds `leads` decides, read-only winning a tie, each at the
/// access the sandbox shows it at. Those places are the whole home (as
/// named and as reached), each granted user folder where it really is, at
/// [`user_folder_access`] (Documents set to read-only is read-only under a
/// writable home; Music read and write and Pictures read-only, both set to
/// `~/Media`, are both read-only there), and the extra read-only folders.
/// With the home writable and Documents read-only, a writable extra folder
/// `~/x` the app made a link to `~/Documents/Taxes` was followed because
/// the home counted as showing everything in it writable, and the next
/// start bound `~/Documents/Taxes` writable inside the read-only Documents.
///
/// Asked for an extra folder (`without` is `None`), a user folder counts
/// only where the sandbox shows it ([`user_folder_refused`]), and an extra
/// read-only folder only where it is not left out itself
/// ([`linked_place_left_out`]): one it does not mount is shown by the
/// folders around it. Asked for the user folder `without`
/// ([`user_folder_left_out`]), whose rule the sandbox asks for every user
/// folder, no other user folder makes a place writable (as before, the
/// home alone does), and every other granted user folder and extra
/// read-only folder makes a place read-only wherever it is set: judging
/// whether the sandbox shows them would ask this rule again. Both leave
/// out more, never less. A user folder inside SAM's own folders, which
/// the sandbox refuses, may count as showing a place writable there; an
/// extra writable folder that leads there is not bound anyway
/// ([`write_grant_in_sams_folders`]).
fn shows_writable(
    p: &PermissionSet,
    host: &HostInfo,
    leads: &Path,
    without: Option<&str>,
    this: &ThisStart,
) -> bool {
    use crate::permissions::Access;
    let fs = &p.filesystem;
    let mut shows: Vec<(PathBuf, bool)> = Vec::new();
    if fs.home {
        let rw = fs.home_access == Access::Rw;
        shows.push((host.home.clone(), rw));
        shows.push((resolve(&host.home), rw));
    }
    // The entry of "your files" that holds it, at the access its rule
    // gives ([`files_shows`]), one folder below the home: deeper than the
    // whole home, as its own mount.
    if let (Some(entry), Some(rw)) = (
        visible_top_entry(host, leads),
        files_shows(p, host, leads, this),
    ) {
        shows.push((entry, rw));
    }
    let accesses = user_folder_accesses(p, host, this);
    for (key, acc) in accesses.iter().filter(|(k, _)| Some(*k) != without) {
        let Some(real) = host
            .xdg_dir(key)
            .and_then(|d| user_folder_place(d, &host.home))
        else {
            continue;
        };
        let rw = *acc == Access::Rw;
        let counts = match without {
            None => user_folder_refused(p, host, key, this).is_none(),
            Some(_) => !rw,
        };
        if counts {
            shows.push((real, rw));
        }
    }
    for c in &fs.custom_read {
        let named = crate::util::expand_home(c);
        if without.is_some() || linked_place_left_out(p, host, &named, false, this).is_none() {
            shows.push((resolve(&named), false));
        }
    }
    shows
        .iter()
        .filter(|(g, _)| leads.starts_with(g))
        .map(|(g, rw)| (g.components().count(), !rw))
        .max()
        .is_some_and(|(_, read_only)| !read_only)
}

/// The rule for a bind where the links of `way` lead ([`linked_place_left_out`],
/// [`user_folder_left_out`]): `writable` names the folders the app can
/// change ([`writable_grants`]), `shown` whether the place the way leads to
/// is shown anyway; `host` and `this` say where programs outside the
/// sandbox listen ([`leads_to_host_services`]). Where a way both leads
/// through a planted link and to such a place, the answer is the place
/// ([`LeftOut::HostServices`]), whose note names the danger and no way
/// out; only a way stuck at a link Linux would not follow answers with
/// that link first.
fn left_out_by_rule(
    way: Way,
    writable: &Changeable,
    shown: &dyn Fn(&Path) -> bool,
    host: &HostInfo,
    this: &ThisStart,
) -> Option<LeftOut> {
    // Any writable grant that shows a folder makes it one the app can
    // change, also below a deeper read-only one: the app may have made
    // that grant lead there itself ([`writable_grants`]). This leaves out
    // more, never less.
    let can_change = |d: &Path| writable.holds(d);
    let planted = link_the_app_could_plant(&way, &can_change);
    // A way that ends at a link Linux would not follow leads nowhere SAM
    // can judge: the link is the answer.
    if let Some(link) = planted.as_ref().filter(|_| way.stuck) {
        return Some(LeftOut::Link(link.clone()));
    }
    // Before a planted link: where both refuse, the note names the danger
    // and gives no way out. The note for a planted link tells the person
    // to show the place it leads to, and for `/tmp/tmate-1000` that handed
    // tmate's socket to the app (with the whole home writable and
    // Downloads a link there).
    if !way.links.is_empty() && leads_to_host_services(&way.leads, host, this) {
        return Some(LeftOut::HostServices(way.leads));
    }
    // Where the way ends is not all: a link in `/tmp` the host made may
    // send it on to a socket folder SAM does not know by its place. A link
    // that only points into such a place either ends there (judged above)
    // or meets the next link there.
    if let Some(link) = way
        .links
        .iter()
        .find(|link| passes_host_services(link, host, this))
    {
        return Some(LeftOut::HostServices(link.clone()));
    }
    match planted {
        Some(link) if !shown(&way.leads) => Some(LeftOut::Link(link)),
        _ => None,
    }
}

/// Whether SAM leaves out the place `named` (with `~` expanded) that it
/// binds where its links lead, in a start with the permissions `p`: an
/// extra folder, read-only or writable (`write`). One rule for every such
/// bind, so no bind follows a link the app could have planted to a place
/// it must not reach:
/// - a link on the way that lies in a folder the app can change
///   ([`writable_grants`]: any writable grant shows it, also below a
///   read-only one, or `this` start shows it writable) is not followed
///   out of what the whole home and the user folders show, and
///   for a writable bind out of what they and the extra read-only folders
///   show writable, each at the access the sandbox shows it at
///   ([`shows_writable`]: Documents set to read-only is read-only under a
///   writable home) (with the whole
///   home writable, `~/.fonts` missing and an extra folder not made yet,
///   the app made them links to `/tmp/tmux-1000` or any folder on the
///   computer, and the next start bound what they named; with the home
///   read-only, a writable extra folder in a writable user folder made a
///   link to the home bound the whole home writable);
/// - a link that leads to a place where programs outside the sandbox listen
///   ([`leads_to_host_services`]: anything in `/tmp` and `/var/tmp`, the
///   host's and SAM's runtime folders wherever they are), or whose way
///   passes a link in such a place ([`passes_host_services`]: a link in
///   `/tmp` that sends the way on elsewhere, a way through `/proc`), is
///   not followed, whoever made it: that place is bound over the sandbox's
///   own `/tmp` or runtime folder and hands their sockets over.
///
/// An extra folder named by its real place (no link on the way) is shown
/// as written: its name was rated, and warned about, as it is.
pub fn linked_place_left_out(
    p: &PermissionSet,
    host: &HostInfo,
    named: &Path,
    write: bool,
    this: &ThisStart,
) -> Option<LeftOut> {
    let fs = &p.filesystem;
    let shown = |leads: &Path| {
        if write {
            return shows_writable(p, host, leads, None, this);
        }
        home_shows(p, host, leads, this)
            || XDG_DIR_KEYS.iter().any(|key| {
                fs.user_folder(key).is_granted()
                    && user_folder_left_out(p, host, key, this).is_none()
                    && host
                        .xdg_dir(key)
                        .and_then(|d| user_folder_place(d, &host.home))
                        .is_some_and(|real| leads.starts_with(&real))
            })
    };
    let writable = writable_grants(p, host, None, this);
    left_out_by_rule(follow(named), &writable, &shown, host, this)
}

/// Whether SAM leaves out the user folder `key` (Documents, Downloads, …)
/// that it binds on its own where `user-dirs.dirs` and its links lead
/// (in a private home, or writable in a read-only home), by the same rule
/// as [`linked_place_left_out`]: a link on the way that lies in a folder
/// the app can change (not counting this folder's own grant) is followed
/// only into a home shown as the folder needs it (for a writable folder,
/// not into another user folder or an extra folder set read-only there,
/// [`shows_writable`]), and a link to where
/// programs outside the sandbox listen never. `~/Sync/Documents`, missing
/// while `~/Sync` was granted writable, was made a link to
/// `/tmp/tmux-1000`, and the next start bound the host's tmux sockets.
pub fn user_folder_left_out(
    p: &PermissionSet,
    host: &HostInfo,
    key: &str,
    this: &ThisStart,
) -> Option<LeftOut> {
    let dir = host.xdg_dir(key)?;
    let write = p.filesystem.user_folder(key) == crate::permissions::Access::Rw;
    let shown = |leads: &Path| match write {
        true => shows_writable(p, host, leads, Some(key), this),
        false => home_shows(p, host, leads, this),
    };
    let writable = writable_grants(p, host, Some(key), this);
    left_out_by_rule(follow(dir), &writable, &shown, host, this)
}

/// Why SAM does not show the granted user folder `key` although the
/// person set it, by the rules about links and about places where
/// programs outside the sandbox listen ([`user_folder_refused`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserFolderRefused {
    /// Its way leads through a link the app could have planted out of what
    /// the home shows, or to where programs outside the sandbox listen
    /// ([`user_folder_left_out`]).
    LeftOut(LeftOut),
    /// Its way holds this link in a folder the app can change
    /// ([`user_folder_link_the_app_can_change`]).
    Link(PathBuf),
    /// It is `/tmp` or a folder there known by its name as one where
    /// programs outside the sandbox listen
    /// ([`crate::risk::shows_host_sockets`]).
    Sockets,
    /// Only "your files" grants it, and the rule for passwords, keys and
    /// SAM's folders leaves it out: it
    /// is, holds or lies in a place where passwords, keys, other programs'
    /// settings or SAM's own folders are kept ([`files_user_folder_rule`]).
    Files(TopEntry),
}

/// Whether SAM refuses the user folder `key` for a link or for programs
/// listening there, and why, in the order the sandbox asks: first
/// [`user_folder_left_out`], whose note names the danger (a link to where
/// programs outside the sandbox listen, with no way out) or the link the
/// app could have planted and how to show the folder if the person made
/// it, then [`user_folder_link_the_app_can_change`], whose note names
/// only the link, then the socket folders by name, whose note says to set
/// the folder to one of its own. One answer for the sandbox, which leaves the
/// folder out, and the app page and `sam-jail info`, which name it before
/// the start with the same words ([`user_folder_refused_note`]). Told only
/// in the launch log, a Downloads set to a link to `/tmp/dl` (so
/// downloads clear themselves) looked as before on the app page, while
/// what the app saved there was gone when it quit. `this` is what the
/// start adds ([`ThisStart`]); the app page cannot know the folders a
/// start opens, so it passes only SAM's runtime folders and may name a
/// little less than the start refuses.
pub fn user_folder_refused(
    p: &PermissionSet,
    host: &HostInfo,
    key: &str,
    this: &ThisStart,
) -> Option<UserFolderRefused> {
    let dir = host.xdg_dir(key)?;
    // The rule of "your files" first: it decides by the settings and the
    // places alone, and names what the folder holds.
    if let Some((_, OwnFolder::LeftOut(rule))) = own_user_folders(p, host, this)
        .into_iter()
        .find(|(k, _)| *k == key)
    {
        return Some(UserFolderRefused::Files(rule));
    }
    if let Some(why) = user_folder_left_out(p, host, key, this) {
        return Some(UserFolderRefused::LeftOut(why));
    }
    if let Some(link) = user_folder_link_the_app_can_change(p, host, dir) {
        return Some(UserFolderRefused::Link(link));
    }
    if crate::risk::shows_host_sockets(&resolve(dir).to_string_lossy()) {
        return Some(UserFolderRefused::Sockets);
    }
    None
}

/// Whether SAM refuses `path` as a new extra folder: `/tmp` itself or a known socket folder in it (tmux, SSH, the X server …)
/// ([`crate::risk::shows_host_sockets`]), as written (with `~` and
/// `$HOME` standing for `home`, and `.`, `..` and repeated `/` taken as
/// the kernel takes them) or where its links lead now ([`follow`]). Read-only grants
/// count too: connecting to a socket needs no write access. Any other
/// folder in `/tmp` is allowed, such as the app's own
/// ([`own_tmp_folder`]) (owner decision 10 of 2026-11-23).
pub fn refused_tmp_grant(path: &str, home: &Path) -> bool {
    if crate::risk::shows_host_sockets_in(path, home) {
        return true;
    }
    let written = crate::risk::grant_lexical(path, home);
    if !written.starts_with('/') {
        // A relative path leads nowhere fixed; it is rated Dangerous by
        // its name already.
        return false;
    }
    // Where it leads as Linux follows it, also through a link whose target
    // is not there yet.
    let expanded = crate::risk::grant_expanded(path, home);
    [follow(Path::new(&expanded)), follow(Path::new(&written))]
        .iter()
        .any(|way| crate::risk::shows_host_sockets_in(&way.leads.to_string_lossy(), home))
}

/// The extra folders in `after` that SAM refuses as new grants
/// ([`refused_tmp_grant`]): those `before` did not hold already in the
/// same form (`/tmp/` and `/tmp` are one form). A writable one must have
/// been writable before; a read-only one may have been either, so an
/// older grant may stay or become read-only, but never become writable.
/// Each is named once, as written.
pub fn new_tmp_grants(before: &PermissionSet, after: &PermissionSet, home: &Path) -> Vec<String> {
    new_grants_where(before, after, home, |p| refused_tmp_grant(p, home))
}

/// Whether an extra folder is written relative, judged as the start
/// reads it ([`crate::util::expand_home`]: the text as it is, untrimmed):
/// not starting with `/`, and not `~`, `~/…` or `$HOME/…`. Such a path
/// names a different place at each start (it counts from the folder the
/// start runs in), so `../../../../tmp` or `tmp` can reach `/tmp`; a bare
/// `$HOME` and a path with leading spaces count as relative too, as the
/// start reads them.
pub fn is_relative_grant(path: &str) -> bool {
    !(path.starts_with('/') || path == "~" || path.starts_with("~/") || path.starts_with("$HOME/"))
}

/// The extra folders in `after` written relative ([`is_relative_grant`])
/// that `before` did not hold already, by the rule of [`new_tmp_grants`]:
/// SAM refuses them as new grants; an older one stays (owner decision 10
/// of 2026-11-23, the safer choice for paths whose place SAM cannot know).
pub fn new_relative_grants(
    before: &PermissionSet,
    after: &PermissionSet,
    home: &Path,
) -> Vec<String> {
    new_grants_where(before, after, home, is_relative_grant)
}

/// The extra folders in `after` for which `refused` holds and that
/// `before` did not hold already in the same form; see [`new_tmp_grants`].
fn new_grants_where(
    before: &PermissionSet,
    after: &PermissionSet,
    home: &Path,
    refused: impl Fn(&str) -> bool,
) -> Vec<String> {
    let form = |p: &str| crate::risk::grant_lexical(p, home);
    let held = |lists: &[&Vec<String>], p: &str| {
        lists.iter().any(|l| l.iter().any(|q| form(q) == form(p)))
    };
    let b = &before.filesystem;
    let a = &after.filesystem;
    let mut out: Vec<String> = Vec::new();
    let writable = a
        .custom_write
        .iter()
        .map(|p| (p, held(&[&b.custom_write], p)));
    let read_only = a
        .custom_read
        .iter()
        .map(|p| (p, held(&[&b.custom_write, &b.custom_read], p)));
    for (p, was_there) in writable.chain(read_only) {
        if !was_there && refused(p) && !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}

/// The folder of an app's own in `/tmp` that SAM offers instead of `/tmp`
/// or a known socket folder in it (tmux, SSH, the X server …)
/// ([`refused_tmp_grant`]): `/tmp/sam-<app id>`. Its name starts like
/// none of those folders. SAM makes it at each start of the app, for you
/// only (owner decision 10 of 2026-11-23).
pub fn own_tmp_folder(id: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/sam-{id}"))
}

/// The extra folders of `p` that name the folder of the app's own `own`
/// ([`own_tmp_folder`]) in their lexical form (`/tmp/x/../sam-<id>`,
/// `~/../../tmp/sam-<id>`), with `~` and `$HOME` standing for `home`, as
/// written. Where a link on the way leads elsewhere, the sandbox mounts
/// another place; the start checks that ([`crate::util::expand_home`]
/// and [`resolve`]).
pub fn own_tmp_folder_grants(p: &PermissionSet, own: &Path, home: &Path) -> Vec<String> {
    let own = own.to_string_lossy();
    let f = &p.filesystem;
    f.custom_write
        .iter()
        .chain(&f.custom_read)
        .filter(|g| !is_relative_grant(g) && crate::risk::grant_lexical(g, home) == own)
        .cloned()
        .collect()
}

/// The list of extra folders `list` with each grant SAM refuses
/// ([`refused_tmp_grant`]) replaced by the folder `own`, which is named
/// once: what SAM suggests instead of a refused grant.
pub fn with_own_tmp_folder(list: &[String], own: &str, home: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in list {
        let p = if refused_tmp_grant(p, home) {
            own
        } else {
            p.as_str()
        };
        if !out.iter().any(|q| q == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// What the start, the app page and `sam-jail info` say about the user
/// folder `key` set to `dir` that SAM refuses for `why`
/// ([`user_folder_refused`]); `write`: the folder is set to read and
/// write.
pub fn user_folder_refused_note(
    key: &str,
    dir: &Path,
    why: &UserFolderRefused,
    write: bool,
) -> String {
    match why {
        UserFolderRefused::LeftOut(why) => left_out_note(
            &crate::util::tildify(dir),
            why,
            LeftOutPlace::UserFolder,
            write,
        ),
        UserFolderRefused::Link(link) => user_folder_link_note(key, dir, link),
        UserFolderRefused::Sockets => user_folder_sockets_note(key, dir),
        UserFolderRefused::Files(rule) => top_entry_note(dir, rule).unwrap_or_default(),
    }
}

/// Every guarded place a font or theme place that no grant shows must
/// never hold ([`own_place_decision`]): the protected places, the key
/// folders and the credential stores of the home `home`, each under the
/// home as named, under its real place and where it really leads, and
/// SAM's own folders (`sams`), as named and where they lead. The protected
/// places and the credential stores follow `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` ([`protected_places`], [`sensitive_places`]), also
/// where those folders lie outside the home (`XDG_CONFIG_HOME=/data/cfg`).
/// In a private home `~/.git-credentials` kept as a link into
/// `~/.fonts/dots` is hidden nowhere else: the sandbox shows no name of
/// that link to mask.
pub fn guarded_places_everywhere(home: &Path, sams: &[PathBuf]) -> Vec<PathBuf> {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    guarded_places_everywhere_with(home, sams, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`guarded_places_everywhere`] with `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` given.
pub fn guarded_places_everywhere_with(
    home: &Path,
    sams: &[PathBuf],
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> Vec<PathBuf> {
    guarded_places_with(home, sams, config, data, true)
}

/// The places of [`guarded_places_everywhere`] by their names only: each
/// guarded name under the home as named and under its real place, under
/// `XDG_CONFIG_HOME` and `XDG_DATA_HOME` as set and under their real
/// place, and SAM's folders as configured, never where a link at such a
/// name leads. A font or theme place that no grant shows is never bound
/// at or inside one of them ([`own_place_decision`]). Where links lead
/// does not count here: anyone who can write in the home can make
/// `~/.aws` a link to the home, which puts the whole home on
/// [`guarded_places_everywhere`], and every font place lies inside it.
pub fn guarded_places_named(home: &Path, sams: &[PathBuf]) -> Vec<PathBuf> {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    guarded_places_named_with(home, sams, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`guarded_places_named`] with `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
/// given.
pub fn guarded_places_named_with(
    home: &Path,
    sams: &[PathBuf],
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> Vec<PathBuf> {
    guarded_places_with(home, sams, config, data, false)
}

/// The guarded places of [`guarded_places_everywhere`] (`leads`: also
/// where each one really leads) or of [`guarded_places_named`].
fn guarded_places_with(
    home: &Path,
    sams: &[PathBuf],
    config: Option<PathBuf>,
    data: Option<PathBuf>,
    leads: bool,
) -> Vec<PathBuf> {
    let homes = [home.to_path_buf(), resolve(home)];
    let rels = protected_places_with(home, config.clone(), data.clone())
        .into_iter()
        .chain(sensitive_places_with(home, config.clone(), data.clone()))
        .chain([".ssh".to_string(), ".gnupg".to_string()]);
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |at: PathBuf| {
        let real = leads.then(|| resolve(&at));
        for g in real.into_iter().chain([at]) {
            if !out.contains(&g) {
                out.push(g);
            }
        }
    };
    for rel in rels {
        for h in &homes {
            add(h.join(&rel));
        }
    }
    // Where those folders lie, also outside the home, which the lists
    // above, relative to the home, do not reach: with
    // `XDG_CONFIG_HOME=/data/cfg`, `~/.fonts` made a link to `/data/cfg/gh`
    // in an earlier start with the whole home writable was bound in a
    // private home. As named and where they lead.
    for (dir, default) in [(config, ".config/"), (data, ".local/share/")] {
        let Some(dir) = dir.filter(|d| d.is_absolute()) else {
            continue;
        };
        for p in PROTECTED_RO.iter().chain(SENSITIVE_DOTFILES) {
            if let Some(rest) = p.strip_prefix(default) {
                add(dir.join(rest));
                add(resolve(&dir).join(rest));
            }
        }
    }
    // SAM's own folders, like the places above: as named and where they
    // lead (through a link in the way, also the home kept behind a link:
    // the part that exists is resolved, the rest appended). As named only,
    // a folder named through a link was not guarded where it really is:
    // with the unpack folder set to `~/Apps/sam` and `~/Apps` a link to
    // `/mnt/disk/Apps`, a font folder holding `/mnt/disk/Apps/sam` showed
    // every unpacked app in a private home.
    for s in sams {
        add(s.clone());
    }
    out
}

/// The folders above each of `places` (relative to the home), parents
/// first: `.config` above `.config/fish`, `.local` and `.local/share` above
/// `.local/share/applications`.
pub fn ancestors_of<'a>(places: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in places {
        let parts: Vec<&str> = p.split('/').collect();
        for n in 1..parts.len() {
            let a = parts[..n].join("/");
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out.sort_by_key(|a| a.matches('/').count());
    out
}

/// The places of the home (relative to it) whose change makes the computer
/// run something later: the start places ([`protected_places`]) and the
/// folders above them. The home watch looks at these (with the key folders
/// an app was not given), and "your files" shows an entry at the top of
/// the home that is, holds or lies in one of them read-only ([`TopRules`]).
pub fn start_places_and_folders_above(home: &Path) -> Vec<String> {
    let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
    start_places_and_folders_above_with(home, var("XDG_CONFIG_HOME"), var("XDG_DATA_HOME"))
}

/// [`start_places_and_folders_above`] with `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` given.
pub fn start_places_and_folders_above_with(
    home: &Path,
    config: Option<PathBuf>,
    data: Option<PathBuf>,
) -> Vec<String> {
    let places = protected_places_with(home, config, data);
    let above = ancestors_of(places.iter().map(String::as_str));
    let mut out = places;
    for a in above {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// What "your files" (`filesystem.files`) does with an entry at the top of
/// the home whose name does not start with a dot ([`TopRules::entry`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopEntry {
    /// Shown at the access "your files" sets.
    Shown,
    /// Shown read-only as a whole (the rule for start places): it is, holds
    /// or lies in a start place or a folder above one
    /// ([`start_places_and_folders_above`]), as named or where it really
    /// is, or holds a link on the way to one: `~/bin`, or `~/dotfiles`
    /// where `~/.bashrc` is a link into it. The place, as SAM names it.
    ReadOnly { place: PathBuf, how: Touch },
    /// Shown read-only as a whole because it is, or holds, where a hidden
    /// name at the top of the home that is a link really leads, or a link
    /// on its way: every hidden name there is a setting, kept here
    /// (`~/dotfiles` where `~/.vim` is a link into it). The hidden name.
    Setting { place: PathBuf, how: Touch },
    /// Left out as a whole (the rule for passwords, keys and SAM's
    /// folders): it is, holds or lies in a password
    /// file or folder ([`sensitive_places`]), a key folder (`~/.ssh`,
    /// `~/.gnupg`), a folder where programs keep their settings, data,
    /// state or caches, or one of SAM's own folders ([`Guard`]), or holds a
    /// link on the way to one: `~/snap`, or `~/Sync` where `~/.gnupg` is a
    /// link into it. The place, as SAM names it.
    LeftOut {
        place: PathBuf,
        by: Guard,
        how: Touch,
    },
}

/// What kind of place the rule for passwords, keys and SAM's folders keeps
/// an entry out for ([`TopEntry::LeftOut`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// A password file or folder, or a key folder: by its usual name
    /// (`None`), or where the variable named (`GNUPGHOME`,
    /// `PASSWORD_STORE_DIR`) puts it.
    Secrets(Option<&'static str>),
    /// The folder the variable named (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
    /// `XDG_STATE_HOME`, `XDG_CACHE_HOME`) gives programs for their
    /// settings, data, state or caches, as set or by default (`~/.config`):
    /// what other programs load from there can make them run code.
    Settings(&'static str),
    /// One of SAM's own folders.
    Sams,
}

/// The variables that name the folders where programs keep their settings,
/// data, state and caches, with each folder's place in the home when the
/// variable is not set ([`Guard::Settings`]).
const SETTINGS_VARS: [(&str, &str); 4] = [
    ("XDG_CONFIG_HOME", ".config"),
    ("XDG_DATA_HOME", ".local/share"),
    ("XDG_STATE_HOME", ".local/state"),
    ("XDG_CACHE_HOME", ".cache"),
];

/// The variables that move the key folder and the password folder
/// ([`Guard::Secrets`]).
const SECRET_VARS: [&str; 2] = ["GNUPGHOME", "PASSWORD_STORE_DIR"];

/// How an entry at the top of the home meets a guarded place ([`TopEntry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// It is the place, as named or where the place really is.
    Is,
    /// The place lies inside it.
    Holds,
    /// It lies inside the place (one that leads to the home or a folder
    /// above it).
    LiesIn,
    /// The way to the place leads through a link that it is or holds: an
    /// app that could write there could change where the place is.
    Way,
}

/// The guarded places "your files" judges each entry at the top of the home
/// by, each as named, under the home's real place, where its links lead
/// (also through a link whose target is not there yet, [`follow`]), with
/// its links resolved, and every link on its way where that link really
/// lies: worked out once ([`TopRules::for_host`]) and asked for each entry
/// ([`TopRules::entry`]) and for each user folder only "your files" grants
/// ([`TopRules::folder`]). One rule for the start's plan, which lists the
/// top of the home once per start, and for every question about a single
/// place ([`files_shows`], [`files_user_folder_rule`]), so they never
/// disagree.
///
/// A link on the way counts as the place: with `~/.bashrc` a link to
/// `~/Projects/dots/bashrc` and `~/Projects/dots` a link to `~/.dotfiles`,
/// an app that could write in `~/Projects` could make `dots` a folder of
/// its own holding a `bashrc`, and the next shell would run it. So
/// `~/Projects`, which holds that link, is shown read-only. A link that
/// is the home or a folder above it (`/home` a link to `/var/home`) does
/// not count: every entry lies there.
///
/// These rules decide each entry as a whole at the start, with no
/// run-time window: an entry left out is never mounted, and one shown
/// read-only is a read-only mount of its own, inside which a file replaced
/// stays read-only. A read-only entry also keeps the start from showing a
/// start place writable, so no home watch runs and SAM makes no start
/// place in the person's home for such a start
/// (`StartPlan::writes_start_places`). Hard links are not followed: a
/// second name of a password file inside a visible folder looks like any
/// other file there.
#[derive(Debug, Clone)]
pub struct TopRules {
    home: PathBuf,
    real_home: PathBuf,
    /// The rule for passwords, keys and SAM's folders: each password file
    /// or folder, key folder, folder where programs
    /// keep their settings, data, state or caches, and folder of SAM's, as
    /// named, every place it really is, and its kind.
    secrets: Vec<(PathBuf, Forms, Guard)>,
    /// The rule for start places: each start place and folder above one,
    /// as named and every
    /// place it really is.
    starts: Vec<(PathBuf, Forms)>,
    /// A folder where programs keep their settings, data, state or caches
    /// that is the home itself or a folder above it, with the variable that
    /// names it (`XDG_CONFIG_HOME=$HOME`): every entry at the top lies in
    /// it, so "your files" shows none ([`TopRules::top_left_out`]).
    top_out: Option<(&'static str, PathBuf)>,
    /// Each hidden name at the top of the home that is a link, as named and
    /// every place it really is ([`TopRules::with_hidden_links`]).
    hidden: Vec<(PathBuf, Forms)>,
}

/// Every name of a guarded place ([`guarded_forms`]).
#[derive(Debug, Clone)]
struct Forms {
    /// As named, under the home's real place, where its links lead and
    /// with its links resolved.
    at: Vec<PathBuf>,
    /// Each link on its way, where it really lies, that is not the home or
    /// a folder above it.
    links: Vec<PathBuf>,
}

/// How a place by every name it has (`forms`) touches a guarded place by
/// every name it has (`g`): is it, holds it or lies in it, or else is or
/// holds a link on its way ([`TopRules`]). A place that lies in such a link
/// does not count: what it holds cannot change the link.
fn touch(forms: &[PathBuf], g: &Forms) -> Option<Touch> {
    let pairs = || forms.iter().flat_map(|e| g.at.iter().map(move |f| (e, f)));
    if pairs().any(|(e, f)| e == f) {
        Some(Touch::Is)
    } else if pairs().any(|(e, f)| f.starts_with(e)) {
        Some(Touch::Holds)
    } else if pairs().any(|(e, f)| e.starts_with(f)) {
        Some(Touch::LiesIn)
    } else if forms
        .iter()
        .any(|e| g.links.iter().any(|l| l.starts_with(e)))
    {
        Some(Touch::Way)
    } else {
        None
    }
}

/// Every name the place `at` has ([`TopRules`]): as named, under the home's
/// real place `real_home`, where its links lead, with its links resolved,
/// and each link on its way that is not the home or a folder above it.
fn guarded_forms(home: &Path, real_home: &Path, at: &Path) -> Forms {
    let mut v = vec![at.to_path_buf()];
    let way = follow(at);
    let rel = at.strip_prefix(home).map(|r| real_home.join(r)).ok();
    for f in [rel, Some(way.leads), Some(resolve(at))]
        .into_iter()
        .flatten()
    {
        if !v.contains(&f) {
            v.push(f);
        }
    }
    let mut links: Vec<PathBuf> = Vec::new();
    for l in way.links {
        if !(home.starts_with(&l) || real_home.starts_with(&l) || links.contains(&l)) {
            links.push(l);
        }
    }
    Forms { at: v, links }
}

impl TopRules {
    /// The rules for the home of `host` in a start whose own folders are
    /// `sams` ([`sams_folders`]), with the folder variables `host` read
    /// once with its other facts ([`crate::host::FolderVars`]): never the
    /// variables of the program that asks, so a test sets them itself.
    pub fn for_host(host: &HostInfo, sams: &[PathBuf]) -> TopRules {
        TopRules::with_vars(&host.home, sams, &host.folder_vars)
    }

    /// [`TopRules::for_host`] for the start `this` describes: SAM's
    /// folders of that start and the hidden links its one listing of the
    /// top found.
    pub fn for_start(host: &HostInfo, this: &ThisStart) -> TopRules {
        TopRules::for_host(host, &this.sams).with_hidden_links(&this.hidden_links)
    }

    /// The same rules with the hidden names at the top of the home that are
    /// links (`links`, [`hidden_links_among`]): an entry or a user folder
    /// that is or holds where one of them really leads, or a link on its
    /// way, is shown read-only ([`TopEntry::Setting`]). Every hidden name
    /// at the top is a setting, listed or not (`~/.vim`, `~/.emacs.d`):
    /// with read and write, the app could add a plugin that runs outside
    /// the sandbox. One that lies in such a place is not touched by it (a
    /// hidden link to the home itself does not make every entry
    /// read-only).
    pub fn with_hidden_links(mut self, links: &[PathBuf]) -> TopRules {
        self.hidden = links
            .iter()
            .map(|at| (at.clone(), guarded_forms(&self.home, &self.real_home, at)))
            .collect();
        self
    }

    /// The rules with `XDG_CONFIG_HOME` and `XDG_DATA_HOME` given, and no
    /// other of those variables set.
    pub fn with(
        home: &Path,
        sams: &[PathBuf],
        config: Option<PathBuf>,
        data: Option<PathBuf>,
    ) -> TopRules {
        let mut vars = crate::host::FolderVars::default();
        for (name, value) in [("XDG_CONFIG_HOME", config), ("XDG_DATA_HOME", data)] {
            if let Some(v) = value {
                vars = vars.with(name, v);
            }
        }
        TopRules::with_vars(home, sams, &vars)
    }

    /// The rules with the folder variables `vars`.
    pub fn with_vars(home: &Path, sams: &[PathBuf], vars: &crate::host::FolderVars) -> TopRules {
        let var = |v: &str| vars.get(v);
        let config = var("XDG_CONFIG_HOME");
        let data = var("XDG_DATA_HOME");
        let real_home = resolve(home);
        let forms = |at: &Path| -> Forms { guarded_forms(home, &real_home, at) };
        let mut secrets: Vec<(PathBuf, Forms, Guard)> = Vec::new();
        // First the folders the variables name, so that a note names the
        // variable: the key folder and the password folder where their
        // variables put them (`PASSWORD_STORE_DIR=~/Sync/pass`), then the
        // folders where programs keep their settings, data, state and
        // caches, as set or by default: other programs load code from
        // there (`~/mpv/scripts` with `XDG_CONFIG_HOME=$HOME`). One that is
        // the home or a folder above it holds every entry at the top: none
        // is shown.
        for v in SECRET_VARS {
            if let Some(at) = var(v).filter(|d| d.is_absolute()) {
                secrets.push((at.clone(), forms(&at), Guard::Secrets(Some(v))));
            }
        }
        let mut top_out = None;
        for (v, default) in SETTINGS_VARS {
            let at = var(v)
                .filter(|d| d.is_absolute())
                .unwrap_or_else(|| home.join(default));
            let f = forms(&at);
            if f.at
                .iter()
                .any(|g| home.starts_with(g) || real_home.starts_with(g))
            {
                top_out = top_out.or(Some((v, at)));
                continue;
            }
            secrets.push((at, f, Guard::Settings(v)));
        }
        // The folders `XDG_CONFIG_DIRS` and `XDG_DATA_DIRS` list, where
        // programs also read settings and start entries (`autostart`,
        // `applications`): one that lies in the home is kept out the same
        // way, and one that is the home itself puts them at the top.
        for v in ["XDG_CONFIG_DIRS", "XDG_DATA_DIRS"] {
            for at in vars.list(v) {
                let f = forms(at);
                let is_home = f.at.iter().any(|g| g == home || *g == real_home);
                let in_home =
                    f.at.iter()
                        .any(|g| g.starts_with(home) || g.starts_with(&real_home));
                if is_home {
                    top_out = top_out.or(Some((v, at.clone())));
                } else if in_home {
                    secrets.push((at.clone(), f, Guard::Settings(v)));
                }
            }
        }
        let stores = sensitive_places_with(home, config.clone(), data.clone())
            .into_iter()
            .chain([".ssh".to_string(), ".gnupg".to_string()])
            .map(|rel| home.join(rel));
        // Where those folders lie outside the home too, as the font rule
        // judges them ([`guarded_places_everywhere`]): with
        // `XDG_CONFIG_HOME=/data/cfg` and `/data/cfg` a link to `~/Sync/cfg`,
        // `~/Sync` holds the GitHub tool's token.
        let outside = |list: &[&str]| -> Vec<PathBuf> {
            let mut v = Vec::new();
            for (dir, default) in [(&config, ".config/"), (&data, ".local/share/")] {
                let Some(dir) = dir.as_ref().filter(|d| d.is_absolute()) else {
                    continue;
                };
                for p in list {
                    if let Some(rest) = p.strip_prefix(default) {
                        v.push(dir.join(rest));
                    }
                }
            }
            v
        };
        for at in stores.chain(outside(SENSITIVE_DOTFILES)) {
            secrets.push((at.clone(), forms(&at), Guard::Secrets(None)));
        }
        for s in sams {
            secrets.push((s.clone(), forms(s), Guard::Sams));
        }
        let starts = start_places_and_folders_above_with(home, config.clone(), data.clone())
            .into_iter()
            .map(|rel| home.join(rel))
            .chain(outside(PROTECTED_RO))
            .map(|at| (at.clone(), forms(&at)))
            .collect();
        TopRules {
            home: home.to_path_buf(),
            real_home,
            secrets,
            starts,
            top_out,
            hidden: Vec::new(),
        }
    }

    /// The variable and the folder it names when that folder, where
    /// programs keep their settings, data, state or caches, is the home
    /// itself or a folder above it: then "your files" shows no entry at the
    /// top of the home, only the user folders, each by its own rule
    /// ([`TopRules::folder`]).
    pub fn top_left_out(&self) -> Option<(&'static str, &Path)> {
        self.top_out.as_ref().map(|(v, at)| (*v, at.as_path()))
    }

    /// The rule for the entry `name` at the top of the home, a folder or a
    /// file there (a link at the top is made anew as a link and shows only
    /// what the rule of where it leads shows). Left out where a settings
    /// folder is the home itself or above it ([`TopRules::top_left_out`]).
    pub fn entry(&self, name: &std::ffi::OsStr) -> TopEntry {
        if let Some((v, at)) = &self.top_out {
            return TopEntry::LeftOut {
                place: at.clone(),
                by: Guard::Settings(v),
                how: Touch::LiesIn,
            };
        }
        self.place(&[self.home.join(name), self.real_home.join(name)])
    }

    /// The rule for the user folder at `dir` that only "your files" grants
    /// ([`files_user_folder_rule`]), judged where it is as named, where its
    /// links lead and with its links resolved, by the rules of an entry,
    /// wherever it is: inside the home or outside it.
    pub fn folder(&self, dir: &Path) -> TopEntry {
        let mut forms = vec![dir.to_path_buf()];
        for f in [follow(dir).leads, resolve(dir)] {
            if !forms.contains(&f) {
                forms.push(f);
            }
        }
        self.place(&forms)
    }

    /// Whether a place by every name it has (`forms`) is, holds or lies in
    /// a password file or folder, a key folder (also where `GNUPGHOME` or
    /// `PASSWORD_STORE_DIR` puts it, and under an `XDG_CONFIG_HOME` outside
    /// the home) or one of SAM's own folders: the rule for passwords, keys
    /// and SAM's folders without the folders for settings, data, state and
    /// caches, which hold every start place under `~/.config`. A read-only
    /// grant of a start place is asked this, since reading a start file
    /// cannot make anything run but reading a secret can
    /// ([`crate::risk::reads_only_a_start_place`]).
    pub fn touches_secrets(&self, forms: &[PathBuf]) -> bool {
        self.secrets
            .iter()
            .filter(|(_, _, by)| !matches!(by, Guard::Settings(_)))
            .any(|(_, g, _)| touch(forms, g).is_some())
    }

    /// Whether a place by every name it has (`forms`) is or lies in one of
    /// the places of [`TopRules::touches_secrets`]: a password file or
    /// folder, a key folder or one of SAM's own folders. A folder that
    /// only holds one does not count. The window suggests no such folder
    /// for a typed name (plan decision 7, [`folder_suggestions_in`]).
    pub fn in_secrets(&self, forms: &[PathBuf]) -> bool {
        self.secrets
            .iter()
            .filter(|(_, _, by)| !matches!(by, Guard::Settings(_)))
            .any(|(_, g, _)| matches!(touch(forms, g), Some(Touch::Is | Touch::LiesIn)))
    }

    /// The rule for a place by every name it has (`forms`: as named, where
    /// it really is): the rule for passwords, keys and SAM's folders first,
    /// then the rule for start places, then the hidden settings kept
    /// elsewhere. The place touches a guarded one where it is, holds or lies
    /// in it, in any of their forms, or is or holds a link on its way
    /// ([`Touch::Way`]); a hidden setting only where the place is or holds
    /// it.
    pub fn place(&self, forms: &[PathBuf]) -> TopEntry {
        let touch = |g: &Forms| touch(forms, g);
        for (at, g, by) in &self.secrets {
            if let Some(how) = touch(g) {
                return TopEntry::LeftOut {
                    place: at.clone(),
                    by: *by,
                    how,
                };
            }
        }
        for (at, g) in &self.starts {
            if let Some(how) = touch(g) {
                return TopEntry::ReadOnly {
                    place: at.clone(),
                    how,
                };
            }
        }
        for (at, g) in &self.hidden {
            let is = forms.iter().any(|e| g.at.contains(e));
            let holds = forms.iter().any(|e| g.at.iter().any(|f| f.starts_with(e)));
            let way = forms
                .iter()
                .any(|e| g.links.iter().any(|l| l.starts_with(e)));
            let how = match (is, holds, way) {
                (true, _, _) => Touch::Is,
                (_, true, _) => Touch::Holds,
                (_, _, true) => Touch::Way,
                _ => continue,
            };
            return TopEntry::Setting {
                place: at.clone(),
                how,
            };
        }
        TopEntry::Shown
    }
}

/// The entry at the top of the home of `host` that `at` is or lies in, when
/// "your files" binds that entry by itself: a name that does not start
/// with a dot, a folder or a file there now (never a link, which is made
/// anew as a link, nor a socket, a named pipe or a device, which are left
/// out), and not the place of a user folder, which its own code shows
/// ([`crate::permissions::FilesystemPerms::user_folder`]). Named under the
/// form of the home `at` is given in (as named, or where the home really
/// is). Only the one entry is looked at: the home is not listed.
pub fn visible_top_entry(host: &HostInfo, at: &Path) -> Option<PathBuf> {
    let home = &host.home;
    let real_home = resolve(home);
    let (base, rel) = match at.strip_prefix(home) {
        Ok(rel) => (home.clone(), rel),
        Err(_) => (real_home.clone(), at.strip_prefix(&real_home).ok()?),
    };
    let Some(Component::Normal(name)) = rel.components().next() else {
        return None;
    };
    if name.to_string_lossy().starts_with('.') {
        return None;
    }
    let kind = std::fs::symlink_metadata(home.join(name)).ok()?.file_type();
    if !(kind.is_dir() || kind.is_file()) {
        return None;
    }
    let user_folder = XDG_DIR_KEYS.iter().any(|k| {
        host.xdg_dir(k)
            .is_some_and(|d| d == home.join(name) || d == real_home.join(name))
    });
    (!user_folder).then(|| base.join(name))
}

/// What "your files" shows at the place `at` in a start with the
/// permissions `p`, SAM's own folders and the hidden links at the top that
/// `this` start found, judged as the start's plan judges the entry it lies
/// in ([`visible_top_entry`], [`TopRules`]), without listing the home:
/// `Some(true)` writable, `Some(false)` read-only, `None` not at all. What
/// the plan adds at the start (a clash with the app's own file of that
/// name, a link's target outside the home) is not asked here: such a place
/// counts as shown by its entry, or not at all.
pub fn files_shows(
    p: &PermissionSet,
    host: &HostInfo,
    at: &Path,
    this: &ThisStart,
) -> Option<bool> {
    files_shows_by(p, host, at, || TopRules::for_start(host, this))
}

/// [`files_shows`] with the rules of the start (`rules`, what
/// [`TopRules::for_start`] builds) given, built once by one that asks
/// about many places of one start, as the sandbox check does for each
/// entry at the top of the home.
pub fn files_shows_with(
    p: &PermissionSet,
    host: &HostInfo,
    at: &Path,
    rules: &TopRules,
) -> Option<bool> {
    files_shows_by(p, host, at, || rules)
}

/// [`files_shows`], the rules of the start built only where they decide.
fn files_shows_by<R: std::borrow::Borrow<TopRules>>(
    p: &PermissionSet,
    host: &HostInfo,
    at: &Path,
    rules: impl FnOnce() -> R,
) -> Option<bool> {
    let fs = &p.filesystem;
    if !fs.files.is_granted() {
        return None;
    }
    let entry = visible_top_entry(host, at)?;
    let name = entry.file_name()?;
    match rules().borrow().entry(name) {
        TopEntry::Shown => Some(fs.files == Access::Rw),
        TopEntry::ReadOnly { .. } | TopEntry::Setting { .. } => Some(false),
        TopEntry::LeftOut { .. } => None,
    }
}

/// What "your files" shows where a link at the top of the home leads: the
/// start makes the link anew and binds that place at its own place only
/// where [`top_link_target`] answers [`TopLinkTarget::Shown`]. The start
/// and the sandbox check judge each link at the top by this one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopLinkTarget {
    /// The place lies in the home: it is shown only as the entry or user
    /// folder it leads into shows it.
    InHome,
    /// Left out by the rule of an extra folder reached through a link
    /// ([`linked_place_left_out`]).
    LeftOut(LeftOut),
    /// It would show more than your files ([`top_link_refused`]).
    Refused,
    /// It is not there, or its name is not text.
    Missing,
    /// Bound at its own place.
    Shown,
}

/// How the start shows the place `leads` ([`follow`]) where the link `at`
/// at the top of the home of `host` leads, in a start with the permissions
/// `p`, the top rules `rules`, SAM's folders `sams` and the places `this`
/// start shows writable.
pub fn top_link_target(
    p: &PermissionSet,
    host: &HostInfo,
    at: &Path,
    leads: &Path,
    rules: &TopRules,
    sams: &[PathBuf],
    this: &ThisStart,
) -> TopLinkTarget {
    let home = &host.home;
    if leads.starts_with(home) || leads.starts_with(resolve(home)) {
        return TopLinkTarget::InHome;
    }
    let rw = p.filesystem.files == Access::Rw;
    if let Some(why) = linked_place_left_out(p, host, at, rw, this) {
        return TopLinkTarget::LeftOut(why);
    }
    if top_link_refused(leads, home, rules, sams) {
        return TopLinkTarget::Refused;
    }
    if leads.to_str().is_none() || !leads.exists() {
        return TopLinkTarget::Missing;
    }
    TopLinkTarget::Shown
}

/// Whether the place `leads` where a link at the top of the home `home`
/// leads would show more than your files: a system folder, the home or a
/// folder above it ([`user_folder_place`]), SAM's folders `sams`, or a
/// place the top rules `rules` guard (passwords, keys, start files, a
/// hidden setting kept elsewhere).
pub fn top_link_refused(leads: &Path, home: &Path, rules: &TopRules, sams: &[PathBuf]) -> bool {
    user_folder_place(leads, home).is_none()
        || inside_sams_folders(leads, sams)
        || rules.place(&[leads.to_path_buf(), resolve(leads)]) != TopEntry::Shown
}

/// What SAM says after a run about the file or folder `name` that the app
/// saved directly at the top of its home with "your files": it lands in the
/// app's own home, not in the person's (the launch log and the start's
/// record).
pub fn saved_at_top_note(name: &str) -> String {
    crate::i18n::trf(
        "The app saved {name} directly in its home folder; it is in Files This App Saved.",
        &[("name", &name)],
    )
}

/// The most names of files and folders saved at the top of the app's home
/// that a start's record and its launch log keep; the rest are counted.
/// The app chooses how many it makes, and the record the app page reads
/// stays small.
pub const SAVED_AT_TOP_KEPT: usize = 100;

/// The names `names` of what the app saved at the top, cut to the first
/// [`SAVED_AT_TOP_KEPT`], and how many more there were.
pub fn kept_saved_at_top(mut names: Vec<String>) -> (Vec<String>, usize) {
    let more = names.len().saturating_sub(SAVED_AT_TOP_KEPT);
    names.truncate(SAVED_AT_TOP_KEPT);
    (names, more)
}

/// What SAM says about the `n` files or folders the app saved at the top
/// beyond those it names (the launch log and the app page).
pub fn saved_at_top_more_note(n: usize) -> String {
    crate::i18n::trn(
        "It saved {n} more file or folder there.",
        "It saved {n} more files or folders there.",
        n as u64,
        &[],
    )
}

/// What a start says about the entry `entry` at the top of the home that
/// "your files" leaves out or shows read-only by its rule `rule`
/// ([`TopEntry`]); nothing for one it shows.
pub fn top_entry_note(entry: &Path, rule: &TopEntry) -> Option<String> {
    use crate::i18n::trf;
    let e = crate::util::tildify(entry);
    let at = |place: &Path| crate::util::tildify(place);
    Some(match rule {
        TopEntry::Shown => return None,
        TopEntry::LeftOut {
            by: Guard::Sams,
            how: Touch::Is,
            ..
        } => trf(
            "SAM does not show {entry}: it is one of SAM's own folders, which apps never see.",
            &[("entry", &e)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Sams,
            how: Touch::Holds,
        } => trf(
            "SAM does not show {entry}: it holds {place}, one of SAM's own folders, which apps never see.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Sams,
            how: Touch::LiesIn,
        } => trf(
            "SAM does not show {entry}: it lies in {place}, one of SAM's own folders, which apps never see.",
            &[("entry", &e), ("place", &at(place))],
        ),
        // A link on the way to the guarded place lies there: the app could
        // change where the place is.
        TopEntry::LeftOut {
            place,
            by: Guard::Sams,
            how: Touch::Way,
        } => trf(
            "SAM does not show {entry}: the way to {place}, one of SAM's own folders, leads through a link there, which the app could change.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Settings(v),
            how: Touch::Way,
        } => trf(
            "SAM does not show {entry}: the way to {place}, which {var} names as the folder where programs keep their settings, data, state or caches, leads through a link there, which the app could change.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Secrets(Some(v)),
            how: Touch::Way,
        } => trf(
            "SAM does not show {entry}: the way to {place}, which {var} names as the folder where keys or passwords are kept, leads through a link there, which the app could change.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            how: Touch::Way,
            ..
        } => trf(
            "SAM does not show {entry}: the way to {place}, where passwords or keys are kept, leads through a link there, which the app could change.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::ReadOnly {
            place,
            how: Touch::Way,
        } if user_dirs_file(place) => trf(
            "SAM shows {entry} read-only: the way to {place}, from which programs read where your folders are, leads through a link there.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::ReadOnly {
            place,
            how: Touch::Way,
        } => trf(
            "SAM shows {entry} read-only: the way to {place}, which can make your computer run programs, leads through a link there.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::LeftOut {
            by: Guard::Settings(v),
            how: Touch::Is,
            ..
        } => trf(
            "SAM does not show {entry}: {var} names it as the folder where programs keep their settings, data, state or caches, and what other programs load from there can make them run code.",
            &[("entry", &e), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Settings(v),
            how: Touch::Holds,
        } => trf(
            "SAM does not show {entry}: it holds {place}, which {var} names as the folder where programs keep their settings, data, state or caches.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Settings(v),
            how: Touch::LiesIn,
        } => trf(
            "SAM does not show {entry}: it lies in {place}, which {var} names as the folder where programs keep their settings, data, state or caches.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut {
            by: Guard::Secrets(Some(v)),
            how: Touch::Is,
            ..
        } => trf(
            "SAM does not show {entry}: {var} names it as the folder where keys or passwords are kept.",
            &[("entry", &e), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Secrets(Some(v)),
            how: Touch::Holds,
        } => trf(
            "SAM does not show {entry}: it holds {place}, which {var} names as the folder where keys or passwords are kept.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut {
            place,
            by: Guard::Secrets(Some(v)),
            how: Touch::LiesIn,
        } => trf(
            "SAM does not show {entry}: it lies in {place}, which {var} names as the folder where keys or passwords are kept.",
            &[("entry", &e), ("place", &at(place)), ("var", v)],
        ),
        TopEntry::LeftOut { how: Touch::Is, .. } => trf(
            "SAM does not show {entry}: programs keep passwords or keys there. Grant it as an extra folder if the app needs it.",
            &[("entry", &e)],
        ),
        TopEntry::LeftOut {
            place,
            how: Touch::Holds,
            ..
        } => trf(
            "SAM does not show {entry}: it holds {place}, where passwords or keys are kept. Grant it as an extra folder if the app needs it.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::LeftOut {
            place,
            how: Touch::LiesIn,
            ..
        } => trf(
            "SAM does not show {entry}: it lies in {place}, where passwords or keys are kept.",
            &[("entry", &e), ("place", &at(place))],
        ),
        // The file that names the user folders runs nothing; programs read
        // from it where your folders are.
        TopEntry::ReadOnly {
            place,
            how: Touch::Is,
        } if user_dirs_file(place) => trf(
            "SAM shows {entry} read-only: programs read from it where your folders are.",
            &[("entry", &e)],
        ),
        TopEntry::ReadOnly {
            place,
            how: Touch::Holds,
        } if user_dirs_file(place) => trf(
            "SAM shows {entry} read-only: it holds {place}, from which programs read where your folders are.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::ReadOnly { how: Touch::Is, .. } => trf(
            "SAM shows {entry} read-only: what it holds can make your computer run programs.",
            &[("entry", &e)],
        ),
        TopEntry::ReadOnly {
            place,
            how: Touch::Holds,
        } => trf(
            "SAM shows {entry} read-only: it holds {place}, which can make your computer run programs.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::ReadOnly {
            place,
            how: Touch::LiesIn,
        } => trf(
            "SAM shows {entry} read-only: it lies in {place}, which can make your computer run programs.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::Setting {
            place,
            how: Touch::Way,
        } => trf(
            "SAM shows {entry} read-only: the way to your hidden setting {place} leads through a link there.",
            &[("entry", &e), ("place", &at(place))],
        ),
        TopEntry::Setting { place, .. } => trf(
            "SAM shows {entry} read-only: your hidden setting {place} is kept there.",
            &[("entry", &e), ("place", &at(place))],
        ),
    })
}

/// Whether the guarded place `place` is the file that names the user
/// folders (`user-dirs.dirs`), which no program runs.
fn user_dirs_file(place: &Path) -> bool {
    place.file_name() == Some(std::ffi::OsStr::new("user-dirs.dirs"))
}

/// What a start says when "your files" shows no entry at the top of the
/// home because the variable `var` names the home itself, or a folder
/// above it, as the folder `place` where programs keep their settings,
/// data, state or caches ([`TopRules::top_left_out`]).
pub fn top_left_out_note(var: &str, place: &Path) -> String {
    crate::i18n::trf(
        "SAM shows no file or folder at the top of your home folder: the folder {var} names, {place}, is your home folder or holds it, so other programs keep their settings, data, state or caches among your files there. Your user folders are shown by their own rules.",
        &[("var", &var), ("place", &crate::util::tildify(place))],
    )
}

/// The places of the home (relative to it) that SAM shows an app with the
/// permissions `p` on its own, read-only: the fonts, the fonts settings
/// and, with `advanced.host_themes` and without the whole home, the theme
/// files. Each only where neither it nor a folder on its way in the home
/// is a link ([`own_place_decision`]). The sandbox, its check and the app
/// page take the same list.
pub fn own_home_places(p: &PermissionSet) -> Vec<&'static str> {
    let mut own: Vec<&'static str> = vec![".local/share/fonts", ".fonts", ".config/fontconfig"];
    if p.advanced.host_themes && !p.filesystem.home {
        own.extend(THEME_FILES);
    }
    own
}

/// Host theme configuration (read-only) when `advanced.host_themes` is on.
pub const THEME_FILES: &[&str] = &[
    ".config/gtk-3.0",
    ".config/gtk-4.0",
    ".gtkrc-2.0",
    ".config/kdeglobals",
    ".config/Trolltech.conf",
    ".config/qt5ct",
    ".config/qt6ct",
    ".config/Kvantum",
    ".config/breezerc",
    ".config/kcminputrc",
    ".icons",
    ".local/share/icons",
    ".themes",
    ".local/share/themes",
    ".config/xsettingsd",
    ".local/share/color-schemes",
];

/// A link on the way to a place SAM shows on its own ([`own_place_way`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPlaceLink {
    /// The link, under the home as the person names it (`~/.config`).
    pub link: PathBuf,
    /// Whether the place can be reached through the link.
    pub exists: bool,
    /// Where the link leads, every link followed ([`follow`]).
    pub leads: PathBuf,
    /// What the link itself says (`dotfiles/config`): named for a link
    /// that leads nowhere now.
    pub says: PathBuf,
}

/// The way from the home to a place SAM shows on its own
/// ([`own_place_way`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnPlaceWay {
    /// No part below the home's real place is a link: every folder on the
    /// way is a real folder, and the place a folder or a regular file.
    Plain,
    /// A part is missing, a part on the way is no folder, or the place is
    /// neither a folder nor a regular file (a named pipe, a socket, a
    /// device): nothing to bind. Also a link on the way behind which the
    /// place does not exist.
    Missing,
    /// The place itself, or a folder on its way below the home's real
    /// place, is this link.
    Link(OwnPlaceLink),
}

/// The way from the home `home` to its place `rel` (one of SAM's fixed
/// names, never with `..` or `.`), one part at a time from the home's
/// real place, never following a link ([`OwnPlaceWay`]). A link that
/// holds the home itself (`/home/u` a link to `/data/u`, or Fedora
/// Atomic's `/home` a link to `/var/home`) is part of the home's real
/// place and never counts: such a home keeps its fonts. Below it, a link
/// counts whoever made it and wherever it leads: anyone who can write in
/// the home (another app with the whole home writable, or an earlier
/// start with more rights) can make `~/.fonts` a link to any folder, and
/// a private home would show that folder as the fonts.
pub fn own_place_way(home: &Path, rel: &str) -> OwnPlaceWay {
    let real_home = resolve(home);
    let parts: Vec<Component> = Path::new(rel).components().collect();
    if parts.is_empty() {
        return OwnPlaceWay::Missing;
    }
    let mut prefix = PathBuf::new();
    for (i, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return OwnPlaceWay::Missing;
        };
        prefix.push(name);
        let at = real_home.join(&prefix);
        let Ok(m) = std::fs::symlink_metadata(&at) else {
            return OwnPlaceWay::Missing;
        };
        let last = i + 1 == parts.len();
        if m.file_type().is_symlink() {
            let exists = std::fs::metadata(real_home.join(rel)).is_ok();
            // Nothing to name behind a link on the way that leads
            // nowhere, or to a folder without the place.
            if !last && !exists {
                return OwnPlaceWay::Missing;
            }
            return OwnPlaceWay::Link(OwnPlaceLink {
                link: home.join(&prefix),
                exists,
                leads: follow(&at).leads,
                says: std::fs::read_link(&at).unwrap_or_default(),
            });
        }
        let fits = if last {
            m.is_dir() || m.is_file()
        } else {
            m.is_dir()
        };
        if !fits {
            return OwnPlaceWay::Missing;
        }
    }
    OwnPlaceWay::Plain
}

/// What SAM does with a place of the home it shows on its own
/// ([`own_place_decision`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnBind {
    /// Bound read-only.
    Bind,
    /// Not there: nothing to bind, nothing to say.
    Missing,
    /// The place, or a folder on its way in the home, is a link: SAM does
    /// not bind it on its own and names the link.
    Link(OwnPlaceLink),
    /// No grant shows the place at its name, and it holds this guarded
    /// place, by its name or where a link at a guarded name really leads:
    /// SAM binds it only where a grant shows it under another name, which
    /// takes write access away and shows nothing new.
    Holds(PathBuf),
    /// No grant shows the place at its name, and it lies in this guarded
    /// place, by its name: bound as for [`OwnBind::Holds`].
    Inside(PathBuf),
}

/// What SAM does with the place `rel` of the home that it shows on its
/// own (the fonts, the fonts settings, the theme files), read-only:
/// - where the place, or a folder on its way below the home's real place,
///   is a link ([`own_place_way`]), nothing, whoever made the link and
///   wherever it leads, and the start names the link
///   ([`own_place_links_note`]);
/// - where a grant of this start shows the place already at its name
///   (`shown`: the whole home, an extra folder or a user folder above it,
///   an opened folder, a bind of SAM's), a read-only bind where the app
///   reaches it: it shows nothing new, it only takes write access away,
///   and the protections inside come after it. A link at a guarded name
///   that leads into the place (`~/.config/vivaldi` made a link to
///   `~/.config/fontconfig` with an extra writable `~/.config`) cannot
///   knock that bind out;
/// - where no grant shows it at its name (a private home), a read-only
///   bind at its name only when the place lies in no guarded place by its
///   name (`guarded_named`, [`guarded_places_named`]) and holds none, as
///   named or where a link at a guarded name really leads
///   (`guarded_everywhere`, [`guarded_places_everywhere`]):
///   `~/.git-credentials` kept as a link into `~/.fonts/dots` stays
///   hidden, since the private home shows no name of that link where it
///   could be masked. Also where a grant shows the place only under
///   another name: with the home kept behind a link (`/home/u` a link to
///   `/data/u`) and an extra `~/.config`, that grant is recorded at
///   `/data/u/.config`, and a second bind at the home's name in the
///   private home is a mount of its own that the home's protections at
///   `/data/u` never reach ([`OwnBind::Holds`] binds only where the grant
///   shows it).
pub fn own_place_decision(
    host: &HostInfo,
    rel: &str,
    shown: &dyn Fn(&Path) -> bool,
    guarded_named: &[PathBuf],
    guarded_everywhere: &[PathBuf],
) -> OwnBind {
    match own_place_way(&host.home, rel) {
        OwnPlaceWay::Missing => OwnBind::Missing,
        OwnPlaceWay::Link(link) => OwnBind::Link(link),
        OwnPlaceWay::Plain => {
            let named = host.home.join(rel);
            if shown(&named) {
                return OwnBind::Bind;
            }
            let real = resolve(&host.home).join(rel);
            if let Some(g) = guarded_named
                .iter()
                .find(|g| named.starts_with(g) || real.starts_with(g))
            {
                return OwnBind::Inside(g.clone());
            }
            if let Some(g) = guarded_everywhere
                .iter()
                .find(|g| g.starts_with(&named) || g.starts_with(&real))
            {
                return OwnBind::Holds(g.clone());
            }
            OwnBind::Bind
        }
    }
}

/// What the grants of a start show, judged from its permissions alone, as
/// the sandbox records them without the folders opened with the app and
/// SAM's own binds: the whole home as named, the user folders it shows
/// where they really are, the extra read-only folders it does not leave
/// out and the extra writable folders it binds, each at the access the
/// sandbox shows it at. The app page and the sandbox check decide about
/// the fonts and theme files from it ([`own_places_from_settings`]); a
/// test holds it to the sandbox's own answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantsShown {
    /// Each grant where it is recorded, and whether it is writable.
    pub grants: Vec<(PathBuf, bool)>,
}

impl GrantsShown {
    /// The grants of a start with the permissions `p`, with SAM's folders
    /// `sams` ([`sams_folders`]) and what the start adds (`this`).
    pub fn of(p: &PermissionSet, host: &HostInfo, sams: &[PathBuf], this: &ThisStart) -> Self {
        let fs = &p.filesystem;
        let mut grants: Vec<(PathBuf, bool)> = Vec::new();
        if fs.home {
            grants.push((host.home.clone(), fs.home_access == Access::Rw));
        }
        for (key, acc) in user_folder_accesses(p, host, this) {
            let Some(dir) = host.xdg_dir(key).filter(|_| acc.is_granted()) else {
                continue;
            };
            if user_folder_refused(p, host, key, this).is_some() {
                continue;
            }
            if let Some(real) =
                user_folder_place(dir, &host.home).filter(|r| !inside_sams_folders(r, sams))
            {
                grants.push((real, acc == Access::Rw));
            }
        }
        for c in &fs.custom_read {
            let named = crate::util::expand_home(c);
            if linked_place_left_out(p, host, &named, false, this).is_none() {
                grants.push((resolve(&named), false));
            }
        }
        let mut writes: Vec<(PathBuf, bool)> = Vec::new();
        for c in &fs.custom_write {
            let written = crate::util::expand_home(c);
            let bound = resolve(&written);
            if linked_place_left_out(p, host, &written, true, this).is_some() {
                continue;
            }
            let place = start_place_of_bound_write_grant(&written, &bound, &host.home);
            if write_grant_in_sams_folders(&bound, place.as_ref(), sams, &host.home) {
                continue;
            }
            writes.push((bound, place.is_none()));
        }
        // One below a folder the app can already change (shown writable
        // under any of its names, or in SAM's folders) is not bound: the
        // grant above shows it, as the sandbox decides it.
        let all = GrantsShown {
            grants: grants.iter().chain(&writes).cloned().collect(),
        };
        let can_change = |d: &Path| {
            all.names_of(d)
                .iter()
                .any(|c| all.deepest(c).is_some_and(|(_, w)| *w))
                || inside_sams_folders(d, sams)
        };
        grants.extend(
            writes
                .into_iter()
                .filter(|(bound, rw)| !*rw || !bound.parent().is_some_and(can_change)),
        );
        GrantsShown { grants }
    }

    /// The deepest grant that shows `p` by its own path.
    fn deepest(&self, p: &Path) -> Option<&(PathBuf, bool)> {
        self.grants
            .iter()
            .filter(|(g, _)| p.starts_with(g))
            .max_by_key(|(g, _)| g.components().count())
    }

    /// Every name under which a grant shows host path `at`: its own path,
    /// its resolved one and, for a grant kept behind a link, the resolved
    /// one under the grant's own name.
    fn names_of(&self, at: &Path) -> Vec<PathBuf> {
        let real = resolve(at);
        let mut out = vec![at.to_path_buf(), real.clone()];
        for (g, _) in &self.grants {
            let rg = resolve(g);
            if rg != *g {
                if let Ok(rest) = real.strip_prefix(&rg) {
                    out.push(g.join(rest));
                }
            }
        }
        out.retain(|c| self.deepest(c).is_some());
        out
    }

    /// Whether some grant shows host path `at`, under any of its names.
    pub fn shows(&self, at: &Path) -> bool {
        !self.names_of(at).is_empty()
    }

    /// Whether some grant shows host path `at` at that very name, where a
    /// bind of SAM's at that name only narrows it ([`own_place_decision`]).
    pub fn shows_at_name(&self, at: &Path) -> bool {
        self.deepest(at).is_some()
    }

    /// Whether SAM keeps the place `target` (links resolved), behind a
    /// link at a font or theme place, read-only where a grant shows it
    /// writable: strictly inside a writable grant, never the grant's own
    /// place, the home or a folder above it ([`own_place_links_note`]).
    /// Never where a name SAM would bind the target at is not valid text
    /// (always so for a target by such a name): the sandbox makes no such
    /// bind and only names the link, so the start is never stopped by a
    /// planted name.
    pub fn keeps_read_only(&self, home: &Path, target: &Path) -> bool {
        let real_home = resolve(home);
        let at: Vec<PathBuf> = self
            .names_of(target)
            .into_iter()
            .filter(|c| {
                !(home.starts_with(c) || real_home.starts_with(c))
                    && self.deepest(c).is_some_and(|(g, rw)| *rw && g != c)
            })
            .collect();
        !at.is_empty() && at.iter().all(|c| c.to_str().is_some())
    }
}

/// What SAM decides for each place of the home it shows on its own in a
/// start with the permissions `p` ([`own_home_places`],
/// [`own_place_decision`]), judged from the permissions alone
/// ([`GrantsShown`]), with SAM's folders `sams` ([`sams_folders`]). The
/// sandbox check and the app page take it; a start that opens a folder
/// may bind a little more, never show more.
pub fn own_places_from_settings(
    p: &PermissionSet,
    host: &HostInfo,
    sams: &[PathBuf],
    this: &ThisStart,
) -> Vec<(&'static str, OwnBind)> {
    let shown = GrantsShown::of(p, host, sams, this);
    let named = guarded_places_named(&host.home, sams);
    let everywhere = guarded_places_everywhere(&host.home, sams);
    own_home_places(p)
        .into_iter()
        .map(|rel| {
            let d = own_place_decision(
                host,
                rel,
                &|at| shown.shows_at_name(at),
                &named,
                &everywhere,
            );
            (rel, d)
        })
        .collect()
}

/// The note the start writes, and the app page shows, for the places of
/// the home SAM shows on its own that are links in a start with the
/// permissions `p`, judged from the permissions alone
/// ([`own_places_from_settings`], [`own_place_links_note`]).
pub fn own_place_links_note_from_settings(
    p: &PermissionSet,
    host: &HostInfo,
    sams: &[PathBuf],
    this: &ThisStart,
) -> Option<String> {
    let shown = GrantsShown::of(p, host, sams, this);
    let real_home = resolve(&host.home);
    let mut skipped = Vec::new();
    let mut kept: Vec<PathBuf> = Vec::new();
    for (rel, d) in own_places_from_settings(p, host, sams, this) {
        let OwnBind::Link(link) = d else {
            continue;
        };
        if link.exists {
            let target = resolve(&real_home.join(rel));
            if shown.keeps_read_only(&host.home, &target) && !kept.contains(&target) {
                kept.push(target);
            }
        }
        skipped.push(OwnLinkSkipped {
            rel,
            shown: shown.shows(&host.home.join(rel)),
            link,
        });
    }
    own_place_links_note(host, this, &skipped, &kept)
}

/// A place of the home SAM shows on its own that it does not bind for a
/// link ([`OwnBind::Link`]), for [`own_place_links_note`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnLinkSkipped {
    /// The place, relative to the home.
    pub rel: &'static str,
    /// The link.
    pub link: OwnPlaceLink,
    /// Whether a grant of this start shows the place anyway.
    pub shown: bool,
}

/// `p` with the home `home` written `~`, under its name and under its
/// real place.
fn tilde_in(home: &Path, p: &Path) -> String {
    for h in [home.to_path_buf(), resolve(home)] {
        match p.strip_prefix(&h) {
            Ok(rest) if rest.as_os_str().is_empty() => return "~".into(),
            Ok(rest) => return format!("~/{}", rest.display()),
            Err(_) => {}
        }
    }
    p.display().to_string()
}

/// The one note per start that names every place of the home SAM shows
/// on its own and does not bind for a link (`skipped`), in the order of
/// [`own_home_places`], the places behind one link together: each link
/// and where it leads, a link that leads nowhere now as the link says it,
/// and for a link to where programs outside the sandbox listen that
/// danger ([`leads_to_host_services`], [`passes_host_services`]). It
/// never says the place is hidden: a grant may still show it through the
/// link. It says how to show the files only where no grant shows the
/// place (with the whole home the advice would mislead), and which places
/// behind such links SAM keeps read-only (`kept`) where a writable grant
/// shows them. `None` when nothing was skipped.
pub fn own_place_links_note(
    host: &HostInfo,
    this: &ThisStart,
    skipped: &[OwnLinkSkipped],
    kept: &[PathBuf],
) -> Option<String> {
    if skipped.is_empty() {
        return None;
    }
    let home = &host.home;
    let t = |p: &Path| tilde_in(home, p);
    let mut groups: Vec<(&OwnPlaceLink, Vec<&str>)> = Vec::new();
    for s in skipped {
        match groups.iter_mut().find(|(l, _)| l.link == s.link.link) {
            Some((_, rels)) => rels.push(s.rel),
            None => groups.push((&s.link, vec![s.rel])),
        }
    }
    let items: Vec<String> = groups
        .iter()
        .map(|(l, rels)| {
            let places = rels
                .iter()
                .map(|r| format!("~/{r}"))
                .collect::<Vec<_>>()
                .join(", ");
            let itself = rels.len() == 1 && home.join(rels[0]) == l.link;
            let listen = leads_to_host_services(&l.leads, host, this)
                || follow(&l.link)
                    .links
                    .iter()
                    .any(|k| passes_host_services(k, host, this));
            let target = t(&l.leads);
            let args: &[(&str, &dyn std::fmt::Display)] = &[
                ("place", &places),
                ("places", &places),
                ("link", &t(&l.link)),
                ("target", &target),
            ];
            match (itself, listen) {
                (true, true) => crate::i18n::trf(
                    "{place} (a link to {target}, where programs outside the sandbox listen)",
                    args,
                ),
                (true, false) if !l.exists => crate::i18n::trf(
                    "{place} (a link to {target}, which leads nowhere now)",
                    &[("place", &places), ("target", &l.says.display())],
                ),
                (true, false) => crate::i18n::trf("{place} (a link to {target})", args),
                (false, true) => crate::i18n::trf(
                    "{places} (behind {link}, a link to {target}, where programs outside the sandbox listen)",
                    args,
                ),
                (false, false) => {
                    crate::i18n::trf("{places} (behind {link}, a link to {target})", args)
                }
            }
        })
        .collect();
    let mut note = crate::i18n::trf(
        "SAM does not bind {items} for this app on its own: each is a link, or lies behind a link, in your home, and SAM does not follow such a link for your fonts and theme files.",
        &[("items", &items.join("; "))],
    );
    note.push(' ');
    note.push_str(&crate::i18n::tr(
        "The app still sees what its other folders show there.",
    ));
    if skipped.iter().any(|s| !s.shown) {
        note.push(' ');
        note.push_str(&crate::i18n::tr(
            "If you made the link yourself, keeping the real files at that place lets SAM show them.",
        ));
    }
    if !kept.is_empty() {
        let targets = kept.iter().map(|k| t(k)).collect::<Vec<_>>().join(", ");
        note.push(' ');
        note.push_str(&crate::i18n::trf(
            "SAM keeps {targets} read-only where the app's other folders show them.",
            &[("targets", &targets)],
        ));
    }
    Some(note)
}

/// What the start says about the place `rel` of the home that SAM shows
/// on its own and leaves out for a guarded place ([`OwnBind::Holds`],
/// [`OwnBind::Inside`]); `None` for any other answer.
pub fn own_place_guarded_note(host: &HostInfo, rel: &str, why: &OwnBind) -> Option<String> {
    let path = format!("~/{rel}");
    let place = |g: &Path| tilde_in(&host.home, g);
    match why {
        OwnBind::Holds(g) => Some(crate::i18n::trf(
            "SAM does not bind {path} for this app on its own because it holds {place}, which is or leads to your keys or passwords, a place SAM protects or SAM's own files. The app still sees what its other folders show there.",
            &[("path", &path), ("place", &place(g))],
        )),
        OwnBind::Inside(g) => Some(crate::i18n::trf(
            "SAM does not bind {path} for this app on its own because it lies in {place}, a place SAM protects (your keys or passwords, files the desktop runs, or SAM's own files). The app still sees what its other folders show there.",
            &[("path", &path), ("place", &place(g))],
        )),
        _ => None,
    }
}

/// Which kind of place SAM leaves out ([`left_out_note`]): what to do
/// about a link the person made differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOutPlace {
    /// An extra folder (`filesystem.custom_read`, `custom_write`).
    Extra,
    /// A user folder (Documents, Downloads, …).
    UserFolder,
}

/// What the start says about the place `shown` (as the person wrote it,
/// or `~/.fonts`), a place of the kind `kind`, that SAM leaves out
/// ([`LeftOut`]). For a link the person made, it says how to show its
/// place directly: an extra folder kept alongside the link stays left out
/// (and the sandbox check expects there what the place shows). `write`
/// says the bind was a writable one: for it a link is followed only into
/// what the home, the user folders and the extra read-only folders show
/// writable ([`shows_writable`]), so the place it
/// leads to may still be shown read-only (a read-only home), and the note
/// must not say it is hidden. No note, for a link the app may have planted
/// ([`LeftOut::Link`]) or one to where programs outside the sandbox listen
/// ([`LeftOut::HostServices`]), says the place is hidden, nor that SAM
/// does not show `shown`: SAM only leaves out this one bind, while the
/// folders around it may still show the link, and other extra folders, opened folders and the system's own
/// places the place it leads to (a read-only home shows `~/.fonts`, a link
/// to `/tmp/myfonts`, and `/tmp/myfonts` listed by its real place is shown
/// as written). For a planted link the rule weighs only what the home and
/// the user folders show, for a writable bind also the extra read-only
/// folders (for a user folder the home alone, and for a writable one the
/// other user folders and extra folders set read-only).
pub fn left_out_note(shown: &str, why: &LeftOut, kind: LeftOutPlace, write: bool) -> String {
    let t = crate::util::tildify;
    match why {
        LeftOut::Link(link) => {
            let args: &[(&str, &dyn std::fmt::Display)] = &[("path", &shown), ("link", &t(link))];
            match kind {
                LeftOutPlace::Extra if write => crate::i18n::trf(
                    "SAM leaves out the writable folder {path} for this app because the way there leads through the link {link}, which lies in a folder the app can change, to a place the home, the user folders and the extra read-only folders let the app read at most: the app may have made that link. The app still sees what its other folders show there. If you made the link yourself, list the place it leads to as an extra folder instead of this one.",
                    args,
                ),
                LeftOutPlace::UserFolder if write => crate::i18n::trf(
                    "SAM leaves out the writable user folder {path} for this app because the way there leads through the link {link}, which lies in a folder the app can change, to a place the home does not show writable or one inside another user folder or an extra folder set read-only: the app may have made that link. The app still sees what its other folders show there. If you made the link yourself, set this user folder to the place it leads to in ~/.config/user-dirs.dirs.",
                    args,
                ),
                LeftOutPlace::Extra => crate::i18n::trf(
                    "SAM leaves out the extra folder {path} for this app because the way there leads through the link {link}, which lies in a folder the app can change, to a place the home and the user folders do not show: the app may have made that link. The app still sees what its other folders show there. If you made the link yourself, list the place it leads to as an extra folder instead of this one.",
                    args,
                ),
                LeftOutPlace::UserFolder => crate::i18n::trf(
                    "SAM leaves out the user folder {path} for this app because the way there leads through the link {link}, which lies in a folder the app can change, to a place the home does not show: the app may have made that link. The app still sees what its other folders show there. If you made the link yourself, set this user folder to the place it leads to in ~/.config/user-dirs.dirs.",
                    args,
                ),
            }
        }
        LeftOut::HostServices(place) => {
            let args: &[(&str, &dyn std::fmt::Display)] = &[("path", &shown), ("place", &t(place))];
            match kind {
                LeftOutPlace::Extra if write => crate::i18n::trf(
                    "SAM leaves out the writable folder {path} for this app because it leads through a link to {place}, where programs outside the sandbox listen: through them the app could run commands outside the sandbox. The app still sees what its other folders show there.",
                    args,
                ),
                LeftOutPlace::UserFolder if write => crate::i18n::trf(
                    "SAM leaves out the writable user folder {path} for this app because it leads through a link to {place}, where programs outside the sandbox listen: through them the app could run commands outside the sandbox. The app still sees what its other folders show there.",
                    args,
                ),
                LeftOutPlace::Extra => crate::i18n::trf(
                    "SAM leaves out the extra folder {path} for this app because it leads through a link to {place}, where programs outside the sandbox listen: through them the app could run commands outside the sandbox. The app still sees what its other folders show there.",
                    args,
                ),
                LeftOutPlace::UserFolder => crate::i18n::trf(
                    "SAM leaves out the user folder {path} for this app because it leads through a link to {place}, where programs outside the sandbox listen: through them the app could run commands outside the sandbox. The app still sees what its other folders show there.",
                    args,
                ),
            }
        }
    }
}

/// The most folders the window suggests under an extra-folder field
/// (plan decision 7, owner 2026-12-09).
pub const FOLDER_SUGGESTIONS_MAX: usize = 20;

/// How deep SAM looks below each place for folder suggestions: the
/// folders in the place, and the folders in those.
const FOLDER_SUGGESTIONS_DEPTH: usize = 2;

/// Whether the window suggests folders for the text `text` typed in an
/// extra-folder field (plan decision 7, owner 2026-12-09): only for a
/// name, a text without a leading `/` or `~` once its spaces are trimmed,
/// as the field adds it. A text with a leading `/` or `~` is a path the
/// person writes out; an empty field shows no list. A name added without
/// picking a folder stays refused, as the start reads it relative
/// ([`is_relative_grant`]).
pub fn suggests_folders_for(text: &str) -> bool {
    let t = text.trim();
    !(t.is_empty() || t.starts_with('/') || t.starts_with('~'))
}

/// Where the window looks for folder suggestions: the home `home`, and
/// where drives are mounted for the user `user` (`/run/media/<user>`,
/// `/media/<user>`, `/mnt`). A user name that is not one folder's name
/// names no drive folder. A home of `/` (no home known) is left out: SAM
/// would look through the whole system.
pub fn folder_suggestion_places(home: &Path, user: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if home != Path::new("/") {
        out.push(home.to_path_buf());
    }
    let one_name = !(user.is_empty() || user == "." || user == ".." || user.contains('/'));
    if one_name {
        out.push(Path::new("/run/media").join(user));
        out.push(Path::new("/media").join(user));
    }
    out.push(PathBuf::from("/mnt"));
    out
}

/// Whether a folder named `name` matches the text `text` typed in an
/// extra-folder field: the text gets suggestions
/// ([`suggests_folders_for`]) and the name contains it, its spaces
/// trimmed, ignoring case. The search and the window's list, which keeps
/// only the folders that still match while the field changes, ask this.
pub fn folder_name_matches(name: &str, text: &str) -> bool {
    suggests_folders_for(text) && name.to_lowercase().contains(&text.trim().to_lowercase())
}

/// The folders the window suggests for `text` on this computer
/// ([`folder_suggestions_in`] in [`folder_suggestion_places`]), leaving
/// out SAM's own folders as this SAM keeps them, with its unpack folder
/// `unpack` as the window read it from SAM's settings (empty for the
/// default), and the password and key stores the variables name. It
/// reads folder names and where links lead, and no settings file; it
/// keeps nothing: the window shows them to the person only. It can wait
/// on a slow drive, so the window calls it away from its main thread.
pub fn folder_suggestions(text: &str, unpack: &str) -> Vec<String> {
    if !suggests_folders_for(text) {
        return Vec::new();
    }
    let home = crate::util::home_dir();
    let user = crate::host::user_name(std::env::var("USER").ok(), &home);
    let sams = crate::risk::sams_own_folders_with(&home, unpack);
    let rules = TopRules::with_vars(&home, &sams, &crate::host::FolderVars::from_env());
    folder_suggestions_in(
        text,
        &home,
        &folder_suggestion_places(&home, &user),
        &sams,
        &rules,
    )
}

/// The folders whose name contains `text`, ignoring case
/// ([`folder_name_matches`]), in the places `places`, each two levels
/// deep (plan decision 7, owner 2026-12-09): at most
/// [`FOLDER_SUGGESTIONS_MAX`], the nearest first (the folders in a place
/// before the folders in those; within one level by place, in the order
/// of `places`, then by name), each written as the field takes it, from
/// `~` where it lies in the home `home`. A plain folder reached twice (a
/// drive folder that is a link to another) is listed once, by its first
/// name; a link is listed beside the folder it leads to; the home itself
/// is not listed.
///
/// Left out, and never looked into: hidden folders (a name starting with
/// `.`), SAM's own folders `sams` and what lies in them, as named and
/// where they really are, and the password and key stores of `rules`
/// ([`TopRules::in_secrets`]). A link is listed by its own name when it
/// leads to a folder that is none of these, and never entered, so nothing
/// below a link is listed. A name the field could not hold as it is, or
/// that could pass for another, is left out: one that is not text, holds
/// a control or hidden character ([`crate::util::is_hidden`]: a
/// zero-width space, a direction mark), or starts or ends with a space,
/// which the field trims when the folder is added. Nothing here decides
/// what an app gets: a picked folder passes every check a typed one
/// passes.
pub fn folder_suggestions_in(
    text: &str,
    home: &Path,
    places: &[PathBuf],
    sams: &[PathBuf],
    rules: &TopRules,
) -> Vec<String> {
    if !suggests_folders_for(text) {
        return Vec::new();
    }
    let sams: Vec<PathBuf> = sams.iter().flat_map(|s| [s.clone(), resolve(s)]).collect();
    let real_home = resolve(home);
    let left_out = |forms: &[PathBuf]| {
        forms.iter().any(|p| sams.iter().any(|s| p.starts_with(s))) || rules.in_secrets(forms)
    };
    let shown = |p: &Path| match p.strip_prefix(home) {
        Ok(rest) if home != Path::new("/") => format!("~/{}", rest.display()),
        _ => p.display().to_string(),
    };
    let mut found: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    // Each folder to look into: the index of its place, the folder as
    // written under the place, and where it really is.
    let mut level: Vec<(usize, PathBuf, PathBuf)> = places
        .iter()
        .enumerate()
        .map(|(i, p)| (i, p.clone(), resolve(p)))
        .collect();
    for depth in 0..FOLDER_SUGGESTIONS_DEPTH {
        let deeper = depth + 1 < FOLDER_SUGGESTIONS_DEPTH;
        let mut next = Vec::new();
        // The index of the place, the folder as shown, and where a plain
        // folder is.
        let mut here: Vec<(usize, String, Option<PathBuf>)> = Vec::new();
        for (i, at, real) in &level {
            let Ok(entries) = std::fs::read_dir(at) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name.starts_with('.')
                    || name.trim() != name
                    || name.chars().any(crate::util::is_hidden)
                {
                    continue;
                }
                let path = at.join(name);
                let real_path = real.join(name);
                if left_out(&[path.clone(), real_path.clone()]) {
                    continue;
                }
                let leads = if kind.is_dir() {
                    if deeper {
                        next.push((*i, path.clone(), real_path.clone()));
                    }
                    Some(real_path)
                } else if kind.is_symlink() && std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                    // A link: listed by its own name, never entered.
                    Some(resolve(&path)).filter(|r| !left_out(std::slice::from_ref(r)))
                } else {
                    None
                };
                if let Some(leads) = leads.filter(|r| *r != real_home) {
                    if folder_name_matches(name, text) {
                        // Only a plain folder counts as reached twice: a
                        // link is listed beside the folder it leads to and
                        // never takes its place.
                        let plain = kind.is_dir().then_some(leads);
                        here.push((*i, shown(&path), plain));
                    }
                }
            }
        }
        here.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase()))
                .then_with(|| a.1.cmp(&b.1))
        });
        for (_, s, plain) in here {
            if plain.is_none_or(|r| seen.insert(r)) && !found.contains(&s) {
                found.push(s);
            }
        }
        if found.len() >= FOLDER_SUGGESTIONS_MAX {
            break;
        }
        level = next;
    }
    found.truncate(FOLDER_SUGGESTIONS_MAX);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An extra folder's text is cleaned as SAM stores it (decision 7 of
    /// 2026-11-23): `.` parts, doubled and trailing `/` go; `..` takes back
    /// the folder before it after a plain folder, and after a link goes
    /// back from where the link leads, as Linux reads it; a place in the
    /// home, or in the home's real place, is written from `~`. A relative
    /// text comes back as it is (it stays refused), and cleaning a cleaned
    /// text changes nothing.
    #[test]
    fn an_extra_folder_text_is_cleaned_as_linux_reads_it() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        // A home behind a link, as on Silverblue (/home → /var/home).
        let real_home = root.join("var/home/u");
        std::fs::create_dir_all(real_home.join("work/deep")).unwrap();
        std::fs::create_dir_all(root.join("data/music")).unwrap();
        std::fs::create_dir_all(root.join("data/films")).unwrap();
        symlink(root.join("var/home"), root.join("home")).unwrap();
        let home = root.join("home/u");
        // A link in the home to a folder elsewhere.
        symlink(root.join("data/music"), real_home.join("Music")).unwrap();
        let clean = |text: &str| clean_folder_text(text, &home);
        assert_eq!(clean("~/work/./deep"), "~/work/deep");
        assert_eq!(clean("~/work//deep/"), "~/work/deep");
        assert_eq!(clean("$HOME/work"), "~/work");
        assert_eq!(clean("$HOME"), "~");
        assert_eq!(clean("~"), "~");
        assert_eq!(clean("~/work/deep/../x"), "~/work/x");
        // After a link, `..` goes back from where the link leads.
        assert_eq!(
            clean("~/Music/../films"),
            root.join("data/films").to_str().unwrap()
        );
        // Written through the home's real place, or the home as written.
        assert_eq!(clean(&format!("{}/work/", real_home.display())), "~/work");
        assert_eq!(clean(&format!("{}//work", home.display())), "~/work");
        let outside = format!("{}/./data//music/", root.display());
        assert_eq!(clean(&outside), root.join("data/music").to_str().unwrap());
        // Relative: as it is, refused later.
        assert_eq!(clean("work/../x"), "work/../x");
        assert_eq!(clean("./work"), "./work");
        // Cleaning a cleaned text changes nothing.
        for text in [
            "~/work/./deep",
            "~/Music/../films",
            "~/work/deep/../x",
            &outside,
        ] {
            let once = clean(text);
            assert_eq!(clean(&once), once, "{text}");
        }
    }

    /// Only texts new to their list are cleaned; a text the list held
    /// already keeps its text, also an unclean one an undo brings back,
    /// and a new text that cleans into one the list holds is dropped.
    #[test]
    fn only_folder_texts_new_to_their_list_are_cleaned() {
        let home = Path::new("/home/u");
        let mut before = PermissionSet::default();
        before.filesystem.custom_read = vec!["~/old//".into(), "~/a".into()];
        before.filesystem.custom_write = vec!["~/w/./x".into()];
        let mut after = before.clone();
        after.filesystem.custom_read.push("~/new/./b/".into());
        after.filesystem.custom_read.push("~/a/".into());
        after.filesystem.custom_write.push("~/w//y".into());
        clean_new_folders(&before, &mut after, home);
        assert_eq!(after.filesystem.custom_read, ["~/old//", "~/a", "~/new/b"]);
        assert_eq!(after.filesystem.custom_write, ["~/w/./x", "~/w/y"]);
        // A text read-only before and new to the writable list is new there.
        let mut moved = before.clone();
        moved.filesystem.custom_write.push("~/old//".into());
        clean_new_folders(&before, &mut moved, home);
        assert_eq!(moved.filesystem.custom_write, ["~/w/./x", "~/old"]);
        assert_eq!(moved.filesystem.custom_read, before.filesystem.custom_read);
    }

    /// One call says where a folder is and whether it was found: through
    /// a link to a folder that is there, its real place; through a link
    /// whose target is missing, the link's own place, which a start binds
    /// nothing at; where the way leads, which only remembering reads, is a
    /// call of its own.
    #[test]
    fn the_real_place_says_whether_it_was_found() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir_all(root.join("data/music")).unwrap();
        symlink(root.join("data/music"), root.join("Music")).unwrap();
        symlink(root.join("drive/films"), root.join("Films")).unwrap();
        let found = real_place(&root.join("Music"));
        assert!(found.found);
        assert_eq!(found.resolved, root.join("data/music"));
        assert_eq!(leads_to(&root.join("Music")), root.join("data/music"));
        let missing = real_place(&root.join("Films"));
        assert!(!missing.found);
        assert_eq!(missing.resolved, root.join("Films"));
        assert_eq!(leads_to(&root.join("Films")), root.join("drive/films"));
        assert_eq!(resolve(&root.join("Films")), missing.resolved);
    }

    /// SAM remembers where each extra folder new in a change leads, also a
    /// target missing now (where its way ends); never a folder listed
    /// before (a record from before decision 7), never over an entry, and
    /// never a relative text.
    #[test]
    fn only_folders_new_in_a_change_are_remembered() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir_all(root.join("data/music")).unwrap();
        std::fs::create_dir_all(root.join("data/old")).unwrap();
        symlink(root.join("data/music"), root.join("Music")).unwrap();
        symlink(root.join("drive/films"), root.join("Films")).unwrap();
        symlink(root.join("data/old"), root.join("Old")).unwrap();
        let text = |p: &str| root.join(p).to_str().unwrap().to_string();
        let mut before = PermissionSet::default();
        before.filesystem.custom_read = vec![text("Old")];
        let mut after = before.clone();
        after.filesystem.custom_read.push(text("Music"));
        after.filesystem.custom_write = vec![text("Films"), "rel/x".into(), text("Kept")];
        let mut places = std::collections::BTreeMap::new();
        places.insert(text("Kept"), "/somewhere".to_string());
        remember_new_folders(Some(&before), &after, &mut places);
        assert_eq!(places.get(&text("Music")), Some(&text("data/music")));
        assert_eq!(places.get(&text("Films")), Some(&text("drive/films")));
        assert_eq!(
            places.get(&text("Kept")).map(String::as_str),
            Some("/somewhere")
        );
        assert!(!places.contains_key(&text("Old")));
        assert!(!places.contains_key("rel/x"));
        // A new app: every text is new.
        let mut fresh = std::collections::BTreeMap::new();
        remember_new_folders(None, &after, &mut fresh);
        assert_eq!(fresh.get(&text("Old")), Some(&text("data/old")));
        // Nothing new: nothing changes, nothing is dropped.
        let kept = places.clone();
        remember_new_folders(Some(&after), &before, &mut places);
        assert_eq!(places, kept);
    }

    /// A start compares the place it binds with where the folder led when
    /// it was granted, or, with nothing remembered, with where it is
    /// written in the home's real place: a home behind a link, `~/x/` and
    /// `~/./x` raise no alarm; a re-pointed link does; a place not found is
    /// not compared (owner decision B of 2026-12-09); a place whose name is
    /// not text counts as moved and is not remembered.
    #[test]
    fn a_moved_folder_is_found_on_the_place_the_start_binds() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let real_home = root.join("var/home/u");
        std::fs::create_dir_all(real_home.join("x")).unwrap();
        std::fs::create_dir_all(root.join("data/music")).unwrap();
        std::fs::create_dir_all(root.join("data/docs")).unwrap();
        symlink(root.join("var/home"), root.join("home")).unwrap();
        let home = root.join("home/u");
        symlink(root.join("data/music"), real_home.join("Music")).unwrap();
        let music = root.join("data/music").to_str().unwrap().to_string();
        let moved = |written: &str, remembered: Option<&str>| {
            let named = home.join(written.trim_start_matches("~/"));
            let place = real_place(&named);
            moved_folder(written, &named, true, &place, remembered, &home)
        };
        for written in ["~/x", "~/x/", "~/./x"] {
            assert_eq!(moved(written, None), None, "{written}");
        }
        assert_eq!(moved("~/Music", Some(&music)), None);
        // Re-pointed by another program.
        std::fs::remove_file(real_home.join("Music")).unwrap();
        symlink(root.join("data/docs"), real_home.join("Music")).unwrap();
        let docs = root.join("data/docs").to_str().unwrap().to_string();
        assert_eq!(
            moved("~/Music", Some(&music)),
            Some(crate::model::MovedFolder {
                folder: "~/Music".into(),
                write: true,
                was: Some(music.clone()),
                now: Some(docs.clone()),
            })
        );
        // Nothing remembered (a record from before decision 7): compared
        // with where it is written.
        assert_eq!(
            moved("~/Music", None).and_then(|m| m.now),
            Some(docs.clone())
        );
        // Not found: not compared at this start.
        std::fs::remove_file(real_home.join("Music")).unwrap();
        symlink(root.join("drive/gone"), real_home.join("Music")).unwrap();
        assert_eq!(moved("~/Music", Some(&music)), None);
        // A target whose name is not text: moved, with no place to keep.
        let odd = root.join(std::ffi::OsStr::from_bytes(b"data/\xff"));
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::remove_file(real_home.join("Music")).unwrap();
        symlink(&odd, real_home.join("Music")).unwrap();
        let m = moved("~/Music", Some(&music)).unwrap();
        assert_eq!(m.now, None);
        let line = moved_folder_line(&m, &home);
        assert!(line.contains("not text"), "{line}");
    }

    /// The stop's text and each line name the folder, both places and, in
    /// a line, the new place's risk words; a link's target passes through
    /// `display_safe`, so its own text cannot add lines; more than one
    /// folder is counted, and `sam-jail info` named for the rest.
    #[test]
    fn a_moved_folder_is_named_with_both_places() {
        let home = Path::new("/home/u");
        let m = crate::model::MovedFolder {
            folder: "~/Music".into(),
            write: true,
            was: Some("/data/music".into()),
            now: Some("/data/odd\nname".into()),
        };
        let line = moved_folder_line(&m, home);
        assert!(
            line.contains("~/Music") && line.contains("/data/music"),
            "{line}"
        );
        assert!(!line.contains('\n'), "{line}");
        assert!(line.contains("Think twice"), "{line}");
        let fresh = crate::model::MovedFolder {
            was: None,
            ..m.clone()
        };
        assert!(moved_folder_line(&fresh, home).contains("not yet remembered"));
        let text = moved_folders_message("Probe", "probe-1", &[m.clone(), fresh]);
        assert!(text.contains("Probe") && text.contains("~/Music"), "{text}");
        assert!(text.contains("sam-jail review probe-1"), "{text}");
        assert!(text.contains("1 more extra folder"), "{text}");
        assert!(!text.contains('\n'), "{text}");
    }

    /// A start keeps at most a fixed number of the names the app saved at
    /// the top of its home, in their order, and counts the rest, which the
    /// launch log and the app page name as a number: an app that makes
    /// tens of thousands cannot grow the record the page reads.
    #[test]
    fn the_names_saved_at_the_top_are_kept_to_a_fixed_number() {
        let many: Vec<String> = (0..SAVED_AT_TOP_KEPT + 37)
            .map(|i| format!("f{i:05}"))
            .collect();
        let (kept, more) = kept_saved_at_top(many.clone());
        assert_eq!(kept.len(), SAVED_AT_TOP_KEPT);
        assert_eq!(kept[..], many[..SAVED_AT_TOP_KEPT]);
        assert_eq!(more, 37);
        assert!(saved_at_top_more_note(more).contains("37"));
        let few: Vec<String> = vec!["a".into(), "b".into()];
        assert_eq!(kept_saved_at_top(few.clone()), (few, 0));
    }

    /// The slug a heading gets as a link target on the page: lower case,
    /// letters, digits, `-`, `_` and spaces kept, spaces made `-`.
    fn heading_slug(heading: &str) -> String {
        heading
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' '))
            .map(|c| if c == ' ' { '-' } else { c })
            .collect()
    }

    /// The names in italics (`*X*`) inside every `(see …)` of `text`.
    fn pointers(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(i) = rest.find("(see ") {
            let group = &rest[i + 1..];
            // To the closing parenthesis of this group; a link's `(#…)`
            // inside it opens and closes its own.
            let mut depth = 1;
            let mut end = group.len();
            for (j, c) in group.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let mut parts = group[..end].split('*');
            parts.next();
            // Every second part lies between two stars.
            while let Some(name) = parts.next() {
                out.push(name.to_string());
                parts.next();
            }
            rest = &group[end..];
        }
        out
    }

    /// Whether `text` holds an `R` and two or three digits with no letter
    /// or digit beside them (a private review number).
    fn has_review_number(text: &str) -> bool {
        let c: Vec<char> = text.chars().collect();
        (0..c.len()).any(|i| {
            if c[i] != 'R' || (i > 0 && c[i - 1].is_alphanumeric()) {
                return false;
            }
            let digits = c[i + 1..].iter().take_while(|d| d.is_ascii_digit()).count();
            let after = c.get(i + 1 + digits);
            (2..=3).contains(&digits) && !after.is_some_and(|a| a.is_alphanumeric())
        })
    }

    /// The security page's file rules are numbered once each (F1 to F6,
    /// C1 to C4), each points to where the page says it in full, every
    /// link and every pointer in the section names a heading or a bold
    /// paragraph of the page, and the section holds none of these private
    /// references: an `R` with two or three digits, the words "review
    /// finding" or "roadmap", "decision" with a number, or "chat".
    #[test]
    fn the_file_rules_are_numbered_once_each_and_cite_nothing_private() {
        use crate::file_rules_doc::{one_line, page, rule, section, HEADING};
        let page = page();
        assert_eq!(page.matches(HEADING).count(), 1, "the heading, once");
        let sec = section(&page);
        for id in ["F1", "F2", "F3", "F4", "F5", "F6", "C1", "C2", "C3", "C4"] {
            let mark = format!("- **{id},");
            assert_eq!(sec.matches(&mark).count(), 1, "rule {id}, once");
            let r = rule(&page, id);
            assert!(
                r.contains("](#") || one_line(r).contains("(see *"),
                "rule {id} points to nowhere: {r}"
            );
        }
        let headings: Vec<String> = page
            .lines()
            .filter(|l| l.starts_with('#'))
            .map(|l| l.trim_start_matches('#').trim().to_string())
            .collect();
        let slugs: Vec<String> = headings.iter().map(|h| heading_slug(h)).collect();
        let mut links = 0;
        let mut rest = sec;
        while let Some(i) = rest.find("](#") {
            let after = &rest[i + 3..];
            let end = after.find(')').expect("a link ends");
            let slug = &after[..end];
            assert!(
                slugs.iter().any(|s| s == slug),
                "the link #{slug} names no heading of the page"
            );
            links += 1;
            rest = &after[end..];
        }
        assert!(links > 0, "the section links to its homes");
        let flat_page = one_line(&page);
        let flat = one_line(sec);
        let names = pointers(&flat);
        assert!(
            names.len() > 9,
            "the section points to its homes: {names:?}"
        );
        for name in names {
            let bold = ['*', '.', ':']
                .iter()
                .any(|end| flat_page.contains(&format!("**{name}{end}")));
            assert!(
                bold || headings.contains(&name),
                "the pointer *{name}* names no bold paragraph or heading of the page"
            );
        }
        assert!(!has_review_number(sec), "a review number");
        let lower = flat.to_lowercase();
        for word in ["review finding", "roadmap"] {
            assert!(!lower.contains(word), "{word:?} in the section");
        }
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        assert!(!words.contains(&"chat"), "a chat in the section");
        assert!(
            !words
                .windows(2)
                .any(|w| w[0] == "decision" && w[1].starts_with(|c: char| c.is_ascii_digit())),
            "a decision number in the section"
        );
    }

    /// The security page names the start places SAM does not lock in the
    /// gap paragraph of rule C3 exactly while `PROTECTED_RO` leaves them out
    /// (`~/.vim`, `~/.config/vim`, `~/.local/share/nvim`, `~/.config/hg`),
    /// and says that start places are not locked at the top of the home
    /// where `XDG_CONFIG_HOME` names the home exactly while
    /// `~/.config/autostart` does not follow there. It never
    /// requires a gap to stay: a change that closes one fails here until it
    /// also updates the rule.
    #[test]
    fn rule_c3_names_the_start_places_sam_does_not_lock() {
        use crate::file_rules_doc::{gap, page, rule};
        let page = page();
        let gaps = gap(rule(&page, "C3"));
        for place in [".vim", ".config/vim", ".local/share/nvim", ".config/hg"] {
            // Locked: the place itself or a folder above it is on the list
            // (an entry inside it, such as a file in `~/.vim`, locks only
            // that entry).
            let locked = PROTECTED_RO
                .iter()
                .any(|p| *p == place || place.starts_with(&format!("{p}/")));
            let marker = format!("`~/{place}`");
            assert_eq!(
                locked,
                !gaps.contains(&marker),
                "rule C3, marker {marker}: the code locks it: {locked}; gap paragraph: {gaps}"
            );
        }
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let at_top = protected_places_with(&home, Some(home.clone()), None)
            .iter()
            .any(|p| p == "autostart");
        let marker = "set to the home itself";
        assert_eq!(
            at_top,
            !gaps.contains(marker),
            "rule C3, marker {marker:?}: the code locks ~/autostart: {at_top}; gap paragraph: {gaps}"
        );
    }

    /// Nothing this start adds to its permissions.
    fn none() -> ThisStart {
        ThisStart::default()
    }

    /// A scratch folder outside `/tmp` and `/var/tmp`, beside the test
    /// program: there a link's target is an ordinary folder, while
    /// anything in `/tmp` counts as a place where programs outside the
    /// sandbox listen ([`leads_to_host_services`]).
    fn scratch() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("places-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = std::fs::canonicalize(t.path()).unwrap();
        assert!(
            !real.starts_with("/tmp") && !real.starts_with("/var/tmp"),
            "the test program lies in a temp folder: {}",
            real.display()
        );
        t
    }

    /// A writable folder counts as in a start place when it is one, lies
    /// inside one or is where one really is: as named, with `..`, through
    /// a link to the place, below a place kept in a dotfiles folder and
    /// below the places `XDG_CONFIG_HOME` names. An ordinary folder, a
    /// folder above a start place and a name that only begins like one do
    /// not count (owner decision 9 of 2026-11-23).
    #[test]
    fn a_write_grant_in_a_start_place_is_found_as_named_and_as_reached() {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("u");
        for d in [
            ".config/fish/conf.d",
            "work",
            "dotfiles/nvim/lua",
            "cfg/fish",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join(".config/fish"), home.join("fishlink")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/nvim"), home.join(".config/nvim")).unwrap();
        let places = protected_places_with(&home, Some(home.join("cfg")), None);
        let found = |g: &str| {
            let g = home.join(g);
            start_place_of_write_grant_in(&g, &resolve(&g), &home, &places)
        };
        let inside = |place: &str| {
            Some(StartPlaceGrant {
                place: place.into(),
                inside: true,
                home_or_above: false,
            })
        };
        assert_eq!(found(".config/fish/conf.d"), inside(".config/fish"));
        assert_eq!(found(".config/fish/missing/deeper"), inside(".config/fish"));
        assert_eq!(found("work/../.config/fish/conf.d"), inside(".config/fish"));
        assert_eq!(found("nowhere/../.config/fish/x"), inside(".config/fish"));
        assert_eq!(found("fishlink/conf.d"), inside(".config/fish"));
        assert_eq!(found("dotfiles/nvim/lua"), inside(".config/nvim"));
        assert_eq!(found("cfg/fish/conf.d"), inside("cfg/fish"));
        let itself = |place: &str| {
            Some(StartPlaceGrant {
                place: place.into(),
                inside: false,
                home_or_above: false,
            })
        };
        assert_eq!(found(".config/fish"), itself(".config/fish"));
        assert_eq!(found("fishlink"), itself(".config/fish"));
        assert_eq!(found("dotfiles/nvim"), itself(".config/nvim"));
        assert_eq!(found(".bashrc"), itself(".bashrc"));
        for plain in [
            "work",
            ".config",
            "dotfiles",
            ".config/fishy",
            ".bashrc.d/x",
        ] {
            assert_eq!(found(plain), None, "{plain}");
        }
        // Without the variable, `cfg/fish` is an ordinary folder.
        assert_eq!(
            start_place_of_write_grant_in(
                &home.join("cfg/fish"),
                &home.join("cfg/fish"),
                &home,
                &protected_places_with(&home, None, None)
            ),
            None
        );
        // The words name the grant as written and the place under `~`.
        let note = start_place_note("~/fishlink/conf.d", &inside(".config/fish").unwrap());
        assert!(
            note.contains("~/fishlink/conf.d") && note.contains("~/.config/fish"),
            "{note}"
        );
        assert!(note.contains("read-only"), "{note}");
        // The places named like SAM's own folders are told apart by name;
        // whether a start hides one is `sams_folder_by_name`. A grant in
        // SAM's own folders is not shown at all, and the words say so.
        for sams in [".config/sam", ".local/share/sam", "cfg/sam"] {
            assert!(is_sams_name(sams), "{sams}");
        }
        for other in [".config/fish", ".config/user-dirs.dirs", ".bashrc"] {
            assert!(!is_sams_name(other), "{other}");
        }
        let note = inside_sams_folders_note("~/x");
        assert!(note.contains("SAM's own folders"), "{note}");
        assert!(!note.contains("read-only"), "{note}");
        let note = start_place_note("~/.bashrc", &itself(".bashrc").unwrap());
        assert!(
            note.contains("~/.bashrc") && note.contains("read-only"),
            "{note}"
        );
    }

    /// A writable grant counts as in SAM's own folders when it lies in one
    /// of them wherever it is kept (`~/Games/sam`, also reached through a
    /// link), or in a start place that is one of them; a folder that only
    /// holds SAM's folder, or whose name only begins like it, does not
    /// (independent review of decision 9). A start place named `sam` that
    /// the start only keeps read-only is not in SAM's list, and a grant in
    /// it is shown read-only, never left out: the sandbox, its check and
    /// the app page decide by the list, not by the name.
    #[test]
    fn a_write_grant_in_sams_folders_is_found_wherever_they_are_kept() {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("u");
        std::fs::create_dir_all(home.join("Games/sam/saves")).unwrap();
        std::os::unix::fs::symlink(home.join("Games"), home.join("g")).unwrap();
        let sam_dirs = [home.join("g/sam"), home.join(".config/sam")];
        let in_sam = |g: &str, place: Option<&StartPlaceGrant>| {
            write_grant_in_sams_folders(&resolve(&home.join(g)), place, &sam_dirs, &home)
        };
        for inside in ["Games/sam", "Games/sam/saves", "g/sam/saves/new"] {
            assert!(in_sam(inside, None), "{inside}");
        }
        for outside in ["Games", "Games/sam2", "work"] {
            assert!(!in_sam(outside, None), "{outside}");
        }
        let sams = StartPlaceGrant {
            place: ".config/sam".into(),
            inside: true,
            home_or_above: false,
        };
        assert!(in_sam("work", Some(&sams)), "a start place in SAM's list");
        let fish = StartPlaceGrant {
            place: ".config/fish".into(),
            inside: true,
            home_or_above: false,
        };
        assert!(!in_sam("work", Some(&fish)));
        let kept_read_only = StartPlaceGrant {
            place: ".local/share/sam".into(),
            inside: true,
            home_or_above: false,
        };
        assert!(
            !in_sam("work", Some(&kept_read_only)),
            "named like SAM's folders, not in the list"
        );
    }

    /// SAM's folders by name are every protected place named `sam`: the
    /// usual two, and the same under `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
    /// (`~/cfg/sam`), which the sandbox now hides as SAM's own instead of
    /// only locking them read-only; a name that only begins like it, or
    /// another place in those folders, is none (independent re-review of
    /// decision 9).
    #[test]
    fn sams_folders_by_name_follow_other_config_and_data_folders() {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("u");
        let places = protected_places_with(&home, Some(home.join("cfg")), Some(home.join("dat")));
        let mut found = sams_folders_in(&home, &[], &[], &places, &[]);
        found.sort();
        let mut want: Vec<PathBuf> = [".config/sam", ".local/share/sam", "cfg/sam", "dat/sam"]
            .iter()
            .map(|p| home.join(p))
            .collect();
        want.sort();
        assert_eq!(found, want);
        for other in [".config/samba", "cfg/fish", "dat/applications"] {
            assert!(!is_sams_name(other), "{other}");
        }
    }

    /// The credential stores follow `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
    /// inside the home as the start places do: with `~/cfg`, Git's
    /// passwords are kept in `~/cfg/git/credentials`, which was only locked
    /// read-only, so an app with the whole home could read them. A
    /// variable that names the home itself puts them at the top of the
    /// home (`~/git/credentials`, `~/gh`, `~/keyrings`), which were not
    /// hidden at all. A folder outside the home or one written with `..`
    /// above it adds nothing, and the usual places always stay.
    #[test]
    fn credential_stores_follow_other_config_and_data_folders() {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("u");
        let places = sensitive_places_with(&home, Some(home.join("cfg")), Some(home.join("dat")));
        for want in [
            ".config/git/credentials",
            ".git-credentials",
            "cfg/git/credentials",
            "cfg/keepassxc",
            "dat/keyrings",
        ] {
            assert!(places.iter().any(|p| p == want), "{want}: {places:?}");
        }
        for wrong in ["cfg/keyrings", "dat/git/credentials", "cfg/.aws"] {
            assert!(!places.iter().any(|p| p == wrong), "{wrong}: {places:?}");
        }
        // The home itself, as named and with a trailing `/`.
        for at_home in [home.clone(), PathBuf::from(format!("{}/", home.display()))] {
            let places = sensitive_places_with(&home, Some(at_home.clone()), Some(at_home));
            for want in [
                ".config/git/credentials",
                ".git-credentials",
                ".local/share/keyrings",
                "git/credentials",
                "keepassxc",
                "gh",
                "keyrings",
            ] {
                assert!(places.iter().any(|p| p == want), "{want}: {places:?}");
            }
            for wrong in ["", "/", ".aws/.aws", "git", "keyrings/keyrings"] {
                assert!(!places.iter().any(|p| p == wrong), "{wrong}: {places:?}");
            }
        }
        for outside in [home.join("../elsewhere"), PathBuf::from("/elsewhere")] {
            assert_eq!(
                sensitive_places_with(&home, Some(outside.clone()), Some(outside)),
                SENSITIVE_DOTFILES
            );
        }
        assert_eq!(sensitive_places_with(&home, None, None), SENSITIVE_DOTFILES);
    }

    /// The file SAM reads the user folders from (`user-dirs.dirs` in the
    /// config folder, as [`crate::host::own_user_dirs_file`] finds it) is a
    /// protected place wherever `XDG_CONFIG_HOME` puts it in the home: by
    /// default, in another folder inside the home, and at the top of the
    /// home when the variable names the home itself, as named, with a
    /// trailing `/` and by the home's real place. Not locked there, an app
    /// with the whole home writable rewrote `~/user-dirs.dirs`, and at its
    /// next start SAM showed other folders as its Documents or Downloads.
    #[test]
    fn the_user_folders_file_is_protected_wherever_sam_reads_it_in_the_home() {
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let real = root.join("data/u");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        let home = root.join("home/u");
        std::os::unix::fs::symlink(&real, &home).unwrap();
        for config in [
            None,
            Some(home.join(".config")),
            Some(home.join("cfg")),
            Some(home.clone()),
            Some(PathBuf::from(format!("{}/", home.display()))),
            Some(real.clone()),
        ] {
            let vars = config
                .clone()
                .map_or_else(crate::host::FolderVars::default, |c| {
                    crate::host::FolderVars::default().with("XDG_CONFIG_HOME", c)
                });
            let read = crate::host::own_user_dirs_file(&home, &vars);
            let places = protected_places_with(&home, config.clone(), None);
            assert!(
                places
                    .iter()
                    .any(|p| resolve(&home.join(p)) == resolve(&read)),
                "{config:?}: {} is not protected: {:?}",
                read.display(),
                &places[PROTECTED_RO.len()..]
            );
        }
    }

    /// A place named like SAM's folders counts as SAM's, hidden wherever the
    /// app reaches it with links followed, unless hiding it would cover too
    /// much (independent reviews of decision 9):
    /// - a real folder counts, also with a grant inside it;
    /// - a link counts wherever it leads, inside or outside the home, also
    ///   through a link above it (`~/dat` leading out of the home): another
    ///   SAM may keep its settings in `~/Sync/sam` with `~/.local/share/sam`
    ///   a link there, and the whole home or a grant of `~/Sync` showed
    ///   them while every link counted as an ordinary start place;
    /// - a link to the home or a folder above it never counts, nor does a
    ///   real folder that is the home where it really is;
    /// - a link counts neither when the start shows only folders inside the
    ///   place it leads to (`~/.config/sam` planted as a link to `~/work`,
    ///   `~/work/proj` granted), but it does when the start shows that place
    ///   whole (exactly `~/work`, or the whole home), which SAM cannot tell
    ///   from another SAM's folder kept there: it stays hidden as before;
    /// - where this SAM keeps its own counts wherever it leads.
    #[test]
    fn a_folder_named_like_sams_is_hidden_unless_that_would_cover_too_much() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("u");
        for d in [
            ".config",
            ".local/share/sam/x",
            "Sync/sam/x",
            "work/proj",
            "cfg",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(base.join("outside/sam/x")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), home.join("dat")).unwrap();
        let places = protected_places_with(&home, Some(home.join("cfg")), Some(home.join("dat")));
        assert!(places.iter().any(|p| p == "dat/sam"), "{places:?}");
        let at = |rel: &str| home.join(rel);
        // `rel` becomes a link to `target`, whatever was there.
        let link = |rel: &str, target: &Path| {
            let _ = std::fs::remove_file(at(rel));
            std::os::unix::fs::symlink(target, at(rel)).unwrap();
        };
        let counts = |rel: &str, own: &[PathBuf], shown: &[PathBuf]| {
            sams_folder_by_name(&home, rel, own, shown)
        };
        let none: Vec<PathBuf> = vec![];
        let whole = vec![home.clone()];

        // A real folder below the home.
        for shown in [&none, &whole, &vec![at(".local/share/sam/x")]] {
            assert!(counts(".local/share/sam", &[], shown), "real: {shown:?}");
        }
        // A link into the home (another SAM's folder in `~/Sync/sam`).
        std::fs::remove_dir_all(at(".local/share/sam")).unwrap();
        link(".local/share/sam", &at("Sync/sam"));
        for shown in [
            &none,
            &whole,
            &vec![at("Sync")],
            &vec![at("Sync/sam")],
            &vec![at("Sync/sam/x"), home.clone()],
        ] {
            assert!(counts(".local/share/sam", &[], shown), "Sync: {shown:?}");
        }
        assert!(!counts(".local/share/sam", &[], &[at("Sync/sam/x")]));
        // A real folder below a link out of the home (`~/dat`).
        for shown in [&none, &whole, &vec![base.join("outside")]] {
            assert!(counts("dat/sam", &[], shown), "outside: {shown:?}");
        }
        assert!(!counts("dat/sam", &[], &[base.join("outside/sam/x")]));
        // A link to the home or a folder above it.
        link(".config/sam", &home);
        link("cfg/sam", &base);
        for rel in [".config/sam", "cfg/sam"] {
            for shown in [&none, &whole, &vec![at("work")]] {
                assert!(!counts(rel, &[], shown), "{rel}: {shown:?}");
            }
        }
        // Unless this SAM keeps its own there.
        assert!(counts(".config/sam", &[at(".config/sam")], &whole));
        assert!(counts(
            ".local/share/sam",
            &[at("Sync/sam")],
            &[at("Sync/sam/x")]
        ));
        // A link to a folder that holds a grant.
        link(".config/sam", &at("work"));
        assert!(!counts(".config/sam", &[], &[at("work/proj")]));
        for shown in [
            &none,
            &vec![at("work")],
            &vec![at("work/proj"), home.clone()],
        ] {
            assert!(counts(".config/sam", &[], shown), "work: {shown:?}");
        }
        // No link itself, yet the home where it really is (a home named
        // `sam` whose `.config` leads to the folder above it).
        let sam_home = base.join("sam");
        std::fs::create_dir_all(&sam_home).unwrap();
        std::os::unix::fs::symlink(&base, sam_home.join(".config")).unwrap();
        assert!(!counts_in(&sam_home, ".config/sam"));
        // SAM's list: its own first, then each place that counts, once.
        let elsewhere = base.join("elsewhere");
        assert_eq!(
            sams_folders_in(
                &home,
                std::slice::from_ref(&elsewhere),
                &[at("work/proj")],
                &places,
                &[]
            ),
            vec![elsewhere, at(".local/share/sam"), at("dat/sam")]
        );
        // A writable grant below the link to the home is in a start place,
        // shown read-only, never left out as SAM's; the place is known to
        // lead to the home or above it, and the words say so.
        link(".config/sam", &home);
        let work = at("work");
        let found = start_place_of_write_grant_in(&work, &work, &home, &places);
        assert_eq!(
            found,
            Some(StartPlaceGrant {
                place: ".config/sam".into(),
                inside: true,
                home_or_above: true,
            })
        );
        let sams = sams_folders_in(&home, &[], std::slice::from_ref(&work), &places, &[]);
        assert!(!write_grant_in_sams_folders(
            &work,
            found.as_ref(),
            &sams,
            &home
        ));
        let note = start_place_note("~/work", found.as_ref().unwrap());
        assert!(note.contains("read-only"), "{note}");
        assert!(
            note.contains("~/.config/sam, a folder SAM protects, is not a real folder but a shortcut to your home folder or a folder above it")
                && note.contains("~/work"),
            "{note}"
        );
        assert!(!note.contains("is inside"), "{note}");
    }

    /// A protected place that really is the home (`~/.config/sam` planted
    /// as a link to it, or a start place such as `~/.config/fish` leading
    /// there) and that the start does not hide as SAM's is named: the
    /// sandbox's lock on it lands on the whole home, which the app then
    /// sees read-only, and its note, its check and the app page take this
    /// answer (independent review of decision 9: the check expected the
    /// home writable, and a grant in the home was said to be "inside
    /// ~/.config/sam"). A place the start hides as SAM's (where this SAM
    /// keeps its own), a link to a folder in the home and a link to a
    /// folder above the home, which no lock reaches with the whole home
    /// granted, are not named. A grant in the home counts as part of a
    /// place leading there, and the words say where that place leads.
    #[test]
    fn a_protected_place_that_really_is_the_home_is_named() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("u");
        for d in [".config/fish", "work"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let places = protected_places_with(&home, None, None);
        let at = |rel: &str| home.join(rel);
        let link = |rel: &str, target: &Path| {
            let _ = std::fs::remove_file(at(rel));
            std::os::unix::fs::symlink(target, at(rel)).unwrap();
        };
        let named = |sams: &[PathBuf]| protected_place_at_home_in(&home, sams, &places);
        // Nothing leads to the home.
        assert_eq!(named(&[]), None);
        // `~/.config/sam` planted as a link to the home.
        link(".config/sam", &home);
        let whole = std::slice::from_ref(&home);
        let own = [base.join("elsewhere")];
        let sams = sams_folders_in(&home, &own, whole, &places, &[]);
        assert_eq!(named(&sams), Some(".config/sam".to_string()));
        // Hidden as SAM's (where this SAM keeps its own): not named.
        let own_there = [at(".config/sam")];
        let sams = sams_folders_in(&home, &own_there, whole, &places, &[]);
        assert_eq!(named(&sams), None);
        // A link to a folder in the home or above it: not named.
        link(".config/sam", &at("work"));
        assert_eq!(named(&[]), None);
        link(".config/sam", &base);
        assert_eq!(named(&[]), None);
        // Any other start place leading to the home is named too.
        let _ = std::fs::remove_file(at(".config/sam"));
        std::fs::remove_dir_all(at(".config/fish")).unwrap();
        link(".config/fish", &home);
        assert_eq!(named(&[]), Some(".config/fish".to_string()));
        // A grant in the home lies in that place, which leads to the home.
        let work = at("work");
        let found = start_place_of_write_grant_in(&work, &work, &home, &places).unwrap();
        assert!(found.home_or_above, "{found:?}");
        let note = start_place_note("~/work", &found);
        assert!(
            note.contains("~/.config/fish, a folder SAM protects, is not a real folder but a shortcut to your home folder or a folder above it"),
            "{note}"
        );
        let note = home_read_only_note(".config/fish");
        assert!(
            note.contains("~/.config/fish, a folder SAM protects, is not a real folder but a shortcut to your whole home folder")
                && note.contains("delete the shortcut ~/.config/fish")
                && note.contains("read-only"),
            "{note}"
        );
    }

    /// A user folder is refused by each of the rules on its own, also when
    /// the home is kept behind a link (`~` at `home/ann`, a link to
    /// `data/ann`), where the home as named and the home where it really
    /// is answer differently:
    /// - the folder that holds the home's link (`home`) lies above the home
    ///   as named, not above the real home: shown, it handed the app the
    ///   link and every other home there;
    /// - the key folder by the home's linked name (`~/.ssh`) is a key store
    ///   of the real home only;
    /// - a folder in `/tmp` where programs outside the sandbox listen
    ///   (`/tmp`, `/tmp/tmux-1000`) is neither above the home nor a
    ///   sensitive place, yet hands over the host's terminal multiplexers.
    ///
    /// A folder in the real home and a plain folder in `/tmp` are shown.
    #[test]
    fn a_user_folder_above_a_linked_home_is_not_shown() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        for d in ["data/ann/.ssh", "data/ann/Docs", "home"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(base.join("data/ann"), base.join("home/ann")).unwrap();
        let home = base.join("home/ann");
        assert_eq!(
            user_folder_place(&base.join("home"), &home),
            None,
            "the folder holding the home's link"
        );
        assert_eq!(
            user_folder_place(&home.join(".ssh"), &home),
            None,
            "the key folder by the home's linked name"
        );
        assert_eq!(
            user_folder_place(&home.join("Docs"), &home),
            Some(base.join("data/ann/Docs")),
            "a folder in the home, where it really is"
        );
        let ann = Path::new("/home/ann");
        assert_eq!(user_folder_place(Path::new("/tmp/tmux-1000"), ann), None);
        assert_eq!(user_folder_place(Path::new("/tmp"), ann), None);
        assert_eq!(
            user_folder_place(Path::new("/tmp/exchange"), ann),
            Some(PathBuf::from("/tmp/exchange"))
        );
    }

    /// A folder that one of SAM's folder switches names (`SAM_DATA_DIR`,
    /// `SAM_CONFIG_DIR`) counts as SAM's by the rules for the folders named
    /// like SAM's, whatever its own name, so hiding it never covers too
    /// much (batch review of the change that made release builds ignore
    /// these switches):
    /// - a real folder counts, inside or outside the home, also with a
    ///   grant inside it or of the folder above it;
    /// - the home, a folder above it (`/` too) and a way there (`~/work/..`)
    ///   never count, nor does a link to the home: nothing then covers the
    ///   home, and SAM's folders by name stay as they are;
    /// - a link counts neither where the start shows only folders inside
    ///   the place it leads to (`~/work/proj` granted), but does where the
    ///   start shows that place whole;
    /// - one that is where this SAM keeps its own is listed once, its own
    ///   first, the folders by name next and the switches' folders last.
    #[test]
    fn a_folder_a_switch_names_is_hidden_unless_that_would_cover_too_much() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("u");
        for d in ["Games/sam/homes/x", "mydata", "work/proj", ".config"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(base.join("outside/sam")).unwrap();
        let at = |rel: &str| home.join(rel);
        std::os::unix::fs::symlink(at("work"), at("Games/linked")).unwrap();
        std::os::unix::fs::symlink(&home, at("Games/home-link")).unwrap();
        let places = protected_places_with(&home, None, None);
        let own = [base.join("elsewhere")];
        let counts = |dir: &Path, shown: &[PathBuf]| {
            let switched = [dir.to_path_buf()];
            sams_folders_in(&home, &own, shown, &places, &switched).contains(&dir.to_path_buf())
        };
        let none: Vec<PathBuf> = vec![];
        let whole = vec![home.clone()];

        for dir in [at("Games/sam"), at("mydata"), base.join("outside/sam")] {
            for shown in [
                &none,
                &whole,
                &vec![at("Games")],
                &vec![at("Games/sam/homes/x")],
            ] {
                assert!(counts(&dir, shown), "{}: {shown:?}", dir.display());
            }
        }
        for dir in [
            home.clone(),
            at("work/.."),
            base.clone(),
            PathBuf::from("/"),
            at("Games/home-link"),
        ] {
            for shown in [&none, &whole, &vec![at("work")]] {
                let sams = sams_folders_in(&home, &own, shown, &places, std::slice::from_ref(&dir));
                assert!(
                    !sams.iter().any(|d| home.starts_with(resolve(d))),
                    "{}: {shown:?}: {sams:?}",
                    dir.display()
                );
                assert_eq!(
                    sams,
                    sams_folders_in(&home, &own, shown, &places, &[]),
                    "{}: {shown:?}",
                    dir.display()
                );
            }
        }
        let linked = at("Games/linked");
        assert!(!counts(&linked, &[at("work/proj")]));
        for shown in [
            &none,
            &vec![at("work")],
            &vec![at("work/proj"), home.clone()],
        ] {
            assert!(counts(&linked, shown), "linked: {shown:?}");
        }
        let games = at("Games/sam");
        let sams = sams_folders_in(
            &home,
            std::slice::from_ref(&games),
            &whole,
            &places,
            &[at("mydata"), games.clone()],
        );
        assert_eq!(
            sams,
            vec![
                games.clone(),
                at(".config/sam"),
                at(".local/share/sam"),
                at("mydata")
            ]
        );
    }

    /// [`sams_folder_by_name`] for a start that shows nothing.
    fn counts_in(home: &Path, rel: &str) -> bool {
        sams_folder_by_name(home, rel, &[], &[])
    }

    /// The way to a path follows every link as Linux does: each named in
    /// the folder that really holds it, `..` after a link going back from
    /// where the link leads, a link whose target does not exist yet
    /// followed to that target (a bind a moment later would show it if it
    /// appears), and a loop stuck at its 41st link.
    #[test]
    fn the_way_to_a_path_follows_every_link_also_one_that_leads_nowhere_yet() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let link = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
        std::fs::create_dir_all(base.join("real/sub")).unwrap();
        link(&base.join("real"), &base.join("a"));
        link(Path::new("sub/../sub"), &base.join("real/s"));
        let way = follow(&base.join("a/s/x"));
        assert_eq!(way.leads, base.join("real/sub/x"));
        assert_eq!(way.links, vec![base.join("a"), base.join("real/s")]);
        assert!(!way.stuck);
        // Not there yet: followed where it would lead.
        link(
            Path::new("/tmp/tmux-sam-never-there"),
            &base.join("planted"),
        );
        let way = follow(&base.join("planted/default"));
        assert_eq!(way.leads, Path::new("/tmp/tmux-sam-never-there/default"));
        assert_eq!(way.links, vec![base.join("planted")]);
        // A plain path has no links.
        assert_eq!(follow(&base.join("real/sub")).links, Vec::<PathBuf>::new());
        // A loop.
        link(&base.join("loop2"), &base.join("loop1"));
        link(&base.join("loop1"), &base.join("loop2"));
        let way = follow(&base.join("loop1/x"));
        assert!(way.stuck);
        assert_eq!(way.links.len(), 41);
        // A planted link is the one in a folder the app can change; a
        // stuck way counts as one.
        let in_base = |d: &Path| d == base;
        let in_real = |d: &Path| d == base.join("real");
        let way = follow(&base.join("a/s/x"));
        assert_eq!(
            link_the_app_could_plant(&way, &in_base),
            Some(base.join("a"))
        );
        assert_eq!(
            link_the_app_could_plant(&way, &in_real),
            Some(base.join("real/s"))
        );
        assert_eq!(link_the_app_could_plant(&way, &|_| false), None);
        let way = follow(&base.join("loop1"));
        assert!(link_the_app_could_plant(&way, &|_| false).is_some());
    }

    /// The places where programs outside the sandbox listen: the whole
    /// computer; anything in `/tmp` and `/var/tmp` (a socket directly
    /// there, a socket folder by any name) and a folder holding one; the
    /// host's runtime folder and SAM's runtime folders wherever they are,
    /// and a folder holding one; `/run` but not drives under `/run/media`;
    /// `/proc` and `/dev`. Not an ordinary folder elsewhere, not a place in
    /// a home kept in `/tmp` (a guest session), and not a runtime folder
    /// that holds the home (a container's `XDG_RUNTIME_DIR=/tmp`).
    #[test]
    fn the_places_where_outside_programs_listen_are_known() {
        let host = HostInfo {
            home: "/home/u".into(),
            runtime_dir: Some("/mnt/wslg/runtime-dir".into()),
            ..Default::default()
        };
        let this = ThisStart {
            writable: Vec::new(),
            sam_runtime: vec!["/data/sam-run".into()],
            sams: Vec::new(),
            hidden_links: Vec::new(),
        };
        let listens = |p: &str| leads_to_host_services(Path::new(p), &host, &this);
        for p in [
            "/",
            "/tmp",
            "/tmp/tmux-1000",
            "/tmp/ssh-XXXX/agent.1",
            "/tmp/.X11-unix",
            "/tmp/.s.PGSQL.5432",
            "/tmp/tmate-1000",
            "/tmp/exchange",
            "/var",
            "/var/tmp",
            "/var/tmp/sockets/s",
            "/mnt",
            "/mnt/wslg",
            "/mnt/wslg/runtime-dir",
            "/mnt/wslg/runtime-dir/bus",
            "/data",
            "/data/sam-run",
            "/data/sam-run/app/l1/bus",
            "/run",
            "/run/user/1000",
            "/run/user/1000/bus",
            "/run/dbus",
            "/run/docker.sock",
            "/proc/1/root",
            "/dev/shm",
        ] {
            assert!(listens(p), "{p}");
        }
        for p in [
            "/run/media/u/disk/fonts",
            "/home/u/.fonts",
            "/usr/share/fonts",
            "/runner",
            "/mnt/disk",
            "/data/other",
            "/var/lib/fonts",
        ] {
            assert!(!listens(p), "{p}");
        }
        // A guest session's home in `/tmp`, with the runtime folder `/tmp`
        // as in a container: its own places are judged by the other rules,
        // the rest of `/tmp` still counts.
        let guest = HostInfo {
            home: "/tmp/guest-u".into(),
            runtime_dir: Some("/tmp".into()),
            ..Default::default()
        };
        let none = ThisStart::default();
        assert!(!leads_to_host_services(
            Path::new("/tmp/guest-u/myfonts"),
            &guest,
            &none
        ));
        assert!(!leads_to_host_services(
            Path::new("/tmp/guest-u"),
            &guest,
            &none
        ));
        for p in ["/tmp", "/tmp/tmux-1000", "/tmp/.s.PGSQL.5432", "/tmp/other"] {
            assert!(leads_to_host_services(Path::new(p), &guest, &none), "{p}");
        }
        // A runtime folder in that home still counts.
        let inside = HostInfo {
            runtime_dir: Some("/tmp/guest-u/.run".into()),
            ..guest.clone()
        };
        assert!(leads_to_host_services(
            Path::new("/tmp/guest-u/.run/bus"),
            &inside,
            &none
        ));
        assert!(leads_to_host_services(
            Path::new("/tmp/guest-u"),
            &inside,
            &none
        ));
    }

    /// One rule for every extra folder and user folder reached through
    /// links (`~/x`): with the whole home writable, a link in it is not
    /// followed out of what the home shows (the app may have planted it),
    /// also when its target does not exist yet, and for one to where
    /// programs outside the sandbox listen that is the reason given; one
    /// that stays in the home is followed. Without a folder the app can
    /// change, a link is followed, unless it leads to where programs
    /// outside the sandbox listen. A place named by its real path (no
    /// link) is never left out: its name was rated as it is. A link in a
    /// writable user folder counts as well, one in a read-only home not.
    /// The fonts and theme files follow no link at all
    /// ([`own_place_decision`]).
    #[test]
    fn a_linked_place_is_left_out_where_a_planted_link_leads_out_or_to_host_services() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let outside = base.join("outside");
        for d in [home.join("mine"), home.join("Documents"), outside.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let sockets = tempfile::Builder::new()
            .prefix("tmux-")
            .tempdir_in("/tmp")
            .unwrap();
        let sockets = sockets.path().to_path_buf();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let mut whole = PermissionSet::strict_gui();
        whole.filesystem.home = true;
        whole.filesystem.home_access = crate::permissions::Access::Rw;
        let private = PermissionSet::strict_gui();
        let x = home.join("x");
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&x);
            std::os::unix::fs::symlink(target, &x).unwrap();
        };
        // To the sockets: left out for them in both, also where the app
        // may have planted the link, so the note names the danger and no
        // way out.
        to(&sockets);
        assert_eq!(
            linked_place_left_out(&whole, &host, &x, false, &none()),
            Some(LeftOut::HostServices(sockets.clone()))
        );
        assert_eq!(
            linked_place_left_out(&private, &host, &x, false, &none()),
            Some(LeftOut::HostServices(sockets.clone()))
        );
        to(&outside);
        assert_eq!(
            linked_place_left_out(&whole, &host, &x, false, &none()),
            Some(LeftOut::Link(x.clone()))
        );
        assert_eq!(
            linked_place_left_out(&private, &host, &x, false, &none()),
            None
        );
        to(&base.join("not-there-yet"));
        assert_eq!(
            linked_place_left_out(&whole, &host, &x, false, &none()),
            Some(LeftOut::Link(x.clone()))
        );
        to(&home.join("mine"));
        assert_eq!(
            linked_place_left_out(&whole, &host, &x, false, &none()),
            None
        );
        // A read-only home: the app cannot have put the link there.
        let mut ro = whole.clone();
        ro.filesystem.home_access = crate::permissions::Access::Ro;
        to(&outside);
        assert_eq!(linked_place_left_out(&ro, &host, &x, false, &none()), None);
        // Named by its real place: shown as written (and warned about).
        assert_eq!(
            linked_place_left_out(&private, &host, &sockets, false, &none()),
            None
        );
        assert_eq!(
            linked_place_left_out(&whole, &host, &outside, false, &none()),
            None
        );
        // A link in a writable user folder, without the whole home.
        let mut host_docs = host.clone();
        host_docs
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let mut docs = PermissionSet::strict_gui();
        docs.filesystem.documents = crate::permissions::Access::Rw;
        let planted = home.join("Documents/ro");
        std::os::unix::fs::symlink(&outside, &planted).unwrap();
        assert_eq!(
            linked_place_left_out(&docs, &host_docs, &planted, false, &none()),
            Some(LeftOut::Link(planted.clone()))
        );
        docs.filesystem.documents = crate::permissions::Access::Ro;
        assert_eq!(
            linked_place_left_out(&docs, &host_docs, &planted, false, &none()),
            None
        );
        // The note names the place and why.
        let note = left_out_note("~/x", &LeftOut::Link(x.clone()), LeftOutPlace::Extra, false);
        assert!(
            note.contains("~/x") && note.contains("may have made that link"),
            "{note}"
        );
        let note = left_out_note(
            "~/x",
            &LeftOut::HostServices(sockets.clone()),
            LeftOutPlace::Extra,
            false,
        );
        assert!(
            note.contains(&sockets.display().to_string())
                && note.contains("where programs outside the sandbox listen"),
            "{note}"
        );
    }

    /// A home kept behind a link (Fedora Silverblue's `/home` a link to
    /// `/var/home`, or `~` a link to `/data/u`) shows everything in its
    /// real place: with the whole home writable, an extra folder named by a
    /// link in the home to a folder in the real home is followed and bound,
    /// as in a plain home. Taken for a place outside the home, it was left
    /// out with a note on such a computer, although the home shows it
    /// anyway. A link out of the real home is still left out: the app may
    /// have planted it. A place SAM shows on its own follows no link below
    /// the home's real place at all, in such a home as in a plain one:
    /// `~/.fonts` a link to `~/myfonts` is skipped as a link, while the
    /// link that holds the home itself never counts, and a real `~/.fonts`
    /// there is bound.
    #[test]
    fn a_link_within_a_linked_home_is_followed_like_one_in_a_plain_home() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let real_home = base.join("data/u");
        let outside = base.join("outside");
        for d in [
            real_home.join("myfonts"),
            base.join("home"),
            outside.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&real_home, base.join("home/u")).unwrap();
        let host = HostInfo {
            home: base.join("home/u"),
            ..Default::default()
        };
        assert_eq!(resolve(&host.home), real_home, "the home is behind a link");
        let mut whole = PermissionSet::strict_gui();
        whole.filesystem.home = true;
        whole.filesystem.home_access = crate::permissions::Access::Rw;
        let fonts = host.home.join(".fonts");
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&fonts);
            std::os::unix::fs::symlink(target, &fonts).unwrap();
        };
        to(&real_home.join("myfonts"));
        assert_eq!(
            follow(&fonts).leads,
            real_home.join("myfonts"),
            "the way leads into the real home"
        );
        assert_eq!(
            linked_place_left_out(&whole, &host, &fonts, false, &none()),
            None
        );
        assert!(
            matches!(
                own_place_way(&host.home, ".fonts"),
                OwnPlaceWay::Link(l)
                    if l.link == fonts && l.exists && l.leads == real_home.join("myfonts")
            ),
            "{:?}",
            own_place_way(&host.home, ".fonts")
        );
        // Out of the real home: a link the app could have planted, left out.
        to(&outside);
        assert_eq!(
            linked_place_left_out(&whole, &host, &fonts, false, &none()),
            Some(LeftOut::Link(real_home.join(".fonts")))
        );
        // A real fonts folder in the home behind a link: no link below the
        // home's real place.
        std::fs::remove_file(&fonts).unwrap();
        std::fs::create_dir(real_home.join(".fonts")).unwrap();
        assert_eq!(own_place_way(&host.home, ".fonts"), OwnPlaceWay::Plain);
    }

    /// A left-out note, for a planted link or a link to where programs
    /// outside the sandbox listen, never says the place is hidden, since
    /// other grants may still show it, and for a planted link the rule
    /// weighs only what the home and the user folders show (for a user
    /// folder the home alone). With Documents writable in a private home,
    /// `~/Documents/Data3` a link to `data3` and `data3` listed too, the
    /// link is left out while `data3` is shown read-only; a read-only user
    /// folder behind a link in a writable folder is left out while its
    /// place may be listed. Each note opens with what SAM did with that one
    /// bind (it leaves out the extra or user folder, or does not bind the
    /// place on its own), never that SAM does not show it, and says what
    /// the rule weighs and that the app still sees what its other folders
    /// show. So does the note for the fonts and theme files SAM skips for
    /// a link: `~/.fonts` in a writable home a link to a folder listed as
    /// an extra folder too, and with the home read-only
    /// `~/.config/fontconfig` a link to a folder in `/tmp` that is listed
    /// by its real place too, and `~/.local/share/fonts` a link to the
    /// home: the home shows the links and the app reaches what they lead
    /// to.
    #[test]
    fn a_left_out_note_never_says_the_place_is_hidden() {
        use crate::permissions::Access;
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let data3 = base.join("data3");
        let fonts_dir = base.join("fonts");
        for d in [
            home.join("Documents"),
            home.join("Sync"),
            data3.clone(),
            fonts_dir.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        host.xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let st = |p: &Path| p.display().to_string();
        // The note says what SAM did with this one bind, never that SAM
        // does not show the place: the folders around it may still show
        // the link, and other grants the place it leads to.
        let told = |note: &str, shown: &str, opens: &str, says: &str| {
            assert!(
                note.starts_with(opens)
                    && note.contains(says)
                    && note.contains("may have made that link")
                    && note.contains("The app still sees what its other folders show there.")
                    && !note.contains("not shown otherwise")
                    && !note.contains(&format!("does not show {shown}"))
                    && !note.contains("not show ~"),
                "{note}"
            );
        };
        // An extra folder whose place is listed as well.
        let link = home.join("Documents/Data3");
        std::os::unix::fs::symlink(&data3, &link).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Rw;
        p.filesystem.custom_read = vec![st(&link), st(&data3)];
        let why = linked_place_left_out(&p, &host, &link, false, &none());
        assert_eq!(why, Some(LeftOut::Link(link.clone())));
        let note = left_out_note(
            "~/Documents/Data3",
            why.as_ref().unwrap(),
            LeftOutPlace::Extra,
            false,
        );
        told(
            &note,
            "~/Documents/Data3",
            "SAM leaves out the extra folder ~/Documents/Data3 for this app because",
            "to a place the home and the user folders do not show",
        );
        // A place SAM shows on its own, skipped for a link, its target
        // listed as an extra folder too: the note names the link and where
        // it leads, and that the app still sees what its other folders
        // show.
        let fonts = home.join(".fonts");
        std::os::unix::fs::symlink(&fonts_dir, &fonts).unwrap();
        let mut whole = PermissionSet::strict_gui();
        whole.filesystem.home = true;
        whole.filesystem.home_access = Access::Rw;
        whole.filesystem.custom_read = vec![st(&fonts_dir)];
        let skipped_note = |rel: &'static str| {
            let decided = own_places_from_settings(&whole, &host, &[], &none());
            assert!(
                decided
                    .iter()
                    .any(|(r, d)| *r == ".fonts" && matches!(d, OwnBind::Link(_))),
                "{decided:?}"
            );
            let OwnPlaceWay::Link(link) = own_place_way(&home, rel) else {
                panic!("~/{rel} is a link");
            };
            let skipped = [OwnLinkSkipped {
                rel,
                link,
                shown: true,
            }];
            own_place_links_note(&host, &none(), &skipped, &[]).unwrap()
        };
        let note = skipped_note(".fonts");
        assert!(
            note.starts_with(&format!(
                "SAM does not bind ~/.fonts (a link to {}) for this app on its own:",
                fonts_dir.display()
            )) && note.contains("The app still sees what its other folders show there.")
                && !note.contains("hidden")
                && !note.contains("does not show ~/.fonts")
                && !note.contains("not show ~"),
            "{note}"
        );
        // A read-only user folder behind a link in a writable folder.
        let docs = home.join("Sync/Documents");
        std::os::unix::fs::symlink(&data3, &docs).unwrap();
        let mut synced = host.clone();
        synced.xdg_dirs.insert("documents".into(), docs.clone());
        let mut q = PermissionSet::strict_gui();
        q.filesystem.documents = Access::Ro;
        q.filesystem.custom_write = vec![st(&home.join("Sync"))];
        let why = user_folder_left_out(&q, &synced, "documents", &none());
        assert_eq!(why, Some(LeftOut::Link(docs.clone())));
        let note = left_out_note(
            "~/Sync/Documents",
            why.as_ref().unwrap(),
            LeftOutPlace::UserFolder,
            false,
        );
        told(
            &note,
            "~/Sync/Documents",
            "SAM leaves out the user folder ~/Sync/Documents for this app because",
            "to a place the home does not show",
        );
        // Nor do the notes for a link to where programs outside the sandbox
        // listen, or to a guarded place: other grants may still show it.
        let plain = |note: &str, shown: &str, opens: &str, says: &str| {
            assert!(
                note.starts_with(opens)
                    && note.contains(says)
                    && note.contains("The app still sees what its other folders show there.")
                    && !note.contains(&format!("does not show {shown}"))
                    && !note.contains("not show ~"),
                "{note}"
            );
        };
        let listen = "where programs outside the sandbox listen";
        // A read-only home shows the link `~/.config/fontconfig` to a
        // folder in `/tmp`, and that folder listed by its real place is
        // shown as written: the app reaches it through the link.
        let in_tmp = tempfile::Builder::new()
            .prefix("myfonts-")
            .tempdir_in("/tmp")
            .unwrap();
        let myfonts = std::fs::canonicalize(in_tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        let fontconfig = home.join(".config/fontconfig");
        std::os::unix::fs::symlink(&myfonts, &fontconfig).unwrap();
        let mut ro_home = PermissionSet::strict_gui();
        ro_home.filesystem.home = true;
        ro_home.filesystem.home_access = Access::Ro;
        ro_home.filesystem.custom_read = vec![st(&myfonts)];
        assert_eq!(
            linked_place_left_out(&ro_home, &host, &myfonts, false, &none()),
            None
        );
        let note = skipped_note(".config/fontconfig");
        plain(
            &note,
            "~/.config/fontconfig",
            &format!(
                "SAM does not bind ~/.config/fontconfig (a link to {}, {listen}) for this app on its own:",
                myfonts.display()
            ),
            listen,
        );
        // An extra or user folder, read-only or writable, behind such a
        // link.
        let sockets = LeftOut::HostServices(myfonts.clone());
        for (kind, write, opens) in [
            (
                LeftOutPlace::Extra,
                false,
                "SAM leaves out the extra folder ~/x for this app because",
            ),
            (
                LeftOutPlace::Extra,
                true,
                "SAM leaves out the writable folder ~/x for this app because",
            ),
            (
                LeftOutPlace::UserFolder,
                false,
                "SAM leaves out the user folder ~/x for this app because",
            ),
            (
                LeftOutPlace::UserFolder,
                true,
                "SAM leaves out the writable user folder ~/x for this app because",
            ),
        ] {
            plain(
                &left_out_note("~/x", &sockets, kind, write),
                "~/x",
                opens,
                listen,
            );
        }
        // `~/.local/share/fonts` a link to the home while the whole home is
        // shown: the home shows that link and the home it leads to.
        std::fs::create_dir_all(home.join(".local/share")).unwrap();
        let local_fonts = home.join(".local/share/fonts");
        std::os::unix::fs::symlink(&home, &local_fonts).unwrap();
        let note = skipped_note(".local/share/fonts");
        plain(
            &note,
            "~/.local/share/fonts",
            "SAM does not bind ~/.local/share/fonts (a link to ~) for this app on its own:",
            "SAM does not follow such a link for your fonts and theme files.",
        );
    }

    /// Where the way ends is not all: a link in `/tmp` made outside the
    /// sandbox (on WSLg the host's `/tmp/.X11-unix`, a link to
    /// `/mnt/wslg/.X11-unix`) sends the way on to a place SAM does not
    /// know as one where programs listen. `~/.fonts` in a private or
    /// read-only home, a link to such a link, is left out for the link in
    /// `/tmp`; so is one whose way runs through `/proc`. A link through an
    /// ordinary folder, and one in a home kept in `/tmp` (a guest
    /// session) that stays in it, are followed. A link in `/run` other
    /// than the runtime folders is root's own (NixOS's
    /// `/run/current-system`) and does not count, nor `/` that every way
    /// starts at.
    #[test]
    fn a_link_in_tmp_that_sends_the_way_elsewhere_is_never_followed() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let outside = base.join("outside");
        for d in [home.clone(), outside.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let in_tmp = tempfile::Builder::new()
            .prefix("sam-hop-")
            .tempdir_in("/tmp")
            .unwrap();
        let hop = std::fs::canonicalize(in_tmp.path()).unwrap().join("x11");
        std::os::unix::fs::symlink(&outside, &hop).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let private = PermissionSet::strict_gui();
        let mut ro = PermissionSet::strict_gui();
        ro.filesystem.home = true;
        ro.filesystem.home_access = crate::permissions::Access::Ro;
        let fonts = home.join(".fonts");
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&fonts);
            std::os::unix::fs::symlink(target, &fonts).unwrap();
        };
        to(&hop);
        assert_eq!(follow(&fonts).leads, outside);
        for p in [&private, &ro] {
            assert_eq!(
                linked_place_left_out(p, &host, &fonts, false, &none()),
                Some(LeftOut::HostServices(hop.clone()))
            );
        }
        // Through `/proc`: `/proc/self/root` leads back to `/`.
        let through_proc = Path::new("/proc/self/root").join(outside.strip_prefix("/").unwrap());
        to(&through_proc);
        assert_eq!(follow(&fonts).leads, outside);
        assert!(matches!(
            linked_place_left_out(&private, &host, &fonts, false, &none()),
            Some(LeftOut::HostServices(at)) if at.starts_with("/proc")
        ));
        // Through an ordinary folder: followed.
        let plain_hop = base.join("hop");
        std::os::unix::fs::symlink(&outside, &plain_hop).unwrap();
        to(&plain_hop);
        assert_eq!(
            linked_place_left_out(&private, &host, &fonts, false, &none()),
            None
        );
        // A guest session's home in `/tmp`: a link that stays in it is
        // followed.
        let guest_tmp = tempfile::Builder::new()
            .prefix("sam-guest-")
            .tempdir_in("/tmp")
            .unwrap();
        let guest_home = std::fs::canonicalize(guest_tmp.path()).unwrap().join("u");
        std::fs::create_dir_all(guest_home.join("myfonts")).unwrap();
        std::os::unix::fs::symlink(guest_home.join("myfonts"), guest_home.join(".fonts")).unwrap();
        let guest = HostInfo {
            home: guest_home.clone(),
            ..Default::default()
        };
        assert_eq!(
            linked_place_left_out(&private, &guest, &guest_home.join(".fonts"), false, &none()),
            None
        );
        // What counts on the way.
        let host = HostInfo {
            home: "/home/u".into(),
            runtime_dir: Some("/mnt/wslg/runtime-dir".into()),
            ..Default::default()
        };
        let passes = |p: &str| passes_host_services(Path::new(p), &host, &none());
        for p in [
            "/tmp",
            "/tmp/.X11-unix",
            "/tmp/anything",
            "/var/tmp/x",
            "/mnt/wslg/runtime-dir/x",
            "/proc/self",
            "/proc/1/root",
            "/dev/shm/x",
        ] {
            assert!(passes(p), "{p}");
        }
        for p in [
            "/",
            "/mnt",
            "/var",
            "/home",
            "/run/current-system",
            "/nix/store/fonts",
        ] {
            assert!(!passes(p), "{p}");
        }
    }

    /// A place SAM shows on its own (`~/.fonts`) that is a link is never
    /// bound, wherever it leads: to the home, a folder above it, a key
    /// folder (also where it is kept behind a link), a credential store, a
    /// folder holding a protected place (`~/.config`), SAM's own folders,
    /// and also to a fonts folder of your own. A real fonts folder that
    /// no grant shows is not bound either where it holds a key or
    /// credential store, also one under `XDG_CONFIG_HOME` and
    /// `XDG_DATA_HOME` in the home or outside it (`~/cfg/gh` with
    /// `XDG_CONFIG_HOME=~/cfg`, `/data/cfg/gh` with
    /// `XDG_CONFIG_HOME=/data/cfg`), kept there as a link into the fonts:
    /// in a private home nothing else hides what such a bind shows.
    #[test]
    fn an_own_place_never_leads_to_the_home_keys_or_sams_folders() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        for d in ["myfonts", "Sync/ssh", ".config", "Games/sam", ".aws"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join("Sync/ssh"), home.join(".ssh")).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let sams = [home.join("Games/sam")];
        let guarded = guarded_places_everywhere(&home, &sams);
        let named = guarded_places_named(&home, &sams);
        let private = |_: &Path| false;
        let fonts = home.join(".fonts");
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&fonts);
            std::os::unix::fs::symlink(target, &fonts).unwrap();
            own_place_decision(&host, ".fonts", &private, &named, &guarded)
        };
        for target in [
            home.clone(),
            base.clone(),
            home.join(".ssh"),
            home.join("Sync/ssh"),
            home.join(".aws"),
            home.join(".config"),
            home.join("Games"),
            home.join("Games/sam"),
            home.join("myfonts"),
        ] {
            assert!(
                matches!(to(&target), OwnBind::Link(l) if l.link == fonts && l.exists),
                "{}",
                target.display()
            );
        }
        std::fs::remove_file(&fonts).unwrap();
        assert_eq!(
            own_place_decision(&host, ".fonts", &private, &named, &guarded),
            OwnBind::Missing
        );
        assert_eq!(
            own_place_decision(&host, ".config/fontconfig", &private, &named, &guarded),
            OwnBind::Missing
        );
        // A real fonts folder holding a credential store kept as a link
        // into it, with `XDG_CONFIG_HOME=~/cfg` and `XDG_DATA_HOME=~/dat`.
        std::fs::create_dir_all(fonts.join("dots/gh")).unwrap();
        std::fs::create_dir_all(fonts.join("dots/keyrings")).unwrap();
        std::fs::create_dir_all(home.join("cfg")).unwrap();
        std::fs::create_dir_all(home.join("dat")).unwrap();
        assert_eq!(
            own_place_decision(&host, ".fonts", &private, &named, &guarded),
            OwnBind::Bind
        );
        let moved = |config: &Path, data: &Path| {
            (
                guarded_places_everywhere_with(
                    &home,
                    &sams,
                    Some(config.to_path_buf()),
                    Some(data.to_path_buf()),
                ),
                guarded_places_named_with(
                    &home,
                    &sams,
                    Some(config.to_path_buf()),
                    Some(data.to_path_buf()),
                ),
            )
        };
        let elsewhere = base.join("elsewhere");
        for d in ["cfg", "dat"] {
            std::fs::create_dir_all(elsewhere.join(d)).unwrap();
        }
        for (config, data) in [
            (home.join("cfg"), home.join("dat")),
            (elsewhere.join("cfg"), elsewhere.join("dat")),
        ] {
            for (link, target) in [
                (config.join("gh"), fonts.join("dots/gh")),
                (data.join("keyrings"), fonts.join("dots/keyrings")),
            ] {
                std::os::unix::fs::symlink(&target, &link).unwrap();
                // Taken at the start, as the sandbox takes them.
                let (everywhere, by_name) = moved(&config, &data);
                assert_eq!(
                    own_place_decision(&host, ".fonts", &private, &by_name, &everywhere),
                    OwnBind::Holds(target.clone()),
                    "{} a link into the fonts",
                    link.display()
                );
                // A grant that shows the fonts anyway: bound read-only.
                assert_eq!(
                    own_place_decision(&host, ".fonts", &|_| true, &by_name, &everywhere),
                    OwnBind::Bind
                );
                std::fs::remove_file(&link).unwrap();
            }
            let (everywhere, by_name) = moved(&config, &data);
            assert_eq!(
                own_place_decision(&host, ".fonts", &private, &by_name, &everywhere),
                OwnBind::Bind,
                "{}",
                config.display()
            );
        }
    }

    /// SAM's own folders are guarded also where they really lead, not only
    /// as configured: with the unpack folder set to `~/Apps/sam` and
    /// `~/Apps` a link into a real fonts folder (`~/.fonts/apps`), the
    /// fonts would show every unpacked app in a private home; and with the
    /// home kept behind a link (`/home/u` a link to `/data/u`) and SAM's
    /// data folder set to `~/Games/sam`, `~/Games` a link to
    /// `/data/u/.fonts/g` (the fonts under the home's real place) would
    /// show the other apps' private homes. So would a credential store
    /// kept as a link into the fonts under that real place
    /// (`~/.git-credentials` a link to `/data/u/.fonts/dots/gc`). The fonts
    /// are not bound there; a fonts folder of your own beside them is.
    #[test]
    fn sams_folders_are_guarded_where_they_really_lead() {
        // A SAM folder named through a link in the home, private home.
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        std::fs::create_dir_all(home.join(".fonts/apps/sam/app-1")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/fonts")).unwrap();
        std::os::unix::fs::symlink(home.join(".fonts/apps"), home.join("Apps")).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let sams = [home.join("Apps/sam")];
        let everywhere = guarded_places_everywhere_with(&home, &sams, None, None);
        let named = guarded_places_named_with(&home, &sams, None, None);
        assert!(!named.contains(&home.join(".fonts/apps/sam")), "{named:?}");
        let private = |_: &Path| false;
        let decide = |rel: &str| own_place_decision(&host, rel, &private, &named, &everywhere);
        assert_eq!(
            decide(".fonts"),
            OwnBind::Holds(home.join(".fonts/apps/sam"))
        );
        assert_eq!(decide(".local/share/fonts"), OwnBind::Bind);

        // The home kept behind a link: SAM's data folder at a name no
        // protected place has, and a credential store, each kept as a link
        // into the fonts under the home's real place.
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named_home = base.join("home/u");
        for d in [
            ".fonts/g/sam/homes/other",
            ".fonts/dots",
            ".local/share/fonts",
        ] {
            std::fs::create_dir_all(real.join(d)).unwrap();
        }
        std::fs::write(real.join(".fonts/dots/gc"), "secret").unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named_home).unwrap();
        let host = HostInfo {
            home: named_home.clone(),
            ..Default::default()
        };
        let decide = |sams: &[PathBuf], rel: &str| {
            let everywhere = guarded_places_everywhere_with(&named_home, sams, None, None);
            let named = guarded_places_named_with(&named_home, sams, None, None);
            own_place_decision(&host, rel, &private, &named, &everywhere)
        };
        std::os::unix::fs::symlink(real.join(".fonts/g"), real.join("Games")).unwrap();
        let sams = [named_home.join("Games/sam")];
        assert_eq!(
            decide(&sams, ".fonts"),
            OwnBind::Holds(real.join(".fonts/g/sam"))
        );
        assert_eq!(decide(&sams, ".local/share/fonts"), OwnBind::Bind);
        std::fs::remove_file(real.join("Games")).unwrap();
        assert_eq!(decide(&sams, ".fonts"), OwnBind::Bind);
        std::os::unix::fs::symlink(real.join(".fonts/dots/gc"), real.join(".git-credentials"))
            .unwrap();
        assert_eq!(
            decide(&[], ".fonts"),
            OwnBind::Holds(real.join(".fonts/dots/gc"))
        );
    }

    /// The font places stay bound read-only although a guarded name leads
    /// to the home: with hidden files on, the app made `~/.aws` (or
    /// `~/.ssh`, missing while the keys are granted) a link to the home in
    /// one start, so in the next every font place led into a guarded place
    /// and was left out, and the whole home writable showed the fonts and
    /// the fonts settings writable to the app. Where a grant shows a font
    /// place, the read-only bind only narrows; where none does (a private
    /// home), the place is checked against the guarded places by their
    /// names, which such a link does not change. A font place that is
    /// itself a link to the home is a link and never bound.
    #[test]
    fn with_the_whole_home_writable_the_font_places_stay_bound_read_only() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let places = [".fonts", ".local/share/fonts", ".config/fontconfig"];
        for d in places {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        for planted in [".aws", ".ssh"] {
            let link = home.join(planted);
            std::os::unix::fs::symlink(&home, &link).unwrap();
            let guarded = guarded_places_everywhere(&home, &[]);
            let named = guarded_places_named(&home, &[]);
            assert!(guarded.contains(&home), "{planted}: {guarded:?}");
            assert!(!named.contains(&home), "{planted}: {named:?}");
            for rel in places {
                for shown in [true, false] {
                    assert_eq!(
                        own_place_decision(&host, rel, &|_| shown, &named, &guarded),
                        OwnBind::Bind,
                        "{planted} a link to the home, shown {shown}: ~/{rel} is bound read-only"
                    );
                }
                // The mutant "at or inside, also where links lead": every
                // font place lay inside the home.
                assert_eq!(
                    own_place_decision(&host, rel, &|_| false, &guarded, &guarded),
                    OwnBind::Inside(home.clone()),
                    "{planted}: ~/{rel} judged where the guarded links lead"
                );
            }
            std::fs::remove_file(&link).unwrap();
        }
        // A font place that is itself a link to the home: never bound.
        let guarded = guarded_places_everywhere(&home, &[]);
        let named = guarded_places_named(&home, &[]);
        let fonts = home.join(".fonts");
        std::fs::remove_dir(&fonts).unwrap();
        std::os::unix::fs::symlink(&home, &fonts).unwrap();
        for shown in [true, false] {
            assert!(matches!(
                own_place_decision(&host, ".fonts", &|_| shown, &named, &guarded),
                OwnBind::Link(l) if l.leads == home
            ));
        }
    }

    /// Where another grant of this start shows a font place (an extra
    /// writable folder `~/.config` in a private home), the place stays
    /// bound read-only although a guarded name leads into it: with hidden
    /// files on, the app made `~/.config/vivaldi` a link to
    /// `~/.config/fontconfig` in one start, so in the next the fonts
    /// settings were left out and the extra folder showed them writable.
    /// Without such a grant, the place holds where a guarded link leads and
    /// stays left out, nothing exposed. A font place that is a link to the
    /// home is never bound.
    #[test]
    fn a_font_place_another_grant_shows_writable_stays_bound_read_only() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let fontconfig = home.join(".config/fontconfig");
        std::fs::create_dir_all(&fontconfig).unwrap();
        std::os::unix::fs::symlink(&fontconfig, home.join(".config/vivaldi")).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.hidden_files = true;
        p.filesystem.custom_write = vec![home.join(".config").display().to_string()];
        let guarded = guarded_places_everywhere(&home, &[]);
        let named = guarded_places_named(&home, &[]);
        assert!(guarded.contains(&fontconfig), "{guarded:?}");
        let grants = GrantsShown::of(&p, &host, &[], &none());
        assert!(grants.shows(&fontconfig), "{grants:?}");
        let why =
            |rel: &str, shown: bool| own_place_decision(&host, rel, &|_| shown, &named, &guarded);
        assert_eq!(why(".config/fontconfig", true), OwnBind::Bind);
        assert_eq!(
            why(".config/fontconfig", false),
            OwnBind::Holds(fontconfig.clone())
        );
        assert_eq!(
            own_places_from_settings(&p, &host, &[], &none())
                .into_iter()
                .find(|(r, _)| *r == ".config/fontconfig")
                .map(|(_, d)| d),
            Some(OwnBind::Bind)
        );
        // The home itself: a link, never bound, shown or not.
        std::os::unix::fs::symlink(&home, home.join(".fonts")).unwrap();
        assert!(matches!(why(".fonts", true), OwnBind::Link(_)));
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`) and
    /// a private home, an extra `~/.config`, read-only or writable, is
    /// recorded at `/data/u/.config`: it shows the font settings, but not at
    /// their name `/home/u/.config/fontconfig`, where a bind of SAM's in the
    /// private home shows them anew. With `~/.git-credentials` kept as a
    /// link into them, they hold that credential and are not bound at
    /// their name (the app page and the sandbox check say so); without the
    /// link they are.
    #[test]
    fn a_grant_under_another_name_never_lets_a_font_place_hold_a_credential() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        std::fs::create_dir_all(real.join(".config/fontconfig")).unwrap();
        std::fs::write(real.join(".config/fontconfig/gc"), "secret").unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let host = HostInfo {
            home: named.clone(),
            ..Default::default()
        };
        let cred = real.join(".git-credentials");
        for writable in [false, true] {
            let mut p = PermissionSet::strict_gui();
            let config = vec![named.join(".config").display().to_string()];
            if writable {
                p.filesystem.custom_write = config;
            } else {
                p.filesystem.custom_read = config;
            }
            let grants = GrantsShown::of(&p, &host, &[], &none());
            let at = named.join(".config/fontconfig");
            assert!(grants.shows(&at), "writable {writable}: {grants:?}");
            assert!(
                !grants.shows_at_name(&at),
                "writable {writable}: {grants:?}"
            );
            let decided = || {
                own_places_from_settings(&p, &host, &[], &none())
                    .into_iter()
                    .find(|(r, _)| *r == ".config/fontconfig")
                    .map(|(_, d)| d)
            };
            std::os::unix::fs::symlink(named.join(".config/fontconfig/gc"), &cred).unwrap();
            assert!(
                matches!(decided(), Some(OwnBind::Holds(_))),
                "writable {writable}: {:?}",
                decided()
            );
            std::fs::remove_file(&cred).unwrap();
            assert_eq!(decided(), Some(OwnBind::Bind), "writable {writable}");
        }
    }

    /// With the whole home writable, a user folder set read-only is shown
    /// through the home, writable: a link the app made in it is not
    /// followed out of what the home and the user folders show, for a
    /// read-only bind or a writable one. With the home read-only, the
    /// folder's own switch decides: the app cannot have made the link.
    #[test]
    fn a_user_folder_in_a_writable_home_counts_as_one_the_app_can_change() {
        use crate::permissions::Access;
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let outside = base.join("outside");
        for d in [home.join("Downloads"), outside.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        host.xdg_dirs
            .insert("downloads".into(), home.join("Downloads"));
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p.filesystem.downloads = Access::Ro;
        let planted = home.join("Downloads/x");
        std::os::unix::fs::symlink(&outside, &planted).unwrap();
        for write in [false, true] {
            assert_eq!(
                linked_place_left_out(&p, &host, &planted, write, &none()),
                Some(LeftOut::Link(planted.clone())),
                "write: {write}"
            );
        }
        p.filesystem.home_access = Access::Ro;
        assert_eq!(
            linked_place_left_out(&p, &host, &planted, false, &none()),
            None
        );
    }

    /// A writable bind follows a link the app could have planted only into
    /// what the home and the user folders show writable: with the home
    /// read-only, a writable extra folder in a writable user folder that
    /// the app made a link to the home, or to a read-only user folder, is
    /// left out (bound there, it made the read-only home writable). A
    /// read-only extra folder there still leads into the home, which shows
    /// it anyway; a writable one into a writable user folder or a writable
    /// home is followed. The launch note for a writable extra or user
    /// folder left out so never says the app is not shown the place: the
    /// read-only home still shows it.
    #[test]
    fn a_writable_bind_follows_a_planted_link_only_into_what_is_shown_writable() {
        use crate::permissions::Access;
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        for d in ["Downloads", "Documents/sub", "Pictures"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        for (key, d) in [
            ("downloads", "Downloads"),
            ("documents", "Documents"),
            ("pictures", "Pictures"),
        ] {
            host.xdg_dirs.insert(key.into(), home.join(d));
        }
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        p.filesystem.downloads = Access::Rw;
        p.filesystem.documents = Access::Rw;
        p.filesystem.pictures = Access::Ro;
        let out = home.join("Downloads/out");
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&out);
            std::os::unix::fs::symlink(target, &out).unwrap();
        };
        for target in [home.clone(), home.join("Pictures")] {
            to(&target);
            let why = linked_place_left_out(&p, &host, &out, true, &none());
            assert_eq!(
                why,
                Some(LeftOut::Link(out.clone())),
                "{}",
                target.display()
            );
            assert_eq!(linked_place_left_out(&p, &host, &out, false, &none()), None);
            let why = why.unwrap();
            for (kind, says) in [
                (LeftOutPlace::Extra, "leaves out the writable folder"),
                (
                    LeftOutPlace::UserFolder,
                    "leaves out the writable user folder",
                ),
            ] {
                let note = left_out_note("~/Downloads/out", &why, kind, true);
                assert!(
                    note.contains(says)
                        && note.contains("may have made that link")
                        && !note.contains("not shown otherwise"),
                    "{note}"
                );
            }
        }
        to(&home.join("Documents/sub"));
        assert_eq!(linked_place_left_out(&p, &host, &out, true, &none()), None);
        to(&home);
        p.filesystem.home_access = Access::Rw;
        assert_eq!(linked_place_left_out(&p, &host, &out, true, &none()), None);
    }

    /// A writable bind follows a link the app could have planted only into
    /// what the sandbox really shows writable, each folder at the access it
    /// is mounted at. With the whole home writable and Documents set
    /// read-only, the sandbox mounts Documents read-only over the home: a
    /// writable extra folder `~/x` the app made a link to `~/Documents/sub`
    /// is left out (bound there, it made a folder inside the read-only
    /// Documents writable), while a read-only one is followed and a link
    /// into a place the home shows writable still is. Music read and write
    /// and Pictures read-only, both set to `~/Media`, are both read-only
    /// there, so a writable extra folder made a link into `~/Media` is left
    /// out too; an extra read-only folder makes its place read-only the
    /// same way. A writable user folder set to a link in a folder only this
    /// start shows writable is left out when the link leads into the
    /// read-only Documents.
    #[test]
    fn a_writable_bind_never_follows_a_planted_link_into_a_read_only_folder() {
        use crate::permissions::Access;
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        for d in ["Documents/sub", "Media/sub", "ref/sub", "free", "Sync"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(base.join("usb")).unwrap();
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        host.xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p.filesystem.documents = Access::Ro;
        let x = home.join("x");
        let to = |link: &Path, target: &Path| {
            let _ = std::fs::remove_file(link);
            std::os::unix::fs::symlink(target, link).unwrap();
        };
        // The writable home, Documents read-only.
        to(&x, &home.join("Documents/sub"));
        assert_eq!(
            linked_place_left_out(&p, &host, &x, true, &none()),
            Some(LeftOut::Link(x.clone()))
        );
        assert_eq!(linked_place_left_out(&p, &host, &x, false, &none()), None);
        to(&x, &home.join("free"));
        assert_eq!(linked_place_left_out(&p, &host, &x, true, &none()), None);
        p.filesystem.documents = Access::Rw;
        to(&x, &home.join("Documents/sub"));
        assert_eq!(linked_place_left_out(&p, &host, &x, true, &none()), None);
        p.filesystem.documents = Access::Ro;

        // An extra read-only folder in the writable home.
        p.filesystem.custom_read = vec![home.join("ref").to_string_lossy().into_owned()];
        to(&x, &home.join("ref/sub"));
        assert_eq!(
            linked_place_left_out(&p, &host, &x, true, &none()),
            Some(LeftOut::Link(x.clone()))
        );
        p.filesystem.custom_read.clear();
        assert_eq!(linked_place_left_out(&p, &host, &x, true, &none()), None);

        // A writable user folder whose link lies in a folder only this
        // start shows writable (`app /mnt/usb` with opened files writable).
        let dl = base.join("usb/dl");
        to(&dl, &home.join("Documents/sub"));
        host.xdg_dirs.insert("downloads".into(), dl.clone());
        p.filesystem.downloads = Access::Rw;
        let usb = ThisStart {
            writable: vec![base.join("usb")],
            ..Default::default()
        };
        assert_eq!(
            user_folder_left_out(&p, &host, "downloads", &usb),
            Some(LeftOut::Link(dl.clone()))
        );
        p.filesystem.documents = Access::Rw;
        assert_eq!(user_folder_left_out(&p, &host, "downloads", &usb), None);
        host.xdg_dirs.remove("downloads");
        p.filesystem.downloads = Access::None;

        // Music read and write and Pictures read-only, both set to
        // `~/Media`, in a private home; `~/Sync` and `~/Sync/x` writable
        // extra folders, the app made `~/Sync/x` a link to `~/Media/sub`.
        let mut p = PermissionSet::strict_gui();
        for key in ["music", "pictures"] {
            host.xdg_dirs.insert(key.into(), home.join("Media"));
        }
        p.filesystem.music = Access::Rw;
        p.filesystem.pictures = Access::Ro;
        let sync_x = home.join("Sync/x");
        p.filesystem.custom_write = [home.join("Sync"), sync_x.clone()]
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();
        to(&sync_x, &home.join("Media/sub"));
        assert_eq!(
            linked_place_left_out(&p, &host, &sync_x, true, &none()),
            Some(LeftOut::Link(sync_x.clone()))
        );
        p.filesystem.pictures = Access::None;
        assert_eq!(
            linked_place_left_out(&p, &host, &sync_x, true, &none()),
            None
        );
    }

    /// A user folder SAM binds on its own is left out where a link on its
    /// way lies in a folder the app can change and leads out of what the
    /// home shows, or where it leads to programs listening outside the
    /// sandbox, whoever made the link (with `~/Sync` writable,
    /// `~/Sync/Documents` made a link to `/tmp/tmux-…` showed the host's
    /// tmux sockets): where both hold, for the listening programs.
    /// Its own grant does not count, and a link you made in a home the app
    /// cannot change is followed.
    #[test]
    fn a_user_folder_behind_a_planted_link_is_left_out() {
        use crate::permissions::Access;
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let outside = base.join("outside");
        for d in [home.join("Sync"), home.join("Docs"), outside.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let sockets = tempfile::Builder::new()
            .prefix("tmux-")
            .tempdir_in("/tmp")
            .unwrap();
        let sockets = sockets.path().to_path_buf();
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let docs = home.join("Sync/Documents");
        host.xdg_dirs.insert("documents".into(), docs.clone());
        let to = |target: &Path| {
            let _ = std::fs::remove_file(&docs);
            std::os::unix::fs::symlink(target, &docs).unwrap();
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Ro;
        p.filesystem.custom_write = vec![home.join("Sync").to_string_lossy().into_owned()];
        // The planted link to the sockets is left out for them: the note
        // names the danger and gives no way out, which for the planted link
        // would say to set the folder to the place it leads to.
        for (target, why) in [
            (&sockets, LeftOut::HostServices(sockets.clone())),
            (&outside, LeftOut::Link(docs.clone())),
        ] {
            to(target);
            assert_eq!(
                user_folder_left_out(&p, &host, "documents", &none()),
                Some(why),
                "{}",
                target.display()
            );
        }
        // Nothing the app can change on the way: only the sockets count.
        p.filesystem.custom_write.clear();
        to(&sockets);
        assert_eq!(
            user_folder_left_out(&p, &host, "documents", &none()),
            Some(LeftOut::HostServices(sockets.clone()))
        );
        to(&outside);
        assert_eq!(user_folder_left_out(&p, &host, "documents", &none()), None);
        // A link you made in the home, to a folder of its own: its own
        // writable grant does not make the link one the app could plant.
        p.filesystem.documents = Access::Rw;
        let mine = home.join("Docs/mine");
        std::os::unix::fs::symlink(home.join("Docs"), &mine).unwrap();
        host.xdg_dirs.insert("documents".into(), mine);
        assert_eq!(user_folder_left_out(&p, &host, "documents", &none()), None);
        // A planted user folder is no place that shows another link's
        // target either.
        host.xdg_dirs.insert("documents".into(), docs.clone());
        p.filesystem.custom_write = vec![home.join("Sync").to_string_lossy().into_owned()];
        let extra = home.join("Sync/extra");
        std::os::unix::fs::symlink(outside.join("x"), &extra).unwrap();
        std::fs::create_dir_all(outside.join("x")).unwrap();
        assert_eq!(
            linked_place_left_out(&p, &host, &extra, false, &none()),
            Some(LeftOut::Link(extra.clone()))
        );
    }

    /// A read-only grant never makes a folder one the app cannot change:
    /// with the whole home writable and `~/x` an extra read-only folder,
    /// the app made `~/x` a link to `~/.local/share` and
    /// `~/.local/share/fonts` a link to a folder it is not shown in one
    /// start, and the next start bound that folder as the fonts (counted
    /// read-only by `~/x`, `~/.local/share` hid the link). The extra folder
    /// itself leads into the home, which shows it anyway. With the home
    /// read-only the app changes nothing there, and an extra folder named
    /// by a link you made is followed. The fonts follow no link at all,
    /// whoever made it ([`own_place_way`]).
    #[test]
    fn a_read_only_grant_never_makes_a_folder_one_the_app_cannot_change() {
        use crate::permissions::Access;
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let secret = base.join("secret");
        for d in [home.join(".local/share"), secret.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let fonts = home.join(".local/share/fonts");
        std::os::unix::fs::symlink(&secret, &fonts).unwrap();
        std::os::unix::fs::symlink(home.join(".local/share"), home.join("x")).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p.filesystem.custom_read = vec![home.join("x").to_string_lossy().into_owned()];
        let skipped = |p: &PermissionSet| {
            own_places_from_settings(p, &host, &[], &none())
                .into_iter()
                .any(|(r, d)| {
                    r == ".local/share/fonts" && matches!(d, OwnBind::Link(l) if l.link == fonts)
                })
        };
        assert!(skipped(&p));
        assert_eq!(
            linked_place_left_out(&p, &host, &fonts, false, &none()),
            Some(LeftOut::Link(fonts.clone()))
        );
        assert_eq!(
            linked_place_left_out(&p, &host, &home.join("x"), false, &none()),
            None
        );
        // Also with a writable extra folder above the read-only one.
        p.filesystem.home = false;
        p.filesystem.custom_write = vec![home.join(".local").to_string_lossy().into_owned()];
        assert_eq!(
            linked_place_left_out(&p, &host, &fonts, false, &none()),
            Some(LeftOut::Link(fonts.clone()))
        );
        assert!(skipped(&p));
        p.filesystem.custom_write.clear();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        assert_eq!(
            linked_place_left_out(&p, &host, &fonts, false, &none()),
            None
        );
        assert!(skipped(&p));
    }

    /// A folder this start shows writable besides the permissions (a
    /// folder opened with the app, writable; a writable bind of SAM's)
    /// holds links the app may have made, as a writable grant does: in a
    /// private home, an extra folder named by a link in such a folder is
    /// not followed out of what the app is shown.
    #[test]
    fn a_folder_this_start_shows_writable_counts_as_one_the_app_can_change() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let secret = base.join("secret");
        for d in [home.join("work"), secret.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        let planted = home.join("work/fonts");
        std::os::unix::fs::symlink(&secret, &planted).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let p = PermissionSet::strict_gui();
        let opened = ThisStart {
            writable: vec![home.join("work")],
            sam_runtime: Vec::new(),
            sams: Vec::new(),
            hidden_links: Vec::new(),
        };
        assert_eq!(
            linked_place_left_out(&p, &host, &planted, false, &none()),
            None
        );
        assert_eq!(
            linked_place_left_out(&p, &host, &planted, false, &opened),
            Some(LeftOut::Link(planted.clone()))
        );
    }

    /// A link nobody in the sandbox could have planted (an extra folder in
    /// a private home) to where programs outside the sandbox listen is left
    /// out, and the start says why: to a socket directly in `/tmp`, to a
    /// socket folder in `/tmp` by a name no list knows (`tmate-…`), to the
    /// host's runtime folder kept in `/tmp` or anywhere else, and to SAM's
    /// runtime folders wherever they are. A link to an ordinary folder is
    /// still followed. The fonts, which follow no link at all, name that
    /// danger for such a link in their note.
    #[test]
    fn a_link_to_any_place_where_outside_programs_listen_is_left_out() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        let ordinary = base.join("ordinary");
        let runtime_elsewhere = base.join("runtime");
        let sam_runtime = base.join("sam-run");
        for d in [
            home.clone(),
            ordinary.clone(),
            runtime_elsewhere.clone(),
            sam_runtime.join("app"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        // A socket directly in `/tmp`, as PostgreSQL keeps its own.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let socket = PathBuf::from(format!("/tmp/.s.SAMTEST.{}.{stamp}", std::process::id()));
        let _listening = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _gone = Gone(socket.clone());
        let tmate = tempfile::Builder::new()
            .prefix("tmate-")
            .tempdir_in("/tmp")
            .unwrap();
        let tmate = tmate.path().to_path_buf();
        let runtime_in_tmp = tempfile::Builder::new()
            .prefix("runtime-dir-")
            .tempdir_in("/tmp")
            .unwrap();
        let runtime_in_tmp = runtime_in_tmp.path().to_path_buf();
        let p = PermissionSet::strict_gui();
        let fonts = home.join(".fonts");
        let note_of = |host: &HostInfo, this: &ThisStart| {
            let OwnPlaceWay::Link(link) = own_place_way(&host.home, ".fonts") else {
                panic!("~/.fonts is a link");
            };
            let skipped = [OwnLinkSkipped {
                rel: ".fonts",
                link,
                shown: false,
            }];
            own_place_links_note(host, this, &skipped, &[]).unwrap()
        };
        let check = |target: &Path, host: &HostInfo, this: &ThisStart| {
            let _ = std::fs::remove_file(&fonts);
            std::os::unix::fs::symlink(target, &fonts).unwrap();
            let why = linked_place_left_out(&p, host, &fonts, false, this);
            assert_eq!(
                why,
                Some(LeftOut::HostServices(target.to_path_buf())),
                "{}",
                target.display()
            );
            let note = left_out_note(
                "~/.fonts",
                why.as_ref().unwrap(),
                LeftOutPlace::Extra,
                false,
            );
            assert!(
                note.contains("where programs outside the sandbox listen"),
                "{note}"
            );
            let note = note_of(host, this);
            assert!(
                note.contains(&format!(
                    "~/.fonts (a link to {}, where programs outside the sandbox listen)",
                    target.display()
                )),
                "{note}"
            );
        };
        let plain = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        check(&socket, &plain, &none());
        check(&tmate, &plain, &none());
        for runtime in [&runtime_in_tmp, &runtime_elsewhere] {
            let host = HostInfo {
                runtime_dir: Some(runtime.clone()),
                ..plain.clone()
            };
            check(runtime, &host, &none());
        }
        let sams = ThisStart {
            writable: Vec::new(),
            sam_runtime: vec![sam_runtime.clone()],
            sams: Vec::new(),
            hidden_links: Vec::new(),
        };
        check(&sam_runtime.join("app"), &plain, &sams);
        // The control: an ordinary folder is followed, and its note names
        // no danger.
        let _ = std::fs::remove_file(&fonts);
        std::os::unix::fs::symlink(&ordinary, &fonts).unwrap();
        assert_eq!(
            linked_place_left_out(&p, &plain, &fonts, false, &sams),
            None
        );
        let note = note_of(&plain, &sams);
        assert!(
            note.contains(&format!("~/.fonts (a link to {})", ordinary.display()))
                && !note.contains("listen"),
            "{note}"
        );
    }

    /// The way to a place SAM shows on its own counts only the links below
    /// the home's real place ([`own_place_way`]): a relative or absolute
    /// link, one inside the home or out of it, one that leads nowhere, a
    /// loop, the place itself or a folder on its way. A link that holds the
    /// home itself (`/home/u` a link to `/data/u`) never counts, so such a
    /// home keeps its fonts. A missing part, a file on the way, a named
    /// pipe at the place, and a link on the way behind which the place does
    /// not exist leave nothing to bind. Every name SAM binds on its own is
    /// a plain path below the home, free of `..` and `.`, so no later entry
    /// slips past the walk.
    #[test]
    fn the_walk_to_an_own_place_counts_only_links_below_the_real_home() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        let outside = base.join("outside");
        for d in [
            real.join("dotfiles/config/fontconfig"),
            real.join("myfonts"),
            real.join(".local/share/fonts"),
            outside.clone(),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let way = |rel: &str| own_place_way(&named, rel);
        let link = |rel: &str| match way(rel) {
            OwnPlaceWay::Link(l) => l,
            other => panic!("~/{rel}: {other:?}"),
        };
        // The home behind a link, no link below it.
        assert_eq!(way(".local/share/fonts"), OwnPlaceWay::Plain);
        // Missing.
        assert_eq!(way(".fonts"), OwnPlaceWay::Missing);
        assert_eq!(way(".config/fontconfig"), OwnPlaceWay::Missing);
        // The place itself, relative and absolute, inside the home (as
        // named and at its real place) and out of it.
        for target in [
            PathBuf::from("myfonts"),
            named.join("myfonts"),
            real.join("myfonts"),
            outside.clone(),
        ] {
            let _ = std::fs::remove_file(real.join(".fonts"));
            std::os::unix::fs::symlink(&target, real.join(".fonts")).unwrap();
            let l = link(".fonts");
            assert_eq!(l.link, named.join(".fonts"), "{}", target.display());
            assert!(l.exists, "{}", target.display());
            assert_eq!(l.says, target);
            assert_eq!(
                l.leads,
                if target == outside {
                    outside.clone()
                } else {
                    real.join("myfonts")
                }
            );
        }
        // Dangling, and a loop: named, leading nowhere.
        std::fs::remove_file(real.join(".fonts")).unwrap();
        std::os::unix::fs::symlink(base.join("gone"), real.join(".fonts")).unwrap();
        let l = link(".fonts");
        assert!(!l.exists && l.says == base.join("gone"), "{l:?}");
        std::fs::remove_file(real.join(".fonts")).unwrap();
        std::os::unix::fs::symlink(".fonts", real.join(".fonts")).unwrap();
        assert!(!link(".fonts").exists);
        std::fs::remove_file(real.join(".fonts")).unwrap();
        // A folder on the way (GNU Stow folds `~/.config`), relative.
        std::os::unix::fs::symlink("dotfiles/config", real.join(".config")).unwrap();
        let l = link(".config/fontconfig");
        assert_eq!(l.link, named.join(".config"));
        assert_eq!(l.leads, real.join("dotfiles/config"));
        assert!(l.exists);
        // Behind it, a place that is not there: nothing to name.
        assert_eq!(way(".config/gtk-3.0"), OwnPlaceWay::Missing);
        std::fs::remove_file(real.join(".config")).unwrap();
        // A dangling folder on the way: nothing to name.
        std::os::unix::fs::symlink(base.join("gone"), real.join(".config")).unwrap();
        assert_eq!(way(".config/fontconfig"), OwnPlaceWay::Missing);
        std::fs::remove_file(real.join(".config")).unwrap();
        // A file on the way, and a named pipe at the place.
        std::fs::write(real.join(".config"), "").unwrap();
        assert_eq!(way(".config/fontconfig"), OwnPlaceWay::Missing);
        std::fs::remove_file(real.join(".config")).unwrap();
        let fifo = real.join(".gtkrc-2.0");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        assert_eq!(way(".gtkrc-2.0"), OwnPlaceWay::Missing);
        std::fs::remove_file(&fifo).unwrap();
        std::fs::write(&fifo, "").unwrap();
        assert_eq!(way(".gtkrc-2.0"), OwnPlaceWay::Plain);
        // Every name is a plain path below the home.
        let mut all = PermissionSet::strict_gui();
        all.advanced.host_themes = true;
        let names = own_home_places(&all);
        assert_eq!(names.len(), 3 + THEME_FILES.len());
        for rel in names {
            assert!(
                !rel.is_empty()
                    && Path::new(rel)
                        .components()
                        .all(|c| matches!(c, Component::Normal(_))),
                "{rel}"
            );
        }
    }

    /// One note per start names every font and theme place SAM skips for
    /// a link and where each link leads ([`own_place_links_note`]): in the
    /// order of [`own_home_places`], the places behind one link together,
    /// each place in the home written `~` under both names of a home kept
    /// behind a link, a link that leads nowhere as it says, and for a link
    /// to where programs outside the sandbox listen that danger. It never
    /// says the place is hidden. It tells how to show the files only where
    /// no grant shows the place, and names the places it keeps read-only.
    #[test]
    fn one_note_names_every_font_and_theme_link_and_where_it_leads() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        for d in [
            "dotfiles/config/fontconfig",
            "dotfiles/config/gtk-3.0",
            "myfonts",
        ] {
            std::fs::create_dir_all(real.join(d)).unwrap();
        }
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        std::os::unix::fs::symlink(real.join("dotfiles/config"), real.join(".config")).unwrap();
        std::os::unix::fs::symlink("myfonts", real.join(".fonts")).unwrap();
        std::fs::create_dir_all(real.join(".local/share")).unwrap();
        std::os::unix::fs::symlink(base.join("gone"), real.join(".local/share/fonts")).unwrap();
        let sockets = tempfile::Builder::new()
            .prefix("tmux-")
            .tempdir_in("/tmp")
            .unwrap();
        let sockets = std::fs::canonicalize(sockets.path()).unwrap();
        std::os::unix::fs::symlink(&sockets, real.join(".icons")).unwrap();
        let host = HostInfo {
            home: named.clone(),
            ..Default::default()
        };
        let mut p = PermissionSet::strict_gui();
        p.advanced.host_themes = true;
        let decided = own_places_from_settings(&p, &host, &[], &none());
        let links: Vec<&str> = decided
            .iter()
            .filter(|(_, d)| matches!(d, OwnBind::Link(_)))
            .map(|(r, _)| *r)
            .collect();
        assert_eq!(
            links,
            [
                ".local/share/fonts",
                ".fonts",
                ".config/fontconfig",
                ".config/gtk-3.0",
                ".icons"
            ]
        );
        let note = own_place_links_note_from_settings(&p, &host, &[], &none()).unwrap();
        let items = format!(
            "SAM does not bind ~/.local/share/fonts (a link to {gone}, which leads nowhere now); \
             ~/.fonts (a link to ~/myfonts); \
             ~/.config/fontconfig, ~/.config/gtk-3.0 (behind ~/.config, a link to ~/dotfiles/config); \
             ~/.icons (a link to {sockets}, where programs outside the sandbox listen) \
             for this app on its own: each is a link, or lies behind a link, in your home, \
             and SAM does not follow such a link for your fonts and theme files. \
             The app still sees what its other folders show there. \
             If you made the link yourself, keeping the real files at that place lets SAM show them.",
            gone = base.join("gone").display(),
            sockets = sockets.display(),
        );
        assert_eq!(note, items);
        assert!(
            !note.contains("hidden") && !note.contains("not shown"),
            "{note}"
        );
        // A grant that shows every place: no advice; and a place kept
        // read-only is named.
        let link = |rel: &'static str| {
            decided
                .iter()
                .find_map(|(r, d)| match d {
                    OwnBind::Link(l) if *r == rel => Some(OwnLinkSkipped {
                        rel,
                        link: l.clone(),
                        shown: true,
                    }),
                    _ => None,
                })
                .unwrap()
        };
        let note = own_place_links_note(&host, &none(), &[link(".fonts")], &[real.join("myfonts")])
            .unwrap();
        assert!(
            note.ends_with(
                "The app still sees what its other folders show there. \
                 SAM keeps ~/myfonts read-only where the app's other folders show them."
            ),
            "{note}"
        );
        assert_eq!(own_place_links_note(&host, &none(), &[], &[]), None);
    }

    /// In a private home, a font place that lies in a guarded place by its
    /// name (SAM's own folder set to `~/.local/share`), or holds one by its
    /// name (`XDG_DATA_HOME` set inside `~/.fonts`, which puts the keyrings
    /// folder there), is not bound, and the start says why
    /// ([`own_place_decision`]); where a grant shows the place anyway, it
    /// is bound read-only, which only narrows it.
    #[test]
    fn a_font_place_inside_a_guarded_place_by_name_is_not_bound_in_a_private_home() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/u");
        for d in [".local/share/fonts", ".fonts", "dat/fonts"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let sams = [home.join(".local/share")];
        let named = guarded_places_named_with(&home, &sams, None, None);
        let everywhere = guarded_places_everywhere_with(&home, &sams, None, None);
        let decide = |rel: &str, shown: bool| {
            own_place_decision(&host, rel, &|_| shown, &named, &everywhere)
        };
        assert_eq!(
            decide(".local/share/fonts", false),
            OwnBind::Inside(home.join(".local/share"))
        );
        assert_eq!(decide(".local/share/fonts", true), OwnBind::Bind);
        assert_eq!(decide(".fonts", false), OwnBind::Bind);
        let note = own_place_guarded_note(
            &host,
            ".local/share/fonts",
            &decide(".local/share/fonts", false),
        )
        .unwrap();
        assert_eq!(
            note,
            "SAM does not bind ~/.local/share/fonts for this app on its own because it lies in \
             ~/.local/share, a place SAM protects (your keys or passwords, files the desktop \
             runs, or SAM's own files). The app still sees what its other folders show there."
        );
        // A guarded place by name under `XDG_DATA_HOME`, set inside the
        // fonts: the fonts hold the keyrings folder.
        let in_fonts = home.join(".fonts/data");
        std::fs::create_dir_all(&in_fonts).unwrap();
        let named = guarded_places_named_with(&home, &[], None, Some(in_fonts.clone()));
        let everywhere = guarded_places_everywhere_with(&home, &[], None, Some(in_fonts.clone()));
        assert!(
            matches!(
                own_place_decision(&host, ".fonts", &|_| false, &named, &everywhere),
                OwnBind::Holds(g) if g.starts_with(&in_fonts)
            ),
            "{named:?}"
        );
        assert_eq!(
            own_place_decision(&host, ".fonts", &|_| true, &named, &everywhere),
            OwnBind::Bind
        );
    }

    /// Makes the folders `dirs` under `base`.
    fn make_dirs(base: &Path, dirs: &[&str]) {
        for d in dirs {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
    }

    /// Makes `at` a link to `to`.
    fn link_to(to: &Path, at: &Path) {
        std::os::unix::fs::symlink(to, at).unwrap();
    }

    /// Whether `r` refuses the opened path `p`, on its one walk.
    fn refuses_opened(r: &RefusedForOpened, p: &Path) -> bool {
        r.refuses(p, &follow(p))
    }

    /// A file or folder named on the command line is also refused where a
    /// key folder, start place or credential store really leads
    /// (`~/.netrc` a link to `~/Sync/netrc`, `~/.bashrc` to
    /// `~/dotfiles/bashrc`), while a user folder set there is shown as
    /// before (user folders do not ask this list). Where `~/.config` really
    /// is kept (`~/dotfiles/config`), other files are shared and the start
    /// places and stores in it are refused (`autostart/x.desktop`,
    /// `git/credentials`). Where a start place, key folder or credential
    /// store leads to the home (`~/.config/fish`, `~/.ssh`, `~/.oci` or
    /// `~/.password-store` a link to `~`), every file in the home is
    /// refused (`~/conf.d`, `~/config.fish`), and where a store leads to a
    /// folder above the home (`~/.kube` a link to the scratch folder
    /// standing for `/`), every file in that folder is. A way that does not
    /// end (a loop of links, `a` to `b` and `b` to `a`) is refused on its
    /// own, though it leads neither to the home nor above it.
    #[test]
    fn opened_files_are_also_refused_where_a_listed_place_leads() {
        let t = scratch();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/ann");
        make_dirs(
            &home,
            &[
                "Sync",
                "dotfiles/config/helix",
                "dotfiles/config/autostart",
                "dotfiles/config/git",
                "work",
            ],
        );
        for f in [
            "Sync/netrc",
            "dotfiles/bashrc",
            "dotfiles/config/helix/config.toml",
            "dotfiles/config/autostart/x.desktop",
            "dotfiles/config/git/credentials",
            "work/a.txt",
        ] {
            std::fs::write(home.join(f), "x").unwrap();
        }
        link_to(&home.join("Sync/netrc"), &home.join(".netrc"));
        link_to(&home.join("dotfiles/bashrc"), &home.join(".bashrc"));
        link_to(&home.join("dotfiles/config"), &home.join(".config"));
        let opened = refused_for_opened_with(&home, None, None);
        for p in [home.join("Sync/netrc"), home.join("dotfiles/bashrc")] {
            assert!(refuses_opened(&opened, &p), "{p:?} is not shared");
            assert!(
                user_folder_place(&p, &home).is_some(),
                "{p:?} as a user folder is shown"
            );
        }
        for f in [
            "dotfiles/config/autostart/x.desktop",
            "dotfiles/config/git/credentials",
        ] {
            assert!(
                refuses_opened(&opened, &home.join(f)),
                "{f} where ~/.config really is"
            );
        }
        for p in [
            home.join("work/a.txt"),
            home.join("dotfiles/config/helix/config.toml"),
        ] {
            assert!(!refuses_opened(&opened, &p), "{p:?} is shared");
        }
        // A start place, key folder or credential store that leads to the
        // home: the programs outside the sandbox read its files from the
        // home itself (fish reads `~/config.fish`, the OCI tool
        // `~/config`).
        for (who, place) in [
            ("bo", ".config/fish"),
            ("cy", ".ssh"),
            ("dee", ".oci"),
            ("eve", ".password-store"),
        ] {
            let home = base.join("home").join(who);
            make_dirs(&home, &[".config", "conf.d"]);
            for f in ["conf.d/x.fish", "config.fish"] {
                std::fs::write(home.join(f), "x").unwrap();
            }
            link_to(&home, &home.join(place));
            let opened = refused_for_opened_with(&home, None, None);
            for f in ["conf.d", "conf.d/x.fish", "config.fish"] {
                assert!(
                    refuses_opened(&opened, &home.join(f)),
                    "{f} with {place} a link to the home"
                );
            }
        }
        // A credential store that leads to a folder above the home refuses
        // every file in that folder, in the home and outside it; the system
        // folders are judged below the scratch folder, so only the store
        // refuses `out/x.txt`.
        let home = base.join("home/fay");
        make_dirs(&home, &["work"]);
        make_dirs(&base, &["out"]);
        for f in [home.join("work/a.txt"), base.join("out/x.txt")] {
            std::fs::write(&f, "x").unwrap();
        }
        link_to(&base, &home.join(".kube"));
        let opened = refused_for_opened_with(&home, None, None).under_root(base.clone());
        for p in [home.join("work/a.txt"), base.join("out/x.txt")] {
            assert!(
                refuses_opened(&opened, &p),
                "{p:?} with .kube a link above the home"
            );
        }
        // A way SAM cannot follow to its end (a loop of links, `a` to `b`
        // and `b` to `a`) is refused on its own: it leads neither to the
        // home nor above it, into no system folder (judged below the
        // scratch folder) and into no listed place (a home without links).
        let home = base.join("home/gus");
        make_dirs(&home, &["work"]);
        make_dirs(&base, &["loop"]);
        link_to(Path::new("b"), &base.join("loop/a"));
        link_to(Path::new("a"), &base.join("loop/b"));
        let opened = refused_for_opened_with(&home, None, None).under_root(base.clone());
        for p in [base.join("loop/a"), base.join("loop/a/x")] {
            let way = follow(&p);
            assert!(way.stuck, "{p:?} is a way that does not end");
            assert!(
                !is_home_or_above(&home, &home, &way.leads),
                "{p:?} leads neither to the home nor above it"
            );
            assert!(
                refuses_opened(&opened, &p),
                "{p:?} in a loop of links is not shared"
            );
        }
    }

    /// For files named on the command line, system folders count only
    /// outside the home: a home kept behind a link in a system folder
    /// (`/home/ann` a link to `/var/home/ann`, or `/home` a link to
    /// `/var/home` that is a link itself) keeps its files; a file in a
    /// system folder, one leading into one (`/mnt` a link to `/var/mnt`)
    /// and one whose way passes a link in one are refused; with the home
    /// at `/` (no `HOME`), nothing counts as in the home. What a system
    /// folder is: `/etc`, `/usr` and `/run` and what lies in them, not
    /// `/opt`, `/srv`, a drive under `/run/media` or `/home` (by the text
    /// alone). The files are judged below a scratch folder standing for
    /// `/`, so the computer's own layout never matters.
    #[test]
    fn opened_files_count_system_folders_only_outside_the_home() {
        for system in ["/etc/x", "/usr/share/doc", "/run/user/1000"] {
            assert!(crate::risk::is_system_folder(Path::new(system)), "{system}");
        }
        for other in ["/opt/x", "/srv/x", "/run/media/u/disk/Docs", "/home/u"] {
            assert!(!crate::risk::is_system_folder(Path::new(other)), "{other}");
        }
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        make_dirs(
            &root,
            &[
                "var/home/ann/Documents",
                "var/lib/x",
                "var/mnt/disk",
                "sys",
                "b",
                "opt/x",
                "etc/x",
                "home",
            ],
        );
        link_to(&root.join("var/home/ann"), &root.join("home/ann"));
        link_to(&root.join("var/mnt"), &root.join("mnt"));
        link_to(&root.join("b"), &root.join("sys/lnk"));
        link_to(&root.join("sys/lnk"), &root.join("a"));
        let home = root.join("home/ann");
        let r = refused_for_opened_with(&home, None, None).under_root(root.clone());
        assert!(
            !refuses_opened(&r, &home.join("Documents")),
            "the home under /var"
        );
        assert!(
            !refuses_opened(&r, &root.join("opt/x")),
            "/opt is no system folder"
        );
        for p in [
            root.join("var/lib/x"),
            root.join("mnt/disk"),
            root.join("a"),
        ] {
            assert!(refuses_opened(&r, &p), "{p:?} is refused");
        }
        // The home's own way passes a link in a system folder.
        let t2 = scratch();
        let root2 = std::fs::canonicalize(t2.path()).unwrap();
        make_dirs(&root2, &["data/home/ann/Documents", "var"]);
        link_to(&root2.join("data/home"), &root2.join("var/home"));
        link_to(&root2.join("var/home"), &root2.join("home"));
        let home2 = root2.join("home/ann");
        let r = refused_for_opened_with(&home2, None, None).under_root(root2.clone());
        assert!(
            !refuses_opened(&r, &home2.join("Documents")),
            "the home's own way"
        );
        // The home at `/`.
        let r = refused_for_opened_with(Path::new("/"), None, None).under_root(root.clone());
        assert!(refuses_opened(&r, &root.join("etc/x")), "the home at /");
    }

    /// Settings with these extra folders, read-only (`write` false) or
    /// writable.
    fn with_folders(paths: &[&str], write: bool) -> PermissionSet {
        let mut p = PermissionSet::strict_gui();
        let list = paths.iter().map(|x| x.to_string()).collect();
        if write {
            p.filesystem.custom_write = list;
        } else {
            p.filesystem.custom_read = list;
        }
        p
    }

    /// SAM refuses a new grant of /tmp or of a known socket folder in it (tmux, SSH, the X server …), however the path is written and whether
    /// read-only or writable (owner decision 10 of 2026-11-23). Another
    /// folder in /tmp, /var/tmp, / and a relative path are not refused
    /// here: SAM rates them by their names as before.
    #[test]
    fn a_new_grant_of_tmp_is_refused_however_it_is_written() {
        let home = Path::new("/home/erika");
        let none = PermissionSet::strict_gui();
        for path in [
            "/tmp",
            "/tmp/",
            "/tmp/.",
            "//tmp",
            "/tmp/x/..",
            "/var/../tmp",
            "~/../../tmp",
            "$HOME/../../tmp",
            "/tmp/.X11-unix",
            "/tmp/tmux-1000",
            "/tmp/ssh-XXXXabcd",
            "/tmp/dbus-AbCdEf1234",
            "/tmp/pulse-AbCdEf1234",
            "/tmp/emacs1000",
            "/tmp/.ICE-unix",
            "/tmp/.XIM-unix",
        ] {
            assert!(refused_tmp_grant(path, home), "{path}");
            for write in [false, true] {
                assert_eq!(
                    new_tmp_grants(&none, &with_folders(&[path], write), home),
                    vec![path.to_string()],
                    "{path}, writable: {write}"
                );
            }
        }
        for path in [
            "/tmp/exchange",
            "/var/tmp",
            "/var/tmp/x",
            "/",
            "tmp",
            "~/tmp",
        ] {
            assert!(!refused_tmp_grant(path, home), "{path}");
            for write in [false, true] {
                assert!(
                    new_tmp_grants(&none, &with_folders(&[path], write), home).is_empty(),
                    "{path}, writable: {write}"
                );
            }
        }
        // A path written relative names a different place at each start
        // (`../../../../tmp` from any folder, `tmp` from `/`): every new
        // one is refused by its own rule, a harmless-looking one too; an
        // older one may stay.
        for path in ["tmp", "../../../../tmp", "./tmp", "notes", "~erika/x"] {
            assert!(is_relative_grant(path), "{path}");
            for write in [false, true] {
                let after = with_folders(&[path], write);
                assert_eq!(
                    new_relative_grants(&none, &after, home),
                    vec![path.to_string()],
                    "{path}, writable: {write}"
                );
                assert!(
                    new_relative_grants(&after, &after, home).is_empty(),
                    "{path}"
                );
            }
        }
        for path in ["/tmp", "~", "~/x", "$HOME/x"] {
            assert!(!is_relative_grant(path), "{path}");
        }
        // Judged as the start reads it: a bare $HOME and leading spaces
        // count from the start's folder there.
        for path in ["$HOME", " ~/x", " /tmp"] {
            assert!(is_relative_grant(path), "{path:?}");
            assert_eq!(
                new_relative_grants(&none, &with_folders(&[path], false), home),
                vec![path.to_string()],
                "{path:?}"
            );
        }
    }

    /// A folder in the home that is a link to /tmp, or to a known socket folder in it, is refused as a new grant where it leads; a
    /// link to an ordinary folder is not.
    #[test]
    fn a_link_that_leads_to_tmp_is_refused_as_a_new_grant() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        std::fs::create_dir(home.join("work")).unwrap();
        std::os::unix::fs::symlink("/tmp", home.join("t")).unwrap();
        std::os::unix::fs::symlink("/tmp/.X11-unix", home.join("x")).unwrap();
        std::os::unix::fs::symlink(home.join("work"), home.join("w")).unwrap();
        let none = PermissionSet::strict_gui();
        let written_out = format!("{}/t", home.display());
        for path in ["~/t", "~/x", "~/t/", written_out.as_str()] {
            assert!(refused_tmp_grant(path, home), "{path}");
            assert_eq!(
                new_tmp_grants(&none, &with_folders(&[path], false), home),
                vec![path.to_string()],
                "{path}"
            );
        }
        assert!(!refused_tmp_grant("~/w", home));
        assert!(!refused_tmp_grant("~/work", home));
    }

    /// An older grant of /tmp is no new grant: it may stay as it is, also
    /// written another way, or become read-only; making it writable, or
    /// adding another such folder, is refused.
    #[test]
    fn an_older_tmp_grant_may_stay_or_be_narrowed_but_not_widened() {
        let home = Path::new("/home/erika");
        let read = with_folders(&["/tmp"], false);
        let write = with_folders(&["/tmp"], true);
        assert!(new_tmp_grants(&read, &read, home).is_empty());
        assert!(new_tmp_grants(&write, &write, home).is_empty());
        assert!(new_tmp_grants(&write, &with_folders(&["/tmp/"], true), home).is_empty());
        assert!(new_tmp_grants(&write, &read, home).is_empty(), "narrowed");
        assert_eq!(new_tmp_grants(&read, &write, home), vec!["/tmp"], "widened");
        let mut more = read.clone();
        more.filesystem.custom_read.push("/tmp/.X11-unix".into());
        more.filesystem.custom_read.push("/tmp/exchange".into());
        assert_eq!(new_tmp_grants(&read, &more, home), vec!["/tmp/.X11-unix"]);
    }

    /// The folder of an app's own lies in /tmp, is never refused and is
    /// none of the folders where programs outside the sandbox listen,
    /// whatever the app's id; it replaces each refused grant in a list.
    #[test]
    fn the_folder_of_its_own_is_never_refused_nor_a_socket_folder() {
        let home = Path::new("/home/erika");
        for id in [
            "appimage-krita-1a2b3c4d",
            "appimage-tmux-0000",
            "appimage-ssh-agent-ffff",
            "appimage-x-1",
        ] {
            let own = own_tmp_folder(id);
            let shown = own.to_string_lossy();
            assert_eq!(own.parent(), Some(Path::new("/tmp")), "{id}");
            assert!(!refused_tmp_grant(&shown, home), "{id}");
            assert!(!crate::risk::shows_host_sockets_in(&shown, home), "{id}");
            assert!(!crate::risk::is_dangerous_grant(&shown), "{id}");
            let list: Vec<String> = ["/a", "/tmp", "/tmp/.X11-unix", "/b"]
                .iter()
                .map(|x| x.to_string())
                .collect();
            assert_eq!(
                with_own_tmp_folder(&list, &shown, home),
                vec!["/a".to_string(), shown.to_string(), "/b".to_string()],
                "{id}"
            );
        }
    }

    /// "Your files" judges each entry at the top of the home by where
    /// things really are, links followed, also a link whose target is not
    /// there yet, and never by its name alone: the rule for passwords, keys
    /// and SAM's folders leaves out an entry that is, holds or lies in a
    /// password file or folder, a key folder or one of SAM's folders
    /// (`~/snap`, `~/Sync` where `~/.gnupg` leads, the folder
    /// `XDG_CONFIG_HOME` names, `~/Apps` holding SAM's unpacked apps); the
    /// rule for start places shows one read-only that is, holds or lies in
    /// a start place or a folder above one (`~/bin`, `~/dotfiles` where
    /// `~/.bashrc` leads, `~/conf` where `~/.config/fish` leads before it
    /// exists there); every other entry is shown.
    #[test]
    fn your_files_judges_each_entry_by_where_things_really_are() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        for d in [
            "Projects",
            "bin",
            "snap",
            "dotfiles",
            "Sync/gnupg",
            "cfg",
            "Apps/sam",
            "conf",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join("dotfiles/bashrc"), "# mine\n").unwrap();
        symlink(home.join("dotfiles/bashrc"), home.join(".bashrc")).unwrap();
        symlink(home.join("Sync/gnupg"), home.join(".gnupg")).unwrap();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        // Not there yet: the app would make `~/conf/fish` with "your files".
        symlink(home.join("conf/fish"), home.join(".config/fish")).unwrap();
        let sams = vec![home.join("Apps/sam")];
        let rules = TopRules::with(&home, &sams, Some(home.join("cfg")), None);
        let rule = |n: &str| rules.entry(std::ffi::OsStr::new(n));
        assert_eq!(rule("Projects"), TopEntry::Shown);
        assert_eq!(
            rule("snap"),
            TopEntry::LeftOut {
                place: home.join("snap"),
                by: Guard::Secrets(None),
                how: Touch::Is
            }
        );
        assert_eq!(
            rule("Sync"),
            TopEntry::LeftOut {
                place: home.join(".gnupg"),
                by: Guard::Secrets(None),
                how: Touch::Holds
            }
        );
        assert!(
            matches!(
                rule("cfg"),
                TopEntry::LeftOut {
                    by: Guard::Settings("XDG_CONFIG_HOME"),
                    how: Touch::Is,
                    ..
                }
            ),
            "{:?}",
            rule("cfg")
        );
        assert_eq!(
            rule("Apps"),
            TopEntry::LeftOut {
                place: home.join("Apps/sam"),
                by: Guard::Sams,
                how: Touch::Holds
            }
        );
        assert_eq!(
            rule("bin"),
            TopEntry::ReadOnly {
                place: home.join("bin"),
                how: Touch::Is
            }
        );
        assert_eq!(
            rule("dotfiles"),
            TopEntry::ReadOnly {
                place: home.join(".bashrc"),
                how: Touch::Holds
            }
        );
        assert!(
            matches!(
                rule("conf"),
                TopEntry::ReadOnly {
                    how: Touch::Holds,
                    ..
                }
            ),
            "{:?}",
            rule("conf")
        );
        // A store kept as a link to the home: every entry lies in it.
        symlink(&home, home.join(".aws")).unwrap();
        let rules = TopRules::with(&home, &[], None, None);
        assert_eq!(
            rules.entry(std::ffi::OsStr::new("Projects")),
            TopEntry::LeftOut {
                place: home.join(".aws"),
                by: Guard::Secrets(None),
                how: Touch::LiesIn
            }
        );
        // The notes name the entry and the place.
        let note = top_entry_note(&home.join("Sync"), &rule("Sync")).unwrap();
        assert!(note.contains("gnupg") && note.contains("Sync"), "{note}");
        assert_eq!(
            top_entry_note(&home.join("Projects"), &TopEntry::Shown),
            None
        );
    }

    /// Every link on the way to a guarded place counts as that place: an
    /// entry that holds such a link is read-only (start places) or left
    /// out (keys), since an app that could write there could change the
    /// link. A link that is the home or a folder above it counts for
    /// nothing, or every entry would lie in it.
    #[test]
    fn your_files_judges_the_links_on_the_way_to_a_guarded_place() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let real = std::fs::canonicalize(t.path()).unwrap();
        // The home reached through a link, as `/home` on Fedora Atomic.
        std::fs::create_dir_all(real.join("var/home/u")).unwrap();
        symlink(real.join("var/home"), real.join("home")).unwrap();
        let home = real.join("home/u");
        for d in ["Projects", "Work", ".dotfiles", ".k/ssh", "Music"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join(".dotfiles/bashrc"), "# mine\n").unwrap();
        symlink(home.join(".dotfiles"), home.join("Projects/dots")).unwrap();
        symlink(home.join("Projects/dots/bashrc"), home.join(".bashrc")).unwrap();
        symlink(home.join(".k"), home.join("Work/keys")).unwrap();
        symlink(home.join("Work/keys/ssh"), home.join(".ssh")).unwrap();
        let rules = TopRules::with(&home, &[], None, None);
        let rule = |n: &str| rules.entry(std::ffi::OsStr::new(n));
        assert_eq!(
            rule("Projects"),
            TopEntry::ReadOnly {
                place: home.join(".bashrc"),
                how: Touch::Way
            }
        );
        assert_eq!(
            rule("Work"),
            TopEntry::LeftOut {
                place: home.join(".ssh"),
                by: Guard::Secrets(None),
                how: Touch::Way
            }
        );
        assert_eq!(rule("Music"), TopEntry::Shown, "the home's own link");
        assert_eq!(rules.top_left_out(), None);
        let note = top_entry_note(&home.join("Projects"), &rule("Projects")).unwrap();
        assert!(
            note.contains("the way to") && note.contains(".bashrc"),
            "{note}"
        );
        // What lies in a link on the way cannot change it.
        std::fs::create_dir_all(home.join(".dotfiles/inner")).unwrap();
        assert_eq!(
            rules.place(&[real.join("var/home/u/Projects/dots/inner")]),
            TopEntry::Shown
        );
    }

    /// The folders the variables name where programs keep their settings,
    /// data, state and caches, and the key and password folders their
    /// variables move, are left out by the rule for passwords, keys and
    /// SAM's folders, each note naming its
    /// variable; one of the four settings folders that is the home itself
    /// leaves out every entry at the top, with one note, and the user
    /// folders are judged by their own places.
    #[test]
    fn your_files_leaves_out_the_folders_the_variables_name() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        for d in [
            "cfg", "data", "state", "cache", "keys", "pass", "Cache", "Docs", "Projects",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let set = [
            ("XDG_CONFIG_HOME", "cfg"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CACHE_HOME", "cache"),
            ("GNUPGHOME", "keys"),
            ("PASSWORD_STORE_DIR", "pass"),
        ];
        for (v, d) in set {
            let at = home.join(d);
            let vars = crate::host::FolderVars::default().with(v, at.clone());
            let rules = TopRules::with_vars(&home, &[], &vars);
            let rule = rules.entry(std::ffi::OsStr::new(d));
            let by = match v {
                "GNUPGHOME" | "PASSWORD_STORE_DIR" => Guard::Secrets(Some(v)),
                _ => Guard::Settings(v),
            };
            assert_eq!(
                rule,
                TopEntry::LeftOut {
                    place: at.clone(),
                    by,
                    how: Touch::Is
                },
                "{v}"
            );
            let note = top_entry_note(&at, &rule).unwrap();
            assert!(note.contains(v), "{note}");
            assert_eq!(
                rules.entry(std::ffi::OsStr::new("Projects")),
                TopEntry::Shown,
                "{v}"
            );
        }
        // The folder by default, kept as a link into a visible folder.
        symlink(home.join("Cache"), home.join(".cache")).unwrap();
        let rules = TopRules::with(&home, &[], None, None);
        assert_eq!(
            rules.entry(std::ffi::OsStr::new("Cache")),
            TopEntry::LeftOut {
                place: home.join(".cache"),
                by: Guard::Settings("XDG_CACHE_HOME"),
                how: Touch::Is
            }
        );
        // The settings folder is the home itself: no entry, one note, and a
        // user folder judged by its own place.
        let rules = TopRules::with(&home, &[], Some(home.clone()), None);
        assert_eq!(
            rules.top_left_out(),
            Some(("XDG_CONFIG_HOME", home.as_path()))
        );
        assert!(matches!(
            rules.entry(std::ffi::OsStr::new("Projects")),
            TopEntry::LeftOut { .. }
        ));
        assert_eq!(rules.folder(&home.join("Docs")), TopEntry::Shown);
        assert!(top_left_out_note("XDG_CONFIG_HOME", &home).contains("XDG_CONFIG_HOME"));
        // A folder above the home counts as the home.
        let above = home.parent().unwrap().to_path_buf();
        let rules = TopRules::with(&home, &[], None, Some(above));
        assert_eq!(rules.top_left_out().map(|(v, _)| v), Some("XDG_DATA_HOME"));
        // The lists `XDG_CONFIG_DIRS` and `XDG_DATA_DIRS`: a folder in them
        // that lies in the home is kept out; one outside it counts for
        // nothing; one that is the home itself leaves out every entry.
        for v in ["XDG_CONFIG_DIRS", "XDG_DATA_DIRS"] {
            let value =
                std::env::join_paths([PathBuf::from("/etc/xdg"), home.join("Docs")]).unwrap();
            let vars = crate::host::FolderVars::from_lookup(&|w| (w == v).then(|| value.clone()));
            let rules = TopRules::with_vars(&home, &[], &vars);
            assert_eq!(
                rules.entry(std::ffi::OsStr::new("Docs")),
                TopEntry::LeftOut {
                    place: home.join("Docs"),
                    by: Guard::Settings(v),
                    how: Touch::Is
                },
                "{v}"
            );
            assert_eq!(
                rules.entry(std::ffi::OsStr::new("Projects")),
                TopEntry::Shown
            );
            let at_home = crate::host::FolderVars::default().with(v, home.clone());
            let rules = TopRules::with_vars(&home, &[], &at_home);
            assert_eq!(rules.top_left_out().map(|(w, _)| w), Some(v));
        }
    }

    /// Every hidden name at the top that is a link is a setting kept
    /// somewhere else: an entry or a user folder that is or holds where it
    /// leads, or a link on its way, is read-only, with its own note (`~/.vim`
    /// a link into `~/dotfiles`, listed as a start place or not); the rule
    /// for passwords, keys and SAM's folders still leaves such an entry out
    /// (`~/.ssh` a link into `~/keys2`); a hidden link to the home itself
    /// makes no entry read-only; without the listing nothing changes.
    #[test]
    fn a_hidden_setting_kept_in_a_visible_folder_makes_it_read_only() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["dotfiles/vim", "keys2/ssh", "Projects", "Documents/emacs"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        symlink(home.join("dotfiles/vim"), home.join(".vim")).unwrap();
        symlink(home.join("keys2/ssh"), home.join(".ssh")).unwrap();
        symlink(home.join("Documents/emacs"), home.join(".emacs.d")).unwrap();
        symlink(&home, home.join(".home")).unwrap();
        let hidden = hidden_links_at_top(&home);
        assert!(hidden.contains(&home.join(".vim")), "{hidden:?}");
        assert!(!hidden.contains(&home.join("Projects")), "{hidden:?}");
        let rules = TopRules::with(&home, &[], None, None).with_hidden_links(&hidden);
        let rule = |n: &str| rules.entry(std::ffi::OsStr::new(n));
        assert_eq!(
            rule("dotfiles"),
            TopEntry::Setting {
                place: home.join(".vim"),
                how: Touch::Holds
            }
        );
        assert!(matches!(rule("keys2"), TopEntry::LeftOut { .. }));
        assert_eq!(rule("Projects"), TopEntry::Shown);
        assert!(matches!(
            rules.folder(&home.join("Documents")),
            TopEntry::Setting { .. }
        ));
        let note = top_entry_note(&home.join("dotfiles"), &rule("dotfiles")).unwrap();
        assert!(
            note.contains("hidden setting") && note.contains(".vim"),
            "{note}"
        );
        // Without the listing (a question outside a start that has none).
        let plain = TopRules::with(&home, &[], None, None);
        assert_eq!(
            plain.entry(std::ffi::OsStr::new("dotfiles")),
            TopEntry::Shown
        );
        // A user folder only "your files" grants, judged with the listing.
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        host.xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let mut p = PermissionSet::strict_gui();
        p.filesystem.files = Access::Rw;
        let this = ThisStart {
            hidden_links: hidden.clone(),
            ..Default::default()
        };
        assert_eq!(
            user_folder_access(&p, &host, "documents", &this),
            Access::Ro
        );
        assert_eq!(
            files_shows(&p, &host, &home.join("dotfiles/x"), &this),
            Some(false)
        );
        assert_eq!(
            files_shows(&p, &host, &home.join("Projects/x"), &this),
            Some(true)
        );
    }

    /// A user folder only "your files" grants is judged as an entry,
    /// wherever it is: left out where it holds a key folder (the rule for
    /// passwords, keys and SAM's folders, with its note), read-only where
    /// it holds a start file (the rule for start places), as
    /// the whole home shows it where that home shows it, and one set on its
    /// own keeps its own access.
    #[test]
    fn a_user_folder_only_your_files_grants_follows_the_rules_of_an_entry() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        let data = home.parent().unwrap().join("data");
        for d in ["Documents/gnupg", "Music/dots", "Pictures"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(data.join("Videos/fish")).unwrap();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        symlink(home.join("Documents/gnupg"), home.join(".gnupg")).unwrap();
        std::fs::write(home.join("Music/dots/bashrc"), "# mine\n").unwrap();
        symlink(home.join("Music/dots/bashrc"), home.join(".bashrc")).unwrap();
        symlink(data.join("Videos/fish"), home.join(".config/fish")).unwrap();
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        for (k, d) in [
            ("documents", home.join("Documents")),
            ("music", home.join("Music")),
            ("pictures", home.join("Pictures")),
            ("videos", data.join("Videos")),
        ] {
            host.xdg_dirs.insert(k.into(), d);
        }
        let mut p = PermissionSet::strict_gui();
        p.filesystem.files = Access::Rw;
        let this = ThisStart::default();
        assert!(matches!(
            files_user_folder_rule(&p, &host, "documents", &none()),
            Some(TopEntry::LeftOut {
                by: Guard::Secrets(None),
                how: Touch::Holds,
                ..
            })
        ));
        assert!(matches!(
            user_folder_refused(&p, &host, "documents", &this),
            Some(UserFolderRefused::Files(_))
        ));
        let note = user_folder_refused_note(
            "documents",
            &home.join("Documents"),
            &user_folder_refused(&p, &host, "documents", &this).unwrap(),
            true,
        );
        assert!(note.contains(".gnupg"), "{note}");
        assert_eq!(user_folder_access(&p, &host, "music", &none()), Access::Ro);
        assert_eq!(user_folder_access(&p, &host, "videos", &none()), Access::Ro);
        assert_eq!(
            user_folder_access(&p, &host, "pictures", &none()),
            Access::Rw
        );
        assert_eq!(user_folder_refused(&p, &host, "music", &this), None);
        // With the whole home read-only: as the home shows it, in the home;
        // outside it, by the rule.
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        assert_eq!(user_folder_refused(&p, &host, "documents", &this), None);
        assert_eq!(
            user_folder_access(&p, &host, "documents", &none()),
            Access::Ro
        );
        assert_eq!(user_folder_access(&p, &host, "videos", &none()), Access::Ro);
        p.filesystem.home = false;
        // Set on its own: its own rules, its own access.
        p.filesystem.documents = Access::Rw;
        p.filesystem.music = Access::Rw;
        assert_eq!(
            files_user_folder_rule(&p, &host, "documents", &none()),
            None
        );
        assert!(!matches!(
            user_folder_refused(&p, &host, "documents", &this),
            Some(UserFolderRefused::Files(_))
        ));
        assert_eq!(user_folder_access(&p, &host, "music", &none()), Access::Rw);
    }

    /// The same rule for a single place, as the sandbox's folder lists ask
    /// it ([`files_shows`]): inside an entry at its rule's access, nothing
    /// at the top itself, in a hidden entry, at a link, a user folder's
    /// place or anything without "your files".
    #[test]
    fn your_files_answers_for_one_place_as_for_its_entry() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["Projects/app", "bin", "snap", ".hidden", "Documents"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        symlink(home.join("Projects"), home.join("Proj")).unwrap();
        let mut host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        host.xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let mut p = PermissionSet::strict_gui();
        let at = |rel: &str| home.join(rel);
        assert_eq!(
            files_shows(&p, &host, &at("Projects/app"), &none()),
            None,
            "not granted"
        );
        p.filesystem.files = Access::Rw;
        assert_eq!(
            files_shows(&p, &host, &at("Projects/app"), &none()),
            Some(true)
        );
        assert_eq!(
            files_shows(&p, &host, &at("bin/tool"), &none()),
            Some(false)
        );
        for rel in [
            "snap/x",
            ".hidden/x",
            "",
            "Proj/app",
            "Documents/x",
            "Missing/x",
        ] {
            assert_eq!(files_shows(&p, &host, &at(rel), &none()), None, "{rel}");
        }
        p.filesystem.files = Access::Ro;
        assert_eq!(
            files_shows(&p, &host, &at("Projects/app"), &none()),
            Some(false)
        );
        // A user folder not set on its own takes the access of "your files".
        assert_eq!(p.filesystem.user_folder("documents"), Access::Ro);
        p.filesystem.documents = Access::Rw;
        assert_eq!(p.filesystem.user_folder("documents"), Access::Rw);
        assert_eq!(
            user_folder_access(&p, &host, "documents", &none()),
            Access::Rw
        );
        p.filesystem.files = Access::None;
        p.filesystem.documents = Access::None;
        assert_eq!(
            user_folder_access(&p, &host, "documents", &none()),
            Access::None
        );
    }

    /// With "your files" read and write, a link in an entry it binds counts
    /// as one the app could have planted (it could write there), so a user
    /// folder or an extra folder reached through it is refused or left out
    /// where it leads out of what the app is shown; a link at the top of
    /// the home itself does not count (what the app saves there lands in
    /// its own home), nor anything with "your files" read-only.
    #[test]
    fn a_link_in_an_entry_of_your_files_counts_as_one_the_app_could_plant() {
        use std::os::unix::fs::symlink;
        let t = scratch();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let home = root.join("home");
        let elsewhere = root.join("elsewhere");
        for d in ["Projects", "Shown"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(&elsewhere).unwrap();
        symlink(&elsewhere, home.join("Projects/docs")).unwrap();
        symlink(&elsewhere, home.join("Top")).unwrap();
        let host = HostInfo {
            home: home.clone(),
            ..Default::default()
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.files = Access::Rw;
        let inside = home.join("Projects/docs/sub");
        assert_eq!(
            user_folder_link_the_app_can_change(&p, &host, &inside),
            Some(home.join("Projects/docs"))
        );
        assert_eq!(
            user_folder_link_the_app_can_change(&p, &host, &home.join("Top/sub")),
            None,
            "a link at the top is the person's"
        );
        assert_eq!(
            linked_place_left_out(&p, &host, &inside, false, &none()),
            Some(LeftOut::Link(home.join("Projects/docs")))
        );
        // Into an entry "your files" shows, the planted link is followed.
        std::fs::remove_file(home.join("Projects/docs")).unwrap();
        symlink(home.join("Shown"), home.join("Projects/docs")).unwrap();
        assert_eq!(
            linked_place_left_out(&p, &host, &inside, false, &none()),
            None
        );
        // Into an entry the rule for passwords, keys and SAM's folders
        // leaves out, it is not.
        std::fs::create_dir_all(home.join("Shown/sam")).unwrap();
        let this = ThisStart {
            sams: vec![home.join("Shown/sam")],
            ..Default::default()
        };
        assert_eq!(
            linked_place_left_out(&p, &host, &inside, false, &this),
            Some(LeftOut::Link(home.join("Projects/docs")))
        );
        p.filesystem.files = Access::Ro;
        assert_eq!(
            user_folder_link_the_app_can_change(&p, &host, &inside),
            None
        );
    }

    /// [`folder_suggestions_in`] with the stores and SAM's folders of a
    /// home without folder variables.
    fn suggest(text: &str, home: &Path, places: &[PathBuf], sams: &[PathBuf]) -> Vec<String> {
        let rules =
            TopRules::with_vars(home, sams, &crate::host::FolderVars::from_lookup(&|_| None));
        folder_suggestions_in(text, home, places, sams, &rules)
    }

    /// A stand-in home `home` with a drive folder `drives` beside it, for
    /// the folder suggestions (plan decision 7, owner 2026-12-09).
    fn suggestion_tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let home = root.join("home/u");
        let drives = root.join("run/media/u");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&drives).unwrap();
        (t, home, drives)
    }

    fn dirs(at: &Path, names: &[&str]) {
        for n in names {
            std::fs::create_dir_all(at.join(n)).unwrap();
        }
    }

    /// A folder matches when its name contains the typed text, ignoring
    /// case; the folders in a place come before the folders in those, the
    /// home before a drive, each written as the field takes it (from `~`
    /// in the home). A file is no folder.
    #[test]
    fn folder_suggestions_match_a_name_ignoring_case_nearest_first() {
        let (_t, home, drives) = suggestion_tree();
        dirs(
            &home,
            &["Music", "MUSIC-videos", "Downloads/old-music", "Pictures"],
        );
        dirs(&drives, &["USB/Music", "musicdrive"]);
        std::fs::write(home.join("music.txt"), "").unwrap();
        let places = [home.clone(), drives.clone()];
        let found = |text: &str| suggest(text, &home, &places, &[]);
        let want = vec![
            "~/Music".to_string(),
            "~/MUSIC-videos".to_string(),
            drives.join("musicdrive").display().to_string(),
            "~/Downloads/old-music".to_string(),
            drives.join("USB/Music").display().to_string(),
        ];
        assert_eq!(found("music"), want);
        assert_eq!(found("MUSIC"), want);
        assert_eq!(found("  uSiC "), want);
        assert_eq!(found("pict"), vec!["~/Pictures".to_string()]);
        assert!(found("nothing-like-it").is_empty());
    }

    /// Hidden folders, SAM's own folders (as named and where they really
    /// are) and what lies in them are left out; a link to a folder is
    /// listed by its own name and never entered; a link to a file, to
    /// nowhere or into SAM's folders is not listed.
    #[test]
    fn folder_suggestions_leave_out_hidden_folders_sams_folders_and_below_links() {
        use std::os::unix::fs::symlink;
        let (_t, home, drives) = suggestion_tree();
        let elsewhere = home.parent().unwrap().join("elsewhere");
        dirs(&elsewhere, &["folder", "stuff/music-below"]);
        std::fs::write(elsewhere.join("music.txt"), "").unwrap();
        dirs(
            &home,
            &[
                ".music",
                ".config/music",
                "music-store/music",
                "realsam/music",
                "Games/music-in-games",
            ],
        );
        symlink(elsewhere.join("folder"), home.join("music-link")).unwrap();
        symlink(elsewhere.join("stuff"), home.join("linked")).unwrap();
        symlink(elsewhere.join("music.txt"), home.join("music-file")).unwrap();
        symlink(elsewhere.join("gone"), home.join("music-gone")).unwrap();
        symlink(home.join("music-store"), home.join("music-to-sam")).unwrap();
        symlink(home.join("realsam"), home.join("samlink")).unwrap();
        // SAM's folders: one as it is, one named through a link.
        let sams = [home.join("music-store"), home.join("samlink")];
        let places = [home.clone(), drives];
        let found = suggest("music", &home, &places, &sams);
        assert_eq!(
            found,
            vec![
                "~/music-link".to_string(),
                "~/Games/music-in-games".to_string()
            ]
        );
        // The same tree without SAM's folders lists them.
        let all = suggest("music", &home, &places, &[]);
        for s in ["~/music-store", "~/realsam/music"] {
            assert!(all.contains(&s.to_string()), "{s}: {all:?}");
        }
        // A link is listed beside the folder it leads to.
        assert!(all.contains(&"~/music-to-sam".to_string()), "{all:?}");
        // A home reached through a link (as on Silverblue): SAM's folder
        // named where it really is stays left out.
        let linked_home = home.parent().unwrap().join("linked-home");
        symlink(&home, &linked_home).unwrap();
        let sams = [home.join("music-store")];
        let found = suggest(
            "music",
            &linked_home,
            std::slice::from_ref(&linked_home),
            &sams,
        );
        assert!(found.contains(&"~/music-link".to_string()), "{found:?}");
        for s in ["~/music-store", "~/music-store/music", "~/music-to-sam"] {
            assert!(!found.contains(&s.to_string()), "{s}: {found:?}");
        }
        // A name the field could not hold as it is: not text, or with a
        // control character.
        use std::os::unix::ffi::OsStrExt;
        let odd = home.join("odd");
        std::fs::create_dir_all(odd.join(std::ffi::OsStr::from_bytes(b"music\xff"))).unwrap();
        std::fs::create_dir_all(odd.join("music\u{7}bell")).unwrap();
        // One that could pass for another: a hidden character, or a space
        // the field trims when the folder is added.
        for name in [
            "music\u{200B}",
            "mu\u{202E}sic",
            "music ",
            " music",
            "music\u{3000}",
        ] {
            std::fs::create_dir_all(odd.join(name)).unwrap();
        }
        std::fs::create_dir_all(odd.join("my music")).unwrap();
        let found = suggest("music", &home, &places, &sams);
        let in_odd: Vec<&String> = found.iter().filter(|s| s.starts_with("~/odd/")).collect();
        assert_eq!(in_odd, vec!["~/odd/my music"], "{found:?}");
    }

    /// The password and key stores the variables name are left out and
    /// never looked into, also where they are not hidden; the home itself
    /// is not listed; a folder reached by two names (a drive folder that is
    /// a link to another) is listed once, by its first name.
    #[test]
    fn folder_suggestions_leave_out_stores_the_home_and_second_names() {
        use std::os::unix::fs::symlink;
        let (_t, home, drives) = suggestion_tree();
        dirs(&home, &["pass/bank-site", "keys/bank-key", "bank-letters"]);
        let vars = crate::host::FolderVars::from_lookup(&|v| match v {
            "PASSWORD_STORE_DIR" => Some(home.join("pass").into_os_string()),
            "GNUPGHOME" => Some(home.join("keys").into_os_string()),
            _ => None,
        });
        let rules = TopRules::with_vars(&home, &[], &vars);
        let places = [home.clone(), drives.clone()];
        assert_eq!(
            folder_suggestions_in("bank", &home, &places, &[], &rules),
            vec!["~/bank-letters".to_string()]
        );
        assert_eq!(
            folder_suggestions_in("pass", &home, &places, &[], &rules),
            Vec::<String>::new()
        );
        // Without the variables they are plain folders.
        let found = suggest("bank", &home, &places, &[]);
        assert!(found.contains(&"~/pass/bank-site".to_string()), "{found:?}");
        // The home two levels below a place, and its name typed.
        let root = home.parent().unwrap().parent().unwrap();
        let disk = root.join("mnt-disk");
        dirs(&disk, &["users"]);
        symlink(&home, disk.join("users/u")).unwrap();
        std::fs::create_dir_all(disk.join("users/u-old")).unwrap();
        let found = suggest("u", &home, std::slice::from_ref(&disk), &[]);
        let want = disk.join("users/u-old").display().to_string();
        assert!(found.contains(&want), "{found:?}");
        assert!(
            !found.iter().any(|s| s == "~/" || s.ends_with("users/u")),
            "{found:?}"
        );
        let real_home_dir = root.join("mnt-home");
        std::fs::create_dir_all(real_home_dir.join("ann/Music")).unwrap();
        let found = suggest(
            "ann",
            &real_home_dir.join("ann"),
            std::slice::from_ref(&real_home_dir),
            &[],
        );
        assert!(found.is_empty(), "{found:?}");
        // A link whose name sorts first never hides the folder it leads to,
        // in the same level or the next.
        dirs(&home, &["Music", "Downloads/old-music"]);
        symlink(home.join("Music"), home.join("a-music")).unwrap();
        symlink(home.join("Downloads/old-music"), home.join("b-music")).unwrap();
        assert_eq!(
            suggest("music", &home, std::slice::from_ref(&home), &[]),
            vec!["~/a-music", "~/b-music", "~/Music", "~/Downloads/old-music"]
        );
        // A drive folder that is a link to another: each drive once.
        dirs(&drives, &["USB-music"]);
        let media = root.join("media-u");
        symlink(&drives, &media).unwrap();
        let found = suggest("usb", &home, &[home.clone(), drives.clone(), media], &[]);
        assert_eq!(found, vec![drives.join("USB-music").display().to_string()]);
    }

    /// At most twenty, the nearest first, and two levels deep.
    #[test]
    fn folder_suggestions_stop_at_twenty_and_two_levels() {
        let (_t, home, drives) = suggestion_tree();
        let names: Vec<String> = (0..25).map(|n| format!("song-{n:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        dirs(&home, &names);
        dirs(&home, &["a/song-x", "a/b/song-deep", "a/b/c/deep-too"]);
        let places = [home.clone(), drives];
        let found = suggest("song", &home, &places, &[]);
        assert_eq!(found.len(), FOLDER_SUGGESTIONS_MAX);
        let want: Vec<String> = (0..20).map(|n| format!("~/song-{n:02}")).collect();
        assert_eq!(found, want);
        assert_eq!(
            suggest("song-x", &home, &places, &[]),
            vec!["~/a/song-x".to_string()]
        );
        assert!(suggest("deep", &home, &places, &[]).is_empty());
    }

    /// The window suggests folders only for a name: a text with a leading
    /// `/` or `~` gets none, nor does an empty field. Where SAM looks: the
    /// home and the drive folders of the user, never through a user name
    /// that is not one folder's name, nor a home of `/`.
    #[test]
    fn folder_suggestions_only_for_a_name() {
        for text in ["music", " music", "Mu", "a~b", "music/rock"] {
            assert!(suggests_folders_for(text), "{text}");
        }
        for text in ["", "   ", "/music", " /music", "~", "~/music", "~music"] {
            assert!(!suggests_folders_for(text), "{text}");
        }
        let (_t, home, drives) = suggestion_tree();
        dirs(&home, &["~music", "music"]);
        let places = [home.clone(), drives];
        assert!(suggest("~music", &home, &places, &[]).is_empty());
        assert!(suggest("/music", &home, &places, &[]).is_empty());
        assert!(suggest("", &home, &places, &[]).is_empty());
        assert_eq!(
            suggest("music", &home, &places, &[]),
            vec!["~/music".to_string(), "~/~music".to_string()]
        );
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            folder_suggestion_places(Path::new("/home/ann"), "ann"),
            vec![
                p("/home/ann"),
                p("/run/media/ann"),
                p("/media/ann"),
                p("/mnt")
            ]
        );
        for user in ["", ".", "..", "../etc", "a/b"] {
            assert_eq!(
                folder_suggestion_places(Path::new("/home/ann"), user),
                vec![p("/home/ann"), p("/mnt")],
                "{user}"
            );
        }
        assert_eq!(
            folder_suggestion_places(Path::new("/"), "ann"),
            vec![p("/run/media/ann"), p("/media/ann"), p("/mnt")]
        );
    }
}
