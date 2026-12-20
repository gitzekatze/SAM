//! The starts that SAM's two records of per-start answers are made from:
//! `every_start_answer_stays_as_recorded` (sam-sandbox: the mounts, the
//! notes, the home watch and the lists the sandbox gives) and
//! `every_consumer_answer_stays_as_recorded` (sam-runner: the sandbox
//! check, Landlock, a terminal app's start line and the app page's
//! warnings). One list for both, so both records always describe the same
//! starts: sam-runner includes this file with `#[path]`.
//!
//! Each start lies in a folder of its own below one temporary folder (the
//! record calls it `$ROOT`), never below `/tmp`: SAM treats a place reached
//! through a link in `/tmp` as one where programs outside the sandbox
//! listen, so a start there would answer for that rule instead of its own.
//! Every value SAM reads from the computer is set by the start itself: its
//! `HostInfo` (from `sample_context`), its folders, and the variables SAM's
//! per-start code reads (`HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
//! `SAM_CONFIG_DIR`, `SAM_DATA_DIR`, and the current folder), set by
//! [`Scenario::enter`] before each start.

// Each of the two tests uses its own part of these helpers.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sam_core::permissions::Access;
use sam_core::sandbox::sample_context;
use sam_core::{LaunchContext, Paths};
use sam_sandbox::plan::{Mode, StartPlan};
use sam_sandbox::HomeWatch;

/// The variables that SAM's per-start code reads from its own
/// environment, as one start sets them (`None`: not set).
#[derive(Default)]
pub struct Vars {
    pub config: Option<PathBuf>,
    pub data: Option<PathBuf>,
    pub sam_config: Option<PathBuf>,
    pub sam_data: Option<PathBuf>,
}

/// One start: its folders on disk, its launch context and what it sets.
pub struct Scenario {
    pub name: &'static str,
    /// The start's own folder (`$ROOT` in the record).
    pub root: PathBuf,
    /// The home as the person names it (`$ROOT/home`).
    pub home: PathBuf,
    pub ctx: LaunchContext,
    /// Where this SAM keeps its own folders (`ctx.sam_dirs` comes from it).
    pub paths: Paths,
    pub vars: Vars,
    /// Places outside `$ROOT` the start names itself (a user folder set to
    /// `/etc`): a value equal to one of them is recorded too.
    pub exact: Vec<PathBuf>,
    /// Places outside `$ROOT` the start names, with everything below them.
    pub below: Vec<PathBuf>,
    /// Places outside `$ROOT` the start makes itself under a name of its
    /// own (a folder in `/tmp`), each written in the record by the fixed
    /// name given, so the record never depends on what this computer holds
    /// at that fixed name.
    pub stand_for: Vec<(PathBuf, &'static str)>,
    /// What keeps those places there while the start is asked.
    pub keep: Vec<tempfile::TempDir>,
    /// The app is a terminal program.
    pub terminal: bool,
    /// Another start of an app watches the same home already: what its
    /// app does there before this start begins.
    pub meanwhile: Option<fn(&Path)>,
    /// What another program changed in the home after the person granted
    /// the extra folders, and SAM remembered where they led (decision 7 of
    /// 2026-11-23).
    pub since_granted: Option<fn(&Scenario)>,
}

impl Scenario {
    fn new(base: &Path, n: usize, name: &'static str) -> Scenario {
        let root = base.join(format!("s{n:02}"));
        std::fs::create_dir_all(&root).unwrap();
        let home = root.join("home");
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs = [
            ("documents", "Documents"),
            ("downloads", "Downloads"),
            ("music", "Music"),
            ("pictures", "Pictures"),
            ("videos", "Videos"),
            ("desktop", "Desktop"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), home.join(v)))
        .collect();
        // No session bus: the sandbox check would ask the computer's bus
        // which names it has.
        ctx.host.sockets.dbus_session = None;
        ctx.host.sockets.dbus_session_address = None;
        ctx.owd = home.clone();
        ctx.appimage = None;
        let mut s = Scenario {
            name,
            root,
            home,
            ctx,
            paths: Paths {
                config_dir: PathBuf::new(),
                data_dir: PathBuf::new(),
                applications_dir: PathBuf::new(),
                runtime_root: Some(PathBuf::from("/run/user/65530/sam")),
            },
            vars: Vars::default(),
            exact: Vec::new(),
            // The app's own home with the whole home's reading kind, and
            // everything SAM puts in it: never named by any other start.
            below: vec![PathBuf::from(sam_core::sandbox::OWN_HOME_INSIDE)],
            stand_for: Vec::new(),
            keep: Vec::new(),
            terminal: false,
            meanwhile: None,
            since_granted: None,
        };
        let home = s.home.clone();
        s.keep_sam_at(home.join(".config/sam"), home.join(".local/share/sam"));
        s
    }

    /// SAM keeps its settings in `config` and its data in `data` (the
    /// private homes and the unpacked apps below it).
    fn keep_sam_at(&mut self, config: PathBuf, data: PathBuf) {
        self.paths.applications_dir = data
            .parent()
            .map_or_else(|| data.join("applications"), |d| d.join("applications"));
        self.paths.config_dir = config;
        self.paths.data_dir = data;
        self.ctx.sam_dirs = self.paths.sam_dirs("");
        self.ctx.private_home = self.paths.app_home(&self.ctx.app_id);
    }

    /// SAM's own folders, made on disk.
    fn make_sams_folders(&self) {
        dir(&self.paths.config_dir);
        dir(&self.ctx.private_home);
        dir(&self.paths.default_extracted_dir());
    }

    /// An ordinary home with SAM's folders in it, where SAM keeps them by
    /// default (`~/.config/sam`, `~/.local/share/sam`).
    fn standard_home(&mut self) {
        dir(&self.home);
        self.make_sams_folders();
    }

    /// SAM keeps its folders outside the home (`$ROOT/sam`), so the home
    /// holds nothing of SAM's own.
    fn sam_elsewhere(&mut self) {
        let sam = self.root.join("sam");
        self.keep_sam_at(sam.join("config"), sam.join("data"));
        self.make_sams_folders();
    }

    /// `rel` in the home.
    fn at(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }

    /// `rel` in the start's folder, outside the home.
    fn out(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn fs(&mut self) -> &mut sam_core::permissions::FilesystemPerms {
        &mut self.ctx.permissions.filesystem
    }

    fn whole_home(&mut self, access: Access) {
        self.fs().home = true;
        self.fs().home_access = access;
    }

    fn user_folder(&mut self, key: &str, place: PathBuf, access: Access) {
        self.ctx.host.xdg_dirs.insert(key.to_string(), place);
        let fs = self.fs();
        match key {
            "documents" => fs.documents = access,
            "downloads" => fs.downloads = access,
            "music" => fs.music = access,
            "pictures" => fs.pictures = access,
            "videos" => fs.videos = access,
            "desktop" => fs.desktop = access,
            _ => panic!("no user folder {key}"),
        }
    }

    /// Sets the variables of this start, the current folder (its start
    /// folder, from which a relative name counts) and `HOME` (the home as
    /// the person names it, as for every start of SAM). Only for a process
    /// that runs one test at a time.
    pub fn enter(&self) {
        std::env::set_var("HOME", &self.home);
        for (name, value) in [
            ("XDG_CONFIG_HOME", &self.vars.config),
            ("XDG_DATA_HOME", &self.vars.data),
            ("SAM_CONFIG_DIR", &self.vars.sam_config),
            ("SAM_DATA_DIR", &self.vars.sam_data),
        ] {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
        // The other folders "your files" judges by their variables, never
        // set by a start here: the computer's own values must not change a
        // record.
        for name in [
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "GNUPGHOME",
            "PASSWORD_STORE_DIR",
        ] {
            std::env::remove_var(name);
        }
        std::env::set_current_dir(&self.ctx.owd).unwrap();
    }

    /// SAM remembers where each extra folder of this start led when the
    /// person granted it, as it does for a grant (decision 7 of
    /// 2026-11-23), with `~` naming this start's home; then another
    /// program changes what [`Scenario::since_granted`] says.
    fn remember_granted_folders(&mut self) {
        let home = std::env::var_os("HOME");
        std::env::set_var("HOME", &self.home);
        sam_core::places::remember_new_folders(
            None,
            &self.ctx.permissions,
            &mut self.ctx.folder_places,
        );
        match home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        if let Some(change) = self.since_granted {
            change(self);
        }
    }

    /// The watches of the starts already running in this home: for a start
    /// beside another one, the other's look at its start (taken before any
    /// place was made for it, as an older SAM's start did), then what its
    /// app did since ([`Scenario::meanwhile`]). Empty otherwise.
    pub fn running(&self) -> Vec<HomeWatch> {
        let Some(meanwhile) = self.meanwhile else {
            return Vec::new();
        };
        let first =
            HomeWatch::before_alongside(&self.ctx, &StartPlan::decide(&self.ctx, Mode::Hold), &[]);
        meanwhile(&self.home);
        first.into_iter().collect()
    }
}

/// The starts, each in its own folder below `base` (made on disk here).
pub fn all(base: &Path) -> Vec<Scenario> {
    STARTS
        .iter()
        .enumerate()
        .map(|(i, (name, setup))| {
            let mut s = Scenario::new(base, i + 1, name);
            setup(&mut s);
            // The folder variables a start reads with its facts about the
            // computer ("your files"), as this start sets them.
            let mut vars = sam_core::host::FolderVars::default();
            for (name, value) in [
                ("XDG_CONFIG_HOME", &s.vars.config),
                ("XDG_DATA_HOME", &s.vars.data),
            ] {
                if let Some(v) = value {
                    vars = vars.with(name, v.clone());
                }
            }
            s.ctx.host.folder_vars = vars;
            s.remember_granted_folders();
            s
        })
        .collect()
}

fn dir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
}

fn file(p: &Path) {
    dir(p.parent().unwrap());
    std::fs::write(p, "x\n").unwrap();
}

fn link(target: impl AsRef<Path>, at: &Path) {
    dir(at.parent().unwrap());
    std::os::unix::fs::symlink(target, at).unwrap();
}

/// The most characters a socket's address holds (`sun_path`, less its
/// closing zero).
const SOCKET_PATH_MAX: usize = 107;

/// A listening socket's file at `p` (it stays when the listener is gone),
/// made through a short name of its folder (`/proc/self/fd/N/name`): the
/// whole path, below a build folder of any length, may be longer than a
/// socket's address holds.
fn socket(p: &Path) {
    use std::os::fd::AsRawFd;
    let (folder, name) = (p.parent().unwrap(), p.file_name().unwrap());
    dir(folder);
    let handle = std::fs::File::open(folder)
        .unwrap_or_else(|e| panic!("cannot open {} for a socket in it: {e}", folder.display()));
    let short = Path::new("/proc/self/fd")
        .join(handle.as_raw_fd().to_string())
        .join(name);
    assert!(
        short.as_os_str().len() <= SOCKET_PATH_MAX,
        "the socket name {} is longer than a socket's address holds ({SOCKET_PATH_MAX} characters)",
        short.display()
    );
    std::os::unix::net::UnixListener::bind(&short).unwrap_or_else(|e| {
        panic!(
            "cannot make the socket {} through {} (a socket's address holds at most {SOCKET_PATH_MAX} characters): {e}",
            p.display(),
            short.display()
        )
    });
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// `~/rel`, as a person writes an extra folder in the home.
fn tilde(rel: &str) -> String {
    format!("~/{rel}")
}

type Setup = fn(&mut Scenario);

/// Every start, in the order of the record. Each name says what the start
/// has; the code below it says how it is made.
const STARTS: &[(&str, Setup)] = &[
    (
        "a private home kept between starts, with fonts and theme files",
        private_home_with_fonts,
    ),
    (
        "a private home made new at each start, with user folders",
        new_private_home_with_user_folders,
    ),
    ("the whole home read-only", whole_home_read_only),
    ("the whole home writable", whole_home_writable),
    (
        "a new home without ~/.config, the whole home writable",
        new_home_without_config,
    ),
    (
        "a home kept behind a link, the whole home writable",
        linked_home_writable,
    ),
    (
        "a home kept behind a link, a private home, with fonts",
        linked_home_private,
    ),
    (
        "start files kept as links into ~/dotfiles, the whole home writable",
        linked_dotfiles,
    ),
    (
        "extra writable folders that are a start place or lie in one",
        write_grants_in_start_places,
    ),
    (
        "an extra writable folder that reaches a start place through a link",
        write_grant_through_a_link_to_a_start_place,
    ),
    (
        "extra writable folders below another writable grant or an opened folder",
        write_grants_below_writable_folders,
    ),
    (
        "extra folders inside SAM's own folders",
        grants_inside_sams_folders,
    ),
    (
        "files and folders named on the command line, shared read and write",
        opened_read_write,
    ),
    (
        "files and folders named on the command line, shared read-only",
        opened_read_only,
    ),
    (
        "files and folders named on the command line, set to No access",
        opened_no_access,
    ),
    (
        "Documents set to /etc, a private home",
        documents_at_etc_private,
    ),
    (
        "Documents set to /etc, the whole home writable",
        documents_at_etc_whole_home,
    ),
    (
        "user folders outside the home, the whole home writable",
        user_folders_outside_the_home,
    ),
    (
        "a read-only Documents in the writable home",
        read_only_documents_in_writable_home,
    ),
    ("a bind of SAM's own (a diagnostic run)", sams_own_bind),
    (
        "a start file kept as a link into a writable ~/work, the whole home read-only",
        start_file_in_writable_work,
    ),
    (
        "fonts and theme files behind links, a private home",
        own_places_behind_links,
    ),
    (
        "font links whose targets a writable grant shows",
        font_links_into_a_writable_grant,
    ),
    (
        "extra folders reached through links in the writable home",
        extra_folders_through_links,
    ),
    (
        "user folders refused for links or for listening programs",
        user_folders_refused,
    ),
    (
        "two user folders set to one place, a private home",
        two_user_folders_private,
    ),
    (
        "two user folders set to one place, the whole home writable",
        two_user_folders_whole_home,
    ),
    (
        "key folders and stores behind links, without the whole home, all key switches on",
        keys_without_the_whole_home,
    ),
    (
        "a moved settings and data folder in the home, the whole home writable",
        moved_settings_folder,
    ),
    (
        "folders named like SAM's in a moved settings folder, without the whole home",
        sams_names_in_moved_settings_folder,
    ),
    (
        "folders named by SAM's folder switches",
        folders_named_by_switches,
    ),
    (
        "~/.config/sam made a link to the home, the whole home writable",
        protected_place_at_the_home,
    ),
    (
        "~/.config/sam made a link to the home, the whole home and Documents writable",
        protected_place_at_the_home_with_documents,
    ),
    (
        "extra folders that do not exist, or written relative",
        missing_and_relative_grants,
    ),
    ("extra sockets", extra_sockets),
    ("a terminal app", terminal_app),
    (
        "a start beside another start that watches the home",
        start_beside_another,
    ),
    (
        "a folder named like SAM's kept as a link to a folder shown only in part",
        sams_name_as_a_link,
    ),
    (
        "the settings folder is the home itself, the whole home writable",
        settings_folder_is_the_home,
    ),
    (
        "a settings folder whose name holds ..",
        settings_folder_with_dot_dot,
    ),
    (
        "a start file kept behind a name that is not valid text",
        start_file_behind_an_odd_name,
    ),
    (
        "files named on the command line in a settings folder outside the home",
        opened_in_moved_settings_folder,
    ),
    (
        "the whole home writable with some key switches on",
        key_switches_with_the_whole_home,
    ),
    (
        "writable folders linked into a read-only user folder, the whole home writable",
        writable_links_into_a_read_only_user_folder,
    ),
    (
        "a font folder that holds a credential store kept as a link, a private home",
        font_folder_holding_a_store,
    ),
    (
        "an extra writable ~/.config without the whole home",
        writable_config_folder,
    ),
    (
        "a font folder granted writable, with a start file kept as a link inside",
        writable_font_folder,
    ),
    (
        "a settings folder whose name is not valid text",
        settings_folder_not_text,
    ),
    (
        "older extra folders in /tmp, kept from before SAM refused them",
        older_tmp_grants,
    ),
    (
        "user folders set inside SAM's own folders kept in ~/Games/sam, a private home",
        user_folders_in_sams_folders,
    ),
    (
        "extra sockets in SAM's own folders kept in ~/Games/sam",
        sockets_in_sams_folders,
    ),
    (
        "your files read-only, a private home kept between starts",
        your_files_read_only,
    ),
    (
        "your files read and write, with links at the top and a user folder outside the home",
        your_files_with_links,
    ),
    (
        "your files read and write, with ~/.config kept as a link into ~/dots",
        your_files_with_linked_settings,
    ),
    (
        "your files read and write, the settings folder is the home itself",
        your_files_settings_folder_is_the_home,
    ),
    (
        "your files read and write, the whole home read-only",
        your_files_with_the_whole_home_read_only,
    ),
    (
        "the whole home read-only, with password files in small folders and kept as a link",
        whole_home_read_only_small_folders,
    ),
    (
        "a moved settings and data folder in the home, the whole home read-only",
        moved_settings_folder_read_only,
    ),
    (
        "extra folders through links that lead where they led when granted",
        extra_folders_as_granted,
    ),
    (
        "extra folders another program pointed elsewhere since they were granted",
        extra_folders_moved_since_granted,
    ),
    (
        "the whole home read-only, its own home made new at each start, with fonts and theme files",
        whole_home_read_only_new_own_home,
    ),
];

/// The whole home's reading kind with no home kept between starts: an
/// empty folder of the sandbox's own at `/run/sam/home`, and the person's
/// fonts, font settings and theme files in the home, with host themes on,
/// none of which is bound into it (the owner's choice B for HOME-E).
fn whole_home_read_only_new_own_home(s: &mut Scenario) {
    private_home_with_fonts(s);
    s.ctx.permissions.advanced.persistent_home = false;
    s.ctx.permissions.advanced.host_themes = true;
    s.whole_home(Access::Ro);
}

/// Extra folders through links, a private home: `~/Music` writable and
/// `~/Notes` read-only, links to folders outside the home; `~/Films`, a
/// link to a folder on a drive not there; `~/work`, a plain folder.
/// SAM remembered where each led when the person granted it.
fn extra_folders_as_granted(s: &mut Scenario) {
    s.standard_home();
    for d in ["elsewhere/music", "elsewhere/notes", "elsewhere/docs"] {
        dir(&s.out(d));
    }
    dir(&s.at("work"));
    dir(&s.at(".config/autostart"));
    link(s.out("elsewhere/music"), &s.at("Music"));
    link(s.out("elsewhere/notes"), &s.at("Notes"));
    link(s.out("drive/films"), &s.at("Films"));
    s.fs().custom_write = vec![tilde("Music"), tilde("work"), tilde("Films")];
    s.fs().custom_read = vec![tilde("Notes")];
}

/// [`extra_folders_as_granted`], and since the grant another program
/// pointed `~/Music` to `~/.config/autostart` (a start place), `~/Notes` to another
/// folder outside the home, made `~/work` a link to it and pointed
/// `~/Films` to another missing place: the first three are moved, none is
/// bound; the missing one is not compared (owner decision B of
/// 2026-12-09) and not bound.
fn extra_folders_moved_since_granted(s: &mut Scenario) {
    extra_folders_as_granted(s);
    s.since_granted = Some(|s| {
        let repoint = |at: &Path, to: &Path| {
            std::fs::remove_file(at).unwrap();
            link(to, at);
        };
        repoint(&s.at("Music"), &s.at(".config/autostart"));
        repoint(&s.at("Notes"), &s.out("elsewhere/docs"));
        repoint(&s.at("Films"), &s.out("drive/other"));
        std::fs::remove_dir(s.at("work")).unwrap();
        link(s.out("elsewhere/docs"), &s.at("work"));
    });
}

/// [`moved_settings_folder`] with the whole home read-only, and Git's
/// password file in the moved settings folder's `git`.
fn moved_settings_folder_read_only(s: &mut Scenario) {
    moved_settings_folder(s);
    s.whole_home(Access::Ro);
    file(&s.at("cfg/git/credentials"));
    file(&s.at("cfg/git/config"));
}

/// The whole home read-only with password files in the small folders that
/// directly hold them (`~/.cargo`, `~/.gem`, `~/.var`, `~/.config/git`),
/// one kept as a link into `~/dots`, one directly in `~/.config` (which
/// keeps its covers), and an ordinary folder at the top.
fn whole_home_read_only_small_folders(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Ro);
    for d in [
        ".cargo/registry",
        ".gem",
        ".var/app/org.example.App",
        ".config/git",
        "Sync",
    ] {
        dir(&s.at(d));
    }
    for f in [
        ".cargo/credentials.toml",
        ".cargo/config.toml",
        ".config/git/config",
        ".config/git/credentials",
        ".config/hub",
        "dots/git-credentials",
        "dots/vimrc",
        "Sync/notes.txt",
    ] {
        file(&s.at(f));
    }
    link("dots/git-credentials", &s.at(".git-credentials"));
}

/// An ordinary home for "your files": visible folders and files, a start
/// place (`~/bin`), a password store (`~/snap`), hidden settings, keys and
/// password files, and Documents not set on its own.
fn your_files_home(s: &mut Scenario, access: Access) {
    s.standard_home();
    s.fs().files = access;
    for d in [
        "Projects/app/.git",
        "bin",
        "snap/app",
        ".ssh",
        ".config/autostart",
        "Documents",
    ] {
        dir(&s.at(d));
    }
    for f in [
        "notes.txt",
        ".bashrc",
        ".git-credentials",
        ".ssh/id_ed25519",
    ] {
        file(&s.at(f));
    }
}

fn your_files_read_only(s: &mut Scenario) {
    your_files_home(s, Access::Ro);
}

fn your_files_with_links(s: &mut Scenario) {
    your_files_home(s, Access::Rw);
    // To a visible entry, into a hidden folder, outside the home.
    link("Projects", &s.at("Docs"));
    dir(&s.at(".local/share/notes"));
    link(".local/share/notes", &s.at("Notes"));
    dir(&s.out("data/Media"));
    link(s.out("data/Media"), &s.at("Media"));
    // Music, not set on its own, outside the home; Documents set read-only.
    dir(&s.out("music"));
    s.ctx.host.xdg_dirs.insert("music".into(), s.out("music"));
    s.user_folder("documents", s.at("Documents"), Access::Ro);
}

fn your_files_with_linked_settings(s: &mut Scenario) {
    your_files_home(s, Access::Rw);
    // Dotfiles kept elsewhere: the start file's folder is shown read-only,
    // the folder holding the settings (and so their password stores) not
    // at all.
    std::fs::remove_file(s.at(".bashrc")).unwrap();
    file(&s.at("dotfiles/bashrc"));
    link("dotfiles/bashrc", &s.at(".bashrc"));
    std::fs::remove_dir_all(s.at(".config/autostart")).unwrap();
    dir(&s.at("dots/config/autostart"));
    // SAM keeps its own folders outside the home here, so `~/.config` may
    // be a link of its own.
    s.sam_elsewhere();
    std::fs::remove_dir_all(s.at(".config")).unwrap();
    link("dots/config", &s.at(".config"));
}

fn your_files_settings_folder_is_the_home(s: &mut Scenario) {
    your_files_home(s, Access::Rw);
    s.vars.config = Some(s.home.clone());
    // A password store and the user folders file at the top, and a start
    // folder that only follows there by name.
    dir(&s.at("gh"));
    file(&s.at("user-dirs.dirs"));
    dir(&s.at("autostart"));
}

fn your_files_with_the_whole_home_read_only(s: &mut Scenario) {
    your_files_home(s, Access::Rw);
    s.whole_home(Access::Ro);
}

fn private_home_with_fonts(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at(".fonts"));
    dir(&s.at(".local/share/fonts"));
    file(&s.at(".config/fontconfig/fonts.conf"));
    file(&s.at(".config/gtk-3.0/settings.ini"));
    file(&s.at(".config/gtk-3.0/bookmarks"));
    file(&s.at(".config/gtk-4.0/servers"));
    file(&s.at(".gtkrc-2.0"));
    dir(&s.at(".icons"));
    file(&s.at(".bashrc"));
}

fn new_private_home_with_user_folders(s: &mut Scenario) {
    s.standard_home();
    s.ctx.permissions.advanced.persistent_home = false;
    dir(&s.at("Documents"));
    s.user_folder("documents", s.at("Documents"), Access::Rw);
    // Set, but missing.
    s.user_folder("downloads", s.at("Downloads"), Access::Ro);
    // Kept as a link in the home.
    dir(&s.at("Media/Pictures"));
    link("Media/Pictures", &s.at("Pics"));
    s.user_folder("pictures", s.at("Pics"), Access::Ro);
    // The home itself, and a folder inside SAM's own.
    s.user_folder("desktop", s.home.clone(), Access::Ro);
    dir(&s.at(".local/share/sam/videos"));
    s.user_folder("videos", s.at(".local/share/sam/videos"), Access::Ro);
}

fn whole_home_read_only(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Ro);
    for d in [
        ".ssh",
        ".gnupg",
        ".aws",
        ".config/autostart",
        "work",
        "Documents",
        ".fonts",
    ] {
        dir(&s.at(d));
    }
    file(&s.at(".netrc"));
    file(&s.at(".bashrc"));
    s.fs().custom_write = vec![tilde("work")];
    s.user_folder("documents", s.at("Documents"), Access::Rw);
}

fn whole_home_writable(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    for d in [
        ".config/autostart",
        ".local/share/applications",
        ".ssh",
        ".gnupg",
        ".aws",
        ".fonts/licensed",
        "Documents",
    ] {
        dir(&s.at(d));
    }
    file(&s.at(".bashrc"));
    file(&s.at(".git-credentials"));
    socket(&s.at(".bitwarden-ssh-agent.sock"));
    file(&s.at(".config/git/credentials"));
    s.fs().custom_read = vec![tilde(".fonts/licensed")];
    s.user_folder("documents", s.at("Documents"), Access::Rw);
    // SAM's own programs, kept in the home.
    file(&s.at("Applications/SAM.AppImage"));
    file(&s.at("tools/sam-jail-run"));
    s.ctx.sam_programs = vec![
        s.at("Applications/SAM.AppImage"),
        s.at("tools/sam-jail-run"),
    ];
}

fn new_home_without_config(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.home);
    s.whole_home(Access::Rw);
}

fn linked_home_writable(s: &mut Scenario) {
    dir(&s.out("data/u"));
    link("data/u", &s.home);
    s.make_sams_folders();
    s.whole_home(Access::Rw);
    file(&s.at(".bashrc"));
    dir(&s.at(".config/autostart"));
    dir(&s.at("Documents"));
    dir(&s.at(".fonts"));
    s.user_folder("documents", s.at("Documents"), Access::Ro);
}

fn linked_home_private(s: &mut Scenario) {
    dir(&s.out("data/u"));
    link(s.out("data/u"), &s.home);
    s.make_sams_folders();
    dir(&s.at(".fonts"));
    file(&s.at(".config/fontconfig/fonts.conf"));
    // Shown at the home's real place only.
    s.fs().custom_read = vec![tilde(".config")];
}

fn linked_dotfiles(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    file(&s.at("dotfiles/bashrc"));
    link("dotfiles/bashrc", &s.at(".bashrc"));
    file(&s.at("dotfiles/fish/config.fish"));
    link(s.at("dotfiles/fish"), &s.at(".config/fish"));
    // A link that leads nowhere yet.
    link("dotfiles/profile", &s.at(".profile"));
    dir(&s.at("dotfiles/gnupg"));
    link("dotfiles/gnupg", &s.at(".gnupg"));
    dir(&s.at("dotfiles/fontconfig"));
    link("../dotfiles/fontconfig", &s.at(".config/fontconfig"));
}

fn write_grants_in_start_places(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at(".config/autostart"));
    dir(&s.at(".config/fish/conf.d"));
    s.fs().custom_write = vec![tilde(".config/autostart"), tilde(".config/fish/conf.d")];
}

fn write_grant_through_a_link_to_a_start_place(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at("work/fishconf"));
    link(s.at("work/fishconf"), &s.at(".config/fish/conf.d"));
    s.fs().custom_write = vec![tilde("work"), tilde(".config/fish/conf.d")];
}

fn write_grants_below_writable_folders(s: &mut Scenario) {
    s.standard_home();
    for d in ["proj/sub", "open/inner"] {
        dir(&s.at(d));
    }
    dir(&s.out("elsewhere/data"));
    link(s.out("elsewhere/data"), &s.at("open/lnk"));
    s.ctx.permissions.filesystem.opened_files = Access::Rw;
    s.ctx.args = vec![text(&s.at("open"))];
    s.ctx.owd = s.at("open");
    s.fs().custom_write = vec![tilde("proj"), tilde("proj/sub"), tilde("open/inner")];
    s.fs().custom_read = vec![tilde("open/lnk")];
}

fn grants_inside_sams_folders(s: &mut Scenario) {
    s.standard_home();
    for d in [".config/sam/x", ".local/share/sam/y", "notes"] {
        dir(&s.at(d));
    }
    s.fs().custom_write = vec![tilde(".config/sam/x"), tilde(".local/share/sam")];
    s.fs().custom_read = vec![tilde(".local/share/sam/y"), tilde("notes")];
    // Started in a granted folder reached through a link.
    link("notes", &s.at("notes-link"));
    s.ctx.owd = s.at("notes-link");
}

/// The files and folders of the three starts that name them on the
/// command line, shared at `access`.
fn opened(s: &mut Scenario, access: Access) {
    s.standard_home();
    for f in [
        "notes.txt",
        "proj/sub/deep.txt",
        "proj/rel.txt",
        "a/b.txt",
        ".bashrc",
        ".local/share/sam/apps.json",
        "shared/a.txt",
    ] {
        file(&s.at(f));
    }
    link("notes.txt", &s.at("link-notes"));
    socket(&s.at("s.sock"));
    dir(&s.at("Sync/gnupg"));
    file(&s.at("Sync/gnupg/key"));
    link("Sync/gnupg", &s.at(".gnupg"));
    link("loop", &s.at("loop"));
    link("/etc", &s.at("etc-link"));
    file(&s.out("outside/file.txt"));
    dir(&s.out("outside/dir"));
    s.fs().custom_read = vec![tilde("shared")];
    s.fs().opened_files = access;
    s.ctx.owd = s.at("proj");
    let mut args = vec!["-x".to_string(), String::new(), "rel.txt".to_string()];
    for rel in [
        "notes.txt",
        "link-notes",
        "proj",
        "proj/sub/deep.txt",
        "a/b.txt",
        "a",
        ".bashrc",
        ".local/share/sam/apps.json",
        ".config",
        "shared/a.txt",
        "missing.txt",
        "s.sock",
        "Sync",
        "Sync/gnupg/key",
        "loop",
        "etc-link",
    ] {
        args.push(text(&s.at(rel)));
    }
    for p in [
        s.home.clone(),
        s.out("outside/file.txt"),
        s.out("outside/dir"),
    ] {
        args.push(text(&p));
    }
    s.ctx.args = args;
}

fn opened_read_write(s: &mut Scenario) {
    opened(s, Access::Rw);
}

fn opened_read_only(s: &mut Scenario) {
    opened(s, Access::Ro);
}

fn opened_no_access(s: &mut Scenario) {
    opened(s, Access::None);
}

fn documents_at_etc_private(s: &mut Scenario) {
    s.standard_home();
    s.user_folder("documents", PathBuf::from("/etc"), Access::Rw);
    s.exact.push(PathBuf::from("/etc"));
}

fn documents_at_etc_whole_home(s: &mut Scenario) {
    documents_at_etc_private(s);
    s.whole_home(Access::Rw);
}

fn user_folders_outside_the_home(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    dir(&s.out("data/Documents"));
    s.user_folder("documents", s.out("data/Documents"), Access::Ro);
    dir(&s.out("data/Music"));
    link(s.out("data/Music"), &s.out("data/MusicLink"));
    s.user_folder("music", s.out("data/MusicLink"), Access::Rw);
    // Set, but missing.
    s.user_folder("pictures", s.out("data/Missing"), Access::Ro);
}

fn read_only_documents_in_writable_home(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    dir(&s.at("Documents/proj"));
    s.user_folder("documents", s.at("Documents"), Access::Ro);
    s.fs().custom_write = vec![tilde("Documents/proj")];
    file(&s.at("Documents/profile"));
    link("Documents/profile", &s.at(".profile"));
    dir(&s.at("Sync/Downloads"));
    s.user_folder("downloads", s.at("Sync/Downloads"), Access::Ro);
}

fn sams_own_bind(s: &mut Scenario) {
    s.standard_home();
    // SAM's settings inside the folder its bind shows elsewhere.
    let config = s.at("diag/sam-config");
    let data = s.paths.data_dir.clone();
    s.keep_sam_at(config, data);
    s.make_sams_folders();
    dir(&s.at("diag/inner"));
    dir(&s.out("elsewhere/data"));
    link(s.out("elsewhere/data"), &s.at("diag/lnk"));
    s.ctx.extra_binds = vec![(s.at("diag"), PathBuf::from("/run/sam-diag"), true)];
    s.fs().custom_write = vec![tilde("diag/inner")];
    s.fs().custom_read = vec![tilde("diag/lnk")];
    s.below.push(PathBuf::from("/run/sam-diag"));
}

fn start_file_in_writable_work(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Ro);
    file(&s.at("work/dotfiles/bashrc"));
    link("work/dotfiles/bashrc", &s.at(".bashrc"));
    s.fs().custom_write = vec![tilde("work")];
}

fn own_places_behind_links(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.home);
    dir(&s.out("elsewhere/fonts"));
    link(s.out("elsewhere/fonts"), &s.at(".fonts"));
    file(&s.at("dotfiles/gtk-3.0/settings.ini"));
    link("../dotfiles/gtk-3.0", &s.at(".config/gtk-3.0"));
    link("/tmp/tmux-sam-golden-icons", &s.at(".icons"));
    s.exact.push(PathBuf::from("/tmp/tmux-sam-golden-icons"));
    link("gone", &s.at(".themes"));
    dir(&s.at("dotfiles/local-share/fonts"));
    dir(&s.at("dotfiles/local-share/icons"));
    link("../dotfiles/local-share", &s.at(".local/share"));
}

fn font_links_into_a_writable_grant(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Ro);
    dir(&s.at("dotfiles/fc/.config/fontconfig"));
    link(
        "../dotfiles/fc/.config/fontconfig",
        &s.at(".config/fontconfig"),
    );
    dir(&s.at("dotfiles/fonts"));
    link("dotfiles/fonts", &s.at(".fonts"));
    s.fs().custom_write = vec![tilde("dotfiles")];
}

fn extra_folders_through_links(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    dir(&s.out("elsewhere/shared"));
    link(s.out("elsewhere/shared"), &s.at("shared"));
    link("/tmp/tmux-sam-golden-x", &s.at("sockdir"));
    s.exact.push(PathBuf::from("/tmp/tmux-sam-golden-x"));
    dir(&s.out("elsewhere/out"));
    link(s.out("elsewhere/out"), &s.at("out"));
    dir(&s.out("elsewhere/direct"));
    dir(&s.at("real-in-home"));
    link("real-in-home", &s.at("inhome"));
    s.fs().custom_read = vec![
        tilde("shared"),
        tilde("sockdir"),
        text(&s.out("elsewhere/direct")),
        tilde("inhome"),
    ];
    link("/tmp/tmux-sam-golden-w", &s.at("sockout"));
    s.exact.push(PathBuf::from("/tmp/tmux-sam-golden-w"));
    s.fs().custom_write = vec![tilde("out"), tilde("sockout")];
}

fn user_folders_refused(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    dir(&s.out("elsewhere/Docs"));
    link(s.out("elsewhere/Docs"), &s.at("Docs"));
    s.user_folder("documents", s.at("Docs"), Access::Ro);
    dir(&s.at("Media/Pics"));
    link("Media/Pics", &s.at("Pics"));
    s.user_folder("pictures", s.at("Pics"), Access::Ro);
    s.user_folder(
        "downloads",
        PathBuf::from("/tmp/tmux-sam-golden-dl"),
        Access::Rw,
    );
    s.exact.push(PathBuf::from("/tmp/tmux-sam-golden-dl"));
    link("/tmp/tmux-sam-golden-music", &s.at("MusicLink"));
    s.exact.push(PathBuf::from("/tmp/tmux-sam-golden-music"));
    s.user_folder("music", s.at("MusicLink"), Access::Rw);
}

fn two_user_folders_private(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at("Media"));
    s.user_folder("music", s.at("Media"), Access::Rw);
    s.user_folder("pictures", s.at("Media"), Access::Ro);
}

fn two_user_folders_whole_home(s: &mut Scenario) {
    two_user_folders_private(s);
    s.whole_home(Access::Rw);
}

fn keys_without_the_whole_home(s: &mut Scenario) {
    s.standard_home();
    let fs = s.fs();
    fs.ssh = true;
    fs.gnupg = true;
    fs.hidden_files = true;
    fs.custom_read = vec![tilde("Sync")];
    for (place, target) in [(".ssh", "ssh"), (".gnupg", "gnupg"), (".aws", "aws")] {
        dir(&s.at(&format!("Sync/{target}")));
        link(format!("Sync/{target}"), &s.at(place));
    }
    file(&s.at("Sync/netrc"));
    link("Sync/netrc", &s.at(".netrc"));
}

fn moved_settings_folder(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.home);
    s.whole_home(Access::Rw);
    s.vars.config = Some(s.at("cfg"));
    s.vars.data = Some(s.at("dat"));
    for d in [
        "cfg/gh",
        "dat/keyrings",
        "cfg/autostart",
        "cfg/fish",
        "cfg/sam",
        "dat/sam",
    ] {
        dir(&s.at(d));
    }
    file(&s.at("cfg/git/credentials"));
}

fn sams_names_in_moved_settings_folder(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.home);
    s.vars.config = Some(s.at("cfg"));
    s.vars.data = Some(s.at("dat"));
    for d in ["cfg/sam/x", "cfg/sam/w", "dat/sam/y", "notes"] {
        dir(&s.at(d));
    }
    s.fs().custom_read = vec![tilde("cfg/sam/x"), tilde("dat/sam/y"), tilde("notes")];
    s.fs().custom_write = vec![tilde("cfg/sam/w")];
}

fn folders_named_by_switches(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at(".local/share/fonts"));
    dir(&s.at(".local/share/notes"));
    dir(&s.out("devcfg/sub"));
    s.vars.sam_data = Some(s.at(".local/share"));
    s.vars.sam_config = Some(s.out("devcfg"));
    s.fs().custom_read = vec![text(&s.out("devcfg/sub")), tilde(".local/share/notes")];
}

fn protected_place_at_the_home(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.at("work"));
    link("..", &s.at(".config/sam"));
    s.whole_home(Access::Rw);
    s.fs().custom_write = vec![tilde("work")];
}

/// The home locked read-only as above, with Documents in it set to read
/// and write: the lock covers it too, so every answer takes it read-only.
fn protected_place_at_the_home_with_documents(s: &mut Scenario) {
    s.sam_elsewhere();
    link("..", &s.at(".config/sam"));
    s.whole_home(Access::Rw);
    dir(&s.at("Documents"));
    s.user_folder("documents", s.at("Documents"), Access::Rw);
}

fn missing_and_relative_grants(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at("rel-notes"));
    s.fs().custom_write = vec![tilde("not-yet"), text(&s.out("elsewhere/missing/deeper"))];
    s.fs().custom_read = vec![tilde("not-here"), "rel-notes".to_string()];
}

fn extra_sockets(s: &mut Scenario) {
    s.standard_home();
    dir(&s.at("work"));
    s.fs().custom_write = vec![tilde("work")];
    socket(&s.out("rs/app.sock"));
    socket(&s.at("work/s.sock"));
    link(s.out("rs/app.sock"), &s.at("work/lnk.sock"));
    file(&s.at("notes.txt"));
    socket(&s.out("rs/bus"));
    link(s.out("rs/bus"), &s.out("rs/docker.sock"));
    s.ctx.permissions.sockets.custom = vec![
        text(&s.out("rs/app.sock")),
        tilde("work/s.sock"),
        tilde("work/lnk.sock"),
        tilde("notes.txt"),
        text(&s.out("rs/docker.sock")),
        text(&s.out("rs/missing.sock")),
    ];
}

fn terminal_app(s: &mut Scenario) {
    s.standard_home();
    s.terminal = true;
    s.ctx.own_terminal = true;
    for d in [
        "Documents",
        "notes",
        "work",
        ".local/share/sam/shared",
        ".local/share/sam/saves",
    ] {
        dir(&s.at(d));
    }
    file(&s.at("plan.txt"));
    s.user_folder("documents", s.at("Documents"), Access::Ro);
    s.fs().custom_read = vec![tilde("notes"), tilde(".local/share/sam/shared")];
    s.fs().custom_write = vec![tilde("work"), tilde(".local/share/sam/saves")];
    s.fs().opened_files = Access::Ro;
    s.ctx.args = vec!["plan.txt".to_string()];
}

fn start_beside_another(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    file(&s.at(".bashrc"));
    s.meanwhile = Some(|home| {
        file(&home.join(".bash_profile"));
        link("evil", &home.join(".zshrc"));
    });
}

fn sams_name_as_a_link(s: &mut Scenario) {
    s.sam_elsewhere();
    dir(&s.at("Sync/sam/sub"));
    dir(&s.at("Sync/sam/x"));
    link("../../Sync/sam", &s.at(".local/share/sam"));
    s.fs().custom_read = vec![tilde("Sync/sam/sub")];
    s.fs().custom_write = vec![tilde(".local/share/sam/x")];
}

fn settings_folder_is_the_home(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    s.vars.config = Some(s.home.clone());
    dir(&s.at("gh"));
    dir(&s.at("autostart"));
}

fn settings_folder_with_dot_dot(s: &mut Scenario) {
    s.standard_home();
    s.vars.config = Some(s.at("x/../cfg"));
}

fn start_file_behind_an_odd_name(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    let odd = s.home.join(OsStr::from_bytes(b"dots\xff"));
    file(&odd.join("bashrc"));
    link(OsStr::from_bytes(b"dots\xff/bashrc"), &s.at(".bashrc"));
}

fn opened_in_moved_settings_folder(s: &mut Scenario) {
    s.standard_home();
    s.vars.config = Some(s.out("cfg-out"));
    file(&s.out("cfg-out/app/x.conf"));
    file(&s.out("elsewhere/ok.txt"));
    file(&s.at(".config/fish/conf.d/x.fish"));
    s.fs().opened_files = Access::Rw;
    s.ctx.args = vec![
        text(&s.out("cfg-out/app/x.conf")),
        text(&s.out("elsewhere/ok.txt")),
        text(&s.at(".config/fish/conf.d/x.fish")),
    ];
}

fn key_switches_with_the_whole_home(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    let fs = s.fs();
    fs.ssh = true;
    fs.gnupg = false;
    fs.hidden_files = true;
    for d in [".ssh", ".gnupg", ".aws"] {
        dir(&s.at(d));
    }
    file(&s.at(".netrc"));
}

fn writable_links_into_a_read_only_user_folder(s: &mut Scenario) {
    s.standard_home();
    s.whole_home(Access::Rw);
    dir(&s.at("Documents/Taxes"));
    dir(&s.at("Documents/Music"));
    s.user_folder("documents", s.at("Documents"), Access::Ro);
    link("Documents/Taxes", &s.at("x"));
    s.fs().custom_write = vec![tilde("x")];
    link("Documents/Music", &s.at("MusicLink"));
    s.user_folder("music", s.at("MusicLink"), Access::Rw);
}

fn font_folder_holding_a_store(s: &mut Scenario) {
    s.standard_home();
    file(&s.at(".fonts/dots/git-credentials"));
    link(".fonts/dots/git-credentials", &s.at(".git-credentials"));
    dir(&s.at(".local/share/fonts"));
}

fn writable_config_folder(s: &mut Scenario) {
    s.standard_home();
    file(&s.at(".config/fontconfig/fonts.conf"));
    s.fs().custom_write = vec![tilde(".config")];
}

fn writable_font_folder(s: &mut Scenario) {
    s.standard_home();
    file(&s.at(".fonts/dots/bashrc"));
    link(".fonts/dots/bashrc", &s.at(".bashrc"));
    s.fs().custom_write = vec![tilde(".fonts")];
}

fn settings_folder_not_text(s: &mut Scenario) {
    s.standard_home();
    s.vars.data = Some(s.home.join(OsStr::from_bytes(b"dat-\xff")));
}

fn older_tmp_grants(s: &mut Scenario) {
    s.standard_home();
    // The socket folder in /tmp is there, made by the start itself under a
    // name of its own: SAM binds only a place that is there, so a fixed name
    // would make the record depend on this computer. The record writes it
    // as `/tmp/tmux-sam-golden-old`.
    let made = tempfile::Builder::new()
        .prefix("tmux-sam-golden-")
        .tempdir_in("/tmp")
        .unwrap();
    let old = made.path().to_path_buf();
    s.fs().custom_read = vec!["/tmp".to_string(), old.to_string_lossy().into_owned()];
    s.exact.push(PathBuf::from("/tmp"));
    s.exact.push(old.clone());
    s.stand_for.push((old, "/tmp/tmux-sam-golden-old"));
    s.keep.push(made);
}

/// SAM keeps its folders in `~/Games/sam` (and its settings beside it), a
/// place not named like SAM's folders, so only the list of SAM's folders
/// of this start refuses what lies there.
fn sam_in_games(s: &mut Scenario) {
    let (config, data) = (s.at("Games/sam-config"), s.at("Games/sam"));
    s.keep_sam_at(config, data);
    dir(&s.home);
    s.make_sams_folders();
}

fn user_folders_in_sams_folders(s: &mut Scenario) {
    sam_in_games(s);
    dir(&s.at("Games/sam/docs"));
    dir(&s.at("Games/sam/media"));
    s.user_folder("documents", s.at("Games/sam/docs"), Access::Ro);
    // Two set to one place at different access.
    s.user_folder("music", s.at("Games/sam/media"), Access::Rw);
    s.user_folder("pictures", s.at("Games/sam/media"), Access::Ro);
}

fn sockets_in_sams_folders(s: &mut Scenario) {
    sam_in_games(s);
    socket(&s.at("Games/sam/run/app.sock"));
    socket(&s.out("rs/x.sock"));
    link(s.out("rs/x.sock"), &s.at("Games/sam/lnk.sock"));
    s.ctx.permissions.sockets.custom =
        vec![tilde("Games/sam/run/app.sock"), tilde("Games/sam/lnk.sock")];
}

// ------------------------------------------------------------------ record

/// How the record writes a start's paths: `$ROOT` for the start's folder,
/// `$HOME` for the home of the account that runs the test, so the record
/// is the same on every computer.
pub struct Norm {
    root: String,
    /// The folders above the start's folder, `/` among them.
    above: Vec<String>,
    exact: Vec<String>,
    below: Vec<String>,
    /// Places the start made under a name of its own, and the fixed name
    /// the record writes for each ([`Scenario::stand_for`]).
    stand_for: Vec<(String, &'static str)>,
}

impl Norm {
    /// For the start `s`.
    pub fn new(s: &Scenario) -> Norm {
        Norm {
            root: text(&s.root),
            above: s.root.ancestors().skip(1).map(text).collect(),
            exact: s.exact.iter().map(|p| text(p)).collect(),
            below: s.below.iter().map(|p| text(p)).collect(),
            stand_for: s.stand_for.iter().map(|(p, n)| (text(p), *n)).collect(),
        }
    }

    /// Whether `value` names the start's folder, a place it names itself,
    /// or exactly a folder above the start's folder (a bind of `/`, of
    /// `/home` or of the build folder would show far more than any grant;
    /// `--remount-ro /` names it on every computer).
    pub fn names(&self, value: &str) -> bool {
        value.contains(&self.root)
            || self.above.iter().any(|a| a == value)
            || self.exact.iter().any(|e| e == value)
            || self.below.iter().any(|b| {
                value == b
                    || value
                        .strip_prefix(b.as_str())
                        .is_some_and(|r| r.starts_with('/'))
            })
    }

    /// `value` as the record writes it.
    pub fn text(&self, value: &str) -> String {
        let mut out = replace_path(value, &self.root, "$ROOT");
        for (made, name) in &self.stand_for {
            out = replace_path(&out, made, name);
        }
        // One record line per value: a line break stays visible.
        out.replace('\n', "\\n").replace('\x1b', "\\e")
    }

    pub fn path(&self, p: &Path) -> String {
        self.text(&p.to_string_lossy())
    }
}

/// `text` with the path `from` written `to` wherever it stands as a whole
/// path or the start of one (followed by `/`, the end or a character that
/// cannot continue a name here).
fn replace_path(text: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(from) {
        let after = &rest[at + from.len()..];
        let whole = after
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.'));
        out.push_str(&rest[..at]);
        out.push_str(if whole { to } else { from });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// What lies below `root` on disk, links not followed: each path with its
/// kind.
pub fn files(root: &Path) -> BTreeMap<PathBuf, &'static str> {
    // Every start's folder is the test's own: what cannot be read there
    // fails the test, never goes missing from the record.
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, &'static str>) {
        let rd = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("cannot read the folder {}: {e}", dir.display()));
        for e in rd {
            let p = e
                .unwrap_or_else(|e| panic!("cannot read the folder {}: {e}", dir.display()))
                .path();
            let m = std::fs::symlink_metadata(&p)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
            let t = m.file_type();
            let kind = if t.is_symlink() {
                "link"
            } else if t.is_dir() {
                "folder"
            } else if t.is_file() {
                "file"
            } else {
                "other"
            };
            out.insert(p.clone(), kind);
            if t.is_dir() {
                walk(&p, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// Every place below `root`, and `root` itself, by its device and inode
/// (links not followed), the first in path order: what an identity the
/// sandbox check expects names.
pub fn identities(root: &Path) -> BTreeMap<(u64, u64), PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut out = BTreeMap::new();
    for p in std::iter::once(root.to_path_buf()).chain(files(root).into_keys()) {
        let m = std::fs::symlink_metadata(&p)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
        if !m.file_type().is_symlink() {
            out.entry((m.dev(), m.ino())).or_insert(p);
        }
    }
    out
}

/// What `after` holds that `before` does not, or holds as another kind.
pub fn made(
    before: &BTreeMap<PathBuf, &'static str>,
    after: &BTreeMap<PathBuf, &'static str>,
    norm: &Norm,
) -> Vec<String> {
    let mut out: Vec<String> = after
        .iter()
        .filter(|(p, k)| before.get(*p) != Some(*k))
        .map(|(p, k)| format!("{} ({k})", norm.path(p)))
        .collect();
    out.extend(
        before
            .iter()
            .filter(|(p, _)| !after.contains_key(*p))
            .map(|(p, k)| format!("{} ({k}) is gone", norm.path(p))),
    );
    out
}

/// The record of one start: a `## name` heading, then each answer as a
/// line `name: value` or a list `name:` with one indented line per item.
pub struct Record(String);

impl Record {
    pub fn start(name: &str) -> Record {
        Record(format!("## {name}\n"))
    }

    pub fn line(&mut self, name: &str, value: impl std::fmt::Display) {
        self.0.push_str(&format!("{name}: {value}\n"));
    }

    pub fn list(&mut self, name: &str, items: impl IntoIterator<Item = String>) {
        self.0.push_str(&format!("{name}:\n"));
        let mut empty = true;
        for i in items {
            self.0.push_str(&format!("  {i}\n"));
            empty = false;
        }
        if empty {
            self.0.push_str("  (none)\n");
        }
    }

    pub fn end(mut self) -> String {
        self.0.push('\n');
        self.0
    }
}

/// The folders of drives, where the sandbox shares a folder named on the
/// command line outside the home: a copy of the list in `on_drive` of
/// `shareable_paths_with` (crates/sam-sandbox/src/lib.rs), which the test
/// cannot reach. When that list changes, change this one with it.
const DRIVES: [&str; 3] = ["/media", "/mnt", "/run/media"];

/// A folder of its own for the starts of one test run, below `base` (a
/// build folder, never `/tmp`), with its links resolved.
pub fn start_folder(base: &Path) -> (tempfile::TempDir, PathBuf) {
    std::fs::create_dir_all(base).unwrap();
    let t = tempfile::Builder::new()
        .prefix("sa")
        .tempdir_in(base)
        .unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    // Anything in `/tmp` or `/var/tmp` counts as a place where programs
    // outside the sandbox listen, and a folder named on the command line
    // outside the home is shared only on a drive: every start in one of
    // these would answer for that rule instead of its own.
    let refused = ["/tmp", "/var/tmp"].iter().chain(&DRIVES);
    if let Some(d) = refused.clone().find(|d| root.starts_with(d)) {
        let all: Vec<&str> = refused.copied().collect();
        panic!(
            "the build folder {} lies in {d}: set CARGO_TARGET_DIR to a folder outside {}",
            root.display(),
            all.join(", ")
        );
    }
    (t, root)
}

/// Fails the test when `now` differs from the record `recorded`, naming
/// the first line that differs, its start and the lines around it, and
/// writes `now` whole to `new_record`, for the person who checks the
/// change (and copies it over the record if it is meant).
pub fn compare(recorded: &str, now: &str, new_record: &Path) {
    if recorded == now {
        return;
    }
    let written = std::fs::write(new_record, now)
        .map(|()| format!("The whole new record is in {}.", new_record.display()))
        .unwrap_or_else(|e| {
            format!(
                "The new record could not be written to {}: {e}.",
                new_record.display()
            )
        });
    let old: Vec<&str> = recorded.lines().collect();
    let new: Vec<&str> = now.lines().collect();
    let n = (0..old.len().max(new.len()))
        .find(|&i| old.get(i) != new.get(i))
        .unwrap_or(old.len().max(new.len()));
    let start = new[..n.min(new.len())]
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("## "))
        .unwrap_or("the first start");
    let context: Vec<String> = (n.saturating_sub(3)..(n + 3).min(new.len()))
        .map(|i| format!("{}{:>5} {}", if i == n { ">" } else { " " }, i + 1, new[i]))
        .collect();
    panic!(
        "the answers changed at line {} (start: {start}): recorded {:?}, now {:?}\n\nThe new record around it:\n{}\n\n{written}",
        n + 1,
        old.get(n).copied().unwrap_or("(end of the record)"),
        new.get(n).copied().unwrap_or("(end of the record)"),
        context.join("\n"),
    );
}
