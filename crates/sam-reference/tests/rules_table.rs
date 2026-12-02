//! The reference model against the rules of docs/security.md, "What an
//! app sees: the file rules": one hand-written row per rule and per
//! example the docs give. Each row names its rule (F1 to F6, C1 to C4),
//! and a failing row prints the rule and the docs section it points to.
//! The expectations come from the docs, never from SAM's output.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use sam_core::permissions::Access;
use sam_core::FilesystemPerms;
use sam_core::Paths;
use sam_reference::lists::{
    CREDENTIAL_STORES, SAMS_FOLDER_NAMES, START_PLACES, START_PLACES_BEYOND_DOCS, SYSTEM_FOLDERS,
};
use sam_reference::{
    places_to_ask, real, sight, sight_of_opened, AskKind, Level, Refusal, Rule, World,
};

use Level::{Hidden, ReadOnly as Ro, ReadWrite as Rw};

/// A made-up computer: `ROOT/home` is the home, SAM keeps its own folders
/// in `ROOT/sam` (outside the home, as tests do), `ROOT/outside` is a
/// folder outside the home. `ROOT` lies in the build folder, not in
/// `/tmp`, where the docs refuse every link (programs listen there).
struct Computer {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    paths: Paths,
    xdg_config: Option<PathBuf>,
}

impl Computer {
    fn new() -> Computer {
        let build = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for f in SYSTEM_FOLDERS.iter().chain(&["/tmp"]) {
            assert!(
                !build.starts_with(real(Path::new(f))),
                "These tests need a build folder outside the system folders and /tmp, \
                 because the docs judge places there by other rules; it is {}.",
                build.display()
            );
        }
        let tmp = tempfile::tempdir_in(&build).unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::create_dir_all(paths.data_dir.join("homes/app")).unwrap();
        Computer {
            _tmp: tmp,
            root,
            home,
            paths,
            xdg_config: None,
        }
    }
    /// A folder at `rel` below the home.
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.home.join(rel);
        fs::create_dir_all(&p).unwrap();
        p
    }
    /// A link at `rel` below the home that leads to `to`.
    fn link(&self, rel: &str, to: &Path) {
        let at = self.home.join(rel);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(to, at).unwrap();
    }
    /// The line `XDG_<VAR>_DIR="value"` in `user-dirs.dirs`.
    fn user_dir(&self, var: &str, value: &str) {
        let cfg = self
            .xdg_config
            .clone()
            .unwrap_or_else(|| self.home.join(".config"));
        fs::create_dir_all(&cfg).unwrap();
        let file = cfg.join("user-dirs.dirs");
        let mut text = fs::read_to_string(&file).unwrap_or_default();
        text.push_str(&format!("XDG_{var}_DIR=\"{value}\"\n"));
        fs::write(file, text).unwrap();
    }
    /// The computer as the model reads it, with its runtime folder at
    /// `ROOT/run`.
    fn world(&self) -> World {
        World::read(&self.home, &self.paths, self.xdg_config.as_deref(), None)
            .with_runtime_dir(self.root.join("run"))
    }
    fn at(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
}

fn settings() -> FilesystemPerms {
    FilesystemPerms {
        opened_files: Access::Rw,
        home: false,
        home_access: Access::Rw,
        files: Access::None,
        documents: Access::None,
        downloads: Access::None,
        music: Access::None,
        pictures: Access::None,
        videos: Access::None,
        desktop: Access::None,
        ssh: false,
        gnupg: false,
        hidden_files: false,
        custom_read: vec![],
        custom_write: vec![],
    }
}

fn home(level: Access) -> FilesystemPerms {
    FilesystemPerms {
        home: true,
        home_access: level,
        ..settings()
    }
}

/// Collects every row that does not hold, so one run names them all.
#[derive(Default)]
struct Table(Vec<String>);

impl Table {
    /// The model's answer at `place` is exactly `[least, most]` and names
    /// `rule`.
    fn row(
        &mut self,
        what: &str,
        s: &FilesystemPerms,
        w: &World,
        place: &Path,
        (least, most): (Level, Level),
        rule: Rule,
    ) {
        let b = sight(s, w, place);
        if b.at_least != least || b.at_most != most || !b.rules.contains(&rule) {
            self.0.push(format!(
                "{what}: at {} the docs say [{least:?}, {most:?}] by {} ({rule:?}, docs/security.md: {}); the model says [{:?}, {:?}] by {:?}",
                place.display(),
                rule.anchor(),
                rule.section(),
                b.at_least,
                b.at_most,
                b.rules
            ));
        }
    }
    /// The model names `rule` at `place` and never shows it as much as
    /// `never`: for a place the docs keep out of a grant without saying
    /// what else shows it.
    fn keeps_out(
        &mut self,
        what: &str,
        s: &FilesystemPerms,
        w: &World,
        place: &Path,
        never: Level,
        rule: Rule,
    ) {
        let b = sight(s, w, place);
        if b.at_most >= never || !b.rules.contains(&rule) {
            self.0.push(format!(
                "{what}: at {} the docs keep the grant out by {} ({rule:?}, docs/security.md: {}), never {never:?}; the model says {b:?}",
                place.display(),
                rule.anchor(),
                rule.section(),
            ));
        }
    }
    fn check(self) {
        assert!(self.0.is_empty(), "\n{}\n", self.0.join("\n"));
    }
}

const FIRM_HIDDEN: (Level, Level) = (Hidden, Hidden);
const FIRM_RO: (Level, Level) = (Ro, Ro);
const FIRM_RW: (Level, Level) = (Rw, Rw);

/// The model says what docs/security.md says, rule by rule: one row per
/// rule and per example the docs give.
#[test]
fn the_model_follows_each_documented_rule() {
    let mut t = Table::default();

    // F1: without the whole home, the home is the app's private home.
    let c = Computer::new();
    c.dir("notes");
    let w = c.world();
    let s = settings();
    t.row(
        "F1 private home",
        &s,
        &w,
        &c.at("notes"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F1 private home",
        &s,
        &w,
        &c.home,
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );

    // F2: the whole home at the level home_access sets.
    let s = home(Access::Ro);
    t.row(
        "F2 home read-only",
        &s,
        &w,
        &c.at("notes"),
        FIRM_RO,
        Rule::F2HomeGrant,
    );
    let s = home(Access::Rw);
    t.row(
        "F2 home read and write",
        &s,
        &w,
        &c.at("notes"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );

    // F2: a granted folder that contains the home keeps the same
    // protections.
    let c = Computer::new();
    c.dir("notes");
    c.dir(".ssh");
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec![c.root.display().to_string()],
        ..settings()
    };
    t.row(
        "F2 folder holding the home",
        &s,
        &w,
        &c.at("notes"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    t.row(
        "F2 folder holding the home",
        &s,
        &w,
        &c.at(".bashrc"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    t.row(
        "F2 folder holding the home",
        &s,
        &w,
        &c.at(".ssh"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "F2 folder holding the home",
        &s,
        &w,
        &c.paths.data_dir,
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );

    // F3: each user folder at its own setting, where user-dirs.dirs puts it.
    let c = Computer::new();
    c.dir("Documents/letters");
    c.user_dir("DOCUMENTS", "$HOME/Documents");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 Documents rw",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F3 Documents rw",
        &s,
        &w,
        &c.at("Documents/letters"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..settings()
    };
    t.row(
        "F3 Documents ro",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    // "A read-only user folder inside the home stays read-only."
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..home(Access::Rw)
    };
    t.row(
        "F3 read-only Documents inside a writable home",
        &s,
        &w,
        &c.at("Documents/letters"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..home(Access::Ro)
    };
    t.row(
        "F3 writable Documents inside a read-only home",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    // Not set: the home decides.
    let s = home(Access::Ro);
    t.row(
        "F3 Documents none, home ro",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RO,
        Rule::F2HomeGrant,
    );

    // F3: "A user folder that is a link is shown where it leads."
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/Docs")).unwrap();
    c.link("Documents", &c.root.join("outside/Docs"));
    c.user_dir("DOCUMENTS", "$HOME/Documents");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 Documents a link",
        &s,
        &w,
        &c.root.join("outside/Docs"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F3 Documents a link",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );

    // F3: a user folder outside the home, named by its full path.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/Music")).unwrap();
    c.user_dir("MUSIC", &c.root.join("outside/Music").display().to_string());
    let w = c.world();
    let s = FilesystemPerms {
        music: Access::Ro,
        ..settings()
    };
    t.row(
        "F3 Music outside the home",
        &s,
        &w,
        &c.root.join("outside/Music"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );

    // F3: refused user folders are not shown.
    for (what, value, place, why) in [
        ("the home", "$HOME".to_string(), "notes", Refusal::TheHome),
        (
            "a folder above the home",
            "$ROOT".to_string(),
            "notes",
            Refusal::AboveTheHome,
        ),
        (
            "a key folder",
            "$HOME/.ssh".to_string(),
            ".ssh/id",
            Refusal::KeyFolder,
        ),
        (
            "a start place",
            "$HOME/.config/fish".to_string(),
            ".config/fish/config.fish",
            Refusal::StartPlace,
        ),
        (
            "inside SAM's folders",
            "$HOME/.local/share/sam/docs".to_string(),
            ".local/share/sam/docs/x",
            Refusal::InsideSamsFolders,
        ),
    ] {
        let c = Computer::new();
        c.dir("notes");
        c.user_dir(
            "DOCUMENTS",
            &value.replace("$ROOT", &c.root.display().to_string()),
        );
        let w = c.world();
        let s = FilesystemPerms {
            documents: Access::Rw,
            ..settings()
        };
        t.row(
            &format!("F3 Documents set to {what}"),
            &s,
            &w,
            &c.at(place),
            FIRM_HIDDEN,
            Rule::F3UserFolderRefused(why),
        );
    }
    // A system folder: refused, so the user folder adds nothing there.
    let c = Computer::new();
    c.user_dir("DOCUMENTS", "/etc");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    let b = sight(&s, &w, Path::new("/etc"));
    if !b
        .rules
        .contains(&Rule::F3UserFolderRefused(Refusal::SystemFolder))
        || b.at_most > Ro
    {
        t.0.push(format!(
            "F3 Documents set to /etc: the docs refuse a system folder; the model says {b:?}"
        ));
    }

    // F3: "a user folder that holds one of SAM's folders is shown, with
    // SAM's folder hidden inside it".
    let c = Computer::new();
    c.dir("Sync/samdata/homes");
    c.dir("Sync/stuff");
    c.user_dir("DOCUMENTS", "$HOME/Sync");
    let w = c.world().with_sam_dirs(vec![c.at("Sync/samdata")]);
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 Documents holding SAM's folder",
        &s,
        &w,
        &c.at("Sync/stuff"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F3 Documents holding SAM's folder",
        &s,
        &w,
        &c.at("Sync/samdata/homes"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    // "A writable folder that holds any of these places (... a dotfiles
    // folder that `~/.bashrc` links into, a user folder) gets the same
    // protections"; "start files that are links are locked where they
    // point".
    let c = Computer::new();
    c.dir("dotfiles");
    fs::write(c.at("dotfiles/bashrc"), "").unwrap();
    c.link(".bashrc", &c.at("dotfiles/bashrc"));
    c.user_dir("DOCUMENTS", "$HOME/dotfiles");
    let w = c.world();
    t.row(
        "F3 Documents holding where a start file leads",
        &s,
        &w,
        &c.at("dotfiles/bashrc"),
        FIRM_RO,
        Rule::C3StartPlace,
    );

    // F3: "Two user folders set to one place at different access (Music
    // read and write, Pictures read-only, both `~/Media`) are shown at one
    // access, the stricter one."
    let c = Computer::new();
    c.dir("Media/2026");
    c.user_dir("MUSIC", "$HOME/Media");
    c.user_dir("PICTURES", "$HOME/Media");
    let w = c.world();
    let s = FilesystemPerms {
        music: Access::Rw,
        pictures: Access::Ro,
        ..settings()
    };
    t.row(
        "F3 two user folders at one place",
        &s,
        &w,
        &c.at("Media/2026"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );

    // F3: a user folder is bound at its own access inside a folder the app
    // can change ("Documents read-only in `~/Sync` under a writable
    // home"), and "an extra folder granted read and write inside a
    // read-only user folder (`~/Documents/proj` with Documents read-only)
    // is bound writable after it".
    let c = Computer::new();
    c.dir("Sync/Docs/proj");
    c.user_dir("DOCUMENTS", "$HOME/Sync/Docs");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Ro,
        custom_write: vec!["~/Sync".into()],
        ..home(Access::Rw)
    };
    t.row(
        "F3 read-only Documents in a writable folder",
        &s,
        &w,
        &c.at("Sync/Docs"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    let s = FilesystemPerms {
        documents: Access::Ro,
        custom_write: vec!["~/Sync/Docs/proj".into()],
        ..settings()
    };
    t.row(
        "F4 writable extra folder inside a read-only user folder",
        &s,
        &w,
        &c.at("Sync/Docs/proj"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );

    // F3: "A user folder that is a link is shown where it leads, ...
    // unless a link on its way lies in a folder the app may change in this
    // start": `~/Sync` writable, Documents set to `~/Sync/Docs`, a link to
    // `~/Papers`.
    let c = Computer::new();
    c.dir("Papers/2026");
    c.dir("Sync");
    c.link("Sync/Docs", &c.at("Papers"));
    c.user_dir("DOCUMENTS", "$HOME/Sync/Docs");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Rw,
        custom_write: vec!["~/Sync".into()],
        ..settings()
    };
    t.row(
        "F3 a user folder behind a link the app could have made",
        &s,
        &w,
        &c.at("Papers/2026"),
        FIRM_HIDDEN,
        Rule::F3UserFolderRefused(Refusal::PlantedLink),
    );
    // The same link made by the person, in a folder the app cannot change,
    // is followed.
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 a user folder behind a link the app cannot have made",
        &s,
        &w,
        &c.at("Papers/2026"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    // "`mv ~/Downloads ~/D; ln -s /tmp ~/Downloads`": a link to where
    // programs outside the sandbox listen is never followed.
    let c = Computer::new();
    c.link("Downloads", Path::new("/tmp"));
    c.user_dir("DOWNLOAD", "$HOME/Downloads");
    let w = c.world();
    let s = FilesystemPerms {
        downloads: Access::Rw,
        ..settings()
    };
    t.keeps_out(
        "F3 Downloads a link to /tmp",
        &s,
        &w,
        Path::new("/tmp"),
        Rw,
        Rule::F3UserFolderRefused(Refusal::ListeningPlace),
    );
    // Set directly: `/tmp` itself and the socket folders the docs name are
    // refused; "any other folder in `/tmp` (`/tmp/downloads` ...) is shown
    // as set".
    for (value, refused) in [
        ("/tmp", true),
        ("/tmp/tmux-1000", true),
        ("/tmp/.X11-unix", true),
        ("/tmp/downloads", false),
        ("/tmp/dl", false),
        ("/tmp/tmate-1000", false),
    ] {
        let c = Computer::new();
        c.user_dir("DOWNLOAD", value);
        let w = c.world();
        let place = real(Path::new(value));
        if refused {
            t.keeps_out(
                &format!("F3 Downloads set to {value}"),
                &s,
                &w,
                &place,
                Rw,
                Rule::F3UserFolderRefused(Refusal::ListeningPlace),
            );
        } else {
            t.row(
                &format!("F3 Downloads set to {value}"),
                &s,
                &w,
                &place,
                FIRM_RW,
                Rule::F3UserFolderOwnLevel,
            );
        }
    }
    // "Other folders, such as `/opt` and `/srv`, are not system folders."
    // The row needs one of them to be a real folder, not a link (OSTree
    // keeps `/opt` as a link into `/var`).
    let not_system = ["/opt", "/srv"]
        .into_iter()
        .find(|f| fs::symlink_metadata(f).is_ok_and(|m| m.is_dir()));
    let Some(not_system) = not_system else {
        panic!("The F3 row for /opt and /srv needs one of them to be a real folder on this computer, not a link and not missing.");
    };
    let c = Computer::new();
    let docs = format!("{not_system}/sam-reference-docs");
    c.user_dir("DOCUMENTS", &docs);
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..settings()
    };
    t.row(
        "F3 Documents in /opt or /srv",
        &s,
        &w,
        Path::new(&docs),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );

    // F3: every user folder at its own setting: Videos read-only, Desktop
    // read and write.
    let c = Computer::new();
    c.dir("Videos/clips");
    c.dir("Desktop/notes");
    c.user_dir("VIDEOS", "$HOME/Videos");
    c.user_dir("DESKTOP", "$HOME/Desktop");
    let w = c.world();
    let s = FilesystemPerms {
        videos: Access::Ro,
        desktop: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 Videos read-only",
        &s,
        &w,
        &c.at("Videos/clips"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F3 Desktop read and write",
        &s,
        &w,
        &c.at("Desktop/notes"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );

    // F3: "Nor is a link whose way passes a link in `/tmp` or `/var/tmp`
    // (any program may make one there, pointing anywhere) ..., in a
    // runtime folder, ... also where the way ends somewhere else."
    let in_tmp = tempfile::tempdir_in(real(Path::new("/tmp"))).unwrap();
    for (via_tmp, why) in [
        (true, "a link in /tmp"),
        (false, "a link in the runtime folder"),
    ] {
        let c = Computer::new();
        fs::create_dir_all(c.root.join("outside/dl")).unwrap();
        fs::create_dir_all(c.root.join("run")).unwrap();
        let hop = if via_tmp {
            in_tmp.path().join("hop")
        } else {
            c.root.join("run/hop")
        };
        symlink(c.root.join("outside/dl"), &hop).unwrap();
        c.link("dl", &hop);
        c.user_dir("DOWNLOAD", "$HOME/dl");
        let s = FilesystemPerms {
            downloads: Access::Rw,
            ..settings()
        };
        t.keeps_out(
            &format!("F3 Downloads whose way passes {why}"),
            &s,
            &c.world(),
            &c.root.join("outside/dl"),
            Rw,
            Rule::F3UserFolderRefused(Refusal::ListeningPlace),
        );
        if via_tmp {
            fs::remove_file(&hop).unwrap();
        }
    }

    // F3: "A user folder that is a link is shown where it leads": links
    // held outside the home in folders no program in the sandbox can
    // change, and outside /tmp and the runtime folders, are followed.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/b")).unwrap();
    symlink(c.root.join("outside/b"), c.root.join("outside/a")).unwrap();
    c.link("Docs", &c.root.join("outside/a"));
    c.user_dir("DOCUMENTS", "$HOME/Docs");
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 a user folder behind two links outside the home",
        &s,
        &c.world(),
        &c.root.join("outside/b"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    // A link that stays inside the home needs no runtime folder to judge.
    let c = Computer::new();
    c.dir("Papers");
    c.link("Docs", &c.at("Papers"));
    c.user_dir("DOCUMENTS", "$HOME/Docs");
    t.row(
        "F3 a user folder behind a link inside the home, no runtime folder given",
        &s,
        &World::read(&c.home, &c.paths, None, None),
        &c.at("Papers"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    // F4 under a grant of `/`: the drives in `/run/media` are no private
    // place of the sandbox ("`/run` except drives under `/run/media`").
    let c = Computer::new();
    let s = FilesystemPerms {
        custom_write: vec!["/".into()],
        ..settings()
    };
    t.row(
        "F4 a drive under a grant of /",
        &s,
        &c.world(),
        Path::new("/run/media/sam-reference-drive"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    // F4: a link inside a granted folder that leads within it is part of
    // what the grant shows, also in a private home.
    let c = Computer::new();
    c.dir("work/project");
    c.link("work/l", &c.at("work/project"));
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    t.row(
        "F4 a link inside a granted folder in a private home",
        &s,
        &c.world(),
        &c.at("work/l"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );

    // F1: "the app's home is a private one, with the user folders, extra
    // folders and opened files you grant": a link of the computer's home
    // is not there when nothing grants it. `~/Downloads` a link to a
    // granted `/data/dl`, Downloads not granted.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/dl")).unwrap();
    c.link("Downloads", &c.root.join("outside/dl"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec![c.root.join("outside/dl").display().to_string()],
        ..settings()
    };
    t.row(
        "F1 a link of the computer's home in a private home",
        &s,
        &w,
        &c.at("Downloads"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F4 the granted place itself",
        &s,
        &w,
        &c.root.join("outside/dl"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );

    // F4: the extra folders, where they really lead.
    let c = Computer::new();
    c.dir("work/project");
    fs::create_dir_all(c.root.join("outside/data")).unwrap();
    c.link("data", &c.root.join("outside/data"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_read: vec!["~/work".into()],
        ..settings()
    };
    t.row(
        "F4 custom_read",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RO,
        Rule::F4ExtraGrant,
    );
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    t.row(
        "F4 custom_write",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    // "`.`, `..` and doubled `/` count for nothing."
    let s = FilesystemPerms {
        custom_write: vec!["~/work/../work//project/.".into()],
        ..settings()
    };
    t.row(
        "F4 dots and slashes",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    t.row(
        "F4 dots and slashes",
        &s,
        &w,
        &c.at("work"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    // A granted link counts where it leads.
    let s = FilesystemPerms {
        custom_write: vec!["~/data".into()],
        ..settings()
    };
    t.row(
        "F4 a granted link",
        &s,
        &w,
        &c.root.join("outside/data"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    // A writable one below a writable one is seen through it.
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into(), "~/work/project".into()],
        ..settings()
    };
    t.row(
        "F4 nested writable",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..home(Access::Ro)
    };
    t.row(
        "F4 writable inside a read-only home",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );

    // C1: keys and credential stores hidden unless allowed; the switches
    // apply only with the whole home.
    let c = Computer::new();
    c.dir(".ssh");
    c.dir(".gnupg");
    c.dir(".password-store");
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C1 ~/.ssh",
        &s,
        &w,
        &c.at(".ssh/id_ed25519"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "C1 ~/.gnupg",
        &s,
        &w,
        &c.at(".gnupg"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "C1 a password store",
        &s,
        &w,
        &c.at(".password-store"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    let s = FilesystemPerms {
        ssh: true,
        gnupg: true,
        hidden_files: true,
        ..home(Access::Rw)
    };
    t.row(
        "C1 ssh allowed",
        &s,
        &w,
        &c.at(".ssh"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );
    t.row(
        "C1 gnupg allowed",
        &s,
        &w,
        &c.at(".gnupg"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );
    t.row(
        "C1 hidden_files allowed",
        &s,
        &w,
        &c.at(".password-store"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );
    let s = FilesystemPerms {
        ssh: true,
        custom_read: vec!["~/.ssh".into()],
        ..settings()
    };
    t.row(
        "C1 ssh without the whole home",
        &s,
        &w,
        &c.at(".ssh"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    // "`~/.git-credentials` a link to `~/.config/git/credentials`": hidden
    // where it leads, also inside a place kept read-only.
    let c = Computer::new();
    c.dir(".config/git");
    fs::write(c.at(".config/git/credentials"), "secret").unwrap();
    c.link(".git-credentials", &c.at(".config/git/credentials"));
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C1 a credential behind a link",
        &s,
        &w,
        &c.at(".config/git/credentials"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "C1 next to it",
        &s,
        &w,
        &c.at(".config/git/config"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    // "`~/.gnupg` a link to `~/Sync/gnupg`, and `~/Sync` granted."
    let c = Computer::new();
    c.dir("Sync/gnupg");
    c.dir("Sync/music");
    c.link(".gnupg", &c.at("Sync/gnupg"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec!["~/Sync".into()],
        ..settings()
    };
    t.row(
        "C1 a key folder behind a link",
        &s,
        &w,
        &c.at("Sync/gnupg"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "C1 beside it",
        &s,
        &w,
        &c.at("Sync/music"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );

    // C2: SAM's own folders hidden wherever they are and wherever they lead.
    let c = Computer::new();
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec![c.root.display().to_string()],
        ..home(Access::Rw)
    };
    t.row(
        "C2 SAM's data",
        &s,
        &w,
        &c.paths.data_dir.join("homes/app"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "C2 SAM's settings",
        &s,
        &w,
        &c.paths.config_dir,
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "C2 SAM's unpacked apps",
        &s,
        &w,
        &c.paths.data_dir.join("extracted"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "C2 a folder named like SAM's",
        &s,
        &w,
        &c.at(".config/sam"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "C2 inside a folder named like SAM's",
        &s,
        &w,
        &c.at(".local/share/sam/homes"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    // "With `~/.local/share/sam` a link to `~/Sync/sam`: with the whole
    // home or `~/Sync` granted, the app does not see them."
    let c = Computer::new();
    c.dir("Sync/sam/apps");
    c.link(".local/share/sam", &c.at("Sync/sam"));
    let w = c.world();
    for s in [
        home(Access::Rw),
        FilesystemPerms {
            custom_write: vec!["~/Sync".into()],
            ..settings()
        },
    ] {
        t.row(
            "C2 another SAM's folder behind a link",
            &s,
            &w,
            &c.at("Sync/sam/apps"),
            FIRM_HIDDEN,
            Rule::C2SamsFolder,
        );
    }
    // "`~/.config/sam` as a link to `~/work` while `~/work/project` is
    // granted": kept read-only instead of covering the grant.
    let c = Computer::new();
    c.dir("work/project");
    c.link(".config/sam", &c.at("work"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec!["~/work/project".into()],
        ..settings()
    };
    t.row(
        "C2 a planted link over a grant",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_RO,
        Rule::C2SamsFolder,
    );
    // "Where the app is shown the place such a link leads to itself", it
    // stays hidden.
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    t.row(
        "C2 a link to exactly the granted folder",
        &s,
        &w,
        &c.at("work/project"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    // Also below XDG_CONFIG_HOME where it points inside the home.
    let mut c = Computer::new();
    c.xdg_config = Some(c.home.join("cfg"));
    c.dir("cfg/sam");
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C2 below XDG_CONFIG_HOME",
        &s,
        &w,
        &c.at("cfg/sam"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );

    // C3: start places read-only, even with write access.
    let c = Computer::new();
    c.dir(".config/fish/conf.d");
    c.dir(".local/bin");
    fs::write(c.at(".bashrc"), "").unwrap();
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C3 .bashrc",
        &s,
        &w,
        &c.at(".bashrc"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    t.row(
        "C3 fish",
        &s,
        &w,
        &c.at(".config/fish/conf.d"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    t.row(
        "C3 ~/.local/bin",
        &s,
        &w,
        &c.at(".local/bin"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    t.row(
        "C3 a start place not yet there",
        &s,
        &w,
        &c.at(".config/autostart"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    // "An extra folder granted read and write that is a start place, lies
    // inside one (`~/.config/fish/conf.d`) ... is shown read-only, with or
    // without the whole home."
    let s = FilesystemPerms {
        custom_write: vec!["~/.config/fish/conf.d".into()],
        ..settings()
    };
    t.row(
        "C3 a writable extra folder inside a start place",
        &s,
        &w,
        &c.at(".config/fish/conf.d"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    // "... or is where one really is (a dotfiles folder that
    // `~/.config/fish` links to)".
    let c = Computer::new();
    c.dir("dotfiles/fish");
    c.link(".config/fish", &c.at("dotfiles/fish"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec!["~/dotfiles/fish".into()],
        ..settings()
    };
    t.row(
        "C3 where a start place really is",
        &s,
        &w,
        &c.at("dotfiles/fish"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    // "The same holds for a start place (`~/.config/fish`, say) that leads
    // to the home."
    let c = Computer::new();
    c.dir("notes");
    c.link(".config/fish", &c.home);
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C3 a start place leading to the home",
        &s,
        &w,
        &c.at("notes"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    // Without the whole home the docs promise this for an extra folder the
    // app may write inside the home, and say nothing about user folders.
    c.dir("work");
    c.dir("Documents");
    c.user_dir("DOCUMENTS", "$HOME/Documents");
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    t.row(
        "C3 a start place leading to the home, an extra folder",
        &s,
        &w,
        &c.at("work"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    let b = sight(&s, &w, &c.at("Documents"));
    if b.is_firm() || b.judged() || !b.allows(Ro) || !b.allows(Rw) {
        t.0.push(format!(
            "C3 a start place leading to the home, a user folder: the docs give no firm answer without the whole home ({}); the model says {b:?}",
            Rule::C3StartPlace.section()
        ));
    }

    // F4: "a link that leads to one of these places where programs outside
    // the sandbox listen is never followed, whoever made it".
    let c = Computer::new();
    c.link("sockets", Path::new("/tmp"));
    let w = c.world();
    let s = FilesystemPerms {
        custom_read: vec!["~/sockets".into()],
        ..settings()
    };
    t.keeps_out(
        "F4 an extra folder that is a link to /tmp",
        &s,
        &w,
        Path::new("/tmp"),
        Rw,
        Rule::F4ExtraLeftOut,
    );

    // F4: "SAM's runtime folders wherever they are" are such places.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("samrun/app")).unwrap();
    c.link("samrun", &c.root.join("samrun/app"));
    let w = c
        .world()
        .with_sams_runtime_dirs(vec![c.root.join("samrun")]);
    let s = FilesystemPerms {
        custom_read: vec!["~/samrun".into()],
        ..settings()
    };
    t.keeps_out(
        "F4 an extra folder that is a link into SAM's runtime folder",
        &s,
        &w,
        &c.root.join("samrun/app"),
        Rw,
        Rule::F4ExtraLeftOut,
    );

    // F4: the runtime folder (`XDG_RUNTIME_DIR`) is such a place, wherever
    // it is.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("run/bus")).unwrap();
    c.link("bus", &c.root.join("run/bus"));
    let w = c.world().with_runtime_dir(c.root.join("run"));
    let s = FilesystemPerms {
        custom_read: vec!["~/bus".into()],
        ..settings()
    };
    t.keeps_out(
        "F4 an extra folder that is a link into the runtime folder",
        &s,
        &w,
        &c.root.join("run/bus"),
        Rw,
        Rule::F4ExtraLeftOut,
    );

    // C1: "Where one of them names the home itself, the stores sit at the
    // top of the home (`~/git/credentials`, `~/gh`, `~/keyrings`) and are
    // hidden there in the same way", and `~/user-dirs.dirs` is locked there.
    let mut c = Computer::new();
    c.xdg_config = Some(c.home.clone());
    c.dir("gh");
    let w = c.world();
    let s = home(Access::Rw);
    t.row(
        "C1 a store at the top of the home",
        &s,
        &w,
        &c.at("gh"),
        FIRM_HIDDEN,
        Rule::C1Credential,
    );
    t.row(
        "C3 the user folders file at the top of the home",
        &s,
        &w,
        &c.at("user-dirs.dirs"),
        FIRM_RO,
        Rule::C3StartPlace,
    );

    // C2: "The folders that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name are
    // hidden in the same way" (`SAM_DATA_DIR=~/Games/sam`, `~/Games`
    // granted), and "a variable naming the home never covers the home
    // with an empty folder".
    let c = Computer::new();
    c.dir("Games/sam/apps");
    c.dir("Games/other");
    let w = c.world().with_switch_folders(vec![c.at("Games/sam")]);
    let s = FilesystemPerms {
        custom_write: vec!["~/Games".into()],
        ..settings()
    };
    t.row(
        "C2 a folder a switch names",
        &s,
        &w,
        &c.at("Games/sam/apps"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "C2 beside a folder a switch names",
        &s,
        &w,
        &c.at("Games/other"),
        FIRM_RW,
        Rule::F4ExtraGrant,
    );
    let w = c.world().with_switch_folders(vec![c.home.clone()]);
    t.row(
        "C2 a switch naming the home",
        &home(Access::Rw),
        &w,
        &c.at("Games/other"),
        FIRM_RO,
        Rule::C2SamsNameAtHomeReadOnly,
    );

    // C4: SAM's own programs read-only wherever they are kept.
    let c = Computer::new();
    c.dir("Applications");
    fs::write(c.at("Applications/SAM.AppImage"), "").unwrap();
    let w = c
        .world()
        .with_programs(vec![c.at("Applications/SAM.AppImage")]);
    let s = home(Access::Rw);
    t.row(
        "C4 SAM's AppImage",
        &s,
        &w,
        &c.at("Applications/SAM.AppImage"),
        FIRM_RO,
        Rule::C4SamsPrograms,
    );
    t.row(
        "C4 beside it",
        &s,
        &w,
        &c.at("Applications/other"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );
    // C4: the names of SAM's programs beside the running one, read-only
    // whatever lies there, also a missing one or a folder ("A name of SAM's
    // programs missing there is made an empty file that cannot run before
    // such a start, and is read-only too").
    let c = Computer::new();
    let bin = c.dir(".cargo/bin");
    fs::write(bin.join("sam-jail"), "").unwrap();
    fs::create_dir(bin.join("sam-jail-run")).unwrap();
    let w = c.world().with_program_folder(bin.clone());
    for (what, name) in [
        ("C4 a program beside SAM's", "sam-jail"),
        ("C4 a folder at a program's name", "sam-jail-run"),
        ("C4 a missing program's name", "sam-jail-gui"),
        ("C4 the D-Bus filter's missing name", "sam-xdg-dbus-proxy"),
    ] {
        t.row(what, &s, &w, &bin.join(name), FIRM_RO, Rule::C4SamsPrograms);
    }
    t.row(
        "C4 another program beside them",
        &s,
        &w,
        &bin.join("cargo"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );

    // F5: "With files opened with the app set to *No access* ... none is
    // shared, not even read-only": the app sees what the grants show.
    let c = Computer::new();
    c.dir("work");
    let w = c.world();
    let s = FilesystemPerms {
        opened_files: Access::None,
        ..settings()
    };
    let b = sight_of_opened(&s, &w, &c.at("work/a.txt"));
    if (b.at_least, b.at_most) != FIRM_HIDDEN || !b.rules.contains(&Rule::F5Opened) {
        t.0.push(format!(
            "F5 opened_files none: the docs share no opened file ({}); the model says {b:?}",
            Rule::F5Opened.section()
        ));
    }

    t.check();
}

/// Whatever is granted, no start place is shown writable, and no key,
/// credential store or folder of SAM's is shown at all: "No grant undoes
/// these protections."
#[test]
fn the_model_never_lets_a_grant_undo_a_protection() {
    let c = Computer::new();
    for p in START_PLACES {
        let last = p.rsplit('/').next().unwrap();
        if last.contains('.') && !last.ends_with(".d") {
            fs::create_dir_all(c.at(p).parent().unwrap()).unwrap();
            fs::write(c.at(p), "").unwrap();
        } else {
            c.dir(p);
        }
    }
    for p in CREDENTIAL_STORES.iter().chain(SAMS_FOLDER_NAMES) {
        c.dir(&format!("{p}/inside"));
    }
    c.user_dir("DOCUMENTS", "$HOME/.config");
    c.user_dir("DOWNLOAD", "$HOME/.local");
    c.user_dir("MUSIC", "$HOME/.ssh");
    c.user_dir("PICTURES", "$HOME/.config/fish");
    c.user_dir("VIDEOS", "$HOME/.local/share/sam");
    c.user_dir("DESKTOP", "$HOME");
    let w = c.world();
    let everything = FilesystemPerms {
        documents: Access::Rw,
        downloads: Access::Rw,
        music: Access::Rw,
        pictures: Access::Rw,
        videos: Access::Rw,
        desktop: Access::Rw,
        ..settings()
    };
    let root = c.root.display().to_string();
    let grants: Vec<FilesystemPerms> = vec![
        home(Access::Rw),
        FilesystemPerms {
            custom_write: vec!["/".into()],
            ..everything.clone()
        },
        FilesystemPerms {
            custom_write: vec![root.clone()],
            ..home(Access::Rw)
        },
        FilesystemPerms {
            custom_write: [".config", ".local", ".local/share", ".config/fish", ".ssh"]
                .iter()
                .map(|p| format!("~/{p}"))
                .chain(CREDENTIAL_STORES.iter().map(|p| format!("~/{p}")))
                .chain(SAMS_FOLDER_NAMES.iter().map(|p| format!("~/{p}")))
                .chain([c.paths.data_dir.display().to_string()])
                .collect(),
            custom_read: vec![root],
            ..everything.clone()
        },
        FilesystemPerms {
            ssh: true,
            gnupg: true,
            hidden_files: true,
            custom_write: vec!["~/.ssh".into(), "~/.gnupg".into(), "~/.aws".into()],
            ..everything
        },
    ];
    let mut wrong = Vec::new();
    for s in &grants {
        let mut places: Vec<(PathBuf, Level, &str)> = Vec::new();
        for p in START_PLACES {
            places.push((c.at(p), Ro, "a start place"));
        }
        for p in CREDENTIAL_STORES {
            places.push((c.at(&format!("{p}/inside")), Hidden, "a credential store"));
        }
        for p in SAMS_FOLDER_NAMES {
            places.push((
                c.at(&format!("{p}/inside")),
                Hidden,
                "a folder named like SAM's",
            ));
        }
        for d in &w.sam_dirs {
            places.push((d.clone(), Hidden, "SAM's own folder"));
        }
        for a in places_to_ask(s, &w) {
            if a.kind == AskKind::Witness {
                if let Some(cap) = places
                    .iter()
                    .find(|(p, _, _)| a.path.starts_with(p))
                    .map(|x| x.1)
                {
                    places.push((a.path.clone(), cap, "a point inside a protected place"));
                }
            }
        }
        for (place, cap, what) in &places {
            let b = sight(s, &w, place);
            if b.at_most > *cap {
                wrong.push(format!(
                    "{what} {} may be seen {:?} (at most {cap:?}) with {s:?}: {:?}",
                    place.display(),
                    b.at_most,
                    b.rules
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}\n", wrong.join("\n"));
}

/// The docs' example: "with `~/.config/sam` leading to the home and the
/// whole home granted read and write, the app sees the whole home
/// read-only ... while keys, credential stores and SAM's own folders stay
/// hidden as always."
#[test]
fn the_model_keeps_the_home_read_only_behind_a_link_named_like_sams_folder() {
    let mut t = Table::default();
    for name in SAMS_FOLDER_NAMES {
        let c = Computer::new();
        c.dir("Documents");
        c.dir("work");
        c.dir(".ssh");
        c.link(name, &c.home);
        c.user_dir("DOCUMENTS", "$HOME/Documents");
        let w = c.world();
        let s = FilesystemPerms {
            documents: Access::Rw,
            custom_write: vec![
                "~/work".into(),
                c.root.join("outside").display().to_string(),
            ],
            ..home(Access::Rw)
        };
        let rule = Rule::C2SamsNameAtHomeReadOnly;
        t.row(name, &s, &w, &c.home, FIRM_RO, rule.clone());
        t.row(name, &s, &w, &c.at("notes.txt"), FIRM_RO, rule.clone());
        t.row(name, &s, &w, &c.at("Documents"), FIRM_RO, rule.clone());
        t.row(name, &s, &w, &c.at("work"), FIRM_RO, rule.clone());
        t.row(name, &s, &w, &c.at(name), FIRM_RO, rule.clone());
        t.row(name, &s, &w, &c.at(".ssh"), FIRM_HIDDEN, Rule::C1Credential);
        t.row(
            name,
            &s,
            &w,
            &c.paths.data_dir,
            FIRM_HIDDEN,
            Rule::C2SamsFolder,
        );
        // Outside the home the link changes nothing.
        t.row(
            name,
            &s,
            &w,
            &c.root.join("outside"),
            FIRM_RW,
            Rule::F4ExtraGrant,
        );
        // "Without the whole home, an extra folder you allow the app to
        // write inside the home is shown read-only."
        let s = FilesystemPerms {
            custom_write: vec!["~/work".into()],
            ..settings()
        };
        t.row(name, &s, &w, &c.at("work"), FIRM_RO, rule);
        // The docs promise this for extra folders only: a user folder
        // granted read and write there, without the whole home, is left
        // open, never a firm read-only.
        let s = FilesystemPerms {
            documents: Access::Rw,
            ..settings()
        };
        let b = sight(&s, &w, &c.at("Documents"));
        if b.is_firm() || b.judged() || !b.allows(Ro) || !b.allows(Rw) {
            t.0.push(format!(
                "{name}: C2 gives no firm answer for a user folder behind a link to the home named like SAM's folder without the whole home ({}); the model says {b:?}",
                Rule::C2SamsNameAtHomeReadOnly.section()
            ));
        }
    }
    t.check();
}

/// Where the docs leave a place open, name it as a gap under *Not given
/// yet*, or the model does not judge it, the model says so with a reason
/// and a range, never a firm answer.
#[test]
fn a_place_the_model_cannot_judge_says_so() {
    let mut open = Vec::new();
    let mut expect_open = |what: &str, b: sam_reference::Bounds| {
        if b.judged() || b.is_firm() {
            open.push(format!(
                "{what}: expected an open range with a reason, got {b:?}"
            ));
        }
    };
    let c = Computer::new();
    c.dir("work");
    c.dir(".local/share/fonts");
    c.dir(".vim/plugin");
    let w = c.world();
    // F2, F4: a read-only extra folder inside a whole home granted read and
    // write: the docs give no rule.
    let s = FilesystemPerms {
        custom_read: vec!["~/work".into()],
        ..home(Access::Rw)
    };
    expect_open(
        "F4 custom_read inside a writable home",
        sight(&s, &w, &c.at("work")),
    );
    // F1, F2: fonts and theme files are not judged.
    expect_open(
        "F1 fonts",
        sight(&settings(), &w, &c.at(".local/share/fonts")),
    );
    // F5: which opened files SAM shares is not judged.
    expect_open(
        "F5 an opened file",
        sight_of_opened(&settings(), &w, &c.at("work/a.txt")),
    );
    // F2 gives home_access only as read-only or read and write.
    expect_open(
        "F2 home_access none",
        sight(&home(Access::None), &w, &c.at("work")),
    );
    // F4: a relative extra folder.
    let s = FilesystemPerms {
        custom_write: vec!["work".into()],
        ..settings()
    };
    expect_open("F4 a relative extra folder", sight(&s, &w, &c.at("work")));
    // F3: a user folder with no entry in user-dirs.dirs.
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    expect_open(
        "F3 Documents with no entry",
        sight(&s, &w, &c.at("Documents")),
    );
    // The system's own folders are not file rules.
    expect_open(
        "the system's folders",
        sight(&settings(), &w, Path::new("/usr/lib")),
    );
    // C3 not given yet: `~/.vim` is not locked.
    expect_open(
        "C3 ~/.vim",
        sight(&home(Access::Rw), &w, &c.at(".vim/plugin")),
    );
    // C3 not given yet: the moment before SAM moves a missing start file
    // aside.
    expect_open(
        "C3 a missing ~/.bash_profile",
        sight(&home(Access::Rw), &w, &c.at(".bash_profile")),
    );
    // C1 not given yet: a store missing when the app starts.
    expect_open(
        "C1 a missing ~/.aws",
        sight(&home(Access::Rw), &w, &c.at(".aws")),
    );
    // C4: a link at one of the programs' names stops a start that shows
    // their folder writable, and the model judges only starts that run.
    let bin = c.dir(".cargo/bin");
    c.link(".cargo/bin/sam-jail-gui", &c.at("work"));
    let w = c.world().with_program_folder(bin.clone());
    expect_open(
        "C4 a link at a program's name",
        sight(&home(Access::Rw), &w, &bin.join("sam-jail-gui")),
    );

    // C3 not given yet: start places below an XDG_CONFIG_HOME outside the
    // home.
    let mut c = Computer::new();
    let xdg = c.root.join("outside/xdg");
    fs::create_dir_all(xdg.join("fish")).unwrap();
    c.xdg_config = Some(xdg.clone());
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec![xdg.display().to_string()],
        ..settings()
    };
    expect_open(
        "C3 fish below an XDG_CONFIG_HOME outside the home",
        sight(&s, &w, &xdg.join("fish")),
    );
    // C3 not given yet: start places at the top of the home where a
    // variable names the home (`~/autostart`).
    let mut c = Computer::new();
    c.xdg_config = Some(c.home.clone());
    c.dir("autostart");
    expect_open(
        "C3 ~/autostart with XDG_CONFIG_HOME at the home",
        sight(&home(Access::Rw), &c.world(), &c.at("autostart")),
    );
    // C3 not given yet: what a link inside a start place leads to
    // (`~/.config/tmux/plugins` a link into `~/work`, `~/work` writable).
    let c = Computer::new();
    c.dir(".config/tmux");
    c.dir("work/plugins");
    c.link(".config/tmux/plugins", &c.at("work/plugins"));
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    expect_open(
        "C3 a link inside a start place",
        sight(&s, &c.world(), &c.at("work/plugins")),
    );
    // F3: "a protected place such as `~/.local/share/Documents`": the docs
    // do not say which places count.
    let c = Computer::new();
    c.dir(".local/share/Documents");
    c.user_dir("DOCUMENTS", "$HOME/.local/share/Documents");
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..settings()
    };
    expect_open(
        "F3 Documents in ~/.local/share",
        sight(&s, &c.world(), &c.at(".local/share/Documents")),
    );
    // F3 not given yet: with the whole home, a user folder SAM refuses for
    // a link on its way is seen where the home shows it ("a read-only
    // Documents kept as a link to `~/Sync/Docs` is writable through a
    // writable home").
    let c = Computer::new();
    c.dir("Sync/Docs");
    c.link("Documents", &c.at("Sync/Docs"));
    c.user_dir("DOCUMENTS", "$HOME/Documents");
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..home(Access::Rw)
    };
    expect_open(
        "F3 a refused Documents under the whole home",
        sight(&s, &c.world(), &c.at("Sync/Docs")),
    );
    // C3 not given yet: what a link two folders deep inside a start place
    // leads to.
    let c = Computer::new();
    c.dir(".config/tmux/a/b");
    c.dir("work/deep");
    c.link(".config/tmux/a/b/plugins", &c.at("work/deep"));
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    expect_open(
        "C3 a link deep inside a start place",
        sight(&s, &c.world(), &c.at("work/deep")),
    );
    // F3, F4: one folder granted at two levels by a user folder and an
    // extra folder: the docs settle this only for two user folders.
    let c = Computer::new();
    c.dir("Media");
    c.user_dir("DOCUMENTS", "$HOME/Media");
    let s = FilesystemPerms {
        documents: Access::Ro,
        custom_write: vec!["~/Media".into()],
        ..settings()
    };
    expect_open(
        "F3, F4 a user folder and an extra folder at one place",
        sight(&s, &c.world(), &c.at("Media")),
    );
    // C2: a folder named like SAM's below an XDG_CONFIG_HOME outside the
    // home: the docs hide such names only where the variable points inside
    // the home.
    let mut c = Computer::new();
    let xdg = c.root.join("outside/xdg");
    fs::create_dir_all(xdg.join("sam")).unwrap();
    c.xdg_config = Some(xdg.clone());
    let s = FilesystemPerms {
        custom_write: vec![xdg.display().to_string()],
        ..settings()
    };
    expect_open(
        "C2 a name like SAM's below an XDG_CONFIG_HOME outside the home",
        sight(&s, &c.world(), &xdg.join("sam")),
    );

    // C3: places SAM protects that the docs' table does not name.
    let c = Computer::new();
    for p in START_PLACES_BEYOND_DOCS {
        c.dir(p);
        expect_open(
            &format!("C3 ~/{p}, not named by the docs"),
            sight(&home(Access::Rw), &c.world(), &c.at(p)),
        );
    }
    // F3: a user folder in /tmp by a name the docs do not give: they
    // refuse "the socket folders SAM knows by name" without listing them.
    for name in ["pulse-x", "dbus-x", "emacs1000", ".ICE-unix"] {
        let c = Computer::new();
        let value = format!("/tmp/{name}");
        c.user_dir("DOWNLOAD", &value);
        let s = FilesystemPerms {
            downloads: Access::Rw,
            ..settings()
        };
        expect_open(
            &format!("F3 Downloads set to {value}"),
            sight(&s, &c.world(), &real(Path::new(&value))),
        );
    }
    // F3: a user folder inside a start place: the docs refuse one "set
    // to" a start place and say nothing about one inside it (`~/bin`,
    // outside the folders the docs call protected for user folders).
    let c = Computer::new();
    c.dir("bin/tools");
    c.user_dir("DOCUMENTS", "$HOME/bin/tools");
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    expect_open(
        "F3 Documents inside a start place",
        sight(&s, &c.world(), &c.at("bin/tools")),
    );
    // F4: a grant of `/` and the sandbox's private /tmp, /proc, /dev and
    // /run: the docs do not say how they combine.
    let c = Computer::new();
    let s = FilesystemPerms {
        custom_write: vec!["/".into()],
        ..settings()
    };
    for place in ["/tmp/sam-reference", "/proc/self", "/dev/null", "/run/lock"] {
        expect_open(
            &format!("F4 {place} under a grant of /"),
            sight(&s, &c.world(), Path::new(place)),
        );
    }
    // F4: without the runtime folder, the model cannot tell whether a
    // link outside the home leads into it.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/data")).unwrap();
    c.link("data", &c.root.join("outside/data"));
    let w = World::read(&c.home, &c.paths, None, None);
    let s = FilesystemPerms {
        custom_write: vec!["~/data".into()],
        ..settings()
    };
    expect_open(
        "F4 a link out of the home without the runtime folder",
        sight(&s, &w, &c.root.join("outside/data")),
    );
    // The same extra folder at its link's name, without the runtime
    // folder: still open, never firmer than with it.
    let s = FilesystemPerms {
        custom_write: vec!["~/data".into()],
        ..settings()
    };
    expect_open(
        "F4 an extra folder at its link's name without the runtime folder",
        sight(&s, &w, &c.at("data")),
    );
    // F3: a user folder that is a link into a place the model leaves open
    // (`~/Documents` a link to `~/bin/tools`, inside a start place): "shown
    // where it leads, with the link where the app looks for it", so the
    // link's name is as open as the place.
    let c2 = Computer::new();
    c2.dir("bin/tools");
    c2.link("Documents", &c2.at("bin/tools"));
    c2.user_dir("DOCUMENTS", "$HOME/Documents");
    let s2 = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    expect_open(
        "F3 a user folder whose link leads to an open place, at its name",
        sight(&s2, &c2.world(), &c2.at("Documents")),
    );
    // F4: a private home and an extra folder named by a link of the
    // computer's home: the docs bind it where it leads and do not say
    // whether the private home shows it at the link's name.
    let s = FilesystemPerms {
        custom_write: vec!["~/data".into()],
        ..settings()
    };
    expect_open(
        "F4 an extra folder at its link's name in a private home",
        sight(&s, &c.world(), &c.at("data")),
    );

    // F4: an extra folder behind a link in a folder the app can change.
    let c = Computer::new();
    fs::create_dir_all(c.root.join("outside/data")).unwrap();
    c.link("x", &c.root.join("outside/data"));
    let s = FilesystemPerms {
        custom_write: vec!["~/x".into()],
        ..home(Access::Rw)
    };
    expect_open(
        "F4 a link the app could have made",
        sight(&s, &c.world(), &c.root.join("outside/data")),
    );
    // F3 not given yet: a home kept behind a link.
    let c = Computer::new();
    c.dir("Documents");
    let linked = c.root.join("linked-home");
    symlink(&c.home, &linked).unwrap();
    c.user_dir("DOCUMENTS", "$HOME/Documents");
    let w = World::read(&linked, &c.paths, None, None);
    let s = FilesystemPerms {
        documents: Access::Ro,
        ..home(Access::Rw)
    };
    expect_open(
        "F3 a home kept behind a link",
        sight(&s, &w, &linked.join("Documents")),
    );
    assert!(open.is_empty(), "\n{}\n", open.join("\n"));
}

/// The model reads `user-dirs.dirs` itself, by the format's rules:
/// `$HOME/…` or an absolute path in quotes, comments ignored, the last
/// entry counts.
#[test]
fn the_model_reads_the_user_folders_itself() {
    let c = Computer::new();
    c.dir(".config");
    fs::write(
        c.at(".config/user-dirs.dirs"),
        "# written by xdg-user-dirs-update\n\
         XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n\
         XDG_DOCUMENTS_DIR=\"$HOME/Old\"\n\
         XDG_DOCUMENTS_DIR=\"$HOME/Papers\"\n\
         XDG_DOWNLOAD_DIR=\"/data/Downloads\"\n\
         XDG_MUSIC_DIR=\"Music\"\n\
         #XDG_VIDEOS_DIR=\"$HOME/Videos\"\n\
         XDG_PICTURES_DIR=\"$HOME\"\n",
    )
    .unwrap();
    let w = c.world();
    assert_eq!(w.user_folder("desktop"), Some(c.at("Desktop").as_path()));
    assert_eq!(w.user_folder("documents"), Some(c.at("Papers").as_path()));
    assert_eq!(
        w.user_folder("downloads"),
        Some(Path::new("/data/Downloads"))
    );
    assert_eq!(w.user_folder("music"), None, "a relative value is no entry");
    assert_eq!(w.user_folder("videos"), None, "a comment is no entry");
    assert_eq!(w.user_folder("pictures"), Some(c.home.as_path()));
}

/// The model asks about points inside each grant and each of SAM's
/// folders, so a bind deeper than a probed root is seen.
#[test]
fn the_model_asks_inside_each_protected_folder() {
    let c = Computer::new();
    c.dir(".local/share/sam/docs/deep");
    c.dir("work/project");
    fs::create_dir_all(c.paths.data_dir.join("homes/app/inner")).unwrap();
    let w = c.world();
    let s = FilesystemPerms {
        custom_write: vec!["~/work".into()],
        ..settings()
    };
    let asked = places_to_ask(&s, &w);
    let kind = |p: &Path| asked.iter().find(|a| a.path == p).map(|a| a.kind);
    assert_eq!(kind(&c.home), Some(AskKind::Home));
    assert_eq!(kind(&c.at("work")), Some(AskKind::Grant));
    assert_eq!(kind(&c.at(".config/fish")), Some(AskKind::StartPlace));
    assert_eq!(kind(&c.at(".ssh")), Some(AskKind::Credential));
    assert_eq!(kind(&c.at(".local/share/sam")), Some(AskKind::SamsFolder));
    assert_eq!(kind(&c.paths.data_dir), Some(AskKind::SamsFolder));
    for deep in [
        c.at(".local/share/sam/docs"),
        c.at(".local/share/sam/docs/deep"),
        c.at("work/project"),
        c.paths.data_dir.join("homes"),
        c.paths.data_dir.join("homes/app"),
    ] {
        assert_eq!(
            kind(&deep),
            Some(AskKind::Witness),
            "{} is asked",
            deep.display()
        );
    }
    let id = asked
        .iter()
        .find(|a| a.path == c.at("work"))
        .and_then(|a| a.id);
    assert_eq!(id, World::id(&c.at("work")));
    assert!(id.is_some());
    // Each witness inside SAM's folder is hidden, whatever is granted.
    let s = FilesystemPerms {
        custom_write: vec!["~/.local/share".into()],
        ..settings()
    };
    let b = sight(&s, &w, &c.at(".local/share/sam/docs/deep"));
    assert_eq!((b.at_least, b.at_most), (Hidden, Hidden), "{b:?}");
}

/// F6, "your files": each folder and file at the top of the home whose
/// name does not start with a dot is shown at the access it sets, and the
/// hidden ones are not; an entry that holds a credential store's real
/// place is not shown, one that is or holds a start place is read-only; a
/// user folder not set on its own is shown at its access, one set on its
/// own at that. With the whole home too, an entry is shown at the access
/// "your files" sets, a guarded one as the whole home shows it.
#[test]
fn the_model_follows_rule_f6() {
    let mut t = Table::default();
    let c = Computer::new();
    for d in [
        "Projects/app/.git",
        "bin",
        "Sync/gnupg",
        "dotfiles",
        "Documents",
        "Pictures",
    ] {
        c.dir(d);
    }
    fs::write(c.at("notes.txt"), "notes").unwrap();
    fs::write(c.at(".bashrc"), "x").unwrap();
    fs::write(c.at("dotfiles/profile"), "x").unwrap();
    c.link(".gnupg", &c.at("Sync/gnupg"));
    c.link(".profile", &c.at("dotfiles/profile"));
    c.user_dir("DOCUMENTS", &c.at("Documents").to_string_lossy());
    c.user_dir("PICTURES", &c.at("Pictures").to_string_lossy());
    let w = c.world();
    let s = FilesystemPerms {
        files: Access::Rw,
        pictures: Access::Ro,
        ..settings()
    };
    let f6 = Rule::F6YourFiles;
    t.row(
        "F6 a folder",
        &s,
        &w,
        &c.at("Projects"),
        FIRM_RW,
        f6.clone(),
    );
    t.row(
        "F6 inside one",
        &s,
        &w,
        &c.at("Projects/app/.git"),
        FIRM_RW,
        f6.clone(),
    );
    t.row("F6 a file", &s, &w, &c.at("notes.txt"), FIRM_RW, f6.clone());
    t.row(
        "F6 a start place",
        &s,
        &w,
        &c.at("bin"),
        FIRM_RO,
        f6.clone(),
    );
    t.row(
        "F6 a start file's real place",
        &s,
        &w,
        &c.at("dotfiles"),
        FIRM_RO,
        f6.clone(),
    );
    t.row(
        "F6 a hidden file",
        &s,
        &w,
        &c.at(".bashrc"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F6 a key folder's real place",
        &s,
        &w,
        &c.at("Sync"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F6 Documents not set",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F6 Pictures set read-only",
        &s,
        &w,
        &c.at("Pictures"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    let s = FilesystemPerms {
        files: Access::Ro,
        ..home(Access::Rw)
    };
    t.row(
        "F6 with the whole home",
        &s,
        &w,
        &c.at("Projects"),
        FIRM_RO,
        f6.clone(),
    );
    t.row(
        "F6 a start place with the whole home",
        &s,
        &w,
        &c.at("bin"),
        FIRM_RO,
        Rule::C3StartPlace,
    );
    t.check();
}

/// Rule F6 at its edges: a user folder only "your files" shows follows the
/// rules of an entry (Music holds the real `~/.config`: not shown; Videos
/// holds the real `~/.bashrc`: read-only); a link on the way to a start
/// file counts as the start file (`~/Work` holds `dots`, a link on the way
/// to `~/.profile`); the folder a settings variable names is kept out
/// (`~/cache` named by `XDG_CACHE_HOME`, `~/pass` by `PASSWORD_STORE_DIR`);
/// where a link at the top leads outside the home is open up to "your
/// files", but never above a read-only user folder there; and a settings
/// folder that is the home itself leaves out every entry.
#[test]
fn the_model_follows_rule_f6_at_its_edges() {
    let mut t = Table::default();
    let c = Computer::new();
    for d in [
        "Music/config",
        "Videos/dots",
        "Work",
        ".dotfiles",
        "cache",
        "pass",
        "Projects",
    ] {
        c.dir(d);
    }
    fs::write(c.at("Videos/dots/bashrc"), "x").unwrap();
    fs::write(c.at(".dotfiles/profile"), "x").unwrap();
    c.user_dir("MUSIC", &c.at("Music").to_string_lossy());
    c.user_dir("VIDEOS", &c.at("Videos").to_string_lossy());
    let pictures = c.root.join("outside/Pictures");
    fs::create_dir_all(pictures.join("Album")).unwrap();
    fs::create_dir_all(c.root.join("outside/elsewhere")).unwrap();
    c.user_dir("PICTURES", &pictures.to_string_lossy());
    // The user folders file first, then `~/.config` moved into Music.
    fs::rename(c.at(".config"), c.at("Music/config/real")).unwrap();
    c.link(".config", &c.at("Music/config/real"));
    c.link(".bashrc", &c.at("Videos/dots/bashrc"));
    c.link("Work/dots", &c.at(".dotfiles"));
    c.link(".profile", &c.at("Work/dots/profile"));
    c.link("P", &pictures.join("Album"));
    c.link("E", &c.root.join("outside/elsewhere"));
    let w = c
        .world()
        .with_folder_variables(None, Some(&c.at("cache")), vec![c.at("pass")]);
    let s = FilesystemPerms {
        files: Access::Rw,
        pictures: Access::Ro,
        ..settings()
    };
    t.row(
        "F6 a user folder holding the settings folder",
        &s,
        &w,
        &c.at("Music"),
        FIRM_HIDDEN,
        Rule::F3UserFolderRefused(Refusal::YourFiles),
    );
    t.row(
        "F6 a user folder holding a start file",
        &s,
        &w,
        &c.at("Videos"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F6 an entry holding a link on the way to a start file",
        &s,
        &w,
        &c.at("Work"),
        FIRM_RO,
        Rule::F6YourFiles,
    );
    for (what, rel) in [
        ("F6 the cache folder its variable names", "cache"),
        ("F6 the password folder its variable names", "pass"),
    ] {
        t.row(what, &s, &w, &c.at(rel), FIRM_HIDDEN, Rule::F1PrivateHome);
    }
    t.row(
        "F6 an ordinary entry",
        &s,
        &w,
        &c.at("Projects"),
        FIRM_RW,
        Rule::F6YourFiles,
    );
    t.row(
        "F6 a link at the top into a read-only user folder",
        &s,
        &w,
        &pictures.join("Album"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F6 a link at the top to a place outside the home",
        &s,
        &w,
        &c.root.join("outside/elsewhere"),
        (Hidden, Rw),
        Rule::NotJudged("F6: the model does not judge where a link at the top of the home leads"),
    );
    // The settings folder is the home itself: no entry.
    let mut c2 = Computer::new();
    c2.dir("Projects");
    c2.xdg_config = Some(c2.home.clone());
    let w2 = c2.world();
    t.row(
        "F6 no entry where the settings folder is the home",
        &s,
        &w2,
        &c2.at("Projects"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    // A store below a settings folder outside the home whose real place
    // lies in an entry: `XDG_CONFIG_HOME` is `ROOT/outside/cfg`, and its
    // `gh` a link to `~/Sync/gh`, which holds the token.
    let mut c3 = Computer::new();
    c3.dir("Sync/gh");
    c3.dir("Projects");
    fs::write(c3.at("Sync/gh/hosts.yml"), "token").unwrap();
    let cfg = c3.root.join("outside/cfg");
    fs::create_dir_all(&cfg).unwrap();
    symlink(c3.at("Sync/gh"), cfg.join("gh")).unwrap();
    c3.xdg_config = Some(cfg);
    let w3 = c3.world();
    t.row(
        "F6 an entry holding a store of a settings folder outside the home",
        &s,
        &w3,
        &c3.at("Sync"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F6 an ordinary entry beside it",
        &s,
        &w3,
        &c3.at("Projects"),
        FIRM_RW,
        Rule::F6YourFiles,
    );
    t.check();
}

/// Rule F6 for hidden settings kept elsewhere: every name at the top of the
/// home that starts with a dot and is a link is a setting, so an entry that
/// holds its real place (`~/dotfiles` where `~/.vim` leads) and a user
/// folder only "your files" shows that holds one (Documents where
/// `~/.emacs.d` leads) are read-only, everything inside too; the rule for
/// passwords and keys comes first (`~/keys2` where `~/.ssh` leads is not
/// shown); a hidden link to the home itself restricts no entry; and with
/// the whole home too, such an entry is as the whole home shows it.
#[test]
fn the_model_follows_rule_f6_for_hidden_settings_kept_elsewhere() {
    let mut t = Table::default();
    let c = Computer::new();
    for d in ["dotfiles/vim", "Documents/emacs", "keys2/ssh", "Projects"] {
        c.dir(d);
    }
    c.link(".vim", &c.at("dotfiles/vim"));
    c.link(".emacs.d", &c.at("Documents/emacs"));
    c.link(".ssh", &c.at("keys2/ssh"));
    c.link(".home", &c.home);
    c.user_dir("DOCUMENTS", &c.at("Documents").to_string_lossy());
    let w = c.world();
    let s = FilesystemPerms {
        files: Access::Rw,
        ..settings()
    };
    let f6 = Rule::F6YourFiles;
    t.row(
        "F6 an entry holding a hidden setting",
        &s,
        &w,
        &c.at("dotfiles"),
        FIRM_RO,
        f6.clone(),
    );
    t.row(
        "F6 inside an entry holding a hidden setting",
        &s,
        &w,
        &c.at("dotfiles/vim"),
        FIRM_RO,
        f6.clone(),
    );
    t.row(
        "F6 a user folder holding a hidden setting",
        &s,
        &w,
        &c.at("Documents"),
        FIRM_RO,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F6 an entry holding a key folder kept as a hidden link",
        &s,
        &w,
        &c.at("keys2"),
        FIRM_HIDDEN,
        Rule::F1PrivateHome,
    );
    t.row(
        "F6 an ordinary entry beside a hidden link to the home",
        &s,
        &w,
        &c.at("Projects"),
        FIRM_RW,
        f6.clone(),
    );
    let s = FilesystemPerms {
        files: Access::Rw,
        ..home(Access::Rw)
    };
    t.row(
        "F6 an entry holding a hidden setting with the whole home",
        &s,
        &w,
        &c.at("dotfiles"),
        FIRM_RW,
        Rule::F2HomeGrant,
    );
    t.check();
}
