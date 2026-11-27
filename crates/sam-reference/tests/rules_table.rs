//! The reference model against the rules of docs/security.md, "What an
//! app sees: the file rules": one hand-written row per rule and per
//! example the docs give. The expectations come from the docs, never from
//! SAM's output.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use sam_core::permissions::Access;
use sam_core::FilesystemPerms;
use sam_core::Paths;
use sam_reference::lists::{CREDENTIAL_STORES, SAMS_FOLDER_NAMES, START_PLACES};
use sam_reference::{places_to_ask, sight, sight_of_opened, AskKind, Level, Refusal, Rule, World};

use Level::{Hidden, ReadOnly as Ro, ReadWrite as Rw};

/// A made-up computer: `ROOT/home` is the home, SAM keeps its own folders
/// in `ROOT/sam` (outside the home, as tests do), `ROOT/outside` is a
/// folder outside the home.
struct Computer {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    paths: Paths,
    xdg_config: Option<PathBuf>,
}

impl Computer {
    fn new() -> Computer {
        let tmp = tempfile::tempdir().unwrap();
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
    fn world(&self) -> World {
        World::read(&self.home, &self.paths, self.xdg_config.as_deref(), None)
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
                "{what}: at {} the docs say [{least:?}, {most:?}] by {} ({rule:?}); the model says [{:?}, {:?}] by {:?}",
                place.display(),
                rule.anchor(),
                b.at_least,
                b.at_most,
                b.rules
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

    // F3: "One that holds one of SAM's folders is shown, with SAM's folder
    // hidden inside it."
    let c = Computer::new();
    c.dir(".local/share/sam");
    c.dir(".local/share/stuff");
    c.user_dir("DOCUMENTS", "$HOME/.local");
    let w = c.world();
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    t.row(
        "F3 Documents holding SAM's folder",
        &s,
        &w,
        &c.at(".local/share/stuff"),
        FIRM_RW,
        Rule::F3UserFolderOwnLevel,
    );
    t.row(
        "F3 Documents holding SAM's folder",
        &s,
        &w,
        &c.at(".local/share/sam"),
        FIRM_HIDDEN,
        Rule::C2SamsFolder,
    );
    t.row(
        "F3 Documents holding a start place",
        &s,
        &w,
        &c.at(".local/bin"),
        FIRM_RO,
        Rule::C3StartPlace,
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
    }
    t.check();
}

/// Where the docs leave a place open, or the model does not judge it yet,
/// the model says so with a reason and a range, never a guess.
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
    let w = c.world();
    // F4: a read-only extra folder inside a whole home granted read and
    // write is open in the docs.
    let s = FilesystemPerms {
        custom_read: vec!["~/work".into()],
        ..home(Access::Rw)
    };
    expect_open(
        "custom_read inside a writable home",
        sight(&s, &w, &c.at("work")),
    );
    // F1: fonts and the desktop's look are not judged yet.
    expect_open("fonts", sight(&settings(), &w, &c.at(".local/share/fonts")));
    // F5: files opened with the app, and the value none.
    expect_open(
        "an opened file",
        sight_of_opened(&settings(), &w, &c.at("work/a.txt")),
    );
    let s = FilesystemPerms {
        opened_files: Access::None,
        ..settings()
    };
    expect_open(
        "opened_files none",
        sight_of_opened(&s, &w, &c.at("work/a.txt")),
    );
    // F2 lists only ro and rw.
    expect_open(
        "home_access none",
        sight(&home(Access::None), &w, &c.at("work")),
    );
    // A relative extra folder.
    let s = FilesystemPerms {
        custom_write: vec!["work".into()],
        ..settings()
    };
    expect_open("a relative extra folder", sight(&s, &w, &c.at("work")));
    // A user folder with no entry in user-dirs.dirs.
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    expect_open("Documents with no entry", sight(&s, &w, &c.at("Documents")));
    // The system's own folders are not file rules.
    expect_open(
        "the system's folders",
        sight(&settings(), &w, Path::new("/usr/lib")),
    );
    // C3: start places below an XDG_CONFIG_HOME outside the home are a
    // known gap.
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
        "fish below an XDG_CONFIG_HOME outside the home",
        sight(&s, &w, &xdg.join("fish")),
    );
    // F3: a user folder in a folder the docs may or may not count as a
    // system folder.
    let c = Computer::new();
    c.user_dir("DOCUMENTS", "/opt/docs");
    let s = FilesystemPerms {
        documents: Access::Rw,
        ..settings()
    };
    expect_open(
        "Documents in /opt",
        sight(&s, &c.world(), Path::new("/opt/docs")),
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
