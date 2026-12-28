#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The place rules, judged on a home and runtime folder of the test's own in
// Cargo's folder for test files, with session variables of the test's own:
// nothing of this computer's home or session is read. A relative path is
// one in the test's home; in texts, {home} and {run} stand for the test's
// home and runtime folder. One test runs Bubblewrap, so these run in CI
// alone, as every test of SAM's does.

mod common;

use sam::boxes::{mount_points, Bubblewrap};
use sam::permissions::{Access, Permissions};
use sam::places::{judge, on_disk, real_path, Host, Judged};
use sam::Error;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

struct Home {
    root: PathBuf,
    vars: Vec<(&'static str, &'static str)>,
}

// A home of its own for the test `name`, empty, with an empty runtime
// folder beside it, a user name no account can have and the variables
// `vars`.
fn home(name: &str, vars: &[(&'static str, &'static str)]) -> Home {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("places");
    let root = root.join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();
    kept(name, vars)
}

// The home of the test `name` as it is.
fn kept(name: &str, vars: &[(&'static str, &'static str)]) -> Home {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("places");
    let root = fs::canonicalize(root.join(name)).unwrap();
    let system = ["/tmp", "/var/tmp", "/run"].map(|s| root.starts_with(s));
    assert!(!system.contains(&true), "rule 5 refuses {root:?}");
    let mut all = vec![
        ("HOME", "{home}"),
        ("XDG_RUNTIME_DIR", "{run}"),
        ("USER", "sam:test"),
    ];
    all.extend(vars);
    Home { root, vars: all }
}

impl Home {
    fn at(&self, text: &str) -> String {
        let home = self.root.join("home");
        let run = self.root.join("run");
        let text = text.replace("{home}", home.to_str().unwrap());
        text.replace("{run}", run.to_str().unwrap())
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join("home").join(self.at(path))
    }

    fn folder(&self, path: &str) {
        fs::create_dir_all(self.path(path)).unwrap();
    }

    fn file(&self, path: &str, text: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, self.at(text)).unwrap();
    }

    // A link at `path` that leads to `to`, in place of any link there.
    fn link(&self, path: &str, to: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        symlink(self.path(to), path).unwrap();
    }

    fn host(&self) -> Result<Host, Error> {
        let var = |name: &str| self.vars.iter().rev().find(|v| v.0 == name);
        Host::new(|name| var(name).map(|v| self.at(v.1).into()))
    }

    // One start's judgement of `permissions` and the files `opened`.
    fn judge(&self, permissions: &str, opened: &[&str]) -> Result<Judged, Error> {
        let permissions = Permissions::parse(&self.at(permissions)).unwrap();
        let opened: Vec<_> = opened.iter().map(|o| self.path(o)).collect();
        judge(&self.host()?, &permissions, &opened)
    }

    // The folder `path` alone, granted with `access`.
    fn grant(&self, path: &str, access: &str) -> Result<Judged, Error> {
        let path = self.path(path);
        let text = format!("format = 1\n[[files.extra_folders]]\npath = {path:?}\n");
        self.judge(&format!("{text}access = '{access}'"), &[])
    }

    // Why the folder `path`, granted read-write, is shown read-only; None
    // when it is shown writable.
    fn why(&self, path: &str) -> Option<String> {
        let judged = self.grant(path, "read-write").unwrap();
        let shown = judged.shown.into_iter().next().unwrap();
        let read_only = shown.access == Access::ReadOnly;
        assert_eq!(read_only, shown.read_only_because.is_some());
        shown.read_only_because
    }

    // The rule that refuses the folder `path`, granted read-write, or shows
    // it read-only; 0 where neither does.
    fn rule(&self, path: &str) -> u8 {
        match self.grant(path, "read-write") {
            Ok(j) if j.shown[0].access == Access::ReadOnly => 4,
            Err(Error::Refused { rule, .. }) => rule,
            _ => 0,
        }
    }

    fn open(&self, file: &str) -> Result<Judged, Error> {
        self.judge("format = 1\nfiles.opened_files = true", &[file])
    }
}

// The number of the rule that refuses; its error starts with it.
fn refused(judged: Result<Judged, Error>) -> u8 {
    let e = judged.unwrap_err();
    let Error::Refused { rule, .. } = e else {
        panic!("{e}")
    };
    let start = format!("place rule {rule}: ");
    assert!(e.to_string().starts_with(&start), "{e}");
    rule
}

#[test]
fn granted_places_are_shown_where_they_really_are() {
    let h = home("granted", &[]);
    h.folder("Documents");
    h.file("work/pics/a.png", "");
    h.link("pics", "work/pics");
    h.link("notes", "work/pics/a.png");
    // A dot link to / is no place of rule 2: it would refuse every grant.
    h.link(".wine", "/");
    // The last line that sets a folder counts; one not in double quotes or
    // not starting with "$HOME" or "/" sets none. Music and Videos are one
    // folder, which does not exist yet: the stricter access counts for both.
    let dirs = r#"
        XDG_MUSIC_DIR="$HOME/../films"
        XDG_PICTURES_DIR="/old"
        XDG_PICTURES_DIR="$HOME/pics"
        XDG_VIDEOS_DIR="{run}/../films"
        XDG_VIDEOS_DIR="films"
        XDG_DESKTOP_DIR=/desk
    "#;
    h.file(".config/user-dirs.dirs", dirs);
    let granted = "
        format = 1
        [files]
        opened_files = true
        extra_folders = [{ path = '/run/media/sam:test/stick', access = 'read-write' }]
        [files.user_folders]
        music = 'read-write'
        videos = 'read-only'
        pictures = 'read-only'
        documents = 'read-write'
        desktop = 'read-only'
    ";
    let judged = h.judge(granted, &["notes"]).unwrap();
    let shown = judged.shown.into_iter().map(|s| (s.real, s.access));
    let (ro, rw) = (Access::ReadOnly, Access::ReadWrite);
    let want = [
        (h.path("Desktop"), ro),
        (h.path("Documents"), rw),
        (h.root.join("films"), ro),
        (h.path("work/pics"), ro),
        (h.root.join("films"), ro),
        (h.path("/run/media/sam:test/stick"), rw),
    ];
    assert_eq!(shown.collect::<Vec<_>>(), want);
    // A file opened from a folder that the app may only read is shown by that
    // folder alone, so it stays read-only.
    assert!(judged.opened[0].fd.is_none());
    // The level of opened files; on means what it always meant.
    for (level, access) in [("true", rw), ("'read-write'", rw), ("'read-only'", ro)] {
        let text = format!("format = 1\nfiles.opened_files = {level}");
        let opened = h.judge(&text, &["notes"]).unwrap().opened;
        let want = (&h.path("work/pics/a.png"), access);
        assert_eq!((&opened[0].real, opened[0].access), want, "{level}");
    }
    let off = "the app may not be handed files to open: its permissions leave opened_files off";
    for text in ["format = 1", "format = 1\nfiles.opened_files = false"] {
        let e = h.judge(text, &["notes"]).unwrap_err().to_string();
        assert_eq!(e, off);
    }
    // user-dirs.dirs is read only as a regular file.
    fs::remove_file(h.path(".config/user-dirs.dirs")).unwrap();
    h.folder(".config/user-dirs.dirs");
    let e = h.judge(granted, &[]).unwrap_err().to_string();
    let cannot = "SAM cannot read \"{home}/.config/user-dirs.dirs\": not a regular file";
    assert!(e.starts_with(&h.at(cannot)), "{e}");
    // A pipe there fails at once: SAM never waits for a writer.
    let dirs = h.path(".config/user-dirs.dirs");
    fs::remove_dir(&dirs).unwrap();
    let dirs = CString::new(dirs.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo only reads the path, a C string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(dirs.as_ptr(), 0o600) }, 0);
    let (cannot, (send, answer)) = (h.at(cannot), mpsc::channel());
    let judge = move || send.send(h.judge(granted, &[]).unwrap_err().to_string());
    thread::spawn(judge);
    let e = answer.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(e.starts_with(&cannot), "{e}");
}

#[test]
fn each_rule_refuses_the_places_it_never_shows_with_its_number() {
    each_rule_refuses("refused", "{home}");
}

// The rules and their reasons are the same where HOME names a link to the
// home, as /home/ann may lead to /data/ann.
#[test]
fn a_home_behind_a_link_keeps_the_rules() {
    each_rule_refuses("behind", "{run}/../alias");
}

// Each rule on the home of the test `name`, which HOME names as `named` and
// the link ../alias leads to.
fn each_rule_refuses(name: &str, named: &'static str) {
    let vars = [
        ("HOME", named),
        ("GNUPGHOME", "{home}/Keys/gpg"),
        ("PASSWORD_STORE_DIR", "{home}/Pass/store"),
    ];
    let h = home(name, &vars);
    symlink(h.path(""), h.root.join("alias")).unwrap();
    h.file("work/a.txt", "");
    h.file(".netrc", "");
    h.link("link", ".local");
    h.link("docs", "..");
    h.link(".ssh", "Sync/ssh");
    h.link(".vim", "dots/vim");
    // A link on the way to a place of rule 2 is a start place.
    h.link(".gnupg", "work/k/gpg");
    h.link("work/k", "vault");
    let way = "SAM shows the extra folder \"{home}/work\" read-only, because it holds \
               \"{home}/work/k\", a link on the way to \"{home}/vault/gpg\", which may hold keys";
    assert_eq!(h.why("work"), Some(h.at(way)));
    let dirs = r#"
        XDG_DOCUMENTS_DIR="$HOME/docs"
        XDG_VIDEOS_DIR="$HOME"
    "#;
    h.file(".config/user-dirs.dirs", dirs);
    let folders = [
        ("", 1),
        ("..", 1),
        (".config/x", 2),
        (".gnupg/keys", 2),
        ("link", 2),
        ("Sync", 2),
        ("../alias/Sync", 2),
        ("dots", 2),
        ("vault", 2),
        ("Keys", 2),
        ("Pass", 2),
        ("/etc", 5),
        ("/var", 5),
        ("{run}/bus", 5),
        ("/run/media/someone/stick", 5),
    ];
    for (path, rule) in folders {
        assert_eq!(refused(h.grant(path, "read-write")), rule, "{path}");
    }
    for folder in ["documents", "videos"] {
        let p = format!("format = 1\nfiles.user_folders.{folder} = 'read-only'");
        assert_eq!(refused(h.judge(&p, &[])), 1, "{folder}");
    }
    let files = [
        ("work", 6),
        ("/dev/null", 6),
        ("/proc/self/status", 6),
        (".netrc", 2),
    ];
    for (file, rule) in files {
        assert_eq!(refused(h.open(file)), rule, "{file}");
    }
    let reasons = [
        (
            "",
            "place rule 1: the extra folder \"{home}/\" is the home, \"{home}\"; SAM never \
             shows the home or a folder above it",
        ),
        (
            "Sync",
            "place rule 2: the extra folder \"{home}/Sync\" holds \"{home}/Sync/ssh\", where \
             \"{home}/.ssh\" leads, which may hold keys; SAM never shows those",
        ),
        (
            "/etc",
            "place rule 5: the extra folder \"/etc\" is \"/etc\", where programs outside the \
             box listen or the system keeps itself; SAM never shows those",
        ),
    ];
    for (path, reason) in reasons {
        let e = h.grant(path, "read-only").unwrap_err();
        assert_eq!(e.to_string(), h.at(reason));
    }
}

#[test]
fn sams_own_folders_and_todays_sams_stay_hidden_wherever_they_are() {
    let vars = [
        ("XDG_DATA_HOME", "{home}/data"),
        ("XDG_CONFIG_HOME", "{home}/cfg"),
    ];
    let h = home("own", &vars);
    h.link(".local", "work/l");
    h.link("work/l", "loc");
    // The earlier SAM's settings file is read from ~/.config too, not only
    // from the folder XDG_CONFIG_HOME names.
    let todays = "[extraction]\nlocation = '~/Unpacked'";
    h.file(".config/sam/config.toml", todays);
    // SAM's own folders, kept on another drive: what holds the apps and the
    // logs there is refused as SAM's own, by no other rule.
    h.link("loc/share/sam-jail", "disk/apps");
    h.link("loc/state/sam-jail", "disk/logs");
    // So is the place of the folder of all apps, or of one app's, where that
    // folder alone is a link: what holds it, and an app's home in it.
    h.link("disk/apps/apps", "big/all");
    h.link("big/all/one", "far");
    h.folder("far/home");
    // Also where the folder is not there yet, as on a drive that is not
    // plugged in, or where the way to it cannot be followed yet, here at a
    // file. A loop leads nowhere, and stops no start of another app.
    h.link("big/all/off", "off/app");
    h.file("shut/file", "");
    h.link("big/all/shut", "shut/file/app");
    h.link("big/all/loop", "big/all/loop");
    // The earlier SAM's folder in the moved data folder lies in a place of
    // rule 2, which is judged first.
    let own = [
        ("work", 3),
        ("data/sam/homes", 2),
        ("Unpacked/app", 3),
        ("{run}", 3),
        ("{run}/sam-jail", 3),
        ("{run}/sam", 3),
        ("loc/share", 2),
        ("disk/apps", 3),
        ("disk/logs", 3),
        ("big", 3),
        ("big/all/two/home", 3),
        ("far/home", 3),
        ("off", 3),
        ("shut", 3),
    ];
    // The rule that refuses each, or 0 where SAM would show it.
    let rule = |(path, _)| {
        h.grant(path, "read-only")
            .map_or_else(|e| refused(Err(e)), |_| 0)
    };
    assert_eq!(own.map(rule), own.map(|(_, rule)| rule));
    // Nor is a file there handed in to be opened, here the permissions of the
    // app above, while a file of the same name in another folder is.
    h.file("far/permissions.toml", "");
    h.file("near/permissions.toml", "");
    assert_eq!(refused(h.open("far/permissions.toml")), 3);
    assert_eq!(h.open("near/permissions.toml").unwrap().opened.len(), 1);
    // A damaged settings file of the earlier SAM stops only a start that
    // judges a place.
    h.file("cfg/sam/config.toml", "[extraction");
    assert!(h.judge("format = 1", &[]).is_ok());
    let e = h.grant("work", "read-only").unwrap_err().to_string();
    let damaged = h.at("\"{home}/cfg/sam/config.toml\", line 1: ");
    assert!(e.starts_with(&damaged), "{e}");
}

#[test]
fn rule_4_shows_start_places_and_the_folders_that_hold_them_read_only() {
    let vars = [
        ("XDG_CONFIG_HOME", "{home}/cfg"),
        ("XDG_DATA_HOME", "{home}/dat"),
        ("XDG_STATE_HOME", "{home}/state"),
        ("XDG_CACHE_HOME", "{home}/cache"),
    ];
    let h = home("start", &vars);
    h.file("bin/run", "");
    h.link("bin/tool", "tools/tool");
    // Links in a settings folder, also inside the place one leads to, also
    // through a link on the way, also relative: they lead to places of rule
    // 2, and only the link on the way is a start place.
    h.link("cfg/nvim", "dots/nvim");
    h.link("dots/nvim/lua", "projects/lua");
    h.link(".config/tmux/plugins", "work/dots/tmux");
    h.link("work/dots", "stash/dots");
    symlink("../stow/git", h.path("cfg/git")).unwrap();
    // Links in the data folders: followed in their start folders only.
    h.link("dat/systemd/user/a.service", "units/a.service");
    h.link(".local/share/applications/a.desktop", "menu/a.desktop");
    h.link(".local/share/icons/a.svg", "Pictures/a.svg");
    h.link("dat/icons/b.svg", "Pictures/a.svg");
    // The state folder at its usual place, beside the one the variable names.
    h.link(".local/state", "st");
    // Links left out: to the home or above it, in a loop, into rule 5.
    h.link(".config/wine/z:", "/");
    h.link(".config/wine/home", "");
    h.link(".config/a", ".config/b");
    h.link(".config/b", ".config/a");
    h.link(".config/sock", "{run}/dir");
    h.link("{run}/dir/back", "Music");
    let judged = [
        ("bin", true),
        ("tools", true),
        ("work", true),
        ("units", true),
        ("menu", true),
        ("state", true),
        ("st/nix", true),
        ("cache", true),
        ("Pictures", false),
        ("Music", false),
    ];
    for (path, read_only) in judged {
        assert_eq!(h.why(path).is_some(), read_only, "{path}");
    }
    let work = "SAM shows the extra folder \"{home}/work\" read-only, because it holds \
                \"{home}/work/dots\", a link on the way to \"{home}/stash/dots/tmux\", which may \
                hold keys";
    assert_eq!(h.why("work"), Some(h.at(work)));
    // The moved settings and data folders may hold keys, and so may the
    // places the links in a settings folder lead to: rule 2.
    for path in ["cfg", "dat/icons", "projects", "stash", "stow"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    // Granted read-only, a folder is shown as granted, with nothing to say;
    // an opened file is refused instead.
    let read_only = h.grant("tools", "read-only").unwrap();
    assert_eq!(read_only.shown[0].read_only_because, None);
    assert_eq!(refused(h.open("bin/run")), 4);
    // Another file of a folder that this rule makes read-only stays so too.
    h.file("tools/other", "");
    let tools = "[{ path = '{home}/tools', access = 'read-write' }]";
    let tools = format!("format = 1\nfiles = {{ opened_files = true, extra_folders = {tools} }}");
    let opened = h.judge(&tools, &["tools/other"]).unwrap().opened;
    assert!(opened[0].fd.is_none());
    // user-dirs.dirs is read from XDG_CONFIG_HOME.
    h.file("cfg/user-dirs.dirs", r#"XDG_MUSIC_DIR="$HOME/Sound""#);
    let music = "format = 1\nfiles.user_folders.music = 'read-only'";
    let shown = h.judge(music, &[]).unwrap().shown;
    assert_eq!(shown[0].real, h.path("Sound"));
}

#[test]
fn moved_settings_and_data_folders_are_never_shown_as_they_may_hold_keys() {
    let vars = [
        ("XDG_CONFIG_HOME", "{home}/c/cfg"),
        ("XDG_DATA_HOME", "{home}/d/data"),
    ];
    let h = home("moved", &vars);
    h.file("c/cfg/git/credentials", "");
    h.folder("d/data/keyrings");
    // Each is refused as granted, as the folder it lies in, and as a folder
    // that holds it, even read-only.
    for path in ["c/cfg", "c/cfg/git", "c", "d/data", "d/data/keyrings", "d"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    // The real place counts: with cfg leading to real/cfg, real holds it.
    let h = home("moved-link", &[("XDG_CONFIG_HOME", "{home}/cfg")]);
    h.folder("real/cfg/git");
    h.link("cfg", "real/cfg");
    for path in ["real", "real/cfg/git"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    let e = h.grant("real", "read-only").unwrap_err().to_string();
    let why = "place rule 2: the extra folder \"{home}/real\" holds \"{home}/real/cfg\", where \
               \"{home}/cfg\" leads, the folder XDG_CONFIG_HOME names, which may hold keys; SAM \
               never shows those";
    assert_eq!(e, h.at(why));
    // A folder named outside the home, through "..", counts at its real
    // place; one that cannot be followed, below a file, counts as named; a
    // link on the way to a folder a variable names is a start place.
    let vars = [
        ("XDG_DATA_HOME", "{home}/../out/"),
        ("GNUPGHOME", "{home}/file/gpg"),
        ("PASSWORD_STORE_DIR", "{home}/w/l/pass"),
    ];
    let h = home("moved-odd", &vars);
    h.file("file", "");
    h.link("w/l", "store");
    for path in ["../out/keyrings", "file", "store"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    let way = "SAM shows the extra folder \"{home}/w\" read-only, because it holds \
               \"{home}/w/l\", a link on the way to \"{home}/store/pass\", the folder \
               PASSWORD_STORE_DIR names, which may hold keys";
    assert_eq!(h.why("w"), Some(h.at(way)));
    // A loop of links: the links on the way stay start places, so an app
    // cannot break the loop to move the folder.
    let h = home("moved-loop", &[("GNUPGHOME", "{home}/a/gpg")]);
    h.link("a", "dir/b");
    h.link("dir/b", "a");
    let way = "SAM shows the extra folder \"{home}/dir\" read-only, because it holds \
               \"{home}/dir/b\", a link on the way to \"{home}/a/gpg\", the folder GNUPGHOME \
               names, which may hold keys";
    assert_eq!(h.why("dir"), Some(h.at(way)));
    // A start whose variable is, holds or leads to the home is refused.
    let above = [
        ("XDG_CONFIG_HOME", "{home}", "is"),
        ("XDG_CONFIG_HOME", "/", "is"),
        ("XDG_DATA_HOME", "{home}", "is"),
        ("XDG_DATA_HOME", "/", "is"),
        ("GNUPGHOME", "/", "is"),
        ("PASSWORD_STORE_DIR", "{home}", "is"),
        ("XDG_DATA_HOME", "{home}/up", "leads to"),
    ];
    for (i, (v, at, how)) in above.into_iter().enumerate() {
        let h = home(&format!("above-{i}"), &[(v, at)]);
        h.link("up", "");
        let e = h.judge("format = 1", &[]).unwrap_err().to_string();
        let why = format!(
            "{v} names \"{at}\", which {how} the home or a folder above it; SAM starts no app \
             while it does, as that folder may hold keys: point it at a folder of its own or \
             unset it"
        );
        assert_eq!(e, h.at(&why));
    }
}

#[test]
fn links_in_the_settings_folders_and_the_keyrings_lead_to_places_of_rule_2() {
    // Dotfiles kept elsewhere and linked in, stow-style: Git keeps its
    // credentials where ~/.config/git leads.
    let h = home("stow", &[]);
    h.file("dotfiles/git/credentials", "");
    h.link(".config/git", "dotfiles/git");
    h.link(".local/share/keyrings/login.keyring", "vault/login.keyring");
    h.link(".local/share/kwalletd/a.kwl", "wallet/a.kwl");
    h.link("bin/tool", "tools/tool");
    for path in ["dotfiles", "dotfiles/git", "vault", "wallet"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    let e = h.grant("dotfiles", "read-only").unwrap_err().to_string();
    let why = "place rule 2: the extra folder \"{home}/dotfiles\" holds \"{home}/dotfiles/git\", \
               where \"{home}/.config/git\" leads, which may hold keys; SAM never shows those";
    assert_eq!(e, h.at(why));
    // A link in ~/bin stays a start place, shown read-only.
    assert!(h.why("tools").is_some());
    // The data folder at its usual place, itself a link.
    let h = home("linked-share", &[]);
    h.link(".local/share", "Sync/share");
    for path in ["Sync", "Sync/share/nvim"] {
        assert_eq!(refused(h.grant(path, "read-only")), 2, "{path}");
    }
    // The settings folder at its usual place, leading to the home: rule 2
    // leaves it out, and every grant in the home is shown read-only.
    let h = home("config-home", &[]);
    h.link(".config", "");
    assert!(h.why("work").is_some());
}

// The logins that lie deeper in a dot entry or the data folder and a link
// inside ~/.ssh and ~/.gnupg (rule 2), and what programs outside any box run
// or load from the data folder (rule 4), one by one, each as a link, but for
// ~/.local/share/kio, a link on the way to the service menus: the folder it
// leads to is refused, or shown read-only, and was shown writable before the
// link was there. Links inside Flatpak's data and the fonts are not followed.
#[test]
fn logins_scripts_and_fonts_behind_deeper_links_count_where_they_lead() {
    let h = home("deeper", &[("XDG_DATA_HOME", "{home}/dat")]);
    let logins = ".var/app .cargo/credentials .cargo/credentials.toml .gem/credentials \
                  .terraform.d/credentials.tfrc.json dat/epiphany .ssh/key .gnupg/key";
    let loaded = "dat/nautilus/scripts .local/share/kio dat/kservices5 .local/share/fonts \
                  dat/themes dat/icons dat/color-schemes dat/user-tmpfiles.d \
                  dat/nautilus-python/extensions dat/nemo-python/extensions \
                  dat/caja-python/extensions dat/thunarx-python/extensions \
                  dat/file-manager/actions dat/cinnamon/applets dat/cinnamon/desklets \
                  dat/cinnamon/extensions dat/budgie-desktop/plugins dat/contractor \
                  dat/xfce4/helpers dat/thumbnailers dat/bash-completion/completions \
                  dat/fish/vendor_conf.d dat/nushell/vendor/autoload";
    let mut missed = Vec::new();
    for (names, rule) in [(logins, 2), (loaded, 4)] {
        for name in names.split(' ') {
            let kept = format!("kept/{name}");
            assert_eq!(h.why(&kept), None);
            h.link(name, &kept);
            if h.rule(&kept) != rule {
                missed.push(name);
            }
        }
    }
    assert!(missed.is_empty(), "{missed:?}");
    for inside in [".var/app/an.app/Documents", ".local/share/fonts/a"] {
        h.link(&format!("kept/{inside}"), "mine");
    }
    assert_eq!(h.why("mine"), None);
}

// A folder that SAM cannot enter now, on the way to a place of rule 2 or to a
// start place: an app that may change the folder above could open it again.
// So the place counts as named, whether a link at the top of the home leads
// there, one inside a settings folder, or one in ~/bin.
#[test]
fn a_place_behind_a_folder_that_cannot_be_entered_counts_as_named() {
    let h = home("shut", &[]);
    h.folder("kept/shut");
    let mode = |mode| fs::set_permissions(h.path("kept/shut"), PermissionsExt::from_mode(mode));
    mode(0o000).unwrap();
    let ruled = [".mozilla", ".config/git", "bin/tool"].map(|name| {
        h.link(name, "kept/shut/it");
        let rule = h.rule("kept");
        fs::remove_file(h.path(name)).unwrap();
        rule
    });
    mode(0o755).unwrap();
    assert_eq!(ruled, [2, 2, 4]);
}

#[test]
fn a_followed_folder_that_cannot_be_listed_fails_the_start_unless_none_can_enter() {
    let h = home("unlisted", &[]);
    h.folder(".config/locked");
    h.folder(".config/entered");
    let mode = |path, mode| fs::set_permissions(h.path(path), PermissionsExt::from_mode(mode));
    mode(".config/locked", 0o000).unwrap();
    assert_eq!(h.why("work"), None);
    mode(".config/entered", 0o100).unwrap();
    let e = h.grant("work", "read-write").unwrap_err().to_string();
    mode(".config/locked", 0o755).unwrap();
    mode(".config/entered", 0o755).unwrap();
    let cannot = h.at("SAM cannot read \"{home}/.config/entered\": ");
    assert!(e.starts_with(&cannot), "{e}");
}

#[test]
fn every_grant_is_judged_again_at_each_start() {
    let h = home("again", &[]);
    h.folder("work");
    h.link("link", "work");
    assert_eq!(h.why("link"), None);
    h.link("link", ".ssh");
    assert_eq!(refused(h.grant("link", "read-write")), 2);
    // A link put inside a start place or a settings folder between two
    // starts counts at the next.
    h.link("link", "work");
    h.link("bin/later", "work/later");
    assert!(h.why("link").is_some());
    h.link(".config/later", "work/later");
    assert_eq!(refused(h.grant("link", "read-write")), 2);
}

// A place is judged by its device and inode too, not by its path alone: a
// second name of a dot file, by a hard link, is refused by rule 2, one of a
// start file by rule 4; a granted folder is the very folder judged, and a
// file is refused as one. A grant that holds the place where the box shows
// the app is refused with its own reason.
#[test]
fn a_place_by_another_path_is_judged_as_the_place_it_is() {
    let h = home("alias", &[]);
    h.file(".netrc", "machine example.org password secret\n");
    h.file("tools/tool", "#!/bin/sh\n");
    h.link("bin/tool", "tools/tool");
    fs::hard_link(h.path(".netrc"), h.path("netrc")).unwrap();
    fs::hard_link(h.path("tools/tool"), h.path("tool")).unwrap();
    assert_eq!(refused(h.open("netrc")), 2);
    let e = h.open("tool").unwrap_err();
    let text = e.to_string();
    let by = text.contains("is, by another path, \"") && text.contains("tools/tool\"");
    assert!(matches!(e, Error::Refused { rule: 4, .. }) && by, "{e}");
    h.folder("work");
    let judged = h.grant("work", "read-only").unwrap();
    let fd = judged.shown[0].fd.as_ref().unwrap();
    let at = fs::read_link(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(fd)
    ));
    assert_eq!(at.unwrap(), h.path("work"));
    let e = h.grant("tool", "read-only").unwrap_err().to_string();
    assert!(
        e.ends_with("is not a folder; SAM shows only folders as granted folders"),
        "{e}"
    );
    let opt = "format = 1\nfiles.extra_folders = [{ path = '/opt', access = 'read-only' }]";
    let e = h.judge(opt, &[]).unwrap_err().to_string();
    assert!(
        e.ends_with(
            "holds \"/opt/app\", where the box shows the app itself, so SAM shows nothing of it"
        ),
        "{e}"
    );
}

// A bind mount is judged as the place it shows: ~/.ssh mounted at
// ~/media/ssh is refused there by rule 2, and so is ~/media, which holds
// that mount; ~/.config/git, a folder inside a place of rule 2, mounted at
// ~/media/git is refused by rule 2 too, and /tmp mounted at ~/media/tmp by
// rule 5; the folder above the home mounted at ~/media/top holds the home
// and is refused by rule 1; a folder beside them, ~/Documents, is shown, and
// ~/docs, where the same folder is mounted, takes its stricter access and
// says why; and ~/work, which holds ~/bin mounted at ~/work/b, is shown
// read-only by rule 4, with a reason that names the mount and not ~/work
// itself as ~/bin. The refusal of a link to ~/media names where it leads and
// then the mount. ~/big, where the folder of SAM's apps leads, mounted at
// ~/media/apps is refused by rule 3. Bubblewrap makes the mounts, in a mount
// namespace of the test's own, where this test runs again to judge them.
#[test]
fn a_bind_mount_is_judged_as_the_place_it_shows() {
    if std::env::var_os("SAM_TEST_MOUNTED").is_some() {
        let h = kept("mounted", &[]);
        assert_eq!(refused(h.grant("media/ssh", "read-only")), 2);
        assert_eq!(refused(h.grant("media", "read-only")), 2);
        assert_eq!(refused(h.grant("media/git", "read-only")), 2);
        assert_eq!(refused(h.grant("media/tmp", "read-only")), 5);
        assert_eq!(refused(h.grant("media/top", "read-only")), 1);
        let e = h.grant("way", "read-only").unwrap_err().to_string();
        assert!(e.contains(&h.at("{home}/media\", which holds")), "{e}");
        let why = "SAM shows the extra folder \"{home}/work\" read-only, because it holds the \
                   mount \"{home}/work/b\", which is, by another path, \"{home}/bin\", from which \
                   other programs load files or run commands";
        assert_eq!(h.why("work"), Some(h.at(why)));
        let both = "
            format = 1
            files.user_folders.documents = 'read-only'
            files.extra_folders = [{ path = '{home}/docs', access = 'read-write' }]
        ";
        let docs = &h.judge(both, &[]).unwrap().shown[1];
        let why = "SAM shows the extra folder \"{home}/docs\" read-only, like the user folder \
                   Documents, which is the same place";
        assert_eq!(docs.read_only_because, Some(h.at(why)));
        assert_eq!(docs.access, Access::ReadOnly);
        assert_eq!(refused(h.grant("media/apps", "read-only")), 3);
        return;
    }
    let h = home("mounted", &[]);
    let folders = [".ssh", ".config/git", "media/ssh", "media/git", "media/tmp"];
    for f in folders
        .iter()
        .chain(&["media/top", "Documents", "docs", "bin", "work/b"])
        .chain(&["media/apps", "big"])
    {
        h.folder(f);
    }
    h.link("way", "media");
    h.link(".local/share/sam-jail/apps", "big");
    let bwrap = Bubblewrap::find().unwrap();
    let mut c = Command::new(bwrap.path());
    c.args(["--dev-bind", "/", "/"]);
    for (from, at) in [
        (".ssh", "media/ssh"),
        (".config/git", "media/git"),
        ("Documents", "docs"),
        ("bin", "work/b"),
        ("big", "media/apps"),
    ] {
        c.arg("--bind").args([h.path(from), h.path(at)]);
    }
    c.args(["--bind", "/tmp"]).arg(h.path("media/tmp"));
    c.arg("--bind").args([h.root.clone(), h.path("media/top")]);
    c.arg("--").arg(std::env::current_exe().unwrap());
    c.args(["--exact", "a_bind_mount_is_judged_as_the_place_it_shows"]);
    let ran = c.env("SAM_TEST_MOUNTED", "1").output().unwrap();
    let out = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success() && out.contains("test result: ok. 1 passed"),
        "{out}"
    );
}

#[test]
fn a_real_path_follows_each_link_before_going_up_and_stops_at_a_loop() {
    let h = home("real", &[("XDG_RUNTIME_DIR", "run")]);
    let e = h.host().unwrap_err().to_string();
    assert_eq!(e, "XDG_RUNTIME_DIR is not set to an absolute path");
    h.link("l", "a/b");
    h.link("loop", "loop");
    assert_eq!(real_path(&h.path("l/../c")).unwrap(), h.path("a/c"));
    let e = real_path(&h.path("loop")).unwrap_err().to_string();
    assert!(e.ends_with("more than 40 links on the way"), "{e}");
}

// The fonts and theme files every box shows read-only, from SAM's own list:
// in the data folder (moved here) and at the top of the home, each folder
// with no link anywhere on its way that holds no place of rule 2, at its
// place in the box's home. A link (~/.themes), a folder that holds a key
// folder or the real place of a link in the settings folder, a file, and
// a data folder reached through a link are not shown; nor is anything of
// a data folder named with ".." (around a key folder in its fonts), or
// that lies in a dot entry (~/.local too, but on the way to
// ~/.local/share), in a key folder (also one GNUPGHOME names as the data
// folder itself), in SAM's folders or the earlier SAM's unpack folder, or in
// the runtime folder (rule 5); nor ~/.fonts where it holds the unpack folder;
// nor any look where the earlier SAM's settings file is damaged.
#[test]
fn only_fonts_and_themes_without_links_that_hold_no_keys_are_shown() {
    let moved = [
        ("XDG_DATA_HOME", "{home}/data"),
        ("GNUPGHOME", "{home}/data/themes/gpg"),
    ];
    let mut h = home("looks", &moved);
    for f in [
        ".fonts",
        "Secret/themes",
        ".icons/dots/git",
        "data/fonts",
        "data/themes/gpg",
    ] {
        h.folder(f);
    }
    h.link(".themes", "Secret/themes");
    h.link(".config/git", ".icons/dots/git");
    h.file("data/icons", "");
    let looks = |h: &Home| h.host().unwrap().looks().unwrap().into_iter().map(|l| l.1);
    let fonts = [h.path(".local/share/fonts"), h.path(".fonts")];
    assert_eq!(looks(&h).collect::<Vec<_>>(), fonts);
    h.link("linked", "data");
    h.vars.push(("XDG_DATA_HOME", "{home}/linked"));
    assert_eq!(looks(&h).collect::<Vec<_>>(), fonts[1..]);
    h.file(
        ".config/sam/config.toml",
        "[extraction]\nlocation = '~/Unpacked'",
    );
    let before = h.vars.len();
    for (data, key) in [
        ("{home}/x/../data", "{home}/data/fonts/gpg"),
        ("{home}/.gnupg/share", "{home}/k"),
        ("{home}/.local/other", "{home}/k"),
        ("{home}/k/share", "{home}/k"),
        ("{home}/k/share", "{home}/k/share"),
        ("{home}/.local/share/sam-jail/share", "{home}/k"),
        ("{home}/Unpacked/share", "{home}/k"),
        ("{run}/share", "{home}/k"),
    ] {
        h.vars.truncate(before);
        h.vars.extend([("XDG_DATA_HOME", data), ("GNUPGHOME", key)]);
        h.folder(&format!("{data}/fonts"));
        assert_eq!(looks(&h).collect::<Vec<_>>(), fonts[1..], "{data}");
    }
    h.vars.truncate(before);
    h.file(
        ".config/sam/config.toml",
        "[extraction]\nlocation = '~/.fonts/apps'",
    );
    assert_eq!(looks(&h).count(), 0);
    h.file(".config/sam/config.toml", "[extraction");
    assert_eq!(looks(&h).count(), 0);
}

// A home that lies in a place of rule 5, as a guest session's home in /tmp
// does, keeps its own places of rule 2: a file handed in at the real place
// of a linked dot file is refused.
#[test]
fn a_home_in_tmp_keeps_the_real_places_of_its_dot_links() {
    let root = PathBuf::from(format!("/tmp/sam-places-{}", std::process::id()));
    let (home, run) = (root.join("home"), root.join("run"));
    fs::create_dir_all(home.join("dotfiles")).unwrap();
    fs::create_dir_all(&run).unwrap();
    fs::write(home.join("dotfiles/bashrc"), "# mine\n").unwrap();
    symlink(home.join("dotfiles/bashrc"), home.join(".bashrc")).unwrap();
    let var = |n: &str| match n {
        "HOME" => Some(home.clone().into()),
        "XDG_RUNTIME_DIR" => Some(run.clone().into()),
        _ => None,
    };
    let opened = Permissions::parse("format = 1\nfiles = { opened_files = true }\n").unwrap();
    let judged = judge(
        &Host::new(var).unwrap(),
        &opened,
        &[home.join("dotfiles/bashrc")],
    );
    fs::remove_dir_all(&root).unwrap();
    let e = judged.unwrap_err();
    assert!(matches!(e, Error::Refused { rule: 2, .. }), "{e}");
}

// Where a place lies on its file system, by the mount table, which the
// alias check compares where devices and inodes say nothing: on NFS, whose
// table names the top of each mount "/", so that a place and the home on
// one server would seem one folder, it says nothing; on a local file
// system, the device and the folder.
#[test]
fn a_place_on_nfs_is_never_compared_by_its_path() {
    let nfs = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:44 / /home/u rw - nfs4 srv:/h rw\n";
    let local = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 /h /home/u rw - ext4 /dev/sdb1 rw\n";
    let data = Path::new("/home/u/Data");
    assert_eq!(on_disk(&mount_points(nfs), data), None);
    let found = on_disk(&mount_points(local), data);
    assert_eq!(found, Some(("8:2".to_owned(), PathBuf::from("/h/Data"))));
}
