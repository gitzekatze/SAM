// The place rules: what of the computer an app may be shown.
//
// An app sees its own private home, which SAM makes for it, and only the
// places its permissions grant: user folders (Documents and the others,
// where user-dirs.dirs puts them), extra folders, and the files handed to
// it to open. SAM judges each of them by its real path, after every link
// on the way, and never shows:
//
// 1. the home itself, or any folder above it;
// 2. anything under an entry at the top of the home whose name starts
//    with a dot (~/.ssh, ~/.config, ~/.bashrc and the others), where most
//    keys, password stores, settings and start files are, or under ~/snap,
//    where Snap keeps its apps' data, as Flatpak does in ~/.var/app
//    (secret()), nor anything that is, holds or lies in the real place of
//    such an entry that is a
//    link (~/.ssh leading to ~/Sync/ssh), or of the folders GNUPGHOME and
//    PASSWORD_STORE_DIR name: these may hold keys, so read-only is not
//    enough. The same holds for the settings and data folders, which hold
//    Git's and other tools' credentials and the keyrings wherever they are:
//    the real places of ~/.config, ~/.local/share and the folders
//    XDG_CONFIG_HOME and XDG_DATA_HOME name (moved to ~/cfg, or ~/.config
//    leading to ~/Sync/config), and of every link inside a settings folder
//    or the data folder's credential folders (DATA_KEYS), as with dotfiles
//    kept elsewhere and linked in: with ~/.config/git leading to
//    ~/dotfiles/git, where Git keeps its credentials, ~/dotfiles is
//    refused. The same holds for the links inside ~/.ssh and ~/.gnupg, and
//    for the logins deeper in a dot entry (HOME_KEYS): with
//    ~/.ssh/id_ed25519 leading to ~/Sync/keys/id_ed25519, ~/Sync is refused,
//    and with ~/.var/app leading to ~/Big/var-app, ~/Big is. The links inside
//    any other dot entry do not count, but for those that rule 4 follows,
//    which lead to start places. A start whose
//    XDG_CONFIG_HOME, XDG_DATA_HOME, GNUPGHOME or PASSWORD_STORE_DIR is or
//    leads to the home or a folder above it is refused, as the keys in that
//    folder would lie in every grant; such a variable must name a folder
//    of its own. A variable whose path ends in a loop of links counts as
//    the place it names, and the links on the way to the loop as links on
//    the way to it. The one
//    exception, from SAM's own list and never from a grant: the person's
//    fonts and theme files, shown read-only (Host::looks). They are six
//    folders: ~/.fonts, ~/.themes, ~/.icons, and fonts, themes and icons in
//    the data folder. A link from one of them to exactly another, as from
//    ~/.fonts to ~/.local/share/fonts, hides neither;
// 3. SAM's own folders, which hold every app's record and private home,
//    wherever they lead, also where the person keeps only the folder of the
//    apps, or that of one app, elsewhere through a link, such as on a drive
//    that is not there now;
// 4. a start place, or a folder that is, holds or lies in the real place
//    of one, unless it is shown read-only. Start places are where programs
//    outside any box read commands from when they start: ~/bin and
//    ~/.local/bin, the settings and data folders, wherever they lead, also
//    where rule 2 leaves them out (to the home, or into a place of rule
//    5), the data folder's start folders (DATA_START_FOLDERS), which hold
//    systemd's user units, menu entries and the scripts of file managers, its
//    fonts, theme files and Flatpak's folder (DATA_LOOKS), which programs
//    outside load, ~/.local/state, and the folders XDG_STATE_HOME
//    and XDG_CACHE_HOME name. The real place of a link inside ~/bin,
//    ~/.local/bin or a start folder of the data folder is a start place
//    too: with ~/bin/tool leading to ~/tools/tool, ~/tools granted
//    read-write is shown read-only. A folder grant that breaks this rule
//    is shown read-only as a whole, and the judgement says why; an opened
//    file that is or lies in a start place is refused;
// 5. for folders: /, /boot, /dev, /etc, /proc, /run (except the person's
//    drives in /run/media/USER), /sys, /tmp, /usr, /var/tmp and the
//    runtime folder, where programs outside the box listen or the system
//    keeps itself;
// 6. for opened files: anything but a regular file, and anything under
//    /dev, /proc, /run (except /run/media/USER) or /sys;
// 7. for opened files: one behind a link that the app could have made, as the
//    link lies in a folder that this start shows writable or in the app's
//    private home: with ~/Downloads writable, ~/Downloads/report.pdf leading
//    to ~/Taxes/2026.pdf. One link of several on the way is enough. The person
//    may mean another file, so they open this one by its real path. A file in
//    a granted folder is not refused, as the app sees it anyway.
//
// Every link on the way to a start place or to a place of rule 2 counts
// as a start place, and every link on the way to one of SAM's own folders
// as one of SAM's folders, but for the home and the folders above it,
// where every place lies: an app that could change such a link could move
// the place. A link on the way to a place of rule 5 or 6 counts as that
// place too, which only refuses more. A place of rule 2 or 4, and the folder
// of each app, counts also where SAM cannot look at it now, as behind a
// folder that it cannot enter: at the path that its name and the links up to
// there give, as a place that does not exist does, since an app that may
// change the folder above could open that folder again. Where SAM cannot look
// at its other own folders, no app starts. What breaks another rule than 4 is
// refused with an error that names the rule. The rules are checked
// in the order 1, 2, 3, then 5 or 6, then 4 and 7, so a place that breaks
// several is refused by the first. After rule 3, and before the others, a
// place that is, holds or lies in the place where the box shows the app
// (run::APP) is refused with a reason of its own.
//
// A place may also be such a place by another path than its real path
// says: through a bind mount, of the place, of a folder inside it or of a
// folder that holds it, or as a file that is itself one of the places
// named, by a hard link. So each granted folder and opened file is opened
// at its real path with no link on the way (openat2), and rules 1 to 5 are
// judged again by the device and inode of the place and of each folder
// above it, through its handle, and by where both lie on their file system
// (aliased). A hard link of a file inside such a folder is not found, as no
// file names its other paths, nor is what is mounted inside one.
//
// Two granted folders can be one place too: user-dirs.dirs may name ~/Media
// for Music and for Pictures, an extra folder may be a link to another, and a
// bind mount may show one of them elsewhere. Read-only means read-only: where
// one of them is granted read-only, SAM shows all of them so, in whatever
// order they are granted, and the judgement says why. Of a folder inside
// another, each keeps its own access; one that holds another by a bind mount
// alone is not compared with it. An opened file that lies in a granted folder
// is shown by that folder alone, with its access.
//
// Every grant is judged again at each start, because a link may lead
// elsewhere by then; where the new place breaks no rule, the start still
// stops until the person confirms it (run.rs). Each start reads the top of
// the home once, for rule 2, follows the links inside the settings folders,
// the credential folders, ~/.ssh and ~/.gnupg, and finds the start
// places once, only when rule 4 can change something: when a folder is
// granted read-write or a file is handed in. Links are followed inside
// those folders, ~/bin, ~/.local/bin and the data folder's start folders,
// and inside every place they lead to. Two kinds of link found there, or at
// the top of the home for rule 2, are left out:
//
// - a link that leads to the home or a folder above it, such as Wine's
//   drive Z: leading to /: taken in, it would refuse, or show read-only,
//   every grant;
// - a link that leads into a place of rule 5, such as /usr, which no
//   grant can show. An app that may see all of /usr (Host::usr) sees what such
//   a link leads to there: taken in, the links that systemd makes in the
//   settings folder, to its units in /usr, would refuse every such app.
//
// The start places named above count wherever they lead, also to the home
// or a place of rule 5: that only shows more read-only, which is safe.

use crate::boxes::{self, Mount};
use crate::permissions::{Access, Permissions};
use crate::record::{APPS, DATA, STARTS, STATE};
use crate::{quoted, Error};
use rustix::fs::{fstat, openat2, readlinkat, Mode, OFlags, ResolveFlags, CWD};
use rustix::process::getuid;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

// What a start place is, in a sentence for the person.
const START_PLACE: &str = "from which other programs load files or run commands";

// The folders of the person's own programs, start places whose links are
// followed. The start files at the top of the home need no list: their
// names start with a dot, so rule 2 covers them, links or not.
const PROGRAMS: [&str; 2] = ["bin", ".local/bin"];

// The data folder's start folders, whose links are followed: menu
// entries, systemd's user units, what systemd-tmpfiles makes and removes at
// each login, D-Bus services, the extensions of the desktops GNOME, KDE Plasma,
// Cinnamon and Budgie, elementary's contracts (commands for its menus), Xfce's
// helpers (the commands of the preferred browser and others), the programs that
// draw a file's preview, the service menus, scripts, actions and Python
// extensions of the file managers Dolphin, GNOME Files (Nautilus), Nemo, Caja,
// Thunar and PCManFM, and what the shells Bash, fish and Nushell load. The rest
// of the data folder is mostly data, such as icons and games, whose links often
// lead into the user folders.
const DATA_START_FOLDERS: [&str; 25] = [
    "applications",
    "systemd/user",
    "user-tmpfiles.d",
    "dbus-1/services",
    "gnome-shell/extensions",
    "plasma",
    "kwin",
    "kservices5",
    "cinnamon",
    "budgie-desktop",
    "contractor",
    "xfce4/helpers",
    "thumbnailers",
    "bash-completion",
    "fish",
    "nushell/vendor/autoload",
    "kio/servicemenus",
    "nautilus/scripts",
    "nemo/scripts",
    "nemo/actions",
    "file-manager/actions",
    "nautilus-python/extensions",
    "nemo-python/extensions",
    "caja-python/extensions",
    "thunarx-python/extensions",
];

// The data folder's fonts and theme files, start places too, as every
// program outside loads them, and Flatpak's folder, which holds the programs,
// menu entries and overrides of its apps. The links inside them are not
// followed: those of the fonts and theme files lead to data, not to
// commands, and often into the user folders, which would then be read-only
// for every app; those in Flatpak's folder are its own, thousands of them,
// and many lead somewhere only in its apps' boxes.
const DATA_LOOKS: [&str; 5] = ["fonts", "themes", "icons", "color-schemes", "flatpak"];

// The data folder's credential folders, whose links are followed for rule
// 2: the desktop's keyrings, KDE's wallet, KeePassXC's and GNOME Web's.
const DATA_KEYS: [&str; 4] = ["keyrings", "kwalletd", "keepassxc", "epiphany"];

// The places in the home's dot entries that rule 2 finds behind links. At the
// top of the home, ~/.ssh and ~/.gnupg, whose links are followed: a key, or
// ssh's settings, which can name a program to run, is often linked in by
// itself. Deeper, where they are a link or lie behind one, the data of
// Flatpak's apps, such as a browser's logins, and the logins of Cargo,
// RubyGems and Terraform. The links inside Flatpak's data are not followed:
// deep in an app's data, some lead into the user folders, such as Wine's to
// ~/Documents. So the data of one Flatpak app kept elsewhere behind a link of
// its own is not found, nor is what a link inside any other dot entry leads
// to, but for the settings folders, DATA_KEYS and the start places whose
// links rule 4 follows.
const HOME_KEYS: [&str; 7] = [
    ".ssh",
    ".gnupg",
    ".var/app",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".terraform.d/credentials.tfrc.json",
];

// The variables that move the folders of keys and passwords (rule 2).
const KEYS: [&str; 2] = ["GNUPGHOME", "PASSWORD_STORE_DIR"];

// The variables that move the settings and data folders, which hold Git's
// and other tools' credentials and the keyrings (rule 2 where moved).
const MOVED: [&str; 2] = ["XDG_CONFIG_HOME", "XDG_DATA_HOME"];

// The places of rule 5, the runtime folder aside, and of rule 6.
const SYSTEM: [&str; 9] = [
    "/boot", "/dev", "/etc", "/proc", "/run", "/sys", "/tmp", "/usr", "/var/tmp",
];
const DEVICES: [&str; 4] = ["/dev", "/proc", "/run", "/sys"];

// resolve's error after 40 links on the way: a loop, or as good as one.
const LOOP: &str = "more than 40 links on the way";

// What the place rules need to know about this computer and the person's
// session, each place at its real path but the start places, which judge
// finds. Found once per start.
#[derive(Debug, Clone)]
pub struct Host {
    home: PathBuf,
    runtime: PathBuf,
    // /run/media/USER, the person's own drives; None without a usable USER.
    drives: Option<PathBuf>,
    // The settings folder in use, XDG_CONFIG_HOME or ~/.config.
    pub(crate) config: PathBuf,
    // The settings folders, the data folders' credential folders and the
    // places of HOME_KEYS, whose real places are places of rule 2, each with
    // whether the links inside it lead to such places too.
    settings: Vec<(PathBuf, bool)>,
    // The entries at the top of the home that rule 2 names (secret), but
    // links (whose real places are in keys, but where one look leads to
    // another), for the aliases of rule 2; the places of rule 2 beyond the
    // dot entries, of rule 3 and of rule 5.
    tops: Vec<Place>,
    keys: Vec<Place>,
    own: Vec<Place>,
    system: Vec<Place>,
    devices: Vec<Place>,
    // The start places as named, each with whether its links are followed,
    // and the links on the way to the places of rule 2, or as judge takes the
    // host, every start place at its real path (followed()).
    start: Vec<(PathBuf, bool)>,
    ways: Vec<Place>,
    // The fonts and theme files as named, each with where a box shows it,
    // and which of the places of rule 2 (by their number in keys) are the
    // data folders, as XDG_DATA_HOME or its default names them: the one
    // place of rule 2 a look may lie in is its own data folder.
    looks: Vec<(PathBuf, PathBuf)>,
    data_keys: Vec<usize>,
    // This computer's mounts, as SAM's mount table shows them; the box
    // check takes the same (Base::expected).
    pub(crate) table: Vec<Mount>,
    // The data folder (data()), as named.
    pub(crate) data: PathBuf,
}

// A granted folder or a file handed in, as the app is shown it.
#[derive(Debug)]
pub struct Shown {
    // What it is, in words: a user folder by its name, an extra folder and
    // a file by its path as granted, escaped.
    pub named: String,
    // Its real path, where the box shows it.
    pub real: PathBuf,
    // As granted, or a folder read-only when rule 4 asks for it, or another
    // granted folder at the same place is read-only.
    pub access: Access,
    // Why a folder granted read-write is shown read-only: a sentence for the
    // person, by rule 4 or by the other folder at its place. Of a file that
    // the app could change elsewhere, by the granted folder it lies in, and
    // what helps.
    pub read_only_because: Option<String>,
    // Its handle, opened at `real` with no link on the way, which the box
    // binds; none for a granted folder that does not exist, and for a file
    // that a granted folder shows already, at that folder's access.
    pub fd: Option<OwnedFd>,
}

// The judgement of one start's places.
#[derive(Debug, Default)]
pub struct Judged {
    // The granted folders: the user folders in the order Desktop,
    // Documents, Downloads, Music, Pictures, Videos, then the extra folders
    // in the order granted.
    pub shown: Vec<Shown>,
    // Each file handed in, in the order handed in. The box binds one of its
    // own only where it has a handle.
    pub opened: Vec<Shown>,
}

impl Judged {
    // Where each granted folder leads, in that order, for the record
    // (Record::granted), also one that does not exist. The record holds text
    // alone, so a path that is no UTF-8 is kept in its Debug form: that
    // writes each such byte as \xNN and begins with a quote, where every
    // other path begins with /, so no two places are ever kept alike.
    pub fn granted(&self) -> Vec<String> {
        let kept = |s: &Shown| match s.real.to_str() {
            Some(text) => text.to_owned(),
            None => format!("{:?}", s.real),
        };
        self.shown.iter().map(kept).collect()
    }

    // The text of the user-dirs.dirs of the app's own: the user folders of
    // `permissions`, which this judges, that this start shows, each where the
    // box shows it. A path is left out that programs would read differently: one
    // that is no UTF-8 or holds a sign that the shell, by which xdg-user-dir
    // reads the file, or one of the others takes for more than itself, and one
    // too long for Chromium, which reads 511 bytes of a line.
    pub(crate) fn user_dirs(&self, permissions: &Permissions) -> String {
        let mut text = String::from(
            "# SAM writes this file at each start of the app: the folders that it may use.\n",
        );
        for (folder, s) in permissions.files.user_folders.keys().zip(&self.shown) {
            let alike = |r: &&str| r.len() < 480 && !r.contains(|c| "\"\\$`\n\r".contains(c));
            if let (Some(real), Some(_)) = (s.real.to_str().filter(alike), &s.fd) {
                text += &format!("XDG_{}_DIR=\"{real}\"\n", xdg(&format!("{folder:?}")));
            }
        }
        text
    }

    // Of the granted folders, the innermost that holds `at`, whose access the
    // box gives it. Of folders at one place it is the one granted read-only,
    // as that one decides.
    fn innermost(&self, at: &Path) -> Option<&Shown> {
        let around = self.shown.iter().filter(|s| at.starts_with(&s.real));
        around.max_by_key(|s| (&s.real, s.read_only_because.is_none()))
    }
}

// A place at its real path, and the words that name it in a reason.
#[derive(Debug, Clone)]
struct Place {
    real: PathBuf,
    named: String,
}

impl Host {
    // Reads the session's facts through `var`, which looks up an
    // environment variable (session_var at a start; a test passes its
    // own), and the top of the home. HOME and XDG_RUNTIME_DIR must be
    // absolute; USER and the other variables are used where set, the
    // folders they name only when absolute, as the XDG rules say.
    pub fn new(var: impl Fn(&str) -> Option<OsString>) -> Result<Host, Error> {
        let absolute = |name: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
        let (home, runtime) = (needed(&var, "HOME")?, needed(&var, "XDG_RUNTIME_DIR")?);
        let config = absolute("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let configs = [config.clone(), home.join(".config")];
        let datas = [data(&var, &home), home.join(".local/share")];
        let defaults = [configs[1].clone(), datas[1].clone()];
        let looks = ["fonts", "themes", "icons"].iter().flat_map(|n| {
            let dot = home.join(format!(".{n}"));
            [(datas[0].join(n), datas[1].join(n)), (dot.clone(), dot)]
        });
        let looks = looks.collect();
        let mut start: Vec<_> = PROGRAMS.iter().map(|f| (home.join(f), true)).collect();
        // The settings and data folders stay start places too, wherever they
        // lead, also where rule 2 leaves them out; settings_links follows
        // their links.
        start.extend(configs.iter().chain(&datas).map(|f| (f.clone(), false)));
        let deep = |f: &&str| (home.join(f), !f.contains('/'));
        let mut settings: Vec<_> = HOME_KEYS.iter().map(deep).collect();
        settings.extend(configs.iter().map(|f| (f.clone(), true)));
        for d in &datas {
            start.extend(DATA_START_FOLDERS.iter().map(|f| (d.join(f), true)));
            start.extend(DATA_LOOKS.iter().map(|f| (d.join(f), false)));
            settings.extend(DATA_KEYS.iter().map(|f| (d.join(f), true)));
        }
        let moved = ["XDG_STATE_HOME", "XDG_CACHE_HOME"].map(absolute);
        let moved = moved.into_iter().flatten();
        let states = moved.chain([home.join(".local/state")]);
        start.extend(states.map(|p| (p, false)));
        // The folder of the apps, and each app's, may be a link of its own. A
        // start refuses one in the place of an app's home, of its files or of
        // the folder of its starts (run::handle, links::socket), and writes no
        // log through one (log::folder), so SAM keeps nothing behind those.
        let own = [DATA, APPS, STATE].map(|f| home.join(f));
        let ours = "a folder of SAM's own";
        let mut own = all(&home, own.into_iter().chain([runtime.join(STARTS)]), ours)?;
        // One app's folder must not stop the others where its drive is not
        // there or fails: its place counts as far as SAM can follow the way,
        // and as named from there on, as the drive may come back while an app
        // runs. A loop has no place, only the links on the way to it.
        for (app, _) in entries(&home.join(APPS))? {
            let place = found(&home, &app, ours, true, &mut own);
            own.extend(place);
        }
        // A user name that is one name of a path: not empty, no "/", not
        // "." or "..".
        let user = var("USER").filter(|u| Path::new(u).file_name() == Some(u.as_os_str()));
        let drives = user.map(|u| real_path(&Path::new("/run/media").join(u)));
        let system = SYSTEM.iter().map(PathBuf::from).chain([runtime.clone()]);
        let rule_5 = "where programs outside the box listen or the system keeps itself";
        let rule_6 = "where the system keeps its devices and state";
        let devices = DEVICES.map(PathBuf::from);
        let mut host = Host {
            drives: drives.transpose()?,
            config,
            settings,
            tops: Vec::new(),
            keys: Vec::new(),
            own,
            system: all(&home, system, rule_5)?,
            devices: all(&home, devices, rule_6)?,
            start,
            ways: Vec::new(),
            looks,
            data_keys: Vec::new(),
            table: boxes::mount_table()?,
            data: datas[0].clone(),
            home,
            runtime,
        };
        // The places of rule 2 beyond these entries, each with the variable
        // that names it, if any: the folders the variables name, those of
        // the entries that are links, and ~/.config and ~/.local/share,
        // which may be links too.
        let set = KEYS.iter().chain(&MOVED);
        let mut keys: Vec<_> = set.filter_map(|&v| Some((absolute(v)?, Some(v)))).collect();
        for (path, kind) in entries(&host.home)? {
            let Some(why) = secret(path.file_name().unwrap_or_default()) else {
                continue;
            };
            if kind.is_symlink() {
                keys.push((path, None));
            } else {
                let named = format!("{}, {why}", quoted(&path));
                host.tops.push(Place { real: path, named });
            }
        }
        keys.extend(defaults.map(|d| (d, None)));
        for (name, by) in keys {
            let data = by == Some("XDG_DATA_HOME") || by.is_none() && name == datas[1];
            let kind = match by {
                Some(v) => format!("the folder {v} names, which may hold keys"),
                None => "which may hold keys".to_owned(),
            };
            // A place that ends in a loop of links counts as named, and the
            // links followed on the way to the loop count as ways to it.
            let named = || Place {
                real: name.clone(),
                named: format!("{}, {kind}", quoted(&name)),
            };
            let mut ways = Vec::new();
            let real = reach(&host.home, &name, &kind, &mut ways)?.unwrap_or_else(named);
            if let Some(v) = by.filter(|_| host.home.starts_with(&real.real)) {
                let how = if real.real == name { "is" } else { "leads to" };
                let why = format!(
                    "{v} names {}, which {how} the home or a folder above it; SAM starts no app \
                     while it does, as that folder may hold keys: point it at a folder of its \
                     own or unset it",
                    quoted(&name)
                );
                return Err(Error::Failed(why));
            }
            host.ways.extend(ways);
            // A look that is a link to exactly another look, such as ~/.fonts
            // to ~/.local/share/fonts, does not make that one a place of keys.
            // One that ends in a loop is left out too: it shows nothing, and
            // its name with a dot refuses it.
            let look = |p: &Path| host.looks.iter().any(|(named, _)| named == p);
            let other = by.is_none() && look(&name) && look(&real.real);
            // What a variable names counts in a place of rule 5 too, as an app may
            // be shown all of /usr.
            if by.is_some() || !other && host.keep(&real.real) {
                if data {
                    host.data_keys.push(host.keys.len());
                }
                host.keys.push(real);
            }
        }
        Ok(host)
    }

    // The home, at its real path: where the box shows the app's own home.
    pub fn home(&self) -> &Path {
        &self.home
    }

    // The runtime folder, at its real path.
    pub fn runtime(&self) -> &Path {
        &self.runtime
    }

    // The person's fonts and theme files, which every app's box shows
    // read-only so that apps look as they do outside: rule 2's one
    // exception, from SAM's own list and never from a grant. They are the
    // folders fonts, themes and icons in the data folder, shown at
    // ~/.local/share in the box, and ~/.fonts, ~/.themes and ~/.icons, each
    // only where it is a folder named by its real path, with no link
    // anywhere on its way and no "..", opened so that none can be swapped
    // in, and where it neither holds nor lies in a place of rule 2, 3 or 5,
    // its own data folder aside: with ~/.config/git leading to
    // ~/.icons/dots/git, ~/.icons is not shown, nor is anything of a data
    // folder in GNUPGHOME, in SAM's folders or in /tmp. One that leads to
    // exactly another of the six, as ~/.fonts to ~/.local/share/fonts, is
    // judged and opened as that other one, and shown at its own place too, so
    // both are shown or neither. Such a link does not make the other a place
    // of rule 2, but whatever else leads there still does: another dot entry,
    // a variable, or a link in a settings folder. In the home, a look
    // lies in no entry that rule 2 names (secret) but its own, and
    // ~/.local only on the way to the usual data folder, ~/.local/share
    // (XDG_DATA_HOME=~/.gnupg/share or ~/.local/other shows nothing); nor
    // where it is such a place by another path (plain). Each comes as its
    // handle, with where the box shows it.
    pub fn looks(&self) -> Result<Vec<(OwnedFd, PathBuf)>, Error> {
        let mut host = self.clone();
        host.settings_links()?;
        let mut shown = Vec::new();
        for (name, at) in &host.looks {
            // The look at the real path of this one: itself, or the one it is
            // a link to, which alone is judged and opened from here on. One
            // that cannot be followed is none.
            let real = real_path(name).unwrap_or_default();
            let Some((named, _)) = host.looks.iter().find(|l| l.0 == real) else {
                continue;
            };
            let near = |p: &Place| related(named, &p.real).is_some();
            let key = |(i, p): (usize, &Place)| {
                p.real.starts_with(named) || near(p) && !host.data_keys.contains(&i)
            };
            let guarded = host.keys.iter().enumerate().any(key)
                || host.own.iter().chain(&host.system).any(near);
            let top = named
                .strip_prefix(&host.home)
                .ok()
                .and_then(|r| r.iter().next());
            let usual = named.parent() == Some(host.home.join(".local/share").as_path());
            let dotted =
                !usual && top.is_some_and(|t| secret(t).is_some() && host.home.join(t) != *named);
            let fd = open_plain(named).ok().filter(|_| !guarded && !dotted);
            if let Some(fd) = fd.filter(|fd| host.plain(fd, named, false)) {
                shown.push((fd, at.clone()));
            }
        }
        Ok(shown)
    }

    // The places of looks() that it leaves out as they are a link or lie
    // behind one, so that the app may look different: only those that lead to
    // a folder and are not in `shown`, what looks() gave the box.
    pub fn linked_looks(&self, shown: &[(OwnedFd, PathBuf, bool)]) -> Vec<&Path> {
        let linked = |(named, at): &&(PathBuf, PathBuf)| {
            let seen = shown.iter().any(|s| s.1 == *at);
            !seen && real_path(named).is_ok_and(|real| real != *named && real.is_dir())
        };
        let linked = self.looks.iter().filter(linked);
        linked.map(|l| l.0.as_path()).collect()
    }

    // Whether the place of the handle `fd`, which SAM shows of its own list
    // at `real` (a look, /usr/local/lib), and each mount below it, is, holds
    // and lies in none of the places of rules 1 to 3 and 5 by another path
    // (aliased), nor, with `apart`, lies in the home by one.
    pub fn plain(&self, fd: &OwnedFd, real: &Path, apart: bool) -> bool {
        let home = apart.then(|| Place {
            real: self.home.clone(),
            named: String::new(),
        });
        matches!(self.aliases("", fd, real, home.as_slice()), Ok(None))
    }

    // What an app that may see all of /usr is shown: that folder and, where it is
    // there, Fedora Atomic's /var/usrlocal, to which /usr/local leads. SAM judges
    // both as granted folders, each with the mounts below it, but does without
    // rule 5's place /usr, which no other grant may show, and rule 4, as they are
    // read-only. So no app starts with a /usr that shows the home, a place of
    // keys, a folder of SAM's, or sockets, as in the runtime folder.
    pub(crate) fn usr(&self) -> Result<Vec<Shown>, Error> {
        let mut host = self.followed(false)?;
        host.system.retain(|place| place.real != Path::new("/usr"));
        let folder = |at: &str| host.folder(&[], "", "all of /usr", at.as_ref(), Access::ReadOnly);
        ["/usr", "/var/usrlocal"].into_iter().map(folder).collect()
    }

    // aliased for `what` at `real`, of the handle `fd`, and for each mount
    // below it, which a box that binds it shows too: the first reason of
    // rule 4, which names the mount where it is one of those.
    fn aliases(
        &self,
        what: &str,
        fd: &OwnedFd,
        real: &Path,
        start: &[Place],
    ) -> Result<Option<String>, Error> {
        let below = self.table.iter().map(|m| &m.at);
        let below = below
            .filter(|m| m.starts_with(real) && *m != real)
            .map(|m| {
                let holds = format!("holds the mount {},", quoted(m));
                let ids = open_file(m).and_then(|fd| chain(&fd, m));
                let what = format!("{}, which {holds}", what.trim_end_matches(','));
                (what, holds + " which ", ids, m.clone())
            });
        let itself = (what.to_owned(), String::new(), ids(fd), real.to_owned());
        let mut alias = None;
        for (what, holds, ids, at) in [itself].into_iter().chain(below) {
            let ids = ids.map_err(|e| failed(&at, e))?;
            let how = self.aliased(&what, &at, &ids, start)?;
            alias = alias.or(how.map(|how| holds + &how));
        }
        Ok(alias)
    }

    // How the place at the real path `real`, whose device and inode and those
    // of each folder above it are `ids`, is ("is"), holds or lies in the place
    // at the real path `place`, where their paths say otherwise (related): by
    // the device and inode of `place` and of each folder above it, else by
    // where both lie on the same file system (on_disk), which also
    // finds a bind mount of a folder inside a place or holding it. A place
    // that is a link (one on the way to a start place) is the link itself.
    fn same(&self, ids: &[(u64, u64)], real: &Path, place: &Path) -> Option<&'static str> {
        let id = |p: &Path| fs::symlink_metadata(p).ok().map(|m| (m.dev(), m.ino()));
        let own = id(place)?;
        let mut above = place.ancestors().skip(1).filter_map(id);
        let how = if ids.first() == Some(&own) {
            Some("is")
        } else if above.any(|a| ids.first() == Some(&a)) {
            Some("holds")
        } else if ids.contains(&own) {
            Some("lies in")
        } else {
            let disk = |p| on_disk(&self.table, p);
            match (disk(real), disk(place)) {
                (Some(r), Some(p)) if r.0 == p.0 => related(&r.1, &p.1),
                _ => None,
            }
        };
        how.filter(|&how| related(real, place) != Some(how))
    }

    // Rules 1 to 3 and 5, and with the start places `start` rule 4, for
    // `what` at `real`, where it is, holds or lies in such a place by another
    // path than the paths say (same): `ids` are the device and inode of the
    // place and of each folder above it, through its handle (ids). It
    // refuses by rules 1 to 3 and 5, and gives how it is related to the
    // first start place it is so related to.
    fn aliased(
        &self,
        what: &str,
        real: &Path,
        ids: &[(u64, u64)],
        start: &[Place],
    ) -> Result<Option<String>, Error> {
        let home = [Place {
            real: self.home.clone(),
            named: format!("the home, {}", quoted(&self.home)),
        }];
        let rules: [(u8, &[Place]); 6] = [
            (1, &home),
            (2, &self.tops),
            (2, &self.keys),
            (3, &self.own),
            (5, &self.system),
            (4, start),
        ];
        for (rule, places) in rules {
            for p in places {
                let how = self.same(ids, real, &p.real);
                let Some(how) = how.filter(|h| rule > 1 || *h != "lies in") else {
                    continue;
                };
                let how = format!("{how}, by another path,");
                if rule == 4 {
                    return Ok(Some(format!("{how} {}", p.named)));
                }
                return never(rule, what, &how, p);
            }
        }
        Ok(None)
    }

    // The bytes of user-dirs.dirs, or none where there is no such file.
    fn user_dirs_text(&self) -> Result<Vec<u8>, Error> {
        let at = self.config.join("user-dirs.dirs");
        match crate::read_file(&at, true) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            text => text.map_err(|e| failed(&at, e)),
        }
    }

    // Every start place and every link on the way to one: the named ones,
    // and the real places of the links inside those whose links are
    // followed and inside the places those links lead to, but for the two
    // kinds the top of this file leaves out. One that ends in a loop of
    // links is left out too.
    fn start_places(&self) -> Result<Vec<Place>, Error> {
        let (mut found, mut todo) = (self.ways.clone(), Vec::new());
        for (name, walk) in &self.start {
            if let Some(real) = reach(&self.home, name, START_PLACE, &mut found)? {
                todo.push((real, *walk));
            }
        }
        let (places, ways) = self.walk(todo, START_PLACE)?;
        found.extend(ways.into_iter().chain(places));
        Ok(found)
    }

    // The host as judge takes it: with the settings folders' links followed,
    // and where the app `writes`, which rule 4 is about, every start place in
    // `ways`. A second call follows none of them again, and finds the start
    // places that a first one without `writes` left out. Only what judges many
    // places at once (apps::info, apps::several, apps::set) hands judge such a host;
    // all else has each judging look anew, a start too.
    pub(crate) fn followed(&self, writes: bool) -> Result<Host, Error> {
        let mut host = self.clone();
        host.settings_links()?;
        host.settings.clear();
        if writes {
            host.ways = host.start_places()?;
            host.start.clear();
        }
        Ok(host)
    }

    // The real places of the links inside the settings folders and the
    // data folders' credential folders, as start_places finds them, as
    // places of rule 2, and the links on the way to them as start places. A
    // folder that leads to the home or a folder above it is not followed.
    // These folders count themselves too, and so do the places of HOME_KEYS,
    // of which only ~/.ssh and ~/.gnupg have their links followed.
    fn settings_links(&mut self) -> Result<(), Error> {
        let (kind, mut todo, mut ways) = ("which may hold keys", Vec::new(), Vec::new());
        for (name, walk) in &self.settings {
            if let Some(real) = reach(&self.home, name, kind, &mut ways)? {
                if !self.home.starts_with(&real.real) {
                    todo.push((real, *walk));
                }
            }
        }
        let (places, on_way) = self.walk(todo, kind)?;
        self.keys.extend(places);
        self.ways.extend(ways.into_iter().chain(on_way));
        Ok(())
    }

    // Each place in `todo` and, where its links are followed, the real
    // places of the links inside it and inside the places those lead to, as
    // `kind` names them; apart, the links on the way to those outside the
    // place they lie in.
    fn walk(
        &self,
        mut todo: Vec<(Place, bool)>,
        kind: &str,
    ) -> Result<(Vec<Place>, Vec<Place>), Error> {
        let (mut found, mut ways, mut walked) = (Vec::new(), Vec::new(), Vec::<PathBuf>::new());
        while let Some((place, walk)) = todo.pop() {
            let top = place.real.clone();
            if walk && !walked.iter().any(|w| top.starts_with(w)) {
                for link in links_inside(&top)? {
                    let mut on_way = Vec::new();
                    let real = reach(&self.home, &link, kind, &mut on_way)?;
                    ways.extend(on_way.into_iter().filter(|w| !w.real.starts_with(&top)));
                    let Some(real) = real else {
                        continue;
                    };
                    if !real.real.starts_with(&top) && self.keep(&real.real) {
                        todo.push((real, true));
                    }
                }
                walked.push(top);
            }
            found.push(place);
        }
        Ok((found, ways))
    }

    // Whether the real place of a link found inside a start place or at
    // the top of the home is taken in: it is not the home or a folder
    // above it, nor a place of rule 5 outside the home. A home that lies in
    // one, as a guest session's home in /tmp does, keeps its own, so that
    // a file handed in there is judged by rule 2 as well.
    pub(crate) fn keep(&self, real: &Path) -> bool {
        let system = self.system.iter().any(|s| real.starts_with(&s.real));
        let inside = real.starts_with(&self.home) || self.in_drives(real);
        !self.home.starts_with(real) && (inside || !system)
    }

    // The first of the links `ways` (resolve) that an app could have made, this
    // one or another, to have SAM show what nobody granted. Who follows them then
    // opens the real path with no link on the way (open_file). An app's links are
    // the person's own, whatever folder it was ever granted, so SAM follows
    // root's, and else only one whose path no grant can name, such as one below
    // /usr (keep). By that it still follows an app's link in a granted folder
    // that is mounted below /usr too, and where an app's files count as root's:
    // the person is root, or the drive says so of all its files.
    pub(crate) fn laid<'a>(&self, ways: &'a [(PathBuf, u32)]) -> Option<&'a PathBuf> {
        let mut links = ways.iter();
        let laid = links.find(|(link, owner)| *owner != 0 && self.keep(link));
        laid.map(|(link, _)| link)
    }

    fn in_drives(&self, real: &Path) -> bool {
        self.drives.as_ref().is_some_and(|d| real.starts_with(d))
    }

    // Rules 1, 2 and 3, for folders and opened files alike, then the place
    // where the box shows the app itself, which none may be, hold or lie
    // in: Bubblewrap would make that place on this computer.
    fn common(&self, what: &str, real: &Path) -> Result<(), Error> {
        if self.home.starts_with(real) {
            let how = if real == self.home { "is" } else { "holds" };
            let home = quoted(&self.home);
            let why = format!(
                "{what} {how} the home, {home}; SAM never shows the home or a folder above it"
            );
            return refuse(1, why);
        }
        let top = real
            .strip_prefix(&self.home)
            .ok()
            .and_then(|r| r.components().next());
        if let Some(Component::Normal(top)) = top {
            if let Some(why) = secret(top) {
                let entry = self.home.join(top);
                let how = related(real, &entry).unwrap_or("lies in");
                let entry = quoted(entry);
                let why = format!("{what} {how} {entry}, {why}; SAM never shows those");
                return refuse(2, why);
            }
        }
        if let Some((key, how)) = first(&self.keys, real) {
            return never(2, what, how, key);
        }
        if let Some((own, how)) = first(&self.own, real) {
            return never(3, what, how, own);
        }
        let app = Path::new(crate::run::APP);
        if let Some(how) = related(real, app) {
            let app = quoted(app);
            let why = format!("{what} {how} {app}, where the box shows the app itself, so");
            return Err(Error::Failed(format!("{why} SAM shows nothing of it")));
        }
        Ok(())
    }

    // A granted folder: rules 1, 2, 3, 5 and 4.
    fn folder(
        &self,
        start: &[Place],
        named: &str,
        what: &str,
        path: &Path,
        access: Access,
    ) -> Result<Shown, Error> {
        let real = real_path(path)?;
        let what = leads(what, path, &real);
        self.common(&what, &real)?;
        if let Some((place, how)) = first(&self.system, &real).filter(|_| !self.in_drives(&real)) {
            return never(5, &what, how, place);
        }
        // The very folder judged, or none where it does not exist.
        let fd = match open_plain(&real) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
                let why =
                    format!("{what} is not a folder; SAM shows only folders as granted folders");
                return Err(Error::Failed(why));
            }
            fd => Some(fd.map_err(|e| failed(&real, e))?),
        };
        // The folder, and each mount below it, which the box shows too.
        let alias = fd.as_ref().map(|fd| self.aliases(&what, fd, &real, start));
        let alias = alias.transpose()?.flatten();
        let mut shown = Shown {
            named: named.to_owned(),
            real,
            access,
            read_only_because: None,
            fd,
        };
        let rule_4 = first(start, &shown.real).map(|(p, how)| format!("{how} {}", p.named));
        if let Some(how) = rule_4.or(alias).filter(|_| access == Access::ReadWrite) {
            let why = format!("SAM shows {what} read-only, because it {how}");
            shown.access = Access::ReadOnly;
            shown.read_only_because = Some(why);
        }
        Ok(shown)
    }

    // Whether the app could have made the link `link` (rule 7): where the box
    // shows the link's folder writable, of the granted folders in `judged`, or
    // the link lies in one of SAM's own folders, which hold the app's private
    // home; also by another path than the link's (same), of these or of what
    // is mounted in a writable one. A folder that SAM cannot open now, right
    // after it followed the link there, counts as one that the app changes.
    fn plantable(&self, judged: &Judged, link: &Path) -> bool {
        let folder = link.parent().unwrap_or(link);
        let Ok(ids) = open_plain(folder).and_then(|fd| ids(&fd)) else {
            return true;
        };
        let alias = |p| matches!(self.same(&ids, folder, p), Some("is" | "lies in"));
        let writes = |p: &Path| {
            judged
                .innermost(p)
                .is_some_and(|s| s.access == Access::ReadWrite)
        };
        let mounts = self.table.iter().map(|m| &m.at);
        let mut all = judged.shown.iter().map(|s| &s.real).chain(mounts);
        let mut own = self.own.iter().map(|p| &p.real);
        writes(folder)
            || all.any(|p| writes(p) && alias(p))
            || own.any(|p| folder.starts_with(p) || alias(p))
    }

    // The handle of the socket `path`, which a variable of the session names, for
    // an app that is to get it, where a server answers there. An app that could
    // lay a link in its place, say to the desktop bus's socket, would get that
    // one at its next start. So no app may be able to change the folder of the
    // socket, of each link on the way, or one above: by its path alone, whatever
    // is mounted there now, rule 1, 2, 3 or 5 keeps it from every grant, or it is
    // the administrator's and writable for nobody else, as /home is, where the
    // home may be a link. None lies in SAM's own, which hold the apps' homes. The
    // socket and the links are the person's or the administrator's too, as in
    // /tmp another user can take a name that is free again: the very links that SAM
    // followed, and the very socket that the app gets, each by its handle.
    pub(crate) fn own_socket(&self, path: &Path) -> io::Result<OwnedFd> {
        let mut ways = Vec::new();
        let real = resolve(path, false, &mut ways)?;
        let socket = open_file(&real)?;
        ways.push((real, fstat(&socket)?.st_uid));
        let fixed = |m: fs::Metadata| m.uid() == 0 && m.mode() & 0o22 == 0;
        let kept = |f: &Path| {
            !self.keep(f) || self.common("", f).is_err() || fs::metadata(f).is_ok_and(fixed)
        };
        for (at, owner) in &ways {
            if ![0, getuid().as_raw()].contains(owner)
                || !at.ancestors().skip(1).all(kept)
                || self.plantable(&Judged::default(), at)
            {
                return Err(io::Error::other(
                    "an app or another user could have put it there",
                ));
            }
        }
        crate::sound::answering(socket)
    }

    // A file handed in, which `path` leads to at `real`: rules 1, 2, 3, 6
    // and 4.
    fn file(
        &self,
        start: &[Place],
        path: &Path,
        real: PathBuf,
        access: Access,
    ) -> Result<Shown, Error> {
        let what = leads(&format!("the opened file {}", quoted(path)), path, &real);
        self.common(&what, &real)?;
        let fail = |e| failed(&real, e);
        // The very file judged, beneath its folder's handle.
        let up = open_plain(real.parent().unwrap_or(&real)).map_err(fail)?;
        let name = Path::new(real.file_name().unwrap_or_default());
        let (any, beneath) = (OFlags::empty(), ResolveFlags::BENEATH);
        let file = File::from(opened(&up, name, any, beneath).map_err(fail)?);
        let meta = file.metadata().map_err(fail)?;
        if !meta.is_file() {
            let why = format!("{what} is not a regular file; SAM hands in regular files only");
            return refuse(6, why);
        }
        // A hard link counts only where the file is itself a place named.
        let mut way = vec![(meta.dev(), meta.ino())];
        way.extend(ids(&up).map_err(fail)?);
        let alias = self.aliased(&what, &real, &way, start)?;
        let devices = first(&self.devices, &real).filter(|_| !self.in_drives(&real));
        let devices = devices.map(|(p, how)| (6, format!("{how} {}", p.named)));
        let start = first(start, &real).map(|(p, how)| format!("{how} {}", p.named));
        let start = start.or(alias).map(|how| (4, how));
        if let Some((rule, how)) = devices.or(start) {
            let why = format!("{what} {how}; SAM never hands in files from there");
            return refuse(rule, why);
        }
        Ok(Shown {
            named: what,
            real,
            access,
            read_only_because: None,
            fd: Some(file.into()),
        })
    }
}

// Judges the places of one start: every folder `permissions` grants, and
// each file in `opened`, handed to the app to open. It fails on the first
// place a rule refuses, naming the rule, when a place's real path cannot
// be found, and when files are handed in to an app whose permissions do
// not let it open any.
pub fn judge(host: &Host, permissions: &Permissions, opened: &[PathBuf]) -> Result<Judged, Error> {
    let files = &permissions.files;
    if files.opened_files.is_none() && !opened.is_empty() {
        let why = "the app may not be handed files to open: its permissions leave opened_files off";
        return Err(Error::Failed(why.to_owned()));
    }
    let mut grants = Vec::new();
    if !files.user_folders.is_empty() {
        let text = host.user_dirs_text()?;
        for (folder, &access) in &files.user_folders {
            let path = user_folder(&host.home, &format!("{folder:?}"), &text);
            let named = format!("the user folder {folder:?}");
            let what = format!("{named} at {}", quoted(&path));
            grants.push((named, what, path, access));
        }
    }
    for e in &files.extra_folders {
        let what = format!("the extra folder {}", quoted(&e.path));
        grants.push((what.clone(), what, e.path.clone(), e.access));
    }
    let mut judged = Judged::default();
    if grants.is_empty() && opened.is_empty() {
        return Ok(judged);
    }
    let writable = grants.iter().any(|g| g.3 == Access::ReadWrite);
    let host = host.followed(writable || !opened.is_empty())?;
    let mut ids = Vec::new();
    for (named, what, path, access) in &grants {
        let shown = host.folder(&host.ways, named, what, path, *access)?;
        let id = shown.fd.as_ref().map(boxes::identity).transpose();
        let id = id.map_err(|e| failed(path, e))?.map(|i| i.0);
        ids.push(id.ok_or_else(|| shown.real.clone()));
        judged.shown.push(shown);
    }
    // Of the folders at one place, one granted read-only makes the others
    // read-only. The device and inode of each handle tell, for two links to
    // one folder and for a bind mount of it alike; of a folder that does not
    // exist yet, and so has no handle, its real path.
    for (s, id) in judged.shown.iter_mut().zip(&ids) {
        let mut all = grants.iter().zip(&ids);
        if let Some((g, _)) = all.find(|(g, i)| g.3 < s.access && *i == id) {
            s.access = g.3;
            s.read_only_because = Some(format!(
                "SAM shows {} read-only, like {}, which is the same place",
                s.named, g.0
            ));
        }
    }
    if let Some(access) = files.opened_files {
        for path in opened {
            let mut ways = Vec::new();
            let real = resolve(path, false, &mut ways).map_err(|e| crate::failed(path, e))?;
            let mut file = host.file(&host.ways, path, real, access)?;
            // A file in a folder that the box shows has that folder's access.
            // In one shown read-only it stays read-only, as the stricter
            // counts. In one shown read-write the app may change, replace and
            // move it away, which a mount of the file alone would stop.
            if let Some(s) = judged.innermost(&file.real) {
                if s.access < access {
                    let helps = match s.read_only_because {
                        None => format!("let the app change {}", s.named),
                        _ => format!("take {} away from the app", s.named),
                    };
                    file.read_only_because = Some(format!(
                        "SAM shows {} read-only, because it lies in {}, which the app may only \
                         read. To save changes, open a copy from a folder that the app has no \
                         access to, or {helps}.",
                        file.named, s.named
                    ));
                }
                file.fd = None;
            // Rule 7, for a file that the app does not see anyway. What helps
            // comes before the paths, as a notification cuts a long text.
            } else if let Some((link, _)) = ways.iter().find(|l| host.plantable(&judged, &l.0)) {
                let why = format!(
                    "the app could have made a link on the way to this file. If you want the app \
                     to have it, open it by the path that it leads to: {} lies behind {}, a link \
                     in a folder that the app may change.",
                    file.named,
                    quoted(link)
                );
                return refuse(7, why);
            }
            judged.opened.push(file);
        }
    }
    Ok(judged)
}

// The real path of the absolute path `path`: every link on the way
// followed, also one that leads to nothing yet, and "." and ".." resolved,
// like `realpath -m`. A part that does not exist is kept as named, so a
// place can be judged before it exists. It fails on a relative path, after
// 40 links (a loop), and when a part on the way cannot be looked at.
pub fn real_path(path: &Path) -> Result<PathBuf, Error> {
    resolve(path, false, &mut Vec::new()).map_err(|e| crate::failed(path, e))
}

// Puts the parts of `path` on `todo`, the first one last, as a walk takes them off the end:
// before those that are left where a link on the way leads elsewhere.
pub(crate) fn push(todo: &mut Vec<OsString>, path: &Path) {
    todo.extend(path.components().rev().map(|c| c.as_os_str().to_owned()));
}

// real_path's work, with each link followed on the way added to `ways`, at the
// place where it lies, with its owner. With `as_named`, a part that cannot be
// looked at is kept as named too, as one that does not exist is.
pub(crate) fn resolve(
    path: &Path,
    as_named: bool,
    ways: &mut Vec<(PathBuf, u32)>,
) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::other("not an absolute path"));
    }
    let (mut real, mut todo, mut links) = (PathBuf::from("/"), Vec::new(), 0);
    push(&mut todo, path);
    while let Some(part) = todo.pop() {
        if part == "/" {
            real = PathBuf::from("/");
        } else if part == ".." {
            real.pop();
        } else if part != "." {
            let next = real.join(&part);
            match fs::symlink_metadata(&next) {
                Ok(m) if m.file_type().is_symlink() => {
                    links += 1;
                    if links > 40 {
                        return Err(io::Error::other(LOOP));
                    }
                    // Where it leads and its owner by one handle, so that both are
                    // of the same link, whatever takes its place meanwhile.
                    let link = opened(CWD, &next, OFlags::NOFOLLOW, ResolveFlags::empty())?;
                    let to = readlinkat(&link, c"", vec![])?;
                    push(&mut todo, Path::new(OsStr::from_bytes(to.as_bytes())));
                    ways.push((next, fstat(&link)?.st_uid));
                }
                Err(e) if !as_named && e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => real = next,
            }
        }
    }
    Ok(real)
}

// Where `name` leads, as `kind` names that place (START_PLACE, say); each
// link on the way there but the home and the folders above it is added to
// `ways`, also where the way ends in an error, such as a loop. `as_named` is
// resolve's.
fn found(
    home: &Path,
    name: &Path,
    kind: &str,
    as_named: bool,
    ways: &mut Vec<Place>,
) -> io::Result<Place> {
    let mut followed = Vec::new();
    let real = resolve(name, as_named, &mut followed);
    let to = quoted(real.as_deref().unwrap_or(name));
    followed.retain(|(w, _)| !home.starts_with(w));
    ways.extend(followed.into_iter().map(|(w, _)| Place {
        named: format!("{}, a link on the way to {to}, {kind}", quoted(&w)),
        real: w,
    }));
    let real = real?;
    let named = if real == name {
        format!("{to}, {kind}")
    } else {
        format!("{to}, where {} leads, {kind}", quoted(name))
    };
    Ok(Place { real, named })
}

// found, with a part that SAM cannot look at now kept as named, but none
// where `name` ends in a loop of links.
fn reach(
    home: &Path,
    name: &Path,
    kind: &str,
    ways: &mut Vec<Place>,
) -> Result<Option<Place>, Error> {
    match found(home, name, kind, true, ways) {
        Err(e) if nowhere(&e) => Ok(None),
        found => found.map(Some).map_err(|e| failed(name, e)),
    }
}

// found for each of `names`, the links on the way first; it fails where
// one cannot be found.
fn all(
    home: &Path,
    names: impl IntoIterator<Item = PathBuf>,
    kind: &str,
) -> Result<Vec<Place>, Error> {
    let mut all = Vec::new();
    for name in names {
        let real = found(home, &name, kind, false, &mut all).map_err(|e| failed(&name, e))?;
        all.push(real);
    }
    Ok(all)
}

// Every link inside the folder `top`, at any depth, none followed on the
// way.
fn links_inside(top: &Path) -> Result<Vec<PathBuf>, Error> {
    let (mut folders, mut links) = (vec![top.to_path_buf()], Vec::new());
    while let Some(folder) = folders.pop() {
        for (path, kind) in entries(&folder)? {
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_symlink() {
                links.push(path);
            }
        }
    }
    Ok(links)
}

// The entries of the folder `folder`, each with its kind, none followed.
// A folder that cannot be searched has none, as no program of the
// person's can reach into it; one that can be searched but not listed
// fails, as its entries cannot be known.
pub(crate) fn entries(folder: &Path) -> Result<Vec<(PathBuf, fs::FileType)>, Error> {
    let list = match fs::read_dir(folder) {
        Err(e) if nowhere(&e) && fs::symlink_metadata(folder.join(".")).is_err() => {
            return Ok(Vec::new())
        }
        list => list.map_err(|e| failed(folder, e))?,
    };
    let mut all = Vec::new();
    for entry in list {
        let entry = entry.map_err(|e| failed(folder, e))?;
        match entry.file_type() {
            Ok(kind) => all.push((entry.path(), kind)),
            Err(e) if !nowhere(&e) => return Err(failed(&entry.path(), e)),
            Err(_) => {}
        }
    }
    Ok(all)
}

// Whether `e` says that a program of the person's can read nothing at a
// place now: it is gone, cannot be searched, lies below a file, or ends in
// a loop of links (resolve's own error, LOOP).
fn nowhere(e: &io::Error) -> bool {
    use io::ErrorKind::{NotADirectory, NotFound, PermissionDenied};
    matches!(e.kind(), NotFound | PermissionDenied | NotADirectory) || e.to_string() == LOOP
}

// The environment variable `name` of this process: what a start passes to Host::new and
// all else that looks variables up through a parameter `var`. It has another name than
// that, so that a function here which forgets the parameter does not compile.
pub fn session_var(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

// The folder the variable `name` names through `var`, which must be an
// absolute path, at its real path: HOME and XDG_RUNTIME_DIR, which a start
// and a remove need.
pub fn needed(var: impl Fn(&str) -> Option<OsString>, name: &str) -> Result<PathBuf, Error> {
    let why = || Error::Failed(format!("{name} is not set to an absolute path"));
    let path = var(name).map(PathBuf::from).filter(|p| p.is_absolute());
    real_path(&path.ok_or_else(why)?)
}

// The person's data folder: the one XDG_DATA_HOME names through `var`, if by
// an absolute path, else ~/.local/share in the home `home`.
pub fn data(var: impl Fn(&str) -> Option<OsString>, home: &Path) -> PathBuf {
    let named = var("XDG_DATA_HOME").map(PathBuf::from);
    let named = named.filter(|p| p.is_absolute());
    named.unwrap_or_else(|| home.join(".local/share"))
}

// The folder at the absolute path `path` as a handle (O_PATH) that
// follows no link: openat2 refuses a link anywhere on the way, so the
// handle is the folder of that very path.
pub(crate) fn open_plain(path: &Path) -> io::Result<OwnedFd> {
    opened(CWD, path, OFlags::DIRECTORY, ResolveFlags::empty())
}

// What is at the absolute path `path`, as open_plain opens a folder.
pub(crate) fn open_file(path: &Path) -> io::Result<OwnedFd> {
    opened(CWD, path, OFlags::empty(), ResolveFlags::empty())
}

// The folder at the relative path `path` beneath the folder of the handle
// `folder`, as open_plain opens one, and never above it.
pub(crate) fn open_beneath(folder: &impl AsFd, path: &Path) -> io::Result<OwnedFd> {
    opened(folder, path, OFlags::DIRECTORY, ResolveFlags::BENEATH)
}

// The device and inode of the folder of the handle `fd` and of each folder
// above it, up to the root, through ".." from the handle: across a bind
// mount to where it is mounted.
fn ids(fd: &OwnedFd) -> io::Result<Vec<(u64, u64)>> {
    let id = |fd: &OwnedFd| boxes::identity(fd).map(|i| i.0);
    let (mut ids, up) = (vec![id(fd)?], Path::new(".."));
    let mut at = opened(fd, up, OFlags::DIRECTORY, ResolveFlags::empty())?;
    loop {
        let next = id(&at)?;
        if ids.last() == Some(&next) {
            return Ok(ids);
        }
        ids.push(next);
        at = opened(&at, up, OFlags::DIRECTORY, ResolveFlags::empty())?;
    }
}

// Where the place `at` lies on its file system, by the mounts of `table`:
// the device and the folder or file of that file system, through the mount
// that shows `at`, the last of those deepest. None for NFS, whose table
// names the top of each of its mounts "/".
pub fn on_disk(table: &[Mount], at: &Path) -> Option<(String, PathBuf)> {
    let shows = table.iter().filter(|m| at.starts_with(&m.at));
    let m = shows.max_by_key(|m| m.at.components().count())?;
    let rel = at
        .strip_prefix(&m.at)
        .ok()
        .filter(|_| !m.kind.starts_with("nfs"))?;
    Some((m.dev.clone(), m.root.join(rel)))
}

// The device and inode of the place of the handle `fd`, at the real path
// `real`, and of each folder above it, as ids gives them, a file's too.
fn chain(fd: &OwnedFd, real: &Path) -> io::Result<Vec<(u64, u64)>> {
    let (id, _, _, folder) = boxes::identity(fd)?;
    if folder {
        return ids(fd);
    }
    let mut all = vec![id];
    all.extend(ids(&open_plain(real.parent().unwrap_or(real))?)?);
    Ok(all)
}

// The place at `path` beneath the folder `folder` (or CWD) as a handle
// (O_PATH, of the `kind` given), with no link on the way and the `resolve`
// rules given (openat2).
pub(crate) fn opened(
    folder: impl AsFd,
    path: &Path,
    kind: OFlags,
    resolve: ResolveFlags,
) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | kind | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | resolve;
    Ok(openat2(folder, path, flags, Mode::empty(), resolve)?)
}

fn failed(at: &Path, e: io::Error) -> Error {
    Error::Failed(format!("SAM cannot read {}: {e}", quoted(at)))
}

// The folder that user-dirs.dirs, read as `text`, sets in the home `home` for
// the user folder `name`, by its usual name such as "Music": "$HOME/…", "$HOME"
// or an absolute path, in double quotes, the last such line counting, as GLib
// and xdg-user-dirs read it, bytes and all; where it sets none, the folder of
// the usual name in the home.
fn user_folder(home: &Path, name: &str, text: &[u8]) -> PathBuf {
    let key = format!("XDG_{}_DIR=\"", xdg(name));
    let set = text.split(|&b| b == b'\n').rev().find_map(|l| {
        let set = l.trim_ascii().strip_prefix(key.as_bytes())?;
        let set = Path::new(OsStr::from_bytes(set.strip_suffix(b"\"")?));
        match set.strip_prefix("$HOME") {
            Ok(rest) => Some(home.join(rest)),
            Err(_) => set.is_absolute().then(|| set.to_path_buf()),
        }
    });
    set.unwrap_or_else(|| home.join(name))
}

// The user folder `name` of the person whose home is `home`, as named, judged
// by no rule: SAM's list looks for AppImages in Downloads, and an app's page
// says where each is (apps.rs). It needs no Host, which reads far more. Where
// user-dirs.dirs cannot be read, it has its usual name.
pub(crate) fn unjudged(home: &Path, name: &str) -> PathBuf {
    let set = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let set = set.filter(|p| p.is_absolute());
    let file = set
        .unwrap_or_else(|| home.join(".config"))
        .join("user-dirs.dirs");
    let text = crate::read_file(&file, true).unwrap_or_default();
    user_folder(home, name, &text)
}

// The name that the user folder `name` has in user-dirs.dirs.
fn xdg(name: &str) -> String {
    match name {
        "Downloads" => "DOWNLOAD".into(),
        _ => name.to_uppercase(),
    }
}

// Why rule 2 covers the entry `name` at the top of the home by its name
// alone, or none where it does not.
fn secret(name: &OsStr) -> Option<&'static str> {
    if name.as_bytes().starts_with(b".") {
        return Some("an entry at the top of the home whose name starts with a dot");
    }
    (name == "snap").then_some("where Snap keeps its apps' data, such as a browser's logins")
}

// How the place `p` is related to the place `q`: it "is", "holds" or
// "lies in" it; None when neither holds the other.
fn related(p: &Path, q: &Path) -> Option<&'static str> {
    if p == q {
        Some("is")
    } else if q.starts_with(p) {
        Some("holds")
    } else {
        p.starts_with(q).then_some("lies in")
    }
}

// The first of `places` that `real` is, holds or lies in, and how.
fn first<'a>(places: &'a [Place], real: &Path) -> Option<(&'a Place, &'static str)> {
    places
        .iter()
        .find_map(|p| Some((p, related(real, &p.real)?)))
}

// The place as named, and where it leads when that is elsewhere.
fn leads(what: &str, path: &Path, real: &Path) -> String {
    if path == real {
        what.to_owned()
    } else {
        format!("{what}, which leads to {},", quoted(real))
    }
}

fn refuse<T>(rule: u8, reason: String) -> Result<T, Error> {
    Err(Error::Refused { rule, reason })
}

// Rule `rule`'s refusal of `what`, which is, holds or lies in (`how`)
// `place`.
fn never<T>(rule: u8, what: &str, how: &str, place: &Place) -> Result<T, Error> {
    let place = &place.named;
    refuse(rule, format!("{what} {how} {place}; SAM never shows those"))
}
