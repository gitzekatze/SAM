// What an app's permissions let it do, in plain words, and how risky each
// of it is, in four words (Risk): the one list that `add` and
// `review` show and ask about, on a terminal or through a program (Question).
//
// links_unasked is Dangerous, as a link or a file may start a program
// outside the box; it is listed without the desktop bus too, where it gives
// nothing yet. show_in_folder adds little where the app has the network, and
// is a way out where it has none, as the file manager opens any address it is
// handed: there it has a second line, "Think twice", like the network itself,
// which gives more. A folder is rated as it was granted, also where a place
// rule shows it read-only: the rule is judged anew at each start. It is
// Dangerous where it leads into the system's own folders that rule 5 lets
// through, /var and the administrator's home /root: programs outside the box
// may listen there, and a connection to one needs no right to write. One that
// leads elsewhere than the person confirmed is at least "Think twice", as they
// never said yes to that place. screen_sharing is "Think twice", as X11 is,
// which shows an app the same: the desktop asks, but on most desktops remembers
// the yes unless the person unticks that. all_of_usr is "Think twice", though it
// is read-only: a program may listen on a socket in /usr/local, to which that is
// no hindrance, and somebody may keep a password in a script there. ssh_agent is
// "Dangerous", also without the network: what the app signs as the person counts
// elsewhere too. So is saved_logins, as the app can read and change every password,
// and some way out may remain. A start option is "Think twice" whatever it says, as
// SAM cannot know what an app makes of it: one takes down a browser's own sandbox,
// another sends all that it loads by somebody's server. What is worse together than
// apart has a line of its own.
//
// Two lines hold whatever the permissions say (always()). An app may read its
// own AppImage, which holds nothing of the person's: Harmless. In a review the
// record may name another file, so there the path in that line is what counts.
// An app whose start program is a 32-bit one gets the kernel's 32-bit calls
// too, a second way into the kernel, and through them kinds of sockets that
// the filter cannot refuse (layers.rs): one of them (AF_VSOCK) reaches this
// computer's virtual machines, also without the network. The filter refuses
// the same calls there, and no file of the person's is in reach by that alone,
// so it is "Some access", as nested sandboxes are, which also put more of the
// kernel in reach. Where this computer refuses that to the app without SAM
// (closed()), those are "Think twice" and their words say so, as the app then
// reaches more by SAM than by itself.

use crate::permissions::{
    Access, Desktop, Devices, Engine, Files, Launch, Network, NetworkAccess, Permissions,
    ARGUMENTS, VARIABLE,
};
use crate::quoted;
use serde_json::{json, Value};
use std::path::Path;
use std::{fmt, fs, iter};

// From ThinkTwice on, `set` asks, and --yes alone is no yes to an add. A reply
// has it as a code, "think-twice" (docs/json.md).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Risk {
    Harmless,
    SomeAccess,
    ThinkTwice,
    Dangerous,
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Risk::Harmless => "Harmless",
            Risk::SomeAccess => "Some access",
            Risk::ThinkTwice => "Think twice",
            Risk::Dangerous => "Dangerous",
        })
    }
}

// Whether the place `place`, as Judged::granted gives it (so with a quote
// before it where it is no valid text), lies in a folder of the system's
// own that rule 5 does not refuse. Fedora Atomic keeps the homes and what
// it mounts in /var: these are the person's.
fn systems(place: &str) -> bool {
    let place = Path::new(place.trim_start_matches('"'));
    let lies_in = |folders: &[&str]| folders.iter().any(|f| place.starts_with(f));
    lies_in(&["/root", "/var"]) && !lies_in(&["/var/home", "/var/mnt", "/var/srv"])
}

// Whether the kernel gives each program that no rule of AppArmor names no rights in a
// user namespace, by its own setting, as Ubuntu has it. No other setting counts: one that
// closes them to all leaves SAM no box either. Where there is none, or SAM cannot read it,
// SAM does not know, and says nothing of it.
pub(crate) fn closed() -> bool {
    let set = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    set.is_ok_and(|set| set.trim() != "0")
}

// What the changed AppImage of an app SAM has may do with the app's private
// home, and when to agree: `there`, it lies where the old one did. Where the
// person `removed` the app, that says nothing: a file that lies there now may be
// any new download by that name.
pub fn saved(there: bool, removed: bool) -> (Risk, String) {
    let all = match removed {
        true => "all that the removed app saved, such as logins",
        false => "all the app saved",
    };
    let only = match there && !removed {
        true => "you replaced the file yourself or know who did",
        false => "you know who made this file",
    };
    let words = format!("read and change {all}, so agree only if {only}");
    (Risk::ThinkTwice, words)
}

// What an app may do whatever its permissions say: read its AppImage
// `appimage`, and where its start program is a 32-bit one (`x86_32`), run such
// programs.
pub fn always(appimage: &Path, x86_32: bool) -> Vec<(Risk, String)> {
    let read = format!("read its AppImage, {}", quoted(appimage));
    let mut may = vec![(Risk::Harmless, read)];
    if x86_32 {
        let run = "run 32-bit programs, with more of the kernel in reach";
        may.push((Risk::SomeAccess, run.into()));
    }
    may
}

impl Permissions {
    // What the permissions let the app do, one thing an entry with its
    // rating: the granted folders first, which lead to `places` in the same
    // order (Judged::granted), and led to `before`, as far as that is known.
    // Where one leads now is said where it led elsewhere before, or where
    // that is not its own path, a user folder's being its usual name in the
    // home `home`. Each path is escaped, so that no name in it
    // reaches past the terminal, begins a line or turns the text around.
    // With the network the app can send away what it reads in a folder, so
    // each folder is at least "Think twice" then, and its words say so.
    // Each switch's words say what the box then gives: the computer's own
    // network (run.rs), X11 (display.rs) and each bus service (dbus.rs).
    // Each field is named here, so none added later can be left out.
    pub fn grants(&self, home: &Path, before: &[String], places: &[String]) -> Vec<(Risk, String)> {
        use Risk::{Dangerous, Harmless, SomeAccess, ThinkTwice};
        let Permissions {
            format: _,
            files:
                Files {
                    user_folders,
                    extra_folders,
                    // They give the app nothing.
                    folders_off: _,
                    opened_files,
                    all_of_usr,
                },
            network: Network { access },
            desktop:
                Desktop {
                    wayland,
                    x11,
                    gpu,
                    sound,
                    dbus,
                    links_unasked,
                    input_method,
                    saved_logins,
                    media_keys,
                    show_in_folder,
                    screen_sharing,
                    ssh_agent,
                },
            devices:
                Devices {
                    game_controllers,
                    camera,
                },
            engine: Engine { nested_sandboxes },
            launch,
        } = self;
        let network = *access == NetworkAccess::Full;
        let user = user_folders.iter().map(|(f, access)| {
            let (named, usual) = (format!("your {f:?} folder"), home.join(format!("{f:?}")));
            (*access, named, usual, Harmless, SomeAccess)
        });
        let extra = extra_folders.iter().map(|e| {
            let named = quoted(&e.path);
            (e.access, named, e.path.clone(), SomeAccess, ThinkTwice)
        });
        let folders = user.chain(extra).enumerate();
        let folders = folders.map(|(i, (access, named, path, read, write))| {
            let (verb, mut risk) = match access {
                Access::ReadOnly => ("read", read),
                Access::ReadWrite => ("read and change", write),
            };
            let mut words = format!("{verb} {named}");
            let now = places.get(i);
            match (before.get(i), now) {
                (Some(was), Some(now)) if was != now => {
                    let (was, now) = (quoted(was), quoted(now));
                    words += &format!(", which led to {was} and leads to {now} now");
                    risk = risk.max(ThinkTwice);
                }
                (_, Some(now)) if path != Path::new(now) => {
                    words += &format!(", which leads to {} now", quoted(now));
                }
                _ => {}
            }
            // One whose place nobody judged counts as the system's.
            if now.is_none_or(|p| systems(p)) {
                words += ", a place of the system or its administrator, and reach any program \
                          that listens there";
                risk = Dangerous;
            }
            if network {
                words += ", and send its files to anyone";
                risk = risk.max(ThinkTwice);
            }
            (risk, words)
        });
        let closed = closed();
        let switches = [
            (
                *opened_files == Some(Access::ReadOnly),
                Harmless,
                "read files you open with it",
            ),
            (
                *opened_files == Some(Access::ReadWrite),
                SomeAccess,
                "read and change files you open with it",
            ),
            (
                network,
                ThinkTwice,
                "use every network, and services on this computer",
            ),
            (*wayland, Harmless, "show windows"),
            (
                *x11,
                ThinkTwice,
                "read your typing in all X11 apps, capture and control them",
            ),
            (*gpu, SomeAccess, "use the graphics cards"),
            (
                *sound,
                SomeAccess,
                "play sound, record the microphone and what other apps play, and stop their sound",
            ),
            (
                *camera,
                ThinkTwice,
                "film you with your cameras while it runs, without asking you",
            ),
            (
                *screen_sharing,
                ThinkTwice,
                "record your screens and windows, often asking you only once",
            ),
            (
                *dbus,
                Harmless,
                "open links, use dialogs, notifications and the tray",
            ),
            (
                *links_unasked,
                Dangerous,
                "start other programs and send data out by links, without a question",
            ),
            (*input_method, Harmless, "use your input method"),
            (
                *saved_logins,
                Dangerous,
                "read and change all passwords in your keyring",
            ),
            (
                (network || *links_unasked || *show_in_folder) && *saved_logins,
                Dangerous,
                "send all passwords in your keyring to anyone",
            ),
            (
                *ssh_agent,
                Dangerous,
                "log in to computers, also this one, and sign as you, with your SSH keys",
            ),
            (
                *media_keys,
                Harmless,
                "answer media keys, lock the screen or keep it on",
            ),
            (
                *show_in_folder,
                Harmless,
                "open folders in your file manager",
            ),
            (
                *show_in_folder && !network,
                ThinkTwice,
                "have your file manager open any address, also on the network",
            ),
            (
                *game_controllers,
                SomeAccess,
                "use and recognise your game controllers, and fake their presses for other programs",
            ),
            (
                *all_of_usr,
                ThinkTwice,
                "read all of /usr, also what you keep there, and reach any program that listens there",
            ),
            (
                *nested_sandboxes && !closed,
                SomeAccess,
                "build sandboxes, with more of the kernel in reach",
            ),
            (
                *nested_sandboxes && closed,
                ThinkTwice,
                "build sandboxes, with more of the kernel in reach, which this system refuses an \
                 app without SAM",
            ),
        ];
        let on = switches.into_iter().filter(|s| s.0);
        let starts = launch.starts().filter(|start| !start.1.is_empty());
        folders
            .chain(on.map(|s| (s.1, s.2.into())))
            .chain(starts.map(|start| (ThinkTwice, start.2)))
            .collect()
    }
}

impl Launch {
    // Each start option by the key of its row (apps.rs), with its text, empty where
    // the person gave no launch arguments, and what the app may do by it. That holds
    // the whole text, as a yes is to that.
    pub(crate) fn starts(&self) -> impl Iterator<Item = (String, &str, String)> {
        let arguments = &self.arguments[..];
        let arguments = (ARGUMENTS.into(), arguments, quoted(arguments));
        let variables = self.variables.iter().map(|(name, value)| {
            let what = format!("the variable {}", quoted(format!("{name}={value}")));
            (format!("{VARIABLE}{name}"), &value[..], what)
        });
        iter::once(arguments)
            .chain(variables)
            .map(|(key, text, what)| {
                let words = format!(
                    "start with {what}, which can weaken the app's own protections, send its data \
                     elsewhere or let others control the app"
                );
                (key, text, words)
            })
    }
}

// What SAM asks the person, on a terminal or through the program that asks
// for it (sam-jail.rs): its title, the word that means yes, what SAM says,
// and what the app may do after a yes, each with its rating, the riskiest
// last, right above where they answer; nothing where it only takes something away.
// `yes` is what a yes does, by which SAM picks the word to type on a terminal, and
// tells a program in `deletes` whether anything is lost for good. `keep` names a
// second yes, which takes less: it keeps what an app saved, or leaves the apps as they
// are that may stop working. It is empty for a question without one. `page` is for a
// program alone: the page of a new app, on which the person may change a setting
// instead of an answer (apps::page), and null for any other question.
pub struct Question {
    pub yes: Yes,
    pub title: String,
    pub button: &'static str,
    pub keep: &'static str,
    pub says: String,
    pub may: Vec<(Risk, String)>,
    pub page: Value,
}

// What a yes to a question does: allow what it lists or change settings, delete
// something, or replace a preset, whose settings go too.
#[derive(PartialEq)]
pub enum Yes {
    Allow,
    Delete,
    Replace,
}

impl Question {
    pub fn new(
        yes: Yes,
        title: impl Into<String>,
        button: &'static str,
        says: String,
        mut may: Vec<(Risk, String)>,
    ) -> Question {
        may.sort_by_key(|g| g.0);
        Question {
            yes,
            title: title.into(),
            button,
            keep: "",
            says,
            may,
            page: Value::Null,
        }
    }

    pub fn add(&mut self, grant: (Risk, String)) {
        self.may.push(grant);
        self.may.sort_by_key(|g| g.0);
    }

    // The highest rating of all.
    pub fn risk(&self) -> Risk {
        self.may.last().map_or(Risk::Harmless, |g| g.0)
    }

    // For a terminal, a line for each grant, with its rating in brackets.
    pub fn text(&self) -> String {
        let may = self.may.iter();
        let may = may.map(|(risk, words)| format!("\n- [{risk}] {words}"));
        self.says.clone() + &may.collect::<String>()
    }

    // For a program, no field of which may ever be missing.
    pub fn json(&self) -> Value {
        let may = self.may.iter();
        let may = may.map(|(risk, words)| json!({"rating": risk, "words": words}));
        json!({"title": self.title, "button": self.button, "deletes": self.yes != Yes::Allow,
               "keep": self.keep, "says": self.says, "may": may.collect::<Vec<_>>(),
               "page": self.page})
    }
}
