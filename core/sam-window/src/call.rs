// The window's one way to SAM: it runs sam-jail and reads what that answers.
// The window opens none of an app's files, and of SAM's only the icons it keeps
// of its apps (icon() in list.rs). At a click the desktop opens the folder with what an
// app saved, in a program of its own (opens()).
//
// `sam-jail --ask` answers in lines of JSON (the top of sam-jail.rs). A line
// `note` is a sentence for the person. A line `ask` is a question: the window
// shows it and writes the word yes back, or no; a pipe that closes is a no
// too. Where the question has a page, a changed setting is an answer as well,
// and sam-jail asks anew. The last line is the reply. Each is read into a type of
// its own here, so that a field that is missing or misspelt is an error the
// person sees, and never passes for an empty one; in a question it is a no.

use crate::new::NewPage;
use crate::{ask, starts};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use serde::de::{Deserialize, DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Display;
use std::mem::take;
use std::path::PathBuf;
use std::rc::Rc;

const SIGTERM: i32 = 15;

#[derive(serde::Deserialize)]
pub struct Question {
    pub title: String,
    pub button: String,
    pub deletes: bool,
    // The button of a second yes, which takes less, or empty where SAM has none.
    pub keep: String,
    pub says: String,
    pub may: Vec<Grant>,
    // Without this a field that is missing would pass for null.
    #[serde(deserialize_with = "Option::deserialize")]
    pub page: Option<Page>,
}

// The page of an app that SAM does not have yet (new.rs), which only the
// question about such an app has: a sentence with what the app calls itself, the
// path of its AppImage, what SAM did with it so far, and what it may do. Where SAM
// refused the last change, `refused` says why, and all else is as before; else `undo` is
// the answer that takes it back, if it changed anything.
#[derive(serde::Deserialize)]
pub struct Page {
    pub calls: String,
    pub shown: String,
    pub says: String,
    pub refused: String,
    pub undo: Vec<String>,
    #[serde(flatten)]
    pub settings: Settings,
}

// What an app's page shows of what the app may do, the same for both kinds of
// page: how risky all that is on is together, if anything is; the areas of the list
// (panel.rs); and a row for each setting, and for each thing that the app may always do.
#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Settings {
    pub risk: String,
    pub areas: Vec<Area>,
    #[serde(deserialize_with = "starts::joined")]
    pub rows: Vec<Row>,
}

// An area, and the keys of the settings that are on and reach into it from another one.
#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Area {
    pub title: String,
    pub reached: Vec<String>,
}

#[derive(serde::Deserialize)]
pub struct Grant {
    pub rating: String,
    pub words: String,
}

#[derive(serde::Deserialize)]
pub struct Doctor {
    pub can_run: bool,
    pub points: Vec<Point>,
}

#[derive(serde::Deserialize)]
pub struct Point {
    pub name: String,
    pub state: String,
    pub says: String,
}

#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct App {
    pub app: String,
    pub name: String,
    pub icon: String,
    pub running: bool,
    pub state: String,
    pub says: String,
    // The path of its AppImage, whether its last start failed at once, and what its
    // starts that run lack of SAM's protection.
    pub shown: String,
    // SAM does not promise this one (docs/json.md): the page is whole without it.
    #[serde(default)]
    pub failed: bool,
    pub lost: Vec<String>,
    // Whether the person removed it and kept what it saved. `info` says so, and `list` by
    // where the app stands (List::sorted()).
    #[serde(default)]
    pub removed: bool,
    // Its ID behind its name, where another one has the same name (List::sorted()).
    #[serde(skip)]
    apart: String,
}

impl App {
    // Its name, with its ID where another one has the same.
    pub fn called(&self) -> String {
        format!("{}{}", self.name, self.apart)
    }

    // That with the name in quotes, as an app may call itself "all 3" or "A, B".
    pub fn quoted(&self) -> String {
        format!("{:?}{}", self.name, self.apart)
    }

    // How it is, for its label (look::state): SAM's word for its state, but "removed"
    // where only what it saved is left, and "lost" while it runs without a part of SAM's
    // protection.
    pub fn is(&self) -> &str {
        if self.removed {
            "removed"
        } else if self.lost.is_empty() {
            &self.state
        } else {
            "lost"
        }
    }
}

// A folder, whose path ends with "/", or an AppImage where SAM looks because the
// person named it.
#[derive(serde::Deserialize)]
pub struct Location {
    pub path: String,
    pub shown: String,
}

// All of them, and the path of the one that was added, or an empty one.
#[derive(serde::Deserialize)]
pub struct Locations {
    pub locations: Vec<Location>,
    pub added: String,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct List {
    pub apps: Vec<App>,
    // Those that the person removed, with what they saved kept.
    pub left: Vec<App>,
    pub found: Vec<Found>,
    // Empty, or that SAM may not have found all.
    pub says: String,
}

impl List {
    // The same, each part by name, whatever its case, and apps of one name told apart.
    pub fn sorted(mut self) -> List {
        for apps in [&mut self.apps, &mut self.left] {
            apps.sort_by_key(|app| app.name.to_lowercase());
        }
        self.left.iter_mut().for_each(|app| app.removed = true);
        let names: Vec<_> = self.apps.iter().map(|app| app.name.clone()).collect();
        for app in &mut self.apps {
            if names.iter().filter(|name| **name == app.name).count() > 1 {
                app.apart = format!(" ({})", app.app);
            }
        }
        let name = |file: &Found| file.shown.rsplit('/').next().map(str::to_lowercase);
        self.found.sort_by_key(name);
        self
    }
}

// An AppImage that SAM found, and the ID of the app it would update, if any.
#[derive(serde::Deserialize, PartialEq)]
pub struct Found {
    pub path: String,
    pub shown: String,
    #[serde(rename = "for")]
    pub of: String,
}

// The app that SAM added, and what it calls itself, which may be empty.
#[derive(serde::Deserialize)]
pub struct Added {
    pub app: String,
    pub name: String,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct Info {
    #[serde(flatten)]
    pub app: App,
    pub path: String,
    pub terminal: bool,
    // Which entries of others start the app without SAM.
    pub others: Vec<String>,
    #[serde(flatten)]
    pub settings: Settings,
}

#[derive(serde::Deserialize)]
pub struct Presets {
    pub presets: Vec<Preset>,
    pub groups: Vec<Group>,
}

// Apps that the person saved together: why SAM cannot use the group, if so, the IDs of
// the apps, and how many settings were changed since, by the ID of each app that has any.
#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Group {
    pub name: String,
    pub says: String,
    pub apps: Vec<String>,
    pub changes: BTreeMap<String, usize>,
}

// One of the person's own: why SAM cannot use it, if so, and what it holds.
#[derive(serde::Deserialize, PartialEq)]
pub struct Preset {
    pub name: String,
    pub says: String,
    #[serde(flatten)]
    pub settings: Settings,
}

// What came of a change: the apps that have it, a sentence for each one that SAM left
// out, how many of these run and how many the person kept as they were, and the words
// of the change that takes it back. SAM does not promise the two numbers: without them
// the window says each sentence.
#[derive(Default, serde::Deserialize)]
pub struct Changed {
    pub apps: Vec<String>,
    pub left_out: Vec<String>,
    #[serde(default)]
    pub running: usize,
    #[serde(default)]
    pub kept: usize,
    pub undo: Vec<String>,
    pub redo: Vec<String>,
}

// How a start ended: in a few words, why the app failed, if SAM found that,
// and whether it failed by itself right after its start.
#[derive(serde::Deserialize)]
pub struct Ended {
    pub success: bool,
    pub summary: String,
    // Without this a field that is missing would pass for null.
    #[serde(deserialize_with = "Option::deserialize")]
    pub reason: Option<String>,
    pub soon: bool,
}

#[derive(serde::Deserialize)]
pub struct Log {
    pub text: String,
}

// The folder with what an app saved, or empty where there is none, and how much that is, and
// what the app takes itself, in words.
#[derive(serde::Deserialize)]
pub struct Size {
    pub path: String,
    pub says: String,
}

#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Row {
    // The title of its area, or none for what is no permission.
    pub area: String,
    pub key: String,
    pub title: String,
    // What it is for, in plain words, and in a few, which for a folder are its path.
    pub line: String,
    pub short: String,
    pub more: More,
    // It is empty where only others of several apps have the folder in their lists.
    pub value: String,
    pub rating: String,
    pub words: String,
    // Whether SAM asks before it gives that, as a sentence. It is empty where nothing is
    // rated, or SAM refuses it.
    pub asks: String,
    // Whether almost every app has it, so that a glance at what is on leaves it out.
    pub usual: bool,
    // Whether the person changed it, and it is not as SAM proposed.
    pub changed: bool,
    // Each empty, or a sentence: that SAM proposed something else, what the app
    // may miss by this setting, what this computer lacks for it, and through which
    // folder that is on the app still reaches this one, which is off.
    pub proposal: String,
    pub hint: String,
    pub lacks: String,
    pub reached: String,
    // What the app may do in it then, both empty without `reached`.
    pub through: Through,
    // Which apps it is about, on the page of several, else none.
    pub apps: Vec<String>,
    pub choices: Vec<Choice>,
    // What its fields hold, in the one line for all start options, which the window makes.
    #[serde(skip)]
    pub starts: starts::Texts,
}

impl Settings {
    // Its areas, and those that only its rows name, so that none of these goes unseen.
    pub fn areas(&self) -> Vec<Area> {
        let mut all = self.areas.clone();
        for Row { area, .. } in &self.rows {
            if !area.is_empty() && all.iter().all(|one| one.title != *area) {
                let (title, reached) = (area.clone(), vec![]);
                all.push(Area { title, reached });
            }
        }
        all
    }
}

impl Row {
    // Whether it is off. The word is a text like any other where there is no choice.
    pub fn off(&self) -> bool {
        ["", "off"].contains(&&self.value[..]) && !self.choices.is_empty()
    }

    // Whether it adds folders: one, or all that the person sees in the home.
    pub fn adds(&self) -> bool {
        ["folder:", "visible_folders"].contains(&&self.key[..])
    }

    // The choice that holds, unless there is none, or the window does not know it.
    pub fn now(&self) -> Option<&Choice> {
        self.choices
            .iter()
            .find(|choice| choice.value == self.value)
    }

    // How risky it is (ask::risk), if it is on and rated.
    pub fn risk(&self) -> Option<usize> {
        (!self.off() && !self.rating.is_empty()).then(|| ask::risk(&self.rating))
    }

    // Whether it is on, and rated "Think twice" or worse.
    pub fn risky(&self) -> bool {
        self.risk() > Some(1)
    }

    // What it gives the app, in SAM's words. What it would give, where it is off,
    // must not read as if it did.
    pub fn says(&self) -> String {
        let rating = ask::rated(&self.rating);
        match (&self.rating[..], self.off()) {
            // For "refused" they say why SAM refuses the folder.
            ("" | "refused", _) => self.words.clone(),
            (_, true) => format!("Would let the app {} ({rating})", self.words),
            _ => format!("{rating}: {}", self.words),
        }
    }
}

// What a click on a setting's name explains: what the app can do with it, what is
// missing without it, and what is good to know. Each may be empty.
#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct More {
    pub with: String,
    pub without: String,
    pub know: String,
}

#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Through {
    pub value: String,
    pub rating: String,
}

#[derive(serde::Deserialize, PartialEq, Clone)]
pub struct Choice {
    pub value: String,
    pub title: String,
}

// Why SAM did not do it, in SAM's words, and SAM's word for that, if it has
// one. Without a reply it is the window's word, and SAM may have done it. For
// a start of an app alone, `undone` says that the app did not run: SAM says
// so, or never started. Another command may fail after a part of its work.
pub struct Failed {
    pub why: String,
    pub answer: String,
    pub undone: bool,
}

fn failed(why: impl Into<String>) -> Failed {
    Failed {
        why: why.into(),
        answer: String::new(),
        undone: false,
    }
}

fn misread(e: impl Display) -> Failed {
    failed(format!(
        "The window cannot read SAM's answer: {e}.\n\nSAM may have been updated while this window \
         was open. Close the window, and open SAM again."
    ))
}

// Runs sam-jail with `args` and gives its reply's data. What it says beside
// that shows after the reply, but not to who stopped it in time.
pub async fn sam<T: DeserializeOwned>(
    parent: &impl IsA<gtk::Widget>,
    args: &[impl AsRef<OsStr>],
    stop: &gio::Cancellable,
) -> Result<T, Failed> {
    let args: Vec<_> = args.iter().map(AsRef::as_ref).collect();
    let mut notes = vec![];
    let done = until(parent, &args, None, stop, &mut notes, None, &|_| {}).await;
    if done.is_ok() || !stop.is_cancelled() {
        said(parent, &args, &notes).await;
    }
    done
}

// Shows the `notes` of the command `args`, if there are any. Their title names what
// the command is about, if that is one thing alone. Behind --where the same app stands again.
pub async fn said(parent: &impl IsA<gtk::Widget>, args: &[&OsStr], notes: &[String]) {
    if notes.is_empty() {
        return;
    }
    let mut about = args[1..].iter().take_while(|arg| **arg != "--where");
    let next = |arg: &&&OsStr| !arg.to_string_lossy().contains('=');
    let title = match (about.next(), about.find(next)) {
        (Some(of), None) => {
            format!("SAM Has Something to Say About {}", ask::named(of.as_ref()))
        }
        _ => "SAM Has Something to Say".into(),
    };
    ask::tell(parent, &title, &notes.join("\n\n")).await;
}

// The sam-jail that was installed with this window, beside it: never one that a
// variable or the search path names.
fn program() -> Result<PathBuf, Failed> {
    let own = std::env::current_exe().map_err(|e| failed(e.to_string()))?;
    Ok(own.with_file_name("sam-jail"))
}

// Starts the terminal program `id` in the desktop's terminal, to which goes
// all that SAM says of it. The window hears neither that nor how it ended.
#[expect(clippy::disallowed_types, clippy::disallowed_methods)]
pub fn in_terminal(id: &str) -> Result<(), Failed> {
    let program = glib::shell_quote(program()?);
    // GLib reads a % there as a code of its own.
    let line = format!("{} run {id}", program.to_string_lossy()).replace('%', "%%");
    let flags = gio::AppInfoCreateFlags::NEEDS_TERMINAL;
    gio::AppInfo::create_from_commandline(line, None, flags)
        .and_then(|app| app.launch(&[], gio::AppLaunchContext::NONE))
        .map_err(|e| failed(e.message()))
}

// The button that has the desktop open the folder `path`, with the person's own program for
// folders. The toolkit does so itself, and shows the path beside the mouse.
#[expect(clippy::disallowed_types)]
pub fn opens(path: &str) -> gtk::LinkButton {
    gtk::LinkButton::with_label(&gio::File::for_path(path).uri(), "Open")
}

// The same as sam(), but for what sam-jail says beside its reply: `heard` gets
// each sentence at once, and none at the person's yes; `notes` gets those since
// the last question. The questions show above `parent`, each with what it said
// before, but one that has a page shows on `new`, if there is one. `stop` asks
// sam-jail to end, which then replies that it did not finish, or not at all. What `secret`
// holds, sam-jail reads as a line from its input, for which "-" stands in the command: other
// users of the computer can read the words of that.
pub async fn until<T: DeserializeOwned>(
    parent: &impl IsA<gtk::Widget>,
    args: &[&OsStr],
    secret: Option<String>,
    stop: &gio::Cancellable,
    notes: &mut Vec<String>,
    new: Option<&Rc<NewPage>>,
    heard: &dyn Fn(Option<&str>),
) -> Result<T, Failed> {
    let program = program()?;
    let mut all = vec![program.as_os_str(), "--ask".as_ref()];
    all.extend(args);
    all.extend(secret.iter().map(|_| OsStr::new("-")));
    // With its errors in silence, not in a pipe, SAM keeps an app's log.
    let mut flags = gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_SILENCE;
    // An app gets what its start has as input, so that has none. It asks
    // nothing either.
    if args.first() != Some(&OsStr::new("run")) {
        flags |= gio::SubprocessFlags::STDIN_PIPE;
    }
    #[expect(clippy::disallowed_types)] // the one place that starts SAM itself
    let child = gio::Subprocess::newv(&all, flags);
    let child = child.map_err(|e| Failed {
        undone: true,
        ..failed(format!("SAM did not start: {}.", e.message()))
    })?;
    let (input, Some(output)) = (child.stdin_pipe(), child.stdout_pipe()) else {
        return Err(failed("SAM did not start: it has no pipe."));
    };
    stop.connect_cancelled_local(move |_| child.send_signal(SIGTERM));
    let write = async |line: String| {
        if let Some(input) = &input {
            // Where sam-jail is gone, its reply is missing too.
            let line = input.write_all_future(line + "\n", glib::Priority::DEFAULT);
            let _ = line.await;
        }
    };
    if let Some(secret) = secret {
        write(secret).await;
    }
    let lines = gio::DataInputStream::new(&output);
    let mut unread = None;
    loop {
        let line = lines.read_line_future(glib::Priority::DEFAULT).await;
        let Some(line) = line.map_err(misread)? else {
            let ended = match stop.is_cancelled() {
                true => "You ended SAM's look before it was done.",
                false => "SAM ended without an answer.",
            };
            return Err(unread.unwrap_or(failed(ended)));
        };
        let line: Value = serde_json::from_slice(&line).map_err(misread)?;
        if let Some(note) = line.get("note") {
            let note = String::deserialize(note).map_err(misread)?;
            heard(Some(&note));
            notes.push(note);
        } else if let Some(question) = line.get("ask") {
            let word = match (Question::deserialize(question), new) {
                // What was stopped may have asked just before.
                _ if stop.is_cancelled() => "no".into(),
                (
                    Ok(Question {
                        page: Some(page),
                        button,
                        may,
                        ..
                    }),
                    Some(new),
                ) => new.asks(&button, &may, page, take(notes)).await,
                (Ok(mut question), _) => {
                    // SAM's last line leads to the list, where there is one, so it
                    // stands right above that. What SAM said before the question
                    // comes after what the question is about.
                    let mut about = question.says;
                    let last = match about.rfind('\n') {
                        _ if question.may.is_empty() => about.len(),
                        Some(end) => end + 1,
                        None => 0,
                    };
                    let leads = about.split_off(last);
                    notes.insert(0, about.trim_end().into());
                    question.says = take(notes).join("\n\n").trim().into();
                    ask::agreed(parent, &question, &leads).await.into()
                }
                (Err(e), _) => {
                    unread = Some(misread(e));
                    "no".into()
                }
            };
            if word == "yes" {
                heard(None);
            }
            write(word).await;
        } else if let Some(unread) = unread {
            // Its reply only says that it got no yes.
            return Err(unread);
        } else if bool::deserialize(&line["ok"]).map_err(misread)? {
            return T::deserialize(&line["data"]).map_err(misread);
        } else {
            let answer = line["data"]["answer"].as_str();
            return Err(Failed {
                why: String::deserialize(&line["error"]).map_err(misread)?,
                answer: answer.unwrap_or_default().into(),
                undone: true,
            });
        }
    }
}
