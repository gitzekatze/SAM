// The window's one way to SAM: it runs sam-jail and reads what that answers.
// The window opens none of an app's files, and of SAM's only the icons it keeps
// of its apps (icon() in list.rs).
//
// `sam-jail --ask` answers in lines of JSON (the top of sam-jail.rs). A line
// `note` is a sentence for the person. A line `ask` is a question: the window
// shows it and writes the word yes back, or no; a pipe that closes is a no
// too. The last line is the reply. Each is read into a type of its own here,
// so that a field that is missing or misspelt is an error the person sees,
// and never passes for an empty one; in a question it is a no.

use crate::ask;
use adw::prelude::*;
use adw::{gio, glib, gtk};
use serde::de::{Deserialize, DeserializeOwned};
use serde_json::Value;
use std::ffi::OsStr;
use std::fmt::Display;

const SIGTERM: i32 = 15;

#[derive(serde::Deserialize)]
pub struct Question {
    pub title: String,
    pub button: String,
    pub says: String,
    pub may: Vec<Grant>,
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

#[derive(serde::Deserialize, PartialEq)]
pub struct App {
    pub app: String,
    pub name: String,
    pub icon: String,
    pub running: bool,
    pub state: String,
    pub says: String,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct List {
    pub apps: Vec<App>,
    pub found: Vec<Found>,
}

// An AppImage that SAM found, and the ID of the app it would update, if any.
#[derive(serde::Deserialize, PartialEq)]
pub struct Found {
    pub path: String,
    pub shown: String,
    #[serde(rename = "for")]
    pub of: String,
}

#[derive(serde::Deserialize)]
pub struct Added {
    pub app: String,
    pub entry: Entry,
}

// What the AppImage says of itself: its name, which may be empty.
#[derive(serde::Deserialize)]
pub struct Entry {
    pub name: String,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct Info {
    #[serde(flatten)]
    pub app: App,
    pub path: String,
    pub shown: String,
    pub terminal: bool,
    pub rows: Vec<Row>,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct Row {
    pub group: String,
    pub key: String,
    pub title: String,
    pub value: String,
    pub rating: String,
    pub words: String,
    pub rare: bool,
    pub choices: Vec<Choice>,
}

#[derive(serde::Deserialize, PartialEq)]
pub struct Choice {
    pub value: String,
    pub title: String,
}

// Why SAM did not do it, in SAM's words, and SAM's word for that, if it has
// one.
pub struct Failed {
    pub why: String,
    pub answer: String,
}

fn failed(why: impl Into<String>) -> Failed {
    Failed {
        why: why.into(),
        answer: String::new(),
    }
}

fn misread(e: impl Display) -> Failed {
    failed(format!("The window cannot read SAM's answer: {e}."))
}

// Runs sam-jail with `args` and gives its reply's data. What it says beside
// that shows after the reply, but not to who stopped it in time.
pub async fn sam<T: DeserializeOwned>(
    parent: &impl IsA<gtk::Widget>,
    args: &[&OsStr],
    stop: &gio::Cancellable,
) -> Result<T, Failed> {
    let mut notes = vec![];
    let done = until(parent, args, stop, &mut notes, &|_| {}).await;
    if !notes.is_empty() && (done.is_ok() || !stop.is_cancelled()) {
        let title = match args.get(1) {
            None => "SAM Has Something to Say".into(),
            Some(of) => format!("SAM Has Something to Say About {}", ask::named(of.as_ref())),
        };
        ask::tell(parent, &title, &notes.join("\n\n")).await;
    }
    done
}

// The same, but for what sam-jail says beside its reply: `heard` gets each
// sentence at once, and none at the person's yes; `notes` gets those since the
// last question. The questions show
// above `parent`, each with what it said before, and with the name of the file
// or the app they are about, the second of `args`. `stop` asks sam-jail to end,
// which then replies that it did not finish, or not at all.
pub async fn until<T: DeserializeOwned>(
    parent: &impl IsA<gtk::Widget>,
    args: &[&OsStr],
    stop: &gio::Cancellable,
    notes: &mut Vec<String>,
    heard: &dyn Fn(Option<&str>),
) -> Result<T, Failed> {
    let of = args.get(1).map(|of| ask::named(of.as_ref()));
    let of = of.unwrap_or_default();
    // The sam-jail that was installed with this window, beside it: never one
    // that a variable or the search path names.
    let own = std::env::current_exe().map_err(|e| failed(e.to_string()))?;
    let program = own.with_file_name("sam-jail");
    let mut all = vec![program.as_os_str(), "--ask".as_ref()];
    all.extend(args);
    let flags = gio::SubprocessFlags::STDIN_PIPE
        | gio::SubprocessFlags::STDOUT_PIPE
        | gio::SubprocessFlags::STDERR_SILENCE;
    #[expect(clippy::disallowed_types)] // the one place that starts a program
    let child = gio::Subprocess::newv(&all, flags);
    let child = child.map_err(|e| failed(format!("SAM did not start: {}.", e.message())))?;
    let (Some(input), Some(output)) = (child.stdin_pipe(), child.stdout_pipe()) else {
        return Err(failed("SAM did not start: it has no pipes."));
    };
    stop.connect_cancelled_local(move |_| child.send_signal(SIGTERM));
    let lines = gio::DataInputStream::new(&output);
    let mut unread = None;
    loop {
        let line = lines.read_line_future(glib::Priority::DEFAULT).await;
        let Some(line) = line.map_err(misread)? else {
            let ended = failed("SAM ended without an answer.");
            return Err(unread.unwrap_or(ended));
        };
        let line: Value = serde_json::from_slice(&line).map_err(misread)?;
        if let Some(note) = line.get("note") {
            let note = String::deserialize(note).map_err(misread)?;
            heard(Some(&note));
            notes.push(note);
        } else if let Some(question) = line.get("ask") {
            let yes = match Question::deserialize(question) {
                Ok(mut question) => {
                    // What SAM said before stands above, as on a terminal.
                    notes.push(question.says);
                    question.says = std::mem::take(notes).join("\n\n");
                    // One that grants nothing takes something away.
                    ask::agreed(parent, &question, &of, question.may.is_empty()).await
                }
                Err(e) => {
                    unread = Some(misread(e));
                    false
                }
            };
            if yes {
                heard(None);
            }
            let word = if yes { "yes\n" } else { "no\n" };
            // Where sam-jail is gone, its reply is missing too.
            let _ = input.write_all_future(word, glib::Priority::DEFAULT).await;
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
            });
        }
    }
}
