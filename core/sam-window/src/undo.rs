// Undo and Redo, in the window's bar and by Ctrl+Z and Ctrl+Shift+Z: the steps that the
// person made, and the way that each change of an app's settings takes. The steps live
// here alone and end with the window, those of a new app with its page (new.rs).
//
// The window decides nothing about them. sam-jail says by which words it takes a change
// back, and what holds after it. For a step it gets both again, compares, leaves what
// somebody changed since, and asks anew before an app gets something risky.

use crate::app::{Last, Sheet};
use crate::ask;
use crate::call::{Changed, Failed, Row};
use crate::window::Main;
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

// One change: what it was about, by the name that the page has for it; the row that made
// it; the words that take it back; and those for what holds since, which sam-jail compares.
#[derive(Clone)]
pub struct Step {
    pub title: String,
    pub last: Last,
    pub back: Vec<String>,
    pub is: Vec<String>,
}

// Those that Undo takes back, and those that Redo makes again, the next one last.
#[derive(Default)]
pub struct Steps([RefCell<Vec<Step>>; 2]);

// The two buttons: the name, the icon, the action, and its keys, as the toolkit reads
// them and as a person does.
const BUTTONS: [[&str; 5]; 2] = [
    ["Undo", "edit-undo-symbolic", "undo", "<Control>z", "Ctrl+Z"],
    [
        "Redo",
        "edit-redo-symbolic",
        "redo",
        "<Control><Shift>z",
        "Ctrl+Shift+Z",
    ],
];

impl Steps {
    fn last(&self, forth: bool) -> Option<Step> {
        self.0[usize::from(forth)].borrow().last().cloned()
    }

    // Takes the last one out, which was taken back, or `forth`.
    pub fn drops(&self, forth: bool) {
        self.0[usize::from(forth)].borrow_mut().pop();
    }

    // Notes `step`. It is a new one, after which nothing is left to make again, or it came
    // `by` Undo, or by Redo where that is true.
    pub fn add(&self, step: Step, by: Option<bool>) {
        let [past, next] = &self.0;
        if by.is_none() {
            next.take();
        }
        let to = if by == Some(false) { next } else { past };
        to.borrow_mut().push(step);
    }

    // Leaves of each step what is about an app that SAM `has`.
    pub fn keep(&self, has: impl Fn(&str) -> bool) {
        for all in &self.0 {
            all.borrow_mut().retain_mut(|step| step.keep(&has));
        }
    }
}

impl Step {
    // Leaves what is about an app that `has` says, if anything.
    fn keep(&mut self, has: impl Fn(&str) -> bool) -> bool {
        for words in [&mut self.back, &mut self.is] {
            let mut stays = false;
            words.retain(|word| {
                // The ID of an app, with its changes behind it, each of which holds a "=".
                if !word.contains('=') {
                    stays = has(word);
                }
                stays
            });
        }
        !self.back.is_empty()
    }
}

// What a change of `key` to `value` is about: a preset, or the setting in `rows`, which
// has no row yet where it is a new folder.
pub fn title(rows: &[Row], key: &str, value: &str) -> String {
    match rows.iter().find(|row| row.key == key) {
        _ if key == "like" => format!("preset {:?}", value.trim_start_matches("preset:")),
        Some(row) => row.title.clone(),
        None => key.trim_start_matches("folder:").into(),
    }
}

// What brings the settings of a new app from `now` back to `was`, each key with its value
// behind it. A folder that is off is still in the app's list, and one without a row is not.
pub fn between(now: &[Row], was: &[Row]) -> Vec<String> {
    let mut all = vec![];
    for row in was.iter().chain(now).filter(|row| !row.choices.is_empty()) {
        let value = |of: &[Row]| {
            let one = of.iter().find(|one| one.key == row.key);
            one.map(|one| one.value.clone())
        };
        let to = value(was);
        if to != value(now) && !all.contains(&row.key) {
            let to = match to {
                None => "remove".into(),
                Some(to) if to == "off" && row.key.starts_with("folder:") => "listed".into(),
                Some(to) => to,
            };
            all.extend([row.key.clone(), to]);
        }
    }
    all
}

// The buttons for the bar, each with the word on it, for which a narrow window has no
// room.
pub fn buttons() -> [(gtk::Button, gtk::Label); 2] {
    BUTTONS.map(|[name, icon, does, ..]| {
        let word = gtk::Label::new(Some(name));
        let both = gtk::Box::builder().spacing(6).build();
        both.append(&gtk::Image::from_icon_name(icon));
        both.append(&word);
        let button = gtk::Button::builder().child(&both).build();
        button.set_action_name(Some(&format!("win.{does}")));
        ask::call(&button, name);
        (button, word)
    })
}

impl Main {
    // What the two buttons and their keys do.
    pub fn undoes(self: &Rc<Self>) {
        let keys = gtk::ShortcutController::new();
        for (forth, [_, _, does, key, _]) in [false, true].into_iter().zip(BUTTONS) {
            let main = self.clone();
            let action = gio::ActionEntry::builder(does)
                .activate(move |_: &adw::ApplicationWindow, _, _| main.step(forth))
                .build();
            self.window.add_action_entries([action]);
            let main = self.clone();
            // A text field has its own, also where that has nothing to undo.
            let does = gtk::CallbackAction::new(move |_, _| {
                if main.keyboard().is_some_and(|at| at.is::<gtk::Text>()) {
                    return glib::Propagation::Proceed;
                }
                main.step(forth);
                glib::Propagation::Stop
            });
            let key = gtk::ShortcutTrigger::parse_string(key);
            keys.add_shortcut(gtk::Shortcut::new(key, Some(does)));
        }
        self.window.add_controller(keys);
    }

    // The steps of what the person has before them: of the new app, or else of all apps.
    // On the pages of the presets there are none: a change there is no step, and a click
    // on Undo would change an app that is out of sight.
    fn steps(&self) -> Option<Rc<Steps>> {
        if let Some(new) = self.fresh() {
            return Some(new.steps.clone());
        }
        let front = self.front();
        let mut presets = self.shelf.pages.get().into_iter().flatten();
        let preset = presets.any(|sheet| front.as_ref() == Some(&sheet.page));
        (!preset).then(|| self.steps.clone())
    }

    // Has each button say which step it takes, and be grey where there is none. Then the
    // keyboard goes from there to the other one. A message goes where the page has other
    // steps, as its button would take back one of these.
    pub fn tells(&self) {
        let steps = self.steps();
        let of = steps.as_ref().map(Rc::as_ptr);
        if self.of.replace(of) != of {
            self.hush();
        }
        let last = |forth| steps.as_ref().and_then(|steps| steps.last(forth));
        let mut all = [(0, last(false)), (1, last(true))];
        // First the one that can take the keyboard.
        all.sort_by_key(|(_, step)| step.is_none());
        for (at, step) in all {
            let ([name, _, does, _, keys], button) = (BUTTONS[at], &self.both[at]);
            let says = match &step {
                Some(step) => format!("{name}: {} ({keys})", self.what(step)),
                None => format!("Nothing to {does}"),
            };
            button.set_tooltip_text(Some(&says));
            button.update_property(&[gtk::accessible::Property::Description(&says)]);
            if step.is_none() && button.is_focus() {
                self.both[1 - at].grab_focus();
            }
            let action = self.window.lookup_action(does);
            let action = action.and_downcast::<gio::SimpleAction>();
            action.inspect(|action| action.set_enabled(step.is_some()));
        }
    }

    // What `step` was about, and in which apps.
    fn what(&self, step: &Step) -> String {
        let ids = step.is.iter().filter(|word| !word.contains('='));
        match &ids.cloned().collect::<Vec<_>>()[..] {
            [] => step.title.clone(),
            ids => format!("{} for {}", step.title, self.who(ids)),
        }
    }

    // The app of `ids` by its own name, which so stands in quotes, or how many these are.
    fn who(&self, ids: &[String]) -> String {
        let [id] = ids else {
            return format!("{} apps", ids.len());
        };
        let shown = self.shown.borrow();
        let mut apps = shown.iter().flat_map(|list| &list.apps);
        let app = apps.find(|app| app.app == *id);
        app.map_or(id.clone(), |app| format!("{:?}", app.name))
    }

    // Takes the last step back, or makes it again where it goes `forth`: one at a time,
    // and never beneath a question. The row that has the keyboard keeps it, or else, as
    // after a click in the message, that of the step gets it.
    fn step(self: &Rc<Self>, forth: bool) {
        if self.changes.get() > 0 || self.window.visible_dialog().is_some() {
            return;
        }
        let Some(step) = self.steps().and_then(|steps| steps.last(forth)) else {
            return;
        };
        if let Some(new) = self.fresh() {
            return new.step(step, forth);
        }
        let sheet = self.sheet();
        if let Some(sheet) = &sheet {
            let at = sheet.place();
            let none = at.0.is_empty() && !self.keeps();
            sheet.last.replace(if none { step.last } else { at });
        }
        let words = [&step.back[..], &["--where".into()], &step.is].concat();
        self.alters(sheet, words, step.title, Some(forth));
    }

    // Has sam-jail change settings by `words`, as sets() does, says why where it did not,
    // and has all read anew. Who said no knows.
    pub fn alters(
        self: &Rc<Self>,
        sheet: Option<Rc<Sheet>>,
        words: Vec<String>,
        title: String,
        by: Option<bool>,
    ) {
        let done = self.sets(sheet.as_ref(), words, title, by);
        let main = self.clone();
        glib::spawn_future_local(async move {
            match done.await {
                Err(e) if e.answer != "needs-yes" => {
                    let title = "SAM Did Not Finish the Change";
                    ask::tell(&main.window, title, &e.why).await;
                }
                _ => {}
            }
            if let Some(sheet) = sheet {
                // It may have been built anew beneath the message: a grey one gets the
                // keyboard again (Sheet::shows()).
                sheet.greys();
                sheet.again.set(true);
            }
            main.refresh();
        });
    }

    // Has sam-jail change settings by `words`, for which the page `sheet` waits, and notes
    // that as a step about `title`, in place of the last one where it is taken `by` Undo or
    // Redo. After a no, or where SAM fails, all steps stay, but for one of which nothing
    // holds any more.
    //
    // SAM says whom it left out, and why, but not where the person chose that, or where the
    // app runs: for them the message has a sentence, and what a step is about in these
    // stays, for when they are closed. A start option is no step: its old text may be a
    // password, which others could read in the words of a command.
    pub fn sets(
        self: &Rc<Self>,
        sheet: Option<&Rc<Sheet>>,
        words: Vec<String>,
        title: String,
        by: Option<bool>,
    ) -> impl Future<Output = Result<(), Failed>> {
        let last = sheet.map_or_else(Last::default, |sheet| sheet.last.borrow().clone());
        let off = by.is_none() && words.iter().any(|word| word.ends_with("=remove"));
        let done = self.makes::<Changed>(sheet, [vec!["set".into()], words].concat());
        let main = self.clone();
        async move {
            let done = done.await;
            let since = matches!(&done, Err(e) if e.answer == "changed-since");
            let old = by.and_then(|forth| Some((forth, main.steps.last(forth)?)));
            if let Some((forth, _)) = old.as_ref().filter(|_| since || done.is_ok()) {
                main.steps.drops(*forth);
                main.tells();
            }
            let done = done.map_err(|mut e| {
                if let Some((_, old)) = old.as_ref().filter(|_| since) {
                    e.why = format!("{}: {}", main.what(old), e.why);
                }
                e
            })?;
            let apps = &done.apps;
            // What SAM said at the add may hold no more.
            main.notes.borrow_mut().retain(|id, _| !apps.contains(id));
            let who = main.who(apps);
            let mut says = match by {
                None => format!("SAM changed {who}: {title}"),
                Some(false) => format!("Undone: {title} for {who}"),
                Some(true) => format!("Done again: {title} for {who}"),
            };
            if off {
                says += " is off the list";
            }
            if done.running > 0 {
                says += ". What is running stays as it was";
                if let Some((forth, mut rest)) = old {
                    if rest.keep(|id| !apps.iter().any(|app| app == id)) {
                        main.steps.0[usize::from(forth)].borrow_mut().push(rest);
                    }
                }
            }
            let starts = |word: &String| {
                let keys = ["launch.", "variable:"];
                keys.iter().any(|key| word.starts_with(key))
            };
            let changed = !done.undo.is_empty();
            let is_step = !done.undo.iter().any(starts);
            let (back, is) = (done.undo, done.redo);
            let mut step = Step {
                title,
                last,
                back,
                is: is.clone(),
            };
            // SAM may know no more what holds for one of them.
            let is_step = step.keep(|id| is.iter().any(|word| word == id)) && is_step;
            if is_step {
                main.steps.add(step, by);
            }
            main.tells();
            if done.left_out.len() > done.kept + done.running {
                let title = "SAM Did Not Change Everything";
                ask::tell(&main.window, title, &done.left_out.join("\n\n")).await;
            }
            if changed {
                main.says(&says, is_step && by.is_none());
            }
            Ok(())
        }
    }
}
