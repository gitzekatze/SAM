// Undo and Redo, in the window's bar and by Ctrl+Z and Ctrl+Shift+Z: the steps that the
// person made, and the way that each change of an app's settings takes, and each of a group
// of apps (groups.rs). The steps live here alone and end with the window, those of a new
// app with its page (new.rs).
//
// The window decides nothing about them. sam-jail says by which words it takes a change
// back, and what holds after it. For a step it gets both again, compares, leaves what
// somebody changed since, and asks anew before an app gets something risky.

use crate::app::Sheet;
use crate::ask;
use crate::call::{Changed, Failed, Row};
use crate::window::Main;
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

// One change: what it was about, by the name that the page has for it; the words that take
// it back; and those for what holds since, which sam-jail compares.
#[derive(Clone)]
pub struct Step {
    pub title: String,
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
            // What stands before the first ID is about a group, and SAM looks after that.
            let mut stays = true;
            words.retain(|word| {
                if is_id(word) {
                    stays = has(word);
                }
                stays
            });
        }
        !self.back.is_empty()
    }
}

// Whether `word` is the ID of an app. Its changes stand behind it, each of which holds a
// "=", as the text of a group does behind "group:" and the name.
fn is_id(word: &str) -> bool {
    !word.contains(['=', ':'])
}

// What a change of `key` to `value` is about: the way back to SAM's proposal, a preset, or
// the setting in `rows`, which has no row yet where it is a new folder.
pub fn title(rows: &[Row], key: &str, value: &str) -> String {
    match rows.iter().find(|row| row.key == key) {
        _ if (key, value) == ("like", "proposal") => "back to SAM's proposal".into(),
        _ if key == "like" => format!("preset {:?}", value.trim_start_matches("preset:")),
        Some(row) => row.title.clone(),
        None => key.trim_start_matches("folder:").into(),
    }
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
    // What the two buttons and their keys do, and Escape while the keyboard is in no page.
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
        // In a narrow window Escape leads back from a page. The toolkit does that only while
        // the keyboard is in the page. Here it is in the bar, on a message's button, or
        // nowhere, as on a page that is grey. A dialog keeps the page beneath it.
        let main = self.clone();
        let back = gtk::CallbackAction::new(move |_, _| {
            let page = main.front().filter(|page| {
                let bare = main.window.visible_dialog().is_none();
                main.split.is_collapsed() && page.is_mapped() && bare
            });
            let pops = |page: adw::NavigationPage| page.activate_action("navigation.pop", None);
            page.is_some_and(|page| pops(page).is_ok()).into()
        });
        let key = gtk::ShortcutTrigger::parse_string("Escape");
        keys.add_shortcut(gtk::Shortcut::new(key, Some(back)));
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

    // The step that Undo takes back now, or that Redo makes again where that goes `forth`.
    fn next(&self, forth: bool) -> Option<Step> {
        self.steps()?.last(forth)
    }

    // Has each button say which step it takes, and be grey where there is none. The
    // keyboard then leaves it, for the top of the page (Sheet::shows()): on the other
    // button, a second Enter would undo what the first one did. A message about a change
    // goes once Undo takes another one, as its button does the same.
    pub fn tells(&self) {
        for (forth, button) in [false, true].into_iter().zip(&self.both) {
            let [name, _, does, _, keys] = BUTTONS[usize::from(forth)];
            let step = self.next(forth);
            let says = match &step {
                Some(step) => format!("{name}: {} ({keys})", self.what(&step.title, &step.is)),
                None => format!("Nothing to {does}"),
            };
            if !forth && button.tooltip_text().as_deref() != Some(&says) {
                self.hush(false);
            }
            button.set_tooltip_text(Some(&says));
            button.update_property(&[gtk::accessible::Property::Description(&says)]);
            if step.is_none() && button.is_focus() {
                gtk::prelude::GtkWindowExt::set_focus(&self.window, gtk::Widget::NONE);
            }
            let action = self.window.lookup_action(does);
            let action = action.and_downcast::<gio::SimpleAction>();
            action.inspect(|action| action.set_enabled(step.is_some()));
        }
    }

    // What a step was about: `title`, and the apps among its `words`, if any.
    fn what(&self, title: &str, words: &[String]) -> String {
        let ids = words.iter().filter(|word| is_id(word));
        match &ids.cloned().collect::<Vec<_>>()[..] {
            [] => title.into(),
            ids => format!("{title} for {}", self.who(ids)),
        }
    }

    // The app of `ids` by its own name, which so stands in quotes, with SAM's where another
    // one calls itself the same; or how many these are.
    fn who(&self, ids: &[String]) -> String {
        let [id] = ids else {
            return format!("{} apps", ids.len());
        };
        let shown = self.shown.borrow();
        let apps = || shown.iter().flat_map(|list| &list.apps);
        let Some(app) = apps().find(|app| app.app == *id) else {
            return id.clone();
        };
        match apps().filter(|one| one.name == app.name).count() {
            1 => format!("{:?}", app.name),
            _ => format!("{:?} ({id})", app.name),
        }
    }

    // Takes the last step back, or makes it again where it goes `forth`: one at a time,
    // and never beneath a question. The row that has the keyboard keeps it, but on the page
    // of a new app it goes to the top. From elsewhere it comes to no setting, as the next
    // key would change that, maybe of another app.
    fn step(self: &Rc<Self>, forth: bool) {
        if self.changes.get() > 0 || self.window.visible_dialog().is_some() {
            return;
        }
        let Some(step) = self.next(forth) else {
            return;
        };
        if let Some(new) = self.fresh() {
            return new.step(step, forth);
        }
        let sheet = self.sheet();
        if let Some(sheet) = &sheet {
            sheet.last.replace(sheet.place());
        }
        let words = [&step.back[..], &["--where".into()], &step.is].concat();
        self.alters(sheet, words, step.title, Some(forth), None);
    }

    // Has sam-jail change settings by `words`, as sets() does, says why where it did not,
    // and of which app, whose page may not be open, and has all read anew. Who said no
    // knows.
    pub fn alters(
        self: &Rc<Self>,
        sheet: Option<Rc<Sheet>>,
        words: Vec<String>,
        title: String,
        by: Option<bool>,
        says: Option<String>,
    ) {
        let ids = words.iter().take_while(|word| *word != "--where");
        let ids: Vec<_> = ids.filter(|word| is_id(word)).cloned().collect();
        let fails = match is_id(&words[0]) {
            true => format!("SAM Did Not Finish the Change of {}", self.who(&ids)),
            false => "SAM Did Not Change Your Groups".into(),
        };
        let done = self.sets(sheet.as_ref(), words, title, by, says);
        let main = self.clone();
        glib::spawn_future_local(async move {
            match done.await {
                Err(e) if e.answer != "needs-yes" => {
                    ask::tell(&main.window, &fails, &e.why).await;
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
    // holds any more. A group that stands in `words` alone is one to delete, and a message
    // about a group `says` what was done to it.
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
        says: Option<String>,
    ) -> impl Future<Output = Result<(), Failed>> {
        // The name of a group or a preset may end so, too.
        let goes = |word: &String| word.starts_with("folder:") && word.ends_with("=remove");
        let off = match words.iter().any(goes) {
            true => " is off the list",
            false => "",
        };
        let (how, group) = (
            ["set", "remove"][usize::from(words.len() == 1)],
            says.is_some(),
        );
        let done = self.makes::<Changed>(sheet, [vec![how.into()], words].concat());
        let main = self.clone();
        async move {
            let done = done.await;
            let since = matches!(&done, Err(e) if e.answer == "changed-since");
            let old = by.and_then(|forth| Some((forth, main.steps.last(forth)?)));
            if let Some((forth, _)) = old.as_ref().filter(|_| since || done.is_ok()) {
                main.steps.drops(*forth);
            }
            // After a change the buttons say so only once the new step is there, too:
            // with none for a moment, the keyboard would have to leave them.
            if since {
                main.tells();
            }
            let done = done?;
            let apps = &done.apps;
            // What SAM said at the add may hold no more.
            main.notes.borrow_mut().retain(|id, _| !apps.contains(id));
            let mut says = match by {
                None => says.unwrap_or(format!("SAM changed {}: {title}{off}", main.who(apps))),
                Some(false) => format!("Undone: {}", main.what(&title, apps)),
                Some(true) => format!("Done again: {}", main.what(&title, apps)),
            };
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
            // Nothing brings back a group that SAM could not use, but it is deleted.
            let changed = group || !done.undo.is_empty();
            let is_step = !done.undo.iter().any(starts);
            let (back, is) = (done.undo, done.redo);
            let mut step = Step {
                title,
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
                // Another page with steps of its own may be open by now.
                let next = main.next(false).is_some_and(|step| step.is == is);
                main.says(&says, is_step && by.is_none() && next);
            }
            Ok(())
        }
    }
}
