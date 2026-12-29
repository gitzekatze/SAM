// The page of an AppImage that SAM does not have yet. It is a question of
// sam-jail's that stays open: sam-jail unpacked the file, looked at it, and
// waits on this page for the person's word. "Create Sandbox" is their yes to
// exactly what the page shows; a setting they change is an answer too, after
// which sam-jail judges all of it anew and asks again; and going elsewhere is a
// no, by which nothing of the file stays. The page decides nothing: the rows,
// their words and their ratings all come with the question.
//
// All that the app may do stands at the top, a short line for each thing, the
// riskiest first and in SAM's words. The settings below have them all. Each
// question has one answer, and the button is one question's alone: it waits
// half a second, and until the person came past each risky line that is new to
// them. What is Dangerous needs a switch turned on first, anew each time.

use crate::app::{Set, Settings};
use crate::ask;
use crate::call::{Grant, Page, Row};
use crate::head::{self, Head};
use crate::window::{focus, Main};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

pub struct NewPage {
    main: Rc<Main>,
    pub file: PathBuf,
    page: adw::NavigationPage,
    head: Head,
    content: adw::Bin,
    // Ends sam-jail, as long as it asks nothing.
    stop: gio::Cancellable,
    // The answer to the question that is open, and what tells that it is there:
    // none while no question is.
    answer: RefCell<String>,
    given: RefCell<Option<gio::Cancellable>>,
    // The settings and the notes of the last question, the setting changed last,
    // and the risky ones that the person has seen.
    rows: RefCell<Vec<Row>>,
    notes: RefCell<Vec<String>>,
    last: RefCell<String>,
    seen: RefCell<Vec<Row>>,
    // Whether the rarely needed rows are open.
    rare: Rc<Cell<bool>>,
}

// Opens the page of `file` in place of all that is open, above the start page,
// so that there is a way back. SAM looks at the file meanwhile, until `stop`.
pub fn open(main: &Rc<Main>, file: &Path, stop: &gio::Cancellable) -> Rc<NewPage> {
    let content = adw::Bin::new();
    let (page, head) = head::page(&ask::named(file), &content, true);
    let new = Rc::new(NewPage {
        main: main.clone(),
        file: file.to_owned(),
        page: page.clone(),
        head,
        content,
        stop: stop.clone(),
        answer: RefCell::default(),
        given: RefCell::default(),
        rows: RefCell::default(),
        notes: RefCell::default(),
        last: RefCell::default(),
        seen: RefCell::default(),
        rare: Rc::default(),
    });
    main.open.take();
    main.new.replace(Some(new.clone()));
    let start = main.pages.find_page("start");
    let all: Vec<_> = start.into_iter().chain([page]).collect();
    main.pages.replace(&all);
    main.split.set_show_content(true);
    main.mark();
    new.waits("SAM unpacks the app in a sealed box and looks at it…");
    new
}

impl NewPage {
    // Whether the person has this page before them.
    pub fn stays(&self) -> bool {
        self.main.split.shows_content()
            && self.main.pages.visible_page().as_ref() == Some(&self.page)
    }

    // Shows what SAM does now, in a row, which can have the keyboard's focus and
    // does nothing.
    pub fn waits(&self, says: &str) {
        self.head.does.set_sensitive(false);
        let row = ask::row(says, "");
        row.add_prefix(&gtk::Spinner::builder().spinning(true).build());
        let group = ask::group("");
        group.add(&row);
        let shown = adw::PreferencesPage::new();
        shown.add(&group);
        self.content.set_child(Some(&shown));
        self.content.set_sensitive(true);
        self.content.child_focus(gtk::DirectionType::TabForward);
        focus(&row);
    }

    // Gives the question that is open its one answer. Says whether one was.
    fn says(&self, word: String) -> bool {
        let given = self.given.take();
        if let Some(given) = &given {
            self.answer.replace(word);
            given.cancel();
        }
        given.is_some()
    }

    // The person goes elsewhere: a no, or the end of SAM's look.
    pub fn leaves(&self) {
        if !self.says("no".into()) {
            self.stop.cancel();
        }
    }

    // Shows what sam-jail asks, with the settings of `page` and what SAM says
    // beside them, and gives the person's answer, by which the page turns grey
    // until sam-jail goes on. The button is `button`. Where SAM refused a change,
    // it says why first and then all the same as before: that is a message.
    pub async fn asks(
        self: &Rc<Self>,
        button: &str,
        may: &[Grant],
        page: Page,
        mut notes: Vec<String>,
    ) -> String {
        if self.stop.is_cancelled() {
            return "no".into();
        }
        let given = gio::Cancellable::new();
        self.given.replace(Some(given.clone()));
        let old = self.notes.borrow().clone();
        if notes.get(1..) == Some(&old) && *self.rows.borrow() == page.rows {
            let why = notes.remove(0);
            ask::tell(&self.main.window, "SAM Did Not Change the Setting", &why).await;
        }
        self.show(button, may, &page, &notes);
        self.rows.replace(page.rows);
        self.notes.replace(notes);
        given.future().await;
        self.head.does.set_sensitive(false);
        self.content.set_sensitive(false);
        self.answer.take()
    }

    fn show(self: &Rc<Self>, button: &str, may: &[Grant], page: &Page, notes: &[String]) {
        let aside = self.main.aside();
        self.head
            .asks(page, may.last().map_or("", |grant| &grant.rating));
        let create = "Create the sandbox with the settings below";
        let create = head::main(button, "security-high-symbolic", create);
        ask::call(&create, button);
        create.set_sensitive(false);
        create.connect_clicked(clone!(
            #[weak(rename_to = new)]
            self,
            move |_| {
                new.says("yes".into());
            }
        ));
        while let Some(old) = self.head.does.first_child() {
            self.head.does.remove(&old);
        }
        self.head.does.append(&create);
        let shown = adw::PreferencesPage::new();
        let all = ask::group("What the app may do");
        shown.add(&all);
        let on = |row: &&Row| row.value != "off" && !row.rating.is_empty();
        let mut on: Vec<_> = page.rows.iter().filter(on).collect();
        on.sort_by_key(|row| Reverse(ask::risk(&row.rating)));
        let (mut risky, mut lines) = (vec![], vec![]);
        for row in on {
            let value = row.choices.iter().find(|choice| choice.value == row.value);
            let value = value.map_or(String::new(), |choice| format!(", {}", choice.title));
            let says = format!("{}: {}{value}", ask::rated(&row.rating), row.title);
            // All others say more at the setting itself.
            let words = match ask::risk(&row.rating) {
                0 | 1 => "",
                _ => &row.words,
            };
            let line = ask::row(&says, words);
            if ask::warns(&line, &row.rating) {
                risky.push(row.clone());
            }
            all.add(&line);
            lines.push(line);
        }
        let dangerous = may.iter().any(|grant| ask::risk(&grant.rating) == 3);
        let sure = dangerous.then(ask::sure);
        if let Some(sure) = &sure {
            all.add(sure);
        }
        let about = ask::group("");
        about.add(&ask::row("Not sandboxed yet", &page.says));
        for note in notes {
            let row = ask::row(note, "");
            row.add_prefix(&gtk::Image::from_icon_name("dialog-information-symbolic"));
            about.add(&row);
        }
        shown.add(&about);
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = new)]
            self,
            move |key: &str, value: &str| {
                new.last.replace(key.into());
                new.says(serde_json::json!([key, value]).to_string());
            }
        ));
        let last = self.last.take();
        let rows = Settings {
            main: &self.main,
            rows: &page.rows,
            last: &last,
            rare: &self.rare,
            set: &set,
        };
        let (_, changed) = rows.show(&shown, &|_| {});
        self.content.set_child(Some(&shown));
        self.content.set_sensitive(true);
        self.head.does.set_sensitive(true);
        // What is risky by the change itself stands at the row that was changed.
        let seen = self.seen.borrow();
        let old = |row: &Row| row.key == last || seen.contains(row);
        let new = !risky.iter().all(old);
        let end = lines[..risky.len()].last().filter(|_| new).cloned();
        let top = lines.into_iter().next().map(Cast::upcast);
        if let Some(row) = changed.filter(|_| !new).or(top).filter(|_| !aside) {
            focus(&row);
        }
        let page = self.clone();
        glib::spawn_future_local(async move {
            let _ = ask::calm(&shown).await;
            while end.as_ref().is_some_and(|end| !ask::passed(end)) {
                if shown.root().is_none() {
                    return;
                }
                glib::timeout_future(Duration::from_millis(200)).await;
            }
            page.seen.replace(risky);
            match sure {
                Some(sure) => {
                    let sure = sure.bind_property("active", &create, "sensitive");
                    sure.sync_create().build();
                }
                None => create.set_sensitive(true),
            }
        });
    }
}
