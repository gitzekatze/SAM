// The page of an AppImage that SAM does not have yet. It is a question of
// sam-jail's that stays open: sam-jail unpacked the file, looked at it, and
// waits on this page for the person's word. "Create Sandbox" is their yes to
// exactly what the page shows; a setting they change is an answer too, after
// which sam-jail judges all of it anew and asks again; and going elsewhere is a
// no, by which nothing of the file stays. The page decides nothing: the rows,
// their words and their ratings all come with the question.
//
// All that the app may do stands at the top, the riskiest first: a line for each
// risky thing, in SAM's words, and one that names all of each other rating, so
// that nobody faces a wall of text. The settings below say more of each. Each
// question has one answer, and the button is one question's alone: it waits
// half a second, and until the person came past each risky line that is new to
// them. What is Dangerous needs a switch turned on first, anew each time.

use crate::app::Set;
use crate::ask;
use crate::call::{Grant, Page, Row};
use crate::head::{self, Head};
use crate::window::{focus, grey, Main};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub struct NewPage {
    main: Rc<Main>,
    pub file: PathBuf,
    page: adw::NavigationPage,
    head: Head,
    content: adw::Bin,
    // Ends sam-jail, as long as it asks nothing.
    stop: gio::Cancellable,
    // Whether the person left this page before a yes.
    pub left: Cell<bool>,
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
        left: Cell::default(),
        answer: RefCell::default(),
        given: RefCell::default(),
        rows: RefCell::default(),
        notes: RefCell::default(),
        last: RefCell::default(),
        seen: RefCell::default(),
    });
    main.rare.set(false);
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
        let shown = adw::PreferencesPage::new();
        ask::alone(&shown, &row);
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
        self.left.set(true);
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
        let given = gio::Cancellable::new();
        self.given.replace(Some(given.clone()));
        let same = notes.get(1..) == Some(&self.notes.borrow()[..]);
        if same && *self.rows.borrow() == page.rows {
            let why = notes.remove(0);
            ask::tell(&self.main.window, "SAM Did Not Change the Setting", &why).await;
        }
        self.show(button, may, &page, &notes);
        self.rows.replace(page.rows);
        self.notes.replace(notes);
        given.future().await;
        self.head.does.set_sensitive(false);
        self.content.set_sensitive(false);
        grey(self.head.does.upcast_ref());
        grey(self.content.upcast_ref());
        self.answer.take()
    }

    fn show(self: &Rc<Self>, button: &str, may: &[Grant], page: &Page, notes: &[String]) {
        let last = self.last.take();
        // Who changed something by the mouse is here, wherever the keyboard is.
        let aside = last.is_empty() && self.main.aside();
        self.head
            .asks(page, may.last().map_or("", |grant| &grant.rating));
        let create = head::main(button, "security-high-symbolic", "");
        ask::call(&create, button);
        // Rather than make the page wider than the window. Its tooltip and its name
        // for a screen reader stay whole.
        if let Some(says) = create.child().and_downcast::<adw::ButtonContent>() {
            says.set_can_shrink(true);
        }
        create.set_sensitive(false);
        create.connect_clicked(clone!(
            #[weak(rename_to = new)]
            self,
            move |_| {
                new.says("yes".into());
            }
        ));
        let does = &self.head.does;
        while let Some(old) = does.first_child() {
            does.remove(&old);
        }
        does.append(&create);
        does.set_sensitive(true);
        let shown = adw::PreferencesPage::new();
        // The icon is a light bulb.
        let hint = |says: &str, below: &str| {
            ask::alone(
                &shown,
                &ask::signed("dialog-information-symbolic", says, below),
            );
        };
        let says = format!(
            "SAM proposed the settings below. Adjust them, then click Create Sandbox. {}",
            page.says
        );
        hint("Not sandboxed yet", &says);
        let all = ask::leads(
            "Overview",
            "How much this app can reach with the settings below.",
        );
        shown.add(&all);
        let what = |row: &Row| {
            let mut what = row.title.clone();
            // A switch, which has two choices, says enough by its name.
            let list = row.choices.iter().filter(|_| row.choices.len() > 2);
            for one in list.filter(|one| one.value == row.value) {
                what += &format!(" ({})", one.title.to_lowercase());
            }
            what
        };
        let on = |row: &&Row| row.value != "off" && !row.rating.is_empty();
        let mut on: Vec<_> = page.rows.iter().filter(on).cloned().collect();
        on.sort_by_key(|row| 3 - ask::risk(&row.rating));
        // A line for each risky thing, and one for all of each other rating.
        let line = |same: &[Row]| {
            let what: Vec<_> = same.iter().map(what).collect();
            let (rating, what) = (&same[0].rating, what.join(", "));
            match ask::risk(rating) {
                0 | 1 => ask::line(&all, rating, "", &what),
                _ => ask::line(&all, rating, &what, &same[0].words),
            }
        };
        let same = |a: &Row, b: &Row| a.rating == b.rating && ask::risk(&a.rating) < 2;
        let mut lines: Vec<_> = on.chunk_by(same).map(line).collect();
        let top = lines.first().cloned();
        on.retain(|row| ask::risk(&row.rating) > 1);
        lines.truncate(on.len());
        let sure = ask::sure(&all, may);
        notes.iter().for_each(|note| hint(note, ""));
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = new)]
            self,
            move |key: &str, value: &str| {
                new.last.replace(key.into());
                new.says(serde_json::json!([key, value]).to_string());
            }
        ));
        let (_, changed) = self.main.settings(&shown, &page.rows, &last, &set, &|_| {});
        self.content.set_child(Some(&shown));
        self.content.set_sensitive(true);
        // What is risky by the change itself stands at the row that was changed,
        // too, so it is enough to come past that one.
        let seen = self.seen.borrow();
        let new: Vec<_> = on.iter().filter(|row| !seen.contains(row)).collect();
        let changed = changed.filter(|_| new.iter().all(|row| row.key == last));
        let ends = match &changed {
            _ if new.is_empty() => vec![],
            Some(row) => vec![row.clone()],
            None => lines,
        };
        if let Some(row) = changed.or(top).filter(|_| !aside) {
            focus(&row);
        }
        // Its button says what it does, or what has to come before that.
        let tells = |create: &gtk::Button, works: bool| {
            let says = match works {
                true => "Create the sandbox with the settings below",
                false => {
                    "First look through everything rated Think twice or Dangerous. What is \
                     Dangerous also needs its switch."
                }
            };
            create.set_tooltip_text(Some(says));
            create.update_property(&[gtk::accessible::Property::Description(says)]);
        };
        tells(&create, ends.is_empty() && sure.is_none());
        ask::calm(&shown);
        let works = clone!(
            #[weak(rename_to = new)]
            self,
            move |yes| {
                new.seen.replace(on.clone());
                tells(&create, yes);
                // Not after an answer that came within the half second: the page is
                // grey then.
                let asks = create.parent().is_some_and(|does| does.is_sensitive());
                create.set_sensitive(yes && asks);
            }
        );
        ask::gate(&shown, ends, false, sure, works);
    }
}
