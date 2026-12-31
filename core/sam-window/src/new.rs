// The page of an AppImage that SAM does not have yet. It is a question of
// sam-jail's that stays open: sam-jail unpacked the file, looked at it, and
// waits on this page for the person's word. "Create Sandbox" is their yes to
// exactly what the page shows; a setting they change is an answer too, after
// which sam-jail judges all of it anew and asks again; and going elsewhere is a
// no, by which nothing of the file stays. The page decides nothing: the rows,
// their words and their ratings all come with the question.
//
// All that the app may do stands at the top, the riskiest first. The list below, the
// same as on the page of an app (panel.rs), says more of each, but none of its areas
// folds, and each risky line stands open. Each question has one answer, and the button
// is one question's alone: it waits half a second, and until the person came past each
// risky line that is new to them. What is Dangerous needs a switch turned on first, anew
// each time.

use crate::app::{find, Last, Set};
use crate::ask;
use crate::call::{Grant, Page, Row};
use crate::head::{self, Head};
use crate::panel::{self, Marks};
use crate::starts::{self, Fields};
use crate::undo::{Step, Steps};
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
    // The steps of this page, which end with it; and whether the last answer came by
    // Undo, or by Redo where that is true.
    pub steps: Rc<Steps>,
    by: Cell<Option<bool>>,
    // The setting changed last, the risky ones that the person has seen, and those whose
    // explanation they opened.
    last: RefCell<Last>,
    seen: RefCell<Vec<Row>>,
    opens: Marks,
    fields: Fields,
}

// Opens the page of `file` in place of all that is open, above the start page,
// so that there is a way back. SAM looks at the file meanwhile, until `stop`.
pub fn open(main: &Rc<Main>, file: &Path, stop: &gio::Cancellable) -> Rc<NewPage> {
    let content = adw::Bin::new();
    let (page, head) = head::page(main, &ask::named(file), &content, true);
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
        steps: Rc::default(),
        by: Cell::default(),
        last: RefCell::default(),
        seen: RefCell::default(),
        opens: Marks::default(),
        fields: Fields::default(),
    });
    main.turns();
    main.open.take();
    main.asks(Some(new.clone()));
    let start = main.pages.find_page("start");
    let all: Vec<_> = start.into_iter().chain([page]).collect();
    main.pages.replace(&all);
    main.split.set_show_content(true);
    main.mark();
    new.waits("SAM unpacks the app in a sealed box and looks at it…");
    new
}

impl NewPage {
    // Whether the person has this page before them, or finds it so once they turn back to
    // the page for one app.
    pub fn stays(&self) -> bool {
        self.main.split.shows_content()
            && self.main.pages.visible_page().as_ref() == Some(&self.page)
    }

    // Leads back to this page, from the page for several apps or from the log above it.
    pub fn shows(&self) {
        self.main.turns();
        self.main.pages.pop_to_page(&self.page);
    }

    // Shows what SAM does now, in a row, which can have the keyboard's focus and
    // does nothing.
    pub fn waits(&self, says: &str) {
        self.head.does.set_sensitive(false);
        let row = ask::row(says, "");
        row.add_prefix(&gtk::Spinner::builder().spinning(true).build());
        let shown = panel::Page::new();
        let group = ask::group("");
        group.add(&row);
        shown.add(&group);
        self.content.set_child(Some(&shown.bin));
        self.content.set_sensitive(true);
        if self.main.several().is_none() {
            self.content.child_focus(gtk::DirectionType::TabForward);
            focus(&row);
        }
    }

    // Takes `step` back, or makes it again where that goes `forth`, by one answer, if a
    // question is open.
    pub fn step(&self, step: Step, forth: bool) {
        if self.given.borrow().is_none() {
            return;
        }
        self.by.set(Some(forth));
        self.says(serde_json::json!(step.back).to_string());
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
    // until sam-jail goes on. The button is `button`. Where SAM refused a change, a
    // message says why first.
    pub async fn asks(
        self: &Rc<Self>,
        button: &str,
        may: &[Grant],
        page: Page,
        notes: Vec<String>,
    ) -> String {
        let given = gio::Cancellable::new();
        self.given.replace(Some(given.clone()));
        if !page.refused.is_empty() {
            let title = "SAM Did Not Change the Setting";
            ask::tell(&self.main.window, title, &page.refused).await;
        }
        self.show(button, may, &page, &notes);
        given.future().await;
        self.head.does.set_sensitive(false);
        self.main.greys(&self.content);
        grey(self.head.does.upcast_ref());
        grey(self.content.upcast_ref());
        self.answer.take()
    }

    fn show(self: &Rc<Self>, button: &str, may: &[Grant], page: &Page, notes: &[String]) {
        let last = self.last.take();
        let by = self.by.take();
        if !page.undo.is_empty() {
            by.inspect(|forth| self.steps.drops(*forth));
            let step = Step {
                title: "the new app's settings".into(),
                back: page.undo.clone(),
                is: vec![],
            };
            self.steps.add(step, by);
            self.main.tells();
        }
        // Who changed something by the mouse is here, wherever the keyboard is.
        let aside = last.0.is_empty() && self.main.aside() || self.main.several().is_some();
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
        let all = panel::Page::new();
        let says = format!(
            "SAM proposed the settings below. Adjust them, then click Create Sandbox. {}",
            page.says
        );
        let group = ask::group("");
        group.add(&ask::hint("Not sandboxed yet", &says));
        all.add(&group);
        let on = page.settings.rows.iter().filter(|row| row.risky());
        let on: Vec<_> = on.cloned().collect();
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = new)]
            self,
            move |part: &str, key: &str, _: &[String], value: &str| {
                new.last.replace((key.into(), part.into()));
                new.says(match key {
                    starts::KEY => value.into(),
                    _ => serde_json::json!([key, value]).to_string(),
                });
            }
        ));
        let group = ask::group("");
        let sure = ask::sure(&group, may);
        group.set_visible(sure.is_some());
        let list = panel::List {
            main: &self.main,
            settings: &page.settings,
            notes,
            ids: Some(&[]),
            asks: Some(group.upcast_ref()),
            opens: &self.opens,
            set: &set,
            fields: &self.fields,
            each: &|_| {},
        };
        let (top, risky) = list.shows(&all);
        let shown = all.bin;
        let changed = find(&shown, &last);
        self.content.set_child(Some(&shown));
        self.content.set_sensitive(true);
        // The fields of the start options were on the page before, and grey (starts.rs).
        grey(self.content.upcast_ref());
        // What is risky by the change itself stands in the line that was changed, so it
        // is enough to come past that one.
        let seen = self.seen.borrow();
        let new: Vec<_> = on.iter().filter(|row| !seen.contains(row)).collect();
        let changed = changed.filter(|_| new.iter().all(|row| row.key == last.0));
        // The whole line, of which that is the part that the person used.
        let line = changed.as_ref();
        let line = line.and_then(|part| part.ancestor(gtk::ListBoxRow::static_type()));
        let ends = match line {
            _ if new.is_empty() => vec![],
            Some(line) => vec![line],
            None => risky,
        };
        // What has no line in the list, as it stands in no area, nobody can come past.
        let unseen = |row: &Row| row.area.is_empty() && row.rating != "refused";
        let unseen = on.iter().any(unseen);
        if !aside {
            focus(&changed.unwrap_or(top));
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
            ask::describe(create, says);
        };
        tells(&create, ends.is_empty() && sure.is_none() && !unseen);
        ask::calm(&shown);
        let works = clone!(
            #[weak(rename_to = new)]
            self,
            move |yes| {
                let yes = yes && !unseen;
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
