// "Several Apps", the window's other page, for the permissions of several apps. On the
// left stand all apps that SAM has, each with a check mark and how it is, below the
// person's groups of them (groups.rs), a search and "Select all"; on the right a table with
// what the chosen ones may do (table.rs). A narrow window shows the list first, with a
// button that leads on. The page stays as it is while the person is at the other one, and
// is read anew as they come back.
//
// One call of sam-jail tells what all apps may do, and the page shows of that what is about
// the chosen ones. So to choose an app asks nothing, and the search finds an app also by
// what it may do. The page rates nothing: how risky each row is comes from sam-jail.

use crate::app::{self, Set, Sheet};
use crate::call::{sam, App, Row, Settings};
use crate::groups::Card;
use crate::left::{boxed, column, search, text};
use crate::list::row;
use crate::look::{room, state};
use crate::panel::{gives, Page};
use crate::table::{quoted, Place, Table};
use crate::undo::title;
use crate::window::{bar, focus, folds, foot, page, scrolls, Main};
use crate::{ask, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use glib::clone;
use gtk::accessible::Property;
use gtk::{CheckButton, ListBoxRow};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct Several {
    pub main: Rc<Main>,
    pub split: adw::NavigationSplitView,
    pub card: Card,
    pub seeks: gtk::SearchEntry,
    // The buttons that leave the apps which are so (Line::is).
    are: [gtk::ToggleButton; 4],
    // "Select all", which is about the apps in sight, and its text; how many are
    // chosen, and the button that chooses none; and the one that leads to their settings
    // in a narrow window.
    every: CheckButton,
    all: gtk::Label,
    count: gtk::Label,
    clear: gtk::Button,
    leads: gtk::Button,
    list: gtk::ListBox,
    pub rows: RefCell<Vec<Line>>,
    // The app that was chosen last, where a range begins; and whether the page sets
    // check marks itself, which is no choice of the person's.
    last: RefCell<String>,
    sets: Cell<bool>,
    pub sheet: Rc<Sheet>,
    // What sam-jail said of all apps, or why it did not, once it was asked; and how the
    // person left the table.
    info: RefCell<Option<Result<Settings, String>>>,
    place: Rc<Place>,
}

// The row of an app, whose ID is the row's name, with what the list says of it, and
// what it is found by: whether it runs, has something that the person changed, needs a
// review or may not start; and the words that the search finds.
pub struct Line {
    pub app: App,
    row: ListBoxRow,
    pub check: CheckButton,
    is: [bool; 4],
    words: String,
}

// Makes the page, and puts it beside the other one.
pub fn new(main: &Rc<Main>) -> Rc<Several> {
    let seeks = search("Search apps or permissions");
    let four = room(&[]);
    four.set_justify(adw::JustifyMode::Fill);
    four.set_justify_last_line(true);
    let are = [
        ("Running", "Show only apps that are running now"),
        ("Changed", "Show only apps in which you changed something"),
        (
            "Needs review",
            "Show only apps whose settings you have to confirm first",
        ),
        (
            "May not start",
            "Show only apps that failed at once when they last started, are damaged, or have a \
             changed AppImage",
        ),
    ];
    let are = are.map(|(says, tip)| {
        let one = gtk::ToggleButton::with_label(says);
        one.set_tooltip_text(Some(tip));
        four.append(&one);
        one
    });
    let all = text("", &[]);
    let every = CheckButton::builder().child(&all).build();
    let count = text("", &["caption", "dim-label"]);
    let clear = ask::button("C_lear", "Clear the selection");
    let line = gtk::Box::builder().spacing(8).build();
    line.append(&count);
    line.append(&clear);
    let list = boxed("Sandboxed apps");
    let left = column(6, 12);
    let card = Card::default();
    left.append(&card.all);
    left.append(&text("Apps", &["heading"]));
    left.append(&seeks);
    left.append(&four);
    left.append(&every);
    left.append(&line);
    left.append(&list);
    let leads = ask::button("Change _Them", "");
    leads.set_css_classes(&["pill", "suggested-action", "sam-leads"]);
    let side = adw::ToolbarView::builder().content(&scrolls(&left)).build();
    side.add_bottom_bar(&leads);
    let content = adw::Bin::new();
    let page = page("Settings", &content, &bar());
    let split = adw::NavigationSplitView::builder()
        .sidebar(&adw::NavigationPage::new(&side, "Sandboxed apps"))
        .content(&page)
        .min_sidebar_width(280.0)
        .max_sidebar_width(280.0)
        .build();
    main.split
        .bind_property("collapsed", &split, "collapsed")
        .sync_create()
        .build();
    split
        .bind_property("collapsed", &leads, "visible")
        .sync_create()
        .build();
    page.child().inspect(|view| folds(&split, view));
    side.add_bottom_bar(&foot(&main.stack, &split));
    (main.stack).add_titled_with_icon(&split, None, "Several Apps", "view-app-grid-symbolic");
    let several = Rc::new(Several {
        main: main.clone(),
        split,
        card,
        seeks,
        are,
        every,
        all,
        count,
        clear,
        leads,
        list,
        rows: RefCell::default(),
        last: RefCell::default(),
        sets: Cell::default(),
        sheet: Sheet::new(main, &page, &content),
        info: RefCell::default(),
        place: Rc::default(),
    });
    several.answers();
    several.grouped();
    several
}

impl Several {
    // What the search, the keys and the check marks do.
    fn answers(self: &Rc<Self>) {
        self.seeks.connect_search_changed(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| several.seek()
        ));
        self.seeks.connect_stop_search(|seeks| seeks.set_text(""));
        for one in &self.are {
            one.connect_toggled(clone!(
                #[weak(rename_to = several)]
                self,
                move |_| several.seek()
            ));
        }
        // The keyboard goes along, at once. Where the toolkit has taken it there already, one
        // more step would lead past the first row.
        self.leads.connect_clicked(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| {
                several.split.set_show_content(true);
                let content = &several.sheet.content;
                if content.focus_child().is_none() {
                    content.child_focus(gtk::DirectionType::TabForward);
                }
            }
        ));
        self.every.connect_toggled(clone!(
            #[weak(rename_to = several)]
            self,
            move |every| {
                if !several.sets.get() {
                    let on = every.is_active();
                    several.chooses(|line| match line.row.get_visible() {
                        true => on,
                        false => line.check.is_active(),
                    });
                }
            }
        ));
        self.clear.connect_clicked(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| {
                // The button is grey after that, and cannot keep the keyboard.
                several.seeks.grab_focus();
                several.chooses(|_| false);
            }
        ));
        // A click on a row, or Enter, chooses its app alone, with Ctrl turns it beside
        // the others, and with Shift adds all up to it.
        self.list.connect_row_activated(clone!(
            #[weak(rename_to = several)]
            self,
            move |_, row| {
                let turns = several.holds(gdk::ModifierType::CONTROL_MASK);
                let adds = several.holds(gdk::ModifierType::SHIFT_MASK);
                several.picks(row, !turns && !adds, (!turns).then_some(true));
            }
        ));
        // Who presses a key or clicks while the settings are grey goes elsewhere, also in the
        // bar, where the Tab key leads first then: the row of the last change does not take
        // the keyboard from there any more. A key in a question is none of these.
        let clicks = gtk::GestureClick::builder()
            .propagation_phase(gtk::PropagationPhase::Capture)
            .build();
        clicks.connect_pressed(clone!(
            #[weak(rename_to = sheet)]
            self.sheet,
            move |_, _, _, _| {
                sheet.last.take();
            }
        ));
        // The space bar on a row does what a click on its check mark does.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(clone!(
            #[weak(rename_to = several)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                several.sheet.last.take();
                let row = several.list.focus_child().and_downcast::<ListBoxRow>();
                row.filter(|row| key == gdk::Key::space && row.is_focus())
                    .inspect(|row| several.picks(row, false, None))
                    .is_some()
                    .into()
            }
        ));
        if let Some(whole) = self.main.window.content() {
            whole.add_controller(clicks);
            whole.add_controller(keys);
        }
    }

    // Whether the person holds `key` down now.
    fn holds(&self, key: gdk::ModifierType) -> bool {
        let seat = self.list.display().default_seat();
        seat.and_then(|seat| seat.keyboard())
            .is_some_and(|keys| keys.modifier_state().contains(key))
    }

    // The IDs of the apps that are chosen, also of those that a filter hides, or of
    // `all`.
    pub fn ids(&self, all: bool) -> Vec<String> {
        let rows = self.rows.borrow();
        rows.iter()
            .filter(|line| all || line.check.is_active())
            .map(|line| line.app.app.clone())
            .collect()
    }

    // The person chose the app of the row `at`, `alone` or beside the others, or took
    // it out, as `on` says; without that it turns. With Shift all in sight from the
    // last one to it get the same.
    fn picks(self: &Rc<Self>, at: &ListBoxRow, alone: bool, on: Option<bool>) {
        let last = self.last.replace(at.widget_name().into());
        let rows = self.rows.borrow();
        let to = at.index() as usize;
        let on = on.unwrap_or(!rows[to].check.is_active());
        let last = rows.iter().position(|line| line.row.widget_name() == last);
        drop(rows);
        let range = last.filter(|_| self.holds(gdk::ModifierType::SHIFT_MASK));
        let from = range.unwrap_or(to);
        let range = from.min(to)..=from.max(to);
        self.chooses(|line| {
            match range.contains(&(line.row.index() as usize)) && line.row.get_visible() {
                true => on,
                false => !alone && line.check.is_active(),
            }
        });
    }

    // Has the apps chosen that are so, and shows what they may do.
    pub fn chooses(self: &Rc<Self>, is: impl Fn(&Line) -> bool) {
        self.sets.set(true);
        for line in &*self.rows.borrow() {
            line.check.set_active(is(line));
        }
        self.tells();
        self.sheet.last.take();
        // After a change that is under way all is read and shown anew.
        if self.main.changes.get() == 0 {
            self.show(false);
        }
    }

    // Says how many apps are chosen, and how many of these no longer stand in sight, as a
    // change is about them too. A screen reader hears it once it changes. Also says what
    // "Select all" would do, and which group they are.
    fn tells(self: &Rc<Self>) {
        let (rows, chosen) = (self.rows.borrow(), self.ids(false).len());
        let shown = rows.iter().filter(|line| line.row.get_visible());
        let many = shown.clone().count();
        let now = shown.filter(|line| line.check.is_active()).count();
        let says = match many {
            1 => "Select this app".into(),
            _ if many == rows.len() => format!("Select all {many} apps"),
            _ => format!("Select all {many} apps shown"),
        };
        self.sets.set(true);
        self.every.set_active(many > 0 && now == many);
        self.every.set_inconsistent(0 < now && now < many);
        self.sets.set(false);
        self.every.set_sensitive(many > 0);
        self.every.update_property(&[Property::Label(&says)]);
        self.all.set_label(&says);
        let mut says = match chosen {
            0 => "No app selected".into(),
            1 => "1 app selected".into(),
            _ => format!("{chosen} apps selected"),
        };
        if chosen > now {
            says += &format!(", {} of them hidden", chosen - now);
        }
        if self.count.label() != says {
            self.count.set_label(&says);
            let calm = gtk::AccessibleAnnouncementPriority::Medium;
            self.list.announce(&says, calm);
        }
        self.clear.set_sensitive(chosen > 0);
        self.leads.set_sensitive(chosen > 0);
        // But not beneath the name that the person types for one, while there are apps for it.
        let types = |at: gtk::Widget| at.is::<gtk::Text>() && at.is_ancestor(&self.card.all);
        if chosen < 2 || !self.main.keyboard().is_some_and(types) {
            self.grouped();
        }
    }

    // Leaves the apps in sight that the search finds and that pass each filter.
    fn seek(self: &Rc<Self>) {
        let seeks = self.seeks.text().trim().to_lowercase();
        for line in &*self.rows.borrow() {
            let mut are = self.are.iter().zip(line.is);
            let fits = are.all(|(one, is)| is || !one.is_active());
            line.row.set_visible(fits && line.words.contains(&seeks));
        }
        self.tells();
    }

    // Reads what all apps may do, and shows everything anew where something changed, or
    // was not shown to its end. `stop` ends the read. Where SAM can show none of them,
    // their rows say how each is.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let ids = self.ids(true);
        let mut info = None;
        if !ids.is_empty() {
            let args = [&["info".into()], &ids[..]].concat();
            let all = sam::<Settings>(&self.main.window, &args, stop).await;
            info = Some(all.map_err(|e| e.why));
        }
        // A change makes this answer an old one, and is read after it.
        if stop.is_cancelled() || self.main.asked.get() || self.main.changes.get() > 0 {
            return;
        }
        // Where SAM has one app alone, the rows name none.
        if let (Some(Ok(info)), [_]) = (&mut info, &ids[..]) {
            info.rows
                .iter_mut()
                .for_each(|row| row.apps.clone_from(&ids));
        }
        if self.sheet.again.get() || *self.info.borrow() != info {
            self.info.replace(info);
            // The row that has the keyboard gets it back only once the list is drawn.
            let nowhere = self.main.keyboard().is_none();
            self.list();
            self.show(nowhere);
        }
    }

    // Builds the rows of all apps. The same ones stay chosen, but for those that are
    // gone, and the row that has the keyboard's focus keeps it. While the window has no
    // list of the apps, as after a read that failed, all stays as it is.
    pub fn list(self: &Rc<Self>) {
        let (shown, info) = (self.main.shown.borrow(), self.info.borrow());
        let Some(shown) = &*shown else {
            let none = text("SAM has no list of your apps yet", &["sam-text"]);
            return self.list.set_placeholder(Some(&none));
        };
        let (chosen, at) = (self.ids(false), self.main.at(&self.list));
        self.list.remove_all();
        let mut rows = vec![];
        for app in &shown.apps {
            let all = info.iter().flatten().flat_map(|info| &info.rows);
            let own: Vec<_> = all.filter(|row| row.apps.contains(&app.app)).collect();
            let has = own.iter().filter(|row| gives(row));
            let plain = match own.is_empty() || has.clone().any(|row| !row.usual) {
                true => "",
                false => "Only the usual",
            };
            let id = if app.app == app.name { "" } else { &app.app };
            let mut is = vec![];
            if app.running {
                is.push(state("running"));
            }
            if app.is() != "ready" {
                is.push(state(app.is()));
            }
            let (about, cut) = (format!("{id}\n{plain}"), gtk::pango::EllipsizeMode::End);
            let (row, all, _) = row(&app.icon, &app.name, cut, about.trim(), &is);
            let check = CheckButton::builder()
                .active(chosen.contains(&app.app))
                .valign(gtk::Align::Center)
                .build();
            let name = format!("Select {}, {}", app.name, app.app);
            check.update_property(&[Property::Label(&name)]);
            check.connect_toggled(clone!(
                #[weak(rename_to = several)]
                self,
                #[weak]
                row,
                move |check| {
                    if !several.sets.get() {
                        several.picks(&row, false, Some(check.is_active()));
                    }
                }
            ));
            all.prepend(&check);
            row.set_widget_name(&app.app);
            row.set_tooltip_text(Some(&app.shown));
            self.list.append(&row);
            if at.as_ref().is_some_and(|at| *at == app.app) {
                focus(&row);
            }
            let state = &app.state[..];
            let fails = app.failed || matches!(state, "broken" | "add-again");
            let mut words = vec![&app.name[..], &app.app, &app.shown];
            words.extend(has.map(|row| &row.title[..]));
            let changed = own.iter().any(|row| row.changed);
            rows.push(Line {
                app: app.clone(),
                row,
                check,
                is: [app.running, changed, state == "review", fails],
                words: words.join("\n").to_lowercase(),
            });
        }
        let says = "Create a sandbox for an AppImage first. Its permissions then appear here.";
        let none = match rows.is_empty() {
            true => none("No Sandboxed Apps Yet", says, ID),
            false => none(
                "No Apps Match",
                "Try another search, or turn a filter off.",
                "system-search-symbolic",
            ),
        };
        self.list.set_placeholder(Some(&none));
        self.rows.replace(rows);
        self.seek();
    }

    // Shows the settings of the chosen apps, however many there are, and above them what
    // SAM leaves out. The keyboard comes to them if it was `nowhere`, as after a button of
    // the bar turned grey.
    pub fn show(self: &Rc<Self>, nowhere: bool) {
        let (chosen, info) = (self.ids(false), self.info.borrow());
        let bare = |title: &str, says: &str| {
            (self.sheet).shows(&none(title, says, ID), None, None);
        };
        let info = match &*info {
            _ if chosen.is_empty() => {
                let says = "Select an app on the left to see what it may access. Select several \
                            to compare them, and to change them together.";
                return bare("Several Apps", says);
            }
            None => {
                bare("SAM Looks at Your Apps…", "");
                return self.sheet.again.set(true);
            }
            Some(Err(why)) => return bare("SAM Cannot Show the Settings", why),
            Some(Ok(info)) => of(info, &chosen),
        };
        let last = self.sheet.place();
        let rows = self.rows.borrow();
        let mut apps: Vec<App> = vec![];
        for line in rows.iter().filter(|line| line.check.is_active()) {
            let mut app = line.app.clone();
            if rows.iter().filter(|one| one.app.name == app.name).count() > 1 {
                app.name = format!("{} ({})", app.name, app.app);
            }
            apps.push(app);
        }
        drop(rows);
        let page = Page::wide(888.max(400 + 88 * apps.len() as i32));
        let warns = ask::group("");
        let warn = |says: &str, about: &str| {
            let row = ask::signed("dialog-warning-symbolic", &[], says, about);
            warns.add(&row);
            row
        };
        let runs = apps.iter().filter(|app| app.running);
        let runs: Vec<_> = runs.map(quoted).collect();
        if !runs.is_empty() {
            let runs = runs.join(", ");
            warn(
                &format!("SAM leaves these out until you close them: {runs}"),
                "",
            );
        }
        // SAM knows nothing of what a broken app may do, for example: it has no column, whose
        // head would lead to its page.
        let known = |app: &App| info.rows.iter().any(|row| row.apps.contains(&app.app));
        for app in &apps {
            let says = match &app.says[..] {
                "" if known(app) => continue,
                "" => "SAM cannot tell what this app may do",
                says => says,
            };
            let row = warn(says, &format!("{}, {}", app.name, app.app));
            let (main, id) = (self.main.clone(), app.app.clone());
            ask::goes(&row, &format!("Open the page of {}", app.name), move || {
                main.turns();
                app::open(&main, &id);
            });
        }
        let (mut top, mut changed) = (None, None);
        if !runs.is_empty() || apps.iter().any(|app| !app.says.is_empty() || !known(app)) {
            page.add(&warns);
            top = Some(warns.upcast());
        }
        let apps: Vec<_> = apps.iter().filter(|app| known(app)).cloned().collect();
        if !apps.is_empty() {
            // Also those without a column: SAM says why it leaves one out.
            let all = chosen.clone();
            let set: Set = Rc::new(clone!(
                #[weak(rename_to = several)]
                self,
                move |part: &str, key: &str, apps: &[String], value: &str| {
                    let apps = if apps.is_empty() { &all } else { apps };
                    several.set(part, key, apps, value);
                }
            ));
            let only = clone!(
                #[weak(rename_to = several)]
                self,
                move |ids: &[String]| several.chooses(|line| ids.contains(&line.app.app))
            );
            let table = Table {
                main: &self.main,
                group: self.group(),
                apps: &apps,
                settings: &info,
                place: &self.place,
                opens: &self.sheet.opens,
                last: &last,
                set: &set,
                only: Rc::new(only),
            };
            let first;
            (first, changed) = table.shows(&page);
            top = top.or(first);
            let waits = |row: &gtk::Widget| row.set_sensitive(!table.still());
            let [block, like] = (self.main).block(&chosen, &set, &waits);
            page.add(&block);
            changed = changed.or((last.0 == "like").then_some(like));
        }
        // A grey row cannot have the keyboard.
        changed = changed.filter(WidgetExt::get_sensitive);
        // The next read may come before the keyboard is there.
        if let Some(row) = &changed {
            self.sheet.last.replace(last.clone());
            row.connect_has_focus_notify(clone!(
                #[weak(rename_to = sheet)]
                self.sheet,
                move |row| {
                    if row.has_focus() {
                        sheet.last.take();
                    }
                }
            ));
        }
        // The keyboard stays on this side if it was here, also where a change left no
        // row of its setting, or if a narrow window shows nothing else.
        let here = !last.0.is_empty()
            || self.sheet.content.focus_child().is_some()
            || match self.split.is_collapsed() {
                true => self.split.shows_content(),
                false => nowhere,
            };
        (self.sheet).shows(&page.bin, changed, top.filter(|_| here));
    }

    // Sets one permission of the `apps`, by one question, if any. The `part` of its line that
    // the person used then gets the keyboard's focus. SAM itself leaves out the apps that run.
    fn set(&self, part: &str, key: &str, apps: &[String], value: &str) {
        let info = self.info.borrow();
        let info = info.as_ref().and_then(|info| info.as_ref().ok());
        let about = title(info.map_or(&[], |info| &info.rows), key, value);
        let words = [apps, &[format!("{key}={value}")]].concat();
        self.sheet.last.replace((key.into(), part.into()));
        (self.main).alters(Some(self.sheet.clone()), words, about, None, None);
    }
}

// What stands where nothing else does.
fn none(title: &str, says: &str, sign: &str) -> impl IsA<gtk::Widget> {
    let none = ask::status(title, says, None);
    none.set_icon_name(Some(sign));
    none.add_css_class("compact");
    none
}

// What `info` says of the permissions of the apps `ids`. A folder that none of them has in
// its list has no row.
fn of(info: &Settings, ids: &[String]) -> Settings {
    let mut all = info.clone();
    for row in &mut all.rows {
        row.apps.retain(|app| ids.contains(app));
    }
    (all.rows).retain(|row| !row.apps.is_empty());
    let has = |one: &&Row| !one.value.is_empty();
    let has = all.rows.iter().filter(has).map(|one| one.key.clone());
    let has: Vec<_> = has.collect();
    (all.rows).retain(|row| !row.key.starts_with("folder:/") || has.contains(&row.key));
    all
}
