// The Permission Manager: a page over the whole window for the permissions of several
// apps. On the left stand all apps that SAM has, each with a check mark, its labels
// and how it is, below a search and "Select all"; on the right what the chosen ones
// may do. A narrow window shows the list first, with a button that leads on.
//
// Everything about all apps comes by one call of sam-jail, however many there are, and
// their rows are built only where something in that changed: to choose an app only sets
// check marks, and builds the right side. For one app that is what its own page shows,
// from the same reply. For several it has a row for each value that a setting has among
// them. The page compares no apps and rates nothing: that these are two rows, and how
// risky each is, comes from sam-jail.

use crate::app::{self, Set, Sheet};
use crate::call::{sam, App, Info, Row, Settings};
use crate::left::{sign, text};
use crate::list::{icon, row};
use crate::look::{state, tags, words};
use crate::window::{bar, focus, page, scrolls, Main};
use crate::{ask, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use glib::clone;
use gtk::accessible::Property;
use gtk::{CheckButton, ListBoxRow};
use serde::de::IgnoredAny;
use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::rc::Rc;

pub struct Several {
    main: Rc<Main>,
    pub split: adw::NavigationSplitView,
    pub seeks: gtk::SearchEntry,
    // "Select all", which is about the apps in sight, how many are chosen, and the
    // button that leads to their settings in a narrow window.
    every: CheckButton,
    count: gtk::Label,
    leads: gtk::Button,
    list: gtk::ListBox,
    rows: RefCell<Vec<Line>>,
    // The app that was chosen last, where a range begins; and whether the page sets
    // check marks itself, which is no choice of the person's.
    last: RefCell<String>,
    sets: Cell<bool>,
    pub sheet: Rc<Sheet>,
    // What sam-jail said of all apps, or why it did not.
    info: RefCell<Option<Result<Settings, String>>>,
}

// The row of an app, whose ID is the row's name, and the words that the search finds.
struct Line {
    row: ListBoxRow,
    check: CheckButton,
    words: String,
}

// Opens the page. To leave the page of a new app for it is a no to that one.
pub fn open(main: &Rc<Main>) {
    if main.shown.borrow().is_none() {
        return main.toast("SAM has no list of your apps yet");
    }
    main.leave();
    let header = bar("Permission Manager", "What your sandboxed apps may access");
    header.set_show_back_button(false);
    let back = gtk::Image::from_icon_name("go-previous-symbolic");
    let back = sign(&back, "Back to the AppImages", "win.back");
    header.pack_start(&back);
    let seeks = gtk::SearchEntry::builder()
        .placeholder_text("Search apps")
        .build();
    seeks.update_property(&[Property::Label("Search apps")]);
    let every = CheckButton::builder().child(&text("", &[])).build();
    let count = text("", &["caption", "dim-label"]);
    count.set_xalign(1.0);
    let line = gtk::Box::builder().spacing(8).build();
    line.append(&every);
    line.append(&count);
    let list = gtk::ListBox::builder()
        .css_classes(["boxed-list"])
        .selection_mode(gtk::SelectionMode::None)
        .tab_behavior(gtk::ListTabBehavior::Item)
        .build();
    list.update_property(&[Property::Label("Sandboxed apps")]);
    let left = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .margin_start(12)
        .margin_end(12)
        .margin_top(6)
        .margin_bottom(12)
        .build();
    left.append(&seeks);
    left.append(&line);
    left.append(&list);
    let leads = ask::button("Change _Them", "");
    leads.set_css_classes(&["pill", "suggested-action"]);
    leads.set_halign(gtk::Align::Center);
    leads.set_margin_top(6);
    leads.set_margin_bottom(6);
    let side = adw::ToolbarView::builder().content(&scrolls(&left)).build();
    side.add_bottom_bar(&leads);
    let content = adw::Bin::builder().width_request(300).build();
    let split = adw::NavigationSplitView::builder()
        .css_classes(["sam-several"])
        .sidebar(&adw::NavigationPage::new(&side, "Sandboxed apps"))
        .content(&adw::NavigationPage::new(&content, "Settings"))
        .min_sidebar_width(340.0)
        .max_sidebar_width(10000.0)
        .sidebar_width_fraction(2.0 / 3.0)
        .build();
    let narrow = main.split.bind_property("collapsed", &split, "collapsed");
    narrow.sync_create().build();
    let narrow = split.bind_property("collapsed", &leads, "visible");
    narrow.sync_create().build();
    let page = page("Permission Manager", &split, &header);
    let several = Rc::new(Several {
        main: main.clone(),
        split,
        seeks,
        every,
        count,
        leads,
        list,
        rows: RefCell::default(),
        last: RefCell::default(),
        sets: Cell::default(),
        sheet: Sheet::new(main, &page, &content),
        info: RefCell::default(),
    });
    several.answers();
    main.several.replace(Some(several.clone()));
    // The apps stand there at once, and get their labels with SAM's answer.
    several.list();
    several.chooses();
    main.whole.push(&page);
    several.seeks.grab_focus();
    main.refresh();
}

impl Several {
    // What the search, the keys and the check marks do.
    fn answers(self: &Rc<Self>) {
        self.seeks.connect_search_changed(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| several.seek()
        ));
        self.seeks.connect_stop_search(clone!(
            #[weak(rename_to = several)]
            self,
            move |seeks| match seeks.text().is_empty() {
                true => several.back(),
                false => seeks.set_text(""),
            }
        ));
        self.leads.connect_clicked(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| several.split.set_show_content(true)
        ));
        self.every.connect_toggled(clone!(
            #[weak(rename_to = several)]
            self,
            move |every| {
                if !several.sets.replace(true) {
                    let rows = several.rows.borrow();
                    let shown = rows.iter().filter(|line| line.row.get_visible());
                    shown.for_each(|line| line.check.set_active(every.is_active()));
                    drop(rows);
                    several.chooses();
                }
            }
        ));
        // A click on a row, or Enter, chooses its app alone, with Ctrl turns it beside
        // the others, and with Shift adds all up to it.
        self.list.connect_row_activated(clone!(
            #[weak(rename_to = several)]
            self,
            move |_, row| match several.holds(gdk::ModifierType::CONTROL_MASK) {
                true => several.turns(row),
                false => several.picks(row, !several.holds(gdk::ModifierType::SHIFT_MASK), true),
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
                let row = several.list.focus_child().and_downcast::<ListBoxRow>();
                let row = row.filter(|row| key == gdk::Key::space && row.is_focus());
                row.inspect(|row| several.turns(row)).is_some().into()
            }
        ));
        self.list.add_controller(keys);
    }

    // Whether the person holds `key` down now.
    fn holds(&self, key: gdk::ModifierType) -> bool {
        let seat = self.list.display().default_seat();
        let keys = seat.and_then(|seat| seat.keyboard());
        keys.is_some_and(|keys| keys.modifier_state().contains(key))
    }

    // Turns the check mark of `row`, by which picks() then goes.
    fn turns(&self, row: &ListBoxRow) {
        let rows = self.rows.borrow();
        let check = rows.iter().find(|line| line.row == *row);
        let check = check.map(|line| line.check.clone());
        drop(rows);
        if let Some(check) = check {
            check.set_active(!check.is_active());
        }
    }

    // From the settings in a narrow window to the list, else to the AppImages.
    pub fn back(&self) {
        match self.split.is_collapsed() && self.split.shows_content() {
            true => self.split.set_show_content(false),
            false => {
                self.main.whole.pop();
            }
        }
    }

    // The IDs of the apps that are chosen, also of those that the search hides.
    fn chosen(&self) -> Vec<glib::GString> {
        let rows = self.rows.borrow();
        let chosen = rows.iter().filter(|line| line.check.is_active());
        chosen.map(|line| line.row.widget_name()).collect()
    }

    // The person chose the app of the row `at`, `alone` or beside the others, or took
    // it out, as `on` says. With Shift all in sight from the last one to it get the
    // same.
    fn picks(self: &Rc<Self>, at: &ListBoxRow, alone: bool, on: bool) {
        let rows = self.rows.borrow();
        let place = |id: &str| rows.iter().position(|line| line.row.widget_name() == id);
        let last = place(&self.last.replace(at.widget_name().into()));
        let to = at.index() as usize;
        let range = last.filter(|_| self.holds(gdk::ModifierType::SHIFT_MASK));
        let from = range.unwrap_or(to);
        self.sets.set(true);
        for (at, line) in rows.iter().enumerate() {
            let within = (from.min(to)..=from.max(to)).contains(&at) && line.row.get_visible();
            if within || alone {
                line.check.set_active(within && on);
            }
        }
        drop(rows);
        self.chooses();
    }

    // Shows what is chosen now. The settings of before are grey until then.
    fn chooses(self: &Rc<Self>) {
        self.tells();
        self.sheet.last.take();
        self.sheet.content.set_sensitive(false);
        let several = self.clone();
        glib::spawn_future_local(async move { several.show(&gio::Cancellable::new()).await });
    }

    // Says how many apps are chosen, and what "Select all" would do.
    fn tells(&self) {
        let (rows, chosen) = (self.rows.borrow(), self.chosen().len());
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
        if let Some(label) = self.every.child().and_downcast::<gtk::Label>() {
            label.set_label(&says);
        }
        self.count.set_label(&match chosen {
            0 => String::new(),
            1 => "1 app selected".into(),
            _ => format!("{chosen} apps selected"),
        });
        self.leads.set_sensitive(chosen > 0);
    }

    // Leaves the apps in sight that the search finds.
    fn seek(&self) {
        let seeks = self.seeks.text().trim().to_lowercase();
        for line in &*self.rows.borrow() {
            line.row.set_visible(line.words.contains(&seeks));
        }
        self.tells();
    }

    // Reads what all apps may do, and shows it where something changed. `stop` ends
    // the read.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let mut args = vec!["info".to_owned()];
        if let Some(list) = &*self.main.shown.borrow() {
            args.extend(list.apps.iter().map(|app| app.app.clone()));
        }
        let args: Vec<_> = args.iter().map(OsStr::new).collect();
        let info = match args.len() {
            1 => None,
            _ => Some(sam(&self.main.window, &args, stop).await.map_err(|e| e.why)),
        };
        // A change makes this answer an old one, and is read after it.
        if self.main.asked.get() || self.sheet.changes.get() {
            return;
        }
        if self.sheet.again.take() || *self.info.borrow() != info {
            self.info.replace(info);
            self.list();
            self.show(stop).await;
        }
    }

    // Builds the rows of all apps. The same ones stay chosen, but for those that are
    // gone, and the row that has the keyboard's focus keeps it.
    fn list(self: &Rc<Self>) {
        let (chosen, at) = (self.chosen(), self.main.at(&self.list));
        self.list.remove_all();
        let (shown, info) = (self.main.shown.borrow(), self.info.borrow());
        let mut rows = vec![];
        for app in shown.iter().flat_map(|list| &list.apps) {
            let all = info.iter().flatten().flat_map(|info| &info.rows);
            // Where SAM has one app alone, its rows name none.
            let own = all.filter(|row| row.apps.is_empty() || row.apps.contains(&app.app));
            let own: Vec<&Row> = own.collect();
            let tags = tags(&words(own.iter().copied()));
            let plain = match own.is_empty() || !tags.is_empty() {
                true => "",
                false => "Only a window, nothing else",
            };
            let id = if app.app == app.name { "" } else { &app.app };
            let about = format!("{id}\n{plain}");
            let mut is = vec![];
            if app.running {
                is.push(state("running"));
            }
            if app.is() != "ready" {
                is.push(state(app.is()));
            }
            let cut = gtk::pango::EllipsizeMode::End;
            let (row, all, _) = row(&app.icon, &app.name, cut, about.trim(), &is, &tags);
            let check = CheckButton::builder()
                .active(chosen.iter().any(|id| *id == app.app))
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
                        several.picks(&row, false, check.is_active());
                    }
                }
            ));
            all.prepend(&check);
            row.set_widget_name(&app.app);
            row.set_tooltip_text(Some(&app.shown));
            self.list.append(&row);
            let words = [&app.name[..], &app.app, &app.shown].join("\n");
            rows.push(Line {
                row,
                check,
                words: words.to_lowercase(),
            });
        }
        let (title, says, sign) = match rows.is_empty() {
            true => (
                "No Sandboxed Apps Yet",
                "Create a sandbox for an AppImage first. Its permissions then appear here.",
                ID,
            ),
            false => (
                "No Apps Match",
                "Try another search.",
                "system-search-symbolic",
            ),
        };
        let none = ask::status(title, says, None);
        none.set_icon_name(Some(sign));
        none.add_css_class("compact");
        self.list.set_placeholder(Some(&none));
        self.rows.replace(rows);
        self.seek();
        let rows = self.rows.borrow();
        let at = rows
            .iter()
            .find(|line| at.as_ref() == Some(&line.row.widget_name()));
        at.inspect(|line| focus(&line.row));
    }

    // Shows the settings of the chosen apps. Those of one alone come from what sam-jail
    // says of it, as on its own page: what it says of all has the highest rating of
    // those that share a value, and only the advice that holds for each.
    async fn show(self: &Rc<Self>, stop: &gio::Cancellable) {
        let chosen = self.chosen();
        let alone = match &chosen[..] {
            [id] => {
                let args = ["info".as_ref(), id.as_ref()];
                Some(sam::<Info>(&self.main.window, &args, stop).await)
            }
            _ => None,
        };
        // What the person did meanwhile shows what holds then.
        if self.sheet.changes.get() || self.chosen() != chosen {
            return;
        }
        let shown = adw::PreferencesPage::new();
        let list = self.main.shown.borrow();
        let apps = list.iter().flat_map(|list| &list.apps);
        let apps: Vec<_> = apps
            .filter(|app| chosen.iter().any(|id| *id == app.app))
            .collect();
        let mut changed = None;
        match (alone, &*self.info.borrow(), &apps[..]) {
            (_, _, []) => {
                let says = "Select an app on the left to see what it may access. Select several \
                            apps to compare what they may access.";
                let none = ask::status("Permission Manager", says, None);
                none.set_icon_name(Some(ID));
                none.add_css_class("compact");
                return self.sheet.shows(&none, None, None);
            }
            (Some(Ok(info)), _, [app]) => changed = self.one(&shown, app, &info.settings),
            (Some(Err(e)), ..) => ask::alone(&shown, &warns(&e.why, &chosen[0])),
            (_, Some(Ok(info)), _) => each(&shown, &apps, info),
            (_, Some(Err(why)), _) => ask::alone(&shown, &warns(why, "")),
            _ => {}
        }
        // The keyboard stays on this side if it was here, or if a narrow window shows
        // nothing else.
        let here = self.sheet.content.focus_child().is_some()
            || self.split.is_collapsed() && self.split.shows_content();
        let top = here.then(|| shown.clone().upcast());
        self.sheet.shows(&shown, changed, top);
    }

    // Adds to `shown` the `settings` of the one chosen app, the same as on its own page,
    // and the way there. Gives the row that was changed last, if any.
    fn one(
        self: &Rc<Self>,
        shown: &adw::PreferencesPage,
        app: &App,
        settings: &Settings,
    ) -> Option<gtk::Widget> {
        let head = ask::row(&app.name, "The same settings as on the app's own page.");
        head.add_prefix(&icon(&app.icon, 32));
        let opens = ask::button("Open App _Page", "");
        opens.set_valign(gtk::Align::Center);
        opens.set_can_shrink(true);
        let (main, id) = (self.main.clone(), app.app.clone());
        opens.connect_clicked(move |_| {
            main.whole.pop();
            app::open(&main, &id);
        });
        head.add_suffix(&opens);
        ask::alone(shown, &head);
        if app.running {
            ask::alone(
                shown,
                &warns("The app runs", "Close it to change its settings."),
            );
        }
        says(shown, &[app]);
        // SAM knows nothing of what a broken app may do.
        if settings.rows.is_empty() {
            return None;
        }
        ask::overview(shown, settings, None);
        let (id, last) = (app.app.clone(), self.sheet.last.take());
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = several)]
            self,
            move |key: &str, value: &str| several.set(&id, key, value)
        ));
        let waits = |row: &gtk::Widget| row.set_sensitive(!app.running);
        (self.main).settings(shown, settings, &[], &last, &set, &waits)
    }

    // Has sam-jail change one permission of the app `id`, whose row then gets the
    // keyboard's focus. After a no, or a refusal, the page shows again what holds.
    fn set(self: &Rc<Self>, id: &str, key: &str, value: &str) {
        self.sheet.last.replace(key.to_owned());
        let args = ["set", id, &format!("{key}={value}")];
        let done = self.sheet.runs::<IgnoredAny>(&args);
        let (several, id) = (self.clone(), id.to_owned());
        glib::spawn_future_local(async move {
            let main = &several.main;
            match done.await {
                // What SAM said at the add may hold no more.
                Ok(_) => {
                    main.notes.borrow_mut().remove(&id);
                }
                // Who said no knows.
                Err(e) if e.answer == "needs-yes" => {}
                Err(e) => {
                    let title = format!("SAM Did Not Finish the Change of {id}");
                    ask::tell(&main.window, &title, &e.why).await;
                }
            }
            several.sheet.again.set(true);
            main.refresh();
        });
    }
}

// A row that warns, with what `about` says below it.
fn warns(says: &str, about: &str) -> impl IsA<gtk::Widget> {
    ask::signed("dialog-warning-symbolic", &[], says, about)
}

// Adds to `shown` what SAM says of each of the `apps`, such as why it does not start.
fn says(shown: &adw::PreferencesPage, apps: &[&App]) {
    let all = ask::group("");
    for app in apps.iter().filter(|app| !app.says.is_empty()) {
        all.add(&warns(&app.says, &format!("{}, {}", app.name, app.app)));
        if all.parent().is_none() {
            shown.add(&all);
        }
    }
}

// Adds to `shown` what `info` says of the `apps`, a row for each value that a setting
// has among them, in SAM's groups; but not what belongs to one app alone.
fn each(shown: &adw::PreferencesPage, apps: &[&App], info: &Settings) {
    let all = apps.len();
    let about = "Each row shows one permission and the setting that the apps in that row have. If \
                 the selected apps have different settings for a permission, that permission gets \
                 one row for each setting.";
    shown.add(&ask::leads(&format!("{all} Apps Selected"), about));
    says(shown, apps);
    let (mut title, mut group) = ("", ask::group(""));
    for row in info.rows.iter().filter(|row| row.scope != "app") {
        let has = apps.iter().filter(|app| row.apps.contains(&app.app));
        let now = row.choices.iter().find(|one| one.value == row.value);
        let (many, Some(now)) = (has.count(), now) else {
            continue;
        };
        if many == 0 {
            continue;
        }
        if row.group != title {
            title = &row.group;
            let about = info.groups.iter().find(|about| about.title == title);
            group = ask::leads(title, about.map_or("", |about| &about.line));
            shown.add(&group);
        }
        let says = match many == all {
            true => format!("{} for all {all} selected apps", now.title),
            false => format!("{} for {many} of the {all} selected apps", now.title),
        };
        let risk = if row.risky() { &row.rating } else { "" };
        let line = ask::row(&row.title, &says);
        group.add(&ask::whole(&line, &row.says(), risk));
    }
}
