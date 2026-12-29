// The Permission Manager: a page over the whole window for the permissions of several
// apps. On the left stand all apps that SAM has, each with a check mark, its labels
// and how it is, below a search and "Select all"; on the right what the chosen ones
// may do. A narrow window shows the list first, with a button that leads on.
//
// One call of sam-jail tells the labels of all apps, and their rows are built only
// where something in that changed: to choose an app only sets check marks. A second
// call tells all of the right side, about the chosen apps alone, whether that is one
// or fifty. It is the page of an app (Main::settings), but with a row for each value
// that a setting has among them. The page compares no apps and rates nothing: that
// these are two rows, and how risky each is, comes from sam-jail.

use crate::app::{self, Last, Set, Sheet};
use crate::call::{sam, App, Changed, Settings};
use crate::left::{boxed, column, search, sign, text};
use crate::list::{icon, row};
use crate::look::{room, state, tags, words, Tag};
use crate::window::{bar, focus, page, scrolls, Main};
use crate::{ask, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use glib::clone;
use gtk::accessible::Property;
use gtk::{CheckButton, ListBoxRow};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

pub struct Several {
    main: Rc<Main>,
    pub split: adw::NavigationSplitView,
    pub seeks: gtk::SearchEntry,
    // The buttons that leave the apps which are so (Line::is), and those for each
    // label. The labels of these that are on: whether an app has it, or must not.
    are: [gtk::ToggleButton; 3],
    marks: adw::WrapBox,
    wants: RefCell<BTreeMap<String, bool>>,
    // "Select all", which is about the apps in sight, and its text; how many are
    // chosen; and the button that leads to their settings in a narrow window.
    every: CheckButton,
    all: gtk::Label,
    count: gtk::Label,
    leads: gtk::Button,
    list: gtk::ListBox,
    rows: RefCell<Vec<Line>>,
    // The app that was chosen last, where a range begins; and whether the page sets
    // check marks itself, which is no choice of the person's.
    last: RefCell<String>,
    sets: Cell<bool>,
    pub sheet: Rc<Sheet>,
    // What sam-jail said of all apps, and what ends the read about the chosen ones.
    info: RefCell<Option<Settings>>,
    stop: RefCell<gio::Cancellable>,
}

// The row of an app, whose ID is the row's name, with what the list says of it, and
// what it is found by: whether it runs, needs a review or may not start; the words of
// its labels, unless SAM cannot tell what it may do; and the words that the search
// finds.
struct Line {
    app: App,
    row: ListBoxRow,
    check: CheckButton,
    is: [bool; 3],
    tags: Option<Vec<String>>,
    words: String,
}

// Opens the page. To leave the page of a new app for it is a no to that one.
pub fn open(main: &Rc<Main>) {
    if main.several.borrow().is_some() {
        return;
    }
    if main.shown.borrow().is_none() {
        return main.toast("SAM has no list of your apps yet");
    }
    main.leave();
    let says = "What your sandboxed apps may access. Select several to change them together.";
    let header = bar("Permission Manager", says);
    header.set_show_back_button(false);
    header.pack_start(&sign(
        "go-previous-symbolic",
        "Back to the AppImages",
        "win.back",
    ));
    let seeks = search("Search apps");
    let three = room(&[]);
    three.set_justify(adw::JustifyMode::Fill);
    three.set_justify_last_line(true);
    let are = [
        ("Running", "Show only apps that are running now"),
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
        three.append(&one);
        one
    });
    let marks = room(&[]);
    let all = text("", &[]);
    let every = CheckButton::builder().child(&all).build();
    let count = text("", &["caption", "dim-label"]);
    count.set_xalign(1.0);
    let line = gtk::Box::builder().spacing(8).build();
    line.append(&every);
    line.append(&count);
    let list = boxed("Sandboxed apps");
    let left = column(6, 12);
    left.append(&seeks);
    left.append(&three);
    left.append(&marks);
    left.append(&line);
    left.append(&list);
    let leads = ask::button("Change _Them", "");
    leads.set_css_classes(&["pill", "suggested-action", "sam-leads"]);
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
    main.split
        .bind_property("collapsed", &split, "collapsed")
        .sync_create()
        .build();
    split
        .bind_property("collapsed", &leads, "visible")
        .sync_create()
        .build();
    let page = page("Permission Manager", &split, &header);
    let several = Rc::new(Several {
        main: main.clone(),
        split,
        seeks,
        are,
        marks,
        wants: RefCell::default(),
        every,
        all,
        count,
        leads,
        list,
        rows: RefCell::default(),
        last: RefCell::default(),
        sets: Cell::default(),
        sheet: Sheet::new(main, &page, &content),
        info: RefCell::default(),
        stop: RefCell::default(),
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
        for one in &self.are {
            one.connect_toggled(clone!(
                #[weak(rename_to = several)]
                self,
                move |_| several.seek()
            ));
        }
        // The keyboard goes along, at once.
        self.leads.connect_clicked(clone!(
            #[weak(rename_to = several)]
            self,
            move |_| {
                several.split.set_show_content(true);
                (several.sheet.content).child_focus(gtk::DirectionType::TabForward);
            }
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
            move |_, row| {
                let turns = several.holds(gdk::ModifierType::CONTROL_MASK);
                let adds = several.holds(gdk::ModifierType::SHIFT_MASK);
                several.picks(row, !turns && !adds, (!turns).then_some(true));
            }
        ));
        // Who presses a key or clicks while the settings are grey goes elsewhere: the
        // row of the last change does not take the keyboard from there any more.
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
        self.sheet.page.add_controller(clicks);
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
        self.sheet.page.add_controller(keys);
    }

    // Whether the person holds `key` down now.
    fn holds(&self, key: gdk::ModifierType) -> bool {
        let seat = self.list.display().default_seat();
        seat.and_then(|seat| seat.keyboard())
            .is_some_and(|keys| keys.modifier_state().contains(key))
    }

    // From the settings in a narrow window to the list, else to the AppImages.
    pub fn back(&self) {
        if self.split.is_collapsed() && self.split.shows_content() {
            self.split.set_show_content(false);
        } else {
            self.main.whole.pop();
        }
    }

    // The IDs of the apps that are chosen, also of those that a filter hides, or of
    // `all`.
    fn ids(&self, all: bool) -> Vec<String> {
        let rows = self.rows.borrow();
        rows.iter()
            .filter(|line| all || line.check.is_active())
            .map(|line| line.app.app.clone())
            .collect()
    }

    // What the list says of the apps `ids`.
    pub fn apps(&self, ids: &[String]) -> Vec<App> {
        let rows = self.rows.borrow();
        rows.iter()
            .map(|line| &line.app)
            .filter(|app| ids.contains(&app.app))
            .cloned()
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

    // Shows what is chosen now. The settings of before are grey until then, and no
    // answer about them comes any more. Where the person ends a read that takes long,
    // the page is read once more, as it would stay grey.
    fn chooses(self: &Rc<Self>) {
        self.tells();
        self.sheet.last.take();
        self.sheet.content.set_sensitive(false);
        let several = self.clone();
        let (stop, ends) = self.main.late("SAM still looks at your apps…");
        self.stop.replace(stop.clone()).cancel();
        glib::spawn_future_local(async move {
            several.show(&stop).await;
            if ends() && *several.stop.borrow() == stop {
                several.sheet.again.set(true);
                several.main.refresh();
            }
        });
    }

    // Says how many apps are chosen, and how many of these no longer stand in sight, as a
    // change is about them too. A screen reader hears it once it changes. Also says what
    // "Select all" would do.
    fn tells(&self) {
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
            0 => String::new(),
            1 => "1 app selected".into(),
            _ => format!("{chosen} apps selected"),
        };
        if chosen > now {
            says += &format!(", {} of them hidden", chosen - now);
        }
        if self.count.label() != says {
            self.count.set_label(&says);
            let hears = if chosen == 0 {
                "No app selected"
            } else {
                &says
            };
            let calm = gtk::AccessibleAnnouncementPriority::Medium;
            self.list.announce(hears, calm);
        }
        self.leads.set_sensitive(chosen > 0);
    }

    // Leaves the apps in sight that the search finds and that pass each filter.
    fn seek(&self) {
        let seeks = self.seeks.text().trim().to_lowercase();
        let wants = self.wants.borrow();
        for line in &*self.rows.borrow() {
            let mut are = self.are.iter().zip(line.is);
            let has = |tags: &Vec<String>| wants.iter().all(|(tag, on)| tags.contains(tag) == *on);
            let fits = are.all(|(one, is)| is || !one.is_active())
                && (wants.is_empty() || line.tags.as_ref().is_some_and(has));
            line.row.set_visible(fits && line.words.contains(&seeks));
        }
        self.tells();
    }

    // Builds a button for each label `all` that some app has. Pressed, it leaves the
    // apps that have it; once more, the others; and then all again. One that is on
    // stays so, and the one that has the keyboard's focus keeps it.
    fn filters(self: &Rc<Self>, all: &[Tag]) {
        let at = self.marks.focus_child().map(|one| one.widget_name());
        while let Some(old) = self.marks.first_child() {
            self.marks.remove(&old);
        }
        let mut wants = self.wants.borrow_mut();
        wants.retain(|word, _| all.iter().any(|tag| tag.word == *word));
        for (tag, label) in all.iter().zip(tags(all)) {
            label.set_tooltip_text(None);
            label.remove_css_class("sam-part");
            let one = gtk::Button::builder().child(&label).build();
            let word = tag.word.clone();
            one.set_widget_name(&word);
            turned(&one, &label, &word, wants.get(&word));
            self.marks.append(&one);
            if at.as_ref().is_some_and(|at| *at == word) {
                focus(&one);
            }
            one.connect_clicked(clone!(
                #[weak(rename_to = several)]
                self,
                move |one| {
                    let mut wants = several.wants.borrow_mut();
                    match wants.remove(&word) {
                        None => wants.insert(word.clone(), true),
                        Some(true) => wants.insert(word.clone(), false),
                        Some(false) => None,
                    };
                    turned(one, &label, &word, wants.get(&word));
                    drop(wants);
                    several.seek();
                }
            ));
        }
    }

    // What sam-jail says of the apps `ids`.
    async fn asks(&self, ids: &[String], stop: &gio::Cancellable) -> Result<Settings, String> {
        let args = [&["info".into()], ids].concat();
        (sam(&self.main.window, &args, stop).await).map_err(|e| e.why)
    }

    // Reads the labels of all apps, and shows everything anew where something
    // changed, or was not shown to its end. `stop` ends the read. Where SAM can show
    // none of them, their rows say how each is.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let ids = self.ids(true);
        let info = match ids.is_empty() {
            true => None,
            false => self.asks(&ids, stop).await.ok(),
        };
        // A change makes this answer an old one, and is read after it.
        if stop.is_cancelled() || self.main.asked.get() || self.sheet.changes.get() {
            return;
        }
        if self.sheet.again.get() || *self.info.borrow() != info {
            // Until the page shows it (Sheet::shows()).
            self.sheet.again.set(true);
            self.info.replace(info);
            self.list();
            self.show(stop).await;
        }
    }

    // Builds the rows of all apps. The same ones stay chosen, but for those that are
    // gone, and the row that has the keyboard's focus keeps it. While the window has no
    // list of the apps, as after a read that failed, all stays as it is.
    pub fn list(self: &Rc<Self>) {
        let (shown, info) = (self.main.shown.borrow(), self.info.borrow());
        let Some(shown) = &*shown else { return };
        let (chosen, at) = (self.ids(false), self.main.at(&self.list));
        self.list.remove_all();
        let mut rows = vec![];
        for app in &shown.apps {
            // Where SAM has one app alone, the rows name none.
            let own = info.iter().flat_map(|info| &info.rows);
            let mut own = own.filter(|row| row.apps.is_empty() || row.apps.contains(&app.app));
            let has = words(own.clone());
            let known = own.next().is_some();
            let plain = match known && has.is_empty() {
                true => "Only a window, nothing else",
                false => "",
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
            let (row, all, _) = row(&app.icon, &app.name, cut, about.trim(), &is, &tags(&has));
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
            rows.push(Line {
                app: app.clone(),
                row,
                check,
                is: [app.running, state == "review", fails],
                tags: known.then(|| has.into_iter().map(|tag| tag.word).collect()),
                words: format!("{}\n{}\n{}", app.name, app.app, app.shown).to_lowercase(),
            });
        }
        let says = "Create a sandbox for an AppImage first. Its permissions then appear here.";
        let none = match rows.is_empty() {
            true => none("No Sandboxed Apps Yet", says, ID),
            false => none(
                "No Apps Match",
                "Try another search, or click a label again to change or turn off its filter.",
                "system-search-symbolic",
            ),
        };
        self.list.set_placeholder(Some(&none));
        self.rows.replace(rows);
        self.filters(&words(info.iter().flat_map(|info| &info.rows)));
        self.seek();
    }

    // Shows the settings of the chosen apps, however many there are, above them how
    // risky all of these are together, and what SAM leaves out. `stop` ends the read.
    async fn show(self: &Rc<Self>, stop: &gio::Cancellable) {
        let chosen = self.ids(false);
        if chosen.is_empty() {
            let says = "Select an app on the left to see what it may access. Select several \
                        apps to change a permission for all of them at once.";
            return (self.sheet).shows(&none("Permission Manager", says, ID), None, None);
        }
        let info = self.asks(&chosen, stop).await;
        // What the person did meanwhile shows what holds then, and so does the next
        // read, where somebody asked for it.
        if stop.is_cancelled() || self.sheet.changes.get() || self.ids(false) != chosen {
            return;
        }
        if self.main.asked.get() {
            return self.sheet.again.set(true);
        }
        let last = self.place();
        let shown = adw::PreferencesPage::new();
        let apps = self.apps(&chosen);
        match &apps[..] {
            [app] => ask::alone(&shown, &self.leads(app)),
            _ => {
                let says = "Each row shows one permission and the setting that the apps in that \
                            row have. If the selected apps have different settings for a \
                            permission, that permission gets one row for each setting. The control \
                            at the end of a row changes every app in that row; to change one app \
                            on its own, unfold the row with the arrow. Changes can be undone from \
                            the message at the bottom of the window. SAM asks before several apps \
                            get something risky, and names every app.";
                shown.add(&ask::leads(&format!("{} Apps Selected", apps.len()), says));
            }
        }
        let warns = |says: &str, about: &str| {
            ask::alone(
                &shown,
                &ask::signed("dialog-warning-symbolic", &[], says, about),
            );
        };
        let runs = apps.iter().filter(|app| app.running);
        let runs: Vec<_> = runs.map(|app| &app.app[..]).collect();
        if !runs.is_empty() {
            let runs = runs.join(", ");
            let says = format!("SAM leaves these out until you close them: {runs}");
            warns(&says, "");
        }
        for app in apps.iter().filter(|app| !app.says.is_empty()) {
            warns(&app.says, &format!("{}, {}", app.name, app.app));
        }
        let mut changed = None;
        match info {
            Err(why) => warns(&why, ""),
            // SAM knows nothing of what a broken app may do.
            Ok(all) if all.rows.is_empty() => {}
            Ok(mut all) => {
                ask::overview(&shown, &all, None);
                several(&mut all, chosen.len());
                // The rows of one app name none, and it may no longer be the chosen one
                // once a dialog closes.
                let set: Set = Rc::new(clone!(
                    #[weak(rename_to = several)]
                    self,
                    move |key: &str, apps: &[String], value: &str| {
                        let apps = if apps.is_empty() { &chosen } else { apps };
                        several.set(key, apps, value);
                    }
                ));
                let waits = |row: &gtk::Widget| {
                    if runs.len() == apps.len() {
                        row.set_sensitive(false);
                    }
                };
                changed = (self.main).settings(&shown, &all, &[], &last, &set, &waits);
            }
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
            || self.split.is_collapsed() && self.split.shows_content();
        (self.sheet).shows(&shown, changed, here.then(|| shown.clone().upcast()));
    }

    // Takes the setting whose row is to get the keyboard's focus after a change, or else
    // gives the one that has it now, so that a read which nobody asked for leaves the
    // keyboard there. It is empty where there is none. Only a setting's row has a name
    // of two lines (Main::whose()).
    fn place(&self) -> Last {
        let last = self.sheet.last.take();
        if !last.0.is_empty() {
            return last;
        }
        let at = self.main.at(&self.sheet.content).unwrap_or_default();
        let (apps, key) = at.split_once('\n').unwrap_or_default();
        (key.into(), apps.split(' ').map(Into::into).collect())
    }

    // The row that leads to the page of `app`.
    fn leads(&self, app: &App) -> impl IsA<gtk::Widget> {
        let row = ask::row(&app.name, "The same settings as on the app's own page.");
        row.add_prefix(&icon(&app.icon, 32));
        let opens = ask::button("Open App _Page", "");
        opens.set_valign(gtk::Align::Center);
        opens.set_can_shrink(true);
        let (main, id) = (self.main.clone(), app.app.clone());
        opens.connect_clicked(move |_| {
            main.whole.pop();
            app::open(&main, &id);
        });
        row.add_suffix(&opens);
        row
    }

    // Sets one permission of the `apps`. SAM itself leaves out those that run.
    fn set(self: &Rc<Self>, key: &str, apps: &[String], value: &str) {
        let change = [apps, &[format!("{key}={value}")]].concat();
        self.change((key.into(), apps.into()), change);
    }

    // Has sam-jail make the `change`, by one question, if any. The row of `last` then
    // gets the keyboard's focus. SAM says whom it left out, and why, but not where the
    // person chose that, or where the app runs, as the page names those already: for
    // them the message at the bottom has a sentence. That takes back what SAM changed,
    // until the next change, by the words that SAM gave for it. These never hold the
    // value of a variable, which others could read there, as no row of this page changes
    // one.
    fn change(self: &Rc<Self>, last: Last, change: Vec<String>) {
        self.sheet.last.replace(last.clone());
        let several = self.clone();
        let done = (self.sheet).runs::<Changed>([vec!["set".into()], change].concat());
        glib::spawn_future_local(async move {
            let main = &several.main;
            let done = match done.await {
                Ok(done) => done,
                Err(e) => Changed {
                    // Who said no knows.
                    kept: usize::from(e.answer == "needs-yes"),
                    left_out: vec![e.why],
                    ..Changed::default()
                },
            };
            let (apps, undo) = (done.apps, done.undo);
            // What SAM said at the add may hold no more.
            main.notes.borrow_mut().retain(|id, _| !apps.contains(id));
            if done.left_out.len() > done.kept + done.running {
                let title = match apps.is_empty() {
                    true => "SAM Did Not Finish the Change",
                    false => "SAM Did Not Change All of These Apps",
                };
                ask::tell(&main.window, title, &done.left_out.join("\n\n")).await;
            }
            if !undo.is_empty() {
                let mut says = match &apps[..] {
                    [app] => format!("SAM changed {app}"),
                    _ => format!("SAM changed {} apps", apps.len()),
                };
                if done.running > 0 {
                    says += ". What is running stays as it was";
                }
                let toast = ask::toast(&says);
                toast.set_button_label(Some("_Undo"));
                toast.set_timeout(10);
                let undoes = several.clone();
                toast.connect_button_clicked(move |_| undoes.change(last.clone(), undo.clone()));
                main.undo.replace(Some(Box::new(clone!(
                    #[weak]
                    toast,
                    move || toast.dismiss()
                ))));
                main.toasts.add_toast(toast);
            }
            several.sheet.again.set(true);
            main.refresh();
        });
    }
}

// What stands where nothing else does.
fn none(title: &str, says: &str, sign: &str) -> impl IsA<gtk::Widget> {
    let none = ask::status(title, says, None);
    none.set_icon_name(Some(sign));
    none.add_css_class("compact");
    none
}

// Has the button `one` with the `label` for `word` show what it leaves in sight: the
// apps that have it, where it `wants` that, or the others, or all.
fn turned(one: &gtk::Button, label: &gtk::Label, word: &str, wants: Option<&bool>) {
    let (sign, before, after, style) = match wants {
        None => (
            "",
            "Filter: click to show only the apps that have",
            "",
            "sam-filter",
        ),
        Some(true) => (
            "✓ ",
            "Filter on: the list shows only the apps that have",
            " Click to show only the apps that do not have it.",
            "sam-has",
        ),
        Some(false) => (
            "✗ ",
            "Filter on: the list shows only the apps that do not have",
            " Click to turn this filter off.",
            "sam-not",
        ),
    };
    label.set_label(&format!("{sign}{word}"));
    one.set_css_classes(&["flat", "sam-filter", style]);
    let tip = format!("{before} the permission “{word}”.{after}");
    one.set_tooltip_text(Some(&tip));
    one.update_property(&[Property::Label(&tip)]);
}

// Leaves the settings in `info` that a person sets for several apps at once, and has
// each row say which value it is about, and for how many of the `all` chosen apps. The
// rows of one app name no apps, and stay as they are.
fn several(info: &mut Settings, all: usize) {
    (info.rows).retain(|row| row.apps.is_empty() || row.scope != "app" && !row.choices.is_empty());
    for row in info.rows.iter_mut().filter(|row| !row.apps.is_empty()) {
        let now = row.choices.iter().find(|one| one.value == row.value);
        let now = now.map_or("", |now| &now.title);
        row.line = match row.apps.len() {
            many if many == all => format!("{now} for all {all} selected apps"),
            many => format!("{now} for {many} of the {all} selected apps"),
        };
    }
}
