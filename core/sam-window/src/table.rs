// What several apps may do, as one table (several.rs): a line for each permission, and a
// column for each app with a sign in each cell. So a line answers which apps may use the
// webcam, and a column what one app may do. A sign changes one app, and the switch beside
// the name all of them: halfway it stands where only some have the permission, and says
// how many. Switched on, a folder goes only to the apps that lack it, and the others keep
// their level. A click on a line says who has what, and explains the setting.
//
// Each cell is sam-jail's own row for that app, and its sign, its words and its rating come
// from the same functions as in the list of one app (panel.rs). What the table adds is to
// count, and to say where apps differ. Where it does not know an answer, it says so, and
// no switch is about that line.
//
// The cells of each line scroll to the side, all by one adjustment, below the head and
// beside the names, which so stay in sight. The lines scroll below the head, too.

use crate::app::{self, Last, Set};
use crate::call::{App, Area, Choice, Group, Row, Settings};
use crate::panel::{beside, column, label, mark, named, on, refused, sign, unknown};
use crate::panel::{explains, judges, stranger, titles, Columns, Marks, Page, DOWN, NARROW, TINY};
use crate::signs::{picture, Sign};
use crate::window::{focus, Main};
use crate::{ask, panel};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use glib::clone;
use gtk::accessible::{Property, State};
use gtk::pango::EllipsizeMode;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

// How the person left the table, which is built anew after each change: the view, "all"
// or none, "areas" or "differ"; the areas that they folded; how far the cells and the lines
// are scrolled; and how far the page is.
#[derive(Default)]
pub struct Place {
    view: RefCell<String>,
    folds: Marks,
    across: gtk::Adjustment,
    down: gtk::Adjustment,
    page: gtk::Adjustment,
    // How high the lines may be on that page, and what keeps it so.
    high: Cell<i32>,
    fits: RefCell<Option<glib::SignalHandlerId>>,
}

// What chooses only the apps with these IDs.
type Only = Rc<dyn Fn(&[String])>;

pub struct Table<'a> {
    pub main: &'a Rc<Main>,
    // The person's group that the apps are, if any.
    pub group: Option<Group>,
    // The apps, none of them with the name of another, and the rows that are about them.
    pub apps: &'a [App],
    pub settings: &'a Settings,
    pub place: &'a Rc<Place>,
    pub opens: &'a Marks,
    pub last: &'a Last,
    pub set: &'a Set,
    pub only: Only,
}

// One setting: a row about it, for what is the same in all, and that of each app, in
// their order. A start option has none where the app does not have it.
struct Line<'a> {
    one: &'a Row,
    cells: Vec<Option<&'a Row>>,
}

// What happens to the lines of each area as the person folds one, or takes another view.
type Turns = Rc<RefCell<Vec<Box<dyn Fn()>>>>;

fn turn(all: &Turns) {
    all.borrow().iter().for_each(|turn| turn());
}

// How the setting of `one` stands for the app with the row `cell`, in words, after how far
// that goes. Two apps with the same words have the same.
fn stands(one: &Row, cell: Option<&Row>) -> (usize, String) {
    let Some(cell) = cell else {
        let known = one.choices.is_empty();
        let says = if known { "None" } else { Sign::Unknown.says() };
        return (0, says.into());
    };
    if cell.choices.is_empty() {
        return match on(cell) {
            true => (1, format!("Set to {:?}", cell.value)),
            false => (0, "None".into()),
        };
    }
    let at = cell.choices.iter().position(|way| way.value == cell.value);
    let now = &cell.choices[at.unwrap_or(0)].title;
    let says = match () {
        () if unknown(cell) => stranger(cell),
        () if refused(cell) => format!("{now}, but SAM refuses this folder"),
        () if !cell.reached.is_empty() => format!("{now}, but still reached"),
        () => now.clone(),
    };
    (at.unwrap_or(0), says)
}

impl Line<'_> {
    // Whether the window knows how it stands for each app.
    fn known(&self) -> bool {
        let known = |cell: &Option<&Row>| cell.map_or(self.one.choices.is_empty(), |c| !unknown(c));
        self.cells.iter().all(known)
    }

    // The apps by how it stands for them, by their places in the table: what goes furthest
    // comes first.
    fn who(&self) -> Vec<(String, Vec<usize>)> {
        let mut all: Vec<((usize, String), Vec<usize>)> = vec![];
        for (at, cell) in self.cells.iter().enumerate() {
            let how = stands(self.one, *cell);
            match all.iter_mut().find(|one| one.0 == how) {
                Some(one) => one.1.push(at),
                None => all.push((how, vec![at])),
            }
        }
        all.sort_by_key(|one| usize::MAX - one.0 .0);
        all.into_iter().map(|((_, how), who)| (how, who)).collect()
    }
}

// Gives `button` a menu of the `ways` that a folder can be used, of which none is chosen
// but the one that holds `now`, if any. A click on one `does` that. The menu is built only
// as it opens: a large table has hundreds.
fn chooses(button: &gtk::MenuButton, ways: &[Choice], now: &str, does: impl Fn(&str) + 'static) {
    let menu = gio::Menu::new();
    for way in ways {
        let item = gio::MenuItem::new(Some(&way.title), None);
        item.set_action_and_target_value(Some("way.to"), Some(&way.value.to_variant()));
        menu.append_item(&item);
    }
    let kind = String::static_variant_type();
    let to = gio::SimpleAction::new_stateful("to", Some(&kind), &now.to_variant());
    to.connect_activate(move |to, way| {
        let way = way.filter(|way| to.state().as_ref() != Some(*way));
        if let Some(way) = way.and_then(|way| way.str()) {
            does(way);
        }
    });
    let all = gio::SimpleActionGroup::new();
    all.add_action(&to);
    button.insert_action_group("way", Some(&all));
    button.set_create_popup_func(move |button| {
        let menu = gtk::PopoverMenu::from_model(Some(&menu));
        button.set_popover(Some(&menu));
    });
}

// The name of `app` in quotes, as it may call itself "all 3" or "A, B". The ID that tells it
// from another of that name (Several::show()) stands behind them.
pub fn quoted(app: &App) -> String {
    let id = format!(" ({})", app.app);
    match app.name.strip_suffix(&id) {
        Some(name) => format!("{name:?}{id}"),
        None => format!("{:?}", app.name),
    }
}

impl Table<'_> {
    // The names of the apps `ids`.
    fn names(&self, ids: &[String]) -> Vec<String> {
        let apps = self.apps.iter().filter(|app| ids.contains(&app.app));
        apps.map(quoted).collect()
    }

    // The same in a few words.
    fn few(&self, ids: &[String]) -> String {
        let names = self.names(ids);
        match names.len() {
            all if all > 1 && all == self.apps.len() => format!("all {all}"),
            0..=4 => names.join(", "),
            many => format!("{} and {} more", names[..3].join(", "), many - 3),
        }
    }

    // Before what `says` something of the apps `ids`, their names, unless it is about all.
    fn of(&self, ids: &[String], says: &str) -> String {
        match self.names(ids) {
            names if names.len() == self.apps.len() => says.into(),
            names => format!("{}: {says}", names.join(", ")),
        }
    }

    // The IDs of the apps whose cell in `line` is so.
    fn ids(&self, line: &Line, is: impl Fn(Option<&Row>) -> bool) -> Vec<String> {
        let cells = self.apps.iter().zip(&line.cells);
        let cells = cells.filter(|(_, cell)| is(**cell));
        cells.map(|(app, _)| app.app.clone()).collect()
    }

    // The line of the setting `key`. A file by hand may name a folder twice: the cell then
    // has what gives the app the most.
    fn line(&self, key: &str) -> Option<Line<'_>> {
        let rows = self.settings.rows.iter().filter(|one| one.key == key);
        let cell = |app: &App| {
            let own = rows.clone().filter(|one| one.apps.contains(&app.app));
            own.max_by_key(|one| sign(one))
        };
        let cells = self.apps.iter().map(cell).collect();
        let one = rows.clone().next()?;
        Some(Line { one, cells })
    }

    // Adds all of it to `page`. Gives the row that has the keyboard first, and what was
    // changed last, if anything.
    pub fn shows(&self, page: &Page) -> (Option<gtk::Widget>, Option<gtk::Widget>) {
        let (rows, many) = (&self.settings.rows, self.apps.len());
        let (columns, areas) = (Columns::new(), self.settings.areas());
        let (turns, views) = (Turns::default(), adw::ToggleGroup::new());
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .tab_behavior(gtk::ListTabBehavior::Item)
            .build();
        ask::call(&list, "Permissions");
        let advice = ask::advice();
        let (mut parts, mut seen, mut differ, mut odd) = (vec![], vec![], 0, false);
        let mut near = None;
        for area in &areas {
            let mut keys: Vec<_> = rows.iter().filter(|one| one.area == area.title).collect();
            keys.dedup_by(|one, other| one.key == other.key);
            let band = gtk::ListBoxRow::new();
            list.append(&band);
            // One app's page adds a folder or a variable, so that this is for that app alone.
            // Where a folder goes from all lists, the keyboard comes to the heading.
            if keys.iter().any(|one| one.key == "folder:") {
                near = Some(band.clone().upcast());
            }
            keys.retain(|one| !["folder:", "variable:"].contains(&&one.key[..]));
            let mut inside = vec![];
            for one in keys {
                let row = gtk::ListBoxRow::builder().name(named("", &one.key)).build();
                list.append(&row);
                parts.push(row.clone().upcast());
                let Some(line) = self.line(&one.key) else {
                    continue;
                };
                let who = line.who();
                let single = many > 2 && line.known();
                let lacks = self.ids(&line, |cell| !cell.is_some_and(on));
                let frame = lacks.first().filter(|_| single && lacks.len() == 1);
                let text = self.fill(&line, &who, &row, &columns, frame, &mut parts);
                seen.extend(line.cells.iter().map(|cell| cell.map_or(Sign::Off, sign)));
                differ += usize::from(who.len() > 1);
                odd |= frame.is_some();
                inside.push((row.downgrade(), who.len() > 1));
                let hints = rows.iter().filter(|other| other.key == one.key);
                for one in hints.filter(|one| !one.hint.is_empty()) {
                    let mut one = one.clone();
                    one.hint = self.of(&one.apps, &one.hint);
                    let folds = self.place.folds.clone();
                    let (row, text, title) = (row.clone(), text.clone(), area.title.clone());
                    let (views, turns) = (views.clone(), turns.clone());
                    advice.add(&ask::arrow(&one, move || {
                        if !row.get_visible() {
                            views.set_active_name(Some("all"));
                            mark(&folds, &title, false);
                            turn(&turns);
                        }
                        text.set_visible(true);
                        focus(&row);
                    }));
                }
            }
            self.band(area, &band, inside, &columns, &turns);
            parts.push(band.upcast());
        }
        let mut top = list.first_child();
        if let Some(warns) = panel::warns(rows, |one, says| self.of(&one.apps, says)) {
            page.add(&warns);
            top = Some(warns.upcast());
        }
        page.add(&self.tools(&views, &turns, &columns, differ));
        page.add(&self.whole(&list, page, &columns));
        let legend = panel::legend(&seen);
        if odd {
            let frame = gtk::Box::builder().css_classes(["sam-frame"]).build();
            frame.set_valign(gtk::Align::Center);
            let says = label("Missing only here", &["caption", "sam-dim"]);
            legend.append(&beside(6, &[frame.upcast_ref(), says.upcast_ref()]));
        }
        page.add(&legend);
        // The signs say in the table what is risky, so the table stands above this.
        let rated = panel::rated(rows, false, |of| self.risky(of));
        page.add(&panel::states(rows, rated, &[]).0);
        if rows.iter().any(|one| !one.hint.is_empty()) {
            page.add(&advice);
        }
        columns.follow(page);
        climbs(&list, &parts);
        turn(&turns);
        // A line that is out of sight by now leaves the keyboard to the one above it.
        let gone = || near.filter(|_| self.last.0.starts_with("folder:"));
        let mut changed = panel::find(self.last, &parts).or_else(gone);
        let line = |part: &gtk::Widget| part.ancestor(gtk::ListBoxRow::static_type());
        while let Some(row) = changed.as_ref().and_then(line).filter(|r| !r.get_visible()) {
            changed = row.prev_sibling();
        }
        (top, changed)
    }

    // Whether all apps run, so that SAM would change none.
    pub fn still(&self) -> bool {
        self.apps.iter().all(|app| app.running)
    }

    // The titles of the `rows`, each with the apps that have it, where there are several.
    fn risky(&self, rows: &[&Row]) -> String {
        if self.apps.len() == 1 {
            return titles(rows.iter().copied());
        }
        let mut all: Vec<(String, Vec<String>)> = vec![];
        for one in rows {
            let title = titles([*one]);
            match all.iter_mut().find(|(of, _)| *of == title) {
                Some((_, ids)) => ids.extend(one.apps.clone()),
                None => all.push((title, one.apps.clone())),
            }
        }
        let all = all.iter();
        let all = all.map(|(title, ids)| format!("{title} ({})", self.few(ids)));
        all.collect::<Vec<_>>().join(", ")
    }

    // Which group the apps are, how many settings `differ`, and beside that the three
    // `views`.
    fn tools(
        &self,
        views: &adw::ToggleGroup,
        turns: &Turns,
        columns: &Columns,
        differ: usize,
    ) -> gtk::Box {
        let (is, does) = match (self.apps.len(), differ) {
            (1, _) => ("1 app".into(), "A sign changes the app."),
            (many, differ) => {
                let is = match differ {
                    0 => format!("{many} apps, all set the same"),
                    1 => format!("{many} apps, different in 1 setting"),
                    _ => format!("{many} apps, different in {differ} settings"),
                };
                (
                    is,
                    "The switch changes all of them. A sign changes one app.",
                )
            }
        };
        let is = match &self.group {
            Some(group) => format!("{}: {is}", group.name),
            None => is,
        };
        let says = column(0);
        says.append(&label(&is, &["heading"]));
        says.append(&label(does, &["caption", "sam-dim"]));
        says.set_hexpand(true);
        for (name, says) in [
            ("all", "Everything"),
            ("areas", "Overview"),
            ("differ", "Only differences"),
        ] {
            views.add(adw::Toggle::builder().name(name).label(says).build());
        }
        let view = self.place.view.borrow().clone();
        views.set_active_name(Some(if view.is_empty() { "all" } else { &view }));
        views.set_valign(gtk::Align::Center);
        ask::call(views, "What the table shows");
        columns.below(TINY, views, "orientation", DOWN);
        let areas = self.settings.areas();
        let place = self.place.clone();
        views.connect_active_name_notify(clone!(
            #[strong]
            turns,
            move |views| {
                let view = views.active_name().unwrap_or_default();
                let shut = areas.iter().filter(|_| view == "areas");
                let shut = shut.map(|area| area.title.clone()).collect();
                place.folds.replace(shut);
                place.view.replace(view.into());
                turn(&turns);
            }
        ));
        let all = beside(12, &[says.upcast_ref(), views.upcast_ref()]);
        columns.below(NARROW, &all, "orientation", DOWN);
        all
    }

    // A line of the table: `name`, what is about `every` app, and the `cells`, which scroll,
    // with a bar below them where the line is the head. In a narrow page the first two
    // take less, and in a very narrow one the name has a line for itself. Also gives what
    // holds the cells.
    //
    // Each part asks for the same width in all lines, the head too, or a sign would stand
    // below the head of another app where there is not room for all. Two apps are in sight
    // at least, with text of the usual size (sam.css).
    fn beside(
        &self,
        name: &gtk::Box,
        every: &gtk::Box,
        cells: &[gtk::Widget],
        columns: &Columns,
        head: bool,
    ) -> (gtk::Box, gtk::Box) {
        name.add_css_class("sam-name");
        name.set_hexpand(true);
        columns.names.add_widget(name);
        every.add_css_class("sam-every");
        every.set_visible(self.apps.len() > 1);
        columns.switches.add_widget(every);
        for part in [name, every] {
            columns.below(NARROW, part, "name", "sam-slim");
        }
        columns.below(NARROW, every, "orientation", DOWN);
        columns.below(NARROW, every, "spacing", 0);
        let all = gtk::Box::builder().homogeneous(true).build();
        cells.iter().for_each(|cell| all.append(cell));
        columns.cells.add_widget(&all);
        let across = &self.place.across;
        let scrolls = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::External)
            .vscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_width(true)
            .focusable(false)
            .hadjustment(across)
            .hexpand(true)
            .css_classes(["sam-cells"])
            .child(&all)
            .build();
        let both = column(0);
        // Level with the name, however high the line is.
        for part in [every, &both] {
            part.set_valign(gtk::Align::Center);
        }
        both.append(&scrolls);
        if head {
            // While all apps are in sight it has no room, but only after the layout that tells
            // so, as the toolkit takes no new height during one.
            let bar = gtk::Scrollbar::new(gtk::Orientation::Horizontal, Some(across));
            bar.connect_opacity_notify(|bar| {
                let bar = bar.clone();
                glib::idle_add_local_once(move || bar.set_visible(bar.opacity() > 0.0));
            });
            for size in ["upper", "page-size"] {
                let shows = |bind: &glib::Binding, _: f64| {
                    let across = bind.source().and_downcast::<gtk::Adjustment>()?;
                    let more = across.upper() > across.page_size();
                    Some(if more { 1.0 } else { 0.0 })
                };
                let bound = across.bind_property(size, &bar, "opacity");
                bound.transform_to(shows).sync_create().build();
            }
            both.append(&bar);
        }
        let rest = beside(0, &[every.upcast_ref(), both.upcast_ref()]);
        rest.set_hexpand(true);
        let line = beside(0, &[name.upcast_ref(), rest.upcast_ref()]);
        columns.below(TINY, &line, "orientation", DOWN);
        (line, all)
    }

    // The heads of the columns, and below them the lines in `list`, as high as `page` is at
    // most. There the wheel moves the page once it comes to an end, as the toolkit's own
    // does not.
    fn whole(&self, list: &gtk::ListBox, page: &Page, columns: &Columns) -> gtk::Box {
        let head = |app: &App| {
            // It has the room of two lines (sam.css), however long the name is. A label would
            // ask for one, and in that for more width than the cells below.
            let name = gtk::Inscription::builder()
                .text(&app.name)
                .text_overflow(gtk::InscriptionOverflow::EllipsizeEnd)
                .xalign(0.5)
                .yalign(0.0)
                .css_classes(["caption"])
                .build();
            let both = column(4);
            both.append(&self.main.small(&app.icon));
            both.append(&name);
            let head = gtk::Button::builder()
                .child(&both)
                .css_classes(["flat", "sam-head"])
                .tooltip_text(format!("Open the page of {}\n{}", app.name, app.app))
                .build();
            ask::call(&head, &format!("Open the page of {}", app.name));
            let (main, id) = (self.main.clone(), app.app.clone());
            head.connect_clicked(move |_| {
                main.turns();
                app::open(&main, &id);
            });
            head.upcast()
        };
        let heads: Vec<gtk::Widget> = self.apps.iter().map(head).collect();
        // The Tab key takes them as one stop, and the arrow keys go through them.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let first = heads[0].clone();
        keys.connect_key_pressed(clone!(
            #[weak]
            list,
            #[weak]
            first,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                if key == gdk::Key::ISO_Left_Tab {
                    // From there the toolkit leads on to what stands before them.
                    first.grab_focus();
                }
                (key == gdk::Key::Tab && list.child_focus(gtk::DirectionType::TabForward)).into()
            }
        ));
        let all = format!("All {}", self.apps.len());
        let (name, every) = (beside(0, &[]), beside(0, &[]));
        name.append(&label("Permission", &["caption", "sam-dim"]));
        every.append(&label(&all, &["heading"]));
        let (head, _) = self.beside(&name, &every, &heads, columns, true);
        head.set_hexpand(true);
        let head = beside(0, &[head.upcast_ref()]);
        head.add_css_class("sam-heads");
        head.add_controller(keys);

        let place = self.place;
        let down = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(place.high.get().max(200))
            .focusable(false)
            .vadjustment(&place.down)
            .child(list)
            .build();
        // Where the desktop wants bars that take room of their own, the head leaves as much.
        if gtk::Settings::default().is_some_and(|all| !all.is_gtk_overlay_scrolling()) {
            down.set_vscrollbar_policy(gtk::PolicyType::Always);
            let (room, wide) = (adw::Bin::new(), gtk::SizeGroupMode::Horizontal);
            head.append(&room);
            let same = gtk::SizeGroup::new(wide);
            same.add_widget(&room);
            same.add_widget(&down.vscrollbar());
        }
        page.scrolls.set_vadjustment(Some(&place.page));
        // The toolkit takes no new height while it lays the page out.
        let fits = place.page.connect_page_size_notify(clone!(
            #[weak]
            place,
            #[weak]
            down,
            move |page| {
                place.high.set(page.page_size() as i32 - 120);
                glib::idle_add_local_once(move || {
                    down.set_max_content_height(place.high.get().max(200));
                });
            }
        ));
        if let Some(old) = place.fits.replace(Some(fits)) {
            place.page.disconnect(old);
        }
        let wheel = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
        wheel.set_propagation_phase(gtk::PropagationPhase::Capture);
        let (lines, all) = (place.down.clone(), place.page.clone());
        wheel.connect_scroll(move |wheel, _, by| {
            let ends = match by < 0.0 {
                true => lines.value() <= lines.lower(),
                false => lines.value() >= lines.upper() - lines.page_size(),
            };
            let aside = wheel.current_event_state();
            if !ends || aside.contains(gdk::ModifierType::SHIFT_MASK) {
                return glib::Propagation::Proceed;
            }
            // As far as the toolkit goes with one step.
            let step = match wheel.unit() {
                gdk::ScrollUnit::Wheel => all.page_size().powf(2.0 / 3.0),
                _ => 2.5,
            };
            all.set_value(all.value() + by * step);
            glib::Propagation::Stop
        });
        down.add_controller(wheel);
        let whole = column(0);
        whole.set_css_classes(&["card", "sam-list", "sam-table"]);
        whole.set_overflow(gtk::Overflow::Hidden);
        whole.append(&head);
        whole.append(&down);
        whole
    }

    // Fills `row` with the heading of `area`, which folds the lines `inside` it, of which each
    // knows whether apps differ there. A folded one has for each app the sign of what gives
    // it the most.
    fn band(
        &self,
        area: &Area,
        row: &gtk::ListBoxRow,
        inside: Vec<(glib::WeakRef<gtk::ListBoxRow>, bool)>,
        columns: &Columns,
        turns: &Turns,
    ) {
        let worst = |app: &App| {
            let rows = self.settings.rows.iter();
            area.worst(rows.filter(|one| one.apps.contains(&app.app)))
        };
        let worst: Vec<_> = self.apps.iter().map(worst).collect();
        let cell = |sign: &Sign| {
            let sign = sign.draw();
            sign.set_halign(gtk::Align::Center);
            let cell = adw::Bin::builder().css_classes(["sam-cell"]).child(&sign);
            cell.build().upcast()
        };
        let cells: Vec<_> = worst.iter().map(cell).collect();
        let (arrow, note) = (gtk::Image::new(), label("", &["caption", "sam-dim"]));
        let title = label(&area.title, &["heading"]);
        let name = beside(8, &[arrow.upcast_ref(), title.upcast_ref()]);
        let every = beside(0, &[note.upcast_ref()]);
        let (line, signs) = self.beside(&name, &every, &cells, columns, false);
        row.set_child(Some(&line));
        row.set_css_classes(&["sam-area"]);
        row.set_widget_name(&named("", &area.title));
        ask::call(row, &area.title);
        let how = self.apps.iter().zip(&worst);
        let how = how.map(|(app, sign)| format!("{}: {}", app.name, sign.says()));
        let how = how.collect::<Vec<_>>().join("\n");
        let differ = inside.iter().filter(|(_, differ)| *differ).count();
        let (place, title) = (self.place.clone(), area.title.clone());
        turns.borrow_mut().push(Box::new(clone!(
            #[weak]
            row,
            #[weak]
            arrow,
            #[weak]
            note,
            #[weak]
            signs,
            move || {
                let only = *place.view.borrow() == "differ";
                let shut = !only && place.folds.borrow().contains(&title);
                let says = match differ {
                    0 if only => "all the same".into(),
                    1.. if shut => format!("{differ} differ"),
                    _ => String::new(),
                };
                let sign = if shut { "pan-end" } else { "pan-down" };
                arrow.set_icon_name(Some(&format!("{sign}-symbolic")));
                note.set_label(&says);
                signs.set_opacity(if shut { 1.0 } else { 0.0 });
                // With nothing beside it, the heading has the whole line.
                if let Some(beside) = row.child().and_then(|line| line.last_child()) {
                    beside.set_visible(shut || !says.is_empty());
                }
                let all = format!("{says}\n{}", if shut { &how } else { "" });
                row.update_property(&[Property::Description(all.trim())]);
                row.update_state(&[State::Expanded(Some(!shut))]);
                for (line, differs) in &inside {
                    if let Some(line) = line.upgrade() {
                        line.set_visible(!shut && (!only || *differs));
                    }
                }
            }
        )));
        let (place, title) = (self.place.clone(), area.title.clone());
        let turns = turns.clone();
        self.main.opens(row, move |_| {
            if *place.view.borrow() != "differ" {
                let shut = place.folds.borrow().contains(&title);
                mark(&place.folds, &title, !shut);
                turn(&turns);
            }
        });
    }

    // Fills `row` with the `line` of a setting, and gives its explanation, which is out of
    // sight until the person opens it: `who` has it how, and then the same as on the page of
    // one app. The app `frame` alone lacks what all others have. Adds what changes the
    // setting to `parts`.
    fn fill(
        &self,
        line: &Line,
        who: &[(String, Vec<usize>)],
        row: &gtk::ListBoxRow,
        columns: &Columns,
        frame: Option<&String>,
        parts: &mut Vec<gtk::Widget>,
    ) -> gtk::Box {
        let one = line.one;
        let dim = line.cells.iter().flatten().all(|cell| !on(cell));
        let title = panel::title(one, if dim { "sam-dim" } else { "" });
        // It asks for no room of its own, and takes what its column has. It wraps only where
        // each line is high enough for two of text (sam.css): in a lower one the toolkit
        // gives a name that wraps more width, and the signs would stand aside of their heads.
        title.set_max_width_chars(1);
        title.set_ellipsize(EllipsizeMode::End);
        title.set_wrap(false);
        title.set_hexpand(true);
        columns.below(NARROW, &title, "wrap", true);
        // Only there, as the toolkit asks for their height also where the name does not wrap.
        columns.below(NARROW, &title, "lines", 3);
        let picture = picture(&one.key);
        columns.below(NARROW, &picture, "visible", false);
        let name = beside(8, &[picture.upcast_ref(), title.upcast_ref()]);
        let (count, every) = self.every(line, who, parts);
        let cell = |(at, app): (usize, &App)| {
            let cell = self.cell(line, at, frame == Some(&app.app));
            cell.set_widget_name(&named(&app.app, &one.key));
            parts.push(cell.clone());
            cell
        };
        let cells: Vec<_> = self.apps.iter().enumerate().map(cell).collect();
        let (first, _) = self.beside(&name, &every, &cells, columns, false);

        let more = self.more(line);
        let text = panel::opened(&more, columns);
        let (has, mut all) = (column(2), vec![count]);
        for (how, of) in who {
            let ids: Vec<_> = of.iter().map(|at| self.apps[*at].app.clone()).collect();
            let names = self.names(&ids).join(", ");
            all.push(format!("{how}: {names}"));
            let (how, names) = (label(&format!("{how}:"), &["heading"]), label(&names, &[]));
            // On one line, also beside the higher button.
            how.set_valign(gtk::Align::BaselineCenter);
            names.set_valign(gtk::Align::BaselineCenter);
            names.set_hexpand(true);
            let both = beside(8, &[how.upcast_ref(), names.upcast_ref()]);
            columns.below(NARROW, &both, "orientation", DOWN);
            if who.len() > 1 {
                let only = ask::button("Choose Only These", "");
                only.add_css_class("sam-remove");
                only.set_valign(gtk::Align::Center);
                only.set_halign(gtk::Align::Start);
                let chooses = self.only.clone();
                only.connect_clicked(move |_| chooses(&ids));
                both.append(&only);
            }
            has.append(&both);
        }
        text.prepend(&has);
        if let Some(path) = one.key.strip_prefix("folder:") {
            let ids = self.ids(line, |cell| cell.is_some_and(|cell| !cell.value.is_empty()));
            let of = match ids.len() == self.apps.len() && ids.len() > 1 {
                true => format!(" of all {} apps", ids.len()),
                false => format!(" of {}", self.few(&ids)),
            };
            let (set, key) = (self.set.clone(), one.key.clone());
            let does = move || set("", &key, &ids, "remove");
            let remove = panel::removes(self.main, path, &of, does);
            remove.set_halign(gtk::Align::Start);
            remove.set_sensitive(!self.still());
            text.append(&remove);
        }
        let whole = column(0);
        whole.append(&first);
        whole.append(&text);
        row.set_child(Some(&whole));
        let all = [&all.join("\n"), &one.short, &one.line];
        let all = panel::said(all.map(|says| &says[..]));
        panel::tells(one, row, all, &text, more, self.opens);
        let folds = text.clone();
        (self.main).opens(row, move |_| folds.set_visible(!folds.get_visible()));
        text
    }

    // What the opened `line` explains: the same for all, and then what holds for some of the
    // apps, after their names.
    fn more(&self, line: &Line) -> Vec<(String, String)> {
        let mut own: Vec<((String, String), Vec<String>)> = vec![];
        for (app, cell) in self.apps.iter().zip(&line.cells) {
            let Some(cell) = cell else { continue };
            let mut says = vec![];
            // Of a folder it is the path, where that leads, and why it is read-only.
            if cell.choices.len() > 2 {
                says.push((String::new(), cell.short.clone()));
            }
            if cell.rating == "refused" {
                let why = format!("{}: {}", Sign::Refused.says(), cell.words);
                says.push((String::new(), why));
            }
            says.push((String::new(), cell.reached.clone()));
            // What it gives the others is said once, also for an app that lacks just that.
            let gives = |other: &&&Row| {
                on(other) && (&other.rating, &other.words) == (&cell.rating, &cell.words)
            };
            let mut like = (*cell).clone();
            if let Some(other) = line.cells.iter().flatten().find(gives) {
                like.value.clone_from(&other.value);
            }
            says.extend(judges(&like));
            for one in says.into_iter().filter(|(_, says)| !says.is_empty()) {
                match own.iter_mut().find(|(other, _)| *other == one) {
                    Some((_, ids)) => ids.push(app.app.clone()),
                    None => own.push((one, vec![app.app.clone()])),
                }
            }
        }
        let own = own.into_iter();
        let own = own.map(|((name, says), ids)| (name, self.of(&ids, &says)));
        explains(line.one).into_iter().chain(own).collect()
    }

    // What sets the `line` for all apps, and how many have it, also in words alone. Where the
    // window does not know how it stands for each, or each has a text of its own, there are
    // only the words.
    fn every(
        &self,
        line: &Line,
        who: &[(String, Vec<usize>)],
        parts: &mut Vec<gtk::Widget>,
    ) -> (String, gtk::Box) {
        let (one, many) = (line.one, self.apps.len());
        let has = self.ids(line, |cell| cell.is_some_and(on));
        let lacks = self.ids(line, |cell| !cell.is_some_and(on));
        let same = who.len() == 1;
        let count = match has.len() {
            _ if !line.known() => "not known".into(),
            0 => "none".into(),
            all if all == many && same => "all".into(),
            all if all == many => "differ".into(),
            some => format!("{some} of {many}"),
        };
        let says = label(&count, &["caption", "sam-dim"]);
        let all = beside(7, &[]);
        let [off, first, ..] = &one.choices[..] else {
            let each = "Each app has its own text here. Click its sign to change it.";
            says.set_tooltip_text(Some(each));
            all.append(&says);
            return (count, all);
        };
        if !line.known() {
            says.set_tooltip_text(Some(Sign::Unknown.says()));
            all.append(&says);
            return (count, all);
        }
        let on = has.len();
        let turn = gtk::CheckButton::builder()
            .active(on == many)
            .inconsistent(0 < on && on < many)
            .css_classes(["sam-turn"])
            .valign(gtk::Align::Center)
            .build();
        let name = format!("{} for all {many} apps", one.title);
        ask::call(&turn, &name);
        turn.update_property(&[Property::Description(&count)]);
        let (set, key) = (self.set.clone(), one.key.clone());
        let (off, first) = (off.value.clone(), first.value.clone());
        turn.connect_toggled(move |turn| match turn.is_active() {
            true => set("switch", &key, &lacks, &first),
            false => set("switch", &key, &has, &off),
        });
        let mut own = vec![("switch", turn.upcast::<gtk::Widget>())];
        if one.choices.len() > 2 && on > 0 {
            // No level looks chosen where the apps have not all the same.
            let now = line.cells[0].filter(|_| same).and_then(Row::now);
            let ways = gtk::MenuButton::builder()
                .label(now.map_or(&count, |now| &now.title))
                .has_frame(false)
                .can_shrink(true)
                .css_classes(["sam-way"])
                .valign(gtk::Align::Center)
                .build();
            ask::call(
                &ways,
                &format!("{name}: {}", now.map_or(&count, |n| &n.title)),
            );
            let (set, key) = (self.set.clone(), one.key.clone());
            let ids = self.ids(line, |_| true);
            let now = now.map_or("", |now| &now.value);
            chooses(&ways, &one.choices[1..], now, move |way| {
                set("ways", &key, &ids, way);
            });
            own.push(("ways", ways.upcast()));
        }
        for (part, own) in &own {
            own.set_widget_name(&named(part, &one.key));
            own.set_sensitive(!self.still());
            all.append(own);
            parts.push(own.clone());
        }
        if own.len() == 1 {
            all.append(&says);
        }
        (count, all)
    }

    // The cell of the app `at` that place in `line`: its sign, which changes the setting of
    // that app alone, in a frame where it is `odd`: the only one that lacks it. A start
    // option opens the page of the app, which has its text.
    fn cell(&self, line: &Line, at: usize, odd: bool) -> gtk::Widget {
        let (app, one, cell) = (&self.apps[at], line.one, line.cells[at]);
        let shape = match cell {
            Some(cell) => sign(cell),
            None if one.choices.is_empty() => Sign::Off,
            None => Sign::Unknown,
        };
        let drawn = shape.draw();
        drawn.set_halign(gtk::Align::Center);
        let mut says = format!("{}, {}: {}", app.name, one.title, stands(one, cell).1);
        if [Sign::Twice, Sign::Dangerous].contains(&shape) {
            says += &format!(", {}", shape.says().trim_start_matches("On, "));
        }
        if odd {
            says += ", missing only here";
        }
        let (set, key, ids) = (self.set.clone(), one.key.clone(), [app.app.clone()]);
        let known = cell.filter(|cell| !unknown(cell));
        let made: gtk::Widget = match &one.choices[..] {
            [] => {
                let opens = gtk::Button::builder().child(&drawn).build();
                opens.add_css_class("flat");
                // An app without this variable has the line that adds one.
                let key = cell.map_or("variable:".into(), |_| key);
                let main = self.main.clone();
                opens.connect_clicked(move |_| {
                    main.turns();
                    app::open_at(&main, &ids[0], &key);
                });
                opens.upcast()
            }
            ways if ways.len() > 2 => {
                let opens = gtk::MenuButton::builder().child(&drawn).build();
                opens.set_has_frame(false);
                let value = cell.map_or("", |cell| &cell.value);
                // SAM takes nothing from a list that does not have the folder.
                let ways = if value.is_empty() { &ways[1..] } else { ways };
                chooses(&opens, ways, value, move |way| {
                    set(&ids[0], &key, &ids, way);
                });
                opens.upcast()
            }
            ways => {
                let on = cell.is_some_and(on);
                let to = ways.get(usize::from(!on)).map(|way| way.value.clone());
                let turns = gtk::Button::builder()
                    .child(&drawn)
                    .accessible_role(gtk::AccessibleRole::Switch)
                    .css_classes(["flat"])
                    .build();
                let is = match on {
                    true => gtk::AccessibleTristate::True,
                    false => gtk::AccessibleTristate::False,
                };
                turns.update_state(&[State::Checked(is)]);
                turns.connect_clicked(move |_| {
                    to.iter().for_each(|to| set(&ids[0], &key, &ids, to));
                });
                turns.upcast()
            }
        };
        made.add_css_class("sam-cell");
        if odd {
            made.add_css_class("sam-odd");
        }
        made.set_tooltip_text(Some(&says));
        ask::call(&made, &says);
        // On its page the app can be looked at while it runs, too.
        let works = one.choices.is_empty() || known.is_some() && !app.running;
        made.set_sensitive(works);
        made
    }
}

// Has the keys Up and Down lead from a cell of `list` to the one above or below it, or from
// the switch of a line to the next: the `parts` stand in the order of the lines.
fn climbs(list: &gtk::ListBox, parts: &[gtk::Widget]) {
    let parts: Vec<_> = parts.iter().map(|part| part.downgrade()).collect();
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    keys.connect_key_pressed(clone!(
        #[weak]
        list,
        #[upgrade_or]
        glib::Propagation::Proceed,
        move |_, key, _, _| {
            let parts: Vec<_> = parts.iter().filter_map(glib::WeakRef::upgrade).collect();
            let at = list.root().and_then(|root| root.focus());
            let is = |part: &gtk::Widget| at.iter().any(|at| at == part || at.is_ancestor(part));
            let column = |part: &gtk::Widget| {
                let name = part.widget_name();
                name.split_once('\n').map(|(of, _)| of.to_owned())
            };
            let here = parts.iter().rposition(is);
            let own = here.and_then(|at| column(&parts[at]));
            let (Some(here), Some(own)) = (here, own.filter(|own| !own.is_empty())) else {
                return glib::Propagation::Proceed;
            };
            let fits = |part: &&gtk::Widget| {
                part.is_mapped() && part.is_sensitive() && column(part).as_ref() == Some(&own)
            };
            let next = match key {
                gdk::Key::Up => parts[..here].iter().rev().find(fits),
                gdk::Key::Down => parts[here + 1..].iter().find(fits),
                _ => None,
            };
            next.is_some_and(|next| next.grab_focus()).into()
        }
    ));
    list.add_controller(keys);
}
