// What one app may do, as one list: on its page (app.rs), on that of an app that SAM
// does not have yet (new.rs), and on that of a preset (presets.rs). A line for each
// setting says by a sign how it stands, has the switch right beside its name, and then a
// few words, or before a yes SAM's whole sentence for what is risky. A click on the line
// explains the setting below it. The lines stand in SAM's areas, which fold. Above them a
// sentence names the riskiest first, and below them stands what each sign means.
//
// The list decides nothing: areas, order, words and ratings come from sam-jail. What it
// adds up is how many are on, and which area has none: "all off" is a promise, so an
// area that a setting of another one reaches never says it, nor does a preset, which
// holds only some of the settings.
//
// What a line says is a text first (few(), explains()): the page shows it, and a screen
// reader hears the same.
//
// Name, switch and words stand in columns, the same through all areas. In a narrow page
// what a person must see stands below the name, and all other words go; in one that has
// little room for its text the pictures go, too (Columns).

use crate::app::{folder, Last, Set};
use crate::ask;
use crate::call::{Area, Row, Settings};
use crate::signs::{picture, Sign, LEGEND};
use crate::window::{focus, narrow, scrolls, Main};
use adw::prelude::*;
use adw::{glib, gtk};
use glib::clone;
use gtk::accessible::{Property, State};
use gtk::pango;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::iter;
use std::rc::Rc;

// The areas that a person folded, or the settings whose explanation they opened. Both
// outlast the page, which is built anew after each change.
pub type Marks = Rc<RefCell<BTreeSet<String>>>;

// Puts `key` among `all`, or takes it away.
pub fn mark(all: &Marks, key: &str, is: bool) {
    let mut all = all.borrow_mut();
    if is {
        all.insert(key.into());
    } else {
        all.remove(key);
    }
}

// A page as wide as the list needs: the toolkit's own for settings is too narrow for it.
pub struct Page {
    pub bin: adw::BreakpointBin,
    pub scrolls: gtk::ScrolledWindow,
    all: gtk::Box,
}

impl Page {
    pub fn new() -> Page {
        Page::wide(888)
    }

    // The same, up to `most` wide.
    pub fn wide(most: i32) -> Page {
        let all = column(18);
        all.set_margin_top(12);
        all.set_margin_bottom(24);
        all.set_margin_start(12);
        all.set_margin_end(12);
        let clamp = adw::Clamp::builder()
            .maximum_size(most)
            .tightening_threshold(most)
            .child(&all)
            .build();
        let scrolls = scrolls(&clamp);
        let bin = adw::BreakpointBin::builder()
            .child(&scrolls)
            .width_request(360)
            .height_request(1)
            .build();
        Page { bin, scrolls, all }
    }

    pub fn add(&self, part: &impl IsA<gtk::Widget>) {
        self.all.append(part);
    }
}

pub struct List<'a> {
    pub main: &'a Rc<Main>,
    pub settings: &'a Settings,
    // What SAM said beside them.
    pub notes: &'a [String],
    // The apps that "My Presets" is for, or None on the page of a preset itself.
    pub ids: Option<&'a [String]>,
    // Where the person says yes to all of it on this very page, what stands above it for
    // that (ask::sure).
    pub asks: Option<&'a gtk::Widget>,
    pub opens: &'a Marks,
    // What was changed last, and what a change does; `each` gets what changes something.
    pub last: &'a Last,
    pub set: &'a Set,
    pub each: &'a dyn Fn(&gtk::Widget),
}

// What a page needs of its list: the row that has the keyboard first; what was changed
// last, if anything; and the lines with something risky, in their order.
pub struct Shown {
    pub top: gtk::Widget,
    pub changed: Option<gtk::Widget>,
    pub risky: Vec<gtk::Widget>,
}

// What keeps the lines in columns, and what a narrower page does to them, in four steps:
// "Remove" becomes an ×; what stands behind the switch goes below the name; that takes a
// line for each part; and the text needs all of the width.
pub struct Columns {
    pub names: gtk::SizeGroup,
    pub switches: gtk::SizeGroup,
    // The signs of several apps (table.rs).
    pub cells: gtk::SizeGroup,
    points: [adw::Breakpoint; 4],
}

const LESS: usize = 0;
pub const NARROW: usize = 1;
const SLIM: usize = 2;
pub const TINY: usize = 3;
pub const DOWN: gtk::Orientation = gtk::Orientation::Vertical;

impl Columns {
    pub fn new() -> Columns {
        let same = || gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal);
        Columns {
            names: same(),
            switches: same(),
            cells: same(),
            points: [832.0, 660.0, 480.0, 300.0].map(narrow),
        }
    }

    // Has them follow the width of `page`, once all parts are there.
    pub fn follow(self, page: &Page) {
        for point in self.points {
            page.bin.add_breakpoint(point);
        }
    }

    // Has `part` have the `value` for its `property` from the step `from` on. Each step
    // needs that, as of those that fit the toolkit takes the last alone.
    pub fn below(
        &self,
        from: usize,
        part: &impl IsA<glib::Object>,
        property: &str,
        value: impl ToValue,
    ) {
        for point in &self.points[from..] {
            point.add_setter(part, property, Some(&value.to_value()));
        }
    }
}

// The part of a setting's line that changes it, or the line itself where that is empty,
// to find it again once the page is built anew (Sheet::place()).
pub fn named(part: &str, key: &str) -> String {
    format!("{part}\n{key}")
}

// Of the lines and their `parts` what was changed `last`, if anything: that very part, or
// else its line. A folder that is gone, or never came, leaves its place to the line that
// adds one.
pub fn find((key, part): &Last, parts: &[gtk::Widget]) -> Option<gtk::Widget> {
    let works = parts.iter().filter(|part| part.is_sensitive());
    let find = |name: String| works.clone().find(|part| part.widget_name() == name);
    let used = find(named(part, key));
    let adds = || find(named("", "folder:")).filter(|_| key.starts_with("folder:"));
    let changed = used.or_else(|| find(named("", key))).or_else(adds);
    changed.filter(|_| !key.is_empty()).cloned()
}

pub fn column(space: i32) -> gtk::Box {
    gtk::Box::new(DOWN, space)
}

pub fn beside(space: i32, parts: &[&gtk::Widget]) -> gtk::Box {
    let all = gtk::Box::new(gtk::Orientation::Horizontal, space);
    parts.iter().for_each(|part| all.append(*part));
    all
}

// It asks for the room of a single line, and wraps where it gets less.
pub fn label(says: &str, styles: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(says)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .css_classes(styles.to_vec())
        .build()
}

// The colour of a text about something that risky (ask::risk).
fn tone(risk: usize) -> &'static str {
    ["", "", "warning", "error"][risk]
}

// A start option that is not set has no value.
pub fn on(one: &Row) -> bool {
    !one.off() && !(one.choices.is_empty() && one.value.is_empty())
}

// Whether SAM refuses the folder of this line, which is on.
pub fn refused(one: &Row) -> bool {
    one.rating == "refused" && on(one)
}

// Whether it is on and gives the app something, which a folder that SAM refuses does not.
pub fn gives(one: &Row) -> bool {
    on(one) && !refused(one)
}

// How risky what it gives the app is, if that has a rating.
pub fn level(one: &Row) -> Option<usize> {
    one.risk().filter(|_| !refused(one))
}

// Whether it has a value that none of its choices has.
pub fn unknown(one: &Row) -> bool {
    !one.off() && !one.choices.is_empty() && one.now().is_none()
}

pub fn sign(one: &Row) -> Sign {
    // A folder that is off may stand as the one through which the app comes to it.
    let (value, risk) = if on(one) {
        (&one.value, level(one))
    } else {
        (&one.through.value, Some(ask::risk(&one.through.rating)))
    };
    match risk {
        _ if refused(one) => Sign::Refused,
        _ if value.is_empty() => Sign::Off,
        Some(3) => Sign::Dangerous,
        Some(2) => Sign::Twice,
        _ if unknown(one) => Sign::Unknown,
        _ if value == "read-only" && !one.choices.is_empty() => Sign::Reads,
        _ => Sign::On,
    }
}

// The sign of what gives the app the most.
pub fn worst<'a>(rows: impl IntoIterator<Item = &'a Row>) -> Sign {
    rows.into_iter().map(sign).max().unwrap_or(Sign::Off)
}

// The titles of `rows`, in one line. A folder in the home begins with "~" there, as its
// line has it (Row::short), in quotes where more follows it there.
pub fn titles<'a>(rows: impl IntoIterator<Item = &'a Row>) -> String {
    let title = |one: &Row| {
        let line = one.short.trim_start_matches('"');
        let mut ends = one.title.match_indices('/');
        let short = ends.find_map(|(at, _)| {
            let path = format!("~{}", &one.title[at..]);
            line.starts_with(&path).then_some(path)
        });
        short.unwrap_or_else(|| one.title.clone())
    };
    let titles: Vec<_> = rows.into_iter().map(title).collect();
    titles.join(", ")
}

const RATED: [&str; 4] = ["Harmless", "Some access", "Think twice", "Dangerous"];

// What SAM does before it gives an app something that risky.
const ASKS: [&str; 4] = [
    "SAM gives it to an app of yours without a question.",
    "SAM gives it to an app of yours without a question, but for a folder that leads to another \
     place.",
    "SAM asks you before it gives it.",
    "SAM asks you, and a simple yes is not enough.",
];

// What a click on the line of `one` explains, which is more than that says: what the app
// can do with it, what is missing without it, and what is good to know. Each text comes
// after what it is about.
pub fn explains(one: &Row) -> Vec<(String, String)> {
    let more = &one.more;
    let mut all = vec![
        ("With it".into(), more.with.clone()),
        ("Without it".into(), more.without.clone()),
        ("Good to know".into(), more.know.clone()),
    ];
    all.retain(|(_, says)| !says.is_empty());
    all
}

// And what holds for this very app: how risky it is and what that means, and what SAM
// proposed.
pub fn judges(one: &Row) -> Vec<(String, String)> {
    let mut all = vec![];
    if !["", "refused"].contains(&&one.rating[..]) {
        let lets = if one.off() { "Would let" } else { "Lets" };
        let asks = ASKS[ask::risk(&one.rating)];
        let says = format!("{lets} the app {}. {asks}", one.words);
        all.push((ask::rated(&one.rating), says));
    }
    all.push((String::new(), one.proposal.clone()));
    all.retain(|(_, says)| !says.is_empty());
    all
}

// `texts` as a screen reader hears them, none twice.
pub fn said<'a>(texts: impl IntoIterator<Item = &'a str>) -> String {
    let mut all = String::new();
    for says in texts {
        if !all.contains(says) {
            all += &format!("{says}\n");
        }
    }
    all.trim().into()
}

impl List<'_> {
    // Adds all of it to `page`.
    pub fn shows(&self, page: &Page) -> Shown {
        let all = &self.settings.rows;
        let columns = Columns::new();
        let (mut lines, mut risky) = (vec![], vec![]);
        // Its notes, but for those that a setting's hint says, too. The hints come with
        // the lines.
        let advice = ask::advice();
        let hints = all.iter().map(|one| &one.hint);
        for note in self.notes {
            if !hints.clone().any(|hint| hint == note) {
                advice.add(&ask::hint(note, ""));
            }
        }
        let list = column(0);
        list.set_css_classes(&["card", "sam-list"]);
        list.set_overflow(gtk::Overflow::Hidden);
        for area in &self.settings.areas() {
            let rows: Vec<_> = all.iter().filter(|row| row.area == area.title).collect();
            let inside = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .tab_behavior(gtk::ListTabBehavior::Item)
                .build();
            ask::call(&inside, &area.title);
            let band = self.band(area, &rows, &inside);
            for one in rows {
                let row = gtk::ListBoxRow::builder().name(named("", &one.key)).build();
                inside.append(&row);
                if one.key == "folder:" {
                    // Below the pictures of the others.
                    let none = gtk::Box::builder().css_classes(["sam-sign"]).build();
                    let line = beside(8, &[none.upcast_ref()]);
                    adds(self.main, one, &row, &line, self.set);
                    (self.each)(row.upcast_ref());
                } else {
                    let text = self.line(one, &row, &columns, &mut lines);
                    if !one.hint.is_empty() {
                        advice.add(&self.hint(one, &row, &text, &band));
                    }
                    let folds = move |_: &Rc<Main>| text.set_visible(!text.get_visible());
                    self.main.opens(&row, folds);
                }
                if level(one) > Some(1) {
                    risky.push(row.clone().upcast());
                }
                lines.push(row.upcast());
            }
            // From the last line the arrow keys go on to the next area, and from the
            // first one to its own heading, if that folds, or else to the area before. The
            // toolkit fails in the middle, too, as long as only a part of a line had the
            // keyboard: from there they go on to the next line.
            inside.connect_keynav_failed(clone!(
                #[weak]
                band,
                #[upgrade_or]
                glib::Propagation::Proceed,
                move |inside, to| {
                    let up = to == gtk::DirectionType::Up;
                    let next = |one: &gtk::Widget| match up {
                        true => one.prev_sibling(),
                        false => one.next_sibling(),
                    };
                    if let Some(row) = inside.focus_child().and_then(|row| next(&row)) {
                        return row.grab_focus().into();
                    }
                    if up && band.is::<gtk::Expander>() {
                        return band.grab_focus().into();
                    }
                    next(&band).is_some_and(|area| area.child_focus(to)).into()
                }
            ));
            list.append(&band);
        }
        if let Some(warns) = warns(all, |_, says| says.into()) {
            page.add(&warns);
        }
        if hints.chain(self.notes).any(|says| !says.is_empty()) {
            page.add(&advice);
        }
        let (says, top, line) = self.sentence();
        let back = self.back(&line, &columns).unwrap_or_else(|| top.clone());
        // Where the button is gone, the sentence has the keyboard.
        back.set_widget_name(&named("back", "like"));
        lines.push(back);
        page.add(&says);
        if let Some(sure) = self.asks {
            page.add(sure);
        }
        page.add(&list);
        let shown = all.iter();
        let shown = shown.filter(|one| !one.area.is_empty() && one.key != "folder:");
        let mut signs: Vec<_> = shown.map(sign).collect();
        signs.extend(all.iter().any(|one| one.changed).then_some(Sign::Changed));
        page.add(&legend(&signs));
        self.rest(page, &mut lines);
        columns.follow(page);
        Shown {
            top,
            changed: find(self.last, &lines),
            risky,
        }
    }

    // At the end of the sentence's `line` the button that goes back to what SAM proposed,
    // for an app that SAM has and where a permission is not so, whoever changed it.
    fn back(&self, line: &gtk::Box, columns: &Columns) -> Option<gtk::Widget> {
        let other = |one: &Row| !one.choices.is_empty() && !one.proposal.is_empty();
        let has = self.ids.is_some() && self.asks.is_none();
        self.settings.rows.iter().find(|one| has && other(one))?;
        let back = ask::button("Set _Back…", "");
        back.set_halign(gtk::Align::Start);
        back.set_valign(gtk::Align::Center);
        let set = self.set.clone();
        back.connect_clicked(move |_| set("back", "like", &[], "proposal"));
        (self.each)(back.upcast_ref());
        line.append(&back);
        columns.below(NARROW, line, "orientation", DOWN);
        Some(back.upcast())
    }

    // What the app may miss by the setting `one`, with what that would give. Its arrow
    // opens the line `row` with its `text` in the area `band`, and changes nothing, as an
    // app can cause such a hint itself.
    fn hint(
        &self,
        one: &Row,
        row: &gtk::ListBoxRow,
        text: &gtk::Box,
        band: &gtk::Widget,
    ) -> gtk::Widget {
        let (row, text, band) = (row.clone(), text.clone(), band.clone());
        ask::arrow(one, move || {
            if let Some(band) = band.downcast_ref::<gtk::Expander>() {
                band.set_expanded(true);
            }
            text.set_visible(true);
            focus(&row);
        })
    }

    // How many of an area's `rows` are on, but for the usual ones, which SAM gives almost
    // every app; and what is on elsewhere and has `reached` in.
    fn sum(&self, rows: &[&Row], reached: &str) -> String {
        let on = rows.iter().filter(|one| gives(one));
        let usual = on.clone().filter(|one| one.usual).count();
        let more = on.count() - usual;
        let mut says = vec![];
        match (more, usual) {
            (0, 0) => {}
            (0, _) => says.push("only the usual".into()),
            (n, 0) => says.push(format!("{n} on")),
            (n, _) => says.push(format!("{n} on and the usual")),
        }
        if more == 0 && !reached.is_empty() {
            says.push(format!("reached by {reached}"));
        }
        match self.ids {
            _ if !says.is_empty() => says.join(", "),
            Some(_) => "all off".into(),
            None => "none on in this preset".into(),
        }
    }

    // The heading of `area` with its `rows` in the list `inside`, which it folds, but not
    // where the person says yes to all of them. A folded one has the sign of what gives
    // the app the most, also from another area. Its name always says what that means.
    fn band(&self, area: &Area, rows: &[&Row], inside: &gtk::ListBox) -> gtk::Widget {
        let says = self.sum(rows, &area.reached);
        let worst = area.worst(&self.settings.rows);
        let mut name = format!("{}, {says}", area.title);
        if ![Sign::Off, Sign::On].contains(&worst) {
            name += &format!(", {}", worst.says().trim_start_matches("On, "));
        }
        // The number goes below the title only where it has no room beside it.
        let both = adw::WrapBox::builder().child_spacing(8).hexpand(true);
        let both = both.valign(gtk::Align::Center).build();
        both.append(&label(&area.title, &["heading"]));
        both.append(&label(&says, &["caption", "sam-dim"]));
        let head = beside(8, &[both.upcast_ref()]);
        if self.asks.is_some() {
            head.add_css_class("sam-band");
            head.set_accessible_role(gtk::AccessibleRole::Heading);
            ask::call(&head, &name);
            let both = column(0);
            both.append(&head);
            both.append(inside);
            return both.upcast();
        }
        let sign = worst.draw();
        head.append(&sign);
        let folds = self.main.folds.clone();
        let band = gtk::Expander::builder()
            .label_widget(&head)
            .child(inside)
            .expanded(!folds.borrow().contains(&area.title))
            .build();
        ask::call(&band, &name);
        band.bind_property("expanded", &sign, "visible")
            .invert_boolean()
            .sync_create()
            .build();
        let title = area.title.clone();
        band.connect_expanded_notify(move |band| mark(&folds, &title, !band.is_expanded()));
        band.upcast()
    }

    // What the line of `one` shows behind its switch, each text with its style: a few
    // words, but before a yes SAM's whole sentence for what is risky; and then what a
    // person must see at any width.
    fn few(&self, one: &Row) -> Vec<(String, &'static str)> {
        let mut all = vec![];
        let risk = level(one).filter(|risk| *risk > 1);
        let style = risk.map_or(if on(one) { "" } else { "sam-dim" }, tone);
        let asks = self.asks.is_some() && risk.is_some();
        // For a folder they are its path.
        if !asks || one.choices.len() > 2 {
            let short = [&one.short, &one.line];
            let short = short.into_iter().find(|says| !says.is_empty());
            all.extend(short.map(|says| (says.clone(), style)));
        }
        if asks {
            all.push((one.says(), style));
        }
        if unknown(one) {
            all.push((stranger(one), "error"));
        }
        if one.rating == "refused" {
            let style = if one.off() { "sam-dim" } else { "error" };
            all.push((format!("{}: {}", Sign::Refused.says(), one.words), style));
        }
        if !one.reached.is_empty() {
            all.push((one.reached.clone(), tone(ask::risk(&one.through.rating))));
        }
        all
    }

    // What the `part` of the line of `one` does with a value.
    fn does(&self, one: &Row, part: &str) -> impl Fn(&str) + 'static {
        let (set, key, part) = (self.set.clone(), one.key.clone(), part.to_owned());
        move |value: &str| set(&part, &key, &[], value)
    }

    // The switch of `one`, of which a screen reader hears all that the line `says`.
    fn switch(&self, one: &Row, says: &str) -> Option<gtk::Widget> {
        let at = one.choices.iter().position(|c| c.value == one.value)?;
        let switch = gtk::Switch::builder().active(at > 0).build();
        ask::call(&switch, &one.title);
        switch.update_property(&[Property::Description(says)]);
        let (set, first) = (self.does(one, "switch"), one.choices.iter().take(2));
        let first: Vec<_> = first.map(|choice| choice.value.clone()).collect();
        switch.connect_active_notify(move |switch| {
            if let Some(value) = first.get(usize::from(switch.is_active())) {
                set(value);
            }
        });
        Some(switch.upcast())
    }

    // What the app may do in a folder, only while that is on.
    fn ways(&self, one: &Row, columns: &Columns) -> Option<gtk::Widget> {
        let ways = one.choices.get(1..).filter(|ways| ways.len() > 1)?;
        ways.iter().find(|way| way.value == one.value)?;
        let both = adw::ToggleGroup::builder()
            .can_shrink(false)
            .halign(gtk::Align::Start)
            .build();
        for way in ways {
            let way = adw::Toggle::builder().name(&way.value).label(&way.title);
            both.add(way.build());
        }
        both.set_active_name(Some(&one.value));
        let says = format!("{}: what the app may do there", one.title);
        ask::call(&both, &says);
        columns.below(TINY, &both, "orientation", DOWN);
        let set = self.does(one, "ways");
        both.connect_active_name_notify(move |both| {
            if let Some(way) = both.active_name() {
                set(&way);
            }
        });
        Some(both.upcast())
    }

    // What takes a folder of the person's own off the list, whether it is on or off.
    fn removes(&self, one: &Row, columns: &Columns) -> Option<gtk::Widget> {
        let path = one.key.strip_prefix("folder:")?;
        let set = self.does(one, "");
        let remove = removes(self.main, path, "", move || set("remove"));
        let short = gtk::Image::from_icon_name("window-close-symbolic");
        columns.below(LESS, &remove, "child", short);
        Some(remove.upcast())
    }

    // Fills `row` with the line of the setting `one`, and gives its explanation, which is
    // out of sight until the person opens it. Adds what changes the setting to `parts`.
    fn line(
        &self,
        one: &Row,
        row: &gtk::ListBoxRow,
        columns: &Columns,
        parts: &mut Vec<gtk::Widget>,
    ) -> gtk::Box {
        let few = self.few(one);
        let now = one.now().map_or("", |choice| &choice.title);
        let (says, shown) = (one.says(), few.iter().map(|(says, _)| &says[..]));
        let all = iter::once(now).chain(shown);
        let mark = one.changed.then_some(Sign::Changed.says());
        let mark = mark.unwrap_or_default();
        let all = said(all.chain([&one.short[..], &one.line, &says, mark, &one.proposal]));

        let [turns, ways, remove] = [
            ("switch", self.switch(one, &all)),
            ("ways", self.ways(one, columns)),
            ("remove", self.removes(one, columns)),
        ]
        .map(|(name, part)| {
            part.inspect(|part| {
                part.set_widget_name(&named(name, &one.key));
                part.set_valign(gtk::Align::Center);
                (self.each)(part);
                parts.push(part.clone());
            })
        });
        let turned = adw::Bin::builder().css_classes(["sam-switch"]).build();
        turned.set_child(turns.as_ref());
        columns.switches.add_widget(&turned);
        let name = name(one, columns);
        let front = beside(0, &[name.upcast_ref(), turned.upcast_ref()]);
        front.set_hexpand(false);

        // Behind the switch.
        let rest = beside(8, &[]);
        let must = level(one) > Some(1) || ways.is_some() || remove.is_some() || few.len() > 1;
        if one.choices.len() > 2 {
            let both = adw::Bin::builder().css_classes(["sam-ways"]).build();
            both.set_child(ways.as_ref());
            columns.below(NARROW, &both, "visible", ways.is_some());
            rest.append(&both);
        }
        let words = column(2);
        words.set_hexpand(true);
        words.set_valign(gtk::Align::Center);
        for (says, style) in &few {
            words.append(&label(says, &["caption", style]));
        }
        let end = beside(8, &[words.upcast_ref()]);
        remove.iter().for_each(|remove| end.append(remove));
        rest.append(&end);
        let line = beside(0, &[front.upcast_ref(), rest.upcast_ref()]);
        line.add_css_class("sam-line");
        columns.below(NARROW, &line, "orientation", DOWN);
        columns.below(NARROW, &rest, "name", "sam-below");
        columns.below(SLIM, &rest, "orientation", DOWN);
        columns.below(TINY, &rest, "name", "sam-tiny");
        columns.below(NARROW, &rest, "visible", must);

        let mut more = [explains(one), judges(one)].concat();
        // The last says what SAM proposed.
        if let Some(last) = more.last_mut().filter(|_| one.changed) {
            last.0 = mark.into();
        }
        let text = opened(&more, columns);
        let whole = column(0);
        whole.append(&line);
        if self.asks.is_some() && level(one) > Some(1) {
            // What is risky stands open before a yes, until a click asks for more.
            let brief = label(&one.line, &["caption", "sam-text"]);
            columns.below(TINY, &brief, "name", "sam-tiny");
            text.bind_property("visible", &brief, "visible")
                .invert_boolean()
                .sync_create()
                .build();
            whole.append(&brief);
        }
        whole.append(&text);
        row.set_child(Some(&whole));
        tells(one, row, all, &text, more, self.opens);
        text
    }

    // The sentence for who reads one line only, in a list of its own, as only a row there
    // can have the keyboard, and its row: what is risky, by its rating, then all else that
    // is on, but for the usual, and then the areas where nothing is. Before a yes all of
    // it is named by its rating, also what the app may always do. Last comes the line in it
    // that the words fill.
    fn sentence(&self) -> (gtk::ListBox, gtk::Widget, gtk::Box) {
        let all = &self.settings.rows;
        let says = rated(all, self.asks.is_some(), |rows| {
            titles(rows.iter().copied())
        });
        let named = |one: &Row| says.iter().any(|(at, _)| level(one) == Some(*at));
        let more = |one: &&Row| gives(one) && !one.usual && !named(one);
        let also = titles(all.iter().filter(more).filter(|_| self.asks.is_none()));
        let shut = |area: &Area| {
            let mut rows = all.iter().filter(|one| one.area == area.title);
            self.ids.is_some() && area.reached.is_empty() && !rows.any(gives)
        };
        let shut = self.settings.areas().into_iter().filter(shut);
        let shut: Vec<_> = shut.map(|area| area.title).collect();
        let below = [("Also", also), ("All off", shut.join(", "))];
        let below = below.iter().filter(|(_, names)| !names.is_empty());
        let below: Vec<_> = below
            .map(|(leads, names)| format!("{leads}: {names}."))
            .collect();
        states(all, says, &below)
    }

    // Adds what is no permission: what the app may always do, the presets, and whether
    // SAM hides the menu entries of others.
    fn rest(&self, page: &Page, parts: &mut Vec<gtk::Widget>) {
        let rows = self.settings.rows.iter().filter(|one| one.area.is_empty());
        let (sets, says): (Vec<_>, Vec<_>) = rows.partition(|one| !one.choices.is_empty());
        if !says.is_empty() {
            let says: Vec<_> = says.iter().map(|one| &one.words[..]).collect();
            let says = format!("Always: the app may {}.", says.join("; "));
            page.add(&label(&says, &["caption", "sam-dim"]));
        }
        if let Some(ids) = self.ids {
            let [block, row] = self.main.block(ids, self.set, self.each);
            page.add(&block);
            parts.push(row);
        }
        for one in sets {
            let says = "How this app appears in your application menu.";
            let group = ask::leads("Menu Entries", says);
            let full = one.says();
            if let Some(switch) = self.switch(one, &said([&one.line[..], &full])) {
                let row = ask::row(&one.title, &one.line);
                ask::whole(&row, &full);
                switch.set_widget_name(&named("switch", &one.key));
                switch.set_valign(gtk::Align::Center);
                row.add_suffix(&switch);
                row.set_activatable_widget(Some(&switch));
                // With that a screen reader hears only what the row shows, and not the rest.
                switch.reset_relation(gtk::AccessibleRelation::DescribedBy);
                (self.each)(&switch);
                group.add(&row);
                parts.push(switch);
            } else {
                group.add(&ask::row(&one.title, &stranger(one)));
            }
            page.add(&group);
        }
    }
}

// What the window says of a value that it does not know.
pub fn stranger(one: &Row) -> String {
    format!("The window does not know SAM's answer \"{}\".", one.value)
}

// The warnings about the settings `rows`, if any: a folder that SAM refuses, and what one
// lacks, in SAM's words as `of` has them for that row.
pub fn warns(rows: &[Row], of: impl Fn(&Row, &str) -> String) -> Option<impl IsA<gtk::Widget>> {
    let (all, mut any) = (ask::group(""), false);
    let mut warn = |title: &str, says: &str| {
        all.add(&ask::warning(title, says));
        any = true;
    };
    for one in rows {
        if refused(one) {
            let title = format!("{}: {}", Sign::Refused.says(), one.title);
            warn(&title, &of(one, &one.words));
        }
        if !one.lacks.is_empty() {
            warn(&of(one, &one.lacks), "");
        }
    }
    any.then_some(all)
}

// What is risky in `rows`, by its rating, the highest first, in the words that `names` has
// for the rows of each. All that has a rating is in it where the person sees it `whole`.
pub fn rated(rows: &[Row], whole: bool, names: impl Fn(&[&Row]) -> String) -> Vec<(usize, String)> {
    let highest = rows.iter().filter_map(level).max();
    let leads = |at: &usize| whole || *at > 1 || *at > 0 && Some(*at) == highest;
    let rated = |at| {
        let of = rows.iter().filter(|one| level(one) == Some(at));
        (at, names(&of.collect::<Vec<_>>()))
    };
    let mut says: Vec<_> = (0..=3).rev().filter(leads).map(rated).collect();
    says.retain(|(_, names)| !names.is_empty());
    says
}

// The sentence above the settings `rows`, in a list of its own, its row, and the line of
// its words: what is risky (rated()), and `below` that in small what else there is to say.
pub fn states(
    rows: &[Row],
    mut says: Vec<(usize, String)>,
    below: &[String],
) -> (gtk::ListBox, gtk::Widget, gtk::Box) {
    if says.is_empty() {
        let none = match rows.iter().any(|one| level(one).is_some()) {
            true => "Nothing that is on raises the risk",
            false => "Nothing is on",
        };
        says.push((0, none.into()));
    }
    let words = column(2);
    words.set_hexpand(true);
    for (at, names) in &says {
        words.append(&label(RATED[*at], &["heading", tone(*at)]));
        words.append(&label(&format!("{names}."), &[]));
    }
    for line in below {
        words.append(&label(line, &["caption", "sam-dim"]));
    }
    let sign = worst(rows).draw();
    sign.set_valign(gtk::Align::Start);
    let line = beside(10, &[words.upcast_ref()]);
    let both = beside(10, &[sign.upcast_ref(), line.upcast_ref()]);
    both.add_css_class("sam-says");
    let row = gtk::ListBoxRow::builder()
        .activatable(false)
        .child(&both)
        .build();
    let says = says.iter();
    let says = says.map(|(at, names)| format!("{}: {names}", RATED[*at]));
    let says = says.collect::<Vec<_>>().join(". ");
    ask::call(&row, &format!("Risk of these settings: {says}"));
    row.update_property(&[Property::Description(&below.join("\n"))]);
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    list.append(&row);
    (list, row.upcast(), line)
}

impl Area {
    // The sign of the setting in `rows` that gives the app the most here, also from another
    // area.
    pub fn worst<'a>(&self, rows: impl IntoIterator<Item = &'a Row>) -> Sign {
        let reach = |one: &Row| self.reached.split(", ").any(|title| title == one.title);
        let rows = rows.into_iter();
        worst(rows.filter(|one| one.area == self.title || reach(one)))
    }
}

// Fills `row` with the `line` that adds a folder of the person's own, by `one`.
fn adds(main: &Rc<Main>, one: &Row, row: &gtk::ListBoxRow, line: &gtk::Box, set: &Set) {
    let name = gtk::Label::builder()
        .label(&one.title)
        .use_underline(true)
        .mnemonic_widget(row)
        .build();
    line.append(&picture(&one.key));
    line.append(&name);
    line.add_css_class("sam-line");
    row.set_child(Some(line));
    ask::call(row, &one.title.replace('_', ""));
    let set = set.clone();
    main.opens(row, move |main| {
        let set = set.clone();
        folder(main, move |_, at| {
            set("", &format!("folder:{at}"), &[], "read-only");
        });
    });
}

// The button that takes the folder `path` off the list, or off those `of` some apps, which
// `does` that.
pub fn removes(main: &Rc<Main>, path: &str, of: &str, does: impl Fn() + 'static) -> gtk::Button {
    let says = format!(
        "Remove the folder {path:?} from the list{of}. The folder itself is not deleted from \
         your disk."
    );
    let remove = gtk::Button::builder()
        .child(&gtk::Label::new(Some("Remove")))
        .tooltip_text(&says)
        .css_classes(["sam-remove"])
        .build();
    ask::call(&remove, &says);
    let main = main.clone();
    remove.connect_clicked(move |_| {
        // The second click of a double click would remove the next one.
        ask::calm(&main.toasts);
        does();
    });
    remove
}

// Has the `row` of `one` say `all` of it, and `more` while its `text` is in sight, which
// `opens` notes for the next page.
pub fn tells(
    one: &Row,
    row: &gtk::ListBoxRow,
    all: String,
    text: &gtk::Box,
    more: Vec<(String, String)>,
    opens: &Marks,
) {
    text.set_visible(opens.borrow().contains(&one.key));
    ask::call(row, &one.title);
    let (opens, key) = (opens.clone(), one.key.clone());
    let tells = clone!(
        #[weak]
        row,
        move |text: &gtk::Box| {
            let open = text.get_visible();
            mark(&opens, &key, open);
            let more = more.iter().filter(|_| open);
            let more = more.flat_map(|(name, says)| [&name[..], says]);
            let says = said(iter::once(&all[..]).chain(more));
            row.update_property(&[Property::Description(&says)]);
            row.update_state(&[State::Expanded(Some(open))]);
        }
    );
    tells(text);
    text.connect_visible_notify(tells);
}

// The name of `one` beside its picture. That of a folder of the person's own is the last
// part of its path.
pub fn title(one: &Row, style: &str) -> gtk::Label {
    let last = one.title.rsplit('/').find(|part| !part.is_empty());
    let last = last.filter(|_| one.key.starts_with("folder:"));
    let title = label(last.unwrap_or(&one.title), &[style]);
    title.set_tooltip_text(Some(&format!("{}\n{}", one.title, one.line)));
    title
}

// The front of the line of `one`: its sign, its picture and its name, and a pen where the
// person changed it. It keeps the width of its column, whatever stands behind the switch,
// and only a longer name than SAM has itself is cut. In a narrow page it has three lines.
fn name(one: &Row, columns: &Columns) -> gtk::Box {
    let title = title(one, if on(one) { "" } else { "sam-dim" });
    title.set_wrap(false);
    if title.label().chars().count() > 27 {
        title.set_ellipsize(pango::EllipsizeMode::End);
        title.set_width_chars(27);
        title.set_max_width_chars(27);
    }
    columns.below(NARROW, &title, "width-chars", -1);
    columns.below(NARROW, &title, "ellipsize", pango::EllipsizeMode::End);
    columns.below(NARROW, &title, "wrap", true);
    columns.below(NARROW, &title, "lines", 3);
    let (sign, picture) = (sign(one).draw(), picture(&one.key));
    columns.below(TINY, &picture, "visible", false);
    let name = [sign.upcast_ref(), picture.upcast_ref(), title.upcast_ref()];
    let name = beside(8, &name);
    // Its room is always there, so that no switch moves as it comes, but in a narrow page.
    let pen = Sign::Changed.draw();
    pen.set_opacity(f64::from(u8::from(one.changed)));
    columns.below(NARROW, &pen, "visible", one.changed);
    name.append(&pen);
    name.set_hexpand(true);
    columns.names.add_widget(&name);
    name
}

// The explanation `more` (explains) below a line: each text right of what it is about, or
// in a narrow page below that. What the person changed has the pen in front, too.
pub fn opened(more: &[(String, String)], columns: &Columns) -> gtk::Box {
    let all = column(4);
    let leads = gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal);
    all.set_css_classes(&["caption", "sam-text"]);
    columns.below(TINY, &all, "name", "sam-tiny");
    for (name, says) in more {
        let (name, says) = (label(name, &["sam-dim"]), label(says, &[]));
        // One that wraps cannot ask for a width: the toolkit warns.
        name.set_wrap(false);
        name.set_width_chars(13);
        let lead = beside(4, &[name.upcast_ref()]);
        if name.label() == Sign::Changed.says() {
            lead.prepend(&Sign::Changed.draw());
        }
        lead.set_valign(gtk::Align::Start);
        lead.set_visible(!name.label().is_empty());
        leads.add_widget(&lead);
        says.set_hexpand(true);
        let both = beside(10, &[lead.upcast_ref(), says.upcast_ref()]);
        columns.below(NARROW, &both, "orientation", DOWN);
        columns.below(NARROW, &both, "spacing", 0);
        all.append(&both);
    }
    all
}

// What the signs mean, only those that are `there`.
pub fn legend(there: &[Sign]) -> adw::WrapBox {
    let all = adw::WrapBox::builder()
        .child_spacing(16)
        .line_spacing(6)
        .build();
    for sign in LEGEND.into_iter().filter(|sign| there.contains(sign)) {
        let says = label(sign.says(), &["caption", "sam-dim"]);
        all.append(&beside(6, &[sign.draw().upcast_ref(), says.upcast_ref()]));
    }
    all
}
