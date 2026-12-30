// What one app may do, as one list: on its page (app.rs), on that of an app that SAM
// does not have yet (new.rs), and on that of a preset (presets.rs). A line for each
// setting says by a sign how it stands, has the switch right beside its name, and then a
// few words, or for a risky one SAM's whole sentence. A click on the line explains the
// setting below it. The lines stand in SAM's four areas, which fold. Above them a
// sentence names the riskiest first, and below them stands what each sign means.
//
// The list decides nothing: areas, order, words and ratings come from sam-jail. What it
// adds up is how many are on, and which area has none: "all off" is a promise, so an
// area that a setting of another one reaches never says it.
//
// Name, switch and words stand in columns, the same through all areas. In a narrow page
// what a person must see stands below the name, and all other words go; in one that has
// little room for its text the pictures go, too (Columns).

use crate::app::{folder, Last, Set};
use crate::ask;
use crate::call::{Area, Row, Settings};
use crate::signs::{picture, Sign};
use crate::window::{focus, scrolls, Main};
use adw::prelude::*;
use adw::{glib, gtk};
use glib::clone;
use gtk::accessible::{Property, State};
use gtk::pango;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

// The areas that a person folded, or the settings whose explanation they opened. Both
// outlast the page, which is built anew after each change.
pub type Marks = Rc<RefCell<BTreeSet<String>>>;

// A page as wide as the list needs: the toolkit's own for settings is too narrow for it.
pub struct Page {
    pub bin: adw::BreakpointBin,
    all: gtk::Box,
}

impl Page {
    pub fn new() -> Page {
        let all = column(18);
        all.set_margin_top(12);
        all.set_margin_bottom(24);
        all.set_margin_start(12);
        all.set_margin_end(12);
        let clamp = adw::Clamp::builder()
            .maximum_size(888)
            .tightening_threshold(888)
            .child(&all)
            .build();
        let bin = adw::BreakpointBin::builder()
            .child(&scrolls(&clamp))
            .width_request(360)
            .height_request(1)
            .build();
        Page { bin, all }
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
    // The apps that "My Presets" is for, or None where it has no place.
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
struct Columns {
    names: gtk::SizeGroup,
    switches: gtk::SizeGroup,
    points: [adw::Breakpoint; 4],
}

const LESS: usize = 0;
const NARROW: usize = 1;
const SLIM: usize = 2;
const TINY: usize = 3;

impl Columns {
    fn new() -> Columns {
        let below = |most| {
            use adw::{BreakpointCondition as When, LengthUnit::*};
            let most = |unit| {
                let width = adw::BreakpointConditionLengthType::MaxWidth;
                When::new_length(width, most, unit)
            };
            adw::Breakpoint::new(When::new_or(most(Sp), most(Px)))
        };
        Columns {
            names: gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal),
            switches: gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal),
            points: [832.0, 660.0, 480.0, 300.0].map(below),
        }
    }

    // Has `part` have the `value` for its `property` from the step `from` on. Each step
    // needs that, as of those that fit the toolkit takes the last alone.
    fn below(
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
fn named(part: &str, key: &str) -> String {
    format!("{part}\n{key}")
}

fn column(space: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Vertical, space)
}

// It asks for the room of a single line, and wraps where it gets less.
fn label(says: &str, styles: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(says)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .css_classes(styles.to_vec())
        .build()
}

// The same, with the beginning `leads` in bold.
fn led(leads: &str, says: &str) -> gtk::Label {
    let label = label(&format!("{leads}{says}"), &[]);
    let mut bold = pango::AttrInt::new_weight(pango::Weight::Bold);
    bold.set_end_index(leads.len() as u32);
    let all = pango::AttrList::new();
    all.insert(bold);
    label.set_attributes(Some(&all));
    label
}

// The colour of a text about something that risky (ask::risk).
fn tone(risk: usize) -> &'static str {
    ["", "", "warning", "error"][risk]
}

// Whether SAM refuses the folder of this line, which so gives the app nothing.
fn refused(one: &Row) -> bool {
    one.rating == "refused" && !one.off()
}

// How risky what is on is. A start option that is not set has no value.
fn risk(one: &Row) -> Option<usize> {
    one.risk().filter(|_| !refused(one))
}

fn on(one: &Row) -> bool {
    !one.off() && !(one.choices.is_empty() && one.value.is_empty())
}

fn sign(one: &Row) -> Sign {
    match risk(one) {
        _ if refused(one) => Sign::Refused,
        // It is off, but the app comes to it through another folder.
        _ if !on(one) && one.reached.is_empty() => Sign::Off,
        Some(3) => Sign::Dangerous,
        Some(2) => Sign::Twice,
        _ if one.value == "read-only" && !one.choices.is_empty() => Sign::Reads,
        _ => Sign::On,
    }
}

// The titles of `rows`, in one line. A folder in the home begins with "~" there, as its
// line has it (Row::short).
fn titles<'a>(rows: impl IntoIterator<Item = &'a Row>) -> String {
    let title = |one: &Row| {
        let mut ends = one.title.match_indices('/');
        let short = ends.find_map(|(at, _)| {
            let path = format!("~{}", &one.title[at..]);
            one.short.starts_with(&path).then_some(path)
        });
        short.unwrap_or_else(|| one.title.clone())
    };
    let titles: Vec<_> = rows.into_iter().map(title).collect();
    titles.join(", ")
}

// What SAM does before it gives an app something that risky.
const ASKS: [&str; 4] = [
    "SAM gives it to an app of yours without a question.",
    "SAM gives it to an app of yours without a question, but for a folder that leads to another \
     place.",
    "SAM asks you before it gives it.",
    "SAM asks you, and a simple yes is not enough.",
];

impl List<'_> {
    // Adds all of it to `page`.
    pub fn shows(&self, page: &Page) -> Shown {
        let (all, columns) = (&self.settings.rows, Columns::new());
        let (mut lines, mut risky) = (vec![], vec![]);
        // SAM's advice: its notes, but for those that a setting's hint says, too. The
        // hints come with the lines.
        let says = "What SAM noticed. An arrow leads to the setting, and changes nothing.";
        let advice = ask::group("Advice");
        advice.update_property(&[Property::Description(says)]);
        let hints = all.iter().map(|one| &one.hint);
        for note in self.notes {
            if !hints.clone().any(|hint| hint == note) {
                advice.add(&ask::hint(note, ""));
            }
        }
        let list = column(0);
        list.set_css_classes(&["card", "sam-list"]);
        list.set_overflow(gtk::Overflow::Hidden);
        for area in &self.settings.areas {
            let rows: Vec<_> = all.iter().filter(|row| row.area == area.title).collect();
            let inside = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .tab_behavior(gtk::ListTabBehavior::Item)
                .build();
            ask::call(&inside, &area.title);
            let band = self.band(area, &rows, &inside);
            let mut does: Vec<Box<dyn Fn()>> = vec![];
            for one in rows {
                let row = gtk::ListBoxRow::builder().name(named("", &one.key)).build();
                inside.append(&row);
                if one.key == "folder:" {
                    does.push(self.adds(one, &row));
                } else {
                    let text = self.line(one, &row, &columns, &mut lines);
                    if !one.hint.is_empty() {
                        advice.add(&self.hint(one, &row, &text, &band));
                    }
                    does.push(Box::new(move || text.set_visible(!text.get_visible())));
                }
                if risk(one) > Some(1) {
                    risky.push(row.clone().upcast());
                }
                lines.push(row.upcast());
            }
            inside.connect_row_activated(move |_, row| {
                if let Some(does) = does.get(row.index() as usize) {
                    does();
                }
            });
            // From the last line the arrow keys go on to the next area, and from the
            // first one to its own heading.
            inside.connect_keynav_failed(clone!(
                #[weak]
                list,
                #[upgrade_or]
                glib::Propagation::Proceed,
                move |_, to| {
                    list.child_focus(to);
                    glib::Propagation::Stop
                }
            ));
            list.append(&band);
        }
        let warns = ask::group("");
        for one in all {
            if refused(one) {
                let says = format!("SAM refuses this folder: {}", one.title);
                warns.add(&ask::warning(&says, &one.words));
            }
            if !one.lacks.is_empty() {
                warns.add(&ask::warning(&one.lacks, ""));
            }
        }
        if all.iter().any(|one| refused(one) || !one.lacks.is_empty()) {
            page.add(&warns);
        }
        if hints.chain(self.notes).any(|says| !says.is_empty()) {
            page.add(&advice);
        }
        let (says, top) = self.sentence();
        page.add(&says);
        if let Some(sure) = self.asks {
            page.add(sure);
        }
        page.add(&list);
        page.add(&legend(all));
        self.rest(page, &mut lines);
        for point in columns.points {
            page.bin.add_breakpoint(point);
        }
        let (key, part) = self.last;
        let find = |name: String| lines.iter().find(|line| line.widget_name() == name);
        let changed = find(named(&part.join(" "), key)).filter(|part| part.is_sensitive());
        // A folder that is gone, or never came, leaves its place to the line that adds one.
        let folder = || {
            key.starts_with("folder:")
                .then(|| find(named("", "folder:")))
        };
        let changed = changed
            .or_else(|| find(named("", key)))
            .or_else(|| folder().flatten());
        Shown {
            top,
            changed: changed.filter(|_| !key.is_empty()).cloned(),
            risky,
        }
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

    // The heading of `area` with its `rows` in the list `inside`, which it folds, but not
    // where the person says yes to all of them. It says how many are on, but for the
    // usual ones, which SAM gives almost every app and which so have no label. A folded
    // one has the sign of its riskiest line, or of what reaches in from another area.
    fn band(&self, area: &Area, rows: &[&Row], inside: &gtk::ListBox) -> gtk::Widget {
        let is_usual = |one: &&&Row| one.label.is_empty() && !one.choices.is_empty();
        let (usual, more): (Vec<&&Row>, Vec<&&Row>) =
            rows.iter().filter(|one| on(one)).partition(is_usual);
        let mut says = match (more.len(), usual.len()) {
            (0, 0) => String::new(),
            (0, _) => "only the usual".into(),
            (n, 0) => format!("{n} on"),
            (n, _) => format!("{n} on and the usual"),
        };
        if more.is_empty() && !area.reached.is_empty() {
            let comma = if says.is_empty() { "" } else { ", " };
            says += &format!("{comma}reached by {}", area.reached);
        }
        if says.is_empty() {
            says = "all off".into();
        }
        let reach = |one: &&Row| area.reached.split(", ").any(|title| title == one.title);
        let reach = self.settings.rows.iter().filter(reach);
        let worst = rows.iter().copied().chain(reach).map(sign).max();
        let sign = worst.unwrap_or(Sign::Off).draw();
        let head = gtk::Box::builder().spacing(8).hexpand(true).build();
        // The number goes below the title only where it has no room beside it.
        let both = adw::WrapBox::builder().child_spacing(8).hexpand(true);
        let both = both.valign(gtk::Align::Center).build();
        both.append(&label(&area.title, &["heading"]));
        both.append(&label(&says, &["caption", "sam-dim"]));
        head.append(&both);
        let risk = rows.iter().filter_map(|one| risk(one)).max();
        let risk = risk.filter(|risk| *risk > 1).map_or("", |risk| RATED[risk]);
        let comma = if risk.is_empty() { "" } else { ", " };
        let name = format!("{}, {says}{comma}{risk}", area.title);
        if self.asks.is_some() {
            head.add_css_class("sam-band");
            head.set_accessible_role(gtk::AccessibleRole::Heading);
            ask::call(&head, &name);
            let both = column(0);
            both.append(&head);
            both.append(inside);
            return both.upcast();
        }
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
        band.connect_expanded_notify(move |band| {
            let mut folds = folds.borrow_mut();
            match band.is_expanded() {
                true => folds.remove(&title),
                false => folds.insert(title.clone()),
            };
        });
        band.upcast()
    }

    // The line in the files' area that adds a folder of the person's own.
    fn adds(&self, one: &Row, row: &gtk::ListBoxRow) -> Box<dyn Fn()> {
        let name = gtk::Label::builder()
            .label(&one.title)
            .use_underline(true)
            .mnemonic_widget(row)
            .build();
        // Below the pictures of the others.
        let none = gtk::Box::builder().css_classes(["sam-sign"]).build();
        let line = gtk::Box::builder().css_classes(["sam-line"]).spacing(8);
        let line = line.build();
        line.append(&none);
        line.append(&picture(&one.key));
        line.append(&name);
        row.set_child(Some(&line));
        ask::call(row, &one.title.replace('_', ""));
        (self.each)(row.upcast_ref());
        let (main, set) = (self.main.clone(), self.set.clone());
        Box::new(move || {
            let set = set.clone();
            folder(&main, move |_, at| {
                set(&format!("folder:{at}"), &[], "read-only");
            });
        })
    }

    // Fills `row` with the line of the setting `one`, and gives its explanation, which is
    // out of sight until the person opens it. Adds what changes the setting to `parts`.
    //
    // A folder has one switch more than others beside its own: what the app may do there,
    // only while it is on. A folder of the person's own has a button that takes it off the
    // list, whether it is on or off.
    fn line(
        &self,
        one: &Row,
        row: &gtk::ListBoxRow,
        columns: &Columns,
        parts: &mut Vec<gtk::Widget>,
    ) -> gtk::Box {
        let path = one.key.strip_prefix("folder:");
        let at = one.choices.iter().position(|c| c.value == one.value);
        let unknown = match at {
            None if !one.choices.is_empty() => {
                format!("The window does not know SAM's answer \"{}\".", one.value)
            }
            _ => String::new(),
        };
        let does = |part: &str| {
            let (set, key, part) = (self.set.clone(), one.key.clone(), [part.to_owned()]);
            move |value: &str| set(&key, &part, value)
        };
        let mut changes = |part: &gtk::Widget, name: &str| {
            part.set_widget_name(&named(name, &one.key));
            part.set_valign(gtk::Align::Center);
            (self.each)(part);
            parts.push(part.clone());
        };

        // Its name. That of a folder's own path is the last part, as the path follows.
        let last = one.title.rsplit('/').find(|part| !part.is_empty());
        let last = last.filter(|_| path.is_some());
        let title = label(last.unwrap_or(&one.title), &[]);
        title.set_tooltip_text(Some(&format!("{}\n{}", one.title, one.line)));
        // It keeps the width of its column, whatever stands behind the switch, and only a
        // longer one than SAM has itself is cut. In a narrow page it has three lines.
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
        if !on(one) {
            title.add_css_class("sam-dim");
        }
        let (sign, picture) = (sign(one).draw(), picture(&one.key));
        columns.below(TINY, &picture, "visible", false);
        let name = gtk::Box::builder().spacing(8).hexpand(true).build();
        name.append(&sign);
        name.append(&picture);
        name.append(&title);
        columns.names.add_widget(&name);

        let all = said(one);
        let turns = adw::Bin::builder().css_classes(["sam-switch"]).build();
        columns.switches.add_widget(&turns);
        if let Some(at) = at {
            let switch = gtk::Switch::builder().active(at > 0).build();
            ask::call(&switch, &one.title);
            switch.update_property(&[Property::Description(&all)]);
            let (set, first) = (does("switch"), one.choices.iter().take(2));
            let first: Vec<_> = first.map(|choice| choice.value.clone()).collect();
            switch.connect_active_notify(move |switch| {
                if let Some(value) = first.get(usize::from(switch.is_active())) {
                    set(value);
                }
            });
            changes(switch.upcast_ref(), "switch");
            turns.set_child(Some(&switch));
        }
        let front = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        front.set_hexpand(false);
        front.append(&name);
        front.append(&turns);

        // Behind the switch.
        let rest = gtk::Box::builder().spacing(8).hexpand(true).build();
        if one.choices.len() > 2 || path.is_some() {
            let ways = adw::Bin::builder().css_classes(["sam-ways"]).build();
            if at > Some(0) {
                let both = adw::ToggleGroup::builder()
                    .can_shrink(false)
                    .halign(gtk::Align::Start)
                    .build();
                for way in &one.choices[1..] {
                    let way = adw::Toggle::builder().name(&way.value).label(&way.title);
                    both.add(way.build());
                }
                both.set_active_name(Some(&one.value));
                let says = format!("{}: what the app may do there", one.title);
                ask::call(&both, &says);
                columns.below(TINY, &both, "orientation", gtk::Orientation::Vertical);
                let set = does("ways");
                both.connect_active_name_notify(move |both| {
                    if let Some(way) = both.active_name() {
                        set(&way);
                    }
                });
                changes(both.upcast_ref(), "ways");
                ways.set_child(Some(&both));
            } else {
                columns.below(NARROW, &ways, "visible", false);
            }
            rest.append(&ways);
        }
        let risk = risk(one).filter(|risk| *risk > 1);
        let words = column(2);
        words.set_hexpand(true);
        words.set_valign(gtk::Align::Center);
        let few = if one.short.is_empty() {
            &one.line
        } else {
            &one.short
        };
        let few = if unknown.is_empty() { few } else { &unknown };
        let folds = one.choices.len() > 2;
        let adds = |says: &str, style: &str| words.append(&label(says, &["caption", style]));
        // Before a yes what is risky has SAM's whole sentence in sight.
        let asks = self.asks.is_some() && risk.is_some();
        if !asks || folds {
            adds(few, risk.map_or(if on(one) { "" } else { "sam-dim" }, tone));
        }
        if asks {
            adds(&one.says(), risk.map_or("", tone));
        }
        if refused(one) {
            adds(&format!("SAM refuses this folder: {}", one.words), "error");
        }
        if !one.reached.is_empty() {
            adds(&one.reached, "");
        }
        let end = gtk::Box::builder().spacing(8).hexpand(true).build();
        end.append(&words);
        if let Some(path) = path {
            let says = format!(
                "Remove the folder {path:?} from the list. The folder itself is not deleted from \
                 your disk."
            );
            let (long, short) = (
                gtk::Label::new(Some("Remove")),
                gtk::Image::from_icon_name("window-close-symbolic"),
            );
            short.set_visible(false);
            let both = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            both.append(&long);
            both.append(&short);
            columns.below(LESS, &long, "visible", false);
            columns.below(LESS, &short, "visible", true);
            let remove = gtk::Button::builder()
                .child(&both)
                .tooltip_text(&says)
                .css_classes(["sam-remove"])
                .build();
            ask::call(&remove, &says);
            let (set, main) = (does(""), self.main.clone());
            remove.connect_clicked(move |_| {
                // The second click of a double click would remove the next one.
                ask::calm(&main.toasts);
                set("remove");
            });
            changes(remove.upcast_ref(), "remove");
            end.append(&remove);
        }
        rest.append(&end);

        let line = gtk::Box::builder().css_classes(["sam-line"]).build();
        line.append(&front);
        line.append(&rest);
        let down = gtk::Orientation::Vertical;
        columns.below(NARROW, &line, "orientation", down);
        columns.below(NARROW, &rest, "name", "sam-below");
        columns.below(SLIM, &rest, "orientation", down);
        columns.below(TINY, &rest, "name", "sam-tiny");
        let must = risk.is_some() || on(one) && folds || path.is_some();
        if !must && !refused(one) && one.reached.is_empty() && unknown.is_empty() {
            columns.below(NARROW, &rest, "visible", false);
        }

        let text = self.explains(one, columns);
        let is_open = self.opens.borrow().contains(&one.key);
        text.set_visible(is_open);
        let whole = column(0);
        whole.append(&line);
        if asks {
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
        ask::call(row, &one.title);
        let tells = clone!(
            #[weak]
            row,
            move |text: &gtk::Box| {
                let open = text.get_visible();
                let more = if open { explained(text) } else { String::new() };
                let says = format!("{all}\n{more}");
                row.update_property(&[Property::Description(says.trim())]);
                row.update_state(&[State::Expanded(Some(open))]);
            }
        );
        tells(&text);
        let (opens, key) = (self.opens.clone(), one.key.clone());
        text.connect_visible_notify(move |text| {
            match text.get_visible() {
                true => opens.borrow_mut().insert(key.clone()),
                false => opens.borrow_mut().remove(&key),
            };
            tells(text);
        });
        text
    }

    // What a click on the name of `one` explains, which is more than its line says: what
    // the app can do with it, what is missing without it, what is good to know, how risky
    // it is and what that means, and what SAM proposed.
    fn explains(&self, one: &Row, columns: &Columns) -> gtk::Box {
        let all = column(4);
        all.set_css_classes(&["caption", "sam-text"]);
        let more = &one.more;
        for (name, says) in [
            ("With it", &more.with),
            ("Without it", &more.without),
            ("Good to know", &more.know),
        ] {
            if says.is_empty() {
                continue;
            }
            let name = label(name, &["sam-dim"]);
            // One that wraps cannot ask for a width: the toolkit warns.
            name.set_wrap(false);
            name.set_width_chars(13);
            name.set_yalign(0.0);
            let says = label(says, &[]);
            says.set_hexpand(true);
            let both = gtk::Box::builder().spacing(10).build();
            both.append(&name);
            both.append(&says);
            columns.below(NARROW, &both, "orientation", gtk::Orientation::Vertical);
            columns.below(NARROW, &both, "spacing", 0);
            all.append(&both);
        }
        columns.below(TINY, &all, "name", "sam-tiny");
        if !one.rating.is_empty() && one.rating != "refused" {
            // In bold where it holds now: "Think twice: use every network".
            let (says, risk) = (one.says(), format!("{}:", ask::rated(&one.rating)));
            let (leads, says) = match says.strip_prefix(&risk) {
                Some(says) => (&risk[..], says),
                None => ("", &says[..]),
            };
            let asks = ASKS[ask::risk(&one.rating)];
            all.append(&led(leads, &format!("{says}. {asks}")));
        }
        if !one.proposal.is_empty() {
            all.append(&label(&one.proposal, &[]));
        }
        all
    }

    // The sentence for who reads one line only, in a list of its own, as only a row there
    // can have the keyboard, and its row: what is risky, by its rating, then all else that
    // is on, but for the usual, and then the areas where nothing is. Before a yes all of
    // it is named by its rating, also what the app may always do.
    fn sentence(&self) -> (gtk::ListBox, gtk::Widget) {
        let all = &self.settings.rows;
        let rated = |at: usize| all.iter().filter(move |one| risk(one) == Some(at));
        let worst = all.iter().filter_map(risk).max();
        let (words, mut says) = (column(2), vec![]);
        words.set_hexpand(true);
        for at in (0..=3).rev().filter(|at| rated(*at).next().is_some()) {
            let leads = Some(at) == worst.filter(|worst| *worst > 0) || at > 1;
            if !leads && self.asks.is_none() {
                continue;
            }
            let names = titles(rated(at));
            words.append(&label(RATED[at], &["heading", tone(at)]));
            words.append(&label(&format!("{names}."), &[]));
            says.push(format!("{}: {names}", RATED[at]));
        }
        if says.is_empty() {
            let none = match worst {
                Some(_) => "Nothing that is on raises the risk",
                None => "Nothing is on",
            };
            words.append(&label(RATED[0], &["heading"]));
            words.append(&label(&format!("{none}."), &[]));
            says.push(format!("{}: {none}", RATED[0]));
        }
        let named = |one: &&Row| risk(one) > Some(1) || risk(one) == worst && worst > Some(0);
        let more = |one: &&Row| on(one) && !one.label.is_empty() && !named(one);
        let also = titles(all.iter().filter(more).filter(|_| self.asks.is_none()));
        let shut = |area: &&Area| {
            let mut rows = all.iter().filter(|one| one.area == area.title);
            area.reached.is_empty() && !rows.any(on)
        };
        let shut = self.settings.areas.iter().filter(shut);
        let shut: Vec<_> = shut.map(|area| &area.title[..]).collect();
        let mut below = vec![];
        for (leads, names) in [("Also", also), ("All off", shut.join(", "))] {
            if !names.is_empty() {
                let line = format!("{leads}: {names}.");
                words.append(&label(&line, &["caption", "sam-dim"]));
                below.push(line);
            }
        }
        let worst = all.iter().map(sign).max().unwrap_or(Sign::Off);
        let sign = worst.draw();
        sign.set_valign(gtk::Align::Start);
        let both = gtk::Box::builder().css_classes(["sam-says"]).spacing(10);
        let both = both.build();
        both.append(&sign);
        both.append(&words);
        let row = gtk::ListBoxRow::builder()
            .activatable(false)
            .child(&both)
            .build();
        ask::call(
            &row,
            &format!("Risk of these settings: {}", says.join(". ")),
        );
        row.update_property(&[Property::Description(&below.join("\n"))]);
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        list.append(&row);
        (list, row.upcast())
    }

    // Adds what is no permission: what the app may always do, the presets, and the menu
    // entries.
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
            let groups = &self.settings.groups;
            let about = groups.iter().find(|about| about.title == one.group);
            let group = ask::leads(&one.group, about.map_or("", |about| &about.line));
            let row = self.main.permission(one, self.set.clone());
            row.set_widget_name(&named("", &one.key));
            (self.each)(&row);
            group.add(&row);
            page.add(&group);
            parts.push(row);
        }
    }
}

const RATED: [&str; 4] = ["Harmless", "Some access", "Think twice", "Dangerous"];

// All that a screen reader hears of the line of `one` beside its name: how it stands, what
// the line shows, and SAM's whole sentence.
fn said(one: &Row) -> String {
    let now = one.choices.iter().find(|choice| choice.value == one.value);
    let now = now.map_or("", |choice| &choice.title);
    let full = one.says();
    let mut all = String::new();
    for says in [
        now,
        &one.short,
        &one.line,
        &full,
        &one.reached,
        &one.proposal,
    ] {
        if !all.contains(says) {
            all += &format!("{says}\n");
        }
    }
    all.trim().into()
}

// What the labels in `text` say.
fn explained(text: &gtk::Box) -> String {
    let (mut all, mut next) = (vec![], text.first_child());
    while let Some(one) = next {
        if let Some(label) = one.downcast_ref::<gtk::Label>() {
            all.push(label.label().to_string());
        } else if let Some(both) = one.downcast_ref::<gtk::Box>() {
            all.push(explained(both));
        }
        next = one.next_sibling();
    }
    all.join("\n")
}

// What the signs in the list mean, only those that are there.
fn legend(rows: &[Row]) -> adw::WrapBox {
    let all = adw::WrapBox::builder()
        .child_spacing(16)
        .line_spacing(6)
        .build();
    let rows = rows.iter();
    let rows = rows.filter(|one| !one.area.is_empty() && one.key != "folder:");
    for sign in rows.map(sign).collect::<BTreeSet<_>>() {
        let both = gtk::Box::builder().spacing(6).build();
        both.append(&sign.draw());
        both.append(&label(sign.says(), &["caption", "sam-dim"]));
        all.append(&both);
    }
    all
}
