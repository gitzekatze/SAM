// The window's questions and messages, and the parts that may show an app's
// words. Every question of SAM's looks the same, whatever it is about: what
// will happen, what the app may do, the riskiest first, as a long list
// scrolls, and a "no" that Enter and Escape choose.
//
// The toolkit reads the text of its rows, groups, banners, toasts and status
// pages as markup, but an app's name or a file's may hold markup of its own.
// So the parts here show every text as it is, and clippy.toml forbids to make
// such a part elsewhere.
#![expect(clippy::disallowed_types)]

use crate::call::{Grant, Question, Row, Settings};
use crate::look;
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::cell::RefCell;
use std::path::Path;
use std::time::Duration;

// Gives a row its texts once it reads no markup: a builder's row would read
// them as markup first.
#[expect(clippy::disallowed_methods)]
fn plain<Row>(row: Row, title: &str, subtitle: &str) -> Row
where
    Row: IsA<adw::PreferencesRow> + IsA<adw::ActionRow> + IsA<gtk::Accessible>,
{
    row.set_use_markup(false);
    row.set_title(title);
    row.set_subtitle(subtitle);
    // The toolkit names the subtitle as what describes the row, but then finds
    // no description in it, and a screen reader hears none.
    row.reset_relation(gtk::AccessibleRelation::DescribedBy);
    row.update_property(&[gtk::accessible::Property::Description(subtitle)]);
    row
}

pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    plain(adw::ActionRow::new(), title, subtitle)
}

// The same, with the icon `icon` before it, which has the toolkit's `styles`.
pub fn signed(icon: &str, styles: &[&str], title: &str, subtitle: &str) -> adw::ActionRow {
    let row = row(title, subtitle);
    let icon = gtk::Image::from_icon_name(icon);
    styles.iter().for_each(|style| icon.add_css_class(style));
    row.add_prefix(&icon);
    row
}

// The same for what helps the person on: a light bulb, in SAM's green.
pub fn hint(title: &str, subtitle: &str) -> adw::ActionRow {
    signed("dialog-information-symbolic", &["accent"], title, subtitle)
}

pub fn switch(title: &str, subtitle: &str, on: bool) -> adw::SwitchRow {
    let row = plain(adw::SwitchRow::new(), title, subtitle);
    row.set_active(on);
    row
}

// A list of `choices`, of which the one of the number `now` holds.
pub fn choice(title: &str, subtitle: &str, choices: &[&str], now: usize) -> adw::ComboRow {
    let row = plain(adw::ComboRow::new(), title, subtitle);
    row.set_model(Some(&gtk::StringList::new(choices)));
    row.set_selected(now as u32);
    row
}

// A field for a text, with a pencil, and with a button once the person types; `title` is
// the window's own.
pub fn entry(title: &str) -> adw::EntryRow {
    adw::EntryRow::builder()
        .title(title)
        .show_apply_button(true)
        .build()
}

// A row that opens to show more rows; `title` is the window's own.
pub fn expander(title: &str) -> adw::ExpanderRow {
    adw::ExpanderRow::builder().title(title).build()
}

pub fn group(title: &str) -> adw::PreferencesGroup {
    leads(title, "")
}

// The same, with what it `says` below its title.
pub fn leads(title: &str, says: &str) -> adw::PreferencesGroup {
    adw::PreferencesGroup::builder()
        .title(glib::markup_escape_text(title))
        .description(glib::markup_escape_text(says))
        .build()
}

// Adds `child` to `page` in a group of its own, as a page puts space between its
// groups only.
pub fn alone(page: &adw::PreferencesPage, child: &impl IsA<gtk::Widget>) {
    let alone = group("");
    alone.add(child);
    page.add(&alone);
}

#[expect(clippy::disallowed_methods)]
pub fn banner(title: &str) -> adw::Banner {
    let banner = adw::Banner::new("");
    banner.set_use_markup(false);
    banner.set_title(title);
    banner.set_revealed(!title.is_empty());
    banner
}

// Shown at once, also while another waits for its end.
pub fn toast(title: &str) -> adw::Toast {
    adw::Toast::builder()
        .use_markup(false)
        .title(title)
        .priority(adw::ToastPriority::High)
        .build()
}

// A toast that stays while SAM does what it `says`, with the way to `stop`
// that, if there is one: its button dismisses it, and so does its ×. Also gives what
// then stops it.
pub fn waits(
    says: &str,
    stop: Option<&gio::Cancellable>,
) -> (adw::Toast, Option<glib::SignalHandlerId>) {
    let waits = toast(says);
    waits.set_timeout(0);
    let stops = stop.cloned().map(|stop| {
        waits.set_button_label(Some("_Cancel"));
        waits.connect_dismissed(move |_| stop.cancel())
    });
    (waits, stops)
}

// `name` is the button's whole name for a screen reader, where its label alone
// says too little.
pub fn button(label: &str, name: &str) -> gtk::Button {
    let button = gtk::Button::with_mnemonic(label);
    if !name.is_empty() {
        call(&button, name);
    }
    button
}

// Gives `part` the name `name` for a screen reader. The toolkit names a
// button by its label first, and does so again where a label with an icon
// comes into the window: such a button gets its name after that.
pub fn call(part: &impl IsA<gtk::Accessible>, name: &str) {
    part.reset_relation(gtk::AccessibleRelation::LabelledBy);
    part.update_property(&[gtk::accessible::Property::Label(name)]);
}

// A page that only says something, with one button, if any.
pub fn status(title: &str, says: &str, button: Option<&gtk::Button>) -> adw::StatusPage {
    let status = adw::StatusPage::builder()
        .title(title)
        .description(glib::markup_escape_text(says))
        .build();
    if let Some(button) = button {
        button.set_halign(gtk::Align::Center);
        button.add_css_class("pill");
        status.set_child(Some(button));
    }
    status
}

// How risky sam-jail's code for a rating is: 2 for "Think twice", and 3 for
// "Dangerous" or a code that this window does not know.
pub fn risk(rating: &str) -> usize {
    let below = ["harmless", "some-access", "think-twice"];
    below.iter().position(|b| *b == rating).unwrap_or(3)
}

// Has the `row` of something that an app may do say all of it: a screen reader
// hears `full` after what the row shows, unless that holds it already, and the
// mouse finds it there. Where the `rating` is not empty, it stands as a label
// before what changes the setting.
pub fn whole(row: &impl IsA<adw::ActionRow>, full: &str, rating: &str) -> gtk::Widget {
    let row = row.upcast_ref::<adw::ActionRow>();
    let mut says = row.subtitle().unwrap_or_default().to_string();
    if !says.contains(full) {
        says += &format!("\n{full}");
    }
    row.set_tooltip_text(Some(full));
    row.update_property(&[gtk::accessible::Property::Description(says.trim())]);
    if !rating.is_empty() {
        ahead(row, &look::overall("", rating));
    }
    row.clone().upcast()
}

// Puts `part` before what changes the setting of `row`: the toolkit puts it last,
// after the switch or the list.
pub fn ahead(row: &impl IsA<gtk::Widget>, part: &impl IsA<gtk::Widget>) {
    if let Some(row) = row.dynamic_cast_ref::<adw::ActionRow>() {
        row.add_suffix(part);
    }
    if let Some(end) = part.parent() {
        part.insert_after(&end, gtk::Widget::NONE);
    }
}

// Gives `row` an arrow at its end, which `says` what it does. While that is on, the rows
// that `builds` makes stand below, in the same list: a row that only held a list of its
// own would hold up the Tab key.
pub fn unfolds(row: &gtk::Widget, says: &str, builds: impl Fn() -> Vec<gtk::Widget> + 'static) {
    let arrow = gtk::ToggleButton::builder()
        .icon_name("pan-down-symbolic")
        .tooltip_text(says)
        .css_classes(["flat"])
        .valign(gtk::Align::Center)
        .build();
    let Some(row) = row.downcast_ref::<adw::ActionRow>() else {
        return;
    };
    row.add_suffix(&arrow);
    let (row, below) = (row.downgrade(), RefCell::new(vec![]));
    arrow.connect_active_notify(move |arrow| {
        let Some(row) = row.upgrade() else { return };
        let Some(list) = row.parent().and_downcast::<gtk::ListBox>() else {
            return;
        };
        below.take().iter().for_each(|one| list.remove(one));
        if arrow.is_active() {
            let rows = builds();
            for one in rows.iter().rev() {
                one.add_css_class("sam-alone");
                list.insert(one, row.index() + 1);
                crate::window::grey(one);
            }
            below.replace(rows);
        }
    });
}

// Adds to the page `shown` how much the app can reach by `settings`: how risky all
// of it is together; what is on, the riskiest first; and what this computer lacks
// for the app. Where the person says yes to it, so that it `asks` about all that, a
// line for each risky thing is in sight, and one for all of each other rating, so
// that nobody faces a wall of text, with the switch of sure(). Else a row that opens
// names each thing with its rating, but nothing harmless. Gives the first row, the
// lines and the switch.
pub fn overview(
    shown: &adw::PreferencesPage,
    settings: &Settings,
    asks: Option<&[Grant]>,
) -> (gtk::Widget, Vec<gtk::Widget>, Option<adw::SwitchRow>) {
    let about = settings.groups.first();
    let all = about.map_or_else(|| group(""), |about| leads(&about.title, &about.line));
    shown.add(&all);
    let first = row("Risk of these settings", &settings.raises);
    let first = whole(&first, &rated(&settings.risk), &settings.risk);
    all.add(&first);
    let what = |row: &&Row| {
        let mut what = row.title.clone();
        // What has two choices says enough by its name.
        let list = row.choices.iter().filter(|_| row.choices.len() > 2);
        for one in list.filter(|one| one.value == row.value) {
            what += &format!(" ({})", one.title.to_lowercase());
        }
        what
    };
    let least = usize::from(asks.is_none());
    let on = settings.rows.iter().filter(|row| row.risk() >= Some(least));
    let mut on: Vec<_> = on.collect();
    on.sort_by_key(|row| 3 - risk(&row.rating));
    let line = |same: &[&Row]| {
        let what: Vec<_> = same.iter().map(what).collect();
        let (rating, what) = (&same[0].rating, what.join(", "));
        match risk(rating) {
            0 | 1 => line(rating, "", &what),
            _ => line(rating, &what, &same[0].words),
        }
    };
    let same = |a: &&Row, b: &&Row| a.rating == b.rating && risk(&a.rating) < 2;
    let mut lines = vec![];
    if asks.is_some() {
        lines.extend(on.chunk_by(same).map(line));
        lines.iter().for_each(|line| all.add(line));
    } else if !on.is_empty() {
        let opens = expander("What raises the risk");
        for one in on {
            let row = row(&what(&one), "");
            opens.add_row(&whole(&row, &one.says(), &one.rating));
        }
        all.add(&opens);
    }
    let sure = asks.and_then(|may| sure(&all, may));
    for row in settings.rows.iter().filter(|row| !row.lacks.is_empty()) {
        let sign = "dialog-warning-symbolic";
        all.add(&signed(sign, &["warning"], &row.lacks, ""));
    }
    (first, lines, sure)
}

// A line for something that an app may do: its rating, `what` it is, if that is not
// all `below`, and what stands below that. What is risky has a colour, and a sign
// if it is dangerous.
fn line(rating: &str, what: &str, below: &str) -> gtk::Widget {
    let title = format!("{}: {what}", rated(rating));
    let line = row(title.trim_end_matches(": "), below);
    match risk(rating) {
        3 => {
            line.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
            line.add_css_class("error");
        }
        2 => line.add_css_class("warning"),
        _ => {}
    }
    line.upcast()
}

// Adds to `all` the switch that a person turns on before a yes to `may`, if
// something in that is dangerous, so that nobody grants it by habit.
fn sure(all: &adw::PreferencesGroup, may: &[Grant]) -> Option<adw::SwitchRow> {
    let dangerous = may.iter().any(|grant| risk(&grant.rating) == 3);
    let sure = dangerous.then(|| switch("I understand what is Dangerous here", "", false));
    sure.inspect(|sure| all.add(sure))
}

// sam-jail's code for a rating in words: "Think twice" for "think-twice".
pub fn rated(code: &str) -> String {
    let mut words = code.replace('-', " ");
    words.get_mut(..1).map(str::make_ascii_uppercase);
    words
}

// What scrolls around `row`, and where the row begins and ends in what that shows.
// A window that is out of sight lays nothing out yet.
fn place(row: &gtk::Widget) -> Option<(gtk::ScrolledWindow, f64, f64)> {
    let all = row.ancestor(gtk::ScrolledWindow::static_type());
    let all = all.and_downcast::<gtk::ScrolledWindow>()?;
    let at = row.compute_bounds(&all)?;
    let end = f64::from(at.y() + at.height());
    (at.height() > 0.0).then_some((all, at.y().into(), end))
}

// Scrolls the dialog no further than it takes to show the rows `risky`, or to
// the first of them where not all fit: in a small window what SAM says above
// them would leave them out of sight.
//
// Once it `led` there, it scrolls to the end of the last one as soon as the
// keyboard is on that: where it is higher than what there is to see, and nothing
// follows it, no key leads to its end.
fn in_sight(risky: &[gtk::Widget], led: bool) -> Option<()> {
    let last = risky.last()?;
    let ((all, first, _), (_, _, end)) = (place(risky.first()?)?, place(last)?);
    let (at, now) = (all.vadjustment(), all.vadjustment().value());
    if !led || last.is_focus() {
        at.clamp_page(now + if led { end } else { first }, now + end);
    }
    Some(())
}

// Whether the end of `row` is in sight, or was scrolled past.
fn passed(row: &gtk::Widget) -> bool {
    place(row).is_some_and(|(all, _, end)| end <= f64::from(all.height()) + 1.0)
}

// Says by `works` whether a yes to what `shown` asks may be given. That waits for
// half a second, so that the second click of a double click never is the answer,
// and until the person came past the last of the rows `risky`, to which it `leads`
// them. After that it goes by the switch `sure`, if there is one.
pub fn gate(
    shown: &impl IsA<gtk::Widget>,
    risky: Vec<gtk::Widget>,
    leads: bool,
    sure: Option<adw::SwitchRow>,
    works: impl Fn(bool) + 'static,
) {
    let shown = shown.clone();
    glib::spawn_future_local(async move {
        let mut led = false;
        loop {
            glib::timeout_future(Duration::from_millis(500)).await;
            // What went meanwhile may still have its last layout.
            shown.root()?;
            if shown.height() > 0 && risky.last().is_none_or(passed) {
                break;
            }
            led = leads && in_sight(&risky, led).is_some();
        }
        works(sure.as_ref().is_none_or(adw::SwitchRow::is_active));
        sure?.connect_active_notify(move |sure| works(sure.is_active()));
        Some(())
    });
}

// Has `shown` take no click for half a second, so that the second click of a
// double click never lands on what has just come there. While the mouse rests, the
// toolkit looks anew at what lies below it only after a layout, so each change asks
// for one.
pub fn calm(shown: &impl IsA<gtk::Widget>) -> glib::JoinHandle<()> {
    let shown = shown.clone();
    let takes = move |clicks| {
        shown.set_can_target(clicks);
        shown.queue_allocate();
    };
    takes(false);
    glib::spawn_future_local(async move {
        glib::timeout_future(Duration::from_millis(500)).await;
        takes(true);
    })
}

// The name of `file` in quotes, where whatever could pass for SAM's own words,
// such as a line break, is escaped.
pub fn named(file: &Path) -> String {
    format!("{:?}", file.file_name().unwrap_or_default())
}

// Asks the question of sam-jail, whose words `above` stand right above the list of
// what the app may do. They name the app, and the toolkit would cut them short as a
// group's title. Its button is red where a yes deletes something, as sam-jail says
// itself. A second yes may take less. But where something is deleted it has no button,
// as the window does not show yet what SAM kept. Gives "no", or the "yes" or "keep"
// that sam-jail waits for: each has to come through gate(). After it `parent` takes no
// click for half a second, so that the second click of a double click never answers
// another question beneath, which came through gate() before.
pub async fn agreed(
    parent: &impl IsA<gtk::Widget>,
    question: &Question,
    above: &str,
) -> glib::GString {
    let dialog = adw::AlertDialog::new(Some(&question.title), Some(&question.says));
    dialog.add_response("no", "_Cancel");
    if !question.keep.is_empty() && !question.deletes {
        dialog.add_response("keep", &question.keep);
        dialog.set_response_enabled("keep", false);
    }
    dialog.add_response("yes", &question.button);
    dialog.set_default_response(Some("no"));
    dialog.set_close_response("no");
    dialog.set_response_enabled("yes", false);
    let (grants, mut risky) = (leads("", above), vec![]);
    // A screen reader calls the list by them, and does not hear them once more as
    // what describes it.
    call(&grants, above);
    grants.reset_relation(gtk::AccessibleRelation::DescribedBy);
    // sam-jail names the riskiest last, as a terminal shows the last lines.
    for grant in question.may.iter().rev() {
        let line = line(&grant.rating, &grant.words, "");
        grants.add(&line);
        if risk(&grant.rating) > 1 {
            risky.push(line);
        }
    }
    let sure = sure(&grants, &question.may);
    if !question.may.is_empty() {
        dialog.set_extra_child(Some(&grants));
    }
    let look = match sure.is_some() || question.deletes {
        true => adw::ResponseAppearance::Destructive,
        false => adw::ResponseAppearance::Suggested,
    };
    dialog.set_response_appearance("yes", look);
    let works = glib::clone!(
        #[weak]
        dialog,
        move |on| {
            dialog.set_response_enabled("yes", on);
            if dialog.has_response("keep") {
                dialog.set_response_enabled("keep", on);
            }
        }
    );
    gate(&dialog, risky, true, sure, works);
    let answer = dialog.choose_future(Some(parent)).await;
    calm(parent);
    answer
}

pub async fn tell(parent: &impl IsA<gtk::Widget>, title: &str, why: &str) {
    offer(parent, title, why, None).await;
}

// Tells the person `why`, and gives whether they took the button `way`, if
// there is one. After that `parent` takes no click for half a second, as after an
// answer in agreed(). The way itself begins only then: a page that opens while the
// message still closes does not get the keyboard's focus.
pub async fn offer(
    parent: &impl IsA<gtk::Widget>,
    title: &str,
    why: &str,
    way: Option<&str>,
) -> bool {
    let dialog = adw::AlertDialog::new(Some(title), Some(why));
    dialog.add_response("close", "_Close");
    if let Some(way) = way {
        dialog.add_response("way", way);
    }
    let took = dialog.choose_future(Some(parent)).await == "way";
    let ends = calm(parent);
    if took {
        let _ = ends.await;
    }
    took
}
