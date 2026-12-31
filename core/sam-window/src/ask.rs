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

use crate::call::{Grant, Question, Row};
use adw::prelude::*;
use adw::{gio, glib, gtk};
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
    describe(&row, subtitle);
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

// A list to choose from, once it has a model.
pub fn choice(title: &str, subtitle: &str) -> adw::ComboRow {
    plain(adw::ComboRow::new(), title, subtitle)
}

// A field for a text, with a pencil, and with the toolkit's button once the person types;
// `title` is the window's own. Then Enter does the same as the button, which goes as SAM is
// asked. Enter alone does it too, after a no, or where a text stands there already.
pub fn entry(title: &str) -> adw::EntryRow {
    let row = adw::EntryRow::builder()
        .title(title)
        .show_apply_button(true)
        .build();
    row.connect_apply(|row| row.emit_by_name("entry-activated", &[]));
    row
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

// The group for SAM's advice on settings, of which a screen reader hears what it is.
pub fn advice() -> adw::PreferencesGroup {
    let says = "What SAM noticed. An arrow leads to the setting, and changes nothing.";
    let advice = group("Advice");
    describe(&advice, says);
    advice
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

// A toast that stays while SAM does something, and what stops that once it is
// dismissed, if anything does.
pub type Waits = (adw::Toast, Option<glib::SignalHandlerId>);

// One that `says` what SAM does, with the way to `stop` that, if there is one: its
// button dismisses it, and so does its ×.
pub fn waits(says: &str, stop: Option<&gio::Cancellable>) -> Waits {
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

// Has a screen reader hear what `part` `says` after its name.
pub fn describe(part: &impl IsA<gtk::Accessible>, says: &str) {
    part.update_property(&[gtk::accessible::Property::Description(says)]);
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
// mouse finds it there.
pub fn whole(row: &impl IsA<adw::ActionRow>, full: &str) -> gtk::Widget {
    let row = row.upcast_ref::<adw::ActionRow>();
    let mut says = row.subtitle().unwrap_or_default().to_string();
    if !says.contains(full) {
        says += &format!("\n{full}");
    }
    row.set_tooltip_text(Some(full));
    describe(row, says.trim());
    row.clone().upcast()
}

// The row of something that a person has to see before anything else.
pub fn warning(title: &str, subtitle: &str) -> adw::ActionRow {
    signed("dialog-warning-symbolic", &["warning"], title, subtitle)
}

// The hint of the setting `one`: what the app may miss, and what the setting would give.
// Its arrow `leads` there, and changes nothing, as an app can cause such a hint itself.
pub fn arrow(one: &Row, leads: impl Fn() + 'static) -> gtk::Widget {
    let to = format!("Go to \"{}\"", one.title);
    goes(&hint(&one.hint, &one.says()), &to, leads)
}

// Has a click on `row` lead on, by what `leads` there. An arrow at its end says so, and `to`
// says where.
pub fn goes(row: &adw::ActionRow, to: &str, leads: impl Fn() + 'static) -> gtk::Widget {
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.set_activatable(true);
    row.connect_activated(move |_| leads());
    whole(row, to)
}

// A line for something that an app may do, by its rating and SAM's words. What is risky
// has a colour, and a sign if it is dangerous.
fn line(rating: &str, words: &str) -> gtk::Widget {
    let line = row(&format!("{}: {words}", rated(rating)), "");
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
pub fn sure(all: &adw::PreferencesGroup, may: &[Grant]) -> Option<adw::SwitchRow> {
    let dangerous = may.iter().any(|grant| risk(&grant.rating) == 3);
    let switch = |says: &str| plain(adw::SwitchRow::new(), says, "");
    let sure = dangerous.then(|| switch("I understand what is Dangerous here"));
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

// Whether the end of `row` is in sight, or was scrolled past: in all that scrolls around
// it, and in the window, as the toolkit lays out beyond its edge what has no room there.
fn passed(row: &gtk::Widget) -> bool {
    let ends = |all: gtk::Widget| {
        let at = row.compute_bounds(&all);
        at.is_some_and(|at| at.y() + at.height() <= all.height() as f32 + 1.0)
    };
    let around = std::iter::successors(row.parent(), |one| one.parent());
    let mut around =
        around.filter(|one| one.is::<gtk::ScrolledWindow>() || one.is::<gtk::Window>());
    place(row).is_some() && around.all(ends)
}

// Whether the person has `shown` before them, and not another page, or a dialog above it.
// None once it is gone.
fn front(shown: &gtk::Widget) -> Option<bool> {
    let window = shown.root().and_downcast::<adw::ApplicationWindow>()?;
    let over = window.visible_dialog();
    Some(shown.is_mapped() && over.is_none_or(|over| over == *shown))
}

// Says by `works` whether a yes to what `shown` asks may be given. That waits for
// half a second, so that the second click of a double click never is the answer,
// and until the person came past the last of the rows `risky`, to which it `leads`
// them. No time counts in which they cannot see it. After that it goes by the switch
// `sure`, if there is one.
pub fn gate(
    shown: &impl IsA<gtk::Widget>,
    risky: Vec<gtk::Widget>,
    leads: bool,
    sure: Option<adw::SwitchRow>,
    works: impl Fn(bool) + 'static,
) {
    let shown = shown.clone().upcast();
    glib::spawn_future_local(async move {
        let mut led = false;
        loop {
            let before = front(&shown) == Some(true);
            glib::timeout_future(Duration::from_millis(500)).await;
            let seen = front(&shown)? && before && shown.height() > 0;
            if seen && risky.last().is_none_or(passed) {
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

// The signs that look like a double quote, as sam-jail knows them (QUOTES in its lib.rs),
// but for the straight one, which Rust escapes. A test compares the two (crates.rs there).
const QUOTES: &str = "“”„‟❝❞❠⹂〝〞〟＂🙶🙷🙸″‶ʺˮ˝˵˶〃״";

// The name of `file` in quotes.
pub fn named(file: &Path) -> String {
    quoted(file.file_name().unwrap_or_default())
}

// A name or path that comes from outside, as an app gives itself its name, in quotes,
// where whatever could pass for SAM's own words, such as a line break or what seems to
// end the quotes, is escaped.
pub fn quoted(text: impl std::fmt::Debug) -> String {
    let escaped = |text: String, sign| text.replace(sign, &format!("\\{sign}"));
    QUOTES.chars().fold(format!("{text:?}"), escaped)
}

// Asks the question of sam-jail, whose words `above` stand right above the list of
// what the app may do. They name the app, and the toolkit would cut them short as a
// group's title. Its button is red where a yes deletes something, as sam-jail says
// itself. A second yes may take less, or keep what an app saved. Gives "no", or the "yes"
// or "keep" that sam-jail waits for: each has to come through gate(). After it `parent`
// takes no click for half a second, so that the second click of a double click never
// answers another question beneath, which came through gate() before.
pub async fn agreed(
    parent: &impl IsA<gtk::Widget>,
    question: &Question,
    above: &str,
) -> glib::GString {
    let dialog = adw::AlertDialog::new(Some(&question.title), Some(&question.says));
    dialog.add_response("no", "_Cancel");
    if !question.keep.is_empty() {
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
        let line = line(&grant.rating, &grant.words);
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
