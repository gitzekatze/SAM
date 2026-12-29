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

use crate::call::{Grant, Question};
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
    row.update_property(&[gtk::accessible::Property::Description(subtitle)]);
    row
}

pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    plain(adw::ActionRow::new(), title, subtitle)
}

// The same with `label` at its end, which a screen reader hears of first: it
// reads by itself only what describes the row.
pub fn labelled(title: &str, subtitle: &str, label: &gtk::Label) -> adw::ActionRow {
    let row = row(title, subtitle);
    row.add_suffix(label);
    let says = format!("{}\n{subtitle}", label.label());
    row.update_property(&[gtk::accessible::Property::Description(&says)]);
    row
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

// A row that opens to show more rows; `title` is the window's own.
pub fn expander(title: &str) -> adw::ExpanderRow {
    adw::ExpanderRow::builder().title(title).build()
}

pub fn group(title: &str) -> adw::PreferencesGroup {
    adw::PreferencesGroup::builder()
        .title(glib::markup_escape_text(title))
        .build()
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
// that: its button dismisses it, and so does its ×. Also gives what then stops
// it.
pub fn waits(says: &str, stop: &gio::Cancellable) -> (adw::Toast, glib::SignalHandlerId) {
    let waits = toast(says);
    waits.set_timeout(0);
    waits.set_button_label(Some("_Cancel"));
    let stop = stop.clone();
    let stops = waits.connect_dismissed(move |_| stop.cancel());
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

// Gives `button` the name `name` for a screen reader. The toolkit names a
// button by its label first, and does so again where a label with an icon
// comes into the window: such a button gets its name after that.
pub fn call(button: &gtk::Button, name: &str) {
    button.reset_relation(gtk::AccessibleRelation::LabelledBy);
    button.update_property(&[gtk::accessible::Property::Label(name)]);
}

// The button that lets the person choose an AppImage to add.
pub fn adds() -> gtk::Button {
    let button = button("_Add…", "Add an app");
    button.set_action_name(Some("win.add"));
    button
}

// A page that only says something, with one button.
pub fn status(title: &str, says: &str, button: &gtk::Button) -> adw::StatusPage {
    button.set_halign(gtk::Align::Center);
    button.add_css_class("pill");
    adw::StatusPage::builder()
        .title(title)
        .description(glib::markup_escape_text(says))
        .child(button)
        .build()
}

// What stands beside the list where nothing is open; `says` is the window's own.
pub fn start(title: &str, says: &str) -> adw::StatusPage {
    adw::StatusPage::builder()
        .icon_name(crate::ID)
        .title(title)
        .description(says)
        .build()
}

// Whether the app may do something rated "Dangerous", or by a code that this
// window does not know.
fn dangerous(grant: &Grant) -> bool {
    !["harmless", "some-access", "think-twice"].contains(&&grant.rating[..])
}

// sam-jail's code for a rating in words: "Think twice" for "think-twice".
pub fn rated(code: &str) -> String {
    let mut words = code.replace('-', " ");
    words.get_mut(..1).map(str::make_ascii_uppercase);
    words
}

// Scrolls the dialog no further than it takes to show the rows `risky`, or to
// the first of them where not all fit: in a small window what SAM says above
// them would leave them out of sight.
fn in_sight(risky: &[adw::ActionRow]) -> Option<()> {
    let (first, last) = (risky.first()?, risky.last()?);
    let all = first.ancestor(gtk::ScrolledWindow::static_type())?;
    let all = all.downcast::<gtk::ScrolledWindow>().ok()?;
    let (first, last) = (first.compute_bounds(&all)?, last.compute_bounds(&all)?);
    let (at, now) = (all.vadjustment(), all.vadjustment().value());
    let end = f64::from(last.y() + last.height());
    at.clamp_page(now + f64::from(first.y()), now + end);
    Some(())
}

// The name of `file` in quotes, where whatever could pass for SAM's own words,
// such as a line break, is escaped.
pub fn named(file: &Path) -> String {
    format!("{:?}", file.file_name().unwrap_or_default())
}

// Asks the question of sam-jail, whose words `leads` stand right above the list
// of what the app may do. Its button is red where a yes `removes` something.
// Something rated "Dangerous" needs a switch turned on first, so that nobody
// grants it by habit. Any other yes waits half a second, so that the second
// click of a double click on a switch, which brought the question up, never is
// the answer, and until the riskiest lines are in sight.
pub async fn agreed(
    parent: &impl IsA<gtk::Widget>,
    question: &Question,
    leads: &str,
    removes: bool,
) -> bool {
    let dialog = adw::AlertDialog::new(Some(&question.title), Some(&question.says));
    dialog.add_responses(&[("no", "_Cancel"), ("yes", &question.button)]);
    dialog.set_default_response(Some("no"));
    dialog.set_close_response("no");
    dialog.set_response_enabled("yes", false);
    let may = &question.may;
    let (grants, mut risky) = (group(leads), vec![]);
    // sam-jail names the riskiest last, as a terminal shows the last lines. The
    // toolkit dims a row's second line, so the rating stands in the first.
    for grant in may.iter().rev() {
        let row = row(&format!("{}: {}", rated(&grant.rating), grant.words), "");
        grants.add(&row);
        if dangerous(grant) {
            row.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
            row.add_css_class("error");
            risky.push(row);
        } else if grant.rating == "think-twice" {
            row.add_css_class("warning");
            risky.push(row);
        }
    }
    let dangerous = may.iter().any(dangerous);
    if dangerous {
        let sure = switch("I understand what is Dangerous here", "", false);
        sure.connect_active_notify(glib::clone!(
            #[weak]
            dialog,
            move |sure| dialog.set_response_enabled("yes", sure.is_active())
        ));
        grants.add(&sure);
    }
    let ready = glib::clone!(
        #[weak]
        dialog,
        move || {
            // A window that is out of sight lays nothing out yet.
            dialog.add_tick_callback(move |dialog, _| {
                if dialog.height() == 0 || risky.iter().any(|row| row.height() == 0) {
                    return glib::ControlFlow::Continue;
                }
                in_sight(&risky);
                if !dangerous {
                    dialog.set_response_enabled("yes", true);
                }
                glib::ControlFlow::Break
            });
        }
    );
    glib::timeout_add_local_once(Duration::from_millis(500), ready);
    if !may.is_empty() {
        dialog.set_extra_child(Some(&grants));
    }
    let look = match dangerous || removes {
        true => adw::ResponseAppearance::Destructive,
        false => adw::ResponseAppearance::Suggested,
    };
    dialog.set_response_appearance("yes", look);
    dialog.choose_future(Some(parent)).await == "yes"
}

pub async fn tell(parent: &impl IsA<gtk::Widget>, title: &str, why: &str) {
    offer(parent, title, why, None).await;
}

// Tells the person `why`, and gives whether they took the button `way`, if
// there is one. After that `parent` takes no click for half a second, so that
// the second click of a double click on "Close" never answers a question
// beneath. The way itself begins only then: a page that opens while the message
// still closes does not get the keyboard's focus.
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
    parent.set_can_target(false);
    let parent = parent.clone();
    let ends = glib::spawn_future_local(async move {
        glib::timeout_future(Duration::from_millis(500)).await;
        parent.set_can_target(true);
    });
    if took {
        let _ = ends.await;
    }
    took
}
