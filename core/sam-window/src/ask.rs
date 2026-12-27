// The window's questions and messages, and the parts that may show an app's
// words. Every question of SAM's looks the same, whatever it is about: what
// will happen, what the app may do, the riskiest last, and a "no" that Enter
// and Escape choose.
//
// The toolkit reads the text of its rows, groups, banners, toasts and status
// pages as markup, but an app's name or a file's may hold markup of its own.
// So the parts here show every text as it is, and clippy.toml forbids to make
// such a part elsewhere.

use crate::call::{Grant, Question};
use adw::prelude::*;
use adw::{glib, gtk};

#[expect(clippy::disallowed_methods)]
pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(subtitle)
        .build()
}

#[expect(clippy::disallowed_methods)]
pub fn switch(title: &str, subtitle: &str, on: bool) -> adw::SwitchRow {
    adw::SwitchRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(subtitle)
        .active(on)
        .build()
}

// A list of `choices`, of which the one of the number `now` holds.
#[expect(clippy::disallowed_methods)]
pub fn choice(title: &str, subtitle: &str, choices: &[&str], now: usize) -> adw::ComboRow {
    let row = adw::ComboRow::builder()
        .use_markup(false)
        .title(title)
        .subtitle(subtitle)
        .model(&gtk::StringList::new(choices))
        .build();
    row.set_selected(now as u32);
    row
}

// A row that opens to show more rows.
#[expect(clippy::disallowed_methods)]
pub fn expander(title: &str) -> adw::ExpanderRow {
    adw::ExpanderRow::builder()
        .use_markup(false)
        .title(title)
        .build()
}

#[expect(clippy::disallowed_methods)]
pub fn group(title: &str) -> adw::PreferencesGroup {
    adw::PreferencesGroup::builder()
        .title(glib::markup_escape_text(title))
        .build()
}

#[expect(clippy::disallowed_methods)]
pub fn banner(title: &str) -> adw::Banner {
    adw::Banner::builder()
        .use_markup(false)
        .title(title)
        .revealed(!title.is_empty())
        .build()
}

#[expect(clippy::disallowed_methods)]
pub fn toast(title: &str) -> adw::Toast {
    adw::Toast::builder().use_markup(false).title(title).build()
}

// `name` is the button's whole name for a screen reader, where its label alone
// says too little.
pub fn button(label: &str, name: &str) -> gtk::Button {
    let button = gtk::Button::with_mnemonic(label);
    if !name.is_empty() {
        button.update_property(&[gtk::accessible::Property::Label(name)]);
    }
    button
}

// A page that only says something, with one button.
#[expect(clippy::disallowed_methods)]
pub fn status(title: &str, says: &str, button: &gtk::Button) -> adw::StatusPage {
    button.set_halign(gtk::Align::Center);
    button.add_css_class("pill");
    adw::StatusPage::builder()
        .title(title)
        .description(glib::markup_escape_text(says))
        .child(button)
        .build()
}

// Whether the app may do something rated "Dangerous", or by a word that this
// window does not know.
fn dangerous(grant: &Grant) -> bool {
    !["Harmless", "Some access", "Think twice"].contains(&&grant.rating[..])
}

// Asks the question of sam-jail. Something rated "Dangerous" needs a switch
// turned on first, so that nobody grants it by habit.
pub async fn agreed(parent: &impl IsA<gtk::Widget>, question: &Question) -> bool {
    let dialog = adw::AlertDialog::new(Some(&question.title), Some(&question.says));
    dialog.add_responses(&[("no", "_Cancel"), ("yes", &question.button)]);
    dialog.set_default_response(Some("no"));
    dialog.set_close_response("no");
    let may = &question.may;
    let grants = group("");
    for grant in may {
        let row = row(&grant.words, &grant.rating);
        if dangerous(grant) {
            row.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
        }
        grants.add(&row);
    }
    let dangerous = may.iter().any(dangerous);
    if dangerous {
        let sure = switch("I understand what is Dangerous here", "", false);
        dialog.set_response_enabled("yes", false);
        sure.connect_active_notify(glib::clone!(
            #[weak]
            dialog,
            move |sure| dialog.set_response_enabled("yes", sure.is_active())
        ));
        grants.add(&sure);
    }
    if !may.is_empty() {
        dialog.set_extra_child(Some(&grants));
    }
    // A question that grants nothing takes something away.
    let look = match dangerous || may.is_empty() {
        true => adw::ResponseAppearance::Destructive,
        false => adw::ResponseAppearance::Suggested,
    };
    dialog.set_response_appearance("yes", look);
    dialog.choose_future(Some(parent)).await == "yes"
}

// Tells the person `why`.
pub async fn tell(parent: &impl IsA<gtk::Widget>, title: &str, why: &str) {
    let dialog = adw::AlertDialog::new(Some(title), Some(why));
    dialog.add_response("close", "_Close");
    dialog.choose_future(Some(parent)).await;
}
