// The small parts that every page is made of: what stands one below the other or side by
// side, a text, a list, a search, and a button that is an icon alone. So each of them looks
// and behaves the same wherever it stands.

use crate::ask::call;
use adw::gtk;
use adw::prelude::*;

pub const DOWN: gtk::Orientation = gtk::Orientation::Vertical;

// Widgets of any kinds, in their order.
pub type Parts<'a> = &'a [&'a dyn AsRef<gtk::Widget>];

fn holds(way: gtk::Orientation, space: i32, parts: Parts) -> gtk::Box {
    let all = gtk::Box::new(way, space);
    parts.iter().for_each(|part| all.append(part.as_ref()));
    all
}

// The `parts` one below the other, with that much `space` between them.
pub fn column(space: i32, parts: Parts) -> gtk::Box {
    holds(DOWN, space, parts)
}

// The same side by side.
pub fn beside(space: i32, parts: Parts) -> gtk::Box {
    holds(gtk::Orientation::Horizontal, space, parts)
}

// A text that asks for the room of a single line, and wraps where it gets less.
pub fn text(says: &str, styles: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(says)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .css_classes(styles.to_vec())
        .build()
}

// A list called `name`, of which no row is chosen. Tab leads to what a row holds, too.
pub fn list(name: &str, styles: &[&str]) -> gtk::ListBox {
    let list = gtk::ListBox::builder()
        .css_classes(styles.to_vec())
        .selection_mode(gtk::SelectionMode::None)
        .tab_behavior(gtk::ListTabBehavior::Item)
        .build();
    call(&list, name);
    list
}

// A search field that `says` what it searches, to a screen reader too.
pub fn search(says: &str) -> gtk::SearchEntry {
    let search = gtk::SearchEntry::builder().placeholder_text(says).build();
    call(&search, says);
    search
}

// A flat button that shows the icon `sign` alone, and does the action `does`. The
// toolkit takes the tooltip for its name, as it has no other.
pub fn sign(sign: &str, tip: &str, does: &str) -> gtk::Button {
    gtk::Button::builder()
        .icon_name(sign)
        .tooltip_text(tip)
        .action_name(does)
        .css_classes(["flat", "image-button"])
        .build()
}
