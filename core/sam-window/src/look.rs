// SAM's own look: its green, whatever accent the desktop has, and the coloured
// labels that say at a glance how an app is and what it may do.
//
// sam.css holds the styles. One colour has one meaning everywhere: grey is
// ordinary, green protected, amber "Think twice" or in need of a look, and red
// "Dangerous" or broken. The tint and the border carry it, the same in every
// style of the desktop, and the text keeps the style's own colour, readable in
// light and dark. No label is a control, so none takes the keyboard. What its
// colour says stands in words too, for who does not see it. The toolkit dims the
// second line of each row, but not of one that warns of a risk: that is as easy to
// read as the first.

use crate::ask::{rated, risk};
use crate::call::Row;
use adw::prelude::*;
use adw::{gdk, gtk};

pub fn load() {
    let style = gtk::CssProvider::new();
    style.load_from_string(include_str!("sam.css"));
    if let Some(display) = gdk::Display::default() {
        let over = gtk::STYLE_PROVIDER_PRIORITY_APPLICATION;
        gtk::style_context_add_provider_for_display(&display, &style, over);
    }
}

// A label of the class `kind`, in the colour `tone`, or grey without one. Its
// tooltip has it whole where the room is too narrow for it.
fn label(kind: &str, says: &str, tone: &str) -> gtk::Label {
    let label = gtk::Label::builder()
        .label(says)
        .tooltip_text(says)
        .valign(gtk::Align::Center)
        .css_classes([kind])
        .build();
    if !tone.is_empty() {
        label.add_css_class(tone);
    }
    label
}

// How an AppImage is, by the state that sam-jail gives its app: "" for one that
// is no app of SAM's yet. "lost" is the window's own, for an app that runs
// without a part of SAM's protection.
pub fn state(state: &str) -> gtk::Label {
    let (says, tone) = match state {
        "" => ("Not sandboxed", ""),
        "ready" => ("Sandboxed", "sam-good"),
        "review" => ("Needs review", "sam-warn"),
        "add-again" => ("Changed", "sam-warn"),
        "broken" => ("Damaged", "sam-bad"),
        "lost" => ("Protection missing", "sam-bad"),
        // SAM's word, if this window does not know it.
        _ => (state, "sam-warn"),
    };
    label("sam-badge", says, tone)
}

// The colour of each step of ask::risk().
const TONES: [&str; 4] = ["", "", "sam-warn", "sam-bad"];

// The `rating` of a setting, or the highest of all an app's, in a word, after what
// it is `of`. It must never be cut off, so this label takes more lines instead,
// but only where one line has no room.
pub fn overall(of: &str, rating: &str) -> gtk::Label {
    let says = format!("{of}{}", rated(rating));
    let label = label("sam-badge", &says, TONES[risk(rating)]);
    label.set_wrap(true);
    label.set_natural_wrap_mode(gtk::NaturalWrapMode::None);
    label
}

// A label for each word that SAM has for what the app may do, in the order of
// `rows`. Rows of the same word share it, in the colour of the riskiest. An
// outline alone is for what the app may only read.
pub fn tags(rows: &[Row]) -> Vec<gtk::Label> {
    let mut all: Vec<(&Row, usize, String)> = vec![];
    for row in rows.iter().filter(|row| !row.label.is_empty()) {
        let risk = risk(&row.rating);
        let says = format!("{}: {}", rated(&row.rating), row.words);
        match all.iter_mut().find(|one| one.0.label == row.label) {
            Some((_, most, all)) => {
                *most = risk.max(*most);
                *all += &format!("\n{says}");
            }
            None => all.push((row, risk, says)),
        }
    }
    let tag = |(row, risk, says): (&Row, usize, String)| {
        let tag = label("sam-tag", &row.label, TONES[risk]);
        // A start option with this very text is no folder.
        if row.value == "read-only" && !row.choices.is_empty() {
            tag.add_css_class("sam-part");
        }
        tag.set_tooltip_text(Some(&says));
        tag.update_property(&[gtk::accessible::Property::Description(&says)]);
        tag
    };
    all.into_iter().map(tag).collect()
}

// Room for labels, which go on in the next line where one is full. A label is
// cut short only where it is wider than all the room and may take no more lines.
pub fn room(labels: &[gtk::Label]) -> adw::WrapBox {
    let room = adw::WrapBox::builder()
        .child_spacing(6)
        .line_spacing(6)
        .build();
    for label in labels {
        if !label.wraps() {
            label.set_ellipsize(gtk::pango::EllipsizeMode::End);
        }
        room.append(label);
    }
    room
}
