// What stands above the list on the window's left side, and stays as it is when
// the list is built anew: where SAM looks for AppImages, with the button that adds a
// folder to that; the button that looks again, the three filters, the search, and a line
// that tells what these hide, and whether SAM may not have found all. It scrolls with
// the list, so that a small window has room for both.
//
// A letter typed anywhere on this side leads to the search, too, and Escape in
// its field ends it. The list asks takes() of each row, and has tell() say the
// rest.

use crate::parts::{beside, column, list, search, sign, text, Parts};
use adw::gtk;
use adw::prelude::*;
use gtk::{AccessibleAnnouncementPriority, Button, Label, ToggleButton};

pub struct Left {
    pub all: gtk::Box,
    // Where SAM looks because the person named it (locations.rs), and the button that
    // adds a folder there.
    pub named: gtk::ListBox,
    // What `named` says while it is empty.
    pub none: Label,
    pub folder: Button,
    // "All", "Sandboxed" and "Not sandboxed", of which one is on, and what holds
    // them, side by side or one above the other.
    pub filters: [ToggleButton; 3],
    pub three: gtk::Box,
    pub seeks: gtk::SearchEntry,
    told: Label,
}

// The `parts` of a left side, with room `above` and `below` them.
pub fn side(above: i32, parts: Parts, below: i32) -> gtk::Box {
    let side = column(8, parts);
    side.set_margin_start(12);
    side.set_margin_end(12);
    side.set_margin_top(above);
    side.set_margin_bottom(below);
    side
}

// The heading `title`, with `button` at its end.
fn head(title: &str, button: &Button) -> gtk::Box {
    let title = text(title, &["heading"]);
    title.set_hexpand(true);
    beside(0, &[&title, button])
}

impl Left {
    // Everything above the list, and what holds that, `shown`.
    pub fn new(shown: &adw::Bin) -> Left {
        let tip = "Search a folder for AppImages";
        let folder = sign("folder-new-symbolic", tip, "win.folder");
        let named = list("AppImage locations", &["boxed-list"]);
        let grey = ["caption", "dim-label"];
        let none = text("No locations yet: add a folder or a file.", &grey);
        none.set_margin_start(10);
        none.set_margin_top(8);
        none.set_margin_bottom(8);
        named.set_placeholder(Some(&none));
        // The core's own (FOLDERS in its apps.rs); a test compares them.
        let always = "SAM always looks in your downloads folder, ~/Applications, ~/AppImages, \
                      ~/.local/bin and ~/bin too.";
        let again = sign("view-refresh-symbolic", "Look again", "win.refresh");
        let found = head("AppImages found", &again);
        found.set_margin_top(10);
        let three = gtk::Box::builder().css_classes(["linked"]).build();
        let filters = ["All", "Sandboxed", "Not sandboxed"].map(|says| {
            let filter = ToggleButton::with_label(says);
            filter.set_can_shrink(true);
            filter.set_hexpand(true);
            three.append(&filter);
            filter
        });
        filters[0].set_active(true);
        filters[1].set_group(Some(&filters[0]));
        filters[2].set_group(Some(&filters[0]));
        let seeks = search("Search AppImages");
        let told = text("", &[]);
        told.set_visible(false);
        let places = head("AppImage locations", &folder);
        let always = text(always, &grey);
        let above: Parts = &[&places, &named, &always, &found, &three, &seeks, &told];
        let all = column(0, &[&side(18, above, 6), shown]);
        seeks.set_key_capture_widget(Some(&all));
        // A letter from elsewhere, which may hide the row that has the keyboard.
        seeks.connect_changed(|seeks| {
            let here = seeks.state_flags().contains(gtk::StateFlags::FOCUS_WITHIN);
            if !here && !seeks.text().is_empty() {
                seeks.grab_focus();
                seeks.set_position(-1);
            }
        });
        // An input method, as for Japanese, shows a word before the field has it.
        // The place in the field stays as it is, as to set it would end the word.
        seeks.connect_search_started(|seeks| {
            seeks.grab_focus();
        });
        seeks.connect_stop_search(|seeks| seeks.set_text(""));
        Left {
            all,
            named,
            none,
            folder,
            filters,
            three,
            seeks,
            told,
        }
    }

    // Whether a row shows that is `boxed`, an app of SAM's, or not, and that
    // says `words`.
    pub fn takes(&self, boxed: bool, words: &[&str]) -> bool {
        let seeks = self.seeks.text().trim().to_lowercase();
        // The filter for the other kind, which hides this one: "Not sandboxed"
        // hides an app of SAM's.
        !self.filters[1 + usize::from(boxed)].is_active()
            && words.iter().any(|one| one.to_lowercase().contains(&seeks))
    }

    // Shows all again.
    pub fn reset(&self) {
        self.seeks.grab_focus();
        self.filters[0].set_active(true);
        self.seeks.set_text("");
    }

    // Tells, where rows are hidden, that `now` of `all` show, and that SAM warns
    // about so many of the others; and what SAM itself `says` of its search, if
    // anything. A screen reader hears it once it changes.
    pub fn tell(&self, now: usize, all: usize, warned: usize, says: &str) {
        let (hides, tone) = match (all - now, warned) {
            (0, _) => (String::new(), "dim-label"),
            (_, 0) => (format!("{now} of {all} shown."), "dim-label"),
            _ => (
                format!("{now} of {all} shown. SAM warns about {warned} of the others."),
                "warning",
            ),
        };
        let says = format!("{hides} {says}");
        let says = says.trim();
        self.told.set_visible(!says.is_empty());
        if self.told.label() != says {
            self.told.set_label(says);
            self.told.set_css_classes(&["caption", tone]);
            let calm = AccessibleAnnouncementPriority::Medium;
            match all {
                _ if !says.is_empty() => self.seeks.announce(says, calm),
                // SAM could not read its apps, and the list says so.
                0 => {}
                _ => self.seeks.announce("All shown.", calm),
            }
        }
    }
}
