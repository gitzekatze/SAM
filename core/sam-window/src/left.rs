// What stands above the list on the window's left side, and stays as it is when
// the list is built anew: where SAM looks for AppImages, with the buttons that
// add to that; the button that looks again, the one that opens the Permission
// Manager, the three filters, the search, and a line that tells what these hide, and
// whether SAM may not have found all. It scrolls with the list, so that a small
// window has room for both.
//
// A letter typed anywhere on this side leads to the search, too, and Escape in
// its field ends it. The list asks takes() of each row, and has tell() say the
// rest.

use adw::gtk;
use adw::prelude::*;
use gtk::{accessible, AccessibleAnnouncementPriority, Button, Label, ToggleButton};

pub struct Left {
    pub all: gtk::Box,
    // Where SAM looks because the person named it (locations.rs), and the buttons
    // that add a folder or an AppImage there.
    pub named: gtk::ListBox,
    // What `named` says while it is empty.
    pub none: Label,
    pub folder: Button,
    pub plus: Button,
    // "All", "Sandboxed" and "Not sandboxed", of which one is on, and what holds
    // them, side by side or one above the other.
    pub filters: [ToggleButton; 3],
    pub three: gtk::Box,
    pub seeks: gtk::SearchEntry,
    told: Label,
}

// A flat button that shows the icon `sign` alone, and does the action `does`. The
// toolkit takes the tooltip for its name, as it has no other.
pub fn sign(sign: &str, tip: &str, does: &str) -> Button {
    Button::builder()
        .icon_name(sign)
        .tooltip_text(tip)
        .action_name(does)
        .css_classes(["flat", "image-button"])
        .build()
}

// A text that takes the room there is, and goes on in the next line where one is
// full.
pub fn text(says: &str, styles: &[&str]) -> Label {
    Label::builder()
        .label(says)
        .css_classes(styles.to_vec())
        .xalign(0.0)
        .wrap(true)
        .hexpand(true)
        .build()
}

// A search field that `says` what it searches, to a screen reader too.
pub fn search(says: &str) -> gtk::SearchEntry {
    let search = gtk::SearchEntry::builder().placeholder_text(says).build();
    search.update_property(&[accessible::Property::Label(says)]);
    search
}

// A list in a frame, called `name`. Tab leads to what a row holds, too.
pub fn boxed(name: &str) -> gtk::ListBox {
    let list = gtk::ListBox::builder()
        .css_classes(["boxed-list"])
        .selection_mode(gtk::SelectionMode::None)
        .tab_behavior(gtk::ListTabBehavior::Item)
        .build();
    list.update_property(&[accessible::Property::Label(name)]);
    list
}

// What a left side holds, one below the other, with room `above` and `below`.
pub fn column(above: i32, below: i32) -> gtk::Box {
    gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .margin_start(12)
        .margin_end(12)
        .margin_top(above)
        .margin_bottom(below)
        .build()
}

// The heading `title`, with `buttons` at its end.
fn head(title: &str, buttons: &[&Button]) -> gtk::Box {
    let head = gtk::Box::default();
    head.append(&text(title, &["heading"]));
    buttons.iter().for_each(|button| head.append(*button));
    head
}

impl Left {
    // Everything above `list`, and the list itself.
    pub fn new(list: &adw::Bin) -> Left {
        let tip = "Search a folder for AppImages";
        let folder = sign("folder-new-symbolic", tip, "win.folder");
        let plus = sign("list-add-symbolic", "Add a single AppImage", "win.add");
        let named = boxed("AppImage locations");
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
        let found = head("AppImages found", &[&again]);
        found.set_margin_top(10);
        let several = Button::builder()
            .label("Permission Manager")
            .tooltip_text("See what every sandboxed app may access")
            .action_name("win.several")
            .can_shrink(true)
            .build();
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
        let above = column(18, 6);
        above.append(&head("AppImage locations", &[&folder, &plus]));
        above.append(&named);
        above.append(&text(always, &grey));
        above.append(&found);
        above.append(&several);
        above.append(&three);
        above.append(&seeks);
        above.append(&told);
        let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
        all.append(&above);
        all.append(list);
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
            plus,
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
