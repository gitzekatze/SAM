// The head of a page about one app, which stays while the page scrolls: its
// icon, its name, its file, the labels for how it is and what it may do, and at
// the right the buttons for what can be done with it. The app chooses its name
// and its icon itself, so SAM's own name for it stands in the bar above them.

use crate::ask::call;
use crate::call::{App, Row};
use crate::list::icon;
use crate::look::{room, state, tags};
use adw::gtk;
use adw::prelude::*;
use gtk::accessible::Property;

pub struct Head {
    all: gtk::Box,
    image: adw::Bin,
    name: gtk::Label,
    path: gtk::Label,
    is: adw::Bin,
    may: adw::Bin,
    pub does: gtk::Box,
}

// A line of the head that is cut short at `cut`.
fn line(cut: gtk::pango::EllipsizeMode, styles: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .xalign(0.0)
        .ellipsize(cut)
        .css_classes(styles.to_vec())
        .build()
}

// A page `title` with a head, which is out of sight until show(), and `below`.
// The buttons stand side by side in a wide page alone. A low page leaves the
// labels for what the app may do out: with many of them the head would fill it,
// and sooner in a narrow page, where each may take a line of its own. There the
// icon goes as well, for the room beside it. All goes by the size of the page,
// never of the head, whose size it changes. Of the breakpoints that fit, the
// toolkit takes the last.
pub fn page(title: &str, below: &impl IsA<gtk::Widget>) -> (adw::NavigationPage, Head) {
    use adw::{BreakpointCondition as When, BreakpointConditionLengthType as Length};
    use gtk::pango::EllipsizeMode::{End, Middle};
    let head = Head {
        all: gtk::Box::builder()
            .accessible_role(gtk::AccessibleRole::Group)
            .spacing(18)
            .margin_start(24)
            .margin_end(24)
            .margin_top(4)
            .margin_bottom(14)
            .visible(false)
            .build(),
        image: adw::Bin::builder().valign(gtk::Align::Start).build(),
        name: line(End, &["title-1"]),
        path: line(Middle, &["caption", "dim-label"]),
        is: adw::Bin::builder().margin_top(4).build(),
        may: adw::Bin::builder().margin_top(2).build(),
        does: gtk::Box::builder()
            .spacing(8)
            .valign(gtk::Align::Start)
            .build(),
    };
    let text = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .valign(gtk::Align::Start)
        .build();
    text.append(&head.name);
    text.append(&head.path);
    text.append(&head.is);
    text.append(&head.may);
    head.all.append(&head.image);
    head.all.append(&text);
    head.all.append(&head.does);
    let view = adw::ToolbarView::builder().content(below).build();
    view.add_top_bar(&adw::HeaderBar::new());
    view.add_top_bar(&head.all);
    let page = adw::BreakpointBin::builder()
        .child(&view)
        // As narrow as the smallest window. As a wide window gets narrow, the
        // toolkit lays both sides out once more side by side: at less than its
        // head needs, the page would be too wide for its place then.
        .width_request(360)
        .height_request(200)
        .build();
    let narrow = When::new_length(Length::MaxWidth, 720.0, adw::LengthUnit::Px);
    let low = |most| When::new_length(Length::MaxHeight, most, adw::LengthUnit::Sp);
    let both = When::new_and(narrow.clone(), low(640.0));
    for (when, stacks, hides) in [
        (low(480.0), false, true),
        (narrow, true, false),
        (both, true, true),
    ] {
        let point = adw::Breakpoint::new(when);
        if stacks {
            let down = gtk::Orientation::Vertical.to_value();
            point.add_setter(&head.does, "orientation", Some(&down));
        }
        if hides {
            point.add_setter(&head.may, "visible", Some(&false.to_value()));
        }
        if stacks && hides {
            point.add_setter(&head.image, "visible", Some(&false.to_value()));
        }
        page.add_breakpoint(point);
    }
    (adw::NavigationPage::new(&page, title), head)
}

impl Head {
    // Shows `app`, whose file is `path`, and which may do what `rows` say.
    pub fn show(&self, app: &App, path: &str, rows: &[Row]) {
        let (is, may) = (state(app.is()), tags(rows));
        let labels: Vec<_> = std::iter::once(&is)
            .chain(&may)
            .map(|l| l.label())
            .collect();
        self.image.set_child(Some(&icon(&app.icon, 64)));
        self.name.set_label(&app.name);
        self.name.set_tooltip_text(Some(&app.name));
        self.path.set_label(path);
        self.is.set_child(Some(&room(&[is])));
        self.may.set_child(Some(&room(&may)));
        let says = format!("{}\n{path}\n{}", app.app, labels.join(", "));
        let says = [Property::Label(&app.name), Property::Description(&says)];
        self.all.update_property(&says);
        self.all.set_visible(true);
    }
}

// The green button of a head: `label` beside the icon `sign`. The toolkit names
// it by that label each time it comes into the window, also where the window
// folds or unfolds, so the name that it has for a screen reader comes back then.
pub fn main(label: &str, sign: &str, says: &str) -> gtk::Button {
    let shown = adw::ButtonContent::builder()
        .label(label)
        .icon_name(sign)
        .use_underline(true)
        .build();
    let main = gtk::Button::builder()
        .child(&shown)
        .tooltip_text(says)
        .css_classes(["pill", "suggested-action"])
        .build();
    main.connect_root_notify(|main| main.reset_relation(gtk::AccessibleRelation::LabelledBy));
    main
}

// The round red bin beside it, whose name for a screen reader is `name`.
pub fn bin(name: &str, says: &str) -> gtk::Button {
    let bin = gtk::Button::builder()
        .icon_name("user-trash-symbolic")
        .tooltip_text(says)
        .css_classes(["sam-trash"])
        .build();
    call(&bin, name);
    bin
}
