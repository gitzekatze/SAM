// The head of a page about one app, which stays while its list scrolls: its
// icon, its name, its file, the label for how it is, and at the right the buttons
// for what can be done with it. The app chooses its name and its icon itself, so
// SAM's own name for it stands right below that, and never gives way.
//
// The page of an app that SAM does not have yet has the same head, with a
// sentence of SAM's for the name, no picture of the app's, and its file's name in
// the bar. How risky it is stands above that sentence, so that no name, however
// long, pushes it away, and that it has no sandbox yet stands below.

use crate::ask::call;
use crate::call::{App, Page};
use crate::left::text;
use crate::list::icon;
use crate::look::{overall, room, state};
use crate::window::{bar, folds, scrolls, Main};
use adw::gtk;
use adw::prelude::*;
use gtk::accessible::Property;
use gtk::Label;

pub struct Head {
    all: gtk::Box,
    image: adw::Bin,
    name: gtk::Label,
    id: gtk::Label,
    path: gtk::Label,
    is: adw::Bin,
    too: adw::Bin,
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
// The buttons stand side by side in a wide page alone. A low page leaves the label
// below the name of a new app out, and sooner in a narrow page. There the icon goes as
// well, for the room beside it. All goes by the size of the page, never of the head,
// whose size it changes. Of the breakpoints that fit, the toolkit takes the last.
//
// Before SAM has the app (`asks`), the one button is wide, and goes below the
// texts in a narrow page. There a low page leaves the path out, too: it stands
// further down again, and the bar has the file's name. The page of an app has a bar
// only where that has the way back.
pub fn page(
    main: &Main,
    title: &str,
    below: &impl IsA<gtk::Widget>,
    asks: bool,
) -> (adw::NavigationPage, Head) {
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
        // Whole in any case, as only by it the person knows the app for certain.
        id: text("", &["caption", "dim-label"]),
        path: line(Middle, &["caption", "dim-label"]),
        is: adw::Bin::builder().margin_top(4).build(),
        too: adw::Bin::builder().margin_top(2).build(),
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
    text.append(&head.id);
    text.append(&head.path);
    text.append(&head.too);
    text.insert_child_after(&head.is, (!asks).then_some(&head.path));
    if asks {
        head.name.set_css_classes(&["title-4"]);
        for line in [&head.name, &head.path] {
            line.set_wrap(true);
            line.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            line.set_lines(2);
        }
    }
    // It can be one long word.
    head.id.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    head.all.append(&head.image);
    head.all.append(&text);
    head.all.append(&head.does);
    // It moves the window like the bar above it, but is no bar of the view, which
    // would give what is below less than no height where many labels need it all.
    let top = gtk::WindowHandle::builder().child(&head.all).build();
    let all = crate::window::below(&top, below);
    let view = adw::ToolbarView::new();
    let header = bar();
    header.set_show_title(asks);
    view.add_top_bar(&header);
    if asks {
        view.set_content(Some(&all));
    } else {
        folds(&main.split, &view);
        // A window too low for the head and this much of the list scrolls the head away.
        // Never before the yes: the button waits there until each risky line was in sight
        // of what scrolls around it (ask::gate()), which must be all that does.
        below.set_height_request(190);
        view.set_content(Some(&scrolls(&all)));
    }
    let page = adw::BreakpointBin::builder()
        .child(&view)
        // As narrow as the smallest window. As a wide window gets narrow, the
        // toolkit lays both sides out once more side by side: at less than its
        // head needs, the page would be too wide for its place then.
        .width_request(360)
        .height_request(200)
        .build();
    let narrow = |most| When::new_length(Length::MaxWidth, most, adw::LengthUnit::Px);
    let low = |most| When::new_length(Length::MaxHeight, most, adw::LengthUnit::Sp);
    for (when, stacks, hides) in [
        (low(480.0), false, true),
        (narrow(720.0), true, false),
        (When::new_and(narrow(720.0), low(640.0)), true, true),
        // Of a page so narrow the icon would take what the name needs, however high the
        // page is.
        (narrow(if asks { 0.0 } else { 420.0 }), true, true),
    ] {
        let point = adw::Breakpoint::new(when);
        if stacks {
            let down = gtk::Orientation::Vertical.to_value();
            let what = if asks { &head.all } else { &head.does };
            point.add_setter(what, "orientation", Some(&down));
            point.add_setter(what, "spacing", Some(&8.to_value()));
            // With large text the wide button needs all the room.
            for side in ["margin-start", "margin-end"].iter().filter(|_| asks) {
                point.add_setter(&head.all, side, Some(&12.to_value()));
            }
        }
        if hides {
            point.add_setter(&head.too, "visible", Some(&false.to_value()));
        }
        if stacks && hides {
            point.add_setter(&head.image, "visible", Some(&false.to_value()));
            if asks {
                point.add_setter(&head.path, "visible", Some(&false.to_value()));
                point.add_setter(&head.name, "lines", Some(&1.to_value()));
            }
        }
        page.add_breakpoint(point);
    }
    (adw::NavigationPage::new(&page, title), head)
}

impl Head {
    // Shows `app`. What it may do says the list below (panel.rs).
    pub fn show(&self, app: &App) {
        let texts = [&app.name[..], &app.app, &app.shown];
        self.shows(&app.icon, texts, state(app.is()), None);
    }

    // Shows the app of `page`, whose riskiest setting has the rating `rating`. A
    // screen reader tells that anew after each change, wherever the person is.
    pub fn asks(&self, page: &Page, rating: &str) {
        let texts = [&page.calls[..], "", &page.shown];
        let risk = overall("Risk of these settings: ", rating);
        let calm = gtk::AccessibleAnnouncementPriority::Medium;
        self.all.announce(&risk.label(), calm);
        self.shows("", texts, risk, Some(state("")));
    }

    fn shows(&self, image: &str, [name, id, path]: [&str; 3], is: Label, too: Option<Label>) {
        let labels = std::iter::once(&is).chain(&too);
        let labels: Vec<_> = labels.map(|label| label.label()).collect();
        self.image.set_child(Some(&icon(image, 64)));
        self.name.set_label(name);
        self.name.set_tooltip_text(Some(name));
        self.id.set_label(id);
        self.id.set_visible(!id.is_empty());
        self.path.set_label(path);
        self.path.set_tooltip_text(Some(path));
        self.is.set_child(Some(&room(&[is])));
        self.too.set_child(too.map(|label| room(&[label])).as_ref());
        let says = format!("{id}\n{path}\n{}", labels.join(", "));
        let says = [Property::Label(name), Property::Description(says.trim())];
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
