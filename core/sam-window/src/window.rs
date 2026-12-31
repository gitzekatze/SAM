// The window itself, and what it reads anew. One bar stands over all of it: the shield,
// which leads to the start page, the button that adds an app, Undo and Redo (undo.rs), the
// window's two pages, and the menu. "Several Apps" is in several.rs. "One App" has the
// list on the left, below what filters and searches it (left.rs), and on the right the
// page of the app that is open, or of one that SAM does not have yet, or the start page
// where none is, with the log and the check of this computer above it. A narrow window
// shows one side at a time, the right one as long as something is open there, and leads to
// the two pages from below the left one.

use crate::app::{self, AppPage, Sheet};
use crate::call::List;
use crate::left::Left;
use crate::new::NewPage;
use crate::panel::Marks;
use crate::parts::{column, sign, text};
use crate::presets::{self, Shelf};
use crate::several::{self, Several};
use crate::undo::{self, Steps};
use crate::{ask, pages, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

// A thing SAM said of a start that this window waits for, with the app's ID and a
// mark of the start's own.
pub type Run = (String, Rc<()>, String);

// What the button in the bar does that adds an app.
const ADDS: &str = "Add a new app to SAM";

pub struct Main {
    pub window: adw::ApplicationWindow,
    // The bar; in it the button that adds an app, and Undo and Redo. Below it the two
    // pages, of which the second is there once the window is.
    header: adw::HeaderBar,
    pub plus: gtk::Button,
    pub both: [gtk::Button; 2],
    pub stack: adw::ViewStack,
    others: OnceCell<Rc<Several>>,
    // Both sides of "One App", and the pages of the right one.
    pub split: adw::NavigationSplitView,
    pub pages: adw::NavigationView,
    pub toasts: adw::ToastOverlay,
    // Ends the last message; and whether its button takes a change back.
    said: RefCell<Option<Rc<dyn Fn()>>>,
    offers: Cell<bool>,
    // What Undo and Redo do, but for a new app; and how many changes are under way.
    pub steps: Rc<Steps>,
    pub changes: Cell<usize>,
    // The left side; in it, what holds the list, all its rows, the list it shows,
    // and the app or the file whose page was open last, whose row gets the
    // keyboard's focus.
    pub left: Left,
    pub list: adw::Bin,
    pub rows: RefCell<Vec<gtk::ListBoxRow>>,
    pub shown: RefCell<Option<List>>,
    pub last: RefCell<String>,
    // The icons of its apps in small, by their files (small()).
    pub icons: RefCell<HashMap<String, gtk::Image>>,
    // By an app's ID, what SAM said after the yes to its last add, until the
    // person changes the app; and what it said of starts.
    pub notes: RefCell<HashMap<String, Vec<String>>>,
    pub runs: RefCell<Vec<Run>>,
    // An add is under way: one at a time, as each may ask, but one that got a no
    // counts no more. And the page of the new app that it is about, if any, until
    // the person's yes.
    pub adds: Cell<bool>,
    pub new: RefCell<Option<Rc<NewPage>>>,
    // What the check of this computer shows; whether one is under way; and
    // what the list says of the last one, if not all is well.
    pub computer: adw::Bin,
    pub checks: Cell<bool>,
    pub warns: Cell<&'static str>,
    // The app page that is open, to read it anew.
    pub open: RefCell<Option<Rc<AppPage>>>,
    // The areas that the person folded, the same for each app.
    pub folds: Marks,
    pub shelf: Shelf,
    // A read is under way; somebody asked for one.
    reads: Cell<bool>,
    pub asked: Cell<bool>,
}

// A page `title` with `child` below its bar `header`.
pub fn page(
    title: &str,
    child: &impl IsA<gtk::Widget>,
    header: &adw::HeaderBar,
) -> adw::NavigationPage {
    let view = adw::ToolbarView::builder().content(child).build();
    view.add_top_bar(header);
    adw::NavigationPage::new(&view, title)
}

// The bar of a page, with the way back. The window's own buttons are in the one above it.
pub fn bar() -> adw::HeaderBar {
    adw::HeaderBar::builder()
        .show_start_title_buttons(false)
        .show_end_title_buttons(false)
        .build()
}

// Shows the bar of `view` only where `split` shows one side at a time: else it has no way
// back, and nothing to say.
pub fn folds(split: &adw::NavigationSplitView, view: &impl IsA<gtk::Widget>) {
    split
        .bind_property("collapsed", view, "reveal-top-bars")
        .sync_create()
        .build();
}

// What leads to the two pages of `stack` in a narrow window, below the left side of `split`.
pub fn foot(stack: &adw::ViewStack, split: &adw::NavigationSplitView) -> adw::ViewSwitcherBar {
    let foot = adw::ViewSwitcherBar::builder().stack(stack).build();
    split
        .bind_property("collapsed", &foot, "reveal")
        .sync_create()
        .build();
    foot
}

// What holds `all`: where that has not the height it would like, it scrolls, and
// squeezes no part.
pub fn scrolls(all: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    let all = gtk::Viewport::builder()
        .child(all)
        .vscroll_policy(gtk::ScrollablePolicy::Natural)
        .build();
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&all)
        .build()
}

// Holds where there is a width of `most` pixels or less, also as larger text counts them.
pub fn narrow(most: f64) -> adw::Breakpoint {
    use adw::{BreakpointCondition as When, LengthUnit::*};
    let width = adw::BreakpointConditionLengthType::MaxWidth;
    let most = |unit| When::new_length(width, most, unit);
    adw::Breakpoint::new(When::new_or(most(Sp), most(Px)))
}

// The bar `banner` above `shown`.
pub fn below(banner: &impl IsA<gtk::Widget>, shown: &impl IsA<gtk::Widget>) -> gtk::Box {
    shown.set_vexpand(true);
    column(0, &[banner, shown])
}

// Gives `row` the keyboard's focus, to which its page scrolls, once it has a
// layout; but never takes it from a dialog. As that closes, it gives the focus
// back to what had it before. That keeps it on the left. On the right the page was
// built anew: what had it is gone, or is the way back, where the toolkit puts it as
// a list closes above a page that is grey. There the row gets it.
pub fn focus(row: &impl IsA<gtk::Widget>) {
    comes(row.upcast_ref(), false);
}

// The same, where it `waited` for a dialog already.
fn comes(row: &gtk::Widget, waited: bool) {
    row.add_tick_callback(move |row, _| {
        let window = row.root().and_downcast::<adw::ApplicationWindow>();
        if let Some(window) = window.filter(|window| window.visible_dialog().is_some()) {
            // A look before each picture would keep the computer busy until then.
            let (row, ends) = (row.downgrade(), Rc::new(Cell::new(None)));
            let end = ends.clone();
            ends.set(Some(window.connect_visible_dialog_notify(move |window| {
                if let Some(end) = end.take() {
                    window.disconnect(end);
                    row.upgrade().inspect(|row| comes(row, true));
                }
            })));
            return glib::ControlFlow::Break;
        }
        if row.height() == 0 {
            return glib::ControlFlow::Continue;
        }
        let at = row.root().and_then(|root| root.focus());
        let closes = |at: &gtk::Widget| at.ancestor(adw::Dialog::static_type()).is_some();
        let split = row.ancestor(adw::NavigationSplitView::static_type());
        let split = split.and_downcast::<adw::NavigationSplitView>();
        let left = split.and_then(|split| split.sidebar()).map(Cast::upcast);
        let page = row.ancestor(adw::NavigationPage::static_type());
        let anew = |at: gtk::Widget| {
            page != left && at.ancestor(adw::NavigationPage::static_type()) == page
        };
        if !waited || at.is_none_or(|at| closes(&at) || anew(at)) {
            row.grab_focus();
        }
        glib::ControlFlow::Break
    });
}

// `top` and all that is in it, in the order of the page, but for what a gtk::Expander holds
// while it is folded.
pub fn tree(top: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut parts = vec![top.clone()];
    let mut next = top.first_child();
    while let Some(one) = next {
        parts.extend(tree(&one));
        next = one.next_sibling();
    }
    parts
}

// Has a screen reader hear of all in `top` whether it works now: the toolkit tells
// it only of what is grey by itself, not of what is in something grey.
pub fn grey(top: &gtk::Widget) {
    for one in tree(top) {
        one.update_state(&[gtk::accessible::State::Disabled(!one.is_sensitive())]);
    }
}

// Makes the window, which then reads the apps.
pub fn open(app: &adw::Application) -> Rc<Main> {
    let menu = gio::Menu::new();
    menu.append(Some("My _Presets"), Some("win.presets"));
    menu.append(Some("_Check This Computer"), Some("win.check"));
    menu.append(Some("_About SAM"), Some("win.about"));
    menu.append(Some("_Quit"), Some("app.quit"));
    let menu = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main menu")
        .menu_model(&menu)
        .primary(true)
        .build();
    menu.add_css_class("sam-square");
    let large = gtk::Image::builder().icon_name(ID).pixel_size(34).build();
    let shield = sign(ID, "Start page", "win.start");
    // The toolkit takes the look of a button with an icon away from it then.
    shield.set_child(Some(&large));
    shield.set_css_classes(&["flat", "image-button", "sam-square"]);
    let plus = sign("list-add-symbolic", "", "win.add");
    ask::call(&plus, ADDS);
    let [(back, undo), (forth, redo)] = undo::buttons();
    let stack = adw::ViewStack::new();
    let two = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let header = adw::HeaderBar::builder().title_widget(&two).build();
    // KDE puts the window's icon there.
    let layout = gtk::Settings::default().and_then(|all| all.gtk_decoration_layout());
    header.set_decoration_layout(layout.map(|all| all.replace("icon", "")).as_deref());
    for button in [&shield, &plus, &back, &forth] {
        header.pack_start(button);
    }
    header.pack_end(&menu);
    let list = adw::Bin::new();
    let left = Left::new(&list);
    // It stays when the list is built anew, and so does the place in it.
    let place = scrolls(&left.all);
    let start = ask::status(
        "Select an AppImage",
        "SAM lists your AppImages on the left. Pick one to see and change what it may do, and to \
         start it, or to create a sandbox for it. Nothing of a new one runs before your yes.",
        None,
    );
    start.set_icon_name(Some(ID));
    let bare = bar();
    bare.set_show_title(false);
    let first = page("Apps", &start, &bare);
    first.set_tag(Some("start"));
    let computer = adw::Bin::new();
    let second = page("This Computer", &computer, &bar());
    second.set_tag(Some("computer"));
    let pages = adw::NavigationView::new();
    pages.add(&first);
    pages.add(&second);
    let side = adw::ToolbarView::builder().content(&place).build();
    let split = adw::NavigationSplitView::builder()
        .sidebar(&adw::NavigationPage::new(&side, "SAM"))
        .content(&adw::NavigationPage::new(&pages, "App"))
        .min_sidebar_width(340.0)
        .max_sidebar_width(340.0)
        .build();
    side.add_bottom_bar(&foot(&stack, &split));
    first.child().inspect(|view| folds(&split, view));
    stack.add_titled_with_icon(&split, Some("one"), "One App", "view-dual-symbolic");
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&stack));
    let whole = adw::ToolbarView::builder().content(&toasts).build();
    whole.add_top_bar(&header);
    // The smallest size is the one GNOME asks every window to fit.
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("SAM")
        .default_width(1180)
        .default_height(800)
        .width_request(360)
        .height_request(294)
        .content(&whole)
        .build();
    // Larger text needs more room for both sides, but smaller text no less; and in
    // the smallest window it needs more for the three filters, too, and leaves no
    // place that the name of a preset could keep (sam.css). The bar has no room there for
    // the two pages, nor for the words on its buttons. Of the breakpoints that
    // fit, the toolkit takes the last alone.
    use gtk::Orientation::{Horizontal, Vertical};
    for (most, filters, name) in [(720.0, Horizontal, ""), (340.0, Vertical, "sam-tight")] {
        let narrow = narrow(most);
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        narrow.add_setter(&left.three, "orientation", Some(&filters.to_value()));
        narrow.add_setter(&toasts, "name", Some(&name.to_value()));
        narrow.add_setter(&header, "show-title", Some(&false.to_value()));
        for word in [&undo, &redo] {
            narrow.add_setter(word, "visible", Some(&false.to_value()));
        }
        window.add_breakpoint(narrow);
    }
    let main = Rc::new(Main {
        window,
        header,
        plus,
        both: [back, forth],
        stack,
        others: OnceCell::new(),
        split,
        pages,
        toasts,
        said: RefCell::default(),
        offers: Cell::default(),
        steps: Rc::default(),
        changes: Cell::default(),
        left,
        list,
        rows: RefCell::default(),
        shown: RefCell::default(),
        last: RefCell::default(),
        icons: RefCell::default(),
        notes: RefCell::default(),
        runs: RefCell::default(),
        adds: Cell::default(),
        new: RefCell::default(),
        computer,
        checks: Cell::default(),
        warns: Cell::default(),
        open: RefCell::default(),
        folds: Marks::default(),
        shelf: Shelf::new(),
        reads: Cell::default(),
        asked: Cell::default(),
    });
    let _ = main.others.set(several::new(&main));
    main.actions();
    main.undoes();
    main.asks(None);
    main.refresh();
    main
}

impl Main {
    // What the menu, the keys and a dropped file do, and the way back and to
    // the window.
    fn actions(self: &Rc<Self>) {
        let action = |name: &str, does: fn(&Rc<Main>)| {
            let main = self.clone();
            gio::ActionEntry::builder(name)
                .activate(move |_: &adw::ApplicationWindow, _, _| does(&main))
                .build()
        };
        self.window.add_action_entries([
            // One new app at a time: this leads back to one that is out of sight.
            action("add", |main| {
                let new = main.new.borrow().clone();
                match new.filter(|_| main.fresh().is_none()) {
                    Some(new) => new.shows(),
                    None => main.choose(""),
                }
            }),
            action("folder", |main| {
                app::folder(main, |main, at| main.named(vec![Some(at.into())]));
            }),
            action("refresh", |main| {
                main.clear();
                if main.shows("computer") {
                    pages::check(main);
                }
                main.refresh();
            }),
            action("check", |main| main.check()),
            action("computer", |main| main.computer()),
            action("about", |main| main.about()),
            action("presets", |main| presets::open(main, false)),
            action("preset", |main| presets::open(main, true)),
            action("start", |main| {
                main.turns();
                // What is open goes first, also in a narrow window.
                main.split.set_show_content(false);
                main.clear();
                main.split.set_show_content(main.split.is_collapsed());
            }),
            // A narrow window goes back to the list for that, but never from
            // beneath a question.
            action("search", |main| {
                if main.window.visible_dialog().is_none() {
                    let several = main.several();
                    let (split, seeks) =
                        several.map_or((&main.split, &main.left.seeks), |s| (&s.split, &s.seeks));
                    if split.is_collapsed() {
                        split.set_show_content(false);
                    }
                    main.last.take();
                    if let Some(several) = several {
                        several.sheet.last.take();
                    }
                    focus(seeks);
                }
            }),
            action("all", |main| main.left.reset()),
        ]);
        for filter in &self.left.filters {
            let main = self.clone();
            filter.connect_active_notify(move |filter| {
                if filter.is_active() {
                    main.again();
                }
            });
        }
        let main = self.clone();
        self.left
            .seeks
            .connect_search_changed(move |_| main.again());
        let main = self.clone();
        self.pages.connect_popped(move |_, _| {
            // From a log above it, the way back leads to the page of a new app.
            let new = main.new.borrow().clone();
            if new.is_none_or(|new| !new.stays()) {
                main.leave();
            }
            // Where nothing is left open, the way back leads to the list.
            if main.shows("start") {
                main.split.set_show_content(false);
            }
            main.refresh();
        });
        // Undo and Redo go by the page that is in front.
        let main = self.clone();
        self.pages
            .connect_visible_page_notify(move |_| main.tells());
        let main = self.clone();
        self.stack.connect_visible_child_notify(move |_| {
            // The toolkit gives the keyboard back to what had it on this page, also where a
            // window that got narrow since does not show that. The Tab key would then lead
            // nowhere on the page, so the keyboard first leaves that part.
            if main.keyboard().is_none_or(|at| !at.is_mapped()) {
                GtkWindowExt::set_focus(&main.window, None::<&gtk::Widget>);
                if let Some(shown) = main.stack.visible_child() {
                    shown.child_focus(gtk::DirectionType::TabForward);
                }
            }
            // The apps stand there at once, and what they may do comes with SAM's
            // answer.
            if let Some(several) = main.several() {
                several.list();
                several.sheet.again.set(true);
            }
            main.tells();
            main.refresh();
        });
        let main = self.clone();
        self.split.connect_show_content_notify(move |split| {
            if !split.shows_content() {
                main.leave();
                // Beside the list the person may be elsewhere in it, and stays
                // there. A narrow window has just brought them to it.
                let open = main.open.take();
                if let Some(open) = open.filter(|_| split.is_collapsed() || !main.aside()) {
                    main.last.replace(open.id.clone());
                }
                main.mark();
                main.refresh();
                // In a narrow one they still see the page as it slides away.
                if !split.is_collapsed() {
                    main.clear();
                }
            }
        });
        let main = self.clone();
        self.split.connect_collapsed_notify(move |_| main.clear());
        let drop = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        let main = self.clone();
        drop.connect_drop(move |_, files, _, _| {
            let Ok(files) = files.get::<gdk::FileList>() else {
                return false;
            };
            main.named(files.files().iter().map(|file| file.path()).collect());
            true
        });
        self.window.add_controller(drop);
        // An app may have changed while the person was elsewhere.
        let main = self.clone();
        self.window.connect_is_active_notify(move |window| {
            if window.is_active() {
                main.refresh();
            }
        });
    }

    // The page for several apps, if the person has turned to that.
    pub fn several(&self) -> Option<&Rc<Several>> {
        let shown = self.stack.visible_child_name();
        self.others
            .get()
            .filter(|_| shown.as_deref() != Some("one"))
    }

    // Turns to the page for one app.
    pub fn turns(&self) {
        self.stack.set_visible_child_name("one");
    }

    // The page of the app that SAM does not have yet, if the person has it before them.
    pub fn fresh(&self) -> Option<Rc<NewPage>> {
        let new = self.new.borrow().clone();
        new.filter(|new| self.several().is_none() && new.stays())
    }

    // From now on `new` is the page that waits for the person's yes, or none is, which the
    // button that adds an app says. Gives the one before.
    pub fn asks(&self, new: Option<Rc<NewPage>>) -> Option<Rc<NewPage>> {
        let (says, style) = match &new {
            Some(new) => {
                let file = ask::named(&new.file);
                (
                    format!("{ADDS}. {file} still waits for your yes"),
                    "suggested-action",
                )
            }
            None => (ADDS.into(), "flat"),
        };
        self.plus.set_tooltip_text(Some(&says));
        ask::describe(&self.plus, &says);
        self.plus.set_css_classes(&[style, "image-button"]);
        let old = self.new.replace(new);
        self.tells();
        old
    }

    // The page that the person has before them: that for several apps, or else what shows
    // on the right.
    pub fn front(&self) -> Option<adw::NavigationPage> {
        match self.several() {
            Some(several) => Some(several.sheet.page.clone()),
            None => self.pages.visible_page(),
        }
    }

    // Whether that is the page `tag`.
    pub fn shows(&self, tag: &str) -> bool {
        self.front().and_then(|page| page.tag()).as_deref() == Some(tag)
    }

    // The settings of several apps, or the page of the person's presets, or else the
    // settings of the app that is open.
    pub fn sheet(self: &Rc<Self>) -> Option<Rc<Sheet>> {
        let several = self.several().map(|several| several.sheet.clone());
        let front = |one: &&Rc<Sheet>| self.front().as_ref() == Some(&one.page);
        let own = || self.shelf().iter().find(front).cloned();
        let open = || Some(self.open.borrow().as_ref()?.sheet.clone());
        several.or_else(own).or_else(open)
    }

    // What has the keyboard's focus.
    pub fn keyboard(&self) -> Option<gtk::Widget> {
        gtk::prelude::GtkWindowExt::focus(&self.window)
    }

    // Turns `content` grey, until it is shown anew. The keyboard leaves it first: the
    // toolkit tells nothing to a text field that is grey already, so its cursor would
    // blink on, of which the toolkit warns.
    pub fn greys(&self, content: &adw::Bin) {
        if content.focus_child().is_some() {
            GtkWindowExt::set_focus(&self.window, gtk::Widget::NONE);
        }
        content.set_sensitive(false);
    }

    // Whether the keyboard is on the left, or in the bar. What changes on the right by
    // itself leaves it there.
    pub fn aside(&self) -> bool {
        let split = self.several().map_or(&self.split, |s| &s.split);
        let left = split.sidebar();
        self.keyboard().is_some_and(|at| {
            at.is_ancestor(&self.header) || left.is_some_and(|left| at.is_ancestor(&left))
        })
    }

    // Whether it is on Undo, on Redo, or on what turns to the other page of the window. What
    // these do leaves it there, too.
    pub fn keeps(&self) -> bool {
        let two = self.header.title_widget();
        self.keyboard().is_some_and(|at| {
            self.both.iter().any(|one| at == *one) || two.is_some_and(|two| at.is_ancestor(&two))
        })
    }

    // Takes away what lies on the right where nothing is open there any more. A
    // narrow window keeps it, out of sight, until it gets wide or shows
    // something else there.
    pub fn clear(&self) {
        if !self.split.shows_content() && !self.shows("start") {
            self.pages.replace_with_tags(&["start"]);
        }
    }

    // The person goes elsewhere from the page of an app that SAM does not have
    // yet, if one is open: that is a no.
    pub fn leave(&self) {
        let Some(new) = self.asks(None) else { return };
        new.leaves();
        self.adds.set(false);
        self.closes(&new.file);
    }

    // The page of `file` goes. The keyboard then comes to the file's row, unless
    // it is in the list already.
    pub fn closes(&self, file: &Path) {
        if self.split.is_collapsed() || !self.aside() {
            self.last.replace(file.to_string_lossy().into());
        }
        self.split.set_show_content(false);
    }

    // Shows what the check of this computer found, over what is open. The person
    // asked for that, so the keyboard goes along, at once and to this very page:
    // while it slides in, the page before it can take the focus too, and loses
    // it to the list once it is out of sight.
    fn computer(&self) {
        let page = self.pages.find_page("computer");
        page.inspect(|page| self.above(page));
        self.computer.child_focus(gtk::DirectionType::TabForward);
    }

    // Brings `page` over what is open, or back to it where others lie above it.
    pub fn above(&self, page: &adw::NavigationPage) {
        self.turns();
        self.leave();
        self.clear();
        match self.pages.previous_page(page) {
            Some(_) => {
                self.pages.pop_to_page(page);
            }
            None => self.pages.push(page),
        }
        self.split.set_show_content(true);
    }

    // Checks this computer anew, and shows that: the check first, as the page is
    // empty before it, and has no place for the keyboard.
    pub fn check(self: &Rc<Self>) {
        pages::check(self);
        self.computer();
    }

    pub fn toast(&self, says: &str) {
        self.says(says, false);
    }

    // Says it in place of the message before, which the toolkit would show once more
    // after this one, with a button that takes the last change `back`, if that is what it
    // tells of. Gives what ends it.
    pub fn says(&self, says: &str, back: bool) -> Rc<dyn Fn()> {
        self.hush(true);
        let toast = ask::toast(says);
        // The toolkit's own label would cut a long message off after one line. This one has up
        // to four, for which the smallest window has room, also with large text. The toolkit
        // makes a message as high as its text is at the width that it asks for, so it asks
        // for no more than its buttons leave.
        let label = text(says, &["heading"]);
        label.set_lines(4);
        label.set_ellipsize(gtk::pango::EllipsizeMode::End);
        let room = (self.toasts.width() - 180).max(180);
        let wraps = adw::Clamp::builder()
            .unit(adw::LengthUnit::Px)
            .maximum_size(room)
            .tightening_threshold(room);
        toast.set_custom_title(Some(&wraps.child(&label).build()));
        // The toolkit tells a screen reader only of its own.
        let calm = gtk::AccessibleAnnouncementPriority::Medium;
        self.toasts.announce(says, calm);
        if back {
            toast.set_button_label(Some("_Undo"));
            toast.set_action_name(Some("win.undo"));
            toast.set_timeout(10);
        }
        self.toasts.add_toast(toast.clone());
        let ends: Rc<dyn Fn()> = Rc::new(move || toast.dismiss());
        self.said.replace(Some(ends.clone()));
        self.offers.set(back);
        ends
    }

    // Ends the last message, if it still shows: `any`, or only one that takes a change back.
    pub fn hush(&self, any: bool) {
        if any || self.offers.get() {
            self.said.take().inspect(|ends| ends());
        }
    }

    // Reads anew what the page for several apps shows, or else the app whose page is
    // open, first, as it waits for that after a change, and then all apps: one read
    // at a time, and one more where somebody asked for it meanwhile, so that no older
    // answer shows over a newer one. One that takes long says so, and Cancel ends it, also for
    // whoever waits for the next one, but not for a page that would stay grey.
    pub fn refresh(self: &Rc<Self>) {
        self.asked.set(true);
        if self.reads.replace(true) {
            return;
        }
        let main = self.clone();
        glib::spawn_future_local(async move {
            while main.asked.replace(false) {
                let (stop, ends) = main.late("SAM still looks at your apps…");
                let open = main.open.borrow().clone();
                match (main.several(), open) {
                    (Some(several), _) => several.read(&stop).await,
                    (_, Some(open)) => open.read(&stop).await,
                    _ => {}
                }
                if !stop.is_cancelled() {
                    main.presets(&stop).await;
                    main.read(&stop).await;
                }
                if ends() {
                    let sheet = main.sheet();
                    let grey = sheet.is_some_and(|sheet| !sheet.content.get_sensitive());
                    main.asked.set(grey);
                }
            }
            main.reads.set(false);
        });
    }

    // For a look that may take long: once it does, the window `says` so, and Cancel
    // there ends it, by the first that this gives. The second is to be called at its
    // end, and tells whether the person ended it.
    pub fn late(&self, says: &str) -> (gio::Cancellable, impl FnOnce() -> bool) {
        let stop = gio::Cancellable::new();
        let (own, ends) = (stop.clone(), self.works(says, Some(&stop), 2));
        let ends = move || {
            ends();
            own.is_cancelled()
        };
        (stop, ends)
    }

    // The same with the way to `stop` it, if there is one: a change has none, as half
    // of it could stay. The note comes after so many `seconds`, and at once for 0. It
    // goes as soon as a question or a message opens, and comes back one to two seconds
    // after that closed. Gives what is to be called at the end.
    pub fn works(
        &self,
        says: &str,
        stop: Option<&gio::Cancellable>,
        seconds: i32,
    ) -> impl FnOnce() {
        let (window, toasts) = (self.window.clone(), self.toasts.clone());
        let (says, stop) = (says.to_owned(), stop.cloned());
        // Below 0 the note has shown already.
        let seconds = Rc::new(Cell::new(seconds));
        let note = Rc::new(RefCell::new(None::<Box<dyn FnOnce()>>));
        let hides = glib::clone!(
            #[strong]
            note,
            move || {
                if let Some(ends) = note.take() {
                    ends();
                }
            }
        );
        let asks = window.connect_visible_dialog_notify(glib::clone!(
            #[strong]
            seconds,
            #[strong]
            hides,
            move |_| {
                seconds.set(1);
                hides();
            }
        ));
        let late = glib::clone!(
            // Gone at the end.
            #[weak]
            seconds,
            #[strong]
            window,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move || {
                let asks = window.visible_dialog().is_some();
                if !asks && seconds.replace(seconds.get() - 1) == 0 {
                    let (waits, cancel) = ask::waits(&says, stop.as_ref());
                    toasts.add_toast(waits.clone());
                    note.replace(Some(Box::new(move || {
                        // Only the person stops it.
                        if let Some(cancel) = cancel {
                            waits.disconnect(cancel);
                        }
                        waits.dismiss();
                    })));
                }
                glib::ControlFlow::Continue
            }
        );
        let _ = late();
        glib::timeout_add_local(Duration::from_secs(1), late);
        move || {
            window.disconnect(asks);
            drop(seconds);
            hides();
        }
    }

    // Reads anew once an app may have started or closed: some take a while.
    pub fn soon(self: &Rc<Self>) {
        for seconds in [1, 5, 15] {
            let main = self.clone();
            glib::timeout_add_seconds_local_once(seconds, move || main.refresh());
        }
    }

    fn about(&self) {
        let about = adw::AboutDialog::builder()
            .application_icon(ID)
            .application_name("SAM, the Sandboxed AppImage Manager")
            .developer_name("gitzekatze")
            .version(env!("CARGO_PKG_VERSION"))
            .website("https://github.com/gitzekatze/SAM")
            .issue_url("https://github.com/gitzekatze/SAM/issues")
            .license_type(gtk::License::Gpl30)
            .build();
        // As after an answer in ask::agreed(), a second click falls on nothing beneath.
        let window = self.window.clone();
        about.connect_closed(move |_| {
            ask::calm(&window);
        });
        about.present(Some(&self.window));
    }
}
