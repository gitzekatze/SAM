// The window itself: the list on the left, below what filters and searches it
// (left.rs), and on the right the page of the app that is open, or of one that SAM
// does not have yet, or the start page where none is, with the log and the check
// of this computer above it; its bar with the shield, which leads to the start
// page, and the menu; and what it reads anew. A narrow window shows one side at a
// time: the right one as long as something is open there.

use crate::app::{self, AppPage, Sheet};
use crate::call::List;
use crate::left::{sign, Left};
use crate::new::NewPage;
use crate::panel::Marks;
use crate::presets::{self, Shelf};
use crate::several::{self, Several};
use crate::{ask, pages, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

// A thing SAM said of a start that this window waits for, with the app's ID and a
// mark of the start's own.
pub type Run = (String, Rc<()>, String);

pub struct Main {
    pub window: adw::ApplicationWindow,
    // What holds both sides, and the Permission Manager while it lies over them.
    pub whole: adw::NavigationView,
    pub several: RefCell<Option<Rc<Several>>>,
    // Both sides, and the pages of the right one.
    pub split: adw::NavigationSplitView,
    pub pages: adw::NavigationView,
    pub toasts: adw::ToastOverlay,
    // Ends the last message, and the one that takes the Permission Manager's last
    // change back.
    pub said: RefCell<Option<Rc<dyn Fn()>>>,
    pub undo: RefCell<Option<Box<dyn Fn()>>>,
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

// A bar with a sign of its own at its start, and below its `title` what it `says`.
pub fn bar(title: &str, says: &str) -> adw::HeaderBar {
    let title = adw::WindowTitle::new(title, says);
    let header = adw::HeaderBar::builder().title_widget(&title).build();
    // KDE puts the window's icon there.
    let bar = gtk::Settings::default().and_then(|all| all.gtk_decoration_layout());
    header.set_decoration_layout(bar.map(|bar| bar.replace("icon", "")).as_deref());
    header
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
    let both = gtk::Box::new(gtk::Orientation::Vertical, 0);
    both.append(banner);
    both.append(shown);
    both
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

// Has a screen reader hear of all in `top` whether it works now: the toolkit tells
// it only of what is grey by itself, not of what is in something grey.
pub fn grey(top: &gtk::Widget) {
    top.update_state(&[gtk::accessible::State::Disabled(!top.is_sensitive())]);
    let mut next = top.first_child();
    while let Some(one) = next {
        grey(&one);
        next = one.next_sibling();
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
    let header = bar("SAM", "Sandboxed AppImage Manager");
    header.pack_start(&shield);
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
    let bare = adw::HeaderBar::builder().show_title(false).build();
    let first = page("Apps", &start, &bare);
    first.set_tag(Some("start"));
    let computer = adw::Bin::new();
    let second = page("This Computer", &computer, &adw::HeaderBar::new());
    second.set_tag(Some("computer"));
    let pages = adw::NavigationView::new();
    pages.add(&first);
    pages.add(&second);
    let split = adw::NavigationSplitView::builder()
        .sidebar(&page("SAM", &place, &header))
        .content(&adw::NavigationPage::new(&pages, "App"))
        .min_sidebar_width(340.0)
        .max_sidebar_width(340.0)
        .build();
    let whole = adw::NavigationView::new();
    whole.add(&adw::NavigationPage::new(&split, "SAM"));
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&whole));
    // The smallest size is the one GNOME asks every window to fit.
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("SAM")
        .default_width(1180)
        .default_height(800)
        .width_request(360)
        .height_request(294)
        .content(&toasts)
        .build();
    // Larger text needs more room for both sides, but smaller text no less; and in
    // the smallest window it needs more for the three filters, too, and leaves no
    // place that a setting's value could keep (sam.css). Of the breakpoints that
    // fit, the toolkit takes the last alone.
    use gtk::Orientation::{Horizontal, Vertical};
    for (most, filters, name) in [(720.0, Horizontal, ""), (340.0, Vertical, "sam-tight")] {
        let narrow = narrow(most);
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        narrow.add_setter(&left.three, "orientation", Some(&filters.to_value()));
        narrow.add_setter(&toasts, "name", Some(&name.to_value()));
        window.add_breakpoint(narrow);
    }
    let main = Rc::new(Main {
        window,
        whole,
        several: RefCell::default(),
        split,
        pages,
        toasts,
        said: RefCell::default(),
        undo: RefCell::default(),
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
    main.actions();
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
            action("add", |main| main.choose("")),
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
            action("several", several::open),
            action("presets", |main| presets::open(main, false)),
            action("preset", |main| presets::open(main, true)),
            action("back", |main| {
                let several = main.several.borrow().clone();
                several.inspect(|several| several.back());
            }),
            action("start", |main| {
                main.clear();
                main.split.set_show_content(main.split.is_collapsed());
            }),
            // A narrow window goes back to the list for that, but never from
            // beneath a question.
            action("search", |main| {
                if main.window.visible_dialog().is_none() {
                    let several = main.several.borrow();
                    let (split, seeks) = (several.as_ref())
                        .map_or((&main.split, &main.left.seeks), |s| (&s.split, &s.seeks));
                    if split.is_collapsed() {
                        split.set_show_content(false);
                    }
                    main.last.take();
                    if let Some(several) = &*several {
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
        let main = self.clone();
        self.whole.connect_popped(move |_, _| {
            main.several.take();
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

    // The page that the person has before them: the Permission Manager, or else what
    // shows on the right.
    pub fn front(&self) -> Option<adw::NavigationPage> {
        match &*self.several.borrow() {
            Some(several) => Some(several.sheet.page.clone()),
            None => self.pages.visible_page(),
        }
    }

    // Whether that is the page `tag`.
    pub fn shows(&self, tag: &str) -> bool {
        self.front().and_then(|page| page.tag()).as_deref() == Some(tag)
    }

    // The settings that the Permission Manager shows, or the page of the person's
    // presets, or else those of the app that is open.
    pub fn sheet(self: &Rc<Self>) -> Option<Rc<Sheet>> {
        let several = self.several.borrow();
        let several = several.as_ref().map(|several| several.sheet.clone());
        let front = |one: &&Rc<Sheet>| self.front().as_ref() == Some(&one.page);
        let own = || self.shelf().iter().find(front).cloned();
        let open = || Some(self.open.borrow().as_ref()?.sheet.clone());
        several.or_else(own).or_else(open)
    }

    // What has the keyboard's focus.
    pub fn keyboard(&self) -> Option<gtk::Widget> {
        gtk::prelude::GtkWindowExt::focus(&self.window)
    }

    // Whether the keyboard is on the left. What changes on the right by itself
    // leaves it there.
    pub fn aside(&self) -> bool {
        let several = self.several.borrow();
        let split = several.as_ref().map_or(&self.split, |s| &s.split);
        let both = self.keyboard().zip(split.sidebar());
        both.is_some_and(|(at, left)| at.is_ancestor(&left))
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
        let Some(new) = self.new.take() else { return };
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
        self.whole.pop();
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
        self.says(says);
    }

    // Says it in place of the message before, which the toolkit would show once more
    // after this one. Gives what ends it.
    pub fn says(&self, says: &str) -> Rc<dyn Fn()> {
        self.hush();
        let toast = ask::toast(says);
        self.toasts.add_toast(toast.clone());
        let ends: Rc<dyn Fn()> = Rc::new(move || toast.dismiss());
        self.said.replace(Some(ends.clone()));
        ends
    }

    // Ends the last message, if it still shows.
    pub fn hush(&self) {
        if let Some(ends) = self.said.take() {
            ends();
        }
    }

    // Reads anew what the Permission Manager shows, or else the app whose page is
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
                let several = main.several.borrow().clone();
                let open = main.open.borrow().clone();
                match (several, open) {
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
            .application_name("SAM")
            .developer_name("gitzekatze")
            .version(env!("CARGO_PKG_VERSION"))
            .website("https://github.com/gitzekatze/SAM")
            .issue_url("https://github.com/gitzekatze/SAM/issues")
            .license_type(gtk::License::Gpl30)
            .build();
        about.present(Some(&self.window));
    }
}
