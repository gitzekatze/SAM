// The window itself: its pages, one above the other, its menu, and what it
// reads anew.

use crate::app::{self, AppPage};
use crate::call::List;
use crate::{ask, pages, ID};
use adw::prelude::*;
use adw::{gdk, gio, glib, gtk};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct Main {
    pub window: adw::ApplicationWindow,
    pub pages: adw::NavigationView,
    pub toasts: adw::ToastOverlay,
    // What the first page holds, the list it shows, and the app added last,
    // whose row gets the keyboard's focus.
    pub list: adw::Bin,
    pub shown: RefCell<Option<List>>,
    pub last: RefCell<String>,
    // An add is under way: one at a time, as each may ask.
    pub adds: Cell<bool>,
    // What the check of this computer shows; whether one is under way; and
    // what the first page says of the last one, if not all is well.
    pub computer: adw::Bin,
    pub checks: Cell<bool>,
    pub warns: Cell<&'static str>,
    // The app page that is open, to read it anew.
    pub open: RefCell<Option<Rc<AppPage>>>,
    // A read is under way; somebody asked for one.
    reads: Cell<bool>,
    pub asked: Cell<bool>,
}

// A page `title` with `child` below its header bar, whose right end holds
// `end`, if any.
pub fn page(
    title: &str,
    child: &impl IsA<gtk::Widget>,
    end: Option<&gtk::Widget>,
) -> adw::NavigationPage {
    let header = adw::HeaderBar::new();
    if let Some(end) = end {
        header.pack_end(end);
    }
    let view = adw::ToolbarView::builder().content(child).build();
    view.add_top_bar(&header);
    adw::NavigationPage::new(&view, title)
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
// layout.
pub fn focus(row: &impl IsA<gtk::Widget>) {
    row.add_tick_callback(|row, _| {
        if row.height() == 0 {
            return glib::ControlFlow::Continue;
        }
        row.grab_focus();
        glib::ControlFlow::Break
    });
}

// Makes the window, which then reads the apps.
pub fn open(app: &adw::Application) -> Rc<Main> {
    let menu = gio::Menu::new();
    menu.append(Some("_Look Again"), Some("win.refresh"));
    menu.append(Some("_Check This Computer"), Some("win.check"));
    menu.append(Some("_About SAM"), Some("win.about"));
    menu.append(Some("_Quit"), Some("app.quit"));
    let menu = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main menu")
        .menu_model(&menu)
        .primary(true)
        .build();
    let list = adw::Bin::new();
    let first = page("SAM", &list, Some(menu.upcast_ref()));
    first.set_tag(Some("apps"));
    let computer = adw::Bin::new();
    let second = page("This Computer", &computer, None);
    second.set_tag(Some("computer"));
    let pages = adw::NavigationView::new();
    pages.add(&first);
    pages.add(&second);
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&pages));
    // The smallest size is the one GNOME asks every window to fit.
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("SAM")
        .default_width(640)
        .default_height(720)
        .width_request(360)
        .height_request(294)
        .content(&toasts)
        .build();
    let main = Rc::new(Main {
        window,
        pages,
        toasts,
        list,
        shown: RefCell::default(),
        last: RefCell::default(),
        adds: Cell::default(),
        computer,
        checks: Cell::default(),
        warns: Cell::default(),
        open: RefCell::default(),
        reads: Cell::default(),
        asked: Cell::default(),
    });
    main.actions(app);
    main.refresh();
    main
}

impl Main {
    // What the menu, the keys and a dropped file do, and the way back and to
    // the window.
    fn actions(self: &Rc<Self>, app: &adw::Application) {
        let action = |name: &str, does: fn(&Rc<Main>)| {
            let main = self.clone();
            gio::ActionEntry::builder(name)
                .activate(move |_: &adw::ApplicationWindow, _, _| does(&main))
                .build()
        };
        let main = self.clone();
        // Opens the page of the app whose ID it is given.
        let page = gio::ActionEntry::builder("app")
            .parameter_type(Some(glib::VariantTy::STRING))
            .activate(move |_: &adw::Application, _, id| {
                let id = id.and_then(|id| id.str());
                app::open(&main, id.unwrap_or_default());
            })
            .build();
        app.add_action_entries([page]);
        self.window.add_action_entries([
            action("add", |main| main.choose()),
            action("refresh", |main| match main.on_computer() {
                true => pages::check(main),
                false => main.refresh(),
            }),
            action("check", |main| {
                main.computer();
                pages::check(main);
            }),
            action("computer", |main| main.computer()),
            action("about", |main| main.about()),
        ]);
        let main = self.clone();
        self.pages.connect_popped(move |_, page| {
            main.open.borrow_mut().take_if(|open| open.page == *page);
        });
        let drop = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        let main = self.clone();
        drop.connect_drop(move |_, files, _, _| {
            let Ok(files) = files.get::<gdk::FileList>() else {
                return false;
            };
            main.add(files.files().iter().map(|file| file.path()).collect(), "");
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

    // Whether the check of this computer is the page that shows.
    pub fn on_computer(&self) -> bool {
        let page = self.pages.visible_page();
        page.and_then(|page| page.tag()).as_deref() == Some("computer")
    }

    // Shows what the check of this computer found.
    fn computer(&self) {
        if !self.on_computer() {
            self.pages.push_by_tag("computer");
        }
    }

    pub fn toast(&self, says: &str) {
        self.toasts.add_toast(ask::toast(says));
    }

    // Reads the apps anew, and the one whose page is open: one read at a time,
    // and one more where somebody asked for it meanwhile, so that no older
    // answer shows over a newer one.
    pub fn refresh(self: &Rc<Self>) {
        self.asked.set(true);
        if self.reads.replace(true) {
            return;
        }
        let main = self.clone();
        glib::spawn_future_local(async move {
            while main.asked.replace(false) {
                main.read().await;
                let open = main.open.borrow().clone();
                if let Some(open) = open {
                    open.read().await;
                }
            }
            main.reads.set(false);
        });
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
