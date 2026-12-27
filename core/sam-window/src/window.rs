// The window itself: its pages, one above the other, its menu, and what it
// reads anew.

use crate::app::{self, AppPage};
use crate::{ask, pages, ID};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct Main {
    pub window: adw::ApplicationWindow,
    pub pages: adw::NavigationView,
    toasts: adw::ToastOverlay,
    // What the check of this computer shows; whether one is under way.
    pub computer: adw::Bin,
    pub checks: Cell<bool>,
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

// Opens the window, with the check of this computer as its first page.
pub fn open(app: &adw::Application) {
    let menu = gio::Menu::new();
    menu.append(Some("_Look Again"), Some("win.refresh"));
    menu.append(Some("_About SAM"), Some("win.about"));
    menu.append(Some("_Quit"), Some("app.quit"));
    let menu = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main menu")
        .menu_model(&menu)
        .primary(true)
        .build();
    let computer = adw::Bin::new();
    let pages = adw::NavigationView::new();
    pages.add(&page("This Computer", &computer, Some(menu.upcast_ref())));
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
        computer,
        checks: Cell::default(),
        open: RefCell::default(),
        reads: Cell::default(),
        asked: Cell::default(),
    });
    main.actions(app);
    main.window.present();
    pages::check(&main);
}

impl Main {
    // What the menu and the keys do, and the way back and to the window.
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
            action("refresh", |main| match main.open.borrow().is_some() {
                true => main.refresh(),
                false => pages::check(main),
            }),
            action("about", |main| main.about()),
        ]);
        let main = self.clone();
        self.pages.connect_popped(move |_, page| {
            main.open.borrow_mut().take_if(|open| open.page == *page);
        });
        // An app may have changed while the person was elsewhere.
        let main = self.clone();
        self.window.connect_is_active_notify(move |window| {
            if window.is_active() {
                main.refresh();
            }
        });
    }

    pub fn toast(&self, says: &str) {
        self.toasts.add_toast(ask::toast(says));
    }

    // Reads the app whose page is open anew: one read at a time, and one more
    // where somebody asked for it meanwhile, so that no older answer shows
    // over a newer one.
    pub fn refresh(self: &Rc<Self>) {
        self.asked.set(true);
        if self.reads.replace(true) {
            return;
        }
        let main = self.clone();
        glib::spawn_future_local(async move {
            while main.asked.replace(false) {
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
