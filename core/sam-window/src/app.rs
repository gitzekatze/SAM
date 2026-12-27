// The page of one app: what it may do, a switch or a list for each. The page
// knows no switch by its name: sam-jail names them all, with their words,
// their ratings and what they can be set to.

use crate::ask;
use crate::call::{sam, Info, Row};
use crate::window::{page, Main};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use serde::de::IgnoredAny;
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

pub struct AppPage {
    main: Rc<Main>,
    id: String,
    pub page: adw::NavigationPage,
    content: adw::Bin,
    // What the page shows, to leave it alone where nothing changed.
    shown: RefCell<Option<Info>>,
    // Whether a change is under way, and the permission changed last: its row
    // has the keyboard's focus once the page is built anew.
    changes: Cell<bool>,
    last: RefCell<Option<String>>,
    // Whether the rarely needed rows are open.
    rare: Cell<bool>,
}

// Opens the page of the app `id`, in place of another app's.
pub fn open(main: &Rc<Main>, id: &str) {
    if main.open.take().is_some() {
        main.pages.pop();
    }
    let content = adw::Bin::new();
    let page = page(id, &content, None);
    main.pages.push(&page);
    main.open.replace(Some(Rc::new(AppPage {
        main: main.clone(),
        id: id.to_owned(),
        page,
        content,
        shown: RefCell::default(),
        changes: Cell::default(),
        last: RefCell::default(),
        rare: Cell::default(),
    })));
    main.refresh();
}

impl AppPage {
    // Reads the app anew and shows it, where something changed. One that
    // cannot be read loses its page.
    pub async fn read(self: &Rc<Self>) {
        let args = ["info".as_ref(), self.id.as_ref()];
        let window = &self.main.window;
        match sam::<Info>(window, &args, &gio::Cancellable::new()).await {
            // A change makes this answer an old one, and is read after it.
            _ if self.changes.get() || self.main.asked.get() => {}
            // The person went back meanwhile.
            _ if !matches!(&*self.main.open.borrow(), Some(open) if Rc::ptr_eq(open, self)) => {}
            Ok(info) if self.shown.borrow().as_ref() == Some(&info) => {}
            Ok(info) => self.show(info),
            Err(e) => {
                self.main.pages.pop();
                ask::tell(window, "SAM Cannot Show the App", &e.why).await;
            }
        }
    }

    // Changes one permission; the page waits meanwhile, as SAM changes one at
    // a time. After a no, or a refusal, it shows again what holds.
    fn set(self: &Rc<Self>, key: &str, value: &str) {
        let (app, change) = (self.clone(), format!("{key}={value}"));
        self.last.replace(Some(key.to_owned()));
        self.changes.set(true);
        self.content.set_sensitive(false);
        glib::spawn_future_local(async move {
            let args = ["set".as_ref(), app.id.as_ref(), change.as_ref()];
            let window = &app.main.window;
            let done = sam::<IgnoredAny>(window, &args, &gio::Cancellable::new()).await;
            // Who said no knows.
            match done {
                Err(e) if e.answer != "needs your yes" => {
                    ask::tell(window, "SAM Did Not Change That", &e.why).await;
                }
                _ => {}
            }
            app.changes.set(false);
            app.shown.take();
            app.main.refresh();
        });
    }

    fn show(self: &Rc<Self>, info: Info) {
        let app = &info.app;
        let head = ask::group("");
        head.add(&ask::row(
            &app.name,
            &format!("{}\n{}", app.app, info.shown),
        ));
        let shown = adw::PreferencesPage::new();
        shown.add(&head);
        let rare = ask::expander("Rarely Needed");
        rare.set_expanded(self.rare.get());
        rare.connect_expanded_notify(clone!(
            #[weak(rename_to = page)]
            self,
            move |rare| page.rare.set(rare.is_expanded())
        ));
        // Once only: a later page is built anew without a change of this row.
        let last = self.last.take();
        let last = last.as_deref().unwrap_or("-");
        let (mut title, mut group, mut focus) = ("", head, None);
        for one in &info.rows {
            if one.group != title && !one.rare {
                title = &one.group;
                group = ask::group(title);
                shown.add(&group);
            }
            let row = self.permission(one, app.running);
            match one.rare {
                true => rare.add_row(&row),
                false => group.add(&row),
            }
            // A folder that is gone, or never came, leaves its place to the
            // button that adds one.
            if one.key == last
                || focus.is_none() && one.key == "folder:" && last.starts_with("folder:")
            {
                focus = Some(row);
            }
        }
        if info.rows.iter().any(|one| one.rare) {
            let more = ask::group("");
            more.add(&rare);
            shown.add(&more);
        }
        let banner = ask::banner(match app.running {
            true => "The app runs. Close it to change what it may do.",
            false => &app.says,
        });
        shown.set_vexpand(true);
        let below = gtk::Box::new(gtk::Orientation::Vertical, 0);
        below.append(&banner);
        below.append(&shown);
        self.content.set_child(Some(&below));
        self.content.set_sensitive(true);
        // The page scrolls to the row with the focus only once it has a layout.
        if let Some(row) = focus {
            row.add_tick_callback(|row, _| {
                if row.height() == 0 {
                    return glib::ControlFlow::Continue;
                }
                row.grab_focus();
                glib::ControlFlow::Break
            });
        }
        self.shown.replace(Some(info));
    }

    // The row of one permission: a line where it cannot be changed, a switch
    // where it is on or off, else a list. The key "folder:" is the button for
    // one folder more.
    fn permission(self: &Rc<Self>, one: &Row, running: bool) -> gtk::Widget {
        let about = match &one.rating[..] {
            "" => one.words.clone(),
            rating => format!("{rating}: {}", one.words),
        };
        let (key, choices) = (one.key.clone(), &one.choices);
        let values: Vec<_> = choices.iter().map(|c| c.value.clone()).collect();
        let row = if key == "folder:" {
            let add = ask::button(&one.title, "");
            add.connect_clicked(clone!(
                #[weak(rename_to = app)]
                self,
                move |_| app.folder()
            ));
            add.upcast()
        } else if choices.is_empty() {
            return ask::row(&one.title, &about).upcast();
        } else if let Some(now) = values.iter().position(|v| *v == one.value) {
            if choices.len() == 2 {
                let row = ask::switch(&one.title, &about, now == 1);
                row.connect_active_notify(clone!(
                    #[weak(rename_to = app)]
                    self,
                    move |row| app.set(&key, &values[usize::from(row.is_active())])
                ));
                row.upcast::<gtk::Widget>()
            } else {
                let titles: Vec<_> = choices.iter().map(|c| &c.title[..]).collect();
                let row = ask::choice(&one.title, &about, &titles, now);
                row.connect_selected_notify(clone!(
                    #[weak(rename_to = app)]
                    self,
                    move |row| app.set(&key, &values[row.selected() as usize])
                ));
                row.upcast()
            }
        } else {
            let why = format!("The window does not know SAM's answer \"{}\".", one.value);
            return ask::row(&one.title, &why).upcast();
        };
        row.set_sensitive(!running);
        row
    }

    // Lets the person choose a folder that the app may read.
    fn folder(self: &Rc<Self>) {
        let app = self.clone();
        glib::spawn_future_local(async move {
            let dialog = gtk::FileDialog::builder().title("Add a Folder").build();
            let chosen = dialog.select_folder_future(Some(&app.main.window)).await;
            // No folder chosen is an error here, and needs no word.
            let Ok(chosen) = chosen else { return };
            match chosen.path().as_deref().and_then(Path::to_str) {
                Some(path) => app.set(&format!("folder:{path}"), "read-only"),
                None => app.main.toast("SAM cannot use this folder"),
            }
        });
    }
}
