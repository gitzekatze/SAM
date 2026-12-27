// The window's first page: the apps SAM has, with what needs the person's
// attention, the AppImages SAM found and does not have yet, and the ways to
// add one. Nothing here decides: sam-jail looks at each file, asks where
// something is risky, and adds nothing without the person's yes.

use crate::call::{sam, until, Added, List, Question};
use crate::window::{below, focus, Main};
use crate::{app, ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use std::cell::Cell;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

// The icon SAM keeps of an app, the one file the window opens itself, which
// the core has checked, or a general one.
#[expect(clippy::disallowed_methods)]
pub fn icon(file: &str, size: i32) -> gtk::Image {
    let image = match file {
        "" => gtk::Image::from_icon_name("application-x-executable"),
        file => gtk::Image::from_file(file),
    };
    image.set_pixel_size(size);
    image
}

impl Main {
    // Reads the apps anew and shows them, where something changed: else the
    // place in the list and the keyboard's focus would move. The app `last` is
    // to get the focus, so it needs the list anew.
    pub async fn read(self: &Rc<Self>) {
        let stop = gio::Cancellable::new();
        glib::timeout_add_local_once(Duration::from_secs(1), self.waits(&stop));
        match sam::<List>(&self.window, &["list".as_ref()], &stop).await {
            Ok(list)
                if self.last.borrow().is_empty() && self.shown.borrow().as_ref() == Some(&list) => {
            }
            Ok(list) => self.show(list),
            Err(e) => {
                let again = ask::button("Look _Again", "");
                again.set_action_name(Some("win.refresh"));
                let why = ask::status("SAM Cannot Read Its Apps", &e.why, &again);
                self.list.set_child(Some(&why));
                self.shown.take();
            }
        }
    }

    // Says, where the first list takes long, that SAM reads it, and offers to
    // `stop` that.
    fn waits(self: &Rc<Self>, stop: &gio::Cancellable) -> impl FnOnce() + 'static {
        let (main, stop) = (self.clone(), stop.clone());
        move || {
            if main.list.child().is_none() {
                let cancel = ask::button("_Cancel", "Stop looking for apps");
                let says = "This takes longer than usual.";
                let waits = ask::status("Looking for Your Apps…", says, &cancel);
                main.list.set_child(Some(&waits));
                cancel.connect_clicked(move |_| {
                    main.asked.set(false);
                    stop.cancel();
                });
            }
        }
    }

    // Shows `list`; the app `last` gets the focus, once its page is closed, and
    // not while another read was asked for.
    fn show(self: &Rc<Self>, list: List) {
        let last = match self.asked.get() || !self.shows("apps") {
            true => String::new(),
            false => self.last.take(),
        };
        let none = list.apps.is_empty();
        // Looks once, for somebody new to SAM, whether apps can run here.
        if none && self.computer.child().is_none() {
            pages::check(self);
        }
        let banner = ask::banner(if none { self.warns.get() } else { "" });
        banner.set_button_label(Some("See _Why"));
        banner.set_action_name(Some("win.computer"));
        let add = ask::button("_Add…", "Add an app");
        add.set_action_name(Some("win.add"));
        if none && list.found.is_empty() {
            let says = "Choose an AppImage, or drop one here. SAM runs each app in a box of its \
                        own, and asks you before the app may do anything rated \"Think twice\" \
                        or \"Dangerous\".";
            let empty = ask::status("No Apps Yet", says, &add);
            self.list.set_child(Some(&below(&banner, &empty)));
        } else {
            let page = adw::PreferencesPage::new();
            let apps = ask::group(if none { "No Apps Yet" } else { "Your Apps" });
            apps.set_header_suffix(Some(&add));
            page.add(&apps);
            for app in &list.apps {
                // The name is the app's own word, the ID is SAM's.
                let runs = if app.running { "It runs." } else { "" };
                let broken = match &app.state[..] {
                    "broken" => "Damaged",
                    _ => "",
                };
                let about = [broken, &app.app, runs, &app.says];
                let about: Vec<_> = about.into_iter().filter(|a| !a.is_empty()).collect();
                let row = ask::row(&app.name, &about.join("\n"));
                row.add_prefix(&icon(&app.icon, 32));
                let more = format!("Details of {}, {}", app.name, app.app);
                let more = ask::button("Details", &more);
                more.set_valign(gtk::Align::Center);
                more.connect_clicked(clone!(
                    #[weak(rename_to = main)]
                    self,
                    #[strong(rename_to = id)]
                    app.app,
                    move |_| app::open(&main, &id)
                ));
                row.add_suffix(&more);
                row.set_activatable_widget(Some(&more));
                // The row just named its button after itself alone.
                more.reset_relation(gtk::AccessibleRelation::LabelledBy);
                apps.add(&row);
                if app.app == last {
                    focus(&row);
                }
            }
            if !list.found.is_empty() {
                self.found(&page, &list);
            }
            self.list.set_child(Some(&below(&banner, &page)));
        }
        self.shown.replace(Some(list));
    }

    // Shows on `page` the AppImages that SAM found, each with the button that
    // adds it.
    fn found(self: &Rc<Self>, page: &adw::PreferencesPage, list: &List) {
        let found = ask::group("Found, Not in SAM Yet");
        for file in &list.found {
            let (folder, name) = file.shown.rsplit_once('/').unwrap_or_default();
            let row = ask::row(name, folder);
            let add = match &file.of[..] {
                "" => ask::button("Add", &format!("Add {name}")),
                of => ask::button("Update…", &format!("Update {of} by {name}")),
            };
            add.set_valign(gtk::Align::Center);
            let (path, of) = (PathBuf::from(&file.path), file.of.clone());
            add.connect_clicked(clone!(
                #[weak(rename_to = main)]
                self,
                move |_| main.add(vec![Some(path.clone())], &of)
            ));
            row.add_suffix(&add);
            found.add(&row);
        }
        page.add(&found);
    }

    // Lets the person choose an AppImage.
    pub fn choose(self: &Rc<Self>) {
        let main = self.clone();
        glib::spawn_future_local(async move {
            let dialog = gtk::FileDialog::builder().title("Add an App").build();
            // No file chosen is an error here, and needs no word.
            if let Ok(file) = dialog.open_future(Some(&main.window)).await {
                main.add(vec![file.path()], "");
            }
        });
    }

    // Adds AppImages, one after the other, as each may ask a question; or
    // gives the app `of` the one there is as its newer version.
    pub fn add(self: &Rc<Self>, files: Vec<Option<PathBuf>>, of: &str) {
        let (main, of) = (self.clone(), of.to_owned());
        glib::spawn_future_local(async move {
            if main.adds.replace(true) {
                // Above the other's question, which this is no answer to.
                let names: Vec<_> = files.iter().flatten().map(|f| ask::named(f)).collect();
                let why = "SAM still adds another app. Add this one again after that:";
                let why = format!("{why}\n{}", names.join("\n"));
                return ask::tell(&main.window, "SAM Did Not Take the File", &why).await;
            }
            for file in files {
                match file {
                    Some(file) => main.add_one(&file, &of, false).await,
                    // It lies in no folder of this computer.
                    None => main.toast("SAM cannot use this file"),
                }
            }
            main.adds.set(false);
        });
    }

    // The same for one; `itself` is the person's yes to let it unpack itself.
    async fn add_one(self: &Rc<Self>, file: &Path, of: &str, itself: bool) {
        let stop = gio::Cancellable::new();
        let waits = ask::toast("SAM looks at the app…");
        waits.set_timeout(0);
        waits.set_button_label(Some("_Cancel"));
        // Its button dismisses it, and so does its ×.
        let cancel = waits.connect_dismissed(clone!(
            #[strong]
            stop,
            move |_| stop.cancel()
        ));
        let cancel = Cell::new(Some(cancel));
        self.toasts.add_toast(waits.clone());
        let mut args: Vec<&OsStr> = vec!["add".as_ref(), file.as_ref()];
        if !of.is_empty() {
            args.extend(["--for".as_ref(), OsStr::new(of)]);
        }
        if itself {
            args.push("--allow-self-unpack".as_ref());
        }
        // After a yes, a stop could leave the app half replaced.
        let agreed = || {
            waits.set_button_label(None);
            if let Some(cancel) = cancel.take() {
                waits.disconnect(cancel);
            }
        };
        let window = &self.window;
        let heard = |note: Option<&str>| {
            if note.is_none() {
                agreed();
            }
        };
        let mut notes = vec![];
        let done = until::<Added>(window, &args, &stop, &mut notes, &heard).await;
        agreed();
        waits.dismiss();
        match done {
            // Its page opens, with what SAM said.
            Ok(Added { app, entry }) => {
                let had = |list: &List| list.apps.iter().any(|a| a.app == app);
                let did = match self.shown.borrow().as_ref().is_some_and(had) {
                    true => "updated",
                    false => "added",
                };
                let name = Some(entry.name).filter(|name| !name.is_empty());
                self.toast(&format!("SAM {did} {}", name.as_ref().unwrap_or(&app)));
                self.notes.borrow_mut().insert(app.clone(), notes);
                self.pages.pop_to_tag("apps");
                app::open(self, &app);
            }
            // Who said no, or stopped it, knows.
            Err(e) if e.answer == "needs your yes" || stop.is_cancelled() => {}
            Err(e) if e.answer == "asks to unpack itself" => {
                notes.push(e.why);
                let question = Question {
                    title: "Let the App Unpack Itself?".into(),
                    button: "Unpack".into(),
                    // It names the file, and what the app's own code may do.
                    says: notes.join("\n\n"),
                    may: vec![],
                };
                if ask::agreed(window, &question, "", false).await {
                    Box::pin(self.add_one(file, of, true)).await;
                }
            }
            Err(e) => {
                notes.push(e.why);
                ask::tell(window, "SAM Did Not Take the File", &notes.join("\n\n")).await;
            }
        }
        self.refresh();
    }
}
