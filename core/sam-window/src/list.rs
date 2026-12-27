// The window's first page: the apps SAM has, with what needs the person's
// attention, the AppImages SAM found and does not have yet, and the ways to
// add one. Nothing here decides: sam-jail looks at each file, asks where
// something is risky, and adds nothing without the person's yes.

use crate::call::{sam, Added, List, Question};
use crate::window::{below, focus, Main};
use crate::{ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

// The icon SAM keeps of an app, the one file the window opens itself, which
// the core has checked, or a general one.
#[expect(clippy::disallowed_methods)]
fn icon(file: &str) -> gtk::Image {
    let image = match file {
        "" => gtk::Image::from_icon_name("application-x-executable"),
        file => gtk::Image::from_file(file),
    };
    image.set_pixel_size(32);
    image
}

impl Main {
    // Reads the apps anew and shows them, where something changed: else the
    // place in the list and the keyboard's focus would move.
    pub async fn read(self: &Rc<Self>) {
        let last = self.last.take();
        let stop = gio::Cancellable::new();
        match sam::<List>(&self.window, &["list".as_ref()], &stop, || {}).await {
            Ok(list) if self.shown.borrow().as_ref() == Some(&list) => {}
            Ok(list) => self.show(list, &last),
            Err(e) => {
                let again = ask::button("Look _Again", "");
                again.set_action_name(Some("win.refresh"));
                let why = ask::status("SAM Cannot Read Its Apps", &e.why, &again);
                self.list.set_child(Some(&why));
                self.shown.take();
            }
        }
    }

    // Shows `list`; the app `last`, which was added just now, gets the focus.
    fn show(self: &Rc<Self>, list: List, last: &str) {
        let none = list.apps.is_empty();
        // Looks once, for somebody new to SAM, whether apps can run here.
        if none && self.computer.child().is_none() {
            pages::check(self);
        }
        let banner = ask::banner(match none && self.lacks.get() {
            true => "Apps cannot run on this computer yet",
            false => "",
        });
        banner.set_button_label(Some("See _Why"));
        banner.set_action_name(Some("win.computer"));
        let add = ask::button("_Add…", "Add an app");
        add.set_action_name(Some("win.add"));
        if none && list.found.is_empty() {
            let says = "Choose an AppImage, or drop one here. SAM runs each app in a box of its \
                        own and asks you before it gets anything risky.";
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
                let about = [&app.app[..], runs, &app.says];
                let about: Vec<_> = about.into_iter().filter(|a| !a.is_empty()).collect();
                let row = ask::row(&app.name, &about.join("\n"));
                row.add_prefix(&icon(&app.icon));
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
        if self.adds.replace(true) {
            return self.toast("SAM still adds another app");
        }
        let (main, of) = (self.clone(), of.to_owned());
        glib::spawn_future_local(async move {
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
        waits.set_priority(adw::ToastPriority::High);
        waits.set_button_label(Some("_Cancel"));
        waits.connect_button_clicked(clone!(
            #[strong]
            stop,
            move |_| stop.cancel()
        ));
        self.toasts.add_toast(waits.clone());
        let mut args: Vec<&OsStr> = vec!["add".as_ref(), file.as_ref()];
        if !of.is_empty() {
            args.extend(["--for".as_ref(), OsStr::new(of)]);
        }
        if itself {
            args.push("--allow-self-unpack".as_ref());
        }
        // After a yes, a stop could leave the app half replaced.
        let agreed = || waits.set_button_label(None);
        let window = &self.window;
        let done = sam::<Added>(window, &args, &stop, agreed).await;
        waits.dismiss();
        match done {
            Ok(Added { app }) => {
                let had = |list: &List| list.apps.iter().any(|a| a.app == app);
                let did = match self.shown.borrow().as_ref().is_some_and(had) {
                    true => "updated",
                    false => "added",
                };
                self.toast(&format!("SAM {did} {app}"));
                self.last.replace(app);
                self.pages.pop_to_tag("apps");
            }
            // Who said no, or stopped it, knows.
            Err(e) if e.answer == "needs your yes" || stop.is_cancelled() => {}
            Err(e) if e.answer == "asks to unpack itself" => {
                let question = Question {
                    title: "Let the App Unpack Itself?".into(),
                    button: "Unpack".into(),
                    says: "No program on this computer can unpack this AppImage. It brings one \
                           of its own, which is the app's own code. SAM runs it in a closed box, \
                           without your files and without the network."
                        .into(),
                    may: vec![],
                };
                if ask::agreed(window, &question).await {
                    Box::pin(self.add_one(file, of, true)).await;
                }
            }
            Err(e) => ask::tell(window, "SAM Did Not Take the File", &e.why).await,
        }
        self.refresh();
    }
}
