// The window's left side: the apps SAM has, with what needs the person's
// attention, the AppImages SAM found and does not have yet, each with a label
// for how it is, and the ways to add one. A row bears the name of what it stands for, an app's ID or a file's
// path, as its widget's name, which nobody sees. Nothing here decides: sam-jail
// looks at each file, asks before it adds it, and adds nothing without the
// person's yes.

use crate::call::{sam, until, Added, List, Question};
use crate::look::state;
use crate::window::{below, focus, Main};
use crate::{app, ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use std::cell::Cell;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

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

// A list below `title` on `side`, in the toolkit's look for a window's left side.
fn rows(side: &gtk::Box, title: &str) -> gtk::ListBox {
    let title = gtk::Label::builder()
        .label(title)
        .css_classes(["heading"])
        .xalign(0.0)
        .margin_start(12)
        .margin_top(12)
        .build();
    let rows = gtk::ListBox::builder()
        .css_classes(["navigation-sidebar"])
        .selection_mode(gtk::SelectionMode::Browse)
        .build();
    rows.update_relation(&[gtk::accessible::Relation::LabelledBy(&[title.upcast_ref()])]);
    side.append(&title);
    side.append(&rows);
    rows
}

impl Main {
    // Reads the apps anew and shows them, where something changed: else the
    // place in the list and the keyboard's focus would move. The app `last` is
    // to get the focus, so it needs the list anew. `stop` ends the read.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        match sam::<List>(&self.window, &["list".as_ref()], stop).await {
            // The next read, asked for meanwhile, shows what holds.
            Ok(_) if self.asked.get() => {}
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

    // Marks the row of the app that is open. No other one can be chosen: the
    // arrow keys would choose each row that they come to.
    pub fn mark(&self) {
        let (open, apps) = (self.open.borrow(), self.apps.borrow());
        for row in (0..).map_while(|at| apps.row_at_index(at)) {
            let is = open.iter().any(|open| open.id == row.widget_name());
            row.set_selectable(is);
            if is {
                apps.select_row(Some(&row));
            }
        }
    }

    // The name of the row that has the keyboard's focus, or whose button does.
    fn at(&self) -> Option<glib::GString> {
        let at = gtk::prelude::GtkWindowExt::focus(&self.window)?;
        let row = at.ancestor(gtk::ListBoxRow::static_type())?;
        row.is_ancestor(&self.list).then(|| row.widget_name())
    }

    // Shows `list`. The row that has the focus keeps it. The app `last` gets it,
    // unless something else is open by now. Where that row is gone, the button
    // that adds an app gets it.
    fn show(self: &Rc<Self>, list: List) {
        let last = self.last.take();
        let at = if last.is_empty() || self.split.shows_content() {
            self.at()
        } else {
            Some(last.into())
        };
        let mut all = vec![];
        let none = list.apps.is_empty();
        // Looks once, for somebody new to SAM, whether apps can run here.
        if none && self.computer.child().is_none() {
            pages::check(self);
        }
        let banner = ask::banner(if none { self.warns.get() } else { "" });
        banner.set_button_label(Some("See _Why"));
        banner.set_action_name(Some("win.computer"));
        self.start.set_child(Some(&if none {
            ask::start(
                "Add Your First App",
                "Press “Add…” and choose an AppImage, or drop one on this window.",
            )
        } else {
            ask::start(
                "Select an App",
                "Choose one in the list to start it, and to see and change what it may do.",
            )
        }));
        if none && list.found.is_empty() {
            let add = ask::adds();
            add.add_css_class("suggested-action");
            let says = "Choose an AppImage, or drop one here. SAM runs each app in a box of its \
                        own. Before it adds one, it shows you what the app may do, and asks.";
            let empty = ask::status("No Apps Yet", says, &add);
            self.list.set_child(Some(&below(&banner, &empty)));
        } else {
            let side = gtk::Box::new(gtk::Orientation::Vertical, 0);
            let apps = rows(&side, if none { "No Apps Yet" } else { "Your Apps" });
            for app in &list.apps {
                // The name is the app's own word, the ID is SAM's.
                let id = if app.app == app.name { "" } else { &app.app };
                let runs = if app.running { "It runs." } else { "" };
                // Why it is damaged is long, and stands on its page.
                let says = match &app.state[..] {
                    "broken" => "",
                    _ => &app.says,
                };
                let about = [id, runs, says];
                let about: Vec<_> = about.into_iter().filter(|a| !a.is_empty()).collect();
                let row = ask::labelled(&app.name, &about.join("\n"), &state(&app.state));
                row.add_prefix(&icon(&app.icon, 32));
                row.set_widget_name(&app.app);
                // As an action, which a screen reader offers too.
                let (opens, id) = (gio::SimpleActionGroup::new(), app.app.clone());
                let open = gio::SimpleAction::new("open", None);
                open.connect_activate(clone!(
                    #[weak(rename_to = main)]
                    self,
                    move |_, _| app::open(&main, &id)
                ));
                opens.add_action(&open);
                row.insert_action_group("row", Some(&opens));
                row.set_action_name(Some("row.open"));
                row.set_activatable(true);
                apps.append(&row);
                all.push(row.upcast());
            }
            self.apps.replace(apps);
            self.mark();
            if !list.found.is_empty() {
                self.found(&side, &list, &mut all);
            }
            self.list.set_child(Some(&below(&banner, &side)));
        }
        if let Some(at) = at {
            match all.iter().find(|row| row.widget_name() == at) {
                Some(row) => focus(row),
                None => focus(&self.plus),
            }
        }
        self.shown.replace(Some(list));
    }

    // Shows on `side` the AppImages that SAM found, each with the button that
    // adds it, and puts their rows into `all`.
    fn found(self: &Rc<Self>, side: &gtk::Box, list: &List, all: &mut Vec<gtk::ListBoxRow>) {
        let found = rows(side, "Found, Not in SAM Yet");
        for file in &list.found {
            let (folder, name) = file.shown.rsplit_once('/').unwrap_or_default();
            let row = ask::labelled(name, folder, &state(""));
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
            row.set_widget_name(&file.path);
            row.set_selectable(false);
            found.append(&row);
            all.push(row.upcast());
        }
    }

    // Lets the person choose an AppImage, to add it or as the newer version of
    // the app `of`.
    pub fn choose(self: &Rc<Self>, of: &str) {
        let (main, of) = (self.clone(), of.to_owned());
        glib::spawn_future_local(async move {
            let title = if of.is_empty() {
                "Add an App"
            } else {
                "Update an App"
            };
            let dialog = gtk::FileDialog::builder().title(title).build();
            // No file chosen is an error here, and needs no word.
            if let Ok(file) = dialog.open_future(Some(&main.window)).await {
                main.add(vec![file.path()], &of);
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
        let (waits, cancel) = ask::waits("SAM looks at the app…", &stop);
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
            // Its page opens, anew where it was open, with what SAM said.
            Ok(Added { app, name }) => {
                let had = |list: &List| list.apps.iter().any(|a| a.app == app);
                let did = match self.shown.borrow().as_ref().is_some_and(had) {
                    true => "updated",
                    false => "added",
                };
                let name = if name.is_empty() { &app } else { &name };
                self.toast(&format!("SAM {did} {name}"));
                self.hints.borrow_mut().insert(app.clone(), (notes, None));
                self.open.take();
                app::open(self, &app);
            }
            // Who said no, or stopped it, knows.
            Err(e) if e.answer == "needs-yes" || stop.is_cancelled() => {}
            Err(e) if e.answer == "needs-self-unpack" => {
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
