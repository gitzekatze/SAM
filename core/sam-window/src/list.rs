// The list on the window's left side, below what filters and searches it
// (left.rs): the apps SAM has, then the AppImages SAM found and does not have
// yet, each with a label for how it is; and the ways to add one. A row bears the
// name of what it stands for, an app's ID or a file's path, as its widget's
// name, which nobody sees. Nothing here decides: sam-jail looks at each file,
// asks before it adds it, and adds nothing without the person's yes.

use crate::call::{sam, until, Added, App, Found, List, Question};
use crate::look::{room, state};
use crate::window::{below, focus, Main};
use crate::{app, ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use gtk::accessible::{Property, Relation};
use gtk::{pango, Align, Label, ListBox, ListBoxRow, Orientation};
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

// A row with the icon `image`, `name` on one line, `about` below it, and at the
// end `label`, which a screen reader hears of first: it reads by itself only
// what describes the row. The texts ask for little room and get all that is
// left: `name` is cut short at `cut`, and the first line of `about` where it
// would take more than three, but what SAM says below that never is. Where that is
// not enough, what stands at the end goes below them. Also gives the part that
// takes more for the end.
fn row(
    image: &str,
    name: &str,
    cut: pango::EllipsizeMode,
    about: &str,
    label: Label,
) -> (ListBoxRow, adw::WrapBox) {
    let line = |says: &str, styles: &[&str]| {
        Label::builder()
            .label(says)
            .css_classes(styles.to_vec())
            .xalign(0.0)
            .max_width_chars(14)
            .build()
    };
    let first = line(name, &["heading"]);
    first.set_ellipsize(cut);
    let text = gtk::Box::new(Orientation::Vertical, 2);
    text.set_hexpand(true);
    text.set_valign(Align::Center);
    text.append(&first);
    for (at, says) in about.lines().enumerate() {
        let more = line(says, &["caption", "dim-label"]);
        more.set_wrap(true);
        more.set_wrap_mode(pango::WrapMode::WordChar);
        if at == 0 {
            more.set_ellipsize(pango::EllipsizeMode::End);
            more.set_lines(3);
        }
        text.append(&more);
    }
    let says = format!("{}\n{about}", label.label());
    let end = room(&[label]);
    end.set_valign(Align::Center);
    end.prepend(&text);
    let all = gtk::Box::builder().spacing(12);
    let all = all.margin_top(6).margin_bottom(6).build();
    all.append(&icon(image, 36));
    all.append(&end);
    let row = ListBoxRow::builder().child(&all).build();
    row.update_property(&[Property::Label(name), Property::Description(&says)]);
    (row, end)
}

impl Main {
    // A list for `many` rows on `side`, in the toolkit's look for a window's left
    // side, below the grey `title`. That shows where the filter leaves both
    // lists, and this one has a row.
    fn rows(&self, side: &gtk::Box, title: &str, many: usize) -> ListBox {
        let title = Label::builder()
            .label(title)
            .css_classes(["heading", "dim-label", "caption-heading"])
            .xalign(0.0)
            .margin_start(12)
            .margin_top(8)
            .margin_bottom(4)
            .visible(many > 0 && self.left.filters[0].is_active())
            .build();
        let rows = ListBox::builder()
            .css_classes(["navigation-sidebar"])
            .selection_mode(gtk::SelectionMode::Browse)
            .build();
        rows.update_relation(&[Relation::LabelledBy(&[title.upcast_ref()])]);
        side.append(&title);
        side.append(&rows);
        rows
    }

    // Reads the apps anew and shows them, where something changed: else the
    // place in the list and the keyboard's focus would move. The app `last` is
    // to get the focus, so it needs the list anew. `stop` ends the read.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let list = sam::<List>(&self.window, &["list".as_ref()], stop).await;
        match list.map(List::sorted) {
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
                self.left.tell(0, 0, 0);
                self.shown.take();
            }
        }
    }

    // Shows the same list by the filter and the search as they are now.
    pub fn again(self: &Rc<Self>) {
        if let Some(list) = self.shown.take() {
            self.show(list);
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
        let row = at.ancestor(ListBoxRow::static_type())?;
        row.is_ancestor(&self.list).then(|| row.widget_name())
    }

    // Shows what the filter and the search take of `list`. The row that has the
    // focus keeps it. The app `last` gets it, unless something else is open by
    // now. Where that row is gone, the button that adds an app gets it.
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
        let left = &self.left;
        let apps = list.apps.iter();
        let (apps, rest): (Vec<_>, Vec<_>) =
            apps.partition(|a| left.takes(true, &[&a.name, &a.app, &a.shown]));
        let found = list.found.iter();
        let found: Vec<_> = found.filter(|f| left.takes(false, &[&f.shown])).collect();
        let every = list.apps.len() + list.found.len();
        // SAM may say something about a sound app, too.
        let warned = rest.iter().filter(|a| a.is() != "ready");
        left.tell(apps.len() + found.len(), every, warned.count());
        let side = gtk::Box::new(Orientation::Vertical, 0);
        self.boxed(&side, &apps, &mut all);
        self.found(&side, &found, &mut all);
        if all.is_empty() {
            let (title, says, label, does) = if every == 0 {
                let says = "Add an AppImage file, or drop one onto this window.";
                ("No AppImages Found", says, "_Add…", "win.add")
            } else {
                let says = "Try another search or filter.";
                ("No AppImages Match", says, "_Show All", "win.all")
            };
            let button = ask::button(label, "");
            button.set_action_name(Some(does));
            button.add_css_class("suggested-action");
            let empty = ask::status(title, says, &button);
            empty.set_icon_name(Some("system-search-symbolic"));
            empty.add_css_class("compact");
            side.append(&empty);
        }
        self.list.set_child(Some(&below(&banner, &side)));
        if let Some(at) = at {
            match all.iter().find(|row| row.widget_name() == at) {
                Some(row) => focus(row),
                None => focus(&left.plus),
            }
        }
        self.shown.replace(Some(list));
    }

    // Shows on `side` the `apps` SAM has, and puts their rows into `all`.
    fn boxed(self: &Rc<Self>, side: &gtk::Box, apps: &[&App], all: &mut Vec<ListBoxRow>) {
        let boxed = self.rows(side, "Sandboxed", apps.len());
        for app in apps {
            // The name is the app's own word, the ID is SAM's.
            let id = if app.app == app.name { "" } else { &app.app };
            let runs = if app.running { "runs" } else { "" };
            let file = app.shown.rsplit('/').next().unwrap_or_default();
            let mut about = vec![id, runs, file];
            about.retain(|a| !a.is_empty());
            // Why it is damaged is long, and stands on its page.
            let says = if app.state == "broken" { "" } else { &app.says };
            let says = format!("{}\n{says}", about.join(" · "));
            // The number at the end of an ID tells two apps apart.
            let cut = match id {
                "" => pango::EllipsizeMode::Middle,
                _ => pango::EllipsizeMode::End,
            };
            let (row, _) = row(&app.icon, &app.name, cut, says.trim(), state(app.is()));
            row.set_tooltip_text(Some(&app.shown));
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
            boxed.append(&row);
            all.push(row);
        }
        self.apps.replace(boxed);
        self.mark();
    }

    // Shows on `side` the `files` SAM found, each with the button that adds it,
    // and puts their rows into `all`.
    fn found(self: &Rc<Self>, side: &gtk::Box, files: &[&Found], all: &mut Vec<ListBoxRow>) {
        let found = self.rows(side, "Not sandboxed", files.len());
        for file in files {
            let (folder, name) = file.shown.rsplit_once('/').unwrap_or_default();
            // Its version stands at the end.
            let cut = pango::EllipsizeMode::Middle;
            let (row, end) = row("", name, cut, folder, state(""));
            row.set_tooltip_text(Some(&file.shown));
            let add = match &file.of[..] {
                "" => ask::button("Add", &format!("Add {name}")),
                of => ask::button("Update…", &format!("Update {of} by {name}")),
            };
            add.set_valign(Align::Center);
            let (path, of) = (PathBuf::from(&file.path), file.of.clone());
            add.connect_clicked(clone!(
                #[weak(rename_to = main)]
                self,
                move |_| main.add(vec![Some(path.clone())], &of)
            ));
            end.append(&add);
            row.set_widget_name(&file.path);
            row.set_activatable(false);
            row.set_selectable(false);
            found.append(&row);
            all.push(row);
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
