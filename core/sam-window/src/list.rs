// The list on the window's left side, below what filters and searches it
// (left.rs): the apps SAM has, then the AppImages SAM found and does not have
// yet, each with a label for how it is; and the ways to add one. A row bears the
// name of what it stands for, an app's ID or a file's path, as its widget's
// name, which nobody sees. Nothing here decides: sam-jail looks at each file,
// asks before it adds it, and adds nothing without the person's yes.

use crate::call::{sam, until, Added, App, Found, List, Locations, Question};
use crate::look::{room, state};
use crate::new;
use crate::window::{below, focus, Main};
use crate::{app, ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use gtk::accessible::{Property, Relation};
use gtk::{pango, Align, Label, ListBox, ListBoxRow, Orientation};
use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

// The icon SAM keeps of an app, the one file the window opens itself, which
// the core has checked, or a general one. A picture made of lines is drawn at `size`:
// at the size that it gives itself, a tiny file could ask for gigabytes. A pattern or a
// picture inside it still can, as the library that draws it makes these at their own size.
#[expect(clippy::disallowed_types)]
pub fn icon(file: &str, size: i32) -> gtk::Image {
    let image = gtk::Image::from_icon_name("application-x-executable");
    image.set_pixel_size(size);
    if !file.is_empty() {
        let file = gio::File::for_path(file);
        let drawn = gtk::IconPaintable::for_file(&file, size, image.scale_factor());
        // Reads it now: the app may be gone once its row comes into sight.
        drawn.snapshot(&gtk::Snapshot::new(), size.into(), size.into());
        image.set_paintable(Some(&drawn));
    }
    image
}

// A row with the icon `image`, `name` on one line, `about` and the labels `tags`
// below it, and at the end the labels `is`, which a screen reader hears of first: it
// reads by itself only what describes the row. The texts ask for little room and
// get all that is left: `name` is cut short at `cut`, and the first line of `about`
// where it would take more than three, but what SAM says below that never is. Where
// that is not enough, what stands at the end goes below them. Also gives the parts
// that take more before the icon and for the end.
pub fn row(
    image: &str,
    name: &str,
    cut: pango::EllipsizeMode,
    about: &str,
    is: &[Label],
    tags: &[Label],
) -> (ListBoxRow, gtk::Box, adw::WrapBox) {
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
    if !tags.is_empty() {
        // They ask for one line: the toolkit makes a row at least as high as its texts
        // are at the width that they ask for, however wide it is.
        text.append(&room(tags));
    }
    let words = |labels: &[Label]| {
        let words: Vec<_> = labels.iter().map(|label| label.label()).collect();
        words.join(", ")
    };
    let says = format!("{}\n{about}\n{}", words(is), words(tags));
    let end = room(is);
    end.set_valign(Align::Center);
    end.prepend(&text);
    let all = gtk::Box::builder().spacing(12);
    let all = all.margin_top(6).margin_bottom(6).build();
    all.append(&icon(image, 36));
    all.append(&end);
    let row = ListBoxRow::builder().child(&all).build();
    row.update_property(&[Property::Label(name), Property::Description(says.trim())]);
    (row, all, end)
}

impl Main {
    // A part of the list, for `many` rows on `side`, in the toolkit's look for a
    // window's left side, below the grey `title`. That shows where the filter
    // leaves both parts, and this one has a row.
    fn part(&self, side: &gtk::Box, title: &str, many: usize) -> ListBox {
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
    // to get the focus, so it needs the list anew. The locations come first, as
    // SAM reads them at once, but waits for their drives before the list. `stop`
    // ends the read.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let list = async {
            let mut named = sam::<Locations>(&self.window, &["locations"], stop).await?;
            if !self.asked.get() {
                self.locations(&mut named);
            }
            sam::<List>(&self.window, &["list"], stop).await
        };
        match list.await.map(List::sorted) {
            // The next read, asked for meanwhile, shows what holds, and so does the one
            // after a change: while SAM writes, an app can look as if it needs a review.
            Ok(_) if self.asked.get() || self.sheet().is_some_and(|s| s.changes.get()) => {}
            Ok(list) => {
                // One of the same ID that comes later is another add.
                let has = |id: &String| list.apps.iter().any(|app| app.app == *id);
                self.notes.borrow_mut().retain(|id, _| has(id));
                if !self.last.borrow().is_empty() || self.shown.borrow().as_ref() != Some(&list) {
                    self.show(list);
                }
            }
            Err(e) => {
                let again = ask::button("Look _Again", "");
                again.set_action_name(Some("win.refresh"));
                let why = ask::status("SAM Cannot Read Its Apps", &e.why, Some(&again));
                self.list.set_child(Some(&why));
                self.left.tell(0, 0, 0, "");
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

    // Marks the row of the app, or of the file, that is open. No other one can be
    // chosen: the arrow keys would choose each row that they come to.
    pub fn mark(&self) {
        let (open, new) = (self.open.borrow(), self.new.borrow());
        for row in &*self.rows.borrow() {
            let name = row.widget_name();
            let file = new.iter().any(|new| new.file == Path::new(&name));
            let is = file || open.iter().any(|open| open.id == name);
            row.set_selectable(is);
            let list = row.parent().and_downcast::<ListBox>();
            list.filter(|_| is)
                .inspect(|list| list.select_row(Some(row)));
        }
    }

    // The name of the row in `rows` that has the keyboard's focus, or whose button
    // does.
    pub fn at(&self, rows: &impl IsA<gtk::Widget>) -> Option<glib::GString> {
        let row = self.keyboard()?.ancestor(ListBoxRow::static_type())?;
        row.is_ancestor(rows).then(|| row.widget_name())
    }

    // The icon in small. A page has many of the same, so the window reads the file only
    // once, until the list shows anew.
    pub fn small(&self, file: &str) -> gtk::Image {
        let mut icons = self.icons.borrow_mut();
        let seen = icons.entry(file.into()).or_insert_with(|| icon(file, 16));
        match seen.paintable() {
            None => icon("", 16),
            Some(seen) => gtk::Image::builder()
                .paintable(&seen)
                .pixel_size(16)
                .build(),
        }
    }

    // Shows what the filter and the search take of `list`. The row that has the
    // focus keeps it. The app `last` gets it, unless something else is open by
    // now. Where that row is gone, the button that adds an app gets it. The
    // Permission Manager, which may lie over the list, then shows the same apps, and
    // has their labels and settings read anew.
    fn show(self: &Rc<Self>, list: List) {
        self.icons.take();
        let last = self.last.take();
        let several = self.several.borrow().clone();
        let at = if last.is_empty() || several.is_some() || self.split.shows_content() {
            self.at(&self.list)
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
        left.tell(apps.len() + found.len(), every, warned.count(), &list.says);
        let side = gtk::Box::new(Orientation::Vertical, 0);
        self.boxed(&side, &apps, &mut all);
        self.found(&side, &found, &mut all);
        self.rows.replace(all);
        self.mark();
        let all = self.rows.borrow();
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
            let empty = ask::status(title, says, Some(&button));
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
        if let Some(several) = &several {
            several.list();
            several.sheet.again.set(true);
            self.asked.set(true);
        }
    }

    // Shows on `side` the `apps` SAM has, and puts their rows into `all`.
    fn boxed(self: &Rc<Self>, side: &gtk::Box, apps: &[&App], all: &mut Vec<ListBoxRow>) {
        let boxed = self.part(side, "Sandboxed", apps.len());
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
            let is = [state(app.is())];
            let (row, ..) = row(&app.icon, &app.name, cut, says.trim(), &is, &[]);
            row.set_tooltip_text(Some(&app.shown));
            row.set_widget_name(&app.app);
            let id = app.app.clone();
            self.opens(&row, move |main| app::open(main, &id));
            boxed.append(&row);
            all.push(row);
        }
    }

    // Has `row` do what `does` says once it is chosen: as an action, which a
    // screen reader offers too.
    fn opens(self: &Rc<Self>, row: &ListBoxRow, does: impl Fn(&Rc<Main>) + 'static) {
        let open = gio::SimpleAction::new("open", None);
        open.connect_activate(clone!(
            #[weak(rename_to = main)]
            self,
            move |_, _| does(&main)
        ));
        let opens = gio::SimpleActionGroup::new();
        opens.add_action(&open);
        row.insert_action_group("row", Some(&opens));
        row.set_action_name(Some("row.open"));
    }

    // Shows on `side` the `files` SAM found, and puts their rows into `all`. A
    // new app's row opens its page, but not again while it is open. A newer
    // version of an app that SAM has gets a button for that.
    fn found(self: &Rc<Self>, side: &gtk::Box, files: &[&Found], all: &mut Vec<ListBoxRow>) {
        let found = self.part(side, "Not sandboxed", files.len());
        for file in files {
            let (folder, name) = file.shown.rsplit_once('/').unwrap_or_default();
            // Its version stands at the end.
            let cut = pango::EllipsizeMode::Middle;
            let (row, _, end) = row("", name, cut, folder, &[state("")], &[]);
            row.set_tooltip_text(Some(&file.shown));
            row.set_widget_name(&file.path);
            let (path, of) = (PathBuf::from(&file.path), file.of.clone());
            if of.is_empty() {
                self.opens(&row, move |main| {
                    if !main.new.borrow().iter().any(|new| new.file == path) {
                        main.add(Some(path.clone()), "");
                    }
                });
            } else {
                let update = ask::button("Update…", &format!("Update {of} by {name}"));
                update.set_valign(Align::Center);
                update.connect_clicked(clone!(
                    #[weak(rename_to = main)]
                    self,
                    move |_| main.add(Some(path.clone()), &of)
                ));
                end.append(&update);
                row.set_activatable(false);
            }
            found.append(&row);
            all.push(row);
        }
    }

    // Lets the person choose an AppImage, as the newer version of the app `of`, or
    // to add it: it joins the places where SAM looks, and its page opens.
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
                match of.is_empty() {
                    true => main.named(vec![file.path()]),
                    false => main.add(file.path(), &of),
                }
            }
        });
    }

    // Takes the files that another program hands over, but not as long as SAM
    // adds an app: no other program may put another page or question in the place
    // of the one that is open.
    pub fn handed(self: &Rc<Self>, files: Vec<Option<PathBuf>>) {
        if !self.adds.get() {
            return self.named(files);
        }
        let main = self.clone();
        glib::spawn_future_local(async move {
            let mut why = "SAM still adds another app. Add this one again after that:".to_owned();
            for file in files.iter().flatten() {
                why += &format!("\n{}", ask::named(file));
            }
            ask::tell(&main.window, "SAM Did Not Take the File", &why).await;
        });
    }

    // Adds the AppImage `file`, or gives it to the app `of` as its newer version.
    // That is a no to the page of a new app that is open. Any other add has to end
    // first.
    pub fn add(self: &Rc<Self>, file: Option<PathBuf>, of: &str) {
        if self.adds.get() && self.new.borrow().is_none() {
            return self.toast("SAM still adds another app. Open this one after that.");
        }
        let Some(file) = file else {
            // It lies in no folder of this computer.
            return self.toast("SAM cannot use this file");
        };
        self.leave();
        self.adds.set(true);
        let (main, of) = (self.clone(), of.to_owned());
        glib::spawn_future_local(async move {
            main.add_one(&file, &of, false).await;
            main.refresh();
        });
    }

    // The same for `file`; `itself` is the person's yes to let it unpack itself.
    async fn add_one(self: &Rc<Self>, file: &Path, of: &str, itself: bool) {
        let stop = gio::Cancellable::new();
        let (waits, cancel) = ask::waits("SAM looks at the app…", Some(&stop));
        let cancel = Cell::new(cancel);
        // The page of a new app says that itself.
        let new = of.is_empty().then(|| new::open(self, file, &stop));
        if new.is_none() {
            self.toasts.add_toast(waits.clone());
        }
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
        // What the person has before them, and what that was at their yes.
        let front = || (self.front(), self.split.shows_content());
        let before = RefCell::new(front());
        let heard = |note: Option<&str>| {
            if note.is_none() {
                agreed();
                before.replace(front());
                // To go elsewhere is no answer any more, and stops nothing.
                if let Some(new) = self.new.take() {
                    new.waits("SAM adds the app…");
                }
            }
        };
        let mut notes = vec![];
        let done = until::<Added>(window, &args, &stop, &mut notes, new.as_ref(), &heard).await;
        agreed();
        waits.dismiss();
        let left = new.as_ref().is_some_and(|new| new.left.get());
        let stays = match &new {
            Some(new) => new.stays(),
            // Beneath the Permission Manager nobody would see that a page went.
            None => self.several.borrow().is_none() && before.take() == front(),
        };
        // It added nothing, and its page goes, before the window says why.
        if done.is_err() && new.is_some() && stays {
            self.new.take();
            self.closes(file);
        }
        match done {
            // Its page opens, anew where it was open, with what SAM said; but not
            // over what a person looks at who went elsewhere.
            Ok(Added { app, name }) => {
                let had = |list: &List| list.apps.iter().any(|a| a.app == app);
                let did = match self.shown.borrow().as_ref().is_some_and(had) {
                    true => "updated",
                    false => "added",
                };
                // Its name is the app's own word, and so stands in quotes.
                let name = if name.is_empty() {
                    app.clone()
                } else {
                    format!("{name:?}")
                };
                self.toast(&format!("SAM {did} {name}"));
                self.notes.borrow_mut().insert(app.clone(), notes);
                if stays {
                    self.open.take();
                    app::open(self, &app);
                    ask::calm(&self.pages);
                }
            }
            // Who said no, or stopped it, knows.
            Err(e) if e.answer == "needs-yes" || stop.is_cancelled() => {}
            Err(e) if e.answer == "needs-self-unpack" => {
                notes.push(e.why);
                let question = Question {
                    title: "Let the App Unpack Itself?".into(),
                    button: "Unpack".into(),
                    deletes: false,
                    keep: String::new(),
                    // It names the file, and what the app's own code may do.
                    says: notes.join("\n\n"),
                    may: vec![],
                    page: None,
                };
                if ask::agreed(window, &question, "").await == "yes" {
                    return Box::pin(self.add_one(file, of, true)).await;
                }
            }
            Err(e) => {
                notes.push(e.why);
                ask::tell(window, "SAM Did Not Take the File", &notes.join("\n\n")).await;
            }
        }
        // Once they left its page, SAM may add another one already.
        if !left {
            self.adds.set(false);
        }
    }
}
