// The page of one app. Its head stays while the rest scrolls, with the ways to
// start and to remove the app. Below it stand the way to close it, what must
// happen before it starts, and what SAM said of its start; SAM's advice; how much
// the app can reach, and all it may do, as one list (panel.rs); the ways to its
// log and to update it; and how much it saved, with the way to that, and takes itself. The
// page knows no permission by its name: sam-jail names them all, with their areas, their
// words, their ratings, what they can be set to and what it advises. It decides nothing either:
// sam-jail changes the app or refuses to, and asks the person where it needs
// their yes. While the app runs, sam-jail would refuse all of that, so what changes
// something is grey then. Of an app that the person removed, whose files SAM keeps, the
// page has only the ways to add it again, to delete these and to open their folder.
//
// While the app runs, a protection that it lacks stands at the top of the page,
// whoever started it, by what sam-jail says of the starts that run. Where this
// window started it, whatever else SAM says of that start stands there too,
// until that very start has ended, and all of it at once.

use crate::call::{in_terminal, opens, said, sam, until, Ended, Failed, Info, Size};
use crate::head::{self, Head};
use crate::panel::{self, Marks};
use crate::starts::{self, Fields};
use crate::undo::title;
use crate::window::{below, focus, grey, tree, Main, Run};
use crate::{ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::mem::take;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub struct AppPage {
    main: Rc<Main>,
    pub id: String,
    pub sheet: Rc<Sheet>,
    head: Head,
    bin: gtk::Button,
    launch: gtk::Button,
    // Says that the app runs. It comes and goes beside the content, which so
    // stays as it is, with the person's place in it.
    banner: gtk::Widget,
    // What the page shows, to leave it alone where nothing changed.
    shown: RefCell<Option<Shown>>,
    fields: Fields,
    // What the app saved, once that is counted, and what ends the count.
    disk: adw::Bin,
    count: gio::Cancellable,
}

impl Drop for AppPage {
    fn drop(&mut self) {
        self.count.cancel();
    }
}

// What each page with settings does around a change of them.
pub struct Sheet {
    main: Rc<Main>,
    pub page: adw::NavigationPage,
    // Grey as long as it waits for a look at what holds.
    pub content: adw::Bin,
    // Whether it is to be built again though nothing changed, for the keyboard's
    // focus.
    pub again: Cell<bool>,
    // What was changed last: its row has the keyboard's focus once the page is built anew.
    pub last: RefCell<Last>,
    // The settings whose explanation the person opened.
    pub opens: Marks,
    // What has the keyboard's focus first, though SAM's advice stands above it.
    top: glib::WeakRef<gtk::Widget>,
}

// A permission by its key, and which part of its line it was, if any (panel.rs): in the
// table of several apps that can be the ID of an app (table.rs).
pub type Last = (String, String);

// What sam-jail says of the app; what SAM said of its start, the last first,
// while it runs; and at its add, but for what the page says itself.
#[derive(PartialEq)]
struct Shown {
    info: Info,
    warns: Vec<String>,
    notes: Vec<String>,
}

// Puts `line` first, once.
fn first(lines: &mut Vec<String>, line: &str) {
    if !lines.iter().any(|one| one == line) {
        lines.insert(0, line.to_owned());
    }
}

// The button that leads on from SAM's word `to` for what must happen first, if
// one does.
fn way(to: &str) -> Option<&'static str> {
    match to {
        "review" => Some("_Review…"),
        "add-again" => Some("_Add Again…"),
        "no-box" => Some("_Check This Computer"),
        _ => None,
    }
}

// Opens the page of the app `id` in place of all that is open, and marks its
// row. Where that page is open already, only what lies above it goes, and the
// keyboard comes to it, but not to the buttons that start, remove or close the
// app: a second Enter would press them.
pub fn open(main: &Rc<Main>, id: &str) {
    main.leave();
    if let Some(now) = main.open.borrow().iter().find(|now| now.id == id) {
        let sheet = &now.sheet;
        main.pages.pop_to_page(&sheet.page);
        sheet.content.child_focus(gtk::DirectionType::TabForward);
        if let Some(top) = sheet.top.upgrade() {
            focus(&top);
        }
        return;
    }
    let content = adw::Bin::builder().sensitive(false).build();
    let banner = ask::banner("");
    banner.set_button_label(Some("_Close the App"));
    let (page, head) = head::page(main, id, &below(&banner, &content), false);
    // What it does goes by the app (show()), and the head is out of sight until then.
    let bin = head::bin("", "");
    let launch = head::main("Lau_nch", "media-playback-start-symbolic", "Start the app");
    head.does.append(&bin);
    head.does.append(&launch);
    head.does.set_sensitive(false);
    content.connect_sensitive_notify(clone!(
        #[weak(rename_to = does)]
        head.does,
        move |content| {
            does.set_sensitive(content.get_sensitive());
            grey(does.upcast_ref());
        }
    ));
    main.pages.replace(std::slice::from_ref(&page));
    let app = Rc::new(AppPage {
        main: main.clone(),
        id: id.to_owned(),
        sheet: Sheet::new(main, &page, &content),
        head,
        bin: bin.clone(),
        launch: launch.clone(),
        banner: banner.clone().upcast(),
        shown: RefCell::default(),
        fields: Fields::default(),
        disk: adw::Bin::new(),
        count: gio::Cancellable::new(),
    });
    app.counts();
    banner.connect_button_clicked(clone!(
        #[weak]
        app,
        move |_| app.stop()
    ));
    app.waits(&bin);
    bin.connect_clicked(clone!(
        #[weak]
        app,
        move |_| app.change("remove")
    ));
    launch.connect_clicked(clone!(
        #[weak]
        app,
        move |launch| {
            // The second click of a double click is no second start. It may still come
            // here: the toolkit looks anew at what the mouse is on only a little later.
            if launch.can_target() {
                ask::calm(launch);
                app.start();
            }
        }
    ));
    main.open.replace(Some(app));
    main.split.set_show_content(true);
    main.mark();
    main.refresh();
}

// The same, with the line of the setting `key` open and the keyboard on it, also where the
// person folded its `area` before.
pub fn open_at(main: &Rc<Main>, id: &str, area: &str, key: &str) {
    panel::mark(&main.folds, area, false);
    open(main, id);
    if let Some(now) = &*main.open.borrow() {
        now.sheet.last.replace((key.into(), String::new()));
        now.sheet.again.set(true);
        panel::mark(&now.sheet.opens, key, true);
    }
    main.refresh();
}

impl Sheet {
    pub fn new(main: &Rc<Main>, page: &adw::NavigationPage, content: &adw::Bin) -> Rc<Sheet> {
        content.connect_sensitive_notify(|content| grey(content.upcast_ref()));
        Rc::new(Sheet {
            main: main.clone(),
            page: page.clone(),
            content: content.clone(),
            again: Cell::default(),
            last: RefCell::default(),
            opens: Marks::default(),
            top: glib::WeakRef::default(),
        })
    }

    // Turns the page grey, until it is shown anew.
    pub fn greys(&self) {
        self.main.greys(&self.content);
    }

    // Shows `shown` as the page's settings, and gives what was changed `last` there, if
    // anything (find()). That gets the focus, also where the keyboard has not come to it yet
    // from the left, or else the row at the `top`. But where the person is on the left side,
    // the focus stays there, unless this page is grey: it is new then, or changed, and a
    // question that closed above a grey page leaves the focus on the left. Undo, Redo and
    // what turns to this page keep it in any case.
    pub fn shows(
        &self,
        shown: &impl IsA<gtk::Widget>,
        last: &Last,
        top: Option<gtk::Widget>,
    ) -> Option<gtk::Widget> {
        let changed = find(shown, last);
        let opens = changed.is_none();
        let aside = opens && self.content.get_sensitive() && self.main.aside();
        let aside = aside || self.main.keeps();
        self.content.set_child(Some(shown));
        self.top.set(top.as_ref());
        // Beneath the log, or the page for several apps, it would take the keyboard from
        // there: it is built again as the person comes back. Until then it is grey,
        // and the head's buttons with it, or the keyboard would come to one of them
        // on the way.
        let on_top = self.main.front().as_ref() == Some(&self.page);
        self.again.set(!on_top);
        self.content.set_sensitive(on_top);
        // Also of the new rows where the page was not grey before.
        grey(self.content.upcast_ref());
        let row = changed.clone().or(top);
        if let Some(row) = row.filter(|_| on_top && !aside) {
            // At once, and to its place once that has a layout: a list that is
            // built anew in between would put the keyboard back to its own row.
            // Not after a change, whose row a screen reader would tell second.
            if opens {
                self.content.child_focus(gtk::DirectionType::TabForward);
            }
            focus(&row);
        }
        changed
    }

    // Takes the setting whose row is to get the keyboard's focus after a change, or else
    // gives the one that has it now, so that a read which nobody asked for leaves the
    // keyboard there.
    pub fn place(&self) -> Last {
        let last = self.last.take();
        if !last.0.is_empty() {
            return last;
        }
        self.of(self.main.keyboard())
    }

    // The setting that the part `at` belongs to. It is empty where there is none.
    fn of(&self, mut at: Option<gtk::Widget>) -> Last {
        while let Some(one) = at.filter(|at| at.is_ancestor(&self.content)) {
            if let Some((part, key)) = one.widget_name().split_once('\n') {
                return (key.into(), part.into());
            }
            at = one.parent();
        }
        Last::default()
    }
}

// The name of the `part` that changes the setting `key`, or of its line where that is empty,
// by which find() has it once the page is built anew. Whatever may get the keyboard back has
// such a name of two lines, and nothing else has one.
pub fn named(part: &str, key: &str) -> String {
    format!("{part}\n{key}")
}

// What was changed last in `shown`, if anything, and can have the keyboard: that very part,
// or else its line. A folder that is gone, or never came, leaves its place to the line that
// adds one, and a line that is out of sight by now to the one above it.
pub fn find(shown: &impl IsA<gtk::Widget>, (key, part): &Last) -> Option<gtk::Widget> {
    if key.is_empty() {
        return None;
    }
    let parts = tree(shown.upcast_ref());
    let find = |part: &str, key: &str| {
        let name = named(part, key);
        let is = |one: &&gtk::Widget| one.widget_name() == name && one.is_sensitive();
        parts.iter().find(is).cloned()
    };
    let adds = || find("", "folder:").filter(|_| key.starts_with("folder:"));
    let mut found = find(part, key).or_else(|| find("", key)).or_else(adds);
    let line = |part: &gtk::Widget| part.ancestor(gtk::ListBoxRow::static_type());
    while let Some(row) = found.as_ref().and_then(line).filter(|r| !r.get_visible()) {
        found = row.prev_sibling();
    }
    found
}

impl AppPage {
    // Reads the app anew and shows it, where something changed. One that
    // cannot be read loses its page. `stop` ends the read.
    pub async fn read(self: &Rc<Self>, stop: &gio::Cancellable) {
        let args = ["info", &self.id];
        let window = self.main.window.clone();
        let info = sam::<Info>(&window, &args, stop).await;
        match info {
            // A change makes this answer an old one, and is read after it.
            _ if self.main.changes.get() > 0 || self.main.asked.get() => {}
            // The person went back meanwhile.
            _ if !self.stays() => {}
            Ok(mut info) => {
                // It has its place, and is no change of the rest.
                let running = take(&mut info.app.running);
                // The focus does not go with the button that closed the app.
                let again = &self.sheet.again;
                if !running && self.banner.focus_child().is_some() {
                    again.set(true);
                }
                if !running && self.banner.property("revealed") {
                    self.counts();
                }
                // Hidden, it would still tell a screen reader its title.
                let title = if running { "The app runs" } else { "" };
                let had = self.main.keyboard();
                // It leaves the field of a start option before that is grey (Main::greys()).
                let types = had.as_ref().is_some_and(|had| had.is::<gtk::Text>());
                if running && types && self.sheet.of(had.clone()).0 == starts::KEY {
                    gtk::prelude::GtkWindowExt::set_focus(&self.main.window, gtk::Widget::NONE);
                }
                self.banner.set_property("title", title);
                self.banner.set_property("revealed", running);
                // It was on a part that is grey now, and would be nowhere: it goes to the
                // line of that part.
                if self.main.keyboard().is_none() {
                    again.set(true);
                    if had.is_some() {
                        self.sheet.last.replace(self.sheet.of(had));
                    }
                }
                let mut warns = vec![];
                let runs = self.main.runs.borrow();
                let said = runs.iter().filter(|run| run.0 == self.id);
                let all = said.map(|run| &run.2).chain(&info.app.lost);
                all.for_each(|says| first(&mut warns, says));
                let mut all = self.main.notes.borrow_mut();
                let notes = all.entry(self.id.clone()).or_default();
                // The page says the others itself, for as long as they hold. Of
                // a damaged app nobody knows what still does.
                let known = !info.settings.rows.is_empty();
                notes.retain(|note| known && !info.others.contains(note));
                let notes = notes.clone();
                drop(all);
                let now = Shown { info, warns, notes };
                if again.get() || self.shown.borrow().as_ref() != Some(&now) {
                    self.show(now);
                }
                // Also where the app ended and nothing was built anew, or where the
                // page is grey still.
                grey(self.sheet.content.upcast_ref());
                grey(self.head.does.upcast_ref());
            }
            Err(e) => {
                let (main, id) = (self.main.clone(), self.id.clone());
                main.split.set_show_content(false);
                // Not waited for: that would hold up the next read.
                glib::spawn_future_local(async move {
                    ask::tell(&window, "SAM Cannot Show the App", &e.why).await;
                    // Until now the message had the focus.
                    main.last.replace(id);
                    main.refresh();
                });
            }
        }
    }

    // Has SAM count what the app saved, and what it takes itself, and shows that once it is
    // known, with the way to what it saved, if there is any. The count does not hold the page,
    // which so ends it as it goes.
    fn counts(&self) {
        let (window, id) = (self.main.window.clone(), self.id.clone());
        let (disk, stop) = (self.disk.clone(), self.count.clone());
        glib::spawn_future_local(async move {
            if let Ok(mut size) = sam::<Size>(&window, &["size", &id], &stop).await {
                let there = !size.path.is_empty();
                if there {
                    size.says += ". Files that you saved to a folder the app may not use are \
                                  here, too. Open only what you know: the app can put anything \
                                  here, and your other programs open it without a sandbox.";
                }
                let group = ask::leads("Files This App Saved", &size.says);
                if there {
                    let open = opens(&size.path);
                    ask::call(&open, "Open the files this app saved");
                    // It looks like the buttons above it, and not like a link.
                    open.set_css_classes(&["text-button"]);
                    // Beside the text it would be as high as that, and with large text higher
                    // than the window. A click then scrolls the page, and opens nothing.
                    open.set_halign(gtk::Align::Start);
                    group.add(&open);
                }
                disk.set_child(Some(&group));
            }
        });
    }

    // Whether this page is open still, and not another app's.
    fn stays(&self) -> bool {
        matches!(&*self.main.open.borrow(), Some(open) if Rc::ptr_eq(&open.sheet, &self.sheet))
    }

    // Starts the app, which goes on when the window closes, shows at once what
    // SAM says of the start, and says why where it fails.
    fn start(self: &Rc<Self>) {
        let app = self.clone();
        let terminal = matches!(&*self.shown.borrow(), Some(now) if now.info.terminal);
        glib::spawn_future_local(async move {
            let (main, id, window) = (&app.main, &app.id, &app.main.window);
            main.soon();
            if terminal {
                if let Err(e) = in_terminal(id) {
                    app.tells("No Terminal Opened", &e.why, None).await;
                    main.refresh();
                }
                return;
            }
            let started = main.says(&format!("SAM starts {id}"), false);
            let own = Rc::new(());
            let heard = |note: Option<&str>| {
                if let Some(note) = note {
                    app.hears(&own, note);
                }
            };
            let (args, never) = (["run".as_ref(), id.as_ref()], gio::Cancellable::new());
            let mut notes = vec![];
            let ended = until::<Ended>(window, &args, None, &never, &mut notes, None, &heard).await;
            started();
            let others = |run: &Run| !Rc::ptr_eq(&run.1, &own);
            main.runs.borrow_mut().retain(others);
            let (title, why, to) = match &ended {
                Ok(end) if end.success => ("", String::new(), ""),
                // The person may have used it, and closed it: some apps end
                // with an error then.
                Ok(end) if !end.soon && end.reason.is_none() => {
                    main.toast(&format!("{id} {}", end.summary));
                    ("", String::new(), "")
                }
                Ok(end) => ("Stopped", app.failure(end), ""),
                Err(e) if e.undone => ("Did Not Start", e.why.clone(), &e.answer[..]),
                // It may have run for long, or run on.
                Err(e) => ("Is in an Unknown State", e.why.clone(), ""),
            };
            if !title.is_empty() {
                let way = way(to).unwrap_or("Show the _Log");
                if app.tells(&format!("{id} {title}"), &why, Some(way)).await {
                    app.leads(to);
                }
            }
            main.refresh();
        });
    }

    // Tells the person what went wrong, and whether they chose the `way` on. The
    // page may be built anew beneath the message, without what had the focus. So
    // it is grey after that, unless the person was on the left: a grey one gets
    // the focus as it is shown (show()), and the caller has it read anew.
    async fn tells(&self, title: &str, why: &str, way: Option<&str>) -> bool {
        let aside = self.main.aside();
        let on = ask::offer(&self.main.window, title, why, way).await;
        self.sheet.again.set(true);
        if !aside {
            self.sheet.greys();
        }
        on
    }

    // Goes the way that leads on from SAM's word `to`, or to the app's log.
    fn leads(self: &Rc<Self>, to: &str) {
        match to {
            "review" => self.change("review"),
            "add-again" => {
                let shown = self.shown.borrow();
                let path = shown.as_ref().map(|now| PathBuf::from(&now.info.path));
                self.main.add(path, &self.id);
            }
            "no-box" => self.main.check(),
            _ => pages::log(&self.main, &self.id),
        }
    }

    // Shows at once, on the page of the app that is open, what SAM says of its
    // start with the mark `own`, if that is new there: the next read, which
    // brings the labels in line, may take long. Why the app failed is not among
    // it: SAM says that in its reply.
    fn hears(&self, own: &Rc<()>, note: &str) {
        let run = (self.id.clone(), own.clone(), note.to_owned());
        self.main.runs.borrow_mut().push(run);
        let open = self.main.open.borrow().clone();
        if let Some(open) = open.filter(|open| open.id == self.id) {
            let new = |now: &mut Shown| !now.warns.iter().any(|one| one == note);
            let shown = open.shown.borrow_mut().take_if(new);
            if let Some(mut now) = shown {
                first(&mut now.warns, note);
                open.show(now);
            }
        }
        self.main.refresh();
    }

    // Why the app failed: the reason SAM found, or else how it ended and all
    // that is off for it, without a guess what of that the app misses; a terminal
    // and a notification begin with the same words (started() in sam-jail.rs). A setting
    // without a rating gives the app nothing, and neither does a folder that a place
    // rule refuses.
    fn failure(&self, end: &Ended) -> String {
        if let Some(reason) = &end.reason {
            return reason.clone();
        }
        let (mut off, mut area) = (String::new(), "");
        let shown = self.shown.borrow();
        let rows = shown.iter().flat_map(|shown| &shown.info.settings.rows);
        for row in rows.filter(|row| row.off() && !["", "refused"].contains(&&row.rating[..])) {
            match row.area == area {
                true => off.push_str(", "),
                false => off.push_str(&format!("\n{}: ", row.area)),
            }
            off.push_str(&row.title);
            area = &row.area;
        }
        format!(
            "The app {}. SAM found no reason in what it printed.\n\nThese are off for it, and \
             some apps need them:{off}",
            end.summary
        )
    }

    // Asks the app to close, which may take its time for that.
    fn stop(self: &Rc<Self>) {
        let app = self.clone();
        glib::spawn_future_local(async move {
            let (args, window) = (["stop", &app.id], &app.main.window);
            let done = sam::<IgnoredAny>(window, &args, &gio::Cancellable::new()).await;
            if let Err(e) = done {
                let title = format!("SAM Did Not Close {}", app.id);
                app.tells(&title, &e.why, None).await;
                app.main.refresh();
            }
            app.main.soon();
        });
    }

    // The button `label`, whose whole name is `name`, and what it `does`.
    fn button(
        self: &Rc<Self>,
        label: &str,
        name: &str,
        does: impl Fn(&Rc<Self>) + 'static,
    ) -> gtk::Button {
        let button = ask::button(label, name);
        button.set_valign(gtk::Align::Center);
        // Else a long label with large text makes a small window wider.
        button.set_can_shrink(true);
        button.connect_clicked(clone!(
            #[weak(rename_to = app)]
            self,
            move |_| does(&app)
        ));
        button
    }

    // Changes one permission, of whose line the `part` then gets the keyboard's focus.
    fn set(self: &Rc<Self>, part: &str, key: &str, value: &str) {
        self.sheet.last.replace((key.into(), part.into()));
        let shown = self.shown.borrow();
        let rows = shown
            .as_ref()
            .map_or(&[][..], |now| &now.info.settings.rows);
        let about = title(rows, key, value);
        drop(shown);
        let id = self.id.clone();
        let (words, secret) = match key {
            starts::KEY => (vec![id], Some(value.into())),
            _ => (vec![id, format!("{key}={value}")], None),
        };
        let sheet = Some(&self.sheet);
        let done = self.main.sets(sheet, words, secret, about, None, None);
        self.ends("Change", done);
    }

    // Has sam-jail review or remove the app, as `how` says. An app that SAM removed loses
    // its page.
    fn change(self: &Rc<Self>, how: &str) {
        let args = vec![how.to_owned(), self.id.clone()];
        let done = self.main.makes::<Value>(Some(&self.sheet), args, None);
        let (app, goes) = (self.clone(), how == "remove");
        let was = matches!(&*self.shown.borrow(), Some(now) if now.info.app.removed);
        self.ends(if goes { "Removal" } else { "Review" }, async move {
            let done = done.await?;
            let id = &app.id;
            // What it said at the add may hold no more.
            app.main.notes.borrow_mut().remove(id);
            if goes {
                app.main.toast(&match (done["left"] == true, was) {
                    (true, _) => format!("SAM removed {id} and kept what it saved"),
                    (_, true) => format!("SAM deleted what {id} saved"),
                    _ => format!("SAM removed {id}"),
                });
                if app.stays() {
                    app.main.split.set_show_content(false);
                }
            }
            Ok(())
        });
    }

    // Main::ends() for the change `done` of this app, which is a `what`. Another app's page
    // may be open by then, so a message names this one.
    fn ends(self: &Rc<Self>, what: &str, done: impl Future<Output = Result<(), Failed>> + 'static) {
        let fails = format!("SAM Did Not Finish the {what} of {}", self.id);
        let (sheet, app) = (Some(self.sheet.clone()), Some(self.clone()));
        self.main.ends(sheet, fails, app, done);
    }

    // Keeps `row` grey while the app runs.
    fn waits(&self, row: &impl IsA<gtk::Widget>) {
        let runs = self.banner.bind_property("revealed", row, "sensitive");
        runs.invert_boolean().sync_create().build();
    }

    // Shows `now`. If no change gets the focus, the first row does: a warning of
    // SAM's, or how risky the settings are, which can have the keyboard also while
    // the app runs. No button of the head ever gets it.
    fn show(self: &Rc<Self>, now: Shown) {
        let (info, app) = (&now.info, &now.info.app);
        self.head.show(app);
        // Of one that was removed there is only what it saved: nothing to start or to set,
        // and no log.
        let (name, says) = if app.removed {
            ("Delete…", "Delete what the app saved. SAM asks first.")
        } else {
            let says = "Remove the app. SAM asks first, and offers to keep what the app saved, if \
                        it can. The AppImage file stays.";
            ("Remove…", says)
        };
        ask::call(&self.bin, name);
        self.bin.set_tooltip_text(Some(says));
        ask::call(&self.launch, &format!("Launch {}", app.name));
        self.launch.set_visible(!app.removed);
        self.launch.set_sensitive(app.state == "ready");
        let page = panel::Page::new();
        // In a row a long sentence is whole, which a bar would cut off.
        let warn = |says: &str, about| ask::signed("dialog-warning-symbolic", &[], says, about);
        let runs = |says: &String| warn(says, "While the app runs");
        let mut seen: Vec<_> = now.warns.iter().map(runs).collect();
        seen.extend(info.others.iter().map(|says| warn(says, "")));
        let ways = adw::WrapBox::builder().child_spacing(8).line_spacing(8);
        let ways = ways.build();
        let mut top: Option<gtk::Widget> = None;
        if !app.says.is_empty() {
            let row = match app.removed && app.state == "add-again" {
                true => ask::hint(&app.says, ""), // The person chose that, so it is no warning.
                false => warn(&app.says, ""),
            };
            if let Some(way) = way(&app.state) {
                let to = app.state.clone();
                let way = self.button(way, "", move |app| app.leads(&to));
                self.waits(&way);
                // It stands below the sentence, as a narrow window would cut it off beside it.
                way.set_halign(gtk::Align::Start);
                let group = ask::group("");
                group.add(&row);
                page.add(&group);
                match app.removed {
                    true => ways.append(&way),
                    false => page.add(&way),
                }
                top = Some(row.upcast());
            } else {
                seen.insert(0, row);
            }
        }
        let group = ask::group("");
        if !seen.is_empty() {
            page.add(&group);
        }
        seen.iter().for_each(|row| group.add(row));
        top = top.or(seen.into_iter().next().map(Cast::upcast));
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = app)]
            self,
            move |part: &str, key: &str, _: &[String], value: &str| app.set(part, key, value)
        ));
        let list = panel::List {
            main: &self.main,
            settings: &info.settings,
            notes: &now.notes,
            ids: Some(std::slice::from_ref(&self.id)),
            asks: None,
            opens: &self.sheet.opens,
            set: &set,
            fields: &self.fields,
            each: &|part| self.waits(part),
        };
        // SAM knows nothing of what an app may do that is broken or from a newer SAM, and
        // cannot update it either.
        let known = !info.settings.rows.is_empty();
        if known && !app.removed {
            let (first, _) = list.shows(&page);
            top = top.or(Some(first));
        }
        if !app.removed {
            ways.append(&self.button("Show the _Log", "", |app| pages::log(&app.main, &app.id)));
        }
        if known {
            let update = |app: &Rc<Self>| app.main.choose(&app.id);
            let update = self.button("_Update from a File…", "", update);
            self.waits(&update);
            ways.append(&update);
        }
        page.add(&ways);
        // The last, as it comes later: nothing moves away from under the mouse.
        self.disk.unparent();
        page.add(&self.disk);
        // Once only: a later page is built anew without a change of this line.
        let last = self.sheet.last.take();
        self.sheet.shows(&page.bin, &last, top);
        self.shown.replace(Some(now));
    }
}

// What a person does to set a permission: the part of its line that they used (Last), its
// key, the IDs of the apps that it is about, none for all of the page, and the value.
pub type Set = Rc<dyn Fn(&str, &str, &[String], &str)>;

impl Main {
    // Has sam-jail make the change `args`, of which `secret` holds what nobody else may read
    // (until()), and gives what comes of it. The page `sheet` is
    // grey from now on, as SAM changes one thing at a time, and until whoever asked has it
    // read and shown anew. The message about the change before it goes, as its button
    // would take back this one.
    pub fn makes<T: DeserializeOwned>(
        self: &Rc<Self>,
        sheet: Option<&Rc<Sheet>>,
        args: Vec<String>,
        secret: Option<String>,
    ) -> impl Future<Output = Result<T, Failed>> {
        self.hush(false);
        self.changes.set(self.changes.get() + 1);
        sheet.inspect(|sheet| sheet.greys());
        let main = self.clone();
        let ends = self.works("SAM still works on this change…", None, 2);
        async move {
            let never = gio::Cancellable::new();
            let args: Vec<_> = args.iter().map(AsRef::as_ref).collect();
            let (window, mut notes) = (&main.window, vec![]);
            let done = until(window, &args, secret, &never, &mut notes, None, &|_| {}).await;
            // Before the person reads what SAM says of a change that is done.
            ends();
            said(window, &args, &notes).await;
            main.changes.set(main.changes.get() - 1);
            done
        }
    }

    // Waits until the change `done` has ended, for which the page `sheet` waits, and has all
    // read and shown anew, as SAM may have done a part of it. Where it failed, SAM says why
    // under the title `fails`, and on the page of an `app` what leads on from there; but who
    // said no knows.
    pub fn ends(
        self: &Rc<Self>,
        sheet: Option<Rc<Sheet>>,
        fails: String,
        app: Option<Rc<AppPage>>,
        done: impl Future<Output = Result<(), Failed>> + 'static,
    ) {
        let main = self.clone();
        glib::spawn_future_local(async move {
            let fault = done.await.err().filter(|e| e.answer != "needs-yes");
            let last = sheet.as_ref().map(|sheet| sheet.last.borrow().clone());
            let mut on = false;
            if let Some(e) = &fault {
                let way = app.as_ref().and_then(|_| way(&e.answer));
                on = ask::offer(&main.window, &fails, &e.why, way).await;
            }
            if let (Some(sheet), Some(last)) = (sheet, last) {
                // It may have been built anew beneath the message: a grey one gets the
                // focus again (Sheet::shows()), and what was changed last there.
                sheet.last.replace(last);
                sheet.greys();
                sheet.again.set(true);
            }
            if let (Some(app), Some(e), true) = (app, fault, on) {
                app.leads(&e.answer);
            }
            main.refresh();
        });
    }
}

// Lets the person choose a folder, whose path `does` gets: one that the app may
// read, or where SAM looks for AppImages (locations.rs).
pub fn folder(main: &Rc<Main>, does: impl FnOnce(&Rc<Main>, &str) + 'static) {
    let main = main.clone();
    glib::spawn_future_local(async move {
        let dialog = gtk::FileDialog::builder().title("Add a Folder").build();
        let chosen = dialog.select_folder_future(Some(&main.window)).await;
        // No folder chosen is an error here, and needs no word.
        let Ok(chosen) = chosen else { return };
        match chosen.path().as_deref().and_then(Path::to_str) {
            Some(path) => does(&main, path),
            None => main.toast("SAM cannot use this folder"),
        }
    });
}
