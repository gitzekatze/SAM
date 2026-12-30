// The page of one app. Its head stays while the rest scrolls, with the ways to
// start and to remove the app. Below it stand the way to close it, what must
// happen before it starts, and what SAM said of its start; SAM's advice; how much
// the app can reach, and all it may do, as one list (panel.rs); and the ways to its
// log and to update it. The page knows no permission by its name: sam-jail names
// them all, with their areas, their words, their ratings, what they can be set to
// and what it advises. It decides nothing either:
// sam-jail changes the app or refuses to, and asks the person where it needs
// their yes. While the app runs, sam-jail would refuse all of that, so what changes
// something is grey then.
//
// While the app runs, a protection that it lacks stands at the top of the page,
// whoever started it, by what sam-jail says of the starts that run. Where this
// window started it, whatever else SAM says of that start stands there too,
// until that very start has ended, and all of it at once.

use crate::call::{in_terminal, said, sam, until, App, Ended, Failed, Info, Row, Settings};
use crate::head::{self, Head};
use crate::panel::{self, Marks};
use crate::undo::title;
use crate::window::{below, focus, grey, Main, Run};
use crate::{ask, pages};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use serde::de::{DeserializeOwned, IgnoredAny};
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
    launch: gtk::Button,
    // Says that the app runs. It comes and goes beside the content, which so
    // stays as it is, with the person's place in it.
    banner: gtk::Widget,
    // What the page shows, to leave it alone where nothing changed.
    shown: RefCell<Option<Shown>>,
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

// A permission by its key, and which of its rows or parts it was: on the page of several
// the apps of that row, and on that of one the part of its line (panel.rs), if any.
pub type Last = (String, Vec<String>);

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
    let kept = "Remove the app and all that it saved. SAM asks first; the AppImage file stays.";
    let remove = head::bin("Remove…", kept);
    let launch = head::main("Lau_nch", "media-playback-start-symbolic", "Start the app");
    head.does.append(&remove);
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
        launch: launch.clone(),
        banner: banner.clone().upcast(),
        shown: RefCell::default(),
    });
    banner.connect_button_clicked(clone!(
        #[weak]
        app,
        move |_| app.stop()
    ));
    app.waits(&remove);
    remove.connect_clicked(clone!(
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

    // Turns the page grey, until it is shown anew. The keyboard leaves it first: the
    // toolkit tells nothing to a text field that is grey already, so its cursor would
    // blink on, of which the toolkit warns.
    pub fn greys(&self) {
        if self.content.focus_child().is_some() {
            gtk::prelude::GtkWindowExt::set_focus(&self.main.window, gtk::Widget::NONE);
        }
        self.content.set_sensitive(false);
    }

    // Shows `shown` as the page's settings. The row that was `changed` gets the
    // focus, also where the keyboard has not come to it yet from the left, or else the
    // one at the `top`. But where the person is on the left side, the focus stays there,
    // unless this page is grey: it is new then, or changed, and a question that closed
    // above a grey page leaves the focus on the left. Undo, Redo and what turns to this
    // page keep it in any case.
    pub fn shows(
        &self,
        shown: &impl IsA<gtk::Widget>,
        changed: Option<gtk::Widget>,
        top: Option<gtk::Widget>,
    ) {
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
        if let Some(row) = changed.or(top).filter(|_| on_top && !aside) {
            // At once, and to its place once that has a layout: a list that is
            // built anew in between would put the keyboard back to its own row.
            // Not after a change, whose row a screen reader would tell second.
            if opens {
                self.content.child_focus(gtk::DirectionType::TabForward);
            }
            focus(&row);
        }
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

    // The setting that the part `at` belongs to. It is empty where there is none. Only the
    // row of a setting, or a part of its line, or the row of the presets to apply has a
    // name of two lines (Main::whose(), panel.rs, Main::block()).
    fn of(&self, mut at: Option<gtk::Widget>) -> Last {
        while let Some(one) = at.filter(|at| at.is_ancestor(&self.content)) {
            if let Some((of, key)) = one.widget_name().split_once('\n') {
                return (key.into(), of.split(' ').map(Into::into).collect());
            }
            at = one.parent();
        }
        Last::default()
    }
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
                // Hidden, it would still tell a screen reader its title.
                let title = if running { "The app runs" } else { "" };
                let had = self.main.keyboard();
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
            let ended = until::<Ended>(window, &args, &never, &mut vec![], None, &heard).await;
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
    // that is off for it, without a guess what of that the app misses. A setting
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
    fn set(self: &Rc<Self>, key: &str, part: &[String], value: &str) {
        self.sheet.last.replace((key.to_owned(), part.to_vec()));
        let shown = self.shown.borrow();
        let rows = shown
            .as_ref()
            .map_or(&[][..], |now| &now.info.settings.rows);
        let about = title(rows, key, value);
        drop(shown);
        let words = vec![self.id.clone(), format!("{key}={value}")];
        let done = self.main.sets(Some(&self.sheet), words, about, None);
        self.ends("Change", done);
    }

    // Has sam-jail review or remove the app, as `how` says.
    fn change(self: &Rc<Self>, how: &str) {
        let args = vec![how.to_owned(), self.id.clone()];
        let done = self.main.makes::<IgnoredAny>(Some(&self.sheet), args);
        let what = if how == "remove" { "Removal" } else { "Review" };
        self.ends(what, async { done.await.map(|_| ()) });
    }

    // Shows what holds once the change `done` has ended, which is a `what`; the page waits
    // meanwhile. After a no, or a refusal, that is the same as before. An app that SAM
    // removed loses its page.
    fn ends(
        self: &Rc<Self>,
        what: &'static str,
        done: impl Future<Output = Result<(), Failed>> + 'static,
    ) {
        let app = self.clone();
        glib::spawn_future_local(async move {
            let done = done.await;
            // What it said at the add may hold no more.
            if done.is_ok() {
                app.main.notes.borrow_mut().remove(&app.id);
            }
            match done {
                Ok(()) if what == "Removal" => {
                    app.main.toast(&format!("SAM removed {}", app.id));
                    if app.stays() {
                        app.main.split.set_show_content(false);
                    }
                }
                // Who said no knows. SAM may have done a part of it.
                Err(e) if e.answer != "needs-yes" => {
                    // Another app's page may be open by now.
                    let title = format!("SAM Did Not Finish the {what} of {}", app.id);
                    let on = ask::offer(&app.main.window, &title, &e.why, way(&e.answer)).await;
                    // The page may have been built anew beneath the message: a
                    // grey one gets the focus again (Sheet::shows()).
                    app.sheet.greys();
                    if on {
                        app.leads(&e.answer);
                    }
                }
                _ => {}
            }
            app.sheet.again.set(true);
            app.main.refresh();
        });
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
        ask::call(&self.launch, &format!("Launch {}", app.name));
        self.launch.set_sensitive(app.state == "ready");
        let page = panel::Page::new();
        let says = match &app.state[..] {
            "broken" => format!("Damaged: {}", app.says),
            _ => app.says.clone(),
        };
        // In a row a long sentence is whole, which a bar would cut off.
        let warn = |says: &str, about| ask::signed("dialog-warning-symbolic", &[], says, about);
        let runs = |says: &String| warn(says, "While the app runs");
        let mut seen: Vec<_> = now.warns.iter().map(runs).collect();
        seen.extend(info.others.iter().map(|says| warn(says, "")));
        if !says.is_empty() {
            let row = warn(&says, "");
            if let Some(way) = way(&app.state) {
                let to = app.state.clone();
                let way = self.button(way, "", move |app| app.leads(&to));
                self.waits(&way);
                row.add_suffix(&way);
            }
            seen.insert(0, row);
        }
        let group = ask::group("");
        if !seen.is_empty() {
            page.add(&group);
        }
        seen.iter().for_each(|row| group.add(row));
        let mut top: Option<gtk::Widget> = seen.into_iter().next().map(Cast::upcast);
        let mut changed = None;
        let set: Set = Rc::new(clone!(
            #[weak(rename_to = app)]
            self,
            move |key: &str, part: &[String], value: &str| app.set(key, part, value)
        ));
        let list = panel::List {
            main: &self.main,
            settings: &info.settings,
            notes: &now.notes,
            ids: Some(std::slice::from_ref(&self.id)),
            asks: None,
            opens: &self.sheet.opens,
            // Once only: a later page is built anew without a change of this line.
            last: &self.sheet.last.take(),
            set: &set,
            each: &|part| self.waits(part),
        };
        // SAM knows nothing of what a broken app may do.
        if !info.settings.rows.is_empty() {
            let shown = list.shows(&page);
            (top, changed) = (top.or(Some(shown.top)), shown.changed);
        }
        let ways = adw::WrapBox::builder().child_spacing(8).line_spacing(8);
        let ways = ways.build();
        ways.append(&self.button("Show the _Log", "", |app| pages::log(&app.main, &app.id)));
        if app.state != "broken" {
            let update = |app: &Rc<Self>| app.main.choose(&app.id);
            let update = self.button("_Update from a File…", "", update);
            self.waits(&update);
            ways.append(&update);
        }
        page.add(&ways);
        self.sheet.shows(&page.bin, changed, top);
        self.shown.replace(Some(now));
    }
}

// What a person does to set a permission, by its key, to a value: of the apps that its
// row names, or else by the part of its line (Last).
pub type Set = Rc<dyn Fn(&str, &[String], &str)>;

impl Main {
    // Has sam-jail make the change `args`, and gives what comes of it. The page `sheet` is
    // grey from now on, as SAM changes one thing at a time, and until whoever asked has it
    // read and shown anew. The message about the change before it goes, as its button
    // would take back this one.
    pub fn makes<T: DeserializeOwned>(
        self: &Rc<Self>,
        sheet: Option<&Rc<Sheet>>,
        args: Vec<String>,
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
            let done = until(window, &args, &never, &mut notes, None, &|_| {}).await;
            // Before the person reads what SAM says of a change that is done.
            ends();
            said(window, &args, &notes).await;
            main.changes.set(main.changes.get() - 1);
            done
        }
    }

    // Adds what the apps may do to the page `shown` of several (several.rs): the rows of
    // `settings` in SAM's groups, each of which does `set`; `each` gets those that can be
    // changed. Above them stands SAM's advice: the hint of each row. `last` is what was
    // changed last, if anything: gives its row, of several apps that of the first one,
    // as each may have another value by now, or else the first row of that setting.
    pub fn settings(
        self: &Rc<Self>,
        shown: &adw::PreferencesPage,
        settings: &Settings,
        (last, apps): &Last,
        set: &Set,
        each: &dyn Fn(&gtk::Widget),
    ) -> Option<gtk::Widget> {
        let one = settings.rows.iter().all(|row| row.apps.is_empty());
        let of = if one { " about this app" } else { "" };
        let says =
            format!("What SAM noticed{of}. An arrow leads to the setting, and changes nothing.");
        let advice = ask::leads("Advice", &says);
        if settings.rows.iter().any(|one| !one.hint.is_empty()) {
            shown.add(&advice);
        }
        let (mut title, mut group, mut changed) = ("", ask::group(""), None);
        for one in settings.grouped() {
            if one.group != title {
                title = &one.group;
                let about = settings.groups.iter().find(|about| about.title == title);
                group = ask::leads(title, about.map_or("", |about| &about.line));
                shown.add(&group);
            }
            let row = self.permission(one, set.clone());
            group.add(&row);
            self.whose(&row, one, set);
            if !one.key.is_empty() {
                each(&row);
            }
            if !one.hint.is_empty() {
                let to = row.clone();
                let hint = ask::arrow(one, move || focus(&to));
                each(&hint);
                advice.add(&hint);
            }
            // A folder that is gone, or never came, leaves its place to the
            // button that adds one.
            let folder = one.key == "folder:" && last.starts_with("folder:");
            let same = !last.is_empty() && one.key == *last;
            let first = apps.first().is_none_or(|app| one.apps.contains(app));
            if same && first || changed.is_none() && (same || folder) {
                changed = Some(row);
            }
        }
        changed
    }

    // Shows by icons whose setting the `row` of several apps is, and keeps it grey where
    // they all run. A narrow window has no room for that, nor has a row with a list and
    // a label for its rating; there, too, the row's description names them. Where they
    // are more than one, an arrow shows a row for each, to change it alone. They are
    // built only then, as fifty apps have over a thousand. The row's name is the IDs of
    // its apps and, in the next line, its key, to find it again (Sheet::place()).
    fn whose(self: &Rc<Self>, row: &gtk::Widget, one: &Row, set: &Set) {
        row.set_widget_name(&format!("{}\n{}", one.apps.join(" "), one.key));
        let apps = self
            .several()
            .map_or(vec![], |several| several.apps(&one.apps));
        if apps.is_empty() {
            return;
        }
        row.set_sensitive(apps.iter().any(|app| !app.running));
        let icons = gtk::Box::builder().spacing(2).build();
        for app in apps.iter().take(3) {
            let icon = self.small(&app.icon);
            icon.set_tooltip_text(Some(&app.app));
            icons.append(&icon);
        }
        if apps.len() > 3 {
            icons.append(&gtk::Label::new(Some(&format!("+{}", apps.len() - 3))));
        }
        // Only a switch has the value "true".
        if !one.risky() || one.value == "true" {
            let wide = self.split.bind_property("collapsed", &icons, "visible");
            wide.invert_boolean().sync_create().build();
            ask::ahead(row, &icons);
        }
        if apps.len() < 2 {
            return;
        }
        let says = format!("Change one app alone: {}, {}", one.title, one.line);
        let (main, one, set) = (self.clone(), one.clone(), set.clone());
        let alone = move |app: &App| {
            let one = Row {
                title: app.name.clone(),
                line: app.app.clone(),
                words: one.title.clone(),
                rating: String::new(),
                proposal: String::new(),
                apps: vec![app.app.clone()],
                ..one.clone()
            };
            let row = main.permission(&one, set.clone());
            main.whose(&row, &one, &set);
            row
        };
        ask::unfolds(row, &says, move || apps.iter().map(&alone).collect());
    }

    // The row of one permission: a line where it cannot be changed, a switch
    // where it is on or off, else a list. It has a label for its rating only where
    // something risky is on. The key "folder:" is the button for one folder more. A
    // folder that the person added has a button at the end of its row, which takes it
    // off the list, whether it is on or off. Where the app still reaches one that is
    // off, the row says so.
    pub fn permission(self: &Rc<Self>, one: &Row, set: Set) -> gtk::Widget {
        let full = format!("{}\n{}", one.says(), one.apps.join(", "));
        let full = full.trim().to_owned();
        let line = match &one.rating[..] {
            "refused" => &full,
            _ => &one.line,
        };
        let mut about = vec![&line[..], &one.reached, &one.proposal];
        about.retain(|says| !says.is_empty());
        let about = &about.join("\n");
        let risk = if one.risky() { &one.rating } else { "" };
        let (key, apps, choices) = (one.key.clone(), one.apps.clone(), &one.choices);
        let values: Vec<_> = choices.iter().map(|c| c.value.clone()).collect();
        if key == "folder:" {
            let button = ask::button(&one.title, "");
            button.set_valign(gtk::Align::Center);
            button.set_margin_top(12);
            let main = self.clone();
            button.connect_clicked(move |_| {
                let set = set.clone();
                folder(&main, move |_, at| {
                    set(&format!("folder:{at}"), &[], "read-only")
                });
            });
            button.upcast()
        } else if choices.is_empty() {
            ask::whole(&ask::row(&one.title, about), &full, risk)
        } else if let Some(now) = values.iter().position(|v| *v == one.value) {
            if values == ["off", "true"] {
                let row = ask::switch(&one.title, about, now == 1);
                row.connect_active_notify(move |row| {
                    set(&key, &apps, &values[usize::from(row.is_active())]);
                });
                ask::whole(&row, &full, risk)
            } else {
                let titles: Vec<_> = choices.iter().map(|c| &c.title[..]).collect();
                let row = ask::choice(&one.title, about, &titles, now);
                // By its key, as the title can be the name of one of several apps.
                if let Some(folder) = key.strip_prefix("folder:") {
                    // The row of several apps and that of one alone stand together.
                    let of = if apps.is_empty() { "" } else { " of " };
                    let says = format!(
                        "Remove the folder {folder:?} from the list{of}{}. The folder itself is \
                         not deleted from your disk.",
                        apps.join(", ")
                    );
                    // A sign, as at the AppImage locations: beside a long value and a
                    // label a narrow window has no room for a word.
                    let remove = gtk::Button::builder()
                        .icon_name("window-close-symbolic")
                        .tooltip_text(&says)
                        .css_classes(["flat", "circular"])
                        .valign(gtk::Align::Center)
                        .build();
                    ask::call(&remove, &says);
                    let (key, apps, set) = (key.clone(), apps.clone(), set.clone());
                    let main = self.clone();
                    remove.connect_clicked(move |_| {
                        // The second click of a double click would remove the next one.
                        ask::calm(&main.toasts);
                        set(&key, &apps, "remove");
                    });
                    row.add_suffix(&remove);
                }
                row.connect_selected_notify(move |row| {
                    set(&key, &apps, &values[row.selected() as usize]);
                });
                ask::whole(&row, &full, risk)
            }
        } else {
            let why = format!("The window does not know SAM's answer \"{}\".", one.value);
            ask::row(&one.title, &why).upcast()
        }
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
