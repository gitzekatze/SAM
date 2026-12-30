// The person's own presets: sets of permissions that they saved under a name. A page
// lists them, above what is open, as the check of this computer does. "+" there makes
// an empty one, a click opens one as a page with the same list of settings as the page of
// an app (panel.rs), and a bin deletes it. The block "My Presets" on the page of an app
// saves its settings as a preset, and applies one, also to a new app and to several.
//
// sam-jail keeps the presets, and says what each one holds and how risky that is. It
// also refuses a name, and asks before a preset is replaced, deleted or applied.

use crate::app::{Last, Set, Sheet};
use crate::call::{sam, Failed, Preset, Presets};
use crate::left::sign;
use crate::window::{bar, page, Main};
use crate::{ask, head, look, panel};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use glib::clone;
use serde::de::IgnoredAny;
use std::cell::{Cell, OnceCell, RefCell};
use std::mem::take;
use std::rc::Rc;

pub struct Shelf {
    // What SAM said of them last, or why it cannot tell.
    all: RefCell<Result<Vec<Preset>, String>>,
    // "None", and then the names of those that can be used, for each list to apply one
    // from.
    names: gtk::StringList,
    // The one that the person chose. Every such list follows it.
    picked: gtk::SingleSelection,
    // Whether the page has the field for a new one.
    adds: Cell<bool>,
    // The page of all, and that of one, whose name is its title.
    pub pages: OnceCell<[Rc<Sheet>; 2]>,
}

impl Shelf {
    pub fn new() -> Shelf {
        let names = gtk::StringList::new(&["None"]);
        Shelf {
            all: RefCell::new(Err("SAM still reads your presets".into())),
            picked: gtk::SingleSelection::new(Some(names.clone())),
            names,
            adds: Cell::default(),
            pages: OnceCell::new(),
        }
    }
}

// Shows them all, or with the field for a new one where it `adds` that.
pub fn open(main: &Rc<Main>, adds: bool) {
    let [all, _] = main.shelf();
    main.shelf.adds.set(adds);
    // Grey, it gets the keyboard's focus as it is shown (Sheet::shows()).
    all.greys();
    main.above(&all.page);
    list(main, all);
    main.refresh();
}

impl Main {
    pub fn shelf(self: &Rc<Self>) -> &[Rc<Sheet>; 2] {
        self.shelf.pages.get_or_init(|| {
            let sheet = |title, header| {
                let content = adw::Bin::new();
                Sheet::new(self, &page(title, &content, &header), &content)
            };
            let header = bar();
            header.pack_start(&sign("list-add-symbolic", "New preset", "win.preset"));
            [sheet("My Presets", header), sheet("Preset", bar())]
        })
    }

    // Reads them anew, and shows the page of them that the person has before them where
    // something changed. `stop` ends the read. The groups of apps, which SAM tells with
    // them, go to the page for several (groups.rs).
    pub async fn presets(self: &Rc<Self>, stop: &gio::Cancellable) {
        let now = sam::<Presets>(&self.window, &["presets"], stop).await;
        let both = self.shelf();
        // A change makes this answer an old one, and is read after it.
        if stop.is_cancelled() || self.asked.get() || self.changes.get() > 0 {
            return;
        }
        let mut now = now.map_err(|e| e.why);
        if let (Some(several), Ok(now)) = (self.several(), &mut now) {
            several.groups(take(&mut now.groups));
        }
        let mut now = now.map(|now| now.presets);
        for one in now.iter_mut().flatten() {
            // A preset is no app, which could miss something.
            (one.settings.rows.iter_mut()).for_each(|row| row.hint.clear());
        }
        if *self.shelf.all.borrow() != now {
            let names: Vec<_> = (now.iter().flatten())
                .filter(|one| one.says.is_empty())
                .map(|one| &one.name[..])
                .collect();
            // Each list stays at the preset that the person chose, or is at none once that
            // is gone. Left to itself, the toolkit would go to one beside it.
            let Shelf {
                names: all, picked, ..
            } = &self.shelf;
            let chose = all.string(picked.selected());
            picked.set_selected(0);
            all.splice(1, all.n_items() - 1, &names);
            let at = (0..all.n_items()).find(|at| all.string(*at) == chose);
            picked.set_selected(at.unwrap_or(0));
            *self.shelf.all.borrow_mut() = now;
            both.iter().for_each(|one| one.again.set(true));
        }
        let front = self.front();
        for (sheet, shows) in both.iter().zip([list, one]) {
            if sheet.again.get() && front.as_ref() == Some(&sheet.page) {
                shows(self, sheet);
            }
        }
    }

    // The block "My Presets" for the page of the apps `ids`: the field that saves the
    // settings of one app, and the list to apply a preset from, which does `set`, once
    // there is a preset. `each` gets that list, and so does who asks for the block.
    pub fn block(
        self: &Rc<Self>,
        ids: &[String],
        set: &Set,
        each: &dyn Fn(&gtk::Widget),
    ) -> [gtk::Widget; 2] {
        let group = ask::leads(
            "My Presets",
            "A preset is a set of permissions under a name.",
        );
        let row = ask::choice(
            "Apply one of your presets",
            "It replaces the settings that a preset can hold.",
            &[],
            0,
        );
        let apply = ask::button("_Apply", "Apply the preset");
        // By itself, as the toolkit tells a screen reader only of what is grey so.
        let works = apply.clone();
        row.connect_notify_local(None, move |row, _| {
            works.set_sensitive(row.get_sensitive() && row.selected() > 0);
        });
        let names = self.shelf.names.clone();
        row.set_model(Some(&names));
        (self.shelf.picked)
            .bind_property("selected", &row, "selected")
            .bidirectional()
            .sync_create()
            .build();
        // Like the row of a setting, by which a new read finds it (Sheet::place()).
        row.set_widget_name("\nlike");
        let hides: &gtk::Widget = if let [id] = ids {
            group.add(&field(self, Some(format!("like={id}"))));
            row.upcast_ref()
        } else {
            group.upcast_ref()
        };
        names
            .bind_property("n-items", hides, "visible")
            .transform_to(|_, n: u32| Some(n > 1))
            .sync_create()
            .build();
        apply.set_valign(gtk::Align::Center);
        let set = set.clone();
        apply.connect_clicked(clone!(
            #[weak]
            row,
            move |_| {
                if let Some(name) = names.string(row.selected()) {
                    set("", "like", &[], &format!("preset:{name}"));
                }
            }
        ));
        row.add_suffix(&apply);
        group.add(&row);
        let row = row.upcast();
        each(&row);
        [group.upcast(), row]
    }
}

// The field that saves a preset under the name in it: with the settings that `like`
// names, or an empty one, which opens then. The page stays as it is meanwhile, and so
// does the name where SAM does not save it.
fn field(main: &Rc<Main>, like: Option<String>) -> impl IsA<gtk::Widget> + IsA<gtk::Editable> {
    let row = ask::entry("Name for the new preset");
    // The toolkit's button shows once the person types, and Enter does the same then. It
    // goes as SAM is asked: after a no, Enter alone tries it again.
    row.connect_apply(|row| row.emit_by_name("entry-activated", &[]));
    let main = main.clone();
    row.connect_entry_activated(move |row| {
        let (main, row, like) = (main.clone(), row.clone(), like.clone());
        glib::spawn_future_local(async move {
            let (name, empty) = (row.text(), like.is_none());
            let mut args = vec!["set".into(), format!("preset:{name}")];
            args.extend(like);
            let done = sam::<IgnoredAny>(&main.window, &args, &gio::Cancellable::new()).await;
            match done {
                Ok(_) if empty => opens(&main, &name),
                Ok(_) => {
                    row.set_text("");
                    // That was no typing, so the button goes again.
                    row.set_show_apply_button(false);
                    row.set_show_apply_button(true);
                    main.toast(&format!("SAM saved your preset {name:?}"));
                    main.refresh();
                }
                Err(e) => tells(&main, &e).await,
            }
        });
    });
    row
}

// Says why SAM did not make, change or delete a preset. Who said no knows.
async fn tells(main: &Main, e: &Failed) {
    if e.answer != "needs-yes" {
        ask::tell(&main.window, "SAM Did Not Change Your Presets", &e.why).await;
    }
}

// Has sam-jail change or delete a preset by `args`, on the page `sheet`, where `last`
// then gets the keyboard's focus.
fn change(main: &Rc<Main>, sheet: &Rc<Sheet>, last: Last, args: Vec<String>) {
    sheet.last.replace(last);
    let done = main.makes::<IgnoredAny>(Some(sheet), args);
    let (main, sheet) = (main.clone(), sheet.clone());
    glib::spawn_future_local(async move {
        if let Err(e) = done.await {
            tells(&main, &e).await;
        }
        sheet.again.set(true);
        main.refresh();
    });
}

// Builds the page of all. After a preset was open, or deleted, its row gets the
// keyboard's focus, or the one in its place.
fn list(main: &Rc<Main>, sheet: &Rc<Sheet>) {
    let shown = adw::PreferencesPage::new();
    let group = ask::leads(
        "My Presets",
        "A preset is a set of permissions under a name. Make one with +, or save the settings \
         of an app on its page. Apply it there, or to several apps on their page.",
    );
    shown.add(&group);
    let (last, _) = sheet.last.take();
    let mut top = None;
    if main.shelf.adds.get() {
        let field = field(main, None);
        group.add(&field);
        // The row itself does not take the keyboard to its text.
        top = field.delegate().and_upcast();
    }
    let all = main.shelf.all.borrow();
    let none = match &*all {
        Err(why) => why,
        Ok(all) if all.is_empty() => "You have no presets yet",
        _ => "",
    };
    let mut rows: Vec<gtk::Widget> = vec![];
    if !none.is_empty() {
        rows.push(ask::row(none, "").upcast());
    }
    for one in all.iter().flatten() {
        let (name, risk) = (one.name.clone(), &one.settings.risk);
        let usable = one.says.is_empty();
        let icon = if usable {
            "document-edit-symbolic"
        } else {
            "dialog-warning-symbolic"
        };
        let row = ask::signed(icon, &[], &name, &one.says);
        let deletes = format!("Delete the preset {name:?}");
        let bin = head::bin(&deletes, &deletes);
        bin.set_valign(gtk::Align::Center);
        if !risk.is_empty() {
            row.add_suffix(&look::overall("", risk));
        }
        row.add_suffix(&bin);
        row.set_activatable(usable);
        rows.push(ask::whole(&row, &ask::rated(risk)));
        let (to, called) = (main.clone(), name.clone());
        row.connect_activated(move |_| opens(&to, &called));
        let (main, sheet) = (main.clone(), sheet.clone());
        bin.connect_clicked(move |_| {
            let preset = format!("preset:{name}");
            let last = (name.clone(), String::new());
            change(&main, &sheet, last, vec!["remove".into(), preset]);
        });
    }
    for row in &rows {
        group.add(row);
    }
    let at = all.iter().flatten().position(|one| one.name >= last);
    let at = at.unwrap_or(rows.len() - 1);
    let changed = (!last.is_empty()).then(|| rows[at].clone());
    sheet.shows(&shown, changed, top.or(rows.first().cloned()));
}

// Opens the page of the preset `name`, which the next read shows, but not over another
// page that came up while SAM made the preset.
fn opens(main: &Rc<Main>, name: &str) {
    let [all, one] = main.shelf();
    if main.front().as_ref() != Some(&all.page) {
        return main.refresh();
    }
    main.shelf.adds.set(false);
    // By then it may have another risk.
    all.last.replace((name.into(), String::new()));
    all.again.set(true);
    one.opens.borrow_mut().clear();
    one.page.set_title(name);
    one.content.set_child(gtk::Widget::NONE);
    one.greys();
    one.again.set(true);
    main.pages.push(&one.page);
    main.refresh();
}

// Builds the page of one, or leaves it where the preset is gone.
fn one(main: &Rc<Main>, sheet: &Rc<Sheet>) {
    let (all, name) = (main.shelf.all.borrow(), sheet.page.title());
    let usable = |one: &&Preset| one.name == name && one.says.is_empty();
    let Some(one) = all.iter().flatten().find(usable) else {
        drop(all);
        main.pages.pop();
        return;
    };
    let page = panel::Page::new();
    page.add(&ask::leads(
        "",
        "What you change here changes no app. An app has it once you apply the preset again.",
    ));
    let set: Set = Rc::new(clone!(
        #[strong]
        main,
        #[strong]
        sheet,
        move |part: &str, key: &str, _: &[String], value: &str| {
            let to = [format!("preset:{name}"), format!("{key}={value}")];
            let last = (key.into(), part.into());
            change(&main, &sheet, last, [&["set".into()], &to[..]].concat());
        }
    ));
    let list = panel::List {
        main,
        settings: &one.settings,
        notes: &[],
        ids: None,
        asks: None,
        opens: &sheet.opens,
        last: &sheet.place(),
        set: &set,
        each: &|_| {},
    };
    let shown = list.shows(&page);
    sheet.shows(&page.bin, shown.changed, Some(shown.top));
}
