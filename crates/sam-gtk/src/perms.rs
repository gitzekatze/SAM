// SPDX-License-Identifier: GPL-3.0-or-later
//! Flatseal-style permission editor, shared by the app page and the preset
//! editor. Every setting is always visible; settings that do not apply right
//! now are insensitive (greyed out), never hidden. Changes go to `on_edit`;
//! the owner saves them and feeds back `set_data`.

use crate::i18n::tr;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use serde_json::{json, Value};

use crate::util::{self, esc};

/// Permission catalog entry from `sam-jail permissions`.
#[derive(Clone, Default)]
pub struct Info {
    pub title: String,
    pub description: String,
    pub risk: String,
}

pub type Catalog = Rc<HashMap<String, Info>>;

pub fn parse_catalog(v: &Value) -> HashMap<String, Info> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((
                        p.get("key")?.as_str()?.to_string(),
                        Info {
                            title: util::str_of(p, "title").to_string(),
                            description: util::str_of(p, "description").to_string(),
                            risk: util::str_of(p, "risk").to_string(),
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq)]
enum Avail {
    Always,
    LocalNet,
    FullHome,
    FilteredBus,
    AnyBus,
    NotAllInput,
}

#[derive(Clone)]
struct Opt {
    value: Value,
    /// In the user's language.
    text: String,
    description: String,
}

/// An option of a drop-down, translated here.
fn opt(value: Value, text: &str, description: &str) -> Opt {
    Opt {
        value,
        text: crate::i18n::tr(text),
        description: crate::i18n::tr(description),
    }
}

/// The choices for files opened with the app: one for every value the
/// setting can hold, so a stored "No access" shows as itself (it used to
/// show as "Read-only", the first choice, since it had none of its own).
fn opened_files_options() -> Vec<Opt> {
    vec![
        // The second sentence names the exception the sandbox keeps: a file
        // inside a folder another permission shows (Documents, an extra
        // folder, the whole home) stays visible through that permission.
        opt(
            json!("none"),
            "No access",
            "SAM does not share files you open with the app. The app sees one only if another permission shows its folder.",
        ),
        opt(
            json!("ro"),
            "Read-only",
            "The app can view the files but not save changes.",
        ),
        opt(
            json!("rw"),
            "Read & write",
            "The app can view and save the files.",
        ),
    ]
}

enum Ctl {
    Switch {
        key: &'static str,
        row: adw::ActionRow,
        sw: gtk::Switch,
        badge: gtk::Label,
        avail: Avail,
    },
    Choice {
        key: &'static str,
        row: adw::ActionRow,
        drop: gtk::DropDown,
        opts: Vec<Opt>,
        badge: gtk::Label,
        avail: Avail,
    },
    List {
        key: &'static str,
        row: gtk::ListBoxRow,
        title: gtk::Label,
        subtitle: gtk::Label,
        chips: gtk::FlowBox,
        badge: gtk::Label,
        avail: Avail,
        folders: bool,
        map: bool,
    },
}

pub struct Editor {
    catalog: Catalog,
    window: adw::ApplicationWindow,
    perms: RefCell<Option<Value>>,
    recommended: RefCell<Option<Value>>,
    evaluation: RefCell<Option<Value>>,
    updating: Cell<bool>,
    on_edit: RefCell<Option<Box<dyn Fn(Value)>>>,
    ctls: RefCell<Vec<Ctl>>,
    overview: adw::PreferencesGroup,
    risk_row: adw::ActionRow,
    risk_badge: gtk::Label,
    warning_rows: RefCell<Vec<gtk::Widget>>,
    groups: RefCell<Vec<adw::PreferencesGroup>>,
    /// The folder of the app's own in /tmp that SAM offers instead of a
    /// grant of /tmp ([`tmp_offer`]); none for a preset or several apps.
    own_tmp_folder: RefCell<Option<String>>,
}

/// What the editor does when the person adds `item` to the list `key`:
/// for a folder SAM refuses as a new grant (`/tmp` or a known socket folder in it (tmux, SSH, the X server …),
/// [`sam_core::places::refused_tmp_grant`]), the message to show and the
/// text to put in the field instead: the folder of the app's own (`own`)
/// when there is one, so one click on Add grants it (owner decision 10 of
/// 2026-11-23). `None` for any other item, which is added as before.
pub(crate) fn tmp_offer(
    key: &str,
    item: &str,
    own: Option<&str>,
    home: &std::path::Path,
) -> Option<(String, Option<String>)> {
    if !matches!(key, "filesystem.custom_read" | "filesystem.custom_write")
        || !sam_core::places::refused_tmp_grant(item, home)
    {
        return None;
    }
    let text = match own {
        Some(folder) => crate::i18n::trf(
            "SAM does not give an app {path}: programs outside the sandbox listen there. SAM put a folder of the app's own, {folder}, in the field instead; press Add to give it.",
            &[("path", &item), ("folder", &folder)],
        ),
        None => crate::i18n::trf(
            "SAM does not give an app {path}: programs outside the sandbox listen there. Give each app a folder of its own in /tmp on its page instead.",
            &[("path", &item)],
        ),
    };
    Some((text, own.map(str::to_string)))
}

/// The folder suggestion searches of the whole window (plan decision 7,
/// owner 2026-12-09), kept apart from GTK: at most one search runs at a
/// time in the whole window, away from its main thread, and only the
/// answer for the latest text of the field that asked is shown. A slow or
/// hung drive so never blocks the window and holds at most one background
/// thread, and an answer for older text or another field is dropped. Each
/// field has its own number.
#[derive(Default)]
pub(crate) struct Searches {
    /// The field and the text the running search looks for.
    running: Option<(u64, String)>,
    /// The latest text that gets suggestions
    /// ([`sam_core::places::suggests_folders_for`]), with its field.
    latest: Option<(u64, String)>,
}

impl Searches {
    /// The field `field` now holds `text`: the search to start now, if
    /// any. While one runs, the next waits for it and looks for the latest
    /// text.
    pub(crate) fn typed(&mut self, field: u64, text: &str) -> Option<(u64, String)> {
        if sam_core::places::suggests_folders_for(text) {
            self.latest = Some((field, text.to_string()));
        } else {
            self.left(field);
        }
        if self.running.is_some() {
            return None;
        }
        self.running = self.latest.clone();
        self.running.clone()
    }

    /// The field `field` lost the focus or holds no name: an answer still
    /// on its way opens no list there.
    pub(crate) fn left(&mut self, field: u64) {
        if self.latest.as_ref().is_some_and(|(f, _)| *f == field) {
            self.latest = None;
        }
    }

    /// The search for `text` in the field `field` ended: whether its
    /// answer is shown (only while it is still the latest text), and the
    /// search to start next, for the latest text.
    pub(crate) fn finished(&mut self, field: u64, text: &str) -> (bool, Option<(u64, String)>) {
        let shown = self
            .latest
            .as_ref()
            .is_some_and(|(f, t)| *f == field && t == text);
        self.running = if shown { None } else { self.latest.clone() };
        (shown, self.running.clone())
    }
}

/// The folders of a list shown for older text (`shown`) whose name still
/// matches the field's text `text`
/// ([`sam_core::places::folder_name_matches`]): the window narrows its
/// list with each change, without reading a folder, so a folder listed
/// for older text can never be picked while the new answer is on its way.
pub(crate) fn still_matching(shown: &[String], text: &str) -> Vec<String> {
    shown
        .iter()
        .filter(|p| sam_core::places::folder_name_matches(p.rsplit('/').next().unwrap_or(p), text))
        .cloned()
        .collect()
}

thread_local! {
    /// The window's searches ([`Searches`]).
    static SEARCHES: RefCell<Searches> = RefCell::default();
    /// Each field's way to show an answer, by the field's number.
    static LISTS: RefCell<HashMap<u64, std::rc::Weak<dyn Fn(Vec<String>)>>> = RefCell::default();
    /// The number the next field gets.
    static NEXT_FIELD: Cell<u64> = const { Cell::new(0) };
    /// SAM's unpack folder as SAM's settings name it, which the search
    /// leaves out: the window passes it in, so a search reads no settings
    /// file.
    static UNPACK: RefCell<String> = RefCell::default();
}

/// Tells the folder suggestions where SAM unpacks apps (config
/// `extraction.location`, empty for the default), each time the window
/// reads SAM's settings.
pub(crate) fn set_unpack_location(location: &str) {
    UNPACK.with(|u| *u.borrow_mut() = location.to_string());
}

/// Runs the window's search `first` and each one that waits behind it,
/// one at a time, away from the main thread ([`Searches`]).
fn run_searches(first: (u64, String)) {
    glib::spawn_future_local(async move {
        let mut job = first;
        loop {
            let (field, text) = job;
            let unpack = UNPACK.with(|u| u.borrow().clone());
            let t = text.clone();
            let found =
                gtk::gio::spawn_blocking(move || sam_core::places::folder_suggestions(&t, &unpack))
                    .await
                    .unwrap_or_default();
            let (current, next) = SEARCHES.with(|s| s.borrow_mut().finished(field, &text));
            if current {
                let show = LISTS.with(|l| l.borrow().get(&field).and_then(std::rc::Weak::upgrade));
                if let Some(show) = show {
                    show(found);
                }
            }
            match next {
                Some(n) => job = n,
                None => break,
            }
        }
    });
}

/// Puts a list under the extra-folder field `entry`, which `field` holds
/// alone, that suggests the folders whose name contains a typed name
/// (plan decision 7, owner 2026-12-09:
/// [`sam_core::places::folder_suggestions`]). Picking one puts its full
/// path in the field; nothing is added until the person presses Add or
/// Enter, so a picked folder passes every check a typed one passes, and a
/// name added without picking stays refused. GTK's own suggestion helper
/// (`EntryCompletion`) is deprecated, hence a small popover.
fn suggest_folders(field: &gtk::Box, entry: &gtk::Entry) {
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::Single)
        .activate_on_single_click(true)
        .focusable(false)
        .build();
    list.update_property(&[gtk::accessible::Property::Label(&tr("Suggested folders"))]);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_height(true)
        .max_content_height(320)
        .child(&list)
        .build();
    // Never takes the focus: the person keeps typing in the field.
    let pop = gtk::Popover::builder()
        .autohide(false)
        .has_arrow(false)
        .can_focus(false)
        .position(gtk::PositionType::Bottom)
        .halign(gtk::Align::Start)
        .child(&scroll)
        .build();
    pop.set_parent(field);
    {
        let pop = pop.clone();
        field.connect_destroy(move |_| pop.unparent());
    }
    let shown: Rc<RefCell<Vec<String>>> = Rc::default();
    // The list's own handlers hold the field weakly, so the field and its
    // list are freed together with the page.
    let pick = {
        let (entry, pop, shown) = (entry.downgrade(), pop.clone(), shown.clone());
        move |i: i32| {
            let Some(entry) = entry.upgrade() else { return };
            let Some(path) = usize::try_from(i)
                .ok()
                .and_then(|i| shown.borrow().get(i).cloned())
            else {
                return;
            };
            pop.popdown();
            entry.set_text(&path);
            entry.set_position(-1);
        }
    };
    {
        let pick = pick.clone();
        list.connect_row_activated(move |_, row| pick(row.index()));
    }
    let show = {
        let (field, pop, list, scroll, shown, pick) = (
            field.downgrade(),
            pop.clone(),
            list.clone(),
            scroll.clone(),
            shown.clone(),
            pick.clone(),
        );
        move |found: Vec<String>| {
            // An answer that comes after the field is gone opens no list.
            let Some(field) = field.upgrade() else { return };
            if pop.parent().is_none() {
                return;
            }
            list.remove_all();
            for (i, path) in (0..).zip(&found) {
                let label = gtk::Label::builder()
                    .label(path)
                    .xalign(0.0)
                    .ellipsize(gtk::pango::EllipsizeMode::Middle)
                    .build();
                // A button named by its folder: a click, or a screen
                // reader's press, picks it.
                let button = gtk::Button::builder()
                    .child(&label)
                    .focusable(false)
                    .focus_on_click(false)
                    .build();
                button.add_css_class("flat");
                button.update_property(&[gtk::accessible::Property::Label(path)]);
                let pick = pick.clone();
                button.connect_clicked(move |_| pick(i));
                let row = gtk::ListBoxRow::builder()
                    .child(&button)
                    .focusable(false)
                    .build();
                list.append(&row);
            }
            *shown.borrow_mut() = found;
            if shown.borrow().is_empty() {
                pop.popdown();
            } else {
                scroll.set_size_request(field.width(), -1);
                pop.popup();
            }
        }
    };
    let id = NEXT_FIELD.with(|n| {
        let id = n.get();
        n.set(id + 1);
        id
    });
    let show: Rc<dyn Fn(Vec<String>)> = Rc::new(show);
    LISTS.with(|l| {
        let mut l = l.borrow_mut();
        l.retain(|_, w| w.strong_count() > 0);
        l.insert(id, Rc::downgrade(&show));
    });
    {
        let shown = shown.clone();
        entry.connect_changed(move |e| {
            let text = e.text().to_string();
            // The list keeps only the folders that still match, at once.
            let (kept, had) = {
                let s = shown.borrow();
                (still_matching(&s, &text), s.len())
            };
            if kept.len() != had {
                show(kept);
            }
            if let Some(job) = SEARCHES.with(|s| s.borrow_mut().typed(id, &text)) {
                run_searches(job);
            }
        });
    }
    // Up and Down choose a folder, Enter picks the chosen one (a second
    // Enter adds it), Escape closes the list.
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    {
        let (pop, list) = (pop.clone(), list.clone());
        keys.connect_key_pressed(move |_, key, _, _| {
            use gtk::gdk::Key;
            if !pop.is_visible() {
                return glib::Propagation::Proceed;
            }
            let chosen = list.selected_row().map(|r| r.index());
            let last = i32::try_from(shown.borrow().len()).unwrap_or(i32::MAX) - 1;
            let select = |i: i32| {
                if let Some(row) = list.row_at_index(i) {
                    list.select_row(Some(&row));
                }
            };
            match key {
                Key::Down | Key::KP_Down => {
                    select(chosen.map_or(0, |i| (i + 1).min(last)));
                    glib::Propagation::Stop
                }
                Key::Up | Key::KP_Up => {
                    select(chosen.map_or(last, |i| (i - 1).max(0)));
                    glib::Propagation::Stop
                }
                Key::Return | Key::KP_Enter | Key::ISO_Enter if chosen.is_some() => {
                    pick(chosen.unwrap_or_default());
                    glib::Propagation::Stop
                }
                Key::Escape => {
                    pop.popdown();
                    glib::Propagation::Stop
                }
                _ => glib::Propagation::Proceed,
            }
        });
    }
    entry.add_controller(keys);
    // The list goes when the field loses the focus or leaves the screen;
    // an answer still on its way then opens none.
    let focus = gtk::EventControllerFocus::new();
    {
        let pop = pop.clone();
        focus.connect_leave(move |_| {
            pop.popdown();
            SEARCHES.with(|s| s.borrow_mut().left(id));
        });
    }
    entry.add_controller(focus);
    entry.connect_unmap(move |_| pop.popdown());
}

impl Editor {
    pub fn new(catalog: Catalog, window: &adw::ApplicationWindow) -> Rc<Editor> {
        let overview = adw::PreferencesGroup::builder()
            .title(tr("Overview"))
            .description(tr("How much this app can reach with the settings below."))
            .build();
        let risk_row = adw::ActionRow::builder()
            .title(tr("Risk of these settings"))
            .build();
        let risk_badge = util::badge("", "neutral");
        risk_row.add_suffix(&risk_badge);
        overview.add(&risk_row);
        let ed = Rc::new(Editor {
            catalog,
            window: window.clone(),
            perms: RefCell::new(None),
            recommended: RefCell::new(None),
            evaluation: RefCell::new(None),
            updating: Cell::new(false),
            on_edit: RefCell::new(None),
            ctls: RefCell::new(Vec::new()),
            overview,
            risk_row,
            risk_badge,
            warning_rows: RefCell::new(Vec::new()),
            groups: RefCell::new(Vec::new()),
            own_tmp_folder: RefCell::new(None),
        });
        ed.build();
        ed
    }

    /// Adds the overview and permission groups to `page`, in order.
    pub fn add_to(&self, page: &adw::PreferencesPage) {
        page.add(&self.overview);
        for g in self.groups.borrow().iter() {
            page.add(g);
        }
    }

    /// The folder of the app's own in /tmp the editor offers instead of a
    /// grant of /tmp; `None` (the default) for a preset or several apps.
    pub fn set_own_tmp_folder(&self, folder: Option<String>) {
        *self.own_tmp_folder.borrow_mut() = folder;
    }

    pub fn connect_edited(&self, f: impl Fn(Value) + 'static) {
        *self.on_edit.borrow_mut() = Some(Box::new(f));
    }

    pub fn set_data(
        self: &Rc<Self>,
        perms: Option<Value>,
        recommended: Option<Value>,
        evaluation: Option<Value>,
    ) {
        *self.perms.borrow_mut() = perms;
        *self.recommended.borrow_mut() = recommended;
        *self.evaluation.borrow_mut() = evaluation;
        self.refresh();
    }

    pub fn set_evaluation(self: &Rc<Self>, evaluation: Option<Value>) {
        *self.evaluation.borrow_mut() = evaluation;
        self.refresh_overview();
    }

    // ------------------------------------------------------------ helpers

    fn value(&self, key: &str) -> Value {
        value_of(self.perms.borrow().as_ref(), key)
    }
    fn info(&self, key: &str) -> Info {
        self.catalog.get(key).cloned().unwrap_or(Info {
            title: key.into(),
            ..Default::default()
        })
    }
    fn full_home(&self) -> bool {
        self.value("filesystem.home") == json!(true)
    }
    fn available(&self, a: Avail) -> bool {
        match a {
            Avail::Always => true,
            Avail::LocalNet => self.value("network.mode") == json!("localhost"),
            Avail::FullHome => self.full_home(),
            Avail::FilteredBus => self.value("dbus.session.mode") == json!("filtered"),
            Avail::AnyBus => self.value("dbus.session.mode") != json!("none"),
            Avail::NotAllInput => self.value("devices.input") != json!(true),
        }
    }

    /// Risk shown as a badge next to a setting: only while it is in use and
    /// its risk is high or dangerous, so the list stays calm.
    fn active_risk(&self, key: &str) -> String {
        let v = self.value(key);
        let risky: &[&str] = match key {
            "network.mode" | "dbus.session.mode" | "dbus.system.mode" => &["full"],
            "filesystem.home_access" => &["rw"],
            _ => &[],
        };
        let mut on = if !risky.is_empty() {
            v.as_str().is_some_and(|s| risky.contains(&s))
        } else {
            v == json!(true)
                || v.as_str()
                    .is_some_and(|s| !["none", "minimal", "ro"].contains(&s))
                || v.as_array().is_some_and(|a| !a.is_empty())
        };
        if matches!(
            key,
            "filesystem.home_access"
                | "filesystem.ssh"
                | "filesystem.gnupg"
                | "filesystem.hidden_files"
        ) {
            on = on && self.full_home();
        }
        let r = self.info(key).risk;
        if on && (r == "high" || r == "dangerous") {
            r
        } else {
            String::new()
        }
    }

    fn value_label(v: &Value) -> String {
        match v {
            Value::Bool(true) => crate::i18n::tr("on"),
            Value::Bool(false) => crate::i18n::tr("off"),
            Value::String(s) => match s.as_str() {
                "none" => crate::i18n::tr("none"),
                "ro" => crate::i18n::tr("read-only"),
                "rw" => crate::i18n::tr("read & write"),
                "full" => crate::i18n::tr("full"),
                "localhost" => crate::i18n::tr("this computer only"),
                "filtered" => crate::i18n::tr("filtered"),
                "minimal" => crate::i18n::tr("minimal"),
                o => o.to_string(),
            },
            Value::Null => crate::i18n::tr("default"),
            o => o.to_string(),
        }
    }

    /// Grey subtitle (markup): the description, plus SAM's recommendation
    /// when the current value differs from it.
    fn describe(&self, key: &str, text: &str) -> String {
        let mut s = esc(&util::explain(key, text));
        if let Some(rec) = self.recommended.borrow().as_ref() {
            if let Some(rv) = util::get(rec, key) {
                if !rv.is_object() && !rv.is_array() && *rv != self.value(key) {
                    s.push_str(&format!(
                        "\n<i>{}</i>",
                        esc(&crate::i18n::trf(
                            "SAM recommends: {value}",
                            &[("value", &Self::value_label(rv))]
                        ))
                    ));
                }
            }
        }
        s
    }

    // ------------------------------------------------------------ building

    fn group(&self, title: &str, description: &str) -> adw::PreferencesGroup {
        let g = adw::PreferencesGroup::builder()
            .title(title)
            .description(description)
            .build();
        self.groups.borrow_mut().push(g.clone());
        g
    }

    fn switch(self: &Rc<Self>, g: &adw::PreferencesGroup, key: &'static str, avail: Avail) {
        let row = adw::ActionRow::builder()
            .title(esc(&self.info(key).title))
            .build();
        let badge = util::badge("", "bad");
        badge.set_visible(false);
        let sw = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .name(format!("perm:{key}"))
            .build();
        row.add_suffix(&badge);
        row.add_suffix(&sw);
        row.set_activatable_widget(Some(&sw));
        let me = Rc::downgrade(self);
        sw.connect_active_notify(move |s| {
            if let Some(me) = me.upgrade() {
                if !me.updating.get() {
                    me.request(key, Value::Bool(s.is_active()));
                }
            }
        });
        g.add(&row);
        self.ctls.borrow_mut().push(Ctl::Switch {
            key,
            row,
            sw,
            badge,
            avail,
        });
    }

    fn choice(
        self: &Rc<Self>,
        g: &adw::PreferencesGroup,
        key: &'static str,
        opts: Vec<Opt>,
        avail: Avail,
    ) {
        // A drop-down keeps its full width; the description wraps instead
        // (a combo row would shorten the selected value to "…").
        let labels: Vec<&str> = opts.iter().map(|o| o.text.as_str()).collect();
        let row = adw::ActionRow::builder()
            .title(esc(&self.info(key).title))
            .build();
        let badge = util::badge("", "bad");
        badge.set_visible(false);
        row.add_suffix(&badge);
        let drop = gtk::DropDown::from_strings(&labels);
        drop.set_valign(gtk::Align::Center);
        drop.set_widget_name(&format!("perm:{key}"));
        drop.add_css_class("flat");
        // GTK names a drop-down after its value ("No access") through a
        // "labelled by" relation; a screen reader should hear the setting.
        drop.reset_relation(gtk::AccessibleRelation::LabelledBy);
        drop.update_property(&[gtk::accessible::Property::Label(&self.info(key).title)]);
        row.add_suffix(&drop);
        row.set_activatable_widget(Some(&drop));
        let me = Rc::downgrade(self);
        let values: Vec<Value> = opts.iter().map(|o| o.value.clone()).collect();
        drop.connect_selected_notify(move |r| {
            if let Some(me) = me.upgrade() {
                if !me.updating.get() {
                    if let Some(v) = values.get(r.selected() as usize) {
                        me.request(key, v.clone());
                    }
                }
            }
        });
        g.add(&row);
        self.ctls.borrow_mut().push(Ctl::Choice {
            key,
            row,
            drop,
            opts,
            badge,
            avail,
        });
    }

    /// A string list (folders, ports, bus names, variables): entries as
    /// removable chips, then an inline field to add one. Always visible.
    fn list(
        self: &Rc<Self>,
        g: &adw::PreferencesGroup,
        key: &'static str,
        placeholder: &str,
        folders: bool,
        avail: Avail,
    ) {
        self.list_or_map(g, key, placeholder, folders, false, avail)
    }

    /// `map`: the setting is a NAME → value map, edited as NAME=value.
    fn list_or_map(
        self: &Rc<Self>,
        g: &adw::PreferencesGroup,
        key: &'static str,
        placeholder: &str,
        folders: bool,
        map: bool,
        avail: Avail,
    ) {
        let row = gtk::ListBoxRow::builder()
            .activatable(false)
            .selectable(false)
            .build();
        let vbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_top(10)
            .margin_bottom(10)
            .margin_start(12)
            .margin_end(12)
            .build();
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let texts = gtk::Box::new(gtk::Orientation::Vertical, 2);
        texts.set_hexpand(true);
        let title = gtk::Label::builder().xalign(0.0).wrap(true).build();
        let subtitle = gtk::Label::builder()
            .xalign(0.0)
            .wrap(true)
            .use_markup(true)
            .build();
        subtitle.add_css_class("dim-label");
        subtitle.add_css_class("caption");
        texts.append(&title);
        texts.append(&subtitle);
        head.append(&texts);
        let badge = util::badge("", "bad");
        badge.set_visible(false);
        head.append(&badge);
        vbox.append(&head);

        let chips = gtk::FlowBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .column_spacing(6)
            .row_spacing(6)
            .max_children_per_line(30)
            .homogeneous(false)
            .build();
        vbox.append(&chips);

        let add_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let entry = gtk::Entry::builder()
            .placeholder_text(placeholder)
            .hexpand(true)
            .name(format!("perm-entry:{key}"))
            .build();
        if folders {
            // The box holds only the field, so the list of suggested
            // folders sits right under it.
            let field = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            field.set_hexpand(true);
            field.append(&entry);
            // Named by the setting's title, for screen readers and the
            // window tests.
            entry.update_relation(&[gtk::accessible::Relation::LabelledBy(&[title
                .upcast_ref::<gtk::Accessible>(
            )])]);
            suggest_folders(&field, &entry);
            add_box.append(&field);
        } else {
            add_box.append(&entry);
        }
        if folders {
            let pick = gtk::Button::builder()
                .icon_name("folder-open-symbolic")
                .tooltip_text(tr("Choose a folder"))
                .valign(gtk::Align::Center)
                .build();
            pick.add_css_class("flat");
            let me = Rc::downgrade(self);
            let field = entry.clone();
            pick.connect_clicked(move |_| {
                let Some(me) = me.upgrade() else { return };
                let dialog = gtk::FileDialog::builder()
                    .title(tr("Choose a folder"))
                    .build();
                let win = me.window.clone();
                let field = field.clone();
                glib::spawn_future_local(async move {
                    if let Ok(f) = dialog.select_folder_future(Some(&win)).await {
                        if let Some(p) = f.path() {
                            if let Some(t) = me.add_item(key, &util::tildify(&p.to_string_lossy()))
                            {
                                field.set_text(&t);
                            }
                        }
                    }
                });
            });
            add_box.append(&pick);
        }
        let add = gtk::Button::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text(tr("Add"))
            .valign(gtk::Align::Center)
            .build();
        add.add_css_class("flat");
        add_box.append(&add);
        vbox.append(&add_box);
        let me = Rc::downgrade(self);
        let e2 = entry.clone();
        let commit = move || {
            if let Some(me) = me.upgrade() {
                let t = e2.text().trim().to_string();
                if !t.is_empty() {
                    let ok = if map {
                        me.add_pair(key, &t)
                    } else {
                        match me.add_item(key, &t) {
                            // The folder SAM offers instead goes in the field.
                            Some(offered) => {
                                e2.set_text(&offered);
                                false
                            }
                            None => true,
                        }
                    };
                    if ok {
                        e2.set_text("");
                    }
                }
            }
        };
        let c2 = commit.clone();
        entry.connect_activate(move |_| c2());
        add.connect_clicked(move |_| commit());

        row.set_child(Some(&vbox));
        g.add(&row);
        self.ctls.borrow_mut().push(Ctl::List {
            key,
            row,
            title,
            subtitle,
            chips,
            badge,
            avail,
            folders,
            map,
        });
    }

    /// Adds `item` to the list `key`; the text to put in the field
    /// instead when SAM refuses it and offers another ([`tmp_offer`]).
    fn add_item(self: &Rc<Self>, key: &'static str, item: &str) -> Option<String> {
        let mut items: Vec<Value> = self.value(key).as_array().cloned().unwrap_or_default();
        if items.iter().any(|v| v.as_str() == Some(item)) {
            return None;
        }
        let own = self.own_tmp_folder.borrow().clone();
        let home = sam_core::util::home_dir();
        if let Some((text, offered)) = tmp_offer(key, item, own.as_deref(), &home) {
            self.notify(&text);
            return Some(offered.unwrap_or_else(|| item.to_string()));
        }
        if key == "sockets.custom" {
            let p = sam_core::util::expand_home(item);
            if !p.is_absolute() {
                self.notify(&crate::i18n::tr(
                    "Give the full path of the socket, for example /run/user/1000/app.sock",
                ));
                return None;
            }
            use std::os::unix::fs::FileTypeExt;
            if let Ok(md) = std::fs::metadata(&p) {
                if !md.file_type().is_socket() {
                    self.notify(&crate::i18n::trf(
                        "{path} is not a socket. Use the Files settings to share folders or files.",
                        &[("path", &item)],
                    ));
                    return None;
                }
            }
        }
        items.push(json!(item));
        self.request(key, Value::Array(items));
        None
    }

    /// Adds NAME=value to a map setting; false (with a message) if invalid.
    fn add_pair(self: &Rc<Self>, key: &'static str, text: &str) -> bool {
        let Some((name, value)) = text.split_once('=') else {
            self.notify(&crate::i18n::tr("Write it as NAME=value"));
            return false;
        };
        let name = name.trim();
        let valid = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            self.notify(&crate::i18n::tr(
                "A variable name has only letters, digits and _, and does not start with a digit",
            ));
            return false;
        }
        let mut m = self.value(key).as_object().cloned().unwrap_or_default();
        m.insert(name.to_string(), json!(value));
        self.request(key, Value::Object(m));
        true
    }

    fn remove_pair(self: &Rc<Self>, key: &'static str, name: &str) {
        let mut m = self.value(key).as_object().cloned().unwrap_or_default();
        if m.remove(name).is_some() {
            self.request(key, Value::Object(m));
        }
    }

    fn notify(&self, text: &str) {
        let toast = adw::Toast::new(&esc(text));
        if let Some(overlay) = self.window.content().and_downcast::<adw::ToastOverlay>() {
            overlay.add_toast(toast);
        }
    }

    fn remove_item(self: &Rc<Self>, key: &'static str, idx: usize) {
        let mut items: Vec<Value> = self.value(key).as_array().cloned().unwrap_or_default();
        if idx < items.len() {
            items.remove(idx);
            self.request(key, Value::Array(items));
        }
    }

    fn build(self: &Rc<Self>) {
        use Avail::*;
        let access = || {
            vec![
                // "Your files" shows a user folder set to No access.
                opt(
                    json!("none"),
                    "No access",
                    "Hidden from the app, unless Your files shows it.",
                ),
                opt(
                    json!("ro"),
                    "Read-only",
                    "The app can open files here but not change or delete them.",
                ),
                opt(
                    json!("rw"),
                    "Read & write",
                    "The app can open, change and delete files here.",
                ),
            ]
        };

        let g = self.group(
            &crate::i18n::tr("Network"),
            &crate::i18n::tr("Internet and connections to services on this computer."),
        );
        self.choice(
            &g,
            "network.mode",
            vec![
                opt(json!("none"), "No network", "No connection at all, not even to this computer."),
                opt(
                    json!("localhost"),
                    "This computer only",
                    &crate::i18n::tr(
                        "No internet. The app can reach the services on this computer you list below, and its own web page can open in your browser.",
                    ),
                ),
                opt(json!("full"), "Full network", "The app uses your internet connection like any other program."),
            ],
            Always,
        );
        self.list(
            &g,
            "network.host_ports",
            &crate::i18n::tr("Port on this computer, for example 11434 for Ollama"),
            false,
            LocalNet,
        );
        self.list(
            &g,
            "network.app_ports",
            &crate::i18n::tr("Port of the app (empty = automatic where possible)"),
            false,
            LocalNet,
        );

        let g = self.group(
            &crate::i18n::tr("Display"),
            &crate::i18n::tr("How the app shows its windows."),
        );
        self.switch(&g, "display.wayland", Always);
        self.switch(&g, "display.x11", Always);
        self.switch(&g, "display.wayland_privileged", Always);

        let g = self.group(
            &crate::i18n::tr("Sound and devices"),
            &crate::i18n::tr("Audio and hardware the app may use."),
        );
        self.switch(&g, "audio.enabled", Always);
        self.switch(&g, "devices.gpu", Always);
        self.switch(&g, "devices.webcam", Always);
        self.switch(&g, "devices.gamepads", NotAllInput);
        self.switch(&g, "devices.input", Always);
        self.switch(&g, "devices.usb", Always);
        self.switch(&g, "devices.bluetooth", Always);
        self.switch(&g, "audio.direct", Always);
        self.switch(&g, "audio.pipewire", Always);
        self.switch(&g, "audio.alsa_raw", Always);

        let g = self.group(
            &crate::i18n::tr("Files"),
            &crate::i18n::tr("Folders the app can see. Everything else in your home stays hidden."),
        );
        for k in [
            "filesystem.documents",
            "filesystem.downloads",
            "filesystem.pictures",
            "filesystem.music",
            "filesystem.videos",
            "filesystem.desktop",
        ] {
            self.choice(&g, k, access(), Always);
        }
        // Every visible folder and file of the home, after the user folders
        // it also shows where they are set to No access. "No access" says
        // that the app gets none of it and what turning it on shows (the
        // lines for the two accesses say what each allows).
        self.choice(
            &g,
            "filesystem.files",
            vec![
                opt(
                    json!("none"),
                    "No access",
                    "Off: the app gets none of the following through this setting. Turned on, it shows the folders and files you see in your home folder (except those that hold passwords, keys or other programs' settings), your user folders kept outside it, and the places outside it that links at its top lead to; it shows no hidden file or folder at the top of your home.",
                ),
                opt(
                    json!("ro"),
                    "Read-only",
                    "The app can open the folders and files you see in your home folder, except those that hold passwords, keys or other programs' settings, but not change them.",
                ),
                opt(
                    json!("rw"),
                    "Read & write",
                    "The app can change and delete the folders and files you see in your home folder, except those that hold passwords, keys or other programs' settings; it can only read those that hold your start files or settings.",
                ),
            ],
            Always,
        );
        // The whole home right below "your files", the narrower choice
        // first; its access and the three key switches stay with it.
        self.switch(&g, "filesystem.home", Always);
        self.choice(
            &g,
            "filesystem.home_access",
            vec![
                opt(
                    json!("ro"),
                    "Read-only",
                    "The app can read your whole home but not change it.",
                ),
                opt(
                    json!("rw"),
                    "Read & write",
                    "The app can change and delete anything in your home.",
                ),
            ],
            FullHome,
        );
        self.switch(&g, "filesystem.ssh", FullHome);
        self.switch(&g, "filesystem.gnupg", FullHome);
        self.switch(&g, "filesystem.hidden_files", FullHome);
        self.choice(
            &g,
            "filesystem.opened_files",
            opened_files_options(),
            Always,
        );
        self.list(
            &g,
            "filesystem.custom_read",
            &crate::i18n::tr("Folder path, e.g. ~/Projects"),
            true,
            Always,
        );
        self.list(
            &g,
            "filesystem.custom_write",
            &crate::i18n::tr("Folder path, e.g. ~/Projects"),
            true,
            Always,
        );

        let g = self.group(
            &crate::i18n::tr("Desktop integration"),
            &crate::i18n::tr("Desktop services the app may use. Needs the filtered session bus."),
        );
        self.switch(&g, "integrations.file_manager", FilteredBus);
        self.switch(&g, "integrations.media_controls", FilteredBus);
        self.switch(&g, "integrations.screen_sharing", FilteredBus);
        self.switch(&g, "integrations.keyring", FilteredBus);
        self.switch(&g, "integrations.input_method", AnyBus);

        let g = self.group(
            &crate::i18n::tr("D-Bus"),
            &crate::i18n::tr("How the app talks to other programs on your desktop."),
        );
        self.choice(
            &g,
            "dbus.session.mode",
            vec![
                opt(json!("none"), "No access", "No desktop services: no file dialogs, notifications or tray icon."),
                opt(json!("filtered"), "Filtered", "File dialogs, notifications, the tray and the services you allow below. Everything else is blocked."),
                opt(json!("full"), "Full access", "Every desktop service, including ones that can act outside the sandbox."),
            ],
            Always,
        );
        self.list(
            &g,
            "dbus.session.allow",
            &crate::i18n::tr("Bus name, e.g. org.example.Service"),
            false,
            FilteredBus,
        );
        self.list(
            &g,
            "dbus.session.own",
            &crate::i18n::tr("Bus name, e.g. org.example.App"),
            false,
            FilteredBus,
        );
        self.list(
            &g,
            "dbus.session.calls",
            &crate::i18n::tr("Rule, e.g. org.example.Service=org.example.Iface.Method"),
            false,
            FilteredBus,
        );
        self.list(
            &g,
            "dbus.session.broadcasts",
            &crate::i18n::tr("Rule, e.g. org.example.Service=org.example.Iface.Signal"),
            false,
            FilteredBus,
        );
        self.list(
            &g,
            "dbus.session.deny",
            &crate::i18n::tr("Bus name, e.g. org.freedesktop.secrets"),
            false,
            FilteredBus,
        );
        self.choice(
            &g,
            "dbus.system.mode",
            vec![
                opt(
                    json!("none"),
                    "No access",
                    "The system bus controls hardware, networking and power.",
                ),
                opt(
                    json!("full"),
                    "Full access",
                    "The app can talk to every system service.",
                ),
            ],
            Always,
        );

        let g = self.group(
            &crate::i18n::tr("Sockets and environment"),
            &crate::i18n::tr("Other services and settings passed into the sandbox."),
        );
        self.switch(&g, "sockets.ssh_agent", Always);
        self.switch(&g, "sockets.cups", Always);
        self.list(
            &g,
            "sockets.custom",
            &crate::i18n::tr("Socket path, e.g. /run/user/1000/app.sock"),
            false,
            Always,
        );
        self.list(
            &g,
            "environment.passthrough",
            &crate::i18n::tr("Variable name, e.g. LANG"),
            false,
            Always,
        );
        self.list_or_map(
            &g,
            "environment.set",
            &crate::i18n::tr("NAME=value, e.g. QT_SCALE_FACTOR=1.5"),
            false,
            true,
            Always,
        );

        let g = self.group(
            &crate::i18n::tr("Advanced"),
            &crate::i18n::tr("Change these only if an app does not work."),
        );
        self.choice(
            &g,
            "advanced.host_runtime",
            vec![
                opt(json!("minimal"), "Minimal", "System libraries plus a short list of shared data (fonts, icons, themes)."),
                opt(json!("full"), "All of /usr", "Everything installed on the system, read-only. For apps that look for programs or data elsewhere."),
            ],
            Always,
        );
        self.switch(&g, "advanced.persistent_home", Always);
        self.switch(&g, "advanced.writable_appdir", Always);
        self.switch(&g, "advanced.host_themes", Always);
        self.switch(&g, "advanced.allow_userns", Always);
        self.switch(&g, "advanced.room_service", Always);
        self.list(
            &g,
            "advanced.system_libraries",
            &crate::i18n::tr("Library file name, e.g. libstdc++.so.6"),
            false,
            Always,
        );

        // The security engine's extra layers, apart from the other expert
        // settings and with an explanation: turning one off weakens the
        // sandbox for every permission at once.
        let g = self.group(
            &crate::i18n::tr("Extra Protection Layers"),
            &crate::i18n::tr("Protection on top of the sandbox: a filter that blocks dangerous system calls, and Landlock, which lets the kernel itself stop writes outside the granted folders. They cost nothing while an app works. Turn one off only when an app's log shows it fails because of it, and only for that app; SAM's repair steps say so when that is the case."),
        );
        self.switch(&g, "advanced.seccomp_baseline", Always);
        self.choice(
            &g,
            "advanced.landlock",
            vec![
                opt(
                    Value::Null,
                    &crate::i18n::tr("Follow global setting"),
                    &crate::i18n::tr("Uses the setting in SAM's preferences."),
                ),
                opt(
                    json!(true),
                    "Enforce",
                    "Kernel-enforced write restrictions for this app.",
                ),
                opt(
                    json!(false),
                    "Off",
                    "No Landlock restrictions for this app.",
                ),
            ],
            Always,
        );
        self.switch(&g, "advanced.seccomp_strict", Always);
    }

    // ------------------------------------------------------------ refresh

    pub fn refresh(self: &Rc<Self>) {
        self.updating.set(true);
        let has = self.perms.borrow().is_some();
        let editable = has;
        for c in self.ctls.borrow().iter() {
            match c {
                Ctl::Switch {
                    key,
                    row,
                    sw,
                    badge,
                    avail,
                } => {
                    let info = self.info(key);
                    sw.set_active(self.value(key) == json!(true));
                    row.set_subtitle(&self.describe(key, &info.description));
                    set_usable(row.upcast_ref(), editable && self.available(*avail));
                    self.set_risk_badge(badge, key);
                }
                Ctl::Choice {
                    key,
                    row,
                    drop,
                    opts,
                    badge,
                    avail,
                } => {
                    let v = self.value(key);
                    let idx = opts.iter().position(|o| o.value == v).unwrap_or(0);
                    drop.set_selected(idx as u32);
                    let d = opts
                        .get(idx)
                        .map(|o| o.description.clone())
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| self.info(key).description);
                    // A user folder at No access is not set on its own:
                    // "your files" or the whole home may still show it.
                    let d = user_folder_line(
                        key,
                        &v,
                        &self.value("filesystem.files"),
                        &self.value("filesystem.home"),
                        &self.value("filesystem.home_access"),
                    )
                    .unwrap_or(d);
                    row.set_subtitle(&self.describe(key, &d));
                    set_usable(row.upcast_ref(), editable && self.available(*avail));
                    self.set_risk_badge(badge, key);
                }
                Ctl::List {
                    key,
                    row,
                    title,
                    subtitle,
                    chips,
                    badge,
                    avail,
                    folders,
                    map,
                } => {
                    let info = self.info(key);
                    title.set_text(&info.title);
                    subtitle.set_markup(&self.describe(key, &info.description));
                    set_usable(row.upcast_ref(), editable && self.available(*avail));
                    self.set_risk_badge(badge, key);
                    while let Some(ch) = chips.first_child() {
                        chips.remove(&ch);
                    }
                    let count = if *map {
                        let m = self.value(key).as_object().cloned().unwrap_or_default();
                        for (name, v) in &m {
                            let text = format!(
                                "{name}={}",
                                v.as_str()
                                    .map(String::from)
                                    .unwrap_or_else(|| v.to_string())
                            );
                            let (me, name, k): (_, String, &'static str) =
                                (Rc::downgrade(self), name.clone(), key);
                            let w = self.chip_with(&text, false, move || {
                                if let Some(me) = me.upgrade() {
                                    me.remove_pair(k, &name)
                                }
                            });
                            chips.insert(
                                &gtk::FlowBoxChild::builder()
                                    .child(&w)
                                    .halign(gtk::Align::Start)
                                    .focusable(false)
                                    .build(),
                                -1,
                            );
                        }
                        m.len()
                    } else {
                        let items = self.value(key).as_array().cloned().unwrap_or_default();
                        for (i, it) in items.iter().enumerate() {
                            let text = it
                                .as_str()
                                .map(String::from)
                                .unwrap_or_else(|| it.to_string());
                            let child = gtk::FlowBoxChild::builder()
                                .child(&self.chip(key, i, &text, *folders))
                                .halign(gtk::Align::Start)
                                .focusable(false)
                                .build();
                            chips.insert(&child, -1);
                        }
                        items.len()
                    };
                    chips.set_visible(count > 0);
                }
            }
        }
        self.updating.set(false);
        self.refresh_overview();
    }

    fn chip(
        self: &Rc<Self>,
        key: &'static str,
        idx: usize,
        text: &str,
        folder: bool,
    ) -> gtk::Widget {
        let me = Rc::downgrade(self);
        self.chip_with(text, folder, move || {
            if let Some(me) = me.upgrade() {
                me.remove_item(key, idx);
            }
        })
    }

    fn chip_with(&self, text: &str, folder: bool, on_remove: impl Fn() + 'static) -> gtk::Widget {
        crate::util::chip(text, folder, on_remove)
    }

    fn set_risk_badge(&self, badge: &gtk::Label, key: &str) {
        let r = self.active_risk(key);
        badge.set_visible(!r.is_empty());
        if !r.is_empty() {
            util::set_badge(badge, &util::risk_label(&r), util::risk_tone(&r));
        }
    }

    fn refresh_overview(self: &Rc<Self>) {
        for r in self.warning_rows.borrow_mut().drain(..) {
            self.overview.remove(&r);
        }
        let ev = self.evaluation.borrow();
        let risk = ev
            .as_ref()
            .and_then(|e| e.get("risk").cloned())
            .unwrap_or_default();
        let level = util::str_of(&risk, "level").to_string();
        self.risk_badge.set_visible(!level.is_empty());
        util::set_badge(
            &self.risk_badge,
            &util::risk_label(&level),
            util::risk_tone(&level),
        );
        self.risk_badge
            .set_tooltip_text(Some(&util::risk_tooltip(&risk)));
        let mut warnings: Vec<Value> = ev
            .as_ref()
            .and_then(|e| e.get("warnings"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let order = |s: &str| match s {
            "danger" => 0,
            "warning" => 1,
            _ => 2,
        };
        warnings.sort_by_key(|w| order(util::str_of(w, "severity")));
        let serious = warnings
            .iter()
            .filter(|w| util::str_of(w, "severity") != "info")
            .count();
        // Which permission sets the level, in words.
        let items = util::risk_items(&risk);
        let top: Vec<&str> = items
            .iter()
            .filter(|(_, l)| *l == level)
            .map(|(t, _)| t.as_str())
            .collect();
        let why = match top.len() {
            0 => crate::i18n::tr(
                "Only harmless basics: fonts, its own window and folders you share read-only.",
            ),
            1 => crate::i18n::trf(
                "Set by the riskiest permission: {permission}.",
                &[("permission", &top[0])],
            ),
            _ => crate::i18n::trf(
                "Set by the riskiest permissions: {permissions}.",
                &[("permissions", &top.join(", "))],
            ),
        };
        let watch = match serious {
            0 => "",
            1 => " One thing to watch out for, listed below.",
            _ => " Several things to watch out for, listed below.",
        };
        self.risk_row.set_subtitle(&esc(&format!("{why}{watch}")));
        // Everything that raises the risk, riskiest first.
        if !items.is_empty() {
            let exp = adw::ExpanderRow::builder()
                .title(tr("What raises the risk"))
                .subtitle(crate::i18n::trn(
                    "{n} permission beyond the basics. The level is set by the riskiest one, not by how many there are.",
                    "{n} permissions beyond the basics. The level is set by the riskiest one, not by how many there are.",
                    items.len() as u64,
                    &[],
                ))
                .build();
            for (title, lvl) in &items {
                let row = adw::ActionRow::builder().title(esc(title)).build();
                let b = util::badge(
                    util::risk_label(lvl).trim_end_matches(" risk"),
                    util::risk_tone(lvl),
                );
                row.add_suffix(&b);
                exp.add_row(&row);
            }
            self.overview.add(&exp);
            self.warning_rows.borrow_mut().push(exp.upcast());
        }
        for w in warnings {
            let sev = util::str_of(&w, "severity");
            let row = adw::ActionRow::builder()
                .title(esc(util::str_of(&w, "title")))
                .subtitle(esc(util::str_of(&w, "message")))
                .build();
            let icon = gtk::Image::from_icon_name(match sev {
                "danger" => "dialog-error-symbolic",
                "warning" => "dialog-warning-symbolic",
                _ => "dialog-information-symbolic",
            });
            icon.add_css_class(match sev {
                "danger" => "error",
                "warning" => "warning",
                _ => "dim-label",
            });
            row.add_prefix(&icon);
            // Raw Bubblewrap arguments stop every start: one click removes
            // them, saved as any change on the page.
            if offers_raw_argument_removal(&w) {
                let remove = gtk::Button::builder()
                    .label(tr("Remove raw arguments"))
                    .valign(gtk::Align::Center)
                    .build();
                let me = Rc::downgrade(self);
                remove.connect_clicked(move |_| {
                    if let Some(me) = me.upgrade() {
                        me.remove_raw_arguments();
                    }
                });
                row.add_suffix(&remove);
            }
            self.overview.add(&row);
            self.warning_rows.borrow_mut().push(row.upcast());
        }
    }

    /// The page's one-click removal of raw Bubblewrap arguments, which SAM
    /// no longer supports: the list emptied ([`without_raw_arguments`]) and
    /// saved through the page's own call for settings, with no question,
    /// because it only takes away. Without such arguments it does nothing.
    pub fn remove_raw_arguments(self: &Rc<Self>) {
        let Some(before) = self.perms.borrow().clone() else {
            return;
        };
        if let Some(p) = without_raw_arguments(&before) {
            self.emit(p);
        }
    }

    // ------------------------------------------------------------ changes

    /// Applies a change, asking first for high-risk grants. A refused or
    /// pending change leaves the controls showing the saved value.
    fn request(self: &Rc<Self>, key: &'static str, v: Value) {
        let Some(mut p) = self.perms.borrow().clone() else {
            return;
        };
        let mut ask: Option<(String, String, String)> = None;
        if key == "dbus.session.allow" {
            let before: Vec<String> = util::list_of(&p, key);
            let added: Vec<String> = v
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .filter(|n| {
                            !before.contains(n)
                                && sam_core::permissions::dangerous_bus_name(n).is_some()
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !added.is_empty() {
                ask = Some((
                    crate::i18n::trf("Allow “{permissions}”?", &[("permissions", &added.join(", "))]),
                    crate::i18n::tr("This service can act outside the sandbox: start programs, run scripts in the desktop shell or change any setting. An app with access to it can escape the sandbox."),
                    crate::i18n::tr("Allow Anyway"),
                ));
            }
        }
        if matches!(
            key,
            "dbus.session.own"
                | "sockets.custom"
                | "dbus.session.calls"
                | "dbus.session.broadcasts"
        ) {
            let before: Vec<String> = util::list_of(&p, key);
            let added: Vec<String> = v
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .filter(|n| !before.contains(n))
                        .collect()
                })
                .unwrap_or_default();
            let why: Vec<String> = added
                .iter()
                .filter_map(|n| {
                    if key == "sockets.custom" {
                        sam_core::permissions::dangerous_socket(n)
                    } else {
                        // A rule names its service before "=" (calls, signals).
                        let service = n.split(['=', '@']).next().unwrap_or("");
                        sam_core::permissions::dangerous_bus_name(service)
                    }
                })
                .collect();
            if !why.is_empty() {
                ask = Some((
                    crate::i18n::trf("Allow “{permissions}”?", &[("permissions", &added.join(", "))]),
                    format!(
                        "{}.\n\n{}",
                        why.join(". "),
                        crate::i18n::tr("An app with this can act outside the sandbox. Only allow it for apps you trust completely.")
                    ),
                    crate::i18n::tr("Allow Anyway"),
                ));
            }
        }
        let before = p.clone();
        util::set(&mut p, key, v);
        // Turning the whole home on: the question it asks anyway offers
        // "your files" first, at the whole home's access inside the home,
        // and says what that gives, places outside the home included (owner
        // decisions A of 2026-12-01 and D1 of 2026-12-03). Choosing it is
        // the yes.
        if ask.is_none() {
            if let Some((instead, body)) = whole_home_question(&before, &p) {
                let info = self.info(key);
                let heading =
                    crate::i18n::trf("Grant “{permission}”?", &[("permission", &info.title)]);
                let me = self.clone();
                me.refresh();
                glib::spawn_future_local(async move {
                    let choice = crate::window::choose_narrower(
                        &me.window,
                        &heading,
                        &body,
                        &crate::i18n::tr("Whole Home"),
                        &crate::i18n::tr("Your Files"),
                    )
                    .await;
                    me.finish_question(&before, answer(choice, p, instead));
                });
                return;
            }
        }
        // The one rule (as the command line and presets): a change that adds
        // something rated Think twice or Dangerous asks first. Worked out
        // from the settings themselves, so it asks also when the permission
        // list did not load (audit G-F11: X11, webcam, the SSH agent, the
        // filter off and more did not ask).
        if ask.is_none() {
            if let Some(lists) = question(&before, &p) {
                let info = self.info(key);
                ask = Some((
                    crate::i18n::trf("Grant “{permission}”?", &[("permission", &info.title)]),
                    format!("{}\n\n{lists}", info.description),
                    crate::i18n::tr("Grant"),
                ));
            }
        }
        self.ask_then_emit(ask, before, p);
    }

    /// The app page's one-click change from the whole home to "your files"
    /// (its note for an app with the whole home): the change
    /// [`your_files_instead`] makes, asked first by the one rule as any
    /// change on the page, and saved the same way. Nothing changes until the
    /// person says yes; without the whole home it does nothing.
    pub fn use_your_files(self: &Rc<Self>) {
        let Some(before) = self.perms.borrow().clone() else {
            return;
        };
        let Some((p, lists)) = your_files_change(&before) else {
            return;
        };
        let ask = lists.map(|lists| {
            let info = self.info("filesystem.files");
            (
                crate::i18n::trf("Grant “{permission}”?", &[("permission", &info.title)]),
                format!("{}\n\n{lists}", info.description),
                crate::i18n::tr("Grant"),
            )
        });
        self.ask_then_emit(ask, before, p);
    }

    /// Saves `p` at once when `ask` is `None`, otherwise after the person
    /// said yes to that question (heading, body, button), and only while the
    /// settings are still those the question was asked on (`asked_on`): the
    /// page draws them anew when it reads them again, and a change made from
    /// the older ones would write their values back over a change made
    /// elsewhere meanwhile ([`after_question`]).
    fn ask_then_emit(
        self: &Rc<Self>,
        ask: Option<(String, String, String)>,
        asked_on: Value,
        p: Value,
    ) {
        let me = self.clone();
        match ask {
            None => me.emit(p),
            Some((heading, body, accept)) => {
                me.refresh();
                glib::spawn_future_local(async move {
                    let yes =
                        crate::window::confirm(&me.window, &heading, &body, &accept, true).await;
                    me.finish_question(&asked_on, yes.then_some(p));
                });
            }
        }
    }

    /// The one end of every question in the editor: saves `chosen` (the
    /// answer's settings, `None` for Cancel) only while the editor still
    /// holds the settings the question was asked on (`asked_on`,
    /// [`after_question`]), and otherwise says that they changed meanwhile.
    fn finish_question(self: &Rc<Self>, asked_on: &Value, chosen: Option<Value>) {
        let now = self.perms.borrow().clone();
        match after_question(asked_on, now.as_ref(), chosen) {
            Answered::Save(p) => self.emit(p),
            Answered::Stale => self.stale_question(),
            Answered::Nothing => {}
        }
    }

    /// Says that the settings changed while a question about them was open,
    /// so nothing was saved, and shows them as they are now.
    fn stale_question(self: &Rc<Self>) {
        self.refresh();
        self.notify(&crate::i18n::tr(
            "The settings changed while the question was open. Nothing was changed: look at them again and make the change once more.",
        ));
    }

    fn emit(self: &Rc<Self>, p: Value) {
        *self.perms.borrow_mut() = Some(p.clone());
        self.refresh();
        if let Some(f) = self.on_edit.borrow().as_ref() {
            f(p);
        }
    }
}

/// The line of a user folder's row (`key`, set to `value`) where something
/// else may still show it: one at No access is not set on its own, so "your
/// files" (`files`) shows it at most at its access, by its rules, also read
/// and write and also where the folder is kept outside the home
/// ([`sam_core::permissions::FilesystemPerms::user_folder`]); the whole
/// home (`home`, at `home_access`) shows it where it lies in the home. With
/// both on, where the rules of "your files" restrict the folder or leave it
/// out, the whole home shows it at its own access, which may be higher
/// ([`sam_core::places::user_folder_access`]): the line names both. `None`
/// for any other setting, a folder set on its own, or with neither on.
fn user_folder_line(
    key: &str,
    value: &Value,
    files: &Value,
    home: &Value,
    home_access: &Value,
) -> Option<String> {
    let folder = key
        .strip_prefix("filesystem.")
        .is_some_and(|k| sam_core::permissions::XDG_DIR_KEYS.contains(&k));
    if !folder || *value != json!("none") {
        return None;
    }
    let files_on = matches!(files.as_str(), Some("ro" | "rw"));
    let home_on = *home == json!(true);
    match (files_on, home_on) {
        (true, true) => Some(crate::i18n::trf(
            "Not set on its own: shown at most at the access of “Your files” ({access}), by the rules of “Your files”; where those rules restrict it or leave it out and it lies in your home folder, the whole home shows it at the whole home's access ({home}).",
            &[
                ("access", &Editor::value_label(files)),
                ("home", &Editor::value_label(home_access)),
            ],
        )),
        (true, false) => Some(crate::i18n::trf(
            "Not set on its own: shown at most at the access of “Your files” ({access}), by the rules of “Your files”.",
            &[("access", &Editor::value_label(files))],
        )),
        (false, true) => Some(crate::i18n::trf(
            "Not set on its own: where it lies in your home folder, the whole home shows it at the whole home's access ({access}).",
            &[("access", &Editor::value_label(home_access))],
        )),
        (false, false) => None,
    }
}

/// Whether the change from `before` to `after` turns the whole home on.
fn turns_on_whole_home(before: &Value, after: &Value) -> bool {
    value_of(Some(before), "filesystem.home") != json!(true)
        && value_of(Some(after), "filesystem.home") == json!(true)
}

/// The question before the whole home is turned on (`before` to `asked`),
/// which offers "your files" in its place: the settings "Your Files" saves
/// ([`your_files_instead`]) and the question's text, which says what each
/// answer gives: "Your Files" with its access in words and the places
/// outside the home it shows ([`question`]'s note), "Whole Home" with what
/// it adds. `None` when the change does not turn the whole home on, adds
/// nothing that asks, or the settings cannot be read: then the usual
/// question, or none, applies.
fn whole_home_question(before: &Value, asked: &Value) -> Option<(Value, String)> {
    if !turns_on_whole_home(before, asked) {
        return None;
    }
    let instead = your_files_instead(asked)?;
    let wider = question(before, asked)?;
    let narrower = question(before, &instead).unwrap_or_else(|| {
        // "Your files" at that access already: the answer only leaves the
        // whole home off.
        crate::i18n::tr("Your Files changes nothing: the app has your files already.")
    });
    let body = format!(
        "{}\n\n{}\n{narrower}\n\n{}\n{wider}",
        crate::i18n::tr("Most apps need only your files. Give this app your files instead? “Your files” shows no hidden file or folder at the top of your home."),
        crate::i18n::tr("Your Files:"),
        crate::i18n::tr("Whole Home:"),
    );
    Some((instead, body))
}

/// What the whole-home question saves for the answer `choice`: "Your Files"
/// the settings with "your files" in place of the whole home (`instead`),
/// "Whole Home" the settings asked for (`asked`), Cancel or closing it
/// nothing.
fn answer(choice: Option<crate::window::Choice>, asked: Value, instead: Value) -> Option<Value> {
    match choice? {
        crate::window::Choice::Narrower => Some(instead),
        crate::window::Choice::Wider => Some(asked),
    }
}

/// What the window does once a question about the settings `asked_on` is
/// answered.
#[derive(Debug, PartialEq)]
enum Answered {
    /// Save these settings.
    Save(Value),
    /// The settings changed while the question was open: save nothing and
    /// say so.
    Stale,
    /// Cancelled: nothing to save.
    Nothing,
}

/// What to do after a question asked on the settings `asked_on`, answered
/// with `chosen` (the settings to save, `None` for Cancel), while the
/// editor holds `now`: save only while they are still the settings the
/// question was asked on. The page draws the settings anew when it reads
/// them again (after a save, say), and the change to save holds every
/// value of the older ones; saved from those, it would write a value back
/// over a change made elsewhere meanwhile (a "your files" turned off on the
/// command line came back on).
fn after_question(asked_on: &Value, now: Option<&Value>, chosen: Option<Value>) -> Answered {
    // The same settings, also where one form leaves out a value at its
    // default that the other writes.
    let same = |a: &Value, b: &Value| {
        let read = |v: &Value| {
            serde_json::from_value::<sam_core::permissions::PermissionSet>(v.clone()).ok()
        };
        match (read(a), read(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        }
    };
    match chosen {
        None => Answered::Nothing,
        Some(_) if !now.is_some_and(|n| same(n, asked_on)) => Answered::Stale,
        Some(p) => Answered::Save(p),
    }
}

/// Whether the warning `w` (from `sam-jail evaluate`) is the stop for raw
/// Bubblewrap arguments, which carries the button that removes them.
pub(crate) fn offers_raw_argument_removal(w: &Value) -> bool {
    util::str_of(w, "key") == sam_core::permissions::RAW_ARGUMENTS_KEY
}

/// The settings `p` (as the window holds them) with raw Bubblewrap
/// arguments removed: their list emptied, nothing else changed. `None`
/// when `p` holds none.
pub(crate) fn without_raw_arguments(p: &Value) -> Option<Value> {
    let key = sam_core::permissions::RAW_ARGUMENTS_KEY;
    let holds = util::get(p, key)
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    holds.then(|| {
        let mut out = p.clone();
        util::set(&mut out, key, json!([]));
        out
    })
}

/// The app page's change from the whole home to "your files" for the
/// settings `before`: the settings it saves ([`your_files_instead`]) and the
/// lists of the question the click asks first ([`question`], SAM's one rule
/// for asking: `None` where the change adds nothing that asks, as when the
/// app has "your files" at that access already). `None` without the whole
/// home.
fn your_files_change(before: &Value) -> Option<(Value, Option<String>)> {
    let p = your_files_instead(before)?;
    let ask = question(before, &p);
    Some((p, ask))
}

/// The settings `p` (as the window holds them) with "your files" in place
/// of the whole home ([`sam_core::permissions::FilesystemPerms::your_files_instead_of_home`]):
/// the whole home off and "your files" at the access the whole home had, or
/// at its own where that is more, so inside the home never a higher access;
/// "your files" also shows places outside the home, which the question
/// names. Nothing else changes. `None` without the whole home or when the
/// settings cannot be read.
pub(crate) fn your_files_instead(p: &Value) -> Option<Value> {
    let set: sam_core::permissions::PermissionSet = serde_json::from_value(p.clone()).ok()?;
    let fs = set.filesystem.your_files_instead_of_home()?;
    let mut out = p.clone();
    util::set(&mut out, "filesystem.home", json!(false));
    util::set(&mut out, "filesystem.files", json!(fs.files.as_str()));
    Some(out)
}

/// The lists of the question before the change from `before` to `after`:
/// what it adds that is rated Think twice or Dangerous
/// ([`sam_core::risk::new_risks`], SAM's one rule for asking), and what such
/// grants it takes away (the key switches, which count only with the whole
/// home, among them), so a question never hides what a change removes.
/// Where the change turns "your files" on or raises its access, it also
/// says that "your files" shows places outside the home
/// ([`sam_core::permissions::your_files_outside_home_note`], the one text
/// every such question shows). `None` when it adds nothing that asks, or
/// the settings cannot be read.
fn question(before: &Value, after: &Value) -> Option<String> {
    use sam_core::permissions::PermissionSet;
    let as_perms = |v: &Value| serde_json::from_value::<PermissionSet>(v.clone()).ok();
    let (b, a) = (as_perms(before)?, as_perms(after)?);
    let added = sam_core::risk::new_risks(&b, &a);
    if added.is_empty() {
        return None;
    }
    let line = |i: &sam_core::risk::RiskItem| format!("• {} ({})", i.title, i.level.words());
    let lines =
        |items: &[sam_core::risk::RiskItem]| items.iter().map(line).collect::<Vec<_>>().join("\n");
    let mut text = format!("{}\n{}", crate::i18n::tr("This adds:"), lines(&added));
    if sam_core::permissions::turns_on_your_files(&b.filesystem, &a.filesystem) {
        text.push_str(&format!(
            "\n{}",
            sam_core::permissions::your_files_outside_home_note()
        ));
    }
    let removed = removed_risks(&b, &a);
    if !removed.is_empty() {
        text.push_str(&format!(
            "\n\n{}\n{}",
            crate::i18n::tr("This removes:"),
            lines(&removed)
        ));
    }
    Some(text)
}

/// What `before` grants that is rated Think twice or Dangerous and `after`
/// no longer does (the counterpart of [`sam_core::risk::new_risks`]).
fn removed_risks(
    before: &sam_core::permissions::PermissionSet,
    after: &sam_core::permissions::PermissionSet,
) -> Vec<sam_core::risk::RiskItem> {
    let kept = sam_core::risk::assess(after).items;
    sam_core::risk::assess(before)
        .items
        .into_iter()
        .filter(|i| {
            sam_core::risk::waits_for_yes(i.level, false, false)
                && !kept.iter().any(|k| k.key == i.key && k.title == i.title)
        })
        .collect()
}

/// Greys a setting's row out, and takes it out of the keyboard focus chain
/// while it is greyed out: GTK's list otherwise moves the focus to the
/// insensitive row, which refuses it, and Tab stops there.
fn set_usable(row: &gtk::Widget, on: bool) {
    row.set_sensitive(on);
    row.set_can_focus(on);
}

/// A permission's value in the saved form, or its default when the saved
/// form leaves it out (Room service is written only when off).
fn value_of(perms: Option<&Value>, key: &str) -> Value {
    perms
        .and_then(|p| util::get(p, key).cloned())
        .or_else(|| sam_core::permissions::left_out_default(key))
        .unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    /// Adding /tmp or a known socket folder in it (tmux, SSH, the X server …), read-only or writable, offers the folder of the app's own in
    /// its place, or says where to find one without an app; any other
    /// folder, also one in /tmp, and other lists are added as before.
    #[test]
    fn the_editor_offers_a_folder_of_its_own_instead_of_tmp() {
        let home = std::path::Path::new("/home/erika");
        let own = "/tmp/sam-appimage-krita-1a2b";
        for key in ["filesystem.custom_read", "filesystem.custom_write"] {
            for item in ["/tmp", "/tmp/", "/tmp/.X11-unix", "/tmp/tmux-1000"] {
                let (text, field) = super::tmp_offer(key, item, Some(own), home)
                    .unwrap_or_else(|| panic!("{key} {item} is not refused"));
                assert_eq!(field.as_deref(), Some(own), "{key} {item}");
                assert!(text.contains(item) && text.contains(own), "{text}");
                let (text, field) = super::tmp_offer(key, item, None, home).unwrap();
                assert_eq!(field, None, "{key} {item}");
                assert!(text.contains("on its page"), "{text}");
            }
            for item in [own, "/tmp/exchange", "~/Music"] {
                assert_eq!(super::tmp_offer(key, item, Some(own), home), None, "{item}");
            }
        }
        assert_eq!(
            super::tmp_offer("sockets.custom", "/tmp", Some(own), home),
            None
        );
    }

    /// The editor (the app's page and the Permission Manager for one app)
    /// shows every permission in the catalogue, the one list of permissions
    /// (audit G-F14: the lists drifted; a setting was missing here).
    #[test]
    fn the_editor_shows_every_permission() {
        let src = include_str!("perms.rs");
        let missing: Vec<&str> = sam_core::permissions::permission_catalog()
            .iter()
            .map(|i| i.key)
            .filter(|k| !src.contains(&format!("\"{k}\"")))
            .collect();
        assert!(missing.is_empty(), "not in the editor: {missing:?}");
    }

    /// Files opened with the app offer every value the setting can hold:
    /// a stored "No access" showed as "Read-only", the first choice, since
    /// it had none of its own.
    #[test]
    fn files_opened_with_the_app_offer_every_setting() {
        use sam_core::permissions::Access;
        let offered: Vec<serde_json::Value> = super::opened_files_options()
            .into_iter()
            .map(|o| o.value)
            .collect();
        for a in [Access::None, Access::Ro, Access::Rw] {
            let v = serde_json::to_value(a).unwrap();
            assert!(offered.contains(&v), "{v} is not offered: {offered:?}");
        }
    }

    /// The "No access" choice says what the sandbox keeps: a file inside a
    /// folder another permission shows stays visible through that
    /// permission, so the text may not promise that the app never sees an
    /// opened file (it did, while Documents set to Read-only still showed
    /// ~/Documents/report.pdf).
    #[test]
    fn the_no_access_choice_names_the_folders_the_app_sees_anyway() {
        let none = super::opened_files_options()
            .into_iter()
            .find(|o| o.value == serde_json::json!("none"))
            .expect("No access is offered");
        let d = &none.description;
        assert!(!d.contains("cannot see"), "promises too much: {d}");
        assert!(
            d.contains("only if another permission shows its folder"),
            "does not name the exception: {d}"
        );
    }

    /// Turning the whole home on asks one question that offers "your files"
    /// in its place, at the whole home's access inside the home (or its own
    /// where that is more), with the whole home off and every other setting
    /// as it was; the question names what each answer gives, "your files"
    /// with its access in words.
    #[test]
    fn your_files_offered_for_the_whole_home_keeps_its_access_inside_the_home() {
        use sam_core::permissions::{Access, PermissionSet};
        for home_access in [Access::Ro, Access::Rw] {
            for files in [Access::None, Access::Ro, Access::Rw] {
                let mut set = PermissionSet::strict_gui();
                set.filesystem.home_access = home_access;
                set.filesystem.files = files;
                set.filesystem.ssh = true;
                let before = serde_json::to_value(&set).unwrap();
                let mut asked = before.clone();
                crate::util::set(&mut asked, "filesystem.home", serde_json::json!(true));
                let case = format!("home {home_access:?}, files {files:?}");
                let (chosen, body) = super::whole_home_question(&before, &asked)
                    .unwrap_or_else(|| panic!("{case}: not asked"));
                assert!(
                    body.contains("Whole home, with hidden settings"),
                    "{case}: {body}"
                );
                let got: PermissionSet = serde_json::from_value(chosen).unwrap();
                assert!(!got.filesystem.home, "{case}: the whole home is on");
                assert_eq!(got.filesystem.files, files.max(home_access), "{case}");
                if home_access > files {
                    let words = if home_access == Access::Rw {
                        "Your files (read & write)"
                    } else {
                        "Your files (read-only)"
                    };
                    assert!(body.contains(words), "{case}: {body}");
                } else {
                    // "Your files" at that access already: the answer only
                    // leaves the whole home off, and the question says so.
                    assert!(
                        body.contains("Your Files changes nothing"),
                        "{case}: {body}"
                    );
                }
                let mut rest = got.clone();
                rest.filesystem.files = files;
                assert_eq!(rest, set, "{case}: another setting changed");
            }
        }
        let off = serde_json::to_value(PermissionSet::strict_gui()).unwrap();
        assert_eq!(super::your_files_instead(&off), None);
        assert!(super::whole_home_question(&off, &off).is_none());
    }

    /// A question answered after the page read the settings anew (a change
    /// made elsewhere, such as "your files" turned off on the command line,
    /// while the question was open) saves nothing: the change it would save
    /// holds the older values and would write them back. The same settings
    /// in another form (a default left out) still save; Cancel saves nothing.
    #[test]
    fn a_question_answered_after_the_settings_changed_saves_nothing() {
        use super::Answered;
        use sam_core::permissions::{Access, PermissionSet};
        let mut rw = PermissionSet::strict_gui();
        rw.filesystem.files = Access::Rw;
        let asked_on = serde_json::to_value(&rw).unwrap();
        let mut chosen = asked_on.clone();
        crate::util::set(&mut chosen, "filesystem.home", serde_json::json!(true));
        let mut elsewhere = rw.clone();
        elsewhere.filesystem.files = Access::None;
        let now = serde_json::to_value(&elsewhere).unwrap();
        assert_eq!(
            super::after_question(&asked_on, Some(&now), Some(chosen.clone())),
            Answered::Stale
        );
        assert_eq!(
            super::after_question(&asked_on, None, Some(chosen.clone())),
            Answered::Stale
        );
        let mut same = asked_on.clone();
        crate::util::set(&mut same, "filesystem.documents", serde_json::json!("none"));
        assert_eq!(
            super::after_question(&asked_on, Some(&same), Some(chosen.clone())),
            Answered::Save(chosen.clone())
        );
        assert_eq!(
            super::after_question(&asked_on, Some(&asked_on), None),
            Answered::Nothing
        );
    }

    /// The whole-home question saves exactly what its answer says: "Your
    /// Files" the settings with "your files" in place of the whole home,
    /// "Whole Home" the settings asked for, Cancel or closing it nothing.
    #[test]
    fn the_whole_home_questions_answers_save_what_they_say() {
        use crate::window::Choice;
        use sam_core::permissions::PermissionSet;
        let before = serde_json::to_value(PermissionSet::strict_gui()).unwrap();
        let mut asked = before.clone();
        crate::util::set(&mut asked, "filesystem.home", serde_json::json!(true));
        let (instead, _) = super::whole_home_question(&before, &asked).expect("asked");
        let save = |c| super::answer(c, asked.clone(), instead.clone());
        assert_eq!(save(Some(Choice::Narrower)).as_ref(), Some(&instead));
        assert_eq!(save(Some(Choice::Wider)).as_ref(), Some(&asked));
        assert_eq!(save(None), None, "Cancel saves something");
        let saved = save(Some(Choice::Narrower)).unwrap();
        assert_eq!(saved["filesystem"]["home"], serde_json::json!(false));
        assert_eq!(saved["filesystem"]["files"], serde_json::json!("rw"));
    }

    /// Every question before "your files" is turned on or raised says, in
    /// one sentence from one source, that it also shows places outside the
    /// home: the whole-home question, the app page's change and the Files
    /// group's own question when "your files" is set by hand. A question
    /// about anything else does not say it.
    #[test]
    fn every_question_before_your_files_names_places_outside_the_home() {
        use sam_core::permissions::PermissionSet;
        let note = sam_core::permissions::your_files_outside_home_note();
        let strict = PermissionSet::strict_gui();
        let before = serde_json::to_value(&strict).unwrap();
        let mut asked = before.clone();
        crate::util::set(&mut asked, "filesystem.home", serde_json::json!(true));
        let (_, body) = super::whole_home_question(&before, &asked).expect("asked");
        assert!(body.contains(&note), "the whole-home question: {body}");
        let (_, page) = super::your_files_change(&asked).expect("the whole home is on");
        let page = page.expect("the page's change asks");
        assert!(page.contains(&note), "the page's change: {page}");
        for access in ["ro", "rw"] {
            let mut by_hand = before.clone();
            crate::util::set(&mut by_hand, "filesystem.files", serde_json::json!(access));
            let text = super::question(&before, &by_hand).expect("asked");
            assert!(text.contains(&note), "your files {access} by hand: {text}");
        }
        let mut x11 = before.clone();
        crate::util::set(&mut x11, "display.x11", serde_json::json!(true));
        let text = super::question(&before, &x11).expect("asked");
        assert!(!text.contains(&note), "X11: {text}");
    }

    /// A user folder at No access is not set on its own, and its row never
    /// says "hidden" where something else shows it, nor a lower access than
    /// the app gets: with "your files" it names "your files" and its access
    /// (at most, by its rules); with the whole home too, it also names the
    /// whole home's access, where the rules of "your files" restrict the
    /// folder or leave it out; with the whole home alone, the whole home and
    /// its access. A folder set on its own, neither on, or another setting
    /// says nothing of it.
    #[test]
    fn a_user_folder_at_no_access_says_what_still_shows_it() {
        use serde_json::{json, Value};
        let (off, on) = (json!(false), json!(true));
        let line = |key: &str, value: Value, files: Value, home: &Value, access: Value| {
            super::user_folder_line(key, &value, &files, home, &access)
        };
        let rw = line(
            "filesystem.documents",
            json!("none"),
            json!("rw"),
            &off,
            json!("rw"),
        )
        .expect("named");
        assert!(
            rw.contains("Your files") && rw.contains("read & write"),
            "{rw}"
        );
        let ro = line(
            "filesystem.music",
            json!("none"),
            json!("ro"),
            &on,
            json!("rw"),
        )
        .expect("named");
        assert!(
            ro.contains("Your files") && ro.contains("read-only"),
            "{ro}"
        );
        // Both on, the whole home read and write and "your files"
        // read-only: where the rules of "your files" restrict the folder or
        // leave it out (Documents holding the real ~/.gnupg), the whole home
        // shows it at its higher access, and the line says so.
        assert!(
            ro.contains("whole home") && ro.contains("read & write"),
            "names only the lower access: {ro}"
        );
        assert!(ro.contains("leave it out"), "{ro}");
        let alone = line(
            "filesystem.music",
            json!("none"),
            json!("ro"),
            &off,
            json!("rw"),
        )
        .expect("named");
        assert!(!alone.contains("whole home"), "{alone}");
        let home = line(
            "filesystem.pictures",
            json!("none"),
            json!("none"),
            &on,
            json!("rw"),
        )
        .expect("named");
        assert!(
            home.contains("whole home") && home.contains("read & write"),
            "{home}"
        );
        assert!(!home.contains("Your files"), "{home}");
        for (key, value, files, home) in [
            ("filesystem.documents", json!("ro"), json!("rw"), &on),
            ("filesystem.documents", json!("none"), json!("none"), &off),
            ("filesystem.opened_files", json!("none"), json!("rw"), &on),
        ] {
            assert_eq!(
                line(key, value.clone(), files.clone(), home, json!("rw")),
                None,
                "{key} {value} {files} {home}"
            );
        }
    }

    /// The app page's change from the whole home to "your files" asks
    /// first, by the one rule as any change on the page (it adds "your
    /// files", Think twice, at the whole home's access), and its question
    /// names what the change takes away: the whole home and the key
    /// switches that counted only with it. An app that has "your files" at
    /// that access already only loses the whole home, which asks nothing.
    #[test]
    fn the_change_to_your_files_asks_and_names_what_it_takes_away() {
        use sam_core::permissions::{Access, PermissionSet};
        for (access, adds) in [
            (Access::Ro, "Your files (read-only)"),
            (Access::Rw, "Your files (read & write)"),
        ] {
            let mut set = PermissionSet::strict_gui();
            set.filesystem.home = true;
            set.filesystem.home_access = access;
            set.filesystem.ssh = true;
            let before = serde_json::to_value(&set).unwrap();
            let (after, text) = super::your_files_change(&before).expect("the whole home is on");
            let text =
                text.unwrap_or_else(|| panic!("{access:?}: the change is made without a question"));
            let got: PermissionSet = serde_json::from_value(after).unwrap();
            assert_eq!(got.filesystem.files, access, "{access:?}");
            assert!(!got.filesystem.home, "{access:?}");
            set.filesystem.files = access;
            let had = serde_json::to_value(&set).unwrap();
            let (_, quiet) = super::your_files_change(&had).expect("the whole home is on");
            assert_eq!(
                quiet, None,
                "{access:?}: asks for a change that adds nothing"
            );
            let (added, removed) = text
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("{access:?}: nothing named as removed: {text}"));
            assert!(added.contains(adds), "{access:?}: {text}");
            assert!(
                removed.contains("Whole home, with hidden settings"),
                "{access:?}: {text}"
            );
            assert!(removed.contains("SSH keys"), "{access:?}: {text}");
            assert!(!added.contains("SSH keys"), "{access:?}: {text}");
        }
    }

    /// A switch whose key the saved form leaves out while it is at its
    /// default shows that default: Room service shows on for an app that
    /// has it on (every app, unless turned off), off once turned off.
    #[test]
    fn a_left_out_setting_shows_its_default() {
        use serde_json::json;
        let on = serde_json::to_value(sam_core::permissions::PermissionSet::default()).unwrap();
        assert!(on["advanced"].get("room_service").is_none());
        assert_eq!(
            super::value_of(Some(&on), "advanced.room_service"),
            json!(true)
        );
        let mut off = sam_core::permissions::PermissionSet::default();
        off.set_key("advanced.room_service", "false").unwrap();
        let off = serde_json::to_value(off).unwrap();
        assert_eq!(
            super::value_of(Some(&off), "advanced.room_service"),
            json!(false)
        );
    }

    /// The app page offers removing raw Bubblewrap arguments, a setting SAM
    /// no longer supports, on the warning that stops their start, and on
    /// no other: the click empties the list and changes nothing else, asks
    /// nothing (it only takes away), and the settings it saves no longer
    /// stop the start. Settings without such arguments offer nothing.
    #[test]
    fn the_page_offers_removing_raw_arguments() {
        use sam_core::permissions::{raw_arguments_stop, PermissionSet};
        use serde_json::json;
        let stop = json!({
            "code": "raw-arguments-removed",
            "severity": "danger",
            "title": "Raw Bubblewrap arguments",
            "message": "…",
            "key": "advanced.extra_bwrap_args",
        });
        assert!(super::offers_raw_argument_removal(&stop));
        for other in [
            json!({"code": "x11-enabled", "key": "display.x11"}),
            json!({"code": "no-key"}),
        ] {
            assert!(!super::offers_raw_argument_removal(&other), "{other}");
        }

        // The settings as `profile get` gives them to the page.
        let mut before = serde_json::to_value(PermissionSet::default()).unwrap();
        before["advanced"]["extra_bwrap_args"] = json!(["--unshare-net", "--unshare-ipc"]);
        let held: PermissionSet = serde_json::from_value(before.clone()).unwrap();
        assert!(raw_arguments_stop(&held, "Probe", "probe").is_some());
        let after = super::without_raw_arguments(&before).expect("offered");
        let mut expected = before.clone();
        expected["advanced"]["extra_bwrap_args"] = json!([]);
        assert_eq!(after, expected, "only the list changes");
        assert_eq!(super::question(&before, &after), None, "nothing to ask");
        let saved: PermissionSet = serde_json::from_value(after.clone()).unwrap();
        assert!(raw_arguments_stop(&saved, "Probe", "probe").is_none());
        assert_eq!(super::without_raw_arguments(&after), None);
        let plain = serde_json::to_value(PermissionSet::default()).unwrap();
        assert_eq!(super::without_raw_arguments(&plain), None);
    }

    /// The folder suggestions of a field (plan decision 7, owner
    /// 2026-12-09): one search at a time; a search started for older text
    /// is dropped and the latest text is searched next; a path or an empty
    /// field starts none and drops a late answer.
    #[test]
    fn folder_searches_run_one_at_a_time_and_drop_older_text() {
        let mut s = super::Searches::default();
        let job = |f: u64, t: &str| Some((f, t.to_string()));
        assert_eq!(s.typed(1, "mu"), job(1, "mu"));
        assert_eq!(s.typed(1, "mus"), None);
        assert_eq!(s.typed(1, "musi"), None);
        assert_eq!(s.finished(1, "mu"), (false, job(1, "musi")));
        assert_eq!(s.finished(1, "musi"), (true, None));
        assert_eq!(s.typed(1, "music"), job(1, "music"));
        assert_eq!(s.typed(1, "~/Music"), None);
        assert_eq!(s.finished(1, "music"), (false, None));
        for text in ["/x", "", "  ", "~"] {
            assert_eq!(s.typed(1, text), None, "{text}");
        }
        assert_eq!(s.typed(1, "doc"), job(1, "doc"));
        assert_eq!(s.finished(1, "doc"), (true, None));
        // One search at a time in the whole window: a second field waits,
        // and the first field's answer is dropped once the second field
        // holds the latest text.
        assert_eq!(s.typed(1, "pic"), job(1, "pic"));
        assert_eq!(s.typed(2, "vid"), None);
        assert_eq!(s.finished(1, "pic"), (false, job(2, "vid")));
        assert_eq!(s.finished(2, "vid"), (true, None));
        // The same text in another field is another search.
        assert_eq!(s.typed(1, "same"), job(1, "same"));
        assert_eq!(s.typed(2, "same"), None);
        assert_eq!(s.finished(1, "same"), (false, job(2, "same")));
        assert_eq!(s.finished(2, "same"), (true, None));
        // A field that loses the focus shows no answer still on its way;
        // another field's latest text stays.
        assert_eq!(s.typed(1, "fil"), job(1, "fil"));
        s.left(1);
        assert_eq!(s.finished(1, "fil"), (false, None));
        assert_eq!(s.typed(2, "gam"), job(2, "gam"));
        s.left(1);
        assert_eq!(s.finished(2, "gam"), (true, None));
    }

    /// While the field changes, the list keeps only the folders whose
    /// name still matches, so a folder listed for older text is never
    /// picked; a path or an empty field keeps none.
    #[test]
    fn a_list_for_older_text_keeps_only_what_still_matches() {
        let shown = [
            "~/Music".to_string(),
            "~/Downloads/old-music".to_string(),
            "/mnt/disk/MusicBox".to_string(),
        ];
        assert_eq!(super::still_matching(&shown, "MUS"), shown.to_vec());
        assert_eq!(
            super::still_matching(&shown, "old"),
            vec!["~/Downloads/old-music".to_string()]
        );
        assert_eq!(
            super::still_matching(&shown, "musicb"),
            vec!["/mnt/disk/MusicBox".to_string()]
        );
        for text in ["downloads", "musx-project", "~/Mus", "/mus", ""] {
            assert!(super::still_matching(&shown, text).is_empty(), "{text}");
        }
    }

    /// A picked folder goes into the field as its path and passes the
    /// checks a typed one passes: a link to /tmp, listed by its own name,
    /// is refused as when typed, and SAM offers the app's own folder; a
    /// plain folder is added as before. The name alone stays a relative
    /// path, refused at the change.
    #[test]
    fn a_picked_folder_passes_the_checks_a_typed_one_passes() {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        std::fs::create_dir_all(home.join("music")).unwrap();
        std::os::unix::fs::symlink("/tmp", home.join("scratch")).unwrap();
        let places = [home.clone()];
        let rules = sam_core::places::TopRules::with_vars(
            &home,
            &[],
            &sam_core::host::FolderVars::from_lookup(&|_| None),
        );
        let picked =
            sam_core::places::folder_suggestions_in("SCRATCH", &home, &places, &[], &rules);
        assert_eq!(picked, vec!["~/scratch".to_string()]);
        let own = "/tmp/sam-app-x";
        for key in ["filesystem.custom_read", "filesystem.custom_write"] {
            let (text, field) = super::tmp_offer(key, &picked[0], Some(own), &home)
                .unwrap_or_else(|| panic!("{key}: a picked link to /tmp is not refused"));
            assert_eq!(field.as_deref(), Some(own), "{key}");
            assert!(text.contains("~/scratch"), "{text}");
        }
        let plain = sam_core::places::folder_suggestions_in("music", &home, &places, &[], &rules);
        assert_eq!(plain, vec!["~/music".to_string()]);
        assert_eq!(
            super::tmp_offer("filesystem.custom_read", &plain[0], Some(own), &home),
            None
        );
        assert!(!sam_core::places::is_relative_grant(&plain[0]));
        assert!(sam_core::places::is_relative_grant("music"));
    }
}
