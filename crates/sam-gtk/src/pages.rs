// SPDX-License-Identifier: GPL-3.0-or-later
//! SAM's own pages in the right column: preferences, the user's own
//! presets (with the preset editor) and diagnostics.

use crate::i18n::{n_, tr};
use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use serde_json::Value;

use crate::perms::Editor;
use crate::util::{self, esc};
use crate::window::{self, App};

fn page_with(
    title: &str,
    content: &impl IsA<gtk::Widget>,
    header: &adw::HeaderBar,
) -> adw::NavigationPage {
    let view = adw::ToolbarView::new();
    view.add_top_bar(header);
    view.set_content(Some(content));
    adw::NavigationPage::builder()
        .title(title)
        .child(&view)
        .build()
}

// ---------------------------------------------------------------- language

/// The window's language: the system's, or one SAM speaks, each named in
/// its own language. A new choice takes effect after a restart of the
/// window, which the page offers; apps keep the system's language.
pub fn language(app: &Rc<App>) -> adw::NavigationPage {
    let pref = adw::PreferencesPage::new();
    let header = adw::HeaderBar::new();
    let page = page_with(&tr("Language"), &pref, &header);
    let current = util::str_of(&app.state.borrow().config, "general.language").to_string();
    let g = adw::PreferencesGroup::builder()
        .title(tr("Language of SAM"))
        .description(tr(
            "The language of SAM's window and messages. Apps keep the language of your system.",
        ))
        .build();
    let mut options: Vec<(String, String, String)> =
        vec![(String::new(), tr("Follow the system"), String::new())];
    options.extend(
        sam_core::i18n::LANGUAGES
            .iter()
            .map(|(code, name)| (code.to_string(), name.to_string(), code.to_uppercase())),
    );
    let mut first: Option<gtk::CheckButton> = None;
    for (code, name, tag) in options {
        let check = gtk::CheckButton::builder()
            .valign(gtk::Align::Center)
            .active(code == current)
            .build();
        if let Some(f) = &first {
            check.set_group(Some(f));
        } else {
            first = Some(check.clone());
        }
        let row = adw::ActionRow::builder()
            .title(esc(&name))
            .activatable_widget(&check)
            .build();
        row.add_prefix(&check);
        if !tag.is_empty() {
            let l = gtk::Label::new(Some(&tag));
            l.add_css_class("dim-label");
            l.add_css_class("caption");
            row.add_suffix(&l);
        }
        // The name is read out as it is written, in its own language.
        check.update_property(&[gtk::accessible::Property::Label(&name)]);
        let w = Rc::downgrade(app);
        check.connect_toggled(move |c| {
            if !c.is_active() {
                return;
            }
            let Some(app) = w.upgrade() else { return };
            let code = code.clone();
            glib::spawn_future_local(async move {
                app.set_config("general.language", &code, false).await;
                app.offer_restart();
            });
        });
        g.add(&row);
    }
    pref.add(&g);
    page
}

// ---------------------------------------------------------------- preferences

/// The question to ask before a global setting is set to `on`, when that
/// takes a protection away from every sandbox: heading, text and the
/// button that goes ahead. `None` for every other change (audit G-F11:
/// Landlock and the syscall filter went off for all apps without a word,
/// while the same switch on one app's page asks). Which switches ask is
/// sam-core's rule, the one `config set` refuses without `--yes`.
pub(crate) fn weakening(key: &str, on: bool) -> Option<(String, String, String)> {
    if on || !sam_core::config::PROTECTIONS.contains(&key) {
        return None;
    }
    let (heading, body) = match key {
        "security.experimental_landlock" => (
            tr("Turn Off Landlock for Every App?"),
            tr("Every sandboxed app loses Landlock's write protection and the block on abstract sockets outside the sandbox (such as XWayland's). Apps can then reach more of this computer than their settings say. To help one app, turn it off on that app's page instead."),
        ),
        "security.baseline_seccomp" => (
            tr("Turn Off the Syscall Filter for Every App?"),
            tr("Every sandboxed app can then use kernel interfaces no desktop app needs (modules, BPF, perf, keyrings, io_uring, terminal injection), which attacks on the kernel use. To help one app, use its repair steps instead."),
        ),
        _ => return None,
    };
    Some((heading, body, tr("Turn Off")))
}

pub fn preferences(app: &Rc<App>) -> adw::NavigationPage {
    let pref = adw::PreferencesPage::new();
    let header = adw::HeaderBar::new();
    let page = page_with(&crate::i18n::tr("Preferences"), &pref, &header);
    let cfg = app.state.borrow().config.clone();

    let switch = |g: &adw::PreferencesGroup, key: &'static str, title: &str, subtitle: &str| {
        let row = adw::SwitchRow::builder()
            .title(esc(title))
            .subtitle(esc(subtitle))
            .active(util::bool_of(&cfg, key))
            .build();
        let w = Rc::downgrade(app);
        // Set while the switch is moved back to the stored value, which is
        // no new choice.
        let syncing: Rc<std::cell::Cell<bool>> = Rc::default();
        row.connect_active_notify(move |r| {
            if syncing.get() {
                return;
            }
            let Some(app) = w.upgrade() else { return };
            let on = r.is_active();
            let (r, syncing) = (r.clone(), syncing.clone());
            glib::spawn_future_local(async move {
                // A switch that takes a protection away from every app asks
                // first, like the same switch on an app's page (audit G-F11).
                // It confirms the change for the command line exactly when
                // it asked.
                let question = weakening(key, on);
                let asked = question.is_some();
                let go = match question {
                    Some((heading, body, accept)) => {
                        window::confirm(&app.window, &heading, &body, &accept, true).await
                    }
                    None => true,
                };
                if go {
                    app.set_config(key, if on { "true" } else { "false" }, asked)
                        .await;
                }
                // The switch shows what is stored: after Cancel, and after
                // a save that failed (audit G-F15: it kept the new position).
                let stored = util::bool_of(&app.state.borrow().config, key);
                if r.is_active() != stored {
                    syncing.set(true);
                    r.set_active(stored);
                    syncing.set(false);
                }
            });
        });
        g.add(&row);
    };
    let choice = |g: &adw::PreferencesGroup,
                  key: &'static str,
                  title: &str,
                  opts: &'static [(&'static str, &'static str)]| {
        // Titles and option names are marked with n_ and translated here.
        let labels: Vec<String> = opts.iter().map(|o| tr(o.1)).collect();
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        let cur = util::str_of(&cfg, key);
        let row = adw::ComboRow::builder()
            .title(esc(&tr(title)))
            .model(&gtk::StringList::new(&labels))
            .selected(opts.iter().position(|o| o.0 == cur).unwrap_or(0) as u32)
            .build();
        let w = Rc::downgrade(app);
        let syncing: Rc<std::cell::Cell<bool>> = Rc::default();
        row.connect_selected_notify(move |r| {
            if syncing.get() {
                return;
            }
            if let (Some(app), Some(o)) = (w.upgrade(), opts.get(r.selected() as usize)) {
                let v = o.0;
                let (r, syncing) = (r.clone(), syncing.clone());
                glib::spawn_future_local(async move {
                    if !app.set_config(key, v, false).await {
                        // Shows what is stored again (audit G-F15).
                        let cur = util::str_of(&app.state.borrow().config, key).to_string();
                        syncing.set(true);
                        r.set_selected(opts.iter().position(|o| o.0 == cur).unwrap_or(0) as u32);
                        syncing.set(false);
                    }
                });
            }
        });
        g.add(&row);
    };
    let number = |g: &adw::PreferencesGroup,
                  key: &'static str,
                  title: &str,
                  min: f64,
                  max: f64,
                  step: f64| {
        let cur = util::get(&cfg, key).and_then(Value::as_f64).unwrap_or(min);
        let row = adw::SpinRow::with_range(min, max, step);
        row.set_title(&esc(title));
        row.set_value(cur);
        let w = Rc::downgrade(app);
        let pending: Rc<RefCell<Option<glib::SourceId>>> = Rc::default();
        let syncing: Rc<std::cell::Cell<bool>> = Rc::default();
        row.connect_value_notify(move |r| {
            if syncing.get() {
                return;
            }
            let v = r.value();
            if let Some(id) = pending.borrow_mut().take() {
                id.remove();
            }
            let (w, p2, rw, syncing) = (w.clone(), pending.clone(), r.downgrade(), syncing.clone());
            // Save once the value stops changing.
            let id =
                glib::timeout_add_local_once(std::time::Duration::from_millis(600), move || {
                    p2.borrow_mut().take();
                    if let (Some(app), Some(r)) = (w.upgrade(), rw.upgrade()) {
                        let s = format!("{}", v as i64);
                        glib::spawn_future_local(async move {
                            if !app.set_config(key, &s, false).await {
                                // Shows what is stored again (audit G-F15).
                                if let Some(cur) = util::get(&app.state.borrow().config, key)
                                    .and_then(Value::as_f64)
                                {
                                    syncing.set(true);
                                    r.set_value(cur);
                                    syncing.set(false);
                                }
                            }
                        });
                    }
                });
            *pending.borrow_mut() = Some(id);
        });
        g.add(&row);
    };

    let g = adw::PreferencesGroup::builder()
        .title(tr("Appearance"))
        .build();
    const THEMES: &[(&str, &str)] = &[
        ("system", n_("Follow system")),
        ("light", n_("Light")),
        ("dark", n_("Dark")),
    ];
    choice(&g, "general.theme", n_("Style"), THEMES);
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Menu Entries"))
        .build();
    switch(
        &g,
        "general.desktop_integration",
        &crate::i18n::tr("Create menu entries"),
        &crate::i18n::tr("Sandboxed apps appear in your application menu and always start through SAM. AppImage locations are managed in the left column."),
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder().title(tr("Repair")).build();
    const COMPAT: &[(&str, &str)] = &[
        ("ask", n_("Offer in repair options")),
        ("never", n_("Never offer")),
    ];
    choice(
        &g,
        "compatibility.behavior",
        n_("Compatibility mode"),
        COMPAT,
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Warnings"))
        .build();
    switch(
        &g,
        "security.warn_x11",
        &crate::i18n::tr("Warn about X11 access"),
        "",
    );
    switch(
        &g,
        "security.warn_full_home",
        &crate::i18n::tr("Warn about “Whole home, with hidden settings”"),
        "",
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Kernel Security Features"))
        .description(tr("Extra layers inside every sandbox."))
        .build();
    switch(&g, "security.experimental_landlock", &crate::i18n::tr("Landlock write protection"), &crate::i18n::tr("Kernel-enforced write restrictions inside the sandbox. Also blocks connections to abstract sockets outside the sandbox (such as XWayland's). Skipped on kernels without Landlock."));
    switch(&g, "security.baseline_seccomp", &crate::i18n::tr("Baseline syscall filter"), &crate::i18n::tr("Blocks kernel interfaces no desktop app needs (modules, BPF, perf, keyrings, io_uring, terminal injection). Individual apps can turn it off in their repair steps."));

    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Sandbox Check"))
        .build();
    switch(&g, "security.check_before_launch", &crate::i18n::tr("Check the sandbox before each start"), &crate::i18n::tr("Before an app starts, confirms that its sandbox shows your home and folders as SAM decided for this start and that the other settings it checks apply. Runs only when its settings, SAM or this computer changed since the last passing check, and takes about a second. A failed check stops the start."));
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Updates"))
        .description(tr("SAM goes online only when you ask: for update checks and updates. Each check asks the source an AppImage names (GitHub or the app's own server) whether a newer version is published."))
        .build();
    switch(
        &g,
        "updates.check_on_start",
        &crate::i18n::tr("Check for updates when SAM opens"),
        &crate::i18n::tr("At most once a day, for every sandboxed app. Otherwise only when you click Check on an app's page."),
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Dependency Detection"))
        .build();
    switch(
        &g,
        "dependencies.static_analysis",
        &crate::i18n::tr("Analyze AppImages when creating a sandbox"),
        &crate::i18n::tr("Inspects the bundled programs and libraries without running them."),
    );
    switch(
        &g,
        "dependencies.dynamic_fallback",
        &crate::i18n::tr("Allow diagnostic runs"),
        &crate::i18n::tr("Run an app once under strace to find missing resources (app → Troubleshooting → Diagnose missing resources)."),
    );
    switch(
        &g,
        "dependencies.automatic_low_risk_fixes",
        &crate::i18n::tr("Apply low-risk fixes automatically"),
        &crate::i18n::tr("Read-only system data such as fonts or themes found during a diagnostic run is granted without asking."),
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Unpacking"))
        .build();
    // Where new sandboxes are unpacked. Existing ones stay where they are
    // until they are unpacked again (Re-extract).
    let loc = util::str_of(&cfg, "extraction.location").to_string();
    let loc_text = |l: &str| {
        if l.trim().is_empty() {
            crate::i18n::trf(
                "Default: {folder}",
                &[("folder", &"~/.local/share/sam/extracted")],
            )
        } else {
            l.to_string()
        }
    };
    let row = adw::ActionRow::builder()
        .title(tr("Location"))
        .subtitle(esc(&format!(
            "{}\n{}",
            loc_text(&loc),
            crate::i18n::tr("New sandboxes are unpacked here; existing ones move when you unpack them again. Pick a folder no sandboxed app may write to.")
        )))
        .build();
    let choose = gtk::Button::builder()
        .icon_name("folder-open-symbolic")
        .tooltip_text(tr("Choose a folder"))
        .valign(gtk::Align::Center)
        .build();
    choose.add_css_class("flat");
    let reset = gtk::Button::builder()
        .icon_name("edit-undo-symbolic")
        .tooltip_text(tr("Back to the default folder"))
        .valign(gtk::Align::Center)
        .sensitive(!loc.trim().is_empty())
        .build();
    reset.add_css_class("flat");
    row.add_suffix(&choose);
    row.add_suffix(&reset);
    let set_loc = {
        let (w, row, reset) = (Rc::downgrade(app), row.clone(), reset.clone());
        move |value: String| {
            let Some(app) = w.upgrade() else { return };
            let (row, reset) = (row.clone(), reset.clone());
            glib::spawn_future_local(async move {
                app.set_config("extraction.location", &value, false).await;
                let now =
                    util::str_of(&app.state.borrow().config, "extraction.location").to_string();
                row.set_subtitle(&esc(&format!(
                    "{}\n{}",
                    loc_text(&now),
                    crate::i18n::tr(
                        "New sandboxes are unpacked here; existing ones move when you unpack them again. Pick a folder no sandboxed app may write to."
                    )
                )));
                reset.set_sensitive(!now.trim().is_empty());
            });
        }
    };
    let set_loc = Rc::new(set_loc);
    {
        let (w, set_loc) = (Rc::downgrade(app), set_loc.clone());
        choose.connect_clicked(move |_| {
            let Some(app) = w.upgrade() else { return };
            let set_loc = set_loc.clone();
            glib::spawn_future_local(async move {
                let d = gtk::FileDialog::builder()
                    .title(tr("Folder for unpacked AppImages"))
                    .modal(true)
                    .build();
                if let Ok(f) = d.select_folder_future(Some(&app.window)).await {
                    if let Some(p) = f.path() {
                        set_loc(p.to_string_lossy().into_owned());
                    }
                }
            });
        });
    }
    reset.connect_clicked(move |_| set_loc(String::new()));
    g.add(&row);
    switch(
        &g,
        "extraction.allow_fallback",
        &crate::i18n::tr("Offer to let the AppImage unpack itself when SAM cannot"),
        &crate::i18n::tr("Only used after asking you, and only inside a restricted sandbox."),
    );
    number(
        &g,
        "extraction.max_size_mb",
        &crate::i18n::tr("Maximum unpacked size (MiB)"),
        64.0,
        1048576.0,
        256.0,
    );
    number(
        &g,
        "extraction.max_files",
        &crate::i18n::tr("Maximum number of files"),
        1000.0,
        10000000.0,
        10000.0,
    );
    number(
        &g,
        "extraction.max_seconds",
        &crate::i18n::tr("Maximum unpacking time (s)"),
        10.0,
        7200.0,
        30.0,
    );
    pref.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title(tr("Diagnostics"))
        .build();
    number(
        &g,
        "diagnostics.keep_logs",
        &crate::i18n::tr("Launch logs to keep per app"),
        1.0,
        500.0,
        1.0,
    );
    pref.add(&g);
    page
}

// ---------------------------------------------------------------- presets

pub struct Presets {
    app: std::rc::Weak<App>,
    list: adw::PreferencesGroup,
    rows: RefCell<Vec<adw::ActionRow>>,
    presets: RefCell<Vec<Value>>,
}

pub fn presets(app: &Rc<App>) -> (adw::NavigationPage, Rc<dyn std::any::Any>) {
    let pref = adw::PreferencesPage::new();
    let header = adw::HeaderBar::new();
    let new_btn = gtk::Button::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text(tr("New preset"))
        .build();
    let import_btn = gtk::Button::builder()
        .icon_name("document-open-symbolic")
        .tooltip_text(tr("Import a preset"))
        .build();
    header.pack_start(&new_btn);
    header.pack_end(&import_btn);
    let list = adw::PreferencesGroup::builder()
        .title(tr("My Presets"))
        .description(tr("Sets of permissions you saved under a name. Apply one to an app from the menu of the preset."))
        .build();
    pref.add(&list);
    let page = page_with(&crate::i18n::tr("My Presets"), &pref, &header);
    let me = Rc::new(Presets {
        app: Rc::downgrade(app),
        list,
        rows: RefCell::default(),
        presets: RefCell::default(),
    });

    let w = Rc::downgrade(&me);
    new_btn.connect_clicked(move |_| {
        if let Some(me) = w.upgrade() {
            let Some(app) = me.app.upgrade() else { return };
            glib::spawn_future_local(async move {
                // A new preset starts from SAM's strictest settings.
                match app.backend.call(&["preset", "template"], None).await {
                    Ok(p) => me.edit(p, true),
                    Err(e) => app.report_error(&e),
                }
            });
        }
    });
    let w = Rc::downgrade(&me);
    import_btn.connect_clicked(move |_| {
        let Some(me) = w.upgrade() else { return };
        let Some(app) = me.app.upgrade() else { return };
        glib::spawn_future_local(async move {
            let d = gtk::FileDialog::builder()
                .title(tr("Import a preset"))
                .build();
            if let Ok(f) = d.open_future(Some(&app.window)).await {
                if let Some(p) = f.path() {
                    match app
                        .backend
                        .call(
                            &crate::backend::preset_args("import", &[], &[&p.to_string_lossy()]),
                            None,
                        )
                        .await
                    {
                        Ok(r) => app.toast(&crate::i18n::trf(
                            "Imported “{name}”",
                            &[("name", &util::str_of(&r, "name"))],
                        )),
                        Err(e) => app.report_error(&e),
                    }
                    me.reload();
                }
            }
        });
    });
    me.reload();
    (page, me)
}

impl Presets {
    fn reload(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let me = self.clone();
        glib::spawn_future_local(async move {
            match app.backend.call(&["preset", "list"], None).await {
                Ok(v) => {
                    *me.presets.borrow_mut() = v.as_array().cloned().unwrap_or_default();
                    me.render();
                }
                Err(e) => app.report_error(&e),
            }
        });
    }

    fn render(self: &Rc<Self>) {
        for r in self.rows.borrow_mut().drain(..) {
            self.list.remove(&r);
        }
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let apps = app.state.borrow().apps.clone();
        if self.presets.borrow().is_empty() {
            let row = adw::ActionRow::builder()
                .title(tr("You have no presets yet"))
                .subtitle(tr("Save the settings of an app on its page under “My Presets”, or create a new preset with the + button."))
                .build();
            self.list.add(&row);
            self.rows.borrow_mut().push(row);
        }
        for (i, p) in self.presets.borrow().iter().enumerate() {
            let row = adw::ActionRow::builder()
                .title(esc(util::str_of(p, "name")))
                .subtitle(esc(util::str_of(p, "description")))
                .activatable(true)
                .build();
            row.add_prefix(&gtk::Image::from_icon_name("document-edit-symbolic"));
            let risk = util::str_of(p, "risk");
            row.add_suffix(&util::badge(&util::risk_label(risk), util::risk_tone(risk)));

            // Row menu.
            let group = gio::SimpleActionGroup::new();
            let menu = gio::Menu::new();
            let apply_menu = gio::Menu::new();
            for a in &apps {
                let item = gio::MenuItem::new(Some(&util::plain(util::str_of(a, "name"))), None);
                item.set_action_and_target_value(
                    Some("row.apply"),
                    Some(&util::str_of(a, "id").to_variant()),
                );
                apply_menu.append_item(&item);
            }
            if !apps.is_empty() {
                menu.append_submenu(Some(&crate::i18n::tr("Apply to")), &apply_menu);
            }
            let edit = gio::Menu::new();
            edit.append(Some(&tr("Edit")), Some("row.edit"));
            edit.append(Some(&tr("Duplicate")), Some("row.duplicate"));
            edit.append(Some(&tr("Export…")), Some("row.export"));
            menu.append_section(None, &edit);
            let del = gio::Menu::new();
            del.append(Some(&tr("Delete")), Some("row.delete"));
            menu.append_section(None, &del);
            let w = Rc::downgrade(self);
            let act = |name: &str,
                       ty: Option<&glib::VariantTy>,
                       f: Box<dyn Fn(&Rc<Presets>, Option<String>)>| {
                let a = gio::SimpleAction::new(name, ty);
                let w = w.clone();
                a.connect_activate(move |_, param| {
                    if let Some(me) = w.upgrade() {
                        f(&me, param.and_then(|v| v.get::<String>()));
                    }
                });
                group.add_action(&a);
            };
            act(
                "apply",
                Some(glib::VariantTy::STRING),
                Box::new(move |me, id| me.apply(i, id.unwrap_or_default())),
            );
            act(
                "edit",
                None,
                Box::new(move |me, _| {
                    let p = me.presets.borrow()[i].clone();
                    me.edit(p, false)
                }),
            );
            act("duplicate", None, Box::new(move |me, _| me.duplicate(i)));
            act("export", None, Box::new(move |me, _| me.export(i)));
            act("delete", None, Box::new(move |me, _| me.delete(i)));
            row.insert_action_group("row", Some(&group));
            let mb = gtk::MenuButton::builder()
                .icon_name("view-more-symbolic")
                .tooltip_text(tr("More actions"))
                .menu_model(&menu)
                .valign(gtk::Align::Center)
                .build();
            mb.add_css_class("flat");
            row.add_suffix(&mb);
            let w = Rc::downgrade(self);
            row.connect_activated(move |_| {
                if let Some(me) = w.upgrade() {
                    let p = me.presets.borrow()[i].clone();
                    me.edit(p, false);
                }
            });
            self.list.add(&row);
            self.rows.borrow_mut().push(row);
        }
    }

    fn name(&self, i: usize) -> String {
        self.presets
            .borrow()
            .get(i)
            .map(|p| util::str_of(p, "name").to_string())
            .unwrap_or_default()
    }

    fn apply(self: &Rc<Self>, i: usize, app_id: String) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let name = self.name(i);
        glib::spawn_future_local(async move {
            app.apply_preset(&name, &app_id).await;
        });
    }

    fn duplicate(self: &Rc<Self>, i: usize) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let base = self.name(i);
        let names: Vec<String> = self
            .presets
            .borrow()
            .iter()
            .map(|p| util::str_of(p, "name").to_string())
            .collect();
        let mut name = crate::i18n::trf("{name} (copy)", &[("name", &base)]);
        let mut n = 2;
        while names.contains(&name) {
            name = crate::i18n::trf("{name} (copy {n})", &[("name", &base), ("n", &n)]);
            n += 1;
        }
        let me = self.clone();
        glib::spawn_future_local(async move {
            match app
                .backend
                .call(
                    &crate::backend::preset_args("duplicate", &[], &[&base, &name]),
                    None,
                )
                .await
            {
                Ok(_) => app.toast(&crate::i18n::trf("Created “{name}”", &[("name", &name)])),
                Err(e) => app.report_error(&e),
            }
            me.reload();
        });
    }

    fn export(self: &Rc<Self>, i: usize) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let name = self.name(i);
        glib::spawn_future_local(async move {
            let d = gtk::FileDialog::builder()
                .title(tr("Export preset"))
                .initial_name(format!("{name}.toml"))
                .build();
            if let Ok(f) = d.save_future(Some(&app.window)).await {
                if let Some(p) = f.path() {
                    match app
                        .backend
                        .call(
                            &crate::backend::preset_args(
                                "export",
                                &[],
                                &[&name, &p.to_string_lossy()],
                            ),
                            None,
                        )
                        .await
                    {
                        Ok(_) => app.toast(&tr("Exported")),
                        Err(e) => app.report_error(&e),
                    }
                }
            }
        });
    }

    fn delete(self: &Rc<Self>, i: usize) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let name = self.name(i);
        let me = self.clone();
        glib::spawn_future_local(async move {
            if window::confirm(
                &app.window,
                &crate::i18n::trf("Delete “{name}”?", &[("name", &name)]),
                &crate::i18n::tr("Apps that use this preset keep their current permissions."),
                &crate::i18n::tr("Delete"),
                true,
            )
            .await
            {
                if let Err(e) = app
                    .backend
                    .call(&crate::backend::preset_args("delete", &[], &[&name]), None)
                    .await
                {
                    app.report_error(&e);
                }
                me.reload();
            }
        });
    }

    fn edit(self: &Rc<Self>, preset: Value, is_new: bool) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let ed = PresetEditor::new(&app, self, preset, is_new);
        let page = ed.page.clone();
        app.show_page(&page, Some(ed));
    }
}

struct PresetEditor {
    page: adw::NavigationPage,
    preset: RefCell<Value>,
    editor: Rc<Editor>,
}

impl PresetEditor {
    fn new(app: &Rc<App>, list: &Rc<Presets>, preset: Value, is_new: bool) -> Rc<PresetEditor> {
        let catalog = app.state.borrow().catalog.clone();
        let editor = Editor::new(catalog, &app.window);
        let pref = adw::PreferencesPage::new();
        let header = adw::HeaderBar::new();
        let back = gtk::Button::builder()
            .icon_name("go-previous-symbolic")
            .tooltip_text(tr("Back to presets"))
            .build();
        header.pack_start(&back);
        let save = gtk::Button::builder().label(tr("Save")).build();
        save.add_css_class("suggested-action");
        header.pack_end(&save);
        let g = adw::PreferencesGroup::builder()
            .title(if is_new {
                crate::i18n::tr("New Preset")
            } else {
                crate::i18n::tr("Preset")
            })
            .build();
        let name = adw::EntryRow::builder()
            .title(tr("Name"))
            .text(util::str_of(&preset, "name"))
            .sensitive(is_new)
            .build();
        let desc = adw::EntryRow::builder()
            .title(tr("Description"))
            .text(util::str_of(&preset, "description"))
            .build();
        let notes = adw::EntryRow::builder()
            .title(tr("Compatibility notes"))
            .text(util::str_of(&preset, "compatibility_notes"))
            .build();
        g.add(&name);
        g.add(&desc);
        g.add(&notes);
        pref.add(&g);
        editor.add_to(&pref);
        let title = if is_new {
            crate::i18n::tr("New Preset")
        } else {
            util::str_of(&preset, "name").to_string()
        };
        let page = page_with(&title, &pref, &header);
        let me = Rc::new(PresetEditor {
            page,
            preset: RefCell::new(preset),
            editor,
        });
        me.refresh(app);

        let (w, wa) = (Rc::downgrade(&me), Rc::downgrade(app));
        me.editor.connect_edited(move |p| {
            if let (Some(me), Some(app)) = (w.upgrade(), wa.upgrade()) {
                me.preset.borrow_mut()["permissions"] = p;
                me.refresh(&app);
            }
        });
        let (wl, wa) = (Rc::downgrade(list), Rc::downgrade(app));
        back.connect_clicked(move |_| {
            if let (Some(_), Some(app)) = (wl.upgrade(), wa.upgrade()) {
                app.show_section("presets");
            }
        });
        let (w, wa) = (Rc::downgrade(&me), Rc::downgrade(app));
        save.connect_clicked(move |_| {
            let (Some(me), Some(app)) = (w.upgrade(), wa.upgrade()) else {
                return;
            };
            let mut p = me.preset.borrow().clone();
            p["name"] = name.text().trim().into();
            p["description"] = desc.text().trim().into();
            p["compatibility_notes"] = notes.text().trim().into();
            if util::str_of(&p, "name").is_empty() {
                app.toast(&tr("Give the preset a name"));
                return;
            }
            glib::spawn_future_local(async move {
                match app
                    .backend
                    .call(&["preset", "put"], Some(p.to_string()))
                    .await
                {
                    Ok(_) => {
                        app.toast(&crate::i18n::trf(
                            "Preset “{name}” saved",
                            &[("name", &util::str_of(&p, "name"))],
                        ));
                        app.show_section("presets");
                    }
                    Err(e) => app.report_error(&e),
                }
            });
        });
        me
    }

    fn refresh(self: &Rc<Self>, app: &Rc<App>) {
        let perms = self.preset.borrow().get("permissions").cloned();
        self.editor.set_data(perms.clone(), None, None);
        let (ed, app) = (self.editor.clone(), app.clone());
        glib::spawn_future_local(async move {
            if let Some(p) = perms {
                if let Ok(ev) = app.backend.call(&["evaluate"], Some(p.to_string())).await {
                    ed.set_evaluation(Some(ev));
                }
            }
        });
    }
}

// ---------------------------------------------------------------- diagnostics

pub fn diagnostics(app: &Rc<App>) -> adw::NavigationPage {
    let pref = adw::PreferencesPage::new();
    let header = adw::HeaderBar::new();
    let refresh = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text(tr("Check again"))
        .build();
    let report = gtk::Button::builder()
        .icon_name("edit-copy-symbolic")
        .tooltip_text(tr("Copy a redacted bug report"))
        .build();
    header.pack_end(&refresh);
    header.pack_end(&report);
    let system = adw::PreferencesGroup::builder()
        .title(tr("System"))
        .description(tr("What SAM needs from this computer."))
        .build();
    pref.add(&system);
    let maint = adw::PreferencesGroup::builder()
        .title(tr("Maintenance"))
        .build();
    pref.add(&maint);
    let page = page_with(&crate::i18n::tr("Diagnostics"), &pref, &header);

    let rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::default();
    let load = {
        let (w, system, rows) = (Rc::downgrade(app), system.clone(), rows.clone());
        move || {
            let (Some(app), system, rows) = (w.upgrade(), system.clone(), rows.clone()) else {
                return;
            };
            glib::spawn_future_local(async move {
                match app.backend.call(&["doctor"], None).await {
                    Ok(r) => {
                        for row in rows.borrow_mut().drain(..) {
                            system.remove(&row);
                        }
                        for c in r
                            .get("checks")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default()
                        {
                            let status = util::str_of(&c, "status");
                            let mut sub = esc(util::str_of(&c, "detail"));
                            if let Some(h) = c.get("hint").and_then(Value::as_str) {
                                sub.push_str(&format!("\n<i>→ {}</i>", esc(h)));
                            }
                            let row = adw::ActionRow::builder()
                                .title(esc(util::str_of(&c, "label")))
                                .subtitle(sub)
                                .build();
                            let (icon, class) = match status {
                                "ok" => ("object-select-symbolic", "success"),
                                "info" => ("dialog-information-symbolic", "dim-label"),
                                "warn" => ("dialog-warning-symbolic", "warning"),
                                _ => ("dialog-error-symbolic", "error"),
                            };
                            let img = gtk::Image::from_icon_name(icon);
                            img.add_css_class(class);
                            row.add_prefix(&img);
                            system.add(&row);
                            rows.borrow_mut().push(row);
                        }
                    }
                    Err(e) => app.report_error(&e),
                }
            });
        }
    };
    load();
    refresh.connect_clicked(move |_| load());
    let w = Rc::downgrade(app);
    report.connect_clicked(move |_| {
        let Some(app) = w.upgrade() else { return };
        glib::spawn_future_local(async move {
            match app.backend.call(&["report"], None).await {
                Ok(r) => {
                    app.window.clipboard().set_text(util::str_of(&r, "report"));
                    app.toast(&tr("Redacted report copied"));
                }
                Err(e) => app.report_error(&e),
            }
        });
    });

    let button = |title: &str, icon: &str, f: Box<dyn Fn(Rc<App>)>| {
        let row = adw::ActionRow::builder()
            .title(title)
            .activatable(true)
            .build();
        row.add_prefix(&gtk::Image::from_icon_name(icon));
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let w = Rc::downgrade(app);
        row.connect_activated(move |_| {
            if let Some(app) = w.upgrade() {
                f(app);
            }
        });
        maint.add(&row);
    };
    button(
        &crate::i18n::tr("Check all AppImages for changes"),
        "view-refresh-symbolic",
        Box::new(|app| {
            glib::spawn_future_local(async move {
                let r = app.backend.call(&["refresh", "--deep"], None).await;
                app.refresh_apps().await;
                if let Ok(r) = r {
                    app.toast(&changes_found(&r));
                }
            });
        }),
    );
    button(
        &crate::i18n::tr("Remove unused unpacked copies"),
        "edit-clear-all-symbolic",
        Box::new(|app| {
            glib::spawn_future_local(async move {
                if let Ok(r) = app.backend.call(&["cleanup"], None).await {
                    let n = r.as_array().map(Vec::len).unwrap_or(0);
                    app.toast(&crate::i18n::trn(
                        "Removed {n} unused unpacked copy",
                        "Removed {n} unused unpacked copies",
                        n as u64,
                        &[],
                    ));
                }
            });
        }),
    );
    // Space used by the sandboxed apps, biggest first.
    let space = adw::ActionRow::builder()
        .title(tr("Disk space of sandboxed apps"))
        .subtitle(tr("Checking…"))
        .build();
    space.add_prefix(&gtk::Image::from_icon_name("drive-harddisk-symbolic"));
    maint.add(&space);
    {
        let (w, row) = (Rc::downgrade(app), space.clone());
        glib::spawn_future_local(async move {
            let Some(app) = w.upgrade() else { return };
            if let Ok(v) = app.backend.call(&["space"], None).await {
                let mut apps = v
                    .get("apps")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                apps.sort_by_key(|a| {
                    std::cmp::Reverse(util::get(a, "total").and_then(Value::as_u64).unwrap_or(0))
                });
                let total = util::get(&v, "total").and_then(Value::as_u64).unwrap_or(0);
                let top: Vec<String> = apps
                    .iter()
                    .take(3)
                    .map(|a| {
                        format!(
                            "{} {}",
                            util::plain(util::str_of(a, "name")),
                            glib::format_size(
                                util::get(a, "total").and_then(Value::as_u64).unwrap_or(0)
                            )
                        )
                    })
                    .collect();
                row.set_subtitle(&esc(&if apps.is_empty() {
                    crate::i18n::tr("No sandboxed apps.")
                } else {
                    crate::i18n::trn(
                        "{size} for {n} app. Largest: {largest}. Free space from an app's page → Details.",
                        "{size} for {n} apps. Largest: {largest}. Free space from an app's page → Details.",
                        apps.len() as u64,
                        &[("size", &glib::format_size(total)), ("largest", &top.join(", "))],
                    )
                }));
            }
        });
    }
    // What apps without a record left behind: data kept when sandboxes were
    // removed with "Keep the app's settings and files", and the files of an
    // app whose record was deleted (`cleanup --data`).
    let leftover = adw::ActionRow::builder()
        .title(tr("Data of removed sandboxes"))
        .subtitle(tr("Checking…"))
        .activatable(true)
        .name("leftover-data")
        .build();
    leftover.add_prefix(&gtk::Image::from_icon_name("user-trash-symbolic"));
    let leftover_btn = gtk::Button::builder()
        .label(tr("Delete"))
        .valign(gtk::Align::Center)
        .sensitive(false)
        .build();
    leftover_btn.add_css_class("destructive-action");
    leftover.add_suffix(&leftover_btn);
    leftover.set_activatable_widget(Some(&leftover_btn));
    maint.add(&leftover);
    let load_leftover = {
        let (w, row, btn) = (Rc::downgrade(app), leftover.clone(), leftover_btn.clone());
        move || {
            let (Some(app), row, btn) = (w.upgrade(), row.clone(), btn.clone()) else {
                return;
            };
            glib::spawn_future_local(async move {
                match app
                    .backend
                    .call(&["cleanup", "--data", "--list"], None)
                    .await
                {
                    Ok(r) => {
                        let n = r
                            .get("apps")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        let total = util::get(&r, "total").and_then(Value::as_u64).unwrap_or(0);
                        row.set_subtitle(&if n == 0 {
                            crate::i18n::tr("Nothing left behind.")
                        } else {
                            // Says nothing of a new sandbox using them: only
                            // data kept by SAM's own removal goes back to the
                            // same AppImage, not that of an app whose record
                            // was deleted by hand (review of the format floor).
                            crate::i18n::trn(
                                "Settings and files of {n} app whose sandbox was removed: {size}.",
                                "Settings and files of {n} apps whose sandbox was removed: {size}.",
                                n as u64,
                                &[("size", &glib::format_size(total))],
                            )
                        });
                        btn.set_sensitive(n > 0);
                    }
                    Err(e) => row.set_subtitle(&esc(&e)),
                }
            });
        }
    };
    load_leftover();
    let w = Rc::downgrade(app);
    let reload = load_leftover.clone();
    leftover_btn.connect_clicked(move |_| {
        let Some(app) = w.upgrade() else { return };
        let reload = reload.clone();
        glib::spawn_future_local(async move {
            if !window::confirm(
                &app.window,
                &crate::i18n::tr("Delete Data of Removed Sandboxes?"),
                &crate::i18n::tr("The settings, logins and saved files of apps whose sandbox was removed are deleted, with their writable app folders and logs, the earlier versions their updates kept, their icons, SAM's second copies of their menu entries and the copies of their records SAM kept before moving them to a newer format. This cannot be undone."),
                &crate::i18n::tr("Delete"),
                true,
            )
            .await
            {
                return;
            }
            // Confirmed in the dialog above; the command line needs --yes.
            match app.backend.call(&["cleanup", "--data", "--yes"], None).await {
                Ok(r) => {
                    app.toast(&crate::i18n::trf("Deleted {size}", &[("size", &glib::format_size(util::get(&r, "total").and_then(Value::as_u64).unwrap_or(0)))]))
                }
                Err(e) => app.report_error(&e),
            }
            reload();
        });
    });

    let cli = adw::ActionRow::builder()
        .title(tr("Command line"))
        .subtitle(esc(&app.backend.cli.to_string_lossy()))
        .subtitle_selectable(true)
        .build();
    cli.add_css_class("property");
    maint.add(&cli);
    page
}

/// What the window says after *Check all AppImages for changes*, from the
/// list `refresh` gives: how many apps changed or are missing, and how many
/// SAM could not check because their record changed while it looked
/// (`changed-meanwhile`). That all AppImages are unchanged only when every
/// app was checked and none changed.
fn changes_found(items: &Value) -> String {
    let count = |statuses: &[&str]| {
        items
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|i| statuses.contains(&util::str_of(i, "status")))
                    .count()
            })
            .unwrap_or(0)
    };
    let (changed, not_checked) = (count(&["stale", "missing"]), count(&["changed-meanwhile"]));
    let mut said = Vec::new();
    if changed > 0 {
        said.push(crate::i18n::trn(
            "{n} app changed or is missing.",
            "{n} apps changed or are missing.",
            changed as u64,
            &[],
        ));
    }
    if not_checked > 0 {
        said.push(crate::i18n::trn(
            "SAM could not check {n} app: it changed while SAM looked at it.",
            "SAM could not check {n} apps: they changed while SAM looked at them.",
            not_checked as u64,
            &[],
        ));
    }
    if said.is_empty() {
        crate::i18n::tr("All AppImages are unchanged")
    } else {
        said.join(" ")
    }
}

#[cfg(test)]
mod tests {
    /// After *Check all AppImages for changes* the window says that all
    /// AppImages are unchanged only when every app was checked: an app SAM
    /// could not check, because its record changed while SAM looked at it,
    /// is counted, also beside changed ones. Before, such an app was left out
    /// of the check's list, and the window said all were unchanged.
    #[test]
    fn the_window_never_calls_an_app_it_could_not_check_unchanged() {
        let items = |statuses: &[&str]| -> serde_json::Value {
            statuses
                .iter()
                .map(|s| serde_json::json!({"id": "appimage-x-1", "status": s}))
                .collect()
        };
        let all_fine = "All AppImages are unchanged";
        assert_eq!(
            super::changes_found(&items(&["unchanged", "touched"])),
            all_fine
        );
        assert_eq!(
            super::changes_found(&items(&["unchanged", "changed-meanwhile"])),
            "SAM could not check 1 app: it changed while SAM looked at it."
        );
        assert_eq!(
            super::changes_found(&items(&["stale", "changed-meanwhile", "changed-meanwhile"])),
            "1 app changed or is missing. SAM could not check 2 apps: they changed while SAM looked at them."
        );
    }

    /// Turning Landlock or the syscall filter off for every app asks
    /// first; turning them on, and every other preference, does not
    /// (audit G-F11).
    #[test]
    fn turning_a_protection_off_for_every_app_asks_first() {
        let d = sam_core::config::Config::default().security;
        // Both protect every sandbox unless turned off.
        assert!(d.experimental_landlock && d.baseline_seccomp);
        for key in [
            "security.experimental_landlock",
            "security.baseline_seccomp",
        ] {
            assert!(super::weakening(key, false).is_some(), "{key} off");
            assert!(super::weakening(key, true).is_none(), "{key} on");
        }
        for key in [
            "security.check_before_launch",
            "security.warn_x11",
            "general.desktop_integration",
            "updates.check_on_start",
        ] {
            assert!(super::weakening(key, false).is_none(), "{key}");
        }
    }

    /// The window asks before exactly the switches sam-core's rule names
    /// (the ones `config set` refuses without `--yes`), and confirms the
    /// change for the command line exactly when it asked: without the
    /// `--yes` the command line refuses it, with one it never asked about
    /// the window would turn a protection off unasked.
    #[test]
    fn the_window_confirms_turning_a_protection_off_exactly_when_it_asked() {
        use sam_core::config::{Config, PROTECTIONS};
        // Every setting there is, by its key (security.baseline_seccomp).
        fn keys(v: &serde_json::Value, at: &str, out: &mut Vec<String>) {
            for (k, val) in v.as_object().into_iter().flatten() {
                let key = if at.is_empty() {
                    k.clone()
                } else {
                    format!("{at}.{k}")
                };
                if val.is_object() {
                    keys(val, &key, out);
                } else {
                    out.push(key);
                }
            }
        }
        let defaults = Config::default();
        let mut all = Vec::new();
        keys(&serde_json::to_value(&defaults).unwrap(), "", &mut all);
        for key in PROTECTIONS {
            assert!(all.iter().any(|k| k == key), "{key} is a setting");
            // On unless turned off, so turning it off is a change.
            assert_eq!(
                defaults.get_key(key).unwrap(),
                serde_json::json!(true),
                "{key}"
            );
        }
        // The window's list is the rule's: it asks for these and no other.
        for key in &all {
            assert_eq!(
                super::weakening(key, false).is_some(),
                PROTECTIONS.contains(&key.as_str()),
                "{key}"
            );
        }
        for key in &all {
            for on in [false, true] {
                let value = if on { "true" } else { "false" };
                let asked = super::weakening(key, on).is_some();
                let args = crate::window::config_set_args(key, value, asked);
                assert_eq!(&args[..4], ["config", "set", key.as_str(), value]);
                assert_eq!(args.iter().any(|a| a == "--yes"), asked, "{args:?}");
                // What the window confirms is what the command line asks
                // a yes for, judged on the stored settings.
                let mut new = defaults.clone();
                if new.set_key(key, value).is_ok() {
                    assert_eq!(
                        asked,
                        !defaults.protections_turned_off(&new).is_empty(),
                        "{args:?}"
                    );
                }
            }
        }
    }
}
