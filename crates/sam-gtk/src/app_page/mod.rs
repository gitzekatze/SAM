// SPDX-License-Identifier: GPL-3.0-or-later
//! Right column for one AppImage: a pinned header with the app and its main
//! button (Launch, or Create Sandbox), then every setting, always visible.
//! Without a sandbox yet, the settings are SAM's recommendation and can be
//! adjusted before the sandbox is created.

use crate::i18n::tr;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::{gio, glib};
use serde_json::Value;

use crate::perms::Editor;
use crate::util::{self, esc};
use crate::window::{self, App};

mod data;
mod hero;
mod render;
mod wiring;

/// How long "Test start" lets the app run.
const TEST_SECONDS: u64 = 8;

pub struct AppPage {
    pub page: adw::NavigationPage,
    app: Weak<App>,
    app_id: String,
    path: String,
    info: RefCell<Option<Value>>,
    preview: RefCell<Option<Value>>,
    pending: RefCell<Option<Value>>,
    hide_duplicates: Cell<bool>,
    // Header.
    icon_slot: gtk::Box,
    title: gtk::Label,
    subtitle: gtk::Label,
    status_badge: gtk::Label,
    state_badge: gtk::Label,
    /// The permission tags, the same as on the Permissions page.
    tags_box: gtk::Box,
    sandbox_badge: gtk::Label,
    main_button: gtk::Button,
    remove_button: gtk::Button,
    menu_button: gtk::MenuButton,
    /// While a sandbox is being created: step, bar and details.
    progress: CreationProgress,
    /// "<App> is running. Changed settings apply the next time it starts."
    running_banner: adw::Banner,
    /// The page checks every few seconds whether the app still runs.
    watching: std::cell::Cell<bool>,
    // Content.
    content: adw::PreferencesPage,
    editor: Rc<Editor>,
    notices: adw::PreferencesGroup,
    /// One place for advice: what went wrong, the repair switches, hints
    /// and the warning about unsandboxed menu entries.
    hints: adw::PreferencesGroup,
    files_row: adw::ActionRow,
    findings: adw::PreferencesGroup,
    /// "This AppImage can still be started without its sandbox …".
    dup_row: adw::ActionRow,
    preset_group: adw::PreferencesGroup,
    save_preset_row: adw::EntryRow,
    presets: RefCell<Vec<Value>>,
    launch_group: adw::PreferencesGroup,
    args_row: gtk::ListBoxRow,
    args_chips: gtk::FlowBox,
    args_entry: gtk::Entry,
    args_add: gtk::Button,
    compat_row: adw::ActionRow,
    compat_switch: gtk::Switch,
    compat_badge: gtk::Label,
    sam_menu_row: adw::ActionRow,
    sam_menu_switch: gtk::Switch,
    hide_row: adw::ActionRow,
    hide_switch: gtk::Switch,
    menu_state: RefCell<Option<Value>>,
    check_group: adw::PreferencesGroup,
    check_summary: adw::ActionRow,
    check_button: gtk::Button,
    check_badge: gtk::Label,
    check_rows: RefCell<Vec<gtk::Widget>>,
    check_report: RefCell<Option<Value>>,
    /// For an AppImage without a sandbox: the settings the last check tested.
    check_settings: RefCell<Option<Value>>,
    /// Results of "Check the setup" and "Test start" in this session.
    setup_report: RefCell<Option<Value>>,
    test_result: RefCell<Option<Value>>,
    trouble: adw::PreferencesGroup,
    details: adw::PreferencesGroup,
    command_group: adw::PreferencesGroup,
    command_view: gtk::TextView,
    log_group: adw::PreferencesGroup,
    log_view: gtk::TextView,
    log_drop: gtk::DropDown,
    log_files: RefCell<Vec<Value>>,
    /// Saves run one after another; only the newest pending one is sent.
    saving: Cell<bool>,
    queued: RefCell<Option<Value>>,
    /// The settings as last loaded or saved: each change is sent as the
    /// difference from these, so a change made elsewhere meanwhile stays
    /// (audit G-F4).
    saved: RefCell<Option<Value>>,
    dynamic_rows: RefCell<Vec<(adw::PreferencesGroup, gtk::Widget)>>,
    updating: Cell<bool>,
}

impl AppPage {
    pub fn new(app: &Rc<App>, app_id: &str, path: &str) -> Rc<AppPage> {
        let catalog = app.state.borrow().catalog.clone();
        let editor = Editor::new(catalog, &app.window);
        editor.set_own_tmp_folder(Some(
            sam_core::places::own_tmp_folder(app_id)
                .to_string_lossy()
                .into_owned(),
        ));

        // ---- header bar + pinned app header
        let view = adw::ToolbarView::new();
        let header = adw::HeaderBar::builder().show_title(false).build();
        let menu_button = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .tooltip_text(tr("More"))
            .build();
        header.pack_end(&menu_button);
        view.add_top_bar(&header);

        // The icon, the column with the name and labels, then the buttons:
        // hero.rs lays them out and puts the buttons side by side only in
        // a wide header.
        let hero = hero::header_box();
        hero.set_margin_start(24);
        hero.set_margin_end(24);
        hero.set_margin_top(4);
        hero.set_margin_bottom(14);
        hero.add_css_class("sam-hero");
        let icon_slot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        // Icon, title and buttons line up at the top.
        icon_slot.set_valign(gtk::Align::Start);
        hero.append(&icon_slot);
        let meta = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .hexpand(true)
            .valign(gtk::Align::Start)
            .build();
        let title = gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build();
        title.add_css_class("title-1");
        let subtitle = gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::Middle)
            .build();
        subtitle.add_css_class("caption");
        subtitle.add_css_class("dim-label");
        // Wraps onto a second line when the column is narrow.
        let badges = util::wrap_box(6, 6);
        badges.set_margin_top(4);
        let status_badge = util::badge("", "neutral");
        let state_badge = util::badge("", "warn");
        state_badge.set_visible(false);
        let sandbox_badge = util::badge("Bubblewrap", "blue");
        let check_badge = util::badge("", "good");
        badges.append(&status_badge);
        badges.append(&state_badge);
        badges.append(&sandbox_badge);
        badges.append(&check_badge);
        // Each label is shown whole wherever the column has room for it;
        // only one wider than the whole column is cut short with "…", so
        // the header never needs more width than its column has, whatever
        // the language or the fonts.
        for b in [&status_badge, &state_badge, &sandbox_badge, &check_badge] {
            b.set_ellipsize(gtk::pango::EllipsizeMode::End);
        }
        // The labels are not controls: none takes the keyboard focus.
        badges.set_can_focus(false);
        meta.append(&title);
        meta.append(&subtitle);
        meta.append(&badges);
        // What the app may access, in the words of the switches below.
        let tags_box = util::wrap_box(6, 6);
        tags_box.set_margin_top(2);
        meta.append(&tags_box);
        hero.append(&meta);
        // The trash button, Test and Launch (or Create Sandbox): side by
        // side in a wide header, one above the other in a narrow one. The
        // trash button stays away from Launch, so it is not hit by mistake.
        let check_button = gtk::Button::builder()
            .child(&button_content("security-high-symbolic", &crate::i18n::tr("Test")))
            .tooltip_text(tr("Test the sandbox: confirm from inside that it shows your home and folders as SAM decided and that the other settings it checks apply, then start the app for a few seconds to see that it runs"))
            .name("check-button")
            .build();
        check_button.add_css_class("pill");
        let main_button = gtk::Button::builder().name("main-button").build();
        main_button.add_css_class("suggested-action");
        main_button.add_css_class("pill");
        let remove_button = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .tooltip_text(tr(
                "Remove the sandbox. SAM asks first; the AppImage file is kept.",
            ))
            .name("remove-button")
            .build();
        remove_button.add_css_class("sam-trash");
        // The trash button, Test and Launch have the same height.
        let same_height = gtk::SizeGroup::new(gtk::SizeGroupMode::Vertical);
        same_height.add_widget(&remove_button);
        same_height.add_widget(&check_button);
        same_height.add_widget(&main_button);
        hero.append(&remove_button);
        hero.append(&check_button);
        hero.append(&main_button);
        view.add_top_bar(&hero);
        let progress = CreationProgress::new();
        view.add_top_bar(&progress.panel);
        let running_banner = adw::Banner::new("");
        view.add_top_bar(&running_banner);

        // ---- settings
        let pref = adw::PreferencesPage::new();
        pref.add_css_class("sam-wide");
        let notices = adw::PreferencesGroup::new();
        let hints = adw::PreferencesGroup::builder()
            .title(tr("Advice"))
            .description(tr(
                "What can stop this app from working in its sandbox, and how to fix it. Fixes are switches: each says what protection it costs, and you can switch it off again.",
            ))
            .build();
        let dup_row = adw::ActionRow::builder()
            .title(tr("This AppImage can also start without its sandbox"))
            .visible(false)
            .build();
        dup_row.add_prefix(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
        let dup_hide = gtk::Button::builder()
            .label(tr("Hide It"))
            .valign(gtk::Align::Center)
            .tooltip_text(tr(
                "Hide the other menu entries that start this AppImage without a sandbox",
            ))
            .build();
        dup_row.add_suffix(&dup_hide);
        hints.add(&dup_row);
        let findings = adw::PreferencesGroup::builder()
            .title(tr("What Went Wrong Last Time"))
            .build();
        let preset_group = adw::PreferencesGroup::builder()
            .title(tr("My Presets"))
            .description(tr("Save these settings under a name to use them for other apps. Apply and edit your presets from the main menu → My Presets."))
            .build();
        let save_preset_row = adw::EntryRow::builder()
            .title(tr("Name for the new preset"))
            .show_apply_button(true)
            .name("save-preset")
            .build();
        preset_group.add(&save_preset_row);
        pref.add(&notices);
        // What went wrong comes first: after a failed start it holds the fix
        // (and stays hidden otherwise).
        pref.add(&findings);
        pref.add(&hints);
        editor.add_to(&pref);

        // Launching: how SAM starts this app.
        let launch_group = adw::PreferencesGroup::builder()
            .title(tr("Launching"))
            .description(tr("How SAM starts this app."))
            .build();
        let (args_row, args_chips, args_entry, args_add) = chip_editor(
            &crate::i18n::tr("Launch arguments"),
            "Passed to the app every time it starts, e.g. --no-sandbox for Electron apps that cannot start their own sandbox.",
            "Argument, e.g. --disable-gpu",
        );
        // Where the app keeps what it saved outside the granted folders.
        let files_row = adw::ActionRow::builder()
            .title(tr("Files This App Saved"))
            .build();
        files_row.add_prefix(&gtk::Image::from_icon_name("folder-open-symbolic"));
        let files_open = gtk::Button::builder()
            .label(tr("Open"))
            .valign(gtk::Align::Center)
            .tooltip_text(tr("Open the app's private folder in the file manager"))
            .build();
        files_row.add_suffix(&files_open);
        launch_group.add(&files_row);
        launch_group.add(&args_row);
        let compat_row = adw::ActionRow::builder()
            .title(tr("Compatibility mode"))
            .build();
        let compat_badge = util::badge(&crate::i18n::tr("High risk"), "bad");
        compat_badge.set_visible(false);
        let compat_switch = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .name("compat-switch")
            .build();
        compat_row.add_suffix(&compat_badge);
        compat_row.add_suffix(&compat_switch);
        compat_row.set_activatable_widget(Some(&compat_switch));
        launch_group.add(&compat_row);
        pref.add(&launch_group);

        // Menu entries: SAM's own, and other tools' entries for this AppImage.
        let menu_group = adw::PreferencesGroup::builder()
            .title(tr("Menu Entries"))
            .description(tr("How this app appears in your application menu."))
            .build();
        let sam_menu_row = adw::ActionRow::builder()
            .title(tr("Menu entry from SAM"))
            .build();
        let sam_menu_switch = gtk::Switch::builder().valign(gtk::Align::Center).build();
        sam_menu_row.add_suffix(&sam_menu_switch);
        sam_menu_row.set_activatable_widget(Some(&sam_menu_switch));
        let hide_row = adw::ActionRow::builder()
            .title(tr("Hide other menu entries for this AppImage"))
            .build();
        let hide_switch = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .name("hide-switch")
            .build();
        hide_row.add_suffix(&hide_switch);
        hide_row.set_activatable_widget(Some(&hide_switch));
        menu_group.add(&sam_menu_row);
        menu_group.add(&hide_row);
        pref.add(&menu_group);
        // Saving a preset is for later: it comes after every setting, so a
        // first look at an app starts with what it may do.
        pref.add(&preset_group);

        // Sandbox check: start the sandbox with a probe and confirm what it
        // shows and the settings it checks (function 20).
        let check_group = adw::PreferencesGroup::builder()
            .title(tr("Test"))
            .description(tr("Starts this app's sandbox with a test program instead of the app and confirms from inside that it shows your home and folders as SAM decided for this start, never more than your settings and SAM's own rules allow, and that the network, display, sound, device, D-Bus, socket, environment and protection-layer settings apply. The check changes none of your files."))
            .build();
        let check_summary = adw::ActionRow::builder()
            .title(tr("Not checked yet"))
            .build();
        check_summary.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));
        check_group.add(&check_summary);
        pref.add(&check_group);

        let trouble = adw::PreferencesGroup::builder()
            .title(tr("Troubleshooting"))
            .description(tr(
                "When the app does not start or does not work as expected.",
            ))
            .build();
        let details = adw::PreferencesGroup::builder()
            .title(tr("Details"))
            .build();
        let command_group = adw::PreferencesGroup::builder()
            .title(tr("Sandbox Command"))
            .description(tr("The Bubblewrap command SAM runs for this app."))
            .build();
        let command_view = mono_view();
        command_group.add(&framed(&command_view, 120));
        let copy_cmd = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text(tr("Copy"))
            .valign(gtk::Align::Center)
            .build();
        copy_cmd.add_css_class("flat");
        command_group.set_header_suffix(Some(&copy_cmd));
        let log_group = adw::PreferencesGroup::builder()
            .title(tr("Logs"))
            .description(tr("Unpacking, detection and start logs."))
            .build();
        let log_view = mono_view();
        log_group.add(&framed(&log_view, 260));
        let log_buttons = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let refresh_log = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(tr("Refresh"))
            .valign(gtk::Align::Center)
            .build();
        let copy_log = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text(tr("Copy"))
            .valign(gtk::Align::Center)
            .build();
        refresh_log.add_css_class("flat");
        copy_log.add_css_class("flat");
        let log_drop = gtk::DropDown::from_strings(&[crate::i18n::tr("No logs yet").as_str()]);
        log_drop.set_valign(gtk::Align::Center);
        log_drop.set_widget_name("log-picker");
        log_drop.set_tooltip_text(Some(&crate::i18n::tr("Which log to show")));
        log_buttons.append(&log_drop);
        log_buttons.append(&refresh_log);
        log_buttons.append(&copy_log);
        log_group.set_header_suffix(Some(&log_buttons));
        pref.add(&trouble);
        pref.add(&details);
        pref.add(&command_group);
        pref.add(&log_group);
        view.set_content(Some(&pref));

        let page = adw::NavigationPage::builder()
            .title(tr("App"))
            .child(&view)
            .build();
        let me = Rc::new(AppPage {
            page,
            app: Rc::downgrade(app),
            app_id: app_id.to_string(),
            path: path.to_string(),
            info: RefCell::new(None),
            preview: RefCell::new(None),
            pending: RefCell::new(None),
            hide_duplicates: Cell::new(true),
            icon_slot,
            title,
            subtitle,
            status_badge,
            state_badge,
            tags_box,
            sandbox_badge,
            main_button,
            remove_button,
            menu_button,
            progress,
            running_banner,
            watching: std::cell::Cell::new(false),
            content: pref.clone(),
            editor,
            notices,
            hints,
            findings,
            dup_row,
            preset_group,
            save_preset_row,
            presets: RefCell::new(Vec::new()),
            check_group,
            check_summary,
            check_button,
            check_badge,
            check_rows: RefCell::new(Vec::new()),
            check_report: RefCell::new(None),
            check_settings: RefCell::new(None),
            setup_report: RefCell::new(None),
            test_result: RefCell::new(None),
            launch_group,
            files_row,
            args_row,
            args_chips,
            args_entry,
            args_add,
            compat_row,
            compat_switch,
            compat_badge,
            sam_menu_row,
            sam_menu_switch,
            hide_row,
            hide_switch,
            menu_state: RefCell::new(None),
            trouble,
            details,
            command_group,
            command_view,
            log_group,
            log_view,
            log_drop,
            log_files: RefCell::new(Vec::new()),
            saving: Cell::new(false),
            queued: RefCell::new(None),
            saved: RefCell::new(None),
            dynamic_rows: RefCell::new(Vec::new()),
            updating: Cell::new(false),
        });
        for (btn, view) in [(&copy_cmd, &me.command_view), (&copy_log, &me.log_view)] {
            let (w, view) = (Rc::downgrade(&me), view.clone());
            btn.connect_clicked(move |_| {
                let Some(app) = w.upgrade().and_then(|m| m.app()) else {
                    return;
                };
                let b = view.buffer();
                app.window
                    .clipboard()
                    .set_text(&b.text(&b.start_iter(), &b.end_iter(), false));
                app.toast(&tr("Copied"));
            });
        }
        let w = Rc::downgrade(&me);
        refresh_log.connect_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                glib::spawn_future_local(async move { me.load_log_list().await });
            }
        });
        me.wire();
        let w = Rc::downgrade(&me);
        files_open.connect_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                me.open_private_folder();
            }
        });
        let w = Rc::downgrade(&me);
        dup_hide.connect_clicked(move |_| {
            let Some(me) = w.upgrade() else { return };
            let Some(app) = me.app() else { return };
            glib::spawn_future_local(async move {
                match app.backend.call(&["menu", "hide", &me.app_id], None).await {
                    Ok(_) => app.toast(&tr(
                        "The other menu entries are hidden; the app now starts only in its sandbox",
                    )),
                    Err(e) => app.report_error(&e),
                }
                me.reload();
            });
        });
        me.render();
        me.reload();
        me
    }

    fn sandboxed(&self) -> bool {
        !self.app_id.is_empty()
    }

    fn app(&self) -> Option<Rc<App>> {
        self.app.upgrade()
    }

    fn entry(&self) -> Option<Value> {
        self.info
            .borrow()
            .as_ref()
            .and_then(|i| i.get("entry").cloned())
    }

    fn found(&self) -> Option<Value> {
        let app = self.app()?;
        let path = if self.sandboxed() {
            self.entry()
                .map(|e| util::str_of(&e, "source_path").to_string())
                .unwrap_or_default()
        } else {
            self.path.clone()
        };
        let st = app.state.borrow();
        st.discovered
            .iter()
            .find(|d| util::str_of(d, "path") == path)
            .cloned()
    }

    fn name(&self) -> String {
        if self.sandboxed() {
            self.info
                .borrow()
                .as_ref()
                .map(|i| util::str_of(i, "app.name").to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.app_id.clone())
        } else {
            self.found()
                .map(|f| util::str_of(&f, "name").to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.path.rsplit('/').next().unwrap_or("").to_string())
        }
    }

    fn perms(&self) -> Option<Value> {
        if self.sandboxed() {
            self.entry()
                .and_then(|e| util::get(&e, "profile.permissions").cloned())
        } else {
            self.pending.borrow().clone()
        }
    }
}

/// A list editor row: title, description, chips, and an add field.
fn chip_editor(
    title: &str,
    description: &str,
    placeholder: &str,
) -> (gtk::ListBoxRow, gtk::FlowBox, gtk::Entry, gtk::Button) {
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
    let t = gtk::Label::builder()
        .label(title)
        .xalign(0.0)
        .wrap(true)
        .build();
    let d = gtk::Label::builder()
        .label(description)
        .xalign(0.0)
        .wrap(true)
        .build();
    d.add_css_class("dim-label");
    d.add_css_class("caption");
    vbox.append(&t);
    vbox.append(&d);
    let chips = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .column_spacing(6)
        .row_spacing(6)
        .max_children_per_line(30)
        .build();
    vbox.append(&chips);
    let add_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let entry = gtk::Entry::builder()
        .placeholder_text(placeholder)
        .hexpand(true)
        .name("args-entry")
        .build();
    let add = gtk::Button::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text(tr("Add"))
        .valign(gtk::Align::Center)
        .build();
    add.add_css_class("flat");
    add_box.append(&entry);
    add_box.append(&add);
    vbox.append(&add_box);
    row.set_child(Some(&vbox));
    (row, chips, entry, add)
}

/// Shows or hides a header badge together with its FlowBox slot.
fn set_badge_visible(b: &gtk::Label, v: bool) {
    b.set_visible(v);
}

fn button_content(icon: &str, label: &str) -> adw::ButtonContent {
    adw::ButtonContent::builder()
        .icon_name(icon)
        .label(label)
        .build()
}

fn status_icon(name: &str, class: &str) -> gtk::Image {
    let i = gtk::Image::from_icon_name(name);
    i.add_css_class(class);
    i
}

fn mono_view() -> gtk::TextView {
    let v = gtk::TextView::builder()
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::Char)
        .top_margin(10)
        .bottom_margin(10)
        .left_margin(12)
        .right_margin(12)
        .build();
    v.add_css_class("sam-mono");
    v
}

/// Monospace text that wraps anywhere without inserting hyphens.
fn set_mono_text(v: &gtk::TextView, text: &str) {
    let b = v.buffer();
    b.set_text(text);
    let tag = b.tag_table().lookup("nohyphen").unwrap_or_else(|| {
        let t = gtk::TextTag::builder()
            .name("nohyphen")
            .insert_hyphens(false)
            .build();
        b.tag_table().add(&t);
        t
    });
    b.apply_tag(&tag, &b.start_iter(), &b.end_iter());
}

fn framed(v: &gtk::TextView, height: i32) -> gtk::Widget {
    let s = gtk::ScrolledWindow::builder()
        .child(v)
        .min_content_height(height)
        .max_content_height(height)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    s.add_css_class("card");
    s.set_overflow(gtk::Overflow::Hidden);
    s.upcast()
}

/// The question "Confirm Settings" asks before an app whose record (or
/// AppImage file) changed outside SAM may start again, and whether the
/// settings hold anything rated Think twice or Dangerous. SAM can tell
/// that something changed, not what: so the question names what the
/// settings let the app do (audit G-F12/13: one click confirmed them,
/// without showing anything).
fn confirm_outside_text(perms: Option<&Value>, file: bool) -> (String, bool) {
    let mut body = if file {
        crate::i18n::tr("The AppImage file was replaced by something other than a SAM update. Confirm only if you replaced it yourself or know who did.")
    } else {
        crate::i18n::tr("Something other than SAM changed these settings. SAM can tell that they changed, not what changed. Confirm only if you made the change yourself or know who did.")
    };
    body.push_str("\n\n");
    let parsed = perms.and_then(|p| {
        serde_json::from_value::<sam_core::permissions::PermissionSet>(p.clone()).ok()
    });
    let Some(p) = parsed else {
        body.push_str(&crate::i18n::tr(
            "SAM cannot read these settings. Look through them below before you confirm.",
        ));
        return (body, true);
    };
    let mut lines: Vec<String> = Vec::new();
    for i in sam_core::risk::assess(&p).items {
        if i.level >= sam_core::risk::RiskLevel::High {
            let line = format!("• {} ({})", i.title, i.level.words());
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    if lines.is_empty() {
        body.push_str(&crate::i18n::tr(
            "None of these settings is rated Think twice or Dangerous.",
        ));
        (body, false)
    } else {
        body.push_str(&crate::i18n::tr("These settings let the app use:"));
        body.push('\n');
        body.push_str(&lines.join("\n"));
        // "Your files" on, judged by the one rule against the same settings
        // without it (SAM cannot tell what changed): said as in every
        // question before it (owner decision D1 of 2026-12-03).
        let without = sam_core::permissions::FilesystemPerms {
            files: sam_core::permissions::Access::None,
            ..p.filesystem.clone()
        };
        if sam_core::permissions::turns_on_your_files(&without, &p.filesystem) {
            body.push_str("\n\n");
            body.push_str(&sam_core::permissions::your_files_outside_home_note());
        }
        (body, true)
    }
}

/// The note of an update's needs, for the question of "Confirm Settings":
/// the page hides that note while settings changed outside SAM wait for
/// a look, but confirming accepts it too, so the question names it (review
/// L4: no button confirms a notice its page never showed). None without
/// such a note.
fn pending_note(pending: &[String]) -> Option<String> {
    (!pending.is_empty()).then(|| {
        crate::i18n::trf(
            "Confirming also accepts the note about the updated AppImage, which likely needs: {needs}.",
            &[("needs", &pending.join(", "))],
        )
    })
}

/// The text of the page's row for moved extra folders: one line per folder
/// ([`moved_folder_lines`]), then what helps. Plain text.
fn moved_folders_text(lines: &[String]) -> String {
    let mut text: Vec<String> = lines.iter().map(|l| format!("• {l}")).collect();
    text.push(crate::i18n::tr(
        "SAM does not start the app until you confirm the new places or put the links back. Confirm only a change you made yourself.",
    ));
    text.join("\n")
}

/// The question before the new places of moved extra folders are
/// confirmed, or before settings changed outside SAM are confirmed while
/// such folders wait (that confirmation stores them too): what the app
/// will reach from now on, each place as SAM's record of the stopped try
/// names it (review L4: no button confirms a line its page never showed).
/// For an app whose settings are not reviewed yet (`unreviewed`) it says
/// that the same confirmation confirms them too, and with an update note
/// waiting (`pending`, the needs the page's record names), that it accepts
/// the note, which the page hides while moved folders wait.
fn confirm_places_text(lines: &[String], unreviewed: bool, pending: &[String]) -> String {
    let mut text = vec![crate::i18n::tr(
        "From now on, the app reaches these extra folders at their new places:",
    )];
    text.extend(lines.iter().map(|l| format!("• {l}")));
    text.push(crate::i18n::tr(
        "If another program changed them, do not confirm: put the links back instead.",
    ));
    if unreviewed {
        text.push(crate::i18n::tr(
            "This also confirms the settings SAM chose for the app.",
        ));
    }
    text.extend(pending_note(pending));
    text.join("\n")
}

/// Whether the app's last stopped try holds moved extra folders
/// (`stopped_try.moved_folders`), read from the record as it is, also when
/// a line could not be read.
fn moved_folders_wait(entry: &Value) -> bool {
    util::get(entry, "stopped_try.moved_folders")
        .and_then(Value::as_array)
        .is_some_and(|m| !m.is_empty())
}

/// Whether a moved extra folder of the last stopped try has a new place
/// SAM can remember: one whose name is not text cannot be confirmed (the
/// confirmation would store nothing and the next start would stop again),
/// so the page offers no confirmation for such lines alone.
fn moved_places_to_confirm(entry: &Value) -> bool {
    util::get(entry, "stopped_try.moved_folders")
        .and_then(Value::as_array)
        .is_some_and(|m| m.iter().any(|f| f.get("now").is_some_and(Value::is_string)))
}

/// The one-click confirmations the page offers for the app record `entry`
/// whose badge is `badge`. *Mark as Reviewed* and *Got It* confirm through
/// `review`, which also stores the new places of moved extra folders and
/// confirms settings changed outside SAM; one click is no look at them
/// (review L4). So neither is offered while moved folders wait: *Confirm
/// New Places* with its question is the way on (decision 7 of
/// 2026-11-23). *Got It* also waits for settings changed outside SAM, and
/// *Mark as Reviewed* for an update note.
#[derive(Debug, PartialEq, Eq)]
struct OneClick {
    mark_reviewed: bool,
    got_it: bool,
}

fn one_click(entry: &Value, badge: &str) -> OneClick {
    let pending = !util::list_of(entry, "pending_changes").is_empty();
    let moved = moved_folders_wait(entry);
    OneClick {
        mark_reviewed: badge == "needs-review" && !pending && !moved,
        got_it: pending && badge != "changed-outside" && !moved,
    }
}

/// The app's last start that ran failed, so the page offers the repair
/// steps. A try the place check stopped is kept apart (`stopped_try`) and
/// never counts: the app never ran, and only a new start helps (owner
/// decisions A1 and A).
fn last_start_failed(entry: &Value) -> bool {
    entry
        .get("last_launch")
        .is_some_and(|l| !l.is_null() && !util::bool_of(l, "success"))
}

/// How *Switch off all repair steps* switches off the steps of the record
/// the page shows, as `sam_runner::repair::switch_off_all` decides it on
/// the record under the lock (owner decision C of 2026-11-30).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SwitchOff {
    /// Only steps with a record of their own: each takes back what it
    /// changed; the compatibility mode step puts back all settings from
    /// before it.
    OneByOne,
    /// A step of SAM 0.1.0 (listed with no record of its own) is listed:
    /// the copy from before the first step comes back.
    Copy,
    /// No step is listed, only that copy is kept: it comes back.
    CopyOnly,
    /// A step of SAM 0.1.0 is listed and that copy is missing: SAM's
    /// recommendation takes its place.
    Recommendation,
}

/// [`SwitchOff`] for the app record `entry`, or none when there is nothing
/// to switch off: offered while a step is listed or has a record, or the
/// copy from before the first step is kept, as `sam-jail repair --undo`
/// asks (`sam_runner::repair::can_undo_repairs`). Before, the row asked
/// for that copy only, which switching off the last newer step dropped
/// while a step of SAM 0.1.0 was still listed.
fn switch_off_way(entry: &Value) -> Option<SwitchOff> {
    let listed = util::list_of(entry, "repairs_applied");
    let records: Vec<&str> = entry
        .get("applied_repairs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| r.get("step").filter(|s| !s.is_null()))
        .map(|s| util::str_of(s, "id"))
        .collect();
    let copy = entry.get("repair_backup").is_some_and(|b| !b.is_null());
    let old = listed.iter().any(|id| !records.contains(&id.as_str()));
    if listed.is_empty() && records.is_empty() {
        copy.then_some(SwitchOff::CopyOnly)
    } else if !old && !records.is_empty() {
        Some(SwitchOff::OneByOne)
    } else if copy {
        Some(SwitchOff::Copy)
    } else {
        Some(SwitchOff::Recommendation)
    }
}

/// The row *Switch off all repair steps* of the app's page: its title and
/// a subtitle that says what the undo does ([`switch_off_way`]), or none
/// when there is nothing to switch off. Newer steps each take back only
/// what they changed, but switching off compatibility mode puts back all
/// settings from before it; steps of SAM 0.1.0 are switched off together
/// with the others, by putting back the copy from before the first step,
/// changes made since included, or, without that copy, SAM's
/// recommendation.
fn switch_off_all_row(entry: &Value) -> Option<(String, String)> {
    let applied = util::list_of(entry, "repairs_applied").join(", ");
    let subtitle = match switch_off_way(entry)? {
        SwitchOff::Recommendation => crate::i18n::trf(
            "Steps applied by SAM 0.1.0 are switched off together with the others. The copy of the settings from before the first repair step is missing, so SAM puts its recommended settings in place, with compatibility mode and --no-sandbox off. Applied: {applied}",
            &[("applied", &applied)],
        ),
        SwitchOff::Copy => crate::i18n::trf(
            "Steps applied by SAM 0.1.0 are switched off together with the others: SAM puts back the settings from before the first repair step, changes made since included. Applied: {applied}",
            &[("applied", &applied)],
        ),
        SwitchOff::CopyOnly => crate::i18n::tr(
            "Puts back the settings from before the first repair step, changes made since included.",
        ),
        SwitchOff::OneByOne => crate::i18n::trf(
            "Switches off every applied step, each taking back only what it changed; switching off compatibility mode puts back the settings from before it. Applied: {applied}",
            &[("applied", &applied)],
        ),
    };
    Some((crate::i18n::tr("Switch off all repair steps"), subtitle))
}

/// The page's line for a try the place check stopped before the app ran
/// (`stopped_try`): its title, then when it was, what SAM said (the place)
/// and what SAM moved aside during it. None without such a try.
fn stopped_try_line(entry: &Value) -> Option<(String, String)> {
    let t = entry.get("stopped_try").filter(|t| !t.is_null())?;
    // A stop for moved extra folders has a row of its own, with their
    // lines and the confirmation ([`moved_folder_lines`]).
    if !moved_folder_lines(entry).is_empty() {
        return None;
    }
    let mut text = format!(
        "{} — {}",
        util::format_time(
            util::get(t, "started_at")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        ),
        util::plain(util::str_of(t, "summary"))
    );
    let moved: Vec<String> = t
        .get("moved_aside")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(util::plain)
                .collect()
        })
        .unwrap_or_default();
    if !moved.is_empty() {
        text.push('\n');
        text.push_str(&crate::i18n::trf(
            "SAM moved aside during that try: {items}",
            &[("items", &moved.join("; "))],
        ));
    }
    Some((tr("The last try was stopped before the app ran"), text))
}

/// The lines of the extra folders the app's last stopped try found leading
/// somewhere else than where they led when the person granted them
/// (`stopped_try.moved_folders`): from SAM's record of that try, never from
/// a new look, so a confirmation covers exactly what the page showed
/// (decision 7 of 2026-11-23). Each names both places and the risk words
/// of the new place, as `sam-jail info` does. Plain text. Empty when the
/// last stopped try holds none.
fn moved_folder_lines(entry: &Value) -> Vec<String> {
    let moved: Vec<sam_core::model::MovedFolder> = util::get(entry, "stopped_try.moved_folders")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let home = sam_core::util::home_dir();
    moved
        .iter()
        .map(|m| sam_core::places::moved_folder_line(m, &home))
        .collect()
}

/// The most names of files saved at the top of the app's home that the
/// page lists; it says how many more there are.
const SAVED_AT_TOP_SHOWN: usize = 5;

/// The page's lines for what the app saved directly at the top of its home
/// folder at its last start with "your files" (`last_launch.saved_at_top`):
/// one sentence per name, at most [`SAVED_AT_TOP_SHOWN`], then how many
/// more, those the record only counts (`last_launch.saved_at_top_more`)
/// included. Ready for a label's markup: each name is shown as text only
/// (line breaks and other invisible characters taken out, `<`, `>` and `&`
/// never read as markup). None when it saved nothing there.
fn saved_at_top_text(entry: &Value) -> Option<String> {
    let names: Vec<String> = util::get(entry, "last_launch.saved_at_top")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(|n| sam_core::util::display_safe(n, 80))
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return None;
    }
    let mut lines: Vec<String> = names
        .iter()
        .take(SAVED_AT_TOP_SHOWN)
        .map(|n| esc(&sam_core::places::saved_at_top_note(n)))
        .collect();
    let counted = util::get(entry, "last_launch.saved_at_top_more")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let more = names
        .len()
        .saturating_sub(SAVED_AT_TOP_SHOWN)
        .saturating_add(counted);
    if more > 0 {
        lines.push(esc(&sam_core::places::saved_at_top_more_note(more)));
    }
    Some(lines.join("\n"))
}

/// Whether the page shows its note with the one-click change to "your
/// files": for an app with a sandbox whose settings `perms` give it the
/// whole home, read-only or read and write. A page without a sandbox asks
/// when the whole home is turned on instead.
fn shows_whole_home_note(sandboxed: bool, perms: Option<&Value>) -> bool {
    sandboxed
        && perms
            .and_then(|p| util::get(p, "filesystem.home"))
            .and_then(Value::as_bool)
            == Some(true)
}

/// The protection layers the app's last start lacked although its
/// settings ask for them (an older kernel, or SAM's helper not found).
fn missing_layers(entry: Option<&Value>) -> Vec<String> {
    entry
        .and_then(|e| util::get(e, "last_launch.missing_layers"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// The status badge in the page's header: text, tone and explanation. The
/// green "Sandboxed" only while the last start had every layer the
/// settings ask for (audit G-F15: it stayed green while the list said
/// "Protection missing").
fn status_label(sandboxed: bool, missing: &[String]) -> (String, &'static str, String) {
    if !sandboxed {
        (
            crate::i18n::tr("Not sandboxed"),
            "neutral",
            crate::i18n::tr("No sandbox yet. Nothing has been unpacked or run; below are the settings SAM recommends"),
        )
    } else if !missing.is_empty() {
        (
            crate::i18n::tr("Sandboxed"),
            "warn",
            crate::i18n::trf(
                "SAM runs this app in its sandbox, but its last start lacked {layers}, which its settings ask for",
                &[(
                    "layers",
                    &missing
                        .iter()
                        .map(|l| sam_core::model::layer_shown(l))
                        .collect::<Vec<_>>()
                        .join(", "),
                )],
            ),
        )
    } else {
        (
            crate::i18n::tr("Sandboxed"),
            "good",
            crate::i18n::tr(
                "SAM runs this app in its sandbox, with exactly the access listed below",
            ),
        )
    }
}

/// "May not start": what SAM's analysis found, in words, for the header label.
fn compat_risk_label(entry: Option<&Value>) -> (String, &'static str, String) {
    let det = entry
        .and_then(|e| e.get("detection"))
        .cloned()
        .unwrap_or_default();
    let likely_broken = util::str_of(&det, "compatibility") == "likely-broken";
    // The warnings that set the label (not notices about optional features).
    let found: Vec<String> = det
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|w| {
            util::str_of(w, "severity") != "info"
                && !util::str_of(w, "code").starts_with("feature-")
        })
        .map(|w| util::str_of(w, "message").to_string())
        .collect();
    let mut tip = if found.is_empty() {
        crate::i18n::tr("SAM's analysis found possible problems.")
    } else {
        found.join(" ")
    };
    tip.push(' ');
    tip.push_str(&crate::i18n::tr(
        "Just launch it: if it starts, this label goes away. If not, see Troubleshooting below.",
    ));
    if likely_broken {
        (crate::i18n::tr("Likely won't start"), "bad", tip)
    } else {
        (crate::i18n::tr("May not start"), "warn", tip)
    }
}

/// The panel under the header while a sandbox is being created: which step
/// runs, a bar for the whole operation, and what the step is doing.
pub(super) struct CreationProgress {
    pub panel: gtk::Box,
    step: gtk::Label,
    bar: gtk::ProgressBar,
    detail: gtk::Label,
}

impl CreationProgress {
    fn new() -> Self {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_start(24)
            .margin_end(24)
            .margin_top(6)
            .margin_bottom(12)
            .visible(false)
            .name("creation-progress")
            .build();
        let step = gtk::Label::builder().xalign(0.0).wrap(true).build();
        step.add_css_class("heading");
        let bar = gtk::ProgressBar::builder().show_text(true).build();
        bar.update_property(&[gtk::accessible::Property::Label(&tr(
            "Creating the sandbox",
        ))]);
        let detail = gtk::Label::builder().xalign(0.0).wrap(true).build();
        detail.add_css_class("dim-label");
        let note = gtk::Label::builder()
            .label(tr("Large apps take a minute or two. You can keep using SAM meanwhile; you will see a message when it is done."))
            .xalign(0.0)
            .wrap(true)
            .build();
        note.add_css_class("dim-label");
        note.add_css_class("caption");
        panel.append(&step);
        panel.append(&bar);
        panel.append(&detail);
        panel.append(&note);
        CreationProgress {
            panel,
            step,
            bar,
            detail,
        }
    }

    /// Shows the panel at the start.
    pub fn start(&self) {
        self.step.set_label(&tr("Creating the sandbox…"));
        self.bar.set_fraction(0.0);
        self.bar.set_text(Some("0 %"));
        self.detail.set_label("");
        self.panel.set_visible(true);
    }

    /// One `{"step", "steps", "title", "detail", "fraction"}` report.
    pub fn update(&self, p: &Value) {
        let n = p.get("step").and_then(Value::as_u64).unwrap_or(0);
        let total = p.get("steps").and_then(Value::as_u64).unwrap_or(0);
        let fraction = p
            .get("fraction")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .clamp(0.0, 1.0);
        self.step.set_label(&crate::i18n::trf(
            "Step {n} of {total}: {step}",
            &[
                ("n", &n),
                ("total", &total),
                ("step", &tr(util::str_of(p, "title"))),
            ],
        ));
        self.bar.set_fraction(fraction);
        self.bar
            .set_text(Some(&format!("{:.0} %", fraction * 100.0)));
        self.detail.set_label(util::str_of(p, "detail"));
    }

    pub fn finish(&self) {
        self.panel.set_visible(false);
    }
}

/// The steps of the app's applied repair records (`applied_repairs`), one
/// per step id, in the order first applied: a step applied again for
/// another folder or service has a record for each time, but one switch,
/// and switching it off (`repair --undo-step`) takes back all of them.
/// Such a step keeps no explanation, which names the first folder only:
/// its effect line names each one.
fn applied_steps(applied: &[Value]) -> Vec<Value> {
    let mut seen: Vec<&str> = Vec::new();
    let mut out: Vec<Value> = Vec::new();
    for step in applied
        .iter()
        .filter_map(|a| a.get("step").filter(|s| !s.is_null()))
    {
        let id = util::str_of(step, "id");
        if let Some(i) = seen.iter().position(|s| *s == id) {
            if let Some(o) = out[i].as_object_mut() {
                o.insert("explanation".into(), Value::String(String::new()));
            }
        } else {
            seen.push(id);
            out.push(step.clone());
        }
    }
    out
}

/// A check's results hold a note SAM adds ([`sam_core::CHECK_NOTE_IDS`]),
/// such as the incomplete socket limit of a 32-bit app: then a passed check
/// does not mean that every setting it checks applies in full.
fn check_has_note(results: &[Value]) -> bool {
    results
        .iter()
        .any(|r| sam_core::CHECK_NOTE_IDS.contains(&util::str_of(r, "id")))
}

/// What a passed check says: its title, the subtitle under it and the
/// tooltip of its badge. `when` is the time of a stored test; `None` is a
/// check of an AppImage without a sandbox, which is not stored. `noted`:
/// the check holds a note SAM adds, so the subtitle and the tooltip say so.
/// No text says more than function 20's promise: the sandbox shows the
/// home and the folders as the start decided, and the other settings the
/// check probes apply. The title counts checks, not settings.
fn passed_check_texts(total: u64, when: Option<&str>, noted: bool) -> (String, String, String) {
    use crate::i18n::{trf, trn};
    match (when, noted) {
        (Some(when), false) => (
            trn("The check passed", "All {n} checks passed", total, &[]),
            trf("Tested {when}.", &[("when", &when)]),
            tr("The test confirmed that the sandbox shows your home and folders as SAM decided and that the other settings it checks apply; see Test below"),
        ),
        (Some(when), true) => (
            trn(
                "The check passed, with a note",
                "All {n} checks passed, with a note",
                total,
                &[],
            ),
            trf(
                "Tested {when}. Your home and folders are shown as SAM decided and the other settings it checks apply, except where a note of the test says otherwise.",
                &[("when", &when)],
            ),
            tr("The test confirmed that the sandbox shows your home and folders as SAM decided and that the other settings it checks apply, except where a note says otherwise; see Test below"),
        ),
        (None, false) => (
            trn("The check passed", "All {n} checks passed", total, &[]),
            tr("Your home and folders are shown as SAM decided and the other settings it checks apply. Not stored: the sandbox does not exist yet."),
            tr("The sandbox check confirmed that the sandbox shows your home and folders as SAM decided and that the other settings it checks apply; see Sandbox Check below"),
        ),
        (None, true) => (
            trn("The check passed", "All {n} checks passed", total, &[]),
            tr("Your home and folders are shown as SAM decided and the other settings it checks apply, except where a note below says otherwise. Not stored: the sandbox does not exist yet."),
            tr("The sandbox check confirmed that the sandbox shows your home and folders as SAM decided and that the other settings it checks apply, except where a note says otherwise; see Sandbox Check below"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    /// The page names what the app saved directly at the top of its home
    /// at its last start, one sentence per name, and shows each name as
    /// text only: a name holding `<`, `&` or a line break is never read as
    /// markup and never starts a line of its own. Many names are cut to a
    /// few, with how many more; nothing saved, no line.
    #[test]
    fn files_saved_at_the_top_are_named_as_text_only() {
        let entry = json!({"last_launch": {"saved_at_top": ["<b>a</b>&b\nc.txt"]}});
        let text = super::saved_at_top_text(&entry).expect("a line for the saved file");
        assert!(text.contains("Files This App Saved"), "{text}");
        assert!(!text.contains('<') && !text.contains('\n'), "{text}");
        assert!(text.contains("&amp;"), "{text}");
        assert!(
            gtk::pango::parse_markup(&text, '\0').is_ok(),
            "not valid markup: {text}"
        );
        let many: Vec<String> = (0..8).map(|i| format!("f{i}.txt")).collect();
        let text = super::saved_at_top_text(&json!({"last_launch": {"saved_at_top": many}}))
            .expect("lines for the saved files");
        assert_eq!(
            text.lines().count(),
            super::SAVED_AT_TOP_SHOWN + 1,
            "{text}"
        );
        assert!(
            text.contains("f4.txt") && !text.contains("f5.txt"),
            "{text}"
        );
        assert!(
            text.lines()
                .last()
                .is_some_and(|l| l.contains('3') && !l.contains(".txt")),
            "the count of the others: {text}"
        );
        // Names the record only counts are in the count too.
        let counted = json!({"last_launch": {"saved_at_top": ["a.txt"], "saved_at_top_more": 40}});
        let text = super::saved_at_top_text(&counted).expect("lines for the saved files");
        assert!(
            text.lines()
                .last()
                .is_some_and(|l| l.contains("40") && !l.contains(".txt")),
            "the count the record keeps: {text}"
        );
        for none in [json!({}), json!({"last_launch": {"saved_at_top": []}})] {
            assert_eq!(super::saved_at_top_text(&none), None, "{none}");
        }
    }

    /// The note with the change to "your files" is shown for an app with a
    /// sandbox and the whole home, read-only or read and write, and for no
    /// other: never for an app without the whole home, never on a page
    /// without a sandbox (which asks when the whole home is turned on).
    #[test]
    fn the_your_files_note_is_shown_only_with_the_whole_home() {
        for access in ["ro", "rw"] {
            let p = json!({"filesystem": {"home": true, "home_access": access}});
            assert!(super::shows_whole_home_note(true, Some(&p)), "{access}");
            assert!(!super::shows_whole_home_note(false, Some(&p)), "{access}");
        }
        let off = json!({"filesystem": {"home": false, "files": "rw"}});
        assert!(!super::shows_whole_home_note(true, Some(&off)));
        assert!(!super::shows_whole_home_note(true, None));
    }

    /// A passed check with a note SAM adds says so in its subtitle and
    /// badge tooltip; one without a note does not, both for a stored test
    /// and for a check of an AppImage without a sandbox. No text says that
    /// every setting applies: the check proves that the sandbox shows the
    /// home and the folders as the start decided and that the settings it
    /// probes apply (function 20), and its title counts checks.
    #[test]
    fn a_passed_check_with_a_note_says_so_in_every_text() {
        for when in [Some("today"), None] {
            let (title, subtitle, tooltip) = super::passed_check_texts(20, when, true);
            let plain = super::passed_check_texts(20, when, false);
            for t in [&subtitle, &tooltip] {
                assert!(t.contains("except where a note"), "{when:?}: {t}");
            }
            for t in [&plain.1, &plain.2] {
                assert!(!t.contains("note"), "{when:?}: {t}");
            }
            for t in [&title, &subtitle, &tooltip, &plain.0, &plain.1, &plain.2] {
                let lower = t.to_lowercase();
                assert!(!lower.contains("every setting"), "{when:?}: {t}");
                assert!(!lower.contains("settings apply"), "{when:?}: {t}");
            }
            // A stored test's plain subtitle is only its time.
            let says = [&subtitle, &tooltip, &plain.2];
            for t in says.into_iter().chain(when.is_none().then_some(&plain.1)) {
                assert!(t.contains("home and folders"), "{when:?}: {t}");
                assert!(t.contains("other settings it checks"), "{when:?}: {t}");
            }
            if when.is_some() {
                assert_eq!(title, "All 20 checks passed, with a note");
                assert_eq!(plain.0, "All 20 checks passed");
                assert!(subtitle.contains("today") && plain.1.contains("today"));
            } else {
                assert!(subtitle.contains("Not stored") && plain.1.contains("Not stored"));
            }
        }
    }

    /// The window qualifies what a passed check confirmed exactly when the
    /// check holds a note SAM adds, not for a check that could not run.
    #[test]
    fn a_passed_check_with_a_note_is_not_called_complete() {
        let passed = json!({"id": "userns", "ok": true});
        let not_here = json!({"id": "webcam", "ok": null});
        let note = json!({"id": "seccomp-32-bit-sockets", "ok": null});
        assert!(!super::check_has_note(&[passed.clone(), not_here.clone()]));
        assert!(super::check_has_note(&[passed, note, not_here]));
    }

    /// No text SAM shows claims that the sandbox check proves every
    /// setting, or that the sandbox gives the app exactly what its
    /// settings say. The check compares the home and the folders with what
    /// the start decided, within the settings and SAM's own rules, and the
    /// other settings it probes with the settings (function 20). Read from
    /// `po/sam.pot`, which holds every translated text and which the
    /// translation check keeps current with the code, and from the pages in
    /// `docs/` (the user guide among them), whose words are read across
    /// line breaks.
    #[test]
    fn no_text_says_the_check_proves_every_setting() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pot = std::fs::read_to_string(root.join("po/sam.pot")).expect("po/sam.pot");
        let texts: Vec<String> = pot
            .lines()
            .filter(|l| l.starts_with("msgid"))
            .map(str::to_lowercase)
            .collect();
        // The reader sees the texts, the check's own among them.
        assert!(texts.len() > 1000, "{} texts", texts.len());
        assert!(texts.iter().any(|t| t.contains("\"test the sandbox:")));
        let claims = [
            "every setting",
            "{n} settings apply",
            "the setting applies",
            "exactly what its settings say",
        ];
        let found: Vec<&String> = texts
            .iter()
            .filter(|t| claims.iter().any(|c| t.contains(c)))
            .collect();
        assert!(found.is_empty(), "texts that claim too much: {found:#?}");

        // The documents: "every setting" alone is fine there ("the guide
        // explains every setting"), so these are the claim's own words.
        let doc_claims = [
            "every setting applies",
            "every setting really applies",
            "every setting holds",
            "every setting below applies",
            "confirms every setting",
            "everything applies",
            "applies your settings",
            "exactly what its settings say",
        ];
        let mut pages = 0;
        let mut found = Vec::new();
        for e in std::fs::read_dir(root.join("docs"))
            .expect("docs/")
            .flatten()
        {
            let path = e.path();
            if path.extension().is_none_or(|x| x != "md") {
                continue;
            }
            pages += 1;
            let text = std::fs::read_to_string(&path).expect("a page in docs/");
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let text = text.to_lowercase();
            for claim in doc_claims.iter().filter(|c| text.contains(*c)) {
                found.push(format!("{}: {claim}", path.display()));
            }
        }
        // The reader sees the pages, the guide among them.
        assert!(pages > 5, "{pages} pages in docs/");
        assert!(root.join("docs/guide.md").is_file());
        assert!(found.is_empty(), "pages that claim too much: {found:#?}");
    }

    /// A repair step applied for two folders has two records but one
    /// switch on the app's page, in the order the steps were first
    /// applied, without the explanation that names the first folder only;
    /// a damaged record without its step draws none.
    #[test]
    fn a_step_applied_twice_has_one_switch() {
        let rec = |id: &str, dir: &str| json!({"step": {"id": id, "explanation": format!("Grant {dir}."), "action": {"value": dir}}});
        let applied = [
            rec("grant-folder", "~/A"),
            rec("userns", ""),
            rec("grant-folder", "~/B"),
            json!({"step": null}),
        ];
        let steps = super::applied_steps(&applied);
        let ids: Vec<&str> = steps.iter().map(|s| crate::util::str_of(s, "id")).collect();
        assert_eq!(ids, ["grant-folder", "userns"]);
        // The first folder's explanation alone would hide the second.
        assert_eq!(crate::util::str_of(&steps[0], "explanation"), "");
        assert_eq!(crate::util::str_of(&steps[1], "explanation"), "Grant .");
    }

    /// *Switch off all repair steps* is offered while a step is listed or
    /// has a record, or the copy from before the first step is kept, as
    /// `sam-jail repair --undo` asks, and says what it does: with a step
    /// SAM 0.1.0 listed only by name, the copy from before the first step
    /// comes back, changes made since included, or without that copy SAM's
    /// recommendation; with only the copy, that copy comes back; with
    /// newer steps only, each takes back what it changed, and switching off
    /// compatibility mode puts back the settings from before it. Before,
    /// the row was drawn only while the copy was kept, so it was gone while
    /// a step of SAM 0.1.0 whose copy an older SAM dropped was still listed.
    #[test]
    fn the_page_offers_switching_off_all_steps_while_a_step_is_listed() {
        let gpu = json!({"step": {"id": "gpu"}});
        let copy = json!({"args": []});
        let row = |entry: serde_json::Value, what: &str| {
            super::switch_off_all_row(&entry)
                .unwrap_or_else(|| panic!("{what}: no row *Switch off all repair steps*"))
        };
        let (title, sub) = row(
            json!({"repairs_applied": ["userns"], "applied_repairs": [], "repair_backup": null}),
            "a step of SAM 0.1.0 listed by name, with no copy from before the first step",
        );
        assert_eq!(title, "Switch off all repair steps");
        assert!(
            sub.contains("SAM 0.1.0")
                && sub.contains("recommended settings")
                && sub.ends_with("Applied: userns"),
            "a step of SAM 0.1.0 with no copy: {sub}"
        );
        let what = "a step of SAM 0.1.0 beside a newer step, with the copy";
        let (_, sub) = row(
            json!({"repairs_applied": ["userns", "gpu"], "applied_repairs": [gpu], "repair_backup": copy}),
            what,
        );
        assert!(
            sub.contains("SAM 0.1.0")
                && sub.contains("before the first repair step, changes made since included"),
            "{what}: {sub}"
        );
        let what = "only the copy from before the first step";
        let (_, sub) = row(
            json!({"repairs_applied": [], "applied_repairs": [], "repair_backup": copy}),
            what,
        );
        assert!(
            !sub.contains("SAM 0.1.0")
                && sub.contains("before the first repair step, changes made since included"),
            "{what}: {sub}"
        );
        for (what, entry) in [
            (
                "a newer step with its record",
                json!({"repairs_applied": ["gpu"], "applied_repairs": [gpu], "repair_backup": copy}),
            ),
            (
                "a newer step with its record, with no copy",
                json!({"repairs_applied": ["gpu"], "applied_repairs": [gpu], "repair_backup": null}),
            ),
        ] {
            let (_, sub) = row(entry, what);
            assert!(
                sub.contains("each taking back only what it changed")
                    && sub.contains("compatibility mode puts back the settings from before it")
                    && sub.ends_with("Applied: gpu"),
                "{what}: {sub}"
            );
        }
        assert!(
            super::switch_off_all_row(
                &json!({"repairs_applied": [], "applied_repairs": [], "repair_backup": null})
            )
            .is_none(),
            "no step and no copy: a row with nothing to switch off"
        );
        assert!(super::switch_off_all_row(&json!({})).is_none());
    }

    /// The question before repair steps are switched off says, where the
    /// preview marks that it turns "your files" on or raises it (the command
    /// line's `shows_places_outside_home`), that "your files" also shows
    /// places outside the home, as every question before it does; where it
    /// does not, it says no such thing.
    #[test]
    fn switching_off_steps_that_raise_your_files_names_places_outside_the_home() {
        use super::data::{switch_off_preview, switch_off_question_body};
        let note = sam_core::permissions::your_files_outside_home_note();
        let info = json!({"switch_off": {"steps": {
            "your-files": {"adds": ["Your files (read & write) (Think twice)"], "shows_places_outside_home": true, "fingerprint": "f00d"},
            "x11": {"adds": ["X11 (Think twice)"], "fingerprint": "beef"},
        }}});
        let (adds, _, places) = switch_off_preview(&info, Some("your-files"));
        assert!(places, "not marked");
        let body = switch_off_question_body("Why.", &adds, places);
        assert!(body.contains(&note), "{body}");
        assert!(body.contains("Your files (read & write)"), "{body}");
        let (adds, _, places) = switch_off_preview(&info, Some("x11"));
        assert!(!places);
        let body = switch_off_question_body("Why.", &adds, places);
        assert!(!body.contains(&note), "{body}");
    }

    /// Before it switches off repair steps, all of them or one step's
    /// switch, the page asks exactly when SAM's command line says that
    /// turns something on (`switch_off` of `sam-jail info`), as the reset
    /// does: it sends --yes only after asking, always with the fingerprint
    /// of what it showed, so a yes never covers steps or settings changed
    /// since; nothing to ask and no fingerprint when `info` has none.
    /// Refused as out of date, it draws the page again with a notice of its
    /// own instead of the command line's advice. Before, it sent no
    /// fingerprint, and nothing tested when it sent --yes.
    #[test]
    fn the_page_asks_before_switching_off_steps_turns_something_on() {
        use super::data::{switch_off_args, switch_off_preview, switch_off_stale_notice};
        use crate::backend::CliError;
        let info = json!({"switch_off": {
            "all": {"adds": ["Full network (Think twice)", "Compatibility mode (Dangerous)"], "fingerprint": "f00d"},
            "steps": {"compat": {"adds": ["Write ~/Before (Think twice)"], "fingerprint": "beef"},
                      "gpu": {"adds": [], "fingerprint": "cafe"}},
        }});
        let (adds, shown, _) = switch_off_preview(&info, None);
        assert_eq!(
            (adds.len(), shown.as_str()),
            (2, "f00d"),
            "all steps: {adds:?}"
        );
        let (adds, shown, _) = switch_off_preview(&info, Some("compat"));
        assert_eq!(
            (adds, shown.as_str()),
            (vec!["Write ~/Before (Think twice)".to_string()], "beef"),
            "the compatibility mode step"
        );
        let (adds, shown, _) = switch_off_preview(&info, Some("gpu"));
        assert!(
            adds.is_empty() && shown == "cafe",
            "a step that turns nothing on"
        );
        let (adds, shown, _) = switch_off_preview(&json!({}), None);
        assert!(adds.is_empty() && shown.is_empty(), "no preview");
        assert_eq!(
            switch_off_args("app-1", None, true, "f00d"),
            ["repair", "app-1", "--undo", "--expect", "f00d", "--yes"],
            "all steps, asked"
        );
        assert_eq!(
            switch_off_args("app-1", None, false, "f00d"),
            ["repair", "app-1", "--undo", "--expect", "f00d"],
            "all steps, not asked: no --yes"
        );
        assert_eq!(
            switch_off_args("app-1", Some("compat"), true, "beef"),
            [
                "repair",
                "app-1",
                "--undo-step",
                "compat",
                "--expect",
                "beef",
                "--yes"
            ],
            "one step, asked"
        );
        assert_eq!(
            switch_off_args("app-1", Some("gpu"), false, ""),
            ["repair", "app-1", "--undo-step", "gpu"],
            "one step, no fingerprint shown"
        );
        for code in ["review-out-of-date", "change-needs-yes"] {
            let notice = switch_off_stale_notice(&CliError::coded(code, "x"));
            assert!(notice.is_some_and(|t| !t.contains("--yes")), "{code}");
        }
        assert!(switch_off_stale_notice(&CliError::coded("tmp-grant-refused", "x")).is_none());
    }

    /// Once repair steps are switched off, the page shows the command
    /// line's `note` when it has one (SAM's recommendation took the place of
    /// a missing copy), as judged under the record lock, and otherwise its
    /// own text.
    #[test]
    fn the_page_says_what_switching_off_did() {
        use super::data::switch_off_done;
        let note = "Repairs undone. SAM put its recommended settings in place.";
        assert_eq!(
            switch_off_done(&json!({"note": note}), "Repairs undone"),
            note
        );
        assert_eq!(
            switch_off_done(&json!({"note": null}), "Repairs undone"),
            "Repairs undone"
        );
        assert_eq!(switch_off_done(&json!({}), "Done"), "Done");
    }

    /// "Confirm Settings" names the note of an update's needs, which the
    /// page hides meanwhile but confirming accepts (review L4).
    #[test]
    fn the_question_names_the_update_note_that_confirming_accepts() {
        assert_eq!(super::pending_note(&[]), None);
        let note = super::pending_note(&["sound".into(), "webcam".into()]).unwrap();
        assert!(note.contains("sound, webcam"), "{note}");
    }

    /// The arguments of a review always carry what the page showed, so
    /// SAM can refuse it when the app changed since (review L4).
    #[test]
    fn a_review_from_the_page_names_what_it_showed() {
        assert_eq!(
            super::data::review_args("app-1a2b", "f00d"),
            ["review", "app-1a2b", "--seen", "f00d"]
        );
    }

    /// The window confirms a hint for the command line with --yes exactly
    /// when it has asked: a hint rated Think twice or Dangerous, or one
    /// that turns on compatibility mode, but not a Medium one (owner
    /// decision 13 of 2026-11-23: `hints --apply` refuses a risky hint
    /// without --yes).
    #[test]
    fn the_window_confirms_a_hint_exactly_when_it_asked() {
        use super::data::{apply_args, asks_first};
        let hint =
            |risk: &str, kind: &str| json!({"id": "h", "risk": risk, "action": {"kind": kind}});
        assert!(asks_first(&hint("high", "set")));
        assert!(asks_first(&hint("dangerous", "set")));
        assert!(asks_first(&hint("medium", "compat")));
        assert!(!asks_first(&hint("medium", "set")));
        assert!(!asks_first(&hint("low", "add-arg")));
        for (risk, kind) in [("high", "set"), ("medium", "set"), ("medium", "compat")] {
            let asked = asks_first(&hint(risk, kind));
            let args = apply_args("app-1", "h", false, asked);
            assert_eq!(&args[..4], ["hints", "app-1", "--apply", "h"]);
            assert_eq!(
                args.iter().any(|a| a == "--yes"),
                asked,
                "{risk} {kind}: {args:?}"
            );
        }
        // A refusal for a rating the page did not show yet: a short
        // notice, then the page is drawn again; other errors as before.
        use crate::backend::CliError;
        let stale = super::data::stale_rating_notice(&CliError::coded("hint-needs-yes", "x"));
        assert!(stale.is_some_and(|t| !t.contains("--yes")));
        assert!(
            super::data::stale_rating_notice(&CliError::coded("change-needs-yes", "x")).is_none()
        );
    }

    /// The window's decision helpers for "Reset to Recommended": the
    /// question is due exactly when the recommendation adds something
    /// rated Think twice or Dangerous (after an update it comes from the
    /// new version); the reset carries --yes only when asked, always the
    /// fingerprint of the recommendation shown, and a refusal for an out
    /// of date page becomes a short notice, never the command line's
    /// advice.
    #[test]
    fn the_window_confirms_a_reset_exactly_when_it_asked() {
        use super::data::{reset_adds, reset_args, reset_stale_notice};
        use crate::backend::CliError;
        use sam_core::permissions::{NetworkMode, PermissionSet};
        let entry = |now: &PermissionSet, recommended: &PermissionSet| json!({"profile": {"permissions": now}, "recommended": recommended});
        let strict = PermissionSet::strict_gui();
        let mut network = strict.clone();
        network.network.mode = NetworkMode::Full;
        let adds = reset_adds(&entry(&strict, &network));
        assert!(
            adds.iter().any(|i| i.key == "network.mode"),
            "the whole network is named: {adds:?}"
        );
        assert!(reset_adds(&entry(&network, &strict)).is_empty());
        assert!(reset_adds(&json!({})).is_empty());
        assert_eq!(
            reset_args("app-1", true, "f00d"),
            ["profile", "reset", "app-1", "--expect", "f00d", "--yes"]
        );
        assert_eq!(
            reset_args("app-1", false, "f00d"),
            ["profile", "reset", "app-1", "--expect", "f00d"]
        );
        for code in ["review-out-of-date", "change-needs-yes"] {
            let notice = reset_stale_notice(&CliError::coded(code, "x"));
            assert!(notice.is_some_and(|t| !t.contains("--yes")), "{code}");
        }
        assert!(reset_stale_notice(&CliError::coded("tmp-grant-refused", "x")).is_none());
    }

    /// The window confirms a repair step for the command line with --yes
    /// exactly when it has asked, as it does for a hint: a step rated
    /// Think twice or Dangerous, one that turns on compatibility mode, or
    /// one from the app's own output. A step it did not ask about goes
    /// without --yes, so where SAM now rates it higher than the page showed
    /// (review of PR #149: the window passed --yes for every repair step),
    /// the command line refuses it and the window draws the page again
    /// with a short notice instead of applying it unasked.
    #[test]
    fn the_window_confirms_a_repair_step_exactly_when_it_asked() {
        use super::data::{apply_args, stale_rating_notice, window_asks};
        use crate::backend::CliError;
        let step = |risk: &str, kind: &str, from_app: bool| json!({"id": "s", "risk": risk, "action": {"kind": kind}, "from_app_output": from_app});
        for (risk, kind, from_app, expect) in [
            ("high", "set", false, true),
            ("dangerous", "set", false, true),
            ("medium", "compat", false, true),
            ("medium", "set", false, false),
            ("low", "set", false, false),
            // From the app's own output: always asked, and so confirmed,
            // whatever its rating (regression #69: the command line
            // refuses it without --yes, and the window would be stuck).
            ("low", "set", true, true),
            ("medium", "set", true, true),
        ] {
            let asked = window_asks(&step(risk, kind, from_app));
            assert_eq!(asked, expect, "{risk} {kind} from app {from_app}");
            let args = apply_args("app-1", "s", true, asked);
            assert_eq!(&args[..4], ["repair", "app-1", "--apply", "s"]);
            assert_eq!(
                args.iter().any(|a| a == "--yes"),
                expect,
                "{risk} {kind} from app {from_app}: {args:?}"
            );
        }
        // Not asked: no --yes, whatever step it is.
        assert_eq!(
            apply_args("app-1", "x11", true, false),
            ["repair", "app-1", "--apply", "x11"]
        );
        assert_eq!(
            apply_args("app-1", "x11", true, true),
            ["repair", "app-1", "--apply", "x11", "--yes"]
        );
        // The command line's refusal of a step the window did not ask
        // about becomes the short notice, never advice to add --yes.
        for code in ["step-needs-yes", "repair-needs-yes"] {
            let notice = stale_rating_notice(&CliError::coded(code, "x"));
            assert!(notice.is_some_and(|t| !t.contains("--yes")), "{code}");
        }
    }

    /// Creating a sandbox confirms the page's settings for the command line
    /// with --yes exactly when they add something rated Think twice or
    /// Dangerous to the preview's recommendation, which the settings editor
    /// asked about; settings equal to the recommendation, unreadable ones,
    /// or a page without its preview go without --yes, so the command line
    /// decides. Removing an app goes
    /// with --yes after the page's own dialog, with and without its data.
    #[test]
    fn the_window_confirms_a_new_sandbox_and_a_removal_exactly_when_it_asked() {
        use super::data::{add_args, create_adds, create_args, remove_args};
        use sam_core::permissions::{NetworkMode, PermissionSet};
        let strict = PermissionSet::strict_gui();
        let mut network = strict.clone();
        network.network.mode = NetworkMode::Full;
        let preview = json!({"recommended": strict, "permissions": strict});
        let adds = create_adds(&preview, &json!(network));
        assert!(
            adds.iter().any(|i| i.key == "network.mode"),
            "the whole network is named: {adds:?}"
        );
        assert!(create_adds(&preview, &json!(strict)).is_empty());
        assert!(create_adds(&json!({}), &json!(network)).is_empty());
        assert!(create_adds(&preview, &json!("not settings")).is_empty());
        assert_eq!(
            add_args("/a/App.AppImage", false, true),
            [
                "add",
                "/a/App.AppImage",
                "--accept",
                "--permissions-stdin",
                "--progress",
                "--yes"
            ]
        );
        assert_eq!(
            add_args("/a/App.AppImage", true, false),
            [
                "add",
                "/a/App.AppImage",
                "--accept",
                "--permissions-stdin",
                "--hide-duplicates",
                "--progress"
            ]
        );
        // What Create sends: --yes exactly for settings that add a risk to
        // the preview's recommendation, never without a preview.
        let yes = |args: Vec<String>| args.iter().any(|a| a == "--yes");
        assert!(yes(create_args(
            Some(&preview),
            &json!(network),
            "/a/App.AppImage",
            false
        )));
        assert!(!yes(create_args(
            Some(&preview),
            &json!(strict),
            "/a/App.AppImage",
            false
        )));
        assert!(!yes(create_args(
            None,
            &json!(network),
            "/a/App.AppImage",
            false
        )));
        assert_eq!(
            create_args(Some(&preview), &json!(strict), "/a/App.AppImage", true),
            add_args("/a/App.AppImage", true, false)
        );
        assert_eq!(
            remove_args("app-1", false, false),
            ["remove", "app-1", "--yes"]
        );
        assert_eq!(
            remove_args("app-1", true, true),
            ["remove", "app-1", "--keep-data", "--stop", "--yes"]
        );
    }

    /// "Confirm Settings" names what the changed settings let the app do
    /// before it may start again: the whole home and X11 written into the record
    /// from outside appear in the question (audit G-F12/13: one click
    /// confirmed them unseen).
    #[test]
    fn confirming_changed_settings_names_what_they_allow() {
        use sam_core::permissions::PermissionSet;
        let mut p = PermissionSet::default();
        let (calm, risky) =
            super::confirm_outside_text(Some(&serde_json::to_value(&p).unwrap()), false);
        assert!(!risky, "{calm}");
        assert!(calm.contains("not what changed"), "{calm}");
        p.set_key("filesystem.home", "true").unwrap();
        p.set_key("filesystem.home_access", "rw").unwrap();
        p.set_key("display.x11", "true").unwrap();
        let (body, risky) =
            super::confirm_outside_text(Some(&serde_json::to_value(&p).unwrap()), false);
        assert!(risky);
        assert!(body.contains("X11"), "{body}");
        assert!(body.contains("Dangerous"), "{body}");
        // "Your files" on: the question names the places outside the home,
        // as every question before "your files" does; without it, not.
        let note = sam_core::permissions::your_files_outside_home_note();
        assert!(!body.contains(&note), "{body}");
        let mut files = p.clone();
        files.set_key("filesystem.files", "ro").unwrap();
        let (with_files, _) =
            super::confirm_outside_text(Some(&serde_json::to_value(&files).unwrap()), false);
        assert!(with_files.contains(&note), "{with_files}");
        let (file, _) = super::confirm_outside_text(Some(&serde_json::to_value(&p).unwrap()), true);
        assert!(file.contains("AppImage file was replaced"), "{file}");
        // Settings it cannot read are never called harmless.
        assert!(super::confirm_outside_text(Some(&json!({"filesystem": 3})), false).1);
        assert!(super::confirm_outside_text(None, false).1);
    }

    /// A try the place check stopped stays apart from the last start that
    /// ran (owner decision A): beside a last start without Landlock, the
    /// header still says the protection was missing, never the green
    /// "Sandboxed"; beside one that worked, the page offers no repair step,
    /// and beside one that failed, it still does. The page's own line names
    /// the try's place and what SAM moved aside during it; without a try,
    /// or once a later start cleared it, there is none.
    #[test]
    fn a_stopped_try_is_shown_apart_from_the_last_start_that_ran() {
        let stopped = json!({
            "started_at": 20,
            "launcher": 42,
            "place": "/home/u/work/proj",
            "summary": "SAM stopped the start before the app ran: ~/work/proj is not the folder SAM chose for this start. Try again.",
            "moved_aside": ["~/.bash_profile → ~/.local/share/sam/moved-aside/.bash_profile"],
        });
        let lacking = json!({
            "last_launch": {"success": true, "missing_layers": ["Landlock"]},
            "stopped_try": stopped,
        });
        let (_, tone, tip) = super::status_label(true, &super::missing_layers(Some(&lacking)));
        assert_eq!(tone, "warn");
        assert!(tip.contains("Landlock"), "{tip}");
        assert!(!super::last_start_failed(&lacking));
        assert!(super::last_start_failed(
            &json!({"last_launch": {"success": false}, "stopped_try": stopped})
        ));
        let (title, text) = super::stopped_try_line(&lacking).unwrap();
        assert!(title.contains("stopped"), "{title}");
        for words in ["~/work/proj", "Try again.", ".bash_profile"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert_eq!(
            super::stopped_try_line(&json!({"last_launch": {"success": true}})),
            None
        );
        assert_eq!(super::stopped_try_line(&json!({"stopped_try": null})), None);
    }

    /// A try stopped because extra folders lead somewhere else now gets
    /// the page's own row (decision 7 of 2026-11-23): its lines come from
    /// the record of that try, one per folder, each with both places and
    /// the new place's risk words, a target's text shown as text only; the
    /// general row of a stopped try is not shown beside it. The question
    /// before the confirmation names every line.
    #[test]
    fn moved_extra_folders_are_listed_from_the_stopped_try() {
        let entry = json!({"stopped_try": {
            "started_at": 20,
            "place": "/home/u/Music",
            "summary": "SAM did not start Probe",
            "moved_folders": [
                {"folder": "~/Music", "write": true, "was": "/data/music", "now": "/data/<b>odd</b>\nname"},
                {"folder": "~/Notes", "now": "/data/notes"},
            ],
        }});
        let lines = super::moved_folder_lines(&entry);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("~/Music") && lines[0].contains("/data/music"),
            "{lines:?}"
        );
        assert!(lines[0].contains("Think twice"), "{lines:?}");
        assert!(
            !lines[0].contains('<') && !lines[0].contains('\n'),
            "{lines:?}"
        );
        assert!(lines[1].contains("not yet remembered"), "{lines:?}");
        assert!(lines[1].contains("Some access"), "{lines:?}");
        assert_eq!(super::stopped_try_line(&entry), None);
        let asked = super::confirm_places_text(&lines, false, &[]);
        for l in &lines {
            assert!(asked.contains(l.as_str()), "{asked}");
        }
        assert!(!asked.contains("settings SAM chose"), "{asked}");
        assert!(!asked.contains("updated AppImage"), "{asked}");
        let first = super::confirm_places_text(&lines, true, &[]);
        assert!(first.contains("settings SAM chose"), "{first}");
        // An update note waits: the question names it, as the page hides
        // its row while moved folders wait.
        let updated = super::confirm_places_text(&lines, false, &["Network".into()]);
        assert!(
            updated.contains("updated AppImage") && updated.contains("Network"),
            "{updated}"
        );
        assert!(super::moved_folders_text(&lines).contains("~/Notes"));
        assert!(super::moved_places_to_confirm(&entry));
        // Another stop: no such lines, its own row.
        let other = json!({"stopped_try": {"started_at": 20, "summary": "x"}});
        assert!(super::moved_folder_lines(&other).is_empty());
        assert!(super::stopped_try_line(&other).is_some());
        assert!(!super::moved_places_to_confirm(&other));
        // Only places whose name is not text: nothing to confirm.
        let unnamed = json!({"stopped_try": {"started_at": 20, "moved_folders": [
            {"folder": "~/Music", "write": true, "was": "/data/music"},
        ]}});
        assert!(!super::moved_folder_lines(&unnamed).is_empty());
        assert!(!super::moved_places_to_confirm(&unnamed));
    }

    /// *Mark as Reviewed* and *Got It* confirm through `review`, which also
    /// stores the new places of moved extra folders: while such folders
    /// wait, neither is offered, so the question of *Confirm New Places* is
    /// the only way to confirm them (decision 7 of 2026-11-23, review L4).
    /// Without them both are offered as before: *Got It* for an update
    /// note unless settings changed outside SAM wait, *Mark as Reviewed*
    /// for settings not reviewed yet without an update note.
    #[test]
    fn one_click_confirmations_wait_for_moved_folders() {
        use super::OneClick;
        let moved = json!([{"folder": "~/Music", "write": true, "was": "/a", "now": "/b"}]);
        let note = json!({"pending_changes": ["Network"], "stopped_try": null});
        let note_moved =
            json!({"pending_changes": ["Network"], "stopped_try": {"moved_folders": moved}});
        let plain = json!({"pending_changes": [], "stopped_try": null});
        let plain_moved = json!({"pending_changes": [], "stopped_try": {"moved_folders": moved}});
        let other_stop =
            json!({"pending_changes": ["Network"], "stopped_try": {"moved_folders": []}});
        let (yes, no) = (true, false);
        for (entry, badge, want) in [
            (
                &note,
                "ready",
                OneClick {
                    mark_reviewed: no,
                    got_it: yes,
                },
            ),
            (
                &note,
                "changed-outside",
                OneClick {
                    mark_reviewed: no,
                    got_it: no,
                },
            ),
            (
                &note_moved,
                "ready",
                OneClick {
                    mark_reviewed: no,
                    got_it: no,
                },
            ),
            (
                &other_stop,
                "ready",
                OneClick {
                    mark_reviewed: no,
                    got_it: yes,
                },
            ),
            (
                &plain,
                "needs-review",
                OneClick {
                    mark_reviewed: yes,
                    got_it: no,
                },
            ),
            (
                &plain_moved,
                "needs-review",
                OneClick {
                    mark_reviewed: no,
                    got_it: no,
                },
            ),
            (
                &plain,
                "ready",
                OneClick {
                    mark_reviewed: no,
                    got_it: no,
                },
            ),
        ] {
            assert_eq!(super::one_click(entry, badge), want, "{badge}: {entry}");
        }
    }

    /// The header's "Sandboxed" is green only while the last start had
    /// every protection layer; with one missing it is amber and names the
    /// layer (audit G-F15: it stayed green).
    #[test]
    fn the_header_is_not_green_while_a_protection_layer_was_missing() {
        let full = json!({"last_launch": {"missing_layers": []}});
        let lacking = json!({"last_launch": {"missing_layers": ["Landlock"]}});
        let tone = |e: &serde_json::Value| {
            let m = super::missing_layers(Some(e));
            super::status_label(true, &m)
        };
        assert_eq!(tone(&full).1, "good");
        assert_eq!(tone(&json!({})).1, "good");
        let (_, t, tip) = tone(&lacking);
        assert_eq!(t, "warn");
        assert!(tip.contains("Landlock"), "{tip}");
        assert_eq!(super::status_label(false, &[]).1, "neutral");
    }
}
