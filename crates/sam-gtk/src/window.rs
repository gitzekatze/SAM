// SPDX-License-Identifier: GPL-3.0-or-later
//! The main window: a Flatseal-style split view. Left: where SAM looks for
//! AppImages (pinned) and every AppImage it found. Right: the selected app,
//! or SAM's preferences, presets or diagnostics.

use crate::i18n::tr;
use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use serde_json::{json, Value};

use crate::app_page::AppPage;
use crate::backend::Backend;
use crate::perms::{self, Catalog};
use crate::util::{self, esc};
use sam_core::errln;

/// Startup options from the command line.
#[derive(Default, Clone)]
pub struct Startup {
    pub page: String,
    pub app: String,
    pub files: Vec<String>,
}

/// One line in the app list: a found AppImage, a sandboxed app, or both.
#[derive(Clone, Default, PartialEq)]
pub struct Row {
    pub key: String,
    pub id: String,
    pub path: String,
    pub name: String,
    pub icon: String,
    pub sandboxed: bool,
    pub badge: String,
    pub problem: String,
    pub unsandboxed_entry: bool,
    pub moved: bool,
}

#[derive(Default)]
pub struct State {
    pub config: Value,
    pub catalog: Catalog,
    pub apps: Vec<Value>,
    pub discovered: Vec<Value>,
    pub selected: String,
    pub loaded: bool,
    pub filter: String,
    pub search: String,
}

pub struct App {
    pub window: adw::ApplicationWindow,
    pub backend: Backend,
    pub toasts: adw::ToastOverlay,
    pub split: adw::NavigationSplitView,
    /// The two-column window ("main") or the Permissions page, which covers
    /// both columns ("permissions").
    top: gtk::Stack,
    permissions: RefCell<Option<Rc<crate::all_perms::PermsPage>>>,
    pub state: RefCell<State>,
    sidebar: OnceCell<Sidebar>,
    /// The page shown on the right, kept alive while it is shown.
    current: RefCell<Option<Rc<dyn std::any::Any>>>,
    spinner: gtk::Spinner,
    /// Watches the locations; AppImages appear and disappear by themselves.
    monitors: RefCell<Vec<gio::FileMonitor>>,
    /// A pending refresh after file changes (several changes, one refresh).
    refresh_pending: std::cell::Cell<bool>,
}

struct Sidebar {
    locations: gtk::ListBox,
    /// "Your Downloads folder has … AppImages" with "Add Downloads", shown
    /// only while Downloads is not a location and holds AppImages.
    downloads: gtk::Box,
    /// "Also search the Downloads folder", with a count while it is off.
    downloads_label: gtk::Label,
    list: gtk::ListBox,
    stack: gtk::Stack,
    empty: adw::StatusPage,
    rows: RefCell<Vec<Row>>,
    selecting: std::cell::Cell<bool>,
}

impl App {
    pub fn new(app: &adw::Application) -> Rc<App> {
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title(tr("SAM - Sandboxed AppImage Manager"))
            .default_width(1180)
            .default_height(800)
            .width_request(360)
            .height_request(400)
            .build();
        let split = adw::NavigationSplitView::builder()
            .min_sidebar_width(300.0)
            .max_sidebar_width(460.0)
            .sidebar_width_fraction(0.38)
            .build();
        let toasts = adw::ToastOverlay::new();
        let top = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::SlideLeftRight)
            .build();
        top.add_named(&split, Some("main"));
        toasts.set_child(Some(&top));
        window.set_content(Some(&toasts));
        // px, not sp: libadwaita 1.5 (Ubuntu 24.04) did not apply an `sp`
        // condition here, so narrow windows kept both columns and overflowed.
        let bp = adw::Breakpoint::new(
            adw::BreakpointCondition::parse("max-width: 720px")
                .expect("a fixed breakpoint condition parses"),
        );
        bp.add_setter(&split, "collapsed", Some(&true.to_value()));
        window.add_breakpoint(bp);

        // gtk::Spinner rather than adw::Spinner: works with libadwaita 1.5.
        let spinner = gtk::Spinner::builder()
            .spinning(true)
            .visible(false)
            .build();
        let sp = spinner.clone();
        let backend = Backend::new(move |busy| sp.set_visible(busy));
        let me = Rc::new(App {
            window,
            backend,
            toasts,
            split,
            top,
            permissions: RefCell::new(None),
            state: RefCell::new(State {
                filter: "all".into(),
                ..Default::default()
            }),
            sidebar: OnceCell::new(),
            current: RefCell::new(None),
            spinner,
            monitors: RefCell::new(Vec::new()),
            refresh_pending: std::cell::Cell::new(false),
        });
        me.build_sidebar();
        me.install_actions();
        me.install_drop();
        me.show_welcome();
        me
    }

    // ------------------------------------------------------------ feedback

    pub fn toast(&self, text: &str) {
        if !text.is_empty() {
            self.toasts
                .add_toast(adw::Toast::builder().title(esc(text)).timeout(4).build());
        }
    }

    /// After a new language was chosen: a note with a button that starts
    /// the window again in that language. Apps keep running.
    pub fn offer_restart(&self) {
        let t = adw::Toast::builder()
            .title(esc(&tr(
                "The new language is used after SAM restarts. Your apps keep running.",
            )))
            .button_label(tr("Restart Now"))
            .timeout(0)
            .build();
        let window = self.window.clone();
        t.connect_button_clicked(move |_| {
            crate::i18n::RESTART.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(a) = window.application() {
                a.quit();
            }
        });
        self.toasts.add_toast(t);
    }

    /// A note whose whole text is shown, over as many lines as it needs. A
    /// toast's own title stays on one line and cuts a longer text off; a
    /// stop's text names a place and what helps there, which must not be
    /// lost, nor may the way on that a start SAM did not begin names. The
    /// text is plain, never markup.
    fn toast_in_full(&self, text: &str) {
        self.toasts.add_toast(Self::full_text_toast(text));
    }

    /// The toast [`App::toast_in_full`] shows, for a caller that adds a
    /// button to it first: its whole text `text`, plain, over as many
    /// lines as it needs.
    fn full_text_toast(text: &str) -> adw::Toast {
        let label = gtk::Label::builder()
            .label(text)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .max_width_chars(60)
            .xalign(0.0)
            .build();
        adw::Toast::builder()
            .custom_title(&label)
            .timeout(8)
            .build()
    }

    pub fn report_error(&self, e: &str) {
        errln!("sam-jail: {e}");
        let t = adw::Toast::builder().title(esc(e)).timeout(8).build();
        self.toasts.add_toast(t);
    }

    /// [`App::report_error`] with the whole text shown, over as many lines
    /// as it needs ([`App::toast_in_full`]): for an error that may be a
    /// stop, whose text names a place and what helps there.
    pub fn report_error_in_full(&self, e: &str) {
        errln!("sam-jail: {e}");
        self.toast_in_full(e);
    }

    /// The error `e` of a command, shown in full where it is a stop of a
    /// start ([`error_in_full`]), else as [`App::report_error`] shows it.
    pub fn report_command_error(&self, e: &crate::backend::CliError) {
        if error_in_full(e) {
            self.report_error_in_full(e);
        } else {
            self.report_error(e);
        }
    }

    // ------------------------------------------------------------ data

    pub async fn load_catalog(self: &Rc<Self>) {
        if let Ok(v) = self.backend.call(&["permissions"], None).await {
            self.state.borrow_mut().catalog = Rc::new(perms::parse_catalog(&v));
        }
    }

    pub async fn load_config(self: &Rc<Self>) {
        let mut cfg = self.backend.call(&["config", "show"], None).await;
        // The old "Also search the Downloads folder" switch becomes an
        // ordinary location, once.
        if let Ok(v) = &cfg {
            if util::bool_of(v, "general.scan_downloads") {
                if let Some(d) =
                    sam_core::host::xdg_user_dirs(&sam_core::util::home_dir()).get("downloads")
                {
                    let mut dirs = util::list_of(v, "general.scan_directories");
                    if !dirs.iter().any(|p| sam_core::util::expand_home(p) == *d) {
                        dirs.push(util::tildify(&d.to_string_lossy()));
                    }
                    let _ = self
                        .backend
                        .call(
                            &[
                                "config",
                                "set",
                                "general.scan_directories",
                                &serde_json::to_string(&dirs).expect("a list of paths serializes"),
                            ],
                            None,
                        )
                        .await;
                }
                let _ = self
                    .backend
                    .call(&["config", "set", "general.scan_downloads", "false"], None)
                    .await;
                cfg = self.backend.call(&["config", "show"], None).await;
            }
        }
        match cfg {
            Ok(v) => {
                apply_theme(util::str_of(&v, "general.theme"));
                crate::perms::set_unpack_location(util::str_of(&v, "extraction.location"));
                self.state.borrow_mut().config = v;
                self.refresh_locations();
            }
            Err(e) => self.report_error(&e),
        }
    }

    /// Saves one setting and loads the settings again; false when the
    /// save failed (the control that asked for it then shows the stored
    /// value again, audit G-F15). `asked`: the window asked before this
    /// change, which confirms it for the command line.
    pub async fn set_config(self: &Rc<Self>, key: &str, value: &str, asked: bool) -> bool {
        let args = config_set_args(key, value, asked);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let saved = match self.backend.call(&args, None).await {
            Ok(_) => true,
            Err(e) => {
                self.report_error(&e);
                false
            }
        };
        self.load_config().await;
        saved
    }

    pub async fn refresh_apps(self: &Rc<Self>) {
        match self.backend.call(&["list"], None).await {
            Ok(v) => self.state.borrow_mut().apps = v.as_array().cloned().unwrap_or_default(),
            Err(e) => self.report_error(&e),
        }
        if let Ok(d) = self.backend.call(&["discover"], None).await {
            self.state.borrow_mut().discovered = d
                .get("apps")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
        }
        self.state.borrow_mut().loaded = true;
        self.rebuild_list();
        self.count_downloads().await;
    }

    /// While Downloads is not searched, say how many AppImages wait there:
    /// browsers save new AppImages to Downloads, and an empty list would
    /// not tell a new user where theirs went.
    async fn count_downloads(self: &Rc<Self>) {
        let Some(sb) = self.sidebar.get() else { return };
        let dir = sam_core::host::xdg_user_dirs(&sam_core::util::home_dir())
            .get("downloads")
            .cloned();
        // Downloads is an ordinary location; the hint shows only while it
        // is not one.
        let searched = dir.as_ref().is_some_and(|d| {
            util::list_of(&self.state.borrow().config, "general.scan_directories")
                .iter()
                .any(|p| sam_core::util::expand_home(p) == *d)
        });
        let count = match (searched, dir) {
            (false, Some(d)) if d.is_dir() => self
                .backend
                .call(&["scan", &d.to_string_lossy()], None)
                .await
                .ok()
                .and_then(|v| {
                    v.get("found").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .filter(|x| x.get("registered").is_none_or(Value::is_null))
                            .count()
                    })
                })
                .unwrap_or(0),
            _ => 0,
        };
        sb.downloads.set_visible(count > 0);
        sb.downloads_label.set_text(&match count {
            1 => tr("Your Downloads folder has 1 AppImage that SAM does not list yet."),
            n => crate::i18n::trn(
                "Your Downloads folder has {n} AppImage that SAM does not list yet.",
                "Your Downloads folder has {n} AppImages that SAM does not list yet.",
                n as u64,
                &[],
            ),
        });
    }

    /// After a change to one sandboxed app (settings, review, repair):
    /// re-reads only the registered apps, not every AppImage on disk.
    pub async fn refresh_registered(self: &Rc<Self>) {
        match self.backend.call(&["list"], None).await {
            Ok(v) => self.state.borrow_mut().apps = v.as_array().cloned().unwrap_or_default(),
            Err(e) => self.report_error(&e),
        }
        self.rebuild_list();
    }

    /// Refresh in the background (for callbacks that are not async).
    pub fn refresh_apps_later(self: &Rc<Self>) {
        let me = self.clone();
        glib::spawn_future_local(async move { me.refresh_apps().await });
    }

    fn rows(&self) -> Vec<Row> {
        let st = self.state.borrow();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for d in &st.discovered {
            let sid = util::str_of(d, "sandboxed");
            let a = if sid.is_empty() {
                None
            } else {
                st.apps.iter().find(|x| util::str_of(x, "id") == sid)
            };
            let r = Row {
                key: a
                    .map(|a| util::str_of(a, "id").to_string())
                    .unwrap_or_else(|| util::str_of(d, "path").to_string()),
                id: a
                    .map(|a| util::str_of(a, "id").to_string())
                    .unwrap_or_default(),
                path: util::str_of(d, "path").to_string(),
                name: a
                    .map(|a| util::str_of(a, "name"))
                    .unwrap_or(util::str_of(d, "name"))
                    .to_string(),
                icon: a
                    .map(|a| util::str_of(a, "icon_path"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or(util::str_of(d, "icon"))
                    .to_string(),
                sandboxed: a.is_some(),
                badge: a
                    .map(|a| util::str_of(a, "badge").to_string())
                    .unwrap_or_default(),
                problem: a
                    .map(|a| util::str_of(a, "last_problem").to_string())
                    .unwrap_or_default(),
                unsandboxed_entry: d
                    .get("menu_entries")
                    .and_then(Value::as_array)
                    .is_some_and(|m| !m.is_empty()),
                moved: d.get("moved_from").is_some_and(|m| !m.is_null()),
            };
            if a.is_some() {
                seen.insert(r.id.clone());
            }
            out.push(r);
        }
        // Sandboxed apps whose AppImage file is missing.
        for a in &st.apps {
            let id = util::str_of(a, "id");
            if !seen.contains(id) {
                out.push(Row {
                    key: id.into(),
                    id: id.into(),
                    path: util::str_of(a, "source_path").into(),
                    name: util::str_of(a, "name").into(),
                    icon: util::str_of(a, "icon_path").into(),
                    sandboxed: true,
                    badge: util::str_of(a, "badge").into(),
                    problem: util::str_of(a, "last_problem").into(),
                    ..Default::default()
                });
            }
        }
        let q = st.search.to_lowercase();
        let filter = st.filter.clone();
        out.retain(|r| {
            (q.is_empty()
                || r.name.to_lowercase().contains(&q)
                || r.path.to_lowercase().contains(&q))
                && match filter.as_str() {
                    "sandboxed" => r.sandboxed,
                    "unsandboxed" => !r.sandboxed,
                    _ => true,
                }
        });
        out.sort_by(|a, b| {
            b.sandboxed
                .cmp(&a.sandboxed)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        out
    }

    // ------------------------------------------------------------ sidebar

    fn build_sidebar(self: &Rc<Self>) {
        let view = adw::ToolbarView::new();
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&adw::WindowTitle::new(
            "SAM",
            &tr("Sandboxed AppImage Manager"),
        )));
        let menu = gio::Menu::new();
        let sect = gio::Menu::new();
        sect.append(Some(&tr("My Presets")), Some("win.show-presets"));
        sect.append(Some(&tr("Diagnostics")), Some("win.show-diagnostics"));
        sect.append(Some(&tr("User Guide")), Some("win.show-guide"));
        sect.append(Some(&tr("Preferences")), Some("win.show-preferences"));
        // The language the window shows now, named in that language.
        let shown = std::env::var_os(sam_core::i18n::SYSTEM_LANGUAGE_VAR)
            .and_then(|_| std::env::var("LANGUAGE").ok())
            .and_then(|c| crate::i18n::chosen_language_name(&c))
            .map(str::to_string)
            .unwrap_or_else(|| tr("System"));
        sect.append(
            Some(&crate::i18n::trf(
                "Language: {language}",
                &[("language", &shown)],
            )),
            Some("win.show-language"),
        );
        menu.append_section(None, &sect);
        let about = gio::Menu::new();
        // SAM updates itself only as an AppImage; packages update through
        // the package manager. Only SAM's own AppImage counts, not a
        // `$APPIMAGE` inherited from another one.
        if sam_core::util::own_appimage().is_some() {
            about.append(Some(&tr("Check for SAM Updates")), Some("win.self-update"));
        }
        about.append(Some(&tr("About SAM")), Some("win.about"));
        menu.append_section(None, &about);
        let menu_btn = gtk::MenuButton::builder()
            .icon_name("open-menu-symbolic")
            .menu_model(&menu)
            .tooltip_text(tr("Main menu"))
            .primary(true)
            .build();
        // Logo and menu button have the same size, so the title block sits
        // exactly in the middle between them; the logo is as tall as the
        // two lines of the title.
        menu_btn.add_css_class("sam-header-square");
        header.pack_end(&menu_btn);
        // SAM's logo opens the start page. It replaces the window icon of the
        // desktop's button layout (`icon:…`), which cannot be clicked.
        let layout = gtk::Settings::default()
            .and_then(|st| st.gtk_decoration_layout())
            .map(|l| l.to_string())
            .unwrap_or_else(|| ":close".into());
        let stripped = layout
            .split(':')
            .map(|side| {
                side.split(',')
                    .filter(|b| !b.is_empty() && *b != "icon")
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join(":");
        header.set_decoration_layout(Some(&stripped));
        let logo = gtk::Image::from_icon_name("io.github.gitzekatze.SAM");
        logo.set_pixel_size(34);
        let home = gtk::Button::builder()
            .child(&logo)
            .tooltip_text(tr("Start page"))
            .name("home-button")
            .build();
        home.add_css_class("flat");
        home.add_css_class("sam-header-square");
        let w = Rc::downgrade(self);
        home.connect_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                me.show_home();
            }
        });
        header.pack_start(&home);
        view.add_top_bar(&header);

        // The left column scrolls as a whole: the AppImage locations (the
        // list grows with every entry), the Downloads switch, then filter,
        // search and the AppImages found.
        // Both headline rows have the same height and the same gap (HEAD_GAP)
        // to what follows them.
        const HEAD_GAP: i32 = 8;
        let heads = gtk::SizeGroup::new(gtk::SizeGroupMode::Vertical);
        // The same gap (BLOCK_GAP) above the first heading as between the
        // two blocks.
        const BLOCK_GAP: i32 = 18;
        let loc_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .margin_start(12)
            .margin_end(12)
            .margin_top(BLOCK_GAP)
            .margin_bottom(0)
            .build();
        loc_box.add_css_class("sam-locations");
        let loc_head = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        heads.add_widget(&loc_head);
        let loc_title = gtk::Label::builder()
            .label(tr("AppImage locations"))
            .xalign(0.0)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        loc_title.add_css_class("heading");
        loc_head.append(&loc_title);
        let add_folder = gtk::Button::builder()
            .icon_name("folder-new-symbolic")
            .tooltip_text(tr("Search a folder for AppImages"))
            .build();
        add_folder.add_css_class("flat");
        let add_file = gtk::Button::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text(tr("Add a single AppImage file"))
            .build();
        add_file.add_css_class("flat");
        loc_head.append(&add_folder);
        loc_head.append(&add_file);
        loc_box.append(&loc_head);
        let locations = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .build();
        locations.add_css_class("boxed-list");
        locations.add_css_class("sam-location-list");
        locations.set_margin_top(HEAD_GAP);
        loc_box.append(&locations);
        let dl_row = gtk::Box::builder()
            .spacing(8)
            .margin_top(8)
            .visible(false)
            .build();
        let dl_label = gtk::Label::builder()
            .xalign(0.0)
            .hexpand(true)
            .wrap(true)
            .build();
        dl_label.add_css_class("caption");
        let dl_add = gtk::Button::builder()
            .label(tr("Add Downloads"))
            .valign(gtk::Align::Center)
            .tooltip_text(tr("Add the Downloads folder to the AppImage locations"))
            .build();
        dl_add.add_css_class("flat");
        dl_row.append(&dl_label);
        dl_row.append(&dl_add);
        loc_box.append(&dl_row);
        let downloads = dl_row.clone();
        let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
        column.append(&loc_box);

        // Headline, filter, then search.
        let filter_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .margin_start(12)
            .margin_end(12)
            .margin_top(BLOCK_GAP)
            .margin_bottom(6)
            .build();
        let found_head = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        heads.add_widget(&found_head);
        let found_title = gtk::Label::builder()
            .label(tr("AppImages found"))
            .xalign(0.0)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        found_title.add_css_class("heading");
        found_head.append(&found_title);
        // The locations are watched, so this is a manual fallback; it sits
        // where the "+" sits at "AppImage locations", with the busy
        // indicator beside it.
        found_head.append(&self.spinner);
        let refresh = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .tooltip_text(tr("Search the locations again"))
            .action_name("win.refresh")
            .valign(gtk::Align::Center)
            .build();
        refresh.add_css_class("flat");
        found_head.append(&refresh);
        filter_box.append(&found_head);
        let all_perms = gtk::Button::builder()
            .label(tr("Permission Manager"))
            .tooltip_text(tr(
                "See what every sandboxed app may access, and change several apps at once",
            ))
            .action_name("win.show-permissions")
            .margin_top(HEAD_GAP)
            .name("all-permissions")
            .build();
        filter_box.append(&all_perms);
        // Segmented filter: linked toggle buttons (works with libadwaita 1.5).
        // Not homogeneous: three equal widths would need more room than the
        // narrowest window has. Each button expands, so the row stays full.
        let toggles = gtk::Box::builder().margin_top(8).build();
        toggles.add_css_class("linked");
        let mut first: Option<gtk::ToggleButton> = None;
        for (name, label) in [
            ("all", crate::i18n::n_("All")),
            ("sandboxed", crate::i18n::n_("Sandboxed")),
            ("unsandboxed", crate::i18n::n_("Not sandboxed")),
        ] {
            let b = gtk::ToggleButton::builder()
                .label(tr(label))
                .active(name == "all")
                .hexpand(true)
                .build();
            if let Some(f) = &first {
                b.set_group(Some(f));
            } else {
                first = Some(b.clone());
            }
            let w = Rc::downgrade(self);
            b.connect_toggled(move |b| {
                if !b.is_active() {
                    return;
                }
                if let Some(me) = w.upgrade() {
                    me.state.borrow_mut().filter = name.to_string();
                    me.rebuild_list();
                }
            });
            toggles.append(&b);
        }
        filter_box.append(&toggles);
        let search = gtk::SearchEntry::builder()
            .placeholder_text(tr("Search AppImages"))
            .margin_top(8)
            .build();
        search.update_property(&[gtk::accessible::Property::Label(&tr("Search AppImages"))]);
        filter_box.append(&search);
        column.append(&filter_box);

        // The app list.
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .name("app-list")
            .build();
        list.add_css_class("navigation-sidebar");
        let empty = adw::StatusPage::builder()
            .icon_name("system-search-symbolic")
            .title(tr("No AppImages Found"))
            .description(tr("Add a folder or a single AppImage file above, or drop an AppImage onto this window."))
            .build();
        empty.add_css_class("compact");
        let stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .vexpand(true)
            .build();
        stack.add_named(&list, Some("list"));
        stack.add_named(&empty, Some("empty"));
        column.append(&stack);
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&column)
            .build();
        view.set_content(Some(&scroll));

        let page = adw::NavigationPage::builder()
            .title(tr("SAM"))
            .child(&view)
            .build();
        util::name_icon_buttons(&page);
        self.split.set_sidebar(Some(&page));

        // Signals.
        let w = Rc::downgrade(self);
        add_folder.connect_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                me.pick_location(true);
            }
        });
        let w = Rc::downgrade(self);
        add_file.connect_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                me.pick_location(false);
            }
        });
        let w = Rc::downgrade(self);
        dl_add.connect_clicked(move |_| {
            let Some(me) = w.upgrade() else { return };
            if let Some(d) =
                sam_core::host::xdg_user_dirs(&sam_core::util::home_dir()).get("downloads")
            {
                let cfg = me.state.borrow().config.clone();
                let mut dirs = util::list_of(&cfg, "general.scan_directories");
                dirs.push(util::tildify(&d.to_string_lossy()));
                me.set_locations(dirs, util::list_of(&cfg, "general.scan_files"));
            }
        });
        let w = Rc::downgrade(self);
        search.connect_search_changed(move |s| {
            if let Some(me) = w.upgrade() {
                me.state.borrow_mut().search = s.text().to_string();
                me.rebuild_list();
            }
        });
        let w = Rc::downgrade(self);
        list.connect_row_selected(move |_, row| {
            let (Some(me), Some(row)) = (w.upgrade(), row) else {
                return;
            };
            let sb = me
                .sidebar
                .get()
                .expect("the sidebar is set when the window is built");
            if sb.selecting.get() {
                return;
            }
            let r = sb.rows.borrow().get(row.index() as usize).cloned();
            if let Some(r) = r {
                me.select_row(&r);
            }
        });
        let w = Rc::downgrade(self);
        list.set_header_func(move |row, before| {
            let Some(me) = w.upgrade() else { return };
            let Some(sb) = me.sidebar.get() else { return };
            if me.state.borrow().filter != "all" {
                row.set_header(None::<&gtk::Widget>);
                return;
            }
            let rows = sb.rows.borrow();
            let cur = rows.get(row.index() as usize).map(|r| r.sandboxed);
            let prev = before
                .and_then(|b| rows.get(b.index() as usize))
                .map(|r| r.sandboxed);
            if cur.is_some() && cur != prev {
                let l = gtk::Label::builder()
                    .label(crate::i18n::tr(if cur == Some(true) {
                        crate::i18n::n_("Sandboxed")
                    } else {
                        crate::i18n::n_("Not sandboxed")
                    }))
                    .xalign(0.0)
                    .margin_start(12)
                    .margin_top(if prev.is_some() { 14 } else { 4 })
                    .margin_bottom(4)
                    .build();
                l.add_css_class("heading");
                l.add_css_class("dim-label");
                l.add_css_class("caption-heading");
                row.set_header(Some(&l));
            } else {
                row.set_header(None::<&gtk::Widget>);
            }
        });

        let _ = self.sidebar.set(Sidebar {
            locations,
            downloads,
            downloads_label: dl_label.clone(),
            list,
            stack,
            empty,
            rows: RefCell::new(Vec::new()),
            selecting: std::cell::Cell::new(false),
        });
    }

    fn refresh_locations(self: &Rc<Self>) {
        let Some(sb) = self.sidebar.get() else { return };
        while let Some(c) = sb.locations.first_child() {
            sb.locations.remove(&c);
        }
        let cfg = self.state.borrow().config.clone();
        let mut locs: Vec<(String, bool)> = util::list_of(&cfg, "general.scan_directories")
            .into_iter()
            .map(|p| (p, false))
            .collect();
        locs.extend(
            util::list_of(&cfg, "general.scan_files")
                .into_iter()
                .map(|p| (p, true)),
        );
        for (path, file) in locs {
            let row = gtk::ListBoxRow::builder().activatable(false).build();
            let b = gtk::Box::builder()
                .spacing(8)
                .margin_start(10)
                .margin_end(4)
                .margin_top(3)
                .margin_bottom(3)
                .build();
            b.append(&gtk::Image::from_icon_name(if file {
                "application-vnd.appimage"
            } else {
                "folder-symbolic"
            }));
            let l = gtk::Label::builder()
                .label(util::plain(&util::tildify(&path)))
                .xalign(0.0)
                .hexpand(true)
                .ellipsize(gtk::pango::EllipsizeMode::Middle)
                .build();
            l.add_css_class("caption");
            b.append(&l);
            row.set_tooltip_text(Some(&util::plain(&util::tildify(&path))));
            let rm = gtk::Button::builder()
                .icon_name("window-close-symbolic")
                .tooltip_text(tr("Stop searching here"))
                .valign(gtk::Align::Center)
                .build();
            rm.update_property(&[gtk::accessible::Property::Label(&crate::i18n::trf(
                "Stop searching {folder}",
                &[("folder", &util::plain(&util::tildify(&path)))],
            ))]);
            rm.add_css_class("flat");
            rm.add_css_class("circular");
            let w = Rc::downgrade(self);
            rm.connect_clicked(move |_| {
                if let Some(me) = w.upgrade() {
                    me.remove_location(&path, file);
                }
            });
            b.append(&rm);
            row.set_child(Some(&b));
            sb.locations.append(&row);
        }
        if sb.locations.first_child().is_none() {
            let row = gtk::ListBoxRow::builder().activatable(false).build();
            let l = gtk::Label::builder()
                .label(tr("No locations yet: add a folder or a file."))
                .margin_top(8)
                .margin_bottom(8)
                .build();
            l.add_css_class("dim-label");
            l.add_css_class("caption");
            row.set_child(Some(&l));
            sb.locations.append(&row);
        }
        self.watch_locations(&cfg);
    }

    /// Watches every location (and Downloads when it is searched). A change
    /// that may concern an AppImage refreshes the list a moment later, so a
    /// finished download or a deleted file shows up without *Refresh*.
    fn watch_locations(self: &Rc<Self>, cfg: &Value) {
        let mut paths: Vec<std::path::PathBuf> = util::list_of(cfg, "general.scan_directories")
            .iter()
            .map(|p| sam_core::util::expand_home(p))
            .collect();
        paths.extend(
            util::list_of(cfg, "general.scan_files")
                .iter()
                .map(|p| sam_core::util::expand_home(p)),
        );
        if util::bool_of(cfg, "general.scan_downloads") {
            if let Some(d) =
                sam_core::host::xdg_user_dirs(&sam_core::util::home_dir()).get("downloads")
            {
                paths.push(d.clone());
            }
        }
        let mut monitors = Vec::new();
        for p in paths.into_iter().filter(|p| p.exists()) {
            let file = gio::File::for_path(&p);
            let m = if p.is_dir() {
                file.monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
            } else {
                file.monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
            };
            let Ok(m) = m else { continue };
            let w = Rc::downgrade(self);
            m.connect_changed(move |_, f, other, ev| {
                use gio::FileMonitorEvent as E;
                if !matches!(
                    ev,
                    E::Created
                        | E::Deleted
                        | E::MovedIn
                        | E::MovedOut
                        | E::Renamed
                        | E::ChangesDoneHint
                ) {
                    return;
                }
                let relevant = |f: &gio::File| {
                    f.basename()
                        .is_some_and(|n| watched_name(&n.to_string_lossy()))
                };
                if !relevant(f) && !other.is_some_and(relevant) {
                    return;
                }
                if let Some(me) = w.upgrade() {
                    me.refresh_soon();
                }
            });
            monitors.push(m);
        }
        *self.monitors.borrow_mut() = monitors;
    }

    /// One refresh 1.5 s after the last burst of changes started.
    fn refresh_soon(self: &Rc<Self>) {
        if self.refresh_pending.replace(true) {
            return;
        }
        let w = Rc::downgrade(self);
        glib::timeout_add_local_once(std::time::Duration::from_millis(1500), move || {
            if let Some(me) = w.upgrade() {
                me.refresh_pending.set(false);
                me.refresh_apps_later();
            }
        });
    }

    fn set_locations(self: &Rc<Self>, dirs: Vec<String>, files: Vec<String>) {
        let me = self.clone();
        glib::spawn_future_local(async move {
            me.set_config(
                "general.scan_directories",
                &serde_json::to_string(&dirs).expect("a list of paths serializes"),
                false,
            )
            .await;
            me.set_config(
                "general.scan_files",
                &serde_json::to_string(&files).expect("a list of paths serializes"),
                false,
            )
            .await;
            me.refresh_apps().await;
        });
    }

    fn remove_location(self: &Rc<Self>, path: &str, file: bool) {
        let cfg = self.state.borrow().config.clone();
        let mut dirs = util::list_of(&cfg, "general.scan_directories");
        let mut files = util::list_of(&cfg, "general.scan_files");
        if file {
            files.retain(|p| p != path)
        } else {
            dirs.retain(|p| p != path)
        }
        self.set_locations(dirs, files);
    }

    fn pick_location(self: &Rc<Self>, folder: bool) {
        let me = self.clone();
        glib::spawn_future_local(async move {
            let home = gio::File::for_path(util::home());
            let picked = if folder {
                let d = gtk::FileDialog::builder()
                    .title(tr("Search a folder for AppImages"))
                    .initial_folder(&home)
                    .build();
                d.select_folder_future(Some(&me.window)).await.ok()
            } else {
                let filter = gtk::FileFilter::new();
                filter.set_name(Some("AppImages"));
                filter.add_pattern("*.AppImage");
                filter.add_pattern("*.appimage");
                let filters = gio::ListStore::new::<gtk::FileFilter>();
                filters.append(&filter);
                let d = gtk::FileDialog::builder()
                    .title(tr("Add an AppImage"))
                    .initial_folder(&home)
                    .filters(&filters)
                    .build();
                d.open_future(Some(&me.window)).await.ok()
            };
            let Some(p) = picked.and_then(|f| f.path()) else {
                return;
            };
            let p = util::tildify(&p.to_string_lossy());
            let cfg = me.state.borrow().config.clone();
            let mut dirs = util::list_of(&cfg, "general.scan_directories");
            let mut files = util::list_of(&cfg, "general.scan_files");
            let target = if folder { &mut dirs } else { &mut files };
            if !target.contains(&p) {
                target.push(p);
            }
            me.set_locations(dirs, files);
        });
    }

    /// Brings the list up to date. Rows are only rebuilt when something in
    /// them changed; otherwise just the selection follows, so keyboard
    /// navigation and the scroll position stay where they are.
    pub fn rebuild_list(self: &Rc<Self>) {
        let Some(sb) = self.sidebar.get() else { return };
        let rows = self.rows();
        if *sb.rows.borrow() == rows && sb.list.first_child().is_some() {
            self.sync_selection();
            return;
        }
        let had_focus = sb.list.has_focus() || sb.list.focus_child().is_some();
        sb.selecting.set(true);
        while let Some(c) = sb.list.first_child() {
            sb.list.remove(&c);
        }
        let selected = self.state.borrow().selected.clone();
        let mut select_idx = None;
        for (i, r) in rows.iter().enumerate() {
            sb.list.append(&app_row(r));
            if r.key == selected || (!selected.is_empty() && r.path == selected) {
                select_idx = Some(i);
            }
        }
        *sb.rows.borrow_mut() = rows;
        let loaded = self.state.borrow().loaded;
        let any = !sb.rows.borrow().is_empty();
        sb.stack
            .set_visible_child_name(if any || !loaded { "list" } else { "empty" });
        let filtered =
            !self.state.borrow().search.is_empty() || self.state.borrow().filter != "all";
        if filtered {
            sb.empty.set_title(&crate::i18n::tr("No AppImages Match"));
            sb.empty
                .set_description(Some(&crate::i18n::tr("Try another search or filter.")));
        } else {
            sb.empty.set_title(&crate::i18n::tr("No AppImages Found"));
            sb.empty.set_description(Some(&crate::i18n::tr("Add a folder or a single AppImage file above, or drop an AppImage onto this window.")));
        }
        match select_idx.and_then(|i| sb.list.row_at_index(i as i32)) {
            Some(r) => sb.list.select_row(Some(&r)),
            None => sb.list.unselect_all(),
        }
        sb.list.invalidate_headers();
        sb.selecting.set(false);
        if had_focus {
            if let Some(r) = sb.list.selected_row() {
                r.grab_focus();
            }
        }
    }

    /// Highlights the row of the selected app without rebuilding the list.
    fn sync_selection(self: &Rc<Self>) {
        let Some(sb) = self.sidebar.get() else { return };
        let selected = self.state.borrow().selected.clone();
        let idx = sb
            .rows
            .borrow()
            .iter()
            .position(|r| !selected.is_empty() && (r.key == selected || r.path == selected));
        sb.selecting.set(true);
        match idx.and_then(|i| sb.list.row_at_index(i as i32)) {
            Some(r) => {
                if sb.list.selected_row().as_ref() != Some(&r) {
                    sb.list.select_row(Some(&r));
                }
            }
            None => sb.list.unselect_all(),
        }
        sb.selecting.set(false);
    }

    // ------------------------------------------------------------ navigation

    fn show(self: &Rc<Self>, page: &adw::NavigationPage, keep: Option<Rc<dyn std::any::Any>>) {
        util::name_icon_buttons(page);
        self.split.set_content(Some(page));
        self.split.set_show_content(true);
        *self.current.borrow_mut() = keep;
    }

    pub fn show_welcome(self: &Rc<Self>) {
        let status = adw::StatusPage::builder()
            .icon_name("io.github.gitzekatze.SAM")
            .title(tr("Select an AppImage"))
            .description(tr("SAM lists the AppImages in the locations on the left. Pick one to see the settings SAM recommends, adjust them, and create a sandbox. Nothing is unpacked or run before you click Create Sandbox."))
            .build();
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        view.set_content(Some(&status));
        let page = adw::NavigationPage::builder()
            .title(tr("Welcome"))
            .child(&view)
            .build();
        self.split.set_content(Some(&page));
        *self.current.borrow_mut() = None;
    }

    /// The start page: no AppImage selected, SAM's logo and a short intro.
    pub fn show_home(self: &Rc<Self>) {
        self.state.borrow_mut().selected.clear();
        self.show_welcome();
        self.split.set_show_content(true);
        self.sync_selection();
    }

    /// Shows one AppImage on the right.
    pub fn select_row(self: &Rc<Self>, r: &Row) {
        self.state.borrow_mut().selected = r.key.clone();
        let page = AppPage::new(self, if r.sandboxed { &r.id } else { "" }, &r.path);
        let nav = page.page.clone();
        self.show(&nav, Some(page));
        self.sync_selection();
    }

    pub fn open_app(self: &Rc<Self>, id: &str) {
        let path = self
            .state
            .borrow()
            .apps
            .iter()
            .find(|a| util::str_of(a, "id") == id)
            .map(|a| util::str_of(a, "source_path").to_string())
            .unwrap_or_default();
        self.select_row(&Row {
            key: id.into(),
            id: id.into(),
            path,
            sandboxed: true,
            ..Default::default()
        });
    }

    pub fn open_file(self: &Rc<Self>, path: &str) {
        let d = self
            .state
            .borrow()
            .discovered
            .iter()
            .find(|d| util::str_of(d, "path") == path)
            .cloned();
        match d
            .map(|d| util::str_of(&d, "sandboxed").to_string())
            .filter(|s| !s.is_empty())
        {
            Some(id) => self.open_app(&id),
            None => self.select_row(&Row {
                key: path.into(),
                path: path.into(),
                ..Default::default()
            }),
        }
    }

    pub fn show_section(self: &Rc<Self>, section: &str) {
        self.state.borrow_mut().selected.clear();
        self.sync_selection();
        match section {
            "preferences" => {
                let p = crate::pages::preferences(self);
                self.show(&p, None);
            }
            "presets" => {
                let p = crate::pages::presets(self);
                self.show(&p.0, Some(p.1));
            }
            "diagnostics" => {
                let p = crate::pages::diagnostics(self);
                self.show(&p, None);
            }
            "language" => {
                let p = crate::pages::language(self);
                self.show(&p, None);
            }
            "guide" => {
                let p = crate::guide::page();
                self.show(&p, None);
            }
            _ => self.show_welcome(),
        }
    }

    /// Opens the Permissions page over both columns.
    pub fn show_permissions(self: &Rc<Self>) {
        let page = crate::all_perms::PermsPage::new(self);
        if let Some(old) = self.top.child_by_name("permissions") {
            self.top.remove(&old);
        }
        self.top.add_named(&page.root, Some("permissions"));
        self.top.set_visible_child_name("permissions");
        *self.permissions.borrow_mut() = Some(page);
    }

    /// Back from the Permissions page to the two columns.
    pub fn close_permissions(self: &Rc<Self>) {
        self.top.set_visible_child_name("main");
        self.permissions.borrow_mut().take();
        let me = self.clone();
        // The page stays until the slide ends; then it goes.
        glib::timeout_add_local_once(std::time::Duration::from_millis(400), move || {
            if me.permissions.borrow().is_none() {
                if let Some(old) = me.top.child_by_name("permissions") {
                    me.top.remove(&old);
                }
            }
        });
        let me = self.clone();
        glib::spawn_future_local(async move { me.refresh_registered().await });
        // The app page shown may have changed settings.
        let sel = self.state.borrow().selected.clone();
        if !sel.is_empty()
            && self
                .state
                .borrow()
                .apps
                .iter()
                .any(|a| util::str_of(a, "id") == sel)
        {
            self.open_app(&sel);
        }
    }

    /// Shows a page that is not tied to an app (preset editor).
    pub fn show_page(
        self: &Rc<Self>,
        page: &adw::NavigationPage,
        keep: Option<Rc<dyn std::any::Any>>,
    ) {
        self.show(page, keep);
    }

    // ------------------------------------------------------------ actions

    fn install_actions(self: &Rc<Self>) {
        let add = |name: &str, f: Box<dyn Fn(&Rc<App>)>| {
            let a = gio::SimpleAction::new(name, None);
            let w = Rc::downgrade(self);
            a.connect_activate(move |_, _| {
                if let Some(me) = w.upgrade() {
                    f(&me);
                }
            });
            self.window.add_action(&a);
        };
        add("show-guide", Box::new(|me| me.show_section("guide")));
        add("show-presets", Box::new(|me| me.show_section("presets")));
        add("show-permissions", Box::new(|me| me.show_permissions()));
        add(
            "show-diagnostics",
            Box::new(|me| me.show_section("diagnostics")),
        );
        add(
            "show-preferences",
            Box::new(|me| me.show_section("preferences")),
        );
        add("show-language", Box::new(|me| me.show_section("language")));
        add("refresh", Box::new(|me| me.refresh_apps_later()));
        add("self-update", Box::new(|me| me.self_update()));
        add(
            "about",
            Box::new(|me| {
                let d = adw::AboutDialog::builder()
                    .application_name("SAM - Sandboxed AppImage Manager")
                    .application_icon("io.github.gitzekatze.SAM")
                    .version(env!("CARGO_PKG_VERSION"))
                    .comments(crate::i18n::tr("Sandbox AppImages with Bubblewrap and manage their permissions, much like Flatseal does for Flatpak apps."));
                #[expect(
                    clippy::disallowed_methods,
                    reason = "way out: a link, opened on a click"
                )]
                let d = d.website("https://github.com/gitzekatze/SAM");
                #[expect(
                    clippy::disallowed_methods,
                    reason = "way out: a link, opened on a click"
                )]
                let d = d.license_type(gtk::License::Gpl30);
                let d = d.build();
                d.present(Some(&me.window));
            }),
        );
        if let Some(app) = self.window.application() {
            app.set_accels_for_action("win.refresh", &["<primary>r", "F5"]);
            app.set_accels_for_action("window.close", &["<primary>w"]);
        }
    }

    fn install_drop(self: &Rc<Self>) {
        let target = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        let w = Rc::downgrade(self);
        target.connect_drop(move |_, value, _, _| {
            let (Some(me), Ok(list)) = (w.upgrade(), value.get::<gdk::FileList>()) else {
                return false;
            };
            let paths: Vec<String> = list
                .files()
                .iter()
                .filter_map(|f| f.path())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            me.add_files(paths);
            true
        });
        self.window.add_controller(target);
    }

    /// Adds dropped (or opened) items to the locations: folders as folder
    /// locations, AppImages as file locations (and selects the first one).
    /// Anything else is refused with a message.
    pub fn add_files(self: &Rc<Self>, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        let (mut new_dirs, mut new_files, mut refused) = (Vec::new(), Vec::new(), Vec::new());
        for p in paths {
            let path = std::path::Path::new(&p);
            if path.is_dir() {
                new_dirs.push(p);
            } else if is_appimage(path) {
                new_files.push(p);
            } else {
                refused.push(
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or(p.clone()),
                );
            }
        }
        match refused.len() {
            0 => {}
            1 => self.toast(&crate::i18n::trf(
                "{file} is not an AppImage.",
                &[("file", &util::plain(&refused[0]))],
            )),
            n => self.toast(&crate::i18n::trn(
                "{n} item is not an AppImage and was not added.",
                "{n} items are not AppImages and were not added.",
                n as u64,
                &[],
            )),
        }
        if new_dirs.is_empty() && new_files.is_empty() {
            return;
        }
        let me = self.clone();
        glib::spawn_future_local(async move {
            let cfg = me.state.borrow().config.clone();
            let mut dirs = util::list_of(&cfg, "general.scan_directories");
            let mut files = util::list_of(&cfg, "general.scan_files");
            for d in &new_dirs {
                let t = util::tildify(d);
                if !dirs.contains(&t) {
                    dirs.push(t);
                }
            }
            for f in &new_files {
                let t = util::tildify(f);
                if !files.contains(&t) {
                    files.push(t);
                }
            }
            if !new_dirs.is_empty() {
                me.set_config(
                    "general.scan_directories",
                    &serde_json::to_string(&dirs).expect("a list of paths serializes"),
                    false,
                )
                .await;
            }
            if !new_files.is_empty() {
                me.set_config(
                    "general.scan_files",
                    &serde_json::to_string(&files).expect("a list of paths serializes"),
                    false,
                )
                .await;
            }
            me.refresh_apps().await;
            if let Some(f) = new_files.first() {
                me.open_file(f);
            } else if new_dirs.len() == 1 {
                me.toast(&crate::i18n::trf(
                    "Added the folder {folder}.",
                    &[("folder", &util::plain(&util::tildify(&new_dirs[0])))],
                ));
            }
        });
    }

    pub fn launch(self: &Rc<Self>, id: &str) {
        let summary = self
            .state
            .borrow()
            .apps
            .iter()
            .find(|a| util::str_of(a, "id") == id)
            .cloned();
        if let Some(s) = summary.filter(|s| util::bool_of(s, "terminal")) {
            match self
                .backend
                .launch_in_terminal(id, util::str_of(&s, "name"))
            {
                Ok(()) => self.toast(&tr("Starting in a terminal…")),
                Err(e) => self.report_error(&e),
            }
            return;
        }
        let w = Rc::downgrade(self);
        let id2 = id.to_string();
        let began = sam_core::util::now();
        match self.backend.launch(id, &[], move |code, pid| {
            let Some(me) = w.upgrade() else { return };
            glib::spawn_future_local(async move {
                me.refresh_registered().await;
                if code == 0 {
                    return;
                }
                // What the start's end means comes from SAM's record of the
                // app, never from the code alone: an app may end with any
                // code itself, those of SAM's endings among them. A record
                // that cannot be read tells nothing.
                let info = me.backend.call(&["info", &id2], None).await.ok();
                let entry = info.as_ref().and_then(|i| i.get("entry"));
                me.answer_start_end(&id2, start_end(code, pid, began, entry));
            });
        }) {
            Ok(()) => self.toast(&tr("Starting in sandbox…")),
            Err(e) => self.report_error(&e),
        }
    }

    /// A stop's text `text` shown in full ([`App::full_text_toast`]), with
    /// a "Details" button that opens the app's page, which says why and
    /// what helps: for a stop that starting again does not lift.
    fn toast_with_details(self: &Rc<Self>, text: &str, id: &str) {
        self.toast_opening_page(text, &crate::i18n::tr("Details"), id);
    }

    /// The text `text` shown in full ([`App::full_text_toast`]), with a
    /// button named `button` that opens the page of the app `id`.
    fn toast_opening_page(self: &Rc<Self>, text: &str, button: &str, id: &str) {
        let t = Self::full_text_toast(text);
        t.set_button_label(Some(button));
        let w = Rc::downgrade(self);
        let id = id.to_string();
        t.connect_button_clicked(move |_| {
            if let Some(me) = w.upgrade() {
                me.open_app(&id);
            }
        });
        self.toasts.add_toast(t);
    }

    /// The window's answer when a start from it has ended ([`start_end`]).
    fn answer_start_end(self: &Rc<Self>, id: &str, end: StartEnd) {
        match end {
            StartEnd::Fine => {}
            // Not started for a missing protection (B2 R75, R77): the
            // launcher's notification says which and offers "Start anyway".
            // Shown in full, as a stop is: its second sentence says where
            // the way on is, and a toast's own title would cut it off.
            StartEnd::ProtectionMissing => self.toast_in_full(&crate::i18n::tr(
                "SAM did not start the app: a protection its settings ask for is missing. The notification lets you start it anyway, this one time.",
            )),
            // Ended before the app ran, because a place was not what SAM
            // chose or requires: the window shows the stop's own text, as
            // the menu's notification and the command line do, which names
            // the place and what helps there (owner decision A1; the
            // window's own text, decided 2026-11-30). Only a record without
            // a text gets the general one. Either is shown in full.
            StartEnd::PlaceChanged { said: Some(said) } => self.toast_in_full(&util::plain(&said)),
            StartEnd::PlaceChanged { said: None } => self.toast_in_full(&crate::i18n::tr(
                "SAM did not start the app: a place it shows the app changed while the start was prepared. Start the app again.",
            )),
            // Not started because a name of SAM's programs could not be
            // guarded in a folder the app may write: starting again does
            // not help, so the button opens the app's page, which says
            // why and what to do (owner decision of 2026-11-30). The
            // stop's own text names the place and what helps, and is shown
            // in full, as every stop is; only a record without a text gets
            // the general one.
            StartEnd::ProgramName { place, said } => {
                let text = said.map_or_else(
                    || {
                        crate::i18n::trf(
                            "SAM did not start the app: it could not guard {path}, a name of SAM's programs in a folder the app may write.",
                            &[("path", &util::plain(&util::tildify(&place)))],
                        )
                    },
                    |said| util::plain(&said),
                );
                self.toast_with_details(&text, id);
            }
            // An extra folder leads somewhere else now: starting again does
            // not help, so the button opens the app's page, which shows
            // both places and confirms the new one; there is no "Start
            // anyway" (decision 7 of 2026-11-23; owner, 2026-11-27, on
            // recommendation A1).
            StartEnd::FolderMoved { said } => {
                let text = said.map_or_else(
                    || {
                        crate::i18n::tr(
                            "SAM did not start the app: an extra folder leads somewhere else than when you granted it. Its page shows where.",
                        )
                    },
                    |said| util::plain(&said),
                );
                self.toast_with_details(&text, id);
            }
            // Not started beside a running copy with another plan, or while
            // the app's sandbox is being changed: the app never ran and
            // nothing needs repairing, so there is no "Fix It". The
            // window's text names the app and what lets it start; the
            // launcher's notification also names the running copy's
            // process. Shown in full, as every stop is.
            StartEnd::OtherCopyRunning { app } => {
                let app = if app.is_empty() { id.to_string() } else { app };
                self.toast_in_full(&util::plain(&crate::i18n::trf(
                    "SAM did not start {app}: a copy of it is running or being started whose sandbox shows the folders of this computer differently than this start would, for example because its settings changed since. Close that copy first, then start {app} again.",
                    &[("app", &sam_core::util::display_safe(&app, 80))],
                )));
            }
            StartEnd::BeingChanged { app } => {
                let app = if app.is_empty() { id.to_string() } else { app };
                self.toast_in_full(&util::plain(&crate::i18n::trf(
                    "{app} is being changed right now (unpacked again, updated or removed). Start it when that is done.",
                    &[("app", &sam_core::util::display_safe(&app, 80))],
                )));
            }
            // SAM refused the start before the app ran (owner decision of
            // 2026-12-14, option A): the window says so, never that the app
            // stopped. With SAM's record of this start's failed start, the
            // app's page offers its repair steps and settings ("Fix It");
            // without one, nothing is to be repaired ("Details"). Shown in
            // full, as every stop is.
            StartEnd::NotStarted { app, said, fix_it } => {
                let app = if app.is_empty() { id.to_string() } else { app };
                let text = util::plain(&not_started_text(&app, said.as_deref()));
                let button = if fix_it {
                    crate::i18n::tr("Fix It")
                } else {
                    crate::i18n::tr("Details")
                };
                self.toast_opening_page(&text, &button, id);
            }
            // SAM's record could not be read, or a signal ended SAM's
            // launcher itself: the window cannot tell whether the app ran,
            // so it says only how the start ended.
            StartEnd::Unknown(code) => self.toast_with_details(
                &crate::i18n::trf(
                    "The start ended with code {code}, and SAM cannot tell whether the app ran.",
                    &[("code", &code)],
                ),
                id,
            ),
            StartEnd::AppError(code) => {
                let t = adw::Toast::builder()
                    .title(crate::i18n::trf(
                        "The app stopped with an error (code {code}).",
                        &[("code", &code)],
                    ))
                    .button_label(crate::i18n::tr("Fix It"))
                    .timeout(8)
                    .build();
                let w = Rc::downgrade(self);
                let id = id.to_string();
                t.connect_button_clicked(move |_| {
                    if let Some(me) = w.upgrade() {
                        me.open_app(&id);
                    }
                });
                self.toasts.add_toast(t);
            }
        }
    }

    /// Applies a preset, with SAM's compatibility check.
    pub async fn apply_preset(self: &Rc<Self>, name: &str, app_id: &str) -> bool {
        let r = match self
            .backend
            .call(
                &crate::backend::preset_args("apply", &[], &[name, app_id]),
                None,
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.report_error(&e);
                return false;
            }
        };
        if util::bool_of(&r, "applied") {
            self.toast(&crate::i18n::trf("Applied “{name}”", &[("name", &name)]));
            self.refresh_registered().await;
            return true;
        }
        let c = r.get("check").cloned().unwrap_or(json!({}));
        if !self.confirm_preset(name, &c).await {
            return false;
        }
        // Only the preset as it was asked about: one changed while the
        // question was open is refused (audit G-F12/13).
        let fingerprint = util::str_of(&r, "fingerprint").to_string();
        match self
            .backend
            .call(
                &crate::backend::preset_args(
                    "apply",
                    &["--yes", "--expect", &fingerprint],
                    &[name, app_id],
                ),
                None,
            )
            .await
        {
            Ok(_) => self.toast(&crate::i18n::trf("Applied “{name}”", &[("name", &name)])),
            Err(e) => self.report_error(&e),
        }
        self.refresh_registered().await;
        true
    }

    /// Asks before a preset that removes needed or adds high-risk access.
    pub async fn confirm_preset(&self, name: &str, c: &Value) -> bool {
        let text = preset_confirm_text(c);
        confirm(
            &self.window,
            &crate::i18n::trf("Apply “{name}” Anyway?", &[("name", &name)]),
            &text,
            &crate::i18n::tr("Apply"),
            false,
        )
        .await
    }

    /// Re-extracts an app (after the AppImage changed).
    pub async fn reextract(self: &Rc<Self>, id: &str, consent: bool) {
        let mut args = vec!["reextract", id];
        if consent {
            args.push("--allow-fallback");
        }
        match self.backend.call(&args, None).await {
            Ok(r) => {
                self.toast(&tr("Unpacked again"));
                let pending = util::list_of(&r, "pending_changes");
                if !pending.is_empty() {
                    self.toast(&crate::i18n::trf(
                        "The update likely needs: {needs}",
                        &[("needs", &pending.join(", "))],
                    ));
                }
            }
            Err(e) => self.report_error(&e),
        }
        self.refresh_apps().await;
    }

    // ------------------------------------------------------------ startup

    /// Checks for a newer SAM (its own AppImage), asks, updates, and offers
    /// to restart into the new version.
    fn self_update(self: &Rc<Self>) {
        let me = self.clone();
        glib::spawn_future_local(async move {
            // The person chose Check for SAM Updates in the main menu.
            let args = ["self-update", "--check"];
            #[expect(
                clippy::disallowed_methods,
                reason = "way out: self-update --check, from the menu"
            )]
            let r = me.backend.call_online(&args, None).await;
            let check = match r {
                Ok(v) => v,
                Err(e) => return me.report_error(&e),
            };
            if util::str_of(&check, "state") == "manual" {
                let page = release_page(&check).unwrap_or_default();
                let body = util::plain(util::str_of(&check, "detail"));
                if !page.is_empty()
                    && confirm(
                        &me.window,
                        &tr("New Version of SAM"),
                        &body,
                        &tr("Open Release Page"),
                        false,
                    )
                    .await
                {
                    #[expect(clippy::disallowed_methods, reason = "way out: SAM's release page")]
                    let launcher = gtk::UriLauncher::new(&page);
                    launcher.launch(Some(&me.window), gio::Cancellable::NONE, |_| {});
                } else if page.is_empty() {
                    me.toast(&body);
                }
                return;
            }
            if util::str_of(&check, "state") != "available" {
                me.toast(&tr("SAM is up to date"));
                return;
            }
            let body = format!("{} {}", util::plain(util::str_of(&check, "detail")), crate::i18n::tr("SAM downloads it (only the changed parts when possible), checks it and puts it next to the current file. The current version is kept until the next update."));
            if !confirm(&me.window, &tr("Update SAM?"), &body, &tr("Update"), false).await {
                return;
            }
            me.toast(&tr("Downloading the update…"));
            // The person said Update in the dialog just before.
            #[expect(
                clippy::disallowed_methods,
                reason = "way out: self-update, after the person said Update"
            )]
            let r = me.backend.call_online(&["self-update"], None).await;
            let done = match r {
                Ok(v) => v,
                Err(e) => return me.report_error(&e),
            };
            let new_path = util::str_of(&done, "path").to_string();
            if confirm(
                &me.window,
                &tr("SAM Was Updated"),
                util::str_of(&done, "detail"),
                &tr("Restart SAM"),
                false,
            )
            .await
            {
                // SAM allows one window: the new one starts a moment after
                // this one has quit, or it would hand over to it and exit.
                let argv = [
                    std::ffi::OsStr::new("/bin/sh"),
                    std::ffi::OsStr::new("-c"),
                    std::ffi::OsStr::new("sleep 1; exec \"$0\""),
                    std::ffi::OsStr::new(&new_path),
                ];
                #[expect(
                    clippy::disallowed_methods,
                    reason = "way out: /bin/sh, to start the new SAM"
                )]
                let started = gio::Subprocess::newv(&argv, gio::SubprocessFlags::NONE);
                if started.is_ok() {
                    if let Some(app) = me.window.application() {
                        app.quit();
                    }
                }
            }
        });
    }

    /// The window reads the command line tool's JSON. A tool from another
    /// version could leave fields out or mean something else by them, so a
    /// mismatch is said clearly instead of showing half-empty pages.
    async fn check_cli_version(self: &Rc<Self>) {
        let reply = self.backend.call(&["version"], None).await;
        let found = match &reply {
            Ok(v)
                if v.get("interface").and_then(Value::as_u64)
                    == Some(sam_core::JSON_INTERFACE as u64) =>
            {
                return
            }
            Ok(v) => crate::i18n::trf(
                "version {version} (interface {interface})",
                &[
                    ("version", &util::str_of(v, "version")),
                    (
                        "interface",
                        &v.get("interface").and_then(Value::as_u64).unwrap_or(0),
                    ),
                ],
            ),
            Err(e) if e.is("cli-not-started") => {
                self.report_error(e);
                return;
            }
            Err(_) => crate::i18n::tr("an older version"),
        };
        let body = crate::i18n::trf("This window is SAM {version} (interface {interface}), but the command line tool it uses, {program}, is {found}.\n\nInstall matching versions of both. Until then, SAM may show wrong or missing information.", &[("version", &env!("CARGO_PKG_VERSION")), ("interface", &sam_core::JSON_INTERFACE), ("program", &self.backend.cli.display()), ("found", &found)]);
        let d = adw::AlertDialog::new(
            Some(&crate::i18n::tr("SAM's Parts Do Not Match")),
            Some(&body),
        );
        d.add_response("ok", &crate::i18n::tr("OK"));
        d.present(Some(&self.window));
    }

    pub fn start(self: &Rc<Self>, s: Startup) {
        let me = self.clone();
        glib::spawn_future_local(async move {
            me.check_cli_version().await;
            me.load_catalog().await;
            // Menu entries point at the old place if SAM's AppImage was moved.
            let _ = me.backend.call(&["desktop", "all", "refresh"], None).await;
            me.load_config().await;
            me.refresh_apps().await;
            // Optional update check (Preferences → Updates), in the background.
            {
                let me = me.clone();
                glib::spawn_future_local(async move {
                    // Checks only when the person switched on the daily
                    // check (off by default; `updates --if-due` returns at
                    // once otherwise).
                    let args = ["updates", "--if-due"];
                    #[expect(clippy::disallowed_methods, reason = "way out: updates --if-due")]
                    let r = me.backend.call_online(&args, None).await;
                    if let Ok(v) = r {
                        let n = v
                            .get("apps")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter(|x| util::str_of(x, "update.state") == "available")
                                    .count()
                            })
                            .unwrap_or(0);
                        if n > 0 {
                            me.toast(&crate::i18n::trn(
                                "An update is available for {n} app.",
                                "Updates are available for {n} apps.",
                                n as u64,
                                &[],
                            ));
                            me.refresh_registered().await;
                        }
                    }
                });
            }
            let st = me.state.borrow();
            let first_app = st.apps.first().map(|a| util::str_of(a, "id").to_string());
            let first_file = st
                .discovered
                .iter()
                .find(|d| util::str_of(d, "sandboxed").is_empty())
                .or(st.discovered.first())
                .map(|d| util::str_of(d, "path").to_string());
            drop(st);
            match s.page.as_str() {
                "app" | "app-repair" if !s.app.is_empty() => me.open_app(&s.app),
                "app" => {
                    if let Some(id) = first_app {
                        me.open_app(&id)
                    }
                }
                "file" => {
                    if let Some(p) = first_file {
                        me.open_file(&p)
                    }
                }
                "permissions" => {
                    me.show_permissions();
                    // `--app a,b` selects those apps on the page.
                    if let Some(p) = me.permissions.borrow().as_ref() {
                        p.preselect(
                            s.app
                                .split(',')
                                .filter(|i| !i.is_empty())
                                .map(String::from)
                                .collect(),
                        );
                    }
                }
                "presets" | "preferences" | "settings" | "diagnostics" | "guide" | "language" => me
                    .show_section(if s.page == "settings" {
                        "preferences"
                    } else {
                        &s.page
                    }),
                _ => {}
            }
            me.add_files(s.files);
        });
    }
}

/// One row of the app list: icon, name, dim path, status badge.
fn app_row(r: &Row) -> gtk::ListBoxRow {
    let row = gtk::ListBoxRow::new();
    let b = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(4)
        .margin_end(4)
        .build();
    b.append(&app_icon(&r.icon, 36));
    let v = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .hexpand(true)
        .valign(gtk::Align::Center)
        .build();
    let name = gtk::Label::builder()
        .label(util::plain(&r.name))
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    name.add_css_class("heading");
    let sub_text = if r.badge == "missing" {
        crate::i18n::trf("File missing: {path}", &[("path", &util::tildify(&r.path))])
    } else if r.moved {
        crate::i18n::tr("Moved copy of a sandboxed app")
    } else {
        // The file name; the full path is in the tooltip and on the right.
        r.path.rsplit('/').next().unwrap_or(&r.path).to_string()
    };
    let sub = gtk::Label::builder()
        .label(util::plain(&sub_text))
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::Middle)
        .build();
    sub.add_css_class("caption");
    sub.add_css_class("dim-label");
    v.append(&name);
    v.append(&sub);
    b.append(&v);
    if !r.problem.is_empty() || r.unsandboxed_entry || r.badge == "missing" {
        let warn = gtk::Image::from_icon_name("dialog-warning-symbolic");
        warn.add_css_class("warning");
        warn.set_tooltip_text(Some(&if r.badge == "missing" {
            crate::i18n::tr("The AppImage file is missing")
        } else if !r.problem.is_empty() {
            crate::i18n::trf(
                "Didn't work last time: {problem}",
                &[("problem", &util::plain(&r.problem))],
            )
        } else {
            crate::i18n::tr("Has a menu entry that starts it without a sandbox")
        }));
        b.append(&warn);
    }
    // Status, or what needs attention.
    let (text, tone) = match (r.sandboxed, r.badge.as_str()) {
        (false, _) => (crate::i18n::n_("Not sandboxed"), "neutral"),
        (true, "changed-outside") => (crate::i18n::n_("Changed outside SAM"), "bad"),
        (true, "needs-review") => (crate::i18n::n_("Needs review"), "warn"),
        (true, "compatibility-mode") => (crate::i18n::n_("Compatibility mode"), "warn"),
        (true, "compatibility-risk") => (crate::i18n::n_("May not start"), "warn"),
        (true, "unsafe") => (crate::i18n::n_("Unsafe"), "danger"),
        (true, "stale") => (crate::i18n::n_("Changed"), "warn"),
        (true, "broken") => (crate::i18n::n_("Broken"), "bad"),
        (true, "missing") => (crate::i18n::n_("Missing"), "bad"),
        (true, "protection-missing") => (crate::i18n::n_("Protection missing"), "bad"),
        (true, _) => (crate::i18n::n_("Sandboxed"), "good"),
    };
    let label = util::badge(&crate::i18n::tr(text), tone);
    label.set_tooltip_text(Some(&match (r.sandboxed, r.badge.as_str()) {
        (false, _) => crate::i18n::tr("No sandbox yet"),
        (true, "changed-outside") => crate::i18n::tr("Something other than SAM changed its settings; it does not start until you confirm them on its page"),
        (true, "needs-review") => crate::i18n::tr("Look over its settings: SAM chose them automatically or the app asks for new access"),
        (true, "compatibility-mode") => crate::i18n::tr("Compatibility mode is on: the app has broad access so that it works"),
        (true, "compatibility-risk") => {
            crate::i18n::tr("SAM's analysis found it may not start in its sandbox; this goes away after the first successful start")
        }
        (true, "unsafe") => crate::i18n::tr("Its settings let it reach far outside its sandbox"),
        (true, "stale") => crate::i18n::tr("The AppImage file changed since SAM last recorded unpacking it"),
        (true, "broken") => crate::i18n::tr("The last start failed"),
        (true, "missing") => crate::i18n::tr("The AppImage file is gone"),
        (true, "protection-missing") => crate::i18n::tr("Its last start lacked a protection layer its settings ask for; its page says which"),
        (true, _) => crate::i18n::tr("Runs in its sandbox"),
    }));
    b.append(&label);
    row.set_child(Some(&b));
    row.set_tooltip_text(Some(&util::plain(&util::tildify(&r.path))));
    row
}

/// True for an AppImage: an ELF program carrying the AppImage marker
/// ("AI" and type 1 or 2 at offset 8), whatever its file name.
/// Whether `p` is an AppImage, by its first bytes. Only a regular file is
/// opened, without waiting: a dropped named pipe would otherwise block the
/// window until something writes to it (audit G-F16).
pub fn is_appimage(p: &std::path::Path) -> bool {
    let head = sam_core::util::read_regular(p, 11).unwrap_or_default();
    head.len() == 11
        && head[..4] == *b"\x7fELF"
        && head[8..10] == *b"AI"
        && (head[10] == 1 || head[10] == 2)
}

/// Whether the icon file at `path` passes SAM's check before GTK decodes
/// it: icons cached by older versions of SAM were never checked (audit
/// G-F8).
pub fn icon_may_be_shown(path: &str) -> bool {
    !path.is_empty()
        && sam_core::util::read_regular(
            std::path::Path::new(path),
            sam_core::icon::MAX_ICON_BYTES as u64 + 1,
        )
        .is_ok_and(|data| sam_core::icon::safe_icon(&data).is_some())
}

/// An app icon from SAM's icon cache, or a generic one.
pub fn app_icon(path: &str, size: i32) -> gtk::Image {
    let img = if icon_may_be_shown(path) {
        gtk::Image::from_file(path)
    } else {
        gtk::Image::from_icon_name("application-x-executable")
    };
    img.set_pixel_size(size);
    img.add_css_class("sam-app-icon");
    img
}

pub fn apply_theme(theme: &str) {
    let sm = adw::StyleManager::default();
    sm.set_color_scheme(match theme {
        "light" => adw::ColorScheme::ForceLight,
        "dark" => adw::ColorScheme::ForceDark,
        _ => adw::ColorScheme::Default,
    });
}

/// Asks a yes/no question; true when the user accepted.
pub async fn confirm(
    win: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    accept: &str,
    destructive: bool,
) -> bool {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_responses(&[
        ("cancel", crate::i18n::tr("Cancel").as_str()),
        ("ok", accept),
    ]);
    d.set_response_appearance(
        "ok",
        if destructive {
            adw::ResponseAppearance::Destructive
        } else {
            adw::ResponseAppearance::Suggested
        },
    );
    d.set_default_response(Some("cancel"));
    d.set_close_response("cancel");
    d.choose_future(Some(win)).await == "ok"
}

/// The answer to [`choose_narrower`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The wider grant the person asked for.
    Wider,
    /// The narrower grant offered in its place.
    Narrower,
}

/// The default response (Enter) and the close response (Escape) of
/// [`choose_narrower`]: both Cancel, as in every question before a grant,
/// so no key alone grants anything.
fn narrower_question_defaults() -> (&'static str, &'static str) {
    ("cancel", "cancel")
}

/// Asks before a grant (`heading`, `body`) and offers a narrower one in its
/// place: Cancel, the wider grant (`wider`) and the narrower one
/// (`narrower`), which is suggested; Cancel is the default
/// ([`narrower_question_defaults`]). `None` when the person cancelled or
/// closed the question: then nothing changes.
pub async fn choose_narrower(
    win: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    wider: &str,
    narrower: &str,
) -> Option<Choice> {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_responses(&[
        ("cancel", crate::i18n::tr("Cancel").as_str()),
        ("wider", wider),
        ("narrower", narrower),
    ]);
    d.set_response_appearance("wider", adw::ResponseAppearance::Destructive);
    d.set_response_appearance("narrower", adw::ResponseAppearance::Suggested);
    let (default, close) = narrower_question_defaults();
    d.set_default_response(Some(default));
    d.set_close_response(close);
    choice_of(d.choose_future(Some(win)).await.as_str())
}

/// The choice a response of [`choose_narrower`] stands for; any other
/// response (Cancel, the dialog closed) is none.
fn choice_of(response: &str) -> Option<Choice> {
    match response {
        "wider" => Some(Choice::Wider),
        "narrower" => Some(Choice::Narrower),
        _ => None,
    }
}

/// The arguments of `config set KEY VALUE`, with `--yes` exactly when the
/// window asked first (turning a protection off for every app): the
/// command line refuses that change without it, and must refuse any change
/// the window did not ask about.
pub(crate) fn config_set_args(key: &str, value: &str, asked: bool) -> Vec<String> {
    let mut args: Vec<String> = vec!["config".into(), "set".into(), key.into(), value.into()];
    if asked {
        args.push("--yes".into());
    }
    args
}

/// The release page a "download it yourself" answer of the self-update
/// check names, when the window may open it (an https page).
fn release_page(check: &Value) -> Option<String> {
    util::web_page(util::str_of(check, "page")).map(String::from)
}

/// Whether a file name may be an AppImage worth refreshing for: not hidden,
/// not a download still in progress. AppImages without the usual ending
/// count too, since SAM recognises them by content.
fn watched_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.starts_with('.')
        && ![".part", ".crdownload", ".download", ".tmp", ".partial"]
            .iter()
            .any(|e| lower.ends_with(e))
}

/// The text of the question before a preset is applied: what it removes
/// that the app likely needs, what high-risk access it adds, and how the
/// risk changes, in the words the badges use (`c` is the preset's check
/// as `sam-jail preset apply` gives it).
fn preset_confirm_text(c: &Value) -> String {
    let mut text = String::new();
    let removes = util::list_of(c, "removes_needed");
    if !removes.is_empty() {
        text.push_str(&format!(
            "{}\n\n",
            crate::i18n::trf(
                "This preset removes permissions the app likely needs: {permissions}.",
                &[("permissions", &removes.join(", "))]
            )
        ));
    }
    let adds = util::list_of(c, "adds_dangerous");
    if !adds.is_empty() {
        text.push_str(&format!(
            "{}\n\n",
            crate::i18n::trf(
                "It adds high-risk permissions: {permissions}.",
                &[("permissions", &adds.join(", "))]
            )
        ));
    }
    // "Your files" turned on or raised (the check's one rule): said as in
    // every question before it (owner decision D1 of 2026-12-03).
    if util::bool_of(c, "shows_places_outside_home") {
        text.push_str(&format!(
            "{}\n\n",
            sam_core::permissions::your_files_outside_home_note()
        ));
    }
    text.push_str(&crate::i18n::trf(
        "The risk changes from {before} to {after}.",
        &[
            // The level's words, as the badges show them (owner
            // decision 17 of 2026-11-23), not the JSON's `medium`.
            ("before", &util::risk_label(util::str_of(c, "risk_before"))),
            ("after", &util::risk_label(util::str_of(c, "risk_after"))),
        ],
    ));
    text
}

/// What a start from the window ended with, as the window answers it
/// ([`App::answer_start_end`]).
#[derive(Debug, PartialEq)]
enum StartEnd {
    /// It ended well: nothing to say.
    Fine,
    /// SAM did not start it: a protection its settings ask for is missing.
    ProtectionMissing,
    /// SAM ended it before the app ran: a place SAM shows the app was not
    /// the one SAM chose, or not what SAM requires. `said`: the stop's own
    /// text from SAM's record (`stopped_try.summary`), which names the
    /// place and what helps.
    PlaceChanged { said: Option<String> },
    /// SAM did not start it: it could not guard `place`, a name of SAM's
    /// programs in a folder the start would let the app write (a link lies
    /// there, or SAM could not make its empty file). Starting again does
    /// not help; the app's page says what does. `said`: the stop's own
    /// text from SAM's record, as for a place that changed.
    ProgramName { place: String, said: Option<String> },
    /// SAM did not start it: extra folders lead somewhere else than where
    /// they led when the person granted them (decision 7 of 2026-11-23).
    /// Starting again does not help; the app's page shows both places and
    /// confirms the new ones. `said`: the stop's own text from SAM's
    /// record, as for a place that changed.
    FolderMoved { said: Option<String> },
    /// SAM did not start it: a copy of the app named `app` still runs whose
    /// sandbox shows the folders of the computer differently than this
    /// start would (code `other-copy-running`). The app never ran and
    /// nothing needs repairing: it starts once that copy is closed.
    OtherCopyRunning { app: String },
    /// SAM did not start it: the sandbox of the app named `app` is being
    /// changed right now (code `app-being-changed`). The app never ran and
    /// nothing needs repairing: it starts once that is done.
    BeingChanged { app: String },
    /// SAM did not start the app named `app` (empty: the record names
    /// none): SAM refused this start before the app ran, and no answer
    /// above names why. SAM's record holds no start of the app since the
    /// click that ran: a preparation that failed, a sandbox Bubblewrap could
    /// not build, or no start at all. `said`: SAM's own reason, the text of
    /// this start's failed start in SAM's record (`last_launch.summary`).
    /// `fix_it`: the record holds that failed start, so the app's page
    /// offers its repair steps; without it, nothing is to be repaired.
    NotStarted {
        app: String,
        said: Option<String>,
        fix_it: bool,
    },
    /// The start ended with the code: SAM's record could not be read, or a
    /// signal ended SAM's launcher itself, so the window cannot tell whether
    /// the app ran.
    Unknown(i32),
    /// The app ran in this start and ended with an error: the window
    /// offers "Fix It".
    AppError(i32),
}

/// Whether the window shows the error `e` of a command in full rather than
/// on a toast's one line: a stop of a start (code `place-changed`, with
/// which a diagnostic run's start ends too) names the place and what helps
/// there, and its text must not be cut off, as the menu's notification and
/// the command line show it whole.
pub(crate) fn error_in_full(e: &crate::backend::CliError) -> bool {
    e.is("place-changed")
}

/// Decides what a start from the window ended with: from the exit code of
/// SAM's launcher (`code`, its process id `pid`) together with SAM's record
/// of the app (`entry`, read after the end; `None` when it could not be
/// read), never from the code alone, as an app may end with any code
/// itself, those of SAM's endings (75 to 78) among them. A try the place
/// check stopped is this start's only when the record's `stopped_try` names
/// this launcher, begun at `began` or later; a start SAM did not begin for
/// a missing protection, beside a running copy with another plan, or while
/// its sandbox is being changed left no record of a start begun since.
/// The app ran in this start only when the record holds a start begun
/// since whose app's own process ended (an exit code or a signal) in a
/// sandbox Bubblewrap built; every other start SAM refused before the app
/// ran (owner decision of 2026-12-14, option A). A negative code means a
/// signal ended SAM's launcher itself, so the window says only the code.
/// The rule's one limit: when the app ran but SAM could not save its record
/// (for example on a full disk), no start is recorded since the click, and
/// the window says SAM did not start the app.
fn start_end(code: i32, pid: Option<u32>, began: i64, entry: Option<&Value>) -> StartEnd {
    if code == 0 {
        return StartEnd::Fine;
    }
    // A negative code: a signal ended SAM's launcher itself, perhaps after
    // the app ran and before SAM saved its record.
    if code < 0 {
        return StartEnd::Unknown(code);
    }
    // Without SAM's record, nothing tells whether the app ran.
    let Some(entry) = entry.filter(|e| !e.is_null()) else {
        return StartEnd::Unknown(code);
    };
    let since = |v: &Value| {
        util::get(v, "started_at")
            .and_then(Value::as_i64)
            .is_some_and(|t| t >= began)
    };
    let stopped = entry
        .get("stopped_try")
        .filter(|t| !t.is_null() && since(t))
        .filter(|t| {
            pid.is_some_and(|p| util::get(t, "launcher").and_then(Value::as_u64) == Some(p.into()))
        });
    // SAM's record of a start begun since the click.
    let this_start = entry
        .get("last_launch")
        .filter(|l| !l.is_null() && since(l));
    let recorded = this_start.is_some();
    // A failed preparation records neither an exit code nor a signal; a
    // sandbox Bubblewrap could not build is marked `setup_failed`.
    let ran = this_start.is_some_and(|l| {
        let set = |key: &str| l.get(key).is_some_and(|v| !v.is_null());
        (set("exit_code") || set("signal")) && !util::bool_of(l, "setup_failed")
    });
    // The text SAM's record keeps with a stop or a failed start.
    let said = |t: &Value| {
        t.get("summary")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    match (code, stopped) {
        (sam_core::error::EXIT_PLACE_CHANGED, Some(t)) if util::bool_of(t, "program_name") => {
            StartEnd::ProgramName {
                place: util::str_of(t, "place").to_string(),
                said: said(t),
            }
        }
        (sam_core::error::EXIT_PLACE_CHANGED, Some(t))
            if t.get("moved_folders")
                .and_then(Value::as_array)
                .is_some_and(|m| !m.is_empty()) =>
        {
            StartEnd::FolderMoved { said: said(t) }
        }
        (sam_core::error::EXIT_PLACE_CHANGED, Some(t)) => StartEnd::PlaceChanged { said: said(t) },
        (sam_core::error::EXIT_PROTECTION_MISSING, None) if !recorded => {
            StartEnd::ProtectionMissing
        }
        // Neither leaves a record of a start since; an app that ends with
        // 77 or 78 itself does.
        (sam_core::error::EXIT_OTHER_COPY_RUNNING, None) if !recorded => {
            StartEnd::OtherCopyRunning {
                app: name_of(Some(entry)),
            }
        }
        (sam_core::error::EXIT_APP_BEING_CHANGED, None) if !recorded => StartEnd::BeingChanged {
            app: name_of(Some(entry)),
        },
        _ if ran => StartEnd::AppError(code),
        _ => StartEnd::NotStarted {
            app: name_of(Some(entry)),
            said: this_start.and_then(said),
            fix_it: recorded,
        },
    }
}

/// The window's text for a start SAM refused before the app ran
/// ([`StartEnd::NotStarted`]): that SAM did not start the app named `app`,
/// with SAM's own reason `said` when its record holds one. A reason that
/// already says that SAM did not start the app is the whole text, so
/// nothing is said twice.
fn not_started_text(app: &str, said: Option<&str>) -> String {
    let app = sam_core::util::display_safe(app, 80);
    match said {
        Some(said) if says_not_started(said) => said.to_string(),
        Some(said) => crate::i18n::trf(
            "SAM did not start {app}: {reason}",
            &[("app", &app), ("reason", &said)],
        ),
        None => crate::i18n::trf("SAM did not start {app}.", &[("app", &app)]),
    }
}

/// Whether `said`, a text of SAM's, begins as SAM's texts begin that say
/// that SAM did not start an app ("SAM did not start ‹app›: …", in the
/// language SAM speaks), whatever name it gives the app.
fn says_not_started(said: &str) -> bool {
    let head = crate::i18n::trf(
        "SAM did not start {app}: {reason}",
        &[("app", &'\u{1}'), ("reason", &"")],
    );
    head.split_once('\u{1}').is_some_and(|(before, after)| {
        said.strip_prefix(before)
            .is_some_and(|rest| rest.contains(after))
    })
}

/// The name of the app in SAM's record `entry` (`metadata.name`), or
/// nothing when the record names none.
fn name_of(entry: Option<&Value>) -> String {
    entry
        .map(|e| util::str_of(e, "metadata.name").to_string())
        .unwrap_or_default()
}

/// The ID an app page starts its app by: the ID of the record the page
/// shows, which `info REFERENCE` found (`info`, its reply), or the
/// reference as given while it shows none. A page opened with `--app` may
/// name the app as the command line does (by a part of its ID or its
/// name), and SAM's launcher starts an app by its exact ID only.
pub(crate) fn page_app_id(reference: &str, info: Option<&Value>) -> String {
    info.map(|i| util::str_of(i, "entry.id"))
        .filter(|id| !id.is_empty())
        .unwrap_or(reference)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::StartEnd;

    /// The page for `--app` with a name or a part of an ID, as the command
    /// line takes them, starts its app by the ID of the record `info` found
    /// and the page shows, as SAM's launcher needs it (the text as given
    /// ended with "no registered app"). Without a record shown, the text as
    /// given stays. Every start in the page's code (Start, Restart, and a
    /// repair step's "Apply and Start") passes that ID (`launch_id`), never
    /// the text the page was opened with (review 4 of #219).
    #[test]
    fn the_page_for_an_app_named_by_a_part_of_its_id_starts_it_by_its_id() {
        use super::page_app_id;
        use serde_json::json;
        let found = json!({"entry": {"id": "appimage-tool-1a2b", "name": "Tool"}});
        for reference in ["Tool", "tool", "appimage-tool", "appimage-tool-1a2b"] {
            assert_eq!(
                page_app_id(reference, Some(&found)),
                "appimage-tool-1a2b",
                "{reference}"
            );
        }
        assert_eq!(page_app_id("nothing", None), "nothing");
        assert_eq!(page_app_id("nothing", Some(&json!({}))), "nothing");

        // The page's code: each `.launch(` is a start of the app by
        // `launch_id()`, or a launcher of the desktop (a link or a folder
        // opened in another program), which takes the window, `Some(…)`.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/app_page");
        let mut starts = Vec::new();
        for file in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = file.path();
            if path.extension() != Some(std::ffi::OsStr::new("rs")) {
                continue;
            }
            let code = std::fs::read_to_string(&path).unwrap();
            for (at, _) in code.match_indices(".launch(") {
                let call = code[at..].lines().next().unwrap_or_default();
                if call.starts_with(".launch(Some(") {
                    continue;
                }
                assert!(
                    call.starts_with(".launch(&me.launch_id())"),
                    "{} starts the app by another reference than the ID of the record it shows: {call}",
                    path.display()
                );
                starts.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        starts.sort();
        assert_eq!(
            starts,
            ["data.rs", "wiring.rs", "wiring.rs"],
            "the page's starts: Start and Restart (wiring.rs), \"Apply and Start\" (data.rs)"
        );
    }

    /// The question that offers a narrower grant changes something only for
    /// its two grant buttons: Cancel, closing it (Escape) or any other
    /// answer is no choice, so nothing is saved; Enter and Escape both
    /// answer Cancel, so no key alone grants anything.
    #[test]
    fn only_the_two_grant_buttons_of_the_narrower_question_choose() {
        use super::{choice_of, Choice};
        assert_eq!(choice_of("narrower"), Some(Choice::Narrower));
        assert_eq!(choice_of("wider"), Some(Choice::Wider));
        for none in ["cancel", "close", ""] {
            assert_eq!(choice_of(none), None, "{none:?}");
        }
        let (default, close) = super::narrower_question_defaults();
        assert_eq!(choice_of(default), None, "Enter grants {default:?}");
        assert_eq!(choice_of(close), None, "Escape grants {close:?}");
    }

    /// The window's answer to a start's end comes from SAM's record, never
    /// from the exit code alone: an app that ends with 76 or 75 itself
    /// gets the plain "stopped with an error" with "Fix It", not SAM's
    /// endings. A try the place check stopped is this start's only when
    /// the record's `stopped_try` names this launcher's process, begun
    /// since the click: then the window says the stop's own text, as the
    /// menu's notification and the command line do (a link in the app's
    /// own home, a link Bubblewrap would walk, a place that changed), and
    /// only a try without a text gets the general one. A try left from an
    /// older start, or by another launcher, is not this one: with no start
    /// of the app recorded since the click, SAM did not start it (owner
    /// decision of 2026-12-14, option A). A start SAM did not begin for a
    /// missing protection (no record of a start since) gets that answer. A
    /// record that could not be read tells nothing.
    #[test]
    fn the_window_answers_a_start_from_sams_record_not_from_the_exit_code() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let stopped = |launcher: u32, at: i64| {
            json!({"stopped_try": {
                "started_at": at,
                "launcher": launcher,
                "place": "/home/u/work/proj",
                "summary": "SAM stopped the start before the app ran",
            }})
        };
        let this_try = stopped(4_242, 1_000);
        let linked = json!({"stopped_try": {
            "started_at": 1_002,
            "launcher": 4_242,
            "place": "/home/u/work/proj",
            "own_link": "/data/sam/homes/x/work",
            "summary": "SAM did not start Probe: /data/sam/homes/x/work, inside a folder of this app, is a link",
        }});
        let untold = json!({"stopped_try": {
            "started_at": 1_002,
            "launcher": 4_242,
            "place": "/home/u/work/proj",
        }});
        let app_ended =
            json!({"last_launch": {"started_at": 1_001, "success": false, "exit_code": 76}});
        let end = |code, e: Option<&serde_json::Value>| super::start_end(code, pid, began, e);
        assert_eq!(end(0, Some(&app_ended)), StartEnd::Fine);
        assert_eq!(
            end(76, Some(&this_try)),
            StartEnd::PlaceChanged {
                said: Some("SAM stopped the start before the app ran".into())
            }
        );
        assert_eq!(
            end(76, Some(&linked)),
            StartEnd::PlaceChanged {
                said: Some(
                    "SAM did not start Probe: /data/sam/homes/x/work, inside a folder of this app, is a link"
                        .into()
                )
            }
        );
        assert_eq!(
            end(76, Some(&untold)),
            StartEnd::PlaceChanged { said: None }
        );
        // The app's own 76, also beside another launcher's try; a try of
        // an older start, or of another launcher, with no start since; a
        // record that could not be read; no process id known.
        let not_started = || StartEnd::NotStarted {
            app: String::new(),
            said: None,
            fix_it: false,
        };
        assert_eq!(end(76, Some(&app_ended)), StartEnd::AppError(76));
        let mut beside = stopped(17, 1_000);
        beside["last_launch"] = app_ended["last_launch"].clone();
        assert_eq!(end(76, Some(&beside)), StartEnd::AppError(76));
        assert_eq!(end(76, Some(&stopped(4_242, 999))), not_started());
        assert_eq!(end(76, Some(&stopped(17, 1_000))), not_started());
        assert_eq!(end(76, None), StartEnd::Unknown(76));
        assert_eq!(
            super::start_end(76, None, began, Some(&this_try)),
            not_started()
        );
        // SAM's 75 leaves no record of a start since; the app's own 75 does.
        assert_eq!(
            end(75, Some(&stopped(17, 999))),
            StartEnd::ProtectionMissing
        );
        assert_eq!(end(75, None), StartEnd::Unknown(75));
        let app_75 =
            json!({"last_launch": {"started_at": 1_000, "success": false, "exit_code": 75}});
        assert_eq!(end(75, Some(&app_75)), StartEnd::AppError(75));
        assert_eq!(end(1, Some(&this_try)), not_started());
    }

    /// A start SAM did not begin because a copy of the app still runs with
    /// another plan (77), or because the app's sandbox is being changed
    /// (78), is answered as such, naming the app from SAM's record, never
    /// as an app that stopped with an error and needs "Fix It": the app
    /// never ran. Neither leaves a record of a start since the click; an
    /// app that ends with 77 or 78 itself does, and gets the plain answer.
    /// A record that could not be read tells neither.
    #[test]
    fn the_window_answers_a_start_beside_another_copy_or_during_a_change_as_such() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let end = |code, e: Option<&serde_json::Value>| super::start_end(code, pid, began, e);
        let named = json!({"metadata": {"name": "Krita"}, "last_launch": {"started_at": 999}});
        let unnamed = json!({});
        assert_eq!(
            end(77, Some(&named)),
            StartEnd::OtherCopyRunning {
                app: "Krita".into()
            }
        );
        assert_eq!(
            end(77, Some(&unnamed)),
            StartEnd::OtherCopyRunning { app: String::new() }
        );
        assert_eq!(end(77, None), StartEnd::Unknown(77));
        assert_eq!(
            end(78, Some(&named)),
            StartEnd::BeingChanged {
                app: "Krita".into()
            }
        );
        assert_eq!(
            end(78, Some(&unnamed)),
            StartEnd::BeingChanged { app: String::new() }
        );
        assert_eq!(end(78, None), StartEnd::Unknown(78));
        // The app's own 77 and 78, and any other code of the app's own: a
        // start that ran was recorded since the click.
        let ran = |code: i32| {
            json!({"metadata": {"name": "Krita"},
                "last_launch": {"started_at": 1_001, "success": false, "exit_code": code}})
        };
        for code in [77, 78, 1] {
            assert_eq!(end(code, Some(&ran(code))), StartEnd::AppError(code));
        }
        // Any other code without a start since: SAM did not start it.
        assert_eq!(
            end(1, Some(&named)),
            StartEnd::NotStarted {
                app: "Krita".into(),
                said: None,
                fix_it: false,
            }
        );
    }

    /// A try SAM stopped at a name of its programs it could not guard (a
    /// link at `sam-jail-gui` in a folder the app may write) is answered as
    /// such, with that place and the stop's own text, never as a place
    /// that changed, whose answer is about the start alone: every start
    /// stops there until the link is removed or the app's write access
    /// taken back. Only a try without a text gets the general one. Only
    /// this launcher's try since the click counts, as for every stopped
    /// try; without it and without a start since, SAM did not start the app.
    #[test]
    fn the_window_answers_a_stop_at_a_program_name_as_such() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let at_name = |launcher: u32| {
            json!({"stopped_try": {
                "started_at": 1_001,
                "launcher": launcher,
                "place": "/home/u/.cargo/bin/sam-jail-gui",
                "program_name": true,
                "summary": "SAM did not start the app",
            }})
        };
        let end = |code, e: &serde_json::Value| super::start_end(code, pid, began, Some(e));
        assert_eq!(
            end(76, &at_name(4_242)),
            StartEnd::ProgramName {
                place: "/home/u/.cargo/bin/sam-jail-gui".into(),
                said: Some("SAM did not start the app".into()),
            }
        );
        let untold = json!({"stopped_try": {
            "started_at": 1_001,
            "launcher": 4_242,
            "place": "/home/u/.cargo/bin/sam-jail-gui",
            "program_name": true,
        }});
        assert_eq!(
            end(76, &untold),
            StartEnd::ProgramName {
                place: "/home/u/.cargo/bin/sam-jail-gui".into(),
                said: None,
            }
        );
        let not_started = || StartEnd::NotStarted {
            app: String::new(),
            said: None,
            fix_it: false,
        };
        assert_eq!(end(76, &at_name(17)), not_started());
        assert_eq!(end(1, &at_name(4_242)), not_started());
    }

    /// A try SAM stopped because extra folders lead somewhere else than
    /// where they led when they were granted (decision 7 of 2026-11-23) is
    /// answered as such, with the stop's own text: starting again does not
    /// help, so the toast's button opens the app's page. A stop without
    /// moved folders stays a place that changed; only this launcher's try
    /// since the click counts, and without it and without a start since,
    /// SAM did not start the app.
    #[test]
    fn the_window_answers_a_stop_at_moved_folders_as_such() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let moved = |launcher: u32, folders: serde_json::Value| {
            json!({"stopped_try": {
                "started_at": 1_001,
                "launcher": launcher,
                "place": "/home/u/Music",
                "moved_folders": folders,
                "summary": "SAM did not start Probe: the extra folder ~/Music led to /data/music",
            }})
        };
        let one = json!([{"folder": "~/Music", "write": true, "now": "/data/docs"}]);
        let end = |code, e: &serde_json::Value| super::start_end(code, pid, began, Some(e));
        assert_eq!(
            end(76, &moved(4_242, one.clone())),
            StartEnd::FolderMoved {
                said: Some(
                    "SAM did not start Probe: the extra folder ~/Music led to /data/music".into()
                ),
            }
        );
        assert!(matches!(
            end(76, &moved(4_242, json!([]))),
            StartEnd::PlaceChanged { .. }
        ));
        let not_started = || StartEnd::NotStarted {
            app: String::new(),
            said: None,
            fix_it: false,
        };
        assert_eq!(end(76, &moved(17, one.clone())), not_started());
        assert_eq!(end(1, &moved(4_242, one)), not_started());
    }

    /// A start whose preparation failed (SAM's record holds it begun since
    /// the click, with neither an exit code nor a signal: a stop before
    /// Bubblewrap runs, such as a place Bubblewrap would have to make in a
    /// folder shown read-only) is one SAM refused before the app ran, never
    /// an app that stopped with an error (owner decision of 2026-12-14,
    /// option A). The window names the app, says SAM's own reason from the
    /// record, and keeps "Fix It", as the app's page offers repair steps
    /// and settings for a failed start.
    #[test]
    fn the_window_says_sam_did_not_start_an_app_whose_preparation_failed() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let why = "SAM did not start Krita: its sandbox shows /tmp from this computer read-only, and the sandbox builder would have to make /tmp/.X11-unix/X99 there for the app";
        let failed = json!({"metadata": {"name": "Krita"}, "last_launch": {
            "started_at": 1_000,
            "exit_code": null,
            "signal": null,
            "success": false,
            "sandbox_failure": true,
            "setup_failed": false,
            "summary": why,
        }});
        assert_eq!(
            super::start_end(1, pid, began, Some(&failed)),
            StartEnd::NotStarted {
                app: "Krita".into(),
                said: Some(why.into()),
                fix_it: true,
            }
        );
    }

    /// A start whose sandbox Bubblewrap could not build (`setup_failed`,
    /// with Bubblewrap's exit code) is one SAM refused before the app ran:
    /// the window says so with SAM's reason from the record and keeps
    /// "Fix It".
    #[test]
    fn the_window_says_sam_did_not_start_an_app_whose_sandbox_could_not_be_built() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let why = "sandbox setup failed: bwrap: Can't mount proc on /newroot/proc: Operation not permitted";
        let unbuilt = json!({"metadata": {"name": "Krita"}, "last_launch": {
            "started_at": 1_001,
            "exit_code": 1,
            "signal": null,
            "success": false,
            "sandbox_failure": true,
            "setup_failed": true,
            "summary": why,
        }});
        assert_eq!(
            super::start_end(1, pid, began, Some(&unbuilt)),
            StartEnd::NotStarted {
                app: "Krita".into(),
                said: Some(why.into()),
                fix_it: true,
            }
        );
    }

    /// A start that ended with a code while SAM's record holds no start of
    /// the app since the click (only an older one, or none) is one SAM
    /// refused before the app ran: the window says so and, with nothing to
    /// repair, offers "Details" (no "Fix It").
    #[test]
    fn the_window_says_sam_did_not_start_an_app_without_a_start_since_the_click() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let older = json!({"metadata": {"name": "Krita"}, "last_launch": {
            "started_at": 999,
            "exit_code": null,
            "signal": null,
            "success": false,
            "sandbox_failure": true,
            "summary": "SAM did not start Krita: an older reason",
        }});
        let never = json!({"metadata": {"name": "Krita"}, "last_launch": null});
        for record in [&older, &never] {
            assert_eq!(
                super::start_end(1, pid, began, Some(record)),
                StartEnd::NotStarted {
                    app: "Krita".into(),
                    said: None,
                    fix_it: false,
                },
                "{record}"
            );
        }
    }

    /// When SAM's record cannot be read after a start ended with a code,
    /// the window cannot tell whether the app ran: it says neither that
    /// the app stopped nor that SAM did not start it, whatever the code.
    #[test]
    fn the_window_says_only_the_code_when_sams_record_cannot_be_read() {
        let (began, pid) = (1_000, Some(4_242));
        for code in [1, 75, 76, 77, 78, 127] {
            assert_eq!(
                super::start_end(code, pid, began, None),
                StartEnd::Unknown(code)
            );
            assert_eq!(
                super::start_end(code, pid, began, Some(&serde_json::Value::Null)),
                StartEnd::Unknown(code)
            );
        }
        assert_eq!(super::start_end(0, pid, began, None), StartEnd::Fine);
        // A negative code: a signal ended SAM's launcher itself, so even a
        // readable record cannot tell whether the app ran.
        let entry = serde_json::json!({"metadata": {"name": "Krita"}});
        assert_eq!(
            super::start_end(-1, pid, began, Some(&entry)),
            StartEnd::Unknown(-1)
        );
    }

    /// An app that ran in this start (SAM's record holds a start since the
    /// click with the app's own exit code or the signal that ended it, in a
    /// sandbox Bubblewrap built) and ended with a code still gets "The app
    /// stopped with an error" with "Fix It", also when its process could
    /// not run its entry point (127).
    #[test]
    fn the_window_says_the_app_stopped_only_when_it_ran_in_this_start() {
        use serde_json::json;
        let (began, pid) = (1_000, Some(4_242));
        let ran = |exit: serde_json::Value, signal: serde_json::Value, sandbox_failure: bool| {
            json!({"metadata": {"name": "Krita"}, "last_launch": {
                "started_at": 1_001,
                "exit_code": exit,
                "signal": signal,
                "success": false,
                "sandbox_failure": sandbox_failure,
                "setup_failed": false,
                "summary": "exited with code 1",
            }})
        };
        let end = |code, e: &serde_json::Value| super::start_end(code, pid, began, Some(e));
        assert_eq!(
            end(1, &ran(json!(1), json!(null), false)),
            StartEnd::AppError(1)
        );
        assert_eq!(
            end(139, &ran(json!(null), json!(11), false)),
            StartEnd::AppError(139)
        );
        assert_eq!(
            end(127, &ran(json!(127), json!(null), true)),
            StartEnd::AppError(127)
        );
    }

    /// The window's text for a start SAM refused before the app ran names
    /// the app and SAM's reason from its record, and says it once: a
    /// reason that already says that SAM did not start the app (whatever
    /// name it gives the app) is the whole text. Without a reason, it says
    /// only that SAM did not start the app.
    #[test]
    fn the_window_says_once_that_sam_did_not_start_the_app() {
        use super::not_started_text;
        let own = "SAM did not start Krita: its sandbox shows /tmp from this computer read-only";
        assert_eq!(not_started_text("Krita", Some(own)), own);
        let general = "SAM did not start the app: /data/x is not there";
        assert_eq!(not_started_text("Krita", Some(general)), general);
        assert_eq!(
            not_started_text(
                "Krita",
                Some("sandbox setup failed: bwrap: Can't mount proc")
            ),
            "SAM did not start Krita: sandbox setup failed: bwrap: Can't mount proc"
        );
        assert_eq!(
            not_started_text("Krita", Some("SAM could not read the AppImage: gone")),
            "SAM did not start Krita: SAM could not read the AppImage: gone"
        );
        assert_eq!(not_started_text("Krita", None), "SAM did not start Krita.");
    }

    /// The question before a preset names the risk before and after in
    /// the words the badges use ("Harmless", "Some access"), never the
    /// JSON's level names (owner decision 17 of 2026-11-23).
    #[test]
    fn the_preset_question_names_the_risk_in_its_words() {
        let c = serde_json::json!({
            "removes_needed": [],
            "adds_dangerous": [],
            "risk_before": "low",
            "risk_after": "medium",
        });
        let text = super::preset_confirm_text(&c);
        assert!(
            text.contains("The risk changes from Harmless to Some access."),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("medium"), "{text}");
    }

    /// The question before a preset that turns "your files" on or raises it
    /// (the check's `shows_places_outside_home`) says, as every question
    /// before "your files" does, that it also shows places outside the
    /// home; one that does not, does not.
    #[test]
    fn the_preset_question_names_places_outside_the_home_for_your_files() {
        let note = sam_core::permissions::your_files_outside_home_note();
        let check = |on: bool| {
            serde_json::json!({
                "removes_needed": [],
                "adds_dangerous": ["Your files (read & write)"],
                "shows_places_outside_home": on,
                "risk_before": "low",
                "risk_after": "high",
            })
        };
        let text = super::preset_confirm_text(&check(true));
        assert!(text.contains(&note), "{text}");
        let text = super::preset_confirm_text(&check(false));
        assert!(!text.contains(&note), "{text}");
    }

    /// A named pipe dropped on the window is no AppImage, and checking it
    /// does not block the window until something writes to it (audit
    /// G-F16). An icon whose header announces a huge picture is not handed
    /// to GTK (G-F8).
    #[test]
    fn dropped_pipes_and_icon_bombs_never_reach_gtk() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid path; mkfifo only reads it.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let f = fifo.clone();
        std::thread::spawn(move || tx.send(super::is_appimage(&f)).ok());
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(false),
            "the check blocked on a named pipe"
        );
        let bomb = tmp.path().join("bomb.png");
        let mut d = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        d.extend([0, 0, 255, 255, 0, 0, 255, 255, 8, 6, 0, 0, 0]);
        std::fs::write(&bomb, &d).unwrap();
        assert!(!super::icon_may_be_shown(bomb.to_str().unwrap()));
        let ok = tmp.path().join("ok.svg");
        std::fs::write(&ok, "<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap();
        assert!(super::icon_may_be_shown(ok.to_str().unwrap()));
        assert!(!super::icon_may_be_shown(fifo.to_str().unwrap()));
        // An icon file larger than allowed is not read in part and shown.
        let mut big = d.clone();
        big.truncate(16);
        big.extend([0, 0, 0, 16, 0, 0, 0, 16, 8, 6, 0, 0, 0]);
        let at_limit = tmp.path().join("limit.png");
        let mut exact = big.clone();
        exact.resize(sam_core::icon::MAX_ICON_BYTES, 0);
        std::fs::write(&at_limit, &exact).unwrap();
        assert!(super::icon_may_be_shown(at_limit.to_str().unwrap()));
        let over = tmp.path().join("over.png");
        big.resize(sam_core::icon::MAX_ICON_BYTES + 1, 0);
        std::fs::write(&over, &big).unwrap();
        assert!(!super::icon_may_be_shown(over.to_str().unwrap()));
        // A real AppImage's first bytes are recognized.
        let app = tmp.path().join("app");
        std::fs::write(&app, b"\x7fELF\x02\x01\x01\0AI\x02rest").unwrap();
        assert!(super::is_appimage(&app));
    }

    /// The release page of SAM's own update opens only when it is an https
    /// page: another scheme could open a local file or start a program
    /// through its handler (audit G-F12/13).
    #[test]
    fn only_an_https_release_page_is_opened() {
        use serde_json::json;
        let page = |p: &str| super::release_page(&json!({"state": "manual", "page": p}));
        assert_eq!(
            page("https://github.com/x/sam/releases/tag/v2").as_deref(),
            Some("https://github.com/x/sam/releases/tag/v2")
        );
        for bad in [
            "file:///home/me/.local/share/applications/evil.desktop",
            "http://example.org/release",
            "javascript:alert(1)",
            "ssh://host",
            " https://x",
            "",
        ] {
            assert_eq!(page(bad), None, "{bad}");
        }
        assert_eq!(super::release_page(&json!({"state": "manual"})), None);
    }

    /// The folder watcher reacts to AppImages and ignores hidden files and downloads in progress.
    #[test]
    fn the_folder_watcher_ignores_hidden_files_and_unfinished_downloads() {
        assert!(super::watched_name("Krita-5.2.AppImage"));
        assert!(super::watched_name("nvim"));
        assert!(!super::watched_name("Krita.AppImage.part"));
        assert!(!super::watched_name("Krita.AppImage.crdownload"));
        assert!(!super::watched_name(".hidden"));
    }

    /// A command's error that is a stop of a start (its code
    /// `place-changed`, as a diagnostic run's start ends) is shown in full,
    /// over as many lines as it needs, so its text, which names the place
    /// and what helps there, is never cut off; other errors keep the
    /// toast's one line.
    #[test]
    fn a_stop_of_a_start_is_shown_in_full_and_other_errors_on_one_line() {
        use crate::backend::CliError;
        let long = "SAM did not start the app: a link lies at ~/.local in the app's own home, where the sandbox builder would create a folder.";
        assert!(super::error_in_full(&CliError::coded(
            "place-changed",
            long
        )));
        assert!(!super::error_in_full(&CliError::from(long)));
        assert!(!super::error_in_full(&CliError::coded(
            "sandbox-check-failed",
            long
        )));
    }
}
