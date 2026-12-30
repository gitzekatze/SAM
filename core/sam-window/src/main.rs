// sam-jail-gui, SAM's window. It shows what sam-jail says and asks what
// sam-jail asks; everything it does, it does by running sam-jail (call.rs).
//
//   sam-jail-gui [APPIMAGE]...

mod app;
mod ask;
mod call;
mod groups;
mod head;
mod left;
mod list;
mod locations;
mod look;
mod new;
mod pages;
mod panel;
mod parts;
mod presets;
mod several;
mod signs;
mod starts;
mod table;
mod undo;
mod window;

use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::cell::OnceCell;
use std::rc::Rc;

const ID: &str = "io.github.gitzekatze.SAM";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder()
        .application_id(ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();
    app.connect_startup(|app| {
        gtk::Window::set_default_icon_name(ID);
        look::load();
        // F10 opens the menu, as in every GTK window.
        let keys = [
            ("win.add", "<Control>o"),
            ("win.search", "<Control>f"),
            ("window.close", "<Control>w"),
            ("app.quit", "<Control>q"),
        ];
        for (action, key) in keys {
            app.set_accels_for_action(action, &[key]);
        }
        app.set_accels_for_action("win.refresh", &["F5", "<Control>r"]);
        let quit = gio::ActionEntry::builder("quit")
            .activate(|app: &adw::Application, _, _| app.quit())
            .build();
        app.add_action_entries([quit]);
    });
    // One window for each person: a second start brings it forward, and hands
    // it the AppImages it was started with, as a file manager does.
    let window = Rc::new(OnceCell::new());
    let opened = window.clone();
    app.connect_activate(move |app| opened.get_or_init(|| window::open(app)).window.present());
    app.connect_open(move |app, files, _| {
        app.activate();
        let main = window.get_or_init(|| window::open(app));
        main.handed(files.iter().map(|file| file.path()).collect());
    });
    app.run()
}
