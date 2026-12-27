// sam-jail-gui, SAM's window. It shows what sam-jail says and asks what
// sam-jail asks; everything it does, it does by running sam-jail (call.rs).

mod app;
mod ask;
mod call;
mod pages;
mod window;

use adw::prelude::*;
use adw::{gio, glib, gtk};

const ID: &str = "io.github.gitzekatze.SAM";

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(ID).build();
    app.connect_startup(|app| {
        gtk::Window::set_default_icon_name(ID);
        // F10 opens the menu, as in every GTK window.
        let keys = [
            ("win.refresh", "F5"),
            ("window.close", "<Control>w"),
            ("app.quit", "<Control>q"),
        ];
        for (action, key) in keys {
            app.set_accels_for_action(action, &[key]);
        }
        let quit = gio::ActionEntry::builder("quit")
            .activate(|app: &adw::Application, _, _| app.quit())
            .build();
        app.add_action_entries([quit]);
    });
    // One window for each person: a second start brings it forward.
    app.connect_activate(|app| match app.active_window() {
        Some(window) => window.present(),
        None => window::open(app),
    });
    app.run()
}
