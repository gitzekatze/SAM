// The page that only shows something: whether this computer can run SAM's
// boxes.

use crate::ask;
use crate::call::{sam, Doctor};
use crate::window::Main;
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::rc::Rc;

// Has sam-jail check this computer, and shows what it finds, a row for each
// point, or why it did not finish.
pub fn check(main: &Rc<Main>) {
    if main.checks.replace(true) {
        return main.toast("SAM still checks this computer");
    }
    let stop = gio::Cancellable::new();
    let cancel = ask::button("_Cancel", "Cancel the check");
    cancel.connect_clicked(glib::clone!(
        #[strong]
        stop,
        move |cancel| {
            cancel.set_sensitive(false);
            stop.cancel();
        }
    ));
    let says = "SAM starts a box to see what works here. This can take a minute.";
    let waits = ask::status("Checking This Computer…", says, &cancel);
    main.computer.set_child(Some(&waits));
    let main = main.clone();
    glib::spawn_future_local(async move {
        let found = sam::<Doctor>(&main.window, &["doctor".as_ref()], &stop).await;
        main.checks.set(false);
        // The first page says so while it has no apps.
        let says = match &found {
            Ok(found) if found.can_run => "",
            Ok(_) => "Apps cannot run on this computer yet",
            Err(_) => "The check of this computer did not finish",
        };
        if main.warns.replace(says) != says {
            main.shown.take();
            main.refresh();
        }
        let found = match found {
            Ok(found) => found,
            Err(e) => {
                let again = ask::button("Check _Again", "");
                again.set_action_name(Some("win.refresh"));
                let why = ask::status("The Check Did Not Finish", &e.why, &again);
                main.computer.set_child(Some(&why));
                if main.shows("computer") {
                    again.grab_focus();
                }
                return;
            }
        };
        let group = ask::group(match found.can_run {
            true => "Apps Can Run Here",
            false => "Something Apps Need Is Missing",
        });
        for point in &found.points {
            let icon = match &point.state[..] {
                "ok" => "object-select-symbolic",
                "warning" => "dialog-warning-symbolic",
                "missing" => "dialog-error-symbolic",
                _ => "dialog-question-symbolic",
            };
            let row = ask::row(&format!("{}: {}", point.name, point.state), &point.says);
            row.add_prefix(&gtk::Image::from_icon_name(icon));
            group.add(&row);
        }
        let shown = adw::PreferencesPage::new();
        shown.add(&group);
        main.computer.set_child(Some(&shown));
        // A screen reader reads the first line, and the keyboard goes on there.
        if main.shows("computer") {
            shown.child_focus(gtk::DirectionType::TabForward);
        }
    });
}
