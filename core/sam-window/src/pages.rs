// The two pages that only show something: what an app printed at its last
// starts, and whether this computer can run SAM's boxes.

use crate::ask;
use crate::call::{sam, Doctor, Log};
use crate::window::{focus, page, Main};
use adw::prelude::*;
use adw::{gio, glib, gtk};
use std::rc::Rc;

// The log of the app `id`: of its last start, or of one of the four before.
pub fn log(main: &Rc<Main>, id: &str) {
    // The rest of a long line stands further in, so that it passes for no line
    // of SAM's.
    let view = gtk::TextView::builder()
        .editable(false)
        .accepts_tab(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .indent(-24)
        .top_margin(12)
        .bottom_margin(12)
        .left_margin(12)
        .right_margin(12)
        .build();
    view.update_property(&[gtk::accessible::Property::Label("What the app printed")]);
    let scrolled = gtk::ScrolledWindow::builder().child(&view).build();
    let starts = ["Last start", "2nd last", "3rd last", "4th last", "5th last"];
    let which = gtk::DropDown::from_strings(&starts);
    which.update_property(&[gtk::accessible::Property::Label("Which start")]);
    let copy = ask::button("_Copy", "Copy the log");
    let text = view.buffer();
    copy.connect_clicked(move |copy| {
        let (start, end) = text.bounds();
        let text = text.text(&start, &end, false);
        copy.clipboard().set_text(&text);
    });
    let header = adw::HeaderBar::new();
    header.pack_end(&copy);
    header.pack_end(&which);
    main.clear();
    // Else this computer could not be shown again, as it would lie below.
    if main.shows("computer") {
        main.pages.pop();
    }
    // Another app's page may lie below.
    main.pages
        .push(&page(&format!("Log of {id}"), &scrolled, &header));
    main.split.set_show_content(true);
    // At once, as in AppPage::show(), and again once it has a layout.
    view.grab_focus();
    focus(&view);
    let (main, id) = (main.clone(), id.to_owned());
    let show = move |which: &gtk::DropDown| {
        let (main, id, text, which) = (main.clone(), id.clone(), view.buffer(), which.clone());
        glib::spawn_future_local(async move {
            let of = which.selected();
            let number = (of + 1).to_string();
            let args = ["logs".as_ref(), id.as_ref(), number.as_ref()];
            let log = sam::<Log>(&main.window, &args, &gio::Cancellable::new()).await;
            // The person may have chosen another one meanwhile.
            if which.selected() == of {
                text.set_text(&log.map_or_else(|e| e.why, |log| log.text));
            }
        });
    };
    show(&which);
    which.connect_selected_notify(show);
}

// Shows `now` as what the check of this computer found, or that it is under
// way. A screen reader reads its first line, and the keyboard goes on there, but
// not where the person is elsewhere.
fn shows(main: &Main, now: &impl IsA<gtk::Widget>) {
    let here = main.shows("computer") && !main.aside();
    main.computer.set_child(Some(now));
    if here {
        main.computer.child_focus(gtk::DirectionType::TabForward);
    }
}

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
        move |_| stop.cancel()
    ));
    let says = "SAM starts a box to see what works here. This can take a minute.";
    let waits = ask::status("Checking This Computer…", says, &cancel);
    shows(main, &waits);
    let main = main.clone();
    glib::spawn_future_local(async move {
        let found = sam::<Doctor>(&main.window, &["doctor".as_ref()], &stop).await;
        main.checks.set(false);
        // The list says so while it has no apps.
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
                return shows(&main, &why);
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
                _ => "content-loading-symbolic",
            };
            let row = ask::row(&format!("{}: {}", point.name, point.state), &point.says);
            row.add_prefix(&gtk::Image::from_icon_name(icon));
            group.add(&row);
        }
        let shown = adw::PreferencesPage::new();
        shown.add(&group);
        shows(&main, &shown);
    });
}
