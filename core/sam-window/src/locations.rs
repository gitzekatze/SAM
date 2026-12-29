// "AppImage locations", the first block on the window's left side: a row for each
// folder and each AppImage where SAM looks because the person named it, with a
// button that takes it off the list. sam-jail keeps them, says what is there,
// and deletes no file. Such a row bears its path as its widget's name, as those
// in the list of apps do (list.rs). The path of a folder ends with "/".
//
// A folder may lie on a drive that does not answer. So nothing here waits for
// the list, and the person can end what takes long.

use crate::ask;
use crate::call::{sam, Location, Locations};
use crate::left::text;
use crate::window::{focus, Main};
use adw::prelude::*;
use adw::{glib, gtk};
use gtk::ListBoxRow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

impl Main {
    // Shows them all, sorted as SAM gives them. A row that stays is not touched,
    // nor is the keyboard on it. Where its row goes, the next one gets it, or the
    // button that adds a folder.
    pub fn locations(self: &Rc<Self>, now: &Locations) {
        let (rows, at) = (&self.left.named, self.at(&self.left.named));
        let old: Vec<_> = (0..).map_while(|at| rows.row_at_index(at)).collect();
        // From the last one on, so that the next one is one that stays.
        for row in old.iter().rev() {
            let name = row.widget_name();
            if now.locations.iter().any(|one| one.path == name) {
                continue;
            }
            let next = rows.row_at_index(row.index() + 1);
            rows.remove(row);
            if at == Some(name) {
                match next {
                    Some(next) => focus(&next),
                    None => focus(&self.left.folder),
                }
            }
        }
        for (index, one) in (0..).zip(&now.locations) {
            let there = rows.row_at_index(index);
            if there.is_none_or(|row| row.widget_name() != one.path) {
                rows.insert(&self.location(one), index);
            }
        }
        self.left.always.set_label(&now.says);
    }

    fn location(self: &Rc<Self>, one: &Location) -> ListBoxRow {
        let (shown, sign) = match one.shown.strip_suffix('/') {
            Some(shown) => (shown, "folder-symbolic"),
            None => (&one.shown[..], "application-x-executable-symbolic"),
        };
        let path = text(shown, &["caption"]);
        path.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        path.set_lines(1);
        let off = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text("Take it off the list. SAM deletes no file.")
            .css_classes(["flat", "circular"])
            .build();
        ask::call(&off, &format!("Take {shown} off the list"));
        let (main, at) = (self.clone(), PathBuf::from(&one.path));
        off.connect_clicked(move |_| {
            let (main, at) = (main.clone(), at.clone());
            glib::spawn_future_local(async move { main.change("--remove", &at).await });
        });
        let all = gtk::Box::builder().spacing(8).margin_start(10).build();
        all.append(&gtk::Image::from_icon_name(sign));
        all.append(&path);
        all.append(&off);
        let row = ListBoxRow::builder()
            .child(&all)
            .activatable(false)
            .tooltip_text(shown)
            .name(&one.path)
            .build();
        row.update_property(&[gtk::accessible::Property::Label(shown)]);
        row
    }

    // Has SAM look at each of `all` too: what the person chose, dropped here, or
    // opened with SAM elsewhere. Then the page of the first AppImage among them
    // opens, but not over another page that the person opened meanwhile.
    pub fn named(self: &Rc<Self>, all: Vec<Option<PathBuf>>) {
        let main = self.clone();
        glib::spawn_future_local(async move {
            let shown = || {
                let (open, new) = (main.open.borrow(), main.new.borrow());
                (open.as_ref().map(Rc::as_ptr), new.as_ref().map(Rc::as_ptr))
            };
            let (before, mut first) = (shown(), None);
            for path in all {
                match path {
                    // It lies in no folder of this computer.
                    None => main.toast("SAM cannot use this file"),
                    Some(path) if main.change("--add", &path).await => {
                        first.get_or_insert(path);
                    }
                    Some(_) => {}
                }
            }
            if first.is_some() && [before, (None, None)].contains(&shown()) {
                main.add(vec![first], "");
            }
        });
    }

    // Has SAM look at `path` too, or no more, as `how` says, and shows what holds
    // then. Says whether an AppImage was added. The row of a folder that was gets
    // the keyboard, unless the person went on meanwhile.
    async fn change(self: &Rc<Self>, how: &str, path: &Path) -> bool {
        let at = self.keyboard();
        let (stop, ends) = self.late("SAM looks there…");
        let args = ["locations".as_ref(), how.as_ref(), path.as_ref()];
        let done = sam::<Locations>(&self.window, &args, &stop).await;
        let ended = ends();
        // SAM may have done it all the same.
        self.refresh();
        match done {
            Ok(done) => {
                let stays = self.keyboard() == at;
                self.locations(&done);
                let rows = &self.left.named;
                let mut all = (0..).map_while(|at| rows.row_at_index(at));
                let row = all.find(|row| row.widget_name() == done.added);
                let folder = done.added.ends_with('/');
                // A narrow window may show a page in place of the list.
                if let Some(row) = row.filter(|_| folder && stays && rows.is_mapped()) {
                    focus(&row);
                }
                return !folder && !done.added.is_empty();
            }
            Err(_) if ended => {}
            Err(e) if e.answer == "not-appimage" => {
                self.toast(&format!("{} is not an AppImage", ask::named(path)));
            }
            Err(e) => {
                let title = "SAM Did Not Change the Locations";
                ask::tell(&self.window, title, &e.why).await;
            }
        }
        false
    }
}
