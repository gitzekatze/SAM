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
use std::path::PathBuf;
use std::rc::Rc;

impl Main {
    // Shows them all, the folders first, else sorted as SAM gives them. A row that
    // stays is not touched, nor is the keyboard on it. Where its row goes, the next
    // one gets it, or the button that adds a folder.
    pub fn locations(self: &Rc<Self>, now: &mut Locations) {
        now.locations.sort_by_key(|one| !one.path.ends_with('/'));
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
        // The toolkit draws a line below each row but the last child, and this text
        // is one, also while it does not show.
        self.left.none.set_visible(now.locations.is_empty());
    }

    fn location(self: &Rc<Self>, one: &Location) -> ListBoxRow {
        let (shown, sign) = match one.shown.strip_suffix('/') {
            Some(shown) => (shown, "folder-symbolic"),
            None => (&one.shown[..], "application-x-executable-symbolic"),
        };
        let path = text(shown, &["caption"]);
        path.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        path.set_wrap(false);
        let off = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text("Take it off the list. SAM deletes no file.")
            .css_classes(["flat", "circular"])
            .build();
        ask::call(&off, &format!("Take {shown} off the list"));
        let (main, at) = (self.clone(), PathBuf::from(&one.path));
        off.connect_clicked(move |_| {
            // The second click of a double click would take off the next one.
            ask::calm(&main.left.named);
            let (main, at) = (main.clone(), vec![Some(at.clone())]);
            glib::spawn_future_local(async move { main.change("--remove", at).await });
        });
        let all = gtk::Box::builder()
            .spacing(8)
            .margin_start(10)
            .margin_end(4)
            .margin_top(3)
            .margin_bottom(3)
            .build();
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
            let before = main.pages.visible_page();
            let first = main.change("--add", all).await;
            let stays = main.pages.visible_page() == before || !main.split.shows_content();
            if first.is_some() && stays {
                main.add(first, "");
            }
        });
    }

    // Has SAM look at `all` too, or no more, as `how` says, and shows what holds
    // then. Cancel ends that for all that are left. Gives the first AppImage that
    // was added, but none after Cancel. The row of a folder that was added gets the
    // keyboard, but from nobody who went on meanwhile, or is at a page: they get a
    // message.
    async fn change(self: &Rc<Self>, how: &str, all: Vec<Option<PathBuf>>) -> Option<PathBuf> {
        let (stop, ends) = self.late("SAM looks there…");
        let (mut first, mut why, mut none, mut elsewhere) = (None, vec![], vec![], 0);
        let alone = all.len() == 1;
        for path in all {
            let Some(path) = path else {
                // It lies in no folder of this computer.
                elsewhere += 1;
                continue;
            };
            let at = self.keyboard();
            let args = ["locations".as_ref(), how.as_ref(), path.as_os_str()];
            match sam::<Locations>(&self.window, &args, &stop).await {
                _ if stop.is_cancelled() => break,
                Ok(mut done) => {
                    let there = self.several.borrow().is_none() && self.aside();
                    let stays = there && self.keyboard() == at;
                    // What a read that began before this one brings is older.
                    self.asked.set(true);
                    self.locations(&mut done);
                    let rows = &self.left.named;
                    let mut all = (0..).map_while(|at| rows.row_at_index(at));
                    match all.find(|row| row.widget_name() == done.added) {
                        _ if done.added.is_empty() => {}
                        _ if !done.added.ends_with('/') => _ = first.get_or_insert(path),
                        Some(row) if stays => focus(&row),
                        _ => self.toast(&format!("Added the folder {}", ask::named(&path))),
                    }
                }
                Err(e) if e.answer == "not-appimage" => {
                    none.push(ask::named(&path));
                }
                Err(e) => why.push(e.why),
            }
        }
        let ended = ends();
        // One message for all, which is cut short where it is long.
        match (&none[..], elsewhere) {
            ([], 0) => {}
            ([], 1) if alone => self.toast("SAM cannot use this file"),
            ([], 1) => self.toast("SAM cannot use one of these files"),
            ([one], 0) => self.toast(&format!("{one} is not an AppImage")),
            (all, _) => {
                let many = all.len() + elsewhere;
                let mut says = format!("SAM cannot use {many} of these files");
                if !all.is_empty() {
                    says += &format!(". Not an AppImage: {}", all.join(", "));
                }
                self.toast(&says);
            }
        }
        // After Cancel, SAM may have done it all the same.
        self.refresh();
        if !why.is_empty() {
            // Of several files, some may have joined.
            let title = "SAM Did Not Make Every Change";
            ask::tell(&self.window, title, &why.join("\n\n")).await;
        }
        first.filter(|_| !ended)
    }
}
