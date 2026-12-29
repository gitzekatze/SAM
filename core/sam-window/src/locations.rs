// "AppImage locations", the first block on the window's left side: a row for each
// folder and each AppImage where SAM looks because the person named it, with a
// button that takes it off the list. sam-jail keeps them, says what is there,
// and deletes no file. Such a row bears its path as its widget's name, as those
// in the list of apps do (list.rs). The path of a folder ends with "/".
//
// A folder may lie on a drive that does not answer. So nothing here waits for
// another change or for the list, and the person can end one that takes long.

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
    // Shows `all`, sorted as SAM gives them. A row that stays is not touched, nor
    // is the keyboard on it. Where its row goes, the next one gets it, or the
    // button that adds a folder. Gives the row of a folder that came, or of `path`
    // if that is one.
    pub fn locations(self: &Rc<Self>, all: &[Location], path: Option<&Path>) -> Option<ListBoxRow> {
        let (rows, at) = (&self.left.named, self.at(&self.left.named));
        let old: Vec<_> = (0..).map_while(|at| rows.row_at_index(at)).collect();
        // From the last one on, so that the next one is one that stays.
        for row in old.iter().rev() {
            let name = row.widget_name();
            if all.iter().any(|one| one.path == name) {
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
        let mut came = None;
        for (index, one) in (0..).zip(all) {
            let there = rows.row_at_index(index);
            // SAM keeps the real path, which may be another than the one named.
            if there.is_none_or(|row| row.widget_name() != one.path) {
                rows.insert(&self.location(one), index);
            } else if Some(Path::new(&one.path)) != path {
                continue;
            }
            came = rows.row_at_index(index);
        }
        came.filter(|row| row.widget_name().ends_with('/'))
    }

    fn location(self: &Rc<Self>, one: &Location) -> ListBoxRow {
        let path = text(&one.shown, &["caption"]);
        path.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        path.set_lines(1);
        let off = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text("Take it off the list. SAM deletes no file.")
            .css_classes(["flat", "circular"])
            .build();
        ask::call(&off, &format!("Take {} off the list", one.shown));
        let (main, at) = (self.clone(), Some(PathBuf::from(&one.path)));
        off.connect_clicked(move |_| main.change("--remove", at.clone(), false));
        let sign = match one.path.ends_with('/') {
            true => "folder-symbolic",
            false => "application-x-executable-symbolic",
        };
        let all = gtk::Box::builder().spacing(8).margin_start(10).build();
        all.append(&gtk::Image::from_icon_name(sign));
        all.append(&path);
        all.append(&off);
        let row = ListBoxRow::builder()
            .child(&all)
            .activatable(false)
            .tooltip_text(&one.shown)
            .name(&one.path)
            .build();
        row.update_property(&[gtk::accessible::Property::Label(&one.shown)]);
        row
    }

    // Has SAM look at `path` too, or no more, as `how` says, and shows what holds
    // then. The row of a new folder gets the keyboard. Anything else `opens` its
    // page, if it is to, also where SAM refused it: there SAM says best what is
    // wrong with a file. But where the person went on meanwhile, both stay out.
    pub fn change(self: &Rc<Self>, how: &'static str, path: Option<PathBuf>, opens: bool) {
        let Some(path) = path else {
            // It lies in no folder of this computer.
            return self.toast("SAM cannot use this file");
        };
        let main = self.clone();
        glib::spawn_future_local(async move {
            let at = main.keyboard();
            let (stop, ends) = main.late("SAM looks there…");
            let args = ["locations".as_ref(), how.as_ref(), path.as_ref()];
            let done = sam::<Locations>(&main.window, &args, &stop).await;
            let ended = ends();
            // SAM may have done it all the same.
            main.refresh();
            let stays = main.keyboard() == at;
            let folder = match done {
                Ok(done) => main.locations(&done.locations, Some(&path)),
                Err(_) if ended => return,
                Err(_) if opens && stays => None,
                Err(e) => {
                    let title = "SAM Did Not Change the Locations";
                    return ask::tell(&main.window, title, &e.why).await;
                }
            };
            match folder {
                // A narrow window may show a page in place of the list.
                Some(row) if stays && main.left.named.is_mapped() => focus(&row),
                None if stays && opens => main.add(vec![Some(path)], ""),
                _ => {}
            }
        });
    }
}
