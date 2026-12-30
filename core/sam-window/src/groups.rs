// "Groups", above the apps on the page for several: apps that the person saved together
// under a name. A click chooses the apps of one, and no others, and a cross deletes it.
// Below them stands what goes with the choice: the button that saves the chosen apps as a
// group, with the field for its name, or how much was changed since the person saved the
// one they chose, with the ways to take that back or to have the group remember it.
//
// sam-jail keeps the groups, says what is in them and what was changed since, refuses a
// name, and asks before it deletes one or sets its apps back. Else no app changes by any
// of that, but all of it is a step for Undo (undo.rs).

use crate::ask;
use crate::call::Group;
use crate::left::{boxed, text};
use crate::look::room;
use crate::several::Several;
use crate::window::focus;
use adw::prelude::*;
use adw::{gdk, gtk};
use std::cell::RefCell;
use std::rc::Rc;

const SAVES: &str = "Saves which apps are in the group, and how each of them is set now. You can \
                     go back to these settings later.";

#[derive(Default)]
pub struct Card {
    // Holds all of it.
    pub all: adw::Bin,
    groups: RefCell<Vec<Group>>,
    // The name of the one that the person chose, saved or deleted last.
    last: RefCell<String>,
}

impl Several {
    // Shows the groups `now`, as SAM tells them.
    pub fn groups(self: &Rc<Self>, now: Vec<Group>) {
        // The table bears it.
        let name = || self.group().map(|group| group.name);
        let old = name();
        if self.card.groups.replace(now) != *self.card.groups.borrow() {
            self.grouped();
        }
        if name() != old {
            self.show(false);
        }
    }

    // The group whose apps are chosen, all that SAM has and no others. Of two with the
    // same ones it is the one that the person chose, if any.
    pub fn group(&self) -> Option<Group> {
        let (groups, rows) = (self.card.groups.borrow(), self.rows.borrow());
        let is = |group: &&Group| {
            (rows.iter()).all(|line| group.apps.contains(&line.app.app) == line.check.is_active())
        };
        let last = |group: &&Group| group.name == *self.card.last.borrow();
        self.ids(false).first()?;
        groups.iter().filter(is).max_by_key(last).cloned()
    }

    // Builds the card anew. A row that has the keyboard keeps it, or the one before it gets
    // it. From elsewhere in the card the keyboard goes to the button that saves, or else to
    // the row of the last group.
    pub fn grouped(self: &Rc<Self>) {
        let (card, now, many) = (&self.card, self.group(), self.ids(false).len());
        // The field for a name is a row to the toolkit, too, but none of a group.
        let at = (self.main.at(&card.all)).filter(|at| *at != "AdwEntryRow");
        let had = card.all.focus_child();
        let last = at.clone().unwrap_or(card.last.borrow().as_str().into());
        let (all, list) = (
            gtk::Box::new(gtk::Orientation::Vertical, 8),
            boxed("Groups"),
        );
        all.append(&text("Groups", &["heading"]));
        list.set_widget_name("sam-groups");
        all.append(&list);
        let none = text(
            "Select several apps to save them as a group.",
            &["caption", "dim-label", "sam-says"],
        );
        let groups = card.groups.borrow();
        // Beside rows the toolkit would draw one more line for it (locations.rs).
        list.set_placeholder(groups.is_empty().then_some(&none));
        let mut to = self.seeks.clone().upcast();
        for group in &*groups {
            let row = self.member(group, now.as_ref() == Some(group));
            list.append(&row);
            if row.prev_sibling().is_none() || *group.name <= *last {
                to = row;
            }
        }
        let several = self.clone();
        match now {
            Some(group) if !group.changes.is_empty() => {
                let many = group.changes.values().sum();
                let (s, works, keep) = match many {
                    1 => ("", "It already works", "_Keep It"),
                    _ => ("s", "They already work", "_Keep Them"),
                };
                let says = format!("{many} change{s} since you saved this group. {works}.");
                all.append(&text(&says, &["caption"]));
                let (back, keep) = (ask::button("_Go Back…", ""), ask::button(keep, ""));
                back.set_tooltip_text(Some("Sets the apps as they were when you saved the group"));
                keep.set_tooltip_text(Some("The group remembers the settings as they are now"));
                let ways = room(&[]);
                ways.append(&back);
                ways.append(&keep);
                all.append(&ways);
                let (goes, is) = (self.clone(), group.clone());
                back.connect_clicked(move |_| {
                    if goes.main.changes.get() > 0 {
                        return; // The second click of a double one.
                    }
                    let like = format!("like=group:{}", is.name);
                    let words = is.changes.keys().cloned().chain([like]).collect();
                    let about = format!("back as saved in the group {:?}", is.name);
                    (goes.main).alters(Some(goes.sheet.clone()), words, about, None, None);
                });
                keep.connect_clicked(move |_| {
                    let name = &group.name;
                    let says = format!("The group {name:?} remembers the settings as they are now");
                    several.saves(name, &group.apps, says);
                });
            }
            None if many > 1 => {
                let save = ask::button(&format!("_Save These {many} as a Group…"), "");
                save.set_tooltip_text(Some(SAVES));
                save.set_can_shrink(true);
                all.append(&save);
                if at.is_none() {
                    to = save.clone().upcast();
                }
                // The field comes in place of the button, until Escape or the next choice.
                let (names, field) = (ask::leads("", SAVES), ask::entry("Name of the group"));
                names.add(&field);
                names.set_visible(false);
                all.append(&names);
                let saves = self.clone();
                field.connect_entry_activated(move |field| {
                    let name = field.text().trim().to_owned();
                    let groups = saves.card.groups.borrow();
                    let there = groups.iter().any(|group| group.name == name);
                    let did = if there { "changed" } else { "saved" };
                    let says = format!("SAM {did} the group {name:?}");
                    saves.saves(&name, &saves.ids(false), says);
                });
                let (keys, ends) = (gtk::EventControllerKey::new(), self.clone());
                keys.connect_key_pressed(move |_, key, _, _| {
                    let is = key == gdk::Key::Escape;
                    if is {
                        ends.grouped();
                    }
                    is.into()
                });
                names.add_controller(keys);
                save.connect_clicked(move |save| {
                    field.set_text(&several.card.last.borrow());
                    names.set_visible(true);
                    save.set_visible(false);
                    // The row itself does not take the keyboard to its text.
                    field.delegate().inspect(focus);
                });
            }
            _ => {}
        }
        card.all.set_child(Some(&all));
        if had.is_some() {
            focus(&to);
        }
    }

    // The row of `group`: its name with how many apps it has, or with why SAM cannot use it,
    // and the cross. Whether it is the `chosen` one its words say, too, as the toolkit tells
    // a screen reader nothing of a row's state in a list like this one.
    fn member(self: &Rc<Self>, group: &Group, chosen: bool) -> gtk::Widget {
        let (group, rows) = (group.clone(), self.rows.borrow());
        let row = ask::row(&group.name, &group.says);
        row.set_widget_name(&group.name);
        if group.says.is_empty() {
            let apps: Vec<_> = (rows.iter())
                .filter(|line| group.apps.contains(&line.app.app))
                .map(|line| &line.app.name[..])
                .collect();
            row.add_suffix(&gtk::Label::new(Some(&apps.len().to_string())));
            row.set_activatable(true);
            let mut says = "Choose only the apps of this group";
            if chosen {
                row.add_css_class("sam-chosen");
                says = "The apps of this group are selected";
            }
            ask::whole(&row, &format!("{says}: {}", apps.join(", ")));
        }
        let cross = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text("Delete this group. Its apps stay as they are")
            .valign(gtk::Align::Center)
            .css_classes(["flat", "sam-remove"])
            .build();
        ask::call(&cross, &format!("Delete the group {}", group.name));
        row.add_suffix(&cross);
        let (several, name) = (self.clone(), group.name.clone());
        cross.connect_clicked(move |_| {
            let says = format!("SAM deleted the group {name:?}. Its apps stay as they are");
            several.saves(&name, &[], says);
        });
        let several = self.clone();
        row.connect_activated(move |_| {
            several.card.last.replace(group.name.clone());
            several.chooses(|line| group.apps.contains(&line.app.app));
        });
        row.upcast()
    }

    // Has sam-jail save the apps `ids` as the group `name`, or delete it where there are
    // none, and `says` so. Of a double click only the first does it. Several::set() has no
    // such check, as its switch would then stand at what SAM never did.
    fn saves(&self, name: &str, ids: &[String], says: String) {
        if self.main.changes.get() > 0 {
            return;
        }
        self.card.last.replace(name.into());
        let words = [&[format!("group:{name}")], ids].concat();
        let title = format!("the group {name:?}");
        self.main.alters(None, words, title, None, Some(says));
    }
}
