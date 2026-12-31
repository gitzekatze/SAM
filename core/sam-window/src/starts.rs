// The start options of an app: the launch arguments, and the variables that it gets at each
// start. SAM has a setting for each. The window shows those of an app as one line of its list
// (panel.rs), with the fields that change them below its explanation.
//
// Their text may be a password. So it stands in the list of its own app and in SAM's question,
// and nowhere else: it goes to sam-jail as a line on its input, not as an argument, which
// other users of the computer could read (call::until()), no message repeats it, no step holds
// it (undo.rs), and the input method learns nothing from the fields.
//
// The window judges nothing that a person types there: SAM says what it takes.

use crate::app::{named, Set};
use crate::ask;
use crate::call::Row;
use crate::panel::on;
use crate::parts::{beside, column, text};
use crate::window::Main;
use adw::gtk;
use adw::prelude::*;
use serde::de::{Deserialize, Deserializer};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

// The key of the launch arguments, which the one line has, too; and what the key of a
// variable begins with, before its name.
pub const KEY: &str = "launch.arguments";
const VARIABLE: &str = "variable:";

// The key and the text of each, as SAM gives them: the launch arguments, also where there are
// none, then the variables, and last one that has neither a name nor a value yet.
pub type Texts = Vec<(String, String)>;

// The fields of a page, and what they were made for. As long as that holds, the page keeps
// them while it is built anew, with all that the person typed.
pub type Fields = RefCell<Option<(Texts, gtk::Box)>>;

// Whether `word` is the key of a start option, or a change of one.
pub fn is(word: &str) -> bool {
    word.starts_with(KEY) || word.starts_with(VARIABLE)
}

// What a message adds after the change that SAM's `words` tell of: the names of the start
// options that it took away.
pub fn gone(words: &[String]) -> String {
    let keys = words.iter().filter_map(|word| word.strip_suffix('='));
    let keys = keys.filter(|key| is(key) && !key.contains('='));
    let names = keys.map(|key| key.trim_start_matches(VARIABLE).replace('.', " "));
    match &names.collect::<Vec<_>>()[..] {
        [] => String::new(),
        names => format!(". Taken away: {}", names.join(", ")),
    }
}

// Reads SAM's rows, with the start options of each app as one, behind all others.
pub fn joined<'a, D: Deserializer<'a>>(from: D) -> Result<Vec<Row>, D::Error> {
    let all = Vec::<Row>::deserialize(from)?.into_iter();
    let (own, mut all): (Vec<_>, Vec<_>) = all.partition(|row| is(&row.key));
    let mut each = BTreeMap::<&[String], Vec<&Row>>::new();
    for row in &own {
        // The page of one app does not name it.
        let alone = row.apps.is_empty().then_some(&[][..]);
        for app in row.apps.chunks(1).chain(alone) {
            each.entry(app).or_default().push(row);
        }
    }
    for (app, rows) in each {
        let set = rows.iter().filter(|row| on(row));
        let words: Vec<_> = set.map(|row| &row.words[..]).collect();
        let texts = rows.iter().map(|row| (row.key.clone(), row.value.clone()));
        // One that is set has the rating of all.
        let one = rows.iter().max_by_key(|row| on(row));
        all.extend(one.map(|one| {
            Row {
                key: KEY.into(),
                title: "Start options".into(),
                line:
                    "Options and variables that the app gets at each start, such as --disable-gpu \
                   or QT_SCALE_FACTOR=1.5."
                        .into(),
                short: "Options and variables for each start".into(),
                value: match words.len() {
                    0 => String::new(),
                    many => format!("{many} set"),
                },
                words: words.join("; "),
                apps: app.into(),
                starts: texts.collect(),
                ..Row::clone(one)
            }
        }));
    }
    Ok(all)
}

// The fields for the start options of `one`, with the button that has them stored: `set` gets
// the changes as the line that sam-jail reads. `each` gets what changes something.
pub fn fields(
    kept: &Fields,
    one: &Row,
    main: &Rc<Main>,
    set: &Set,
    each: &dyn Fn(&gtk::Widget),
) -> gtk::Box {
    let now = one.starts.clone();
    if let Some((_, all)) = kept.borrow().as_ref().filter(|kept| kept.0 == now) {
        all.unparent();
        return all.clone();
    }
    let field = |sign: &str, says: &str| {
        let field = gtk::Entry::builder()
            .text(says)
            .placeholder_text(sign)
            .input_hints(gtk::InputHints::PRIVATE)
            .width_chars(6)
            .hexpand(true)
            .build();
        ask::call(&field, sign);
        each(field.upcast_ref());
        field
    };
    let all = column(6, &[&text("Launch arguments", &[])]);
    let mut fields = vec![];
    for (key, says) in &now {
        if let Some(name) = key.strip_prefix(VARIABLE) {
            let (name, value) = (field("Name", name), field("Value", says));
            all.append(&beside(6, &[&name, &value]));
            fields.push((Some(name), value));
        } else {
            let arguments = field("Launch arguments", says);
            all.append(&arguments);
            let says = "Environment variables. An empty value takes one away.";
            all.append(&text(says, &[]));
            fields.push((None, arguments));
        }
    }
    let says = "No password here: others on this computer can read launch arguments.";
    all.append(&text(says, &["sam-dim"]));
    let store = ask::button("_Store…", "");
    store.set_widget_name(&named("store", KEY));
    store.set_halign(gtk::Align::Start);
    each(store.upcast_ref());
    all.append(&store);
    // A click between the fields is none on the line, which would fold it. The box takes it
    // only as the mouse button comes up, as the toolkit's buttons do: at the press, it would
    // take each click from the button here.
    let click = gtk::GestureClick::new();
    click.connect_released(|click, _, _, _| {
        click.set_state(gtk::EventSequenceState::Claimed);
    });
    all.add_controller(click);
    kept.replace(Some((now.clone(), all.clone())));

    let (main, set) = (main.clone(), set.clone());
    store.connect_clicked(move |_| {
        // Each key once, by what stands there at the end: SAM takes one change after the
        // other, so of two variables that swap their names it would lose one.
        let gone = now.iter().map(|(key, _)| (key.clone(), String::new()));
        let (mut to, mut twice) = (gone.collect::<BTreeMap<_, _>>(), false);
        for (name, value) in &fields {
            let key = name.as_ref().map(|name| VARIABLE.to_owned() + &name.text());
            let had = to.insert(key.unwrap_or(KEY.into()), value.text().into());
            twice |= had.is_some_and(|had| !had.is_empty());
        }
        let new = to.into_iter().filter(|one| !now.contains(one));
        let new: Vec<String> = new.flat_map(<[_; 2]>::from).collect();
        match new.is_empty() {
            _ if twice => main.toast("Two variables have the same name"),
            true => main.toast("Nothing to store"),
            false => set("store", KEY, &[], &serde_json::json!(new).to_string()),
        }
    });
    all
}
