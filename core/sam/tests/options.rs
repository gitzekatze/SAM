// What SAM makes of a request for a room (sam::options): each row of
// options.toml, whose whole answer must be the one the row gives. No box is
// built, so what Bubblewrap makes of the options is not judged here.

#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

use sam::options::{asked, Asked};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

// Each letter of the table stands for one byte, so that it can hold what is
// no UTF-8.
fn word(text: &Value) -> OsString {
    let bytes = text.as_str().unwrap().chars();
    OsString::from_vec(bytes.map(|c| u8::try_from(c).unwrap()).collect())
}

fn words<'a>(all: impl IntoIterator<Item = &'a OsString>) -> Value {
    let text = |w: &OsString| w.as_bytes().iter().map(|b| char::from(*b)).collect();
    all.into_iter().map(text).collect::<Vec<String>>().into()
}

fn answer(request: &[OsString]) -> Value {
    // Every field by its name: a new one has to stand in the table too.
    let Asked {
        args,
        network,
        with_parent,
        folder,
        filters,
        variables,
        program,
    } = match asked(request) {
        Ok(a) => a,
        Err(why) => return json!({ "refused": why }),
    };
    let variables: Vec<Value> = variables.into_iter().map(words).collect();
    let mut gives = json!({
        "args": words(&args), "network": network, "folder": words(folder), "filters": filters,
        "variables": variables, "program": words(program),
    });
    // In the table only where it is so.
    if with_parent {
        gives["with_parent"] = true.into();
    }
    gives
}

#[test]
fn a_request_gets_only_what_a_room_may_have_and_each_other_one_is_refused() {
    let table = include_str!("options.toml").replace("{run}", &sam::boxes::runtime_folder());
    let table: Value = toml::from_str(&table).unwrap();
    for row in table["rows"].as_array().unwrap() {
        let asks: Vec<OsString> = row["asks"].as_array().unwrap().iter().map(word).collect();
        let times = row["times"].as_u64().unwrap_or(1) as usize;
        assert_eq!(answer(&vec![asks; times].concat()), row["gives"], "{row}");
    }
}
