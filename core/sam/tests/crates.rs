// What SAM is built from, the manual page that comes with it, and what its
// window says of the core by itself.

use sam::record::{APPS, STATE};
use std::fs;
use std::path::Path;

// By the lock file, which names the crates that each one needs, also to build
// or to test it. The window has the toolkit and what reads JSON alone, so none
// of SAM's library; and sam-jail and the helper, which runs in every box, need
// neither GTK nor libadwaita.
#[test]
fn the_window_has_the_toolkit_alone_and_the_core_has_none_of_it() {
    let mut crates = include_str!("../../Cargo.lock").split("\n\n");
    let mut needs = |name| crates.find(|one| one.contains(name)).unwrap_or("gtk");
    let core = needs("name = \"sam\"\n");
    assert!(!core.contains("gtk") && !core.contains("adwaita"), "{core}");
    let window = needs("name = \"sam-window\"\n");
    let toolkit = "[\n \"libadwaita\",\n \"serde\",\n \"serde_json\",\n]";
    assert!(window.ends_with(toolkit), "{window}");
}

// The code that ships names no variable of SAM's own ("SAM_…"), so none in the
// desktop's environment points SAM elsewhere. The same search finds those of
// the tests, in more files than this one.
#[test]
fn no_shipped_code_names_a_variable_of_sams_own() {
    let named = |folder: &str| {
        let mut left = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join(folder)];
        let (mut files, mut found) = (0, Vec::new());
        while let Some(at) = left.pop() {
            if at.is_dir() {
                left.extend(fs::read_dir(at).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            files += 1;
            if fs::read_to_string(&at).unwrap().contains("\"SAM_") {
                found.push(at);
            }
        }
        assert!(files > 0, "no file in {folder}");
        found
    };
    let shipped = [named("src"), named("../sam-window/src")].concat();
    assert!(shipped.is_empty(), "{shipped:?}");
    assert!(named("tests").len() > 1);
}

// The window names the folders where SAM always looks, and those are the ones
// that SAM searches.
#[test]
fn the_window_names_the_folders_where_sam_always_looks() {
    let code = include_str!("../src/apps.rs");
    let all = code.split_once("\nconst FOLDERS: [&str; 4] = [").unwrap().1;
    let quoted = all.split_once("];").unwrap().0.split('"');
    let all = quoted.skip(1).step_by(2);
    let all: Vec<_> = all.map(|folder| format!("~/{folder}")).collect();
    let (last, first) = all.split_last().unwrap();
    let first = first.join(", ");
    let says = format!("SAM always looks in your downloads folder, {first} and {last} too.");
    let window = include_str!("../../sam-window/src/left.rs");
    let words = window.split_whitespace().filter(|word| *word != "\\");
    let window = words.collect::<Vec<_>>().join(" ");
    assert!(window.contains(&says), "{says}");
}

// The window has a list of its own of the signs that look like a double quote: the
// core's, but for the straight one, which Rust escapes there.
#[test]
fn the_window_knows_the_quotes_that_sam_knows() {
    let mut core = include_str!("../src/lib.rs").lines();
    let list = core.find(|line| line.starts_with("const QUOTES: "));
    let list = list.unwrap().replace("\\\"", "");
    let window = include_str!("../../sam-window/src/ask.rs");
    assert!(window.contains(&list), "{list}");
}

// Also in a release, a number read from an AppImage that does not fit stops
// SAM, and the first program of a room, and does not wrap round.
#[test]
fn a_release_checks_each_calculation() {
    let on = "\n[profile.release]\noverflow-checks = true\n";
    assert!(include_str!("../../Cargo.toml").contains(on));
    assert!(include_str!("../build.rs").contains("-Coverflow-checks=on"));
}

// The manual page shows what `sam-jail help` does, word for word, and names
// the folders that SAM uses. Each "-" is "\-" there, or a reader would copy
// another sign than the one to type.
#[test]
fn the_manual_page_says_what_help_says() {
    let page = include_str!("../../packaging/sam-jail.1");
    let code = include_str!("../src/bin/sam-jail.rs");
    let help = code.split_once("const HELP: &str = r#\"").unwrap().1;
    let help = help.split_once("\"#;\n").unwrap().0;
    let (apps, logs) = (format!("/{APPS}/ID\n"), format!("/{STATE}/logs/ID\n"));
    for text in [format!("\n{help}\n.EE\n"), apps, logs] {
        assert!(page.contains(&text.replace('-', "\\-")), "{text}");
    }
}
