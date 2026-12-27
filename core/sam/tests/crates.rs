#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// What SAM is built from, by the lock file, which names the crates that each
// one needs, also to build or to test it. The window has the toolkit and what
// reads JSON alone, so all it can do is start sam-jail; and sam-jail and the
// helper, which runs in every box, ask for nothing of the toolkit.

#[test]
fn the_window_has_the_toolkit_alone_and_the_core_has_none_of_it() {
    let lock: toml::Table = toml::from_str(include_str!("../../Cargo.lock")).unwrap();
    let needs = |name| {
        let mut crates = lock["package"].as_array().unwrap().iter();
        let one = crates.find(|one| one["name"].as_str() == Some(name));
        one.unwrap()["dependencies"].to_string()
    };
    let window = r#"["libadwaita", "serde", "serde_json"]"#;
    assert_eq!(needs("sam-window"), window);
    let core = needs("sam");
    assert!(!core.contains("gtk") && !core.contains("adwaita"), "{core}");
}
