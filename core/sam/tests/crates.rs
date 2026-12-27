// What SAM is built from, by the lock file, which names the crates that each
// one needs, also to build or to test it. The window has the toolkit and what
// reads JSON alone, so none of SAM's library; and sam-jail and the helper,
// which runs in every box, need neither GTK nor libadwaita.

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

// Also in a release, a number read from an AppImage that does not fit stops
// SAM and does not wrap round.
#[test]
fn a_release_checks_each_calculation() {
    let settings: toml::Table = toml::from_str(include_str!("../../Cargo.toml")).unwrap();
    assert_eq!(
        settings["profile"]["release"]["overflow-checks"],
        true.into()
    );
}
