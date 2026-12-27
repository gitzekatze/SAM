// What SAM is built from, by the lock file, which names the crates that each
// one needs, also to build or to test it. The window has the toolkit and what
// reads JSON alone, so all it can do is start sam-jail; and sam-jail and the
// helper, which runs in every box, ask for nothing of the toolkit.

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
