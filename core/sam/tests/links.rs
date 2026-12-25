#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// SAM's helper runs in every box, as the box's first process and as the
// stand-in for xdg-open, where an AppImage may name libraries of its own for
// it. So it needs few: never GLib, which only sam-jail loads, outside the
// box. libseccomp makes no filter there, but some linkers name it all the
// same, as they look before they leave out what the helper does not use.

use goblin::elf::Elf;
use std::fs;

#[test]
fn the_helper_in_the_box_needs_the_c_library_and_never_glib() {
    let known = ["libc.so.6", "libgcc_s.so.1", "libseccomp.so.2"];
    let helper = fs::read(env!("CARGO_BIN_EXE_sam-jail-inside")).unwrap();
    let mut needed = Elf::parse(&helper).unwrap().libraries;
    assert!(needed.contains(&known[0]), "{needed:?}");
    needed.retain(|name| !known.contains(name) && !name.starts_with("ld-linux-"));
    assert!(needed.is_empty(), "the helper needs {needed:?}");
}
