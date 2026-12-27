// Stops a program of tests before its first test where a person may be at
// work, or where it cannot look (desktop.sh). Rust's runner of tests has no
// place for what comes before all of them, so the C library calls this: it
// runs what this section of a program lists before the program's main.

use std::process::{exit, Command};

const LOOK: [&str; 2] = ["-c", include_str!("desktop.sh")];

#[used]
#[link_section = ".init_array"]
static FIRST: extern "C" fn() = first;

extern "C" fn first() {
    let look = Command::new("/bin/sh").args(LOOK).status();
    if !look.is_ok_and(|look| look.success()) {
        exit(3);
    }
}
