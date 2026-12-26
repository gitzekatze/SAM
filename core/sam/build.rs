// Builds the first program of a room (src/room.rs) as a static program, as
// the file sam-room in Cargo's OUT_DIR. Cargo itself cannot make one program
// of a workspace static, so this calls the compiler Cargo uses. Where it
// cannot be built, the build of SAM fails: there is no SAM without it.
//
// The flags and the linker of whoever builds SAM, a distribution most of
// all, hold for it too. SAM's own flags come after them, and the compiler
// takes the last of two that disagree, so none of them makes it dynamic.

use std::env;
use std::path::Path;
use std::process::{exit, Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/room.rs");
    let var = |name| env::var(name).unwrap_or_default();
    let mut rustc = Command::new(var("RUSTC"));
    let flags = var("CARGO_ENCODED_RUSTFLAGS");
    rustc.args(flags.split('\x1f').filter(|flag| !flag.is_empty()));
    if let Ok(linker) = env::var("RUSTC_LINKER") {
        rustc.arg(format!("-Clinker={linker}"));
    }
    rustc.args(["--edition=2021", "-O", "-Cpanic=abort", "-Cstrip=symbols"]);
    rustc.args(["-Cprefer-dynamic=no", "-Ctarget-feature=+crt-static"]);
    rustc.args(["--target", &var("TARGET"), "src/room.rs", "-o"]);
    rustc.arg(Path::new(&var("OUT_DIR")).join("sam-room"));
    if !rustc.status().is_ok_and(|status| status.success()) {
        eprintln!(
            "error: SAM's first program of a room, a static program, cannot be built. It needs the \
             C library's static part: the package glibc-static on Fedora, libc6-dev on Debian and \
             Ubuntu, glibc on Arch, glibc-devel-static on openSUSE"
        );
        exit(1);
    }
}
