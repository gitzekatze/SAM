// Builds the first program of a room (src/room.rs) as a static program, as
// the file sam-room in Cargo's OUT_DIR. Cargo itself cannot make one program
// of a workspace static, so this calls the compiler Cargo uses. Where it
// cannot be built, the build of SAM fails: there is no SAM without it.
//
// The flags and the linker of whoever builds SAM, a distribution most of
// all, hold for it too. SAM's own flags come after them, and the compiler
// takes the last of two that disagree. A flag handed on to the linker can
// still make the program dynamic, so this reads the finished file, and the
// build also fails where that names a loader.

use std::path::Path;
use std::process::{exit, Command};
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/room.rs");
    let var = |name| env::var(name).unwrap_or_default();
    let made = Path::new(&var("OUT_DIR")).join("sam-room");
    let mut rustc = Command::new(var("RUSTC"));
    let flags = var("CARGO_ENCODED_RUSTFLAGS");
    rustc.args(flags.split('\x1f').filter(|flag| !flag.is_empty()));
    if let Ok(linker) = env::var("RUSTC_LINKER") {
        rustc.arg(format!("-Clinker={linker}"));
    }
    rustc.args(["--edition=2021", "-O", "-Cpanic=abort", "-Cstrip=symbols"]);
    rustc.args(["-Ctarget-feature=+crt-static", "--target", &var("TARGET")]);
    // A number that does not fit ends the program (as in ../Cargo.toml).
    rustc.args(["-Coverflow-checks=on", "src/room.rs", "-o"]);
    rustc.arg(&made);
    if !rustc.status().is_ok_and(|status| status.success()) {
        eprintln!(
            "error: SAM's first program of a room, a static program, cannot be built. It needs the \
             C library's static part: the package glibc-static on Fedora, libc6-dev on Debian and \
             Ubuntu, glibc on Arch, glibc-devel-static on openSUSE"
        );
        exit(1);
    }
    // A program header of type 3 (PT_INTERP) names a loader. In ELF for 64
    // bits the headers start where the 8 bytes at 32 say, the 2 at 56 are
    // their number, and each has 56 bytes. A file cut short ends this too.
    let file = fs::read(&made).unwrap_or_default();
    let number = |bytes: &[u8]| bytes.iter().rfold(0, |n, b| n << 8 | usize::from(*b));
    let headers = file[number(&file[32..40])..].chunks(56);
    let mut headers = headers.take(number(&file[56..58]));
    if headers.any(|header| header.starts_with(&[3, 0, 0, 0])) {
        eprintln!("error: a linker flag makes SAM's first program of a room dynamic");
        exit(1);
    }
}
