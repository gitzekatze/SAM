//! Mutation fuzzing of the parsers that read untrusted input: valid
//! desktop files, zsync files, update information and ELF programs are
//! changed at random (flipped bytes, overwritten blocks, truncation,
//! duplicated chunks) and fed to SAM's parsers. Every input must be handled
//! without a panic. Changed AppImages are an attack case that hands them to
//! `add` (core/tests/cases/unpacking-random-changes-are-refused-exactly-or-do-no-harm.toml).
//!
//! The mutations are deterministic (a fixed seed), so a failure can be
//! repeated. CI runs a few hundred rounds; `SAM_FUZZ_ITERS=100000` runs an
//! overnight session. An input that crashes a parser is saved to the
//! folder fuzz-crashes/ in Cargo's temporary folder for integration tests
//! (CARGO_TARGET_TMPDIR, normally target/tmp/), so it can be turned into a
//! regression test.
//! `SAM_FUZZ_SEED=N` mixes N into the seeds: the weekly fuzz run draws a
//! random one, so every week tries new inputs, and its log names the seed.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

/// xorshift64: small, fast and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// One random change to `data`, from byte `from` on (to keep headers that
/// the parser needs to get far, such as the ELF part of an AppImage).
fn mutate(rng: &mut Rng, data: &[u8], from: usize) -> Vec<u8> {
    let mut d = data.to_vec();
    let from = from.min(d.len().saturating_sub(1));
    let span = d.len() - from;
    match rng.below(5) {
        0 => {
            for _ in 0..1 + rng.below(8) {
                let i = from + rng.below(span);
                d[i] ^= 1 << rng.below(8);
            }
        }
        1 => {
            let i = from + rng.below(span);
            let n = 1 + rng.below(64.min(d.len() - i));
            let fill = [0x00, 0xff, 0x7f, 0x80][rng.below(4)];
            d[i..i + n].iter_mut().for_each(|b| *b = fill);
        }
        2 => {
            let cut = from + rng.below(span);
            d.truncate(cut.max(1));
        }
        3 => {
            let i = from + rng.below(span);
            let n = 1 + rng.below(256.min(d.len() - i));
            let chunk = d[i..i + n].to_vec();
            let at = from + rng.below(span);
            d.splice(at..at, chunk);
        }
        _ => {
            // A 32-bit field set to an extreme (sizes, offsets, counts).
            let i = from + rng.below(span.saturating_sub(4).max(1));
            let v: u32 = [0, 1, 0x7fff_ffff, 0xffff_ffff, 0x8000_0000][rng.below(5)];
            if i + 4 <= d.len() {
                d[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
    }
    d
}

fn iterations() -> usize {
    std::env::var("SAM_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150)
}

/// The built-in seed, changed by `SAM_FUZZ_SEED` (0, the default, keeps it).
fn with_seed(base: u64) -> u64 {
    let extra: u64 = std::env::var("SAM_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // xorshift never leaves 0, so that one seed is not allowed.
    match base ^ extra {
        0 => base,
        mixed => mixed,
    }
}

/// Runs `f` and saves `input` when it panics; returns whether it panicked.
fn guarded(what: &str, round: usize, input: &[u8], f: impl FnOnce()) -> Option<String> {
    let r = catch_unwind(AssertUnwindSafe(f));
    if r.is_err() {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fuzz-crashes");
        let _ = fs::create_dir_all(&dir);
        let file = dir.join(format!("{what}-{round}.bin"));
        let _ = fs::write(&file, input);
        return Some(format!(
            "{what} round {round} panicked; input saved to {}",
            file.display()
        ));
    }
    None
}

/// Changed desktop files, zsync files and update information are parsed or
/// refused without a panic.
#[test]
fn changed_text_inputs_never_crash_the_parsers() {
    let desktop = b"[Desktop Entry]\nType=Application\nName=Krita\nName[de]=Krita DE\nComment=Painting\nIcon=krita\nExec=krita %F\nCategories=Graphics;2DGraphics;\nMimeType=image/png;\nStartupWMClass=krita\nX-AppImage-Version=5.2\n[Desktop Action new]\nName=New\nExec=krita --new\n".to_vec();
    let zsync = b"zsync: 0.6.2\nFilename: App-2.0-x86_64.AppImage\nMTime: Tue, 10 Nov 2026 10:00:00 +0000\nBlocksize: 2048\nLength: 4096\nHash-Lengths: 2,2,5\nURL: App-2.0-x86_64.AppImage\nSHA-1: 0123456789abcdef0123456789abcdef01234567\n\n\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11".to_vec();
    let updates = [
        b"zsync|https://example.org/App.AppImage.zsync".to_vec(),
        b"gh-releases-zsync|owner|repo|latest|App-*x86_64.AppImage.zsync".to_vec(),
    ];
    let mut rng = Rng(0x5A11_F022_0000_0002);
    rng.0 = with_seed(rng.0);
    let mut problems = Vec::new();
    for round in 0..iterations() * 4 {
        let d = mutate(&mut rng, &desktop, 0);
        let text = String::from_utf8_lossy(&d).into_owned();
        problems.extend(guarded("desktop", round, &d, || {
            let _ = sam_intake::metadata::metadata_from_desktop(&text, "x.desktop");
        }));
        let z = mutate(&mut rng, &zsync, 0);
        problems.extend(guarded("zsync", round, &z, || {
            let _ = sam_runner::zsync::parse(&z);
        }));
        let u = mutate(&mut rng, &updates[round % 2], 0);
        let us = String::from_utf8_lossy(&u).into_owned();
        problems.extend(guarded("update-info", round, &u, || {
            let _ = sam_detect::update_info::parse(&us);
        }));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Changed ELF programs inside an unpacked app are analyzed or skipped
/// without a panic.
#[test]
fn changed_programs_never_crash_the_analysis() {
    let seed = fs::read("/bin/sh").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("AppDir");
    fs::create_dir_all(dir.join("usr/bin")).unwrap();
    fs::write(
        dir.join("AppRun"),
        "#!/bin/sh\nexec \"$APPDIR/usr/bin/app\" \"$@\"\n",
    )
    .unwrap();
    let mut rng = Rng(0x5A11_F022_0000_0003);
    rng.0 = with_seed(rng.0);
    let mut problems = Vec::new();
    for round in 0..iterations() {
        let d = mutate(&mut rng, &seed, if round % 2 == 0 { 0 } else { 64 });
        fs::write(dir.join("usr/bin/app"), &d).unwrap();
        problems.extend(guarded("elf", round, &d, || {
            let _ = sam_detect::analyze_appdir(&dir, &sam_detect::AnalyzeOptions::default());
        }));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
