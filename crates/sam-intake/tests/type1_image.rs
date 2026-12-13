//! Regression (SAM's KDE test VM, 2026-12-13): `bsdtar` of libarchive
//! 3.8.11 takes any file that starts with an ELF header for a
//! self-extracting 7-Zip archive and stops ("Couldn't find out 7-Zip
//! header"). A type 1 AppImage starts with one, its runtime, in the ISO 9660
//! image's system area, so SAM unpacked no type 1 AppImage there and asked
//! to let it unpack itself instead. Here a stand-in plays that `bsdtar`
//! inside the real unpack sandbox: SAM hands it the image with the system
//! area as zeros, and every later byte as it is.
//!
//! Needs a working Bubblewrap; with SAM_REQUIRE_SANDBOX=1 (CI) a missing one
//! fails the test instead of skipping it. One test in this file: it sets
//! `PATH` for the stand-in.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sam_core::AppImageType;
use sam_detect::appimage::{AppImageInfo, PayloadFormat};
use sam_intake::extract::{extract, ExtractRequest, Isolation};
use sam_intake::normalize::Limits;

/// The ISO 9660 system area: logical sectors 0 to 15 of 2048 bytes
/// (ECMA-119, section 6.2.1), where a type 1 AppImage keeps its runtime.
const SYSTEM_AREA: usize = 16 * 2048;

fn bwrap_works() -> Option<PathBuf> {
    let bwrap = sam_core::util::which("bwrap")?;
    Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "true"])
        .status()
        .ok()?
        .success()
        .then_some(bwrap)
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// `bsdtar` as libarchive 3.8.11 answers a type 1 AppImage: what it reads
/// (the file after `-f` or `-xf`, or its standard input for `-`) is kept
/// in the app as `read`; input that starts with an ELF header is refused
/// with libarchive's own words, anything else unpacks to a minimal app. A
/// call that names no archive or no folder fails.
const BSDTAR_3_8: &str = r#"in= dst=
while [ $# -gt 0 ]; do
  case "$1" in -f|-xf) in=$2; shift ;; -C) dst=$2; shift ;; esac
  shift
done
[ -n "$in" ] && [ -n "$dst" ] || { echo "bsdtar stand-in: no archive or folder named" >&2; exit 2; }
mkdir -p "$dst"
if [ "$in" = - ]; then cat > "$dst/read"; else cat "$in" > "$dst/read"; fi
if [ "$(head -c 4 "$dst/read" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; then
  echo "bsdtar: Error opening archive: Couldn't find out 7-Zip header" >&2
  exit 1
fi
printf '#!/bin/sh\n' > "$dst/AppRun" && chmod 755 "$dst/AppRun""#;

/// A type 1 AppImage reaches `bsdtar` without its ELF runtime: SAM hands it
/// the ISO 9660 image on its standard input with the system area (the
/// first 32 KiB) as zeros and every later byte unchanged, inside the unpack
/// sandbox, and the app unpacks with `bsdtar`. An image from which `bsdtar`
/// unpacks nothing is a failed way of unpacking, not an empty app; one whose
/// top folder ends up locked still unpacks.
#[test]
fn a_type_1_appimage_reaches_bsdtar_without_its_elf_runtime() {
    let Some(bwrap) = bwrap_works() else {
        assert!(
            std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "SAM_REQUIRE_SANDBOX=1, but Bubblewrap does not work here"
        );
        eprintln!("skipped: Bubblewrap does not work here");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let bin = d.join("bin");
    fs::create_dir(&bin).unwrap();
    // A file of the test's own folder, outside the unpack box: the sandbox
    // hides it from the tool.
    let outside = d.join("outside");
    fs::write(&outside, "").unwrap();
    script(
        &bin.join("bsdtar"),
        &format!(
            "{BSDTAR_3_8}\nif [ -e '{}' ]; then : > \"$dst/saw-outside\"; fi",
            outside.display()
        ),
    );
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-in belongs to the user: SAM runs it only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);

    // A type 1 AppImage: the runtime's ELF header with the type 1 mark
    // ("AI" and 1 at offset 8) in the system area, the ISO 9660 volume
    // descriptor right after it, then the image's other sectors.
    let edge = SYSTEM_AREA;
    let mut image: Vec<u8> = (0..edge + 8 * 2048).map(|i| (i % 251) as u8 | 1).collect();
    image[..4].copy_from_slice(b"\x7fELF");
    image[8..11].copy_from_slice(b"AI\x01");
    image[edge..edge + 6].copy_from_slice(b"\x01CD001");
    let source = d.join("Old-1.0-x86_64.AppImage");
    fs::write(&source, &image).unwrap();
    let info = AppImageInfo {
        path: source.clone(),
        size: image.len() as u64,
        is_elf: true,
        magic: true,
        kind: AppImageType::Type1,
        payload: PayloadFormat::Iso9660,
        payload_offset: Some(0),
        payload_size: None,
        compression: None,
        arch: Some("x86_64".into()),
        notes: vec![],
    };
    let reader = bin.join("reader");
    script(&reader, "exit 1");
    let iso = Isolation {
        bwrap,
        self_exe: reader,
        system: sam_sandbox::helper_system_args(&sam_core::HostInfo::probe()),
        filter: None,
    };
    let unpack = |root: &str| {
        let mut log = Vec::new();
        let out = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &d.join("extracted").join(root),
                limits: Limits {
                    max_files: 100,
                    max_bytes: 8 * 1024 * 1024,
                    max_seconds: 120,
                    max_memory: 3 * 1024 * 1024 * 1024,
                },
                allow_fallback: false,
                isolation: Some(iso.clone()),
            },
            &mut log,
        );
        (out, String::from_utf8_lossy(&log).into_owned())
    };
    let (out, log) = unpack("app");
    let out = out.unwrap_or_else(|e| panic!("{e:#}\n{log}"));
    assert_eq!(out.method, "bsdtar", "{log}");
    assert!(
        !out.appdir.join("saw-outside").exists(),
        "the tool ran outside the sandbox: it saw the test's own folder\n{log}"
    );
    let read = fs::read(out.appdir.join("read")).unwrap();
    assert_eq!(read.len(), image.len(), "bsdtar read the whole image");
    assert!(
        read[..edge].iter().all(|b| *b == 0),
        "the system area reached bsdtar as zeros"
    );
    assert!(
        read[edge..] == image[edge..],
        "every byte after the system area reached bsdtar unchanged"
    );

    // A damaged image: libarchive takes the zeroed system area for an empty
    // tar archive, unpacks nothing and ends with exit status 0. That is a
    // failed way of unpacking, as when `bsdtar` refused the image before,
    // not an empty app.
    script(&bin.join("bsdtar"), "cat > /dev/null");
    let (out, log) = unpack("damaged");
    match out {
        Ok(o) => panic!("an empty app was kept: {:?}\n{log}", o.appdir),
        Err(e) => {
            let e = format!("{e:#}");
            assert!(e.contains("bsdtar found nothing to unpack"), "{e}\n{log}");
        }
    }

    // An image whose top folder nobody may list once unpacked (its mode
    // comes from the image): the check for an empty result still sees the
    // app, and the app is kept, readable again.
    script(
        &bin.join("bsdtar"),
        &format!("{BSDTAR_3_8}\nchmod 000 \"$dst\""),
    );
    let (out, log) = unpack("locked");
    let out = out.unwrap_or_else(|e| panic!("{e:#}\n{log}"));
    assert_eq!(out.method, "bsdtar", "{log}");
    assert!(out.appdir.join("AppRun").is_file(), "{log}");
}
