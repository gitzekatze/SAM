//! Decision 20 and review S5-1: an unpacking's memory limit is a memory
//! cgroup where the system offers one. Each unpacking program starts in a
//! temporary scope of the user's service manager (`systemd-run --user
//! --scope`), whose cgroup counts all its processes and the files they
//! keep in memory, after a probe confirmed that such a scope gets the
//! limit; elsewhere the address-space limit alone holds.
//!
//! These tests reach the user's service manager to make and end scopes.
//! Tests run only on CI and in the test VM (never on a desktop); in the test
//! container there is no manager, so the probe finds no cgroup. A test that
//! fills memory runs only where the probe confirmed the cgroup and says
//! "not here" elsewhere; `SAM_REQUIRE_CGROUP=1` (CI where its own check of
//! the cgroup passed, the test VM) makes a missing cgroup, or missing
//! DwarFS programs, a failure instead.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use sam_core::{AppImageType, CheckStatus, HostInfo, Paths};
use sam_detect::appimage::{AppImageInfo, PayloadFormat};
use sam_intake::extract::{extract, ExtractRequest, Isolation, NeedsFallbackConsent};
use sam_intake::memory_limit;
use sam_intake::normalize::Limits;
use sam_runner::ops::Sam;

fn cgroup_required() -> bool {
    std::env::var("SAM_REQUIRE_CGROUP").as_deref() == Ok("1")
}

const MIB: u64 = 1024 * 1024;

/// The probe reads the limit from its own cgroup's files in the kernel,
/// not from what the manager says about the unit. Where it confirmed a
/// cgroup, a program started in such a scope finds there the limit, no
/// swap and the process limit, and `doctor` names the cgroup. Elsewhere
/// the address-space limit holds (8 GiB, above a smaller setting), and
/// `doctor` names that one alone.
#[test]
fn the_unpacking_memory_limit_is_a_cgroup_where_systemd_answers() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sam = Sam::with_paths(Paths::rooted(&tmp.path().join("sam"))).unwrap();
    sam.config.extraction.max_memory_mb = 128;
    let limits = Limits {
        max_memory: 128 * MIB,
        ..Limits::default()
    };
    let line = sam_runner::doctor::system_report(&sam, &HostInfo::probe())
        .checks
        .into_iter()
        .find(|c| c.id == "unpack-memory")
        .expect("doctor names the unpacking's memory limit");
    match memory_limit::scope(&limits) {
        Some(scope) => {
            let out = scope
                .around(Path::new("/bin/sh"))
                .args([
                    "-c",
                    r#"d="/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)"; cat "$d/memory.max" "$d/memory.swap.max" "$d/pids.max""#,
                ])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                format!("{}\n0\n{}\n", 128 * MIB, memory_limit::tasks_max()),
                "the scope's own cgroup"
            );
            assert_eq!(line.status, CheckStatus::Ok, "{line:?}");
            assert!(
                line.detail.contains("128.0 MiB") && line.detail.contains("8.0 GiB"),
                "{line:?}"
            );
        }
        None => {
            assert!(
                !cgroup_required(),
                "SAM_REQUIRE_CGROUP=1, but systemd-run gave no scope a memory limit here"
            );
            assert_eq!(memory_limit::address_space(&limits), 8 * 1024 * MIB);
            assert_eq!(line.status, CheckStatus::Info, "{line:?}");
            assert!(
                line.detail.contains("8.0 GiB") && !line.detail.contains("128.0 MiB"),
                "{line:?}"
            );
        }
    }
}

/// Decision 20's test: a DwarFS image made here, of one file whose 32 MiB
/// blocks `dwarfsextract` keeps in memory as it unpacks them, 256 MiB in
/// all, against a limit of 64 MiB. Under the cgroup the kernel ends it, and
/// the unpacking stops like a limit: no other way of unpacking is tried,
/// and no self-unpack question follows. The address-space limit (8 GiB)
/// would not have stopped it, and without the sandbox's seccomp filter
/// reaching it through `systemd-run` it would not have started.
#[test]
fn a_dwarfs_image_built_to_fill_memory_stops_at_the_limit() {
    let required = cgroup_required();
    let limits = Limits {
        max_files: 1000,
        max_bytes: 1024 * MIB,
        max_seconds: 300,
        max_memory: 64 * MIB,
    };
    if memory_limit::scope(&limits).is_none() {
        assert!(
            !required,
            "SAM_REQUIRE_CGROUP=1, but systemd-run gave no scope a memory limit here"
        );
        sam_runner::contracts::not_here(
            "no memory cgroup for unpacking here (systemd-run gave no scope a memory limit)",
        );
        return;
    }
    let (Some(mkdwarfs), Some(_)) = (
        sam_core::util::which("mkdwarfs"),
        sam_core::util::which("dwarfsextract"),
    ) else {
        assert!(
            !required,
            "SAM_REQUIRE_CGROUP=1, but the DwarFS programs (mkdwarfs, dwarfsextract) are not installed"
        );
        sam_runner::contracts::not_here(
            "the DwarFS programs (mkdwarfs, dwarfsextract) are not installed",
        );
        return;
    };
    let host = HostInfo::probe();
    let bwrap = match (
        sam_runner::doctor::bwrap_functional(&host),
        sam_core::util::which("bwrap"),
    ) {
        (Ok(()), Some(b)) => b,
        _ => {
            sam_runner::contracts::skip("bubblewrap is not functional here")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    // One file of letters that repeat nowhere, so DwarFS can store no
    // part of it only once.
    let content = d.join("content");
    fs::create_dir(&content).unwrap();
    {
        let mut f = std::io::BufWriter::new(fs::File::create(content.join("big")).unwrap());
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut buf = vec![0u8; MIB as usize];
        for _ in 0..256 {
            for b in buf.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = b'a' + (x & 15) as u8;
            }
            f.write_all(&buf).unwrap();
        }
        f.flush().unwrap();
    }
    let image = d.join("App.AppImage");
    let made = Command::new(&mkdwarfs)
        .arg("-i")
        .arg(&content)
        .arg("-o")
        .arg(&image)
        .args(["-l", "1", "-S", "25"])
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "mkdwarfs: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    fs::remove_dir_all(&content).unwrap();
    let info = AppImageInfo {
        path: image.clone(),
        size: fs::metadata(&image).unwrap().len(),
        is_elf: true,
        magic: true,
        kind: AppImageType::Type2,
        payload: PayloadFormat::Dwarfs,
        payload_offset: Some(0),
        payload_size: None,
        compression: None,
        arch: Some(std::env::consts::ARCH.into()),
        notes: vec![],
    };
    // The sandbox as SAM builds it, with its seccomp filter.
    let filter = sam_runner::kernel::filter_bytes(&sam_runner::kernel::SeccompSpec {
        strict: false,
        allow_userns: false,
        bluetooth: false,
        i386: false,
    })
    .unwrap();
    let iso = Isolation {
        bwrap,
        self_exe: std::env::current_exe().unwrap(),
        system: sam_sandbox::helper_system_args(&host),
        filter: Some(filter),
    };
    let mut log = Vec::new();
    let r = extract(
        &ExtractRequest {
            source: &image,
            info: &info,
            root: &d.join("extracted"),
            limits,
            allow_fallback: false,
            isolation: Some(iso),
        },
        &mut log,
    );
    let log = String::from_utf8_lossy(&log);
    assert!(
        log.contains(&format!("a cgroup of {} bytes", 64 * MIB)),
        "{log}"
    );
    let e = r.expect_err("the unpacking used more memory than its limit and went on");
    assert!(
        e.downcast_ref::<NeedsFallbackConsent>().is_none(),
        "the self-unpack question came after the memory limit: {e:#}\n{log}"
    );
    let text = format!("{e:#}");
    assert!(
        text.contains("SAM stopped unpacking this AppImage") && text.contains("signal 9"),
        "{text}\n{log}"
    );
}
