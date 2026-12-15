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
use std::os::unix::fs::PermissionsExt;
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

/// The unpacking's limits for a memory limit of `memory` bytes.
fn limits_of(memory: u64) -> Limits {
    Limits {
        max_files: 1000,
        max_bytes: 1024 * MIB,
        max_seconds: 300,
        max_memory: memory,
    }
}

/// Whether the probe confirmed a memory cgroup for `limits`; where it did
/// not, the test says "not here", or fails under `SAM_REQUIRE_CGROUP=1`.
fn cgroup_here(limits: &Limits) -> bool {
    match memory_limit::verdict(limits) {
        Ok(_) => true,
        Err(why) => {
            assert!(
                !cgroup_required(),
                "SAM_REQUIRE_CGROUP=1, but there is no memory cgroup for unpacking here: {why}"
            );
            sam_runner::contracts::not_here(
                "no memory cgroup for unpacking here (systemd-run gave no scope a memory limit)",
            );
            false
        }
    }
}

/// Bubblewrap where it works; `None` after the skip note (or the failure
/// under `SAM_REQUIRE_SANDBOX=1`).
fn bwrap_here(host: &HostInfo) -> Option<std::path::PathBuf> {
    match (
        sam_runner::doctor::bwrap_functional(host),
        sam_core::util::which("bwrap"),
    ) {
        (Ok(()), Some(b)) => Some(b),
        _ => {
            sam_runner::contracts::skip("bubblewrap is not functional here")
                .unwrap_or_else(|e| panic!("{e}"));
            None
        }
    }
}

/// The unpack sandbox as SAM builds it, with its seccomp filter, which
/// Bubblewrap reads from a descriptor `systemd-run` must pass on.
fn sandbox(host: &HostInfo, bwrap: std::path::PathBuf, self_exe: std::path::PathBuf) -> Isolation {
    let filter = sam_runner::kernel::filter_bytes(&sam_runner::kernel::SeccompSpec {
        strict: false,
        allow_userns: false,
        bluetooth: false,
        i386: false,
        unpacking: true,
    })
    .unwrap();
    Isolation {
        bwrap,
        self_exe,
        system: sam_sandbox::helper_system_args(host),
        filter: Some(filter),
    }
}

/// The end SAM gives an unpacking program that the memory cgroup ended:
/// the unpacking stops, without another way of unpacking and without the
/// self-unpack question. The kernel's out-of-memory kill ends the program
/// with SIGKILL, and systemd may then stop the scope with SIGTERM before
/// Bubblewrap reports it, so any signal counts.
fn assert_stopped_by_a_signal(
    who: &str,
    r: anyhow::Result<sam_intake::extract::ExtractOutcome>,
    log: &str,
) {
    let e = r.expect_err(&format!(
        "{who}: the unpacking used more memory than its limit and went on\n{log}"
    ));
    assert!(
        e.downcast_ref::<NeedsFallbackConsent>().is_none(),
        "{who}: the self-unpack question came after the memory limit: {e:#}\n{log}"
    );
    let text = format!("{e:#}");
    assert!(
        text.contains("SAM stopped unpacking this AppImage")
            && text.contains("ended through signal"),
        "{who}: {text}\n{log}"
    );
}

/// SAM reads the version of the real `dwarfsextract` where one is
/// installed, as `doctor --contracts` and CI's record of the outside world
/// report it: a version starting with a digit, not "unknown". The way SAM
/// reads it (`contracts.rs`, from the first lines of its help) is tested
/// with a sample of that help; this test ties the sample to the real
/// program (review of #229, S2). Where the DwarFS programs must be here
/// (`SAM_REQUIRE_CGROUP=1`, as for the next test), a missing
/// `dwarfsextract` is a failure; elsewhere the test says "not here".
#[test]
fn the_real_dwarfsextract_names_its_version() {
    if sam_core::util::which("dwarfsextract").is_none() {
        assert!(
            !cgroup_required(),
            "SAM_REQUIRE_CGROUP=1, but dwarfsextract is not installed"
        );
        sam_runner::contracts::not_here("dwarfsextract is not installed");
        return;
    }
    let report = sam_runner::contracts::check_all(&HostInfo::probe());
    let dwarfs = report
        .components
        .iter()
        .find(|c| c.id == "dwarfs")
        .expect("docs/contracts.toml names the DwarFS component");
    let version = dwarfs.version.as_deref().unwrap_or("");
    assert!(
        version.starts_with(|c: char| c.is_ascii_digit())
            && version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c)),
        "SAM read no version from this dwarfsextract: {:?}",
        dwarfs.version
    );
}

/// Decision 20's test: a DwarFS image made here, of one file of 256 MiB in
/// zstd-compressed blocks of 64 MiB, against a limit of 64 MiB.
/// `dwarfsextract` decompresses a whole block into its own memory to
/// unpack it, so a single block, with the program itself, already passes
/// the limit. The blocks must be compressed: a block DwarFS stores as it is
/// (as `-l 1` did with this data, "256 MiB to 256 MiB") is read from the
/// mapped image, memory the kernel can reclaim, and whether the cgroup
/// ended `dwarfsextract` then varied from run to run. Under the cgroup the
/// kernel ends it, and
/// the unpacking stops: no other way of unpacking is tried, and no
/// self-unpack question follows. That holds in the unpack sandbox and
/// where SAM can build none and runs `dwarfsextract` directly in the scope.
/// The address-space limit (8 GiB) would not have stopped it, and without
/// the sandbox's seccomp filter reaching Bubblewrap through `systemd-run`
/// it would not have started. Under a limit of 1 GiB the same image
/// unpacks whole, so it is the limit that ends it, not the image.
#[test]
fn a_dwarfs_image_built_to_fill_memory_stops_at_the_limit() {
    let required = cgroup_required();
    let limits = limits_of(64 * MIB);
    if !cgroup_here(&limits) {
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
    let Some(bwrap) = bwrap_here(&host) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    // One file of letters that repeat nowhere, so DwarFS can store no
    // part of it only once; with 16 letters, zstd halves each block.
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
        .args(["-C", "zstd:level=1", "-S", "26"])
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "mkdwarfs: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    fs::remove_dir_all(&content).unwrap();
    // The blocks are stored compressed (about 128 MiB), so dwarfsextract
    // must decompress them into its own memory.
    let size = fs::metadata(&image).unwrap().len();
    assert!(
        size < 192 * MIB,
        "mkdwarfs stored the blocks uncompressed ({size} bytes), so the test would not fill memory"
    );
    let info = AppImageInfo {
        path: image.clone(),
        size,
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
    let iso = sandbox(&host, bwrap, std::env::current_exe().unwrap());
    let unpack = |name: &str, limits: Limits, isolation: Option<Isolation>| {
        let mut log = Vec::new();
        let r = extract(
            &ExtractRequest {
                source: &image,
                info: &info,
                root: &d.join("extracted").join(name),
                limits,
                allow_fallback: false,
                isolation,
            },
            &mut log,
        );
        let log = String::from_utf8_lossy(&log).into_owned();
        assert!(
            log.contains(&format!("a cgroup of {} bytes", limits.max_memory)),
            "{name}: {log}"
        );
        (r, log)
    };

    // 1. In the unpack sandbox, at 64 MiB.
    let (r, log) = unpack("sandboxed", limits, Some(iso.clone()));
    assert_stopped_by_a_signal("in the unpack sandbox", r, &log);

    // 2. Where SAM can build no sandbox, `dwarfsextract` runs directly, in
    //    the scope.
    let (r, log) = unpack("direct", limits, None);
    assert_stopped_by_a_signal("without a sandbox", r, &log);

    // 3. The same image under a limit of 1 GiB unpacks whole.
    let larger = limits_of(1024 * MIB);
    if !cgroup_here(&larger) {
        return;
    }
    let (r, log) = unpack("larger", larger, Some(iso));
    let out = r.unwrap_or_else(|e| panic!("under 1 GiB: {e:#}\n{log}"));
    assert_eq!(out.method, "dwarfsextract", "{log}");
    assert_eq!(
        fs::metadata(out.appdir.join("big")).unwrap().len(),
        256 * MIB,
        "{log}"
    );
}

/// Review of #226, S4: the AppImage's own unpacker, the program most likely
/// to attack the limit, starts in the memory cgroup too. A stand-in
/// AppImage, asked to unpack itself, takes 128 MiB against a limit of
/// 64 MiB: the kernel ends it, and the unpacking stops. Outside the scope
/// the address-space limit (8 GiB) lets it through, it unpacks nothing,
/// and the unpacking ends as "all ways of unpacking failed".
#[test]
fn the_appimages_own_unpacker_runs_in_the_memory_cgroup() {
    let limits = limits_of(64 * MIB);
    if !cgroup_here(&limits) {
        return;
    }
    let host = HostInfo::probe();
    let Some(bwrap) = bwrap_here(&host) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    // SAM's own reader and the tools fail on this file; the stand-in for
    // the AppImage's own unpacker is the file itself.
    let reader = d.join("reader");
    fs::write(&reader, "#!/bin/sh\nexit 1\n").unwrap();
    let source = d.join("App.AppImage");
    fs::write(
        &source,
        "#!/bin/sh\nexec dd if=/dev/zero of=/dev/null bs=128M count=1 iflag=fullblock\n",
    )
    .unwrap();
    for f in [&reader, &source] {
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let info = AppImageInfo {
        path: source.clone(),
        size: fs::metadata(&source).unwrap().len(),
        is_elf: true,
        magic: true,
        kind: AppImageType::Type2,
        payload: PayloadFormat::Squashfs,
        payload_offset: Some(0),
        payload_size: None,
        compression: None,
        arch: Some(std::env::consts::ARCH.into()),
        notes: vec![],
    };
    let mut log = Vec::new();
    let r = extract(
        &ExtractRequest {
            source: &source,
            info: &info,
            root: &d.join("extracted"),
            limits,
            allow_fallback: true,
            isolation: Some(sandbox(&host, bwrap, reader)),
        },
        &mut log,
    );
    let log = String::from_utf8_lossy(&log).into_owned();
    assert!(
        log.contains("trying sandboxed --appimage-extract"),
        "the AppImage's own unpacker did not run: {log}"
    );
    assert_stopped_by_a_signal("the AppImage's own unpacker", r, &log);
}
