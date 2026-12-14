//! Spec B1-1 (review S1 of #226, and S-1 of its third round): where no
//! memory cgroup can be made, the unpacking's memory limit is the
//! address-space limit, which does not count memory a program keeps in a
//! memory file (`memfd_create`, then `write`; or `memfd_secret`, whose pages
//! stay in the file after `munmap`) or in System V shared memory (`shmget`).
//! So the unpack sandboxes' syscall filter refuses these calls with "not
//! implemented" (ENOSYS), in the tools' sandbox (also GnuPG's and the
//! preview's) and in the AppImage's own unpacker's. Apps keep them.
//!
//! A stand-in program asks for each call through Perl's `syscall` (Perl is
//! an essential package of Debian and Ubuntu, so CI and the test container
//! have it) and says on its error output what each answered. It runs as an
//! unpacking tool and as the AppImage's own unpacker under the unpack
//! sandboxes' filter, and as a tool under an app's filter, where
//! `memfd_create` and `shmget` must work, so it is the filter that refuses
//! them; so must `memfd_secret`, which some kernels have off (they answer
//! ENOSYS themselves): there the test records a skip for it, which fails
//! where the run must prove everything, and the recorded filter decisions
//! (`the_filter_decides_every_call_as_recorded`) still show the refusal.
//!
//! Needs a working Bubblewrap; with SAM_REQUIRE_SANDBOX=1 (CI) a missing one
//! fails the test instead of skipping it. One test in this file: it sets
//! `PATH` for the stand-ins.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sam_core::{AppImageType, HostInfo};
use sam_detect::appimage::{AppImageInfo, PayloadFormat};
use sam_intake::extract::{extract, ExtractRequest, Isolation};
use sam_intake::normalize::Limits;
use sam_runner::kernel::{filter_bytes, SeccompSpec};

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The stand-in: asks for a memory file, for a secret memory file and for
/// System V shared memory (`IPC_PRIVATE`, 4 KiB, mode 0600 with
/// `IPC_CREAT`), removes a segment it got, says what each call answered
/// ("ok", or the error's number) and fails, so the unpacking goes on to the
/// next way.
fn probe() -> String {
    format!(
        "exec /usr/bin/perl -e '\
         my $name = \"sam-probe\";\
         my $m = syscall({memfd}, $name, 0);\
         print STDERR \"probe memfd_create: \", ($m < 0 ? $!+0 : \"ok\"), \"\\n\";\
         my $x = syscall({secret}, 0);\
         print STDERR \"probe memfd_secret: \", ($x < 0 ? $!+0 : \"ok\"), \"\\n\";\
         my $s = syscall({shmget}, 0, 4096, 01600);\
         print STDERR \"probe shmget: \", ($s < 0 ? $!+0 : \"ok\"), \"\\n\";\
         shmctl($s, 0, 0) if $s >= 0;\
         exit 1;'",
        memfd = libc::SYS_memfd_create,
        secret = libc::SYS_memfd_secret,
        shmget = libc::SYS_shmget,
    )
}

/// The calls the unpack sandboxes refuse.
const CALLS: [&str; 3] = ["memfd_create", "memfd_secret", "shmget"];

/// What the stand-in said for `call`, from the unpacking's log.
fn answer<'a>(log: &'a str, call: &str) -> Option<&'a str> {
    let tag = format!("probe {call}: ");
    log.lines()
        .find_map(|l| l.strip_prefix(&tag))
        .map(str::trim)
}

#[test]
fn an_unpack_sandbox_refuses_memfd_and_sysv_shared_memory() {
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
    assert!(
        Path::new("/usr/bin/perl").is_file(),
        "Perl (an essential package of Debian and Ubuntu) is missing at /usr/bin/perl"
    );
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let bin = d.join("bin");
    fs::create_dir(&bin).unwrap();
    let tool = bin.join("unsquashfs");
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-ins belong to the user: SAM runs them only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);

    // The AppImage is the stand-in for its own unpacker.
    let source = d.join("App.AppImage");
    script(&source, &probe());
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
    let reader = bin.join("reader");
    script(&reader, "exit 1");
    let iso = |spec: &SeccompSpec| Isolation {
        bwrap: bwrap.clone(),
        self_exe: reader.clone(),
        system: sam_sandbox::helper_system_args(&host),
        filter: Some(filter_bytes(spec).unwrap()),
    };
    let unpacking = SeccompSpec {
        unpacking: true,
        ..Default::default()
    };
    let app = SeccompSpec::default();
    let enosys = libc::ENOSYS.to_string();
    // An app's filter first: what the kernel itself answers.
    for (n, (who, spec, tool_body, allow_fallback, refused)) in [
        ("a tool under an app's filter", &app, probe(), false, false),
        ("an unpacking tool", &unpacking, probe(), false, true),
        (
            "the AppImage's own unpacker",
            &unpacking,
            "exit 1".to_string(),
            true,
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        script(&tool, &tool_body);
        let mut log = Vec::new();
        let r = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &d.join("extracted").join(n.to_string()),
                limits: Limits::default(),
                allow_fallback,
                isolation: Some(iso(spec)),
            },
            &mut log,
        );
        let log = String::from_utf8_lossy(&log);
        assert!(r.is_err(), "{who}: the stand-ins unpack nothing\n{log}");
        for call in CALLS {
            let got = answer(&log, call)
                .unwrap_or_else(|| panic!("{who}: the stand-in did not run\n{log}"));
            if refused {
                assert_eq!(
                    got, enosys,
                    "{who}: {call} was not refused with ENOSYS\n{log}"
                );
            } else if call == "memfd_secret" && got == enosys {
                // Some kernels have the call off and answer ENOSYS
                // themselves; the unpack rounds then cannot tell the
                // filter's refusal from the kernel's. Where the run must
                // prove everything (CI), that fails instead.
                sam_runner::contracts::skip(
                    "this kernel has memfd_secret off, so only the recorded filter decisions \
                     show its refusal",
                )
                .unwrap_or_else(|e| panic!("{e}"));
            } else {
                assert_eq!(got, "ok", "{who}: {call} must work for an app\n{log}");
            }
        }
    }
}
