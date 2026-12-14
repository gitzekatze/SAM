//! Spec B1-1 refuses memory files in the unpack sandboxes (review 3 of #226,
//! nit 2). uruntime, a common AppImage runtime, runs its embedded
//! `unsquashfs` or `dwarfsextract` for `--appimage-extract` from a memory
//! file (the memfd-exec library); when `memfd_create` fails, it writes the
//! helper to `$TMPDIR/mfd<uid><pid>/` and runs it from there. In the
//! self-unpack sandbox `TMPDIR` is the work folder, so self-unpacking keeps
//! working only if that folder lets the helper be written and run.
//!
//! No uruntime AppImage is among the test files, and the test downloads
//! nothing, so a stand-in does what memfd-exec does: it asks for a memory
//! file through Perl's `syscall` and copies a real program (`/bin/sh`, an
//! ELF file) into it, or, when refused, into `$TMPDIR/mfd<uid><pid>/`; then
//! it runs that copy, which unpacks a minimal app and writes which way it
//! took. Under an app's filter it gets the memory file (and runs it where
//! the system allows that), so going straight to the copy in the unpack
//! sandbox is the filter's doing. The plan's real-app run
//! confirms it with real uruntime AppImages (SquashFS and DwarFS).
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

/// The stand-in runtime: memfd-exec's two ways, in Perl. The helper it
/// runs is a copy of `/bin/sh`, given a script that unpacks a minimal app
/// (`squashfs-root/AppRun`) and writes the way taken to `squashfs-root/how`.
/// It asks for an executable memory file (`MFD_EXEC`, 0x10; a kernel older
/// than the flag, Linux 6.3, answers EINVAL, and then it asks without it).
/// Some systems still refuse to run a memory file (CI's Ubuntu 26.04
/// runners answer "Permission denied", inside Bubblewrap); the stand-in
/// then notes "memfd-refused:<error number>," and goes on with the copy in
/// `TMPDIR`, so the way it took says whether it got a memory file at all.
const RUNTIME: &str = r##"[ "$1" = --appimage-extract ] || exit 2
exec /usr/bin/perl -e '
open(my $in, "<:raw", "/bin/sh") or die "reading /bin/sh: $!";
my $bin = do { local $/; <$in> };
my $name = "unsquashfs";
sub run {
    my ($path, $how) = @_;
    exec { $path } "sh", "-c", q{mkdir -p squashfs-root && printf "#!/bin/sh\n" > squashfs-root/AppRun && chmod 755 squashfs-root/AppRun && echo "$0" > squashfs-root/how}, $how;
}
my ($mem, $tried) = (undef, "");
my $fd = syscall(MEMFD_CREATE, $name, 0x10);
$fd = syscall(MEMFD_CREATE, $name, 0) if $fd < 0 && $!{EINVAL};
if ($fd >= 0) {
    open($mem, ">&=", $fd) or die "memory file: $!";
    binmode $mem;
    print $mem $bin or die "writing the memory file: $!";
    $mem->flush or die "writing the memory file: $!";
    run("/proc/self/fd/$fd", "memfd");
    $tried = "memfd-refused:" . ($! + 0) . ",";
}
my $dir = ($ENV{TMPDIR} // "/tmp") . "/mfd" . $< . $$;
mkdir $dir or die "making $dir: $!";
my $path = "$dir/$name";
open(my $out, ">:raw", $path) or die "writing $path: $!";
print $out $bin or die "writing $path: $!";
close $out or die "writing $path: $!";
chmod 0700, $path or die "chmod $path: $!";
run($path, $tried . "fallback");
die "running $path: $!";
'"##;

#[test]
fn a_runtime_that_runs_its_helper_from_a_memory_file_still_unpacks_itself() {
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
    // The tools fail, so the AppImage's own unpacker runs.
    let bin = d.join("bin");
    fs::create_dir(&bin).unwrap();
    script(&bin.join("unsquashfs"), "exit 1");
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    // The stand-in belongs to the user: SAM runs it only from this folder.
    std::env::set_var("SAM_TRUST_TOOLS_IN", &bin);
    let reader = bin.join("reader");
    script(&reader, "exit 1");

    let source = d.join("App.AppImage");
    script(
        &source,
        &RUNTIME.replace("MEMFD_CREATE", &libc::SYS_memfd_create.to_string()),
    );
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
    let unpacking = SeccompSpec {
        unpacking: true,
        ..Default::default()
    };
    for (n, (who, spec, refused)) in [
        ("under an app's filter", SeccompSpec::default(), false),
        ("in the unpack sandbox", unpacking, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut log = Vec::new();
        let out = extract(
            &ExtractRequest {
                source: &source,
                info: &info,
                root: &d.join("extracted").join(n.to_string()),
                limits: Limits::default(),
                allow_fallback: true,
                isolation: Some(Isolation {
                    bwrap: bwrap.clone(),
                    self_exe: reader.clone(),
                    system: sam_sandbox::helper_system_args(&host),
                    filter: Some(filter_bytes(&spec).unwrap()),
                }),
            },
            &mut log,
        );
        let log = String::from_utf8_lossy(&log);
        let out = out.unwrap_or_else(|e| panic!("{who}: the runtime did not unpack: {e:#}\n{log}"));
        assert!(
            log.contains("trying sandboxed --appimage-extract"),
            "{who}: the AppImage's own unpacker did not run\n{log}"
        );
        let got = fs::read_to_string(out.appdir.join("how")).unwrap();
        let got = got.trim();
        if refused {
            // The filter refused the memory file itself: straight to the
            // copy in the work folder.
            assert_eq!(got, "fallback", "{who}: the helper ran another way\n{log}");
        } else {
            // The memory file was made; where the system refuses to run
            // one, the stand-in went on to the copy, as noted.
            assert!(
                got == "memfd" || (got.starts_with("memfd-refused:") && got.ends_with(",fallback")),
                "{who}: the stand-in got no memory file ({got})\n{log}"
            );
        }
    }
}
