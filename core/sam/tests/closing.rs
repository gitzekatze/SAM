#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// What becomes of a box when SAM ends. These tests run Bubblewrap, so they
// run in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::boxes::{base, box_built, mount_points, Bubblewrap};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

// SAM holds the syscall filter back until it has checked the box: the
// position in the filter's memory file, which SAM and Bubblewrap share,
// stands at its end. Where SAM ends before the release, the pipe Bubblewrap
// waits on closes, Bubblewrap reads an empty filter, which the kernel
// refuses, and stops before it starts anything. The same box runs once SAM
// has set the filter back and released it, as Bubblewrap reads the filter
// only after it has waited: a Bubblewrap that read it earlier fails here.
#[test]
fn a_box_that_sam_never_released_starts_nothing() {
    let bwrap = Bubblewrap::find().unwrap();
    let (_, host) = host("closing");
    for released in [false, true] {
        let helper = Path::new(INSIDE);
        let mut b = base(&bwrap, &host, |_| None, helper, false, false, false).unwrap();
        let ((mut report, write), (info, end)) = (io::pipe().unwrap(), io::pipe().unwrap());
        let (wait, mut go) = io::pipe().unwrap();
        let mut inside = b.helper(write).unwrap();
        inside.extend(["--write", "/", "--", "/bin/echo", "ran"].map(Into::into));
        let numbers = [b.pass(end), b.pass(wait)].map(|n| n.to_string());
        b.args(["--info-fd", &numbers[0], "--block-fd", &numbers[1]]);
        b.args(["--as-pid-1"]);
        let mut command = b.command(inside);
        let mut args = command.get_args().skip_while(|a| *a != "--seccomp");
        let filter = args.nth(1).unwrap().to_str().unwrap().parse().unwrap();
        // SAFETY: the command holds the filter's descriptor open here.
        let filter = unsafe { BorrowedFd::borrow_raw(filter) };
        let mut filter = File::from(filter.try_clone_to_owned().unwrap());
        assert!(filter.seek(SeekFrom::End(0)).unwrap() > 0);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        drop(command);
        // The box is built, and Bubblewrap waits, once it shows the helper.
        let mut said = Vec::new();
        BufReader::new(info).read_until(b',', &mut said).unwrap();
        let said = String::from_utf8(said).unwrap();
        let pid = said.split("\"child-pid\": ").nth(1).unwrap();
        let table = format!("/proc/{}/mountinfo", pid.trim_end_matches(','));
        let until = Instant::now() + Duration::from_secs(60);
        while !box_built(&mount_points(&fs::read(&table).unwrap())) {
            assert!(Instant::now() < until, "the box was not built");
            thread::sleep(Duration::from_millis(5));
        }
        if released {
            filter.rewind().unwrap();
            go.write_all(b"1").unwrap();
        }
        drop(go);
        let out = child.wait_with_output().unwrap();
        let mut reported = String::new();
        report.read_to_string(&mut reported).unwrap();
        let errors = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), released, "{errors}");
        assert_eq!(reported.starts_with("landlock "), released, "{reported}");
        assert_eq!(out.stdout, if released { &b"ran\n"[..] } else { b"" });
        let refused = errors.contains("prctl(PR_SET_SECCOMP) reported EINVAL");
        assert_eq!(refused, !released, "{errors}");
    }
}
