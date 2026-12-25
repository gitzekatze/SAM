#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// What becomes of a box when SAM ends, or asks its app to quit. This test
// runs Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::boxes::{base, Bubblewrap};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::process::Stdio;

// An app that stops itself, says so once it is, and ends with 3 when asked
// to quit. Where its box wrongly lives on, SIGHUP ends it after 9 seconds,
// before the helper would.
const APP: &str = r#"trap 'echo asked; exit 3' TERM
(until read -r _ _ s _ < /proc/$$/stat && [ "$s" = T ]; do :; done; echo ran; sleep 9; kill -HUP $$; kill -CONT $$) &
kill -STOP $$; wait"#;

// SAM holds a box by one pipe and by its syscall filter (Base::stays). Where
// the pipe closes before the release, as when SAM ends there, Bubblewrap
// goes on, reads an empty filter, which the kernel refuses, and stops before
// it starts anything. Where SAM ends between setting the filter back and the
// release, the helper starts nothing. The same box runs once SAM has done
// both; that Bubblewrap reads the filter only after it has waited, each
// start shows, as SAM sets it back only once the box is built. Where the
// pipe closes then, the box ends at once, though Bubblewrap and this test,
// its parent, live on; and a further byte asks the app to quit, also a
// stopped one.
#[test]
fn a_box_starts_nothing_before_its_release_and_ends_with_sams_pipe() {
    let (bwrap, host) = (Bubblewrap::find().unwrap(), host("closing").1);
    for (code, says) in [(1, ""), (127, ""), (137, "ran\n"), (3, "ran\nasked\n")] {
        let mut b = base(
            &bwrap,
            &host,
            |_| None,
            INSIDE.as_ref(),
            false,
            false,
            false,
        )
        .unwrap();
        let mut inside = b.helper(File::create("/dev/null").unwrap()).unwrap();
        let (mut go, mut filter) = b.stays(&mut inside, true).unwrap();
        inside.extend(["--write", "/", "--", "/bin/sh", "-c", APP].map(Into::into));
        let mut command = b.command(inside);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        drop(command);
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut said = String::new();
        if code != 1 {
            filter.rewind().unwrap();
        }
        if !says.is_empty() {
            go.write_all(b"11").unwrap();
            out.read_line(&mut said).unwrap();
        }
        let _held = (code == 3).then(|| go.write_all(b"1").map(|()| go));
        out.read_to_string(&mut said).unwrap();
        let out = child.wait_with_output().unwrap();
        let errors = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            (out.status.code(), &said[..]),
            (Some(code), says),
            "{errors}"
        );
        let refused = errors.contains("prctl(PR_SET_SECCOMP) reported EINVAL");
        assert_eq!(refused, code == 1, "{errors}");
    }
}
