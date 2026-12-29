#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// What becomes of a box when SAM ends, or asks its app to quit. This test
// runs Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::boxes::{base, Bubblewrap, Kind};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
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
// stopped one. In a box that SAM does not check, the last start here, the
// helper finds its byte at once: it starts nothing where the report's pipe
// says that SAM has ended.
#[test]
fn a_box_starts_nothing_before_its_release_and_ends_with_sams_pipe() {
    let (bwrap, host) = (Bubblewrap::find().unwrap(), host("closing").1);
    let four = [(1, ""), (127, ""), (137, "ran\n"), (3, "ran\nasked\n")];
    for (n, (code, says)) in four.into_iter().chain([(127, "")]).enumerate() {
        let checked = n < 4;
        let kind = Kind::App {
            nested_sandboxes: false,
            x86_32: false,
            network: false,
            all_of_usr: false,
        };
        let mut b = base(&bwrap, &host, |_| None, INSIDE.as_ref(), kind).unwrap();
        // Without its reader, as where SAM has ended, for the last start.
        let (reader, report) = io::pipe().unwrap();
        let _reader = checked.then_some(reader);
        let mut inside = b.helper(report).unwrap();
        let (mut go, mut filter) = b.stays(&mut inside, checked).unwrap();
        inside.extend(["--write", "/", "--", "/bin/sh", "-c", APP].map(Into::into));
        let mut command = b.command(inside);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        drop(command);
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut said = String::new();
        if code != 1 && checked {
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
        // The kernel's EINVAL for the filter, and the helper's own words.
        for (why, at) in [("(PR_SET_SECCOMP) reported EINVAL", 1), ("SAM, which", 127)] {
            assert_eq!(errors.contains(why), code == at, "{errors}");
        }
    }
}
