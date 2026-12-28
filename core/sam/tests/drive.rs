#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// A drive that a running app was given stays mounted until the app ends, so
// that nobody unplugs it with data on the way to it. This test runs
// Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

// Three folders in memory stand in for drives, on a computer whose mounts are
// shared, as systemd makes them: "stick" is a folder the person granted,
// "card" holds a file handed in, and "wide/below" lies below a granted
// folder. While the app runs, nobody can unmount the first two, and the third
// goes at once, from the app's box too. Of all programs SAM alone holds "stick" open,
// once Bubblewrap has built the second box, for which the test waits 30 s at
// most: no handle of SAM's stays with a box or a program that SAM started.
// With the app the first two are free.
#[test]
fn a_drive_the_app_was_given_stays_mounted_until_the_app_ends() {
    let host = common::host("drive").1;
    let at = host.home().display();
    let folder = |name| format!(r#"{{ path = "{at}/{name}", access = "read-write" }}"#);
    let folders = [folder("stick"), folder("wide")].join(", ");
    let grants = "files.opened_files = \"read-only\"\nfiles.extra_folders";
    let permissions = format!("format = 1\n{grants} = [{folders}]");
    common::shell(&host, "app", &permissions);
    let script = r#"mount --make-rshared /; mkdir stick card wide wide/below; mkfifo go; : >said
        for d in stick card wide/below; do mount -t tmpfs none $d; echo $d >$d/file; done
        sum=$("$0" --json review app 2>/dev/null | sed 's/.*"checksum":"\([0-9a-f]*\)".*/\1/')
        "$0" review app --checksum $sum --yes >/dev/null 2>&1
        "$0" run app --open "$PWD/card/file" -- -c 'cat stick/file card/file wide/below/file
            read -r _; ls wide/below; echo later >stick/file' <go >said &
        soon() { for i in $(seq 300); do [ "$($1)" = "$2" ] && break; sleep 0.1; done; }
        lines() { wc -l <said; }
        holders() { cat $(find /proc/[0-9]*/fd -lname "$PWD/stick" | sed 's,fd/.*,comm,'); } 2>/dev/null
        free() { for d; do umount $d 2>/dev/null && echo "$d: free" || echo "$d: in use"; done; }
        exec 3>go; soon lines 3; soon holders sam-jail; echo "held by: $(holders)"
        free stick card wide/below
        echo >&3; wait; cat said stick/file; free stick card"#;
    let want = "held by: sam-jail\nstick: in use\ncard: in use\nwide/below: free\n\
                stick\ncard\nwide/below\nlater\nstick: free\ncard: free\n";
    assert_eq!(common::shown(&host, script), want);
}
