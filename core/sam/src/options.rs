// The options a room may have. A program in an app's box runs `bwrap` for a
// sandbox of its own (a room), and asked() reads what stands behind that
// word: what SAM passes on to its own Bubblewrap, or why it builds no room.
//
// - It is a list of what is allowed. Any other option refuses the whole
//   request, one that Bubblewrap knows too, as only a known option tells how
//   many values follow it.
// - The options are read as Bubblewrap reads them (parse_args_recurse() in
//   its bubblewrap.c, alike in 0.12.0 and 0.13.1), so that none passes as the
//   value of another.
// - Which place a request names is not judged, but for places that every box
//   has of its own: a room is built in a box with the app's view, where
//   nothing else is. Neither a link nor a `..` in a path is worked out, so
//   one may still lead to such a place, which shows nothing of the app's.
// - The network, the filters, the folder and the variables are told apart
//   from what is passed on, as SAM sees to them itself.

use crate::{boxes, inspect};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

// How many options a request may have.
const MOST: usize = 256;

enum Kind {
    // What every room has already, or, with --as-pid-1, what none gets.
    Dropped,
    Network(bool),
    Place,
    // Something new in the room, or a change to it.
    Own,
    Folder,
    Filter,
    Variable,
}

// What a request asks for.
#[derive(Default)]
pub struct Asked<'a> {
    // The options for Bubblewrap, with their values.
    pub args: Vec<&'a OsString>,
    // Whether the room shares the network of the box it is built in.
    pub network: bool,
    // Whether it shows that box's whole root as its own, and so needs a new
    // /proc over the box's.
    pub whole: bool,
    // The folder the program starts in, where the request names one.
    pub folder: Option<&'a OsString>,
    // The numbers of the open files that hold the program's own filters.
    pub filters: Vec<u16>,
    // The options that change variables, with their values, in their order.
    pub variables: Vec<&'a [OsString]>,
    // The program and its arguments; empty where the request names none.
    pub program: &'a [OsString],
}

// What the words after `bwrap` ask for, or why SAM builds no such room.
pub fn asked(mut left: &[OsString]) -> Result<Asked<'_>, String> {
    use Kind::*;
    // Bubblewrap shares the network unless an option says otherwise.
    let mut a = Asked {
        network: true,
        ..Asked::default()
    };
    for _ in 0..=MOST {
        // Any word with a dash in front is an option to Bubblewrap.
        let name = left.first().filter(|n| n.as_bytes().starts_with(b"-"));
        let Some(name) = name.filter(|n| *n != "--") else {
            a.program = left.strip_prefix(&["--".into()]).unwrap_or(left);
            return Ok(a);
        };
        let shown = inspect::clean(&name.to_string_lossy(), 64);
        let known = name.to_str().and_then(|n| n.strip_prefix("--"));
        // How many values follow it, and what it is.
        let (values, kind) = match known.unwrap_or_default() {
            "unshare-user"
            | "unshare-user-try"
            | "unshare-ipc"
            | "unshare-pid"
            | "unshare-uts"
            | "unshare-cgroup"
            | "unshare-cgroup-try"
            | "disable-userns"
            | "assert-userns-disabled"
            | "die-with-parent"
            | "new-session"
            | "level-prefix"
            | "as-pid-1" => (0, Dropped),
            "cap-drop" => (1, Dropped),
            "unshare-all" | "unshare-net" => (0, Network(false)),
            "share-net" => (0, Network(true)),
            "ro-bind" | "bind" | "dev-bind" | "ro-bind-try" | "bind-try" | "dev-bind-try" => {
                (2, Place)
            }
            "proc" | "dev" | "tmpfs" | "dir" | "perms" | "remount-ro" => (1, Own),
            "symlink" => (2, Own),
            "chdir" => (1, Folder),
            "seccomp" | "add-seccomp-fd" => (1, Filter),
            "clearenv" => (0, Variable),
            "unsetenv" => (1, Variable),
            "setenv" => (2, Variable),
            _ => return Err(format!("no room gets the option {shown:?}")),
        };
        let split = left.split_at_checked(values + 1);
        let (this, next) = split.ok_or_else(|| format!("{shown} lacks a value"))?;
        left = next;
        match kind {
            Dropped => {}
            Network(on) => a.network = on,
            Folder => a.folder = Some(&this[1]),
            Variable => a.variables.push(this),
            Filter => {
                let number = this[1].to_str().and_then(|n| n.parse().ok());
                a.filters
                    .push(number.ok_or("a filter needs the number of an open file")?);
            }
            Place => {
                // Bubblewrap reads each path from the root on.
                let [from, to] = [1, 2].map(|i| Path::new("/").join(&this[i]));
                let own = ["/tmp", "/var/tmp", "/dev/shm", &boxes::runtime_folder()];
                if let Some(own) = own.iter().find(|o| from == ***o) {
                    return Err(format!("{own} is not in the app's view"));
                }
                if from.starts_with("/proc") {
                    return Err("only --proc gives a room its /proc".into());
                }
                a.whole |= from == *"/" && to == from;
                a.args.extend(this);
            }
            Own => {
                // Or the mode would act on an option of SAM's own.
                let makes = left.first().is_some_and(|n| n == "--tmpfs" || n == "--dir");
                if name == "--perms" && !makes {
                    return Err("--perms needs --tmpfs or --dir after it".into());
                }
                a.args.extend(this);
            }
        }
    }
    Err(format!("it has more than {MOST} options"))
}
