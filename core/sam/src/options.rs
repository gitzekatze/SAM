// The options a room may have. A program in an app's box runs `bwrap` for a
// sandbox of its own (a room), and asked() reads what stands behind that
// word: what SAM passes on to its own Bubblewrap, or why it builds no room.
//
// - It is a list of what is allowed. Any other option refuses the whole
//   request, one that Bubblewrap knows too, as only a known option tells how
//   many values follow it.
// - The options are read as Bubblewrap reads them (parse_args_recurse() in
//   its bubblewrap.c), so that none passes as the value of another. 0.12.0
//   and 0.13.1 differ in one thing: an empty path is the root to the first,
//   as it is here, and an error to the second.
// - Which place a request names is not judged, but for places that every box
//   has of its own: a room is built in a box with the app's view, where
//   nothing else is. Links are not worked out, so one may still lead to such
//   a place, which shows nothing of the app's.
// - No place is named with a `..`: Bubblewrap would follow one at the root of
//   the room out of it, and mount over what it builds the room in.
// - The network, the end with the program that asks, the filters, the folder
//   and the variables are told apart from what is passed on, as SAM sees to
//   them itself.

use crate::{boxes, inspect, quoted};
use std::ffi::OsString;
use std::path::Path;

// How many options a request may have.
const MOST: usize = 256;

enum Kind {
    // What every room has already, or, with --as-pid-1, what none gets. One of
    // them, --die-with-parent, says something of `bwrap` too (Asked).
    Dropped,
    Network,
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
    pub args: Vec<OsString>,
    // Whether the room shares the network of the box it is built in.
    pub network: bool,
    // Whether the room ends with the program that started `bwrap`. A room's
    // own Bubblewrap ends with SAM's service instead, whose child it is.
    pub with_parent: bool,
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
        // No option's name holds what is no UTF-8, nor what stands in for it.
        let name = left.first().map(|n| n.to_string_lossy());
        let name = name.unwrap_or_default();
        // Any other word with a dash in front is an option to Bubblewrap.
        if name == "--" || !name.starts_with('-') {
            a.program = left.strip_prefix(&["--".into()]).unwrap_or(left);
            return Ok(a);
        }
        let shown = inspect::clean(&name, 64);
        // How many values follow it, and what it is.
        let (values, kind) = match name.strip_prefix("--").unwrap_or_default() {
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
            "unshare-all" | "unshare-net" | "share-net" => (0, Network),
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
            _ => return Err(format!("no room gets the option {}", quoted(&shown))),
        };
        let (this, next) = left
            .split_at_checked(values + 1)
            .ok_or_else(|| format!("{shown} lacks a value"))?;
        left = next;
        // Bubblewrap reads each path from the root on.
        let at = |i: usize| Path::new("/").join(&this[i]);
        let up = |i| at(i).iter().any(|part| part == "..");
        // The last value is a place, and so is the first, but for a link's,
        // which says where the link leads.
        if matches!(kind, Place | Own | Folder) && (up(values) || name != "--symlink" && up(1)) {
            return Err(format!("{shown} names a place with .. in it"));
        }
        match kind {
            Dropped => a.with_parent |= name == "--die-with-parent",
            Network => a.network = name == "--share-net",
            Folder => a.folder = Some(&this[1]),
            Variable => a.variables.push(this),
            Filter => {
                let number = this[1].to_str().and_then(|n| n.parse().ok());
                a.filters
                    .push(number.ok_or("a filter needs the number of an open file")?);
            }
            Place => {
                let own = ["/tmp", "/var/tmp", "/dev/shm", &boxes::runtime_folder()];
                let own = own.iter().find(|o| at(1) == ***o);
                let own = own.map(|o| format!("{o} is not in the app's view"));
                let proc = at(1)
                    .starts_with("/proc")
                    .then(|| "only --proc gives a room its /proc".into());
                if let Some(why) = own.or(proc) {
                    // As Bubblewrap leaves out a place that is not there.
                    if name.ends_with("-try") {
                        continue;
                    }
                    return Err(why);
                }
                a.args.extend_from_slice(this);
                // The /proc of the box shows processes that are not the
                // room's. What the request lays over the new one comes later.
                if at(1) == *"/" && at(2) == *"/" {
                    a.args.extend(["--proc", "/proc"].map(Into::into));
                }
            }
            Own => {
                // Or the mode would act on an option of SAM's own.
                let makes = |n| n == "--tmpfs" || n == "--dir";
                if name == "--perms" && !left.first().is_some_and(makes) {
                    return Err("--perms needs --tmpfs or --dir after it".into());
                }
                // SAM makes the root read-only itself, once its first
                // program lies there.
                if name != "--remount-ro" || at(1) != *"/" {
                    a.args.extend_from_slice(this);
                }
            }
        }
    }
    Err(format!("it has more than {MOST} options"))
}
