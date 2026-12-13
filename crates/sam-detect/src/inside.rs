//! Where a path inside an unpacked AppImage leads. One walk decides it for
//! every part of SAM that judges or reads a file of the app outside a
//! sandbox: the unpacking, which removes links that lead out of the app,
//! and the analysis, which reads start scripts and Qt plugins (review S5-2,
//! audit re-check I-F9).
//!
//! The walk follows the path by hand, one name at a time, and each link on
//! the way as it meets it, so a chain of links is judged as the kernel
//! would follow it, not by the text of its last link alone: `a/up -> ..`
//! together with `esc -> a/up/..` leads one folder above the app, although
//! `a/up/..` alone reads as a place inside it. Nothing is opened; the walk
//! only looks at names (`lstat`) and reads link texts.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// How many links one walk follows at most: the kernel's own limit
/// (`MAXSYMLINKS`). A walk that meets more goes round in a loop, or is
/// built to look like one.
pub const MAX_LINKS: usize = 40;

/// Where a path inside an app's folder leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Walked {
    /// To this place inside the app's folder, every link on the way
    /// followed. The place itself may not exist; nothing on the way to it
    /// is a link.
    Inside(PathBuf),
    /// To a link whose target is an absolute path. Such a link means
    /// something only inside the app's sandbox, so it is kept there, and
    /// SAM never follows it outside one.
    Absolute,
    /// Out of the app's folder (a `..` above its top), round in a loop
    /// (more than [`MAX_LINKS`] links), or through a link that could not be
    /// read.
    Outside,
}

/// One step still to walk.
enum Step {
    Up,
    Name(OsString),
}

/// The steps of `path` in the order they are walked, last step first (a
/// stack). An absolute path gives `None`.
fn steps(path: &Path) -> Option<Vec<Step>> {
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => out.push(Step::Up),
            Component::Normal(n) => out.push(Step::Name(n.to_owned())),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    out.reverse();
    Some(out)
}

/// Where `rel`, a path relative to the app's folder `root`, leads: walked
/// name by name from `root`, each link on the way followed where it lies.
/// A relative link is followed from the folder it lies in; one whose
/// target is absolute ends the walk ([`Walked::Absolute`]). A `..` above
/// `root`, more than [`MAX_LINKS`] links, or a link that cannot be read
/// ends it as [`Walked::Outside`]. A name that does not exist is walked as
/// a plain name, so a `..` after it counts by its text.
pub fn follow(root: &Path, rel: &Path) -> Walked {
    let Some(mut todo) = steps(rel) else {
        return Walked::Absolute;
    };
    let mut here = root.to_path_buf();
    let mut depth = 0usize;
    let mut links = 0usize;
    while let Some(step) = todo.pop() {
        match step {
            Step::Up => {
                if depth == 0 {
                    return Walked::Outside;
                }
                here.pop();
                depth -= 1;
            }
            Step::Name(name) => {
                let next = here.join(&name);
                let is_link = fs::symlink_metadata(&next).is_ok_and(|m| m.file_type().is_symlink());
                if !is_link {
                    here = next;
                    depth += 1;
                    continue;
                }
                links += 1;
                if links > MAX_LINKS {
                    return Walked::Outside;
                }
                let Ok(target) = fs::read_link(&next) else {
                    return Walked::Outside;
                };
                let Some(more) = steps(&target) else {
                    return Walked::Absolute;
                };
                // The link's target is walked from the folder the link lies
                // in, before the rest of the path (`more` is a stack too).
                todo.extend(more);
            }
        }
    }
    Walked::Inside(here)
}
