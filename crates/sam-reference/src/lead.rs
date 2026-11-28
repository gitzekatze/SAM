//! Where a path really leads, read with the kernel's own answers.
//!
//! The docs say grants "are checked where they really lead: a granted link
//! (or a home folder that is itself a link) is followed", and "`.`, `..` and
//! doubled `/` count for nothing". The model walks a path one part at a
//! time and asks the kernel (`symlink_metadata`, `read_link`) about each
//! part that exists; the rest it reads as written. On the way it notes each
//! link it passes, because several rules judge a place by the links on its
//! way. The kernel is an outside oracle, not SAM's code.

use std::fs;
use std::path::{Component, Path, PathBuf};

/// How many links one path may pass through before the model stops
/// following them (the kernel's own limit is 40).
const MAX_LINKS: usize = 40;

/// A link on the way to a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The real folder that holds the link.
    pub holder: PathBuf,
    /// The real place the link leads to.
    pub to: PathBuf,
}

/// The real place `p` leads to: every existing part as the kernel reads
/// it, links followed (dangling ones too, to where they would create), the
/// rest as written with `.` and `..` applied. `p` must be absolute; a
/// relative path is read as if it started at `/`.
pub fn real(p: &Path) -> PathBuf {
    walk(p).0
}

/// [`real`], with every link passed on the way, links inside a link's
/// target included.
pub fn walk(p: &Path) -> (PathBuf, Vec<Link>) {
    let mut links = Vec::new();
    let mut budget = MAX_LINKS;
    let end = walk_within(p, &mut links, &mut budget);
    (end, links)
}

fn walk_within(p: &Path, links: &mut Vec<Link>, budget: &mut usize) -> PathBuf {
    let mut cur = PathBuf::from("/");
    let mut exists = true;
    for comp in p.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => cur = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                // `cur` is already real, so its parent is where the kernel's
                // `..` goes.
                cur.pop();
            }
            Component::Normal(name) => {
                let cand = cur.join(name);
                if !exists {
                    cur = cand;
                    continue;
                }
                let is_link = fs::symlink_metadata(&cand)
                    .map(|m| m.file_type().is_symlink())
                    .ok();
                match is_link {
                    Some(true) if *budget > 0 => {
                        *budget -= 1;
                        let target = fs::read_link(&cand).unwrap_or_default();
                        let next = if target.is_absolute() {
                            target
                        } else {
                            cur.join(target)
                        };
                        let to = walk_within(&next, links, budget);
                        links.push(Link {
                            holder: cur.clone(),
                            to: to.clone(),
                        });
                        exists = fs::symlink_metadata(&to).is_ok();
                        cur = to;
                    }
                    Some(_) => cur = cand,
                    None => {
                        cur = cand;
                        exists = false;
                    }
                }
            }
        }
    }
    cur
}

/// The place `p` names, with every part but the last followed: where the
/// app finds the name itself. For `~/.config/sam` that is a link to the
/// home, `named` is `REALHOME/.config/sam` and `real` is `REALHOME`.
pub fn named(p: &Path) -> PathBuf {
    match (p.parent(), p.components().next_back()) {
        (Some(parent), Some(Component::Normal(last))) => real(parent).join(last),
        _ => real(p),
    }
}

/// `a` is `b` or lies inside it (whole parts compared, never characters).
pub fn under(a: &Path, b: &Path) -> bool {
    a.starts_with(b)
}

/// `~` and `~/…` read against `home`; an absolute path as it is. Anything
/// else is relative: `None`.
pub fn tilde(home: &Path, s: &str) -> Option<PathBuf> {
    let s = s.trim();
    if s == "~" {
        Some(home.to_path_buf())
    } else if let Some(rest) = s.strip_prefix("~/") {
        Some(home.join(rest))
    } else if s.starts_with('/') {
        Some(PathBuf::from(s))
    } else {
        None
    }
}

/// The number of parts of an absolute path, to find the deepest grant.
pub fn depth(p: &Path) -> usize {
    p.components().count()
}
