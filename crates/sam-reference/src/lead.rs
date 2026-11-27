//! Where a path really leads, read with the kernel's own answers.
//!
//! The docs say "every grant counts where it really leads: links are
//! followed, and `.`, `..` and doubled `/` count for nothing". The model
//! asks the kernel (`canonicalize`, `symlink_metadata`, `read_link`) for
//! the part of a path that exists, and reads the rest as written. The
//! kernel is an outside oracle, not SAM's code.

use std::fs;
use std::path::{Component, Path, PathBuf};

/// How many links one path may pass through before the model stops
/// following them (the kernel's own limit is 40).
const MAX_LINKS: usize = 40;

/// The real place `p` leads to: every existing part as the kernel reads
/// it, links followed (dangling ones too, to where they would create), the
/// rest as written with `.` and `..` applied. `p` must be absolute; a
/// relative path is read as if it started at `/`.
pub fn real(p: &Path) -> PathBuf {
    real_within(p, 0)
}

fn real_within(p: &Path, links: usize) -> PathBuf {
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
                match fs::canonicalize(&cand) {
                    Ok(c) => cur = c,
                    Err(_) => match fs::read_link(&cand) {
                        // A dangling link: it leads where it would create.
                        Ok(target) if links < MAX_LINKS => {
                            let next = if target.is_absolute() {
                                target
                            } else {
                                cur.join(target)
                            };
                            cur = real_within(&next, links + 1);
                            exists = fs::symlink_metadata(&cur).is_ok();
                        }
                        _ => {
                            cur = cand;
                            exists = false;
                        }
                    },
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

/// `~` and `~/…` read against `home`, in one line as the spec asks; an
/// absolute path as it is. Anything else is relative: `None`.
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
