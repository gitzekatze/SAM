//! Whether the computer's Bubblewrap follows a link it meets on the way to
//! a place it makes, found by trying it once in a scratch folder of SAM's.
//!
//! Bubblewrap before 0.12.0 does: while it sets up a sandbox, the
//! computer's root lies at `/oldroot`, so a link to `/oldroot/<a folder>`
//! in a folder the sandbox shows writable makes Bubblewrap create its
//! folders or files there. SAM looks at every place its own starts and
//! rooms make before Bubblewrap runs, and an app running beside another
//! start of itself must share its plan ([`crate::same_plan`]), but another
//! app that can write the same folder can still plant such a link between
//! SAM's look and Bubblewrap's setup; only a Bubblewrap that does not
//! follow it closes that. The doctor names such a Bubblewrap
//! ([`crate::doctor`]).
//!
//! Decided by behaviour, not by the version number, as SAM decides what
//! Bubblewrap offers by trying or by its options, never by a number
//! (`sam_core::host`): a distribution may carry the fix in an older
//! version, and the doctor already tries Bubblewrap in a scratch folder of
//! SAM's (the overlay check).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The name of the probe's folder in SAM's folder: this prefix and the
/// process number.
const PREFIX: &str = ".link-check-";

/// Tries the Bubblewrap at `bwrap` once in a folder of its own inside
/// `dir` (SAM's data folder): Bubblewrap makes a folder below a link that
/// leads, through `/oldroot`, to an empty folder beside it. `Some(true)`
/// when the folder appeared there (it follows such links), `Some(false)`
/// when it did not, `None` when the probe's folders or link could not be
/// made. Removes its folder, and those of probes of processes that no
/// longer run, before it returns.
pub fn bwrap_follows_links(bwrap: &Path, dir: &Path) -> Option<bool> {
    remove_stale(dir);
    let probe = dir.join(format!("{PREFIX}{}", std::process::id()));
    let found = probe_in(bwrap, &probe);
    let _ = fs::remove_dir_all(&probe);
    found
}

fn probe_in(bwrap: &Path, probe: &Path) -> Option<bool> {
    let _ = fs::remove_dir_all(probe);
    let inside = probe.join("inside");
    let outside = probe.join("outside");
    fs::create_dir_all(&inside).ok()?;
    fs::create_dir_all(&outside).ok()?;
    let real = fs::canonicalize(&outside).ok()?;
    let through = Path::new("/oldroot").join(real.strip_prefix("/").ok()?);
    std::os::unix::fs::symlink(&through, inside.join("way")).ok()?;
    let inside = fs::canonicalize(&inside).ok()?;
    let made: PathBuf = inside.join("way/made");
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: bwrap, a link test sandbox"
    )]
    let mut cmd = std::process::Command::new(bwrap);
    let _ = cmd
        .args(["--unshare-user", "--die-with-parent", "--ro-bind", "/", "/"])
        .arg("--bind")
        .arg(&inside)
        .arg(&inside)
        .arg("--dir")
        .arg(&made)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Some(outside.join("made").exists())
}

/// Removes the folders of probes whose process no longer runs.
fn remove_stale(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.strip_prefix(PREFIX)) else {
            continue;
        };
        if pid.parse::<u32>().is_ok() && !Path::new("/proc").join(pid).exists() {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in Bubblewrap at `at`: with `follows`, one that makes the
    /// folder its `--dir` names through the link on the way, where the
    /// link leads through `/oldroot` (as Bubblewrap before 0.12.0 does
    /// while it sets up); without, one that makes nothing there.
    fn stand_in(at: &Path, follows: bool) {
        let body = if follows {
            r#"#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = --dir ]; then
    made=$2
    way=$(dirname "$made")
    to=$(readlink "$way")
    mkdir -p "${to#/oldroot}/$(basename "$made")"
  fi
  shift
done
"#
        } else {
            "#!/bin/sh\nexit 1\n"
        };
        fs::write(at, body).unwrap();
        fs::set_permissions(at, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A Bubblewrap that makes the folder behind the link is found out; one
    /// that does not is not; either way the probe leaves no folder behind,
    /// and the folder of an earlier probe whose process ended goes too.
    #[test]
    fn the_probe_tells_a_bubblewrap_that_follows_links_from_one_that_does_not() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sam");
        fs::create_dir_all(dir.join(".link-check-999999999/inside")).unwrap();
        let old = tmp.path().join("bwrap-old");
        let new = tmp.path().join("bwrap-new");
        stand_in(&old, true);
        stand_in(&new, false);
        assert_eq!(bwrap_follows_links(&old, &dir), Some(true));
        assert_eq!(bwrap_follows_links(&new, &dir), Some(false));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "a folder was left");
        // No probe without a folder to make it in.
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        assert_eq!(bwrap_follows_links(&old, &file), None);
    }

    /// The probe agrees with this computer's own Bubblewrap as its version
    /// names it: one before 0.12.0 follows such a link, 0.12.0 and newer do
    /// not. This ties the stand-ins above to the real tool; where the
    /// version cannot be read, the probe still gives an answer.
    #[test]
    fn the_probe_agrees_with_this_computers_bubblewrap() {
        let host = sam_core::HostInfo::probe();
        let bwrap = match &host.tools.bwrap {
            Some(t) if crate::doctor::bwrap_functional(&host).is_ok() => t.clone(),
            _ => {
                crate::contracts::skip("bubblewrap is not functional here")
                    .unwrap_or_else(|e| panic!("{e}"));
                return;
            }
        };
        let tmp = tempfile::tempdir().unwrap();
        let found = bwrap_follows_links(&bwrap.path, tmp.path());
        let version: Option<(u32, u32)> = bwrap.version.as_deref().and_then(|v| {
            let word = v
                .split_whitespace()
                .find(|w| w.starts_with(|c: char| c.is_ascii_digit()))?;
            let mut parts = word.split('.').map(|p| p.parse::<u32>().ok());
            Some((parts.next()??, parts.next()??))
        });
        // A distribution that brought the fix back to an older version
        // makes the two differ; the probe, which the doctor uses, is then
        // right, and this test needs that version named here.
        match version {
            Some(v) => assert_eq!(
                found,
                Some(v < (0, 12)),
                "{:?}: the probe and the version disagree (a fix brought back to this version?)",
                bwrap.version
            ),
            None => assert!(found.is_some(), "{:?}", bwrap.version),
        }
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
