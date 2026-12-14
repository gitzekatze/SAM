//! A place Bubblewrap would have to make inside a folder of the computer
//! that the sandbox shows read-only stops the start before Bubblewrap runs,
//! with a message that names the place and the folder.
//!
//! Bubblewrap mounts a read-only folder read-only at once, so it cannot make
//! a folder or a file there afterwards: a start whose command asks for one
//! fails while Bubblewrap sets up, with Bubblewrap's own words. SAM binds the
//! app's connections at fixed names (the display at `/run/user/<id>/wayland-0`
//! and `/tmp/.X11-unix/X99`, the X11 cookie, the bus, the sound and the SSH
//! agent in the runtime folder); with the runtime folder or `/tmp` granted
//! read-only, a name the computer does not have there (always `X99`, which
//! the computer's X server never uses) is such a place. Showing those
//! connections under other names in that case would be a change of how the
//! sandbox is built; until then SAM says plainly what stops the start and
//! what the person can change. A place that is there on the computer stops
//! nothing: Bubblewrap mounts on it.

use std::path::{Path, PathBuf};

/// A place Bubblewrap would have to make inside a folder the command shows
/// read-only from the computer ([`missing_in_read_only`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Missing {
    /// The place, inside the sandbox.
    pub at: String,
    /// The folder of the computer shown read-only there, inside the
    /// sandbox.
    pub folder: String,
}

/// The first place Bubblewrap would have to make, as it reads `args`, in a
/// folder of the computer it shows read-only (`--ro-bind`, `--ro-bind-try`)
/// where the computer has nothing at that name. A bind whose own source is
/// not there and that Bubblewrap may skip (`-try`) makes nothing. `None`
/// when there is none, or the arguments cannot be read (the look for
/// planted links stops those).
pub(crate) fn missing_in_read_only(args: &[String]) -> Option<Missing> {
    let places = sam_core::sandbox::bwrap_places(args).ok()?;
    for place in places {
        let Some(under) = &place.under else {
            continue;
        };
        if !matches!(under.option.as_str(), "--ro-bind" | "--ro-bind-try") {
            continue;
        }
        let Some(source) = &under.source else {
            continue;
        };
        let at = sam_core::sandbox::path_parts(&place.at);
        let top = sam_core::sandbox::path_parts(&under.at);
        let Some(rest) = at.get(top.len()..).filter(|r| !r.is_empty()) else {
            continue;
        };
        if place.option.ends_with("-try")
            && place
                .source
                .as_deref()
                .is_some_and(|s| !Path::new(s).exists())
        {
            continue;
        }
        let there: PathBuf = Path::new(source).join(rest.join("/"));
        if !there.exists() && there.symlink_metadata().is_err() {
            return Some(Missing {
                at: place.at.clone(),
                folder: under.at.clone(),
            });
        }
    }
    None
}

/// Why SAM did not start `app`: [`missing_in_read_only`] found `m`.
pub(crate) fn refusal(app: &str, m: &Missing) -> anyhow::Error {
    anyhow::anyhow!(
        "{}",
        sam_core::i18n::trf(
            "SAM did not start {app}: its sandbox shows {folder} from this computer read-only, and the sandbox builder would have to make {place} there for the app (such as the connection to the display), which a read-only folder cannot hold. Take {folder} away from the folders this app may see, then start it again.",
            &[
                ("app", &sam_core::util::display_safe(app, 80)),
                ("folder", &sam_core::util::display_safe(&m.folder, 200)),
                ("place", &sam_core::util::display_safe(&m.at, 200)),
            ],
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    /// A socket bound at a name the computer does not have in a folder
    /// shown read-only is found; at a name it has, in a folder of the
    /// sandbox's own, in a writable one, or by a `-try` bind whose own
    /// source is not there, it is not.
    #[test]
    fn a_place_missing_in_a_read_only_folder_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let run = root.join("run");
        fs::create_dir_all(run.join("pulse")).unwrap();
        fs::write(run.join("wayland-1"), "").unwrap();
        fs::write(run.join("pulse/native"), "").unwrap();
        let sock = root.join("sock");
        fs::write(&sock, "").unwrap();
        let (r, s) = (run.to_str().unwrap(), sock.to_str().unwrap());
        let shown = |how: &str, rest: &[&str]| {
            let mut a = words(&["--tmpfs", "/run/user/1000", how, r, "/run/user/1000"]);
            a.extend(words(rest));
            a
        };
        let missing = missing_in_read_only(&shown(
            "--ro-bind",
            &["--ro-bind", s, "/run/user/1000/wayland-0"],
        ));
        assert_eq!(
            missing,
            Some(Missing {
                at: "/run/user/1000/wayland-0".into(),
                folder: "/run/user/1000".into()
            })
        );
        let message = format!("{}", refusal("Krita", missing.as_ref().unwrap()));
        assert!(
            message.starts_with("SAM did not start Krita: ")
                && message.contains("/run/user/1000/wayland-0")
                && message.contains("Take /run/user/1000 away"),
            "{message}"
        );
        // A name the computer has there.
        assert_eq!(
            missing_in_read_only(&shown(
                "--ro-bind",
                &["--ro-bind", s, "/run/user/1000/pulse/native"]
            )),
            None
        );
        // Shown writable.
        assert_eq!(
            missing_in_read_only(&shown(
                "--bind",
                &["--ro-bind", s, "/run/user/1000/wayland-0"]
            )),
            None
        );
        // The sandbox's own folder.
        assert_eq!(
            missing_in_read_only(&words(&[
                "--tmpfs",
                "/run/user/1000",
                "--ro-bind",
                s,
                "/run/user/1000/wayland-0"
            ])),
            None
        );
        // A `-try` bind whose own source is not there makes nothing.
        let gone = root.join("gone");
        assert_eq!(
            missing_in_read_only(&shown(
                "--ro-bind",
                &[
                    "--bind-try",
                    gone.to_str().unwrap(),
                    "/run/user/1000/ssh-agent.sock"
                ]
            )),
            None
        );
        // A folder on the way is missing too.
        assert_eq!(
            missing_in_read_only(&shown(
                "--ro-bind-try",
                &["--ro-bind", s, "/run/user/1000/new/native"]
            ))
            .map(|m| m.at),
            Some("/run/user/1000/new/native".to_string())
        );
    }
}
