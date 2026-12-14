//! A place Bubblewrap would have to make inside a folder of the computer
//! that the sandbox shows read-only stops the start before Bubblewrap runs,
//! with a message that names the place and the folder; so does a link at a
//! place it makes in `/tmp` or the runtime folder shown read-only, or on the
//! way to one.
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
//!
//! Other programs of the person, and other apps whose sandbox shows them
//! writable, can write `/tmp` and the runtime folder. A link one of them
//! left at a socket's fixed name there, a link to nothing included, would
//! lead Bubblewrap before 0.12.0 where it points: it makes the socket's
//! empty file there, outside the sandbox, without any race. The look for
//! planted links walks only the folders the start shows writable, so this
//! check stops such a start too, at a link at the place or on the way to
//! it below `/tmp` or the runtime folder. A real file or socket there stops
//! nothing.
//!
//! The check covers only those two folders because every place SAM binds
//! at a fixed name of its own lies in them, or in the sandbox's own
//! `/run/sam`. Every other place in a folder shown read-only is worked out
//! where links lead when the command is built (covers, locks), bound at its
//! own path on the computer (a link to nothing there fails at its source
//! before any place is made), or lies in a folder only root can write, such
//! as `/etc`; a link there (such as `/etc/resolv.conf`) is the computer's
//! own, and Bubblewrap mounts where it leads, as it always did. A new bind
//! at a fixed name in another folder that others can write (a read-only
//! home, say) must add that folder to [`shared_folders`]. A link between
//! two sockets in a read-only runtime folder (`wayland-0 -> wayland-1`)
//! stops the start too: another program can change where it leads.

use std::path::Path;

/// What stops a start in a folder the command shows read-only from the
/// computer ([`stop_in_read_only`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Bubblewrap would have to make the place `at` (inside the sandbox),
    /// which the computer does not have in `folder`, the folder of the
    /// computer shown read-only there (inside the sandbox).
    Missing { at: String, folder: String },
    /// `link` (inside the sandbox), at a place Bubblewrap makes in `/tmp` or
    /// the runtime folder shown read-only, or on the way to one, is a link on
    /// the computer, in `folder`, the folder of the computer shown read-only
    /// there (inside the sandbox).
    Link { link: String, folder: String },
}

/// The folders inside the sandbox where other programs of the person can
/// write and SAM binds sockets at fixed names: `/tmp` and the runtime
/// folder of the user `uid`. Kept by hand: a new bind at a fixed name in
/// another folder others can write adds that folder here (see the module's
/// text).
pub(crate) fn shared_folders(uid: u32) -> Vec<String> {
    vec!["/tmp".into(), format!("/run/user/{uid}")]
}

/// The first stop, as Bubblewrap reads `args`, in a folder of the computer
/// it shows read-only (`--ro-bind`, `--ro-bind-try`): a place Bubblewrap
/// would have to make where the computer has nothing at that name, or, in
/// one of the `shared` folders ([`shared_folders`]), a link on the computer
/// at such a place or at a folder on the way to it below the shared folder
/// (a `--symlink` place itself excepted: Bubblewrap never follows a link
/// where it makes one). A bind whose own source is not there and that
/// Bubblewrap may skip (`-try`) makes nothing. `None` when there is none,
/// or the arguments cannot be read (the look for planted links stops
/// those).
pub(crate) fn stop_in_read_only(args: &[String], shared: &[String]) -> Option<Stop> {
    let places = sam_core::sandbox::bwrap_places(args).ok()?;
    let shared: Vec<Vec<&str>> = shared
        .iter()
        .map(|s| sam_core::sandbox::path_parts(s))
        .collect();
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
        // Each part below the read-only folder, from the top down: on the
        // computer, and inside the sandbox.
        let mut there = Path::new(source).to_path_buf();
        for (i, part) in rest.iter().enumerate() {
            there.push(part);
            let shown: Vec<&str> = top.iter().chain(&rest[..=i]).copied().collect();
            let in_shared = shared
                .iter()
                .any(|s| shown.len() > s.len() && shown.starts_with(s));
            let own_link = i + 1 == rest.len() && place.option == "--symlink";
            match there.symlink_metadata() {
                Ok(m) if m.file_type().is_symlink() && in_shared && !own_link => {
                    return Some(Stop::Link {
                        link: format!("/{}", shown.join("/")),
                        folder: under.at.clone(),
                    });
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if !there.exists() && there.symlink_metadata().is_err() {
            return Some(Stop::Missing {
                at: place.at.clone(),
                folder: under.at.clone(),
            });
        }
    }
    None
}

/// Why SAM did not start `app`: [`stop_in_read_only`] found `stop`.
pub(crate) fn refusal(app: &str, stop: &Stop) -> anyhow::Error {
    let app = sam_core::util::display_safe(app, 80);
    let text = match stop {
        Stop::Missing { at, folder } => sam_core::i18n::trf(
            "SAM did not start {app}: its sandbox shows {folder} from this computer read-only, and the sandbox builder would have to make {place} there for the app (such as the connection to the display), which a read-only folder cannot hold. Take {folder} away from the folders this app may see, then start it again.",
            &[
                ("app", &app),
                ("folder", &sam_core::util::display_safe(folder, 200)),
                ("place", &sam_core::util::display_safe(at, 200)),
            ],
        ),
        Stop::Link { link, folder } => sam_core::i18n::trf(
            "SAM did not start {app}: its sandbox shows {folder} from this computer read-only, and {link} there is a link, which the sandbox builder would follow when it makes a place for the app there (such as the connection to the display). Other programs can write that folder, so SAM never lets the sandbox builder follow a link there. Take {folder} away from the folders this app may see, then start it again.",
            &[
                ("app", &app),
                ("folder", &sam_core::util::display_safe(folder, 200)),
                ("link", &sam_core::util::display_safe(link, 200)),
            ],
        ),
    };
    anyhow::anyhow!("{text}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    fn runtime() -> Vec<String> {
        shared_folders(1000)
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
        let missing = stop_in_read_only(
            &shown("--ro-bind", &["--ro-bind", s, "/run/user/1000/wayland-0"]),
            &runtime(),
        );
        assert_eq!(
            missing,
            Some(Stop::Missing {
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
            stop_in_read_only(
                &shown(
                    "--ro-bind",
                    &["--ro-bind", s, "/run/user/1000/pulse/native"]
                ),
                &runtime()
            ),
            None
        );
        // Shown writable.
        assert_eq!(
            stop_in_read_only(
                &shown("--bind", &["--ro-bind", s, "/run/user/1000/wayland-0"]),
                &runtime()
            ),
            None
        );
        // The sandbox's own folder.
        assert_eq!(
            stop_in_read_only(
                &words(&[
                    "--tmpfs",
                    "/run/user/1000",
                    "--ro-bind",
                    s,
                    "/run/user/1000/wayland-0"
                ]),
                &runtime()
            ),
            None
        );
        // A `-try` bind whose own source is not there makes nothing.
        let gone = root.join("gone");
        assert_eq!(
            stop_in_read_only(
                &shown(
                    "--ro-bind",
                    &[
                        "--bind-try",
                        gone.to_str().unwrap(),
                        "/run/user/1000/ssh-agent.sock"
                    ]
                ),
                &runtime()
            ),
            None
        );
        // A folder on the way is missing too.
        assert_eq!(
            stop_in_read_only(
                &shown(
                    "--ro-bind-try",
                    &["--ro-bind", s, "/run/user/1000/new/native"]
                ),
                &runtime()
            ),
            Some(Stop::Missing {
                at: "/run/user/1000/new/native".into(),
                folder: "/run/user/1000".into()
            })
        );
    }

    /// In `/tmp` or the runtime folder shown read-only, a link at a
    /// socket's place stops the start, a link to nothing included (another
    /// program of the person may have left it there, and Bubblewrap before
    /// 0.12.0 would make the socket's empty file where it points), and so
    /// does a link on the way to one; the stop names the link and the
    /// folder, and says what helps. A real file or socket there stops
    /// nothing, nor does a link where Bubblewrap makes a link itself. In
    /// another folder shown read-only a link at the place is the
    /// computer's own, which Bubblewrap mounts where it leads, as before.
    #[test]
    fn a_link_at_a_sockets_place_in_a_read_only_tmp_or_runtime_folder_stops_the_start() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let host_tmp = root.join("tmp");
        let run = root.join("run");
        let etc = root.join("etc");
        let outside = root.join("outside");
        for d in [&host_tmp.join(".X11-unix"), &run, &etc, &outside] {
            fs::create_dir_all(d).unwrap();
        }
        let sock = root.join("sock");
        fs::write(&sock, "").unwrap();
        // A link to nothing at the X11 socket's place, through `/oldroot`
        // as Bubblewrap sees the computer while it sets up.
        let through = format!("/oldroot{}", outside.join("made").display());
        std::os::unix::fs::symlink(&through, host_tmp.join(".X11-unix/X99")).unwrap();
        let (t, s) = (host_tmp.to_str().unwrap(), sock.to_str().unwrap());
        let x11 = words(&["--ro-bind", t, "/tmp", "--ro-bind", s, "/tmp/.X11-unix/X99"]);
        let stop = stop_in_read_only(&x11, &runtime());
        assert_eq!(
            stop,
            Some(Stop::Link {
                link: "/tmp/.X11-unix/X99".into(),
                folder: "/tmp".into()
            })
        );
        let message = format!("{}", refusal("Krita", stop.as_ref().unwrap()));
        assert!(
            message.starts_with("SAM did not start Krita: ")
                && message.contains("/tmp/.X11-unix/X99 there is a link")
                && message.contains("Take /tmp away"),
            "{message}"
        );
        let lower = message.to_lowercase();
        assert!(
            !lower.contains("remove") && !lower.contains("delete"),
            "{message}"
        );
        // A link to a real socket of the computer at the same place.
        fs::remove_file(host_tmp.join(".X11-unix/X99")).unwrap();
        std::os::unix::fs::symlink(&sock, host_tmp.join(".X11-unix/X99")).unwrap();
        assert!(matches!(
            stop_in_read_only(&x11, &runtime()),
            Some(Stop::Link { .. })
        ));
        // A real file there stops nothing: Bubblewrap mounts on it.
        fs::remove_file(host_tmp.join(".X11-unix/X99")).unwrap();
        fs::write(host_tmp.join(".X11-unix/X99"), "").unwrap();
        assert_eq!(stop_in_read_only(&x11, &runtime()), None);
        // A link on the way, in the runtime folder shown read-only.
        std::os::unix::fs::symlink(&outside, run.join("pulse")).unwrap();
        fs::write(outside.join("native"), "").unwrap();
        let r = run.to_str().unwrap();
        let sound = words(&[
            "--ro-bind",
            r,
            "/run/user/1000",
            "--ro-bind",
            s,
            "/run/user/1000/pulse/native",
        ]);
        assert_eq!(
            stop_in_read_only(&sound, &runtime()),
            Some(Stop::Link {
                link: "/run/user/1000/pulse".into(),
                folder: "/run/user/1000".into()
            })
        );
        // Shown writable, the look for planted links walks it instead.
        let mut writable = sound.clone();
        writable[0] = "--bind".into();
        assert_eq!(stop_in_read_only(&writable, &runtime()), None);
        // Where Bubblewrap makes a link itself, a link there is not followed.
        std::os::unix::fs::symlink("wayland-1", run.join("wayland-0")).unwrap();
        let link = words(&[
            "--ro-bind",
            r,
            "/run/user/1000",
            "--symlink",
            "wayland-1",
            "/run/user/1000/wayland-0",
        ]);
        assert_eq!(stop_in_read_only(&link, &runtime()), None);
        // Another folder shown read-only: the computer's own link at the
        // place, such as `/etc/resolv.conf`, stops nothing.
        fs::write(root.join("stub-resolv.conf"), "").unwrap();
        std::os::unix::fs::symlink(root.join("stub-resolv.conf"), etc.join("resolv.conf")).unwrap();
        let e = etc.to_str().unwrap();
        let resolv = words(&["--ro-bind", e, "/etc", "--ro-bind", s, "/etc/resolv.conf"]);
        assert_eq!(stop_in_read_only(&resolv, &runtime()), None);
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1, "only `native`");
    }
}
