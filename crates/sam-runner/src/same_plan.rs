//! A start of an app runs beside its other running starts only with the
//! same plan.
//!
//! Starts of one app take the app's start lock shared
//! ([`crate::app_lock::for_start`]), so a second start can run while the
//! first one does. That was safe on the premise the sandbox builder states
//! where it pins folders ("That start has the same pins", `pins` in
//! `sam-sandbox`): inside its own sandbox, a running copy of the app cannot
//! rename or replace a place its sandbox mounted, nor a folder SAM pins on
//! the way to a place it guards, so it cannot plant a link at those places
//! of a second start. That holds only while both starts mount at the same
//! places. After a change of the app's settings (a place hidden that was
//! shown, a folder granted), the second start mounts at places where the
//! running copy holds nothing, and the running copy can swap a folder on
//! their way for a link between SAM's look and Bubblewrap's setup; a
//! Bubblewrap before 0.12.0 then makes folders or files where the link
//! leads, outside the sandbox. So a start whose plan differs from a running
//! start of the same app stops before Bubblewrap runs, at once, without
//! waiting ([`share_with_running`]). A folder Bubblewrap only makes, with
//! no mount or pin at it, stays open to a running copy with the same plan
//! too, as `docs/security.md` says under *Not covered*.
//!
//! "The same plan" is what the pins depend on, and nothing else
//! ([`plan_of`]): the trees of folders the sandbox lets the app write in
//! which Bubblewrap makes places (the home SAM keeps for the app, the layer
//! of a writable app folder, every folder of the computer the start shows
//! writable), and every place Bubblewrap makes in them, by its option, its
//! place on the computer and, for a link, its target. These come from the
//! app's settings and from the folders on the computer, and they are exactly
//! where a running copy could plant a link. Options that make no place in
//! such a tree (the network, the bus filter, the environment, the kernel
//! filters) are not part of it. Neither is what changes from one start to
//! the next with the same settings: the place of each file or folder opened
//! with the start (a file opened with the app gets no pin, so the premise
//! never covered it, and a second "open with" of a running app must keep
//! working), a folder opened with it, and the start's own runtime folder,
//! which is written as `<start>`.
//!
//! Each start writes its plan into its own runtime folder first, holds a
//! lock on it until the start has ended, then compares it with the plan of
//! every other start of the app whose plan is held that way, that is, that
//! runs or is being prepared. Of two starts with different plans that begin
//! at once, at least one sees the other's plan; both may stop, never both
//! run. A start being prepared that has not written its plan yet compares
//! its own when it gets there. A preview runs nothing and takes no part.
//!
//! A start counts only while it holds that lock, or the `running.lock` its
//! launch takes when the sandbox starts, never by its process number: the
//! system lets go of a lock when the process ends, however it ends, so the
//! folder a killed SAM left behind never counts, also when another program
//! has its process number by then (which would block every start with
//! another plan, naming a process that is not SAM's). The `running.lock`
//! alone would not do: it is taken only after this comparison, so two
//! starts being prepared at once would not see each other by it. A copy
//! started by an older SAM wrote no plan and is not compared.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

/// The code of a start that stopped because another copy of the app runs
/// with another plan (docs/json-interface.md).
pub const OTHER_COPY_RUNNING: &str = "other-copy-running";

/// The file in a start's runtime folder that holds its plan.
const RECORD: &str = "plan";

/// The plan of a start, as far as starts running beside each other must
/// share it (see the module's text): one line for each tree at `tops`
/// (the trees the app can write, in the order the look takes them) and
/// for each place Bubblewrap makes in them as it reads `args`, sorted.
/// Places at a path in `opened` (the files and folders opened with this
/// start) and trees at such a path are left out; every path inside the
/// start's own runtime folder `own` reads `<start>`, and a tree inside
/// `sams` (the runtime folder of the app, which holds every start's own)
/// is left out.
pub(crate) fn plan_of(
    args: &[String],
    tops: &[PathBuf],
    opened: &[PathBuf],
    own: &Path,
    sams: &Path,
) -> Result<String, sam_core::sandbox::TreeReadError> {
    let tops: Vec<PathBuf> = tops
        .iter()
        .filter(|t| !t.starts_with(sams) && !opened.contains(t))
        .cloned()
        .collect();
    let own_text = own.to_string_lossy().into_owned();
    let neutral = |p: &str| match p.strip_prefix(own_text.as_str()) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("<start>{rest}"),
        _ => p.to_string(),
    };
    let mut lines = BTreeSet::new();
    for top in &tops {
        lines.insert(format!("tree {}", neutral(&top.to_string_lossy())));
    }
    for place in sam_core::sandbox::places_in_trees(args, &tops)? {
        if opened.iter().any(|o| Path::new(&place.at) == o) {
            continue;
        }
        let at = tops[place.tree].join(place.parts.join("/"));
        let mut line = format!("{} {}", place.option, neutral(&at.to_string_lossy()));
        if let Some(to) = &place.link_to {
            line.push_str(" -> ");
            line.push_str(&neutral(to));
        }
        lines.insert(line);
    }
    Ok(lines.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Writes `plan` into this start's runtime folder `own` and locks it, then
/// compares it with the plan of every other start of the app (named
/// `name`) in the app's runtime folder `base` that runs or is being
/// prepared: one that holds the lock on its plan, or whose launch holds its
/// `running.lock`. One with another plan stops this start with
/// [`OTHER_COPY_RUNNING`], naming that copy by the process of SAM that
/// started it (the process number its folder `l<process>-<n>` names, which
/// holds the lock), and saying to close it first. Never waits. A start that
/// has not written its plan yet (still being prepared, or started by an
/// older SAM) is not compared here, nor is a folder whose process ended; a
/// plan that cannot be read counts as another. Returns the lock, which the
/// caller holds until the start has ended.
pub(crate) fn share_with_running(
    base: &Path,
    own: &Path,
    plan: &str,
    name: &str,
) -> Result<fs::File> {
    let held = write_held(own, plan)?;
    let Ok(entries) = fs::read_dir(base) else {
        return Ok(held);
    };
    for e in entries.flatten() {
        let at = e.path();
        if at == own {
            continue;
        }
        let Some(pid) = crate::launch::launch_dir_pid(&e.file_name().to_string_lossy()) else {
            continue;
        };
        let runs = crate::launch::lock_held(&at.join(RECORD))
            || crate::launch::lock_held(&at.join("running.lock"));
        if !runs {
            continue;
        }
        let theirs = match read_record(&at.join(RECORD)) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(_) => String::new(),
        };
        if theirs != plan {
            return Err(sam_core::error::CodedError::new(
                OTHER_COPY_RUNNING,
                sam_core::i18n::trf(
                    "SAM did not start {app}: a copy of it is running or being started (by SAM's process {process}) whose sandbox shows the folders of this computer differently than this start would, for example because its settings changed since. Close that copy first, then start {app} again.",
                    &[
                        ("app", &sam_core::util::display_safe(name, 80)),
                        ("process", &pid.to_string()),
                    ],
                ),
            )
            .into());
        }
    }
    Ok(held)
}

/// Writes `plan` as this start's plan in its runtime folder `own`: into a
/// new file first, locked (exclusive) before it gets its name, so whenever
/// the plan is there under its name, its lock is held. Returns the open
/// file, whose lock lasts as long as it stays open in this process (it is
/// not passed on to the programs SAM starts).
fn write_held(own: &Path, plan: &str) -> Result<fs::File> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let unfinished = own.join(format!("{RECORD}.new"));
    let mut f = fs::File::create(&unfinished)?;
    f.write_all(plan.as_bytes())?;
    // SAFETY: `f` is an open file; flock only takes its descriptor. Nobody
    // else has this new file, so the lock is taken at once.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    fs::rename(&unfinished, own.join(RECORD))?;
    Ok(f)
}

/// The plan written at `path`, never through a link: `None` when there is
/// none yet.
fn read_record(path: &Path) -> std::io::Result<Option<String>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    /// Two plans differ in a cover of a place in a folder the app can
    /// write, and in nothing that makes no place there; the start's own
    /// runtime folder, a file opened with the start and a tree inside the
    /// app's runtime folder do not count.
    #[test]
    fn the_plan_holds_the_places_in_the_trees_and_nothing_else() {
        let tops = [PathBuf::from("/data/homes/app"), PathBuf::from("/home/u")];
        let own = Path::new("/run/user/1000/sam/app/l1-0");
        let sams = Path::new("/run/user/1000/sam/app");
        let base = words(&[
            "--bind",
            "/home/u",
            "/home/u",
            "--bind",
            "/home/u/doc.txt",
            "/home/u/doc.txt",
            "--bind",
            "/run/user/1000/sam/app/l1-0/x",
            "/home/u/.x",
        ]);
        let plan = |args: &[String], opened: &[PathBuf], own: &Path| {
            plan_of(args, &tops, opened, own, sams).unwrap()
        };
        let opened = [PathBuf::from("/home/u/doc.txt")];
        let first = plan(&base, &opened, own);
        assert_eq!(
            first, "--bind /home/u/.x\ntree /data/homes/app\ntree /home/u",
            "the opened file is no part of it"
        );
        // Another start: its own runtime folder, another file opened,
        // another variable: the same plan.
        let mut other = base.clone();
        other[4] = "/home/u/other.txt".into();
        other[5] = "/home/u/other.txt".into();
        other[7] = "/run/user/1000/sam/app/l2-0/x".into();
        other.extend(words(&["--setenv", "A", "1"]));
        assert_eq!(
            plan(
                &other,
                &[PathBuf::from("/home/u/other.txt")],
                Path::new("/run/user/1000/sam/app/l2-0")
            ),
            first
        );
        // A place hidden in the writable home: another plan.
        let mut hidden = base.clone();
        hidden.extend(words(&["--tmpfs", "/home/u/.ssh"]));
        let second = plan(&hidden, &opened, own);
        assert_ne!(second, first);
        assert!(second.contains("--tmpfs /home/u/.ssh"), "{second}");
        // A link Bubblewrap makes there, with a target in the start's own
        // folder, reads that folder as `<start>`.
        let mut link = base.clone();
        link.extend(words(&[
            "--symlink",
            "/run/user/1000/sam/app/l1-0/y",
            "/home/u/.y",
        ]));
        assert!(
            plan(&link, &opened, own).contains("--symlink /home/u/.y -> <start>/y"),
            "{}",
            plan(&link, &opened, own)
        );
        // A tree of the app's runtime folder is none of the plan.
        let tops_with_own = [
            PathBuf::from("/data/homes/app"),
            PathBuf::from("/home/u"),
            own.join("rooms"),
        ];
        assert_eq!(
            plan_of(&base, &tops_with_own, &opened, own, sams).unwrap(),
            first
        );
    }

    /// `path`, opened and locked as a running start holds its plan or its
    /// launch's `running.lock`, until the returned file is dropped.
    fn hold(path: &Path) -> fs::File {
        use std::os::fd::AsRawFd;
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap();
        // SAFETY: `f` is an open file; flock only takes its descriptor.
        let taken = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(taken, 0);
        f
    }

    /// The plan is written into the start's own folder and stays locked
    /// while its file is held; a start of the app that runs with another
    /// plan stops this one, naming it, and one with the same plan, one not
    /// yet compared and a folder of a finished start do not.
    #[test]
    fn a_running_start_with_another_plan_stops_this_one() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("app");
        let own = base.join("l3-0");
        let running = base.join(format!("l{}-9", std::process::id()));
        let finished = base.join("l999999999-0");
        for d in [&own, &running, &finished] {
            fs::create_dir_all(d).unwrap();
        }
        // Not compared yet: no plan written.
        let mine = share_with_running(&base, &own, "tree /home/u", "Krita").unwrap();
        assert_eq!(
            fs::read_to_string(own.join(RECORD)).unwrap(),
            "tree /home/u"
        );
        assert!(crate::launch::lock_held(&own.join(RECORD)));
        drop(mine);
        assert!(!crate::launch::lock_held(&own.join(RECORD)));
        fs::write(finished.join(RECORD), "another").unwrap();
        fs::write(running.join(RECORD), "tree /home/u").unwrap();
        let copy = hold(&running.join(RECORD));
        share_with_running(&base, &own, "tree /home/u", "Krita").unwrap();
        fs::write(running.join(RECORD), "tree /home/u\n--tmpfs /home/u/.ssh").unwrap();
        let e = share_with_running(&base, &own, "tree /home/u", "Krita").unwrap_err();
        assert_eq!(sam_core::error::code_of(&e), Some(OTHER_COPY_RUNNING));
        let message = format!("{e:#}");
        assert!(
            message.starts_with("SAM did not start Krita: ")
                && message.contains(&format!("SAM's process {}", std::process::id()))
                && message.contains("Close that copy first"),
            "{message}"
        );
        // Its sandbox running, the copy's launch holds `running.lock`: a
        // plan that is a link then counts as another.
        drop(copy);
        let launch = hold(&running.join("running.lock"));
        fs::remove_file(running.join(RECORD)).unwrap();
        std::os::unix::fs::symlink(own.join(RECORD), running.join(RECORD)).unwrap();
        let e = share_with_running(&base, &own, "tree /home/u", "Krita").unwrap_err();
        assert_eq!(sam_core::error::code_of(&e), Some(OTHER_COPY_RUNNING));
        drop(launch);
        share_with_running(&base, &own, "tree /home/u", "Krita").unwrap();
    }

    /// A start folder a killed SAM left behind, with another plan, never
    /// stops a start, also when its process number now belongs to another
    /// process (here 1, the system's first process, which always runs):
    /// nothing holds its locks, and a start counts only while it holds one,
    /// never by its process number.
    #[test]
    fn a_plan_left_by_a_killed_sam_stops_no_start_when_its_number_is_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("app");
        let own = base.join("l3-0");
        let left = base.join("l1-5");
        for d in [&own, &left] {
            fs::create_dir_all(d).unwrap();
        }
        assert!(Path::new("/proc/1").exists(), "process 1 runs");
        fs::write(left.join(RECORD), "tree /home/u\n--tmpfs /home/u/.ssh").unwrap();
        fs::write(left.join("running.lock"), "").unwrap();
        share_with_running(&base, &own, "tree /home/u", "Krita")
            .unwrap_or_else(|e| panic!("a folder left by a killed SAM stopped the start: {e:#}"));
    }
}
