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
//! Each start writes its plan into its own runtime folder first, then
//! compares it with the plan of every other start of the app that runs or
//! is being prepared. Of two starts with different plans that begin at
//! once, at least one sees the other's plan; both may stop, never both run.
//! A start being prepared that has not written its plan yet compares its
//! own when it gets there. A preview runs nothing and takes no part.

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

/// Writes `plan` into this start's runtime folder `own`, then compares it
/// with the plan of every other start of the app (`app`, named `name`) in
/// the app's runtime folder `base` that runs or is being prepared: a start
/// whose launch holds its `running.lock`, or whose process still lives (as
/// [`crate::launch`] counts them). One with another plan stops this start
/// with [`OTHER_COPY_RUNNING`], naming that copy by the process of SAM that
/// started it, and saying to close it first. Never waits. A start that has
/// not written its plan yet (still being prepared, or started by an older
/// SAM) is not compared here; a plan that cannot be read counts as
/// another.
pub(crate) fn share_with_running(base: &Path, own: &Path, plan: &str, name: &str) -> Result<()> {
    let record = own.join(RECORD);
    let unfinished = own.join(format!("{RECORD}.new"));
    fs::write(&unfinished, plan)?;
    fs::rename(&unfinished, &record)?;
    let Ok(entries) = fs::read_dir(base) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let at = e.path();
        if at == own {
            continue;
        }
        let Some(pid) = crate::launch::launch_dir_pid(&e.file_name().to_string_lossy()) else {
            continue;
        };
        let runs = crate::launch::lock_held(&at.join("running.lock"))
            || Path::new(&format!("/proc/{pid}")).exists();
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
                    "SAM did not start {app}: a copy of it is still running (started by SAM's process {process}) whose sandbox shows the folders of this computer differently than this start would, for example because its settings changed since. Close that copy first, then start {app} again.",
                    &[
                        ("app", &sam_core::util::display_safe(name, 80)),
                        ("process", &pid.to_string()),
                    ],
                ),
            )
            .into());
        }
    }
    Ok(())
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

    /// The plan is written into the start's own folder; a start of the app
    /// that runs with another plan stops this one, naming it, and one with
    /// the same plan, one not yet compared and a folder of a finished
    /// start do not.
    #[test]
    fn a_running_start_with_another_plan_stops_this_one() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("app");
        let own = base.join("l1-0");
        let running = base.join(format!("l{}-9", std::process::id()));
        let finished = base.join("l999999999-0");
        for d in [&own, &running, &finished] {
            fs::create_dir_all(d).unwrap();
        }
        // Not compared yet: no plan written.
        share_with_running(&base, &own, "tree /home/u", "Krita").unwrap();
        assert_eq!(
            fs::read_to_string(own.join(RECORD)).unwrap(),
            "tree /home/u"
        );
        fs::write(finished.join(RECORD), "another").unwrap();
        fs::write(running.join(RECORD), "tree /home/u").unwrap();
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
        // A plan that is a link counts as another.
        fs::remove_file(running.join(RECORD)).unwrap();
        std::os::unix::fs::symlink(own.join(RECORD), running.join(RECORD)).unwrap();
        let e = share_with_running(&base, &own, "tree /home/u", "Krita").unwrap_err();
        assert_eq!(sam_core::error::code_of(&e), Some(OTHER_COPY_RUNNING));
    }
}
