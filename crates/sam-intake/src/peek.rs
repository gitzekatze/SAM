//! Read an AppImage's name, description and icon **without** unpacking or
//! running it. Used by the overview, which lists AppImages before any of
//! them is sandboxed.
//!
//! Only Type 2 (SquashFS) images are read: the directory table plus the
//! top-level desktop file and one icon. Type 1 images fall back to the
//! file name.

use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use backhand::{FilesystemReader, InnerNode};
use sam_core::model::AppImageMetadata;
use sam_core::AppImageType;
use sam_detect::appimage::inspect;

use crate::metadata::{
    choose_desktop_file, icon_candidates, metadata_from_desktop, safe_icon, IconFormat,
    MAX_ICON_BYTES,
};

const MAX_DESKTOP: u64 = 256 * 1024;
/// How long reading one AppImage's name and icon may take in its sandbox.
const PEEK_SECONDS: u64 = 15;
/// How much memory the sandbox that reads it may use.
const PEEK_MEMORY: u64 = 1024 * 1024 * 1024;

pub struct Peek {
    pub metadata: AppImageMetadata,
    pub icon: Option<(Vec<u8>, IconFormat)>,
}

pub fn peek(path: &Path) -> Result<Peek> {
    // The SquashFS reader may panic on a damaged or hostile image instead of
    // returning an error (found by tests/fuzz.rs). SAM reads names and icons
    // in its own process for every AppImage in the searched folders, so one
    // such file must not take down the whole list: treat it as unreadable.
    std::panic::catch_unwind(|| peek_unguarded(path)).unwrap_or_else(|_| {
        Err(anyhow!(
            "{}",
            sam_core::i18n::tr(
                "the AppImage's SquashFS image is damaged, so SAM cannot read its name and icon"
            )
        ))
    })
}

/// [`peek`] without its guard against panics of the SquashFS reader: for the
/// fuzz tests, which must see every panic to tell SAM's own from the
/// reader's (audit: the guard hid them from the tests).
#[doc(hidden)]
pub fn peek_unguarded(path: &Path) -> Result<Peek> {
    let info = inspect(path)?;
    // Names and icons are read from SquashFS only; DwarFS images show their
    // file name until they are unpacked.
    if info.kind != AppImageType::Type2
        || info.payload != sam_detect::appimage::PayloadFormat::Squashfs
    {
        return Ok(Peek {
            metadata: AppImageMetadata::default(),
            icon: None,
        });
    }
    let offset = info.payload_offset.context(sam_core::i18n::tr(
        "the app image inside the AppImage was not found",
    ))?;
    let reader = BufReader::new(std::fs::File::open(path)?);
    let sqfs =
        FilesystemReader::from_reader_with_offset(reader, offset).map_err(|e| anyhow!("{e}"))?;

    // Index the directory table: image path (relative, no leading `/`) -> node.
    let mut index = HashMap::new();
    for (i, node) in sqfs.files().enumerate() {
        if let Some(rel) = relative(&node.fullpath) {
            index.insert(rel, i);
        }
    }
    let nodes: Vec<_> = sqfs.files().collect();

    // Follow symlinks inside the image (a few hops, never outside it).
    let resolve = |start: &Path| -> Option<usize> {
        let mut cur = start.to_path_buf();
        for _ in 0..8 {
            let i = *index.get(&cur)?;
            match &nodes[i].inner {
                InnerNode::Symlink(s) => {
                    let base = if s.link.is_absolute() {
                        PathBuf::new()
                    } else {
                        cur.parent().unwrap_or(Path::new("")).to_path_buf()
                    };
                    cur = normalize(&base.join(&s.link))?;
                }
                InnerNode::File(_) => return Some(i),
                _ => return None,
            }
        }
        None
    };
    let read = |i: usize, max: u64| -> Option<Vec<u8>> {
        let InnerNode::File(f) = &nodes[i].inner else {
            return None;
        };
        let mut buf = Vec::new();
        sqfs.file(f)
            .reader()
            .take(max + 1)
            .read_to_end(&mut buf)
            .ok()?;
        (buf.len() as u64 <= max).then_some(buf)
    };

    // The same desktop file the unpacked app will use (audit I-F8).
    let metadata = choose_desktop_file(index.keys().cloned(), |rel| resolve(rel).is_some())
        .and_then(|rel| Some((resolve(&rel)?, rel)))
        .and_then(|(i, rel)| {
            Some(metadata_from_desktop(
                &String::from_utf8_lossy(&read(i, MAX_DESKTOP)?),
                &rel.display().to_string(),
            ))
        })
        .unwrap_or_default();

    let icon = icon_candidates(&metadata.icon_name)
        .iter()
        .filter_map(|rel| resolve(rel))
        .filter_map(|i| read(i, MAX_ICON_BYTES as u64))
        .find_map(|data| safe_icon(&data).map(|fmt| (data, fmt)));
    Ok(Peek { metadata, icon })
}

/// What the sandboxed reader hands back: one line of JSON, then the icon.
#[derive(serde::Serialize, serde::Deserialize)]
struct PeekFile {
    metadata: AppImageMetadata,
    icon: Option<String>,
}

/// The most the reader's line of JSON may hold.
const MAX_ANSWER_JSON: usize = 64 * 1024;

/// Entry point of `sam-jail dev peek FILE` (runs inside the sandbox, which
/// has no writable folder): reads `file` and answers on `out`, SAM's
/// standard output, with one line of JSON and then the icon's bytes.
/// Only SAM reads this answer, through a pipe; when `out` is a terminal
/// (`to_terminal`), nothing is written, since the icon's bytes come from
/// the AppImage and could hold the terminal's control sequences (review of
/// #229, S5).
pub fn peek_entry(file: &Path, out: &mut impl std::io::Write, to_terminal: bool) -> Result<()> {
    if to_terminal {
        return Err(anyhow!(
            "{}",
            sam_core::i18n::tr(
                "SAM writes the preview's answer only to a program reading it, never to a terminal"
            )
        ));
    }
    let p = peek(file)?;
    let (icon, data) = match p.icon {
        Some((data, fmt)) => (Some(fmt.ext().to_string()), data),
        None => (None, Vec::new()),
    };
    // serde_json writes a line break inside a text as `\n`, so the first
    // line break ends the JSON.
    let mut answer = serde_json::to_vec(&PeekFile {
        metadata: p.metadata,
        icon,
    })?;
    answer.push(b'\n');
    answer.extend_from_slice(&data);
    out.write_all(&answer)?;
    out.flush()?;
    Ok(())
}

/// The reader's answer as SAM takes it: at most [`MAX_ANSWER_JSON`] bytes
/// of JSON up to the first line break, then an icon of at most
/// [`MAX_ICON_BYTES`]. Everything in it is cleaned as the desktop file of
/// an unpacked app is ([`crate::metadata::clean_metadata`]), and the icon
/// is checked again; an icon that is too large or unsafe is dropped.
fn take_answer(answer: &[u8]) -> Result<Peek> {
    let end = answer
        .iter()
        .take(MAX_ANSWER_JSON + 1)
        .position(|b| *b == b'\n')
        .ok_or_else(unreadable)?;
    let reply: PeekFile = serde_json::from_slice(&answer[..end]).map_err(|_| unreadable())?;
    let data = &answer[end + 1..];
    let icon = reply
        .icon
        .filter(|_| !data.is_empty() && data.len() <= MAX_ICON_BYTES)
        .and_then(|_| safe_icon(data).map(|fmt| (data.to_vec(), fmt)));
    Ok(Peek {
        metadata: crate::metadata::clean_metadata(reply.metadata),
        icon,
    })
}

/// Reads an AppImage's name and icon like [`peek`], but inside the sandbox
/// SAM unpacks in: no network, nothing of the home, no writable folder, the
/// unpack sandboxes' syscall filter, at most [`PEEK_SECONDS`] and
/// [`PEEK_MEMORY`]. The overview reads every AppImage in the scanned
/// folders before anyone agreed to anything; a crafted image that makes the
/// reader run out of memory, hang or crash then ends only that sandbox, not
/// SAM (audit I-F7). The reader answers on its standard output, of which
/// SAM reads at most the answer's limits and then closes it, so nothing the
/// reader writes fills a file or SAM's memory (review S5-1); what comes back
/// is cleaned and checked again here (review S5-9).
pub fn peek_isolated(iso: &crate::extract::Isolation, file: &Path) -> Result<Peek> {
    use std::os::unix::process::CommandExt;
    let mut c = crate::extract::isolated_reader(iso, file)?;
    c.arg(&iso.self_exe)
        .args(["dev", "peek"])
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // SAFETY: runs between fork and exec and calls only setrlimit, which
    // is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: PEEK_MEMORY,
                rlim_max: PEEK_MEMORY,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let limits = crate::normalize::Limits {
        max_seconds: PEEK_SECONDS,
        ..Default::default()
    };
    let mut child = c.spawn()?;
    let stdout = child.stdout.take().ok_or_else(unreadable)?;
    // Reading in a thread of its own keeps a reader that fills the pipe
    // from waiting on SAM until the time limit; when the thread ends, the
    // pipe closes, which ends a reader that writes on.
    let reading = std::thread::spawn(move || read_answer(stdout));
    let st = crate::extract::wait_with_timeout(child, &limits, std::time::Instant::now())?;
    let answer = reading.join().unwrap_or_default();
    if !st.success() {
        return Err(unreadable());
    }
    take_answer(&answer)
}

/// The most SAM reads of the reader's answer: the largest answer allowed
/// and one byte more, so that a larger one is seen.
const MOST_READ: usize = MAX_ANSWER_JSON + 1 + MAX_ICON_BYTES + 1;

/// Reads the reader's answer from `from`, at most [`MOST_READ`] bytes,
/// however much more the reader writes.
fn read_answer(from: impl Read) -> Vec<u8> {
    let mut answer = Vec::new();
    let _ = from.take(MOST_READ as u64).read_to_end(&mut answer);
    answer
}

fn unreadable() -> anyhow::Error {
    anyhow!(
        "{}",
        sam_core::i18n::tr("SAM could not read the AppImage's name and icon")
    )
}

fn relative(p: &Path) -> Option<PathBuf> {
    normalize(p.strip_prefix("/").unwrap_or(p))
}

/// Lexically normalize a path inside the image; `None` if it climbs out.
fn normalize(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::CurDir | Component::RootDir => {}
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit;

    /// The name and icon of an AppImage are read without unpacking or running it.
    #[test]
    fn peeks_name_and_icon_without_extracting() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("Hello.AppImage");
        let mut spec = testkit::FixtureSpec::hello("Hello");
        spec.categories = "Graphics;".into();
        testkit::build(&img, &spec).unwrap();
        let p = peek(&img).unwrap();
        assert_eq!(p.metadata.name, "Hello");
        assert_eq!(p.metadata.categories, vec!["Graphics"]);
        assert!(p.icon.is_some(), "icon via .DirIcon or the named icon");
    }

    /// The preview's answer comes from a reader a crafted image may have
    /// taken over, so it is cleaned exactly as an unpacked app's desktop
    /// file is: markup and hidden characters out, lengths capped, no path of
    /// SAM's icon cache taken (review S5-9). An answer beyond its limits is
    /// cut: a line of JSON over 64 KiB is refused, an icon over the icon
    /// limit dropped.
    #[test]
    fn the_preview_answer_is_cleaned() {
        let answer = |md: serde_json::Value, icon: &[u8]| {
            let mut a = serde_json::to_vec(&serde_json::json!({
                "metadata": md,
                "icon": if icon.is_empty() { None } else { Some("png") },
            }))
            .unwrap();
            a.push(b'\n');
            a.extend_from_slice(icon);
            a
        };
        let crafted = serde_json::json!({
            "name": "<b>Evil</b>\u{202e}gnp.exe",
            "comment": "x".repeat(3000),
            "icon_name": "icon\nname",
            "icon_path": "/etc/shadow",
            "categories": ["Game;Office", " ", "<i>", "\u{200B} Puzzle", "\u{200B}\u{202E}"],
            "mime_types": ["text/plain", "bad type;image/png"],
            "desktop_file": "../../../etc/evil.desktop",
            "exec": "app\n[Desktop Action x]",
            "version": "v\u{0}1",
            "startup_wm_class": "w<x>",
        });
        let p = take_answer(&answer(crafted.clone(), testkit::TINY_PNG)).unwrap();
        let raw: AppImageMetadata = serde_json::from_value(crafted).unwrap();
        assert_eq!(
            p.metadata,
            crate::metadata::clean_metadata(raw),
            "the answer is cleaned by the unpacked app's rule"
        );
        assert_eq!(p.metadata.name, "‹b›Evil‹/b›gnp.exe");
        assert_eq!(p.metadata.comment, format!("{}…", "x".repeat(300)));
        assert_eq!(p.metadata.icon_name, "iconname");
        assert_eq!(p.metadata.icon_path, None, "a path of SAM's icon cache");
        assert_eq!(
            p.metadata.categories,
            vec!["Game", "Office", "‹i›", "Puzzle"],
            "trimmed once the hidden characters are out; none left empty"
        );
        assert_eq!(p.metadata.mime_types, vec!["text/plain", "image/png"]);
        assert_eq!(p.metadata.desktop_file, None, "a path out of the app");
        // The desktop file's name is kept only as the reader of an
        // unpacked app picks one: a plain relative path ending in .desktop.
        let desktop_file = |f: &str| {
            crate::metadata::clean_metadata(AppImageMetadata {
                desktop_file: Some(f.to_string()),
                ..Default::default()
            })
            .desktop_file
        };
        for kept in ["org.app.desktop", "usr/share/applications/org.app.desktop"] {
            assert_eq!(desktop_file(kept).as_deref(), Some(kept));
        }
        let too_long = format!("{}.desktop", "a".repeat(250));
        for refused in [
            "/etc/org.app.desktop",
            "usr/../org.app.desktop",
            "./org.app.desktop",
            "usr//org.app.desktop",
            "org.app",
            ".desktop",
            "org\napp.desktop",
            "evil\u{202E}pot.desktop",
            too_long.as_str(),
        ] {
            assert_eq!(desktop_file(refused), None, "{refused:?} was kept");
        }
        assert_eq!(p.metadata.exec, "app[Desktop Action x]");
        assert_eq!(p.metadata.version, "v1");
        assert_eq!(p.metadata.startup_wm_class, "w‹x›");
        assert!(p.icon.is_some(), "a small, safe icon comes back");
        // Cleaning twice changes nothing, so an honest reader's answer,
        // already cleaned inside the sandbox, comes back as it was.
        assert_eq!(
            crate::metadata::clean_metadata(p.metadata.clone()),
            p.metadata
        );

        // An icon one byte over the limit is dropped; the name stays.
        let mut big = testkit::TINY_PNG.to_vec();
        big.resize(MAX_ICON_BYTES + 1, 0);
        let p = take_answer(&answer(serde_json::json!({"name": "Big"}), &big)).unwrap();
        assert_eq!(p.metadata.name, "Big");
        assert!(p.icon.is_none(), "an icon over the limit came back");

        // A line of JSON over 64 KiB is no answer.
        let long = answer(
            serde_json::json!({"name": "y".repeat(MAX_ANSWER_JSON)}),
            &[],
        );
        assert!(
            take_answer(&long).is_err(),
            "an answer over 64 KiB was read"
        );
        assert!(take_answer(b"{\"metadata\":{}}").is_err(), "no line end");
    }

    /// An answer of `json_len` bytes of JSON (the name padded to fit), a
    /// line end and `icon`.
    fn answer_of(json_len: usize, icon: &[u8]) -> Vec<u8> {
        let json = |name: &str| {
            serde_json::to_vec(&serde_json::json!({
                "metadata": {"name": name},
                "icon": "png",
            }))
            .unwrap()
        };
        let mut a = json(&"y".repeat(json_len - json("").len()));
        assert_eq!(a.len(), json_len);
        a.push(b'\n');
        a.extend_from_slice(icon);
        a
    }

    /// SAM reads the preview's answer only up to its limits: from a reader
    /// that writes without end, exactly the largest answer allowed and one
    /// byte more, never more memory than that; and the largest answer
    /// allowed, a line of 64 KiB of JSON and an icon at the icon limit,
    /// comes back whole, with its icon (review of #229, S1 and N4). At the
    /// line's edge, 64 KiB of JSON is an answer and one byte more is not.
    #[test]
    fn the_preview_reads_its_answer_up_to_the_limits() {
        let most = MAX_ANSWER_JSON + 1 + MAX_ICON_BYTES + 1;
        assert_eq!(
            read_answer(std::io::repeat(b'y')).len(),
            most,
            "a reader that writes without end"
        );

        let mut icon = testkit::TINY_PNG.to_vec();
        icon.resize(MAX_ICON_BYTES, 0);
        let largest = answer_of(MAX_ANSWER_JSON, &icon);
        let read = read_answer(&largest[..]);
        assert_eq!(read.len(), largest.len(), "the largest answer was cut");
        let p = take_answer(&read).unwrap();
        assert_eq!(p.metadata.name.chars().count(), 128 + 1, "capped name");
        let (data, fmt) = p.icon.expect("an icon at the limit comes back");
        assert_eq!((data.len(), fmt), (MAX_ICON_BYTES, IconFormat::Png));

        assert!(
            take_answer(&answer_of(MAX_ANSWER_JSON + 1, &[])).is_err(),
            "a line of JSON one byte over 64 KiB was read"
        );
    }

    /// The reader writes its answer, the icon's raw bytes included, only to
    /// a program reading it: to a terminal it writes nothing and ends with
    /// an error, since bytes from the AppImage could hold the terminal's
    /// control sequences (review of #229, S5). Through a pipe, SAM takes
    /// back what it wrote.
    #[test]
    fn the_preview_answer_is_never_written_to_a_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("Hello.AppImage");
        testkit::build(&img, &testkit::FixtureSpec::hello("Hello")).unwrap();

        let mut out = Vec::new();
        assert!(peek_entry(&img, &mut out, true).is_err());
        assert!(out.is_empty(), "the answer reached a terminal");

        peek_entry(&img, &mut out, false).unwrap();
        let p = take_answer(&out).unwrap();
        assert_eq!(p.metadata.name, "Hello");
        assert!(p.icon.is_some(), "the icon came back through the pipe");
    }

    /// Icon paths from the AppImage cannot climb out of the unpacked app.
    #[test]
    fn icon_paths_cannot_climb_out_of_the_app() {
        assert_eq!(
            normalize(Path::new("usr/../a.png")),
            Some(PathBuf::from("a.png"))
        );
        assert_eq!(normalize(Path::new("../etc/passwd")), None);
    }
}
