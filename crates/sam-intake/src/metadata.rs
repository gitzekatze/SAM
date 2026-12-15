//! Desktop metadata and icon discovery.

use sam_core::util::display_safe;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use sam_core::AppImageMetadata;

use crate::normalize::safe_resolve;

/// Parse the `[Desktop Entry]` group of a .desktop file (unlocalized keys only).
pub fn parse_desktop(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut in_entry = false;
    // A byte order mark (some editors write one) hid the first line, the
    // `[Desktop Entry]` header, and with it every key (found by fuzzing).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.contains('[') {
                map.entry(k.to_string())
                    .or_insert_with(|| unescape(v.trim()));
            }
        }
    }
    map
}

fn unescape(v: &str) -> String {
    let mut out = String::new();
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_list(v: Option<&String>) -> Vec<String> {
    v.map(|s| {
        s.split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

/// Which desktop file of an app counts, by its paths inside the app:
/// the top folder first, then `usr/share/applications`, each sorted by
/// name, and the first that `resolves` to a file. The preview (from the
/// AppImage) and the unpacked app use this one rule, so the preview never
/// shows one desktop file while the unpack applies another (audit I-F8).
pub fn choose_desktop_file(
    paths: impl IntoIterator<Item = PathBuf>,
    resolves: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let dirs = [Path::new(""), Path::new("usr/share/applications")];
    let mut c: Vec<(usize, PathBuf)> = paths
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "desktop"))
        .filter_map(|p| {
            let d = dirs.iter().position(|d| p.parent() == Some(*d))?;
            Some((d, p))
        })
        .collect();
    c.sort();
    c.into_iter().map(|(_, p)| p).find(|p| resolves(p))
}

/// Locate the desktop file of an unpacked app ([`choose_desktop_file`]).
pub fn find_desktop_file(appdir: &Path) -> Option<PathBuf> {
    let mut names = Vec::new();
    for dir in [Path::new(""), Path::new("usr/share/applications")] {
        if let Ok(rd) = fs::read_dir(appdir.join(dir)) {
            names.extend(rd.flatten().map(|e| dir.join(e.file_name())));
        }
    }
    choose_desktop_file(names, |rel| {
        safe_resolve(appdir, rel).is_some_and(|p| p.is_file())
    })
}

pub fn read_metadata(appdir: &Path) -> Result<AppImageMetadata> {
    let Some(rel) = find_desktop_file(appdir) else {
        return Ok(AppImageMetadata::default());
    };
    let Some(path) = safe_resolve(appdir, &rel) else {
        return Ok(AppImageMetadata::default());
    };
    // The first 256 KiB, read as such (not the whole file first).
    let text =
        String::from_utf8_lossy(&sam_core::util::read_regular(&path, 256 * 1024)?).into_owned();
    Ok(metadata_from_desktop(&text, &rel.display().to_string()))
}

/// Metadata from the text of an AppImage's top-level desktop file.
/// `type/subtype` made of safe characters only.
fn valid_mime(t: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-._".contains(c))
    };
    t.split_once('/').is_some_and(|(a, b)| ok(a) && ok(b))
}

pub fn metadata_from_desktop(text: &str, rel: &str) -> AppImageMetadata {
    let m = parse_desktop(text);
    let get = |k: &str| m.get(k).cloned().unwrap_or_default();
    clean_metadata(AppImageMetadata {
        name: get("Name"),
        comment: m
            .get("Comment")
            .or_else(|| m.get("GenericName"))
            .cloned()
            .unwrap_or_default(),
        icon_name: get("Icon"),
        icon_path: None,
        categories: split_list(m.get("Categories")),
        mime_types: split_list(m.get("MimeType")),
        desktop_file: Some(rel.to_string()),
        exec: get("Exec"),
        version: get("X-AppImage-Version"),
        terminal: m
            .get("Terminal")
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        startup_wm_class: get("StartupWMClass"),
    })
}

/// Everything in `md` comes from an untrusted AppImage: markup and control
/// characters neutralized and lengths capped before it is stored or shown
/// anywhere. One rule for the desktop file of an unpacked app
/// ([`metadata_from_desktop`]) and for the preview's answer, which a
/// crafted image may have made its reader write (review S5-9). Applying
/// it twice changes nothing: a category is trimmed again once its hidden
/// characters are gone, and one left empty is dropped. SAM's icon cache
/// path is never taken from it, and the desktop file's name only when it is
/// a plain relative path ([`plain_desktop_file`]).
pub fn clean_metadata(md: AppImageMetadata) -> AppImageMetadata {
    let list = |items: &[String]| -> Vec<String> {
        items
            .iter()
            .flat_map(|s| s.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    };
    AppImageMetadata {
        name: display_safe(&md.name, 128),
        comment: display_safe(&md.comment, 300),
        icon_name: md
            .icon_name
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect(),
        icon_path: None,
        categories: list(&md.categories)
            .iter()
            .take(32)
            .map(|c| display_safe(c, 64).trim().to_string())
            .filter(|c| !c.is_empty())
            .collect(),
        mime_types: list(&md.mime_types)
            .into_iter()
            .take(256)
            .filter(|t| valid_mime(t))
            .collect(),
        desktop_file: md.desktop_file.filter(|f| plain_desktop_file(f)),
        exec: display_safe(&md.exec, 512),
        version: display_safe(&md.version, 64),
        terminal: md.terminal,
        startup_wm_class: display_safe(&md.startup_wm_class, 128),
    }
}

/// Whether `f` names a desktop file as [`choose_desktop_file`] picks one:
/// a relative path inside the app of at most 256 characters, with no
/// hidden characters, no `.` or `..` part, ending in `.desktop`. The
/// preview's answer may carry anything here (review of #229, N2).
fn plain_desktop_file(f: &str) -> bool {
    f.chars().count() <= 256
        && !f.chars().any(sam_core::util::is_hidden)
        && f.rsplit('/')
            .next()
            .is_some_and(|name| name.len() > ".desktop".len() && name.ends_with(".desktop"))
        && f.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub use sam_core::icon::{safe_icon, sniff_icon, IconFormat, MAX_ICON_BYTES};

/// Where an AppDir may keep the icon named in its desktop file, best first.
pub fn icon_candidates(icon_name: &str) -> Vec<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    let name = Path::new(icon_name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !name.is_empty() {
        cands.push(PathBuf::from(&name));
        for ext in ["png", "svg", "svgz", "xpm"] {
            cands.push(PathBuf::from(format!("{name}.{ext}")));
        }
        for size in [
            "512x512", "256x256", "scalable", "192x192", "128x128", "96x96", "64x64", "48x48",
            "32x32",
        ] {
            for ext in ["png", "svg"] {
                cands.push(PathBuf::from(format!(
                    "usr/share/icons/hicolor/{size}/apps/{name}.{ext}"
                )));
            }
        }
        for ext in ["png", "svg", "xpm"] {
            cands.push(PathBuf::from(format!("usr/share/pixmaps/{name}.{ext}")));
        }
    }
    cands.push(PathBuf::from(".DirIcon"));
    cands
}

/// Find the best icon inside the AppDir.
pub fn find_icon(appdir: &Path, icon_name: &str) -> Option<(PathBuf, IconFormat)> {
    for rel in icon_candidates(icon_name) {
        let Some(p) = safe_resolve(appdir, &rel) else {
            continue;
        };
        // One byte more than an icon may have: safe_icon refuses it then.
        let Ok(data) = sam_core::util::read_regular(&p, MAX_ICON_BYTES as u64 + 1) else {
            continue;
        };
        if let Some(fmt) = safe_icon(&data) {
            return Some((p, fmt));
        }
    }
    None
}

/// Copy the icon into SAM's caches. Returns the cached icon path.
pub fn cache_icon(
    appdir: &Path,
    icon_name: &str,
    id: &str,
    icons_dir: &Path,
    extraction_root: &Path,
) -> Result<Option<PathBuf>> {
    let Some((src, fmt)) = find_icon(appdir, icon_name) else {
        return Ok(None);
    };
    fs::create_dir_all(icons_dir)?;
    // Remove stale icons with other extensions.
    for ext in ["png", "svg", "xpm"] {
        let _ = fs::remove_file(icons_dir.join(format!("sam-{id}.{ext}")));
    }
    let dest = icons_dir.join(format!("sam-{id}.{}", fmt.ext()));
    fs::copy(&src, &dest)?;
    if let Ok(data) = fs::read(&src) {
        let _ =
            sam_core::util::write_new(&extraction_root.join(format!("icon.{}", fmt.ext())), &data);
    }
    Ok(Some(dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A desktop file that starts with a byte order mark keeps its keys
    /// (found by fuzzing: the mark hid the `[Desktop Entry]` line).
    #[test]
    fn a_byte_order_mark_does_not_hide_the_desktop_entry() {
        let m = parse_desktop("\u{feff}[Desktop Entry]\r\nName=App\r\nIcon=app\r\n");
        assert_eq!(m.get("Name").map(String::as_str), Some("App"));
        assert_eq!(m.get("Icon").map(String::as_str), Some("app"));
    }

    /// The preview and the unpacked app take the same desktop file: the
    /// top folder before `usr/share/applications`, each by name, and the
    /// first that leads to a file (audit I-F8: the preview gave up at a
    /// broken first one, the unpack took the next).
    #[test]
    fn preview_and_unpack_take_the_same_desktop_file() {
        let p = |s: &str| PathBuf::from(s);
        let names = vec![
            p("usr/share/applications/a.desktop"),
            p("z.desktop"),
            p("b.desktop"),
            p("deep/c.desktop"),
            p("AppRun"),
        ];
        assert_eq!(
            choose_desktop_file(names.clone(), |_| true),
            Some(p("b.desktop"))
        );
        assert_eq!(
            choose_desktop_file(names.clone(), |r| r != Path::new("b.desktop")),
            Some(p("z.desktop"))
        );
        assert_eq!(
            choose_desktop_file(names.clone(), |r| r.starts_with("usr")),
            Some(p("usr/share/applications/a.desktop"))
        );
        assert_eq!(choose_desktop_file(names, |r| r.starts_with("deep")), None);
    }

    /// The desktop file inside an AppImage is read with name, translations, categories and file types.
    #[test]
    fn the_desktop_file_inside_an_appimage_is_read() {
        let t = "[Desktop Entry]\nName=Krita\nName[de]=Krita DE\nComment=Digital painting\nIcon=krita\nExec=krita %F\nCategories=Graphics;2DGraphics;\nMimeType=image/png;\n[Desktop Action new]\nName=New\n";
        let m = parse_desktop(t);
        assert_eq!(m["Name"], "Krita");
        assert_eq!(m["Exec"], "krita %F");
        assert_eq!(
            split_list(m.get("Categories")),
            vec!["Graphics", "2DGraphics"]
        );
    }

    /// Name, icon and categories are read from the unpacked app.
    #[test]
    fn reads_metadata_and_icon() {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("hello.desktop"),
            "[Desktop Entry]\nName=Hello\nIcon=hello\nExec=hello\nCategories=Utility;\n",
        )
        .unwrap();
        fs::write(d.path().join("hello.png"), crate::testkit::TINY_PNG).unwrap();
        let md = read_metadata(d.path()).unwrap();
        assert_eq!(md.name, "Hello");
        assert_eq!(md.categories, vec!["Utility"]);
        let (p, fmt) = find_icon(d.path(), "hello").unwrap();
        assert_eq!(fmt, IconFormat::Png);
        assert!(p.ends_with("hello.png"));
    }

    /// The app's icon is copied for SAM's menu entry and next to the unpacked
    /// app, replacing an older icon of another format, and never written
    /// through a link planted in the app's folder (audit I-F2). Without an
    /// icon nothing is copied.
    #[test]
    fn the_icon_is_cached_and_never_written_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        let appdir = d.path().join("AppDir");
        let icons = d.path().join("icons");
        let root = d.path().join("root");
        fs::create_dir_all(&appdir).unwrap();
        fs::create_dir_all(&icons).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(appdir.join("hello.png"), crate::testkit::TINY_PNG).unwrap();
        fs::write(icons.join("sam-app-1.svg"), "<svg/>").unwrap();
        let victim = d.path().join("victim");
        fs::write(&victim, "the person's file").unwrap();
        std::os::unix::fs::symlink(&victim, root.join("icon.png")).unwrap();

        let cached = cache_icon(&appdir, "hello", "app-1", &icons, &root)
            .unwrap()
            .unwrap();
        assert_eq!(cached, icons.join("sam-app-1.png"));
        assert_eq!(fs::read(&cached).unwrap(), crate::testkit::TINY_PNG);
        assert!(
            !icons.join("sam-app-1.svg").exists(),
            "the old icon is gone"
        );
        assert_eq!(
            fs::read(root.join("icon.png")).unwrap(),
            crate::testkit::TINY_PNG
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "the person's file");

        assert_eq!(
            cache_icon(&appdir, "missing", "app-2", &icons, &root).unwrap(),
            None
        );
    }
}
