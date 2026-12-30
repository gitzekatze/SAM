// The signs that say how a setting stands, and the small picture beside each name. Each
// sign has a shape of its own, so that nothing depends on its colour alone, and what it
// means stands in words below the list. A screen reader hears neither: the line says it.
//
// The window draws them itself, as each is a few lines, in up to three colours of its own:
// the oldest toolkit that SAM takes recolours only what an icon fills, and only in the
// text's colour and three of its style's. They grow with the text (sam.css), and follow
// the light and the dark style.

use adw::prelude::*;
use adw::{gdk, gtk};
use gtk::gsk;

// How a setting stands. The one that gives the app the most is the last: a folded area and
// the sentence above the list have the highest one of their settings. The first is no such
// sign: it stands behind the name of a setting that the person changed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sign {
    Changed,
    Off,
    Refused,
    Reads,
    On,
    Unknown,
    Twice,
    Dangerous,
}

// In the order in which the words below the list explain them.
pub const LEGEND: [Sign; 8] = [
    Sign::Off,
    Sign::On,
    Sign::Reads,
    Sign::Twice,
    Sign::Dangerous,
    Sign::Refused,
    Sign::Unknown,
    Sign::Changed,
];

// A shape on a field of 16 by 16, how wide its line is, or 0 for a filled one, and its
// colour in the light and in the dark style. Without one it has the colour of the text.
type Shape = (&'static str, f64, Option<[&'static str; 2]>);

const GREEN: Option<[&str; 2]> = Some(["#26a269", "#3ecb86"]);
const GREY: Option<[&str; 2]> = Some(["#7b7b84", "#92929b"]);
const BROWN: Option<[&str; 2]> = Some(["#3a2900", "#3a2900"]);

impl Sign {
    // What it means, for the legend.
    pub fn says(self) -> &'static str {
        match self {
            Sign::Off => "Off",
            Sign::On => "On",
            Sign::Reads => "On, only reads",
            Sign::Twice => "On, Think twice",
            Sign::Dangerous => "On, Dangerous",
            Sign::Refused => "SAM refuses this folder",
            Sign::Unknown => "The window does not know SAM's answer",
            Sign::Changed => "Changed by you",
        }
    }

    pub fn draw(self) -> gtk::DrawingArea {
        drawn(match self {
            Sign::Off => &[("M9.7 8a1.7 1.7 0 1 1-3.4 0 1.7 1.7 0 0 1 3.4 0z", 0.0, GREY)],
            Sign::On => &[
                (
                    "M15.2 8a7.2 7.2 0 1 1-14.4 0 7.2 7.2 0 0 1 14.4 0z",
                    0.0,
                    GREEN,
                ),
                ("M4.6 8.3l2.3 2.4 4.5-5", 1.9, Some(["#ffffff", "#06301c"])),
            ],
            Sign::Reads => &[(RING, 1.7, GREEN), ("M4.9 8.3l2.1 2.2 4.1-4.6", 1.7, GREEN)],
            Sign::Twice => &[
                ("M8 1.5L15 14H1z", 0.0, Some(["#f0b000", "#f5c211"])),
                ("M8 1.5L15 14H1z", 1.2, Some(["#7d5800", "#f5c211"])),
                ("M8 5.8v4", 1.7, BROWN),
                ("M8 12h0.01", 2.0, BROWN),
            ],
            Sign::Dangerous => &[
                (OCTAGON, 0.0, Some(["#c01c28", "#ff6b70"])),
                (OCTAGON, 1.0, Some(["#8e0f19", "#ff6b70"])),
                (
                    "M5.4 5.4l5.2 5.2M10.6 5.4l-5.2 5.2",
                    1.9,
                    Some(["#ffffff", "#330004"]),
                ),
            ],
            Sign::Refused => &[(RING, 1.7, GREY), ("M4.9 8h6.2", 1.7, GREY)],
            Sign::Unknown => &[
                (RING, 1.7, GREY),
                (
                    "M6.2 6.5a1.8 1.8 0 1 1 2.7 1.5c-.6.3-.9.6-.9 1.2M8 11.5h0.01",
                    1.5,
                    GREY,
                ),
            ],
            Sign::Changed => &[(
                "M11.3 1.3l3.4 3.4L13 6.4 9.6 3zM8.7 3.9l3.4 3.4-7 7L1 15l.7-4.1z",
                0.0,
                Some(["#3584e4", "#78aeed"]),
            )],
        })
    }
}

const RING: &str = "M14.4 8a6.4 6.4 0 1 1-12.8 0 6.4 6.4 0 0 1 12.8 0z";
const OCTAGON: &str = "M5.1 1h5.8L15 5.1v5.8L10.9 15H5.1L1 10.9V5.1z";

// The picture of the setting `key`. One that the window does not know has a box, so that
// a new setting of SAM's needs nothing here to be shown.
pub fn picture(key: &str) -> gtk::DrawingArea {
    let known = PICTURES.iter().find(|one| key.starts_with(one.0));
    let picture = drawn(known.map_or(&BOX, |one| &one.1));
    picture.add_css_class("sam-dim");
    picture
}

const fn line(path: &'static str) -> [Shape; 1] {
    [(path, 1.4, None)]
}

const BOX: [Shape; 1] = line("M8 1.5l6 3v7l-6 3-6-3v-7zM2 4.5l6 3 6-3M8 7.5v7");
const PROMPT: [Shape; 1] = line("M1.5 2.5h13v11h-13zM4 6l2.2 2L4 10M8 10.5h4");
const KEYS: [Shape; 1] = line("M1.5 4h13v8h-13zM4 6.7h.1M6.7 6.7h.1M9.3 6.7h.1M12 6.7h.1M5 9.5h6");
const OPEN: [Shape; 1] = line("M1.8 12.8V3.5h4l1.5 1.7h5.5v2M1.8 12.8l2-5.6h10.7l-2 5.6z");
const SCREEN: [Shape; 1] = line("M1.5 2.5h13V11h-13zM5.5 14h5M8 11v3");

// Each by how a setting's key begins. "folder:" alone is the line that adds one.
const PICTURES: [(&str, [Shape; 1]); 27] = [
    (
        "network.",
        line(
            "M14.2 8a6.2 6.2 0 1 1-12.4 0 6.2 6.2 0 0 1 12.4 0zM1.8 8h12.4M8 1.8c2.2 2 2.8 4 2.8 \
             6.2s-.6 4.2-2.8 6.2M8 1.8c-2.2 2-2.8 4-2.8 6.2s.6 4.2 2.8 6.2",
        ),
    ),
    (
        "desktop.links_unasked",
        line(
            "M6.5 9.5l3-3M7 4.5l1.3-1.3a3 3 0 0 1 4.3 4.3l-1.3 1.3M9 11.5l-1.3 1.3a3 3 0 0 \
             1-4.3-4.3l1.3-1.3",
        ),
    ),
    (
        "desktop.ssh_agent",
        line("M8 10.5a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM7.2 8.3L13.5 2M11 4.5l2 2"),
    ),
    ("desktop.show_in_folder", OPEN),
    (
        "desktop.sound",
        line("M2 6v4h2.5L8 13V3L4.5 6zM10.5 5.8a3 3 0 0 1 0 4.4M12.3 3.8a6 6 0 0 1 0 8.4"),
    ),
    (
        "devices.camera",
        line("M1.5 4.5h9v7h-9zM10.5 7.2l4-2.2v6l-4-2.2"),
    ),
    ("desktop.screen_sharing", SCREEN),
    ("desktop.x11", KEYS),
    (
        "files.user_folders.documents",
        line("M3.5 1.5h6l3 3v10h-9zM5.8 7.5h4.4M5.8 10.3h4.4"),
    ),
    (
        "files.user_folders.downloads",
        line("M8 2v8M4.8 7L8 10.2 11.2 7M2.5 13.5h11"),
    ),
    (
        "files.user_folders.pictures",
        line("M1.8 2.8h12.4v10.4H1.8zM2 11.5l3.5-3.8 3 3 2-2 3.5 3.3M10.5 5.5h.1"),
    ),
    (
        "files.user_folders.music",
        line(
            "M6 12.3V3l7-1.3V11M6 12.3a2 2 0 1 1-4 0 2 2 0 0 1 4 0zM13 11a2 2 0 1 1-4 0 2 2 0 0 1 \
             4 0z",
        ),
    ),
    (
        "files.user_folders.videos",
        line("M1.8 2.8h12.4v10.4H1.8zM6.5 5.7v4.6L10.3 8z"),
    ),
    ("files.user_folders.desktop", SCREEN),
    ("files.opened_files", OPEN),
    (
        "desktop.saved_logins",
        line("M3.5 7h9v7h-9zM5.3 7V4.7a2.7 2.7 0 0 1 5.4 0V7"),
    ),
    ("desktop.wayland", line("M1.5 2.5h13v11h-13zM1.5 5.5h13")),
    (
        "desktop.gpu",
        line("M4 4h8v8H4zM6 1.5V4M10 1.5V4M6 12v2.5M10 12v2.5M1.5 6H4M1.5 10H4M12 6h2.5M12 10h2.5"),
    ),
    (
        "devices.game_controllers",
        line(
            "M4.5 4.5h7a3 3 0 0 1 3 3v2a2.5 2.5 0 0 1-4.6 1.3H6.1A2.5 2.5 0 0 1 1.5 9.5v-2a3 3 0 \
             0 1 3-3zM5 6.2v2M4 7.2h2M11 7.2h.1",
        ),
    ),
    (
        "desktop.dbus",
        line("M3.5 11.5c1-1 1-2 1-4a3.5 3.5 0 0 1 7 0c0 2 0 3 1 4zM6.7 13.8h2.6"),
    ),
    ("desktop.media_keys", line("M2 4l5 4-5 4zM8.5 4l5 4-5 4z")),
    ("desktop.input_method", KEYS),
    (
        "files.all_of_usr",
        line("M2 3.5h12v3.7H2zM2 8.8h12v3.7H2zM4.5 5.3h.1M4.5 10.7h.1"),
    ),
    ("launch.", PROMPT),
    ("variable:", PROMPT),
    ("folder:/", line("M1.8 12.8V3.5h4l1.5 1.7h6.9v7.6z")),
    ("folder:", line("M8 3v10M3 8h10")),
];

fn drawn(shapes: &'static [Shape]) -> gtk::DrawingArea {
    let area = gtk::DrawingArea::builder()
        .accessible_role(gtk::AccessibleRole::Presentation)
        .css_classes(["sam-sign"])
        .valign(gtk::Align::Center)
        .build();
    area.set_draw_func(move |area, to, width, _| {
        let dark = adw::StyleManager::default().is_dark();
        to.scale(f64::from(width) / 16.0, f64::from(width) / 16.0);
        to.set_line_cap(gtk::cairo::LineCap::Round);
        to.set_line_join(gtk::cairo::LineJoin::Round);
        for (path, wide, colours) in shapes {
            let colour = colours.and_then(|both| gdk::RGBA::parse(both[usize::from(dark)]).ok());
            to.set_source_color(&colour.unwrap_or_else(|| area.color()));
            if let Ok(path) = gsk::Path::parse(path) {
                path.to_cairo(to);
            }
            to.set_line_width(*wide);
            // It fails only where the toolkit has no memory, and then nothing is drawn.
            let _ = if *wide > 0.0 { to.stroke() } else { to.fill() };
        }
    });
    area
}
