// SPDX-License-Identifier: GPL-3.0-or-later
//! The layout of the app page's header: the app's icon, the column with its
//! name and labels, and the buttons (the trash button, Test and Launch).
//! In a wide header the buttons sit side by side; in a narrow one they sit
//! one above the other.
//!
//! The header chooses between the two from the width it is measured for,
//! not from the width it last had. Its height is therefore always that of
//! the layout it is drawn in, and its minimum width is that of the narrow
//! layout. A breakpoint that switched only while drawing let GTK measure
//! the side-by-side layout at narrow widths: the header then asked for more
//! width than its column had (a GTK warning) and got the height of the
//! wrong layout, which left a gap below it or cut off Launch.

use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// Header width (with its margins) above which the buttons may sit side
/// by side, as the window's own two-column breakpoint.
const SIDE_BY_SIDE_ABOVE: i32 = 720;
/// Space between the icon, the column and the buttons.
const GAP: i32 = 18;
/// Space between buttons side by side.
const ROW_SPACING: i32 = 8;
/// Space between buttons one above the other.
const STACK_SPACING: i32 = 6;

/// What the header's parts ask for: (width, height) of the icon, the
/// column's minimum and natural width, the width the column needs to show
/// its widest label whole, and the natural (width, height) of each visible
/// button, in order. The labels can be cut short with "…", so the column's
/// minimum is far below what it wants.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Needs {
    pub icon: (i32, i32),
    pub column_min: i32,
    pub column_nat: i32,
    pub column_want: i32,
    pub buttons: Vec<(i32, i32)>,
}

impl Needs {
    fn row_width(&self) -> i32 {
        let gaps = ROW_SPACING * (self.buttons.len() as i32 - 1).max(0);
        self.buttons.iter().map(|b| b.0).sum::<i32>() + gaps
    }

    fn stack_width(&self) -> i32 {
        self.buttons.iter().map(|b| b.0).max().unwrap_or(0)
    }

    fn buttons_width(&self, side_by_side: bool) -> i32 {
        if side_by_side {
            self.row_width()
        } else {
            self.stack_width()
        }
    }

    fn buttons_height(&self, side_by_side: bool) -> i32 {
        if side_by_side {
            self.buttons.iter().map(|b| b.1).max().unwrap_or(0)
        } else {
            let gaps = STACK_SPACING * (self.buttons.len() as i32 - 1).max(0);
            self.buttons.iter().map(|b| b.1).sum::<i32>() + gaps
        }
    }

    /// Width of everything but the column.
    fn around_column(&self, side_by_side: bool) -> i32 {
        self.icon.0 + GAP + GAP + self.buttons_width(side_by_side)
    }

    /// The narrowest the header can be: the buttons one above the other
    /// and the column at its minimum. The side-by-side buttons never count.
    pub fn min_width(&self) -> i32 {
        self.around_column(false) + self.column_min
    }

    pub fn natural_width(&self) -> i32 {
        self.around_column(true) + self.column_nat
    }

    /// Whether the buttons sit side by side at `width` (without the
    /// header's margins, which are `margins` together): only in a wide
    /// header, and only where every label of the column still fits whole
    /// beside them, whatever the texts, fonts and text size.
    pub fn side_by_side(&self, width: i32, margins: i32) -> bool {
        width + margins > SIDE_BY_SIDE_ABOVE
            && width >= self.around_column(true) + self.column_want.max(self.column_min)
    }

    /// The column's width at `width`: everything the icon and the buttons
    /// leave, never less than its minimum.
    pub fn column_width(&self, width: i32, side_by_side: bool) -> i32 {
        (width - self.around_column(side_by_side)).max(self.column_min)
    }

    /// The header's height, from the column's height at its width.
    pub fn height(&self, side_by_side: bool, column_height: i32) -> i32 {
        self.icon
            .1
            .max(column_height)
            .max(self.buttons_height(side_by_side))
    }

    /// Where each button goes at `width`: (x, y, width, height). Side by
    /// side at the right end; one above the other, all as wide as the
    /// widest, also at the right end.
    pub fn button_places(&self, width: i32, side_by_side: bool) -> Vec<(i32, i32, i32, i32)> {
        let mut x = width - self.buttons_width(side_by_side);
        let mut y = 0;
        let row_h = self.buttons_height(true);
        let stack_w = self.stack_width();
        self.buttons
            .iter()
            .map(|&(w, h)| {
                if side_by_side {
                    let place = (x, 0, w, row_h);
                    x += w + ROW_SPACING;
                    place
                } else {
                    let place = (x, y, stack_w, h);
                    y += h + STACK_SPACING;
                    place
                }
            })
            .collect()
    }
}

/// A box with this layout takes its children in this order: the icon, the
/// column, then the buttons.
pub(super) fn header_box() -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    b.set_layout_manager(Some(HeroLayout::default()));
    b
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct HeroLayout;

    #[glib::object_subclass]
    impl ObjectSubclass for HeroLayout {
        const NAME: &'static str = "SamHeroLayout";
        type Type = super::HeroLayout;
        type ParentType = gtk::LayoutManager;
    }

    impl ObjectImpl for HeroLayout {}

    /// The visible children: (icon, column, buttons).
    fn parts(w: &gtk::Widget) -> Option<(gtk::Widget, gtk::Widget, Vec<gtk::Widget>)> {
        let mut kids = Vec::new();
        let mut c = w.first_child();
        while let Some(ch) = c {
            c = ch.next_sibling();
            if ch.should_layout() {
                kids.push(ch);
            }
        }
        if kids.len() < 2 {
            return None;
        }
        let buttons = kids.split_off(2);
        let column = kids.pop()?;
        let icon = kids.pop()?;
        Some((icon, column, buttons))
    }

    fn needs(icon: &gtk::Widget, column: &gtk::Widget, buttons: &[gtk::Widget]) -> Needs {
        let nat = |w: &gtk::Widget| {
            let width = w.measure(gtk::Orientation::Horizontal, -1).1;
            (width, w.measure(gtk::Orientation::Vertical, width).1)
        };
        let (column_min, column_nat, _, _) = column.measure(gtk::Orientation::Horizontal, -1);
        Needs {
            icon: nat(icon),
            column_min,
            column_nat,
            column_want: widest_label(column),
            buttons: buttons.iter().map(nat).collect(),
        }
    }

    /// The natural width of the widest single label in the column's wrap
    /// boxes (the badges and the tags): the room it needs to show each of
    /// them whole.
    fn widest_label(column: &gtk::Widget) -> i32 {
        let mut widest = 0;
        let mut c = column.first_child();
        while let Some(ch) = c {
            c = ch.next_sibling();
            let wraps = ch
                .layout_manager()
                .is_some_and(|l| l.is::<crate::util::wrap::WrapLayout>());
            if !ch.should_layout() || !wraps {
                continue;
            }
            let mut l = ch.first_child();
            while let Some(label) = l {
                l = label.next_sibling();
                if label.should_layout() {
                    widest = widest.max(label.measure(gtk::Orientation::Horizontal, -1).1);
                }
            }
        }
        widest
    }

    fn margins(w: &gtk::Widget) -> i32 {
        w.margin_start() + w.margin_end()
    }

    impl LayoutManagerImpl for HeroLayout {
        fn request_mode(&self, _widget: &gtk::Widget) -> gtk::SizeRequestMode {
            gtk::SizeRequestMode::HeightForWidth
        }

        fn measure(
            &self,
            widget: &gtk::Widget,
            orientation: gtk::Orientation,
            for_size: i32,
        ) -> (i32, i32, i32, i32) {
            let Some((icon, column, buttons)) = parts(widget) else {
                return (0, 0, -1, -1);
            };
            let n = needs(&icon, &column, &buttons);
            if orientation == gtk::Orientation::Horizontal {
                let min = n.min_width();
                return (min, n.natural_width().max(min), -1, -1);
            }
            // Without a width (GTK asks so only for natural sizes), the
            // answer is the height at the natural width; drawing always
            // comes with a real width, measured and allocated alike.
            let width = if for_size < 0 {
                n.natural_width()
            } else {
                for_size
            };
            let side = n.side_by_side(width, margins(widget));
            let column_h = column
                .measure(gtk::Orientation::Vertical, n.column_width(width, side))
                .1;
            let h = n.height(side, column_h);
            (h, h, -1, -1)
        }

        fn allocate(&self, widget: &gtk::Widget, width: i32, height: i32, _baseline: i32) {
            let Some((icon, column, buttons)) = parts(widget) else {
                return;
            };
            let n = needs(&icon, &column, &buttons);
            let side = n.side_by_side(width, margins(widget));
            icon.size_allocate(&gtk::Allocation::new(0, 0, n.icon.0, height), -1);
            let column_w = n.column_width(width, side);
            column.size_allocate(
                &gtk::Allocation::new(n.icon.0 + GAP, 0, column_w, height),
                -1,
            );
            for (b, (x, y, w, h)) in buttons.iter().zip(n.button_places(width, side)) {
                b.size_allocate(&gtk::Allocation::new(x, y, w, h), -1);
            }
        }
    }
}

glib::wrapper! {
    pub struct HeroLayout(ObjectSubclass<imp::HeroLayout>) @extends gtk::LayoutManager;
}

impl Default for HeroLayout {
    fn default() -> Self {
        glib::Object::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Needs;

    /// The header of the CI run that failed on Ubuntu 26.04: labels cut
    /// short need about 30 px, the widest label whole 161 px; the trash
    /// button, Test and Launch.
    fn compat_header() -> Needs {
        Needs {
            icon: (64, 64),
            column_min: 30,
            column_nat: 520,
            column_want: 161,
            buttons: vec![(42, 44), (118, 44), (142, 44)],
        }
    }

    /// The app page's header never needs more width than it is given: its
    /// minimum is the layout with the buttons one above the other, and the
    /// buttons sit side by side only where every label still fits whole
    /// beside them. Guards the case of Ubuntu 26.04, where the side-by-side
    /// layout was measured at 635 px and needed 636.
    #[test]
    fn the_app_header_never_needs_more_width_than_it_is_given() {
        let margins = 48;
        for n in [
            compat_header(),
            // A long translated label or a large text size: the widest
            // label needs 400 px.
            Needs {
                column_want: 400,
                ..compat_header()
            },
            // Without the trash button (no sandbox yet).
            Needs {
                buttons: vec![(118, 44), (190, 44)],
                ..compat_header()
            },
        ] {
            // 64 + 18 + 18 + the widest button + the column's minimum.
            assert_eq!(
                n.min_width(),
                100 + n.buttons.iter().map(|b| b.0).max().unwrap() + n.column_min
            );
            for width in n.min_width()..1400 {
                let side = n.side_by_side(width, margins);
                let around = n.icon.0
                    + 36
                    + n.button_places(width, side)
                        .iter()
                        .map(|p| p.0 + p.2)
                        .max()
                        .unwrap()
                    - n.button_places(width, side)
                        .iter()
                        .map(|p| p.0)
                        .min()
                        .unwrap();
                assert!(
                    around + n.column_min <= width,
                    "{n:?} at {width} px needs {}",
                    around + n.column_min
                );
                assert!(
                    n.column_width(width, side) + around <= width,
                    "{n:?} at {width} px"
                );
                // A label is cut short only where even the buttons one
                // above the other leave the column too narrow for it.
                if n.column_width(width, side) < n.column_want {
                    assert!(
                        n.column_width(width, false) < n.column_want,
                        "{n:?} at {width} px cuts a label that would fit with the buttons stacked"
                    );
                }
            }
        }
        // The CI case: 635 px with the margins is a narrow header.
        assert!(!compat_header().side_by_side(635 - margins, margins));
        // A wide header with room keeps the buttons side by side.
        assert!(compat_header().side_by_side(900 - margins, margins));
        // A wide header without room for the column stacks them.
        let long = Needs {
            column_want: 400,
            ..compat_header()
        };
        assert!(!long.side_by_side(780 - margins, margins));
        assert!(long.side_by_side(1000 - margins, margins));
    }

    /// The header is as tall as the layout it is drawn in: one above the
    /// other, the buttons count with their gaps, so Launch is never cut
    /// off; side by side, only the tallest counts. Guards the case where
    /// the header got the height of the side-by-side layout while it drew
    /// the narrow one.
    #[test]
    fn the_app_header_is_as_tall_as_the_layout_it_is_drawn_in() {
        let n = compat_header();
        let margins = 48;
        for width in n.min_width()..1400 {
            let side = n.side_by_side(width, margins);
            let h = n.height(side, 100);
            let bottom = n
                .button_places(width, side)
                .iter()
                .map(|p| p.1 + p.3)
                .max()
                .unwrap();
            assert!(
                bottom <= h,
                "at {width} px the buttons end at {bottom}, the header at {h}"
            );
            let right = n
                .button_places(width, side)
                .iter()
                .map(|p| p.0 + p.2)
                .max()
                .unwrap();
            assert_eq!(right, width, "the buttons end at the header's right edge");
        }
        // One above the other: 3 × 44 + 2 × 6.
        assert_eq!(n.height(false, 100), 144);
        // Side by side: the column decides.
        assert_eq!(n.height(true, 100), 100);
        // Side by side: natural widths, 8 px apart; stacked: as wide as the
        // widest, 6 px apart.
        assert_eq!(
            n.button_places(1000, true),
            vec![(682, 0, 42, 44), (732, 0, 118, 44), (858, 0, 142, 44)]
        );
        assert_eq!(
            n.button_places(587, false),
            vec![(445, 0, 142, 44), (445, 50, 142, 44), (445, 100, 142, 44)]
        );
    }
}
