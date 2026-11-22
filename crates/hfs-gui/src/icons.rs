//! HFS's own icon set. Every icon is drawn here from lines, circles and polygons on a unit square, so there is no
//! image file, no icon font and nothing borrowed from another product. The same `Icon` is used for the same idea in the
//! ribbon, and later in menus, tabs and context menus.

use eframe::egui::{self, Color32, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};

/// The icon vocabulary (grows as the ribbon grows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    NewCase,
    OpenCase,
    AddEvidence,
    Notes,
    HashScan,
    Journal,
    Reload,
    Verify,
    Triage,
    Wizard,
    History,
    Shield,
    ShieldUpdate,
    Encryption,
    Export,
    Carve,
    Signature,
    Tools,
    Collect,
    Scripts,
}

/// Every icon, for the icon sheet and the tests.
pub const ALL: [(Icon, &str); 20] = [
    (Icon::NewCase, "New case"),
    (Icon::OpenCase, "Open case"),
    (Icon::AddEvidence, "Add evidence"),
    (Icon::Notes, "Notes"),
    (Icon::HashScan, "Hash scan"),
    (Icon::Journal, "Journal"),
    (Icon::Reload, "Reload"),
    (Icon::Verify, "Verify"),
    (Icon::Triage, "Triage"),
    (Icon::Wizard, "Wizard"),
    (Icon::History, "History"),
    (Icon::Shield, "Antivirus"),
    (Icon::ShieldUpdate, "AV update"),
    (Icon::Encryption, "Encryption"),
    (Icon::Export, "Export"),
    (Icon::Carve, "Carve"),
    (Icon::Signature, "Signature"),
    (Icon::Tools, "Tools"),
    (Icon::Collect, "Collect"),
    (Icon::Scripts, "Scripts"),
];

/// A pen that draws in unit-square coordinates (0..1 both ways) inside `rect`.
struct Pen<'a> {
    painter: &'a Painter,
    rect: Rect,
    color: Color32,
    width: f32,
    /// How many shapes were drawn (the tests check that every icon draws something).
    shapes: usize,
}

impl Pen<'_> {
    fn pt(&self, x: f32, y: f32) -> Pos2 {
        Pos2::new(self.rect.min.x + x * self.rect.width(), self.rect.min.y + y * self.rect.height())
    }
    fn stroke(&self) -> Stroke {
        Stroke::new(self.width, self.color)
    }
    fn line(&mut self, a: (f32, f32), b: (f32, f32)) {
        self.painter.line_segment([self.pt(a.0, a.1), self.pt(b.0, b.1)], self.stroke());
        self.shapes += 1;
    }
    fn path(&mut self, pts: &[(f32, f32)]) {
        self.painter.add(Shape::line(pts.iter().map(|p| self.pt(p.0, p.1)).collect(), self.stroke()));
        self.shapes += 1;
    }
    fn closed(&mut self, pts: &[(f32, f32)]) {
        self.painter.add(Shape::closed_line(pts.iter().map(|p| self.pt(p.0, p.1)).collect(), self.stroke()));
        self.shapes += 1;
    }
    fn fill(&mut self, pts: &[(f32, f32)]) {
        self.painter.add(Shape::convex_polygon(pts.iter().map(|p| self.pt(p.0, p.1)).collect(), self.color, Stroke::NONE));
        self.shapes += 1;
    }
    fn rect(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        let r = Rect::from_two_pos(self.pt(x0, y0), self.pt(x1, y1));
        self.painter.rect_stroke(r, self.rect.width() * 0.06, self.stroke(), StrokeKind::Middle);
        self.shapes += 1;
    }
    fn circle(&mut self, x: f32, y: f32, r: f32) {
        self.painter.circle_stroke(self.pt(x, y), r * self.rect.width(), self.stroke());
        self.shapes += 1;
    }
    fn dot(&mut self, x: f32, y: f32, r: f32) {
        self.painter.circle_filled(self.pt(x, y), r * self.rect.width(), self.color);
        self.shapes += 1;
    }
    /// An arc of the circle at (x, y), from angle `a0` to `a1` (radians, 0 = right, clockwise on screen).
    fn arc(&mut self, x: f32, y: f32, r: f32, a0: f32, a1: f32) {
        let n = 16;
        let pts: Vec<(f32, f32)> = (0..=n)
            .map(|i| {
                let a = a0 + (a1 - a0) * i as f32 / n as f32;
                (x + r * a.cos(), y + r * a.sin())
            })
            .collect();
        self.path(&pts);
    }
    fn plus(&mut self, x: f32, y: f32, r: f32) {
        self.line((x - r, y), (x + r, y));
        self.line((x, y - r), (x, y + r));
    }
    /// A page with a folded corner.
    fn page(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        let f = (x1 - x0) * 0.3;
        self.path(&[(x0, y0), (x1 - f, y0), (x1, y0 + f), (x1, y1), (x0, y1), (x0, y0)]);
        self.path(&[(x1 - f, y0), (x1 - f, y0 + f), (x1, y0 + f)]);
    }
    fn arrow_down(&mut self, x: f32, y0: f32, y1: f32, w: f32) {
        self.line((x, y0), (x, y1));
        self.path(&[(x - w, y1 - w), (x, y1), (x + w, y1 - w)]);
    }
    fn arrow_up(&mut self, x: f32, y0: f32, y1: f32, w: f32) {
        self.line((x, y0), (x, y1));
        self.path(&[(x - w, y1 + w), (x, y1), (x + w, y1 + w)]);
    }
    fn shield(&mut self) {
        self.closed(&[(0.5, 0.08), (0.84, 0.2), (0.82, 0.55), (0.5, 0.92), (0.18, 0.55), (0.16, 0.2)]);
    }
    fn folder(&mut self) {
        self.path(&[(0.08, 0.82), (0.08, 0.2), (0.38, 0.2), (0.48, 0.32), (0.92, 0.32), (0.92, 0.82), (0.08, 0.82)]);
    }
}

impl Icon {
    /// Draw the icon filling `rect`; returns how many shapes were drawn.
    pub fn paint(self, painter: &Painter, rect: Rect, color: Color32) -> usize {
        let size = rect.width().min(rect.height());
        let rect = Rect::from_center_size(rect.center(), Vec2::splat(size));
        let mut p = Pen { painter, rect, color, width: (size * 0.075).clamp(1.2, 3.0), shapes: 0 };
        match self {
            Icon::NewCase => {
                p.page(0.2, 0.08, 0.76, 0.92);
                p.plus(0.76, 0.76, 0.16);
            }
            Icon::OpenCase => {
                p.folder();
                p.path(&[(0.08, 0.82), (0.24, 0.5), (0.98, 0.5), (0.92, 0.82)]);
            }
            Icon::AddEvidence => {
                p.circle(0.44, 0.5, 0.36);
                p.circle(0.44, 0.5, 0.1);
                p.plus(0.8, 0.8, 0.14);
            }
            Icon::Notes => {
                p.page(0.18, 0.08, 0.82, 0.92);
                p.line((0.32, 0.42), (0.68, 0.42));
                p.line((0.32, 0.58), (0.68, 0.58));
                p.line((0.32, 0.74), (0.55, 0.74));
            }
            Icon::HashScan => {
                // A hash sign with a magnifier.
                p.line((0.2, 0.3), (0.62, 0.3));
                p.line((0.14, 0.52), (0.56, 0.52));
                p.line((0.3, 0.14), (0.24, 0.68));
                p.line((0.5, 0.14), (0.44, 0.68));
                p.circle(0.66, 0.6, 0.17);
                p.line((0.78, 0.72), (0.92, 0.88));
            }
            Icon::Journal => {
                p.line((0.1, 0.22), (0.5, 0.22));
                p.line((0.1, 0.42), (0.4, 0.42));
                p.line((0.1, 0.62), (0.4, 0.62));
                p.line((0.1, 0.82), (0.5, 0.82));
                p.circle(0.7, 0.6, 0.24);
                p.path(&[(0.7, 0.44), (0.7, 0.6), (0.82, 0.66)]);
            }
            Icon::Reload => {
                p.arc(0.5, 0.5, 0.34, -0.4, 4.6);
                p.fill(&[(0.84, 0.18), (0.88, 0.42), (0.64, 0.34)]);
            }
            Icon::Verify => {
                p.circle(0.5, 0.5, 0.4);
                p.path(&[(0.3, 0.52), (0.45, 0.68), (0.72, 0.34)]);
            }
            Icon::Triage => {
                p.rect(0.12, 0.12, 0.88, 0.88);
                p.plus(0.5, 0.5, 0.26);
            }
            Icon::Wizard => {
                p.line((0.1, 0.9), (0.62, 0.38));
                // A four-point sparkle at the tip.
                p.closed(&[(0.72, 0.1), (0.78, 0.26), (0.94, 0.32), (0.78, 0.38), (0.72, 0.54), (0.66, 0.38), (0.5, 0.32), (0.66, 0.26)]);
                p.dot(0.2, 0.3, 0.03);
                p.dot(0.88, 0.7, 0.03);
            }
            Icon::History => {
                p.circle(0.5, 0.5, 0.4);
                p.line((0.1, 0.5), (0.9, 0.5));
                p.path(&[(0.5, 0.1), (0.3, 0.3), (0.26, 0.5), (0.3, 0.7), (0.5, 0.9)]);
                p.path(&[(0.5, 0.1), (0.7, 0.3), (0.74, 0.5), (0.7, 0.7), (0.5, 0.9)]);
            }
            Icon::Shield => {
                p.shield();
                p.path(&[(0.35, 0.5), (0.47, 0.62), (0.68, 0.38)]);
            }
            Icon::ShieldUpdate => {
                p.shield();
                p.arrow_down(0.5, 0.3, 0.72, 0.12);
            }
            Icon::Encryption => {
                p.rect(0.2, 0.46, 0.8, 0.9);
                p.arc(0.5, 0.46, 0.2, std::f32::consts::PI, 2.0 * std::f32::consts::PI);
                p.dot(0.5, 0.68, 0.05);
            }
            Icon::Export => {
                p.path(&[(0.1, 0.55), (0.1, 0.88), (0.9, 0.88), (0.9, 0.55)]);
                p.arrow_up(0.5, 0.7, 0.12, 0.14);
            }
            Icon::Carve => {
                // A dashed outline being cut by a diagonal.
                for (a, b) in [((0.1, 0.2), (0.3, 0.2)), ((0.45, 0.2), (0.65, 0.2)), ((0.1, 0.8), (0.3, 0.8)), ((0.45, 0.8), (0.65, 0.8)), ((0.1, 0.2), (0.1, 0.8))] {
                    p.line(a, b);
                }
                p.line((0.4, 0.95), (0.92, 0.1));
                p.dot(0.92, 0.1, 0.05);
            }
            Icon::Signature => {
                p.page(0.1, 0.1, 0.6, 0.9);
                p.line((0.2, 0.4), (0.5, 0.4));
                p.line((0.2, 0.55), (0.45, 0.55));
                p.closed(&[(0.52, 0.8), (0.86, 0.34), (0.94, 0.4), (0.6, 0.86)]);
            }
            Icon::Tools => {
                p.line((0.2, 0.8), (0.64, 0.36));
                p.arc(0.72, 0.28, 0.2, 0.9, 5.6);
                p.dot(0.2, 0.8, 0.04);
            }
            Icon::Collect => {
                p.rect(0.12, 0.5, 0.88, 0.9);
                p.arrow_down(0.5, 0.08, 0.5, 0.14);
            }
            Icon::Scripts => {
                p.path(&[(0.32, 0.22), (0.1, 0.5), (0.32, 0.78)]);
                p.path(&[(0.68, 0.22), (0.9, 0.5), (0.68, 0.78)]);
                p.line((0.56, 0.16), (0.44, 0.84));
            }
        }
        p.shapes
    }
}

/// An icon sheet (for screenshots: HFS_GUI_ICONS=1): every icon at two sizes with its name.
pub fn sheet(ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        for (icon, name) in ALL {
            ui.vertical(|ui| {
                ui.set_width(80.0);
                let color = ui.visuals().strong_text_color();
                let (r, _) = ui.allocate_exact_size(Vec2::splat(48.0), egui::Sense::hover());
                icon.paint(ui.painter(), r, color);
                let (r, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
                icon.paint(ui.painter(), r, color);
                ui.label(egui::RichText::new(name).small());
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_draws_something_at_both_sizes_and_names_are_unique() {
        let ctx = egui::Context::default();
        let mut counts = Vec::new();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            for (icon, _) in ALL {
                for size in [18.0, 56.0] {
                    let rect = Rect::from_min_size(Pos2::new(10.0, 10.0), Vec2::splat(size));
                    counts.push((icon, icon.paint(ui.painter(), rect, Color32::WHITE)));
                }
            }
        });
        out.textures_delta.clear();
        assert_eq!(counts.len(), ALL.len() * 2);
        assert!(counts.iter().all(|(_, n)| *n >= 2), "{counts:?}");
        let mut names: Vec<&str> = ALL.iter().map(|(_, n)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL.len());
        let mut ids: Vec<String> = ALL.iter().map(|(i, _)| format!("{i:?}")).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), ALL.len());
    }
}
