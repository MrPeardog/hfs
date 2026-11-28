//! The Gallery tab: every picture of the case (and, if asked, carved pictures) as thumbnails, with filters (name,
//! camera, date taken, GPS, size, deleted), sorting, multi-select, a preview with its metadata, and actions on the
//! selection (bookmark, add to a hash set, show in the file system). Thumbnails are made in the background and cached.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use eframe::egui::{self, Align2, Color32, ColorImage, FontId, Pos2, Rect, RichText, Sense, TextureHandle, TextureOptions, Vec2};
use hfs_analyze::metadata::Item as MetaItem;
use hfs_case::{query_values, SqlValue};

use crate::fmt;
use crate::thumbs::{self, Key, Pool, Req, Source};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const DELETED: Color32 = Color32::from_rgb(210, 90, 90);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
/// Carved (recovered) pictures: a purple frame and badge, unlike any volume colour or flag.
const CARVED: Color32 = Color32::from_rgb(190, 80, 220);
const LIMIT: usize = 200_000;
const PREVIEW_DIM: u32 = 720;
const MAX_IN_FLIGHT: usize = 48;
const EXTS: [&str; 7] = ["jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp"];

/// Where a volume's evidence is, for reading pictures: (volume id, evidence path, partition, label).
pub type VolumeInfo = (i64, String, usize, String);

struct Pic {
    id: i64,
    carved: bool,
    volume_id: i64,
    name: String,
    path: String,
    size: u64,
    deleted: bool,
    modified: Option<i64>,
    /// File record number, or the carved file's offset in the partition.
    at: u64,
    taken: String,
    camera: String,
    gps: bool,
    dims: Option<(u32, u32)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Path,
    Name,
    Modified,
    Taken,
    Size,
}

/// What the tab asks the application to do.
#[derive(Default)]
pub struct GalleryActions {
    pub goto: Option<(i64, String)>,
    /// Show this picture's file in the Timeline: volume, path.
    pub timeline: Option<(i64, String)>,
    /// Bookmark (empty flag) or flag these pictures: file ids, carved pictures, the flag.
    pub mark: Option<GalleryMark>,
    pub hash_set: Option<Vec<i64>>,
    pub extract_metadata: bool,
    /// Read the metadata of the volumes that have none yet (asked once, when the Gallery is first shown).
    pub auto_metadata: bool,
}

/// Pictures to bookmark or flag.
pub struct GalleryMark {
    pub files: Vec<i64>,
    pub carved: Vec<hfs_case::timemarks::TimelineMark>,
    pub flag: String,
}

pub struct GalleryUi {
    loaded: bool,
    carved_loaded: bool,
    /// How many carved pictures the case has (for the button), counted when the Gallery loads.
    carved_count: i64,
    pics: Vec<Pic>,
    shown: Vec<usize>,
    dirty: bool,
    filter: String,
    show_deleted: bool,
    include_carved: bool,
    only_gps: bool,
    camera: String,
    cameras: Vec<String>,
    volume: i64,
    min_kb: u64,
    from: String,
    to: String,
    sort: Sort,
    descending: bool,
    size: f32,
    textures: HashMap<Key, TextureHandle>,
    requested: HashSet<Key>,
    failed: HashMap<Key, String>,
    inflight: usize,
    selected: BTreeSet<usize>,
    /// Pictures per row as last drawn, for the arrow keys.
    cols: usize,
    /// Bring this row of the grid into view (set by the arrow keys).
    scroll_row: Option<usize>,
    /// Rows drawn last time.
    row_range: (usize, usize),
    anchor: Option<usize>,
    preview: Option<usize>,
    preview_info: HashMap<Key, (Vec<MetaItem>, Option<(u32, u32)>, bool)>,
    pool: Option<Pool>,
    pool_for: Option<PathBuf>,
    note: String,
    has_metadata: bool,
    /// Some ingested volume has no metadata run yet.
    needs_metadata: bool,
    /// The automatic metadata read was already asked for in this session.
    auto_asked: bool,
    /// Test hook: preview the picture at this position of the shown list once it is built.
    preview_at: Option<usize>,
    /// The flag the space bar gives the current picture (empty: a plain bookmark).
    quick_flag: String,
    /// Draw a border in the volume's colour around each picture.
    color_by_volume: bool,
}

fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(s) => s.clone(),
        _ => String::new(),
    }
}

fn int(v: &SqlValue) -> i64 {
    if let SqlValue::Integer(i) = v {
        *i
    } else {
        0
    }
}

impl GalleryUi {
    pub fn new() -> Self {
        GalleryUi {
            loaded: false,
            carved_loaded: false,
            carved_count: 0,
            pics: Vec::new(),
            shown: Vec::new(),
            dirty: true,
            filter: String::new(),
            show_deleted: true,
            include_carved: false,
            only_gps: false,
            camera: String::new(),
            cameras: Vec::new(),
            volume: 0,
            min_kb: 0,
            from: String::new(),
            to: String::new(),
            sort: Sort::Path,
            descending: false,
            size: 150.0,
            textures: HashMap::new(),
            requested: HashSet::new(),
            failed: HashMap::new(),
            inflight: 0,
            selected: BTreeSet::new(),
            cols: 1,
            scroll_row: None,
            row_range: (0, 0),
            quick_flag: "Follow up".to_string(),
            color_by_volume: true,
            anchor: None,
            preview: None,
            preview_info: HashMap::new(),
            pool: None,
            pool_for: None,
            note: String::new(),
            has_metadata: false,
            needs_metadata: false,
            auto_asked: false,
            preview_at: None,
        }
    }

    /// Thumbnails still being made (the screenshot hook waits for them).
    pub fn pending(&self) -> usize {
        self.inflight
    }

    /// The case changed (a job finished): read the list again.
    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    /// Test hook: filter, thumbnail size and the picture to preview.
    pub fn hook(&mut self, filter: &str, size: f32, preview: Option<usize>) {
        self.filter = filter.to_string();
        if size > 0.0 {
            self.size = size;
        }
        self.preview_at = preview;
    }

    fn load(&mut self, case: &Path) {
        self.pics.clear();
        self.note.clear();
        let exts = EXTS.iter().map(|e| format!("f.name LIKE '%.{e}'")).collect::<Vec<_>>().join(" OR ");
        let sql = format!(
            "SELECT f.id, f.volume_id, f.name, f.path, f.size, f.deleted, f.modified, f.record,
                    COALESCE((SELECT value FROM file_metadata m WHERE m.file_id = f.id AND m.key = 'Taken (EXIF DateTimeOriginal)' LIMIT 1), ''),
                    COALESCE((SELECT group_concat(value, ' ') FROM file_metadata m WHERE m.file_id = f.id AND m.key IN ('Make', 'Model')), ''),
                    EXISTS(SELECT 1 FROM file_metadata m WHERE m.file_id = f.id AND m.key = 'Position'),
                    COALESCE((SELECT value FROM file_metadata m WHERE m.file_id = f.id AND m.key = 'Width' LIMIT 1), ''),
                    COALESCE((SELECT value FROM file_metadata m WHERE m.file_id = f.id AND m.key = 'Height' LIMIT 1), '')
             FROM files f WHERE f.is_dir = 0 AND f.size > 0 AND ({exts}) AND {} ORDER BY f.path LIMIT {}",
            crate::data::active("f.volume_id"),
            LIMIT + 1
        );
        match query_values(case, &sql, &[]) {
            Ok(t) => {
                for r in t.rows.iter().take(LIMIT) {
                    let dims = text(&r[11]).parse::<u32>().ok().zip(text(&r[12]).parse::<u32>().ok());
                    self.pics.push(Pic { id: int(&r[0]), carved: false, volume_id: int(&r[1]), name: text(&r[2]), path: text(&r[3]), size: int(&r[4]).max(0) as u64, deleted: int(&r[5]) != 0, modified: if let SqlValue::Integer(m) = r[6] { Some(m) } else { None }, at: int(&r[7]).max(0) as u64, taken: text(&r[8]), camera: text(&r[9]), gps: int(&r[10]) != 0, dims });
                }
                if t.rows.len() > LIMIT {
                    self.note = format!("Showing the first {} pictures.", fmt::thousands(LIMIT as u64));
                }
            }
            Err(e) => self.note = e.to_string(),
        }
        self.has_metadata = query_values(case, "SELECT EXISTS(SELECT 1 FROM metadata_runs)", &[]).ok().and_then(|t| t.rows.first().map(|r| int(&r[0]) != 0)).unwrap_or(false);
        self.needs_metadata = query_values(case, "SELECT EXISTS(SELECT 1 FROM volumes v WHERE v.ingested_at IS NOT NULL AND v.evidence_id NOT IN (SELECT id FROM evidence WHERE removed_at IS NOT NULL) AND v.id NOT IN (SELECT volume_id FROM metadata_runs))", &[]).ok().and_then(|t| t.rows.first().map(|r| int(&r[0]) != 0)).unwrap_or(false);
        self.carved_loaded = false;
        let exts = EXTS.iter().map(|e| format!("'{e}'")).collect::<Vec<_>>().join(", ");
        self.carved_count = query_values(case, &format!("SELECT count(*) FROM carved WHERE lower(ext) IN ({exts}) AND length > 0 AND {}", crate::data::active("volume_id")), &[]).ok().and_then(|t| t.rows.first().map(|r| int(&r[0]))).unwrap_or(0);
        if self.include_carved {
            self.load_carved(case);
        }
        self.cameras = {
            let mut c: Vec<String> = self.pics.iter().map(|p| p.camera.clone()).filter(|c| !c.is_empty()).collect::<BTreeSet<_>>().into_iter().collect();
            c.sort();
            c
        };
        self.selected.clear();
        self.preview = None;
        self.loaded = true;
        self.dirty = true;
    }

    fn load_carved(&mut self, case: &Path) {
        let exts = EXTS.iter().map(|e| format!("'{e}'")).collect::<Vec<_>>().join(", ");
        let sql = format!("SELECT id, volume_id, offset, length, ext FROM carved WHERE lower(ext) IN ({exts}) AND length > 0 AND {} ORDER BY volume_id, offset LIMIT {LIMIT}", crate::data::active("volume_id"));
        if let Ok(t) = query_values(case, &sql, &[]) {
            self.pics.retain(|p| !p.carved);
            for r in t.rows {
                let (off, len, ext) = (int(&r[2]).max(0) as u64, int(&r[3]).max(0) as u64, text(&r[4]));
                self.pics.push(Pic { id: int(&r[0]), carved: true, volume_id: int(&r[1]), name: format!("carved-{off}.{ext}"), path: format!("(carved) offset {off}"), size: len, deleted: false, modified: None, at: off, taken: String::new(), camera: String::new(), gps: false, dims: None });
            }
        }
        self.carved_loaded = true;
    }

    fn refilter(&mut self) {
        let needle = self.filter.trim().to_lowercase();
        let (from, to) = (self.from.trim().to_string(), self.to.trim().to_string());
        let mut v: Vec<usize> = self
            .pics
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                (self.show_deleted || !p.deleted)
                    && (self.volume == 0 || p.volume_id == self.volume)
                    && (needle.is_empty() || p.path.to_lowercase().contains(&needle))
                    && (!self.only_gps || p.gps)
                    && (self.camera.is_empty() || p.camera == self.camera)
                    && p.size >= self.min_kb * 1024
                    && (from.is_empty() || (!p.taken.is_empty() && p.taken.as_str() >= from.as_str()))
                    && (to.is_empty() || (!p.taken.is_empty() && p.taken.as_str() <= to.as_str() || p.taken.starts_with(to.as_str())))
            })
            .map(|(i, _)| i)
            .collect();
        let pics = &self.pics;
        match self.sort {
            Sort::Path => v.sort_by(|&a, &b| pics[a].path.to_lowercase().cmp(&pics[b].path.to_lowercase())),
            Sort::Name => v.sort_by(|&a, &b| pics[a].name.to_lowercase().cmp(&pics[b].name.to_lowercase())),
            Sort::Modified => v.sort_by_key(|&i| pics[i].modified.unwrap_or(i64::MAX)),
            Sort::Taken => v.sort_by(|&a, &b| (pics[a].taken.is_empty(), &pics[a].taken).cmp(&(pics[b].taken.is_empty(), &pics[b].taken))),
            Sort::Size => v.sort_by_key(|&i| pics[i].size),
        }
        if self.descending {
            v.reverse();
        }
        self.shown = v;
        self.dirty = false;
        if let Some(at) = self.preview_at.take() {
            if let Some(&i) = self.shown.get(at) {
                self.preview = Some(i);
                self.selected.insert(i);
            }
        }
    }

    fn dim(&self) -> u32 {
        if self.size <= 128.0 {
            128
        } else if self.size <= 192.0 {
            192
        } else {
            256
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(pool) = &self.pool else { return };
        while let Ok(done) = pool.rx.try_recv() {
            self.inflight = self.inflight.saturating_sub(1);
            match done.result {
                Ok(t) => {
                    let img = ColorImage::from_rgba_unmultiplied([t.w, t.h], &t.rgba);
                    let tex = ctx.load_texture(format!("g{}-{}-{}", done.key.carved, done.key.id, done.key.dim), img, TextureOptions::LINEAR);
                    self.textures.insert(done.key, tex);
                    if done.key.dim == PREVIEW_DIM {
                        self.preview_info.insert(done.key, (t.items, t.original, t.from_exif_thumbnail));
                    }
                }
                Err(e) => {
                    self.failed.insert(done.key, e);
                }
            }
        }
    }

    fn request(&mut self, i: usize, dim: u32, volumes: &[VolumeInfo]) {
        let p = &self.pics[i];
        let key = Key { carved: p.carved, id: p.id, dim };
        if self.textures.contains_key(&key) || self.requested.contains(&key) || self.failed.contains_key(&key) || (dim != PREVIEW_DIM && self.inflight >= MAX_IN_FLIGHT) {
            return;
        }
        let Some((_, ev, part, _)) = volumes.iter().find(|v| v.0 == p.volume_id) else { return };
        let Some(pool) = &self.pool else { return };
        pool.request(Req { key, evidence_path: ev.clone(), partition: *part, source: if p.carved { Source::Carved(p.at, p.size) } else { Source::File(p.at) }, name: p.name.clone(), preview: dim == PREVIEW_DIM });
        self.requested.insert(key);
        self.inflight += 1;
    }

    fn click(&mut self, pos: usize, ctrl: bool, shift: bool) {
        let idx = self.shown[pos];
        if shift {
            if let Some(a) = self.anchor.and_then(|a| self.shown.iter().position(|&s| s == a)) {
                let (lo, hi) = (a.min(pos), a.max(pos));
                if !ctrl {
                    self.selected.clear();
                }
                self.selected.extend(self.shown[lo..=hi].iter().copied());
                return;
            }
        }
        if ctrl {
            if !self.selected.remove(&idx) {
                self.selected.insert(idx);
            }
        } else {
            self.selected.clear();
            self.selected.insert(idx);
            self.preview = Some(idx);
        }
        self.anchor = Some(idx);
    }

    /// Draw the tab.
    /// The pictures at these positions of the list, as something to bookmark or flag.
    fn mark_of(&self, which: &[usize], flag: &str) -> GalleryMark {
        let mut m = GalleryMark { files: Vec::new(), carved: Vec::new(), flag: flag.to_string() };
        for &i in which {
            let p = &self.pics[i];
            if p.carved {
                m.carved.push(hfs_case::timemarks::TimelineMark { kind: "carved".into(), volume_id: Some(p.volume_id), ref_id: p.at as i64, time: None, category: "Carved".into(), source: "picture".into(), name: p.name.clone(), detail: format!("{} bytes", p.size) });
            } else {
                m.files.push(p.id);
            }
        }
        m
    }

    /// Draw the tab. `flags` maps a bookmarked file to its flag name (empty when only bookmarked).
    /// Open one picture's GPS position on Google Maps in the browser and log it. Returns the message to show.
    fn show_on_map(&self, case: &Path, file_id: i64) -> String {
        let pos = query_values(case, "SELECT value FROM file_metadata WHERE file_id = ?1 AND grp = 'GPS' AND key = 'Position' LIMIT 1", &[SqlValue::Integer(file_id)]).ok().and_then(|t| t.rows.first().map(|r| text(&r[0])));
        let Some((lat, lon)) = pos.as_deref().and_then(hfs_case::gps::parse_position) else { return "This picture has no usable GPS position".into() };
        if let Err(e) = hfs_case::Case::open(case).and_then(|c| c.log_map_opened(file_id, lat, lon)) {
            return format!("Not opened: the audit log could not be written ({e})");
        }
        let url = hfs_case::gps::map_url(lat, lon);
        match std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", &url]).spawn() {
            Ok(_) => format!("Opened {lat:.6}, {lon:.6} in Google Maps (the coordinates were sent to Google and logged)"),
            Err(e) => format!("Could not start the browser: {e}"),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, case: &Path, volumes: &[VolumeInfo], busy: bool, flags: &HashMap<i64, String>) -> GalleryActions {
        let mut actions = GalleryActions::default();
        if self.pool_for.as_deref() != Some(case) {
            self.pool = Some(Pool::start(ui.ctx().clone(), case.to_path_buf(), 3));
            self.pool_for = Some(case.to_path_buf());
            self.textures.clear();
            self.requested.clear();
            self.failed.clear();
            self.inflight = 0;
        }
        if !self.loaded {
            self.load(case);
        }
        self.poll(ui.ctx());
        if self.needs_metadata && !self.auto_asked && !busy && !volumes.is_empty() {
            self.auto_asked = true;
            actions.auto_metadata = true;
            self.note = "Reading the metadata (camera, date, GPS) of the pictures automatically...".into();
        }
        let mut changed = false;
        egui::Panel::top("gallery_bar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("Gallery");
                changed |= ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(150.0).hint_text("path contains")).changed();
                changed |= ui.checkbox(&mut self.show_deleted, "Deleted").changed();
                let label = if self.include_carved { format!("Carved pictures added ({}) - remove", fmt::thousands(self.carved_count as u64)) } else { format!("Add carved pictures ({})", fmt::thousands(self.carved_count as u64)) };
                let tip = if self.carved_count == 0 {
                    "No carved pictures yet. Run Process > Carve on a volume first."
                } else {
                    "Carved pictures are recovered from unallocated space and have no file name or folder. They are shown with a purple frame and a CARVED badge."
                };
                let clicked = ui.add_enabled(self.carved_count > 0 || self.include_carved, egui::Button::new(RichText::new(label).color(if self.include_carved { Color32::WHITE } else { CARVED })).fill(if self.include_carved { CARVED } else { Color32::TRANSPARENT }).stroke(egui::Stroke::new(1.0, CARVED))).on_hover_text(tip).clicked();
                if clicked {
                    self.include_carved = !self.include_carved;
                }
                if clicked {
                    if self.include_carved && !self.carved_loaded {
                        self.load_carved(case);
                    } else if !self.include_carved {
                        self.pics.retain(|p| !p.carved);
                        self.selected.clear();
                    }
                    changed = true;
                }
                changed |= ui.checkbox(&mut self.only_gps, "With GPS").changed();
                egui::ComboBox::from_id_salt("gal_volume").selected_text(volumes.iter().find(|v| v.0 == self.volume).map_or("All volumes".to_string(), |v| v.3.clone())).show_ui(ui, |ui| {
                    changed |= ui.selectable_value(&mut self.volume, 0, "All volumes").changed();
                    for v in volumes {
                        changed |= ui.selectable_value(&mut self.volume, v.0, &v.3).changed();
                    }
                });
                egui::ComboBox::from_id_salt("gal_camera").selected_text(if self.camera.is_empty() { "Any camera".to_string() } else { self.camera.clone() }).show_ui(ui, |ui| {
                    changed |= ui.selectable_value(&mut self.camera, String::new(), "Any camera").changed();
                    for c in self.cameras.clone() {
                        changed |= ui.selectable_value(&mut self.camera, c.clone(), c).changed();
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Taken:");
                changed |= ui.add(egui::TextEdit::singleline(&mut self.from).desired_width(90.0).hint_text("from 2019-10")).changed();
                changed |= ui.add(egui::TextEdit::singleline(&mut self.to).desired_width(90.0).hint_text("to 2019-11-05")).changed();
                ui.label("Larger than");
                changed |= ui.add(egui::DragValue::new(&mut self.min_kb).suffix(" KB").speed(5.0)).changed();
                ui.label("Sort:");
                for (s, l) in [(Sort::Path, "path"), (Sort::Name, "name"), (Sort::Modified, "modified"), (Sort::Taken, "date taken"), (Sort::Size, "size")] {
                    changed |= ui.selectable_value(&mut self.sort, s, l).changed();
                }
                changed |= ui.checkbox(&mut self.descending, "descending").changed();
                ui.label("Size");
                ui.add(egui::Slider::new(&mut self.size, 90.0..=260.0).show_value(false));
            });
            ui.horizontal_wrapped(|ui| {
                let n = self.selected.len();
                if ui.add_enabled(n > 0 && !busy, egui::Button::new(format!("Bookmark {n} selected"))).clicked() {
                    let which: Vec<usize> = self.selected.iter().copied().collect();
                    actions.mark = Some(self.mark_of(&which, ""));
                }
                ui.label("Space bar:");
                crate::flagui::picker(ui, "gallery-space", &mut self.quick_flag);
                if ui.add_enabled(n > 0 && !busy, egui::Button::new("Add selected to a hash set...")).clicked() {
                    actions.hash_set = Some(self.selected.iter().filter(|&&i| !self.pics[i].carved).map(|&i| self.pics[i].id).collect());
                }
                if ui.add_enabled(n == 1, egui::Button::new("Show in File System")).clicked() {
                    if let Some(&i) = self.selected.iter().next() {
                        if !self.pics[i].carved {
                            actions.goto = Some((self.pics[i].volume_id, self.pics[i].path.clone()));
                        }
                    }
                }
                if ui.button("Select all shown").clicked() {
                    self.selected = self.shown.iter().copied().collect();
                }
                if ui.add_enabled(n > 0, egui::Button::new("Clear selection")).clicked() {
                    self.selected.clear();
                }
                ui.separator();
                if ui.button("Export GPS to KML...").on_hover_text("Write every picture with a GPS position to a KML file for Google Earth (works offline; nothing is sent anywhere)").clicked() {
                    if let Some(out) = rfd::FileDialog::new().set_title("Save KML file").add_filter("KML", &["kml"]).set_file_name("gps-pictures.kml").save_file() {
                        self.note = match hfs_case::Case::open(case).and_then(|c| c.export_gps_kml(&out)) {
                            Ok((f, n)) => format!("{n} picture position(s) written to {}", f.display()),
                            Err(e) => format!("KML export failed: {e}"),
                        };
                    }
                }
                if ui.add_enabled(!busy, egui::Button::new(if self.has_metadata { "Update metadata" } else { "Read metadata (camera, date, GPS)" })).on_hover_text("Read the EXIF and other metadata of the pictures (and documents, programs) into the case so the camera, date and GPS filters work").clicked() {
                    actions.extract_metadata = true;
                }
                if ui.button("Clear thumbnail cache").on_hover_text("Deletes the thumbnail file beside the case; thumbnails are made again when needed").clicked() {
                    self.note = match thumbs::clear_cache(case) {
                        Ok(_) => "thumbnail cache deleted".into(),
                        Err(e) => e.to_string(),
                    };
                    self.textures.clear();
                    self.requested.clear();
                    self.failed.clear();
                    self.inflight = 0;
                    self.pool_for = None;
                }
            });
            if !volumes.is_empty() {
                // Legend: each volume has its own border colour; clicking a swatch shows only that volume.
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.color_by_volume, "Colour border by volume:");
                    if self.color_by_volume {
                        for v in volumes {
                            let col = volume_color(volumes, v.0);
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::click());
                            ui.painter().rect_filled(r, 3.0, col);
                            let only = self.volume == v.0;
                            if only {
                                ui.painter().rect_stroke(r.expand(2.0), 3.0, egui::Stroke::new(1.5, ui.visuals().text_color()), egui::StrokeKind::Outside);
                            }
                            let resp = resp.on_hover_text("Click to show only this volume (click again for all)");
                            if resp.clicked() {
                                self.volume = if only { 0 } else { v.0 };
                                self.dirty = true;
                            }
                            ui.label(RichText::new(&v.3).small());
                            ui.add_space(6.0);
                        }
                    }
                });
            }
            let shown_n = self.shown.len();
            ui.label(RichText::new(format!(
                "{} of {} pictures shown, {} selected.{} Thumbnails are cached in {}.{}",
                fmt::thousands(shown_n as u64),
                fmt::thousands(self.pics.len() as u64),
                self.selected.len(),
                if self.has_metadata { "" } else { " Camera, date and GPS filters need the metadata to be read first." },
                thumbs::cache_path(case).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                if self.note.is_empty() { String::new() } else { format!(" {}", self.note) }
            )).weak());
        });
        if changed || self.dirty {
            self.refilter();
        }
        // Space flags the current picture (or the whole selection) and moves on to the next one.
        if !busy && !ui.ctx().egui_wants_keyboard_input() && ui.input(|i| i.key_pressed(egui::Key::Space)) {
            let current = self.preview.filter(|&i| i < self.pics.len()).or(self.anchor).or_else(|| self.selected.iter().next().copied()).filter(|i| self.shown.contains(i));
            if let Some(cur) = current {
                let which: Vec<usize> = if self.selected.len() > 1 && self.selected.contains(&cur) { self.selected.iter().copied().collect() } else { vec![cur] };
                actions.mark = Some(self.mark_of(&which, &self.quick_flag));
                if self.selected.len() <= 1 {
                    if let Some(next) = self.shown.iter().position(|&i| i == cur).and_then(|p| self.shown.get(p + 1)).copied() {
                        self.selected.clear();
                        self.selected.insert(next);
                        self.anchor = Some(next);
                        if self.preview.is_some() {
                            self.preview = Some(next);
                        }
                    }
                }
            }
        }
        // Arrow keys step through the pictures (Shift extends the selection), so irrelevant ones can be skipped.
        if !ui.ctx().egui_wants_keyboard_input() && !self.shown.is_empty() {
            let cols = self.cols.max(1) as isize;
            let (step, shift) = ui.input(|i| {
                let s = if i.key_pressed(egui::Key::ArrowRight) { 1 } else if i.key_pressed(egui::Key::ArrowLeft) { -1 } else if i.key_pressed(egui::Key::ArrowDown) { cols } else if i.key_pressed(egui::Key::ArrowUp) { -cols } else { 0 };
                (s, i.modifiers.shift)
            });
            if step != 0 {
                let cur = self.preview.or(self.anchor).or_else(|| self.selected.iter().next().copied()).and_then(|i| self.shown.iter().position(|&s| s == i));
                let target = match cur {
                    Some(p) => (p as isize + step).clamp(0, self.shown.len() as isize - 1) as usize,
                    None => 0,
                };
                let idx = self.shown[target];
                if shift {
                    if let Some(a) = self.anchor.and_then(|a| self.shown.iter().position(|&s| s == a)) {
                        let (lo, hi) = (a.min(target), a.max(target));
                        self.selected = self.shown[lo..=hi].iter().copied().collect();
                    }
                } else {
                    self.selected.clear();
                    self.selected.insert(idx);
                    self.anchor = Some(idx);
                }
                if self.preview.is_some() {
                    self.preview = Some(idx);
                }
                self.scroll_row = Some(target / self.cols.max(1));
            }
        }
        self.preview_panel(ui, volumes);
        egui::CentralPanel::default().show(ui, |ui| {
            if self.shown.is_empty() {
                ui.label(if self.pics.is_empty() { "No pictures in this case yet (jpg, png, gif, bmp). Add an image and load its file list first." } else { "No picture matches the filters." });
                return;
            }
            let dim = self.dim();
            let cell = Vec2::new(self.size + 10.0, self.size + 30.0);
            let cols = ((ui.available_width() - 8.0) / cell.x).floor().max(1.0) as usize;
            self.cols = cols;
            let rows = self.shown.len().div_ceil(cols);
            let mut visible: Vec<usize> = Vec::new();
            let mut click: Option<(usize, bool, bool, bool)> = None;
            let mut menu_mark: Option<(usize, String)> = None;
            let mut menu_goto: Option<usize> = None;
            let mut menu_tl: Option<usize> = None;
            let mut menu_map: Option<usize> = None;
            let mut area = egui::ScrollArea::vertical().auto_shrink([false; 2]);
            if let Some(r) = self.scroll_row.take() {
                let (first, last) = self.row_range;
                if r <= first {
                    area = area.vertical_scroll_offset(r as f32 * cell.y);
                } else if r + 1 >= last {
                    area = area.vertical_scroll_offset(((r + 2) as f32 * cell.y - ui.available_height()).max(0.0));
                }
            }
            area.show_rows(ui, cell.y, rows, |ui, range| {
                self.row_range = (range.start, range.end);
                for r in range {
                    ui.horizontal(|ui| {
                        for c in 0..cols {
                            let pos = r * cols + c;
                            let Some(&idx) = self.shown.get(pos) else { break };
                            visible.push(idx);
                            let (rect, resp) = ui.allocate_exact_size(cell, Sense::click());
                            let vcol = if self.color_by_volume { Some(volume_color(volumes, self.pics[idx].volume_id)) } else { None };
                            self.draw_cell(ui, rect, idx, dim, flags, vcol);
                            let pic = &self.pics[idx];
                            let resp = resp.on_hover_text(format!("{}
{}
{}{}{}{}", pic.name, pic.path, fmt::human(pic.size), pic.dims.map(|(w, h)| format!("  {w} x {h}")).unwrap_or_default(), if pic.camera.is_empty() { String::new() } else { format!("
{}", pic.camera) }, if pic.taken.is_empty() { String::new() } else { format!("
taken {}", pic.taken) }));
                            if resp.clicked() {
                                let m = ui.input(|i| i.modifiers);
                                click = Some((pos, m.command || m.ctrl, m.shift, false));
                            }
                            if resp.double_clicked() {
                                click = Some((pos, false, false, true));
                            }
                            resp.context_menu(|ui| {
                                if let Some(f) = crate::flagui::bookmark_menu(ui) {
                                    menu_mark = Some((idx, f));
                                }
                                if !self.pics[idx].carved && ui.button("Show in File System").clicked() {
                                    menu_goto = Some(idx);
                                    ui.close();
                                }
                                if self.pics[idx].gps && ui.button("Show on map (online: sends the position to Google)").on_hover_text("Opens Google Maps in your browser. The coordinates are sent to Google; the action is written to the audit log. Use Export GPS to KML for an offline map.").clicked() {
                                    menu_map = Some(idx);
                                    ui.close();
                                }
                                if !self.pics[idx].carved && ui.button("Show in Timeline (file modified time)").on_hover_text("Open the Timeline an hour either side of the file's modified time").clicked() {
                                    menu_tl = Some(idx);
                                    ui.close();
                                }
                            });
                        }
                    });
                }
            });
            // Right-click acts on the whole selection when the picture is part of it, otherwise on that picture.
            if let Some((idx, flag)) = menu_mark {
                let which: Vec<usize> = if self.selected.contains(&idx) { self.selected.iter().copied().collect() } else { vec![idx] };
                actions.mark = Some(self.mark_of(&which, &flag));
            }
            if let Some(idx) = menu_map {
                self.note = self.show_on_map(case, self.pics[idx].id);
            }
            if let Some(idx) = menu_tl {
                actions.timeline = Some((self.pics[idx].volume_id, self.pics[idx].path.clone()));
            }
            if let Some(idx) = menu_goto {
                actions.goto = Some((self.pics[idx].volume_id, self.pics[idx].path.clone()));
            }
            if let Some((pos, ctrl, shift, double)) = click {
                self.click(pos, ctrl, shift);
                if double {
                    let p = &self.pics[self.shown[pos]];
                    if !p.carved {
                        actions.goto = Some((p.volume_id, p.path.clone()));
                    }
                }
            }
            for idx in visible.clone() {
                self.request(idx, dim, volumes);
            }
            // Keep memory bounded: drop textures that are not on screen once there are many.
            if self.textures.len() > 2500 {
                let keep: HashSet<Key> = visible.iter().map(|&i| Key { carved: self.pics[i].carved, id: self.pics[i].id, dim }).collect();
                let drop: Vec<Key> = self.textures.keys().filter(|k| !keep.contains(k) && k.dim != PREVIEW_DIM).take(1500).copied().collect();
                for k in drop {
                    self.textures.remove(&k);
                    self.requested.remove(&k);
                }
            }
        });
        if self.inflight > 0 {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(120));
        }
        actions
    }

    fn draw_cell(&self, ui: &egui::Ui, rect: Rect, idx: usize, dim: u32, flags: &HashMap<i64, String>, vcol: Option<Color32>) {
        let p = &self.pics[idx];
        let key = Key { carved: p.carved, id: p.id, dim };
        let painter = ui.painter_at(rect);
        let selected = self.selected.contains(&idx);
        let img_rect = Rect::from_min_size(rect.min + Vec2::new(5.0, 3.0), Vec2::splat(self.size));
        painter.rect_filled(rect.shrink(1.0), 4.0, if selected { Color32::from_rgba_unmultiplied(70, 120, 200, 70) } else { ui.visuals().faint_bg_color });
        painter.rect_filled(img_rect, 2.0, ui.visuals().extreme_bg_color);
        match self.textures.get(&key) {
            Some(tex) => {
                let s = tex.size_vec2();
                let k = (img_rect.width() / s.x).min(img_rect.height() / s.y).min(if s.x.max(s.y) < self.size { self.size / s.x.max(s.y) } else { 1.0 }.max(1.0));
                let sz = s * k;
                painter.image(tex.id(), Rect::from_center_size(img_rect.center(), sz), Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
            }
            None => match self.failed.get(&key) {
                Some(_) => {
                    painter.text(img_rect.center(), Align2::CENTER_CENTER, "cannot\nshow", FontId::proportional(12.0), WARN);
                }
                None => {
                    painter.text(img_rect.center(), Align2::CENTER_CENTER, "...", FontId::proportional(18.0), ui.visuals().weak_text_color());
                }
            },
        }
        if p.carved {
            painter.rect_stroke(img_rect.expand(3.0), 2.0, egui::Stroke::new(2.5, CARVED), egui::StrokeKind::Middle);
            let badge = Rect::from_min_size(img_rect.min, Vec2::new(54.0, 15.0));
            painter.rect_filled(badge, 2.0, CARVED);
            painter.text(badge.center(), Align2::CENTER_CENTER, "CARVED", FontId::proportional(10.0), Color32::WHITE);
        }
        if let Some(col) = vcol {
            painter.rect_stroke(img_rect.expand(2.0), 2.0, egui::Stroke::new(3.0, col), egui::StrokeKind::Middle);
        }
        if selected {
            painter.rect_stroke(rect.shrink(1.0), 4.0, egui::Stroke::new(2.0, Color32::from_rgb(70, 130, 220)), egui::StrokeKind::Inside);
        }
        let color = if p.carved { CARVED } else if p.deleted { DELETED } else { ui.visuals().text_color() };
        painter.text(Pos2::new(rect.left() + 6.0, img_rect.bottom() + 4.0), Align2::LEFT_TOP, ellipsize(&p.name, ((self.size + 10.0) / 6.5) as usize), FontId::proportional(11.0), color);
        if let (false, Some(flag)) = (p.carved, flags.get(&p.id)) {
            let c = rect.min + Vec2::new(14.0, 14.0);
            match crate::flagui::color(flag) {
                Some(col) => painter.circle(c, 6.0, col, egui::Stroke::new(1.5, Color32::WHITE)),
                None => painter.circle(c, 5.0, Color32::from_rgb(230, 190, 60), egui::Stroke::new(1.5, Color32::WHITE)),
            };
        }
        if p.gps {
            painter.text(Pos2::new(img_rect.right() - 4.0, img_rect.top() + 3.0), Align2::RIGHT_TOP, "GPS", FontId::proportional(10.0), GOOD);
        }
    }

    fn preview_panel(&mut self, ui: &mut egui::Ui, volumes: &[VolumeInfo]) {
        let Some(idx) = self.preview.filter(|&i| i < self.pics.len()) else { return };
        self.request(idx, PREVIEW_DIM, volumes);
        let p = &self.pics[idx];
        let key = Key { carved: p.carved, id: p.id, dim: PREVIEW_DIM };
        egui::Panel::right("gallery_preview").resizable(true).default_size(380.0).size_range(260.0..=800.0).show(ui, |ui| {
            ui.label(RichText::new(&p.name).strong());
            ui.label(RichText::new(&p.path).weak().small());
            if p.carved {
                ui.label(RichText::new("CARVED: recovered from the raw data of the volume, not from a file entry (no name, folder or dates).").color(CARVED).strong().small());
            }
            if let Some(v) = volumes.iter().find(|v| v.0 == p.volume_id) {
                ui.label(RichText::new(format!("Volume: {}", v.3)).color(volume_color(volumes, v.0)).strong().small());
            }
            match self.textures.get(&key) {
                Some(tex) => {
                    let s = tex.size_vec2();
                    let k = (ui.available_width() / s.x).min(320.0 / s.y).min(1.0);
                    ui.add(egui::Image::new((tex.id(), s * k)));
                }
                None => match self.failed.get(&key) {
                    Some(e) => {
                        ui.label(RichText::new(format!("Cannot show this picture: {e}")).color(WARN));
                    }
                    None => {
                        ui.spinner();
                    }
                },
            }
            ui.label(format!("{}{}", fmt::human(p.size), if p.deleted { "  (deleted)" } else { "" }));
            if let Some((items, orig, from_exif)) = self.preview_info.get(&key) {
                if let Some((w, h)) = orig {
                    ui.label(format!("{w} x {h} pixels{}", if *from_exif { "  (shown from the thumbnail stored inside the file)" } else { "" }));
                }
                egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                    let mut group = "";
                    for it in items {
                        if it.group != group {
                            group = it.group;
                            ui.add_space(3.0);
                            ui.label(RichText::new(group).strong());
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&it.key).weak());
                            ui.add(egui::Label::new(RichText::new(&it.value)).selectable(true));
                        });
                    }
                });
            }
        });
    }
}

/// One border colour per volume (by its position in the volume list); eight distinct hues, repeated beyond that.
fn volume_color(volumes: &[VolumeInfo], volume_id: i64) -> Color32 {
    const PALETTE: [(u8, u8, u8); 8] = [(230, 120, 30), (40, 150, 200), (170, 80, 200), (60, 170, 90), (220, 60, 90), (200, 180, 40), (20, 170, 170), (140, 110, 80)];
    let i = volumes.iter().position(|v| v.0 == volume_id).unwrap_or(0) % PALETTE.len();
    let (r, g, b) = PALETTE[i];
    Color32::from_rgb(r, g, b)
}

fn ellipsize(s: &str, max: usize) -> String {
    if s.chars().count() <= max.max(6) {
        s.to_string()
    } else {
        let keep = max.max(6) - 3;
        format!("{}...", s.chars().take(keep).collect::<String>())
    }
}
