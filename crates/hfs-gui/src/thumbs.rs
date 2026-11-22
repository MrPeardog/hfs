//! Background thumbnails for the gallery: a few worker threads read pictures from the evidence, decode them (using the
//! thumbnail stored inside a photo's EXIF data when there is one, which is much faster, and as a fallback for a
//! damaged picture), turn them upright by the EXIF orientation, and shrink them. Finished thumbnails are kept in a
//! small SQLite file beside the case (`<case>.hfsthumbs`) so the next visit is instant; it can be deleted any time.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

use hfs_analyze::metadata::{self, Item};
use hfs_fs::FileSystem;

use crate::worker::{self, ReadRequest};

/// Thumbnails and previews are identified by what they show and how big they are.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    pub carved: bool,
    pub id: i64,
    pub dim: u32,
}

#[derive(Clone)]
pub enum Source {
    /// A file of the evidence, by its record number.
    File(u64),
    /// A carved file: a byte range of the partition.
    Carved(u64, u64),
}

#[derive(Clone)]
pub struct Req {
    pub key: Key,
    pub evidence_path: String,
    pub partition: usize,
    pub source: Source,
    pub name: String,
    /// A larger picture with its metadata (not cached).
    pub preview: bool,
}

pub struct Thumb {
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
    /// Size of the picture itself, when it was decoded (not for a thumbnail taken from the cache).
    pub original: Option<(u32, u32)>,
    pub items: Vec<Item>,
    pub from_exif_thumbnail: bool,
}

pub struct Done {
    pub key: Key,
    pub result: Result<Thumb, String>,
}

pub struct Pool {
    tx: Sender<Req>,
    pub rx: Receiver<Done>,
}

pub fn cache_path(case: &std::path::Path) -> PathBuf {
    case.with_extension("hfsthumbs")
}

/// Delete the thumbnail cache of a case.
pub fn clear_cache(case: &std::path::Path) -> std::io::Result<bool> {
    let p = cache_path(case);
    let mut any = false;
    for ext in ["hfsthumbs", "hfsthumbs-wal", "hfsthumbs-shm"] {
        let f = p.with_extension(ext);
        if f.exists() {
            std::fs::remove_file(f)?;
            any = true;
        }
    }
    Ok(any)
}

impl Pool {
    pub fn start(ctx: eframe::egui::Context, case: PathBuf, threads: usize) -> Pool {
        let (tx, jobs) = channel::<Req>();
        let (out, rx) = channel::<Done>();
        let jobs = Arc::new(Mutex::new(jobs));
        for _ in 0..threads.max(1) {
            let (jobs, out, ctx, case) = (jobs.clone(), out.clone(), ctx.clone(), case.clone());
            std::thread::spawn(move || {
                let cache = open_cache(&case);
                let mut mounted: HashMap<(String, usize), Arc<dyn FileSystem>> = HashMap::new();
                loop {
                    let req = match jobs.lock().map(|j| j.recv()) {
                        Ok(Ok(r)) => r,
                        _ => break,
                    };
                    let result = make(&req, cache.as_ref(), &mut mounted);
                    if out.send(Done { key: req.key, result }).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
        }
        Pool { tx, rx }
    }

    pub fn request(&self, r: Req) {
        let _ = self.tx.send(r);
    }
}

fn open_cache(case: &std::path::Path) -> Option<rusqlite::Connection> {
    let c = rusqlite::Connection::open(cache_path(case)).ok()?;
    c.busy_timeout(std::time::Duration::from_secs(5)).ok()?;
    c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; CREATE TABLE IF NOT EXISTS thumbs (carved INTEGER NOT NULL, id INTEGER NOT NULL, dim INTEGER NOT NULL, w INTEGER NOT NULL, h INTEGER NOT NULL, jpeg BLOB NOT NULL, PRIMARY KEY (carved, id, dim));").ok()?;
    Some(c)
}

fn from_cache(c: &rusqlite::Connection, k: Key) -> Option<Thumb> {
    let (w, h, jpeg): (i64, i64, Vec<u8>) = c.query_row("SELECT w, h, jpeg FROM thumbs WHERE carved = ? AND id = ? AND dim = ?", rusqlite::params![k.carved, k.id, k.dim], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()?;
    let img = image::load_from_memory(&jpeg).ok()?.to_rgba8();
    (img.width() as i64 == w && img.height() as i64 == h).then(|| Thumb { w: w as usize, h: h as usize, rgba: img.into_raw(), original: None, items: Vec::new(), from_exif_thumbnail: false })
}

fn to_cache(c: &rusqlite::Connection, k: Key, t: &Thumb) {
    let Some(rgb) = image::RgbaImage::from_raw(t.w as u32, t.h as u32, t.rgba.clone()) else { return };
    let rgb = image::DynamicImage::ImageRgba8(rgb).to_rgb8();
    let mut buf = Vec::new();
    if image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 84).encode_image(&rgb).is_ok() {
        let _ = c.execute("INSERT OR REPLACE INTO thumbs(carved, id, dim, w, h, jpeg) VALUES (?, ?, ?, ?, ?, ?)", rusqlite::params![k.carved, k.id, k.dim, t.w as i64, t.h as i64, buf]);
    }
}

fn read_bytes(mounted: &mut HashMap<(String, usize), Arc<dyn FileSystem>>, r: &Req, limit: usize) -> Result<worker::Loaded, String> {
    let (record, raw_range) = match r.source {
        Source::File(rec) => (rec, None),
        Source::Carved(off, len) => (0, Some((off, len))),
    };
    worker::read(mounted, &ReadRequest { seq: 0, evidence_path: r.evidence_path.clone(), partition: r.partition, record, stream: String::new(), limit, raw_range })
}

fn orientation(items: &[Item]) -> u32 {
    items.iter().find(|i| i.key == "Orientation").and_then(|i| i.value.parse().ok()).unwrap_or(1)
}

fn upright(img: image::DynamicImage, o: u32) -> image::DynamicImage {
    match o {
        3 => img.rotate180(),
        6 => img.rotate90(),
        8 => img.rotate270(),
        2 => img.fliph(),
        4 => img.flipv(),
        5 => img.rotate90().fliph(),
        7 => img.rotate270().fliph(),
        _ => img,
    }
}

fn make(r: &Req, cache: Option<&rusqlite::Connection>, mounted: &mut HashMap<(String, usize), Arc<dyn FileSystem>>) -> Result<Thumb, String> {
    if !r.preview {
        if let Some(t) = cache.and_then(|c| from_cache(c, r.key)) {
            return Ok(t);
        }
    }
    let dim = r.key.dim.max(32);
    let looks_jpeg = r.name.to_ascii_lowercase().rsplit_once('.').is_some_and(|(_, e)| matches!(e, "jpg" | "jpeg" | "jpe" | "jfif"));
    // First a short read: a photo's EXIF thumbnail is near the start.
    let first = read_bytes(mounted, r, if r.preview || !looks_jpeg { 24 << 20 } else { 512 << 10 })?;
    let mut data = first.bytes.to_vec();
    let mut truncated = first.truncated;
    let mut thumb_range = if data.starts_with(&[0xFF, 0xD8]) { metadata::exif_thumbnail(&data) } else { None };
    let mut use_exif_thumb = !r.preview && thumb_range.is_some();
    // The embedded thumbnail is only a shortcut when it shows the same picture: a phone may store a letterboxed one,
    // and an edited photo keeps its original thumbnail. If its shape differs from the picture's, decode the picture.
    if use_exif_thumb {
        let head = metadata::read(&r.name, &data);
        let dims = head.iter().find(|i| i.key == "Width").and_then(|w| w.value.parse::<f64>().ok()).zip(head.iter().find(|i| i.key == "Height").and_then(|h| h.value.parse::<f64>().ok()));
        let thumb_dims = thumb_range.and_then(|(a, b)| image::ImageReader::new(std::io::Cursor::new(&data[a..b])).with_guessed_format().ok().and_then(|r| r.into_dimensions().ok()));
        match (dims, thumb_dims) {
            (Some((w, h)), Some((tw, th))) if w > 0.0 && h > 0.0 && th > 0 => {
                // Compare the shapes whichever way round either is stored.
                let (a, b) = (w.max(h) / w.min(h), tw.max(th) as f64 / tw.min(th).max(1) as f64);
                if (a - b).abs() / a > 0.03 {
                    use_exif_thumb = false;
                }
            }
            _ => use_exif_thumb = false,
        }
    }
    if !use_exif_thumb && truncated && data.len() < (24 << 20) {
        let full = read_bytes(mounted, r, 24 << 20)?;
        data = full.bytes.to_vec();
        truncated = full.truncated;
        thumb_range = if data.starts_with(&[0xFF, 0xD8]) { metadata::exif_thumbnail(&data) } else { None };
        use_exif_thumb = false;
    }
    let items = metadata::read(&r.name, &data[..data.len().min(4 << 20)]);
    let mut from_exif = false;
    let mut original = None;
    let decoded = if use_exif_thumb {
        let (a, b) = thumb_range.unwrap_or((0, 0));
        from_exif = true;
        image::load_from_memory(&data[a..b]).map_err(|e| e.to_string())
    } else {
        match image::load_from_memory(&data) {
            Ok(i) => {
                original = Some((i.width(), i.height()));
                Ok(i)
            }
            Err(e) => match thumb_range {
                // A damaged or truncated picture still has its embedded thumbnail.
                Some((a, b)) => {
                    from_exif = true;
                    image::load_from_memory(&data[a..b]).map_err(|e2| format!("{e}; the embedded thumbnail also failed: {e2}"))
                }
                None => Err(if truncated { format!("{e} (the picture is larger than the 24 MB read limit)") } else { e.to_string() }),
            },
        }
    }?;
    if original.is_none() {
        original = items.iter().find(|i| i.key == "Width").and_then(|w| w.value.parse::<u32>().ok()).zip(items.iter().find(|i| i.key == "Height").and_then(|h| h.value.parse::<u32>().ok()));
    }
    let img = upright(decoded, orientation(&items)).thumbnail(dim, dim).to_rgba8();
    let t = Thumb { w: img.width() as usize, h: img.height() as usize, rgba: img.into_raw(), original, items: if r.preview { items } else { Vec::new() }, from_exif_thumbnail: from_exif };
    if !r.preview {
        if let Some(c) = cache {
            to_cache(c, r.key, &t);
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2x2 image: a b / c d, as grey values 10 20 / 30 40.
    fn img() -> image::DynamicImage {
        image::DynamicImage::ImageLuma8(image::GrayImage::from_raw(2, 2, vec![10, 20, 30, 40]).unwrap())
    }

    fn pixels(i: &image::DynamicImage) -> Vec<u8> {
        i.to_luma8().into_raw()
    }

    #[test]
    fn exif_orientations_turn_the_picture_upright() {
        // The EXIF values and what the displayed picture looks like (rows left to right).
        assert_eq!(pixels(&upright(img(), 1)), vec![10, 20, 30, 40]);
        assert_eq!(pixels(&upright(img(), 2)), vec![20, 10, 40, 30], "mirrored left-right");
        assert_eq!(pixels(&upright(img(), 3)), vec![40, 30, 20, 10], "turned 180");
        assert_eq!(pixels(&upright(img(), 4)), vec![30, 40, 10, 20], "mirrored top-bottom");
        assert_eq!(pixels(&upright(img(), 5)), vec![10, 30, 20, 40], "transposed");
        assert_eq!(pixels(&upright(img(), 6)), vec![30, 10, 40, 20], "turn 90 clockwise to display");
        assert_eq!(pixels(&upright(img(), 7)), vec![40, 20, 30, 10], "transversed");
        assert_eq!(pixels(&upright(img(), 8)), vec![20, 40, 10, 30], "turn 90 counter-clockwise to display");
        assert_eq!(pixels(&upright(img(), 0)), vec![10, 20, 30, 40], "unknown values change nothing");
    }

    #[test]
    fn the_orientation_comes_from_the_metadata_items() {
        let it = |v: &str| vec![Item { group: "Camera", key: "Orientation".into(), value: v.into() }];
        assert_eq!(orientation(&it("6")), 6);
        assert_eq!(orientation(&it("x")), 1);
        assert_eq!(orientation(&[]), 1);
    }
}
