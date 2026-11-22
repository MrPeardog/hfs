//! Extracting metadata from the files of a volume (see `hfs_analyze::metadata`) and keeping it in the case, where it
//! can be searched with SQL and used to filter the gallery (camera, date taken, GPS, author, program version...).

use std::io::{self, Write};

use hfs_analyze::metadata::Item;
use hfs_process::scan as pscan;
use rusqlite::params;

use crate::ops::{cancel_handle, check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result, SCAN_BATCH};

const PICTURES: &[&str] = &["jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp", "webp", "tif", "tiff", "dng", "cr2", "nef", "arw"];
const DOCUMENTS: &[&str] = &["docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "doc", "xls", "ppt", "dot", "xlt", "pps", "pdf", "msg"];
const PROGRAMS: &[&str] = &["exe", "dll", "sys", "ocx", "scr", "cpl", "drv", "efi"];
const MEDIA: &[&str] = &["mp3", "mp4", "m4a", "m4v", "mov", "3gp", "wav", "sqlite", "sqlite3", "db"];

#[derive(Debug, Clone)]
pub struct MetadataOptions {
    pub include_deleted: bool,
    pub pictures: bool,
    pub documents: bool,
    pub programs: bool,
    pub media: bool,
    /// Files larger than this are skipped (pictures: only the first 4 MiB are read).
    pub max_file_bytes: u64,
    pub threads: Option<usize>,
}

impl Default for MetadataOptions {
    fn default() -> Self {
        MetadataOptions { include_deleted: false, pictures: true, documents: true, programs: true, media: true, max_file_bytes: 64 << 20, threads: None }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MetadataReport {
    pub files_read: usize,
    pub files_with: usize,
    pub items: usize,
    pub seconds: f64,
}

/// `Some(true)` for pictures (the start of the file is enough), `Some(false)` for other wanted files, `None` if not wanted.
fn wanted(name: &str, o: &MetadataOptions) -> Option<bool> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let e = ext.as_str();
    if PICTURES.contains(&e) {
        o.pictures.then_some(true)
    } else if DOCUMENTS.contains(&e) {
        o.documents.then_some(false)
    } else if PROGRAMS.contains(&e) {
        o.programs.then_some(false)
    } else if MEDIA.contains(&e) {
        o.media.then_some(false)
    } else {
        None
    }
}

struct Capped {
    buf: Vec<u8>,
    max: usize,
}

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let room = self.max - self.buf.len();
        if b.len() > room {
            self.buf.extend_from_slice(&b[..room]);
            return Err(io::Error::other("enough"));
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Poll<'a, 'b>(&'a mut Capped, &'b (dyn Fn() -> bool + Sync));

impl Write for Poll<'_, '_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if (self.1)() {
            return Err(pscan::stopped());
        }
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn flush_batch(case: &mut Case, batch: &mut Vec<(i64, Item)>) -> Result<()> {
    let tx = case.conn.transaction()?;
    {
        let mut st = tx.prepare("INSERT INTO file_metadata(file_id, grp, key, value) VALUES (?, ?, ?, ?)")?;
        for (id, it) in batch.iter() {
            st.execute(params![id, it.group, it.key, it.value])?;
        }
    }
    tx.commit()?;
    batch.clear();
    Ok(())
}

/// Extract the metadata of the chosen volumes `(evidence id, partition)`, replacing what was stored for them before.
pub fn extract_volumes(case: &mut Case, targets: &[(i64, usize)], o: &MetadataOptions, progress: &mut dyn FnMut(Progress)) -> Result<MetadataReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    case.log("metadata-start", &format!("{} volume(s){}", targets.len(), if o.include_deleted { ", with deleted files" } else { "" }))?;
    let mut report = MetadataReport::default();
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("metadata of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let (ids, entries): (Vec<i64>, Vec<_>) = case.load_entries(vol.id)?.into_iter().unzip();
            let planned: Vec<_> = pscan::plan(&entries, o.include_deleted, None, false).into_iter().filter(|p| wanted(&p.item.name, o).is_some() && p.item.size > 0).collect();
            let items: Vec<pscan::ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
            case.conn.execute("DELETE FROM file_metadata WHERE file_id IN (SELECT id FROM files WHERE volume_id = ?)", [vol.id])?;
            let handle = cancel_handle();
            let stop = move || handle.as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));
            let threads = o.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()));
            let work = |fs: &dyn hfs_fs::FileSystem, it: &pscan::ScanItem, stop: &(dyn Fn() -> bool + Sync)| -> io::Result<Vec<Item>> {
                let soft = wanted(&it.name, o) == Some(true);
                let mut cap = Capped { buf: Vec::with_capacity((it.size as usize).min(1 << 20)), max: if soft { 4 << 20 } else { o.max_file_bytes as usize } };
                match fs.copy_stream_to(it.record, &it.stream, &mut Poll(&mut cap, stop)) {
                    Ok(_) => {}
                    Err(e) if pscan::is_stopped(&e) => return Err(e),
                    Err(_) if soft && cap.buf.len() == cap.max => {}
                    Err(e) => return Err(e),
                }
                Ok(hfs_analyze::metadata::read(&it.name, &cap.buf))
            };
            let mut batch: Vec<(i64, Item)> = Vec::new();
            let (mut done, total, mut with) = (0usize, items.len(), 0usize);
            let res = pscan::map_stoppable(fs.as_ref(), &items, threads, Some(o.max_file_bytes.max(4 << 20)), &stop, &work, &mut |i, _it, r| {
                check_cancel()?;
                done += 1;
                report.files_read += 1;
                if let Some(Ok(found)) = r {
                    if !found.is_empty() {
                        with += 1;
                        report.items += found.len();
                        let id = ids[planned[i].entry];
                        batch.extend(found.into_iter().map(|x| (id, x)));
                    }
                }
                if batch.len() >= SCAN_BATCH {
                    flush_batch(case, &mut batch).map_err(|e| io::Error::other(e.to_string()))?;
                }
                if done.is_multiple_of(200) {
                    progress(Progress::Scanning { done, total });
                }
                Ok(())
            });
            flush_batch(case, &mut batch)?;
            report.files_with += with;
            case.conn.execute(
                "INSERT OR REPLACE INTO metadata_runs(volume_id, ran_at, files_read, files_with, items) VALUES (?, ?, ?, ?, ?)",
                params![vol.id, now_utc(), done as i64, with as i64, report.items as i64],
            )?;
            res?;
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("metadata", &format!("{} file(s) read, {} with metadata, {} item(s) in {:.1}s", report.files_read, report.files_with, report.items, report.seconds))?,
        Err(e) => case.log("metadata-stopped", &format!("stopped: {e}; what was extracted is kept"))?,
    }
    outcome?;
    Ok(report)
}
