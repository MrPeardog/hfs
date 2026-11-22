//! Multi-step case operations, shared by the command line and the Python bridge: add an image,
//! verify it, scan a volume, load the change journal.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use hfs_analyze::hashset::KnownHashes;
use hfs_fs::usn::PathResolver;
use hfs_fs::Entry;
use hfs_process::scan as pscan;
use hfs_process::{is_mountable, Evidence};

use crate::{other, Case, Error, EvidenceRow, Result, ScanRow, UsnRow, VolumeRow, SCAN_BATCH};

thread_local! {
    static CANCEL: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> = const { std::cell::RefCell::new(None) };
}

/// Let the long operations run by this thread be stopped: when `flag` becomes true, hashing, scanning, carving and
/// adding an image stop at their next progress point and return an error for which [`is_cancel`] is true. The
/// command line never sets one.
pub fn set_cancel_flag(flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) {
    CANCEL.with(|c| *c.borrow_mut() = flag);
}

/// The flag set for this thread, for handing to worker threads.
pub(crate) fn cancel_handle() -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    CANCEL.with(|c| c.borrow().clone())
}

fn cancel_requested() -> bool {
    CANCEL.with(|c| c.borrow().as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)))
}

pub(crate) fn check_cancel() -> io::Result<()> {
    if cancel_requested() {
        Err(hfs_process::scan::stopped())
    } else {
        Ok(())
    }
}

/// Was this error the user stopping the operation?
pub fn is_cancel(e: &Error) -> bool {
    matches!(e, Error::Io(e) if hfs_process::scan::is_stopped(e))
}

/// Progress reports from a long operation.
pub enum Progress<'a> {
    Note(&'a str),
    Hashing { done: u64, total: u64 },
    Scanning { done: usize, total: usize },
    /// Bytes of unallocated space searched so far.
    Carving { done: u64, total: u64 },
    /// Items of an export handled so far, and bytes written.
    Exporting { done: usize, total: usize, bytes: u64 },
    /// Files (or 1 MiB pieces of a volume) entropy-tested so far.
    Entropy { done: usize, total: usize },
}

/// Reopen the image a case row refers to, refusing if it is no longer the same size.
pub fn open_image(row: &EvidenceRow) -> Result<Evidence> {
    let ev = Evidence::open(Path::new(&row.path)).map_err(|e| Error::Other(format!("{}: {e}", row.path)))?;
    if ev.size() != row.size_bytes {
        return other(format!(
            "{} is {} bytes but the case recorded {}: the image has changed since it was added",
            row.path,
            ev.size(),
            row.size_bytes
        ));
    }
    Ok(ev)
}

/// The volume named by `part`, or the first one whose file listing has been loaded.
pub fn pick_volume(case: &Case, evidence_id: i64, part: Option<usize>) -> Result<VolumeRow> {
    if let Some(idx) = part {
        return case.volume(evidence_id, idx);
    }
    case.volumes(evidence_id)?
        .into_iter()
        .find(|v| v.ingested_at.is_some())
        .map_or_else(|| other(format!("evidence {evidence_id} has no volume with a loaded file listing; name one with a partition number")), Ok)
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub md5: String,
    pub sha1: String,
    /// `None` when the container stores no hash to compare with.
    pub verified: Option<bool>,
}

fn hash_and_record(case: &mut Case, ev: &Evidence, id: i64, progress: &mut dyn FnMut(Progress<'_>)) -> Result<VerifyReport> {
    let (md5, sha1) = hfs_process::verify::hash_image(ev.image.as_ref(), &mut |done, total| {
        progress(Progress::Hashing { done, total });
        check_cancel()
    })?;
    let verified = case.record_verification(id, &md5, &sha1)?;
    Ok(VerifyReport { md5, sha1, verified })
}

/// Hash an image that is already in the case and record the result.
pub fn verify_evidence(case: &mut Case, evidence_id: i64, progress: &mut dyn FnMut(Progress<'_>)) -> Result<VerifyReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let ev = open_image(&row)?;
    hash_and_record(case, &ev, evidence_id, progress)
}

#[derive(Debug, Clone)]
pub struct AddedVolume {
    pub index: usize,
    pub fs: String,
    pub size_bytes: u64,
    /// Number of file-listing entries loaded, if the volume could be read.
    pub entries: Option<usize>,
    /// Why the volume was not loaded.
    pub note: Option<String>,
    pub seconds: f64,
}

#[derive(Debug, Clone)]
pub struct AddReport {
    pub evidence_id: i64,
    pub format: String,
    pub size_bytes: u64,
    pub verification: Option<VerifyReport>,
    pub volumes: Vec<AddedVolume>,
}

/// Register an image, optionally verify its hashes, and load the file listing of every readable partition.
pub fn add_image(case: &mut Case, path: &Path, label: Option<&str>, verify: bool, progress: &mut dyn FnMut(Progress<'_>)) -> Result<AddReport> {
    add_image_in_zone(case, path, label, verify, None, progress)
}

/// Like [`add_image`], with the evidence's time zone (an IANA name; UTC when `None`) set before the listings are
/// loaded, so that floating (FAT) times are read in it from the start.
pub fn add_image_in_zone(case: &mut Case, path: &Path, label: Option<&str>, verify: bool, tz: Option<&str>, progress: &mut dyn FnMut(Progress<'_>)) -> Result<AddReport> {
    if let Some(tz) = tz {
        hfs_fs::time::Zone::parse(tz).map_err(Error::Other)?; // refuse a bad zone before anything is registered
    }
    let ev = Evidence::open(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    let id = case.add_evidence(&ev, label)?;
    if let Some(tz) = tz {
        case.set_evidence_tz(id, tz)?;
    }
    let verification = if verify { Some(hash_and_record(case, &ev, id, progress)?) } else { None };
    let mut volumes = Vec::new();
    for p in &ev.layout.partitions {
        let vol = case.volume(id, p.index)?;
        let mut added = AddedVolume { index: p.index, fs: p.fs.to_string(), size_bytes: p.size(), entries: None, note: None, seconds: 0.0 };
        check_cancel()?;
        if p.snapshot.is_some() {
            // A shadow copy costs as much to list as a whole volume: it is registered, and loaded when asked for.
            added.note = Some("shadow copy: not loaded yet (load it from the Evidence tab, or `hfs case vss CASE --load`)".into());
        } else if is_mountable(p.fs) {
            progress(Progress::Note(&format!("reading partition {} ({})", p.index, p.fs)));
            let started = std::time::Instant::now();
            match ev.mount(p).and_then(|fs| fs.entries()) {
                Ok(entries) => added.entries = Some(case.ingest_files(vol.id, &entries)?),
                Err(e) => added.note = Some(format!("could not be read: {e}")),
            }
            added.seconds = started.elapsed().as_secs_f64();
        } else {
            added.note = Some("not read".into());
        }
        volumes.push(added);
    }
    Ok(AddReport { evidence_id: id, format: format!("{:?}", ev.format), size_bytes: ev.size(), verification, volumes })
}

#[derive(Debug, Clone)]
pub struct ReloadReport {
    pub evidence_id: i64,
    pub partition: usize,
    pub entries: usize,
    pub seconds: f64,
}

/// Read a volume's file listing again from the image and replace the stored one. Use it after the listing
/// logic improves. The hash results attached to the old listing are dropped with it, so scan again afterwards.
pub fn reload_volume(case: &mut Case, evidence_id: i64, part: Option<usize>) -> Result<ReloadReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    if !is_mountable(partition.fs) {
        return other(format!("partition {} is {}, which cannot be read", vol.idx, partition.fs));
    }
    let started = std::time::Instant::now();
    let entries = ev.mount(partition)?.entries()?;
    let n = case.ingest_files(vol.id, &entries)?;
    Ok(ReloadReport { evidence_id, partition: vol.idx, entries: n, seconds: started.elapsed().as_secs_f64() })
}

pub struct ScanOptions<'a> {
    pub include_deleted: bool,
    pub include_streams: bool,
    pub max_bytes: Option<u64>,
    /// Defaults to the number of CPUs.
    pub threads: Option<usize>,
    pub known: Option<&'a KnownHashes>,
    /// Only these files (case file ids); `None` = every file of the volume.
    pub only: Option<&'a std::collections::HashSet<i64>>,
}

impl Default for ScanOptions<'_> {
    fn default() -> Self {
        Self { include_deleted: false, include_streams: true, max_bytes: None, threads: None, known: None, only: None }
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub evidence_id: i64,
    pub partition: usize,
    pub items: usize,
    /// Count of results by status (Match, MISMATCH, AllZero, ERROR, ...).
    pub counts: BTreeMap<String, usize>,
    /// How many items were found in the hash set (0 when none was given).
    pub known_matches: usize,
    pub seconds: f64,
}

/// Hash and signature-check every file of a volume whose listing is loaded, storing the results.
pub fn scan_volume(case: &mut Case, evidence_id: i64, part: Option<usize>, opts: &ScanOptions, progress: &mut dyn FnMut(Progress<'_>)) -> Result<ScanReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let fs = ev.mount(partition)?;

    let (ids, entries): (Vec<i64>, Vec<Entry>) = case.load_entries(vol.id)?.into_iter().unzip();
    let mut planned = pscan::plan(&entries, opts.include_deleted, None, opts.include_streams);
    if let Some(only) = opts.only {
        planned.retain(|p| only.contains(&ids[p.entry]));
    }
    let items: Vec<pscan::ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
    let threads = opts.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()));

    let started = std::time::Instant::now();
    // Logged first so that a scan which is interrupted shows up in the audit trail as started but never finished.
    case.log("scan-start", &format!("evidence {evidence_id} partition {}: {} items", vol.idx, items.len()))?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut batch: Vec<ScanRow> = Vec::new();
    let mut known_matches = 0usize;
    let handle = cancel_handle();
    let stop = move || handle.as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));
    pscan::scan_stoppable(fs.as_ref(), &items, threads, opts.max_bytes, &stop, &mut |i, it, outcome| {
        check_cancel()?;
        let is_known = match (opts.known, &outcome) {
            (Some(k), pscan::Outcome::Done(s)) => Some(k.contains(s)),
            _ => None,
        };
        known_matches += usize::from(is_known == Some(true));
        let r = ScanRow::from_outcome(ids[planned[i].entry], &it.stream, &outcome, is_known);
        *counts.entry(r.status.clone()).or_default() += 1;
        batch.push(r);
        if batch.len() >= SCAN_BATCH {
            case.store_scan_results(&batch).map_err(|e| io::Error::other(e.to_string()))?;
            batch.clear();
        }
        if (i + 1) % 5000 == 0 {
            progress(Progress::Scanning { done: i + 1, total: items.len() });
        }
        Ok(())
    })?;
    case.store_scan_results(&batch)?;
    let seconds = started.elapsed().as_secs_f64();
    let summary = counts.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    let known_note = if opts.known.is_some() { format!("; {known_matches} in the hash set") } else { String::new() };
    case.log("scan", &format!("evidence {evidence_id} partition {}: {} items in {seconds:.1}s: {summary}{known_note}", vol.idx, items.len()))?;
    Ok(ScanReport { evidence_id, partition: vol.idx, items: items.len(), counts, known_matches, seconds })
}

#[derive(Default)]
pub struct CarveOptions<'a> {
    /// Search the whole partition instead of the file system's unallocated space (for a volume whose file system is
    /// unreadable or has been wiped).
    pub raw: bool,
    /// Try file headers at multiples of this many bytes; the file system's cluster size when not given (512 for `raw`).
    pub align: Option<u64>,
    /// Only these extensions (`jpg`, `pdf`, ...).
    pub types: Option<Vec<String>>,
    pub known: Option<&'a KnownHashes>,
    /// Also save every carved file in this folder as `<offset>.<ext>`.
    pub export_dir: Option<&'a Path>,
    /// Keep the volume's earlier carving results and add to them (carve pictures now, documents later); by default
    /// the earlier results are replaced.
    pub append: bool,
    /// The user's own signatures to look for as well as the built-in kinds (`types` limits only the built-in ones).
    pub custom: Vec<hfs_carve::CustomSignature>,
}

#[derive(Debug, Clone)]
pub struct CarveReport {
    pub evidence_id: i64,
    pub partition: usize,
    pub extents: usize,
    pub space_bytes: u64,
    pub hits: usize,
    /// Header matches whose structure did not hold up, so no file was reported.
    pub rejected: usize,
    pub by_ext: BTreeMap<String, usize>,
    pub known_matches: usize,
    pub seconds: f64,
}

/// Hashes everything written to it, and writes it on to a file when there is one.
struct HashTee<'a> {
    scanner: &'a mut hfs_analyze::Scanner,
    file: Option<std::fs::File>,
}

impl io::Write for HashTee<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        io::Write::write_all(self.scanner, b)?;
        if let Some(f) = self.file.as_mut() {
            io::Write::write_all(f, b)?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Find files in a volume's unallocated space (or in the whole partition with `raw`) from their content, hash each
/// one, and store the results in the case, replacing the volume's earlier carving results.
pub fn carve_volume(case: &mut Case, evidence_id: i64, part: Option<usize>, opts: &CarveOptions<'_>, progress: &mut dyn FnMut(Progress<'_>)) -> Result<CarveReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let image = ev.volume_image(partition);
    let (extents, cluster) = if opts.raw {
        (vec![hfs_fs::Extent { start: 0, len: partition.size() }], 512)
    } else {
        let fs = ev.mount(partition)?;
        (fs.unallocated()?, fs.cluster_size())
    };
    if let Some(dir) = opts.export_dir {
        std::fs::create_dir_all(dir)?;
    }
    let copts = hfs_carve::Options { align: opts.align.unwrap_or(cluster), types: opts.types.clone(), custom: opts.custom.clone() };
    let space_bytes: u64 = extents.iter().map(|e| e.len).sum();
    let started = std::time::Instant::now();
    // The signatures the user supplied are part of how the result was produced: the audit trail records them in full.
    let custom_note = if opts.custom.is_empty() { String::new() } else { format!("; custom signatures: {}", opts.custom.iter().map(hfs_carve::describe).collect::<Vec<_>>().join(" | ")) };
    // Logged first so that an interrupted carve shows up in the audit trail as started but never finished.
    case.log(
        "carve-start",
        &format!("evidence {evidence_id} partition {}: {} extent(s), {:.1} MiB{}{custom_note}", vol.idx, extents.len(), space_bytes as f64 / 1048576.0, if opts.raw { ", whole partition" } else { "" }),
    )?;
    let mut rows: Vec<crate::NewCarved> = Vec::new();
    let mut by_ext: BTreeMap<String, usize> = BTreeMap::new();
    let mut known_matches = 0usize;
    let stats = hfs_carve::carve(
        image.as_ref(),
        &extents,
        &copts,
        &mut |done, total| {
            progress(Progress::Carving { done, total });
            check_cancel()
        },
        &mut |hit| {
            check_cancel()?;
            let mut scanner = hfs_analyze::Scanner::new();
            let file = opts.export_dir.map(|d| std::fs::File::create(d.join(format!("{:010}.{}", hit.offset, hit.ext)))).transpose()?;
            hfs_carve::copy_hit(image.as_ref(), &hit, &mut HashTee { scanner: &mut scanner, file })?;
            let s = scanner.finish("");
            let known = opts.known.map(|k| k.contains(&s));
            known_matches += usize::from(known == Some(true));
            *by_ext.entry(hit.ext.to_string()).or_default() += 1;
            rows.push(crate::NewCarved {
                offset: hit.offset,
                length: hit.len,
                ext: hit.ext.to_string(),
                kind: hit.kind.to_string(),
                md5: s.md5,
                sha1: s.sha1,
                sha256: s.sha256,
                entropy: s.entropy,
                known,
            });
            Ok(())
        },
    )?;
    if opts.append {
        case.add_carved(vol.id, &rows)?;
    } else {
        case.replace_carved(vol.id, &rows)?;
    }
    let seconds = started.elapsed().as_secs_f64();
    let summary = by_ext.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    let what = match &opts.types {
        None => "all types".to_string(),
        Some(t) if t.is_empty() => "custom signatures only".to_string(),
        Some(t) => t.join(","),
    };
    case.log(
        "carve",
        &format!("evidence {evidence_id} partition {}: {} file(s) in {seconds:.1}s ({what}{}): {summary}", vol.idx, stats.hits, if opts.append { ", added to earlier results" } else { "" }),
    )?;
    Ok(CarveReport { evidence_id, partition: vol.idx, extents: extents.len(), space_bytes, hits: stats.hits, rejected: stats.rejected, by_ext, known_matches, seconds })
}

#[derive(Debug, Clone)]
pub struct UsnReport {
    pub evidence_id: i64,
    pub partition: usize,
    pub records: usize,
    /// Records whose whole parent path could be named.
    pub resolved: usize,
    pub allocated_bytes: u64,
    pub stream_size: u64,
    pub seconds: f64,
}

/// Read the NTFS change journal of a volume and store it with parent folders resolved.
pub fn load_journal(case: &mut Case, evidence_id: i64, part: Option<usize>) -> Result<UsnReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let ntfs = ev.mount_ntfs(partition)?;
    let started = std::time::Instant::now();
    let scan = ntfs.read_usn_journal()?;
    // Folder names come from the case's file listing when it is loaded, else from walking the volume again.
    let entries: Vec<Entry> = if vol.ingested_at.is_some() {
        case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect()
    } else {
        ntfs.entries()?
    };
    let mut resolver = PathResolver::new(&entries);
    let rows: Vec<UsnRow> = scan
        .records
        .iter()
        .map(|r| {
            resolver.observe(r);
            let (parent_path, complete) = resolver.parent_path(r);
            UsnRow { record: r, parent_path, complete }
        })
        .collect();
    let records = case.ingest_usn(vol.id, &rows)?;
    let resolved = rows.iter().filter(|r| r.complete).count();
    Ok(UsnReport {
        evidence_id,
        partition: vol.idx,
        records,
        resolved,
        allocated_bytes: scan.allocated_bytes,
        stream_size: scan.stream_size,
        seconds: started.elapsed().as_secs_f64(),
    })
}
