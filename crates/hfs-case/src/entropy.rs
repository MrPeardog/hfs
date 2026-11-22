//! Entropy tests stored in the case: files of a loaded volume, or the raw bytes of a whole volume (which is how an
//! encrypted partition shows, since it has no file system to list). See `hfs_analyze::entropy` for the tests.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::sync::mpsc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hfs_analyze::entropy::{Confidence, EntropyReport, EntropyTester, Verdict, MIN_BYTES};
use hfs_analyze::HIGH_ENTROPY;
use hfs_fs::Entry;
use rusqlite::params;

use crate::export::selection_of;
use crate::ops::{cancel_handle, check_cancel, is_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result};

#[derive(Debug, Clone, Default)]
pub struct EntropyOptions {
    /// Test these paths (a folder means everything under it). Empty: choose files automatically, which are the ones
    /// the hash scan found to have entropy of 7.5 or more (every file of at least 4 KiB when the volume was never scanned).
    pub paths: Vec<String>,
    pub include_deleted: bool,
    /// Skip files smaller than this many bytes (never below 4 KiB, where the statistics mean little).
    pub min_size: u64,
    pub threads: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct EntropySummary {
    pub tested: usize,
    pub failed: usize,
    pub by_verdict: BTreeMap<String, usize>,
    pub seconds: f64,
}

/// One stored result, joined with what is known about the file.
#[derive(Debug, Clone)]
pub struct StoredEntropy {
    /// `None` for a whole-volume test.
    pub file_id: Option<i64>,
    pub volume_id: i64,
    pub bytes: u64,
    pub total_bytes: u64,
    pub entropy: f64,
    pub chi_p: f64,
    pub serial: f64,
    pub pi_error: Option<f64>,
    pub blocks: usize,
    pub random_blocks: usize,
    pub verdict: Verdict,
    pub confidence: Confidence,
    pub format: Option<String>,
    pub profile: Vec<f32>,
    pub notes: String,
    pub tested_at: String,
}

fn profile_text(p: &[f32]) -> String {
    p.iter().map(|v| format!("{v:.2}")).collect::<Vec<_>>().join(",")
}

impl Case {
    fn store_entropy_rows(&mut self, volume_id: i64, rows: &[(Option<i64>, u64, EntropyReport)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO entropy_tests(volume_id, file_id, bytes, total_bytes, entropy, chi_p, serial, pi_error, blocks, random_blocks, verdict, confidence, format, profile, notes, tested_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let at = now_utc();
            for (file_id, total, r) in rows {
                st.execute(params![
                    volume_id,
                    file_id,
                    r.bytes as i64,
                    *total as i64,
                    r.entropy,
                    r.chi_p,
                    r.serial_correlation,
                    r.pi_error_percent,
                    r.blocks as i64,
                    r.random_blocks as i64,
                    r.verdict.key(),
                    r.confidence.key(),
                    r.format,
                    profile_text(&r.profile),
                    r.notes.join("\n"),
                    at
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The stored entropy results of a volume (its files and the whole-volume test), most suspicious first.
    pub fn entropy_results(&self, volume_id: i64) -> Result<Vec<StoredEntropy>> {
        let mut st = self.conn.prepare(
            "SELECT file_id, volume_id, bytes, total_bytes, entropy, chi_p, serial, pi_error, blocks, random_blocks, verdict, confidence, format, profile, notes, tested_at
             FROM entropy_tests WHERE volume_id = ?
             ORDER BY CASE verdict WHEN 'encrypted' THEN 0 WHEN 'not-uniform' THEN 1 WHEN 'known-format' THEN 2 ELSE 3 END, CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, entropy DESC",
        )?;
        let rows = st.query_map([volume_id], |r| {
            let profile: String = r.get(13)?;
            Ok(StoredEntropy {
                file_id: r.get(0)?,
                volume_id: r.get(1)?,
                bytes: r.get::<_, i64>(2)? as u64,
                total_bytes: r.get::<_, i64>(3)? as u64,
                entropy: r.get(4)?,
                chi_p: r.get(5)?,
                serial: r.get(6)?,
                pi_error: r.get(7)?,
                blocks: r.get::<_, i64>(8)? as usize,
                random_blocks: r.get::<_, i64>(9)? as usize,
                verdict: Verdict::from_key(&r.get::<_, String>(10)?).unwrap_or(Verdict::Structured),
                confidence: Confidence::from_key(&r.get::<_, String>(11)?).unwrap_or(Confidence::Low),
                format: r.get(12)?,
                profile: profile.split(',').filter_map(|v| v.parse().ok()).collect(),
                notes: r.get(14)?,
                tested_at: r.get(15)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Files of a volume whose stored hash-scan entropy is at least `min`, and whether the volume was scanned at all.
    fn high_entropy_files(&self, volume_id: i64, min: f64) -> Result<(bool, HashSet<i64>)> {
        let scanned: bool = self.conn.query_row("SELECT EXISTS(SELECT 1 FROM hashes h JOIN files f ON f.id = h.file_id WHERE f.volume_id = ?)", [volume_id], |r| r.get(0))?;
        let mut st = self.conn.prepare("SELECT h.file_id FROM hashes h JOIN files f ON f.id = h.file_id WHERE f.volume_id = ? AND h.stream = '' AND h.entropy >= ?")?;
        let ids = st.query_map(params![volume_id, min], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<HashSet<_>>>()?;
        Ok((scanned, ids))
    }
}

/// Feeds the tester, refusing more data once the job was stopped (a huge file must not delay a stop).
struct Feed<'a> {
    tester: &'a mut EntropyTester,
    stop: &'a (dyn Fn() -> bool + Sync),
}

impl Write for Feed<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if (self.stop)() {
            return Err(hfs_process::scan::stopped());
        }
        self.tester.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Test files of a volume (see [`EntropyOptions`]) and store a result for each.
pub fn test_files(case: &mut Case, evidence_id: i64, part: Option<usize>, opts: &EntropyOptions, progress: &mut dyn FnMut(Progress<'_>)) -> Result<EntropySummary> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    if vol.ingested_at.is_none() {
        return other(format!("evidence {evidence_id} partition {} has no loaded file listing", vol.idx));
    }
    let selected: Vec<String> = opts.paths.iter().map(|p| p.trim_matches('/').to_string()).collect();
    let all: Vec<(i64, Entry)> = case.load_entries(vol.id)?;
    let min_size = opts.min_size.max(MIN_BYTES);
    let (scanned, high) = if selected.is_empty() { case.high_entropy_files(vol.id, HIGH_ENTROPY)? } else { (false, HashSet::new()) };
    let items: Vec<&(i64, Entry)> = all
        .iter()
        .filter(|(id, e)| {
            if e.is_dir || e.size < min_size {
                return false;
            }
            if selected.is_empty() {
                (opts.include_deleted || !e.deleted) && (!scanned || high.contains(id))
            } else {
                selection_of(&e.path, &selected).is_some() && (opts.include_deleted || !e.deleted)
            }
        })
        .collect();
    let total = items.len();
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let fs = ev.mount(partition)?;
    let threads = opts.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get())).clamp(1, 16);
    let started = std::time::Instant::now();
    let what = if selected.is_empty() { if scanned { "files with entropy of 7.5 or more".to_string() } else { "all files (the volume was not scanned)".to_string() } } else { selected.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ") };
    case.log("entropy-start", &format!("evidence {evidence_id} partition {}: {total} file(s): {what}", vol.idx))?;

    let handle = cancel_handle();
    let stop = move || handle.as_ref().is_some_and(|f| f.load(Ordering::Relaxed));
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, io::Result<EntropyReport>)>();
    let mut summary = EntropySummary::default();
    let mut batch: Vec<(Option<i64>, u64, EntropyReport)> = Vec::new();
    let mut outcome: Result<()> = Ok(());
    std::thread::scope(|sc| {
        for _ in 0..threads {
            let (tx, next, items, fs, stop) = (tx.clone(), &next, &items, &fs, &stop);
            sc.spawn(move || loop {
                if stop() {
                    break;
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((_, e)) = items.get(i).copied() else { break };
                let mut tester = EntropyTester::new();
                let r = fs.copy_to(e.record, &mut Feed { tester: &mut tester, stop }).map(|_| tester.finish());
                if tx.send((i, r)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        let mut done = 0usize;
        for (i, r) in rx {
            done += 1;
            if done.is_multiple_of(25) || done == total {
                progress(Progress::Entropy { done, total });
            }
            let (id, e) = items[i];
            match r {
                Ok(rep) => {
                    *summary.by_verdict.entry(rep.verdict.key().to_string()).or_default() += 1;
                    summary.tested += 1;
                    batch.push((Some(*id), e.size, rep));
                }
                Err(err) if hfs_process::scan::is_stopped(&err) => {}
                Err(_) => summary.failed += 1,
            }
            if batch.len() >= 500 {
                if let Err(err) = case.store_entropy_rows(vol.id, &batch) {
                    outcome = Err(err);
                }
                batch.clear();
            }
        }
    });
    outcome?;
    case.store_entropy_rows(vol.id, &batch)?;
    summary.seconds = started.elapsed().as_secs_f64();
    let stopped = check_cancel().is_err();
    let by = summary.by_verdict.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    case.log(
        if stopped { "entropy-stopped" } else { "entropy" },
        &format!("evidence {evidence_id} partition {}: {} of {total} file(s) tested in {:.1}s, {} unreadable: {by}", vol.idx, summary.tested, summary.seconds, summary.failed),
    )?;
    if stopped {
        return Err(hfs_process::scan::stopped().into());
    }
    Ok(summary)
}

/// Test a whole volume's raw bytes, sampling evenly spaced 1 MiB pieces when it is larger than `sample_mib`.
/// A fully encrypted partition has no readable file system and looks uniform from end to end.
pub fn test_volume(case: &mut Case, evidence_id: i64, part: Option<usize>, sample_mib: u64, progress: &mut dyn FnMut(Progress<'_>)) -> Result<EntropyReport> {
    let row = case.evidence_by_id(evidence_id)?;
    let vol = pick_volume(case, evidence_id, part)?;
    let ev = open_image(&row)?;
    let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
    let image = ev.volume_image(partition);
    let size = image.size();
    const PIECE: u64 = 1 << 20;
    let cap = sample_mib.max(1) * PIECE;
    let (pieces, step) = if size <= cap { (size.div_ceil(PIECE), PIECE) } else { (cap / PIECE, size / (cap / PIECE)) };
    case.log("entropy-start", &format!("evidence {evidence_id} partition {}: whole volume, {} of {} bytes{}", vol.idx, pieces.min(size.div_ceil(PIECE)) * PIECE.min(size), size, if size > cap { " (sampled)" } else { "" }))?;
    let mut tester = EntropyTester::new();
    let mut buf = vec![0u8; PIECE as usize];
    for i in 0..pieces {
        check_cancel()?;
        let at = i * step;
        let want = PIECE.min(size - at) as usize;
        let mut got = 0;
        while got < want {
            let n = image.read_at(at + got as u64, &mut buf[got..want])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        tester.update(&buf[..got]);
        progress(Progress::Entropy { done: i as usize + 1, total: pieces as usize });
    }
    let report = tester.finish();
    case.store_entropy_rows(vol.id, &[(None, size, report.clone())])?;
    case.log("entropy", &format!("evidence {evidence_id} partition {}: whole volume {} ({:.4} bits per byte, chi-square p {:.3})", vol.idx, report.verdict.label(), report.entropy, report.chi_p))?;
    Ok(report)
}

/// Was this error a stop requested by the user?
pub fn stopped(e: &Error) -> bool {
    is_cancel(e)
}
