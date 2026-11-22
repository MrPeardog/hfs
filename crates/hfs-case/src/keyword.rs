//! Keyword search of the files of a case: read every file of the chosen volumes (or a folder) from the evidence,
//! search it for the keywords or regular expressions (see `hfs_analyze::keyword`), and store each hit with the text
//! around it. Every search is kept in the case with its terms, options and scope, and logged.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use hfs_analyze::keyword::{Encoding, ItemHit, ItemResult, ItemSearch, Matcher, Options};
use hfs_process::scan as pscan;
use rusqlite::params;

use crate::ops::{cancel_handle, check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result, SCAN_BATCH};

#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// A name for this search, shown in the list of searches (defaults to the first keywords).
    pub name: String,
    pub terms: Vec<String>,
    pub options: Options,
    /// Only files at or under this folder of each volume.
    pub folder: Option<String>,
    pub include_deleted: bool,
    /// Alternate data streams too.
    pub include_streams: bool,
    /// Skip files larger than this.
    pub max_bytes: Option<u64>,
    pub threads: Option<usize>,
    /// Stop reading a file after this many hits.
    pub max_hits_per_file: usize,
    /// Stop the whole search after this many hits.
    pub max_hits_total: usize,
    /// ZIP-based files up to this size are searched part by part (held in memory while they are).
    pub zip_limit: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            name: String::new(),
            terms: Vec::new(),
            options: Options::default(),
            folder: None,
            include_deleted: true,
            include_streams: true,
            max_bytes: None,
            threads: None,
            max_hits_per_file: 1000,
            max_hits_total: 1_000_000,
            zip_limit: 256 << 20,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SearchReport {
    pub search_id: i64,
    /// Files and streams read.
    pub files: usize,
    pub files_with_hits: usize,
    pub bytes: u64,
    pub hits: usize,
    /// Hits per term, in the order of the terms.
    pub per_term: Vec<(String, usize)>,
    /// Files skipped for size, files that could not be read, limits reached.
    pub notes: Vec<String>,
    pub seconds: f64,
}

/// A stored search.
#[derive(Debug, Clone)]
pub struct SearchRow {
    pub id: i64,
    pub name: String,
    pub terms: String,
    pub options: String,
    pub scope: String,
    pub created_at: String,
    pub files: u64,
    pub bytes: u64,
    pub hits: u64,
    pub seconds: f64,
    pub notes: String,
}

fn describe_options(o: &Options) -> String {
    let encs: Vec<&str> = o.encodings().iter().map(|e| e.label()).collect();
    format!(
        "{}{}{}; {}",
        if o.regex { "regular expressions" } else { "plain keywords" },
        if o.case_insensitive { ", ignore case" } else { ", match case" },
        if o.whole_word { ", whole words" } else { "" },
        encs.join(" + ")
    )
}

/// Feeds an [`ItemSearch`], stopping the read when asked to or when the file's hit limit was reached.
struct Feed<'a, 'b> {
    search: &'a mut ItemSearch<'b>,
    stop: &'a (dyn Fn() -> bool + Sync),
    full: bool,
}

impl Write for Feed<'_, '_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if (self.stop)() {
            return Err(pscan::stopped());
        }
        self.search.write_all(b)?;
        if self.search.is_full() {
            self.full = true;
            return Err(io::Error::other("hit limit"));
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Searched {
    result: ItemResult,
    read_error: Option<String>,
}

impl Case {
    pub(crate) fn insert_keyword_hits(&mut self, search_id: i64, rows: &[(i64, String, ItemHit)], terms: &[String]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare("INSERT INTO keyword_hits(search_id, file_id, stream, part, term, encoding, offset, length, before, matched, after) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")?;
            for (file_id, stream, h) in rows {
                st.execute(params![search_id, file_id, stream, h.part, terms[h.hit.term], h.hit.encoding.key(), h.hit.offset as i64, h.hit.length as i64, h.hit.before, h.hit.matched, h.hit.after])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The stored searches, newest first.
    pub fn keyword_searches(&self) -> Result<Vec<SearchRow>> {
        let mut st = self.conn.prepare("SELECT id, name, terms, options, scope, created_at, files, bytes, hits, COALESCE(seconds, 0), COALESCE(notes, '') FROM keyword_searches ORDER BY id DESC")?;
        let rows = st.query_map([], |r| {
            Ok(SearchRow {
                id: r.get(0)?,
                name: r.get(1)?,
                terms: r.get(2)?,
                options: r.get(3)?,
                scope: r.get(4)?,
                created_at: r.get(5)?,
                files: r.get::<_, i64>(6)? as u64,
                bytes: r.get::<_, i64>(7)? as u64,
                hits: r.get::<_, i64>(8)? as u64,
                seconds: r.get(9)?,
                notes: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Delete a search and its hits.
    pub fn delete_keyword_search(&mut self, id: i64) -> Result<bool> {
        let n = self.conn.execute("DELETE FROM keyword_searches WHERE id = ?", [id])?;
        if n > 0 {
            self.log("keyword-delete", &format!("search {id} and its hits deleted"))?;
        }
        Ok(n > 0)
    }

    /// Bookmark the files with hits in a search: one bookmark per file and term, saying how many hits and where the
    /// first one is, in a bookmark folder named after the search. Files bookmarked before are not bookmarked twice.
    pub fn bookmark_keyword_hits(&mut self, search_id: i64, only_terms: Option<&[String]>) -> Result<usize> {
        let name: String = self.conn.query_row("SELECT name FROM keyword_searches WHERE id = ?", [search_id], |r| r.get(0)).map_err(|_| Error::Other(format!("no keyword search {search_id}")))?;
        let folder = format!("Keyword hits: {name}");
        let mut rows: Vec<(i64, String, i64, i64, String, String)> = Vec::new();
        {
            let mut st = self.conn.prepare(
                "SELECT k.file_id, k.term, COUNT(*), MIN(k.offset), MIN(k.part), f.path FROM keyword_hits k JOIN files f ON f.id = k.file_id WHERE k.search_id = ? GROUP BY k.file_id, k.term ORDER BY f.path, k.term",
            )?;
            for r in st.query_map([search_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, String>(4)?, r.get(5)?)))? {
                let r = r?;
                if only_terms.is_none_or(|t| t.iter().any(|x| x == &r.1)) {
                    rows.push(r);
                }
            }
        }
        let at = now_utc();
        let tx = self.conn.transaction()?;
        let mut added = 0;
        {
            let mut exists = tx.prepare("SELECT 1 FROM bookmarks WHERE file_id = ? AND folder = ? AND comment = ?")?;
            let mut ins = tx.prepare("INSERT INTO bookmarks(file_id, folder, path, comment, created_at) VALUES (?, ?, ?, ?, ?)")?;
            for (file_id, term, n, first, part, path) in rows {
                let comment = format!("keyword \"{term}\": {n} hit(s), first at offset {first}{}", if part.is_empty() { String::new() } else { format!(" in {part}") });
                if exists.exists(params![file_id, folder, comment])? {
                    continue;
                }
                ins.execute(params![file_id, folder, path, comment, at])?;
                added += 1;
            }
        }
        tx.commit()?;
        self.log("keyword-bookmark", &format!("search {search_id}: {added} bookmark(s) in \"{folder}\""))?;
        Ok(added)
    }
}

/// Search the given volumes `(evidence id, partition)` of the case, storing one search with all its hits.
pub fn search_volumes(case: &mut Case, targets: &[(i64, usize)], o: &SearchOptions, progress: &mut dyn FnMut(Progress)) -> Result<SearchReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes to search");
    }
    let matcher = Matcher::new(&o.terms, &o.options).map_err(Error::Other)?;
    let terms: Vec<String> = matcher.terms().to_vec();
    let name = if o.name.trim().is_empty() {
        let first: Vec<&str> = terms.iter().take(3).map(String::as_str).collect();
        format!("{}{}", first.join(", "), if terms.len() > 3 { ", ..." } else { "" })
    } else {
        o.name.trim().to_string()
    };
    let scope = format!(
        "{} volume(s){}{}{}",
        targets.len(),
        o.folder.as_deref().filter(|f| !f.is_empty()).map(|f| format!(", folder {f}")).unwrap_or_default(),
        if o.include_deleted { ", with deleted files" } else { "" },
        if o.include_streams { ", with alternate streams" } else { "" }
    );
    let options_text = describe_options(&o.options);
    case.conn.execute(
        "INSERT INTO keyword_searches(name, terms, options, scope, created_at) VALUES (?, ?, ?, ?, ?)",
        params![name, terms.join("\n"), options_text, scope, now_utc()],
    )?;
    let search_id = case.conn.last_insert_rowid();
    case.log("keyword-start", &format!("search {search_id} \"{name}\": {} term(s) ({options_text}); {scope}", terms.len()))?;

    let mut report = SearchReport { search_id, per_term: terms.iter().map(|t| (t.clone(), 0)).collect(), ..Default::default() };
    let outcome = (|| -> Result<()> {
        for (vi, (evidence_id, part)) in targets.iter().enumerate() {
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("volume {} of {}: {} partition {}", vi + 1, targets.len(), row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let (ids, entries): (Vec<i64>, Vec<_>) = case.load_entries(vol.id)?.into_iter().unzip();
            let planned = pscan::plan(&entries, o.include_deleted, o.folder.as_deref(), o.include_streams);
            let items: Vec<pscan::ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
            let threads = o.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()));
            let handle = cancel_handle();
            let total_full = AtomicBool::new(false);
            let stop = move || handle.as_ref().is_some_and(|f| f.load(Ordering::Relaxed));
            let stop_all = |_: ()| stop() || total_full.load(Ordering::Relaxed);
            let mut batch: Vec<(i64, String, ItemHit)> = Vec::new();
            let mut skipped = 0usize;
            let mut unreadable: Vec<String> = Vec::new();
            let work = |fs: &dyn hfs_fs::FileSystem, it: &pscan::ScanItem, stop: &(dyn Fn() -> bool + Sync)| -> io::Result<Searched> {
                let mut search = ItemSearch::new(&matcher, o.max_hits_per_file, o.zip_limit);
                let (full, err) = {
                    let mut feed = Feed { search: &mut search, stop, full: false };
                    let r = fs.copy_stream_to(it.record, &it.stream, &mut feed);
                    (feed.full, r)
                };
                let read_error = match err {
                    Ok(_) => None,
                    Err(_) if full => None,
                    Err(e) if pscan::is_stopped(&e) => return Err(e),
                    Err(e) => Some(e.to_string()),
                };
                Ok(Searched { result: search.finish(), read_error })
            };
            let stop_fn = || stop_all(());
            let mut done = 0usize;
            let total = items.len();
            let mut stopped_for_total = false;
            let res = pscan::map_stoppable(fs.as_ref(), &items, threads, o.max_bytes, &stop_fn, &work, &mut |i, it, r| {
                check_cancel()?;
                done += 1;
                match r {
                    None => skipped += 1,
                    Some(Err(e)) => {
                        if pscan::is_stopped(&e) {
                            return Err(e);
                        }
                        unreadable.push(format!("{}: {e}", entries[planned[i].entry].path));
                    }
                    Some(Ok(s)) => {
                        report.files += 1;
                        report.bytes += s.result.bytes;
                        if let Some(e) = s.read_error {
                            unreadable.push(format!("{}: {e}", entries[planned[i].entry].path));
                        }
                        for n in s.result.notes {
                            report.notes.push(format!("{}: {n}", entries[planned[i].entry].path));
                        }
                        if !s.result.hits.is_empty() {
                            report.files_with_hits += 1;
                        }
                        for h in s.result.hits {
                            if report.hits >= o.max_hits_total {
                                total_full.store(true, Ordering::Relaxed);
                                stopped_for_total = true;
                                break;
                            }
                            report.hits += 1;
                            report.per_term[h.hit.term].1 += 1;
                            batch.push((ids[planned[i].entry], it.stream.clone(), h));
                        }
                        if batch.len() >= SCAN_BATCH {
                            case.insert_keyword_hits(search_id, &batch, &terms).map_err(|e| io::Error::other(e.to_string()))?;
                            batch.clear();
                        }
                    }
                }
                if done.is_multiple_of(500) {
                    progress(Progress::Scanning { done, total });
                }
                Ok(())
            });
            case.insert_keyword_hits(search_id, &batch, &terms)?;
            if skipped > 0 {
                report.notes.push(format!("{skipped} file(s) over the size limit were not searched"));
            }
            if !unreadable.is_empty() {
                report.notes.push(format!("{} file(s) could not be read to the end", unreadable.len()));
                report.notes.extend(unreadable.into_iter().take(10).map(|u| format!("  {u}")));
            }
            match res {
                Ok(()) => {}
                Err(e) if pscan::is_stopped(&e) && stopped_for_total => {
                    report.notes.push(format!("stopped at the limit of {} hits", o.max_hits_total));
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    // Whatever was found is kept, also when the search was stopped or failed; the row says how far it got.
    let notes = report.notes.join("\n");
    case.conn.execute(
        "UPDATE keyword_searches SET files = ?, bytes = ?, hits = ?, seconds = ?, notes = ? WHERE id = ?",
        params![report.files as i64, report.bytes as i64, report.hits as i64, report.seconds, notes, search_id],
    )?;
    let per_term = report.per_term.iter().map(|(t, n)| format!("{t}: {n}")).collect::<Vec<_>>().join("; ");
    match &outcome {
        Ok(()) => case.log("keyword", &format!("search {search_id} \"{name}\": {} file(s) read, {} hit(s) in {} file(s) in {:.1}s ({per_term})", report.files, report.hits, report.files_with_hits, report.seconds))?,
        Err(e) => case.log("keyword-stopped", &format!("search {search_id} \"{name}\" ended early: {e}; {} hit(s) kept", report.hits))?,
    }
    outcome?;
    Ok(report)
}

/// The encodings a hit can be in, for tables.
pub fn encoding_label(key: &str) -> &'static str {
    Encoding::from_key(key).map_or("", Encoding::label)
}
