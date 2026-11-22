//! `Case`: the case database, with the long operations (add, verify, scan, load journal) that release the GIL.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use hfs_analyze::hashset::KnownHashes;
use hfs_case::ops::{self, Progress};
use hfs_case::Case as CaseDb;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};

use crate::convert::{case_err, dict, from_sql, to_sql, HfsError};
use crate::evidence::{mount, Volume};

/// Wraps an optional Python callable `progress(stage, done, total, note)` as an engine progress callback.
/// Errors raised by the callable are reported as unraisable and do not stop the operation.
fn progress_fn(cb: Option<Py<PyAny>>) -> impl FnMut(Progress<'_>) {
    move |p| {
        let Some(cb) = &cb else { return };
        Python::attach(|py| {
            let r = match p {
                Progress::Note(s) => cb.call1(py, ("note", 0u64, 0u64, s)),
                Progress::Hashing { done, total } => cb.call1(py, ("hashing", done, total, "")),
                Progress::Scanning { done, total } => cb.call1(py, ("scanning", done as u64, total as u64, "")),
                Progress::Carving { done, total } => cb.call1(py, ("carving", done, total, "")),
                Progress::Entropy { done, total } => cb.call1(py, ("entropy", done as u64, total as u64, "")),
                Progress::Exporting { done, total, .. } => cb.call1(py, ("exporting", done as u64, total as u64, "")),
            };
            if let Err(e) = r {
                e.write_unraisable(py, None);
            }
        });
    }
}

fn verify_dict<'py>(py: Python<'py>, v: &ops::VerifyReport) -> PyResult<Bound<'py, PyDict>> {
    Ok(dict!(py; "md5" => &v.md5, "sha1" => &v.sha1, "verified" => v.verified))
}

#[pyclass(name = "Case", module = "hfs._native")]
pub struct Case {
    inner: Mutex<CaseDb>,
    path: PathBuf,
}

impl Case {
    fn lock(&self) -> PyResult<MutexGuard<'_, CaseDb>> {
        self.inner.lock().map_err(|_| HfsError::new_err("the case was left in an inconsistent state by an earlier error; reopen it"))
    }
}

#[pymethods]
impl Case {
    /// Create a new, empty case file (refuses to overwrite an existing file).
    #[staticmethod]
    #[pyo3(signature = (path, name="", examiner=""))]
    fn create(path: &str, name: &str, examiner: &str) -> PyResult<Self> {
        let case = CaseDb::create(Path::new(path), name, examiner).map_err(case_err)?;
        Ok(Self { inner: Mutex::new(case), path: PathBuf::from(path) })
    }

    /// Open an existing case file for reading and writing.
    #[staticmethod]
    fn open(path: &str) -> PyResult<Self> {
        let case = CaseDb::open(Path::new(path)).map_err(case_err)?;
        Ok(Self { inner: Mutex::new(case), path: PathBuf::from(path) })
    }

    #[getter]
    fn path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    fn meta(&self, key: &str) -> PyResult<Option<String>> {
        self.lock()?.meta(key).map_err(case_err)
    }

    fn summary<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let s = self.lock()?.summary().map_err(case_err)?;
        Ok(dict!(py;
            "evidence" => s.evidence, "volumes" => s.volumes, "files" => s.files, "folders" => s.folders,
            "deleted" => s.deleted, "streams" => s.streams, "hashed" => s.hashed, "hash_errors" => s.hash_errors,
            "known" => s.known, "usn_records" => s.usn_records, "bookmarks" => s.bookmarks,
        ))
    }

    fn evidence<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let rows = self.lock()?.evidence().map_err(case_err)?;
        let list = PyList::empty(py);
        for e in rows {
            list.append(dict!(py;
                "id" => e.id, "label" => e.label, "path" => e.path, "format" => e.format, "size_bytes" => e.size_bytes,
                "stored_md5" => e.stored_md5, "stored_sha1" => e.stored_sha1,
                "computed_md5" => e.computed_md5, "computed_sha1" => e.computed_sha1,
                "hash_verified" => e.hash_verified, "added_at" => e.added_at, "tz" => e.tz,
            ))?;
        }
        Ok(list)
    }

    fn volumes<'py>(&self, py: Python<'py>, evidence_id: i64) -> PyResult<Bound<'py, PyList>> {
        let rows = self.lock()?.volumes(evidence_id).map_err(case_err)?;
        let list = PyList::empty(py);
        for v in rows {
            list.append(dict!(py;
                "id" => v.id, "evidence_id" => v.evidence_id, "index" => v.idx, "scheme" => v.scheme,
                "start_lba" => v.start_lba, "sectors" => v.sectors, "kind" => v.kind, "label" => v.label,
                "fs" => v.fs, "file_count" => v.file_count, "ingested_at" => v.ingested_at,
            ))?;
        }
        Ok(list)
    }

    /// The database id of a volume: the partition `part` of the evidence, or its first one with a loaded file listing.
    #[pyo3(signature = (evidence_id, part=None))]
    fn volume_id(&self, evidence_id: i64, part: Option<usize>) -> PyResult<i64> {
        Ok(ops::pick_volume(&*self.lock()?, evidence_id, part).map_err(case_err)?.id)
    }

    /// Register an image, load the file listing of each readable partition, optionally verifying its hashes.
    #[pyo3(signature = (path, label=None, verify=false, progress=None, tz=None))]
    fn add_image<'py>(&self, py: Python<'py>, path: &str, label: Option<String>, verify: bool, progress: Option<Py<PyAny>>, tz: Option<String>) -> PyResult<Bound<'py, PyDict>> {
        let path = path.to_string();
        let report = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                ops::add_image_in_zone(&mut case, Path::new(&path), label.as_deref(), verify, tz.as_deref(), &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        let volumes = PyList::empty(py);
        for v in &report.volumes {
            volumes.append(dict!(py;
                "index" => v.index, "fs" => &v.fs, "size_bytes" => v.size_bytes, "entries" => v.entries,
                "note" => &v.note, "seconds" => v.seconds,
            ))?;
        }
        let verification = match &report.verification {
            Some(v) => Some(verify_dict(py, v)?),
            None => None,
        };
        Ok(dict!(py;
            "evidence_id" => report.evidence_id, "format" => &report.format, "size_bytes" => report.size_bytes,
            "verification" => verification, "volumes" => volumes,
        ))
    }

    /// Hash an image that is already in the case and compare with the hashes stored in its container.
    #[pyo3(signature = (evidence_id, progress=None))]
    fn verify<'py>(&self, py: Python<'py>, evidence_id: i64, progress: Option<Py<PyAny>>) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                ops::verify_evidence(&mut case, evidence_id, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        verify_dict(py, &r)
    }

    /// Hash and signature-check the files of a volume into the case. `known` is a list of hash-list files.
    #[pyo3(signature = (evidence_id, part=None, deleted=false, streams=true, max_size_mb=None, threads=None, known=None, progress=None))]
    #[allow(clippy::too_many_arguments)]
    fn scan<'py>(
        &self,
        py: Python<'py>,
        evidence_id: i64,
        part: Option<usize>,
        deleted: bool,
        streams: bool,
        max_size_mb: Option<u64>,
        threads: Option<usize>,
        known: Option<Vec<String>>,
        progress: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let mut hashes = None;
        if let Some(files) = &known {
            let mut k = KnownHashes::new();
            for f in files {
                k.load(Path::new(f)).map_err(|e| pyo3::exceptions::PyOSError::new_err(format!("{f}: {e}")))?;
            }
            hashes = Some(k);
        }
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                let opts = ops::ScanOptions {
                    include_deleted: deleted,
                    include_streams: streams,
                    max_bytes: max_size_mb.map(|m| m * 1024 * 1024),
                    threads,
                    known: hashes.as_ref(),
                    only: None,
                };
                ops::scan_volume(&mut case, evidence_id, part, &opts, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        let counts = PyDict::new(py);
        for (k, v) in &r.counts {
            counts.set_item(k, v)?;
        }
        Ok(dict!(py;
            "evidence_id" => r.evidence_id, "partition" => r.partition, "items" => r.items, "counts" => counts,
            "known_matches" => r.known_matches, "seconds" => r.seconds,
        ))
    }

    /// Find files in a volume's unallocated space (or, with `raw`, its whole partition) from their content and store
    /// them in the case's `carved` table.
    #[pyo3(signature = (evidence_id, part=None, raw=false, align=None, types=None, known=None, out=None, progress=None, append=false, custom=None, builtin=true))]
    #[allow(clippy::too_many_arguments)]
    fn carve<'py>(
        &self,
        py: Python<'py>,
        evidence_id: i64,
        part: Option<usize>,
        raw: bool,
        align: Option<u64>,
        types: Option<Vec<String>>,
        known: Option<Vec<String>>,
        out: Option<String>,
        progress: Option<Py<PyAny>>,
        append: bool,
        custom: Option<Vec<String>>,
        builtin: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        // The user's own signatures, by name from the saved library; `builtin=False` carves with only those.
        let custom_sigs = match &custom {
            Some(names) => hfs_carve::pick_signatures(names).map_err(HfsError::new_err)?,
            None => Vec::new(),
        };
        if !builtin && custom_sigs.is_empty() {
            return Err(HfsError::new_err("builtin=False needs custom=[...] (names of saved signatures)"));
        }
        let types = if builtin { types } else { Some(Vec::new()) };
        let mut hashes = None;
        if let Some(files) = &known {
            let mut k = KnownHashes::new();
            for f in files {
                k.load(Path::new(f)).map_err(|e| pyo3::exceptions::PyOSError::new_err(format!("{f}: {e}")))?;
            }
            hashes = Some(k);
        }
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                let opts = ops::CarveOptions { raw, align, types, known: hashes.as_ref(), export_dir: out.as_deref().map(Path::new), append, custom: custom_sigs };
                ops::carve_volume(&mut case, evidence_id, part, &opts, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        let by_ext = PyDict::new(py);
        for (k, v) in &r.by_ext {
            by_ext.set_item(k, v)?;
        }
        Ok(dict!(py;
            "evidence_id" => r.evidence_id, "partition" => r.partition, "extents" => r.extents, "space_bytes" => r.space_bytes,
            "files" => r.hits, "rejected" => r.rejected, "by_ext" => by_ext, "known_matches" => r.known_matches, "seconds" => r.seconds,
        ))
    }

    /// Copy files and folders of a volume to a folder on disk, hashing as it copies, with a manifest CSV.
    #[pyo3(signature = (evidence_id, part, paths, dest, deleted=false, streams=false, full_paths=false, progress=None))]
    #[allow(clippy::too_many_arguments)]
    fn export<'py>(
        &self,
        py: Python<'py>,
        evidence_id: i64,
        part: Option<usize>,
        paths: Vec<String>,
        dest: &str,
        deleted: bool,
        streams: bool,
        full_paths: bool,
        progress: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                let opts = hfs_case::export::ExportOptions { dest: Path::new(dest), include_deleted: deleted, include_streams: streams, full_paths, flagged: Default::default() };
                hfs_case::export::export_paths(&case, evidence_id, part, &paths, &opts, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        Ok(dict!(py;
            "files" => r.files, "folders" => r.folders, "bytes" => r.bytes, "failed" => r.failed, "seconds" => r.seconds,
            "manifest" => r.manifest.to_string_lossy().into_owned(), "manifest_sha256" => r.manifest_sha256,
        ))
    }

    /// Entropy-test files of a volume (the named paths, or when none are named the files the hash scan found to
    /// have entropy of 7.5 or more) and store a result for each.
    #[pyo3(signature = (evidence_id, part=None, paths=None, deleted=false, min_size=0, threads=None, progress=None))]
    #[allow(clippy::too_many_arguments)]
    fn entropy_files<'py>(
        &self,
        py: Python<'py>,
        evidence_id: i64,
        part: Option<usize>,
        paths: Option<Vec<String>>,
        deleted: bool,
        min_size: u64,
        threads: Option<usize>,
        progress: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                let opts = hfs_case::entropy::EntropyOptions { paths: paths.unwrap_or_default(), include_deleted: deleted, min_size, threads };
                hfs_case::entropy::test_files(&mut case, evidence_id, part, &opts, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        let by = PyDict::new(py);
        for (k, v) in &r.by_verdict {
            by.set_item(k, v)?;
        }
        Ok(dict!(py; "tested" => r.tested, "failed" => r.failed, "by_verdict" => by, "seconds" => r.seconds))
    }

    /// Entropy-test a whole volume's raw bytes (sampled in 1 MiB pieces above `sample_mib`); stores and returns the report.
    #[pyo3(signature = (evidence_id, part=None, sample_mib=512, progress=None))]
    fn entropy_volume<'py>(&self, py: Python<'py>, evidence_id: i64, part: Option<usize>, sample_mib: u64, progress: Option<Py<PyAny>>) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                hfs_case::entropy::test_volume(&mut case, evidence_id, part, sample_mib, &mut progress_fn(progress))
            })
            .map_err(case_err)?;
        crate::convert::entropy_dict(py, &r)
    }

    /// Recompute the audit log's hash chain: rows verified, the head hash, and the first broken row (or None).
    fn verify_log<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let c = self.lock()?.verify_log().map_err(case_err)?;
        let broken = c.broken_at.map(|(id, why)| (id, why));
        Ok(dict!(py; "intact" => broken.is_none(), "rows" => c.rows, "head" => c.head, "broken_at" => broken))
    }

    /// Set an evidence item's time zone (an IANA name) and re-read its floating (FAT) times in it; returns how many
    /// files were re-read.
    fn set_timezone(&self, py: Python<'_>, evidence_id: i64, zone: &str) -> PyResult<usize> {
        let zone = zone.to_string();
        py.detach(|| {
            let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
            case.set_evidence_tz(evidence_id, &zone)
        })
        .map_err(case_err)
    }

    /// Read a volume's file listing again from the image, replacing the stored one (hash results are dropped).
    #[pyo3(signature = (evidence_id, part=None))]
    fn reload<'py>(&self, py: Python<'py>, evidence_id: i64, part: Option<usize>) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                ops::reload_volume(&mut case, evidence_id, part)
            })
            .map_err(case_err)?;
        Ok(dict!(py; "evidence_id" => r.evidence_id, "partition" => r.partition, "entries" => r.entries, "seconds" => r.seconds))
    }

    /// Load the NTFS change journal of a volume into the case.
    #[pyo3(signature = (evidence_id, part=None))]
    fn load_journal<'py>(&self, py: Python<'py>, evidence_id: i64, part: Option<usize>) -> PyResult<Bound<'py, PyDict>> {
        let r = py
            .detach(|| {
                let mut case = self.lock().map_err(|e| hfs_case::Error::Other(e.to_string()))?;
                ops::load_journal(&mut case, evidence_id, part)
            })
            .map_err(case_err)?;
        Ok(dict!(py;
            "evidence_id" => r.evidence_id, "partition" => r.partition, "records" => r.records, "resolved" => r.resolved,
            "allocated_bytes" => r.allocated_bytes, "stream_size" => r.stream_size, "seconds" => r.seconds,
        ))
    }

    /// Reopen the image of evidence `evidence_id` and mount one of its partitions to read file contents.
    #[pyo3(signature = (evidence_id, part=None))]
    fn mount(&self, py: Python<'_>, evidence_id: i64, part: Option<usize>) -> PyResult<Volume> {
        let (row, volume) = {
            let case = self.lock()?;
            let row = case.evidence_by_id(evidence_id).map_err(case_err)?;
            let volume = ops::pick_volume(&case, evidence_id, part).map_err(case_err)?;
            (row, volume)
        };
        let ev = py.detach(|| ops::open_image(&row)).map_err(case_err)?;
        mount(py, Arc::new(ev), Some(volume.idx))
    }

    /// Run a read-only SQL query. `?` placeholders are bound from `params`. Returns (column names, rows).
    #[pyo3(signature = (query, params=None))]
    fn sql<'py>(&self, py: Python<'py>, query: &str, params: Option<Vec<Bound<'py, PyAny>>>) -> PyResult<(Vec<String>, Bound<'py, PyList>)> {
        let params = params.unwrap_or_default().iter().map(to_sql).collect::<PyResult<Vec<_>>>()?;
        let path = self.path.clone();
        let q = query.to_string();
        let result = py.detach(move || hfs_case::query_values(&path, &q, &params)).map_err(case_err)?;
        let rows = PyList::empty(py);
        for r in &result.rows {
            let cells = r.iter().map(|v| from_sql(py, v)).collect::<PyResult<Vec<_>>>()?;
            rows.append(PyTuple::new(py, cells)?)?;
        }
        Ok((result.columns, rows))
    }

    /// Save a script's results as the table `x_<name>` (replacing it). Returns the number of rows.
    fn save_table(&self, name: &str, columns: Vec<String>, rows: Vec<Vec<Bound<'_, PyAny>>>) -> PyResult<usize> {
        let rows = rows.iter().map(|r| r.iter().map(to_sql).collect::<PyResult<Vec<_>>>()).collect::<PyResult<Vec<_>>>()?;
        self.lock()?.save_table(name, &columns, &rows).map_err(case_err)
    }

    /// Add a bookmark, optionally on a file (by path, in the given volume).
    #[pyo3(signature = (comment, folder="My Bookmarks", volume_id=None, path=None))]
    fn add_bookmark(&self, comment: &str, folder: &str, volume_id: Option<i64>, path: Option<&str>) -> PyResult<i64> {
        self.lock()?.add_bookmark(volume_id, path, folder, comment).map_err(case_err)
    }

    fn bookmarks<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let rows = self.lock()?.bookmarks().map_err(case_err)?;
        let list = PyList::empty(py);
        for b in rows {
            list.append(dict!(py;
                "id" => b.id, "folder" => b.folder, "path" => b.path, "comment" => b.comment,
                "created_at" => b.created_at, "evidence" => b.evidence,
                "item_kind" => b.item.as_ref().map(|i| i.kind.clone()), "item_time" => b.item.as_ref().and_then(|i| i.time),
                "item_category" => b.item.as_ref().map(|i| i.category.clone()), "item_source" => b.item.as_ref().map(|i| i.source.clone()),
                "item_name" => b.item.as_ref().map(|i| i.name.clone()), "item_detail" => b.item.as_ref().map(|i| i.detail.clone()),
            ))?;
        }
        Ok(list)
    }

    /// Bookmark rows of the artifacts table (by id). Returns how many were added.
    fn bookmark_artifacts(&self, ids: Vec<i64>, folder: &str, comment: &str) -> PyResult<usize> {
        self.lock()?.bookmark_artifacts(&ids, folder, comment).map_err(case_err)
    }

    /// Bookmark rows of the events table (by id). Returns how many were added.
    fn bookmark_events(&self, ids: Vec<i64>, folder: &str, comment: &str) -> PyResult<usize> {
        self.lock()?.bookmark_events(&ids, folder, comment).map_err(case_err)
    }

    /// Move bookmarks to a folder; returns (moved, left because the folder already holds the same bookmark).
    fn move_bookmarks(&self, ids: Vec<i64>, folder: &str) -> PyResult<(usize, usize)> {
        self.lock()?.move_bookmarks(&ids, folder).map_err(case_err)
    }

    fn set_bookmark_comment(&self, ids: Vec<i64>, comment: &str) -> PyResult<usize> {
        self.lock()?.set_bookmark_comment(&ids, comment).map_err(case_err)
    }

    fn delete_bookmarks(&self, ids: Vec<i64>) -> PyResult<usize> {
        self.lock()?.delete_bookmarks(&ids).map_err(case_err)
    }

    fn rename_bookmark_folder(&self, old: &str, new: &str) -> PyResult<usize> {
        self.lock()?.rename_bookmark_folder(old, new).map_err(case_err)
    }

    fn delete_bookmark_folder(&self, folder: &str) -> PyResult<usize> {
        self.lock()?.delete_bookmark_folder(folder).map_err(case_err)
    }

    /// Append an entry to the case's audit log.
    fn log(&self, action: &str, detail: &str) -> PyResult<()> {
        self.lock()?.log(action, detail).map_err(case_err)
    }

    /// The most recent audit log entries, newest first.
    #[pyo3(signature = (limit=20))]
    fn recent_log<'py>(&self, py: Python<'py>, limit: usize) -> PyResult<Bound<'py, PyList>> {
        let rows = self.lock()?.recent_log(limit).map_err(case_err)?;
        let list = PyList::empty(py);
        for l in rows {
            list.append(dict!(py; "at" => l.at, "action" => l.action, "detail" => l.detail))?;
        }
        Ok(list)
    }

    fn __repr__(&self) -> String {
        format!("Case({:?})", self.path())
    }
}
