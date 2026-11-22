//! `Evidence` (an opened image) and `Volume` (a mounted file system), plus hashing helpers.

use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use hfs_analyze::Scanner;
use hfs_fs::usn::PathResolver;
use hfs_process::Evidence as Ev;
use hfs_volume::Partition;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};

use crate::convert::{dict, entry_dict, HfsError};

fn io_err(e: io::Error) -> PyErr {
    e.into()
}

/// Collects up to `max` bytes, then refuses more (the caller treats that as "truncated", not as an error).
struct Limited {
    buf: Vec<u8>,
    max: Option<usize>,
    truncated: bool,
}

impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = self.max.map_or(data.len(), |m| m - self.buf.len());
        if room == 0 && !data.is_empty() {
            self.truncated = true;
            return Err(io::Error::other("limit reached"));
        }
        let n = room.min(data.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An opened evidence image.
#[pyclass(name = "Evidence", module = "hfs._native")]
pub struct Evidence {
    pub(crate) inner: Arc<Ev>,
}

fn partition_dict<'py>(py: Python<'py>, p: &Partition) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    Ok(dict!(py;
        "index" => p.index,
        "start_lba" => p.start_lba,
        "sectors" => p.sectors,
        "size_bytes" => p.size(),
        "offset" => p.offset(),
        "bootable" => p.bootable,
        "kind" => &p.kind,
        "label" => &p.label,
        "fs" => p.fs.to_string(),
        "mountable" => hfs_process::is_mountable(p.fs),
    ))
}

#[pymethods]
impl Evidence {
    #[new]
    fn new(py: Python<'_>, path: &str) -> PyResult<Self> {
        let p = path.to_string();
        let ev = py.detach(move || Ev::open(Path::new(&p))).map_err(io_err)?;
        Ok(Self { inner: Arc::new(ev) })
    }

    #[getter]
    fn path(&self) -> String {
        self.inner.path.to_string_lossy().into_owned()
    }

    #[getter]
    fn format(&self) -> String {
        format!("{:?}", self.inner.format)
    }

    #[getter]
    fn size(&self) -> u64 {
        self.inner.size()
    }

    /// Partition scheme: "MBR", "GPT" or "none".
    #[getter]
    fn scheme(&self) -> &'static str {
        match self.inner.layout.scheme {
            hfs_volume::Scheme::None => "none",
            hfs_volume::Scheme::Mbr => "MBR",
            hfs_volume::Scheme::Gpt => "GPT",
        }
    }

    /// Container-level properties (case info, stored hashes) as a list of (name, value) pairs.
    fn metadata(&self) -> Vec<(String, String)> {
        self.inner.image.metadata()
    }

    fn partitions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for p in &self.inner.layout.partitions {
            list.append(partition_dict(py, p)?)?;
        }
        Ok(list)
    }

    /// Read `length` bytes starting at `offset` of the image (fewer at the end of the image).
    fn read_at<'py>(&self, py: Python<'py>, offset: u64, length: usize) -> PyResult<Bound<'py, PyBytes>> {
        if length > 1 << 30 {
            return Err(PyValueError::new_err("length is limited to 1 GiB per call"));
        }
        let ev = self.inner.clone();
        let buf = py
            .detach(move || -> io::Result<Vec<u8>> {
                let mut buf = vec![0u8; length];
                let mut got = 0;
                while got < length {
                    let n = ev.image.read_at(offset + got as u64, &mut buf[got..])?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                buf.truncate(got);
                Ok(buf)
            })
            .map_err(io_err)?;
        Ok(PyBytes::new(py, &buf))
    }

    /// Mount a partition's file system (the first readable one by default).
    #[pyo3(signature = (index=None))]
    fn mount(&self, py: Python<'_>, index: Option<usize>) -> PyResult<Volume> {
        mount(py, self.inner.clone(), index)
    }

    fn __repr__(&self) -> String {
        format!("Evidence({:?}, {}, {} bytes)", self.path(), self.format(), self.size())
    }
}

pub fn mount(py: Python<'_>, ev: Arc<Ev>, index: Option<usize>) -> PyResult<Volume> {
    let partition = match index {
        Some(i) => ev.partition(i).cloned().ok_or_else(|| HfsError::new_err(format!("the image has no partition {i}")))?,
        None => ev.default_partition().cloned().ok_or_else(|| HfsError::new_err("the image has no partition with a readable file system"))?,
    };
    let (ev2, p2) = (ev.clone(), partition.clone());
    let fs = py.detach(move || ev2.mount(&p2)).map_err(io_err)?;
    Ok(Volume { evidence: ev, partition, fs })
}

/// A mounted NTFS or FAT file system.
#[pyclass(name = "Volume", module = "hfs._native")]
pub struct Volume {
    evidence: Arc<Ev>,
    partition: Partition,
    fs: Box<dyn hfs_fs::FileSystem>,
}

#[pymethods]
impl Volume {
    /// "NTFS", "FAT12", "FAT16" or "FAT32".
    #[getter]
    fn kind(&self) -> &'static str {
        self.fs.kind()
    }

    #[getter]
    fn partition(&self) -> usize {
        self.partition.index
    }

    /// Every file and folder, including deleted ones, as a list of dicts.
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let entries = py.detach(|| self.fs.entries()).map_err(io_err)?;
        let list = PyList::empty(py);
        for e in &entries {
            list.append(entry_dict(py, e)?)?;
        }
        Ok(list)
    }

    /// The contents of a file (`record` is the `record` of an entry). `stream` names an NTFS alternate data
    /// stream. With `max_bytes`, at most that many bytes are returned (a longer file is cut short).
    #[pyo3(signature = (record, stream="", max_bytes=None))]
    fn read<'py>(&self, py: Python<'py>, record: u64, stream: &str, max_bytes: Option<usize>) -> PyResult<Bound<'py, PyBytes>> {
        let data = py
            .detach(|| -> io::Result<Vec<u8>> {
                let mut w = Limited { buf: Vec::new(), max: max_bytes, truncated: false };
                match self.fs.copy_stream_to(record, stream, &mut w) {
                    Ok(_) => Ok(w.buf),
                    Err(_) if w.truncated => Ok(w.buf),
                    Err(e) => Err(e),
                }
            })
            .map_err(io_err)?;
        Ok(PyBytes::new(py, &data))
    }

    /// NTFS only: a record's attributes (type, name, size, residency, runs ...), reparse tag and WOF details.
    fn stat<'py>(&self, py: Python<'py>, record: u64) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
        let ntfs = self.evidence.mount_ntfs(&self.partition).map_err(io_err)?;
        let r = ntfs.stat(record).map_err(io_err)?;
        let attrs = PyList::empty(py);
        for a in &r.attrs {
            attrs.append(dict!(py;
                "type" => a.type_code,
                "type_name" => a.type_name,
                "name" => &a.name,
                "resident" => a.resident,
                "size" => a.size,
                "flags" => a.flags,
                "runs" => a.runs,
                "sparse_runs" => a.sparse_runs,
                "initialized" => a.initialized,
                "first_lcn" => a.first_lcn,
            ))?;
        }
        Ok(dict!(py;
            "record" => r.record,
            "sequence" => r.sequence,
            "in_use" => r.in_use,
            "is_dir" => r.is_dir,
            "base_record" => r.base_record,
            "reparse_tag" => r.reparse_tag,
            "wof" => r.wof,
            "attributes" => attrs,
        ))
    }

    /// NTFS only: the change journal (`$UsnJrnl:$J`) as a list of dicts, with each record's parent folder resolved.
    fn usn<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let (scan, entries) = py
            .detach(|| -> io::Result<_> {
                let ntfs = self.evidence.mount_ntfs(&self.partition)?;
                Ok((ntfs.read_usn_journal()?, ntfs.entries()?))
            })
            .map_err(io_err)?;
        let mut resolver = PathResolver::new(&entries);
        let list = PyList::empty(py);
        for r in &scan.records {
            resolver.observe(r);
            let (parent_path, complete) = resolver.parent_path(r);
            list.append(dict!(py;
                "usn" => r.usn,
                "offset" => r.offset,
                "time" => r.unix_time(),
                "filetime" => r.filetime,
                "reason" => r.reason,
                "reasons" => r.reason_names(),
                "source_info" => r.source_info,
                "attributes" => r.attributes,
                "file_record" => r.file_record(),
                "file_seq" => r.file_seq(),
                "parent_record" => r.parent_record(),
                "parent_seq" => r.parent_seq(),
                "name" => &r.name,
                "parent_path" => parent_path,
                "path_complete" => complete,
            ))?;
        }
        Ok(list)
    }

    fn __repr__(&self) -> String {
        format!("Volume({}, partition {}, {})", self.fs.kind(), self.partition.index, self.evidence.path.display())
    }
}

/// MD5, SHA-1, SHA-256 and entropy of some bytes.
#[pyfunction]
pub fn hash_bytes<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    let mut s = Scanner::new();
    s.write_all(data).map_err(io_err)?;
    let r = s.finish("");
    Ok(dict!(py; "size" => r.size, "md5" => r.md5, "sha1" => r.sha1, "sha256" => r.sha256, "entropy" => r.entropy))
}

/// Decompress a Windows 10 Prefetch file (`MAM` header, XPRESS Huffman stream); data that is not compressed comes back unchanged.
#[pyfunction]
pub fn prefetch_decompress<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
    if data.len() >= 8 && &data[..3] == b"MAM" {
        let out_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if out_len > 256 << 20 {
            return Err(crate::convert::HfsError::new_err("the compressed Prefetch header claims an absurd size"));
        }
        let out = hfs_fs::wof::xpress_huffman_prefetch(&data[8..], out_len).map_err(|e| crate::convert::HfsError::new_err(e.to_string()))?;
        return Ok(pyo3::types::PyBytes::new(py, &out));
    }
    Ok(pyo3::types::PyBytes::new(py, data))
}

/// Entropy test of some bytes: does the data look encrypted? Returns the measures, a verdict and notes.
#[pyfunction]
pub fn entropy_bytes<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    let mut t = hfs_analyze::entropy::EntropyTester::new();
    t.update(data);
    crate::convert::entropy_dict(py, &t.finish())
}

/// Entropy test of a file on disk, read in pieces (any size).
#[pyfunction]
pub fn entropy_file<'py>(py: Python<'py>, path: &str) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(io_err)?;
    let report = py.detach(|| -> std::io::Result<_> {
        let mut t = hfs_analyze::entropy::EntropyTester::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            t.update(&buf[..n]);
        }
        Ok(t.finish())
    });
    crate::convert::entropy_dict(py, &report.map_err(io_err)?)
}

/// File-type signature check of some bytes against a file name (for its extension).
#[pyfunction]
#[pyo3(signature = (data, name=""))]
pub fn classify<'py>(py: Python<'py>, data: &[u8], name: &str) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    let mut s = Scanner::new();
    s.write_all(data).map_err(io_err)?;
    let r = s.finish(name);
    Ok(dict!(py;
        "status" => r.sig.status.to_string(),
        "type" => &r.sig.detected,
        "category" => r.sig.category,
        "expected" => r.sig.expected,
        "entropy" => r.entropy,
        "high_entropy" => r.high_entropy(),
    ))
}

/// The kinds of file `Case.carve(types=...)` can be told to look for: (key, label, group).
#[pyfunction]
pub fn carve_types() -> Vec<(String, String, String)> {
    hfs_carve::catalog().iter().map(|t| (t.key.to_string(), t.label.to_string(), t.group.to_string())).collect()
}
