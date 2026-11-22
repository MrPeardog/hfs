//! Conversions between engine types and plain Python objects (dicts, lists, tuples, bytes).

use hfs_case::SqlValue;
use hfs_fs::Entry;
use pyo3::exceptions::{PyException, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

pyo3::create_exception!(_native, HfsError, PyException, "An error reported by the hfs engine.");

pub fn case_err(e: hfs_case::Error) -> PyErr {
    match e {
        hfs_case::Error::Io(e) => e.into(),
        other => HfsError::new_err(other.to_string()),
    }
}

/// A Python value as an SQLite value: None, bool, int, float, str or bytes.
pub fn to_sql(v: &Bound<'_, PyAny>) -> PyResult<SqlValue> {
    if v.is_none() {
        return Ok(SqlValue::Null);
    }
    if let Ok(b) = v.extract::<bool>() {
        return Ok(SqlValue::Integer(i64::from(b)));
    }
    if let Ok(b) = v.cast::<PyBytes>() {
        return Ok(SqlValue::Blob(b.as_bytes().to_vec()));
    }
    if let Ok(s) = v.extract::<String>() {
        return Ok(SqlValue::Text(s));
    }
    if v.is_instance_of::<pyo3::types::PyInt>() {
        return v.extract::<i64>().map(SqlValue::Integer); // too large for 64 bits: OverflowError
    }
    if let Ok(f) = v.extract::<f64>() {
        return Ok(SqlValue::Real(f));
    }
    Err(PyTypeError::new_err(format!("cannot use a {} as an SQL value (use None, bool, int, float, str or bytes)", v.get_type().name()?)))
}

pub fn from_sql(py: Python<'_>, v: &SqlValue) -> PyResult<Py<PyAny>> {
    Ok(match v {
        SqlValue::Null => py.None(),
        SqlValue::Integer(i) => i.into_pyobject(py)?.into_any().unbind(),
        SqlValue::Real(f) => f.into_pyobject(py)?.into_any().unbind(),
        SqlValue::Text(s) => s.into_pyobject(py)?.into_any().unbind(),
        SqlValue::Blob(b) => PyBytes::new(py, b).into_any().unbind(),
    })
}

/// Build a dict from `key => value` pairs.
macro_rules! dict {
    ($py:expr; $($k:literal => $v:expr),* $(,)?) => {{
        let d = pyo3::types::PyDict::new($py);
        $( d.set_item($k, $v)?; )*
        d
    }};
}
pub(crate) use dict;

/// An entropy report as a dict (see `hfs_analyze::entropy`).
pub fn entropy_dict<'py>(py: Python<'py>, r: &hfs_analyze::entropy::EntropyReport) -> PyResult<Bound<'py, PyDict>> {
    Ok(dict!(py;
        "bytes" => r.bytes,
        "entropy" => r.entropy,
        "chi_square" => r.chi_square,
        "chi_p" => r.chi_p,
        "serial_correlation" => r.serial_correlation,
        "pi_estimate" => r.pi_estimate,
        "pi_error_percent" => r.pi_error_percent,
        "mean" => r.mean,
        "blocks" => r.blocks,
        "random_blocks" => r.random_blocks,
        "profile" => r.profile.clone(),
        "format" => r.format,
        "verdict" => r.verdict.key(),
        "verdict_text" => r.verdict.label(),
        "confidence" => r.confidence.key(),
        "notes" => r.notes.clone(),
    ))
}

pub fn entry_dict<'py>(py: Python<'py>, e: &Entry) -> PyResult<Bound<'py, PyDict>> {
    let streams = PyList::empty(py);
    for s in &e.streams {
        streams.append(dict!(py; "name" => &s.name, "size" => s.size))?;
    }
    Ok(dict!(py;
        "record" => e.record,
        "seq" => e.seq,
        "parent" => e.parent,
        "parent_seq" => e.parent_seq,
        "name" => &e.name,
        "path" => &e.path,
        "is_dir" => e.is_dir,
        "deleted" => e.deleted,
        "size" => e.size,
        "created" => e.created,
        "modified" => e.modified,
        "accessed" => e.accessed,
        "mft_modified" => e.mft_modified,
        "streams" => streams,
    ))
}
