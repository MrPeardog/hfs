//! Learning, saving and testing the user's own carving signatures. Values cross as JSON text; the Python layer turns
//! them into dicts.

use hfs_carve::{CustomSignature, Sample};
use pyo3::prelude::*;
use serde_json::{json, Value};

use crate::convert::HfsError;

fn read_samples(paths: &[String]) -> PyResult<Vec<Sample>> {
    paths
        .iter()
        .map(|p| std::fs::read(p).map(|data| Sample { name: p.clone(), data }).map_err(|e| pyo3::exceptions::PyOSError::new_err(format!("{p}: {e}"))))
        .collect()
}

fn tests_json(sig: &CustomSignature, samples: &[Sample]) -> Value {
    Value::Array(
        hfs_carve::self_test(sig, samples)
            .into_iter()
            .map(|t| json!({ "name": t.name, "size": t.size, "carved": t.carved, "carved_with_data_after": t.carved_with_data_after, "exact": t.exact }))
            .collect(),
    )
}

/// Work out a signature from sample files: {"signature", "strength", "strength_text", "notes", "tests"} as JSON.
#[pyfunction]
pub fn learn_signature(paths: Vec<String>, name: String, ext: String) -> PyResult<String> {
    let samples = read_samples(&paths)?;
    let p = hfs_carve::learn(&samples, &name, &ext).map_err(HfsError::new_err)?;
    let fixed = hfs_carve::fixed_bytes(&p.signature.pattern().unwrap_or_default());
    let out = json!({
        "signature": p.signature,
        "strength": format!("{:?}", p.strength).to_lowercase(),
        "strength_text": hfs_carve::strength_text(fixed),
        "notes": p.notes,
        "tests": tests_json(&p.signature, &samples),
    });
    Ok(out.to_string())
}

/// Carve each sample with the given signature (JSON) and report the result of each, as JSON.
#[pyfunction]
pub fn test_signature(signature: &str, paths: Vec<String>) -> PyResult<String> {
    let sig: CustomSignature = serde_json::from_str(signature).map_err(|e| HfsError::new_err(format!("signature: {e}")))?;
    sig.validate().map_err(HfsError::new_err)?;
    Ok(tests_json(&sig, &read_samples(&paths)?).to_string())
}

/// The saved signatures, as a JSON list.
#[pyfunction]
pub fn signature_library() -> PyResult<String> {
    let lib = hfs_carve::load_library().map_err(HfsError::new_err)?;
    serde_json::to_string(&lib).map_err(|e| HfsError::new_err(e.to_string()))
}

/// Save a signature (JSON), replacing a saved one of the same name. It is checked first.
#[pyfunction]
pub fn save_signature(signature: &str) -> PyResult<()> {
    let sig: CustomSignature = serde_json::from_str(signature).map_err(|e| HfsError::new_err(format!("signature: {e}")))?;
    hfs_carve::save_signature(sig).map_err(HfsError::new_err)
}

/// Remove a saved signature by name; False if there was none.
#[pyfunction]
pub fn remove_signature(name: &str) -> PyResult<bool> {
    hfs_carve::remove_signature(name).map_err(HfsError::new_err)
}
