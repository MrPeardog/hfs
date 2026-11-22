//! Native part of the `hfs` Python package. The pure-Python layer in `python/hfs` builds the friendly API on top.

mod case;
mod convert;
mod evidence;
mod signatures;

use pyo3::prelude::*;

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("HfsError", m.py().get_type::<convert::HfsError>())?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<case::Case>()?;
    m.add_class::<evidence::Evidence>()?;
    m.add_class::<evidence::Volume>()?;
    m.add_function(wrap_pyfunction!(evidence::hash_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(evidence::classify, m)?)?;
    m.add_function(wrap_pyfunction!(evidence::entropy_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(evidence::prefetch_decompress, m)?)?;
    m.add_function(wrap_pyfunction!(evidence::entropy_file, m)?)?;
    m.add_function(wrap_pyfunction!(evidence::carve_types, m)?)?;
    m.add_function(wrap_pyfunction!(signatures::learn_signature, m)?)?;
    m.add_function(wrap_pyfunction!(signatures::test_signature, m)?)?;
    m.add_function(wrap_pyfunction!(signatures::signature_library, m)?)?;
    m.add_function(wrap_pyfunction!(signatures::save_signature, m)?)?;
    m.add_function(wrap_pyfunction!(signatures::remove_signature, m)?)?;
    Ok(())
}
