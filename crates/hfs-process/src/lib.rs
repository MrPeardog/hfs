//! Shared processing steps used by the command line and the case database:
//! opening evidence and mounting its volumes, and the threaded hash/signature scan.

pub mod evidence;
pub mod scan;
pub mod verify;

pub use evidence::{is_mountable, Evidence};
