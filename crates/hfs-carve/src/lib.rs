//! File carving: finding files in space that no file system entry describes (unallocated space, a volume whose
//! file system is gone or unreadable) from what the files themselves look like.
//!
//! A file is recognised by its header and then **sized from its own structure** (a JPEG's marker segments, a PNG's
//! chunks and their CRCs, a ZIP's central directory, an MP4's boxes, a PE's section table, ...), not by guessing
//! a footer, so an embedded thumbnail or a second `%%EOF` does not cut a file short and a hit is a whole, internally
//! consistent file. A candidate whose structure does not hold together is dropped rather than reported with a guessed
//! length. Headers are tried only at allocation-unit boundaries (files start on a cluster), which also keeps false
//! positives down.
//!
//! What cannot be carved this way: fragmented files (the second piece is not where the first one ends), formats with
//! no header (plain text), and files whose first cluster has been overwritten.

mod custom;
mod formats;
mod learn;
mod window;

use std::io;

use hfs_fs::Extent;
use hfs_image::ImageSource;

pub use custom::{describe, fixed_bytes, format_pattern, library_path, load_library, parse_pattern, pick_signatures, remove_signature, save_library, save_signature, CustomSignature, SizeRule};
pub use formats::{catalog, formats, Format, TypeInfo};
pub use learn::{learn, self_test, strength, strength_text, Proposal, Sample, SampleResult, Strength};
pub use window::Window;

/// What a format's sizer found: the exact length of the file and the extension that suits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    pub len: u64,
    pub ext: &'static str,
}

/// A file found in the scanned space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Offset of the file's first byte in the scanned image (a volume's byte offset when a volume is scanned).
    pub offset: u64,
    pub len: u64,
    pub ext: String,
    /// The format that recognised it, such as "JPEG image" (or "<name> (custom)" for a user's signature).
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Headers are tried only at offsets that are a multiple of this (the allocation unit; 512 for a raw scan).
    pub align: u64,
    /// Only these built-in formats, by extension (`jpg`, `png`, ...); `None` = all of them, an empty list = none.
    pub types: Option<Vec<String>>,
    /// The user's own signatures to look for as well (all of them: choose which by what is passed in).
    pub custom: Vec<CustomSignature>,
}

impl Default for Options {
    fn default() -> Self {
        Self { align: 512, types: None, custom: Vec::new() }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub bytes_scanned: u64,
    pub extents: usize,
    pub hits: usize,
    /// Header matches whose structure did not hold up (counted per format name).
    pub rejected: usize,
}

/// Scan `extents` of `img` for files and report each one found. `progress(scanned, total)` is called as the
/// scan advances; an error from it (or from `on_hit`) stops the scan and is returned. Extents must not overlap; they are visited in the order given.
pub fn carve(
    img: &dyn ImageSource,
    extents: &[Extent],
    opts: &Options,
    progress: &mut dyn FnMut(u64, u64) -> io::Result<()>,
    on_hit: &mut dyn FnMut(Hit) -> io::Result<()>,
) -> io::Result<Stats> {
    let align = opts.align.max(1);
    let wanted: Vec<&Format> = formats()
        .iter()
        .filter(|f| opts.types.as_ref().is_none_or(|t| f.exts.iter().any(|e| t.iter().any(|w| w.eq_ignore_ascii_case(e)))))
        .collect();
    // First bytes that can start a header at offset 0 of a candidate, and whether any format's magic sits at offset 4.
    let mut first = [false; 256];
    let mut at4 = false;
    for f in &wanted {
        if f.magic_at == 0 {
            first[f.magic[0] as usize] = true;
        } else if f.magic_at == 4 {
            at4 = true;
        }
    }
    let mut customs = Vec::new();
    for sig in &opts.custom {
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidInput, format!("signature '{}': {e}", sig.name));
        sig.validate().map_err(bad)?;
        customs.push((sig, sig.pattern().map_err(bad)?));
    }
    let total: u64 = extents.iter().map(|e| e.len).sum();
    let mut stats = Stats { extents: extents.len(), ..Stats::default() };
    let mut done = 0u64;
    for e in extents {
        let mut w = Window::new(img, e.start, e.len);
        // First offset in the extent that is a multiple of `align` measured from the start of the image.
        let mut pos = (align - e.start % align) % align;
        let mut next_report = 0u64;
        while pos + 4 <= e.len {
            if pos >= next_report {
                progress(done + pos, total)?;
                next_report = pos + (64 << 20);
            }
            let head = w.peek(pos, 16);
            let candidate = head.len() >= 8 && (first[head[0] as usize] || (at4 && &head[4..8] == b"ftyp"));
            let mut skip = align;
            let mut found = false;
            if candidate {
                let head: [u8; 16] = {
                    let mut h = [0u8; 16];
                    h[..head.len()].copy_from_slice(head);
                    h
                };
                for f in &wanted {
                    if !f.magic_matches(&head) {
                        continue;
                    }
                    match (f.size)(&mut w, pos) {
                        Some(s) if s.len > 0 && pos + s.len <= e.len => {
                            on_hit(Hit { offset: e.start + pos, len: s.len, ext: s.ext.to_string(), kind: f.name.to_string() })?;
                            stats.hits += 1;
                            // The next file cannot start before this one ends; continue at the next boundary.
                            skip = s.len.div_ceil(align) * align;
                            found = true;
                            break;
                        }
                        _ => stats.rejected += 1,
                    }
                }
            }
            if !found {
                for (sig, pat) in &customs {
                    if !sig.matches(&mut w, pos, pat) {
                        continue;
                    }
                    match sig.measure(&mut w, pos, pat, align) {
                        Some(len) if len > 0 && pos + len <= e.len => {
                            on_hit(Hit { offset: e.start + pos, len, ext: sig.ext.clone(), kind: format!("{} (custom)", sig.name) })?;
                            stats.hits += 1;
                            skip = len.div_ceil(align) * align;
                            break;
                        }
                        _ => stats.rejected += 1,
                    }
                }
            }
            pos += skip;
        }
        done += e.len;
        stats.bytes_scanned = done;
    }
    progress(total, total)?;
    Ok(stats)
}

/// Copy a hit's bytes to `out`.
pub fn copy_hit(img: &dyn ImageSource, hit: &Hit, out: &mut dyn io::Write) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    while done < hit.len {
        let n = (buf.len() as u64).min(hit.len - done) as usize;
        img.read_exact_at(hit.offset + done, &mut buf[..n])?;
        out.write_all(&buf[..n])?;
        done += n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
