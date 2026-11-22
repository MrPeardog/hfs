//! Raw images split into numbered segments: `name.001`, `name.002`, ... (also `.000` first, or
//! `name.dd.001`). The segments are read as one continuous disk; a gap in the numbering is an error.

use std::io;
use std::path::{Path, PathBuf};

use crate::pfile::PFile;
use crate::ImageSource;

/// If `path` ends in a 3-digit (or longer) number, the segment number and the stem before it.
fn split_name(path: &Path) -> Option<(String, u32, usize)> {
    let name = path.file_name()?.to_str()?;
    let (stem, ext) = name.rsplit_once('.')?;
    if ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
        Some((stem.to_string(), ext.parse().ok()?, ext.len()))
    } else {
        None
    }
}

/// True if this looks like the first segment of a split raw image and a second one exists.
pub fn is_split_set(path: &Path) -> bool {
    let Some((stem, n, width)) = split_name(path) else { return false };
    if n > 1 {
        return false;
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    dir.join(format!("{stem}.{:0width$}", n + 1, width = width)).is_file()
}

pub struct SplitImage {
    segments: Vec<(u64, PFile)>,
    size: u64,
    meta: Vec<(String, String)>,
}

impl SplitImage {
    pub fn open(path: &Path) -> io::Result<Self> {
        let (stem, first, width) = split_name(path).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a numbered segment"))?;
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut segments = Vec::new();
        let mut pos = 0u64;
        let mut n = first;
        loop {
            let p: PathBuf = dir.join(format!("{stem}.{n:0width$}", width = width));
            if !p.is_file() {
                break;
            }
            let f = PFile::open(&p)?;
            let len = f.len();
            segments.push((pos, f));
            pos += len;
            n += 1;
        }
        // A later number past a gap would be silently left out: refuse instead.
        for extra in (n + 1)..(n + 4) {
            if dir.join(format!("{stem}.{extra:0width$}", width = width)).is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("segment {stem}.{n:0width$} is missing but {stem}.{extra:0width$} exists", width = width),
                ));
            }
        }
        let meta = vec![
            ("Container".to_string(), "Raw image in segments".to_string()),
            ("Segments".to_string(), segments.len().to_string()),
        ];
        Ok(Self { segments, size: pos, meta })
    }
}

impl ImageSource for SplitImage {
    fn size(&self) -> u64 {
        self.size
    }

    fn metadata(&self) -> Vec<(String, String)> {
        self.meta.clone()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let total = buf.len().min((self.size - offset) as usize);
        let mut done = 0;
        while done < total {
            let pos = offset + done as u64;
            let i = self.segments.partition_point(|(s, _)| *s <= pos) - 1;
            let (start, f) = &self.segments[i];
            let in_seg = pos - start;
            let want = (total - done).min((f.len() - in_seg) as usize);
            f.read_exact_at(in_seg, &mut buf[done..done + want])?;
            done += want;
        }
        Ok(total)
    }
}
