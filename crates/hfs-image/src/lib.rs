//! Evidence image access: a read-only random-access byte source.

pub mod e01;
pub mod ex01;
mod pfile;
pub mod split;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;

/// Read-only random access to an evidence source (image or device).
pub trait ImageSource: Send + Sync {
    /// Total size in bytes of the logical media.
    fn size(&self) -> u64;

    /// Read up to `buf.len()` bytes at `offset`. Returns 0 at or past the end.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Container-level properties (case info, stored hashes, ...) as label/value pairs.
    fn metadata(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Read exactly `buf.len()` bytes at `offset`.
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_at(offset, buf)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past end of image"));
            }
            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// Container format of an image file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Raw,
    /// Raw image in numbered segments (`.001`, `.002`, ...).
    SplitRaw,
    E01,
    /// EnCase EWF2 (`.Ex01`).
    Ex01,
    Vhd,
    Vhdx,
    Vmdk,
}

const EVF_MAGIC: [u8; 8] = [b'E', b'V', b'F', 0x09, 0x0d, 0x0a, 0xff, 0x00];

/// Identify the container format from the file header.
pub fn detect_format(path: &Path) -> io::Result<Format> {
    let mut head = [0u8; 8];
    let mut f = File::open(path)?;
    let n = f.read(&mut head)?;
    if n == 8 && head == EVF_MAGIC {
        Ok(Format::E01)
    } else if n == 8 && head == ex01::SIGNATURE {
        Ok(Format::Ex01)
    } else if n == 8 && &head == b"vhdxfile" {
        Ok(Format::Vhdx)
    } else if n >= 4 && &head[..4] == b"KDMV" || vmdk::is_descriptor(path) {
        Ok(Format::Vmdk)
    } else if split::is_split_set(path) {
        Ok(Format::SplitRaw)
    } else if vhd::looks_like_vhd(path) {
        Ok(Format::Vhd)
    } else {
        Ok(Format::Raw)
    }
}

/// Open an image file, choosing the reader by format.
pub fn open(path: &Path) -> io::Result<Box<dyn ImageSource>> {
    match detect_format(path)? {
        Format::Raw => Ok(Box::new(RawImage::open(path)?)),
        Format::SplitRaw => Ok(Box::new(split::SplitImage::open(path)?)),
        Format::E01 => Ok(Box::new(e01::E01Image::open(path)?)),
        Format::Ex01 => Ok(Box::new(ex01::Ex01Image::open(path)?)),
        Format::Vhd => Ok(Box::new(vhd::VhdImage::open(path)?)),
        Format::Vhdx => Ok(Box::new(vhdx::VhdxImage::open(path)?)),
        Format::Vmdk => Ok(Box::new(vmdk::VmdkImage::open(path)?)),
    }
}

/// A flat (dd/raw) image file.
pub struct RawImage {
    file: Mutex<File>,
    size: u64,
}

impl RawImage {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file: Mutex::new(file), size })
    }
}

impl ImageSource for RawImage {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let want = buf.len().min((self.size - offset) as usize);
        let mut f = self.file.lock().map_err(|_| io::Error::other("image lock poisoned"))?;
        f.seek(SeekFrom::Start(offset))?;
        f.read(&mut buf[..want])
    }
}

/// A byte range of another image, e.g. one partition.
pub struct SubImage {
    inner: std::sync::Arc<dyn ImageSource>,
    offset: u64,
    len: u64,
}

impl SubImage {
    pub fn new(inner: std::sync::Arc<dyn ImageSource>, offset: u64, len: u64) -> Self {
        let len = len.min(inner.size().saturating_sub(offset));
        Self { inner, offset, len }
    }
}

impl ImageSource for SubImage {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = buf.len().min((self.len - offset) as usize);
        self.inner.read_at(self.offset + offset, &mut buf[..n])
    }
}

/// Several byte ranges of another image read as one continuous image, in the order given (a logical volume that
/// is spread over more than one run of extents).
pub struct SegmentImage {
    inner: std::sync::Arc<dyn ImageSource>,
    /// (offset in `inner`, length, first byte of this piece within the whole)
    pieces: Vec<(u64, u64, u64)>,
    len: u64,
}

impl SegmentImage {
    pub fn new(inner: std::sync::Arc<dyn ImageSource>, ranges: &[(u64, u64)]) -> Self {
        let mut pieces = Vec::new();
        let mut at = 0u64;
        for &(off, len) in ranges {
            let len = len.min(inner.size().saturating_sub(off));
            if len > 0 {
                pieces.push((off, len, at));
                at += len;
            }
        }
        Self { inner, pieces, len: at }
    }
}

impl ImageSource for SegmentImage {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let i = self.pieces.partition_point(|p| p.2 + p.1 <= offset);
        let (off, len, start) = self.pieces[i];
        let within = offset - start;
        let n = buf.len().min((len - within) as usize);
        self.inner.read_at(off + within, &mut buf[..n])
    }
}

/// In-memory image, mainly for tests.
pub struct MemImage(pub Vec<u8>);

impl ImageSource for MemImage {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.0.len() as u64;
        if offset >= len {
            return Ok(0);
        }
        let n = buf.len().min((len - offset) as usize);
        buf[..n].copy_from_slice(&self.0[offset as usize..offset as usize + n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_read_and_eof() {
        let img = MemImage((0u8..16).collect());
        let mut b = [0u8; 4];
        img.read_exact_at(6, &mut b).unwrap();
        assert_eq!(b, [6, 7, 8, 9]);
        assert!(img.read_exact_at(14, &mut b).is_err());
        assert_eq!(img.read_at(16, &mut b).unwrap(), 0);
    }
}
