//! A cached, bounds-checked reader over one extent, for the format sizers.

use hfs_image::ImageSource;

const BLOCK: usize = 1 << 20;

/// Reads bytes of one extent of an image (offsets are relative to the extent's start). Reads past the end of the
/// extent, and failed reads, give `None` / an empty slice, so a sizer that runs off the end simply fails.
pub struct Window<'a> {
    img: &'a dyn ImageSource,
    start: u64,
    len: u64,
    base: u64,
    buf: Vec<u8>,
}

impl<'a> Window<'a> {
    pub fn new(img: &'a dyn ImageSource, start: u64, len: u64) -> Self {
        Self { img, start, len, base: 0, buf: Vec::new() }
    }

    /// Length of the extent.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn cached(&self, off: u64, n: usize) -> bool {
        off >= self.base && off + n as u64 <= self.base + self.buf.len() as u64
    }

    fn load(&mut self, off: u64, n: usize) -> bool {
        let want = n.max(BLOCK) as u64;
        let end = (off + want).min(self.len);
        if end < off + n as u64 {
            return false;
        }
        self.buf.resize((end - off) as usize, 0);
        self.base = off;
        if self.img.read_exact_at(self.start + off, &mut self.buf).is_err() {
            self.buf.clear();
            return false;
        }
        true
    }

    /// Exactly `n` bytes at `off`, or `None` if they are not all inside the extent.
    pub fn bytes(&mut self, off: u64, n: usize) -> Option<&[u8]> {
        if off.checked_add(n as u64)? > self.len {
            return None;
        }
        if n == 0 {
            return Some(&[]);
        }
        if !self.cached(off, n) && !self.load(off, n) {
            return None;
        }
        let s = (off - self.base) as usize;
        Some(&self.buf[s..s + n])
    }

    /// Up to `max` bytes at `off` (fewer at the end of the extent; empty at or past it).
    pub fn peek(&mut self, off: u64, max: usize) -> &[u8] {
        if off >= self.len {
            return &[];
        }
        let n = max.min((self.len - off) as usize);
        if !self.cached(off, n) && !self.load(off, n) {
            return &[];
        }
        let s = (off - self.base) as usize;
        let avail = self.buf.len() - s;
        &self.buf[s..s + avail.min(max)]
    }

    pub fn u8(&mut self, off: u64) -> Option<u8> {
        self.bytes(off, 1).map(|b| b[0])
    }
    pub fn u16le(&mut self, off: u64) -> Option<u16> {
        self.bytes(off, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u16be(&mut self, off: u64) -> Option<u16> {
        self.bytes(off, 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32le(&mut self, off: u64) -> Option<u32> {
        self.bytes(off, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn u32be(&mut self, off: u64) -> Option<u32> {
        self.bytes(off, 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }
    pub fn u64le(&mut self, off: u64) -> Option<u64> {
        self.bytes(off, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn u64be(&mut self, off: u64) -> Option<u64> {
        self.bytes(off, 8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))
    }

    /// Offset of the first occurrence of `needle` that starts in `[from, to)` (and lies inside the extent).
    pub fn find(&mut self, from: u64, to: u64, needle: &[u8]) -> Option<u64> {
        let to = to.min(self.len);
        let mut pos = from;
        while pos < to {
            let chunk = self.peek(pos, 1 << 20);
            if chunk.len() < needle.len() {
                return None;
            }
            if let Some(i) = memchr::memmem::find(chunk, needle) {
                let at = pos + i as u64;
                return (at < to).then_some(at);
            }
            // Step so that a match straddling the end of this chunk is seen in the next one.
            pos += (chunk.len() - needle.len() + 1) as u64;
        }
        None
    }

    /// Offset of the first `byte` at or after `from` and before `to`.
    pub fn find_byte(&mut self, from: u64, to: u64, byte: u8) -> Option<u64> {
        let to = to.min(self.len);
        let mut pos = from;
        while pos < to {
            let chunk = self.peek(pos, 1 << 20);
            if chunk.is_empty() {
                return None;
            }
            let chunk = &chunk[..chunk.len().min((to - pos) as usize)];
            if let Some(i) = memchr::memchr(byte, chunk) {
                return Some(pos + i as u64);
            }
            pos += chunk.len() as u64;
        }
        None
    }
}
