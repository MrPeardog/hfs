//! Microsoft VHDX reader (Hyper-V, 2012): fixed, dynamic and differencing disks.
//!
//! Layout: file identifier, two headers (64 KiB and 128 KiB, the one with the higher sequence
//! number and a good CRC-32C wins), two region tables that locate the block allocation table (BAT)
//! and the metadata table. The BAT holds 64-bit entries (state in the low 3 bits, file offset in MiB
//! from bit 20); a sector-bitmap entry follows every `chunk_ratio` payload entries. The write log
//! is **not replayed** (the image is never written); a non-empty log is reported in the metadata.

use std::io;
use std::path::{Path, PathBuf};

use crate::pfile::PFile;
use crate::ImageSource;

const MIB: u64 = 1 << 20;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// CRC-32C (Castagnoli), as VHDX uses for headers and region tables.
pub fn crc32c(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0x82F6_3B78 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    let mut c = !0u32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// A GUID in its on-disk (mixed-endian) form from the usual text spelling.
fn g(text: &str) -> [u8; 16] {
    let hex: Vec<u8> = text.bytes().filter(|b| *b != b'-').collect();
    let byte = |i: usize| u8::from_str_radix(std::str::from_utf8(&hex[i * 2..i * 2 + 2]).unwrap(), 16).unwrap();
    let mut o = [0u8; 16];
    for i in 0..4 {
        o[3 - i] = byte(i);
    }
    o[5] = byte(4);
    o[4] = byte(5);
    o[7] = byte(6);
    o[6] = byte(7);
    for i in 8..16 {
        o[i] = byte(i);
    }
    o
}

fn guid_text(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn looks_like_vhdx(path: &Path) -> bool {
    PFile::open(path).ok().and_then(|f| f.read_vec(0, 8).ok()).map(|b| b == b"vhdxfile").unwrap_or(false)
}

pub struct VhdxImage {
    file: PFile,
    size: u64,
    block_size: u64,
    sector_size: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
    has_parent: bool,
    parent: Option<Box<dyn ImageSource>>,
    data_write_guid: [u8; 16],
    meta: Vec<(String, String)>,
}

struct Header {
    seq: u64,
    file_write: [u8; 16],
    data_write: [u8; 16],
    log_guid: [u8; 16],
    log_length: u32,
    log_offset: u64,
}

fn read_header(file: &PFile, at: u64) -> Option<Header> {
    let mut b = file.read_vec(at, 4096).ok()?;
    if &b[..4] != b"head" {
        return None;
    }
    let want = le32(&b, 4);
    b[4..8].fill(0);
    if crc32c(&b) != want {
        return None;
    }
    let mut h = Header {
        seq: le64(&b, 8),
        file_write: [0; 16],
        data_write: [0; 16],
        log_guid: [0; 16],
        log_length: le32(&b, 68),
        log_offset: le64(&b, 72),
    };
    h.file_write.copy_from_slice(&b[16..32]);
    h.data_write.copy_from_slice(&b[32..48]);
    h.log_guid.copy_from_slice(&b[48..64]);
    Some(h)
}

impl VhdxImage {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_depth(path, 0)
    }

    fn open_depth(path: &Path, depth: u32) -> io::Result<Self> {
        if depth > 16 {
            return Err(bad("VHDX parent chain is too deep (or loops)"));
        }
        let file = PFile::open(path)?;
        if file.len() < 1024 * 1024 || file.read_vec(0, 8)? != b"vhdxfile" {
            return Err(bad("not a VHDX file"));
        }
        let hdr = [read_header(&file, 64 * 1024), read_header(&file, 128 * 1024)]
            .into_iter()
            .flatten()
            .max_by_key(|h| h.seq)
            .ok_or_else(|| bad("no valid VHDX header (both checksums fail)"))?;

        // Region table: the later of the two valid copies is not defined; either describes the same regions.
        let mut regions: Vec<([u8; 16], u64, u32)> = Vec::new();
        for at in [192 * 1024u64, 256 * 1024] {
            let mut t = file.read_vec(at, 64 * 1024)?;
            if &t[..4] != b"regi" {
                continue;
            }
            let want = le32(&t, 4);
            t[4..8].fill(0);
            if crc32c(&t) != want {
                continue;
            }
            let n = le32(&t, 8) as usize;
            for i in 0..n.min(2047) {
                let o = 16 + i * 32;
                let mut id = [0u8; 16];
                id.copy_from_slice(&t[o..o + 16]);
                regions.push((id, le64(&t, o + 16), le32(&t, o + 24)));
            }
            break;
        }
        let find = |id: [u8; 16]| regions.iter().find(|r| r.0 == id).copied();
        let (_, bat_off, bat_len) = find(g("2DC27766-F623-4200-9D64-115E9BFD4A08")).ok_or_else(|| bad("VHDX has no BAT region"))?;
        let (_, md_off, md_len) = find(g("8B7CA206-4790-4B9A-B8FE-575F050F886E")).ok_or_else(|| bad("VHDX has no metadata region"))?;

        // Metadata items.
        let md = file.read_vec(md_off, md_len.min(1 << 24) as usize)?;
        if &md[..8] != b"metadata" {
            return Err(bad("VHDX metadata table not found"));
        }
        let count = le16(&md, 10) as usize;
        let item = |id: [u8; 16]| -> Option<&[u8]> {
            for i in 0..count {
                let o = 32 + i * 32;
                if md[o..o + 16] == id {
                    let off = le32(&md, o + 16) as usize;
                    let len = le32(&md, o + 20) as usize;
                    return md.get(off..off + len);
                }
            }
            None
        };
        let params = item(g("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")).ok_or_else(|| bad("VHDX file parameters missing"))?;
        let block_size = le32(params, 0) as u64;
        let has_parent = le32(params, 4) & 2 != 0;
        let size = item(g("2FA54224-CD1B-4876-B211-5DBED83BF4B8")).map(|b| le64(b, 0)).ok_or_else(|| bad("VHDX disk size missing"))?;
        let sector_size = item(g("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")).map(|b| le32(b, 0) as u64).unwrap_or(512);
        if block_size < MIB || !block_size.is_power_of_two() || !matches!(sector_size, 512 | 4096) {
            return Err(bad("VHDX has invalid block or sector size"));
        }
        let chunk_ratio = (1u64 << 23) * sector_size / block_size;
        let raw_bat = file.read_vec(bat_off, bat_len.min(1 << 28) as usize)?;
        let bat: Vec<u64> = raw_bat.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        let blocks = size.div_ceil(block_size);
        let need = blocks + blocks.saturating_sub(1) / chunk_ratio + if has_parent { 1 } else { 0 };
        if (bat.len() as u64) < need.min(blocks) {
            return Err(bad("VHDX block table is too small for the disk size"));
        }

        let mut meta = vec![
            ("Container".to_string(), "Microsoft VHDX".to_string()),
            ("VHDX block size".to_string(), format!("{} MiB", block_size / MIB)),
            ("VHDX logical sector".to_string(), sector_size.to_string()),
            ("VHDX file write id".to_string(), guid_text(&hdr.file_write)),
            ("VHDX data write id".to_string(), guid_text(&hdr.data_write)),
        ];
        if let Some(b) = item(g("BECA12AB-B2E6-4523-93EF-C309E000C746")) {
            meta.push(("VHDX disk id".to_string(), guid_text(b)));
        }
        if hdr.log_guid != [0u8; 16] && hdr.log_length != 0 {
            meta.push((
                "Warning".to_string(),
                format!(
                    "VHDX write log present ({} bytes at {}); it is not replayed, so blocks changed after the last clean close may read old data",
                    hdr.log_length, hdr.log_offset
                ),
            ));
        }

        let mut parent = None;
        if has_parent {
            let loc = item(g("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")).ok_or_else(|| bad("VHDX parent locator missing"))?;
            let pairs = parse_locator(loc);
            let dir = path.parent().unwrap_or(Path::new("."));
            let mut cands: Vec<PathBuf> = Vec::new();
            for key in ["relative_path", "absolute_win32_path", "volume_path"] {
                if let Some((_, v)) = pairs.iter().find(|(k, _)| k == key) {
                    let s = v.replace('\\', "/");
                    if key == "relative_path" {
                        cands.push(dir.join(s.trim_start_matches("./")));
                    } else {
                        cands.push(PathBuf::from(&s));
                    }
                    if let Some(n) = s.rsplit('/').next().filter(|n| !n.is_empty()) {
                        cands.push(dir.join(n));
                    }
                }
            }
            let Some(pp) = cands.iter().find(|p| p.is_file()) else {
                return Err(bad(format!(
                    "this is a differencing VHDX; its parent disk was not found (looked for {})",
                    cands.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
                )));
            };
            let p: Box<dyn ImageSource> = if looks_like_vhdx(pp) {
                let p = VhdxImage::open_depth(pp, depth + 1)?;
                if let Some((_, want)) = pairs.iter().find(|(k, _)| k == "parent_linkage" || k == "parent_linkage2") {
                    let have = guid_text(&p.data_write_guid);
                    if !want.trim_matches(|c| c == '{' || c == '}').eq_ignore_ascii_case(&have) {
                        // The second linkage is for a parent whose first was just rewritten; accept either.
                        let ok2 = pairs
                            .iter()
                            .filter(|(k, _)| k.starts_with("parent_linkage"))
                            .any(|(_, v)| v.trim_matches(|c| c == '{' || c == '}').eq_ignore_ascii_case(&have));
                        if !ok2 {
                            return Err(bad(format!("parent {} does not match this differencing disk (data write id differs)", pp.display())));
                        }
                    }
                }
                Box::new(p)
            } else {
                crate::open(pp)?
            };
            meta.push(("VHDX parent".to_string(), pp.display().to_string()));
            parent = Some(p);
        }
        Ok(Self { file, size, block_size, sector_size, chunk_ratio, bat, has_parent, parent, data_write_guid: hdr.data_write, meta })
    }

    fn fill_parent(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.parent {
            Some(p) => {
                let mut done = 0;
                while done < buf.len() {
                    let n = p.read_at(offset + done as u64, &mut buf[done..])?;
                    if n == 0 {
                        buf[done..].fill(0);
                        break;
                    }
                    done += n;
                }
            }
            None => buf.fill(0),
        }
        Ok(())
    }

    fn payload_entry(&self, block: u64) -> u64 {
        self.bat.get((block + block / self.chunk_ratio) as usize).copied().unwrap_or(0)
    }

    fn bitmap_entry(&self, block: u64) -> u64 {
        let chunk = block / self.chunk_ratio;
        self.bat.get(((chunk + 1) * self.chunk_ratio + chunk) as usize).copied().unwrap_or(0)
    }
}

fn parse_locator(b: &[u8]) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if b.len() < 20 {
        return v;
    }
    let n = le16(b, 18) as usize;
    let utf16 = |o: usize, l: usize| -> Option<String> {
        let raw = b.get(o..o + l)?;
        let u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&u))
    };
    for i in 0..n {
        let o = 20 + i * 12;
        if o + 12 > b.len() {
            break;
        }
        let (ko, vo, kl, vl) = (le32(b, o) as usize, le32(b, o + 4) as usize, le16(b, o + 8) as usize, le16(b, o + 10) as usize);
        if let (Some(k), Some(val)) = (utf16(ko, kl), utf16(vo, vl)) {
            v.push((k, val));
        }
    }
    v
}

impl ImageSource for VhdxImage {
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
        let mut done = 0usize;
        while done < total {
            let pos = offset + done as u64;
            let block = pos / self.block_size;
            let in_block = pos % self.block_size;
            let mut want = (total - done).min((self.block_size - in_block) as usize);
            let e = self.payload_entry(block);
            let state = e & 7;
            let at = (e >> 20) * MIB;
            match state {
                6 => self.file.read_exact_at(at + in_block, &mut buf[done..done + want])?,
                7 if self.has_parent => {
                    // Partially present: the sector bitmap says which sectors are in this file.
                    let be = self.bitmap_entry(block);
                    let bm_at = (be >> 20) * MIB;
                    let first = (block % self.chunk_ratio) * (self.block_size / self.sector_size) + in_block / self.sector_size;
                    let bit = |s: u64| -> io::Result<bool> {
                        if be & 7 != 6 {
                            return Ok(false);
                        }
                        let mut byte = [0u8; 1];
                        self.file.read_exact_at(bm_at + s / 8, &mut byte)?;
                        Ok(byte[0] & (1 << (s % 8)) != 0)
                    };
                    // One sector at a time keeps this simple; merge runs of equal bits.
                    let here = bit(first)?;
                    let mut sectors = 1u64;
                    let max = (want as u64 + in_block % self.sector_size).div_ceil(self.sector_size);
                    while sectors < max && bit(first + sectors)? == here {
                        sectors += 1;
                    }
                    want = want.min((sectors * self.sector_size - in_block % self.sector_size) as usize);
                    let out = &mut buf[done..done + want];
                    if here {
                        self.file.read_exact_at(at + in_block, out)?;
                    } else {
                        self.fill_parent(pos, out)?;
                    }
                }
                // Not present (0), undefined (1), unmapped (3): the parent shows through.
                0 | 1 | 3 if self.has_parent => self.fill_parent(pos, &mut buf[done..done + want])?,
                _ => buf[done..done + want].fill(0),
            }
            done += want;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector() {
        // Standard CRC-32C check value.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn guid_byte_order() {
        // 2DC27766-F623-4200-9D64-115E9BFD4A08 is stored 66 77 C2 2D 23 F6 00 42 9D 64 ...
        let b = g("2DC27766-F623-4200-9D64-115E9BFD4A08");
        assert_eq!(&b[..8], &[0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42]);
        assert_eq!(guid_text(&b), "2dc27766-f623-4200-9d64-115e9bfd4a08");
    }
}
