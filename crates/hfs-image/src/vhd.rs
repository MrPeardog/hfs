//! Microsoft VHD reader (Virtual PC format, 2005): fixed, dynamic and differencing disks.
//!
//! Everything is big-endian. A 512-byte footer ("conectix") ends the file (dynamic disks keep a
//! copy at the start too). A dynamic or differencing disk has a second header ("cxsparse") that
//! points at the block allocation table (BAT, 32-bit sector numbers, 0xFFFFFFFF = not allocated);
//! each allocated block is a sector bitmap followed by the data. In a differencing disk a sector
//! whose bitmap bit is clear, and every sector of an unallocated block, comes from the parent.

use std::io;
use std::path::{Path, PathBuf};

use crate::pfile::PFile;
use crate::ImageSource;

const COOKIE: &[u8; 8] = b"conectix";
const SPARSE_COOKIE: &[u8; 8] = b"cxsparse";
const SECTOR: u64 = 512;
const UNUSED: u32 = 0xFFFF_FFFF;
const MAX_PARENT_DEPTH: u32 = 16;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

/// Ones' complement of the byte sum with the checksum field itself counted as zero.
fn checksum(block: &[u8], field: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in block.iter().enumerate() {
        if i < field || i >= field + 4 {
            sum = sum.wrapping_add(b as u32);
        }
    }
    !sum
}

fn guid(b: &[u8]) -> String {
    // Stored as a big-endian GUID.
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        be32(b, 0),
        u16::from_be_bytes([b[4], b[5]]),
        u16::from_be_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fixed,
    Dynamic,
    Differencing,
}

struct Footer {
    kind: Kind,
    data_offset: u64,
    size: u64,
    unique_id: [u8; 16],
    creator: String,
    timestamp: u32,
}

fn parse_footer(b: &[u8]) -> io::Result<Footer> {
    if b.len() < 512 || &b[..8] != COOKIE {
        return Err(bad("not a VHD footer"));
    }
    if checksum(&b[..512], 64) != be32(b, 64) {
        return Err(bad("VHD footer checksum mismatch"));
    }
    let kind = match be32(b, 60) {
        2 => Kind::Fixed,
        3 => Kind::Dynamic,
        4 => Kind::Differencing,
        t => return Err(bad(format!("unsupported VHD disk type {t}"))),
    };
    let mut unique_id = [0u8; 16];
    unique_id.copy_from_slice(&b[68..84]);
    Ok(Footer {
        kind,
        data_offset: be64(b, 16),
        size: be64(b, 48),
        unique_id,
        creator: String::from_utf8_lossy(&b[28..32]).trim().to_string(),
        timestamp: be32(b, 24),
    })
}

pub struct VhdImage {
    file: PFile,
    kind: Kind,
    size: u64,
    block_size: u64,
    /// Bytes of sector bitmap in front of each block's data (padded to a whole sector).
    bitmap_len: u64,
    bat: Vec<u32>,
    parent: Option<Box<dyn ImageSource>>,
    unique_id: [u8; 16],
    meta: Vec<(String, String)>,
}

/// True if the file starts or ends with a valid VHD footer.
pub fn looks_like_vhd(path: &Path) -> bool {
    let Ok(f) = PFile::open(path) else { return false };
    if f.len() < 512 {
        return false;
    }
    if let Ok(b) = f.read_vec(f.len() - 512, 512) {
        if parse_footer(&b).is_ok() {
            return true;
        }
    }
    // Dynamic disks repeat the footer at the start.
    f.read_vec(0, 512).map(|b| &b[..8] == COOKIE && parse_footer(&b).is_ok()).unwrap_or(false)
}

impl VhdImage {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_depth(path, 0)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn unique_id(&self) -> [u8; 16] {
        self.unique_id
    }

    fn open_depth(path: &Path, depth: u32) -> io::Result<Self> {
        if depth > MAX_PARENT_DEPTH {
            return Err(bad("VHD parent chain is too deep (or loops)"));
        }
        let file = PFile::open(path)?;
        if file.len() < 512 {
            return Err(bad("file too small for a VHD"));
        }
        let end = file.read_vec(file.len() - 512, 512)?;
        let footer = match parse_footer(&end) {
            Ok(f) => f,
            Err(e) => {
                // A damaged last footer: use the copy at the start of a dynamic disk.
                let head = file.read_vec(0, 512)?;
                parse_footer(&head).map_err(|_| e)?
            }
        };
        let mut meta = vec![
            ("Container".to_string(), "Microsoft VHD".to_string()),
            (
                "VHD type".to_string(),
                match footer.kind {
                    Kind::Fixed => "fixed",
                    Kind::Dynamic => "dynamic",
                    Kind::Differencing => "differencing",
                }
                .to_string(),
            ),
            ("VHD unique id".to_string(), guid(&footer.unique_id)),
            ("Created by".to_string(), footer.creator.clone()),
            (
                "Created".to_string(),
                // Seconds since 2000-01-01 UTC.
                format_utc(946_684_800 + footer.timestamp as i64),
            ),
        ];
        if footer.kind == Kind::Fixed {
            let avail = file.len() - 512;
            if footer.size > avail {
                return Err(bad("fixed VHD is shorter than its footer says"));
            }
            return Ok(Self {
                file,
                kind: footer.kind,
                size: footer.size,
                block_size: 0,
                bitmap_len: 0,
                bat: Vec::new(),
                parent: None,
                unique_id: footer.unique_id,
                meta,
            });
        }

        let h = file.read_vec(footer.data_offset, 1024)?;
        if &h[..8] != SPARSE_COOKIE {
            return Err(bad("VHD dynamic header not found"));
        }
        if checksum(&h, 36) != be32(&h, 36) {
            return Err(bad("VHD dynamic header checksum mismatch"));
        }
        let bat_offset = be64(&h, 16);
        let entries = be32(&h, 28) as u64;
        let block_size = be32(&h, 32) as u64;
        if block_size < SECTOR || !block_size.is_power_of_two() {
            return Err(bad("VHD block size is not a power of two"));
        }
        if entries.checked_mul(block_size).map(|v| v < footer.size).unwrap_or(true) {
            return Err(bad("VHD block table is too small for the disk size"));
        }
        let bitmap_len = (block_size / SECTOR).div_ceil(8).div_ceil(SECTOR) * SECTOR;
        let raw = file.read_vec(bat_offset, (entries * 4) as usize)?;
        let bat: Vec<u32> = raw.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();

        let mut parent = None;
        if footer.kind == Kind::Differencing {
            let parent_id = &h[40..56];
            let dir = path.parent().unwrap_or(Path::new("."));
            let (found, tried) = locate_parent(&file, &h, dir);
            let Some(ppath) = found else {
                return Err(bad(format!(
                    "this is a differencing VHD; its parent disk was not found (looked for {})",
                    if tried.is_empty() { "<no locator>".to_string() } else { tried.join(", ") }
                )));
            };
            let p: Box<dyn ImageSource> = if looks_like_vhd(&ppath) {
                let p = VhdImage::open_depth(&ppath, depth + 1)?;
                if p.unique_id[..] != *parent_id {
                    return Err(bad(format!(
                        "parent VHD {} is not the parent of this disk (unique id differs)",
                        ppath.display()
                    )));
                }
                Box::new(p)
            } else {
                crate::open(&ppath)?
            };
            meta.push(("VHD parent".to_string(), ppath.display().to_string()));
            parent = Some(p);
        }
        Ok(Self {
            file,
            kind: footer.kind,
            size: footer.size,
            block_size,
            bitmap_len,
            bat,
            parent,
            unique_id: footer.unique_id,
            meta,
        })
    }

    fn read_parent(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.parent {
            Some(p) => {
                // The parent may be shorter than this disk; the rest reads as zeros.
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
}

/// UTC time stamp as `YYYY-MM-DD HH:MM:SS UTC`.
pub(crate) fn format_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// Find the parent disk: the locators (relative "W2ru" first, then absolute "W2ku"), then the
/// parent name field of the header taken relative to the child's folder. Windows paths are split
/// on both separators so a disk made on Windows opens from a copied folder too.
fn locate_parent(file: &PFile, h: &[u8], dir: &Path) -> (Option<PathBuf>, Vec<String>) {
    let mut cands: Vec<PathBuf> = Vec::new();
    let mut loc: Vec<(bool, PathBuf)> = Vec::new();
    for i in 0..8 {
        let o = 576 + i * 24;
        let code = &h[o..o + 4];
        let len = be32(h, o + 12) as usize;
        let off = be64(h, o + 16);
        if len == 0 || off == 0 || len > 4096 || !code.starts_with(b"W") {
            continue;
        }
        let Ok(raw) = file.read_vec(off, len) else { continue };
        let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let s = String::from_utf16_lossy(&units).trim_end_matches('\0').to_string();
        loc.push((code == b"W2ru" || code == b"Wi2r", PathBuf::from(s)));
    }
    loc.sort_by_key(|(relative, _)| !*relative);
    for (relative, p) in loc {
        let s = p.to_string_lossy().replace('\\', "/");
        let name = s.rsplit('/').next().unwrap_or("").to_string();
        if relative {
            cands.push(dir.join(s.trim_start_matches("./")));
        } else {
            cands.push(PathBuf::from(&s));
        }
        // Same file name next to the child (the folder was moved or copied).
        if !name.is_empty() {
            cands.push(dir.join(name));
        }
    }
    let units: Vec<u16> = h[64..576].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    let name = String::from_utf16_lossy(&units).trim_end_matches('\0').replace('\\', "/");
    if let Some(n) = name.rsplit('/').next().filter(|n| !n.is_empty()) {
        cands.push(dir.join(n));
    }
    let tried: Vec<String> = cands.iter().map(|p| p.display().to_string()).collect();
    (cands.into_iter().find(|p| p.is_file()), tried)
}

impl ImageSource for VhdImage {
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
        let buf = &mut buf[..total];
        if self.kind == Kind::Fixed {
            self.file.read_exact_at(offset, buf)?;
            return Ok(total);
        }
        let mut done = 0usize;
        while done < total {
            let pos = offset + done as u64;
            let block = (pos / self.block_size) as usize;
            let in_block = pos % self.block_size;
            let want = (total - done).min((self.block_size - in_block) as usize);
            let out = &mut buf[done..done + want];
            let entry = self.bat.get(block).copied().unwrap_or(UNUSED);
            if entry == UNUSED {
                self.read_parent(pos, out)?;
            } else {
                let block_start = entry as u64 * SECTOR;
                if self.kind == Kind::Dynamic {
                    self.file.read_exact_at(block_start + self.bitmap_len + in_block, out)?;
                } else {
                    self.read_differencing(pos, block_start, in_block, out)?;
                }
            }
            done += want;
        }
        Ok(total)
    }
}

impl VhdImage {
    /// Differencing disk: each sector comes from this file if its bitmap bit is set, else the parent.
    fn read_differencing(&self, pos: u64, block_start: u64, in_block: u64, out: &mut [u8]) -> io::Result<()> {
        let first = in_block / SECTOR;
        let last = (in_block + out.len() as u64 - 1) / SECTOR;
        let bm_first = first / 8;
        let bm_len = (last / 8 - bm_first + 1) as usize;
        let bm = self.file.read_vec(block_start + bm_first, bm_len)?;
        let bit = |s: u64| -> bool {
            let i = (s / 8 - bm_first) as usize;
            bm[i] & (0x80 >> (s % 8)) != 0
        };
        let mut s = first;
        while s <= last {
            let here = bit(s);
            let mut e = s;
            while e < last && bit(e + 1) == here {
                e += 1;
            }
            // Bytes of the request covered by sectors s..=e.
            let lo = (s * SECTOR).max(in_block) - in_block;
            let hi = ((e + 1) * SECTOR).min(in_block + out.len() as u64) - in_block;
            let seg = &mut out[lo as usize..hi as usize];
            if here {
                self.file.read_exact_at(block_start + self.bitmap_len + in_block + lo, seg)?;
            } else {
                self.read_parent(pos + lo, seg)?;
            }
            s = e + 1;
        }
        Ok(())
    }
}
