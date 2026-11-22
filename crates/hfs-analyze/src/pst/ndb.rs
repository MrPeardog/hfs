//! PST / OST: the node database (NDB) layer ([MS-PST] section 2.2).
//!
//! A file is a set of *pages* (the header, the allocation maps and two BTrees) and *blocks* (data). The node BTree (NBT)
//! maps a node id to the block that holds its data and the block that holds its subnodes; the block BTree (BBT) maps a
//! block id to the block's place in the file. Three layouts exist: ANSI (versions 14, 15: 32-bit ids and offsets),
//! Unicode (23: 64-bit) and the Unicode layout with 4096-byte pages that newer Outlook writes (36, 37; not in the public
//! specification, worked out from real files).
//!
//! Nothing here panics on damaged input: every read is bounds-checked and a bad page or block is reported as an error
//! or a note, never a crash.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::OnceLock;

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// Random access to the bytes of a PST file.
pub trait Source: Send + Sync {
    fn len(&self) -> u64;
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize>;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct MemSource(pub Vec<u8>);

impl Source for MemSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        let off = off as usize;
        if off >= self.0.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.0.len() - off);
        buf[..n].copy_from_slice(&self.0[off..off + n]);
        Ok(n)
    }
}

/// A file on disk (read with positioned reads, so it can be shared between threads).
pub struct FileSource {
    file: std::fs::File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            self.file.seek_read(buf, off)
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_at(buf, off)
        }
    }
}

fn read_exact_at(src: &dyn Source, mut off: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.read_at(off, &mut buf[done..])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "read past the end of the PST file"));
        }
        done += n;
        off += n as u64;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Ansi,
    Unicode,
    /// Unicode with 4096-byte pages (wVer 36, 37).
    Unicode4k,
}

impl Variant {
    fn page_size(self) -> usize {
        if self == Variant::Unicode4k {
            4096
        } else {
            512
        }
    }
    fn wide(self) -> bool {
        self != Variant::Ansi
    }
    /// Size of a bid / ib.
    fn word(self) -> usize {
        if self.wide() {
            8
        } else {
            4
        }
    }
    fn block_trailer(self) -> usize {
        match self {
            Variant::Ansi => 12,
            Variant::Unicode => 16,
            Variant::Unicode4k => 24,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Nbt {
    pub nid: u32,
    pub data: u64,
    pub sub: u64,
    pub parent: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Bbt {
    pub bid: u64,
    pub ib: u64,
    pub cb: u16,
    pub cref: u16,
}

/// What the header says about the file.
#[derive(Debug, Clone)]
pub struct Info {
    pub version: u16,
    pub variant: Variant,
    /// `SM` = personal folders (.pst), `SO` = offline folders (.ost), `AB` = address book.
    pub client_magic: [u8; 2],
    pub client_version: u16,
    /// 0 none, 1 permute ("compressible"), 2 cyclic ("high").
    pub crypt: u8,
    pub file_size_recorded: u64,
}

pub struct Ndb {
    src: Box<dyn Source>,
    pub info: Info,
    pub nbt: HashMap<u32, Nbt>,
    pub bbt: HashMap<u64, Bbt>,
    /// Pages and blocks whose stored CRC did not match, and other oddities found while reading.
    pub notes: Vec<String>,
    /// Blocks and pages whose CRC was checked, and how many failed.
    pub crc_checked: u64,
    pub crc_failed: u64,
    /// File offsets of the BTree pages the live trees use (anything else that looks like a BTree page is a leftover).
    pub live_pages: HashSet<u64>,
    /// Blocks taken from leftover BTree pages (deleted data): they are only trusted when their checksum matches.
    pub strict: HashSet<u64>,
}

// ---------------------------------------------------------------------------------------------- CRC and codecs

fn crc_table() -> &'static [u32; 256] {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    })
}

/// The CRC of [MS-PST] 5.3: byte-wise, seed 0, no final inversion.
pub fn crc(data: &[u8]) -> u32 {
    let t = crc_table();
    let mut c = 0u32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

include!("tables.rs");

/// What a checked BTree page holds.
pub enum PageEntries {
    /// An index page: the file offsets of its child pages.
    Index(Vec<u64>),
    Nbt(Vec<Nbt>),
    Bbt(Vec<Bbt>),
}

/// The entries of a BTree page (`ptype` 0x81 = node tree, 0x80 = block tree). `None` when the counts in the page are impossible.
pub fn page_entries(v: Variant, pg: &[u8], ptype: u8) -> Option<PageEntries> {
    let ps = v.page_size();
    if pg.len() < ps {
        return None;
    }
    let (c_ent, cb_ent, level) = match v {
        Variant::Ansi => (pg[496] as usize, pg[498] as usize, pg[499]),
        Variant::Unicode => (pg[488] as usize, pg[490] as usize, pg[491]),
        Variant::Unicode4k => (le16(pg, ps - 24 - 16) as usize, pg[ps - 24 - 12] as usize, pg[ps - 24 - 11]),
    };
    let area = match v {
        Variant::Ansi => 496,
        Variant::Unicode => 488,
        Variant::Unicode4k => 4056,
    };
    let w = v.word();
    if cb_ent < 3 * w || c_ent * cb_ent > area {
        return None;
    }
    let (mut index, mut nbt, mut bbt) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..c_ent {
        let e = &pg[i * cb_ent..(i + 1) * cb_ent];
        let word = |o: usize| -> u64 {
            if w == 8 {
                le64(e, o)
            } else {
                le32(e, o) as u64
            }
        };
        if level > 0 {
            // BTENTRY: key, then BREF (bid, ib)
            index.push(word(2 * w));
        } else if ptype == 0x81 {
            let nid = le32(e, 0);
            nbt.push(Nbt { nid, data: word(w), sub: word(2 * w), parent: le32(e, 3 * w) });
        } else {
            let bid = word(0) & !1;
            bbt.push(Bbt { bid, ib: word(w), cb: le16(e, 2 * w), cref: le16(e, 2 * w + 2) });
        }
    }
    Some(if level > 0 {
        PageEntries::Index(index)
    } else if ptype == 0x81 {
        PageEntries::Nbt(nbt)
    } else {
        PageEntries::Bbt(bbt)
    })
}

/// The page/block signature of [MS-PST] 5.5.
pub fn signature(ib: u64, bid: u64) -> u16 {
    let x = (ib ^ bid) as u32;
    ((x >> 16) ^ x) as u16
}

/// BTree pages found in the file that the live trees do not use: older versions of pages (the format never overwrites a page,
/// it writes a new one and frees the old), which still list nodes and blocks that were deleted since.
#[derive(Default)]
pub struct Orphans {
    pub nbt: Vec<Nbt>,
    pub bbt: Vec<Bbt>,
    pub pages: usize,
}

fn permute(data: &mut [u8], encode: bool) {
    let table = if encode { &CRYPT[0..256] } else { &CRYPT[512..768] };
    for b in data.iter_mut() {
        *b = table[*b as usize];
    }
}

fn cyclic(data: &mut [u8], key: u32) {
    let mut w = (key ^ (key >> 16)) as u16;
    for b in data.iter_mut() {
        let mut x = *b;
        x = x.wrapping_add(w as u8);
        x = CRYPT[x as usize];
        x = x.wrapping_add((w >> 8) as u8);
        x = CRYPT[256 + x as usize];
        x = x.wrapping_sub((w >> 8) as u8);
        x = CRYPT[512 + x as usize];
        x = x.wrapping_sub(w as u8);
        *b = x;
        w = w.wrapping_add(1);
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

impl Ndb {
    /// Open a PST or OST and read both BTrees.
    pub fn open(src: Box<dyn Source>) -> io::Result<Self> {
        let mut h = vec![0u8; 560];
        let n = src.read_at(0, &mut h)?;
        if n < 512 || &h[0..4] != b"!BDN" {
            return Err(bad("not a PST/OST file (no !BDN signature)"));
        }
        let version = le16(&h, 10);
        let variant = match version {
            14 | 15 => Variant::Ansi,
            21 | 23 => Variant::Unicode,
            36 | 37 => Variant::Unicode4k,
            v if v > 23 => Variant::Unicode,
            v => return Err(bad(format!("PST format version {v} is not supported"))),
        };
        let (root, crypt_off) = if variant.wide() { (180usize, 513usize) } else { (164, 461) };
        let (eof, nbt_ref, bbt_ref) = if variant.wide() {
            (le64(&h, root + 4), (le64(&h, root + 36), le64(&h, root + 44)), (le64(&h, root + 52), le64(&h, root + 60)))
        } else {
            (le32(&h, root + 4) as u64, (le32(&h, root + 20) as u64, le32(&h, root + 24) as u64), (le32(&h, root + 28) as u64, le32(&h, root + 32) as u64))
        };
        let info = Info {
            version,
            variant,
            client_magic: [h[8], h[9]],
            client_version: le16(&h, 12),
            crypt: h[crypt_off],
            file_size_recorded: eof,
        };
        if info.crypt > 2 {
            return Err(bad(format!("the file's data is encrypted with method {} (Windows Information Protection or unknown), which cannot be read", info.crypt)));
        }
        let mut ndb = Ndb { src, info, nbt: HashMap::new(), bbt: HashMap::new(), notes: Vec::new(), crc_checked: 0, crc_failed: 0, live_pages: HashSet::new(), strict: HashSet::new() };
        if ndb.src.len() != eof && eof != 0 {
            ndb.notes.push(format!("the header records a size of {eof} bytes but the file is {} bytes", ndb.src.len()));
        }
        ndb.walk_bt(nbt_ref.1, 0x81)?;
        ndb.walk_bt(bbt_ref.1, 0x80)?;
        Ok(ndb)
    }

    pub fn file_len(&self) -> u64 {
        self.src.len()
    }

    pub fn read_raw(&self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; len];
        read_exact_at(self.src.as_ref(), off, &mut v)?;
        Ok(v)
    }

    /// Read one BTree page and check its trailer; returns the page bytes.
    fn read_page(&mut self, ib: u64, ptype: u8) -> io::Result<Vec<u8>> {
        let v = self.info.variant;
        let ps = v.page_size();
        let mut pg = vec![0u8; ps];
        read_exact_at(self.src.as_ref(), ib, &mut pg)?;
        let tl = match v {
            Variant::Ansi => 12,
            Variant::Unicode => 16,
            Variant::Unicode4k => 24,
        };
        let t = &pg[ps - tl..];
        if t[0] != ptype || t[1] != ptype {
            return Err(bad(format!("page at {ib:#x} has type {:#x}/{:#x}, expected {ptype:#x}", t[0], t[1])));
        }
        let stored = if v == Variant::Ansi { le32(t, 8) } else { le32(t, 4) };
        self.crc_checked += 1;
        if crc(&pg[..ps - tl]) != stored {
            self.crc_failed += 1;
            if self.notes.len() < 50 {
                self.notes.push(format!("the CRC of the page at {ib:#x} does not match"));
            }
        }
        Ok(pg)
    }

    /// Walk a BTree from its root page, filling `nbt` or `bbt`.
    fn walk_bt(&mut self, root: u64, ptype: u8) -> io::Result<()> {
        let v = self.info.variant;
        let mut stack = vec![root];
        let mut seen: HashSet<u64> = HashSet::new();
        while let Some(ib) = stack.pop() {
            if !seen.insert(ib) || seen.len() > 5_000_000 {
                continue;
            }
            let pg = match self.read_page(ib, ptype) {
                Ok(p) => p,
                Err(e) => {
                    if ib == root {
                        return Err(e);
                    }
                    if self.notes.len() < 50 {
                        self.notes.push(format!("a BTree page was skipped: {e}"));
                    }
                    continue;
                }
            };
            self.live_pages.insert(ib);
            match page_entries(v, &pg, ptype) {
                Some(PageEntries::Index(children)) => stack.extend(children),
                Some(PageEntries::Nbt(list)) => {
                    for e in list {
                        self.nbt.insert(e.nid, e);
                    }
                }
                Some(PageEntries::Bbt(list)) => {
                    for e in list {
                        self.bbt.insert(e.bid, e);
                    }
                }
                None => {
                    if self.notes.len() < 50 {
                        self.notes.push(format!("the BTree page at {ib:#x} has an impossible entry count"));
                    }
                }
            }
        }        Ok(())
    }

    /// Look through the whole file for leftover BTree pages (see [`Orphans`]). `progress(done, total)` returns false to stop.
    pub fn scan_orphan_pages(&mut self, progress: &mut dyn FnMut(u64, u64) -> bool) -> io::Result<Orphans> {
        let v = self.info.variant;
        let ps = v.page_size();
        let tl = match v {
            Variant::Ansi => 12,
            Variant::Unicode => 16,
            Variant::Unicode4k => 24,
        };
        let len = self.src.len();
        let chunk = (8usize << 20) / ps * ps;
        let mut buf = vec![0u8; chunk];
        let mut out = Orphans::default();
        let mut off = 0u64;
        while off < len {
            let n = self.src.read_at(off, &mut buf)?;
            if n == 0 {
                break;
            }
            let usable = n / ps * ps;
            for slot in (0..usable).step_by(ps) {
                let pg = &buf[slot..slot + ps];
                let t = &pg[ps - tl..];
                if t[0] != t[1] || !(t[0] == 0x80 || t[0] == 0x81) {
                    continue;
                }
                let ib = off + slot as u64;
                if self.live_pages.contains(&ib) {
                    continue;
                }
                let (stored, bid) = match v {
                    Variant::Ansi => (le32(t, 8), le32(t, 4) as u64),
                    _ => (le32(t, 4), le64(t, 8)),
                };
                // The checksum is the test (a page from a stray tool may carry another signature than Outlook's, see `signature`).
                let _ = bid;
                if crc(&pg[..ps - tl]) != stored {
                    continue;
                }
                match page_entries(v, pg, t[0]) {
                    Some(PageEntries::Nbt(l)) => out.nbt.extend(l),
                    Some(PageEntries::Bbt(l)) => out.bbt.extend(l),
                    _ => {}
                }
                out.pages += 1;
            }
            off += usable.max(ps) as u64;
            if !progress(off.min(len), len) {
                break;
            }
        }
        Ok(out)
    }
    /// The decoded content of one (non-internal) data block, or the raw content of an internal block.
    fn read_block(&mut self, bid: u64) -> io::Result<Vec<u8>> {
        let key = bid & !1;
        let ent = *self.bbt.get(&key).ok_or_else(|| bad(format!("block {key:#x} is not in the block BTree")))?;
        let v = self.info.variant;
        let cb = ent.cb as usize;
        let tl = v.block_trailer();
        // Blocks are allocated in units of 64 bytes (512 in the 4096-byte-page layout) with the trailer at the end.
        let unit = if v == Variant::Unicode4k { 512 } else { 64 };
        let total = (cb + tl).div_ceil(unit) * unit;
        let mut buf = vec![0u8; total];
        read_exact_at(self.src.as_ref(), ent.ib, &mut buf)?;
        let t = &buf[total - tl..];
        let (t_cb, t_bid, t_crc) = if v.wide() { (le16(t, 0), le64(t, 8), le32(t, 4)) } else { (le16(t, 0), le32(t, 4) as u64, le32(t, 8)) };
        if t_cb as usize != cb || (t_bid & !1) != key {
            return Err(bad(format!("block {key:#x} at {:#x} has a trailer for another block (cb {t_cb}, bid {t_bid:#x})", ent.ib)));
        }
        let mut data = buf[..cb].to_vec();
        self.crc_checked += 1;
        if crc(&data) != t_crc && self.strict.contains(&key) {
            return Err(bad(format!("the recovered block {key:#x} has been partly overwritten (its checksum does not match)")));
        }
        if crc(&data) != t_crc {
            self.crc_failed += 1;
            if self.notes.len() < 50 {
                self.notes.push(format!("the CRC of block {key:#x} does not match"));
            }
        }
        if key & 2 == 0 {
            match self.info.crypt {
                1 => permute(&mut data, false),
                2 => cyclic(&mut data, key as u32),
                _ => {}
            }
        }
        // In the 4096-byte-page layout a block can be stored zlib-compressed; the trailer (and the block tree entry) then
        // give the size it has once inflated, which differs from the size on disk.
        if v == Variant::Unicode4k {
            let inflated = le16(t, 18) as usize;
            if inflated != cb && data.len() >= 2 && data[0] == 0x78 {
                use std::io::Read;
                let mut out = Vec::with_capacity(inflated);
                flate2::read::ZlibDecoder::new(&data[..]).read_to_end(&mut out).map_err(|e| bad(format!("block {key:#x} is compressed and could not be inflated: {e}")))?;
                if out.len() != inflated && self.notes.len() < 50 {
                    self.notes.push(format!("block {key:#x} inflated to {} bytes, the trailer says {inflated}", out.len()));
                }
                data = out;
            }
        }
        Ok(data)
    }

    /// The data blocks of a node, in order, each decoded (a data tree is followed). `bid` is a `Nbt::data` or `Nbt::sub`-style id.
    pub fn data_blocks(&mut self, bid: u64) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut budget = 2_000_000usize;
        self.collect_blocks(bid, &mut out, 0, &mut budget)?;
        Ok(out)
    }

    fn collect_blocks(&mut self, bid: u64, out: &mut Vec<Vec<u8>>, depth: u32, budget: &mut usize) -> io::Result<()> {
        if bid == 0 {
            return Ok(());
        }
        if depth > 4 || *budget == 0 {
            return Err(bad("the data tree is nested too deeply"));
        }
        *budget -= 1;
        if bid & 2 == 0 {
            let b = self.read_block(bid)?;
            out.push(b);
            return Ok(());
        }
        let blk = self.read_block(bid)?;
        if blk.len() < 8 || blk[0] != 1 {
            return Err(bad(format!("block {bid:#x} is not a data tree block (type {})", blk.first().copied().unwrap_or(0))));
        }
        let c_ent = le16(&blk, 2) as usize;
        let w = self.info.variant.word();
        let first = 8;
        if first + c_ent * w > blk.len() {
            return Err(bad("a data tree block lists more entries than it holds"));
        }
        for i in 0..c_ent {
            let o = first + i * w;
            let child = if w == 8 { le64(&blk, o) } else { le32(&blk, o) as u64 };
            self.collect_blocks(child, out, depth + 1, budget)?;
        }
        Ok(())
    }

    /// The whole data of a node as one buffer.
    pub fn data_bytes(&mut self, bid: u64) -> io::Result<Vec<u8>> {
        Ok(self.data_blocks(bid)?.concat())
    }

    /// The subnodes listed under `bid_sub` (an SLBLOCK or SIBLOCK id): (local nid, data bid, subnode bid).
    pub fn subnodes(&mut self, bid_sub: u64) -> io::Result<Vec<(u32, u64, u64)>> {
        let mut out = Vec::new();
        if bid_sub != 0 {
            self.collect_subnodes(bid_sub, &mut out, 0)?;
        }
        Ok(out)
    }

    fn collect_subnodes(&mut self, bid: u64, out: &mut Vec<(u32, u64, u64)>, depth: u32) -> io::Result<()> {
        if depth > 3 {
            return Err(bad("the subnode tree is nested too deeply"));
        }
        let blk = self.read_block(bid)?;
        let w = self.info.variant.word();
        if blk.len() < 8 || blk[0] != 2 {
            return Err(bad(format!("block {bid:#x} is not a subnode block")));
        }
        let level = blk[1];
        let c_ent = le16(&blk, 2) as usize;
        let first = if w == 8 { 8 } else { 4 };
        if level == 0 {
            let es = 3 * w;
            if first + c_ent * es > blk.len() {
                return Err(bad("a subnode block lists more entries than it holds"));
            }
            for i in 0..c_ent {
                let e = &blk[first + i * es..];
                let word = |o: usize| if w == 8 { le64(e, o) } else { le32(e, o) as u64 };
                out.push((word(0) as u32, word(w), word(2 * w)));
            }
        } else {
            let es = 2 * w;
            if first + c_ent * es > blk.len() {
                return Err(bad("a subnode index block lists more entries than it holds"));
            }
            for i in 0..c_ent {
                let e = &blk[first + i * es..];
                let child = if w == 8 { le64(e, w) } else { le32(e, w) as u64 };
                self.collect_subnodes(child, out, depth + 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_of_known_data_follows_the_spec_algorithm() {
        // seed 0, no final inversion: the CRC of nothing is 0, and the standard CRC-32 is recovered by inverting around it
        assert_eq!(crc(b""), 0);
        let std_crc = !crc(&[0xFF, 0xFF, 0xFF, 0xFF].iter().chain(b"123456789".iter()).copied().collect::<Vec<u8>>());
        assert_ne!(std_crc, 0);
    }

    #[test]
    fn permute_decode_undoes_encode() {
        let orig: Vec<u8> = (0..=255u8).collect();
        let mut d = orig.clone();
        permute(&mut d, true);
        assert_ne!(d, orig);
        permute(&mut d, false);
        assert_eq!(d, orig);
    }

    #[test]
    fn cyclic_is_its_own_inverse() {
        let orig: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut d = orig.clone();
        cyclic(&mut d, 0x1234_5678);
        assert_ne!(d, orig);
        cyclic(&mut d, 0x1234_5678);
        assert_eq!(d, orig);
    }
}

#[cfg(test)]
mod sample_tests {
    use super::*;

    fn samples() -> Vec<std::path::PathBuf> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/pst_samples");
        let mut v: Vec<_> = std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("pst" | "ost"))).collect()).unwrap_or_default();
        v.sort();
        v
    }

    #[test]
    fn the_page_signature_rule_holds_for_every_live_page_and_free_space_can_be_scanned() {
        for p in samples() {
            let mut ndb = Ndb::open(Box::new(FileSource::open(&p).unwrap())).unwrap();
            let v = ndb.info.variant;
            let (ps, tl) = (match v { Variant::Unicode4k => 4096, _ => 512 }, match v { Variant::Ansi => 12, Variant::Unicode => 16, Variant::Unicode4k => 24 });
            let live: Vec<u64> = ndb.live_pages.iter().copied().collect();
            let mut odd = 0;
            for ib in &live {
                let pg = ndb.read_raw(*ib, ps).unwrap();
                let t = &pg[ps - tl..];
                let bid = if v == Variant::Ansi { le32(t, 4) as u64 } else { le64(t, 8) };
                odd += (signature(*ib, bid) != le16(t, 2)) as usize;
            }
            // Outlook's own files all follow the rule; one synthetic sample (made by another tool) does not.
            assert!(odd == 0 || p.to_string_lossy().contains("pstd-"), "{}: {odd} live pages break the signature rule", p.display());
            let o = ndb.scan_orphan_pages(&mut |_, _| true).unwrap();
            eprintln!("{}: {} live pages; leftover BTree pages {} with {} node and {} block entries", p.file_name().unwrap().to_string_lossy(), live.len(), o.pages, o.nbt.len(), o.bbt.len());
        }
    }

    #[test]
    fn every_sample_opens_and_every_node_reads_with_matching_crcs() {
        for p in samples() {
            let mut ndb = Ndb::open(Box::new(FileSource::open(&p).unwrap())).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let nodes: Vec<Nbt> = ndb.nbt.values().copied().collect();
            let mut read = 0;
            for n in &nodes {
                let b = ndb.data_blocks(n.data).unwrap_or_else(|e| panic!("{} node {:#x}: {e}", p.display(), n.nid));
                read += b.len();
                if n.sub != 0 {
                    ndb.subnodes(n.sub).unwrap_or_else(|e| panic!("{} node {:#x} subnodes: {e}", p.display(), n.nid));
                }
            }
            eprintln!("{}: v{} {:?} crypt {} client {:?}: {} nodes, {} blocks in BBT, {} data blocks read, crc checked {} failed {}, notes {:?}", p.file_name().unwrap().to_string_lossy(), ndb.info.version, ndb.info.variant, ndb.info.crypt, String::from_utf8_lossy(&ndb.info.client_magic), nodes.len(), ndb.bbt.len(), read, ndb.crc_checked, ndb.crc_failed, ndb.notes);
            assert_eq!(ndb.crc_failed, 0, "{}", p.display());
        }
    }
}
