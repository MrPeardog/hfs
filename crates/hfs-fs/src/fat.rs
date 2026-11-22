//! Read-only FAT12/16/32 parser with long-file-name support and recovery of
//! deleted directory entries.
//!
//! Deleted files have their FAT chain cleared, so their data is assumed to be
//! contiguous from the first cluster. A deleted directory is only walked when its
//! first cluster still starts with a `.` entry that points at itself. exFAT is
//! not handled here.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};

use hfs_image::ImageSource;

use crate::time::fat_to_unix;
use crate::{Entry, Extent, FileSystem, Floating};

const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_LFN: u8 = 0x0F;
const LFN_OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Debug, Clone, Copy)]
struct FileInfo {
    first: u32,
    size: u32,
    deleted: bool,
    is_dir: bool,
}

enum FatNext {
    Next(u32),
    End,
    Other,
}

enum DirSrc {
    RootFixed,
    Cluster(u32),
}

pub struct Fat {
    img: Arc<dyn ImageSource>,
    kind: Kind,
    cluster_size: u64,
    data_start: u64,
    root_start: u64,
    root_size: u64,
    root_cluster: u32,
    clusters: u32,
    fat: Vec<u8>,
    files: Mutex<HashMap<u64, FileInfo>>,
}

impl Fat {
    pub fn open(img: Arc<dyn ImageSource>) -> io::Result<Self> {
        let mut b = [0u8; 512];
        img.read_exact_at(0, &mut b)?;
        let bps = u16le(&b, 11) as u64;
        let spc = b[13] as u64;
        let reserved = u16le(&b, 14) as u64;
        let nfats = b[16] as u64;
        let root_entries = u16le(&b, 17) as u64;
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || !spc.is_power_of_two() || reserved == 0 || nfats == 0 {
            return Err(bad("not a FAT volume (implausible BPB)"));
        }
        let total = if u16le(&b, 19) != 0 { u16le(&b, 19) as u64 } else { u32le(&b, 32) as u64 };
        let fat_sz = if u16le(&b, 22) != 0 { u16le(&b, 22) as u64 } else { u32le(&b, 36) as u64 };
        let root_sectors = (root_entries * 32).div_ceil(bps);
        let first_data = reserved + nfats * fat_sz + root_sectors;
        if fat_sz == 0 || total <= first_data {
            return Err(bad("not a FAT volume (implausible geometry)"));
        }
        let clusters = ((total - first_data) / spc) as u32;
        let kind = match clusters {
            0..=4084 => Kind::Fat12,
            4085..=65524 => Kind::Fat16,
            _ => Kind::Fat32,
        };
        if fat_sz * bps > 64 << 20 {
            return Err(bad("FAT is unreasonably large"));
        }
        let mut fat = vec![0u8; (fat_sz * bps) as usize];
        img.read_exact_at(reserved * bps, &mut fat)?;
        Ok(Self {
            img,
            kind,
            cluster_size: bps * spc,
            data_start: first_data * bps,
            root_start: (reserved + nfats * fat_sz) * bps,
            root_size: root_sectors * bps,
            root_cluster: if kind == Kind::Fat32 { u32le(&b, 44) } else { 0 },
            clusters,
            fat,
            files: Mutex::new(HashMap::new()),
        })
    }

    /// The raw FAT entry of cluster `c` and the smallest value that marks the end of a chain.
    fn fat_raw(&self, c: u32) -> Option<(u32, u32)> {
        match self.kind {
            Kind::Fat12 => {
                let o = c as usize + c as usize / 2;
                if o + 2 > self.fat.len() {
                    return None;
                }
                let w = u16le(&self.fat, o) as u32;
                Some((if c & 1 == 1 { w >> 4 } else { w & 0xFFF }, 0xFF8))
            }
            Kind::Fat16 => {
                let o = c as usize * 2;
                if o + 2 > self.fat.len() {
                    return None;
                }
                Some((u16le(&self.fat, o) as u32, 0xFFF8))
            }
            Kind::Fat32 => {
                let o = c as usize * 4;
                if o + 4 > self.fat.len() {
                    return None;
                }
                Some((u32le(&self.fat, o) & 0x0FFF_FFFF, 0x0FFF_FFF8))
            }
        }
    }

    fn fat_next(&self, c: u32) -> FatNext {
        let Some((v, end_min)) = self.fat_raw(c) else { return FatNext::Other };
        if v >= end_min {
            FatNext::End
        } else if v >= 2 && v < self.clusters + 2 {
            FatNext::Next(v)
        } else {
            FatNext::Other
        }
    }

    fn chain(&self, first: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = first;
        while cur >= 2 && cur < self.clusters + 2 && out.len() <= self.clusters as usize {
            out.push(cur);
            match self.fat_next(cur) {
                FatNext::Next(n) => cur = n,
                _ => break,
            }
        }
        out
    }

    fn read_cluster(&self, c: u32, buf: &mut [u8]) -> io::Result<()> {
        self.img.read_exact_at(self.data_start + (c as u64 - 2) * self.cluster_size, buf)
    }

    fn read_dir(&self, src: &DirSrc, deleted: bool) -> io::Result<Vec<u8>> {
        match src {
            DirSrc::RootFixed => {
                let mut v = vec![0u8; self.root_size as usize];
                self.img.read_exact_at(self.root_start, &mut v)?;
                Ok(v)
            }
            DirSrc::Cluster(first) => {
                let list = if deleted { vec![*first] } else { self.chain(*first) };
                let mut v = vec![0u8; list.len() * self.cluster_size as usize];
                for (i, c) in list.iter().enumerate() {
                    let cs = self.cluster_size as usize;
                    self.read_cluster(*c, &mut v[i * cs..(i + 1) * cs])?;
                }
                Ok(v)
            }
        }
    }

    fn data_clusters(&self, info: &FileInfo) -> Vec<u32> {
        if !info.deleted {
            return self.chain(info.first);
        }
        let n = (info.size as u64).div_ceil(self.cluster_size) as u32;
        (info.first..info.first.saturating_add(n)).filter(|&c| c >= 2 && c < self.clusters + 2).collect()
    }
}

fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short.iter().fold(0u8, |s, &b| s.rotate_right(1).wrapping_add(b))
}

fn short_name(slot: &[u8], deleted: bool) -> String {
    let mut base = slot[0..8].to_vec();
    if deleted {
        base[0] = b'_';
    } else if base[0] == 0x05 {
        base[0] = 0xE5;
    }
    let ext = &slot[8..11];
    let trim = |s: &[u8]| String::from_utf8_lossy(s).trim_end().to_string();
    let (mut b, mut e) = (trim(&base), trim(ext));
    if slot[12] & 0x08 != 0 {
        b = b.to_lowercase();
    }
    if slot[12] & 0x10 != 0 {
        e = e.to_lowercase();
    }
    if e.is_empty() {
        b
    } else {
        format!("{b}.{e}")
    }
}

/// Assemble a long name from LFN slots seen in on-disk order (last piece first).
fn assemble_lfn(pieces: &[[u16; 13]]) -> String {
    let units: Vec<u16> = pieces.iter().rev().flatten().copied().take_while(|&c| c != 0).filter(|&c| c != 0xFFFF).collect();
    String::from_utf16_lossy(&units)
}

impl FileSystem for Fat {
    fn kind(&self) -> &'static str {
        match self.kind {
            Kind::Fat12 => "FAT12",
            Kind::Fat16 => "FAT16",
            Kind::Fat32 => "FAT32",
        }
    }

    fn root_id(&self) -> u64 {
        0
    }

    fn cluster_size(&self) -> u64 {
        self.cluster_size
    }

    /// Clusters whose FAT entry is zero. A deleted file's chain is released, so its clusters are listed here.
    fn unallocated(&self) -> io::Result<Vec<Extent>> {
        let mut out: Vec<Extent> = Vec::new();
        for c in 2..self.clusters + 2 {
            if self.fat_raw(c).is_none_or(|(v, _)| v != 0) {
                continue;
            }
            let start = self.data_start + (c as u64 - 2) * self.cluster_size;
            match out.last_mut() {
                Some(last) if last.end() == start => last.len += self.cluster_size,
                _ => out.push(Extent { start, len: self.cluster_size }),
            }
        }
        Ok(out)
    }

    fn entries(&self) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut files = HashMap::new();
        let mut next_id = 1u64;
        let root = if self.kind == Kind::Fat32 { DirSrc::Cluster(self.root_cluster) } else { DirSrc::RootFixed };
        let mut stack = vec![(0u64, root, String::new(), false)];
        let mut seen: HashSet<u32> = HashSet::new();

        while let Some((dir_id, src, path, dir_deleted)) = stack.pop() {
            if let DirSrc::Cluster(c) = src {
                if !seen.insert(c) {
                    continue;
                }
            }
            let Ok(bytes) = self.read_dir(&src, dir_deleted) else { continue };
            if dir_deleted {
                // A recoverable directory still begins with a "." entry that points at itself.
                let DirSrc::Cluster(c) = src else { continue };
                let own = u16le(&bytes, 26) as u32 | (u16le(&bytes, 20) as u32) << 16;
                if bytes.len() < 32 || &bytes[0..11] != b".          " || own != c {
                    continue;
                }
            }

            let mut lfn: Vec<[u16; 13]> = Vec::new();
            let mut lfn_ck = 0u8;
            for slot in bytes.as_chunks::<32>().0 {
                let b0 = slot[0];
                if b0 == 0 {
                    break;
                }
                let attr = slot[11];
                if attr & 0x3F == ATTR_LFN {
                    if b0 != 0xE5 && b0 & 0x40 != 0 {
                        lfn.clear();
                    }
                    let mut chars = [0u16; 13];
                    for (i, &o) in LFN_OFFSETS.iter().enumerate() {
                        chars[i] = u16le(slot, o);
                    }
                    lfn.push(chars);
                    lfn_ck = slot[13];
                    continue;
                }
                if attr & ATTR_VOLUME_ID != 0 {
                    lfn.clear();
                    continue;
                }
                let deleted = b0 == 0xE5;
                let mut raw = [0u8; 11];
                raw.copy_from_slice(&slot[..11]);
                let use_lfn = !lfn.is_empty()
                    && if deleted {
                        (0..=255u8).any(|f| {
                            raw[0] = f;
                            lfn_checksum(&raw) == lfn_ck
                        })
                    } else {
                        lfn_checksum(&raw) == lfn_ck
                    };
                let name = if use_lfn { assemble_lfn(&lfn) } else { short_name(slot, deleted) };
                lfn.clear();
                if name == "." || name == ".." {
                    continue;
                }

                let first = u16le(slot, 26) as u32 | if self.kind == Kind::Fat32 { (u16le(slot, 20) as u32) << 16 } else { 0 };
                let size = u32le(slot, 28);
                let is_dir = attr & ATTR_DIRECTORY != 0;
                let is_deleted = deleted || dir_deleted;
                let id = next_id;
                next_id += 1;
                files.insert(id, FileInfo { first, size, deleted: is_deleted, is_dir });

                let full = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
                let created = fat_to_unix(u16le(slot, 16), u16le(slot, 14)).map(|t| t + i64::from(slot[13]) / 100);
                out.push(Entry {
                    record: id,
                    seq: 0,
                    parent: dir_id,
                    parent_seq: 0,
                    name,
                    path: full.clone(),
                    is_dir,
                    deleted: is_deleted,
                    size: if is_dir { 0 } else { size as u64 },
                    created,
                    modified: fat_to_unix(u16le(slot, 24), u16le(slot, 22)),
                    accessed: fat_to_unix(u16le(slot, 18), 0),
                    mft_modified: None,
                    floating: Floating::ALL,
                    streams: Vec::new(),
                });
                if is_dir && first >= 2 {
                    stack.push((id, DirSrc::Cluster(first), full, is_deleted));
                }
            }
        }
        *self.files.lock().map_err(|_| io::Error::other("lock poisoned"))? = files;
        Ok(out)
    }

    fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
        if self.files.lock().map_err(|_| io::Error::other("lock poisoned"))?.is_empty() {
            self.entries()?;
        }
        let info = *self
            .files
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?
            .get(&id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no file with id {id}")))?;
        if info.is_dir {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "is a directory"));
        }
        let mut remaining = info.size as u64;
        let mut buf = vec![0u8; self.cluster_size as usize];
        for c in self.data_clusters(&info) {
            if remaining == 0 {
                break;
            }
            self.read_cluster(c, &mut buf)?;
            let n = remaining.min(self.cluster_size) as usize;
            out.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        if remaining > 0 {
            return Err(bad(format!("cluster chain ends {remaining} bytes before the end of the file")));
        }
        Ok(info.size as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{children_of, find_path};
    use hfs_image::MemImage;

    const BPS: usize = 512;
    const TOTAL: usize = 8192; // sectors, 1 per cluster -> 8095 clusters -> FAT16
    const FAT_SZ: usize = 32;
    const RESERVED: usize = 1;
    const ROOT_SECTORS: usize = 32;
    const DATA_START: usize = RESERVED + 2 * FAT_SZ + ROOT_SECTORS; // sector index of cluster 2

    fn short(name: &[u8; 11], attr: u8, nt: u8, cluster: u16, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(name);
        e[11] = attr;
        e[12] = nt;
        let date = (39u16 << 9) | (11 << 5) | 13;
        let time = (18u16 << 11) | (29 << 5) | 26;
        e[14..16].copy_from_slice(&time.to_le_bytes());
        e[16..18].copy_from_slice(&date.to_le_bytes());
        e[22..24].copy_from_slice(&time.to_le_bytes());
        e[24..26].copy_from_slice(&date.to_le_bytes());
        e[26..28].copy_from_slice(&cluster.to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    }

    fn lfn_slots(long: &str, short11: &[u8; 11]) -> Vec<[u8; 32]> {
        let ck = lfn_checksum(short11);
        let mut u: Vec<u16> = long.encode_utf16().collect();
        u.push(0);
        while !u.len().is_multiple_of(13) {
            u.push(0xFFFF);
        }
        let n = u.len() / 13;
        let mut slots = Vec::new();
        for i in (0..n).rev() {
            let mut s = [0u8; 32];
            s[0] = (i as u8 + 1) | if i == n - 1 { 0x40 } else { 0 };
            s[11] = ATTR_LFN;
            s[13] = ck;
            for (k, &o) in LFN_OFFSETS.iter().enumerate() {
                s[o..o + 2].copy_from_slice(&u[i * 13 + k].to_le_bytes());
            }
            slots.push(s);
        }
        slots
    }

    fn set_fat(img: &mut [u8], c: usize, v: u16) {
        let o = RESERVED * BPS + c * 2;
        img[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn cluster_off(c: usize) -> usize {
        (DATA_START + c - 2) * BPS
    }

    fn payload() -> Vec<u8> {
        (0..600).map(|i| (i % 251) as u8).collect()
    }

    fn build() -> Vec<u8> {
        let mut img = vec![0u8; TOTAL * BPS];
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1;
        img[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
        img[16] = 2;
        img[17..19].copy_from_slice(&512u16.to_le_bytes());
        img[19..21].copy_from_slice(&(TOTAL as u16).to_le_bytes());
        img[22..24].copy_from_slice(&(FAT_SZ as u16).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;

        // FAT: clusters 2 (HELLO), 3->4 (long file), 5 (SUB), 6 (IN.TXT) are single/end; 7 is the deleted file (free).
        set_fat(&mut img, 0, 0xFFF8);
        set_fat(&mut img, 1, 0xFFFF);
        set_fat(&mut img, 2, 0xFFFF);
        set_fat(&mut img, 3, 4);
        set_fat(&mut img, 4, 0xFFFF);
        set_fat(&mut img, 5, 0xFFFF);
        set_fat(&mut img, 6, 0xFFFF);

        let long_short = *b"LONGFI~1TXT";
        let mut root: Vec<[u8; 32]> = vec![short(b"HELLO   TXT", 0x20, 0x18, 2, 12)];
        root.extend(lfn_slots("long file name.txt", &long_short));
        root.push(short(&long_short, 0x20, 0, 3, 600));
        root.push(short(b"SUB        ", ATTR_DIRECTORY, 0, 5, 0));
        let mut del = short(b"DELETED TXT", 0x20, 0, 7, 4);
        del[0] = 0xE5;
        root.push(del);
        for (i, e) in root.iter().enumerate() {
            let o = (RESERVED + 2 * FAT_SZ) * BPS + i * 32;
            img[o..o + 32].copy_from_slice(e);
        }

        img[cluster_off(2)..cluster_off(2) + 12].copy_from_slice(b"Hello, FAT!\n");
        let p = payload();
        img[cluster_off(3)..cluster_off(3) + 512].copy_from_slice(&p[..512]);
        img[cluster_off(4)..cluster_off(4) + 88].copy_from_slice(&p[512..]);
        let sub = [short(b".          ", ATTR_DIRECTORY, 0, 5, 0), short(b"..         ", ATTR_DIRECTORY, 0, 0, 0), short(b"IN      TXT", 0x20, 0, 6, 5)];
        for (i, e) in sub.iter().enumerate() {
            img[cluster_off(5) + i * 32..cluster_off(5) + (i + 1) * 32].copy_from_slice(e);
        }
        img[cluster_off(6)..cluster_off(6) + 5].copy_from_slice(b"inner");
        img[cluster_off(7)..cluster_off(7) + 4].copy_from_slice(b"gone");
        img
    }

    fn open() -> Fat {
        Fat::open(Arc::new(MemImage(build()))).unwrap()
    }

    fn read(fs: &Fat, id: u64) -> Vec<u8> {
        let mut v = Vec::new();
        fs.copy_to(id, &mut v).unwrap();
        v
    }

    #[test]
    fn detects_fat16_and_lists_entries() {
        let fs = open();
        assert_eq!(fs.kind(), "FAT16");
        let e = fs.entries().unwrap();
        let by = |p: &str| e.iter().find(|x| x.path == p).unwrap_or_else(|| panic!("missing {p}: {:?}", e.iter().map(|x| &x.path).collect::<Vec<_>>()));
        assert_eq!(by("hello.txt").size, 12); // NT lowercase flags
        assert_eq!(by("long file name.txt").size, 600);
        assert!(by("SUB").is_dir);
        assert_eq!(by("SUB/IN.TXT").size, 5);
        let d = by("_ELETED.TXT");
        assert!(d.deleted);
        assert_eq!(d.modified, Some(1_573_669_792)); // 2019-11-13 18:29:52
        assert_eq!(d.floating, Floating::ALL, "FAT times carry no zone");
        assert_eq!(children_of(&e, fs.root_id()).count(), 4);
        assert_eq!(find_path(&e, "sub\\in.txt").unwrap().name, "IN.TXT");
    }

    #[test]
    fn reads_contents_including_chain_and_deleted() {
        let fs = open();
        let e = fs.entries().unwrap();
        let id = |p: &str| e.iter().find(|x| x.path == p).unwrap().record;
        assert_eq!(read(&fs, id("hello.txt")), b"Hello, FAT!\n");
        assert_eq!(read(&fs, id("long file name.txt")), payload());
        assert_eq!(read(&fs, id("SUB/IN.TXT")), b"inner");
        assert_eq!(read(&fs, id("_ELETED.TXT")), b"gone");
        assert!(fs.copy_to(id("SUB"), &mut Vec::new()).is_err());
    }

    #[test]
    fn unallocated_space_is_the_free_clusters_including_deleted_files() {
        let fs = open();
        let free = fs.unallocated().unwrap();
        // Clusters 2..=6 are in use; 7 (the deleted file's) and everything after it is free: one run to the end.
        assert_eq!(fs.cluster_size(), BPS as u64);
        let first_free = (DATA_START + 7 - 2) * BPS;
        assert_eq!(free.len(), 1, "{free:?}");
        assert_eq!(free[0].start, first_free as u64);
        assert_eq!(free[0].end(), (DATA_START + 8095) as u64 * BPS as u64);
        // The deleted file's bytes are inside it.
        let mut img = vec![0u8; 4];
        fs.img.read_exact_at(free[0].start, &mut img).unwrap();
        assert_eq!(img, b"gone");
        // A cluster in the middle of the free space that is in use splits it (cluster 100 marked as an end of chain).
        let mut raw = build();
        set_fat(&mut raw, 100, 0xFFFF);
        let split = Fat::open(Arc::new(MemImage(raw))).unwrap().unallocated().unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].end(), (DATA_START + 98) as u64 * BPS as u64);
        assert_eq!(split[1].start, (DATA_START + 99) as u64 * BPS as u64);
    }

    #[test]
    fn rejects_non_fat() {
        assert!(Fat::open(Arc::new(MemImage(vec![0u8; 4096]))).is_err());
    }
}
