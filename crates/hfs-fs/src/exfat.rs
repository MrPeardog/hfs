//! Read-only exFAT parser (Microsoft's published exFAT layout) with recovery of deleted directory entries.
//!
//! A file is a *set* of 32-byte directory entries: a primary file entry (type `0x85`), a stream extension
//! (`0xC0`: first cluster, sizes, the "no FAT chain" flag) and one or more file-name entries (`0xC1`). Deleting
//! a file clears the "in use" bit (`0x80`) of each entry, so `0x85` becomes `0x05`. The set checksum is not
//! recomputed on deletion, so restoring the bit and re-checking the checksum tells a real deleted entry from
//! a slot that was partly overwritten; deleted sets that fail it are dropped (live ones that fail it are still
//! listed, because hiding a live file would be worse).
//!
//! Data: a file flagged "no FAT chain" is contiguous; otherwise its clusters follow the FAT. Bytes at or past
//! the stream's valid data length read as zero (the format's rule). A deleted file's FAT chain is usually
//! released, so unless it is flagged contiguous its chain is followed only while it is still intact and
//! otherwise the data is assumed contiguous from the first cluster (as for FAT; it may be overwritten).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};

use hfs_image::ImageSource;

use crate::extent::{extents_from_runs, free_runs};
use crate::time::fat_to_unix;
use crate::{Entry, Extent, FileSystem, Floating};

const ENTRY_BITMAP: u8 = 0x81;
const ENTRY_FILE: u8 = 0x85;
const ENTRY_STREAM: u8 = 0xC0;
const ENTRY_NAME: u8 = 0xC1;
const IN_USE: u8 = 0x80;
const ATTR_DIRECTORY: u16 = 0x10;
const UTC_VALID: u8 = 0x80;
const FLAG_NO_FAT_CHAIN: u8 = 0x02;
const FAT_END: u32 = 0xFFFF_FFF8;
const MAX_FAT_BYTES: u64 = 256 << 20;
const MAX_DIR_BYTES: u64 = 256 << 20;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[derive(Debug, Clone, Copy)]
struct FileInfo {
    first: u32,
    /// DataLength: the file's size.
    size: u64,
    /// ValidDataLength: bytes at or past this read as zero.
    valid: u64,
    contiguous: bool,
    deleted: bool,
    is_dir: bool,
}

pub struct ExFat {
    img: Arc<dyn ImageSource>,
    cluster_size: u64,
    heap_start: u64,
    clusters: u32,
    root_cluster: u32,
    fat: Vec<u8>,
    files: Mutex<HashMap<u64, FileInfo>>,
}

impl ExFat {
    pub fn open(img: Arc<dyn ImageSource>) -> io::Result<Self> {
        let mut b = [0u8; 512];
        img.read_exact_at(0, &mut b)?;
        if &b[3..11] != b"EXFAT   " || b[510] != 0x55 || b[511] != 0xAA {
            return Err(bad("not an exFAT volume"));
        }
        if b[11..64].iter().any(|&x| x != 0) {
            return Err(bad("not an exFAT volume (the reserved BPB area is not zero)"));
        }
        let (bps_shift, spc_shift) = (b[0x6C] as u32, b[0x6D] as u32);
        if !(9..=12).contains(&bps_shift) || bps_shift + spc_shift > 25 {
            return Err(bad("not an exFAT volume (implausible sector or cluster size)"));
        }
        let bps = 1u64 << bps_shift;
        let cluster_size = bps << spc_shift;
        let (fat_off, fat_len) = (u32le(&b, 0x50) as u64, u32le(&b, 0x54) as u64);
        let (heap_off, clusters) = (u32le(&b, 0x58) as u64, u32le(&b, 0x5C));
        let root_cluster = u32le(&b, 0x60);
        let volume_sectors = u64le(&b, 0x48);
        if clusters == 0 || fat_len == 0 || fat_off == 0 || heap_off < fat_off + fat_len || !(2..clusters + 2).contains(&root_cluster) {
            return Err(bad("not an exFAT volume (implausible geometry)"));
        }
        if heap_off + clusters as u64 * (1 << spc_shift) > volume_sectors.max(img.size() / bps) {
            return Err(bad("exFAT cluster heap extends past the end of the volume"));
        }
        if fat_len * bps > MAX_FAT_BYTES {
            return Err(bad("the exFAT FAT is unreasonably large"));
        }
        // Only the first FAT is read; a second FAT (TexFAT) is not used.
        let mut fat = vec![0u8; (fat_len * bps) as usize];
        img.read_exact_at(fat_off * bps, &mut fat)?;
        Ok(Self { img, cluster_size, heap_start: heap_off * bps, clusters, root_cluster, fat, files: Mutex::new(HashMap::new()) })
    }

    fn valid_cluster(&self, c: u32) -> bool {
        c >= 2 && c < self.clusters + 2
    }

    /// The cluster after `c` in its FAT chain: `Some(next)` while the chain continues.
    fn next(&self, c: u32) -> Option<u32> {
        let o = c as usize * 4;
        let v = u32le(self.fat.get(o..o + 4)?, 0);
        (v < FAT_END && self.valid_cluster(v)).then_some(v)
    }

    fn chain(&self, first: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = first;
        while self.valid_cluster(cur) && out.len() <= self.clusters as usize {
            out.push(cur);
            match self.next(cur) {
                Some(n) => cur = n,
                None => break,
            }
        }
        out
    }

    /// The clusters holding `size` bytes that start at `first`.
    fn data_clusters(&self, first: u32, size: u64, contiguous: bool, deleted: bool) -> Vec<u32> {
        let n = size.div_ceil(self.cluster_size);
        let run = || (first as u64..first as u64 + n).map(|c| c as u32).filter(|&c| self.valid_cluster(c)).collect::<Vec<_>>();
        if contiguous {
            return run();
        }
        let chain = self.chain(first);
        if deleted && (chain.len() as u64) < n {
            return run();
        }
        chain
    }

    fn read_cluster(&self, c: u32, buf: &mut [u8]) -> io::Result<()> {
        self.img.read_exact_at(self.heap_start + (c as u64 - 2) * self.cluster_size, buf)
    }

    fn read_dir(&self, clusters: &[u32]) -> io::Result<Vec<u8>> {
        let cs = self.cluster_size as usize;
        let mut v = vec![0u8; clusters.len() * cs];
        for (i, &c) in clusters.iter().enumerate() {
            self.read_cluster(c, &mut v[i * cs..(i + 1) * cs])?;
        }
        Ok(v)
    }

    /// The allocation bitmap named by the root directory's bitmap entry (type `0x81`): one bit per cluster, bit 0
    /// being cluster 2, a set bit meaning allocated. (A second bitmap, used by TexFAT, is not read.)
    fn allocation_bitmap(&self) -> io::Result<Vec<u8>> {
        let root = self.read_dir(&self.chain(self.root_cluster))?;
        let entry = root
            .as_chunks::<32>()
            .0
            .iter()
            .take_while(|s| s[0] != 0)
            .find(|s| s[0] == ENTRY_BITMAP && s[1] & 1 == 0)
            .ok_or_else(|| bad("the root directory has no allocation bitmap entry"))?;
        let (first, len) = (u32le(entry, 20), u64le(entry, 24));
        if !self.valid_cluster(first) || len > MAX_FAT_BYTES {
            return Err(bad("implausible allocation bitmap"));
        }
        // The bitmap's own FAT chain is normally intact; if it is shorter than the bitmap, read it as contiguous.
        let clusters = self.data_clusters(first, len, false, true);
        let mut bytes = self.read_dir(&clusters)?;
        bytes.truncate(len as usize);
        Ok(bytes)
    }
}

/// The checksum over a whole entry set, skipping the stored checksum field (bytes 2 and 3 of the primary).
fn set_checksum(set: &[u8]) -> u16 {
    let mut sum = 0u16;
    for (i, &b) in set.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(b as u16);
    }
    sum
}

/// An exFAT timestamp (FAT date in the high word, FAT time in the low word, plus 10 ms units) as Unix seconds.
/// A valid UTC offset (bit 7 set; low 7 bits are signed 15-minute steps of local time minus UTC) is applied and
/// the result is true UTC; without one the value is the floating local wall clock "as if UTC" (see `Floating`).
fn timestamp(ts: u32, tens_of_ms: u8, offset: u8) -> Option<i64> {
    let local = fat_to_unix((ts >> 16) as u16, ts as u16)? + i64::from(tens_of_ms) / 100;
    if offset & UTC_VALID == 0 {
        return Some(local);
    }
    let steps = i64::from(((offset & 0x7F) << 1) as i8 >> 1);
    Some(local - steps * 900)
}

impl FileSystem for ExFat {
    fn kind(&self) -> &'static str {
        "exFAT"
    }

    fn root_id(&self) -> u64 {
        0
    }

    fn cluster_size(&self) -> u64 {
        self.cluster_size
    }

    /// Clusters whose bit in the allocation bitmap is clear. (The FAT cannot be used: a file flagged "no FAT chain"
    /// has no FAT entries at all.)
    fn unallocated(&self) -> io::Result<Vec<Extent>> {
        let runs = free_runs(&self.allocation_bitmap()?, self.clusters as u64);
        Ok(extents_from_runs(&runs, self.heap_start, self.cluster_size))
    }

    fn entries(&self) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut files = HashMap::new();
        let mut next_id = 1u64;
        // (directory id, its clusters, its path, inside a deleted directory)
        let mut stack = vec![(0u64, self.chain(self.root_cluster), String::new(), false)];
        let mut seen: HashSet<u32> = HashSet::new();

        while let Some((dir_id, clusters, path, dir_deleted)) = stack.pop() {
            if clusters.first().is_none_or(|&c| !seen.insert(c)) {
                continue;
            }
            let Ok(bytes) = self.read_dir(&clusters) else { continue };
            let slots = bytes.as_chunks::<32>().0;
            let mut i = 0;
            while i < slots.len() {
                let t = slots[i][0];
                if t == 0 {
                    break;
                }
                let primary_type = t | IN_USE;
                let count = slots[i][1] as usize;
                if primary_type != ENTRY_FILE || !(2..=18).contains(&count) || i + count >= slots.len() {
                    i += 1;
                    continue;
                }
                let set_deleted = t & IN_USE == 0;
                let set = &slots[i..=i + count];
                i += 1 + count;

                // Every entry of the set must be of the right kind and share the primary's in-use state.
                let kinds_ok = set[1..].iter().enumerate().all(|(k, s)| {
                    (s[0] & IN_USE == 0) == set_deleted && (s[0] | IN_USE) == if k == 0 { ENTRY_STREAM } else { ENTRY_NAME }
                });
                if !kinds_ok {
                    continue;
                }
                let mut restored: Vec<u8> = set.iter().flatten().copied().collect();
                for k in 0..=count {
                    restored[k * 32] |= IN_USE;
                }
                if set_checksum(&restored) != u16le(&set[0], 2) && (set_deleted || dir_deleted) {
                    continue;
                }

                let (file, stream) = (&set[0], &set[1]);
                let name_len = stream[3] as usize;
                let units: Vec<u16> = set[2..].iter().flat_map(|s| (0..15).map(move |j| u16le(s, 2 + j * 2))).take(name_len).collect();
                let name = String::from_utf16_lossy(&units);
                if name.is_empty() {
                    continue;
                }
                let attrs = u16le(file, 4);
                let is_dir = attrs & ATTR_DIRECTORY != 0;
                let size = u64le(stream, 24);
                let info = FileInfo {
                    first: u32le(stream, 20),
                    size,
                    valid: u64le(stream, 8).min(size),
                    contiguous: stream[1] & FLAG_NO_FAT_CHAIN != 0,
                    deleted: set_deleted || dir_deleted,
                    is_dir,
                };
                let id = next_id;
                next_id += 1;
                files.insert(id, info);

                let full = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
                out.push(Entry {
                    record: id,
                    seq: 0,
                    parent: dir_id,
                    parent_seq: 0,
                    name,
                    path: full.clone(),
                    is_dir,
                    deleted: info.deleted,
                    size: if is_dir { 0 } else { size },
                    created: timestamp(u32le(file, 8), file[20], file[22]),
                    modified: timestamp(u32le(file, 12), file[21], file[23]),
                    accessed: timestamp(u32le(file, 16), 0, file[24]),
                    mft_modified: None,
                    floating: Floating { created: file[22] & UTC_VALID == 0, modified: file[23] & UTC_VALID == 0, accessed: file[24] & UTC_VALID == 0 },
                    streams: Vec::new(),
                });
                if is_dir && self.valid_cluster(info.first) && size <= MAX_DIR_BYTES {
                    let sub = self.data_clusters(info.first, size.max(1), info.contiguous, info.deleted);
                    stack.push((id, sub, full, info.deleted));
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
        let cs = self.cluster_size as usize;
        let mut buf = vec![0u8; cs];
        let (mut pos, mut remaining) = (0u64, info.size);
        for c in self.data_clusters(info.first, info.size, info.contiguous, info.deleted) {
            if remaining == 0 {
                break;
            }
            let n = remaining.min(self.cluster_size) as usize;
            // Past the valid data length the bytes are zero whatever the cluster holds (it may not even be written).
            let keep = info.valid.saturating_sub(pos).min(n as u64) as usize;
            if keep > 0 {
                self.read_cluster(c, &mut buf)?;
            }
            buf[keep..n].fill(0);
            out.write_all(&buf[..n])?;
            pos += n as u64;
            remaining -= n as u64;
        }
        if remaining > 0 {
            return Err(bad(format!("cluster chain ends {remaining} bytes before the end of the file")));
        }
        Ok(info.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{children_of, find_path};
    use hfs_image::MemImage;

    const BPS: usize = 512;
    const CLUSTER: usize = 1024; // two sectors
    const FAT_OFF: usize = 24; // sectors
    const FAT_LEN: usize = 8;
    const HEAP_OFF: usize = 32;
    const CLUSTERS: usize = 200;

    fn cluster_off(c: usize) -> usize {
        HEAP_OFF * BPS + (c - 2) * CLUSTER
    }

    fn set_fat(img: &mut [u8], c: usize, v: u32) {
        let o = FAT_OFF * BPS + c * 4;
        img[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// FAT date word (2019-11-13) and time word (18:29:52) packed as an exFAT timestamp.
    fn stamp() -> u32 {
        let date = (39u32 << 9) | (11 << 5) | 13;
        let time = (18u32 << 11) | (29 << 5) | 26;
        date << 16 | time
    }

    /// One file's entry set. `chain` = false sets the "no FAT chain" (contiguous) flag. `utc` is the offset byte.
    fn file_set(name: &str, attrs: u16, first: u32, size: u64, valid: u64, chain: bool, utc: u8) -> Vec<[u8; 32]> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let names = units.len().div_ceil(15);
        let mut set = vec![[0u8; 32]; 2 + names];
        set[0][0] = ENTRY_FILE;
        set[0][1] = (1 + names) as u8;
        set[0][4..6].copy_from_slice(&attrs.to_le_bytes());
        for o in [8, 12, 16] {
            set[0][o..o + 4].copy_from_slice(&stamp().to_le_bytes());
        }
        set[0][20] = 150; // 1.5 s extra on the creation time
        set[0][22] = utc;
        set[1][0] = ENTRY_STREAM;
        set[1][1] = 0x01 | if chain { 0 } else { FLAG_NO_FAT_CHAIN };
        set[1][3] = units.len() as u8;
        set[1][8..16].copy_from_slice(&valid.to_le_bytes());
        set[1][20..24].copy_from_slice(&first.to_le_bytes());
        set[1][24..32].copy_from_slice(&size.to_le_bytes());
        for (k, chunk) in units.chunks(15).enumerate() {
            let s = &mut set[2 + k];
            s[0] = ENTRY_NAME;
            for (j, u) in chunk.iter().enumerate() {
                s[2 + j * 2..4 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
        }
        let flat: Vec<u8> = set.iter().flatten().copied().collect();
        let ck = set_checksum(&flat);
        set[0][2..4].copy_from_slice(&ck.to_le_bytes());
        set
    }

    /// Mark a set as deleted the way a file system does: clear the in-use bits, leave the checksum alone.
    fn delete(set: &mut [[u8; 32]]) {
        for e in set {
            e[0] &= !IN_USE;
        }
    }

    fn put_dir(img: &mut [u8], cluster: usize, sets: &[Vec<[u8; 32]>]) {
        let mut o = cluster_off(cluster);
        for e in sets.iter().flatten() {
            img[o..o + 32].copy_from_slice(e);
            o += 32;
        }
    }

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// Clusters: 2 root dir, 3 HELLO.TXT, 4-5 contiguous "big.bin", 6->8->7 FAT-chained "chained.dat",
    /// 9 "sub", 10 "sub/inner.txt", 11 deleted "gone.txt", 12 deleted "ghost.txt" whose set was overwritten.
    fn build() -> Vec<u8> {
        let total = HEAP_OFF * BPS + CLUSTERS * CLUSTER;
        let mut img = vec![0u8; total];
        img[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        img[3..11].copy_from_slice(b"EXFAT   ");
        img[0x40..0x48].copy_from_slice(&0u64.to_le_bytes());
        img[0x48..0x50].copy_from_slice(&((total / BPS) as u64).to_le_bytes());
        img[0x50..0x54].copy_from_slice(&(FAT_OFF as u32).to_le_bytes());
        img[0x54..0x58].copy_from_slice(&(FAT_LEN as u32).to_le_bytes());
        img[0x58..0x5C].copy_from_slice(&(HEAP_OFF as u32).to_le_bytes());
        img[0x5C..0x60].copy_from_slice(&(CLUSTERS as u32).to_le_bytes());
        img[0x60..0x64].copy_from_slice(&2u32.to_le_bytes());
        img[0x68..0x6A].copy_from_slice(&0x0100u16.to_le_bytes());
        img[0x6C] = 9;
        img[0x6D] = 1;
        img[0x6E] = 1;
        img[510] = 0x55;
        img[511] = 0xAA;

        set_fat(&mut img, 0, 0xFFFF_FFF8);
        set_fat(&mut img, 1, 0xFFFF_FFFF);
        set_fat(&mut img, 2, 0xFFFF_FFFF); // root: one cluster
        set_fat(&mut img, 6, 8);
        set_fat(&mut img, 8, 7);
        set_fat(&mut img, 7, 0xFFFF_FFFF);
        set_fat(&mut img, 9, 0xFFFF_FFFF);

        // The allocation bitmap file: 200 clusters = 25 bytes at cluster 20, with its own FAT entry.
        set_fat(&mut img, 20, 0xFFFF_FFFF);
        let mut bitmap = [0u8; 32];
        bitmap[0] = 0x81;
        bitmap[20..24].copy_from_slice(&20u32.to_le_bytes());
        bitmap[24..32].copy_from_slice(&25u64.to_le_bytes());
        let mut label = [0u8; 32];
        label[0] = 0x83;
        label[1] = 2;
        let mut gone = file_set("gone.txt", 0x20, 11, 4, 4, false, 0);
        delete(&mut gone);
        // A deleted set whose slot was reused: the checksum no longer matches, so it must not be listed.
        let mut ghost = file_set("ghost.txt", 0x20, 12, 5, 5, false, 0);
        delete(&mut ghost);
        ghost[1][24] ^= 0x01;
        let sets = vec![
            vec![bitmap],
            vec![label],
            file_set("HELLO.TXT", 0x20, 3, 12, 12, false, 0),
            // 29 characters: needs two name entries.
            file_set("a rather long exFAT file name.bin", 0x20, 4, 1500, 1500, false, 0),
            file_set("chained.dat", 0x20, 6, 2500, 2500, true, 0),
            file_set("zeros.bin", 0x20, 13, 2000, 700, false, 0),
            file_set("sub", ATTR_DIRECTORY, 9, 1024, 1024, false, 0x84), // UTC+1 (4 steps of 15 minutes)
            gone,
            ghost,
        ];
        put_dir(&mut img, 2, &sets);
        put_dir(&mut img, 9, &[file_set("inner.txt", 0x20, 10, 5, 5, false, 0)]);

        img[cluster_off(3)..cluster_off(3) + 12].copy_from_slice(b"Hello exFAT\n");
        let big = payload(1500);
        img[cluster_off(4)..cluster_off(4) + 1500].copy_from_slice(&big);
        let chained = payload(2500);
        img[cluster_off(6)..cluster_off(6) + 1024].copy_from_slice(&chained[..1024]);
        img[cluster_off(8)..cluster_off(8) + 1024].copy_from_slice(&chained[1024..2048]);
        img[cluster_off(7)..cluster_off(7) + 452].copy_from_slice(&chained[2048..]);
        img[cluster_off(10)..cluster_off(10) + 5].copy_from_slice(b"inner");
        img[cluster_off(11)..cluster_off(11) + 4].copy_from_slice(b"gone");
        // zeros.bin: the cluster holds stale data past the valid length (700 bytes); it must read as zero.
        img[cluster_off(13)..cluster_off(13) + 1024].fill(0xAA);
        img[cluster_off(14)..cluster_off(14) + 1024].fill(0xAA);
        // In use (bit = cluster - 2): root 2, files 3-10, zeros.bin 13-14, the bitmap itself 20. The two deleted
        // files' clusters (11, 12) and everything else are free.
        for c in [2usize, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 20] {
            img[cluster_off(20) + (c - 2) / 8] |= 1 << ((c - 2) % 8);
        }
        img
    }

    fn open() -> ExFat {
        ExFat::open(Arc::new(MemImage(build()))).unwrap()
    }

    fn read(fs: &ExFat, id: u64) -> Vec<u8> {
        let mut v = Vec::new();
        fs.copy_to(id, &mut v).unwrap();
        v
    }

    #[test]
    fn lists_files_folders_and_deleted_entries() {
        let fs = open();
        assert_eq!(fs.kind(), "exFAT");
        let e = fs.entries().unwrap();
        let paths: Vec<&str> = e.iter().map(|x| x.path.as_str()).collect();
        let by = |p: &str| e.iter().find(|x| x.path == p).unwrap_or_else(|| panic!("missing {p}: {paths:?}"));
        assert_eq!(by("HELLO.TXT").size, 12);
        assert_eq!(by("a rather long exFAT file name.bin").size, 1500);
        assert!(by("sub").is_dir);
        assert_eq!(by("sub/inner.txt").size, 5);
        let gone = by("gone.txt");
        assert!(gone.deleted && !by("HELLO.TXT").deleted);
        assert!(!paths.contains(&"ghost.txt"), "a deleted set with a bad checksum is not trustworthy: {paths:?}");
        assert_eq!(children_of(&e, fs.root_id()).count(), 6);
        assert_eq!(find_path(&e, "SUB\\INNER.TXT").unwrap().name, "inner.txt");
    }

    #[test]
    fn times_use_the_ten_ms_field_and_the_utc_offset() {
        let fs = open();
        let e = fs.entries().unwrap();
        let by = |p: &str| e.iter().find(|x| x.path == p).unwrap();
        // 2019-11-13 18:29:52 with no zone is reported as UTC; creation adds the 150 x 10 ms = 1 s.
        assert_eq!(by("HELLO.TXT").modified, Some(1_573_669_792));
        assert_eq!(by("HELLO.TXT").created, Some(1_573_669_793));
        // "sub" has a valid UTC+1 offset on its creation time only (the other two have none): 17:29:53 UTC.
        assert_eq!(by("sub").created, Some(1_573_669_793 - 3600));
        assert_eq!(by("sub").modified, Some(1_573_669_792));
        // Floating = no valid offset: all three for HELLO.TXT, only modified/accessed for "sub" (created has UTC+1).
        assert_eq!(by("HELLO.TXT").floating, Floating::ALL);
        assert_eq!(by("sub").floating, Floating { created: false, modified: true, accessed: true });
    }

    #[test]
    fn negative_utc_offsets_sign_extend() {
        // -8 h = -32 steps = 0x60 in 7-bit two's complement, plus the valid bit.
        assert_eq!(timestamp(stamp(), 0, 0x80 | 0x60), Some(1_573_669_792 + 8 * 3600));
        assert_eq!(timestamp(stamp(), 0, 0), Some(1_573_669_792));
        assert_eq!(timestamp(0, 0, 0), None);
    }

    #[test]
    fn reads_contiguous_chained_deleted_and_valid_length() {
        let fs = open();
        let e = fs.entries().unwrap();
        let id = |p: &str| e.iter().find(|x| x.path == p).unwrap().record;
        assert_eq!(read(&fs, id("HELLO.TXT")), b"Hello exFAT\n");
        assert_eq!(read(&fs, id("a rather long exFAT file name.bin")), payload(1500));
        assert_eq!(read(&fs, id("chained.dat")), payload(2500));
        assert_eq!(read(&fs, id("sub/inner.txt")), b"inner");
        assert_eq!(read(&fs, id("gone.txt")), b"gone");
        let z = read(&fs, id("zeros.bin"));
        assert_eq!(z.len(), 2000);
        assert!(z[..700].iter().all(|&b| b == 0xAA));
        assert!(z[700..].iter().all(|&b| b == 0), "bytes past the valid length read as zero, not as the stale 0xAA");
        assert!(fs.copy_to(id("sub"), &mut Vec::new()).is_err());
    }

    #[test]
    fn deleted_directories_are_walked() {
        let mut img = build();
        // Delete "sub": find its name entry in the root directory; the set is the two slots before it plus it.
        let root = cluster_off(2);
        let name_at = (root..root + CLUSTER).step_by(32).find(|&o| img[o] == ENTRY_NAME && img[o + 2..o + 8] == [b's', 0, b'u', 0, b'b', 0]).unwrap();
        for o in [name_at - 64, name_at - 32, name_at] {
            img[o] &= !IN_USE;
        }
        let fs = ExFat::open(Arc::new(MemImage(img))).unwrap();
        let e = fs.entries().unwrap();
        let sub = e.iter().find(|x| x.path == "sub").unwrap();
        assert!(sub.deleted && sub.is_dir);
        let inner = e.iter().find(|x| x.path == "sub/inner.txt").unwrap();
        assert!(inner.deleted, "everything under a deleted folder is deleted");
        assert_eq!(read(&fs, inner.record), b"inner");
    }

    #[test]
    fn unallocated_space_comes_from_the_allocation_bitmap() {
        let fs = open();
        assert_eq!(fs.cluster_size(), CLUSTER as u64);
        let free = fs.unallocated().unwrap();
        let at = |c: usize| (cluster_off(c)) as u64;
        // Free: 11-12 (the two deleted files), 15-19, 21 to the last cluster (201).
        assert_eq!(
            free,
            vec![
                Extent { start: at(11), len: 2 * CLUSTER as u64 },
                Extent { start: at(15), len: 5 * CLUSTER as u64 },
                Extent { start: at(21), len: 181 * CLUSTER as u64 },
            ]
        );
        // The deleted file's bytes are in the first extent.
        let mut b = [0u8; 4];
        fs.img.read_exact_at(free[0].start, &mut b).unwrap();
        assert_eq!(&b, b"gone");
        // No bitmap entry means the free space cannot be known: an error, not "everything is free".
        let mut img = build();
        for o in (cluster_off(2)..cluster_off(2) + CLUSTER).step_by(32) {
            if img[o] == 0x81 {
                img[o] = 0x01;
            }
        }
        let err = ExFat::open(Arc::new(MemImage(img))).unwrap().unallocated().unwrap_err();
        assert!(err.to_string().contains("allocation bitmap"), "{err}");
    }

    #[test]
    fn checksum_follows_the_rotate_and_add_rule() {
        // Bytes 2 and 3 are skipped. By hand: 0x85; ror 1 = 0x8042, + 0x00; ror 1 = 0x4021, + 0x01 = 0x4022.
        assert_eq!(set_checksum(&[0x85, 0x00, 0xFF, 0xFF, 0x01]), 0x4022);
    }

    #[test]
    fn rejects_other_volumes() {
        assert!(ExFat::open(Arc::new(MemImage(vec![0u8; 4096]))).is_err());
        let mut img = build();
        img[20] = 1; // the reserved BPB area must be zero
        assert!(ExFat::open(Arc::new(MemImage(img))).is_err());
        let mut img = build();
        img[0x6C] = 20;
        assert!(ExFat::open(Arc::new(MemImage(img))).is_err());
    }
}
