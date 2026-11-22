//! Partition-table detection (MBR, GPT) and file-system identification.

pub mod lvm;
pub mod vss;

use hfs_image::ImageSource;
use std::io;

pub const SECTOR: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    None,
    Mbr,
    Gpt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub index: usize,
    pub start_lba: u64,
    pub sectors: u64,
    pub bootable: bool,
    /// MBR type byte, or the GPT type GUID.
    pub kind: String,
    pub label: String,
    pub fs: FsKind,
    /// A logical volume (LVM): the byte ranges of the disk it is made of, in order. `None` for an ordinary partition.
    pub segments: Option<Vec<(u64, u64)>>,
    /// A Volume Shadow Copy of another (NTFS) volume of this disk: the volume as it was at one earlier moment.
    pub snapshot: Option<SnapshotRef>,
}

/// Which shadow copy a snapshot volume is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    /// `Partition::index` of the volume the snapshot belongs to.
    pub parent: usize,
    /// Position among that volume's snapshots, 0 = oldest.
    pub store: usize,
    /// Creation time, Unix seconds (UTC).
    pub created: i64,
    /// The shadow copy id (the GUID Windows shows).
    pub copy_id: String,
}

/// The first number given to a shadow copy volume: `1000 + parent * 100 + position`.
pub const SNAPSHOT_INDEX_BASE: usize = 1000;

impl Partition {
    pub fn offset(&self) -> u64 {
        self.start_lba * SECTOR
    }
    pub fn size(&self) -> u64 {
        self.sectors * SECTOR
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Unknown,
    Ntfs,
    ExFat,
    Fat12,
    Fat16,
    Fat32,
    /// ext2, ext3 or ext4.
    Ext,
}

impl std::fmt::Display for FsKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FsKind::Unknown => "unknown",
            FsKind::Ntfs => "NTFS",
            FsKind::ExFat => "exFAT",
            FsKind::Fat12 => "FAT12",
            FsKind::Fat16 => "FAT16",
            FsKind::Fat32 => "FAT32",
            FsKind::Ext => "ext2/3/4",
        })
    }
}

#[derive(Debug)]
pub struct Layout {
    pub scheme: Scheme,
    pub partitions: Vec<Partition>,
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

/// Detect the partition scheme and list partitions. A disk with no partition
/// table but a recognisable file system at sector 0 is reported as one
/// whole-disk partition.
pub fn scan(img: &dyn ImageSource) -> io::Result<Layout> {
    let mut layout = scan_tables(img)?;
    add_logical_volumes(img, &mut layout);
    add_snapshots(img, &mut layout);
    Ok(layout)
}

/// List the Volume Shadow Copies stored inside each NTFS volume as volumes of their own (index 1000 and up). A volume
/// whose shadow copy structures cannot be read simply gets none (the reason shows with `hfs vss list`).
fn add_snapshots(img: &dyn ImageSource, layout: &mut Layout) {
    let mut added = Vec::new();
    for p in layout.partitions.iter().filter(|p| p.fs == FsKind::Ntfs && p.snapshot.is_none() && p.index < 100) {
        let vol = match &p.segments {
            Some(r) => SubDiskSegments { img, ranges: r.clone() },
            None => SubDiskSegments { img, ranges: vec![(p.offset(), p.size())] },
        };
        let Ok(Some(l)) = vss::list(&vol) else { continue };
        for s in l.snapshots {
            added.push(Partition {
                index: SNAPSHOT_INDEX_BASE + p.index * 100 + s.index,
                start_lba: p.start_lba,
                sectors: s.volume_size.min(p.size()) / SECTOR,
                bootable: false,
                kind: "Shadow copy".into(),
                label: format!("Shadow copy of {}, {} UTC", p.index, utc_text(s.created)),
                fs: FsKind::Ntfs,
                segments: p.segments.clone(),
                snapshot: Some(SnapshotRef { parent: p.index, store: s.index, created: s.created, copy_id: s.copy_id.clone() }),
            });
        }
    }
    layout.partitions.extend(added);
}

/// Byte ranges of a borrowed image read as one image (a partition, or an LVM volume).
struct SubDiskSegments<'a> {
    img: &'a dyn ImageSource,
    ranges: Vec<(u64, u64)>,
}

impl ImageSource for SubDiskSegments<'_> {
    fn size(&self) -> u64 {
        self.ranges.iter().map(|r| r.1).sum()
    }
    fn read_at(&self, mut offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        for &(o, l) in &self.ranges {
            if offset < l {
                let n = buf.len().min((l - offset) as usize);
                return self.img.read_at(o + offset, &mut buf[..n]);
            }
            offset -= l;
        }
        Ok(0)
    }
}

/// The first number given to a logical volume's index (partitions are 0..; LVM volumes are listed from here on).
pub const LV_INDEX_BASE: usize = 100;

/// Look inside the partitions that no file system was recognised in for LVM physical volumes, and list their logical
/// volumes as volumes of their own (index 100 and up). The disk's bytes are read as `img`, and a physical volume
/// is the partition.
fn add_logical_volumes(img: &dyn ImageSource, layout: &mut Layout) {
    let mut next = LV_INDEX_BASE;
    let mut added = Vec::new();
    for p in layout.partitions.iter().filter(|p| p.fs == FsKind::Unknown && p.segments.is_none()) {
        let pv = SubDisk { img, offset: p.offset(), len: p.size() };
        if !lvm::has_label(&pv) {
            continue;
        }
        let Some(found) = lvm::read(&pv) else { continue };
        for lv in found.volumes {
            let ranges: Vec<(u64, u64)> = lv.segments.iter().map(|&(o, l)| (p.offset() + o, l)).collect();
            let size: u64 = ranges.iter().map(|r| r.1).sum();
            added.push(Partition {
                index: next,
                start_lba: ranges.first().map_or(0, |r| r.0 / SECTOR),
                sectors: size / SECTOR,
                bootable: false,
                kind: "LVM volume".into(),
                label: format!("{}/{}", lv.vg, lv.name),
                fs: FsKind::Unknown,
                segments: Some(ranges),
                snapshot: None,
            });
            next += 1;
        }
    }
    // The file system of each volume is looked for in the volume's own bytes.
    for p in added.iter_mut() {
        let Some(ranges) = &p.segments else { continue };
        p.fs = probe_ranges(img, ranges);
    }
    layout.partitions.extend(added);
}

/// A byte range of a borrowed image, so partition probing can use code written for whole images.
struct SubDisk<'a> {
    img: &'a dyn ImageSource,
    offset: u64,
    len: u64,
}

impl ImageSource for SubDisk<'_> {
    fn size(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = buf.len().min((self.len - offset) as usize);
        self.img.read_at(self.offset + offset, &mut buf[..n])
    }
}

/// The file system at the start of a volume made of byte ranges of the disk.
fn probe_ranges(img: &dyn ImageSource, ranges: &[(u64, u64)]) -> FsKind {
    let Some(&(first, len)) = ranges.first() else { return FsKind::Unknown };
    // Only the first run needs to be read: every file system keeps its identifying sectors at its start.
    let sub = SubDisk { img, offset: first, len };
    probe_fs(&sub, 0)
}

fn scan_tables(img: &dyn ImageSource) -> io::Result<Layout> {
    let mut s0 = [0u8; 512];
    img.read_exact_at(0, &mut s0)?;

    let has_sig = s0[510] == 0x55 && s0[511] == 0xAA;
    let whole_fs = match identify_fs(&s0) {
        FsKind::Unknown if is_ext(img, 0) => FsKind::Ext,
        k => k,
    };

    if has_sig && whole_fs == FsKind::Unknown {
        let entries: Vec<_> = (0..4).map(|i| parse_mbr_entry(&s0, i)).collect();
        if entries.iter().any(|e| e.2 == 0xEE) {
            if let Some(l) = scan_gpt(img)? {
                return Ok(l);
            }
        }
        let mut parts = Vec::new();
        let extended: Vec<u64> = entries.iter().filter(|e| matches!(e.2, 0x05 | 0x0F | 0x85) && e.3 != 0).map(|e| e.1 as u64).collect();
        for (i, (boot, start, kind, sectors)) in entries.into_iter().enumerate() {
            if kind == 0 || sectors == 0 {
                continue;
            }
            parts.push(Partition {
                index: i,
                start_lba: start as u64,
                sectors: sectors as u64,
                bootable: boot,
                kind: format!("0x{kind:02X}"),
                label: String::new(),
                fs: probe_fs(img, start as u64),
                segments: None,
                snapshot: None,
            });
        }
        // Logical partitions inside an extended partition: a chain of boot records, each describing one partition
        // (relative to itself) and the next record (relative to the start of the extended partition). They are
        // numbered from 4, as Linux does (sda5, sda6, ...).
        let mut next_index = 4;
        for ext_start in extended {
            let mut ebr = ext_start;
            for _ in 0..128 {
                let mut s = [0u8; 512];
                if img.read_exact_at(ebr * SECTOR, &mut s).is_err() || s[510] != 0x55 || s[511] != 0xAA {
                    break;
                }
                let (boot, rel, kind, sectors) = parse_mbr_entry(&s, 0);
                if kind != 0 && sectors != 0 {
                    let start = ebr + rel as u64;
                    parts.push(Partition { index: next_index, start_lba: start, sectors: sectors as u64, bootable: boot, kind: format!("0x{kind:02X}"), label: String::new(), fs: probe_fs(img, start), segments: None, snapshot: None });
                    next_index += 1;
                }
                let (_, link, link_kind, _) = parse_mbr_entry(&s, 1);
                if link == 0 || link_kind == 0 {
                    break;
                }
                let next = ext_start + link as u64;
                if next <= ebr {
                    break;
                }
                ebr = next;
            }
        }
        return Ok(Layout { scheme: Scheme::Mbr, partitions: parts });
    }

    if whole_fs != FsKind::Unknown {
        return Ok(Layout {
            scheme: Scheme::None,
            partitions: vec![Partition {
                index: 0,
                start_lba: 0,
                sectors: img.size() / SECTOR,
                bootable: false,
                kind: "whole-disk".into(),
                label: String::new(),
                fs: whole_fs,
                segments: None,
                snapshot: None,
            }],
        });
    }
    Ok(Layout { scheme: Scheme::None, partitions: vec![] })
}

fn parse_mbr_entry(s0: &[u8], i: usize) -> (bool, u32, u8, u32) {
    let o = 446 + i * 16;
    (s0[o] == 0x80, le32(s0, o + 8), s0[o + 4], le32(s0, o + 12))
}

fn scan_gpt(img: &dyn ImageSource) -> io::Result<Option<Layout>> {
    let mut h = [0u8; 512];
    img.read_exact_at(SECTOR, &mut h)?;
    if &h[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let entries_lba = le64(&h, 72);
    let count = le32(&h, 80) as u64;
    let esize = le32(&h, 84) as u64;
    if !(128..=4096).contains(&esize) || count > 1024 {
        return Ok(None);
    }
    let mut table = vec![0u8; (count * esize) as usize];
    img.read_exact_at(entries_lba * SECTOR, &mut table)?;

    let mut parts = Vec::new();
    for i in 0..count as usize {
        let e = &table[i * esize as usize..(i + 1) * esize as usize];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = le64(e, 32);
        let last = le64(e, 40);
        if last < first {
            continue;
        }
        let name: Vec<u16> = (0..36).map(|k| le16(e, 56 + k * 2)).take_while(|&c| c != 0).collect();
        parts.push(Partition {
            index: i,
            start_lba: first,
            sectors: last - first + 1,
            bootable: e[48] & 0x04 != 0,
            kind: guid(&e[0..16]),
            label: String::from_utf16_lossy(&name),
            fs: probe_fs(img, first),
            segments: None,
            snapshot: None,
        });
    }
    Ok(Some(Layout { scheme: Scheme::Gpt, partitions: parts }))
}

/// Format a GUID stored in GPT's mixed-endian layout.
pub fn guid(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        le32(b, 0),
        le16(b, 4),
        le16(b, 6),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn probe_fs(img: &dyn ImageSource, lba: u64) -> FsKind {
    let mut s = [0u8; 512];
    if img.read_exact_at(lba * SECTOR, &mut s).is_err() {
        return FsKind::Unknown;
    }
    let kind = identify_fs(&s);
    if kind == FsKind::Unknown && is_ext(img, lba * SECTOR) {
        return FsKind::Ext;
    }
    kind
}

/// An ext2/3/4 superblock (at byte 1024 of the volume): the magic, and sizes that make sense.
fn is_ext(img: &dyn ImageSource, volume_start: u64) -> bool {
    let mut sb = [0u8; 128];
    if img.read_exact_at(volume_start + 1024, &mut sb).is_err() || le16(&sb, 56) != 0xEF53 {
        return false;
    }
    le32(&sb, 24) <= 6 && le32(&sb, 32) != 0 && le32(&sb, 40) != 0 && le32(&sb, 4) != 0
}

/// Identify a file system from its boot sector.
pub fn identify_fs(s: &[u8]) -> FsKind {
    if s.len() < 512 {
        return FsKind::Unknown;
    }
    if &s[3..11] == b"NTFS    " {
        return FsKind::Ntfs;
    }
    if &s[3..11] == b"EXFAT   " {
        return FsKind::ExFat;
    }
    if &s[82..87] == b"FAT32" {
        return FsKind::Fat32;
    }
    // FAT12/16/32 without a type label: classify by cluster count (Microsoft FAT spec).
    let bps = le16(s, 11) as u64;
    let spc = s[13] as u64;
    let reserved = le16(s, 14) as u64;
    let nfats = s[16] as u64;
    let root_entries = le16(s, 17) as u64;
    if bps == 0 || !bps.is_power_of_two() || spc == 0 || nfats == 0 || reserved == 0 {
        return FsKind::Unknown;
    }
    let total = if le16(s, 19) != 0 { le16(s, 19) as u64 } else { le32(s, 32) as u64 };
    let fat_sz = if le16(s, 22) != 0 { le16(s, 22) as u64 } else { le32(s, 36) as u64 };
    let root_sectors = (root_entries * 32).div_ceil(bps);
    let data = total.saturating_sub(reserved + nfats * fat_sz + root_sectors);
    let clusters = data / spc;
    if total == 0 || clusters == 0 {
        return FsKind::Unknown;
    }
    match clusters {
        0..=4084 => FsKind::Fat12,
        4085..=65524 => FsKind::Fat16,
        _ => FsKind::Fat32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfs_image::MemImage;

    fn ntfs_boot() -> [u8; 512] {
        let mut s = [0u8; 512];
        s[3..11].copy_from_slice(b"NTFS    ");
        s
    }

    #[test]
    fn mbr_with_ntfs() {
        let mut d = vec![0u8; 512 * 4096];
        d[510] = 0x55;
        d[511] = 0xAA;
        let o = 446;
        d[o] = 0x80;
        d[o + 4] = 0x07;
        d[o + 8..o + 12].copy_from_slice(&2048u32.to_le_bytes());
        d[o + 12..o + 16].copy_from_slice(&2048u32.to_le_bytes());
        d[2048 * 512..2048 * 512 + 512].copy_from_slice(&ntfs_boot());
        let l = scan(&MemImage(d)).unwrap();
        assert_eq!(l.scheme, Scheme::Mbr);
        assert_eq!(l.partitions.len(), 1);
        assert_eq!(l.partitions[0].fs, FsKind::Ntfs);
        assert!(l.partitions[0].bootable);
        assert_eq!(l.partitions[0].offset(), 1_048_576);
    }

    #[test]
    fn gpt_partition() {
        let mut d = vec![0u8; 512 * 4096];
        d[510] = 0x55;
        d[511] = 0xAA;
        d[446 + 4] = 0xEE;
        d[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&4095u32.to_le_bytes());
        let h = 512;
        d[h..h + 8].copy_from_slice(b"EFI PART");
        d[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        d[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
        d[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        let e = 1024;
        d[e] = 0xA2; // non-zero type GUID
        d[e + 32..e + 40].copy_from_slice(&64u64.to_le_bytes());
        d[e + 40..e + 48].copy_from_slice(&127u64.to_le_bytes());
        for (k, c) in "Data".encode_utf16().enumerate() {
            d[e + 56 + k * 2..e + 58 + k * 2].copy_from_slice(&c.to_le_bytes());
        }
        d[64 * 512..64 * 512 + 512].copy_from_slice(&ntfs_boot());
        let l = scan(&MemImage(d)).unwrap();
        assert_eq!(l.scheme, Scheme::Gpt);
        assert_eq!(l.partitions[0].label, "Data");
        assert_eq!(l.partitions[0].sectors, 64);
        assert_eq!(l.partitions[0].fs, FsKind::Ntfs);
    }

    #[test]
    fn whole_disk_fat32() {
        let mut d = vec![0u8; 512 * 64];
        d[82..87].copy_from_slice(b"FAT32");
        d[510] = 0x55;
        d[511] = 0xAA;
        let l = scan(&MemImage(d)).unwrap();
        assert_eq!(l.scheme, Scheme::None);
        assert_eq!(l.partitions[0].fs, FsKind::Fat32);
    }
}

/// `2026-11-06 20:54:41` for Unix seconds (UTC).
fn utc_text(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // civil from days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod utc_tests {
    #[test]
    fn utc_text_known_dates() {
        assert_eq!(super::utc_text(0), "1970-01-01 00:00:00");
        assert_eq!(super::utc_text(1_793_998_481), "2026-11-06 20:54:41");
        assert_eq!(super::utc_text(951_782_400), "2000-02-29 00:00:00");
    }
}
