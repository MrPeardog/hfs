//! NTFS change journal records (`$Extend\$UsnJrnl:$J`): `USN_RECORD_V2` and `USN_RECORD_V3`.
//!
//! The stream is a sequence of 8-byte-aligned, variable-length records. Purged history is sparse
//! (zeros), and the allocated data after a purge can begin in the middle of a record, so the parser
//! resynchronises by advancing 8 bytes at a time until a record passes strict validation.

use std::collections::HashMap;

use crate::time::filetime_to_unix;
use crate::Entry;

/// Longest record accepted: a 255-character name is 510 bytes, plus the fixed header.
const MAX_RECORD: usize = 1024;
/// FILETIME bounds for a plausible timestamp: 1990-01-01 .. 2200-01-01.
const FILETIME_MIN: u64 = 122_756_352_000_000_000;
const FILETIME_MAX: u64 = 189_000_000_000_000_000;
const RECORD_NUMBER_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Reason flags (`USN_REASON_*`).
pub const REASONS: &[(u32, &str)] = &[
    (0x0000_0001, "DATA_OVERWRITE"),
    (0x0000_0002, "DATA_EXTEND"),
    (0x0000_0004, "DATA_TRUNCATION"),
    (0x0000_0010, "NAMED_DATA_OVERWRITE"),
    (0x0000_0020, "NAMED_DATA_EXTEND"),
    (0x0000_0040, "NAMED_DATA_TRUNCATION"),
    (0x0000_0100, "FILE_CREATE"),
    (0x0000_0200, "FILE_DELETE"),
    (0x0000_0400, "EA_CHANGE"),
    (0x0000_0800, "SECURITY_CHANGE"),
    (0x0000_1000, "RENAME_OLD_NAME"),
    (0x0000_2000, "RENAME_NEW_NAME"),
    (0x0000_4000, "INDEXABLE_CHANGE"),
    (0x0000_8000, "BASIC_INFO_CHANGE"),
    (0x0001_0000, "HARD_LINK_CHANGE"),
    (0x0002_0000, "COMPRESSION_CHANGE"),
    (0x0004_0000, "ENCRYPTION_CHANGE"),
    (0x0008_0000, "OBJECT_ID_CHANGE"),
    (0x0010_0000, "REPARSE_POINT_CHANGE"),
    (0x0020_0000, "STREAM_CHANGE"),
    (0x0040_0000, "TRANSACTED_CHANGE"),
    (0x0080_0000, "INTEGRITY_CHANGE"),
    (0x0100_0000, "DESIRED_STORAGE_CLASS_CHANGE"),
    (0x8000_0000, "CLOSE"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    /// Update sequence number; normally equals the record's byte offset in `$J`.
    pub usn: u64,
    /// Raw Windows FILETIME of the change.
    pub filetime: u64,
    pub reason: u32,
    pub source_info: u32,
    pub attributes: u32,
    /// File reference (low 64 bits for V3): record number in the low 48 bits, sequence in the high 16.
    pub file_ref: u64,
    pub parent_ref: u64,
    pub name: String,
    /// Byte offset of this record within the `$J` stream.
    pub offset: u64,
    /// 2 or 3.
    pub version: u16,
}

impl UsnRecord {
    pub fn file_record(&self) -> u64 {
        self.file_ref & RECORD_NUMBER_MASK
    }
    pub fn file_seq(&self) -> u16 {
        (self.file_ref >> 48) as u16
    }
    pub fn parent_record(&self) -> u64 {
        self.parent_ref & RECORD_NUMBER_MASK
    }
    pub fn parent_seq(&self) -> u16 {
        (self.parent_ref >> 48) as u16
    }
    pub fn unix_time(&self) -> Option<i64> {
        filetime_to_unix(self.filetime)
    }
    /// Names of the set reason flags, in flag order.
    pub fn reason_names(&self) -> Vec<&'static str> {
        REASONS.iter().filter(|(bit, _)| self.reason & bit != 0).map(|(_, n)| *n).collect()
    }
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

enum Attempt {
    Record(UsnRecord),
    /// Looks like a record header but extends past the end of the buffer.
    Incomplete,
    Invalid,
}

fn attempt(buf: &[u8], offset: u64) -> Attempt {
    // buf[0..8] is available: record length, major and minor version.
    let rl = u32le(buf, 0) as usize;
    let (major, minor) = (u16le(buf, 4), u16le(buf, 6));
    if !rl.is_multiple_of(8) || !(56..=MAX_RECORD).contains(&rl) || !matches!(major, 2 | 3) || minor != 0 {
        return Attempt::Invalid;
    }
    if rl > buf.len() {
        return Attempt::Incomplete;
    }
    let rec = &buf[..rl];
    let (name_len, name_off, fixed) = if major == 2 {
        (u16le(rec, 56) as usize, u16le(rec, 58) as usize, 60)
    } else {
        (u16le(rec, 72) as usize, u16le(rec, 74) as usize, 76)
    };
    // The name sits right after the fixed part, and the record is padded to 8 bytes: nothing else is allowed.
    if name_off != fixed || !name_len.is_multiple_of(2) || rl != (fixed + name_len).div_ceil(8) * 8 {
        return Attempt::Invalid;
    }
    let (file_ref, parent_ref, usn, filetime, reason, source_info, attributes) = if major == 2 {
        (u64le(rec, 8), u64le(rec, 16), u64le(rec, 24), u64le(rec, 32), u32le(rec, 40), u32le(rec, 44), u32le(rec, 52))
    } else {
        (u64le(rec, 8), u64le(rec, 24), u64le(rec, 40), u64le(rec, 48), u32le(rec, 56), u32le(rec, 60), u32le(rec, 68))
    };
    if !(FILETIME_MIN..=FILETIME_MAX).contains(&filetime) || reason == 0 {
        return Attempt::Invalid;
    }
    let units: Vec<u16> = (0..name_len / 2).map(|i| u16le(rec, fixed + i * 2)).collect();
    Attempt::Record(UsnRecord {
        usn,
        filetime,
        reason,
        source_info,
        attributes,
        file_ref,
        parent_ref,
        name: String::from_utf16_lossy(&units),
        offset,
        version: major,
    })
}

/// Parse records from `buf`, whose first byte is at stream offset `base`. Returns the records and
/// how many bytes were consumed. With `last == false`, a record that may continue past the end of
/// `buf` (and a final partial word) is left unconsumed so the caller can prepend it to more data.
pub fn parse(buf: &[u8], base: u64, last: bool) -> (Vec<UsnRecord>, usize) {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 8 <= buf.len() {
        if buf[pos..pos + 8] == [0u8; 8] {
            pos += 8; // sparse or unused space
            continue;
        }
        match attempt(&buf[pos..], base + pos as u64) {
            Attempt::Record(r) => {
                pos += (u32le(&buf[pos..], 0)) as usize;
                out.push(r);
            }
            Attempt::Incomplete if !last => break,
            Attempt::Incomplete | Attempt::Invalid => pos += 8,
        }
    }
    (out, if last { buf.len() } else { pos })
}

/// Names the parent folder of journal records.
///
/// A record names its parent by (record number, sequence). Resolution order: the folder tree rebuilt
/// from the journal itself as of each event (a folder's own records give its name and parent), then the
/// MFT, trusted only when that record is a folder whose sequence still matches (equal, or one higher if
/// it has been deleted, since freeing a record bumps its sequence). Anything else was reused or purged
/// and is shown as `<#record>`.
pub struct PathResolver<'a> {
    journal: HashMap<(u64, u16), (String, u64, u16)>,
    mft: HashMap<u64, &'a Entry>,
}

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

impl<'a> PathResolver<'a> {
    pub fn new(entries: &'a [Entry]) -> Self {
        Self { journal: HashMap::new(), mft: entries.iter().map(|e| (e.record, e)).collect() }
    }

    /// Feed every record in journal order, before asking for its parent path: folder records teach the
    /// resolver their name and parent as of that moment (renames update it).
    pub fn observe(&mut self, r: &UsnRecord) {
        if r.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            self.journal.insert((r.file_record(), r.file_seq()), (r.name.clone(), r.parent_record(), r.parent_seq()));
        }
    }

    /// The parent folder's path (empty for the volume root) and whether every ancestor could be named.
    pub fn parent_path(&self, r: &UsnRecord) -> (String, bool) {
        self.dir_path(r.parent_record(), r.parent_seq(), 0)
    }

    fn dir_path(&self, rec: u64, seq: u16, depth: u32) -> (String, bool) {
        if rec == crate::ntfs::ROOT_RECORD {
            return (String::new(), true);
        }
        if depth < 64 {
            if let Some((name, parent, parent_seq)) = self.journal.get(&(rec, seq)) {
                let (up, complete) = self.dir_path(*parent, *parent_seq, depth + 1);
                let path = if up.is_empty() { name.clone() } else { format!("{up}/{name}") };
                return (path, complete);
            }
        }
        if let Some(e) = self.mft.get(&rec) {
            if e.is_dir && (e.seq == seq || (e.deleted && e.seq == seq.wrapping_add(1))) {
                return (e.path.clone(), true);
            }
        }
        (format!("<#{rec}>"), false)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Windows FILETIME for a Unix time.
    pub(crate) fn ft(unix: i64) -> u64 {
        ((unix + 11_644_473_600) as u64) * 10_000_000
    }

    pub(crate) fn v2(usn: u64, unix: i64, reason: u32, file_ref: u64, parent_ref: u64, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let rl = (60 + units.len() * 2).div_ceil(8) * 8;
        let mut r = vec![0u8; rl];
        r[0..4].copy_from_slice(&(rl as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&file_ref.to_le_bytes());
        r[16..24].copy_from_slice(&parent_ref.to_le_bytes());
        r[24..32].copy_from_slice(&usn.to_le_bytes());
        r[32..40].copy_from_slice(&ft(unix).to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[52..56].copy_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
        r[56..58].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            r[60 + i * 2..62 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        r
    }

    fn v3(usn: u64, unix: i64, reason: u32, file_ref: u64, parent_ref: u64, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let rl = (76 + units.len() * 2).div_ceil(8) * 8;
        let mut r = vec![0u8; rl];
        r[0..4].copy_from_slice(&(rl as u32).to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes());
        r[8..16].copy_from_slice(&file_ref.to_le_bytes()); // 128-bit id: low half, then high half (zero)
        r[24..32].copy_from_slice(&parent_ref.to_le_bytes());
        r[40..48].copy_from_slice(&usn.to_le_bytes());
        r[48..56].copy_from_slice(&ft(unix).to_le_bytes());
        r[56..60].copy_from_slice(&reason.to_le_bytes());
        r[68..72].copy_from_slice(&0x20u32.to_le_bytes());
        r[72..74].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        r[74..76].copy_from_slice(&76u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            r[76 + i * 2..78 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        r
    }

    const T0: i64 = 1_572_914_059; // 2019-11-05 00:34:19 UTC

    #[test]
    fn parses_consecutive_v2_records() {
        let a = v2(0, T0, 0x100, 24623 | 4 << 48, 85299 | 1 << 48, "DontOpen.microsoft");
        let b = v2(a.len() as u64, T0 + 1, 0x8000_0200, 7, 5, "x.tmp");
        let buf = [a.clone(), b.clone()].concat();
        let (recs, used) = parse(&buf, 0, true);
        assert_eq!(used, buf.len());
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].name, "DontOpen.microsoft");
        assert_eq!((recs[0].file_record(), recs[0].file_seq()), (24623, 4));
        assert_eq!((recs[0].parent_record(), recs[0].parent_seq()), (85299, 1));
        assert_eq!(recs[0].unix_time(), Some(T0));
        assert_eq!(recs[0].reason_names(), vec!["FILE_CREATE"]);
        assert_eq!(recs[0].version, 2);
        assert_eq!(recs[1].offset, a.len() as u64);
        assert_eq!(recs[1].reason_names(), vec!["FILE_DELETE", "CLOSE"]);
        assert_eq!(recs[1].attributes, 0x20);
    }

    #[test]
    fn skips_sparse_gaps_and_resyncs_after_a_cut_record() {
        // The data after a purge begins in the middle of an old record (junk bytes), then valid records.
        let junk: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(37) | 1).collect();
        let a = v2(0x9000, T0, 0x2, 100, 5, "one.txt");
        let b = v2(0x9000 + a.len() as u64, T0 + 5, 0x80000002, 101, 5, "two.txt");
        let mut buf = vec![0u8; 4096]; // sparse
        buf.extend_from_slice(&junk);
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&[0u8; 24]); // padding between records
        buf.extend_from_slice(&b);
        let (recs, _) = parse(&buf, 0x10_0000, true);
        assert_eq!(recs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["one.txt", "two.txt"]);
        assert_eq!(recs[0].offset, 0x10_0000 + 4096 + 40);
    }

    #[test]
    fn a_record_split_across_reads_is_carried_over_not_lost_or_duplicated() {
        let a = v2(0, T0, 0x100, 10, 5, "alpha.dat");
        let b = v2(a.len() as u64, T0, 0x100, 11, 5, "bravo-with-a-longer-name.dat");
        let whole = [a.clone(), b.clone()].concat();
        let cut = a.len() + 30; // inside b
        let (first, used) = parse(&whole[..cut], 0, false);
        assert_eq!((first.len(), used), (1, a.len()));
        let mut carry = whole[used..cut].to_vec();
        carry.extend_from_slice(&whole[cut..]);
        let (second, _) = parse(&carry, used as u64, true);
        assert_eq!(second.len(), 1);
        assert_eq!((second[0].name.as_str(), second[0].offset), ("bravo-with-a-longer-name.dat", a.len() as u64));
    }

    #[test]
    fn parses_v3_records() {
        let r = v3(0x2000, T0, 0x2000, 77 | 2 << 48, 5, "renamed.txt");
        let (recs, _) = parse(&r, 0, true);
        assert_eq!(recs.len(), 1);
        assert_eq!((recs[0].version, recs[0].name.as_str()), (3, "renamed.txt"));
        assert_eq!((recs[0].file_record(), recs[0].reason_names()), (77, vec!["RENAME_NEW_NAME"]));
        assert_eq!(recs[0].parent_record(), 5);
    }

    #[test]
    fn implausible_records_are_rejected() {
        let good = v2(0, T0, 0x100, 1, 5, "ok.txt");
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut c = good.clone();
        c[58] = 62; // name offset not directly after the fixed part
        cases.push(("bad name offset", c));
        let mut c = good.clone();
        c[32..40].copy_from_slice(&5u64.to_le_bytes()); // timestamp in 1601
        cases.push(("implausible time", c));
        let mut c = good.clone();
        c[40..44].copy_from_slice(&0u32.to_le_bytes()); // no reason bits
        cases.push(("no reason", c));
        let mut c = good.clone();
        c[56] = 4; // name length no longer matches the record length
        cases.push(("length mismatch", c));
        let mut c = good.clone();
        c[4] = 9; // unknown major version
        cases.push(("unknown version", c));
        for (what, bytes) in cases {
            let (recs, _) = parse(&bytes, 0, true);
            assert!(recs.is_empty(), "{what} must not parse");
        }
        // Pseudo-random bytes never yield records.
        let mut x = 0x1234_5678u32;
        let noise: Vec<u8> = (0..8192)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        assert!(parse(&noise, 0, true).0.is_empty());
    }

    fn dir_entry(record: u64, seq: u16, name: &str, path: &str, deleted: bool) -> Entry {
        Entry {
            record,
            seq,
            parent: 5,
            parent_seq: 5,
            name: name.into(),
            path: path.into(),
            is_dir: true,
            deleted,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            mft_modified: None,
            floating: crate::Floating::default(),
            streams: Vec::new(),
        }
    }

    fn rec(file: (u64, u16), parent: (u64, u16), name: &str, is_dir: bool) -> UsnRecord {
        UsnRecord {
            usn: 0,
            filetime: ft(T0),
            reason: 0x100,
            source_info: 0,
            attributes: if is_dir { 0x10 } else { 0x20 },
            file_ref: file.0 | (file.1 as u64) << 48,
            parent_ref: parent.0 | (parent.1 as u64) << 48,
            name: name.into(),
            offset: 0,
            version: 2,
        }
    }

    #[test]
    fn mft_folders_with_matching_sequence_resolve() {
        let entries = [dir_entry(40, 3, "docs", "Users/me/docs", false)];
        let r = PathResolver::new(&entries);
        assert_eq!(r.parent_path(&rec((1, 1), (crate::ntfs::ROOT_RECORD, 5), "top.txt", false)), (String::new(), true));
        assert_eq!(r.parent_path(&rec((1, 1), (40, 3), "a.txt", false)), ("Users/me/docs".to_string(), true));
    }

    #[test]
    fn a_reused_record_number_is_not_trusted() {
        // The journal says folder 40 had sequence 3; the MFT's record 40 is now sequence 9 (reused), or is a file.
        let mut file = dir_entry(41, 3, "x.docx", "Users/me/x.docx", false);
        file.is_dir = false;
        let entries = [dir_entry(40, 9, "other", "Windows/other", false), file];
        let r = PathResolver::new(&entries);
        let at = |p: (u64, u16)| r.parent_path(&rec((1, 1), p, "f", false));
        assert_eq!(at((40, 3)), ("<#40>".to_string(), false));
        assert_eq!(at((41, 3)), ("<#41>".to_string(), false));
        assert_eq!(at((99, 1)), ("<#99>".to_string(), false), "absent from the MFT");
    }

    #[test]
    fn a_deleted_folder_is_accepted_one_sequence_higher_but_not_further() {
        let entries = [dir_entry(40, 4, "gone", "Temp/gone", true), dir_entry(41, 6, "gone2", "Temp/gone2", true)];
        let r = PathResolver::new(&entries);
        assert!(r.parent_path(&rec((1, 1), (40, 3), "f", false)).1, "freed once: 3 -> 4");
        assert!(!r.parent_path(&rec((1, 1), (41, 3), "f", false)).1, "reused several times since");
    }

    #[test]
    fn journal_folders_beat_the_mft_and_chain_through_missing_ancestors() {
        // The MFT now has something else at record 40 (reused), but the journal knew the folder at that time.
        let entries = [dir_entry(40, 9, "other", "Windows/other", false), dir_entry(10, 2, "Users", "Users", false)];
        let mut r = PathResolver::new(&entries);
        r.observe(&rec((40, 3), (10, 2), "Temp1", true)); // Temp1 lives under Users (record 10, resolvable)
        r.observe(&rec((50, 1), (40, 3), "Inner", true));
        assert_eq!(r.parent_path(&rec((9, 1), (50, 1), "f.txt", false)), ("Users/Temp1/Inner".to_string(), true));
        // An ancestor nobody can name leaves a visible gap but keeps the names that are known.
        r.observe(&rec((60, 1), (77, 1), "Lost", true));
        r.observe(&rec((61, 1), (60, 1), "Child", true));
        assert_eq!(r.parent_path(&rec((9, 1), (61, 1), "f.txt", false)), ("<#77>/Lost/Child".to_string(), false));
    }

    #[test]
    fn a_rename_is_followed_as_the_journal_is_read() {
        let entries: [Entry; 0] = [];
        let mut r = PathResolver::new(&entries);
        r.observe(&rec((70, 1), (crate::ntfs::ROOT_RECORD, 5), "OldName", true));
        let child = rec((9, 1), (70, 1), "f.txt", false);
        assert_eq!(r.parent_path(&child).0, "OldName");
        r.observe(&rec((70, 1), (crate::ntfs::ROOT_RECORD, 5), "NewName", true));
        assert_eq!(r.parent_path(&child).0, "NewName");
    }

    #[test]
    fn a_cycle_in_corrupt_journal_data_terminates() {
        let entries: [Entry; 0] = [];
        let mut r = PathResolver::new(&entries);
        r.observe(&rec((1, 1), (2, 1), "a", true));
        r.observe(&rec((2, 1), (1, 1), "b", true));
        // The loop is cut off at the depth limit and reported as incomplete rather than recursing forever.
        assert!(!r.parent_path(&rec((9, 1), (1, 1), "f", false)).1);
    }
}
