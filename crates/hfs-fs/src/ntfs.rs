//! Read-only NTFS parser: boot sector, MFT records (with fixups), attributes,
//! run lists, and a linear MFT walk that includes deleted entries.
//!
//! Known limits: encrypted (EFS) streams are not decoded. Attributes held in extension records are
//! merged via `$ATTRIBUTE_LIST`; compressed (LZNT1) and WOF streams are decoded.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use hfs_image::ImageSource;

use crate::time::filetime_to_unix;
use crate::lznt1;
use crate::usn::{self, UsnRecord};
use crate::wof::{self, Algorithm};
use crate::extent::{extents_from_runs, free_runs};
use crate::{Entry, Extent, FileSystem, StreamInfo};

pub const ROOT_RECORD: u64 = 5;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_DATA: u32 = 0x80;
/// Low 48 bits of an MFT file reference are the record number; the high 16 are the sequence.
const RECORD_NUMBER_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const ATTR_END: u32 = 0xFFFF_FFFF;

const FLAG_IN_USE: u16 = 0x0001;
const FLAG_DIRECTORY: u16 = 0x0002;
const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;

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

#[derive(Debug, Clone)]
struct Run {
    vcn: u64,
    len: u64,
    /// `None` for a sparse run.
    lcn: Option<u64>,
}

fn parse_runs(data: &[u8], start_vcn: u64) -> io::Result<Vec<Run>> {
    let mut runs = Vec::new();
    let mut pos = 0;
    let mut vcn = start_vcn;
    let mut lcn: i64 = 0;
    while pos < data.len() && data[pos] != 0 {
        let h = data[pos];
        let ls = (h & 0x0F) as usize;
        let os = (h >> 4) as usize;
        pos += 1;
        if ls == 0 || ls > 8 || os > 8 || pos + ls + os > data.len() {
            return Err(bad("malformed run list"));
        }
        let mut len = 0u64;
        for (i, &b) in data[pos..pos + ls].iter().enumerate() {
            len |= (b as u64) << (8 * i);
        }
        let run_lcn = if os == 0 {
            None
        } else {
            let mut delta = 0i64;
            for (i, &b) in data[pos + ls..pos + ls + os].iter().enumerate() {
                delta |= (b as i64) << (8 * i);
            }
            if data[pos + ls + os - 1] & 0x80 != 0 && os < 8 {
                delta |= -1i64 << (8 * os);
            }
            lcn += delta;
            if lcn < 0 {
                return Err(bad("run list points before the start of the volume"));
            }
            Some(lcn as u64)
        };
        runs.push(Run { vcn, len, lcn: run_lcn });
        vcn += len;
        pos += ls + os;
    }
    Ok(runs)
}

/// A readable attribute value: resident bytes or a mapped run list.
#[derive(Debug, Clone)]
pub enum DataStream {
    Resident(Vec<u8>),
    NonResident { runs: Vec<Run2>, size: u64, initialized: u64, compression: Compression },
    /// WOF-compressed file: `data` is the `WofCompressedData` stream (chunk table, then chunks).
    Wof { data: Box<DataStream>, algorithm: Algorithm, size: u64, chunk_offsets: Vec<u64>, table_len: u64 },
}

/// How a non-resident stream's clusters are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Plain (possibly sparse) clusters.
    None,
    /// NTFS compression: LZNT1 over units of `unit_clusters` clusters.
    Lznt1 { unit_clusters: u64 },
    /// Encrypted (EFS) or a compression format this reader does not know.
    Unsupported,
}

impl Compression {
    fn from_attribute(flags: u16, unit_shift: u16) -> Self {
        if flags & ATTR_FLAG_ENCRYPTED != 0 {
            Compression::Unsupported
        } else if flags & 0x00FF == ATTR_FLAG_COMPRESSED {
            // Units are 2^shift clusters (normally 16); a shift of 0 or an absurd one is not a real unit.
            if (1..=8).contains(&unit_shift) {
                Compression::Lznt1 { unit_clusters: 1 << unit_shift }
            } else {
                Compression::Unsupported
            }
        } else if flags & 0x00FF != 0 {
            Compression::Unsupported
        } else {
            Compression::None
        }
    }
}

/// Public wrapper so `DataStream` can be named without exposing parser internals.
#[derive(Debug, Clone)]
pub struct Run2(Run);

impl DataStream {
    pub fn len(&self) -> u64 {
        match self {
            DataStream::Resident(v) => v.len() as u64,
            DataStream::NonResident { size, .. } | DataStream::Wof { size, .. } => *size,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug)]
struct Attr {
    ty: u32,
    name: String,
    flags: u16,
    body: AttrBody,
}

#[derive(Debug)]
enum AttrBody {
    Resident(Vec<u8>),
    NonResident { start_vcn: u64, runs: Vec<Run>, size: u64, initialized: u64, unit_shift: u16 },
}

#[derive(Debug)]
struct Record {
    seq: u16,
    flags: u16,
    base: u64,
    attrs: Vec<Attr>,
}

/// Apply the update-sequence fixups and parse the attributes. `Ok(None)` means
/// the slot does not hold a `FILE` record (unused or zeroed).
fn parse_record(buf: &mut [u8]) -> io::Result<Option<Record>> {
    if buf.len() < 0x30 || &buf[0..4] != b"FILE" {
        return Ok(None);
    }
    let usa_off = u16le(buf, 4) as usize;
    let usa_count = u16le(buf, 6) as usize;
    if usa_count == 0 || usa_off + usa_count * 2 > buf.len() {
        return Err(bad("invalid update sequence array"));
    }
    let usn = [buf[usa_off], buf[usa_off + 1]];
    for i in 1..usa_count {
        let end = i * 512;
        if end > buf.len() {
            break;
        }
        if buf[end - 2..end] != usn {
            return Err(bad("update sequence mismatch (torn or damaged record)"));
        }
        buf[end - 2] = buf[usa_off + i * 2];
        buf[end - 1] = buf[usa_off + i * 2 + 1];
    }

    let first = u16le(buf, 0x14) as usize;
    let used = (u32le(buf, 0x18) as usize).min(buf.len());
    let mut rec = Record { seq: u16le(buf, 0x10), flags: u16le(buf, 0x16), base: u64le(buf, 0x20), attrs: vec![] };
    let mut pos = first;
    while pos + 8 <= used {
        let ty = u32le(buf, pos);
        if ty == ATTR_END {
            break;
        }
        let len = u32le(buf, pos + 4) as usize;
        if len < 16 || pos + len > buf.len() {
            return Err(bad("attribute overruns record"));
        }
        let a = &buf[pos..pos + len];
        let nonres = a[8] != 0;
        let name_len = a[9] as usize;
        let name_off = u16le(a, 10) as usize;
        let flags = u16le(a, 12);
        let name = if name_len > 0 {
            if name_off + name_len * 2 > len {
                return Err(bad("attribute name overruns attribute"));
            }
            let u: Vec<u16> = (0..name_len).map(|i| u16le(a, name_off + i * 2)).collect();
            String::from_utf16_lossy(&u)
        } else {
            String::new()
        };
        let body = if !nonres {
            let clen = u32le(a, 0x10) as usize;
            let coff = u16le(a, 0x14) as usize;
            if coff + clen > len {
                return Err(bad("resident value overruns attribute"));
            }
            AttrBody::Resident(a[coff..coff + clen].to_vec())
        } else {
            if len < 0x40 {
                return Err(bad("non-resident attribute header too short"));
            }
            let start_vcn = u64le(a, 0x10);
            let roff = u16le(a, 0x20) as usize;
            if roff > len {
                return Err(bad("run list offset out of range"));
            }
            AttrBody::NonResident {
                start_vcn,
                runs: parse_runs(&a[roff..], start_vcn)?,
                size: u64le(a, 0x30),
                initialized: u64le(a, 0x38),
                unit_shift: u16le(a, 0x22),
            }
        };
        rec.attrs.push(Attr { ty, name, flags, body });
        pos += len;
    }
    Ok(Some(rec))
}

/// Reparse tag used by the Windows Overlay Filter (Compact OS / WIMBoot): the real
/// data lives in a `WofCompressedData` stream, and the unnamed `$DATA` is a sparse placeholder.
pub const REPARSE_TAG_WOF: u32 = 0x8000_0017;

fn attr_type_name(ty: u32) -> &'static str {
    match ty {
        0x10 => "$STANDARD_INFORMATION",
        0x20 => "$ATTRIBUTE_LIST",
        0x30 => "$FILE_NAME",
        0x40 => "$OBJECT_ID",
        0x50 => "$SECURITY_DESCRIPTOR",
        0x60 => "$VOLUME_NAME",
        0x70 => "$VOLUME_INFORMATION",
        0x80 => "$DATA",
        0x90 => "$INDEX_ROOT",
        0xA0 => "$INDEX_ALLOCATION",
        0xB0 => "$BITMAP",
        0xC0 => "$REPARSE_POINT",
        0xD0 => "$EA_INFORMATION",
        0xE0 => "$EA",
        0x100 => "$LOGGED_UTILITY_STREAM",
        _ => "(unknown)",
    }
}

/// Summary of one attribute, for inspection.
#[derive(Debug, Clone)]
pub struct AttrInfo {
    pub type_code: u32,
    pub type_name: &'static str,
    pub name: String,
    pub resident: bool,
    /// Value length (resident) or real size (non-resident).
    pub size: u64,
    pub flags: u16,
    /// Number of mapped runs (non-resident only) and how many of them are sparse.
    pub runs: usize,
    pub sparse_runs: usize,
    /// Initialized size (non-resident only); bytes past it read as zero.
    pub initialized: u64,
    /// Logical cluster of the first run, if mapped.
    pub first_lcn: Option<u64>,
}

/// Summary of one MFT record, for inspection.
#[derive(Debug, Clone)]
pub struct RecordInfo {
    pub record: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub is_dir: bool,
    pub base_record: u64,
    pub reparse_tag: Option<u32>,
    /// For WOF files: (provider id, algorithm id) from the reparse data.
    pub wof: Option<(u32, u32)>,
    pub attrs: Vec<AttrInfo>,
}

/// Name of the stream that holds WOF-compressed data (an implementation detail, not user data).
const WOF_DATA_STREAM: &str = "WofCompressedData";

/// Provider id for file-backed WOF compression (1 would be WIM-backed, which lives outside the volume).
const WOF_PROVIDER_FILE: u32 = 2;

impl Record {
    /// (provider, algorithm) from the WOF reparse data: tag, length, reserved, then
    /// WOF_EXTERNAL_INFO {version, provider} and FILE_PROVIDER_EXTERNAL_INFO {version, algorithm}.
    fn wof_info(&self) -> Option<(u32, u32)> {
        if self.reparse_tag() != Some(REPARSE_TAG_WOF) {
            return None;
        }
        match &self.attrs.iter().find(|a| a.ty == 0xC0)?.body {
            AttrBody::Resident(v) if v.len() >= 24 => Some((u32le(v, 12), u32le(v, 20))),
            _ => None,
        }
    }

    fn reparse_tag(&self) -> Option<u32> {
        self.attrs.iter().find(|a| a.ty == 0xC0).and_then(|a| match &a.body {
            AttrBody::Resident(v) if v.len() >= 4 => Some(u32le(v, 0)),
            _ => None,
        })
    }

    /// The named data stream. A non-resident stream may be split over several
    /// attributes (extension records); their run lists are joined in VCN order.
    fn data_stream(&self, name: &str) -> Option<DataStream> {
        // (attribute, start VCN, runs, real size, initialized size, compression unit shift)
        type Part<'a> = (&'a Attr, u64, &'a Vec<Run>, u64, u64, u16);
        let mut parts: Vec<Part> = Vec::new();
        for a in self.attrs.iter().filter(|a| a.ty == ATTR_DATA && a.name == name) {
            match &a.body {
                AttrBody::Resident(v) => return Some(DataStream::Resident(v.clone())),
                AttrBody::NonResident { start_vcn, runs, size, initialized, unit_shift } => {
                    parts.push((a, *start_vcn, runs, *size, *initialized, *unit_shift));
                }
            }
        }
        parts.sort_by_key(|p| p.1);
        let first = parts.first().filter(|p| p.1 == 0)?;
        Some(DataStream::NonResident {
            runs: parts.iter().flat_map(|p| p.2.iter().cloned()).map(Run2).collect(),
            size: first.3,
            initialized: first.4,
            compression: Compression::from_attribute(first.0.flags, first.5),
        })
    }
}

/// What reading the change journal found.
#[derive(Debug)]
pub struct UsnScan {
    pub records: Vec<UsnRecord>,
    /// Logical size of `$J` (mostly sparse once old history has been purged).
    pub stream_size: u64,
    /// Bytes in allocated (non-sparse) extents: what was actually read.
    pub allocated_bytes: u64,
    pub extents: usize,
}

pub struct Ntfs {
    img: Arc<dyn ImageSource>,
    bytes_per_cluster: u64,
    /// Clusters in the volume (from the boot sector; 0 when it is not filled in).
    total_clusters: u64,
    record_size: usize,
    mft: DataStream,
}

impl Ntfs {
    pub fn open(img: Arc<dyn ImageSource>) -> io::Result<Self> {
        let mut b = [0u8; 512];
        img.read_exact_at(0, &mut b)?;
        if &b[3..11] != b"NTFS    " {
            return Err(bad("not an NTFS volume"));
        }
        let bps = u16le(&b, 11) as u64;
        // Sectors per cluster: 1..=0x80 directly, or (for larger clusters) a negative power of two, 256 - n.
        let spc = match b[13] {
            n @ 1..=0x80 => n as u64,
            n if n >= 0xE0 => 1u64 << (256 - n as u32),
            _ => return Err(bad("implausible NTFS geometry")),
        };
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || !spc.is_power_of_two() {
            return Err(bad("implausible NTFS geometry"));
        }
        let bpc = bps * spc;
        let record_size = match b[0x40] as i8 {
            n if n > 0 => n as u64 * bpc,
            n if n > -32 => 1u64 << (-(n as i32)),
            _ => return Err(bad("implausible MFT record size")),
        };
        if !(256..=65536).contains(&record_size) {
            return Err(bad("implausible MFT record size"));
        }
        let mft_lcn = u64le(&b, 0x30);

        let mut buf = vec![0u8; record_size as usize];
        img.read_exact_at(mft_lcn * bpc, &mut buf)?;
        let rec = parse_record(&mut buf)?.ok_or_else(|| bad("$MFT record 0 is missing"))?;
        let mft = rec.data_stream("").ok_or_else(|| bad("$MFT has no $DATA"))?;
        let has_list = rec.attrs.iter().any(|a| a.ty == ATTR_ATTRIBUTE_LIST);
        let total_clusters = u64le(&b, 0x28) / spc;
        let mut ntfs = Self { img, bytes_per_cluster: bpc, total_clusters, record_size: record_size as usize, mft };
        if has_list {
            // A fragmented $MFT keeps part of its run list in extension records.
            let full = ntfs.read_record_full(0)?.ok_or_else(|| bad("$MFT record 0 is missing"))?;
            ntfs.mft = full.data_stream("").ok_or_else(|| bad("$MFT has no $DATA"))?;
        }
        Ok(ntfs)
    }

    pub fn bytes_per_cluster(&self) -> u64 {
        self.bytes_per_cluster
    }

    pub fn record_count(&self) -> u64 {
        self.mft.len() / self.record_size as u64
    }

    fn read_record(&self, n: u64) -> io::Result<Option<Record>> {
        let mut buf = vec![0u8; self.record_size];
        let off = n * self.record_size as u64;
        let mut filled = 0;
        while filled < buf.len() {
            let r = self.read_stream(&self.mft, off + filled as u64, &mut buf[filled..])?;
            if r == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "MFT record past end of $MFT"));
            }
            filled += r;
        }
        parse_record(&mut buf)
    }

    /// Like `read_record`, but when the record has an `$ATTRIBUTE_LIST`, also loads the
    /// attributes held in its extension records.
    fn read_record_full(&self, n: u64) -> io::Result<Option<Record>> {
        let Some(mut rec) = self.read_record(n)? else { return Ok(None) };
        let Some(list) = rec.attrs.iter().find(|a| a.ty == ATTR_ATTRIBUTE_LIST) else { return Ok(Some(rec)) };
        let bytes = match &list.body {
            AttrBody::Resident(v) => v.clone(),
            AttrBody::NonResident { runs, size, initialized, .. } => self.read_all(&DataStream::NonResident {
                runs: runs.iter().cloned().map(Run2).collect(),
                size: *size,
                initialized: *initialized,
                compression: Compression::None,
            })?,
        };
        let mut extension_records = std::collections::BTreeSet::new();
        let mut pos = 0;
        while pos + 26 <= bytes.len() {
            let len = u16le(&bytes, pos + 4) as usize;
            if len < 26 || pos + len > bytes.len() {
                break;
            }
            let target = u64le(&bytes, pos + 16) & RECORD_NUMBER_MASK;
            if target != n {
                extension_records.insert(target);
            }
            pos += len;
        }
        for target in extension_records.into_iter().take(1024) {
            // A damaged extension record loses its attributes but must not hide the file.
            if let Ok(Some(ext)) = self.read_record(target) {
                if ext.base & RECORD_NUMBER_MASK == n {
                    rec.attrs.extend(ext.attrs);
                }
            }
        }
        Ok(Some(rec))
    }

    /// Walk the whole MFT and return every named base record, including deleted
    /// ones, with resolved paths. Damaged records are skipped.
    pub fn entries(&self) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        for n in 0..self.record_count() {
            let rec = match self.read_record_full(n) {
                Ok(Some(r)) if r.base == 0 => r,
                _ => continue,
            };
            if let Some(e) = entry_from_record(n, &rec) {
                out.push(e);
            }
        }
        resolve_paths(&mut out);
        Ok(out)
    }

    /// Open the unnamed `$DATA` stream of a record (`name = ""`), or an
    /// alternate data stream by name.
    pub fn open_stream(&self, record: u64, name: &str) -> io::Result<DataStream> {
        let rec = self.read_record_full(record)?.ok_or_else(|| bad(format!("record {record} is not a FILE record")))?;
        if name.is_empty() && rec.reparse_tag() == Some(REPARSE_TAG_WOF) {
            return self.open_wof(record, &rec);
        }
        rec.data_stream(name).ok_or_else(|| bad(format!("record {record} has no readable '{name}' data stream")))
    }

    /// Open a WOF-compressed file: read the algorithm from the reparse data, the chunk table from
    /// `WofCompressedData`, and the size from the (sparse placeholder) unnamed `$DATA`.
    fn open_wof(&self, record: u64, rec: &Record) -> io::Result<DataStream> {
        let unsupported = |msg: String| io::Error::new(io::ErrorKind::Unsupported, msg);
        let (provider, alg_id) =
            rec.wof_info().ok_or_else(|| bad(format!("record {record}: WOF reparse data is missing or too short")))?;
        if provider != WOF_PROVIDER_FILE {
            return Err(unsupported(format!(
                "record {record}: WOF provider {provider} (data stored in a WIM outside the volume)"
            )));
        }
        let algorithm = Algorithm::from_id(alg_id)
            .ok_or_else(|| unsupported(format!("record {record}: unknown WOF algorithm {alg_id}")))?;
        let size = rec
            .data_stream("")
            .map(|s| s.len())
            .ok_or_else(|| bad(format!("record {record}: WOF file has no $DATA size")))?;
        if size == 0 {
            return Ok(DataStream::Resident(Vec::new()));
        }
        let data = rec
            .data_stream(WOF_DATA_STREAM)
            .ok_or_else(|| bad(format!("record {record}: WOF file has no WofCompressedData stream")))?;

        let chunk = algorithm.chunk_size() as u64;
        let chunks = size.div_ceil(chunk);
        let width = if size >= 1 << 32 { 8 } else { 4 };
        let table_len = (chunks - 1) * width;
        if table_len > data.len() {
            return Err(bad(format!("record {record}: WOF chunk table is larger than the compressed stream")));
        }
        let table = self.read_range(&data, 0, table_len as usize)?;
        if table_len > 0 && table.iter().all(|&b| b == 0) {
            return Err(bad(format!(
                "record {record}: WOF compressed data is zero-filled (not present in the image)"
            )));
        }
        let body_len = data.len() - table_len;
        let mut chunk_offsets = vec![0u64];
        for i in 0..(chunks - 1) as usize {
            let at = i * width as usize;
            chunk_offsets.push(if width == 8 { u64le(&table, at) } else { u32le(&table, at) as u64 });
        }
        chunk_offsets.push(body_len);
        if chunk_offsets.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad(format!("record {record}: WOF chunk table is not increasing or exceeds the data")));
        }
        Ok(DataStream::Wof { data: Box::new(data), algorithm, size, chunk_offsets, table_len })
    }

    /// Read exactly `len` bytes at `offset` from a stream.
    fn read_range(&self, s: &DataStream, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; len];
        let mut got = 0;
        while got < len {
            let n = self.read_stream(s, offset + got as u64, &mut v[got..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream ended early"));
            }
            got += n;
        }
        Ok(v)
    }

    /// Describe a record and its attributes (a "file system record" view).
    pub fn stat(&self, record: u64) -> io::Result<RecordInfo> {
        let rec = self.read_record_full(record)?.ok_or_else(|| bad(format!("record {record} is not a FILE record")))?;
        let attrs = rec
            .attrs
            .iter()
            .map(|a| {
                let (resident, size, runs, sparse_runs, initialized, first_lcn) = match &a.body {
                    AttrBody::Resident(v) => (true, v.len() as u64, 0, 0, v.len() as u64, None),
                    AttrBody::NonResident { runs, size, initialized, .. } => (
                        false,
                        *size,
                        runs.len(),
                        runs.iter().filter(|r| r.lcn.is_none()).count(),
                        *initialized,
                        runs.first().and_then(|r| r.lcn),
                    ),
                };
                AttrInfo {
                    type_code: a.ty,
                    type_name: attr_type_name(a.ty),
                    name: a.name.clone(),
                    resident,
                    size,
                    flags: a.flags,
                    runs,
                    sparse_runs,
                    initialized,
                    first_lcn,
                }
            })
            .collect();
        Ok(RecordInfo {
            record,
            sequence: rec.seq,
            in_use: rec.flags & FLAG_IN_USE != 0,
            is_dir: rec.flags & FLAG_DIRECTORY != 0,
            base_record: rec.base,
            reparse_tag: rec.reparse_tag(),
            wof: rec.wof_info(),
            attrs,
        })
    }

    pub fn read_stream(&self, s: &DataStream, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match s {
            DataStream::Resident(v) => {
                if offset >= v.len() as u64 {
                    return Ok(0);
                }
                let n = buf.len().min(v.len() - offset as usize);
                buf[..n].copy_from_slice(&v[offset as usize..offset as usize + n]);
                Ok(n)
            }
            DataStream::Wof { data, algorithm, size, chunk_offsets, table_len } => {
                if offset >= *size {
                    return Ok(0);
                }
                let want = buf.len().min((*size - offset) as usize);
                let cs = algorithm.chunk_size() as u64;
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let ci = (pos / cs) as usize;
                    let within = (pos % cs) as usize;
                    let expected = cs.min(*size - ci as u64 * cs) as usize;
                    let (start, end) = (table_len + chunk_offsets[ci], table_len + chunk_offsets[ci + 1]);
                    let raw = self.read_range(data, start, (end - start) as usize)?;
                    let chunk = wof::decompress_chunk(*algorithm, &raw, expected)
                        .map_err(|e| io::Error::new(e.kind(), format!("WOF chunk {ci}: {e}")))?;
                    let n = (want - done).min(chunk.len() - within);
                    buf[done..done + n].copy_from_slice(&chunk[within..within + n]);
                    done += n;
                }
                Ok(want)
            }
            DataStream::NonResident { runs, size, initialized, compression } => {
                match compression {
                    Compression::None => {}
                    Compression::Lznt1 { unit_clusters } => return self.read_lznt1(runs, *size, *unit_clusters, offset, buf),
                    Compression::Unsupported => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "encrypted streams and unknown compression formats are not supported",
                        ))
                    }
                }
                if offset >= *size {
                    return Ok(0);
                }
                let want = buf.len().min((*size - offset) as usize);
                let bpc = self.bytes_per_cluster;
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let vcn = pos / bpc;
                    let within = pos % bpc;
                    let run = runs.iter().map(|r| &r.0).find(|r| vcn >= r.vcn && vcn < r.vcn + r.len);
                    let remaining = want - done;
                    match run {
                        None => {
                            let n = remaining.min((bpc - within) as usize);
                            buf[done..done + n].fill(0);
                            done += n;
                        }
                        Some(r) => {
                            let n = remaining.min(((r.vcn + r.len - vcn) * bpc - within) as usize);
                            match r.lcn {
                                Some(lcn) if pos < *initialized => {
                                    let nr = n.min((*initialized - pos) as usize);
                                    self.img.read_exact_at(lcn * bpc + (vcn - r.vcn) * bpc + within, &mut buf[done..done + nr])?;
                                    buf[done + nr..done + n].fill(0);
                                }
                                _ => buf[done..done + n].fill(0),
                            }
                            done += n;
                        }
                    }
                }
                Ok(want)
            }
        }
    }

    /// Read from an LZNT1-compressed stream, one compression unit at a time.
    fn read_lznt1(&self, runs: &[Run2], size: u64, unit_clusters: u64, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= size {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        let unit_bytes = unit_clusters * self.bytes_per_cluster;
        let mut done = 0;
        while done < want {
            let pos = offset + done as u64;
            let unit = self.read_lznt1_unit(runs, size, unit_clusters, pos / unit_bytes)?;
            let within = (pos % unit_bytes) as usize;
            let n = (want - done).min(unit.len() - within);
            buf[done..done + n].copy_from_slice(&unit[within..within + n]);
            done += n;
        }
        Ok(want)
    }

    /// Decode one compression unit. Its clusters are: all sparse (zeros), all allocated (stored
    /// raw), or a prefix allocated with the rest sparse (LZNT1 data in the allocated part).
    fn read_lznt1_unit(&self, runs: &[Run2], size: u64, unit_clusters: u64, unit: u64) -> io::Result<Vec<u8>> {
        let bpc = self.bytes_per_cluster;
        let unit_bytes = unit_clusters * bpc;
        let expected = unit_bytes.min(size - unit * unit_bytes) as usize;
        let first_vcn = unit * unit_clusters;
        let mut lcns: Vec<Option<u64>> = vec![None; unit_clusters as usize];
        for r in runs.iter().map(|r| &r.0) {
            let (lo, hi) = (r.vcn.max(first_vcn), (r.vcn + r.len).min(first_vcn + unit_clusters));
            if let (true, Some(l)) = (lo < hi, r.lcn) {
                for v in lo..hi {
                    lcns[(v - first_vcn) as usize] = Some(l + (v - r.vcn));
                }
            }
        }
        let allocated: Vec<u64> = lcns.iter().flatten().copied().collect();
        if allocated.is_empty() {
            return Ok(vec![0; expected]);
        }
        let mut raw = vec![0u8; allocated.len() * bpc as usize];
        for (i, &c) in allocated.iter().enumerate() {
            self.img.read_exact_at(c * bpc, &mut raw[i * bpc as usize..(i + 1) * bpc as usize])?;
        }
        // NTFS decides per *whole* unit: stored raw only when every cluster of the unit is allocated;
        // any sparse cluster means the allocated prefix holds LZNT1 data (even for the last, partial
        // unit of a file, where "3 allocated clusters" is just as likely to be compressed as raw).
        if allocated.len() as u64 == unit_clusters {
            raw.truncate(expected);
            return Ok(raw);
        }
        if raw.iter().all(|&b| b == 0) {
            // An LZNT1 stream never starts with a zero header, so this is a region that was never imaged;
            // decoding it would silently yield zeros.
            return Err(bad(format!("compressed unit {unit} is zero-filled (not present in the image)")));
        }
        let mut data = lznt1::decompress(&raw, expected).map_err(|e| io::Error::new(e.kind(), format!("unit {unit}: {e}")))?;
        data.resize(expected, 0); // trailing zeros are implied
        Ok(data)
    }

    /// Byte ranges of a stream that hold data: non-sparse and within the initialized size, with
    /// adjacent ranges merged. Compressed, resident and WOF streams count as one range.
    pub fn allocated_extents(&self, s: &DataStream) -> Vec<(u64, u64)> {
        match s {
            DataStream::NonResident { runs, size, initialized, compression: Compression::None } => {
                let bpc = self.bytes_per_cluster;
                let limit = (*initialized).min(*size);
                let mut out: Vec<(u64, u64)> = Vec::new();
                for r in runs.iter().map(|r| &r.0).filter(|r| r.lcn.is_some()) {
                    let start = r.vcn * bpc;
                    if start >= limit {
                        continue;
                    }
                    let end = ((r.vcn + r.len) * bpc).min(limit);
                    match out.last_mut() {
                        Some(last) if last.0 + last.1 == start => last.1 = end - start,
                        _ => out.push((start, end - start)),
                    }
                }
                out
            }
            other if other.is_empty() => Vec::new(),
            other => vec![(0, other.len())],
        }
    }

    /// Read and parse `$Extend\$UsnJrnl:$J`, visiting only its allocated extents.
    pub fn read_usn_journal(&self) -> io::Result<UsnScan> {
        self.read_usn_journal_in_blocks(4 << 20)
    }

    fn read_usn_journal_in_blocks(&self, block: u64) -> io::Result<UsnScan> {
        let entries = self.entries()?;
        let journal = entries
            .iter()
            .find(|e| e.path == "$Extend/$UsnJrnl")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "this volume has no $Extend\\$UsnJrnl"))?;
        let stream = self.open_stream(journal.record, "$J")?;
        let extents = self.allocated_extents(&stream);
        let mut scan = UsnScan { records: Vec::new(), stream_size: stream.len(), allocated_bytes: 0, extents: extents.len() };
        for (start, len) in extents {
            scan.allocated_bytes += len;
            let end = start + len;
            let mut pos = start;
            let mut carry: Vec<u8> = Vec::new(); // unconsumed tail: a record cut by the end of the last read
            while pos < end {
                let n = block.min(end - pos);
                let mut buf = std::mem::take(&mut carry);
                let buf_start = pos - buf.len() as u64;
                buf.extend_from_slice(&self.read_range(&stream, pos, n as usize)?);
                let (records, used) = usn::parse(&buf, buf_start, pos + n >= end);
                scan.records.extend(records);
                carry = buf[used..].to_vec();
                pos += n;
            }
        }
        Ok(scan)
    }

    /// Read a whole stream into memory.
    pub fn read_all(&self, s: &DataStream) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; s.len() as usize];
        let mut off = 0;
        while off < v.len() {
            let n = self.read_stream(s, off as u64, &mut v[off..])?;
            if n == 0 {
                break;
            }
            off += n;
        }
        v.truncate(off);
        Ok(v)
    }
}

struct FileName {
    parent: u64,
    parent_seq: u16,
    name: String,
    namespace: u8,
    times: [u64; 4],
    size: u64,
}

fn parse_file_name(v: &[u8]) -> Option<FileName> {
    if v.len() < 0x42 {
        return None;
    }
    let nlen = v[0x40] as usize;
    if 0x42 + nlen * 2 > v.len() {
        return None;
    }
    let u: Vec<u16> = (0..nlen).map(|i| u16le(v, 0x42 + i * 2)).collect();
    Some(FileName {
        parent: u64le(v, 0) & RECORD_NUMBER_MASK,
        parent_seq: (u64le(v, 0) >> 48) as u16,
        name: String::from_utf16_lossy(&u),
        namespace: v[0x41],
        times: [u64le(v, 8), u64le(v, 16), u64le(v, 24), u64le(v, 32)],
        size: u64le(v, 0x30),
    })
}

fn entry_from_record(n: u64, rec: &Record) -> Option<Entry> {
    // Prefer Win32/POSIX names over the 8.3 DOS alias (namespace 2).
    let fname = rec
        .attrs
        .iter()
        .filter(|a| a.ty == ATTR_FILE_NAME)
        .filter_map(|a| match &a.body {
            AttrBody::Resident(v) => parse_file_name(v),
            _ => None,
        })
        .min_by_key(|f| u8::from(f.namespace == 2))?;
    let is_dir = rec.flags & FLAG_DIRECTORY != 0;
    let size = rec.data_stream("").map(|s| s.len()).unwrap_or(if is_dir { 0 } else { fname.size });

    // $STANDARD_INFORMATION: created, modified, MFT-modified, accessed.
    let si = rec.attrs.iter().find(|a| a.ty == ATTR_STANDARD_INFORMATION).and_then(|a| match &a.body {
        AttrBody::Resident(v) if v.len() >= 32 => Some([u64le(v, 0), u64le(v, 8), u64le(v, 16), u64le(v, 24)]),
        _ => None,
    });
    let t = si.unwrap_or(fname.times); // FILE_NAME order is identical
    let mut stream_names: Vec<&str> = rec
        .attrs
        .iter()
        .filter(|a| a.ty == ATTR_DATA && !a.name.is_empty() && a.name != WOF_DATA_STREAM)
        .map(|a| a.name.as_str())
        .collect();
    stream_names.sort_unstable();
    stream_names.dedup();
    let streams = stream_names
        .into_iter()
        .filter_map(|n| rec.data_stream(n).map(|s| StreamInfo { name: n.to_string(), size: s.len() }))
        .collect();
    Some(Entry {
        record: n,
        seq: rec.seq,
        parent: fname.parent,
        parent_seq: fname.parent_seq,
        name: fname.name,
        path: String::new(),
        is_dir,
        deleted: rec.flags & FLAG_IN_USE == 0,
        size,
        created: filetime_to_unix(t[0]),
        modified: filetime_to_unix(t[1]),
        mft_modified: filetime_to_unix(t[2]),
        accessed: filetime_to_unix(t[3]),
        floating: crate::Floating::default(),
        streams,
    })
}

/// Is `parent` really the folder an entry's name attribute pointed at? Its record must still be a folder whose
/// sequence matches the one recorded in the child, or one higher if it has since been deleted (freeing a record
/// bumps its sequence). A record number that was reused for something else fails this, so a deleted file is not
/// shown inside an unrelated folder (or inside a file).
fn is_the_parent(parent: &Entry, wanted_seq: u16) -> bool {
    parent.is_dir && (parent.seq == wanted_seq || (parent.deleted && parent.seq == wanted_seq.wrapping_add(1)))
}

fn resolve_paths(entries: &mut [Entry]) {
    let index: HashMap<u64, usize> = entries.iter().enumerate().map(|(i, e)| (e.record, i)).collect();
    let paths: Vec<String> = entries
        .iter()
        .map(|e| {
            let mut parts = vec![e.name.as_str()];
            let mut cur = e;
            let mut rooted = false;
            for _ in 0..128 {
                if cur.parent == ROOT_RECORD {
                    rooted = true;
                    break;
                }
                match index.get(&cur.parent) {
                    Some(&i) if entries[i].record != cur.record && is_the_parent(&entries[i], cur.parent_seq) => {
                        cur = &entries[i];
                        parts.push(cur.name.as_str());
                    }
                    _ => break,
                }
            }
            parts.reverse();
            let joined = parts.join("/");
            if rooted {
                joined
            } else {
                format!("<orphan>/{joined}")
            }
        })
        .collect();
    for (e, p) in entries.iter_mut().zip(paths) {
        e.path = p;
    }
}

impl FileSystem for Ntfs {
    fn kind(&self) -> &'static str {
        "NTFS"
    }

    fn root_id(&self) -> u64 {
        ROOT_RECORD
    }

    fn entries(&self) -> io::Result<Vec<Entry>> {
        Ntfs::entries(self)
    }

    fn cluster_size(&self) -> u64 {
        self.bytes_per_cluster
    }

    fn name_times(&self) -> io::Result<Vec<crate::NameTimes>> {
        let mut out = Vec::new();
        for n in 0..self.record_count() {
            let rec = match self.read_record_full(n) {
                Ok(Some(r)) if r.base == 0 => r,
                _ => continue,
            };
            let si = rec.attrs.iter().find(|a| a.ty == ATTR_STANDARD_INFORMATION).and_then(|a| match &a.body {
                AttrBody::Resident(v) if v.len() >= 32 => Some([u64le(v, 0), u64le(v, 8), u64le(v, 16), u64le(v, 24)]),
                _ => None,
            });
            let fname = rec
                .attrs
                .iter()
                .filter(|a| a.ty == ATTR_FILE_NAME)
                .filter_map(|a| match &a.body {
                    AttrBody::Resident(v) => parse_file_name(v),
                    _ => None,
                })
                .min_by_key(|f| u8::from(f.namespace == 2));
            if let (Some(si), Some(f)) = (si, fname) {
                out.push(crate::NameTimes { record: n, seq: rec.seq, deleted: rec.flags & FLAG_IN_USE == 0, si, fname: f.times });
            }
        }
        Ok(out)
    }

    /// Clusters whose bit in `$Bitmap` (MFT record 6) is clear. The boot sector's cluster count bounds the bitmap
    /// (its last byte is padded with set bits). The reserved MFT zone is free space as far as the bitmap goes.
    fn unallocated(&self) -> io::Result<Vec<Extent>> {
        const BITMAP_RECORD: u64 = 6;
        let stream = self.open_stream(BITMAP_RECORD, "")?;
        if stream.len() > 1 << 30 {
            return Err(bad("implausible $Bitmap size"));
        }
        let bitmap = self.read_all(&stream)?;
        // Fall back to the bitmap's own size when the boot sector's total is unusable.
        let clusters = if self.total_clusters > 0 { self.total_clusters.min(bitmap.len() as u64 * 8) } else { bitmap.len() as u64 * 8 };
        Ok(extents_from_runs(&free_runs(&bitmap, clusters), 0, self.bytes_per_cluster))
    }

    fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
        self.copy_stream_to(id, "", out)
    }

    fn copy_stream_to(&self, id: u64, name: &str, out: &mut dyn io::Write) -> io::Result<u64> {
        let stream = self.open_stream(id, name)?;
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        loop {
            let n = self.read_stream(&stream, off, &mut buf)?;
            if n == 0 {
                return Ok(off);
            }
            out.write_all(&buf[..n])?;
            off += n as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{children_of, find_path};
    use hfs_image::MemImage;

    const BPC: usize = 4096;
    const REC: usize = 1024;

    fn align8(n: usize) -> usize {
        (n + 7) & !7
    }

    fn resident(ty: u32, content: &[u8]) -> Vec<u8> {
        let len = align8(0x18 + content.len());
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x18..0x18 + content.len()].copy_from_slice(content);
        a
    }

    fn nonresident(ty: u32, runs: &[u8], size: u64, init: u64) -> Vec<u8> {
        let len = align8(0x40 + runs.len());
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = 1;
        a[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes());
        a[0x28..0x30].copy_from_slice(&size.to_le_bytes());
        a[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        a[0x38..0x40].copy_from_slice(&init.to_le_bytes());
        a[0x40..0x40 + runs.len()].copy_from_slice(runs);
        a
    }

    fn file_name(parent: u64, name: &str, dir: bool) -> Vec<u8> {
        let u: Vec<u16> = name.encode_utf16().collect();
        let mut v = vec![0u8; 0x42 + u.len() * 2];
        v[0..8].copy_from_slice(&(parent | (1u64 << 48)).to_le_bytes());
        if dir {
            v[0x38..0x3C].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        }
        v[0x40] = u.len() as u8;
        v[0x41] = 1; // Win32
        for (i, c) in u.iter().enumerate() {
            v[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        v
    }

    fn standard_info(modified_unix: i64) -> Vec<u8> {
        let ft = ((modified_unix + 11_644_473_600) as u64) * 10_000_000;
        let mut v = vec![0u8; 48];
        v[8..16].copy_from_slice(&ft.to_le_bytes());
        v
    }

    fn record(flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; REC];
        r[0..4].copy_from_slice(b"FILE");
        let count = REC / 512 + 1;
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&(count as u16).to_le_bytes());
        r[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        let first = align8(0x30 + count * 2);
        r[0x14..0x16].copy_from_slice(&(first as u16).to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        let mut pos = first;
        for a in attrs {
            r[pos..pos + a.len()].copy_from_slice(a);
            pos += a.len();
        }
        r[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        r[0x18..0x1C].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&(REC as u32).to_le_bytes());
        // Update sequence: save the last two bytes of each sector, stamp the USN.
        let usn = [0x34u8, 0x12];
        r[0x30..0x32].copy_from_slice(&usn);
        for i in 1..count {
            let end = i * 512;
            let (a, b) = (r[end - 2], r[end - 1]);
            r[0x30 + i * 2] = a;
            r[0x30 + i * 2 + 1] = b;
            r[end - 2..end].copy_from_slice(&usn);
        }
        r
    }

    const ZONE_IDENTIFIER: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

    /// A resident attribute with a name (used for alternate data streams).
    fn resident_named(ty: u32, name: &str, content: &[u8]) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let content_off = align8(0x18 + units.len() * 2);
        let len = align8(content_off + content.len());
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[9] = units.len() as u8;
        a[10..12].copy_from_slice(&0x18u16.to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&(content_off as u16).to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            a[0x18 + i * 2..0x1A + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        a[content_off..content_off + content.len()].copy_from_slice(content);
        a
    }

    /// A non-resident attribute with the NTFS "compressed" flag and a compression unit of 2^shift clusters.
    fn nonresident_compressed(runs: &[u8], size: u64, unit_shift: u16) -> Vec<u8> {
        let mut a = nonresident(ATTR_DATA, runs, size, size);
        a[12..14].copy_from_slice(&0x0001u16.to_le_bytes());
        a[0x22..0x24].copy_from_slice(&unit_shift.to_le_bytes());
        a
    }

    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 9) as u8
            })
            .collect()
    }

    /// LZNT1 fixture: unit 0 (16 KiB, compressible) is stored compressed in one cluster; unit 1 is incompressible
    /// and stored raw in four clusters. Returns (unit 0 plain, unit 0 compressed, unit 1 plain).
    fn lznt1_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut p0: Vec<u8> = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ".iter().cycle().take(16384).copied().collect();
        p0[100..356].copy_from_slice(&noise(256, 0x1357_9BDF)); // literals followed by long matches
        let z = crate::lznt1::tests::compress(&p0);
        assert!(z.len() <= BPC, "unit 0 must fit one cluster, got {}", z.len());
        (p0, z, noise(16384, 0xDEAD_BEEF))
    }

    /// A non-resident attribute with a name (used for `WofCompressedData`).
    fn nonresident_named(ty: u32, name: &str, runs: &[u8], size: u64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let runs_off = align8(0x40 + name_bytes);
        let len = align8(runs_off + runs.len());
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = 1;
        a[9] = units.len() as u8;
        a[10..12].copy_from_slice(&0x40u16.to_le_bytes());
        a[0x20..0x22].copy_from_slice(&(runs_off as u16).to_le_bytes());
        a[0x28..0x30].copy_from_slice(&size.to_le_bytes());
        a[0x30..0x38].copy_from_slice(&size.to_le_bytes());
        a[0x38..0x40].copy_from_slice(&size.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            a[0x40 + i * 2..0x42 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        a[runs_off..runs_off + runs.len()].copy_from_slice(runs);
        a
    }

    /// Reparse data for tag 0x80000017: header, WOF_EXTERNAL_INFO, FILE_PROVIDER_EXTERNAL_INFO.
    fn wof_reparse(provider: u32, algorithm: u32) -> Vec<u8> {
        let mut v = REPARSE_TAG_WOF.to_le_bytes().to_vec();
        v.extend_from_slice(&16u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        for w in [1u32, provider, 1, algorithm] {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v
    }

    /// Original file contents and its `WofCompressedData` stream (XPRESS4K): one stored chunk,
    /// one compressed chunk, and a short compressed last chunk.
    fn wof_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut x = 0xC0FF_EE11u32;
        let random: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 8) as u8
            })
            .collect();
        let repeat = |s: &str, n: usize| s.bytes().cycle().take(n).collect::<Vec<u8>>();
        let chunks = [random, repeat("compressible chunk one. ", 4096), repeat("tail ", 1808)];
        let original: Vec<u8> = chunks.concat();
        let blobs: Vec<Vec<u8>> = chunks
            .iter()
            .map(|c| {
                let z = crate::wof::tests::compress(c);
                if z.len() < c.len() { z } else { c.clone() } // store when it does not shrink
            })
            .collect();
        assert_eq!(blobs[0].len(), 4096, "chunk 0 must be stored raw");
        assert!(blobs[1].len() < 4096 && blobs[2].len() < 1808, "chunks 1 and 2 must be compressed");
        let mut table = Vec::new();
        let mut off = 0u32;
        for b in &blobs[..2] {
            off += b.len() as u32;
            table.extend_from_slice(&off.to_le_bytes()); // start of chunks 1 and 2
        }
        let stream: Vec<u8> = [table, blobs.concat()].concat();
        assert!(stream.len() <= 2 * BPC);
        (original, stream)
    }

    fn big_text() -> Vec<u8> {
        let mut t = b"Hello, NTFS!".to_vec();
        t.resize(600, b'x');
        t
    }

    fn build_volume() -> Vec<u8> {
        let mut v = vec![0u8; 64 * BPC];
        // Boot sector: 512 B/sector, 8 sectors/cluster, MFT at cluster 4, 1 KiB records.
        v[3..11].copy_from_slice(b"NTFS    ");
        v[11..13].copy_from_slice(&512u16.to_le_bytes());
        v[13] = 8;
        v[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
        v[0x40] = (-10i8) as u8;

        let mut recs: Vec<Vec<u8>> = vec![vec![0u8; REC]; 16];
        // $MFT: 16 records = 4 clusters at LCN 4.
        recs[0] = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_FILE_NAME, &file_name(5, "$MFT", false)),
                nonresident(ATTR_DATA, &[0x11, 0x04, 0x04, 0x00], (16 * REC) as u64, (16 * REC) as u64),
            ],
        );
        recs[5] = record(FLAG_IN_USE | FLAG_DIRECTORY, &[resident(ATTR_FILE_NAME, &file_name(5, ".", true))]);
        recs[6] = record(
            FLAG_IN_USE | FLAG_DIRECTORY,
            &[resident(ATTR_FILE_NAME, &file_name(5, "docs", true))],
        );
        // docs/hello.txt: resident data that crosses the first sector boundary.
        recs[7] = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_STANDARD_INFORMATION, &standard_info(1_000_000_000)),
                resident(ATTR_FILE_NAME, &file_name(6, "hello.txt", false)),
                resident(ATTR_DATA, &big_text()),
                resident_named(ATTR_DATA, "Zone.Identifier", ZONE_IDENTIFIER),
            ],
        );
        // big.bin: [A cluster][sparse cluster][B cluster]
        recs[8] = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_FILE_NAME, &file_name(5, "big.bin", false)),
                nonresident(ATTR_DATA, &[0x11, 0x01, 0x08, 0x01, 0x01, 0x11, 0x01, 0x02, 0x00], (3 * BPC) as u64, (3 * BPC) as u64),
            ],
        );
        // deleted.txt: not in use.
        recs[9] = record(
            0,
            &[
                resident(ATTR_FILE_NAME, &file_name(5, "deleted.txt", false)),
                resident(ATTR_DATA, b"gone"),
            ],
        );
        // NTFS-compressed files (compression unit = 4 clusters).
        let (_, _, _) = lznt1_fixture();
        let named = |name: &str, data: Vec<u8>| record(FLAG_IN_USE, &[resident(ATTR_FILE_NAME, &file_name(5, name, false)), data]);
        // lznt1.bin: unit 0 compressed into 1 cluster (LCN 20) + 3 sparse; unit 1 stored raw in 4 clusters (LCN 24..27).
        recs[1] = named("lznt1.bin", nonresident_compressed(&[0x11, 0x01, 20, 0x01, 0x03, 0x11, 0x04, 0x04, 0x00], 32768, 2));
        // lznt1_blank.bin: one compressed unit whose cluster (LCN 30) was never imaged (all zeros).
        recs[2] = named("lznt1_blank.bin", nonresident_compressed(&[0x11, 0x01, 30, 0x01, 0x03, 0x00], 16384, 2));
        // sparse_unit.bin: a unit that is entirely sparse reads as zeros.
        recs[3] = named("sparse_unit.bin", nonresident_compressed(&[0x01, 0x04, 0x00], 16384, 2));
        // lznt1_tail.bin: 20000 bytes. Unit 0 is stored raw (4 clusters, LCN 32..35). The partial last unit holds
        // incompressible data as an LZNT1 *stored chunk* in one cluster (LCN 36) followed by sparse clusters.
        recs[4] = named("lznt1_tail.bin", nonresident_compressed(&[0x11, 0x05, 32, 0x01, 0x03, 0x00], 20000, 2));

        // WOF files. Each has the reparse point and a sparse placeholder $DATA of the real size.
        let (original, stream) = wof_fixture();
        let placeholder = nonresident(ATTR_DATA, &[0x01, 0x03, 0x00], original.len() as u64, original.len() as u64);
        let compressed = nonresident_named(
            ATTR_DATA,
            "WofCompressedData",
            &[0x11, 0x02, 0x0C, 0x00], // 2 clusters at LCN 12
            stream.len() as u64,
        );
        let wof_rec = |name: &str, provider: u32, alg: u32, with_stream: bool| {
            let mut attrs = vec![
                resident(ATTR_FILE_NAME, &file_name(5, name, false)),
                resident(0xC0, &wof_reparse(provider, alg)),
                placeholder.clone(),
            ];
            if with_stream {
                attrs.push(compressed.clone());
            }
            record(FLAG_IN_USE, &attrs)
        };
        recs[10] = wof_rec("wof.bin", 2, 0, true); // XPRESS4K
        recs[13] = wof_rec("wim_backed.bin", 1, 0, true); // provider 1 = WIM
        recs[14] = wof_rec("no_stream.bin", 2, 0, false);
        recs[15] = wof_rec("lzx.bin", 2, 1, true); // LZX: not implemented yet
        // split.bin: base record 11 holds only the names and an $ATTRIBUTE_LIST; its $DATA
        // (one cluster of 'A') lives in extension record 12.
        let mut entry = vec![0u8; 32];
        entry[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        entry[4..6].copy_from_slice(&32u16.to_le_bytes());
        entry[0x10..0x18].copy_from_slice(&(12u64 | (1u64 << 48)).to_le_bytes());
        recs[11] = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_FILE_NAME, &file_name(5, "split.bin", false)),
                resident(ATTR_ATTRIBUTE_LIST, &entry),
            ],
        );
        recs[12] = record(FLAG_IN_USE, &[nonresident(ATTR_DATA, &[0x11, 0x01, 0x08, 0x00], BPC as u64, BPC as u64)]);
        recs[12][0x20..0x28].copy_from_slice(&(11u64 | (1u64 << 48)).to_le_bytes());
        for (i, r) in recs.iter().enumerate() {
            v[4 * BPC + i * REC..4 * BPC + (i + 1) * REC].copy_from_slice(r);
        }
        v[8 * BPC..9 * BPC].fill(b'A');
        v[10 * BPC..11 * BPC].fill(b'B');
        v[12 * BPC..12 * BPC + stream.len()].copy_from_slice(&stream);
        let (_, z0, p1) = lznt1_fixture();
        v[20 * BPC..20 * BPC + z0.len()].copy_from_slice(&z0);
        v[24 * BPC..28 * BPC].copy_from_slice(&p1);
        let tail = noise(20000, 0x0BAD_F00D);
        v[32 * BPC..32 * BPC + 16384].copy_from_slice(&tail[..16384]);
        let packed_tail = crate::lznt1::tests::compress(&tail[16384..]);
        assert!(packed_tail.len() <= BPC);
        v[36 * BPC..36 * BPC + packed_tail.len()].copy_from_slice(&packed_tail);
        v
    }

    fn open() -> Ntfs {
        Ntfs::open(Arc::new(MemImage(build_volume()))).unwrap()
    }

    #[test]
    fn unallocated_space_comes_from_the_bitmap() {
        let mut v = build_volume();
        // The boot sector's total sector count: 64 clusters of 8 sectors.
        v[0x28..0x30].copy_from_slice(&(64u64 * 8).to_le_bytes());
        // Record 6 is a folder in this fixture; make it $Bitmap, with its 8 bytes in the cluster at LCN 40.
        let rec = record(
            FLAG_IN_USE,
            &[resident(ATTR_FILE_NAME, &file_name(5, "$Bitmap", false)), nonresident(ATTR_DATA, &[0x11, 0x01, 40, 0x00], 8, 8)],
        );
        v[4 * BPC + 6 * REC..4 * BPC + 7 * REC].copy_from_slice(&rec);
        let mut bits = [0u8; 8];
        for c in (0..10).chain([12]).chain(40..46) {
            bits[c / 8] |= 1 << (c % 8);
        }
        v[40 * BPC..40 * BPC + 8].copy_from_slice(&bits);
        let n = Ntfs::open(Arc::new(MemImage(v))).unwrap();
        let b = BPC as u64;
        assert_eq!(n.cluster_size(), b);
        assert_eq!(
            n.unallocated().unwrap(),
            vec![Extent { start: 10 * b, len: 2 * b }, Extent { start: 13 * b, len: 27 * b }, Extent { start: 46 * b, len: 18 * b }]
        );
    }

    #[test]
    fn walks_mft_with_paths_and_deleted() {
        let n = open();
        assert_eq!(n.bytes_per_cluster(), BPC as u64);
        assert_eq!(n.record_count(), 16);
        let e = n.entries().unwrap();
        let by = |p: &str| e.iter().find(|x| x.path == p).unwrap_or_else(|| panic!("missing {p}"));
        assert!(by("docs").is_dir);
        let h = by("docs/hello.txt");
        assert_eq!(h.size, 600);
        assert_eq!(h.modified, Some(1_000_000_000));
        assert!(!h.deleted);
        assert!(by("deleted.txt").deleted);
        assert_eq!(by("big.bin").size, 3 * BPC as u64);

        let root: Vec<_> = children_of(&e, ROOT_RECORD).map(|x| x.name.as_str()).collect();
        assert!(root.contains(&"docs") && root.contains(&"big.bin") && root.contains(&"deleted.txt"));
        assert_eq!(find_path(&e, "\\DOCS\\Hello.TXT").unwrap().record, 7);
    }

    #[test]
    fn reads_resident_data_across_fixup_boundary() {
        let n = open();
        let s = n.open_stream(7, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), big_text());
        let s = n.open_stream(9, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), b"gone");
    }

    #[test]
    fn reads_nonresident_with_sparse_run() {
        let n = open();
        let s = n.open_stream(8, "").unwrap();
        let all = n.read_all(&s).unwrap();
        assert_eq!(all.len(), 3 * BPC);
        assert!(all[..BPC].iter().all(|&b| b == b'A'));
        assert!(all[BPC..2 * BPC].iter().all(|&b| b == 0));
        assert!(all[2 * BPC..].iter().all(|&b| b == b'B'));
        // A read that straddles the A/sparse boundary.
        let mut b = [0u8; 8];
        assert_eq!(n.read_stream(&s, BPC as u64 - 4, &mut b).unwrap(), 8);
        assert_eq!(b, [b'A', b'A', b'A', b'A', 0, 0, 0, 0]);
    }

    #[test]
    fn data_in_extension_record_is_found_via_attribute_list() {
        let n = open();
        let e = n.entries().unwrap();
        let split = e.iter().find(|x| x.path == "split.bin").expect("split.bin listed");
        assert_eq!(split.size, BPC as u64);
        // The extension record itself is not listed as a separate file.
        assert_eq!(e.iter().filter(|x| x.record == 12).count(), 0);
        let s = n.open_stream(11, "").unwrap();
        let data = n.read_all(&s).unwrap();
        assert_eq!(data.len(), BPC);
        assert!(data.iter().all(|&b| b == b'A'));
        let info = n.stat(11).unwrap();
        assert!(info.attrs.iter().any(|a| a.type_name == "$DATA" && !a.resident));
    }

    #[test]
    fn alternate_data_streams_are_listed_and_readable() {
        let n = open();
        let e = n.entries().unwrap();
        let hello = e.iter().find(|x| x.path == "docs/hello.txt").unwrap();
        assert_eq!(
            hello.streams,
            vec![StreamInfo { name: "Zone.Identifier".into(), size: ZONE_IDENTIFIER.len() as u64 }]
        );
        // The main stream is unaffected by the extra one.
        assert_eq!(hello.size, 600);
        let s = n.open_stream(hello.record, "Zone.Identifier").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), ZONE_IDENTIFIER);
        let mut out = Vec::new();
        assert_eq!(FileSystem::copy_stream_to(&n, hello.record, "Zone.Identifier", &mut out).unwrap(), 26);
        assert_eq!(out, ZONE_IDENTIFIER);
        // Files without extra streams list none, and WOF's internal stream is hidden.
        assert!(e.iter().find(|x| x.path == "big.bin").unwrap().streams.is_empty());
        assert!(e.iter().find(|x| x.path == "wof.bin").unwrap().streams.is_empty());
        // Asking for a stream that does not exist is an error, not an empty file.
        assert!(n.open_stream(hello.record, "nope").is_err());
    }

    #[test]
    fn lznt1_compressed_file_is_decoded() {
        let n = open();
        let (p0, _, p1) = lznt1_fixture();
        let expected = [p0.clone(), p1.clone()].concat();
        let e = n.entries().unwrap();
        assert_eq!(e.iter().find(|x| x.path == "lznt1.bin").unwrap().size, 32768);
        let s = n.open_stream(1, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), expected);
        // A read straddling the compressed/stored unit boundary, and one starting mid-unit.
        let mut b = vec![0u8; 300];
        assert_eq!(n.read_stream(&s, 16384 - 100, &mut b).unwrap(), 300);
        assert_eq!(b, &expected[16284..16584]);
        assert_eq!(n.read_stream(&s, 5000, &mut b).unwrap(), 300);
        assert_eq!(b, &expected[5000..5300]);
    }

    #[test]
    fn lznt1_sparse_blank_and_partial_tail_units() {
        let n = open();
        // Entirely sparse unit: real zeros.
        let s = n.open_stream(3, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), vec![0u8; 16384]);
        // Compressed unit whose data is all zeros in the image: an error, never silent zeros.
        let s = n.open_stream(2, "").unwrap();
        let err = n.read_all(&s).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("zero-filled"), "{err}");
        // Raw unit 0, then a partial last unit compressed to one cluster (a stored LZNT1 chunk) + sparse tail.
        let s = n.open_stream(4, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), noise(20000, 0x0BAD_F00D));
    }

    #[test]
    fn short_compressed_file_is_not_mistaken_for_raw_when_cluster_counts_match() {
        // Regression: a ~12 KB file whose LZNT1 form occupies as many clusters (3) as the raw data would.
        // Only "every cluster of the unit allocated" means raw. Build such a unit by hand.
        // Two incompressible chunks (stored inside the LZNT1 stream) plus one compressible chunk.
        let plain: Vec<u8> = noise(8192, 0x5151_5151).into_iter().chain(b"tail text ".iter().cycle().take(2000).copied()).collect();
        let packed = crate::lznt1::tests::compress(&plain);
        assert!(packed.len() > 2 * BPC && packed.len() <= 3 * BPC, "fixture should take exactly 3 clusters, got {}", packed.len());
        let mut v = build_volume();
        v[40 * BPC..40 * BPC + packed.len()].copy_from_slice(&packed);
        // Overwrite record 3 ("sparse_unit.bin"): 3 clusters at LCN 40 then 1 sparse cluster, size = plain.len() (3 clusters needed).
        let rec = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_FILE_NAME, &file_name(5, "short.bin", false)),
                nonresident_compressed(&[0x11, 0x03, 40, 0x01, 0x01, 0x00], plain.len() as u64, 2),
            ],
        );
        v[4 * BPC + 3 * REC..4 * BPC + 4 * REC].copy_from_slice(&rec);
        let n = Ntfs::open(Arc::new(MemImage(v))).unwrap();
        let s = n.open_stream(3, "").unwrap();
        assert_eq!(n.read_all(&s).unwrap(), plain);
    }

    #[test]
    fn usn_journal_reads_only_allocated_extents_and_survives_small_reads() {
        use crate::usn::tests::v2;
        let mut v = build_volume();
        let base = 8 * BPC as u64; // the journal's first 8 clusters are sparse (purged history)
        let r1 = v2(base, 1_572_914_059, 0x100, 7 | 1 << 48, 6 | 1 << 48, "hello.txt");
        let r2 = v2(base + r1.len() as u64, 1_572_914_060, 0x8000_0002, 7 | 1 << 48, 6 | 1 << 48, "hello.txt");
        let r3 = v2(base + (r1.len() + r2.len()) as u64, 1_572_914_100, 0x8000_0200, 9, 5, "deleted-with-a-fairly-long-name.txt");
        let data: Vec<u8> = [r1.clone(), r2.clone(), r3.clone()].concat();
        v[20 * BPC..21 * BPC].fill(0);
        v[20 * BPC..20 * BPC + data.len()].copy_from_slice(&data);
        // Records 13 ($Extend) and 14 ($UsnJrnl with a $J stream: 8 sparse clusters, then 1 cluster at LCN 20).
        let extend = record(FLAG_IN_USE | FLAG_DIRECTORY, &[resident(ATTR_FILE_NAME, &file_name(5, "$Extend", true))]);
        let journal = record(
            FLAG_IN_USE,
            &[
                resident(ATTR_FILE_NAME, &file_name(13, "$UsnJrnl", false)),
                nonresident_named(ATTR_DATA, "$J", &[0x01, 0x08, 0x11, 0x01, 20, 0x00], 9 * BPC as u64),
            ],
        );
        v[4 * BPC + 13 * REC..4 * BPC + 14 * REC].copy_from_slice(&extend);
        v[4 * BPC + 14 * REC..4 * BPC + 15 * REC].copy_from_slice(&journal);
        let n = Ntfs::open(Arc::new(MemImage(v))).unwrap();

        let check = |scan: &UsnScan| {
            assert_eq!(scan.stream_size, 9 * BPC as u64);
            assert_eq!((scan.extents, scan.allocated_bytes), (1, BPC as u64));
            let names: Vec<_> = scan.records.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["hello.txt", "hello.txt", "deleted-with-a-fairly-long-name.txt"]);
            // Offsets are real stream offsets, and (as on a real journal) the USN equals the offset.
            assert!(scan.records.iter().all(|r| r.usn == r.offset));
            assert_eq!(scan.records[0].offset, base);
            assert_eq!(scan.records[2].reason_names(), vec!["FILE_DELETE", "CLOSE"]);
            assert_eq!((scan.records[0].file_record(), scan.records[0].parent_record()), (7, 6));
        };
        check(&n.read_usn_journal().unwrap());
        // 64-byte reads force records to straddle read boundaries; the result must be identical.
        check(&n.read_usn_journal_in_blocks(64).unwrap());
        // A volume without the journal reports that clearly.
        let plain = open();
        assert_eq!(plain.read_usn_journal().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn allocated_extents_merge_adjacent_runs_and_skip_sparse() {
        let n = open();
        // lznt1.bin is compressed: one range. hello.txt is resident: one range.
        assert_eq!(n.allocated_extents(&n.open_stream(7, "").unwrap()), vec![(0, 600)]);
        // big.bin = [data 1 cluster][sparse 1][data 1]: two separate extents.
        assert_eq!(n.allocated_extents(&n.open_stream(8, "").unwrap()), vec![(0, 4096), (8192, 4096)]);
    }

    #[test]
    fn encrypted_and_unknown_compression_are_refused() {
        assert_eq!(Compression::from_attribute(0x4000, 0), Compression::Unsupported);
        assert_eq!(Compression::from_attribute(0x0002, 4), Compression::Unsupported); // some other format id
        assert_eq!(Compression::from_attribute(0x0001, 0), Compression::Unsupported); // no unit size
        assert_eq!(Compression::from_attribute(0x0001, 4), Compression::Lznt1 { unit_clusters: 16 });
        assert_eq!(Compression::from_attribute(0x8000, 0), Compression::None); // sparse only
    }

    #[test]
    fn wof_file_is_decompressed() {
        let n = open();
        let (original, _) = wof_fixture();
        let info = n.stat(10).unwrap();
        assert_eq!(info.reparse_tag, Some(REPARSE_TAG_WOF));
        assert_eq!(info.wof, Some((2, 0)));
        assert!(info.attrs.iter().any(|a| a.type_name == "$DATA" && a.sparse_runs == 1));
        assert!(info.attrs.iter().any(|a| a.name == "WofCompressedData"));

        let e = n.entries().unwrap();
        assert_eq!(e.iter().find(|x| x.path == "wof.bin").unwrap().size, original.len() as u64);

        let s = n.open_stream(10, "").unwrap();
        assert_eq!(s.len(), original.len() as u64);
        assert_eq!(n.read_all(&s).unwrap(), original);

        // A read straddling the stored/compressed and compressed/compressed chunk boundaries.
        let mut b = vec![0u8; 5000];
        assert_eq!(n.read_stream(&s, 4000, &mut b).unwrap(), 5000);
        assert_eq!(b, &original[4000..9000]);
        // Reads past the end return nothing.
        assert_eq!(n.read_stream(&s, original.len() as u64, &mut b).unwrap(), 0);
        // Ordinary files are unaffected.
        assert!(n.stat(7).unwrap().reparse_tag.is_none());
    }

    #[test]
    fn wof_failures_are_errors_never_zeros() {
        let n = open();
        // Data stored in a WIM outside the volume.
        assert_eq!(n.open_stream(13, "").unwrap_err().kind(), io::ErrorKind::Unsupported);
        // Reparse point present but the compressed stream is missing.
        assert_eq!(n.open_stream(14, "").unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Declared LZX but the stream holds XPRESS data: the LZX decoder must reject it, not emit garbage.
        let s = n.open_stream(15, "").unwrap();
        let err = n.read_stream(&s, 0, &mut [0u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    fn mk(record: u64, seq: u16, parent: u64, parent_seq: u16, name: &str, is_dir: bool, deleted: bool) -> Entry {
        Entry {
            record,
            seq,
            parent,
            parent_seq,
            name: name.into(),
            path: String::new(),
            is_dir,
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

    #[test]
    fn a_reused_parent_record_does_not_misplace_deleted_files() {
        let mut e = vec![
            mk(40, 3, 5, 5, "docs", true, false),
            mk(50, 1, 40, 3, "a.txt", false, false), // live file in a live folder
            mk(41, 8, 5, 5, "gone", true, true),     // a folder deleted once (sequence 7 -> 8), not reused
            mk(51, 1, 41, 7, "b.txt", false, true),  // deleted inside it: still belongs there
            mk(52, 1, 41, 2, "c.txt", false, true),  // wanted sequence 2: that folder has been reused since
            mk(60, 4, 5, 5, "x.tmp", false, false),  // the record a deleted file's folder number now holds is a FILE
            mk(53, 1, 60, 4, "d.txt", false, true),
            mk(54, 1, 999, 1, "e.txt", false, true), // parent record is gone altogether
            mk(55, 1, 40, 9, "f.txt", false, false), // live, but names an older incarnation of folder 40
            mk(42, 6, 41, 7, "inner", true, true),   // a deleted folder inside the deleted folder
            mk(56, 1, 42, 5, "g.txt", false, true),  // ... whose parent sequence is again one lower: accepted
        ];
        resolve_paths(&mut e);
        let path = |name: &str| e.iter().find(|x| x.name == name).unwrap().path.clone();
        assert_eq!(path("a.txt"), "docs/a.txt");
        assert_eq!(path("b.txt"), "gone/b.txt", "a deleted folder is accepted one sequence higher");
        assert_eq!(path("c.txt"), "<orphan>/c.txt", "an earlier incarnation of the folder");
        assert_eq!(path("d.txt"), "<orphan>/d.txt", "never placed inside a file");
        assert_eq!(path("e.txt"), "<orphan>/e.txt");
        assert_eq!(path("f.txt"), "<orphan>/f.txt", "for a live file the match must be exact");
        assert_eq!(path("g.txt"), "gone/inner/g.txt", "chains of deleted folders resolve");
        assert_eq!(path("x.tmp"), "x.tmp");
    }

    #[test]
    fn rejects_non_ntfs() {
        assert!(Ntfs::open(Arc::new(MemImage(vec![0u8; 4096]))).is_err());
    }

    #[test]
    fn a_boot_sector_with_nonsense_geometry_is_an_error_not_a_crash() {
        // Only the name is right: sectors per cluster 0 used to shift by 256 bits and panic.
        for spc in [0u8, 0x81, 0xC0, 0xDF] {
            let mut v = vec![0u8; 4096];
            v[3..11].copy_from_slice(b"NTFS    ");
            v[11..13].copy_from_slice(&512u16.to_le_bytes());
            v[13] = spc;
            assert!(Ntfs::open(Arc::new(MemImage(v))).is_err(), "sectors per cluster byte {spc:#x}");
        }
        // A real large-cluster encoding (0xF4 = 2^12 sectors) passes this check and fails later, for another reason.
        let mut v = vec![0u8; 4096];
        v[3..11].copy_from_slice(b"NTFS    ");
        v[11..13].copy_from_slice(&512u16.to_le_bytes());
        v[13] = 0xF4;
        assert!(Ntfs::open(Arc::new(MemImage(v))).is_err());
    }

    #[test]
    fn run_list_signed_offsets() {
        // +0x10 then -0x08 (0xF8).
        let r = parse_runs(&[0x11, 0x02, 0x10, 0x11, 0x03, 0xF8, 0x00], 0).unwrap();
        assert_eq!(r[0].lcn, Some(0x10));
        assert_eq!(r[1].lcn, Some(0x08));
        assert_eq!(r[1].vcn, 2);
    }
}
