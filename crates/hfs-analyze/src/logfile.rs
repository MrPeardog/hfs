//! NTFS `$LogFile` reader: the transaction log NTFS keeps of recent metadata changes (file records created and freed,
//! names added to and removed from folders, attributes created, USN records written).
//!
//! Layout (public descriptions of the Log File Service): the file starts with two copies of a restart page (`RSTR`),
//! followed by log pages (`RCRD`, normally 4096 bytes, sector fix-ups like an MFT record). Records start at 8-byte
//! boundaries after the 0x40-byte page header and may continue into the next page; a record is a 0x30-byte LFS header
//! (LSN, previous LSN, undo-next LSN, data length, client, type, transaction id, flags) followed by the client data,
//! which for NTFS is a log record: redo and undo operation codes, offsets and lengths of the redo and undo data,
//! target attribute, and where in the file record or index the change applies.
//!
//! An LSN is `(sequence number << (64 - seq_bits)) | (file offset / 8)`. That gives a strong check used to find
//! record starts: a header is accepted only if the offset inside its own LSN equals the place it was found. The log is
//! circular: old and new passes of the log share offsets, so the decoded operations are returned sorted by LSN.

use std::collections::BTreeMap;

/// Redo / undo operation names (NTFS `LOG_RECORD` operation codes).
pub fn op_name(op: u16) -> &'static str {
    match op {
        0 => "Noop",
        1 => "CompensationLogRecord",
        2 => "InitializeFileRecordSegment",
        3 => "DeallocateFileRecordSegment",
        4 => "WriteEndOfFileRecordSegment",
        5 => "CreateAttribute",
        6 => "DeleteAttribute",
        7 => "UpdateResidentValue",
        8 => "UpdateNonresidentValue",
        9 => "UpdateMappingPairs",
        10 => "DeleteDirtyClusters",
        11 => "SetNewAttributeSizes",
        12 => "AddIndexEntryRoot",
        13 => "DeleteIndexEntryRoot",
        14 => "AddIndexEntryAllocation",
        15 => "DeleteIndexEntryAllocation",
        16 => "WriteEndOfIndexBuffer",
        17 => "SetIndexEntryVcnRoot",
        18 => "SetIndexEntryVcnAllocation",
        19 => "UpdateFileNameRoot",
        20 => "UpdateFileNameAllocation",
        21 => "SetBitsInNonresidentBitMap",
        22 => "ClearBitsInNonresidentBitMap",
        23 => "HotFix",
        24 => "EndTopLevelAction",
        25 => "PrepareTransaction",
        26 => "CommitTransaction",
        27 => "ForgetTransaction",
        28 => "OpenNonresidentAttribute",
        29 => "OpenAttributeTableDump",
        30 => "AttributeNamesDump",
        31 => "DirtyPageTableDump",
        32 => "TransactionTableDump",
        33 => "UpdateRecordDataRoot",
        34 => "UpdateRecordDataAllocation",
        35 => "UpdateRelativeDataInIndex",
        36 => "UpdateRelativeDataInIndex2",
        37 => "ShrinkLogicalRecord",
        _ => "Unknown",
    }
}

/// One NTFS log record (one LFS record of the NTFS client).
#[derive(Debug, Clone)]
pub struct Op {
    pub lsn: u64,
    pub prev_lsn: u64,
    pub undo_next_lsn: u64,
    pub transaction: u32,
    /// LFS record type: 1 normal, 2 checkpoint.
    pub record_type: u32,
    pub redo_op: u16,
    pub undo_op: u16,
    pub redo: Vec<u8>,
    pub undo: Vec<u8>,
    pub target_attribute: u16,
    pub record_offset: u16,
    pub attribute_offset: u16,
    pub cluster_index: u16,
    pub target_vcn: u64,
    pub lcns: Vec<u64>,
    /// File offset of the record's header (for tracing a finding back to the bytes).
    pub file_offset: u64,
}

#[derive(Debug, Default)]
pub struct LogFile {
    pub ops: Vec<Op>,
    pub notes: Vec<String>,
    pub seq_bits: u32,
    pub page_size: usize,
    pub pages: usize,
    pub valid_pages: usize,
    pub restart_lsn: u64,
    /// Records whose header was found but whose data was cut off (continued into a page that is not part of the log).
    pub truncated: usize,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Undo the sector fix-ups of a multi-sector page in place. False when a sector's last word is not the update
/// sequence number (a torn write).
fn fixup(page: &mut [u8]) -> bool {
    let (Some(ofs), Some(count)) = (u16_at(page, 4), u16_at(page, 6)) else { return false };
    let (ofs, count) = (ofs as usize, count as usize);
    if count < 2 || ofs + count * 2 > page.len() {
        return false;
    }
    let usn = [page[ofs], page[ofs + 1]];
    for i in 1..count {
        let end = i * 512;
        if end > page.len() {
            return false;
        }
        if page[end - 2..end] != usn {
            return false;
        }
        page[end - 2] = page[ofs + i * 2];
        page[end - 1] = page[ofs + i * 2 + 1];
    }
    true
}

pub fn parse(data: &[u8]) -> Result<LogFile, String> {
    let mut lf = LogFile::default();
    if data.len() < 0x4000 || &data[..4] != b"RSTR" {
        return Err("not an NTFS $LogFile (no restart page at the start)".into());
    }
    let page_size = u32_at(data, 0x14).filter(|p| p.is_power_of_two() && (512..=65536).contains(p)).ok_or("bad log page size")? as usize;
    // Restart area from the first restart page that passes its fix-ups.
    let mut seq_bits = 0u32;
    for r in 0..2 {
        let off = r * page_size;
        let Some(mut page) = data.get(off..off + page_size).map(|p| p.to_vec()) else { continue };
        if &page[..4] != b"RSTR" || !fixup(&mut page) {
            continue;
        }
        let Some(rao) = u16_at(&page, 0x18) else { continue };
        let base = rao as usize;
        if let (Some(lsn), Some(bits)) = (u64_at(&page, base), u32_at(&page, base + 0x10)) {
            lf.restart_lsn = lsn;
            seq_bits = bits;
            break;
        }
    }
    if !(8..=60).contains(&seq_bits) {
        return Err("no usable restart area (sequence number bits missing)".into());
    }
    lf.seq_bits = seq_bits;
    lf.page_size = page_size;
    let pages = data.len() / page_size;
    lf.pages = pages;
    let offset_mask: u64 = (1u64 << (64 - seq_bits)) - 1;

    // Fixed-up copy of the log pages; page_ok marks the usable RCRD pages.
    let mut fixed = data[..pages * page_size].to_vec();
    let mut page_ok = vec![false; pages];
    for p in 2..pages {
        let pg = &mut fixed[p * page_size..(p + 1) * page_size];
        if &pg[..4] == b"RCRD" && fixup(pg) {
            page_ok[p] = true;
            lf.valid_pages += 1;
        }
    }
    let used_end = |p: usize| -> usize {
        // End of the used data of a page: the next-record offset when sane, else the whole page.
        let pg = &fixed[p * page_size..(p + 1) * page_size];
        match u16_at(pg, 0x18) {
            Some(n) if (0x40..=page_size as u16).contains(&n) => n as usize,
            _ => page_size,
        }
    };
    let next_page = |p: usize| if p + 1 >= pages { 2 } else { p + 1 };

    let mut found: BTreeMap<u64, Op> = BTreeMap::new();
    for p in 2..pages {
        if !page_ok[p] {
            continue;
        }
        let base = p * page_size;
        let end = used_end(p).max(0x40);
        let mut pos = 0x40usize;
        while pos + 0x30 <= end {
            let h = &fixed[base + pos..];
            let lsn = u64_at(h, 0).unwrap_or(0);
            let file_off = (base + pos) as u64;
            let data_len = u32_at(h, 0x18).unwrap_or(u32::MAX) as usize;
            let rtype = u32_at(h, 0x20).unwrap_or(0);
            let client_index = u16_at(h, 0x1E).unwrap_or(1);
            if lsn != 0 && (lsn & offset_mask) * 8 == file_off && data_len >= 0x20 && data_len < 0x100000 && (rtype == 1 || rtype == 2) && client_index == 0 {
                // Gather the client data, which may flow into following pages.
                let mut buf: Vec<u8> = Vec::with_capacity(data_len);
                let first = (base + pos + 0x30)..(base + page_size);
                let take = data_len.min(first.len());
                buf.extend_from_slice(&fixed[first.start..first.start + take]);
                let mut cur = p;
                let mut complete = true;
                while buf.len() < data_len {
                    cur = next_page(cur);
                    if cur == p || !page_ok[cur] {
                        complete = false;
                        break;
                    }
                    let area = &fixed[cur * page_size + 0x40..(cur + 1) * page_size];
                    let need = data_len - buf.len();
                    buf.extend_from_slice(&area[..need.min(area.len())]);
                }
                if !complete {
                    lf.truncated += 1;
                } else if let Some(op) = decode(&buf, lsn, file_off, h) {
                    found.entry(lsn).or_insert(op);
                }
                let total = (0x30 + data_len + 7) & !7;
                if pos + total >= end {
                    break;
                }
                pos += total;
                continue;
            }
            pos += 8;
        }
    }
    lf.ops = found.into_values().collect();
    Ok(lf)
}

/// The NTFS log record inside one LFS record's client data. `h` is the LFS header (for the LSN chain fields).
fn decode(d: &[u8], lsn: u64, file_offset: u64, h: &[u8]) -> Option<Op> {
    let redo_op = u16_at(d, 0)?;
    let undo_op = u16_at(d, 2)?;
    let (redo_off, redo_len, undo_off, undo_len) = (u16_at(d, 4)? as usize, u16_at(d, 6)? as usize, u16_at(d, 8)? as usize, u16_at(d, 10)? as usize);
    let lcn_count = u16_at(d, 0x0E)? as usize;
    let mut lcns = Vec::new();
    for i in 0..lcn_count.min(64) {
        lcns.push(u64_at(d, 0x20 + i * 8)?);
    }
    let slice = |o: usize, l: usize| -> Vec<u8> { if l == 0 { Vec::new() } else { d.get(o..o + l).map(|s| s.to_vec()).unwrap_or_default() } };
    Some(Op {
        lsn,
        prev_lsn: u64_at(h, 8)?,
        undo_next_lsn: u64_at(h, 0x10)?,
        transaction: u32_at(h, 0x24)?,
        record_type: u32_at(h, 0x20)?,
        redo_op,
        undo_op,
        redo: slice(redo_off, redo_len),
        undo: slice(undo_off, undo_len),
        target_attribute: u16_at(d, 0x0C)?,
        record_offset: u16_at(d, 0x10)?,
        attribute_offset: u16_at(d, 0x12)?,
        cluster_index: u16_at(d, 0x14)?,
        target_vcn: u64_at(d, 0x18)?,
        lcns,
        file_offset,
    })
}

/// A `$FILE_NAME` value: the name, its folder and the four times, as found in a file record or an index entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameInfo {
    pub parent_record: u64,
    pub parent_seq: u16,
    pub name: String,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32 and DOS.
    pub namespace: u8,
    /// Unix seconds (None when the FILETIME is zero or out of range): created, modified, MFT changed, accessed.
    pub times: [Option<i64>; 4],
    pub allocated: u64,
    pub size: u64,
    pub flags: u32,
}

fn filetime(v: u64) -> Option<i64> {
    (v != 0).then(|| (v / 10_000_000) as i64 - 11_644_473_600).filter(|t| (0..=4_102_444_800).contains(t))
}

/// Decode a `$FILE_NAME` value (parent reference, times, sizes, flags, name).
pub fn parse_name(b: &[u8]) -> Option<NameInfo> {
    if b.len() < 0x42 {
        return None;
    }
    let pref = u64_at(b, 0)?;
    let len = *b.get(0x40)? as usize;
    let raw = b.get(0x42..0x42 + len * 2)?;
    if len == 0 {
        return None;
    }
    let u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(NameInfo {
        parent_record: pref & 0x0000_FFFF_FFFF_FFFF,
        parent_seq: (pref >> 48) as u16,
        name: String::from_utf16_lossy(&u),
        namespace: b[0x41],
        times: [filetime(u64_at(b, 8)?), filetime(u64_at(b, 0x10)?), filetime(u64_at(b, 0x18)?), filetime(u64_at(b, 0x20)?)],
        allocated: u64_at(b, 0x28)?,
        size: u64_at(b, 0x30)?,
        flags: u32_at(b, 0x38)?,
    })
}

/// A file record (MFT entry) as it appears in the log.
#[derive(Debug, Clone, Default)]
pub struct RecordInfo {
    pub record: u64,
    pub seq: u16,
    pub in_use: bool,
    pub directory: bool,
    /// Base record's number when this is an extension record (0 otherwise).
    pub base: u64,
    pub names: Vec<NameInfo>,
    /// `$STANDARD_INFORMATION` times: created, modified, MFT changed, accessed.
    pub si_times: [Option<i64>; 4],
    /// Size of the unnamed `$DATA` stream, when the record holds its header.
    pub data_size: Option<u64>,
    /// Names of alternate data streams found in the record.
    pub streams: Vec<String>,
}

/// Decode an MFT record (`FILE`), applying fix-ups if the sector ends still carry the update sequence number.
pub fn parse_record(rec: &[u8]) -> Option<RecordInfo> {
    if rec.len() < 0x30 || &rec[..4] != b"FILE" {
        return None;
    }
    let mut r = rec.to_vec();
    if let (Some(ofs), Some(count)) = (u16_at(&r, 4), u16_at(&r, 6)) {
        let (ofs, count) = (ofs as usize, count as usize);
        if count >= 2 && ofs + count * 2 <= r.len() {
            let usn = [r[ofs], r[ofs + 1]];
            for i in 1..count {
                let end = i * 512;
                if end <= r.len() && r[end - 2..end] == usn {
                    r[end - 2] = r[ofs + i * 2];
                    r[end - 1] = r[ofs + i * 2 + 1];
                }
            }
        }
    }
    let flags = u16_at(&r, 0x16)?;
    let mut info = RecordInfo { seq: u16_at(&r, 0x10)?, in_use: flags & 1 != 0, directory: flags & 2 != 0, base: u64_at(&r, 0x20)? & 0x0000_FFFF_FFFF_FFFF, record: u32_at(&r, 0x2C).unwrap_or(0) as u64, ..Default::default() };
    let mut off = u16_at(&r, 0x14)? as usize;
    let used = (u32_at(&r, 0x18)? as usize).min(r.len());
    while off + 0x18 <= used {
        let ty = u32_at(&r, off)?;
        if ty == 0xFFFF_FFFF {
            break;
        }
        let len = u32_at(&r, off + 4)? as usize;
        if len < 0x18 || off + len > r.len() {
            break;
        }
        let nonres = r[off + 8] != 0;
        let name_len = r[off + 9] as usize;
        let name_off = u16_at(&r, off + 0x0A)? as usize;
        let attr_name = if name_len > 0 {
            r.get(off + name_off..off + name_off + name_len * 2).map(|raw| String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())).unwrap_or_default()
        } else {
            String::new()
        };
        if !nonres {
            let vlen = u32_at(&r, off + 0x10)? as usize;
            let voff = u16_at(&r, off + 0x14)? as usize;
            if let Some(v) = r.get(off + voff..off + voff + vlen) {
                match ty {
                    0x10 if v.len() >= 0x20 => info.si_times = [filetime(u64_at(v, 0)?), filetime(u64_at(v, 8)?), filetime(u64_at(v, 0x10)?), filetime(u64_at(v, 0x18)?)],
                    0x30 => {
                        if let Some(n) = parse_name(v) {
                            info.names.push(n);
                        }
                    }
                    0x80 if attr_name.is_empty() => info.data_size = Some(vlen as u64),
                    _ => {}
                }
            }
        } else if ty == 0x80 {
            if attr_name.is_empty() {
                info.data_size = u64_at(&r, off + 0x30);
            }
        }
        if ty == 0x80 && !attr_name.is_empty() {
            info.streams.push(attr_name);
        }
        off += len;
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(parse(&vec![0u8; 0x8000]).is_err());
        assert!(parse(b"RSTR").is_err());
    }
}
