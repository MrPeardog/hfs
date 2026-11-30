//! Zone.Identifier streams ("Mark of the Web"). Windows and the browsers add this alternate data stream to a file
//! that came from outside the computer:
//!
//! ```text
//! [ZoneTransfer]
//! ZoneId=3
//! ReferrerUrl=https://example.com/downloads
//! HostUrl=https://example.com/files/setup.exe
//! ```
//!
//! `collect` reads that stream for every file of a volume that has one and stores what it says in `zone_ids`.

use std::io::{self, Write};

use rusqlite::params;

use crate::ops::{check_cancel, open_image, pick_volume, Progress};
use crate::{Case, Error, Result};

/// What one Zone.Identifier stream says.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ZoneInfo {
    pub zone: Option<i64>,
    pub referrer: Option<String>,
    pub host_url: Option<String>,
    /// The stream's text as read (kept so nothing it said is lost).
    pub raw: String,
}

/// The name of the zone a `ZoneId` number stands for.
pub fn zone_name(zone: i64) -> &'static str {
    match zone {
        0 => "My Computer",
        1 => "Local intranet",
        2 => "Trusted sites",
        3 => "Internet",
        4 => "Restricted sites",
        _ => "Unknown zone",
    }
}

/// Text of a stream: UTF-8, or UTF-16 when it starts with a byte-order mark.
fn stream_text(b: &[u8]) -> String {
    if b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF]) {
        let le = b[0] == 0xFF;
        let u: Vec<u16> = b[2..].chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        return String::from_utf16_lossy(&u);
    }
    String::from_utf8_lossy(b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b)).into_owned()
}

/// Read the `[ZoneTransfer]` text of a stream. `None` when it has no `ZoneId`, `ReferrerUrl` or `HostUrl` at all.
pub fn parse(bytes: &[u8]) -> Option<ZoneInfo> {
    let raw = stream_text(bytes);
    let mut info = ZoneInfo { raw: raw.trim().to_string(), ..Default::default() };
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "zoneid" => info.zone = v.parse().ok(),
            "referrerurl" if !v.is_empty() => info.referrer = Some(v.to_string()),
            "hosturl" if !v.is_empty() => info.host_url = Some(v.to_string()),
            _ => {}
        }
    }
    (info.zone.is_some() || info.referrer.is_some() || info.host_url.is_some()).then_some(info)
}

/// How a stored result reads in a list: `Internet`, or `Internet - https://host/...` when a URL was recorded.
pub fn summary(zone: Option<i64>, referrer: Option<&str>, host_url: Option<&str>) -> String {
    let z = zone.map(zone_name).unwrap_or("");
    match host_url.or(referrer) {
        Some(u) if z.is_empty() => u.to_string(),
        Some(u) => format!("{z} - {u}"),
        None => z.to_string(),
    }
}

struct Capped(Vec<u8>);

impl Write for Capped {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let room = (64 * 1024usize).saturating_sub(self.0.len());
        self.0.extend_from_slice(&b[..b.len().min(room)]);
        Ok(b.len()) // anything beyond 64 KiB is not a Zone.Identifier; ignore it
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Where a Recycle Bin item came from: `C:\Users\a\Downloads\x.zip` -> folder `Users/a/Downloads`, name `x.zip`
/// (the drive letter is dropped; a volume holds one drive).
pub fn original_location(win_path: &str) -> Option<(String, String)> {
    let p = win_path.trim().replace('\\', "/");
    let p = match p.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &p[2..],
        _ => p.as_str(),
    };
    let p = p.trim_matches('/');
    let (dir, name) = p.rsplit_once('/').unwrap_or(("", p));
    (!name.is_empty()).then(|| (dir.to_string(), name.to_string()))
}

struct BinFile {
    id: i64,
    record: u64,
    deleted: bool,
}

/// Pair every `$Recycle.Bin\<SID>\$I<x>` with its `$R<x>` and store where the item was deleted from.
fn collect_recycle_origins(case: &mut Case, volume_id: i64, fs: &dyn hfs_fs::FileSystem) -> Result<usize> {
    // (sid, rest of the name) -> ($I files, $R files)
    let mut pairs: std::collections::BTreeMap<(String, String), (Vec<BinFile>, Vec<BinFile>)> = Default::default();
    {
        let mut st = case.conn.prepare("SELECT id, record, path, is_dir, deleted FROM files WHERE volume_id = ? AND path >= '$Recycle.Bin/' AND path < '$Recycle.Bin0' COLLATE NOCASE")?;
        let rows = st.query_map([volume_id], |r| Ok((BinFile { id: r.get(0)?, record: r.get::<_, i64>(1)? as u64, deleted: r.get::<_, i64>(4)? != 0 }, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0)))?;
        for row in rows {
            let (f, path, is_dir) = row?;
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() != 3 {
                continue;
            }
            let (kind, rest) = match parts[2].get(..2) {
                Some(k) if k.eq_ignore_ascii_case("$I") && !is_dir => ('i', parts[2][2..].to_lowercase()),
                Some(k) if k.eq_ignore_ascii_case("$R") => ('r', parts[2][2..].to_lowercase()),
                _ => continue,
            };
            let slot = pairs.entry((parts[1].to_lowercase(), rest)).or_default();
            if kind == 'i' {
                slot.0.push(f);
            } else {
                slot.1.push(f);
            }
        }
    }
    case.conn.execute("DELETE FROM recycle_origin WHERE file_id IN (SELECT id FROM files WHERE volume_id = ?)", [volume_id])?;
    let tx = case.conn.transaction()?;
    let mut n = 0;
    {
        let mut ins = tx.prepare("INSERT OR REPLACE INTO recycle_origin(file_id, i_file_id, orig_path, orig_dir, orig_name, deleted_at, orig_size) VALUES (?, ?, ?, ?, ?, ?, ?)")?;
        for (_, (is, rs)) in pairs {
            // A live $R wins over deleted ones; a live $I over deleted ones.
            let Some(r) = rs.iter().find(|r| !r.deleted).or(rs.first()) else { continue };
            let mut order: Vec<&BinFile> = is.iter().collect();
            order.sort_by_key(|i| i.deleted);
            for i in order {
                let mut data = Vec::new();
                if fs.copy_to(i.record, &mut data).is_err() && data.is_empty() {
                    continue;
                }
                let Ok(info) = hfs_analyze::recyclebin::parse_i(&data) else { continue };
                let Some((dir, name)) = original_location(&info.path) else { continue };
                ins.execute(params![r.id, i.id, info.path, dir, name, info.deleted, info.size as i64])?;
                n += 1;
                break;
            }
        }
    }
    tx.commit()?;
    Ok(n)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ZoneReport {
    pub streams_read: usize,
    pub with_zone: usize,
    /// Recycle Bin items whose original folder was found.
    pub recycled: usize,
}

/// Read the Zone.Identifier streams and the Recycle Bin origins of the chosen volumes `(evidence id, partition)`,
/// replacing what was stored for them.
pub fn collect(case: &mut Case, targets: &[(i64, usize)], progress: &mut dyn FnMut(Progress)) -> Result<ZoneReport> {
    if targets.is_empty() {
        return crate::other("no volumes chosen");
    }
    let mut report = ZoneReport::default();
    for (evidence_id, part) in targets {
        let row = case.evidence_by_id(*evidence_id)?;
        let vol = pick_volume(case, *evidence_id, Some(*part))?;
        progress(Progress::Note(&format!("downloaded-from and Recycle Bin origins of {} partition {}", row.label, vol.idx)));
        let wanted: Vec<(i64, u64)> = {
            let mut st = case.conn.prepare("SELECT f.id, f.record FROM streams s JOIN files f ON f.id = s.file_id WHERE f.volume_id = ? AND s.name = 'Zone.Identifier' ORDER BY f.id")?;
            let rows = st.query_map([vol.id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        case.conn.execute("DELETE FROM zone_ids WHERE file_id IN (SELECT id FROM files WHERE volume_id = ?)", [vol.id])?;
        let ev = open_image(&row)?;
        let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
        let fs = ev.mount(partition)?;
        if !wanted.is_empty() {
            let tx = case.conn.transaction()?;
            {
                let mut ins = tx.prepare("INSERT OR REPLACE INTO zone_ids(file_id, zone, referrer, host_url, raw) VALUES (?, ?, ?, ?, ?)")?;
                for (i, (id, record)) in wanted.iter().enumerate() {
                    check_cancel()?;
                    let mut cap = Capped(Vec::new());
                    report.streams_read += 1;
                    if fs.copy_stream_to(*record, "Zone.Identifier", &mut cap).is_err() && cap.0.is_empty() {
                        continue; // unreadable (damaged or overwritten): no row
                    }
                    if let Some(z) = parse(&cap.0) {
                        ins.execute(params![id, z.zone, z.referrer, z.host_url, z.raw])?;
                        report.with_zone += 1;
                    }
                    if i % 200 == 0 {
                        progress(Progress::Scanning { done: i, total: wanted.len() });
                    }
                }
            }
            tx.commit()?;
        }
        report.recycled += collect_recycle_origins(case, vol.id, fs.as_ref())?;
        case.set_meta(&format!("zone_run_{}", vol.id), &crate::now_utc())?;
    }
    case.log("zone-ids", &format!("{} Zone.Identifier stream(s) read, {} with a zone; {} Recycle Bin item(s) traced to their folder", report.streams_read, report.with_zone, report.recycled))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_zone_and_the_urls() {
        let z = parse(b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/page\r\nHostUrl=https://a.example/f.zip\r\n").unwrap();
        assert_eq!((z.zone, z.referrer.as_deref(), z.host_url.as_deref()), (Some(3), Some("https://a.example/page"), Some("https://a.example/f.zip")));
        assert_eq!(summary(z.zone, z.referrer.as_deref(), z.host_url.as_deref()), "Internet - https://a.example/f.zip");
    }

    #[test]
    fn a_bare_zone_and_utf16_text_both_read() {
        let z = parse(b"[ZoneTransfer]\nZoneId=3\n").unwrap();
        assert_eq!(summary(z.zone, None, None), "Internet");
        let mut u: Vec<u8> = vec![0xFF, 0xFE];
        for c in "[ZoneTransfer]\r\nZoneId=3\r\n".encode_utf16() {
            u.extend_from_slice(&c.to_le_bytes());
        }
        assert_eq!(parse(&u).unwrap().zone, Some(3));
    }

    #[test]
    fn a_recycled_files_original_folder_comes_from_its_path() {
        assert_eq!(original_location(r"C:\Users\a\Downloads\x.zip"), Some(("Users/a/Downloads".into(), "x.zip".into())));
        assert_eq!(original_location(r"D:\top.txt"), Some(("".into(), "top.txt".into())));
        assert_eq!(original_location(""), None);
    }

    #[test]
    fn text_without_zone_information_is_not_a_result() {
        assert!(parse(b"hello").is_none());
        assert!(parse(b"").is_none());
    }
}
