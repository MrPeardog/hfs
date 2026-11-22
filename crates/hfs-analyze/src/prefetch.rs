//! Windows Prefetch files (`*.pf`): which program ran, how many times, when, and which files and volumes it touched.
//!
//! Versions 17 (XP/2003), 23 (Vista/7), 26 (8.1) and 30/31 (Windows 10 and 11) are read. Windows 10 and 11 files are
//! compressed (an 8-byte `MAM` header, then one XPRESS Huffman stream); this module reads the *decompressed* bytes,
//! so the caller decompresses first (`hfs_fs::wof::xpress_huffman_prefetch`; see [`mam_size`]). Times are UTC.
//! Versions 26 and later keep the eight most recent runs, older ones only the last.
//!
//! Layout (offsets in the decompressed file): 0 version, 4 `SCCA`, 0x10 executable name (UTF-16, 30 characters),
//! 0x4C path hash, 0x54 nine u32s describing the metrics array, trace chains, file-name strings, and volume records.

use crate::registry::filetime_to_unix;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfVolume {
    pub device_path: String,
    pub created: Option<i64>,
    pub serial: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefetch {
    pub version: u32,
    /// Executable name as Windows recorded it (upper case, at most 29 characters).
    pub executable: String,
    pub path_hash: u32,
    pub run_count: u32,
    /// Last run times, newest first as stored (Unix seconds); one for versions before 26, up to eight after.
    pub last_runs: Vec<i64>,
    pub volumes: Vec<PfVolume>,
    /// Every file and folder the program touched in its first ten seconds (device paths).
    pub files: Vec<String>,
    /// Size of the decompressed file.
    pub size: usize,
}

/// (offset of the first last-run time, how many of them, offset of the run count, size of one volume record)
fn layout(version: u32) -> Option<(usize, usize, usize, usize)> {
    Some(match version {
        17 => (0x78, 1, 0x90, 0x28),
        23 => (0x80, 1, 0x98, 0x68),
        26 => (0x80, 8, 0xD0, 0x68),
        30 | 31 => (0x80, 8, 0xC8, 0x60),
        _ => return None,
    })
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

fn utf16(b: &[u8], o: usize, chars: usize) -> Option<String> {
    let end = o.checked_add(chars.checked_mul(2)?)?;
    let s = b.get(o..end)?;
    let u: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    Some(String::from_utf16_lossy(&u))
}

/// If `raw` is a compressed (`MAM`) Prefetch file, the size it decompresses to.
pub fn mam_size(raw: &[u8]) -> Option<usize> {
    (raw.len() >= 8 && &raw[..3] == b"MAM").then(|| u32_at(raw, 4).unwrap_or(0) as usize)
}

/// Read a decompressed Prefetch file. `Err` says why it is not one.
pub fn parse(data: &[u8]) -> Result<Prefetch, String> {
    if data.len() < 0x98 || &data[4..8] != b"SCCA" {
        return Err("not a Prefetch file (no SCCA signature)".into());
    }
    let version = u32_at(data, 0).unwrap_or(0);
    let (first_run, n_runs, count_at, vol_size) = layout(version).ok_or_else(|| format!("unsupported Prefetch version {version}"))?;
    let executable = utf16(data, 0x10, 30).unwrap_or_default();
    let path_hash = u32_at(data, 0x4C).unwrap_or(0);
    let h = |i: usize| u32_at(data, 0x54 + 4 * i).unwrap_or(0) as usize;
    let (metrics_off, metrics_n, names_off, vols_off, vols_n) = (h(0), h(1), h(4), h(6), h(7));

    let last_runs: Vec<i64> = (0..n_runs).filter_map(|i| u64_at(data, first_run + 8 * i).and_then(filetime_to_unix)).collect();
    let mut run_count = u32_at(data, count_at).unwrap_or(0);
    if version >= 30 && !(run_count != 0 && run_count as usize >= last_runs.len()) {
        // A later Windows 10 build moved the counter eight bytes on.
        if let Some(alt) = u32_at(data, count_at + 8) {
            if alt != 0 && alt as usize >= last_runs.len() {
                run_count = alt;
            }
        }
    }

    // Each metrics record points at a name in the strings area.
    let (entry, name_field) = if version == 17 { (20usize, 4usize) } else { (32, 12) };
    let mut files = Vec::new();
    for i in 0..metrics_n.min(100_000) {
        let at = metrics_off + i * entry;
        if at + entry > data.len() {
            break;
        }
        let (Some(o), Some(n)) = (u32_at(data, at + name_field), u32_at(data, at + name_field + 4)) else { break };
        if let Some(s) = utf16(data, names_off + o as usize, n as usize) {
            files.push(s);
        }
    }

    let mut volumes = Vec::new();
    for i in 0..vols_n.min(64) {
        let at = vols_off + i * vol_size;
        if at + 20 > data.len() {
            break;
        }
        let (Some(p_off), Some(p_len), Some(created), Some(serial)) = (u32_at(data, at), u32_at(data, at + 4), u64_at(data, at + 8), u32_at(data, at + 16)) else { break };
        if let Some(device_path) = utf16(data, vols_off + p_off as usize, p_len as usize) {
            volumes.push(PfVolume { device_path, created: filetime_to_unix(created), serial });
        }
    }
    Ok(Prefetch { version, executable, path_hash, run_count, last_runs, volumes, files, size: data.len() })
}

impl Prefetch {
    /// The full device path of the program itself: the touched file whose name is the executable's.
    pub fn program_path(&self) -> Option<&str> {
        let want = self.executable.to_lowercase();
        self.files.iter().find(|f| f.rsplit('\\').next().map(|l| l.to_lowercase() == want).unwrap_or(false)).map(String::as_str)
    }
}

/// Windows 10 and later name a volume as `\VOLUME{guid}-serial\...`; a file path from a Prefetch list with that
/// prefix replaced by a drive letter is not knowable here, so only the `\VOLUME{...}` part is cut off to give the
/// path from the volume's root (for matching against the file listing).
pub fn path_on_volume(device_path: &str) -> String {
    let lc = device_path.to_lowercase();
    if lc.starts_with("\\volume{") {
        if let Some(i) = device_path[1..].find('\\') {
            return device_path[i + 1..].to_string();
        }
    }
    device_path.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }
    const FT: u64 = 132_000_000_000_000_000; // 2019-ish

    /// A version 30 file: two touched files and one volume.
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        put32(&mut b, 0, 30);
        b[4..8].copy_from_slice(b"SCCA");
        let n = wide("NOTEPAD.EXE");
        b[0x10..0x10 + n.len()].copy_from_slice(&n);
        put32(&mut b, 0x4C, 0xDEADBEEF);
        // metrics at 0x100 (2 records of 32), names at 0x200, volumes at 0x300
        put32(&mut b, 0x54, 0x100);
        put32(&mut b, 0x58, 2);
        put32(&mut b, 0x54 + 16, 0x200);
        put32(&mut b, 0x54 + 24, 0x300);
        put32(&mut b, 0x54 + 28, 1);
        put64(&mut b, 0x80, FT + 20_000_000);
        put64(&mut b, 0x88, FT);
        put32(&mut b, 0xC8, 7);
        let f1 = wide("\\VOLUME{abc}\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE");
        let f2 = wide("\\VOLUME{abc}\\WINDOWS\\SYSTEM32\\NTDLL.DLL");
        b[0x200..0x200 + f1.len()].copy_from_slice(&f1);
        let o2 = f1.len() + 2;
        b[0x200 + o2..0x200 + o2 + f2.len()].copy_from_slice(&f2);
        put32(&mut b, 0x100 + 12, 0);
        put32(&mut b, 0x100 + 16, (f1.len() / 2) as u32);
        put32(&mut b, 0x120 + 12, o2 as u32);
        put32(&mut b, 0x120 + 16, (f2.len() / 2) as u32);
        let v = wide("\\VOLUME{abc}");
        put32(&mut b, 0x300, 0x60);
        put32(&mut b, 0x304, (v.len() / 2) as u32);
        put64(&mut b, 0x308, FT);
        put32(&mut b, 0x310, 0x1234ABCD);
        b[0x300 + 0x60..0x300 + 0x60 + v.len()].copy_from_slice(&v);
        b
    }

    #[test]
    fn a_version_30_file_gives_name_runs_files_and_volumes() {
        let p = parse(&sample()).unwrap();
        assert_eq!((p.version, p.executable.as_str(), p.path_hash, p.run_count), (30, "NOTEPAD.EXE", 0xDEADBEEF, 7));
        assert_eq!(p.last_runs.len(), 2);
        assert_eq!(p.last_runs[0] - p.last_runs[1], 2);
        assert_eq!(p.files.len(), 2);
        assert_eq!(p.program_path(), Some("\\VOLUME{abc}\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE"));
        assert_eq!(path_on_volume(p.program_path().unwrap()), "\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE");
        assert_eq!(p.volumes.len(), 1);
        assert_eq!(p.volumes[0].device_path, "\\VOLUME{abc}");
        assert_eq!(p.volumes[0].serial, 0x1234ABCD);
    }

    #[test]
    fn damaged_or_foreign_files_are_refused_and_mam_is_recognised() {
        assert!(parse(&[0u8; 200]).is_err());
        let mut b = sample();
        put32(&mut b, 0, 99);
        assert!(parse(&b).unwrap_err().contains("unsupported"));
        assert_eq!(mam_size(b"MAM\x04\x10\x00\x00\x00rest"), Some(16));
        assert_eq!(mam_size(b"SCCA"), None);
        // a truncated file with a good header never panics
        let s = sample();
        for cut in [0x98usize, 0x120, 0x250] {
            let _ = parse(&s[..cut]);
        }
    }
}
