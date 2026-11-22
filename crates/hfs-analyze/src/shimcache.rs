//! ShimCache (the Application Compatibility Cache): `SYSTEM\ControlSet00x\Control\Session Manager\AppCompatCache`,
//! value `AppCompatCache`. Windows keeps the paths of programs (and other files Explorer or the loader looked at)
//! with each file's last-modified time, newest first. The list is written to the registry at shutdown, so it
//! says a file was *present and looked at*, not that it ran, and the time is the file's own modified time as it
//! was when Windows cached it, not when it was seen. If the file was replaced afterwards the entry keeps the old
//! time (checked on a clean install: every entry whose file now has a different modified time has a later one on
//! disk, none an earlier one).
//!
//! Supported: the Windows 10 and 11 format (header of 0x30 or 0x34 bytes, then `10ts` entries). Older formats
//! (Windows 7 `0xBADC0FEE`, 8/8.1) are recognised and reported as unsupported rather than guessed at.

use crate::registry::filetime_to_unix;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimEntry {
    /// 0 is the most recently added entry.
    pub position: usize,
    pub path: String,
    /// The file's last-modified time (UTC), if the entry has one.
    pub modified: Option<i64>,
}

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}

/// Parse the value's bytes. `Err` says why the format is not read.
pub fn parse(data: &[u8]) -> Result<Vec<ShimEntry>, String> {
    if data.len() < 4 {
        return Err("empty".into());
    }
    let head = u32::from_le_bytes(data[..4].try_into().unwrap());
    match head {
        0x30 | 0x34 => {}
        0xBADC_0FEE => return Err("Windows 7 format (0xBADC0FEE) is not read yet".into()),
        0xBADC_0FED => return Err("Windows XP/2003 format (0xBADC0FED) is not read yet".into()),
        _ => {
            if data.get(0x80..0x84).is_some_and(|s| s == b"00ts" || s == b"10ts") {
                return Err("Windows 8/8.1 format is not read yet".into());
            }
            return Err(format!("unknown format (first bytes {head:#x})"));
        }
    }
    let mut out = Vec::new();
    let mut p = head as usize;
    while p + 12 <= data.len() && &data[p..p + 4] == b"10ts" {
        let size = u32::from_le_bytes(data[p + 8..p + 12].try_into().unwrap()) as usize;
        let body_start = p + 12;
        let Some(end) = body_start.checked_add(size).filter(|&e| e <= data.len()) else { break };
        let body = &data[body_start..end];
        let plen = body.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).unwrap_or(0);
        let Some(path) = body.get(2..2 + plen) else { break };
        let modified = body.get(2 + plen..10 + plen).and_then(|b| filetime_to_unix(u64::from_le_bytes(b.try_into().unwrap())));
        out.push(ShimEntry { position: out.len(), path: utf16(path), modified });
        p = end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, ft: u64) -> Vec<u8> {
        let pb: Vec<u8> = path.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut body = (pb.len() as u16).to_le_bytes().to_vec();
        body.extend(&pb);
        body.extend(ft.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        let mut e = b"10ts".to_vec();
        e.extend([1, 2, 3, 4]);
        e.extend((body.len() as u32).to_le_bytes());
        e.extend(body);
        e
    }

    #[test]
    fn windows_10_entries_in_order() {
        let mut v = vec![0u8; 0x34];
        v[..4].copy_from_slice(&0x34u32.to_le_bytes());
        // 2020-01-01 00:00:00 UTC
        let ft = (1_577_836_800u64 + 11_644_473_600) * 10_000_000;
        v.extend(entry("C:\\Windows\\System32\\cmd.exe", ft));
        v.extend(entry("C:\\Users\\a\\x.exe", 0));
        let e = parse(&v).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].position, e[0].path.as_str(), e[0].modified), (0, "C:\\Windows\\System32\\cmd.exe", Some(1_577_836_800)));
        assert_eq!((e[1].position, e[1].path.as_str(), e[1].modified), (1, "C:\\Users\\a\\x.exe", None));
    }

    #[test]
    fn old_and_damaged() {
        assert!(parse(&0xBADC_0FEEu32.to_le_bytes()).unwrap_err().contains("Windows 7"));
        assert!(parse(&[]).is_err());
        // An entry that claims more bytes than exist ends the list quietly.
        let mut v = vec![0u8; 0x30];
        v[..4].copy_from_slice(&0x30u32.to_le_bytes());
        v.extend(b"10ts");
        v.extend([0; 4]);
        v.extend(0xFFFF_FFFFu32.to_le_bytes());
        assert!(parse(&v).unwrap().is_empty());
    }
}
