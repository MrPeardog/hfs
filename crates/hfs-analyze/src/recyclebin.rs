//! Recycle Bin `$I` files (Windows Vista and later). When a file is deleted through Explorer, Windows moves it to
//! `$Recycle.Bin\<SID>\$R<random><ext>` and writes `$I<random><ext>` beside it with what the bin needs to restore
//! it: the original path, the original size and the deletion time (FILETIME, UTC).
//!
//! Two layouts: version 1 (Vista to 8.1) is 544 bytes with the path in a fixed 260-character field; version 2
//! (Windows 10 and later) stores the path length (in characters, with the final NUL) and then only that many.

use crate::registry::filetime_to_unix;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleInfo {
    pub version: u64,
    /// Size of the file (or, for a folder, the total of its files) when it was deleted.
    pub size: u64,
    /// Deletion time, Unix seconds (UTC).
    pub deleted: Option<i64>,
    /// Path the item had before it was deleted.
    pub path: String,
}

fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    b.get(i..i + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()))
}

fn utf16_z(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

/// Read a `$I` file. `Err` says why it is not one (too short, unknown version).
pub fn parse_i(data: &[u8]) -> Result<RecycleInfo, String> {
    let version = u64_at(data, 0).ok_or("shorter than the 24-byte header")?;
    let size = u64_at(data, 8).ok_or("shorter than the 24-byte header")?;
    let ft = u64_at(data, 16).ok_or("shorter than the 24-byte header")?;
    let deleted = filetime_to_unix(ft);
    let path = match version {
        1 => utf16_z(data.get(24..).unwrap_or(&[])),
        2 => {
            let n = data.get(24..28).map(|b| u32::from_le_bytes(b.try_into().unwrap())).ok_or("version 2 file without a path length")? as usize;
            // The count includes the NUL; a count larger than the data is a damaged file, read what is there.
            let bytes = data.get(28..).unwrap_or(&[]);
            utf16_z(&bytes[..bytes.len().min(n.saturating_mul(2))])
        }
        v => return Err(format!("unknown $I version {v}")),
    };
    Ok(RecycleInfo { version, size, deleted, path })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(version: u64, size: u64, unix: i64) -> Vec<u8> {
        let mut v = version.to_le_bytes().to_vec();
        v.extend(size.to_le_bytes());
        v.extend(((unix as u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        v
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain(std::iter::once(0)).flat_map(|c| c.to_le_bytes()).collect()
    }

    #[test]
    fn version_2_and_version_1() {
        let mut v2 = head(2, 48095, 1_573_592_767);
        let p = "C:\\Users\\a\\Desktop\\Pictures\\x.jpg";
        v2.extend(((p.encode_utf16().count() + 1) as u32).to_le_bytes());
        v2.extend(wide(p));
        let i = parse_i(&v2).unwrap();
        assert_eq!((i.version, i.size, i.deleted, i.path.as_str()), (2, 48095, Some(1_573_592_767), p));

        let mut v1 = head(1, 7, 1_573_592_767);
        let mut field = wide("D:\\old.txt");
        field.resize(520, 0);
        v1.extend(field);
        assert_eq!(parse_i(&v1).unwrap().path, "D:\\old.txt");
    }

    #[test]
    fn damaged_files() {
        assert!(parse_i(&[]).is_err());
        assert!(parse_i(&head(9, 0, 0)).unwrap_err().contains("unknown"));
        // A path length far larger than the data reads what is there; zeroed or short data never panics.
        let mut v = head(2, 1, 0);
        v.extend(u32::MAX.to_le_bytes());
        v.extend(wide("C:\\a"));
        assert_eq!(parse_i(&v).unwrap().path, "C:\\a");
        assert!(parse_i(&head(2, 1, 0)).is_err());
        assert_eq!(parse_i(&vec![0u8; 40]).unwrap_err(), "unknown $I version 0");
    }
}
