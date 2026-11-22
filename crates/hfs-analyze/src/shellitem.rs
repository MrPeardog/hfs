//! Windows shell items ("PIDLs"): the little records Explorer stores in the registry (ShellBags, OpenSavePidlMRU,
//! RecentDocs, ...) to name a folder or file. A list of them is an ID list: `[u16 size][bytes]` repeated, ended by
//! a size of 0. Each item is one step of a path: a root folder (GUID), a volume, a folder or file entry (name, DOS
//! times, and in an extension block the long name and the NTFS file reference), or a network location.
//!
//! Layout follows the public libyal "Windows Shell Item format" description. Anything not understood is kept as
//! an `Other` item with its type byte, so a path never silently loses a step.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Root,
    Volume,
    Folder,
    File,
    Network,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellItem {
    pub kind: ItemKind,
    /// Class byte (e.g. 0x31 folder, 0x32 file, 0x1F root, 0x2F volume).
    pub class: u8,
    /// What the step is called in a path: long name if the item has one, else the short name.
    pub name: String,
    /// 8.3 / primary name as stored in the item (empty for roots).
    pub short_name: String,
    pub size: Option<u32>,
    /// MS-DOS date/time values: local wall clock of the machine, 2 s resolution, no zone. Returned as if UTC.
    pub modified: Option<i64>,
    pub created: Option<i64>,
    pub accessed: Option<i64>,
    /// NTFS file reference stored in the extension block (Windows 7 and later): (MFT record, sequence).
    pub mft: Option<(u64, u16)>,
}

impl ShellItem {
    fn other(class: u8) -> ShellItem {
        ShellItem { kind: ItemKind::Other, class, name: format!("[item type 0x{class:02X}]"), short_name: String::new(), size: None, modified: None, created: None, accessed: None, mft: None }
    }
}

/// Split an ID list into items (each returned without its 2-byte size). Stops at the terminating 0 size, at the
/// end of the data, or at a size that does not fit.
pub fn split_list(b: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    let mut p = 0usize;
    while p + 2 <= b.len() {
        let size = u16::from_le_bytes([b[p], b[p + 1]]) as usize;
        if size < 3 || p + size > b.len() {
            break;
        }
        v.push(&b[p + 2..p + size]);
        p += size;
    }
    v
}

pub fn parse_list(b: &[u8]) -> Vec<ShellItem> {
    split_list(b).into_iter().map(parse_item).collect()
}

/// Display a list of items as a path: `This PC\C:\Users\x`.
pub fn path_of(items: &[ShellItem]) -> String {
    items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>().join("\\")
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

/// A DOS date/time pair (date first) as seconds since 1970, wall clock read as UTC.
pub fn dos_time(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let (day, month, year) = ((date & 31) as i64, ((date >> 5) & 15) as i64, 1980 + (date >> 9) as i64);
    let (sec, min, hour) = (((time & 31) * 2) as i64, ((time >> 5) & 63) as i64, (time >> 11) as i64);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn dos_at(b: &[u8], i: usize) -> Option<i64> {
    Some(dos_time(u16_at(b, i)?, u16_at(b, i + 2)?)).flatten()
}

fn utf16_z(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

fn ascii_z(b: &[u8]) -> String {
    // The short name is in the system code page; Latin-1 is right for ASCII and close enough for the rest.
    b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` from 16 bytes in Windows (mixed-endian) order.
pub fn guid_text(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        u16::from_le_bytes(b[4..6].try_into().unwrap()),
        u16::from_le_bytes(b[6..8].try_into().unwrap()),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Well-known shell folders by GUID (names as Explorer shows them).
pub fn known_folder(guid: &str) -> Option<&'static str> {
    const T: &[(&str, &str)] = &[
        ("{20D04FE0-3AEA-1069-A2D8-08002B30309D}", "This PC"),
        ("{450D8FBA-AD25-11D0-98A8-0800361B1103}", "My Documents"),
        ("{871C5380-42A0-1069-A2EA-08002B30309D}", "Internet Explorer"),
        ("{645FF040-5081-101B-9F08-00AA002F954E}", "Recycle Bin"),
        ("{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}", "Network"),
        ("{208D2C60-3AEA-1069-A2D7-08002B30309D}", "My Network Places"),
        ("{21EC2020-3AEA-1069-A2DD-08002B30309D}", "Control Panel"),
        ("{26EE0668-A00A-44D7-9371-BEB064C98683}", "Control Panel"),
        ("{59031A47-3F72-44A7-89C5-5595FE6B30EE}", "Users' Files"),
        ("{031E4825-7B94-4DC3-B131-E946B44C8DD5}", "Libraries"),
        ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
        ("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", "Desktop"),
        ("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}", "Documents"),
        ("{679F85CB-0220-4080-B29B-5540CC05AAB6}", "Quick access"),
        ("{018D5C66-4533-4307-9B53-224DE2ED1FE6}", "OneDrive"),
        // The same folders as shown under This PC (Windows 10).
        ("{088E3905-0323-4B02-9826-5D99428E115F}", "Downloads"),
        ("{24AD3AD4-A569-4530-98E1-AB02F9417AA8}", "Pictures"),
        ("{D3162B92-9365-467A-956B-92703ACA08AF}", "Documents"),
        ("{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}", "Music"),
        ("{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}", "Videos"),
        ("{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}", "3D Objects"),
    ];
    T.iter().find(|(g, _)| g.eq_ignore_ascii_case(guid)).map(|(_, n)| *n)
}

/// {5E591A74-DF96-48D3-8D67-1733BCEE28BA} in byte form: marks a delegate item.
const DELEGATE_GUID: [u8; 16] = [0x74, 0x1A, 0x59, 0x5E, 0x96, 0xDF, 0xD3, 0x48, 0x8D, 0x67, 0x17, 0x33, 0xBC, 0xEE, 0x28, 0xBA];

/// Find the 0xBEEF0004 extension block (file/folder entries) inside an item: returns the block from its size field.
fn beef0004(d: &[u8]) -> Option<&[u8]> {
    // The block starts 4 bytes before its signature `04 00 EF BE`.
    let mut i = 4;
    while i + 4 <= d.len() {
        if d[i..i + 4] == [0x04, 0x00, 0xEF, 0xBE] {
            let start = i - 4;
            let size = u16_at(d, start)? as usize;
            if size >= 18 && start + size <= d.len() {
                return Some(&d[start..start + size]);
            }
        }
        i += 1;
    }
    None
}

/// One item (the bytes after its 2-byte size field).
pub fn parse_item(d: &[u8]) -> ShellItem {
    let Some(&class) = d.first() else { return ShellItem::other(0) };
    let mut it = ShellItem::other(class);
    match class {
        // Root folder: sort index, then the folder's GUID.
        0x1F | 0x2E if d.len() >= 18 => {
            let g = guid_text(&d[2..18]);
            it.kind = ItemKind::Root;
            it.name = known_folder(&g).map(str::to_string).unwrap_or_else(|| g.clone());
            // Windows 10 wraps drives and some folders in a "delegate" item: the real item sits at offset 10 and
            // the delegate folder's GUID follows. Use the inner item when there is one.
            if known_folder(&g).is_none() && d.windows(16).any(|w| w == DELEGATE_GUID) {
                let inner = parse_item(&d[10..]);
                if inner.kind != ItemKind::Other && inner.kind != ItemKind::Root {
                    return inner;
                }
            }
        }
        // Volume: the drive name as text ("C:\").
        c if c & 0x70 == 0x20 => {
            let n = ascii_z(&d[1..]);
            it.kind = ItemKind::Volume;
            it.name = n.trim_end_matches('\\').to_string();
        }
        // File or folder entry.
        c if c & 0x70 == 0x30 => {
            // 0x31 folder, 0x32 file; the 0x04 bit marks a UTF-16 short name (0x35, 0x36).
            it.kind = if c & 0x03 == 0x01 { ItemKind::Folder } else { ItemKind::File };
            it.size = u32_at(d, 2);
            it.modified = dos_at(d, 6);
            let short = if c & 0x04 != 0 { utf16_z(d.get(12..).unwrap_or(&[])) } else { ascii_z(d.get(12..).unwrap_or(&[])) };
            it.short_name = short.clone();
            it.name = short;
            if let Some(b) = beef0004(d) {
                let ver = u16_at(b, 2).unwrap_or(0);
                it.created = dos_at(b, 8);
                it.accessed = dos_at(b, 12);
                let name_at = match ver {
                    0..=2 => None,
                    3..=6 => Some(18),
                    7 => Some(38),
                    8 => Some(42),
                    _ => Some(46),
                };
                if ver >= 7 {
                    if let Some(x) = b.get(20..28) {
                        let entry = u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], 0, 0]);
                        let seq = u16::from_le_bytes([x[6], x[7]]);
                        // Sequence 0 is what drives that are not NTFS (FAT, network shares) leave here.
                        if entry != 0 && seq != 0 {
                            it.mft = Some((entry, seq));
                        }
                    }
                }
                if let Some(off) = name_at {
                    let long = utf16_z(b.get(off..).unwrap_or(&[]));
                    if !long.is_empty() {
                        it.name = long;
                    }
                }
            }
        }
        // Network location: flags, then the location text.
        c if c & 0x70 == 0x40 => {
            it.kind = ItemKind::Network;
            it.name = ascii_z(d.get(3..).unwrap_or(&[]));
        }
        _ => {}
    }
    it
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DOS date/time for 2019-11-05 22:14:06.
    fn dos(y: u16, mo: u16, d: u16, h: u16, mi: u16, s: u16) -> [u8; 4] {
        let date = ((y - 1980) << 9) | (mo << 5) | d;
        let time = (h << 11) | (mi << 5) | (s / 2);
        let mut b = [0u8; 4];
        b[..2].copy_from_slice(&date.to_le_bytes());
        b[2..].copy_from_slice(&time.to_le_bytes());
        b
    }

    fn with_size(body: Vec<u8>) -> Vec<u8> {
        let mut v = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        v.extend(body);
        v
    }

    #[test]
    fn dos_times() {
        assert_eq!(dos_time(0, 0), None);
        let b = dos(2019, 11, 5, 22, 14, 6);
        assert_eq!(dos_time(u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]])), Some(1_572_992_046));
    }

    #[test]
    fn root_volume_folder_and_extension_block() {
        // Root: This PC.
        let mut root = vec![0x1F, 0x50];
        root.extend([0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D]);
        // Volume C:\
        let mut vol = vec![0x2F];
        vol.extend(b"C:\\");
        vol.extend(vec![0u8; 19]);
        // Folder "Users" with a long name "Users Long" and MFT 0x1234 / seq 7 in a version 8 extension block.
        let mut f = vec![0x31, 0x00];
        f.extend(0u32.to_le_bytes());
        f.extend(dos(2020, 1, 2, 3, 4, 6));
        f.extend(0x10u16.to_le_bytes());
        f.extend(b"USERS\0");
        if f.len() % 2 == 1 {
            f.push(0);
        }
        let mut blk = Vec::new();
        blk.extend(0u16.to_le_bytes()); // size, patched below
        blk.extend(8u16.to_le_bytes());
        blk.extend([0x04, 0x00, 0xEF, 0xBE]);
        blk.extend(dos(2019, 5, 6, 7, 8, 10));
        blk.extend(dos(2021, 9, 10, 11, 12, 14));
        blk.extend([0u8; 4]); // 16..20
        blk.extend([0x34, 0x12, 0, 0, 0, 0, 7, 0]); // file reference at 20
        blk.extend([0u8; 14]); // 28..42
        blk.extend("Users Long\0".encode_utf16().flat_map(|c| c.to_le_bytes()));
        let n = blk.len() as u16;
        blk[..2].copy_from_slice(&n.to_le_bytes());
        f.extend(blk);
        let mut list = with_size(root);
        list.extend(with_size(vol));
        list.extend(with_size(f));
        list.extend([0, 0]);
        let items = parse_list(&list);
        assert_eq!(items.len(), 3);
        assert_eq!((items[0].kind, items[0].name.as_str()), (ItemKind::Root, "This PC"));
        assert_eq!((items[1].kind, items[1].name.as_str()), (ItemKind::Volume, "C:"));
        assert_eq!((items[2].kind, items[2].name.as_str(), items[2].short_name.as_str()), (ItemKind::Folder, "Users Long", "USERS"));
        assert_eq!(items[2].mft, Some((0x1234, 7)));
        assert_eq!(items[2].modified, dos_time(((2020 - 1980) << 9) | (1 << 5) | 2, (3 << 11) | (4 << 5) | 3));
        assert!(items[2].created.is_some() && items[2].accessed.is_some());
        assert_eq!(path_of(&items), "This PC\\C:\\Users Long");
    }

    #[test]
    fn damaged_input_does_not_panic() {
        for n in 0..40 {
            let junk: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let _ = parse_list(&junk);
            let _ = parse_item(&junk);
        }
        // A size that runs past the data ends the list.
        assert!(parse_list(&[0xFF, 0x00, 1, 2, 3]).is_empty());
    }
}
