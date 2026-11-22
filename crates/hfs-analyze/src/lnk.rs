//! Windows shortcut files (`.lnk`, "Shell Link", MS-SHLLINK). Windows writes one into `Recent` whenever a user
//! opens a document, and keeps full copies inside Jump Lists, so a shortcut says: what was opened (path, size
//! and the target's three times when it was opened), on which volume (drive type, serial number, label, or the
//! network share), with which program arguments, and, from the tracker block, which computer (name and the MAC
//! address inside the object IDs) the file lived on.
//!
//! `parse` also returns how many bytes the shortcut occupies, which is how a custom Jump List (shortcuts laid
//! end to end) is cut apart.

use crate::registry::filetime_to_unix;
use crate::shellitem::{guid_text, parse_list, path_of, ItemKind, ShellItem};

/// The tracker block: object IDs ("droids") are version 1 UUIDs, so they carry a creation time and the MAC address
/// of the computer that created them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tracker {
    pub machine_id: String,
    pub volume_droid: String,
    pub file_droid: String,
    pub birth_volume_droid: String,
    pub birth_file_droid: String,
    /// `aa:bb:cc:dd:ee:ff` from the file droid.
    pub mac: String,
    /// When the file droid was made (the file got its object ID), Unix seconds.
    pub file_droid_time: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lnk {
    pub link_flags: u32,
    pub attributes: u32,
    /// The target's own times when the shortcut was written (Unix seconds, UTC); `None` if zero.
    pub target_created: Option<i64>,
    pub target_accessed: Option<i64>,
    pub target_written: Option<i64>,
    pub target_size: u32,
    pub show_command: u32,
    /// Best path to the target: the link-info path, else the network path, else the shell item path.
    pub target_path: String,
    /// Where `target_path` came from: "link info", "network share" or "item list".
    pub path_source: &'static str,
    /// Path made from the shell item list (empty when the shortcut has none).
    pub item_path: String,
    pub items: Vec<ShellItem>,
    /// 0 unknown, 2 removable, 3 fixed, 4 network, 5 CD-ROM, 6 RAM disk.
    pub drive_type: Option<u32>,
    pub volume_serial: Option<u32>,
    pub volume_label: String,
    pub network_share: String,
    pub description: String,
    pub relative_path: String,
    pub working_dir: String,
    pub arguments: String,
    pub icon_location: String,
    /// Target path from the environment-variable block (Windows' own expansion of the path), if present.
    pub env_target: String,
    pub tracker: Option<Tracker>,
    /// Bytes the shortcut takes in its file (header to the terminal block).
    pub length: usize,
}

const CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];

/// The bytes a shortcut starts with: header size 0x4C and the Shell Link CLSID.
pub const SIGNATURE: [u8; 20] = [0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}

fn ft_at(b: &[u8], i: usize) -> Option<i64> {
    b.get(i..i + 8).and_then(|x| filetime_to_unix(u64::from_le_bytes(x.try_into().unwrap())))
}

fn ansi_z(b: &[u8]) -> String {
    b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
}

fn utf16_z(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    String::from_utf16_lossy(&u)
}

/// A null-terminated string at `at` inside `b`, UTF-16 when `unicode`.
fn z_at(b: &[u8], at: usize, unicode: bool) -> String {
    match b.get(at..) {
        Some(s) if unicode => utf16_z(s),
        Some(s) => ansi_z(s),
        None => String::new(),
    }
}

/// `aa:bb:...` for the last six bytes of a droid GUID and its UUID v1 time.
fn droid(b: &[u8]) -> (String, String, Option<i64>) {
    if b.len() < 16 {
        return (String::new(), String::new(), None);
    }
    let text = guid_text(b);
    // An all-zero node means the item has no object ID.
    let mac = if b[10..16].iter().all(|&x| x == 0) { String::new() } else { b[10..16].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":") };
    let low = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
    let mid = u16::from_le_bytes(b[4..6].try_into().unwrap()) as u64;
    let hi = u16::from_le_bytes(b[6..8].try_into().unwrap()) as u64;
    // Only a version 1 UUID has a time.
    let time = if hi >> 12 == 1 {
        let ts = ((hi & 0x0FFF) << 48) | (mid << 32) | low; // 100 ns since 1582-10-15
        Some((ts as i64 - 122_192_928_000_000_000) / 10_000_000)
    } else {
        None
    };
    (text, mac, time)
}

/// Read one shortcut from the start of `data`.
pub fn parse(data: &[u8]) -> Result<Lnk, String> {
    if data.len() < 76 {
        return Err("shorter than the 76-byte header".into());
    }
    if u32_at(data, 0) != Some(0x4C) || data[4..20] != CLSID {
        return Err("not a shell link (header size or CLSID wrong)".into());
    }
    let mut l = Lnk { link_flags: u32_at(data, 20).unwrap(), attributes: u32_at(data, 24).unwrap(), path_source: "", ..Default::default() };
    l.target_created = ft_at(data, 28);
    l.target_accessed = ft_at(data, 36);
    l.target_written = ft_at(data, 44);
    l.target_size = u32_at(data, 52).unwrap();
    l.show_command = u32_at(data, 60).unwrap();
    let f = l.link_flags;
    let unicode = f & 0x80 != 0;
    let mut p = 76usize;

    if f & 0x01 != 0 {
        let n = u16_at(data, p).ok_or("item list size missing")? as usize;
        let list = data.get(p + 2..p + 2 + n).ok_or("item list runs past the end")?;
        l.items = parse_list(list);
        l.item_path = path_of(&l.items);
        p += 2 + n;
    }

    let mut local_path = String::new();
    let mut local_kind = "";
    if f & 0x02 != 0 {
        let size = u32_at(data, p).ok_or("link info missing")? as usize;
        let li = data.get(p..p + size).ok_or("link info runs past the end")?;
        let header = u32_at(li, 4).unwrap_or(0) as usize;
        let flags = u32_at(li, 8).unwrap_or(0);
        let off = |i: usize| u32_at(li, i).unwrap_or(0) as usize;
        let uni = header >= 0x24;
        if flags & 1 != 0 {
            let vol = off(12);
            if vol != 0 && vol + 16 <= li.len() {
                l.drive_type = u32_at(li, vol + 4);
                l.volume_serial = u32_at(li, vol + 8);
                let lab = u32_at(li, vol + 12).unwrap_or(0) as usize;
                l.volume_label = if lab == 0x14 && vol + 20 <= li.len() {
                    let lu = u32_at(li, vol + 16).unwrap_or(0) as usize;
                    z_at(li, vol + lu, true)
                } else {
                    z_at(li, vol + lab, false)
                };
            }
            let base = if uni && off(28) != 0 { z_at(li, off(28), true) } else { z_at(li, off(16), false) };
            let suffix = if uni && off(32) != 0 { z_at(li, off(32), true) } else { z_at(li, off(24), false) };
            local_path = format!("{base}{suffix}");
            local_kind = "link info";
        }
        if flags & 2 != 0 {
            let net = off(20);
            if net != 0 && net + 20 <= li.len() {
                let nn = u32_at(li, net + 8).unwrap_or(0) as usize;
                let nn_uni = u32_at(li, net + 20).filter(|_| nn > 0x14).unwrap_or(0) as usize;
                l.network_share = if nn_uni != 0 { z_at(li, net + nn_uni, true) } else { z_at(li, net + nn, false) };
                let suffix = if uni && off(32) != 0 { z_at(li, off(32), true) } else { z_at(li, off(24), false) };
                if local_path.is_empty() {
                    local_path = format!("{}\\{}", l.network_share.trim_end_matches('\\'), suffix).trim_end_matches('\\').to_string();
                    local_kind = "network share";
                }
            }
        }
        p += size;
    }

    // Strings: a character count, then the characters.
    let mut next = |present: bool| -> String {
        if !present {
            return String::new();
        }
        let Some(n) = u16_at(data, p) else { return String::new() };
        let n = n as usize;
        let bytes = if unicode { n * 2 } else { n };
        let s = data.get(p + 2..p + 2 + bytes).map(|b| if unicode { utf16_z(b) } else { ansi_z(b) }).unwrap_or_default();
        p += 2 + bytes;
        s
    };
    l.description = next(f & 0x04 != 0);
    l.relative_path = next(f & 0x08 != 0);
    l.working_dir = next(f & 0x10 != 0);
    l.arguments = next(f & 0x20 != 0);
    l.icon_location = next(f & 0x40 != 0);

    // Extra data blocks until a block smaller than 4 bytes.
    loop {
        let Some(size) = u32_at(data, p) else { break };
        if size < 4 {
            p += 4.min(data.len().saturating_sub(p));
            break;
        }
        let size = size as usize;
        let Some(block) = data.get(p..p + size) else { break };
        match u32_at(block, 4) {
            // Environment variables: ANSI path (260 bytes) then UTF-16 path (520 bytes).
            Some(0xA000_0001) if size >= 8 + 260 + 520 => {
                let uni = utf16_z(&block[8 + 260..8 + 260 + 520]);
                l.env_target = if uni.is_empty() { ansi_z(&block[8..8 + 260]) } else { uni };
            }
            // Tracker: length, version, machine id (16), droid volume and file, birth volume and file.
            Some(0xA000_0003) if size >= 0x58 => {
                let (vol, _, _) = droid(&block[32..48]);
                let (file, mac, time) = droid(&block[48..64]);
                let (bvol, _, _) = droid(&block[64..80]);
                let (bfile, _, _) = droid(&block[80..96]);
                l.tracker = Some(Tracker { machine_id: ansi_z(&block[16..32]), volume_droid: vol, file_droid: file, birth_volume_droid: bvol, birth_file_droid: bfile, mac, file_droid_time: time });
            }
            _ => {}
        }
        p += size;
    }

    if !local_path.is_empty() {
        l.target_path = local_path;
        l.path_source = local_kind;
    } else if !l.env_target.is_empty() {
        // No link info: the environment-variable block holds the path Windows itself uses.
        l.target_path = l.env_target.clone();
        l.path_source = "environment block";
    } else if let Some(p) = fs_path(&l.items) {
        l.target_path = p;
        l.path_source = "item list";
    } else if !l.item_path.is_empty() {
        l.target_path = l.item_path.clone();
        l.path_source = "item list";
    }
    l.length = p.min(data.len());
    Ok(l)
}

/// A file-system path (`C:\dir\file`) from an item list that starts at a drive, with or without a leading
/// "This PC"; `None` for lists that start anywhere else (special folders, network places).
fn fs_path(items: &[ShellItem]) -> Option<String> {
    let mut it = items.iter().skip_while(|i| i.kind == ItemKind::Root && i.name == "This PC");
    let first = it.next().filter(|i| i.kind == ItemKind::Volume)?;
    let mut s = first.name.clone();
    for i in it {
        s.push('\\');
        s.push_str(&i.name);
    }
    Some(s)
}

/// Names for the attribute bits that matter.
pub fn attribute_text(a: u32) -> String {
    const T: [(u32, &str); 8] = [(0x01, "read-only"), (0x02, "hidden"), (0x04, "system"), (0x10, "directory"), (0x20, "archive"), (0x100, "temporary"), (0x800, "compressed"), (0x4000, "encrypted")];
    T.iter().filter(|(b, _)| a & b != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
}

pub fn drive_type_text(t: u32) -> &'static str {
    match t {
        2 => "removable",
        3 => "fixed disk",
        4 => "network",
        5 => "CD-ROM",
        6 => "RAM disk",
        _ => "unknown",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    fn ft(unix: i64) -> [u8; 8] {
        (((unix + 11_644_473_600) as u64) * 10_000_000).to_le_bytes()
    }

    /// A shortcut built field by field from the MS-SHLLINK layout: item list (This PC, C:, a file), link info with
    /// a volume, unicode strings, an environment block and a tracker block.
    pub fn build(path: &str, args: &str) -> Vec<u8> {
        let mut v = vec![0u8; 76];
        v[..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        v[4..20].copy_from_slice(&CLSID);
        let flags: u32 = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x80;
        v[20..24].copy_from_slice(&flags.to_le_bytes());
        v[24..28].copy_from_slice(&0x20u32.to_le_bytes());
        v[28..36].copy_from_slice(&ft(1_500_000_000));
        v[36..44].copy_from_slice(&ft(1_500_000_100));
        v[44..52].copy_from_slice(&ft(1_500_000_200));
        v[52..56].copy_from_slice(&1234u32.to_le_bytes());
        v[60..64].copy_from_slice(&1u32.to_le_bytes());
        // Item list: a volume item "C:\" and a file item.
        let mut vol = vec![0x2F];
        vol.extend(b"C:\\");
        vol.extend(vec![0u8; 19]);
        let mut item1 = ((vol.len() + 2) as u16).to_le_bytes().to_vec();
        item1.extend(vol);
        let mut file = vec![0x32, 0];
        file.extend(1234u32.to_le_bytes());
        file.extend([0, 0, 0, 0]);
        file.extend(0x20u16.to_le_bytes());
        file.extend(b"X.TXT\0");
        let mut item2 = ((file.len() + 2) as u16).to_le_bytes().to_vec();
        item2.extend(file);
        let mut list = item1;
        list.extend(item2);
        list.extend([0, 0]);
        v.extend((list.len() as u16).to_le_bytes());
        v.extend(list);
        // Link info: volume id at 0x1C, local base path after it.
        let label = b"OS\0";
        let mut vid = Vec::new();
        vid.extend(0u32.to_le_bytes()); // size, patched
        vid.extend(3u32.to_le_bytes()); // fixed disk
        vid.extend(0xA1B2C3D4u32.to_le_bytes());
        vid.extend(16u32.to_le_bytes()); // label offset
        vid.extend(label);
        let n = vid.len() as u32;
        vid[..4].copy_from_slice(&n.to_le_bytes());
        let (dir, name) = path.rsplit_once('\\').unwrap();
        let base = format!("{dir}\\\0");
        let suffix = format!("{name}\0");
        let hdr = 0x1Cusize;
        let vol_off = hdr;
        let base_off = vol_off + vid.len();
        let net_off = 0usize;
        let suf_off = base_off + base.len();
        let size = suf_off + suffix.len();
        let mut li = Vec::new();
        for x in [size, hdr, 1, vol_off, base_off, net_off, suf_off] {
            li.extend((x as u32).to_le_bytes());
        }
        li.extend(&vid);
        li.extend(base.as_bytes());
        li.extend(suffix.as_bytes());
        v.extend(li);
        // Strings (unicode): description, relative path, working dir, arguments.
        for s in ["a shortcut", "..\\X.TXT", "C:\\Users\\a", args] {
            v.extend((s.encode_utf16().count() as u16).to_le_bytes());
            v.extend(wide(s));
        }
        // Environment block.
        let mut env = vec![0u8; 8 + 260 + 520];
        let n = env.len() as u32;
        env[..4].copy_from_slice(&n.to_le_bytes());
        env[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
        let w = wide(path);
        env[8 + 260..8 + 260 + w.len()].copy_from_slice(&w);
        v.extend(env);
        // Tracker block: machine "desktop-x"; file droid is a version 1 UUID made at 2019-11-05 00:00:00 UTC.
        let mut tr = vec![0u8; 0x60];
        tr[..4].copy_from_slice(&0x60u32.to_le_bytes());
        tr[4..8].copy_from_slice(&0xA000_0003u32.to_le_bytes());
        tr[8..12].copy_from_slice(&0x58u32.to_le_bytes());
        tr[16..25].copy_from_slice(b"desktop-x");
        let ts: u64 = (1_572_912_000u64 * 10_000_000) + 122_192_928_000_000_000;
        let mut g = vec![0u8; 16];
        g[0..4].copy_from_slice(&((ts & 0xFFFF_FFFF) as u32).to_le_bytes());
        g[4..6].copy_from_slice(&(((ts >> 32) & 0xFFFF) as u16).to_le_bytes());
        g[6..8].copy_from_slice(&((((ts >> 48) & 0x0FFF) as u16) | 0x1000).to_le_bytes());
        g[8..10].copy_from_slice(&[0x95, 0x74]);
        g[10..16].copy_from_slice(&[0xAC, 0xBC, 0x32, 0x97, 0x6B, 0x4E]);
        tr[32..48].copy_from_slice(&g);
        tr[48..64].copy_from_slice(&g);
        tr[64..80].copy_from_slice(&g);
        tr[80..96].copy_from_slice(&g);
        v.extend(tr);
        v.extend(0u32.to_le_bytes());
        v
    }

    #[test]
    fn every_field_of_a_built_shortcut() {
        let b = build("C:\\Users\\a\\Desktop\\X.TXT", "-open now");
        let l = parse(&b).unwrap();
        assert_eq!(l.length, b.len());
        assert_eq!((l.target_created, l.target_accessed, l.target_written), (Some(1_500_000_000), Some(1_500_000_100), Some(1_500_000_200)));
        assert_eq!((l.target_size, l.show_command), (1234, 1));
        assert_eq!((l.target_path.as_str(), l.path_source), ("C:\\Users\\a\\Desktop\\X.TXT", "link info"));
        assert_eq!(l.item_path, "C:\\X.TXT");
        assert_eq!((l.drive_type, l.volume_serial, l.volume_label.as_str()), (Some(3), Some(0xA1B2C3D4), "OS"));
        assert_eq!((l.description.as_str(), l.relative_path.as_str(), l.working_dir.as_str(), l.arguments.as_str()), ("a shortcut", "..\\X.TXT", "C:\\Users\\a", "-open now"));
        assert_eq!(l.env_target, "C:\\Users\\a\\Desktop\\X.TXT");
        let t = l.tracker.unwrap();
        assert_eq!((t.machine_id.as_str(), t.mac.as_str(), t.file_droid_time), ("desktop-x", "ac:bc:32:97:6b:4e", Some(1_572_912_000)));
        assert_eq!(attribute_text(l.attributes), "archive");
    }

    #[test]
    fn shortcuts_end_to_end_are_cut_apart_and_junk_is_refused() {
        let a = build("C:\\a.txt", "");
        let b = build("D:\\b.txt", "x");
        let mut both = a.clone();
        both.extend(&b);
        let first = parse(&both).unwrap();
        assert_eq!(first.length, a.len());
        assert_eq!(parse(&both[first.length..]).unwrap().target_path, "D:\\b.txt");
        assert!(parse(&[0u8; 100]).is_err());
        assert!(parse(&a[..50]).is_err());
        // Truncated at every length: an error or a short result, never a panic.
        for n in 0..a.len() {
            let _ = parse(&a[..n]);
        }
    }
}
