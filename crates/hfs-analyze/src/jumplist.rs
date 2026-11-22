//! Jump Lists: the per-application "recent and pinned" lists of the Windows taskbar (Windows 7 and later), kept in
//! `Users\<name>\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\<AppID>.automaticDestinations-ms`
//! (what the system tracked: recent and frequent items) and `...\CustomDestinations\<AppID>.customDestinations-ms`
//! (what the application added itself: tasks, pinned items).
//!
//! An automatic list is a compound file: one stream per item, named by the item's number in hex, each a complete
//! shortcut (`lnk.rs`), plus a `DestList` stream that orders the items and says when each was last used, how often,
//! whether it is pinned, and which computer (name and MAC address) the file was on. A custom list is shortcuts laid
//! end to end, found here by their header.
//!
//! DestList version 4 (Windows 10 and 11) is read in full. Other versions (1 for Windows 7/8, 3) are reported and
//! their shortcut streams are still listed, without DestList times and counts.

use crate::cfb::Cfb;
use crate::lnk::{self, Lnk};
use crate::registry::filetime_to_unix;
use crate::shellitem::guid_text;

#[derive(Debug, Clone, Default)]
pub struct DestEntry {
    /// Item number, also the name of its stream in hex.
    pub entry_id: u32,
    pub path: String,
    /// When the item was last used from this application (UTC, Unix seconds).
    pub last_access: Option<i64>,
    /// Position among the pinned items, `None` if not pinned.
    pub pin: Option<u32>,
    pub access_count: u32,
    /// NetBIOS name of the computer that held the file.
    pub host: String,
    pub volume_droid: String,
    pub file_droid: String,
    pub birth_volume_droid: String,
    pub birth_file_droid: String,
    /// MAC address inside the file's object ID.
    pub mac: String,
    pub droid_time: Option<i64>,
    /// The item's shortcut, if its stream was found and read.
    pub lnk: Option<Lnk>,
    pub lnk_error: Option<String>,
    /// False for a shortcut stream that the DestList does not list (or when there was no readable DestList).
    pub in_destlist: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AutoList {
    /// DestList version (`None` when there was no readable DestList).
    pub version: Option<u32>,
    pub pinned_count: u32,
    pub entries: Vec<DestEntry>,
    pub notes: Vec<String>,
}

/// The program behind an AppID (a hash of the program's path or app id), for the few IDs that public lists agree
/// on. Anything else is shown as its ID: the items inside usually say which program it is.
pub fn app_name(app_id: &str) -> Option<&'static str> {
    const T: &[(&str, &str)] = &[
        ("1b4dd67f29cb1962", "Windows Explorer"),
        ("f01b4d95cf55d32a", "Windows Explorer (pinned and frequent folders)"),
        ("5f7b5f1e01b83767", "Windows Explorer Quick Access (recent files)"),
        ("9b9cdc69c1c24e2b", "Notepad"),
        ("12dc1ea8e34b5a6", "Paint"),
        ("5d696d521de238c3", "Google Chrome"),
        ("9d1f905ce5044aee", "Microsoft Edge"),
        ("28c8b86deab549a1", "Internet Explorer"),
        ("7e4dca80246863e3", "Control Panel"),
        ("1bc392b8e104a00e", "Remote Desktop Connection"),
    ];
    T.iter().find(|(id, _)| id.eq_ignore_ascii_case(app_id)).map(|(_, n)| *n)
}

/// `knownfolder:{GUID}` items (Explorer pins them) by the folder they stand for.
pub fn known_folder_name(path: &str) -> Option<&'static str> {
    const T: &[(&str, &str)] = &[
        ("{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}", "Desktop"),
        ("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}", "Documents"),
        ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
        ("{4BD8D571-6D19-48D3-BE97-422220080E43}", "Music"),
        ("{33E28130-4E1E-4676-835A-98395C3BC3BB}", "Pictures"),
        ("{18989B1D-99B5-455B-841C-AB7C74E4DDFC}", "Videos"),
    ];
    let g = path.strip_prefix("knownfolder:")?;
    T.iter().find(|(id, _)| id.eq_ignore_ascii_case(g)).map(|(_, n)| *n)
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}

fn droid_mac(b: &[u8]) -> (String, Option<i64>) {
    // Same version-1 UUID rules as the tracker block of a shortcut.
    let mac = if b[10..16].iter().all(|&x| x == 0) { String::new() } else { b[10..16].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":") };
    let low = u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64;
    let mid = u16::from_le_bytes(b[4..6].try_into().unwrap()) as u64;
    let hi = u16::from_le_bytes(b[6..8].try_into().unwrap()) as u64;
    let time = (hi >> 12 == 1).then(|| (((((hi & 0x0FFF) << 48) | (mid << 32) | low) as i64) - 122_192_928_000_000_000) / 10_000_000);
    (mac, time)
}

/// Read an automatic destinations file (a compound file).
pub fn parse_automatic(data: &[u8]) -> Result<AutoList, String> {
    let cfb = Cfb::parse(data).ok_or("not a compound file")?;
    let streams = cfb.streams();
    let stream_of = |id: u32| streams.iter().find(|(n, _)| n.eq_ignore_ascii_case(&format!("{id:x}"))).map(|(_, i)| *i);
    let mut out = AutoList::default();
    let mut seen: Vec<u32> = Vec::new();

    let dl = cfb.read_path("DestList").unwrap_or_default();
    if dl.len() >= 32 {
        let version = u32_at(&dl, 0).unwrap_or(0);
        out.version = Some(version);
        out.pinned_count = u32_at(&dl, 8).unwrap_or(0);
        if version == 4 {
            let count = u32_at(&dl, 4).unwrap_or(0) as usize;
            let mut p = 32usize;
            for _ in 0..count {
                // Fixed part 130 bytes (path length at 128), then the path, then 4 bytes.
                let Some(plen) = dl.get(p + 128..p + 130).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) else {
                    out.notes.push(format!("DestList ends early: {} of {count} entries read", out.entries.len()));
                    break;
                };
                let end = p + 130 + plen * 2;
                if end > dl.len() {
                    out.notes.push(format!("DestList entry {} runs past the end of the stream", out.entries.len() + 1));
                    break;
                }
                let e = &dl[p..end];
                let (mac, droid_time) = droid_mac(&e[24..40]);
                let g = |i: usize| guid_text(&e[i..i + 16]);
                let pin = u32_at(e, 108).filter(|&v| v != 0xFFFF_FFFF);
                let u: Vec<u16> = e[130..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let entry_id = u32_at(e, 88).unwrap_or(0);
                let mut d = DestEntry {
                    entry_id,
                    path: String::from_utf16_lossy(&u),
                    last_access: e.get(100..108).and_then(|b| filetime_to_unix(u64::from_le_bytes(b.try_into().unwrap()))),
                    pin,
                    access_count: u32_at(e, 116).unwrap_or(0),
                    host: e[72..88].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect(),
                    volume_droid: g(8),
                    file_droid: g(24),
                    birth_volume_droid: g(40),
                    birth_file_droid: g(56),
                    mac,
                    droid_time,
                    in_destlist: true,
                    ..Default::default()
                };
                attach_lnk(&cfb, stream_of(entry_id), &mut d);
                seen.push(entry_id);
                out.entries.push(d);
                p = end + 4;
            }
        } else {
            out.notes.push(format!("DestList version {version} is not read yet: shortcuts are listed without times and counts"));
        }
    } else if !dl.is_empty() {
        out.notes.push("DestList is too short to read".into());
    }

    // Shortcut streams the DestList did not list (all of them when it could not be read).
    for (name, idx) in &streams {
        let Ok(id) = u32::from_str_radix(name, 16) else { continue };
        if name.eq_ignore_ascii_case("DestList") || seen.contains(&id) {
            continue;
        }
        let mut d = DestEntry { entry_id: id, ..Default::default() };
        attach_lnk(&cfb, Some(*idx), &mut d);
        if let Some(l) = &d.lnk {
            d.path = l.target_path.clone();
        }
        out.entries.push(d);
    }
    Ok(out)
}

fn attach_lnk(cfb: &Cfb, stream: Option<usize>, d: &mut DestEntry) {
    match stream {
        Some(i) => match lnk::parse(&cfb.read(i)) {
            Ok(l) => d.lnk = Some(l),
            Err(e) => d.lnk_error = Some(e),
        },
        None => d.lnk_error = Some("its stream is not in the file".into()),
    }
}

/// The shortcuts inside a custom destinations file, with their byte offsets. The categories (tasks, pinned,
/// custom headings) are not decoded.
pub fn parse_custom(data: &[u8]) -> Vec<(usize, Lnk)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + lnk::SIGNATURE.len() <= data.len() {
        if data[i..i + lnk::SIGNATURE.len()] == lnk::SIGNATURE {
            if let Ok(l) = lnk::parse(&data[i..]) {
                let len = l.length.max(lnk::SIGNATURE.len());
                out.push((i, l));
                i += len;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest_entry(id: u32, host: &str, unix: i64, pin: u32, count: u32, path: &str) -> Vec<u8> {
        let mut e = vec![0u8; 130];
        // File droid: a version 1 UUID, time 2019-11-05 00:00:00 UTC, node ac:bc:32:97:6b:4e.
        let ts: u64 = (1_572_912_000u64 * 10_000_000) + 122_192_928_000_000_000;
        e[24..28].copy_from_slice(&((ts & 0xFFFF_FFFF) as u32).to_le_bytes());
        e[28..30].copy_from_slice(&(((ts >> 32) & 0xFFFF) as u16).to_le_bytes());
        e[30..32].copy_from_slice(&((((ts >> 48) & 0x0FFF) as u16) | 0x1000).to_le_bytes());
        e[34..40].copy_from_slice(&[0xAC, 0xBC, 0x32, 0x97, 0x6B, 0x4E]);
        e[72..72 + host.len()].copy_from_slice(host.as_bytes());
        e[88..92].copy_from_slice(&id.to_le_bytes());
        e[100..108].copy_from_slice(&(((unix as u64) + 11_644_473_600) * 10_000_000).to_le_bytes());
        e[108..112].copy_from_slice(&pin.to_le_bytes());
        e[116..120].copy_from_slice(&count.to_le_bytes());
        e[128..130].copy_from_slice(&(path.encode_utf16().count() as u16).to_le_bytes());
        e.extend(path.encode_utf16().flat_map(|c| c.to_le_bytes()));
        e.extend([0u8; 4]);
        e
    }

    fn list(version: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut d = vec![0u8; 32];
        d[..4].copy_from_slice(&version.to_le_bytes());
        d[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            d.extend(e);
        }
        d
    }

    #[test]
    fn automatic_list_with_destlist_and_an_unlisted_stream() {
        let l1 = lnk::tests::build("C:\\Users\\a\\one.txt", "");
        let l2 = lnk::tests::build("C:\\Users\\a\\two.txt", "");
        let l9 = lnk::tests::build("D:\\orphan.txt", "");
        let dl = list(4, &[dest_entry(2, "PC-A", 1_600_000_100, 0xFFFF_FFFF, 3, "C:\\Users\\a\\two.txt"), dest_entry(1, "", 1_600_000_000, 1, 1, "C:\\Users\\a\\one.txt")]);
        let file = crate::cfb::tests::build(&[("1", &l1), ("2", &l2), ("9", &l9), ("DestList", &dl)]);
        let a = parse_automatic(&file).unwrap();
        assert_eq!(a.version, Some(4));
        assert_eq!(a.entries.len(), 3);
        let e = &a.entries[0];
        assert_eq!((e.entry_id, e.path.as_str(), e.last_access, e.pin, e.access_count, e.host.as_str()), (2, "C:\\Users\\a\\two.txt", Some(1_600_000_100), None, 3, "PC-A"));
        assert_eq!((e.mac.as_str(), e.droid_time), ("ac:bc:32:97:6b:4e", Some(1_572_912_000)));
        assert_eq!(e.lnk.as_ref().unwrap().target_path, "C:\\Users\\a\\two.txt");
        assert_eq!(a.entries[1].pin, Some(1));
        // The stream the DestList does not mention is still listed, from its shortcut.
        let o = &a.entries[2];
        assert!(!o.in_destlist && o.entry_id == 9 && o.path == "D:\\orphan.txt");
    }

    #[test]
    fn other_versions_missing_streams_and_damage() {
        let l1 = lnk::tests::build("C:\\a.txt", "");
        let file = crate::cfb::tests::build(&[("1", &l1), ("DestList", &list(1, &[]))]);
        let a = parse_automatic(&file).unwrap();
        assert!(a.notes[0].contains("version 1") && a.entries.len() == 1 && a.entries[0].path == "C:\\a.txt");
        // A DestList entry whose stream is absent keeps its row and says so.
        let file = crate::cfb::tests::build(&[("DestList", &list(4, &[dest_entry(5, "", 1_600_000_000, 0xFFFF_FFFF, 1, "C:\\gone.txt")]))]);
        let a = parse_automatic(&file).unwrap();
        assert!(a.entries[0].lnk.is_none() && a.entries[0].lnk_error.as_deref() == Some("its stream is not in the file"));
        // A DestList cut short, and data that is not a compound file.
        let mut dl = list(4, &[dest_entry(1, "", 1, 0xFFFF_FFFF, 1, "C:\\x")]);
        dl.truncate(dl.len() - 10);
        let a = parse_automatic(&crate::cfb::tests::build(&[("DestList", &dl)])).unwrap();
        assert!(a.entries.is_empty() && !a.notes.is_empty());
        assert!(parse_automatic(b"nope").is_err());
        for n in 0..file.len().min(300) {
            let _ = parse_automatic(&file[..n]);
        }
    }

    #[test]
    fn custom_list_is_cut_into_shortcuts() {
        let a = lnk::tests::build("C:\\a.txt", "");
        let b = lnk::tests::build("C:\\b.txt", "-x");
        let mut f = vec![2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 9];
        let off_a = f.len();
        f.extend(&a);
        f.extend([0xAB, 0xFB, 0xBF, 0xBA]);
        let off_b = f.len();
        f.extend(&b);
        let items = parse_custom(&f);
        assert_eq!(items.iter().map(|(o, l)| (*o, l.target_path.as_str())).collect::<Vec<_>>(), vec![(off_a, "C:\\a.txt"), (off_b, "C:\\b.txt")]);
        assert!(parse_custom(&[0u8; 24]).is_empty());
    }
}
