//! Per-user Explorer activity from the registry: ShellBags (folders a user browsed, including folders on
//! removable and network drives that no longer exist) and the most-recently-used lists (Run dialog, typed paths,
//! search terms, recent documents, files picked in Open/Save dialogs, and the folder each program last used).
//!
//! Times: a key's last-write time is reliable only for the most recent entry of an MRU list (it moves when the
//! list changes), so rows of older entries carry no time. DOS times inside shell items are the machine's local
//! wall clock; they are shown in the detail text, marked as device local time.

use crate::regviews::{local_text, Out};
use crate::registry::{Hive, Key, Value};
use crate::shellitem::{self, ItemKind, ShellItem};

fn u32s(b: &[u8]) -> Vec<u32> {
    b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).take_while(|&n| n != 0xFFFF_FFFF).collect()
}

/// Entry names in most-recent-first order from `MRUListEx` (numbers), with the rest after them.
fn ordered(key: &Key, skip: &[&str]) -> Vec<(Option<usize>, Value)> {
    let order: Vec<String> = key.value("MRUListEx").map(|v| u32s(&v.data).iter().map(|n| n.to_string()).collect()).unwrap_or_default();
    let mut v: Vec<(Option<usize>, Value)> = key
        .values()
        .into_iter()
        .filter(|x| !skip.iter().any(|s| s.eq_ignore_ascii_case(&x.name)) && !x.name.is_empty() && x.name != "MRUListEx")
        .map(|x| (order.iter().position(|n| *n == x.name), x))
        .collect();
    v.sort_by_key(|(p, x)| (p.unwrap_or(usize::MAX), x.name.parse::<u32>().unwrap_or(u32::MAX)));
    v
}

fn utf16_prefix(b: &[u8]) -> (String, &[u8]) {
    let mut i = 0;
    while i + 2 <= b.len() && !(b[i] == 0 && b[i + 1] == 0) {
        i += 2;
    }
    let u: Vec<u16> = b[..i].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    (String::from_utf16_lossy(&u), b.get(i + 2..).unwrap_or(&[]))
}

fn describe(it: &ShellItem) -> &'static str {
    match it.kind {
        ItemKind::Root => "special folder",
        ItemKind::Volume => "drive",
        ItemKind::Folder => "folder",
        ItemKind::File => "file",
        ItemKind::Network => "network location",
        ItemKind::Other => "other item",
    }
}

fn times(it: &ShellItem) -> Vec<(&'static str, String)> {
    let f = |t: Option<i64>| t.map(local_text).unwrap_or_default();
    vec![("Modified", f(it.modified)), ("Created", f(it.created)), ("Accessed", f(it.accessed))]
}

/// One MRU entry as a row: only the first entry of a list gets the key's last-write time.
#[allow(clippy::too_many_arguments)]
fn mru_row(o: &mut Out, list: &str, pos: Option<usize>, name: String, mut parts: Vec<(&str, String)>, key: &Key, user: &str, source: String) {
    parts.insert(0, ("List", list.to_string()));
    parts.insert(1, ("Position", pos.map(|p| (p + 1).to_string()).unwrap_or_default()));
    let (time, note) = if pos == Some(0) { (key.last_written_unix(), "key last written (most recent entry)") } else { (None, "") };
    o.add("MRU list", name, &parts, time, note, user, source);
}

const EXPLORER: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";

pub(crate) fn mru_lists(o: &mut Out, nt: &Hive, user: &str) {
    // Run dialog: MRUList is a string of value letters, most recent first.
    if let Some(k) = nt.open(&format!("{EXPLORER}\\RunMRU")) {
        let order: Vec<char> = k.value("MRUList").map(|v| v.as_string().chars().collect()).unwrap_or_default();
        for v in k.values().into_iter().filter(|v| v.name != "MRUList" && !v.name.is_empty()) {
            let pos = v.name.chars().next().and_then(|c| order.iter().position(|&x| x == c));
            let text = v.as_string();
            mru_row(o, "RunMRU (Run dialog)", pos, text.strip_suffix("\\1").unwrap_or(&text).to_string(), vec![], &k, user, format!("NTUSER.DAT\\{EXPLORER}\\RunMRU\\{}", v.name));
        }
    }
    // Paths typed in the Explorer address bar: url1 is the newest.
    if let Some(k) = nt.open(&format!("{EXPLORER}\\TypedPaths")) {
        for v in k.values() {
            if let Some(n) = v.name.strip_prefix("url").and_then(|n| n.parse::<usize>().ok()) {
                mru_row(o, "TypedPaths (address bar)", Some(n.saturating_sub(1)), v.as_string(), vec![], &k, user, format!("NTUSER.DAT\\{EXPLORER}\\TypedPaths\\{}", v.name));
            }
        }
    }
    // Explorer search box.
    if let Some(k) = nt.open(&format!("{EXPLORER}\\WordWheelQuery")) {
        for (pos, v) in ordered(&k, &[]) {
            mru_row(o, "WordWheelQuery (Explorer search)", pos, v.as_string(), vec![], &k, user, format!("NTUSER.DAT\\{EXPLORER}\\WordWheelQuery\\{}", v.name));
        }
    }
    // Recent documents, overall and per extension.
    if let Some(root) = nt.open(&format!("{EXPLORER}\\RecentDocs")) {
        let mut keys = vec![(root, String::new())];
        keys.extend(root.subkeys().into_iter().map(|s| {
            let n = s.name();
            (s, n)
        }));
        for (k, ext) in keys {
            for (pos, v) in ordered(&k, &[]) {
                if v.data.len() < 4 {
                    continue;
                }
                let (name, rest) = utf16_prefix(&v.data);
                let target = shellitem::parse_list(rest).into_iter().next();
                let mut parts = vec![("Extension", ext.clone())];
                if let Some((e, s)) = target.as_ref().and_then(|t| t.mft) {
                    parts.push(("MFT entry", format!("{e} (sequence {s})")));
                }
                mru_row(o, "RecentDocs", pos, name, parts, &k, user, format!("NTUSER.DAT\\{EXPLORER}\\RecentDocs\\{}\\{}", ext, v.name));
            }
        }
    }
    // Files picked in Open/Save dialogs (a full ID list each), by extension, and the folder each program last used.
    if let Some(root) = nt.open(&format!("{EXPLORER}\\ComDlg32\\OpenSavePidlMRU")) {
        for k in root.subkeys() {
            let ext = k.name();
            for (pos, v) in ordered(&k, &[]) {
                let items = shellitem::parse_list(&v.data);
                let Some(last) = items.last() else { continue };
                let mut parts = vec![("Extension", ext.clone()), ("Type", describe(last).to_string())];
                parts.extend(times(last));
                if let Some((e, s)) = last.mft {
                    parts.push(("MFT entry", format!("{e} (sequence {s})")));
                }
                mru_row(o, "OpenSavePidlMRU (Open/Save dialog)", pos, shellitem::path_of(&items), parts, &k, user, format!("NTUSER.DAT\\{EXPLORER}\\ComDlg32\\OpenSavePidlMRU\\{ext}\\{}", v.name));
            }
        }
    }
    if let Some(k) = nt.open(&format!("{EXPLORER}\\ComDlg32\\LastVisitedPidlMRU")) {
        for (pos, v) in ordered(&k, &[]) {
            let (app, rest) = utf16_prefix(&v.data);
            let items = shellitem::parse_list(rest);
            if items.is_empty() {
                continue;
            }
            mru_row(o, "LastVisitedPidlMRU (folder last used by program)", pos, shellitem::path_of(&items), vec![("Application", app)], &k, user, format!("NTUSER.DAT\\{EXPLORER}\\ComDlg32\\LastVisitedPidlMRU\\{}", v.name));
        }
    }
}

/// Every BagMRU root Windows has used (per-user and class hives, 32- and 64-bit views, old ShellNoRoam).
const BAG_ROOTS: [&str; 6] = [
    "Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
    "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
    "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
];

pub(crate) fn shellbags(o: &mut Out, h: &Hive, hive_name: &str, user: &str) {
    for root in BAG_ROOTS {
        if let Some(k) = h.open(root) {
            walk(o, &k, "", &format!("{hive_name}\\{root}"), user, 0);
        }
    }
}

const MAX_ROWS: usize = 400_000;

fn walk(o: &mut Out, key: &Key, parent: &str, src: &str, user: &str, depth: usize) {
    if depth > 64 || o.0.len() > MAX_ROWS {
        return;
    }
    for (pos, v) in ordered(key, &["NodeSlot"]) {
        if v.name.parse::<u32>().is_err() {
            continue;
        }
        let Some(it) = shellitem::parse_list(&v.data).into_iter().next() else { continue };
        let path = if parent.is_empty() { it.name.clone() } else { format!("{parent}\\{}", it.name) };
        let child = key.subkey(&v.name);
        let (time, note) = match (&child, pos) {
            (Some(c), _) => (c.last_written_unix(), "BagMRU key last written (folder last browsed, or its contents changed)"),
            (None, Some(0)) => (key.last_written_unix(), "parent key last written (most recent entry)"),
            _ => (None, ""),
        };
        let mut parts = vec![("Type", describe(&it).to_string())];
        if it.short_name != it.name && !it.short_name.is_empty() {
            parts.push(("Short name", it.short_name.clone()));
        }
        parts.extend(times(&it));
        if let Some((e, s)) = it.mft {
            parts.push(("MFT entry", format!("{e} (sequence {s})")));
        }
        o.add("Shellbag", path.clone(), &parts, time, note, user, format!("{src}\\{}", v.name));
        if let Some(c) = child {
            walk(o, &c, &path, &format!("{src}\\{}", v.name), user, depth + 1);
        }
    }
}
