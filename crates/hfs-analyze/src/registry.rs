//! Offline Windows registry hive reader (the `regf` format: SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT,
//! UsrClass.dat, Amcache.hve), from the public format description. Read-only and defensive: every offset is
//! bounds-checked, lists are cycle- and size-limited, and a damaged cell gives `None`/an error for that key
//! rather than a panic, because evidence is often damaged.
//!
//! A hive is a 4096-byte base block ("regf") followed by bins ("hbin") of cells. A cell starts with a signed
//! 32-bit size (negative = in use). Keys are `nk` cells; their subkeys are listed by `lf`/`lh`/`li`/`ri` cells
//! and their values by an array of `vk` cells. Offsets are relative to the end of the base block.
//! Transaction logs (`.LOG1`/`.LOG2`) are applied by [`Hive::apply_logs`].

use std::collections::HashSet;

const BASE: usize = 4096;
/// Where the entries of a modern transaction log start (after its 512-byte header).
const LOG_ENTRIES: usize = 512;
const MAX_DEPTH: usize = 512;
const BIG_DATA_SEGMENT: usize = 16344;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    None,
    Sz,
    ExpandSz,
    Binary,
    Dword,
    DwordBe,
    Link,
    MultiSz,
    ResourceList,
    FullResourceDescriptor,
    ResourceRequirements,
    Qword,
    Other(u32),
}

impl ValueKind {
    fn from(t: u32) -> Self {
        match t {
            0 => Self::None,
            1 => Self::Sz,
            2 => Self::ExpandSz,
            3 => Self::Binary,
            4 => Self::Dword,
            5 => Self::DwordBe,
            6 => Self::Link,
            7 => Self::MultiSz,
            8 => Self::ResourceList,
            9 => Self::FullResourceDescriptor,
            10 => Self::ResourceRequirements,
            11 => Self::Qword,
            o => Self::Other(o),
        }
    }

    pub fn name(&self) -> String {
        match self {
            Self::None => "REG_NONE".into(),
            Self::Sz => "REG_SZ".into(),
            Self::ExpandSz => "REG_EXPAND_SZ".into(),
            Self::Binary => "REG_BINARY".into(),
            Self::Dword => "REG_DWORD".into(),
            Self::DwordBe => "REG_DWORD_BIG_ENDIAN".into(),
            Self::Link => "REG_LINK".into(),
            Self::MultiSz => "REG_MULTI_SZ".into(),
            Self::ResourceList => "REG_RESOURCE_LIST".into(),
            Self::FullResourceDescriptor => "REG_FULL_RESOURCE_DESCRIPTOR".into(),
            Self::ResourceRequirements => "REG_RESOURCE_REQUIREMENTS_LIST".into(),
            Self::Qword => "REG_QWORD".into(),
            Self::Other(t) => format!("type {t}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Value {
    /// Empty for the key's (Default) value.
    pub name: String,
    pub kind: ValueKind,
    pub data: Vec<u8>,
}

fn utf16_le(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}

impl Value {
    /// REG_SZ / REG_EXPAND_SZ / REG_LINK text (up to the first NUL).
    pub fn as_string(&self) -> String {
        let s = utf16_le(&self.data);
        s.split('\0').next().unwrap_or("").to_string()
    }

    pub fn as_multi(&self) -> Vec<String> {
        utf16_le(&self.data).split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect()
    }

    pub fn as_u32(&self) -> Option<u32> {
        match (self.kind, self.data.get(..4)) {
            (ValueKind::DwordBe, Some(b)) => Some(u32::from_be_bytes(b.try_into().ok()?)),
            (_, Some(b)) => Some(u32::from_le_bytes(b.try_into().ok()?)),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self.data.len() {
            8.. => Some(u64::from_le_bytes(self.data[..8].try_into().ok()?)),
            4..=7 => self.as_u32().map(u64::from),
            _ => None,
        }
    }

    /// A readable form of any value (text, number, or hex for binary data).
    pub fn display(&self) -> String {
        match self.kind {
            ValueKind::Sz | ValueKind::ExpandSz | ValueKind::Link => self.as_string(),
            ValueKind::MultiSz => self.as_multi().join(" | "),
            ValueKind::Dword | ValueKind::DwordBe => self.as_u32().map_or(String::new(), |v| format!("{v} (0x{v:x})")),
            ValueKind::Qword => self.as_u64().map_or(String::new(), |v| format!("{v} (0x{v:x})")),
            _ => {
                let n = self.data.len().min(64);
                let mut s: String = self.data[..n].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
                if self.data.len() > n {
                    s.push_str(&format!(" ... ({} bytes)", self.data.len()));
                }
                s
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Key<'a> {
    hive: &'a Hive,
    off: u32,
}

#[derive(Debug)]
pub struct Hive {
    d: Vec<u8>,
    root: u32,
    /// Internal file name stored in the base block (often a path such as `\??\C:\...\NTUSER.DAT`).
    pub file_name: String,
    /// FILETIME of the base block's last write.
    pub last_written: u64,
    pub major: u32,
    pub minor: u32,
    pub seq1: u32,
    pub seq2: u32,
    /// Notes: damaged checksum, mismatching sequence numbers, applied logs.
    pub notes: Vec<String>,
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Windows FILETIME (100 ns since 1601) as Unix seconds; 0 and absurd values give None.
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    (0..=4_102_444_800).contains(&secs).then_some(secs)
}

fn base_checksum(b: &[u8]) -> u32 {
    let mut x = 0u32;
    for i in 0..127 {
        x ^= u32le(b, i * 4).unwrap_or(0);
    }
    match x {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        v => v,
    }
}

impl Hive {
    pub fn parse(data: Vec<u8>) -> Result<Hive, String> {
        if data.len() < BASE + 32 || &data[..4] != b"regf" {
            return Err("not a registry hive (no 'regf' signature)".into());
        }
        let mut notes = Vec::new();
        let (seq1, seq2) = (u32le(&data, 4).unwrap_or(0), u32le(&data, 8).unwrap_or(0));
        if seq1 != seq2 {
            notes.push(format!("hive was not cleanly closed (sequence numbers {seq1} and {seq2}); apply its transaction logs"));
        }
        if base_checksum(&data) != u32le(&data, 508).unwrap_or(0) {
            notes.push("base block checksum does not match".into());
        }
        let root = u32le(&data, 36).ok_or("truncated base block")?;
        let fname = data.get(48..48 + 64).map(utf16_le).unwrap_or_default().trim_end_matches('\0').to_string();
        let mut h = Hive {
            last_written: u64le(&data, 12).unwrap_or(0),
            major: u32le(&data, 20).unwrap_or(0),
            minor: u32le(&data, 24).unwrap_or(0),
            d: data,
            root,
            file_name: fname,
            seq1,
            seq2,
            notes,
        };
        if h.key_at(root).is_none() {
            // A hive that needs its transaction logs can have a damaged root until they are applied.
            h.notes.push("the root key cell is missing or damaged".into());
        }
        Ok(h)
    }

    /// The bytes of the cell at `off` if it is in use (without its size field).
    fn cell(&self, off: u32) -> Option<&[u8]> {
        let p = BASE.checked_add(off as usize)?;
        let size = i32::from_le_bytes(self.d.get(p..p + 4)?.try_into().ok()?);
        if size >= 0 {
            return None;
        }
        let len = size.unsigned_abs() as usize;
        if len < 8 {
            return None;
        }
        self.d.get(p + 4..p.checked_add(len)?)
    }

    fn key_at(&self, off: u32) -> Option<Key<'_>> {
        let c = self.cell(off)?;
        (c.get(..2)? == b"nk" && c.len() >= 76).then_some(Key { hive: self, off })
    }

    pub fn root(&self) -> Key<'_> {
        Key { hive: self, off: self.root }
    }

    /// Find a key by path (`\` or `/` separated, case-insensitive), starting at the root.
    pub fn open(&self, path: &str) -> Option<Key<'_>> {
        let mut k = self.root();
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            k = k.subkey(part)?;
        }
        Some(k)
    }

    /// The whole hive as held in memory (base block and bins), after any applied logs.
    pub fn bytes(&self) -> &[u8] {
        &self.d
    }

    /// Raw size of the hive data after the base block (for bookkeeping).
    pub fn len(&self) -> usize {
        self.d.len()
    }

    pub fn is_empty(&self) -> bool {
        self.d.is_empty()
    }

    /// Apply transaction logs (`.LOG1` and `.LOG2`, in any order) the way Windows does when it loads a hive that
    /// was not closed cleanly. Only the modern format (Windows 8.1 and later: `HvLE` entries holding whole dirty
    /// pages) is understood; logs of older Windows versions are reported in `notes` and ignored. Entries are used
    /// from the hive's secondary sequence number onward and only while the numbers continue without a gap.
    /// Entry checksums (Marvin32) are not verified; entries are checked by structure instead. The data is changed
    /// in memory only; the evidence is never written. Returns the number of pages applied.
    pub fn apply_logs(&mut self, logs: &[&[u8]]) -> usize {
        // (sequence, hive bins size, pages as (offset, bytes))
        let mut entries: Vec<(u32, u32, Vec<(usize, &[u8])>)> = Vec::new();
        for log in logs {
            if log.len() < LOG_ENTRIES + 40 || &log[..4] != b"regf" {
                continue;
            }
            if log.get(LOG_ENTRIES..LOG_ENTRIES + 4) != Some(b"HvLE") {
                self.notes.push("a transaction log is in the old format (before Windows 8.1) and was not applied".into());
                continue;
            }
            let mut p = LOG_ENTRIES;
            while p + 40 <= log.len() && &log[p..p + 4] == b"HvLE" {
                let size = u32le(log, p + 4).unwrap_or(0) as usize;
                let seq = u32le(log, p + 12).unwrap_or(0);
                let bins = u32le(log, p + 16).unwrap_or(0);
                let dirty = u32le(log, p + 20).unwrap_or(0) as usize;
                if size < 40 || size % 512 != 0 || p + size > log.len() || dirty > 1 << 20 {
                    break;
                }
                let mut pages = Vec::new();
                let mut q = p + 40 + dirty * 8;
                let mut ok = true;
                for i in 0..dirty {
                    let off = u32le(log, p + 40 + i * 8).unwrap_or(0) as usize;
                    let len = u32le(log, p + 44 + i * 8).unwrap_or(0) as usize;
                    match log.get(q..q + len) {
                        Some(page) if len > 0 && len % 4096 == 0 && off % 4096 == 0 && q + len <= p + size => pages.push((off, page)),
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                    q += len;
                }
                if !ok {
                    break;
                }
                entries.push((seq, bins, pages));
                p += size;
            }
        }
        if entries.is_empty() {
            return 0;
        }
        entries.sort_by_key(|e| e.0);
        let mut want = self.seq2;
        let mut applied = 0;
        let mut started = false;
        for (seq, bins, pages) in entries {
            if !started && seq != want {
                continue; // older entries are already in the hive
            }
            if seq != want {
                self.notes.push(format!("transaction log has a gap before sequence {seq}; later entries were not applied"));
                break;
            }
            started = true;
            for (off, page) in pages {
                let dst = BASE + off;
                if dst + page.len() > self.d.len() {
                    self.d.resize(dst + page.len(), 0);
                }
                self.d[dst..dst + page.len()].copy_from_slice(page);
                applied += 1;
            }
            let _ = bins;
            want = seq.wrapping_add(1);
        }
        if applied > 0 {
            self.seq1 = want;
            self.seq2 = want;
            self.notes.retain(|n| !n.contains("not cleanly closed"));
            self.notes.push(format!("applied {applied} page(s) from transaction logs"));
        }
        applied
    }
}

impl<'a> Key<'a> {
    fn data(&self) -> &'a [u8] {
        self.hive.cell(self.off).unwrap_or(&[])
    }

    pub fn offset(&self) -> u32 {
        self.off
    }

    pub fn name(&self) -> String {
        let c = self.data();
        let len = u16le(c, 72).unwrap_or(0) as usize;
        let Some(raw) = c.get(76..76 + len) else { return String::new() };
        if u16le(c, 2).unwrap_or(0) & 0x20 != 0 {
            raw.iter().map(|&b| b as char).collect()
        } else {
            utf16_le(raw)
        }
    }

    /// FILETIME the key was last written.
    pub fn last_written(&self) -> u64 {
        u64le(self.data(), 4).unwrap_or(0)
    }

    pub fn last_written_unix(&self) -> Option<i64> {
        filetime_to_unix(self.last_written())
    }

    /// Class name (used by some SYSTEM keys such as the boot key parts).
    pub fn class_name(&self) -> Option<String> {
        let c = self.data();
        let off = u32le(c, 48)?;
        let len = u16le(c, 74)? as usize;
        if off == 0xFFFF_FFFF || len == 0 {
            return None;
        }
        Some(utf16_le(self.hive.cell(off)?.get(..len)?).trim_end_matches('\0').to_string())
    }

    pub fn subkey_count(&self) -> usize {
        u32le(self.data(), 20).unwrap_or(0) as usize
    }

    pub fn subkeys(&self) -> Vec<Key<'a>> {
        let c = self.data();
        let (count, list) = (u32le(c, 20).unwrap_or(0) as usize, u32le(c, 28).unwrap_or(0xFFFF_FFFF));
        let mut out = Vec::new();
        if count == 0 || list == 0xFFFF_FFFF {
            return out;
        }
        let mut seen = HashSet::new();
        self.collect_subkeys(list, 0, &mut seen, &mut out);
        out
    }

    fn collect_subkeys(&self, list: u32, depth: usize, seen: &mut HashSet<u32>, out: &mut Vec<Key<'a>>) {
        if depth > 4 || !seen.insert(list) || out.len() > 1_000_000 {
            return;
        }
        let Some(c) = self.hive.cell(list) else { return };
        let n = u16le(c, 2).unwrap_or(0) as usize;
        match c.get(..2) {
            Some(b"lf") | Some(b"lh") => {
                for i in 0..n {
                    if let Some(off) = u32le(c, 4 + i * 8) {
                        if let Some(k) = self.hive.key_at(off) {
                            out.push(k);
                        }
                    }
                }
            }
            Some(b"li") => {
                for i in 0..n {
                    if let Some(off) = u32le(c, 4 + i * 4) {
                        if let Some(k) = self.hive.key_at(off) {
                            out.push(k);
                        }
                    }
                }
            }
            Some(b"ri") => {
                for i in 0..n {
                    if let Some(off) = u32le(c, 4 + i * 4) {
                        self.collect_subkeys(off, depth + 1, seen, out);
                    }
                }
            }
            _ => {}
        }
    }

    /// A direct subkey by name (case-insensitive).
    pub fn subkey(&self, name: &str) -> Option<Key<'a>> {
        self.subkeys().into_iter().find(|k| k.name().eq_ignore_ascii_case(name))
    }

    /// A key below this one by relative path.
    pub fn open(&self, path: &str) -> Option<Key<'a>> {
        let mut k = *self;
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            k = k.subkey(part)?;
        }
        Some(k)
    }

    pub fn value_count(&self) -> usize {
        u32le(self.data(), 36).unwrap_or(0) as usize
    }

    pub fn values(&self) -> Vec<Value> {
        let c = self.data();
        let (count, list) = (u32le(c, 36).unwrap_or(0) as usize, u32le(c, 40).unwrap_or(0xFFFF_FFFF));
        let mut out = Vec::new();
        if count == 0 || count > 1 << 20 || list == 0xFFFF_FFFF {
            return out;
        }
        let Some(l) = self.hive.cell(list) else { return out };
        for i in 0..count {
            if let Some(off) = u32le(l, i * 4) {
                if let Some(v) = self.hive.value_at(off) {
                    out.push(v);
                }
            }
        }
        out
    }

    /// A value by name (case-insensitive; "" is the default value).
    pub fn value(&self, name: &str) -> Option<Value> {
        self.values().into_iter().find(|v| v.name.eq_ignore_ascii_case(name))
    }
}

impl Hive {
    fn value_at(&self, off: u32) -> Option<Value> {
        let c = self.cell(off)?;
        if c.get(..2)? != b"vk" || c.len() < 20 {
            return None;
        }
        let name_len = u16le(c, 2)? as usize;
        let raw_len = u32le(c, 4)?;
        let data_off = u32le(c, 8)?;
        let kind = ValueKind::from(u32le(c, 12)?);
        let flags = u16le(c, 16)?;
        let nb = c.get(20..20 + name_len)?;
        let name = if flags & 1 != 0 { nb.iter().map(|&b| b as char).collect() } else { utf16_le(nb) };
        let len = (raw_len & 0x7FFF_FFFF) as usize;
        let data = if raw_len & 0x8000_0000 != 0 {
            c.get(8..8 + len.min(4))?.to_vec()
        } else if len == 0 || data_off == 0xFFFF_FFFF {
            Vec::new()
        } else {
            let cell = self.cell(data_off)?;
            if len > BIG_DATA_SEGMENT && cell.get(..2) == Some(b"db") {
                let n = u16le(cell, 2)? as usize;
                let list = self.cell(u32le(cell, 4)?)?;
                let mut v = Vec::with_capacity(len.min(1 << 28));
                for i in 0..n {
                    let seg = self.cell(u32le(list, i * 4)?)?;
                    let take = (len - v.len()).min(BIG_DATA_SEGMENT).min(seg.len());
                    v.extend_from_slice(&seg[..take]);
                    if v.len() >= len {
                        break;
                    }
                }
                v
            } else {
                cell.get(..len.min(cell.len()))?.to_vec()
            }
        };
        Some(Value { name, kind, data })
    }
}

/// Walk every key below `key` (depth-first, the key itself first) calling `f(path, key)`.
pub fn walk<'a>(key: Key<'a>, path: &str, f: &mut dyn FnMut(&str, Key<'a>)) {
    fn go<'a>(key: Key<'a>, path: &str, depth: usize, seen: &mut HashSet<u32>, f: &mut dyn FnMut(&str, Key<'a>)) {
        if depth > MAX_DEPTH || !seen.insert(key.off) {
            return;
        }
        f(path, key);
        for k in key.subkeys() {
            let p = if path.is_empty() { k.name() } else { format!("{path}\\{}", k.name()) };
            go(k, &p, depth + 1, seen, f);
        }
    }
    go(key, path, 0, &mut HashSet::new(), f);
}

#[cfg(test)]
pub(crate) mod testhive {
    //! A tiny hive writer for tests: keys with values, written as one bin of cells.

    pub struct B {
        pub cells: Vec<u8>,
    }

    pub enum V {
        Sz(&'static str, &'static str),
        Dword(&'static str, u32),
        Bin(&'static str, Vec<u8>),
    }

    impl B {
        pub fn new() -> Self {
            B { cells: vec![0; 32] } // hbin header placeholder
        }
        /// Add a cell, return its offset (relative to the end of the base block).
        pub fn cell(&mut self, body: &[u8]) -> u32 {
            let off = self.cells.len() as u32;
            let size = (4 + body.len()).div_ceil(8) * 8;
            self.cells.extend_from_slice(&(-(size as i32)).to_le_bytes());
            self.cells.extend_from_slice(body);
            self.cells.resize(off as usize + size, 0);
            off
        }
        pub fn vk(&mut self, v: &V) -> u32 {
            let (name, kind, data): (&str, u32, Vec<u8>) = match v {
                V::Sz(n, s) => (n, 1, s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect()),
                V::Dword(n, d) => (n, 4, d.to_le_bytes().to_vec()),
                V::Bin(n, b) => (n, 3, b.clone()),
            };
            let mut c = vec![0u8; 20];
            c[..2].copy_from_slice(b"vk");
            c[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            let (len, off) = if data.len() <= 4 {
                let mut o = [0u8; 4];
                o[..data.len()].copy_from_slice(&data);
                (data.len() as u32 | 0x8000_0000, u32::from_le_bytes(o))
            } else {
                (data.len() as u32, self.cell(&data))
            };
            c[4..8].copy_from_slice(&len.to_le_bytes());
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&kind.to_le_bytes());
            c[16..18].copy_from_slice(&1u16.to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            self.cell(&c)
        }
        pub fn nk(&mut self, name: &str, time: u64, subs: &[u32], vals: &[V], root: bool) -> u32 {
            let vlist: Vec<u32> = vals.iter().map(|v| self.vk(v)).collect();
            let vl = if vlist.is_empty() { 0xFFFF_FFFF } else { self.cell(&vlist.iter().flat_map(|o| o.to_le_bytes()).collect::<Vec<_>>()) };
            let sl = if subs.is_empty() {
                0xFFFF_FFFF
            } else {
                let mut l = b"lh".to_vec();
                l.extend_from_slice(&(subs.len() as u16).to_le_bytes());
                for s in subs {
                    l.extend_from_slice(&s.to_le_bytes());
                    l.extend_from_slice(&0u32.to_le_bytes());
                }
                self.cell(&l)
            };
            let mut c = vec![0u8; 76];
            c[..2].copy_from_slice(b"nk");
            c[2..4].copy_from_slice(&(0x20u16 | if root { 0x04 } else { 0 }).to_le_bytes());
            c[4..12].copy_from_slice(&time.to_le_bytes());
            c[20..24].copy_from_slice(&(subs.len() as u32).to_le_bytes());
            c[28..32].copy_from_slice(&sl.to_le_bytes());
            c[36..40].copy_from_slice(&(vals.len() as u32).to_le_bytes());
            c[40..44].copy_from_slice(&vl.to_le_bytes());
            c[48..52].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            c[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            c.extend_from_slice(name.as_bytes());
            self.cell(&c)
        }
        pub fn finish(mut self, root: u32) -> Vec<u8> {
            let pad = (4096 - self.cells.len() % 4096) % 4096;
            self.cells.resize(self.cells.len() + pad, 0);
            let total = self.cells.len();
            self.cells[..4].copy_from_slice(b"hbin");
            self.cells[8..12].copy_from_slice(&(total as u32).to_le_bytes());
            let mut d = vec![0u8; 4096];
            d[..4].copy_from_slice(b"regf");
            d[4..8].copy_from_slice(&1u32.to_le_bytes());
            d[8..12].copy_from_slice(&1u32.to_le_bytes());
            d[20..24].copy_from_slice(&1u32.to_le_bytes());
            d[24..28].copy_from_slice(&5u32.to_le_bytes());
            d[36..40].copy_from_slice(&root.to_le_bytes());
            d[40..44].copy_from_slice(&(total as u32).to_le_bytes());
            let ck = super::base_checksum(&d);
            d[508..512].copy_from_slice(&ck.to_le_bytes());
            d.extend_from_slice(&self.cells);
            d
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testhive::*;
    use super::*;

    fn sample() -> Vec<u8> {
        let mut b = B::new();
        let t = (11_644_473_600u64 + 1_700_000_000) * 10_000_000;
        let run = b.nk("Run", t, &[], &[V::Sz("Updater", "C:\\Program Files\\x\\up.exe"), V::Dword("Flag", 7), V::Bin("Blob", vec![1, 2, 3, 4, 5, 6])], false);
        let sw = b.nk("Software", t + 10_000_000, &[run], &[V::Sz("", "default text")], false);
        let root = b.nk("ROOT", t, &[sw], &[], true);
        b.finish(root)
    }

    #[test]
    fn keys_values_and_paths() {
        let h = Hive::parse(sample()).unwrap();
        assert!(h.notes.is_empty(), "{:?}", h.notes);
        assert_eq!(h.root().name(), "ROOT");
        let run = h.open("software\\RUN").unwrap();
        assert_eq!(run.name(), "Run");
        assert_eq!(run.last_written_unix(), Some(1_700_000_000));
        let vals = run.values();
        assert_eq!(vals.len(), 3);
        assert_eq!(run.value("updater").unwrap().as_string(), "C:\\Program Files\\x\\up.exe");
        assert_eq!(run.value("Flag").unwrap().as_u32(), Some(7));
        assert_eq!(run.value("Blob").unwrap().data, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(h.open("Software").unwrap().value("").unwrap().as_string(), "default text");
        assert!(h.open("Software\\Nope").is_none());
        let mut seen = Vec::new();
        walk(h.root(), "", &mut |p, _| seen.push(p.to_string()));
        assert_eq!(seen, ["", "Software", "Software\\Run"]);
    }

    #[test]
    fn damaged_input_does_not_panic() {
        assert!(Hive::parse(vec![0; 10]).is_err());
        let good = sample();
        // Flip bytes everywhere: parsing and walking must never panic.
        for i in (4096..good.len()).step_by(7) {
            let mut d = good.clone();
            d[i] ^= 0xA5;
            if let Ok(h) = Hive::parse(d) {
                walk(h.root(), "", &mut |_, k| {
                    let _ = k.values();
                    let _ = k.name();
                });
            }
        }
        let mut d = good;
        d[508] ^= 1;
        assert!(Hive::parse(d).unwrap().notes.iter().any(|n| n.contains("checksum")));
    }
}
