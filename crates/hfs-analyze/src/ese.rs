//! A read-only reader for ESE ("JET Blue", Extensible Storage Engine) database files such as `WebCacheV01.dat`
//! (Internet Explorer and legacy Edge history), `SRUDB.dat`, `Windows.edb` and `NTDS.dit`.
//!
//! The whole file is held in memory; tables are read by walking their B+ trees. Records are decoded from the
//! on-disk format: fixed columns, variable columns and tagged columns (including multi-values, compressed values
//! and long values kept in the table's separate long-value tree). Nothing is written, and the transaction logs are
//! not replayed: a database that was not shut down cleanly (`state() != 3`) may lack its newest changes.
//!
//! Layout, as published by Microsoft's open-sourced engine and as described by the libesedb project:
//! - page `n` (logical) sits at byte `(n + 1) * page_size`; the first two pages are the file header and its shadow;
//! - a page has a 40 byte header (80 bytes when pages are larger than 8 KB), a data area, and an array of 4 byte
//!   tags at its end; tag 0 is the page's key prefix, the others are the nodes;
//! - the catalog (`MSysObjects`) is a B+ tree with root page 4 that describes every table, column and long-value tree.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

const MAGIC: u32 = 0x89AB_CDEF;
const CATALOG_ROOT: u32 = 4;

const PAGE_ROOT: u32 = 0x01;
const PAGE_LEAF: u32 = 0x02;

const TAG_COMPRESSED: u16 = 0x04;

const FLD_COMPRESSED: u8 = 0x02;
const FLD_SEPARATED: u8 = 0x04;
const FLD_MULTI: u8 = 0x08;
const FLD_TWO: u8 = 0x10;
const FLD_NULL: u8 = 0x20;

// JET column types
const T_BIT: u32 = 1;
const T_UBYTE: u32 = 2;
const T_SHORT: u32 = 3;
const T_LONG: u32 = 4;
const T_CURRENCY: u32 = 5;
const T_SINGLE: u32 = 6;
const T_DOUBLE: u32 = 7;
const T_DATETIME: u32 = 8;
const T_BINARY: u32 = 9;
const T_TEXT: u32 = 10;
const T_LONGBINARY: u32 = 11;
const T_LONGTEXT: u32 = 12;
const T_ULONG: u32 = 14;
const T_LONGLONG: u32 = 15;
const T_GUID: u32 = 16;
const T_USHORT: u32 = 17;

/// One decoded column value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    /// Every integer type, bit and date/time (as the raw 64-bit number).
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
}

impl Value {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

#[derive(Debug, Clone)]
pub struct Column {
    pub id: u32,
    pub name: String,
    /// The JET column type number (see `T_*`).
    pub typ: u32,
    size: usize,
    offset: usize,
    codepage: u32,
    default: Option<Vec<u8>>,
}

impl Column {
    /// Type name for listings.
    pub fn type_name(&self) -> &'static str {
        match self.typ {
            T_BIT => "Bit",
            T_UBYTE => "UnsignedByte",
            T_SHORT => "Short",
            T_LONG => "Long",
            T_CURRENCY => "Currency",
            T_SINGLE => "IEEESingle",
            T_DOUBLE => "IEEEDouble",
            T_DATETIME => "DateTime",
            T_BINARY => "Binary",
            T_TEXT => "Text",
            T_LONGBINARY => "LongBinary",
            T_LONGTEXT => "LongText",
            T_ULONG => "UnsignedLong",
            T_LONGLONG => "LongLong",
            T_GUID => "GUID",
            T_USHORT => "UnsignedShort",
            _ => "Other",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    root: u32,
    lv_root: Option<u32>,
    pub columns: Vec<Column>,
    next_fixed_offset: usize,
}

impl Table {
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }
}

/// One record: values aligned with `Table::columns`.
#[derive(Debug, Clone)]
pub struct Row(pub Vec<Value>);

pub struct Database<'a> {
    data: &'a [u8],
    page_size: usize,
    small: bool,
    state: u32,
    pub tables: Vec<Table>,
    /// Long-value trees already read: tree root page -> (long value id, reversed -> size and chunks).
    lv_cache: RefCell<HashMap<u32, HashMap<Vec<u8>, LongValue>>>,
}

struct LongValue {
    size: usize,
    chunks: Vec<(u32, Vec<u8>)>,
}

struct Page<'a> {
    buf: &'a [u8],
    flags: u32,
    next: u32,
    tag_count: usize,
    reserved: usize,
    data_start: usize,
    small: bool,
}

struct Node<'a> {
    key: Vec<u8>,
    data: &'a [u8],
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

impl<'a> Page<'a> {
    fn parse(buf: &'a [u8], small: bool) -> Option<Page<'a>> {
        if buf.len() < 40 {
            return None;
        }
        let flags = u32le(buf, 36)?;
        let next = u32le(buf, 16)?;
        let tags = u16le(buf, 34)?;
        Some(Page { buf, flags, next, tag_count: usize::from(tags & 0x0FFF), reserved: usize::from((tags >> 12).max(1)), data_start: if small { 40 } else { 80 }, small })
    }

    fn is_leaf(&self) -> bool {
        self.flags & PAGE_LEAF != 0
    }

    fn node_count(&self) -> usize {
        self.tag_count.saturating_sub(self.reserved)
    }

    /// (tag flags, data) of tag `n`.
    fn tag(&self, n: usize) -> Option<(u16, &'a [u8])> {
        if n >= self.tag_count {
            return None;
        }
        let at = self.buf.len().checked_sub((n + 1) * 4)?;
        let cb = u16le(self.buf, at)?;
        let ib = u16le(self.buf, at + 2)?;
        let mask = if self.small { 0x1FFF } else { 0x7FFF };
        let (size, offset) = (usize::from(cb & mask), usize::from(ib & mask));
        let start = self.data_start + offset;
        let data = self.buf.get(start..(start + size).min(self.buf.len()))?;
        let flags = if self.small { ib >> 13 } else if data.len() >= 2 { u16::from(data[1] >> 5) } else { 0 };
        Some((flags, data))
    }

    fn node(&self, n: usize) -> Option<Node<'a>> {
        let (flags, buf) = self.tag(n + 1)?;
        let mut off = 0usize;
        let mut key = Vec::new();
        if buf.len() >= 2 && flags & TAG_COMPRESSED != 0 {
            let psize = usize::from(u16le(buf, 0)? & 0x1FFF);
            if self.flags & PAGE_ROOT == 0 {
                let prefix = self.tag(0).map(|t| t.1).unwrap_or(&[]);
                key.extend_from_slice(&prefix[..psize.min(prefix.len())]);
                key.resize(psize, 0);
            } else {
                key.resize(psize, 0);
            }
            off += 2;
        }
        if buf.len() >= off + 2 {
            let ksize = usize::from(u16le(buf, off)? & 0x1FFF);
            off += 2;
            key.extend_from_slice(buf.get(off..off + ksize)?);
            off += ksize;
        }
        Some(Node { key, data: buf.get(off..)? })
    }
}

fn decompress(buf: &[u8]) -> Option<Vec<u8>> {
    let first = *buf.first()?;
    match first >> 3 {
        1 => Some(sevenbit(&buf[1..], false)),
        2 => Some(sevenbit(&buf[1..], true)),
        3 => buf.get(3..).and_then(lzxpress),
        5 | 6 => None, // XPRESS9 / XPRESS10: not supported
        _ => Some(buf.to_vec()),
    }
}

fn sevenbit(src: &[u8], wide: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let (mut val, mut shift) = (0u32, 0u32);
    for &b in src {
        val |= u32::from(b) << shift;
        out.push((val & 0x7F) as u8);
        if wide {
            out.push(0);
        }
        val >>= 7;
        shift += 1;
        if shift == 7 {
            out.push((val & 0x7F) as u8);
            if wide {
                out.push(0);
            }
            val >>= 7;
            shift = 0;
        }
    }
    out
}

/// LZXPRESS (plain LZ77, [MS-XCA] 2.4).
fn lzxpress(src: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut flag_count = 0u32;
    let mut half_at: Option<usize> = None;
    let rd8 = |p: &mut usize| -> Option<u8> {
        let v = *src.get(*p)?;
        *p += 1;
        Some(v)
    };
    while pos < src.len() {
        if flag_count == 0 {
            flags = u32le(src, pos)?;
            pos += 4;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & (1 << flag_count) == 0 {
            out.push(rd8(&mut pos)?);
        } else {
            if pos == src.len() {
                break;
            }
            let m = u16le(src, pos)? as usize;
            pos += 2;
            let (mut offset, mut length) = (m / 8, m % 8);
            offset += 1;
            if length == 7 {
                match half_at.take() {
                    None => {
                        half_at = Some(pos);
                        length = usize::from(rd8(&mut pos)? % 16);
                    }
                    Some(at) => {
                        length = usize::from(*src.get(at)? / 16);
                    }
                }
                if length == 15 {
                    length = usize::from(rd8(&mut pos)?);
                    if length == 255 {
                        length = u16le(src, pos)? as usize;
                        pos += 2;
                        if length == 0 {
                            length = u32le(src, pos)? as usize;
                            pos += 4;
                        }
                        if length < 15 + 7 {
                            return None;
                        }
                        length -= 15 + 7;
                    }
                    length += 15;
                }
                length += 7;
            }
            length += 3;
            if offset > out.len() {
                return None;
            }
            for _ in 0..length {
                let b = out[out.len() - offset];
                out.push(b);
            }
        }
    }
    Some(out)
}

fn decode_text(raw: &[u8], codepage: u32) -> String {
    let t = match codepage {
        1200 => {
            let u: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&u)
        }
        1252 => encoding_rs::WINDOWS_1252.decode(raw).0.into_owned(),
        _ => raw.iter().map(|&b| b as char).collect(),
    };
    t.trim_end_matches('\0').to_string()
}

fn type_size(t: u32) -> usize {
    match t {
        T_BIT | T_UBYTE => 1,
        T_SHORT | T_USHORT => 2,
        T_LONG | T_ULONG | T_SINGLE => 4,
        T_CURRENCY | T_DOUBLE | T_DATETIME | T_LONGLONG => 8,
        T_GUID => 16,
        _ => 0,
    }
}

fn is_text(t: u32) -> bool {
    t == T_TEXT || t == T_LONGTEXT
}

/// Turn the raw bytes of a (not long, not multi) value into a `Value`.
fn typed(col: &Column, raw: &[u8]) -> Value {
    let le = |n: usize| -> Option<[u8; 8]> {
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(raw.get(..n)?);
        Some(b)
    };
    match col.typ {
        T_BIT => Value::Int(i64::from(raw.first() == Some(&0xFF))),
        T_UBYTE => raw.first().map_or(Value::Null, |&b| Value::Int(i64::from(b))),
        T_SHORT => le(2).map_or(Value::Null, |b| Value::Int(i64::from(i16::from_le_bytes([b[0], b[1]])))),
        T_USHORT => le(2).map_or(Value::Null, |b| Value::Int(i64::from(u16::from_le_bytes([b[0], b[1]])))),
        T_LONG => le(4).map_or(Value::Null, |b| Value::Int(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))),
        T_ULONG => le(4).map_or(Value::Null, |b| Value::Int(i64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))),
        T_CURRENCY | T_DATETIME | T_LONGLONG => le(8).map_or(Value::Null, |b| Value::Int(i64::from_le_bytes(b))),
        t if is_text(t) => Value::Text(decode_text(raw, col.codepage)),
        _ => Value::Bytes(raw.to_vec()),
    }
}

/// The catalog's own columns (the catalog cannot describe itself).
fn catalog_table() -> Table {
    let defs: [(u32, &str, u32); 17] = [
        (1, "ObjidTable", T_LONG),
        (2, "Type", T_SHORT),
        (3, "Id", T_LONG),
        (4, "ColtypOrPgnoFDP", T_LONG),
        (5, "SpaceUsage", T_LONG),
        (6, "Flags", T_LONG),
        (7, "PagesOrLocale", T_LONG),
        (8, "RootFlag", T_BIT),
        (9, "RecordOffset", T_SHORT),
        (10, "LCMapFlags", T_LONG),
        (11, "KeyMost", T_USHORT),
        (12, "LVChunkMax", T_LONG),
        (128, "Name", T_TEXT),
        (129, "Stats", T_BINARY),
        (130, "TemplateTable", T_TEXT),
        (131, "DefaultValue", T_BINARY),
        (132, "KeyFldIDs", T_BINARY),
    ];
    let mut t = Table { name: "MSysObjects".into(), root: CATALOG_ROOT, lv_root: None, columns: Vec::new(), next_fixed_offset: 0 };
    for (id, name, typ) in defs {
        add_column(&mut t, Column { id, name: name.into(), typ, size: type_size(typ), offset: 0, codepage: 20127, default: None });
    }
    t
}

fn add_column(t: &mut Table, mut c: Column) {
    if c.id < 128 {
        c.offset = t.next_fixed_offset;
        t.next_fixed_offset += c.size;
    }
    t.columns.push(c);
}

impl<'a> Database<'a> {
    pub fn open(data: &'a [u8]) -> Result<Database<'a>, String> {
        if data.len() < 4096 || u32le(data, 4) != Some(MAGIC) {
            return Err("not an ESE database (the signature at offset 4 is wrong)".into());
        }
        let major = u32le(data, 232).unwrap_or(0);
        if major < 9 {
            return Err(format!("unsupported ESE format revision {major}"));
        }
        let ps = u32le(data, 236).unwrap_or(0) as usize;
        let page_size = if ps == 0 { 4096 } else { ps };
        if !(page_size == 4096 || page_size == 8192 || page_size == 16384 || page_size == 32768) {
            return Err(format!("unsupported ESE page size {page_size}"));
        }
        let mut db = Database { data, page_size, small: page_size <= 8192, state: u32le(data, 52).unwrap_or(0), tables: Vec::new(), lv_cache: RefCell::new(HashMap::new()) };
        db.read_catalog()?;
        Ok(db)
    }

    /// The database state: 3 = clean shutdown, 2 = dirty shutdown (log files hold newer changes).
    pub fn state(&self) -> u32 {
        self.state
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name == name)
    }

    fn page(&self, n: u32) -> Option<Page<'a>> {
        let start = (n as usize).checked_add(1)?.checked_mul(self.page_size)?;
        Page::parse(self.data.get(start..start + self.page_size)?, self.small)
    }

    /// All leaf nodes of the B+ tree rooted at `root`, in order: (key, data, flags of its page).
    fn leaves(&self, root: u32) -> Vec<(Vec<u8>, &'a [u8], u32)> {
        let mut out = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut last_leaf: Option<u32> = None;
        self.walk(root, 0, &mut seen, &mut out, &mut last_leaf);
        // Follow the sibling links past the last leaf reached through the branches (dirty databases).
        let mut next = last_leaf.and_then(|n| self.page(n)).map(|p| p.next).unwrap_or(0);
        while next != 0 && seen.insert(next) {
            let Some(p) = self.page(next) else { break };
            if !p.is_leaf() {
                break;
            }
            for i in 0..p.node_count() {
                if let Some(n) = p.node(i) {
                    out.push((n.key, n.data, p.flags));
                }
            }
            next = p.next;
        }
        out
    }

    fn walk(&self, pgno: u32, depth: usize, seen: &mut HashSet<u32>, out: &mut Vec<(Vec<u8>, &'a [u8], u32)>, last_leaf: &mut Option<u32>) {
        if depth > 40 || !seen.insert(pgno) {
            return;
        }
        let Some(p) = self.page(pgno) else { return };
        if p.is_leaf() {
            *last_leaf = Some(pgno);
            for i in 0..p.node_count() {
                if let Some(n) = p.node(i) {
                    out.push((n.key, n.data, p.flags));
                }
            }
        } else {
            for i in 0..p.node_count() {
                if let Some(n) = p.node(i) {
                    if let Some(child) = u32le(n.data, 0) {
                        self.walk(child, depth + 1, seen, out, last_leaf);
                    }
                }
            }
        }
    }

    fn read_catalog(&mut self) -> Result<(), String> {
        let cat = catalog_table();
        let leaves = self.leaves(CATALOG_ROOT);
        if leaves.is_empty() {
            return Err("the catalog (MSysObjects) is empty or unreadable".into());
        }
        let mut tables: Vec<Table> = Vec::new();
        for (_, data, pflags) in &leaves {
            let row = self.decode(&cat, data, *pflags, None);
            let get = |name: &str| cat.column_index(name).map(|i| row[i].clone()).unwrap_or(Value::Null);
            let (Some(kind), name) = (get("Type").as_i64(), get("Name")) else { continue };
            let name = name.as_text().unwrap_or("").to_string();
            let coltyp_or_pgno = get("ColtypOrPgnoFDP").as_i64().unwrap_or(0);
            match kind {
                1 => tables.push(Table { name, root: coltyp_or_pgno as u32, lv_root: None, columns: Vec::new(), next_fixed_offset: 0 }),
                2 => {
                    let Some(t) = tables.last_mut() else { continue };
                    let typ = coltyp_or_pgno as u32;
                    let id = get("Id").as_i64().unwrap_or(0) as u32;
                    let used = get("SpaceUsage").as_i64().unwrap_or(0) as usize;
                    let codepage = get("PagesOrLocale").as_i64().unwrap_or(0) as u32;
                    let default = match get("DefaultValue") {
                        Value::Bytes(b) if !b.is_empty() => Some(b),
                        _ => None,
                    };
                    let size = if used > 0 { used } else { type_size(typ) };
                    add_column(t, Column { id, name, typ, size, offset: 0, codepage: if is_text(typ) { codepage } else { 0 }, default });
                }
                4 => {
                    if let Some(t) = tables.last_mut() {
                        t.lv_root = Some(coltyp_or_pgno as u32);
                    }
                }
                _ => {}
            }
        }
        self.tables = tables;
        Ok(())
    }

    /// Every record of a table, values aligned with `table.columns`.
    pub fn rows(&self, table: &Table) -> Vec<Row> {
        self.leaves(table.root).iter().map(|(_, data, pflags)| Row(self.decode(table, data, *pflags, table.lv_root))).collect()
    }

    fn long_value(&self, lv_root: u32, id: &[u8]) -> Option<Vec<u8>> {
        let mut cache = self.lv_cache.borrow_mut();
        let tree = cache.entry(lv_root).or_insert_with(|| {
            let leaves = self.leaves(lv_root);
            // A long value id is 4 bytes in older databases and 8 in newer ones. Headers are keyed by the id alone
            // and chunks by the id plus a 4 byte offset, so 12 byte keys can only mean 8 byte ids.
            let width = if leaves.iter().any(|l| l.0.len() == 12) { 8 } else { 4 };
            let mut m: HashMap<Vec<u8>, LongValue> = HashMap::new();
            for (k, data, _) in leaves {
                // Keys are the long value id reversed to big endian; chunks add a 4 byte big endian offset.
                if k.len() == width {
                    let size = u32le(data, 4).unwrap_or(0) as usize;
                    m.entry(k).or_insert(LongValue { size, chunks: Vec::new() }).size = size;
                } else if k.len() == width + 4 {
                    let off = u32::from_be_bytes([k[width], k[width + 1], k[width + 2], k[width + 3]]);
                    m.entry(k[..width].to_vec()).or_insert(LongValue { size: 0, chunks: Vec::new() }).chunks.push((off, data.to_vec()));
                }
            }
            m
        });
        let rkey: Vec<u8> = id.iter().rev().copied().collect();
        let lv = tree.get(&rkey)?;
        let mut chunks = lv.chunks.clone();
        chunks.sort_by_key(|c| c.0);
        let mut out = Vec::new();
        for (i, (start, chunk)) in chunks.iter().enumerate() {
            let end = chunks.get(i + 1).map_or(lv.size as u32, |c| c.0);
            let expect = end.saturating_sub(*start) as usize;
            if chunk.len() != expect {
                out.extend(decompress(chunk)?);
            } else {
                out.extend_from_slice(chunk);
            }
        }
        Some(out)
    }

    /// Decode one record of `t` from a leaf node's data.
    fn decode(&self, t: &Table, data: &[u8], pflags: u32, lv_root: Option<u32>) -> Vec<Value> {
        let null_row = || vec![Value::Null; t.columns.len()];
        if data.len() < 4 {
            return null_row();
        }
        let last_fixed = usize::from(data[0]);
        let last_var = usize::from(data[1]);
        let end_fixed = usize::from(u16le(data, 2).unwrap_or(0));
        let bitmap_start = end_fixed.saturating_sub(last_fixed.div_ceil(8));
        let bitmap = data.get(bitmap_start..end_fixed).unwrap_or(&[]);
        let num_var = last_var.saturating_sub(127);
        let var_data_start = end_fixed + num_var * 2;
        let var_offsets: Vec<u16> = (0..num_var).filter_map(|i| u16le(data, end_fixed + i * 2)).collect();
        let tagged_start = var_data_start + var_offsets.last().map_or(0, |o| usize::from(o & 0x7FFF));

        // The tagged field directory: (identifier, raw offset word).
        let mut fields: Vec<(u32, u16)> = Vec::new();
        if data.len() >= tagged_start + 4 && pflags & 0x800 != 0 {
            let first = u32le(data, tagged_start).unwrap_or(0);
            let first_off = usize::from(((first >> 16) as u16) & if self.small { 0x1FFF } else { 0x7FFF });
            let count = first_off / 4;
            for i in 0..count.min(4096) {
                if let Some(v) = u32le(data, tagged_start + i * 4) {
                    fields.push((v & 0xFFFF, (v >> 16) as u16));
                }
            }
        }

        t.columns
            .iter()
            .map(|c| {
                let raw: Option<&[u8]> = if c.id < 128 {
                    if (c.id as usize) <= last_fixed {
                        let bit = (c.id - 1) as usize;
                        if bitmap.get(bit / 8).is_some_and(|b| b & (1 << (bit % 8)) != 0) {
                            None
                        } else {
                            data.get(4 + c.offset..4 + c.offset + c.size)
                        }
                    } else {
                        c.default.as_deref()
                    }
                } else if c.id < 256 {
                    if (c.id as usize) <= last_var {
                        let idx = (c.id - 128) as usize;
                        let start = if idx == 0 { 0 } else { usize::from(var_offsets.get(idx - 1).copied().unwrap_or(0) & 0x7FFF) };
                        match var_offsets.get(idx) {
                            Some(&end) if end & 0x8000 == 0 => data.get(var_data_start + start..var_data_start + usize::from(end)),
                            _ => None,
                        }
                    } else {
                        c.default.as_deref()
                    }
                } else {
                    return self.tagged_value(c, data, tagged_start, &fields, lv_root);
                };
                match raw {
                    None => Value::Null,
                    Some(r) if r.is_empty() && c.typ != T_TEXT && c.typ != T_BINARY => Value::Null,
                    Some(r) => typed(c, r),
                }
            })
            .collect()
    }

    fn tagged_value(&self, c: &Column, data: &[u8], tagged_start: usize, fields: &[(u32, u16)], lv_root: Option<u32>) -> Value {
        let Some(idx) = fields.iter().position(|f| f.0 == c.id) else {
            return c.default.as_deref().map_or(Value::Null, |d| typed(c, d));
        };
        let word = fields[idx].1;
        let (off, ext, null_small) = if self.small { (usize::from(word & 0x1FFF), word & 0x4000 != 0, word & 0x2000 != 0) } else { (usize::from(word & 0x7FFF), true, false) };
        let flags: u8 = if ext { data.get(tagged_start + off).copied().unwrap_or(0) } else { 0 };
        let is_null = if self.small { null_small } else { flags & FLD_NULL != 0 };
        if is_null {
            return Value::Null;
        }
        let start = tagged_start + off + usize::from(ext);
        let end = match fields.get(idx + 1) {
            Some(n) => tagged_start + usize::from(n.1 & if self.small { 0x1FFF } else { 0x7FFF }),
            None => data.len(),
        };
        let Some(raw) = data.get(start..end.max(start).min(data.len())) else { return Value::Null };

        let value: Vec<u8> = if flags & FLD_MULTI != 0 {
            // The first of the values only: enough for the columns read here.
            let first: Vec<u8> = if flags & FLD_TWO != 0 {
                let n = usize::from(raw.first().copied().unwrap_or(0));
                raw.get(1..1 + n).unwrap_or(&[]).to_vec()
            } else {
                let first_off = usize::from(u16le(raw, 0).unwrap_or(0) & 0x7FFF);
                let second = if first_off >= 4 { usize::from(u16le(raw, 2).unwrap_or(0) & 0x7FFF) } else { raw.len() };
                let sep = u16le(raw, 0).unwrap_or(0) & 0x8000 != 0;
                let piece = raw.get(first_off..second.min(raw.len())).unwrap_or(&[]);
                if sep {
                    match lv_root.and_then(|r| self.long_value(r, piece)) {
                        Some(v) => v,
                        None => return Value::Null,
                    }
                } else {
                    piece.to_vec()
                }
            };
            if flags & FLD_COMPRESSED != 0 {
                match decompress(&first) {
                    Some(d) => d,
                    None => return Value::Null,
                }
            } else {
                first
            }
        } else if flags & FLD_SEPARATED != 0 {
            match lv_root.and_then(|r| self.long_value(r, raw)) {
                Some(v) => v,
                None => return Value::Null,
            }
        } else if flags & FLD_COMPRESSED != 0 {
            match decompress(raw) {
                Some(d) => d,
                None => return Value::Null,
            }
        } else {
            raw.to_vec()
        };
        typed(c, &value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_bit_text_unpacks() {
        // "AB" packed 7 bits per character: 0x41 | (0x42 << 7) -> bytes 41 21
        let packed = [0x41u8, 0x21];
        assert_eq!(sevenbit(&packed, false)[..2], *b"AB");
        let wide = sevenbit(&packed, true);
        assert_eq!(&wide[..4], &[0x41, 0, 0x42, 0]);
    }

    #[test]
    fn lzxpress_literals_and_a_match() {
        // flags: bit31 = 0 (literal) x3, bit28 = 1 (match) ... "abcabcabc": literals a b c then a match of offset 3, length 6
        let mut src: Vec<u8> = Vec::new();
        let flags: u32 = 0b0001_0000_0000_0000_0000_0000_0000_0000; // 4th item is a match
        src.extend_from_slice(&flags.to_le_bytes());
        src.extend_from_slice(b"abc");
        let m: u16 = ((3 - 1) << 3) as u16 | (6 - 3) as u16; // offset 3, length 6 (stored minus 3)
        src.extend_from_slice(&m.to_le_bytes());
        assert_eq!(lzxpress(&src).unwrap(), b"abcabcabc");
    }

    #[test]
    fn a_non_ese_file_is_refused() {
        assert!(Database::open(&vec![0u8; 8192]).is_err());
    }
}
