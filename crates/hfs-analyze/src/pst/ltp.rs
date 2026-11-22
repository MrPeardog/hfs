//! PST / OST: the lists, tables and properties (LTP) layer ([MS-PST] section 2.3).
//!
//! A node's data blocks form a *heap-on-node* (HN): every block holds numbered allocations and a page map. On the heap
//! sit *BTrees-on-heap* (BTH); a *property context* (PC) is a BTH of properties, a *table context* (TC) a table whose
//! rows are fixed-size records. Large values live in subnodes.

use std::collections::HashMap;
use std::io;

use super::ndb::Ndb;

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}
fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Where a node's data and subnodes are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeRef {
    pub data: u64,
    pub sub: u64,
}

/// The decoded blocks of a heap-on-node.
pub struct Heap {
    blocks: Vec<Vec<u8>>,
}

impl Heap {
    pub fn load(ndb: &mut Ndb, data_bid: u64) -> io::Result<Self> {
        let blocks = ndb.data_blocks(data_bid)?;
        Self::from_blocks(blocks)
    }

    pub fn from_blocks(blocks: Vec<Vec<u8>>) -> io::Result<Self> {
        let first = blocks.first().ok_or_else(|| bad("the node has no data"))?;
        if first.len() < 12 || first[2] != 0xEC {
            return Err(bad("the node's data is not a heap (signature 0xEC missing)"));
        }
        Ok(Self { blocks })
    }

    pub fn client_sig(&self) -> u8 {
        self.blocks[0][3]
    }

    pub fn user_root(&self) -> u32 {
        le32(&self.blocks[0], 4)
    }

    pub fn blocks(&self) -> &[Vec<u8>] {
        &self.blocks
    }

    /// The bytes of the allocation `hid` names.
    pub fn alloc(&self, hid: u32) -> Option<&[u8]> {
        if hid & 0x1F != 0 {
            return None; // not an HID (a node id)
        }
        let idx = ((hid >> 5) & 0x7FF) as usize;
        let blk = (hid >> 16) as usize;
        if idx == 0 {
            return None;
        }
        let b = self.blocks.get(blk)?;
        if b.len() < 4 {
            return None;
        }
        let pm = le16(b, 0) as usize;
        if pm + 4 > b.len() {
            return None;
        }
        let c_alloc = le16(b, pm) as usize;
        if idx > c_alloc || pm + 4 + (c_alloc + 1) * 2 > b.len() {
            return None;
        }
        let start = le16(b, pm + 4 + (idx - 1) * 2) as usize;
        let end = le16(b, pm + 4 + idx * 2) as usize;
        if start > end || end > b.len() {
            return None;
        }
        Some(&b[start..end])
    }
}

/// All records of a BTree-on-heap whose header is the allocation `hid_header`: (key, data) pairs in tree order.
pub fn bth_records(heap: &Heap, hid_header: u32) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let h = heap.alloc(hid_header).ok_or_else(|| bad("a BTH header is missing"))?;
    if h.len() < 8 || h[0] != 0xB5 {
        return Err(bad("not a BTH header"));
    }
    let (cb_key, cb_ent, levels, root) = (h[1] as usize, h[2] as usize, h[3] as usize, le32(h, 4));
    let mut out = Vec::new();
    if root == 0 {
        return Ok(out);
    }
    if cb_key == 0 || cb_ent == 0 {
        return Err(bad("a BTH has zero-size keys or records"));
    }
    fn walk(heap: &Heap, hid: u32, level: usize, cb_key: usize, cb_ent: usize, out: &mut Vec<(Vec<u8>, Vec<u8>)>, depth: usize) -> io::Result<()> {
        if depth > 8 {
            return Err(bad("a BTH is nested too deeply"));
        }
        let a = heap.alloc(hid).ok_or_else(|| bad("a BTH node is missing from the heap"))?;
        if level == 0 {
            for rec in a.chunks_exact(cb_key + cb_ent) {
                out.push((rec[..cb_key].to_vec(), rec[cb_key..].to_vec()));
            }
        } else {
            for rec in a.chunks_exact(cb_key + 4) {
                walk(heap, le32(rec, cb_key), level - 1, cb_key, cb_ent, out, depth + 1)?;
            }
        }
        Ok(())
    }
    walk(heap, root, levels, cb_key, cb_ent, &mut out, 0)?;
    Ok(out)
}

/// The subnodes of a node, by local node id.
pub fn subnode_map(ndb: &mut Ndb, sub: u64) -> io::Result<HashMap<u32, NodeRef>> {
    Ok(ndb.subnodes(sub)?.into_iter().map(|(nid, data, sub)| (nid, NodeRef { data, sub })).collect())
}

// ------------------------------------------------------------------------------------------- property values

/// A property value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Float(f64),
    Bool(bool),
    /// A FILETIME as Unix seconds (UTC).
    Time(i64),
    Str(String),
    Bin(Vec<u8>),
    Guid([u8; 16]),
    /// An object stored in a subnode: (subnode id, size).
    Object(u32, u32),
    MultiInt(Vec<i64>),
    MultiStr(Vec<String>),
    MultiBin(Vec<Vec<u8>>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }
    pub fn as_bin(&self) -> Option<&[u8]> {
        match self {
            Value::Bin(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_time(&self) -> Option<i64> {
        match self {
            Value::Time(t) => Some(*t),
            _ => None,
        }
    }
}

pub const PT_I2: u16 = 0x0002;
pub const PT_LONG: u16 = 0x0003;
pub const PT_R4: u16 = 0x0004;
pub const PT_DOUBLE: u16 = 0x0005;
pub const PT_CURRENCY: u16 = 0x0006;
pub const PT_APPTIME: u16 = 0x0007;
pub const PT_ERROR: u16 = 0x000A;
pub const PT_BOOLEAN: u16 = 0x000B;
pub const PT_OBJECT: u16 = 0x000D;
pub const PT_I8: u16 = 0x0014;
pub const PT_STRING8: u16 = 0x001E;
pub const PT_UNICODE: u16 = 0x001F;
pub const PT_SYSTIME: u16 = 0x0040;
pub const PT_CLSID: u16 = 0x0048;
pub const PT_BINARY: u16 = 0x0102;

/// Windows FILETIME to Unix seconds; 0 and the "never" values give `None`.
pub fn filetime(ft: u64) -> Option<i64> {
    if ft == 0 || ft == u64::MAX || ft == 0x7FFF_FFFF_FFFF_FFFF {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    (0..=4_102_444_800 * 2).contains(&secs.abs()).then_some(secs)
}

/// Decode text stored as `ansi_cp` (a Windows code page number; 0 = Windows-1252).
pub fn decode_ansi(b: &[u8], codepage: u32) -> String {
    let label = match codepage {
        0 | 1252 => "windows-1252",
        65001 => "utf-8",
        1250 => "windows-1250",
        1251 => "windows-1251",
        1253 => "windows-1253",
        1254 => "windows-1254",
        1255 => "windows-1255",
        1256 => "windows-1256",
        1257 => "windows-1257",
        1258 => "windows-1258",
        874 => "windows-874",
        932 => "shift_jis",
        936 => "gbk",
        949 => "euc-kr",
        950 => "big5",
        20127 | 437 => "windows-1252",
        28591 => "iso-8859-1",
        28592 => "iso-8859-2",
        28599 => "iso-8859-9",
        28605 => "iso-8859-15",
        20866 => "koi8-r",
        _ => "windows-1252",
    };
    let enc = encoding_rs::Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::WINDOWS_1252);
    enc.decode(b).0.trim_end_matches('\0').to_string()
}

pub fn decode_utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

/// Turn the raw bytes of a property into a value.
pub fn decode_value(ty: u16, raw: &[u8], codepage: u32) -> Option<Value> {
    let mv = ty & 0x1000 != 0;
    let base = ty & 0x0FFF;
    if !mv {
        return Some(match base {
            PT_I2 => Value::Int(i16::from_le_bytes(raw.get(..2)?.try_into().ok()?) as i64),
            PT_LONG | PT_ERROR => Value::Int(i32::from_le_bytes(raw.get(..4)?.try_into().ok()?) as i64),
            PT_R4 => Value::Float(f32::from_le_bytes(raw.get(..4)?.try_into().ok()?) as f64),
            PT_DOUBLE | PT_APPTIME => Value::Float(f64::from_le_bytes(raw.get(..8)?.try_into().ok()?)),
            PT_CURRENCY | PT_I8 => Value::Int(i64::from_le_bytes(raw.get(..8)?.try_into().ok()?)),
            PT_BOOLEAN => Value::Bool(*raw.first()? != 0),
            PT_SYSTIME => filetime(u64::from_le_bytes(raw.get(..8)?.try_into().ok()?)).map(Value::Time)?,
            PT_STRING8 => Value::Str(decode_ansi(raw, codepage)),
            PT_UNICODE => Value::Str(decode_utf16(raw)),
            PT_BINARY => Value::Bin(raw.to_vec()),
            PT_CLSID => Value::Guid(raw.get(..16)?.try_into().ok()?),
            PT_OBJECT => Value::Object(le32(raw.get(..8)?, 0), le32(raw, 4)),
            _ => return None,
        });
    }
    // multi-valued
    let fixed = match base {
        PT_I2 => 2,
        PT_LONG | PT_R4 | PT_ERROR => 4,
        PT_DOUBLE | PT_APPTIME | PT_CURRENCY | PT_I8 | PT_SYSTIME => 8,
        _ => 0,
    };
    if fixed > 0 {
        let v: Vec<i64> = raw
            .chunks_exact(fixed)
            .map(|c| match fixed {
                2 => i16::from_le_bytes([c[0], c[1]]) as i64,
                4 => i32::from_le_bytes(c.try_into().unwrap()) as i64,
                _ => i64::from_le_bytes(c.try_into().unwrap()),
            })
            .collect();
        return Some(Value::MultiInt(v));
    }
    if raw.len() < 4 {
        return None;
    }
    let n = le32(raw, 0) as usize;
    if n > raw.len() / 4 {
        return None;
    }
    let mut offs: Vec<usize> = (0..n).map(|i| le32(raw, 4 + i * 4) as usize).collect();
    offs.push(raw.len());
    let items: Vec<&[u8]> = (0..n).filter_map(|i| raw.get(offs[i]..offs[i + 1].max(offs[i]))).collect();
    match base {
        PT_UNICODE => Some(Value::MultiStr(items.iter().map(|b| decode_utf16(b)).collect())),
        PT_STRING8 => Some(Value::MultiStr(items.iter().map(|b| decode_ansi(b, codepage)).collect())),
        PT_BINARY => Some(Value::MultiBin(items.iter().map(|b| b.to_vec()).collect())),
        _ => None,
    }
}

fn fixed_size(ty: u16) -> Option<usize> {
    Some(match ty {
        PT_I2 => 2,
        PT_LONG | PT_R4 | PT_ERROR => 4,
        PT_BOOLEAN => 1,
        PT_DOUBLE | PT_APPTIME | PT_CURRENCY | PT_I8 | PT_SYSTIME => 8,
        _ => return None,
    })
}

// ----------------------------------------------------------------------------------------------- property context

/// A property context: the properties of one object (message, attachment, folder, store).
pub struct Pc {
    heap: Heap,
    subs: HashMap<u32, NodeRef>,
    /// property id -> (type, 4-byte value or HNID)
    props: HashMap<u16, (u16, u32)>,
    order: Vec<u16>,
    /// The code page that 8-bit strings use.
    pub codepage: u32,
}

impl Pc {
    pub fn load(ndb: &mut Ndb, node: NodeRef) -> io::Result<Self> {
        let heap = Heap::load(ndb, node.data)?;
        if heap.client_sig() != 0xBC {
            return Err(bad(format!("the node is not a property context (client signature {:#x})", heap.client_sig())));
        }
        let subs = if node.sub != 0 { subnode_map(ndb, node.sub)? } else { HashMap::new() };
        let recs = bth_records(&heap, heap.user_root())?;
        let mut props = HashMap::new();
        let mut order = Vec::new();
        for (k, d) in recs {
            if k.len() == 2 && d.len() == 6 {
                let id = le16(&k, 0);
                props.insert(id, (le16(&d, 0), le32(&d, 2)));
                order.push(id);
            }
        }
        let mut pc = Pc { heap, subs, props, order, codepage: 0 };
        pc.codepage = [0x3FFDu16, 0x3FDE].iter().find_map(|&id| pc.raw_int(id)).unwrap_or(0) as u32;
        Ok(pc)
    }

    fn raw_int(&self, id: u16) -> Option<i64> {
        let &(ty, v) = self.props.get(&id)?;
        (ty == PT_LONG).then_some(v as i32 as i64)
    }

    pub fn has(&self, id: u16) -> bool {
        self.props.contains_key(&id)
    }

    /// Ids of all properties, in file order.
    pub fn ids(&self) -> &[u16] {
        &self.order
    }

    pub fn type_of(&self, id: u16) -> Option<u16> {
        self.props.get(&id).map(|p| p.0)
    }

    pub fn subnode(&self, nid: u32) -> Option<NodeRef> {
        self.subs.get(&nid).copied()
    }

    pub fn subnodes(&self) -> &HashMap<u32, NodeRef> {
        &self.subs
    }

    /// The bytes of a property that is not stored inline.
    fn bytes_of(&self, ndb: &mut Ndb, hnid: u32) -> io::Result<Vec<u8>> {
        if hnid == 0 {
            return Ok(Vec::new()); // an empty value
        }
        if hnid & 0x1F == 0 {
            self.heap.alloc(hnid).map(<[u8]>::to_vec).ok_or_else(|| bad("a property value is missing from the heap"))
        } else {
            let n = self.subs.get(&hnid).ok_or_else(|| bad(format!("subnode {hnid:#x} holding a property value is missing")))?;
            ndb.data_bytes(n.data)
        }
    }

    /// The value of a property (large values are read from their subnodes now).
    pub fn get(&self, ndb: &mut Ndb, id: u16) -> Option<Value> {
        let &(ty, v) = self.props.get(&id)?;
        if let Some(sz) = fixed_size(ty & 0x0FFF).filter(|_| ty & 0x1000 == 0) {
            if sz <= 4 {
                return decode_value(ty, &v.to_le_bytes(), self.codepage);
            }
        }
        let raw = self.bytes_of(ndb, v).ok()?;
        decode_value(ty, &raw, self.codepage)
    }

    pub fn str(&self, ndb: &mut Ndb, id: u16) -> Option<String> {
        match self.get(ndb, id)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self, ndb: &mut Ndb, id: u16) -> Option<i64> {
        self.get(ndb, id)?.as_int()
    }

    pub fn time(&self, ndb: &mut Ndb, id: u16) -> Option<i64> {
        self.get(ndb, id)?.as_time()
    }

    /// Binary value, or (for a string property) the string's bytes as stored.
    pub fn bin(&self, ndb: &mut Ndb, id: u16) -> Option<Vec<u8>> {
        let &(ty, v) = self.props.get(&id)?;
        if ty == PT_BINARY || ty == PT_STRING8 || ty == PT_UNICODE {
            self.bytes_of(ndb, v).ok()
        } else {
            None
        }
    }
}

// ------------------------------------------------------------------------------------------------ table context

/// One row of a table context.
#[derive(Debug, Clone, Default)]
pub struct Row {
    pub row_id: u32,
    pub cells: HashMap<u16, Value>,
}

pub struct Tc {
    pub rows: Vec<Row>,
}

impl Tc {
    /// Read a whole table context (its rows, with every cell decoded).
    pub fn load(ndb: &mut Ndb, node: NodeRef) -> io::Result<Self> {
        let heap = Heap::load(ndb, node.data)?;
        if heap.client_sig() != 0x7C {
            return Err(bad(format!("the node is not a table context (client signature {:#x})", heap.client_sig())));
        }
        let subs = if node.sub != 0 { subnode_map(ndb, node.sub)? } else { HashMap::new() };
        let info = heap.alloc(heap.user_root()).ok_or_else(|| bad("the table's header is missing"))?.to_vec();
        if info.len() < 22 || info[0] != 0x7C {
            return Err(bad("not a TCINFO"));
        }
        let c_cols = info[1] as usize;
        let rgib: Vec<usize> = (0..4).map(|i| le16(&info, 2 + i * 2) as usize).collect();
        let (hid_row_index, hnid_rows) = (le32(&info, 10), le32(&info, 14));
        if info.len() < 22 + c_cols * 8 {
            return Err(bad("the table lists more columns than its header holds"));
        }
        struct Col {
            id: u16,
            ty: u16,
            ib: usize,
            cb: usize,
            ibit: usize,
        }
        let cols: Vec<Col> = (0..c_cols)
            .map(|i| {
                let o = 22 + i * 8;
                let tag = le32(&info, o);
                Col { id: (tag >> 16) as u16, ty: tag as u16, ib: le16(&info, o + 4) as usize, cb: info[o + 6] as usize, ibit: info[o + 7] as usize }
            })
            .collect();
        let row_size = rgib[3];
        if row_size == 0 {
            return Ok(Tc { rows: Vec::new() });
        }
        // row index: row id -> row number
        let index: Vec<(u32, u32)> = if hid_row_index == 0 {
            Vec::new()
        } else {
            bth_records(&heap, hid_row_index)?
                .into_iter()
                .filter(|(k, d)| k.len() == 4 && (d.len() == 4 || d.len() == 2))
                .map(|(k, d)| (le32(&k, 0), if d.len() == 4 { le32(&d, 0) } else { le16(&d, 0) as u32 }))
                .collect()
        };
        // the row matrix: blocks of whole rows
        let row_blocks: Vec<Vec<u8>> = if hnid_rows == 0 {
            Vec::new()
        } else if hnid_rows & 0x1F == 0 {
            vec![heap.alloc(hnid_rows).map(<[u8]>::to_vec).unwrap_or_default()]
        } else {
            let n = subs.get(&hnid_rows).ok_or_else(|| bad("the table's row matrix subnode is missing"))?;
            ndb.data_blocks(n.data)?
        };
        let per_block = if row_blocks.len() > 1 { (row_blocks[0].len() / row_size).max(1) } else { usize::MAX };
        let row_at = |n: usize| -> Option<&[u8]> {
            let (bi, ri) = if per_block == usize::MAX { (0, n) } else { (n / per_block, n % per_block) };
            let b = row_blocks.get(bi)?;
            b.get(ri * row_size..(ri + 1) * row_size)
        };
        let ceb_off = rgib[2];
        let mut rows = Vec::with_capacity(index.len());
        for (row_id, n) in index {
            let Some(r) = row_at(n as usize) else { continue };
            let mut row = Row { row_id, cells: HashMap::new() };
            for c in &cols {
                if ceb_off + c.ibit / 8 >= r.len() || r[ceb_off + c.ibit / 8] & (1 << (7 - c.ibit % 8)) == 0 {
                    continue;
                }
                let Some(cell) = r.get(c.ib..c.ib + c.cb) else { continue };
                let base = c.ty & 0x0FFF;
                let inline = c.ty & 0x1000 == 0 && fixed_size(base).is_some_and(|s| s <= 8);
                let raw: Vec<u8> = if inline {
                    cell.to_vec()
                } else if cell.len() >= 4 {
                    let hnid = le32(cell, 0);
                    if hnid == 0 {
                        Vec::new()
                    } else if hnid & 0x1F == 0 {
                        heap.alloc(hnid).map(<[u8]>::to_vec).unwrap_or_default()
                    } else if let Some(n) = subs.get(&hnid) {
                        ndb.data_bytes(n.data).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                if let Some(v) = decode_value(c.ty, &raw, 0) {
                    row.cells.insert(c.id, v);
                }
            }
            rows.push(row);
        }
        let _ = le64;
        Ok(Tc { rows })
    }
}

/// Just the row ids of a table context (for a folder's contents or hierarchy table, the node ids of its items): reads the
/// row index only, never the row matrix, so even a table of a hundred thousand rows is cheap.
pub fn row_ids(ndb: &mut Ndb, node: NodeRef) -> io::Result<Vec<u32>> {
    let heap = Heap::load(ndb, node.data)?;
    if heap.client_sig() != 0x7C {
        return Err(bad("the node is not a table context"));
    }
    let info = heap.alloc(heap.user_root()).ok_or_else(|| bad("the table's header is missing"))?;
    if info.len() < 22 || info[0] != 0x7C {
        return Err(bad("not a TCINFO"));
    }
    let hid_row_index = le32(info, 10);
    if hid_row_index == 0 {
        return Ok(Vec::new());
    }
    Ok(bth_records(&heap, hid_row_index)?.into_iter().filter(|(k, _)| k.len() == 4).map(|(k, _)| le32(&k, 0)).collect())
}
