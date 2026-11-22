//! Windows XML event log (`.evtx`) reader, from the public format description.
//!
//! A file is a 4 KiB header followed by 64 KiB chunks; each chunk holds records whose payload is "binary XML":
//! a token stream of elements, attributes and values in which most records are one *template instance* (a
//! reusable element tree defined once per chunk, with numbered substitution slots) plus the array of values
//! for its slots. This module expands that into an element tree per record, from which the event's fields
//! (provider, id, level, time, computer, user SID, the named data) are taken, and can render it as XML.
//! Damaged chunks and records are skipped and reported in `notes`; nothing here ever panics on bad input.

use std::collections::HashMap;
use std::rc::Rc;

const FILE_HEADER: usize = 4096;
const CHUNK: usize = 65536;
const CHUNK_HEADER: usize = 512;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub enum Node {
    Elem(Elem),
    Text(String),
    /// A substitution slot of a template: (index, optional).
    Sub(u16, bool),
}

#[derive(Debug, Clone)]
pub struct Elem {
    pub name: String,
    pub attrs: Vec<(String, Vec<Node>)>,
    pub children: Vec<Node>,
}

/// A fully expanded element (no substitutions left).
#[derive(Debug, Clone, Default)]
pub struct Xml {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlChild>,
}

#[derive(Debug, Clone)]
pub enum XmlChild {
    Elem(Xml),
    Text(String),
}

impl Xml {
    pub fn text(&self) -> String {
        self.children.iter().filter_map(|c| if let XmlChild::Text(t) = c { Some(t.as_str()) } else { None }).collect()
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn elems(&self) -> impl Iterator<Item = &Xml> {
        self.children.iter().filter_map(|c| if let XmlChild::Elem(e) = c { Some(e) } else { None })
    }
    pub fn child(&self, name: &str) -> Option<&Xml> {
        self.elems().find(|e| e.name == name)
    }

    pub fn to_xml(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }

    fn write(&self, out: &mut String) {
        out.push('<');
        out.push_str(&self.name);
        for (k, v) in &self.attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            esc(v, out, true);
            out.push('"');
        }
        if self.children.is_empty() {
            out.push_str("/>");
            return;
        }
        out.push('>');
        for c in &self.children {
            match c {
                XmlChild::Elem(e) => e.write(out),
                XmlChild::Text(t) => esc(t, out, false),
            }
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
}

fn esc(s: &str, out: &mut String, attr: bool) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
}

/// One event, with the fields people filter on.
#[derive(Debug, Clone, Default)]
pub struct Event {
    pub record_id: u64,
    /// FILETIME of the record header (when the record was written).
    pub filetime: u64,
    /// `TimeCreated` as FILETIME ticks (100 ns since 1601), from the event itself; 0 if absent.
    pub created: u64,
    pub event_id: u32,
    pub qualifiers: Option<u32>,
    pub version: u32,
    pub level: u32,
    pub task: u32,
    pub opcode: u32,
    pub keywords: u64,
    pub provider: String,
    pub provider_guid: String,
    pub channel: String,
    pub computer: String,
    pub user_sid: String,
    pub process_id: u32,
    pub thread_id: u32,
    /// Named `EventData` entries (unnamed ones as `Data1`, `Data2`, ...), or the children of `UserData`.
    pub data: Vec<(String, String)>,
    /// The expanded `<Event>` element.
    pub xml: Xml,
}

impl Event {
    /// Unix seconds of `TimeCreated` (or of the record header when the event has none).
    pub fn unix_time(&self) -> Option<i64> {
        crate::registry::filetime_to_unix(if self.created != 0 { self.created } else { self.filetime })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.data.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

pub struct Evtx {
    data: Vec<u8>,
    pub major: u16,
    pub minor: u16,
    pub chunks_declared: u16,
    /// 1 = dirty (not closed cleanly), 2 = full.
    pub flags: u32,
    pub notes: Vec<String>,
}

fn crc32(parts: &[&[u8]]) -> u32 {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    let mut c = !0u32;
    for p in parts {
        for &b in *p {
            c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
    }
    !c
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

fn utf16_keep(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

impl Evtx {
    pub fn parse(data: Vec<u8>) -> Result<Evtx, String> {
        if data.len() < FILE_HEADER || &data[..8] != b"ElfFile\0" {
            return Err("not an event log (no 'ElfFile' signature)".into());
        }
        let mut notes = Vec::new();
        let flags = u32le(&data, 120).unwrap_or(0);
        if flags & 1 != 0 {
            notes.push("the log was not closed cleanly (dirty flag set); the newest records may be missing".into());
        }
        if crc32(&[&data[..120]]) != u32le(&data, 124).unwrap_or(0) {
            notes.push("file header checksum does not match".into());
        }
        Ok(Evtx { major: u16le(&data, 38).unwrap_or(0), minor: u16le(&data, 36).unwrap_or(0), chunks_declared: u16le(&data, 42).unwrap_or(0), flags, notes, data })
    }

    pub fn chunk_count(&self) -> usize {
        (self.data.len().saturating_sub(FILE_HEADER)) / CHUNK
    }

    /// Call `f` for every record that can be decoded, in file order (which is not always time order:
    /// the log is a ring). Returns the problems found (damaged chunks, undecodable records).
    pub fn for_each(&self, f: &mut dyn FnMut(Event)) -> Vec<String> {
        let mut problems = Vec::new();
        for ci in 0..self.chunk_count() {
            let start = FILE_HEADER + ci * CHUNK;
            let chunk = &self.data[start..start + CHUNK];
            if &chunk[..8] != b"ElfChnk\0" {
                if chunk.iter().any(|&b| b != 0) {
                    problems.push(format!("chunk {ci}: no chunk signature (damaged or unused)"));
                }
                continue;
            }
            let free = u32le(chunk, 48).unwrap_or(0) as usize;
            if free < CHUNK_HEADER || free > CHUNK {
                problems.push(format!("chunk {ci}: free-space offset {free} is out of range"));
                continue;
            }
            if crc32(&[&chunk[..120], &chunk[128..CHUNK_HEADER]]) != u32le(chunk, 124).unwrap_or(0) {
                problems.push(format!("chunk {ci}: header checksum mismatch"));
            }
            if crc32(&[&chunk[CHUNK_HEADER..free]]) != u32le(chunk, 52).unwrap_or(0) {
                problems.push(format!("chunk {ci}: records checksum mismatch"));
            }
            let mut cache: HashMap<usize, Rc<Vec<Node>>> = HashMap::new();
            let mut p = CHUNK_HEADER;
            while p + 28 <= free {
                if chunk.get(p..p + 4) != Some(&[0x2a, 0x2a, 0x00, 0x00]) {
                    problems.push(format!("chunk {ci}: record signature missing at offset {p}"));
                    break;
                }
                let size = u32le(chunk, p + 4).unwrap_or(0) as usize;
                if size < 28 || p + size > free || u32le(chunk, p + size - 4) != Some(size as u32) {
                    problems.push(format!("chunk {ci}: record at offset {p} has a bad size"));
                    break;
                }
                let record_id = u64le(chunk, p + 8).unwrap_or(0);
                let filetime = u64le(chunk, p + 16).unwrap_or(0);
                match decode_record(chunk, p + 24, p + size - 4, &mut cache) {
                    Ok(root) => {
                        let mut ev = event_from(root);
                        ev.record_id = record_id;
                        ev.filetime = filetime;
                        f(ev);
                    }
                    Err(e) => problems.push(format!("chunk {ci}: record {record_id}: {e}")),
                }
                p += size;
            }
        }
        problems
    }

    pub fn events(&self) -> (Vec<Event>, Vec<String>) {
        let mut v = Vec::new();
        let p = self.for_each(&mut |e| v.push(e));
        (v, p)
    }
}

// ---------------------------------------------------------------------------------------------- binary XML

struct Parser<'a> {
    c: &'a [u8],
    pos: usize,
    end: usize,
    cache: &'a mut HashMap<usize, Rc<Vec<Node>>>,
    depth: usize,
}

#[derive(Debug, Clone)]
enum Val {
    Text(String),
    Nodes(Vec<Node>),
    /// An array value: inside a lone element it repeats that element once per item (as Windows renders it).
    Items(Vec<String>),
}

type R<T> = Result<T, String>;

fn decode_record(chunk: &[u8], start: usize, end: usize, cache: &mut HashMap<usize, Rc<Vec<Node>>>) -> R<Xml> {
    let mut p = Parser { c: chunk, pos: start, end, cache, depth: 0 };
    let nodes = p.fragment()?;
    // The record's top level is one element (usually produced by a template instance).
    let mut flat = Vec::new();
    flatten(nodes, &mut flat);
    flat.into_iter()
        .find_map(|n| if let XmlChild::Elem(e) = n { Some(e) } else { None })
        .ok_or_else(|| "the record holds no element".to_string())
}

fn flatten(nodes: Vec<Node>, out: &mut Vec<XmlChild>) {
    for n in nodes {
        match n {
            Node::Elem(e) => out.push(XmlChild::Elem(realise(e))),
            Node::Text(t) => out.push(XmlChild::Text(t)),
            Node::Sub(..) => {}
        }
    }
}

/// An element with no substitutions left (they were replaced when the template was expanded).
fn realise(e: Elem) -> Xml {
    let attrs = e.attrs.into_iter().map(|(k, v)| (k, v.into_iter().map(|n| if let Node::Text(t) = n { t } else { String::new() }).collect::<String>())).collect();
    let mut children = Vec::new();
    flatten(e.children, &mut children);
    Xml { name: e.name, attrs, children }
}

impl Parser<'_> {
    fn u8(&mut self) -> R<u8> {
        let v = *self.c.get(self.pos).filter(|_| self.pos < self.end).ok_or("binary XML ends unexpectedly")?;
        self.pos += 1;
        Ok(v)
    }
    fn u16(&mut self) -> R<u16> {
        let v = u16le(self.c, self.pos).filter(|_| self.pos + 2 <= self.end).ok_or("binary XML ends unexpectedly")?;
        self.pos += 2;
        Ok(v)
    }
    fn u32(&mut self) -> R<u32> {
        let v = u32le(self.c, self.pos).filter(|_| self.pos + 4 <= self.end).ok_or("binary XML ends unexpectedly")?;
        self.pos += 4;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> R<&[u8]> {
        let s = self.c.get(self.pos..self.pos.checked_add(n).ok_or("length overflow")?).filter(|_| self.pos + n <= self.end).ok_or("binary XML ends unexpectedly")?;
        self.pos += n;
        Ok(s)
    }

    /// A name: either defined right here (offset == position) or referenced by chunk offset.
    fn name(&mut self) -> R<String> {
        let off = self.u32()? as usize;
        let (at, advance) = if off == self.pos { (off, true) } else { (off, false) };
        let n = u16le(self.c, at + 6).ok_or("name outside the chunk")? as usize;
        let raw = self.c.get(at + 8..at + 8 + n * 2).ok_or("name outside the chunk")?;
        if advance {
            self.pos = at + 8 + n * 2 + 2;
        }
        Ok(utf16(raw))
    }

    /// Top-level token stream of a record or template: header, elements, template instances.
    fn fragment(&mut self) -> R<Vec<Node>> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("binary XML nests too deeply".into());
        }
        let mut out = Vec::new();
        while self.pos < self.end {
            match self.u8()? {
                0x00 => break,
                0x0f => {
                    self.bytes(3)?;
                }
                t @ (0x01 | 0x41) => out.push(Node::Elem(self.element(t == 0x41)?)),
                0x0c => out.extend(self.template_instance()?),
                t => return Err(format!("unexpected token {t:#04x} at offset {}", self.pos - 1)),
            }
        }
        self.depth -= 1;
        Ok(out)
    }

    fn element(&mut self, has_attrs: bool) -> R<Elem> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("binary XML nests too deeply".into());
        }
        self.u16()?; // dependency id
        let _size = self.u32()?;
        let name = self.name()?;
        let mut attrs = Vec::new();
        if has_attrs {
            let list = self.u32()? as usize;
            let stop = self.pos + list;
            while self.pos < stop {
                let t = self.u8()?;
                if t & 0x3f != 0x06 {
                    return Err(format!("expected an attribute, found token {t:#04x}"));
                }
                let aname = self.name()?;
                let v = self.value_tokens(true)?;
                attrs.push((aname, v));
            }
        }
        let mut children = Vec::new();
        match self.u8()? {
            0x03 => {}
            0x02 => loop {
                let save = self.pos;
                let t = self.u8()?;
                match t {
                    0x04 => break,
                    0x01 | 0x41 => children.push(Node::Elem(self.element(t == 0x41)?)),
                    0x0c => children.extend(self.template_instance()?),
                    _ => {
                        self.pos = save;
                        children.extend(self.value_tokens(false)?);
                    }
                }
            },
            t => return Err(format!("expected end of start tag, found token {t:#04x}")),
        }
        self.depth -= 1;
        Ok(Elem { name, attrs, children })
    }

    /// Value-like tokens: text, substitutions, CDATA, character and entity references. For an attribute exactly one.
    fn value_tokens(&mut self, one: bool) -> R<Vec<Node>> {
        let mut out = Vec::new();
        loop {
            let save = self.pos;
            let t = self.u8()?;
            match t & 0x3f {
                0x05 => {
                    let ty = self.u8()?;
                    if ty != 1 {
                        return Err("text value is not a string".into());
                    }
                    let n = self.u16()? as usize;
                    out.push(Node::Text(utf16(self.bytes(n * 2)?)));
                }
                0x0d | 0x0e => {
                    let id = self.u16()?;
                    let _ty = self.u8()?;
                    out.push(Node::Sub(id, t & 0x3f == 0x0e));
                }
                0x07 => {
                    let n = self.u16()? as usize;
                    out.push(Node::Text(utf16(self.bytes(n * 2)?)));
                }
                0x08 => {
                    let v = self.u16()?;
                    out.push(Node::Text(char::from_u32(v as u32).map(String::from).unwrap_or_default()));
                }
                0x09 => {
                    let name = self.name()?;
                    out.push(Node::Text(match name.as_str() {
                        "lt" => "<".into(),
                        "gt" => ">".into(),
                        "amp" => "&".into(),
                        "quot" => "\"".into(),
                        "apos" => "'".into(),
                        other => format!("&{other};"),
                    }));
                }
                _ => {
                    self.pos = save;
                    break;
                }
            }
            if one {
                break;
            }
        }
        Ok(out)
    }

    fn template_instance(&mut self) -> R<Vec<Node>> {
        self.u8()?; // unknown (1)
        let _id = self.u32()?;
        let def = self.u32()? as usize;
        let tree: Rc<Vec<Node>> = if def == self.pos {
            // The definition follows: next offset, GUID, data size, then that many bytes of binary XML.
            self.u32()?;
            self.bytes(16)?;
            let size = self.u32()? as usize;
            let body = self.pos;
            let t = self.parse_template(body, size)?;
            self.cache.insert(def, t.clone());
            self.pos = body.checked_add(size).filter(|&e| e <= self.end).ok_or("template runs past the record")?;
            t
        } else if let Some(t) = self.cache.get(&def) {
            t.clone()
        } else {
            let size = u32le(self.c, def + 20).ok_or("template outside the chunk")? as usize;
            let t = self.parse_template(def + 24, size)?;
            self.cache.insert(def, t.clone());
            t
        };
        // Substitution values.
        let count = self.u32()? as usize;
        if count > 4096 {
            return Err("implausible number of template values".into());
        }
        let mut descs = Vec::with_capacity(count);
        for _ in 0..count {
            let size = self.u16()? as usize;
            let ty = self.u8()?;
            self.u8()?;
            descs.push((size, ty));
        }
        let mut vals: Vec<Val> = Vec::with_capacity(count);
        for (size, ty) in descs {
            let start = self.pos;
            let raw = self.bytes(size)?.to_vec();
            vals.push(if ty == 0x21 {
                // Nested binary XML (e.g. an <EventData> block carried as a value).
                let mut sub = Parser { c: self.c, pos: start, end: start + size, cache: self.cache, depth: self.depth };
                Val::Nodes(sub.fragment()?)
            } else if ty & 0x80 != 0 {
                Val::Items(value_items(ty, &raw))
            } else {
                Val::Text(format_value(ty, &raw))
            });
        }
        Ok(expand(&tree, &vals))
    }

    fn parse_template(&mut self, body: usize, size: usize) -> R<Rc<Vec<Node>>> {
        let end = body.checked_add(size).filter(|&e| e <= self.c.len()).ok_or("template outside the chunk")?;
        let mut sub = Parser { c: self.c, pos: body, end, cache: self.cache, depth: self.depth };
        Ok(Rc::new(sub.fragment()?))
    }
}

/// Replace substitution slots with the record's values.
fn expand(nodes: &[Node], vals: &[Val]) -> Vec<Node> {
    let mut out = Vec::new();
    for n in nodes {
        match n {
            Node::Text(t) => out.push(Node::Text(t.clone())),
            Node::Sub(i, _) => match vals.get(*i as usize) {
                Some(Val::Text(t)) => {
                    if !t.is_empty() {
                        out.push(Node::Text(t.clone()));
                    }
                }
                Some(Val::Nodes(ns)) => out.extend(ns.iter().cloned()),
                Some(Val::Items(items)) => {
                    let t = items.join(",");
                    if !t.is_empty() {
                        out.push(Node::Text(t));
                    }
                }
                None => {}
            },
            // An element whose only content is an optional substitution with nothing in it is left out (an empty <Binary/>).
            Node::Elem(e) if matches!(e.children.as_slice(), [Node::Sub(i, true)] if matches!(vals.get(*i as usize), Some(Val::Text(t)) if t.is_empty())) => {}
            // An element whose only content is an array substitution is repeated once per item.
            Node::Elem(e) if matches!(e.children.as_slice(), [Node::Sub(i, _)] if matches!(vals.get(*i as usize), Some(Val::Items(_)))) => {
                let Some(Node::Sub(i, _)) = e.children.first() else { continue };
                let Some(Val::Items(items)) = vals.get(*i as usize) else { continue };
                let attrs = expand_attrs(&e.attrs, vals);
                if items.is_empty() {
                    out.push(Node::Elem(Elem { name: e.name.clone(), attrs: attrs.clone(), children: Vec::new() }));
                }
                for it in items {
                    out.push(Node::Elem(Elem { name: e.name.clone(), attrs: attrs.clone(), children: if it.is_empty() { Vec::new() } else { vec![Node::Text(it.clone())] } }));
                }
            }
            Node::Elem(e) => out.push(Node::Elem(Elem {
                name: e.name.clone(),
                attrs: expand_attrs(&e.attrs, vals),
                children: expand(&e.children, vals),
            })),
        }
    }
    out
}

/// Expand attribute values; an attribute whose value came from a null substitution is left out, as Windows does.
fn expand_attrs(attrs: &[(String, Vec<Node>)], vals: &[Val]) -> Vec<(String, Vec<Node>)> {
    attrs
        .iter()
        .filter_map(|(k, v)| {
            let x = expand(v, vals);
            let had_sub = v.iter().any(|n| matches!(n, Node::Sub(..)));
            (!(x.is_empty() && had_sub)).then(|| (k.clone(), x))
        })
        .collect()
}

/// The items of an array value (type with the 0x80 flag).
fn value_items(ty: u8, b: &[u8]) -> Vec<String> {
    let base = ty & 0x7f;
    match base {
        1 => {
            // Strings, each ended by its own NUL.
            let all = utf16_keep(b);
            let mut parts: Vec<String> = all.split('\0').map(str::to_string).collect();
            if parts.last().is_some_and(|l| l.is_empty()) {
                parts.pop();
            }
            parts
        }
        2 => {
            let mut parts: Vec<String> = b.split(|&c| c == 0).map(|p| p.iter().map(|&c| c as char).collect()).collect();
            if parts.last().is_some_and(|l| l.is_empty()) {
                parts.pop();
            }
            parts
        }
        _ => {
            let w = match base {
                3 | 4 | 13 => 1,
                5 | 6 => 2,
                7 | 8 | 11 | 20 => 4,
                9 | 10 | 12 | 17 | 21 => 8,
                15 | 18 => 16,
                _ => 0,
            };
            if w == 0 {
                vec![format_value(base, b)]
            } else {
                b.chunks_exact(w).map(|c| format_value(base, c)).collect()
            }
        }
    }
}

fn guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        u16::from_le_bytes(b[4..6].try_into().unwrap()),
        u16::from_le_bytes(b[6..8].try_into().unwrap()),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn sid(b: &[u8]) -> String {
    if b.len() < 8 {
        return String::new();
    }
    let n = b[1] as usize;
    let auth = u64::from_be_bytes([0, 0, b[2], b[3], b[4], b[5], b[6], b[7]]);
    let mut s = format!("S-{}-{}", b[0], auth);
    for i in 0..n {
        match b.get(8 + i * 4..12 + i * 4) {
            Some(x) => s.push_str(&format!("-{}", u32::from_le_bytes(x.try_into().unwrap()))),
            None => break,
        }
    }
    s
}

/// `YYYY-MM-DDTHH:MM:SS.fffffffZ` for a FILETIME (the form Windows writes in event XML).
pub fn filetime_text(ft: u64) -> String {
    let ticks = ft % 10_000_000;
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let base = crate::regviews::unix_text(secs);
    format!("{}.{ticks:07}Z", base.trim_end_matches(" UTC").replace(' ', "T"))
}

fn format_value(ty: u8, b: &[u8]) -> String {
    let array = ty & 0x80 != 0;
    let base = ty & 0x7f;
    if array && base != 1 && base != 2 {
        let w = match base {
            3 | 4 | 13 => 1,
            5 | 6 => 2,
            7 | 8 | 11 | 20 => 4,
            9 | 10 | 12 | 17 | 21 => 8,
            15 | 18 => 16,
            _ => 0,
        };
        if w > 0 {
            return b.chunks_exact(w).map(|c| format_value(base, c)).collect::<Vec<_>>().join(",");
        }
    }
    match base {
        0 => String::new(),
        1 if array => {
            // An array of strings: NUL-separated; shown joined with " | ".
            let all = utf16_keep(b);
            let mut parts: Vec<&str> = all.split('\0').collect();
            // Each string ends with its own NUL, so splitting leaves one empty piece after the last.
            if parts.last() == Some(&"") {
                parts.pop();
            }
            parts.join(" | ")
        }
        1 => utf16(b),
        2 => b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect(),
        3 => b.first().map(|&v| (v as i8).to_string()).unwrap_or_default(),
        4 => b.first().map(|v| v.to_string()).unwrap_or_default(),
        5 => u16le(b, 0).map(|v| (v as i16).to_string()).unwrap_or_default(),
        6 => u16le(b, 0).map(|v| v.to_string()).unwrap_or_default(),
        7 => u32le(b, 0).map(|v| (v as i32).to_string()).unwrap_or_default(),
        8 => u32le(b, 0).map(|v| v.to_string()).unwrap_or_default(),
        9 => u64le(b, 0).map(|v| (v as i64).to_string()).unwrap_or_default(),
        10 => u64le(b, 0).map(|v| v.to_string()).unwrap_or_default(),
        11 => u32le(b, 0).map(|v| f32::from_bits(v).to_string()).unwrap_or_default(),
        12 => u64le(b, 0).map(|v| f64::from_bits(v).to_string()).unwrap_or_default(),
        13 => u32le(b, 0).map(|v| (v != 0).to_string()).unwrap_or_default(),
        14 => b.iter().map(|x| format!("{x:02X}")).collect(),
        15 => guid(b),
        16 => match b.len() {
            4 => u32le(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
            8 => u64le(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
            _ => String::new(),
        },
        17 => u64le(b, 0).map(filetime_text).unwrap_or_default(),
        18 => {
            if b.len() < 16 {
                return String::new();
            }
            let f = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
            format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z", f(0), f(1), f(3), f(4), f(5), f(6), f(7) as u32 * 10_000)
        }
        19 => sid(b),
        20 => u32le(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
        21 => u64le(b, 0).map(|v| format!("0x{v:x}")).unwrap_or_default(),
        _ => b.iter().map(|x| format!("{x:02X}")).collect(),
    }
}

// ---------------------------------------------------------------------------------------------- the event

fn num(s: &str) -> u64 {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        t.parse().unwrap_or(0)
    }
}

fn event_from(root: Xml) -> Event {
    let mut e = Event::default();
    if let Some(sys) = root.child("System") {
        if let Some(p) = sys.child("Provider") {
            e.provider = p.attr("Name").unwrap_or("").to_string();
            e.provider_guid = p.attr("Guid").unwrap_or("").to_string();
        }
        if let Some(x) = sys.child("EventID") {
            e.event_id = num(&x.text()) as u32;
            e.qualifiers = x.attr("Qualifiers").filter(|q| !q.trim().is_empty()).map(|q| num(q) as u32);
        }
        let n = |name: &str| sys.child(name).map(|x| num(&x.text())).unwrap_or(0);
        e.version = n("Version") as u32;
        e.level = n("Level") as u32;
        e.task = n("Task") as u32;
        e.opcode = n("Opcode") as u32;
        e.keywords = n("Keywords");
        if let Some(t) = sys.child("TimeCreated").and_then(|t| t.attr("SystemTime")) {
            e.created = parse_iso(t);
        }
        e.channel = sys.child("Channel").map(|x| x.text()).unwrap_or_default();
        e.computer = sys.child("Computer").map(|x| x.text()).unwrap_or_default();
        e.user_sid = sys.child("Security").and_then(|s| s.attr("UserID")).unwrap_or("").to_string();
        if let Some(x) = sys.child("Execution") {
            e.process_id = x.attr("ProcessID").map(|v| num(v) as u32).unwrap_or(0);
            e.thread_id = x.attr("ThreadID").map(|v| num(v) as u32).unwrap_or(0);
        }
    }
    if let Some(ed) = root.child("EventData") {
        let mut unnamed = 0;
        for d in ed.elems() {
            let name = match d.attr("Name") {
                Some(n) if !n.is_empty() => n.to_string(),
                _ => {
                    unnamed += 1;
                    format!("Data{unnamed}")
                }
            };
            // A <Data> with child elements (rare) keeps its XML as the value.
            let value = if d.elems().next().is_some() { d.children.iter().map(|c| match c { XmlChild::Elem(x) => x.to_xml(), XmlChild::Text(t) => t.clone() }).collect() } else { d.text() };
            e.data.push((name, value));
        }
    } else if let Some(ud) = root.child("UserData") {
        // <UserData><EventXml xmlns=...><Field>value</Field>...</EventXml></UserData>
        if let Some(inner) = ud.elems().next() {
            for f in inner.elems() {
                e.data.push((f.name.clone(), f.text()));
            }
        }
    }
    e.xml = root;
    e
}

/// `2019-11-05T00:31:33.1234567Z` (any number of fraction digits) as FILETIME ticks.
fn parse_iso(s: &str) -> u64 {
    let s = s.trim_end_matches('Z');
    let (date, time) = match s.split_once('T') {
        Some(x) => x,
        None => return 0,
    };
    let d: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let t: Vec<i64> = hms.split(':').filter_map(|x| x.parse().ok()).collect();
    if d.len() != 3 || t.len() != 3 {
        return 0;
    }
    let (y, m, day) = (d[0], d[1], d[2]);
    let (yy, mm) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2] + 11_644_473_600;
    let mut ticks: u64 = 0;
    let mut digits = frac.chars().take(7).collect::<String>();
    while digits.len() < 7 {
        digits.push('0');
    }
    if let Ok(v) = digits.parse::<u64>() {
        ticks = v;
    }
    secs as u64 * 10_000_000 + ticks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_times() {
        assert_eq!(format_value(8, &5u32.to_le_bytes()), "5");
        assert_eq!(format_value(7, &(-5i32).to_le_bytes()), "-5");
        assert_eq!(format_value(20, &0x3d4u32.to_le_bytes()), "0x3d4");
        assert_eq!(format_value(14, &[0xde, 0xad]), "DEAD");
        assert_eq!(format_value(13, &1u32.to_le_bytes()), "true");
        assert_eq!(format_value(1, &"hi\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<_>>()), "hi");
        assert_eq!(format_value(0x88, &[1, 0, 0, 0, 2, 0, 0, 0]), "1,2");
        // FILETIME of 2019-11-05 00:31:33.1234567 UTC
        let ft = (11_644_473_600u64 + 1_572_913_893) * 10_000_000 + 1_234_567;
        assert_eq!(filetime_text(ft), "2019-11-05T00:31:33.1234567Z");
        assert_eq!(parse_iso("2019-11-05T00:31:33.1234567Z"), ft);
        assert_eq!(parse_iso("2019-11-05T00:31:33Z"), ft - 1_234_567);
        // S-1-5-18
        assert_eq!(sid(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), "S-1-5-18");
        assert_eq!(guid(&[0x78, 0x56, 0x34, 0x12, 0xcd, 0xab, 0xef, 0xbe, 1, 2, 3, 4, 5, 6, 7, 8]), "{12345678-abcd-beef-0102-030405060708}");
        assert_eq!(num("0x10"), 16);
    }

    #[test]
    fn rejects_non_logs_and_survives_garbage() {
        assert!(Evtx::parse(vec![0; 100]).is_err());
        let mut d = vec![0u8; FILE_HEADER + CHUNK];
        d[..8].copy_from_slice(b"ElfFile\0");
        d[FILE_HEADER..FILE_HEADER + 8].copy_from_slice(b"ElfChnk\0");
        d[FILE_HEADER + 48..FILE_HEADER + 52].copy_from_slice(&600u32.to_le_bytes());
        // a record with a bad signature and one with random content
        d[FILE_HEADER + 512..FILE_HEADER + 516].copy_from_slice(&[0x2a, 0x2a, 0, 0]);
        d[FILE_HEADER + 516..FILE_HEADER + 520].copy_from_slice(&60u32.to_le_bytes());
        let l = Evtx::parse(d).unwrap();
        let (events, problems) = l.events();
        assert!(events.is_empty());
        assert!(!problems.is_empty());
    }
}
