//! Text from PDF files, page by page. The objects are found by scanning the file (so a damaged cross-reference table
//! does not matter), compressed object streams are opened, the page tree gives the page order, and each page's content
//! streams (and form XObjects) are interpreted for their text-showing operators. Fonts are decoded through their
//! ToUnicode map when they have one, otherwise through their simple encoding (WinAnsi, MacRoman, Standard, with
//! Differences by glyph name). Not done: encrypted files (reported), fonts with neither a ToUnicode map nor a simple
//! encoding, scanned pages (images), LZW and other rare filters.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use crate::text::{cp1252, utf16};

type Dict = HashMap<String, Obj>;

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(Vec<u8>),
    Name(String),
    Array(Vec<Obj>),
    Dict(Dict),
    Ref(u32),
    /// A dictionary and where the raw (still filtered) data is in the file.
    Stream(Dict, usize, usize),
}

impl Obj {
    fn dict(&self) -> Option<&Dict> {
        match self {
            Obj::Dict(d) | Obj::Stream(d, ..) => Some(d),
            _ => None,
        }
    }
    fn name(&self) -> Option<&str> {
        if let Obj::Name(n) = self {
            Some(n)
        } else {
            None
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Obj::Int(i) => Some(*i as f64),
            Obj::Real(r) => Some(*r),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        self.num().map(|n| n as i64)
    }
}

fn is_ws(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delim(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

/// Parses PDF syntax from a byte slice.
struct Lexer<'a> {
    d: &'a [u8],
    p: usize,
}

#[derive(Debug, Clone)]
enum Tok {
    Obj(Obj),
    /// An operator or keyword (`obj`, `endobj`, `stream`, `BT`, `Tj`, `R`...).
    Word(String),
    ArrayEnd,
    DictEnd,
    Eof,
}

impl<'a> Lexer<'a> {
    fn new(d: &'a [u8], p: usize) -> Self {
        Lexer { d, p }
    }

    fn skip_ws(&mut self) {
        while self.p < self.d.len() {
            let b = self.d[self.p];
            if is_ws(b) {
                self.p += 1;
            } else if b == b'%' {
                while self.p < self.d.len() && self.d[self.p] != b'\n' && self.d[self.p] != b'\r' {
                    self.p += 1;
                }
            } else {
                break;
            }
        }
    }

    /// The next token; arrays and dictionaries come back whole.
    fn token(&mut self) -> Tok {
        self.skip_ws();
        let Some(&b) = self.d.get(self.p) else { return Tok::Eof };
        match b {
            b'/' => {
                self.p += 1;
                let start = self.p;
                while self.p < self.d.len() && !is_ws(self.d[self.p]) && !is_delim(self.d[self.p]) {
                    self.p += 1;
                }
                Tok::Obj(Obj::Name(unescape_name(&self.d[start..self.p])))
            }
            b'(' => Tok::Obj(Obj::Str(self.literal_string())),
            b'<' if self.d.get(self.p + 1) == Some(&b'<') => {
                self.p += 2;
                let mut d = Dict::new();
                loop {
                    match self.token() {
                        Tok::DictEnd | Tok::Eof => break,
                        Tok::Obj(Obj::Name(k)) => match self.value() {
                            Ok(v) => {
                                d.insert(k, v);
                            }
                            Err(Tok::DictEnd | Tok::Eof) => break,
                            Err(_) => {}
                        },
                        _ => {}
                    }
                }
                Tok::Obj(Obj::Dict(d))
            }
            b'<' => Tok::Obj(Obj::Str(self.hex_string())),
            b'[' => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    match self.value() {
                        Ok(v) => items.push(v),
                        Err(Tok::ArrayEnd | Tok::Eof) => break,
                        Err(_) => {}
                    }
                }
                Tok::Obj(Obj::Array(items))
            }
            b']' => {
                self.p += 1;
                Tok::ArrayEnd
            }
            b'>' if self.d.get(self.p + 1) == Some(&b'>') => {
                self.p += 2;
                Tok::DictEnd
            }
            b')' | b'>' | b'{' | b'}' => {
                self.p += 1;
                Tok::Word((b as char).to_string())
            }
            _ => {
                let start = self.p;
                while self.p < self.d.len() && !is_ws(self.d[self.p]) && !is_delim(self.d[self.p]) {
                    self.p += 1;
                }
                let w = &self.d[start..self.p];
                if let Some(n) = parse_number(w) {
                    return Tok::Obj(n);
                }
                Tok::Word(String::from_utf8_lossy(w).into_owned())
            }
        }
    }

    /// A token where `true`, `false` and `null` are objects.
    fn object_or_word(&mut self) -> Tok {
        match self.token() {
            Tok::Word(w) if w == "true" => Tok::Obj(Obj::Bool(true)),
            Tok::Word(w) if w == "false" => Tok::Obj(Obj::Bool(false)),
            Tok::Word(w) if w == "null" => Tok::Obj(Obj::Null),
            t => t,
        }
    }

    /// The next value of a dictionary or array, where `n g R` is a reference; any other token is returned as the error.
    fn value(&mut self) -> Result<Obj, Tok> {
        match self.object_or_word() {
            Tok::Obj(Obj::Int(n)) => {
                let save = self.p;
                if let (Tok::Obj(Obj::Int(_)), Tok::Word(r)) = (self.token(), self.token()) {
                    if r == "R" {
                        return Ok(Obj::Ref(n as u32));
                    }
                }
                self.p = save;
                Ok(Obj::Int(n))
            }
            Tok::Obj(o) => Ok(o),
            t => Err(t),
        }
    }

    fn literal_string(&mut self) -> Vec<u8> {
        self.p += 1;
        let (mut out, mut depth) = (Vec::new(), 1);
        while self.p < self.d.len() {
            let b = self.d[self.p];
            self.p += 1;
            match b {
                b'\\' => {
                    let Some(&e) = self.d.get(self.p) else { break };
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.d.get(self.p) {
                                    Some(&c @ b'0'..=b'7') => {
                                        v = v * 8 + (c - b'0') as u32;
                                        self.p += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push(v as u8);
                        }
                        b'\r' => {
                            if self.d.get(self.p) == Some(&b'\n') {
                                self.p += 1;
                            }
                        }
                        b'\n' => {}
                        c => out.push(c),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(b);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    out.push(b);
                }
                _ => out.push(b),
            }
        }
        out
    }

    fn hex_string(&mut self) -> Vec<u8> {
        self.p += 1;
        let (mut out, mut hi) = (Vec::new(), None::<u8>);
        while self.p < self.d.len() {
            let b = self.d[self.p];
            self.p += 1;
            if b == b'>' {
                break;
            }
            if let Some(v) = (b as char).to_digit(16) {
                match hi.take() {
                    Some(h) => out.push(h * 16 + v as u8),
                    None => hi = Some(v as u8),
                }
            }
        }
        if let Some(h) = hi {
            out.push(h * 16);
        }
        out
    }
}

fn unescape_name(b: &[u8]) -> String {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'#' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_number(w: &[u8]) -> Option<Obj> {
    if w.is_empty() || !w.iter().all(|&c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')) || w.iter().all(|&c| matches!(c, b'+' | b'-' | b'.')) {
        return None;
    }
    let s = std::str::from_utf8(w).ok()?;
    if s.contains('.') {
        s.parse::<f64>().ok().map(Obj::Real)
    } else {
        s.parse::<i64>().ok().map(Obj::Int).or_else(|| s.parse::<f64>().ok().map(Obj::Real))
    }
}

// ---------------------------------------------------------------- filters

fn inflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut dec = flate2::read::ZlibDecoder::new(data);
    let mut buf = [0u8; 16384];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break, // keep what decoded before the damage
        }
        if out.len() > 256 << 20 {
            break;
        }
    }
    if out.is_empty() && data.len() > 2 {
        // Some writers omit the zlib header.
        let mut raw = flate2::read::DeflateDecoder::new(&data[2.min(data.len())..]);
        let _ = raw.read_to_end(&mut out);
    }
    out
}

fn ascii85(data: &[u8]) -> Vec<u8> {
    let (mut out, mut group, mut n) = (Vec::new(), [0u32; 5], 0);
    let s = data.strip_prefix(b"<~").unwrap_or(data);
    for &b in s {
        match b {
            b'~' => break,
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[n] = (b - b'!') as u32;
                n += 1;
                if n == 5 {
                    let v = group.iter().fold(0u32, |a, &g| a.wrapping_mul(85).wrapping_add(g));
                    out.extend_from_slice(&v.to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u32, |a, &g| a.wrapping_mul(85).wrapping_add(g));
        out.extend_from_slice(&v.to_be_bytes()[..n - 1]);
    }
    out
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let (mut out, mut hi) = (Vec::new(), None::<u8>);
    for &b in data {
        if b == b'>' {
            break;
        }
        if let Some(v) = (b as char).to_digit(16) {
            match hi.take() {
                Some(h) => out.push(h * 16 + v as u8),
                None => hi = Some(v as u8),
            }
        }
    }
    out
}

fn run_length(data: &[u8]) -> Vec<u8> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < data.len() {
        let l = data[i] as usize;
        i += 1;
        if l == 128 {
            break;
        } else if l < 128 {
            out.extend_from_slice(data.get(i..i + l + 1).unwrap_or(&data[i.min(data.len())..]));
            i += l + 1;
        } else if let Some(&b) = data.get(i) {
            out.extend(std::iter::repeat_n(b, 257 - l));
            i += 1;
        }
    }
    out
}

/// PNG predictors (10-15) for 8-bit data; TIFF predictor 2 is left alone.
fn unpredict(data: Vec<u8>, predictor: i64, columns: usize, colors: usize) -> Vec<u8> {
    if predictor < 10 || columns == 0 {
        return data;
    }
    let row = columns * colors.max(1);
    let (mut out, mut prev) = (Vec::with_capacity(data.len()), vec![0u8; row]);
    for chunk in data.chunks(row + 1) {
        let (ft, raw) = (chunk[0], &chunk[1..]);
        let mut cur = vec![0u8; row];
        for i in 0..raw.len().min(row) {
            let a = if i >= colors { cur[i - colors] } else { 0 };
            let (b, c) = (prev[i], if i >= colors { prev[i - colors] } else { 0 });
            cur[i] = raw[i].wrapping_add(match ft {
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) / 2) as u8,
                4 => {
                    let (pa, pb, pc) = ((b as i32 - c as i32).abs(), (a as i32 - c as i32).abs(), (a as i32 + b as i32 - 2 * c as i32).abs());
                    if pa <= pb && pa <= pc { a } else if pb <= pc { b } else { c }
                }
                _ => 0,
            });
        }
        out.extend_from_slice(&cur[..raw.len().min(row)]);
        prev = cur;
    }
    out
}

// ---------------------------------------------------------------- the document

struct Pdf<'a> {
    d: &'a [u8],
    /// Object number -> offset of the "n g obj" header's object body, from the file scan.
    offsets: HashMap<u32, usize>,
    /// Objects inside object streams: number -> (stream object, index).
    compressed: HashMap<u32, (u32, usize)>,
    cache: std::cell::RefCell<HashMap<u32, Option<Obj>>>,
    streams: std::cell::RefCell<HashMap<u32, Vec<Vec<u8>>>>,
    notes: std::cell::RefCell<Vec<String>>,
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

impl<'a> Pdf<'a> {
    fn open(d: &'a [u8]) -> Pdf<'a> {
        let mut pdf = Pdf { d, offsets: HashMap::new(), compressed: HashMap::new(), cache: Default::default(), streams: Default::default(), notes: Default::default() };
        // Every "N G obj": find "obj" preceded by two integers.
        let mut i = 0;
        while let Some(p) = find(d, b"obj", i) {
            i = p + 3;
            if p >= 1 && matches!(d[p - 1], b'd') {
                continue; // endobj
            }
            let mut q = p;
            while q > 0 && is_ws(d[q - 1]) {
                q -= 1;
            }
            let g_end = q;
            while q > 0 && d[q - 1].is_ascii_digit() {
                q -= 1;
            }
            if q == g_end {
                continue;
            }
            while q > 0 && is_ws(d[q - 1]) {
                q -= 1;
            }
            let n_end = q;
            while q > 0 && d[q - 1].is_ascii_digit() {
                q -= 1;
            }
            if q == n_end {
                continue;
            }
            if let Some(n) = std::str::from_utf8(&d[q..n_end]).ok().and_then(|s| s.parse::<u32>().ok()) {
                pdf.offsets.insert(n, p + 3);
            }
        }
        // Object streams.
        let nums: Vec<u32> = pdf.offsets.keys().copied().collect();
        for n in nums {
            let off = pdf.offsets[&n];
            let head = &d[off..(off + 400).min(d.len())];
            if find(head, b"/ObjStm", 0).is_some() {
                if let Some(data) = pdf.stream_bytes(n) {
                    if let Some(dict) = pdf.get(n).and_then(|o| o.dict().cloned()) {
                        let (cnt, first) = (dict.get("N").and_then(Obj::int).unwrap_or(0) as usize, dict.get("First").and_then(Obj::int).unwrap_or(0) as usize);
                        let mut lx = Lexer::new(&data, 0);
                        for idx in 0..cnt {
                            let (Tok::Obj(a), Tok::Obj(_b)) = (lx.token(), lx.token()) else { break };
                            if let Some(on) = a.int() {
                                pdf.compressed.entry(on as u32).or_insert((n, idx));
                            }
                        }
                        let _ = first;
                    }
                }
            }
        }
        pdf
    }

    /// A parsed object (streams as dictionaries with their data position).
    fn get(&self, n: u32) -> Option<Obj> {
        if let Some(c) = self.cache.borrow().get(&n) {
            return c.clone();
        }
        let r = self.parse_object(n);
        self.cache.borrow_mut().insert(n, r.clone());
        r
    }

    fn parse_object(&self, n: u32) -> Option<Obj> {
        if let Some(&off) = self.offsets.get(&n) {
            return Some(self.parse_at(off));
        }
        let &(stm, idx) = self.compressed.get(&n)?;
        let data = self.stream_bytes(stm)?;
        let sd = self.get(stm)?.dict().cloned()?;
        let first = sd.get("First").and_then(Obj::int)? as usize;
        let mut lx = Lexer::new(&data, 0);
        let mut offs = Vec::new();
        for _ in 0..sd.get("N").and_then(Obj::int)? {
            let (Tok::Obj(_), Tok::Obj(o)) = (lx.token(), lx.token()) else { break };
            offs.push(o.int()? as usize);
        }
        let start = first + *offs.get(idx)?;
        let mut lx = Lexer::new(&data, start);
        lx.value().ok()
    }

    fn parse_at(&self, off: usize) -> Obj {
        let mut lx = Lexer::new(self.d, off);
        let value = match lx.value() {
            Ok(v) => v,
            Err(_) => return Obj::Null,
        };
        if let Obj::Dict(dict) = &value {
            if let Tok::Word(w) = lx.token() {
                if w == "stream" {
                    let mut s = lx.p;
                    if self.d.get(s) == Some(&b'\r') {
                        s += 1;
                    }
                    if self.d.get(s) == Some(&b'\n') {
                        s += 1;
                    }
                    let declared = match dict.get("Length") {
                        Some(Obj::Int(l)) => Some(*l as usize),
                        Some(Obj::Ref(r)) => self.get(*r).and_then(|o| o.int()).map(|v| v as usize),
                        _ => None,
                    };
                    let ok = declared.filter(|&l| s + l <= self.d.len() && find(&self.d[s + l..(s + l + 20).min(self.d.len())], b"endstream", 0).is_some());
                    let len = ok.unwrap_or_else(|| find(self.d, b"endstream", s).map(|e| e - s).unwrap_or(self.d.len() - s));
                    return Obj::Stream(dict.clone(), s, len);
                }
            }

        }
        value
    }

    fn resolve(&self, o: &Obj) -> Obj {
        let mut cur = o.clone();
        for _ in 0..16 {
            match cur {
                Obj::Ref(n) => cur = self.get(n).unwrap_or(Obj::Null),
                other => return other,
            }
        }
        Obj::Null
    }

    fn dict_get(&self, d: &Dict, key: &str) -> Obj {
        d.get(key).map(|o| self.resolve(o)).unwrap_or(Obj::Null)
    }

    /// The decoded data of stream object `n`.
    fn stream_bytes(&self, n: u32) -> Option<Vec<u8>> {
        if let Some(c) = self.streams.borrow().get(&n) {
            return c.first().cloned();
        }
        let Obj::Stream(dict, start, len) = self.get(n)? else { return None };
        let out = self.decode(&dict, &self.d[start..start + len]);
        self.streams.borrow_mut().insert(n, vec![out.clone()]);
        Some(out)
    }

    fn decode(&self, dict: &Dict, raw: &[u8]) -> Vec<u8> {
        let filters: Vec<String> = match self.dict_get(dict, "Filter") {
            Obj::Name(n) => vec![n],
            Obj::Array(a) => a.iter().filter_map(|f| self.resolve(f).name().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        let parms: Vec<Dict> = match self.dict_get(dict, "DecodeParms") {
            Obj::Dict(d) => vec![d],
            Obj::Array(a) => a.iter().map(|p| self.resolve(p).dict().cloned().unwrap_or_default()).collect(),
            _ => Vec::new(),
        };
        let mut data = raw.to_vec();
        for (i, f) in filters.iter().enumerate() {
            data = match f.as_str() {
                "FlateDecode" | "Fl" => {
                    let d = inflate(&data);
                    let p = parms.get(i).cloned().unwrap_or_default();
                    let get = |k: &str, def: i64| p.get(k).map(|o| self.resolve(o)).and_then(|o| o.int()).unwrap_or(def);
                    unpredict(d, get("Predictor", 1), get("Columns", 1) as usize, get("Colors", 1) as usize)
                }
                "ASCII85Decode" | "A85" => ascii85(&data),
                "ASCIIHexDecode" | "AHx" => ascii_hex(&data),
                "RunLengthDecode" | "RL" => run_length(&data),
                other => {
                    let mut n = self.notes.borrow_mut();
                    let msg = format!("filter {other} is not supported");
                    if !n.contains(&msg) {
                        n.push(msg);
                    }
                    return Vec::new();
                }
            };
        }
        data
    }
}

// ---------------------------------------------------------------- fonts

#[derive(Default, Clone)]
struct Font {
    /// Two-byte codes (composite fonts) rather than one-byte.
    wide: bool,
    to_unicode: HashMap<u32, String>,
    /// One-byte code -> character, from the encoding.
    simple: Vec<Option<char>>,
    /// Characters can be decoded at all.
    usable: bool,
}

const MAC_ROMAN_HIGH: &str = "\u{c4}\u{c5}\u{c7}\u{c9}\u{d1}\u{d6}\u{dc}\u{e1}\u{e0}\u{e2}\u{e4}\u{e3}\u{e5}\u{e7}\u{e9}\u{e8}\u{ea}\u{eb}\u{ed}\u{ec}\u{ee}\u{ef}\u{f1}\u{f3}\u{f2}\u{f4}\u{f6}\u{f5}\u{fa}\u{f9}\u{fb}\u{fc}\u{2020}\u{b0}\u{a2}\u{a3}\u{a7}\u{2022}\u{b6}\u{df}\u{ae}\u{a9}\u{2122}\u{b4}\u{a8}\u{2260}\u{c6}\u{d8}\u{221e}\u{b1}\u{2264}\u{2265}\u{a5}\u{b5}\u{2202}\u{2211}\u{220f}\u{3c0}\u{222b}\u{aa}\u{ba}\u{3a9}\u{e6}\u{f8}\u{bf}\u{a1}\u{ac}\u{221a}\u{192}\u{2248}\u{2206}\u{ab}\u{bb}\u{2026}\u{a0}\u{c0}\u{c3}\u{d5}\u{152}\u{153}\u{2013}\u{2014}\u{201c}\u{201d}\u{2018}\u{2019}\u{f7}\u{25ca}\u{ff}\u{178}\u{2044}\u{20ac}\u{2039}\u{203a}\u{fb01}\u{fb02}\u{2021}\u{b7}\u{201a}\u{201e}\u{2030}\u{c2}\u{ca}\u{c1}\u{cb}\u{c8}\u{cd}\u{ce}\u{cf}\u{cc}\u{d3}\u{d4}\u{f8ff}\u{d2}\u{da}\u{db}\u{d9}\u{131}\u{2c6}\u{2dc}\u{af}\u{2d8}\u{2d9}\u{2da}\u{b8}\u{2dd}\u{2db}\u{2c7}";

/// Glyph names to characters (the Latin set used by Standard, WinAnsi and most Differences arrays).
fn glyph_char(name: &str) -> Option<char> {
    const T: &[(&str, char)] = &[
        ("space", ' '), ("exclam", '!'), ("quotedbl", '"'), ("numbersign", '#'), ("dollar", '$'), ("percent", '%'), ("ampersand", '&'), ("quoteright", '\u{2019}'), ("quotesingle", '\''), ("parenleft", '('), ("parenright", ')'), ("asterisk", '*'), ("plus", '+'), ("comma", ','),
        ("hyphen", '-'), ("minus", '-'), ("period", '.'), ("slash", '/'), ("zero", '0'), ("one", '1'), ("two", '2'), ("three", '3'), ("four", '4'), ("five", '5'), ("six", '6'), ("seven", '7'), ("eight", '8'), ("nine", '9'), ("colon", ':'), ("semicolon", ';'),
        ("less", '<'), ("equal", '='), ("greater", '>'), ("question", '?'), ("at", '@'), ("bracketleft", '['), ("backslash", '\\'), ("bracketright", ']'), ("asciicircum", '^'), ("underscore", '_'), ("quoteleft", '\u{2018}'), ("grave", '`'), ("braceleft", '{'),
        ("bar", '|'), ("braceright", '}'), ("asciitilde", '~'), ("exclamdown", '\u{a1}'), ("cent", '\u{a2}'), ("sterling", '\u{a3}'), ("fraction", '\u{2044}'), ("yen", '\u{a5}'), ("florin", '\u{192}'), ("section", '\u{a7}'), ("currency", '\u{a4}'),
        ("quotedblleft", '\u{201c}'), ("guillemotleft", '\u{ab}'), ("guilsinglleft", '\u{2039}'), ("guilsinglright", '\u{203a}'), ("fi", '\u{fb01}'), ("fl", '\u{fb02}'), ("ff", '\u{fb00}'), ("ffi", '\u{fb03}'), ("ffl", '\u{fb04}'), ("endash", '\u{2013}'), ("dagger", '\u{2020}'),
        ("daggerdbl", '\u{2021}'), ("periodcentered", '\u{b7}'), ("paragraph", '\u{b6}'), ("bullet", '\u{2022}'), ("quotesinglbase", '\u{201a}'), ("quotedblbase", '\u{201e}'), ("quotedblright", '\u{201d}'), ("guillemotright", '\u{bb}'), ("ellipsis", '\u{2026}'),
        ("perthousand", '\u{2030}'), ("questiondown", '\u{bf}'), ("emdash", '\u{2014}'), ("copyright", '\u{a9}'), ("registered", '\u{ae}'), ("trademark", '\u{2122}'), ("degree", '\u{b0}'), ("plusminus", '\u{b1}'), ("multiply", '\u{d7}'), ("divide", '\u{f7}'),
        ("onehalf", '\u{bd}'), ("onequarter", '\u{bc}'), ("threequarters", '\u{be}'), ("mu", '\u{b5}'), ("Euro", '\u{20ac}'), ("AE", '\u{c6}'), ("ae", '\u{e6}'), ("Oslash", '\u{d8}'), ("oslash", '\u{f8}'), ("OE", '\u{152}'), ("oe", '\u{153}'), ("germandbls", '\u{df}'),
        ("Aacute", '\u{c1}'), ("Agrave", '\u{c0}'), ("Acircumflex", '\u{c2}'), ("Atilde", '\u{c3}'), ("Adieresis", '\u{c4}'), ("Aring", '\u{c5}'), ("Ccedilla", '\u{c7}'), ("Egrave", '\u{c8}'), ("Eacute", '\u{c9}'), ("Ecircumflex", '\u{ca}'), ("Edieresis", '\u{cb}'),
        ("Igrave", '\u{cc}'), ("Iacute", '\u{cd}'), ("Icircumflex", '\u{ce}'), ("Idieresis", '\u{cf}'), ("Ntilde", '\u{d1}'), ("Ograve", '\u{d2}'), ("Oacute", '\u{d3}'), ("Ocircumflex", '\u{d4}'), ("Otilde", '\u{d5}'), ("Odieresis", '\u{d6}'), ("Ugrave", '\u{d9}'),
        ("Uacute", '\u{da}'), ("Ucircumflex", '\u{db}'), ("Udieresis", '\u{dc}'), ("Yacute", '\u{dd}'), ("agrave", '\u{e0}'), ("aacute", '\u{e1}'), ("acircumflex", '\u{e2}'), ("atilde", '\u{e3}'), ("adieresis", '\u{e4}'), ("aring", '\u{e5}'), ("ccedilla", '\u{e7}'),
        ("egrave", '\u{e8}'), ("eacute", '\u{e9}'), ("ecircumflex", '\u{ea}'), ("edieresis", '\u{eb}'), ("igrave", '\u{ec}'), ("iacute", '\u{ed}'), ("icircumflex", '\u{ee}'), ("idieresis", '\u{ef}'), ("ntilde", '\u{f1}'), ("ograve", '\u{f2}'), ("oacute", '\u{f3}'),
        ("ocircumflex", '\u{f4}'), ("otilde", '\u{f5}'), ("odieresis", '\u{f6}'), ("ugrave", '\u{f9}'), ("uacute", '\u{fa}'), ("ucircumflex", '\u{fb}'), ("udieresis", '\u{fc}'), ("yacute", '\u{fd}'), ("ydieresis", '\u{ff}'), ("dotlessi", '\u{131}'), ("Lslash", '\u{141}'),
        ("lslash", '\u{142}'), ("Scaron", '\u{160}'), ("scaron", '\u{161}'), ("Zcaron", '\u{17d}'), ("zcaron", '\u{17e}'), ("Ydieresis", '\u{178}'), ("Eth", '\u{d0}'), ("eth", '\u{f0}'), ("Thorn", '\u{de}'), ("thorn", '\u{fe}'), ("ordfeminine", '\u{aa}'),
        ("ordmasculine", '\u{ba}'), ("logicalnot", '\u{ac}'), ("brokenbar", '\u{a6}'), ("dieresis", '\u{a8}'), ("macron", '\u{af}'), ("acute", '\u{b4}'), ("cedilla", '\u{b8}'), ("nbspace", '\u{a0}'), ("sfthyphen", '-'),
    ];
    if name.len() == 1 && name.as_bytes()[0].is_ascii_alphabetic() {
        return name.chars().next();
    }
    if let Some(&(_, c)) = T.iter().find(|(n, _)| *n == name) {
        return Some(c);
    }
    if let Some(h) = name.strip_prefix("uni").filter(|h| h.len() >= 4) {
        return u32::from_str_radix(&h[..4], 16).ok().and_then(char::from_u32);
    }
    if let Some(h) = name.strip_prefix('u').filter(|h| (4..=6).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit())) {
        return u32::from_str_radix(h, 16).ok().and_then(char::from_u32);
    }
    None
}

fn base_encoding(name: &str) -> Vec<Option<char>> {
    let mut t: Vec<Option<char>> = (0..256u32).map(|c| if (32..127).contains(&c) { char::from_u32(c) } else { None }).collect();
    match name {
        "WinAnsiEncoding" => {
            for c in 128..256u32 {
                t[c as usize] = cp1252(&[c as u8]).chars().next();
            }
            t[0x95] = Some('\u{2022}');
        }
        "MacRomanEncoding" => {
            for (i, ch) in MAC_ROMAN_HIGH.chars().enumerate() {
                t[128 + i] = Some(ch);
            }
        }
        _ => {
            // StandardEncoding and fonts' built-in encodings: ASCII, with the usual quote differences.
            t[0x27] = Some('\u{2019}');
            t[0x60] = Some('\u{2018}');
            for c in 160..256u32 {
                t[c as usize] = cp1252(&[c as u8]).chars().next();
            }
        }
    }
    t
}

/// Parse a ToUnicode CMap into code -> string.
fn parse_cmap(data: &[u8]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let mut lx = Lexer::new(data, 0);
    let hex_to_u32 = |b: &[u8]| b.iter().fold(0u32, |a, &x| (a << 8) | x as u32);
    let dst = |b: &[u8]| utf16(b, false);
    loop {
        match lx.token() {
            Tok::Eof => break,
            Tok::Word(w) if w == "beginbfchar" => loop {
                let save = lx.p;
                match (lx.token(), lx.token()) {
                    (Tok::Obj(a), Tok::Obj(b)) => {
                        if let (Obj::Str(a), Obj::Str(b)) = (&a, &b) {
                            map.insert(hex_to_u32(a), dst(b));
                        }
                    }
                    _ => {
                        lx.p = save;
                        break;
                    }
                }
            },
            Tok::Word(w) if w == "beginbfrange" => loop {
                let save = lx.p;
                let (a, b) = (lx.token(), lx.token());
                let (Tok::Obj(a), Tok::Obj(b)) = (a, b) else {
                    lx.p = save;
                    break;
                };
                let (Obj::Str(lo), Obj::Str(hi)) = (&a, &b) else { break };
                let (lo, hi) = (hex_to_u32(lo), hex_to_u32(hi));
                match lx.token() {
                    Tok::Obj(o) => match o {
                        Obj::Str(d) => {
                            let base = dst(&d);
                            let last = base.chars().last().map(|c| c as u32).unwrap_or(0);
                            for (k, code) in (lo..=hi.min(lo + 0xFFFF)).enumerate() {
                                let mut s: String = base.chars().take(base.chars().count().saturating_sub(1)).collect();
                                s.push(char::from_u32(last + k as u32).unwrap_or('\u{fffd}'));
                                map.insert(code, s);
                            }
                        }
                        Obj::Array(items) => {
                            for (k, it) in items.iter().enumerate() {
                                if let Obj::Str(d) = it {
                                    map.insert(lo + k as u32, dst(d));
                                }
                            }
                        }
                        _ => {}
                    },
                    _ => break,
                }
            },
            _ => {}
        }
    }
    map
}

impl Pdf<'_> {
    fn font(&self, obj: &Obj) -> Font {
        let Some(fd) = self.resolve(obj).dict().cloned() else { return Font::default() };
        let subtype = self.dict_get(&fd, "Subtype");
        let wide = subtype.name() == Some("Type0");
        let mut font = Font { wide, simple: base_encoding("StandardEncoding"), ..Default::default() };
        if let Obj::Stream(sd, s, l) = self.resolve(fd.get("ToUnicode").unwrap_or(&Obj::Null)) {
            font.to_unicode = parse_cmap(&self.decode(&sd, &self.d[s..s + l]));
        }
        if !wide {
            match self.dict_get(&fd, "Encoding") {
                Obj::Name(n) => font.simple = base_encoding(&n),
                Obj::Dict(ed) => {
                    if let Some(b) = self.dict_get(&ed, "BaseEncoding").name() {
                        font.simple = base_encoding(b);
                    } else if font.to_unicode.is_empty() {
                        font.simple = base_encoding("StandardEncoding");
                    }
                    if let Obj::Array(diffs) = self.dict_get(&ed, "Differences") {
                        let mut code = 0usize;
                        for it in diffs {
                            match self.resolve(&it) {
                                Obj::Int(i) => code = i as usize,
                                Obj::Name(n) => {
                                    if code < 256 {
                                        font.simple[code] = glyph_char(&n);
                                    }
                                    code += 1;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
            font.usable = true;
        } else {
            // Composite: text needs the ToUnicode map; Identity-H without one is taken as Unicode only when the
            // codes look like it (not known here), so it is reported unusable.
            font.usable = !font.to_unicode.is_empty();
        }
        font
    }

    fn decode_string(&self, font: &Font, s: &[u8], out: &mut String) {
        if font.wide {
            for pair in s.chunks(2) {
                let code = if pair.len() == 2 { ((pair[0] as u32) << 8) | pair[1] as u32 } else { pair[0] as u32 };
                if let Some(t) = font.to_unicode.get(&code) {
                    out.push_str(t);
                }
            }
        } else {
            for &b in s {
                if let Some(t) = font.to_unicode.get(&(b as u32)) {
                    out.push_str(t);
                } else if let Some(Some(c)) = font.simple.get(b as usize) {
                    out.push(*c);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- content streams

struct Interp<'p, 'a> {
    pdf: &'p Pdf<'a>,
    fonts: HashMap<u32, Font>,
    visited: HashSet<u32>,
    out: String,
    /// A position operator has run since the last text: the next text starts a new word or line.
    need_break: Option<bool>,
    unusable_font: bool,
}

impl<'p, 'a> Interp<'p, 'a> {
    fn push_text(&mut self, t: &str) {
        if t.is_empty() {
            return;
        }
        match self.need_break.take() {
            Some(newline) => {
                if !self.out.is_empty() && !self.out.ends_with([' ', '\n']) && !t.starts_with([' ', '\n']) {
                    self.out.push(if newline { '\n' } else { ' ' });
                }
            }
            None => {}
        }
        self.out.push_str(t);
    }

    fn run(&mut self, content: &[u8], resources: &Dict, depth: usize) {
        let mut lx = Lexer::new(content, 0);
        let mut stack: Vec<Obj> = Vec::new();
        let mut font = Font::default();
        let mut size = 12.0f64;
        let mut last_y: Option<f64> = None;
        loop {
            let t = lx.object_or_word();
            match t {
                Tok::Eof => break,
                Tok::Obj(o) => {
                    stack.push(o);
                    if stack.len() > 64 {
                        stack.remove(0);
                    }
                }
                Tok::ArrayEnd | Tok::DictEnd => {}
                Tok::Word(op) => {
                    match op.as_str() {
                        "Tf" => {
                            if let (Some(Obj::Name(n)), Some(s)) = (stack.get(stack.len().wrapping_sub(2)), stack.last()) {
                                size = s.num().unwrap_or(12.0).abs().max(1.0);
                                let fobj = self.pdf.dict_get(resources, "Font").dict().and_then(|fd| fd.get(n.as_str()).cloned());
                                if let Some(fo) = fobj {
                                    let key = if let Obj::Ref(r) = fo { r } else { u32::MAX };
                                    font = match self.fonts.get(&key) {
                                        Some(f) if key != u32::MAX => f.clone(),
                                        _ => {
                                            let f = self.pdf.font(&fo);
                                            if key != u32::MAX {
                                                self.fonts.insert(key, f.clone());
                                            }
                                            f
                                        }
                                    };
                                    if !font.usable {
                                        self.unusable_font = true;
                                    }
                                }
                            }
                        }
                        "Tj" | "'" | "\"" => {
                            if op != "Tj" {
                                self.need_break = Some(true);
                            }
                            if let Some(Obj::Str(s)) = stack.last() {
                                let mut t = String::new();
                                self.pdf.decode_string(&font, s, &mut t);
                                self.push_text(&t);
                            }
                        }
                        "TJ" => {
                            if let Some(Obj::Array(items)) = stack.last() {
                                let mut t = String::new();
                                for it in items {
                                    match it {
                                        Obj::Str(s) => self.pdf.decode_string(&font, s, &mut t),
                                        n => {
                                            if n.num().is_some_and(|v| v < -250.0) && !t.ends_with(' ') {
                                                t.push(' ');
                                            }
                                        }
                                    }
                                }
                                self.push_text(&t);
                            }
                        }
                        "Td" | "TD" => {
                            if stack.len() >= 2 {
                                let ty = stack[stack.len() - 1].num().unwrap_or(0.0);
                                self.need_break = Some(ty.abs() > size * 0.3 || self.need_break == Some(true));
                            }
                        }
                        "T*" => self.need_break = Some(true),
                        "Tm" => {
                            if stack.len() >= 6 {
                                let y = stack[stack.len() - 1].num().unwrap_or(0.0);
                                let newline = last_y.is_none_or(|ly| (ly - y).abs() > size * 0.3);
                                last_y = Some(y);
                                self.need_break = Some(newline || self.need_break == Some(true));
                            }
                        }
                        "BT" => self.need_break = Some(true),
                        "ET" => self.need_break = Some(true),
                        "BI" => {
                            // Inline image: skip its data up to a standalone EI.
                            if let Some(id) = find(content, b"ID", lx.p) {
                                let mut q = id + 2;
                                while let Some(e) = find(content, b"EI", q) {
                                    let (before, after) = (content.get(e.wrapping_sub(1)).copied().unwrap_or(b' '), content.get(e + 2).copied().unwrap_or(b' '));
                                    if is_ws(before) && (is_ws(after) || e + 2 >= content.len()) {
                                        lx.p = e + 2;
                                        break;
                                    }
                                    q = e + 2;
                                }
                            }
                        }
                        "Do" => {
                            if let (Some(Obj::Name(n)), true) = (stack.last(), depth < 6) {
                                let xo = self.pdf.dict_get(resources, "XObject").dict().and_then(|d| d.get(n.as_str()).cloned());
                                if let Some(Obj::Ref(r)) = xo {
                                    if self.visited.insert(r) {
                                        if let Some(Obj::Stream(fd, ..)) = self.pdf.get(r) {
                                            if self.pdf.dict_get(&fd, "Subtype").name() == Some("Form") {
                                                if let Some(data) = self.pdf.stream_bytes(r) {
                                                    let res = self.pdf.dict_get(&fd, "Resources").dict().cloned().unwrap_or_else(|| resources.clone());
                                                    self.need_break = Some(true);
                                                    self.run(&data, &res, depth + 1);
                                                }
                                            }
                                        }
                                        self.visited.remove(&r);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    stack.clear();
                }
            }
        }
    }
}

// ---------------------------------------------------------------- the whole file

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfText {
    /// Text per page (1-based numbers; pages with no text are left out), the document information, and notes.
    Pages { pages: Vec<(usize, String)>, info: String, notes: Vec<String> },
    Encrypted,
    /// Not a readable PDF.
    Invalid,
}

fn pdf_string(b: &[u8]) -> String {
    if let Some(r) = b.strip_prefix(&[0xFE, 0xFF]) {
        utf16(r, false)
    } else if let Some(r) = b.strip_prefix(&[0xFF, 0xFE]) {
        utf16(r, true)
    } else if let Some(r) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(r).into_owned()
    } else {
        cp1252(b)
    }
}

/// Extract the text of a PDF held in memory.
pub fn extract(data: &[u8], max_pages: usize) -> PdfText {
    let start = find(data, b"%PDF", 0).unwrap_or(usize::MAX);
    if start == usize::MAX || start > 1024 {
        return PdfText::Invalid;
    }
    let pdf = Pdf::open(data);
    if pdf.offsets.is_empty() {
        return PdfText::Invalid;
    }
    let nums: Vec<u32> = {
        let mut v: Vec<u32> = pdf.offsets.keys().copied().collect();
        v.sort_unstable();
        v
    };
    let (root, info_ref, encrypted) = trailer_info(&pdf, data, &nums);
    if encrypted {
        return PdfText::Encrypted;
    }
    // Page order: the page tree, or every /Type /Page object by number.
    let mut pages: Vec<(Dict, Dict)> = Vec::new(); // (page dict, inherited resources)
    if let Some(r) = &root {
        if let Some(rd) = pdf.resolve(r).dict().cloned() {
            if let Some(pt) = rd.get("Pages") {
                walk_pages(&pdf, pt, &Dict::new(), &mut pages, &mut HashSet::new(), 0);
            }
        }
    }
    if pages.is_empty() {
        for &n in &nums {
            if let Some(Obj::Dict(d)) = pdf.get(n) {
                if d.get("Type").and_then(Obj::name) == Some("Page") {
                    let res = pdf.dict_get(&d, "Resources").dict().cloned().unwrap_or_default();
                    pages.push((d, res));
                }
            }
        }
    }
    let mut interp = Interp { pdf: &pdf, fonts: HashMap::new(), visited: HashSet::new(), out: String::new(), need_break: None, unusable_font: false };
    let mut out_pages = Vec::new();
    for (i, (page, res)) in pages.iter().enumerate().take(max_pages) {
        interp.out.clear();
        interp.need_break = None;
        let contents: Vec<Obj> = match pdf.dict_get(page, "Contents") {
            Obj::Array(a) => a,
            Obj::Null => Vec::new(),
            _ => vec![page.get("Contents").cloned().unwrap_or(Obj::Null)],
        };
        let mut content = Vec::new();
        for c in contents {
            if let Obj::Ref(r) = c {
                if let Some(b) = pdf.stream_bytes(r) {
                    content.extend_from_slice(&b);
                    content.push(b'\n');
                }
            }
        }
        interp.run(&content, res, 0);
        // Annotation text (comments, form values).
        if let Obj::Array(annots) = pdf.dict_get(page, "Annots") {
            for a in annots {
                if let Some(ad) = pdf.resolve(&a).dict() {
                    for key in ["Contents", "V"] {
                        if let Obj::Str(s) = pdf.dict_get(ad, key) {
                            let t = pdf_string(&s);
                            if !t.trim().is_empty() {
                                interp.out.push('\n');
                                interp.out.push_str(&t);
                            }
                        }
                    }
                }
            }
        }
        let text = interp.out.trim().to_string();
        if !text.is_empty() {
            out_pages.push((i + 1, text));
        }
    }
    let mut info = String::new();
    if let Some(d) = info_ref.as_ref().and_then(|r| pdf.resolve(r).dict().cloned()) {
        for k in ["Title", "Author", "Subject", "Keywords", "Creator", "Producer"] {
            if let Obj::Str(s) = pdf.dict_get(&d, k) {
                let t = pdf_string(&s);
                if !t.trim().is_empty() {
                    info.push_str(&format!("{k}: {t}\n"));
                }
            }
        }
    }
    let mut notes = pdf.notes.borrow().clone();
    if interp.unusable_font {
        notes.push("some fonts have no ToUnicode map, so their text could not be read".to_string());
    }
    if pages.len() > max_pages {
        notes.push(format!("only the first {max_pages} of {} pages were read", pages.len()));
    }
    if out_pages.is_empty() && !pages.is_empty() {
        notes.push("no text found on any page (scanned images?)".to_string());
    }
    PdfText::Pages { pages: out_pages, info, notes }
}

fn walk_pages(pdf: &Pdf, node: &Obj, inherited: &Dict, out: &mut Vec<(Dict, Dict)>, seen: &mut HashSet<u32>, depth: usize) {
    if depth > 40 {
        return;
    }
    if let Obj::Ref(r) = node {
        if !seen.insert(*r) {
            return;
        }
    }
    let Some(d) = pdf.resolve(node).dict().cloned() else { return };
    let res = pdf.dict_get(&d, "Resources").dict().cloned().unwrap_or_else(|| inherited.clone());
    match pdf.dict_get(&d, "Kids") {
        Obj::Array(kids) => {
            for k in kids {
                walk_pages(pdf, &k, &res, out, seen, depth + 1);
            }
        }
        _ => out.push((d, res)),
    }
}

/// The catalog, the information dictionary and whether the file is encrypted: from classic trailers and from
/// cross-reference streams.
fn trailer_info(pdf: &Pdf, data: &[u8], nums: &[u32]) -> (Option<Obj>, Option<Obj>, bool) {
    let (mut root, mut info_ref, mut encrypted) = (None::<Obj>, None::<Obj>, false);
    let mut p = 0;
    while let Some(t) = find(data, b"trailer", p) {
        p = t + 7;
        let mut lx = Lexer::new(data, p);
        if let Tok::Obj(o) = lx.object_or_word() {
            if let Obj::Dict(d) = o {
                encrypted |= d.contains_key("Encrypt");
                if let Some(r) = d.get("Root") {
                    root = Some(r.clone());
                }
                if let Some(i) = d.get("Info") {
                    info_ref = Some(i.clone());
                }
            }
        }
    }
    for &n in nums {
        let off = pdf.offsets[&n];
        let head = &data[off..(off + 600).min(data.len())];
        if find(head, b"/XRef", 0).is_some() || find(head, b"/Catalog", 0).is_some() {
            if let Some(Obj::Stream(d, ..)) | Some(Obj::Dict(d)) = pdf.get(n) {
                if d.get("Type").and_then(Obj::name) == Some("XRef") {
                    encrypted |= d.contains_key("Encrypt");
                    if let Some(r) = d.get("Root") {
                        root = Some(r.clone());
                    }
                    if let Some(i) = d.get("Info") {
                        info_ref = Some(i.clone());
                    }
                } else if d.get("Type").and_then(Obj::name) == Some("Catalog") && root.is_none() {
                    root = Some(Obj::Ref(n));
                }
            }
        }
    }
    (root, info_ref, encrypted)
}

/// `D:20191023092858-05'00'` as `2019-10-23 09:28:58 -05:00`.
fn pdf_date(s: &str) -> String {
    let t = s.strip_prefix("D:").unwrap_or(s);
    let digits: String = t.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() < 8 {
        return s.to_string();
    }
    let g = |a: usize, b: usize, d: &str| digits.get(a..b).unwrap_or(d).to_string();
    let mut out = format!("{}-{}-{} {}:{}:{}", g(0, 4, "0000"), g(4, 6, "01"), g(6, 8, "01"), g(8, 10, "00"), g(10, 12, "00"), g(12, 14, "00"));
    let tz = &t[digits.len()..];
    if let Some(sign) = tz.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let z: String = tz[1..].chars().filter(char::is_ascii_digit).collect();
        out.push_str(&format!(" {sign}{}:{}", z.get(0..2).unwrap_or("00"), z.get(2..4).unwrap_or("00")));
    } else if tz.starts_with('Z') {
        out.push_str(" UTC");
    }
    out
}

/// The document information of a PDF as (name, value) pairs, with dates made readable, the page count, and whether it
/// is encrypted.
pub fn info(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if find(data, b"%PDF", 0).is_none_or(|p| p > 1024) {
        return out;
    }
    let pdf = Pdf::open(data);
    let mut nums: Vec<u32> = pdf.offsets.keys().copied().collect();
    nums.sort_unstable();
    let (root, info_ref, encrypted) = trailer_info(&pdf, data, &nums);
    if encrypted {
        out.push(("Encrypted".to_string(), "yes (the text is not readable without the password)".to_string()));
    }
    if let Some(d) = info_ref.as_ref().and_then(|r| pdf.resolve(r).dict().cloned()) {
        for k in ["Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate", "Trapped"] {
            let v = match pdf.dict_get(&d, k) {
                Obj::Str(s) => pdf_string(&s),
                Obj::Name(n) => n,
                _ => continue,
            };
            let v = if k.ends_with("Date") { pdf_date(&v) } else { v };
            if !v.trim().is_empty() {
                out.push((k.to_string(), v));
            }
        }
    }
    if !encrypted {
        if let Some(rd) = root.as_ref().and_then(|r| pdf.resolve(r).dict().cloned()) {
            let mut pages = Vec::new();
            if let Some(pt) = rd.get("Pages") {
                walk_pages(&pdf, pt, &Dict::new(), &mut pages, &mut HashSet::new(), 0);
            }
            if !pages.is_empty() {
                out.push(("Pages".to_string(), pages.len().to_string()));
            }
        }
    }
    out
}

mod render;
pub use render::{page_count, render_page, FontKind, Glyph, Img, ImgData, Item, PageView};

#[cfg(test)]
mod tests;
