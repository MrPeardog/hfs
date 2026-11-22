//! Keyword search over byte streams: literal terms (many at once, Aho-Corasick) or regular expressions ("GREP"),
//! as ASCII/UTF-8, UTF-16 little endian or UTF-16 big endian text, case-sensitive or not, optionally whole words.
//! Data is fed through [`io::Write`] in any chunking; hits carry the offset of the match in the stream and the text
//! around it. ZIP-based documents (docx, xlsx, odt, ...) are searched part by part, as text (see [`ItemSearch`]).

#![allow(clippy::chunks_exact_to_as_chunks)]

use std::io::{self, Write};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

use crate::archive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// ASCII and UTF-8 (the same bytes for English text).
    Ascii,
    Utf16Le,
    Utf16Be,
}

impl Encoding {
    pub fn label(self) -> &'static str {
        match self {
            Encoding::Ascii => "ASCII/UTF-8",
            Encoding::Utf16Le => "UTF-16 LE",
            Encoding::Utf16Be => "UTF-16 BE",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Encoding::Ascii => "ascii",
            Encoding::Utf16Le => "utf16le",
            Encoding::Utf16Be => "utf16be",
        }
    }

    pub fn from_key(k: &str) -> Option<Encoding> {
        match k.trim().to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
            "ascii" | "utf8" | "asciiutf8" => Some(Encoding::Ascii),
            "utf16le" | "utf16" | "unicode" => Some(Encoding::Utf16Le),
            "utf16be" => Some(Encoding::Utf16Be),
            _ => None,
        }
    }

    fn encode(self, s: &str) -> Vec<u8> {
        match self {
            Encoding::Ascii => s.as_bytes().to_vec(),
            Encoding::Utf16Le => s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            Encoding::Utf16Be => s.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Ignore case (ASCII letters for literals; Unicode case folding for regular expressions).
    pub case_insensitive: bool,
    /// Literal terms must not touch a letter, digit or underscore on either side (for a regular expression use `\b`).
    pub whole_word: bool,
    /// Terms are regular expressions.
    pub regex: bool,
    pub ascii: bool,
    pub utf16le: bool,
    pub utf16be: bool,
    /// Characters of text kept on each side of a hit.
    pub context: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { case_insensitive: true, whole_word: false, regex: false, ascii: true, utf16le: true, utf16be: false, context: 40 }
    }
}

impl Options {
    pub fn encodings(&self) -> Vec<Encoding> {
        [(self.ascii, Encoding::Ascii), (self.utf16le, Encoding::Utf16Le), (self.utf16be, Encoding::Utf16Be)].into_iter().filter(|e| e.0).map(|e| e.1).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Index into the term list.
    pub term: usize,
    pub encoding: Encoding,
    /// Byte offset of the match in the stream searched.
    pub offset: u64,
    /// Length of the match in bytes.
    pub length: u64,
    pub before: String,
    pub matched: String,
    pub after: String,
}

/// Longest regular-expression match that is reliably found (matches are looked for in windows of this overlap).
const REGEX_WINDOW: usize = 4096;
/// Bytes handed to the matchers at a time.
const CHUNK: usize = 1 << 20;

struct Literal {
    enc: Encoding,
    ac: AhoCorasick,
    /// Pattern index -> term index.
    term_of: Vec<usize>,
    lens: Vec<usize>,
}

/// Compiled terms and options; shared by all the searches of one run.
pub struct Matcher {
    terms: Vec<String>,
    opts: Options,
    literals: Vec<Literal>,
    byte_regexes: Vec<(usize, regex::bytes::Regex)>,
    text_regexes: Vec<(usize, regex::Regex)>,
    /// Longest pattern, in bytes, that must not be split between two chunks.
    max_len: usize,
}

impl Matcher {
    /// Compile the terms (blank ones are ignored). Errors name the term and why (an invalid regular expression).
    pub fn new(terms: &[String], opts: &Options) -> Result<Matcher, String> {
        let terms: Vec<String> = terms.iter().map(|t| t.trim_end_matches(['\r', '\n']).to_string()).filter(|t| !t.trim().is_empty()).collect();
        if terms.is_empty() {
            return Err("no keywords".into());
        }
        let encs = opts.encodings();
        if encs.is_empty() {
            return Err("choose at least one text encoding".into());
        }
        let mut m = Matcher { terms: terms.clone(), opts: opts.clone(), literals: Vec::new(), byte_regexes: Vec::new(), text_regexes: Vec::new(), max_len: 1 };
        if opts.regex {
            for (i, t) in terms.iter().enumerate() {
                if encs.contains(&Encoding::Ascii) {
                    let re = regex::bytes::RegexBuilder::new(t).case_insensitive(opts.case_insensitive).unicode(true).build().map_err(|e| format!("\"{t}\": {}", first_line(&e.to_string())))?;
                    m.byte_regexes.push((i, re));
                }
                if encs.contains(&Encoding::Utf16Le) || encs.contains(&Encoding::Utf16Be) {
                    let re = regex::RegexBuilder::new(t).case_insensitive(opts.case_insensitive).build().map_err(|e| format!("\"{t}\": {}", first_line(&e.to_string())))?;
                    m.text_regexes.push((i, re));
                }
            }
            m.max_len = REGEX_WINDOW;
        } else {
            for enc in &encs {
                let pats: Vec<Vec<u8>> = terms.iter().map(|t| enc.encode(t)).collect();
                let ac = AhoCorasickBuilder::new().ascii_case_insensitive(opts.case_insensitive).build(&pats).map_err(|e| e.to_string())?;
                m.max_len = m.max_len.max(pats.iter().map(Vec::len).max().unwrap_or(1));
                m.literals.push(Literal { enc: *enc, ac, term_of: (0..terms.len()).collect(), lens: pats.iter().map(Vec::len).collect() });
            }
        }
        Ok(m)
    }

    pub fn terms(&self) -> &[String] {
        &self.terms
    }

    pub fn options(&self) -> &Options {
        &self.opts
    }

    /// A search over one stream (one file, one part of a document), keeping at most `max_hits` hits.
    pub fn searcher(&self, max_hits: usize) -> Searcher<'_> {
        let ctx_bytes = self.opts.context * 4;
        Searcher { m: self, buf: Vec::new(), base: 0, done: 0, tail: self.max_len + ctx_bytes + 4, hits: Vec::new(), max_hits, full: false, total: 0 }
    }
}

fn first_line(s: &str) -> String {
    s.lines().find(|l| l.trim_start().starts_with("error:")).map(|l| l.trim().trim_start_matches("error:").trim().to_string()).unwrap_or_else(|| s.lines().next().unwrap_or("").to_string())
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn is_word_unit(u: u16) -> bool {
    if u < 0x80 {
        is_word_byte(u as u8)
    } else {
        char::from_u32(u as u32).is_none_or(char::is_alphanumeric)
    }
}

/// Keeps hit text on one line and drops control characters.
fn clean(s: &str) -> String {
    s.chars().filter(|c| *c != '\0').map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn decode(enc: Encoding, b: &[u8]) -> String {
    match enc {
        Encoding::Ascii => {
            let skip = b.iter().take_while(|x| (**x & 0xC0) == 0x80).count().min(3);
            clean(&String::from_utf8_lossy(&b[skip..]))
        }
        Encoding::Utf16Le | Encoding::Utf16Be => {
            let units = b.chunks_exact(2).map(|p| if enc == Encoding::Utf16Le { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) });
            clean(&char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')).collect::<String>())
        }
    }
}

/// Searches one stream; feed it with [`io::Write`], then call [`Searcher::finish`].
pub struct Searcher<'a> {
    m: &'a Matcher,
    buf: Vec<u8>,
    /// Stream offset of `buf[0]` (always even, so UTF-16 pairs stay aligned).
    base: u64,
    /// Matches starting before this offset have been reported.
    done: u64,
    tail: usize,
    hits: Vec<Hit>,
    max_hits: usize,
    full: bool,
    total: u64,
}

impl Searcher<'_> {
    /// The hit limit was reached; further data is refused (the write returns an error) to end the read early.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Bytes fed so far.
    pub fn bytes(&self) -> u64 {
        self.total
    }

    pub fn finish(mut self) -> Vec<Hit> {
        self.process(true);
        self.hits
    }

    fn push(&mut self, term: usize, enc: Encoding, rel_start: usize, rel_end: usize) {
        let ctx = self.m.opts.context;
        let (b0, b1) = (rel_start.saturating_sub(ctx * if enc == Encoding::Ascii { 4 } else { 2 }), (rel_end + ctx * if enc == Encoding::Ascii { 4 } else { 2 }).min(self.buf.len()));
        let (b0, b1) = if enc == Encoding::Ascii { (b0, b1) } else { (b0 & !1, b1 & !1) };
        let mut before = decode(enc, &self.buf[b0..rel_start]);
        let mut after = decode(enc, &self.buf[rel_end..b1]);
        let (cb, ca) = (before.chars().count(), after.chars().count());
        if cb > ctx {
            before = before.chars().skip(cb - ctx).collect();
        }
        if ca > ctx {
            after = after.chars().take(ctx).collect();
        }
        if self.hits.len() >= self.max_hits {
            self.full = true;
            return;
        }
        self.hits.push(Hit { term, encoding: enc, offset: self.base + rel_start as u64, length: (rel_end - rel_start) as u64, before, matched: decode(enc, &self.buf[rel_start..rel_end]), after });
    }

    fn word_ok(&self, enc: Encoding, s: usize, e: usize) -> bool {
        let b = &self.buf;
        match enc {
            Encoding::Ascii => !(s > 0 && is_word_byte(b[s - 1])) && !(e < b.len() && is_word_byte(b[e])),
            Encoding::Utf16Le | Encoding::Utf16Be => {
                let unit = |i: usize| if enc == Encoding::Utf16Le { u16::from_le_bytes([b[i], b[i + 1]]) } else { u16::from_be_bytes([b[i], b[i + 1]]) };
                !(s >= 2 && is_word_unit(unit(s - 2))) && !(e + 2 <= b.len() && is_word_unit(unit(e)))
            }
        }
    }

    /// Search the buffer for matches that start in `[done, limit)`.
    fn process(&mut self, last: bool) {
        if self.full && !last {
            return;
        }
        let end_abs = self.base + self.buf.len() as u64;
        let limit = if last { end_abs } else { end_abs.saturating_sub(self.tail as u64).max(self.done) };
        if limit > self.done || last {
            let (lo, hi) = ((self.done - self.base) as usize, (limit - self.base) as usize);
            let mut found: Vec<(usize, Encoding, usize, usize)> = Vec::new();
            for lit in &self.m.literals {
                for mt in lit.ac.find_overlapping_iter(&self.buf) {
                    let (s, e) = (mt.start(), mt.end());
                    if s < lo || s >= hi {
                        continue;
                    }
                    if lit.enc != Encoding::Ascii && !(self.base as usize + s).is_multiple_of(2) {
                        continue;
                    }
                    let term = lit.term_of[mt.pattern().as_usize()];
                    debug_assert_eq!(e - s, lit.lens[mt.pattern().as_usize()]);
                    if self.m.opts.whole_word && !self.word_ok(lit.enc, s, e) {
                        continue;
                    }
                    found.push((term, lit.enc, s, e));
                }
            }
            for (term, re) in &self.m.byte_regexes {
                for mt in re.find_iter(&self.buf) {
                    if mt.start() >= lo && mt.start() < hi && !mt.is_empty() {
                        found.push((*term, Encoding::Ascii, mt.start(), mt.end()));
                    }
                }
            }
            if !self.m.text_regexes.is_empty() {
                for enc in [Encoding::Utf16Le, Encoding::Utf16Be] {
                    if !self.m.opts.encodings().contains(&enc) {
                        continue;
                    }
                    let (text, map) = transcode(enc, &self.buf);
                    for (term, re) in &self.m.text_regexes {
                        for mt in re.find_iter(&text) {
                            let (s, e) = (map[mt.start()], map[mt.end()]);
                            if s >= lo && s < hi && e > s {
                                found.push((*term, enc, s, e));
                            }
                        }
                    }
                }
            }
            found.sort_by_key(|f| (f.2, f.0));
            for (term, enc, s, e) in found {
                self.push(term, enc, s, e);
            }
            self.done = limit;
        }
        if !last {
            // Keep the last `tail` bytes (from an even offset) for the next round: matches and context that straddle chunks.
            let keep_from = limit.saturating_sub(self.tail as u64) & !1;
            let keep_from = keep_from.max(self.base);
            self.buf.drain(..(keep_from - self.base) as usize);
            self.base = keep_from;
        }
    }
}

/// UTF-16 text as a string, with for each byte of the string the byte offset in the source of the character it is in
/// (and one more entry for the end).
fn transcode(enc: Encoding, b: &[u8]) -> (String, Vec<usize>) {
    let units: Vec<u16> = b.chunks_exact(2).map(|p| if enc == Encoding::Utf16Le { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) }).collect();
    let mut s = String::with_capacity(units.len());
    let mut map = Vec::with_capacity(units.len() + 1);
    let mut src = 0usize;
    for r in char::decode_utf16(units.iter().copied()) {
        let c = r.unwrap_or('\u{fffd}');
        let before = s.len();
        s.push(c);
        for _ in before..s.len() {
            map.push(src);
        }
        src += c.len_utf16() * 2;
    }
    map.push(src.min(b.len() & !1));
    (s, map)
}

impl Write for Searcher<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.full {
            return Err(io::Error::other("keyword hit limit reached"));
        }
        self.buf.extend_from_slice(data);
        self.total += data.len() as u64;
        if self.buf.len() >= CHUNK + self.tail {
            self.process(false);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One hit of one item, with the part of the item it was found in (`""` for the item's own bytes, otherwise the name
/// of a ZIP entry, or `<entry names>` for the names listed in a ZIP file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemHit {
    pub part: String,
    pub hit: Hit,
}

#[derive(Debug, Default)]
pub struct ItemResult {
    pub hits: Vec<ItemHit>,
    pub bytes: u64,
    /// Not everything could be searched: hit limit reached, or ZIP entries too big, encrypted or unreadable.
    pub notes: Vec<String>,
}

/// Searches one file's stream. Stream the file into it with [`io::Write`] and call [`ItemSearch::finish`]. A file
/// that starts like a ZIP (and is no larger than `zip_limit`) is searched part by part: the names of its entries, and
/// the text of each entry (XML parts as plain text, everything else as it is). Anything else is searched as it is.
pub struct ItemSearch<'a> {
    m: &'a Matcher,
    max_hits: usize,
    zip_limit: usize,
    entry_limit: u64,
    head: Vec<u8>,
    mode: Mode<'a>,
}

enum Mode<'a> {
    Undecided,
    Raw(Searcher<'a>),
    Zip(Vec<u8>),
}

impl<'a> ItemSearch<'a> {
    pub fn new(m: &'a Matcher, max_hits: usize, zip_limit: usize) -> Self {
        ItemSearch { m, max_hits, zip_limit, entry_limit: 256 << 20, head: Vec::new(), mode: Mode::Undecided }
    }

    /// The hit limit was reached while reading the raw bytes (the read can stop).
    pub fn is_full(&self) -> bool {
        matches!(&self.mode, Mode::Raw(s) if s.is_full())
    }

    fn decide(&mut self) {
        let head = std::mem::take(&mut self.head);
        if head.starts_with(&[0x50, 0x4b, 0x03, 0x04]) && head.len() <= self.zip_limit {
            self.mode = Mode::Zip(head);
        } else {
            let mut s = self.m.searcher(self.max_hits);
            let _ = s.write(&head);
            self.mode = Mode::Raw(s);
        }
    }

    pub fn finish(mut self) -> ItemResult {
        if matches!(self.mode, Mode::Undecided) {
            self.decide();
        }
        let mut res = ItemResult::default();
        match self.mode {
            Mode::Undecided => {}
            Mode::Raw(s) => {
                res.bytes = s.bytes();
                if s.is_full() {
                    res.notes.push(format!("stopped after {} hits in this file", self.max_hits));
                }
                res.hits = s.finish().into_iter().map(|hit| ItemHit { part: String::new(), hit }).collect();
            }
            Mode::Zip(data) => {
                res.bytes = data.len() as u64;
                search_zip(self.m, &data, self.max_hits, self.entry_limit, &mut res);
            }
        }
        res
    }
}

fn search_zip(m: &Matcher, data: &[u8], max_hits: usize, entry_limit: u64, res: &mut ItemResult) {
    let Some(entries) = archive::zip_entries(data) else {
        // Looks like a ZIP but has no usable directory: search the bytes as they are.
        let mut s = m.searcher(max_hits);
        let _ = s.write(data);
        res.hits = s.finish().into_iter().map(|hit| ItemHit { part: String::new(), hit }).collect();
        res.notes.push("zip directory unreadable; searched as raw bytes".into());
        return;
    };
    let feed = |part: &str, bytes: &[u8], res: &mut ItemResult| {
        let room = max_hits.saturating_sub(res.hits.len());
        if room == 0 {
            return;
        }
        let mut s = m.searcher(room);
        let _ = s.write(bytes);
        res.hits.extend(s.finish().into_iter().map(|hit| ItemHit { part: part.to_string(), hit }));
    };
    let names: String = entries.iter().filter(|e| !e.is_dir()).map(|e| format!("{}\n", e.name)).collect();
    feed("<entry names>", names.as_bytes(), res);
    for e in entries.iter().filter(|e| !e.is_dir()) {
        if res.hits.len() >= max_hits {
            res.notes.push(format!("stopped after {max_hits} hits in this file"));
            break;
        }
        if archive::is_bookkeeping_part(&e.name) {
            continue;
        }
        if e.encrypted() {
            res.notes.push(format!("{} is encrypted", e.name));
            continue;
        }
        if e.size > entry_limit {
            res.notes.push(format!("{} is too large to search ({} bytes)", e.name, e.size));
            continue;
        }
        match archive::zip_read(data, e, entry_limit) {
            Ok(bytes) if archive::is_xml_part(&e.name) => feed(&e.name, archive::xml_text(&bytes).as_bytes(), res),
            Ok(bytes) => feed(&e.name, &bytes, res),
            Err(err) => res.notes.push(format!("{}: {err}", e.name)),
        }
    }
}

impl Write for ItemSearch<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match &mut self.mode {
            Mode::Undecided => {
                self.head.extend_from_slice(data);
                if self.head.len() >= 4 {
                    self.decide();
                }
            }
            Mode::Raw(s) => {
                s.write(data)?;
            }
            Mode::Zip(buf) => {
                if buf.len() + data.len() > self.zip_limit {
                    // Too big to hold: search what has come as raw bytes and carry on that way.
                    let mut s = self.m.searcher(self.max_hits);
                    let _ = s.write(buf);
                    s.write(data)?;
                    self.mode = Mode::Raw(s);
                } else {
                    buf.extend_from_slice(data);
                }
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
