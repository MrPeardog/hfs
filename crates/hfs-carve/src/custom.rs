//! User-defined file signatures: a header pattern and a rule for where the file ends, kept in a library file and
//! used by the carver next to the built-in formats. `learn` (in `learn.rs`) proposes one from sample files.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Window;

/// Longest header pattern, and furthest offset it may sit at.
pub const MAX_HEADER: usize = 64;
pub const MAX_HEADER_OFFSET: u64 = 4096;

/// How the end of a file is found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum SizeRule {
    /// The length is stored in the file: `width` bytes (1, 2, 4 or 8) at `offset` from the start of the file, little
    /// or big endian; the file is `value + adjust` bytes long.
    LengthField { offset: u64, width: u8, big_endian: bool, adjust: i64 },
    /// The file ends with `footer` (hex bytes), followed by `trailing` more bytes, and (with `eat_whitespace`) up to
    /// four line breaks or spaces after that. The first occurrence ends it, or with `last` the last one before the
    /// next header (or the maximum size).
    Footer {
        footer: String,
        last: bool,
        trailing: u64,
        #[serde(default)]
        eat_whitespace: bool,
    },
    /// Every file is exactly this long.
    Fixed { length: u64 },
    /// The length is not known: the file runs to the next header (at a cluster boundary) or the maximum size.
    UntilNext,
}

/// A signature the user defined or learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSignature {
    pub name: String,
    /// The extension carved files get (letters and digits, no dot).
    pub ext: String,
    /// The header as hex bytes, `??` standing for any byte: `FF D8 FF ?? E0`.
    pub header: String,
    /// Where the header starts, counted from the start of the file (0 for most formats).
    #[serde(default)]
    pub header_offset: u64,
    pub size: SizeRule,
    /// No file is longer than this.
    pub max_len: u64,
}

/// Hex bytes with `??` wildcards (spaces, commas and `0x` are ignored): `FF D8 ?? E0` or `FFD8??E0`.
pub fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let cleaned: String = s.replace("0x", "").replace("0X", "").chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
    if cleaned.is_empty() {
        return Err("no bytes".into());
    }
    if !cleaned.is_ascii() || !cleaned.len().is_multiple_of(2) {
        return Err("hex bytes come in pairs of digits (or ?? for any byte)".into());
    }
    cleaned
        .as_bytes()
        .chunks(2)
        .map(|p| {
            let pair = std::str::from_utf8(p).unwrap_or("");
            if pair == "??" {
                Ok(None)
            } else {
                u8::from_str_radix(pair, 16).map(Some).map_err(|_| format!("'{pair}' is not a hex byte"))
            }
        })
        .collect()
}

/// `FF D8 ?? E0`.
pub fn format_pattern(p: &[Option<u8>]) -> String {
    p.iter().map(|b| b.map_or("??".to_string(), |b| format!("{b:02X}"))).collect::<Vec<_>>().join(" ")
}

fn parse_exact(s: &str) -> Result<Vec<u8>, String> {
    parse_pattern(s)?.into_iter().map(|b| b.ok_or_else(|| "a footer must be exact bytes (no ??)".to_string())).collect()
}

/// How many bytes of a header pattern are fixed (not `??`).
pub fn fixed_bytes(p: &[Option<u8>]) -> usize {
    p.iter().filter(|b| b.is_some()).count()
}

impl CustomSignature {
    pub fn pattern(&self) -> Result<Vec<Option<u8>>, String> {
        parse_pattern(&self.header)
    }

    /// Is this signature well formed? The error says what to change.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("give the signature a name".into());
        }
        if self.ext.is_empty() || self.ext.len() > 8 || !self.ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("the extension is 1 to 8 letters or digits, without a dot".into());
        }
        let pat = self.pattern().map_err(|e| format!("header: {e}"))?;
        if pat.len() > MAX_HEADER {
            return Err(format!("the header is at most {MAX_HEADER} bytes"));
        }
        if fixed_bytes(&pat) < 2 {
            return Err("the header needs at least 2 fixed bytes (not ??), or it would match almost anywhere".into());
        }
        if self.header_offset > MAX_HEADER_OFFSET {
            return Err(format!("the header offset is at most {MAX_HEADER_OFFSET}"));
        }
        let header_end = self.header_offset + pat.len() as u64;
        if self.max_len < header_end || self.max_len > 16 << 30 {
            return Err("the maximum size must be larger than the header and at most 16 GiB".into());
        }
        match &self.size {
            SizeRule::LengthField { offset, width, adjust, .. } => {
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return Err("a length field is 1, 2, 4 or 8 bytes wide".into());
                }
                if *offset > MAX_HEADER_OFFSET {
                    return Err(format!("the length field must start within the first {MAX_HEADER_OFFSET} bytes"));
                }
                if adjust.unsigned_abs() > 1 << 20 {
                    return Err("the length adjustment is at most 1 MiB either way".into());
                }
            }
            SizeRule::Footer { footer, trailing, .. } => {
                if footer.trim().is_empty() {
                    return Err("footer: no bytes".into());
                }
                let f = parse_exact(footer).map_err(|e| format!("footer: {e}"))?;
                if f.len() > 32 || *trailing > 4096 {
                    return Err("the footer is at most 32 bytes, with at most 4096 bytes after it".into());
                }
            }
            SizeRule::Fixed { length } => {
                if *length < header_end || *length > self.max_len {
                    return Err("the fixed size must cover the header and not exceed the maximum size".into());
                }
            }
            SizeRule::UntilNext => {}
        }
        Ok(())
    }

    /// Does the header pattern match at `pos`?
    pub(crate) fn matches(&self, w: &mut Window<'_>, pos: u64, pat: &[Option<u8>]) -> bool {
        let Some(b) = w.bytes(pos + self.header_offset, pat.len()) else { return false };
        pat.iter().zip(b).all(|(p, x)| p.is_none_or(|p| p == *x))
    }

    /// Distance from `pos` to the next header at a multiple of `align`, or `limit` when there is none.
    fn next_header(&self, w: &mut Window<'_>, pos: u64, pat: &[Option<u8>], align: u64, limit: u64) -> u64 {
        let mut d = align.max(1);
        while d < limit {
            if self.matches(w, pos + d, pat) {
                return d;
            }
            d += align.max(1);
        }
        limit
    }

    /// The length of the file whose header is at `pos`, by this signature's rule; `None` if the rule does not hold.
    pub(crate) fn measure(&self, w: &mut Window<'_>, pos: u64, pat: &[Option<u8>], align: u64) -> Option<u64> {
        let limit = (w.len() - pos).min(self.max_len);
        let header_end = self.header_offset + pat.len() as u64;
        match &self.size {
            SizeRule::Fixed { length } => (*length >= header_end && *length <= limit).then_some(*length),
            SizeRule::LengthField { offset, width, big_endian, adjust } => {
                let b = w.bytes(pos + offset, *width as usize)?;
                let mut v = 0u64;
                for i in 0..b.len() {
                    let byte = if *big_endian { b[i] } else { b[b.len() - 1 - i] };
                    v = (v << 8) | byte as u64;
                }
                let len = v as i128 + *adjust as i128;
                (len >= header_end as i128 && len <= limit as i128).then_some(len as u64)
            }
            SizeRule::Footer { footer, last, trailing, eat_whitespace } => {
                let footer = parse_exact(footer).ok()?;
                let from = pos + header_end;
                let at = if *last {
                    let hi = pos + self.next_header(w, pos, pat, align, limit);
                    let (mut best, mut s) = (None, from);
                    while let Some(at) = w.find(s, hi, &footer) {
                        best = Some(at);
                        s = at + 1;
                    }
                    best?
                } else {
                    w.find(from, pos + limit, &footer)?
                };
                let mut end = at + footer.len() as u64 + trailing;
                if *eat_whitespace {
                    // A line break (or two) usually follows the last real byte; it belongs to the file.
                    for _ in 0..4 {
                        if w.u8(end).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                            end += 1;
                        } else {
                            break;
                        }
                    }
                }
                let len = end - pos;
                (len <= limit).then_some(len)
            }
            SizeRule::UntilNext => {
                let len = self.next_header(w, pos, pat, align, limit);
                (len >= header_end).then_some(len)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------- library

/// Where the user's signatures are kept: `%APPDATA%\hfs\signatures.json` (or `~/.config/hfs/signatures.json`);
/// the `HFS_SIGNATURES` environment variable names another file.
pub fn library_path() -> PathBuf {
    if let Some(p) = std::env::var_os("HFS_SIGNATURES") {
        return PathBuf::from(p);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("signatures.json")
}

#[derive(Serialize, Deserialize)]
struct Library {
    signatures: Vec<CustomSignature>,
}

/// The saved signatures (none when the file does not exist yet).
pub fn load_library() -> Result<Vec<CustomSignature>, String> {
    let path = library_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<Library>(&text).map(|l| l.signatures).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Replace the library with `signatures`.
pub fn save_library(signatures: &[CustomSignature]) -> Result<(), String> {
    let path = library_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(&Library { signatures: signatures.to_vec() }).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Add `sig` to the library, replacing one of the same name.
pub fn save_signature(sig: CustomSignature) -> Result<(), String> {
    sig.validate()?;
    let mut all = load_library()?;
    all.retain(|s| !s.name.eq_ignore_ascii_case(&sig.name));
    all.push(sig);
    save_library(&all)
}

/// Remove the signature with this name; false if there was none.
pub fn remove_signature(name: &str) -> Result<bool, String> {
    let mut all = load_library()?;
    let before = all.len();
    all.retain(|s| !s.name.eq_ignore_ascii_case(name));
    let removed = all.len() != before;
    if removed {
        save_library(&all)?;
    }
    Ok(removed)
}

/// The saved signatures named by `names` (a name or an extension, any case); `all` means every one.
pub fn pick_signatures(names: &[String]) -> Result<Vec<CustomSignature>, String> {
    let lib = load_library()?;
    if names.iter().any(|n| n.eq_ignore_ascii_case("all")) {
        return Ok(lib);
    }
    names
        .iter()
        .map(|n| {
            lib.iter()
                .find(|s| s.name.eq_ignore_ascii_case(n.trim()) || s.ext.eq_ignore_ascii_case(n.trim()))
                .cloned()
                .ok_or_else(|| format!("no saved signature called '{n}' (saved: {})", if lib.is_empty() { "none".to_string() } else { lib.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ") }))
        })
        .collect()
}

/// A one-line description for logs and lists.
pub fn describe(sig: &CustomSignature) -> String {
    let rule = match &sig.size {
        SizeRule::LengthField { offset, width, big_endian, adjust } => {
            format!("length in {width} bytes at {offset} ({}){}", if *big_endian { "big endian" } else { "little endian" }, if *adjust != 0 { format!(", {adjust:+}") } else { String::new() })
        }
        SizeRule::Footer { footer, last, trailing, eat_whitespace } => format!(
            "ends with {footer}{}{}{}",
            if *last { " (last one)" } else { "" },
            if *trailing > 0 { format!(" + {trailing} bytes") } else { String::new() },
            if *eat_whitespace { " + any line break" } else { "" }
        ),
        SizeRule::Fixed { length } => format!("always {length} bytes"),
        SizeRule::UntilNext => "length unknown: to the next header or the maximum size".to_string(),
    };
    let at = if sig.header_offset > 0 { format!(" at offset {}", sig.header_offset) } else { String::new() };
    format!("{} (.{}): header {}{at}; {rule}; at most {} bytes", sig.name, sig.ext, sig.header, sig.max_len)
}
