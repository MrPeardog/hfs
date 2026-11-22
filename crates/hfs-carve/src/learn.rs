//! Proposing a signature from sample files of a type the carver does not know.
//!
//! From the samples it works out (1) the **header**: the bytes every sample starts with, `??` where they differ (more
//! samples tighten it; from one file only the first few bytes are used); (2) **where a file ends**, in order of
//! preference: a length stored in the header (found by looking for a number that equals each file's size), a fixed
//! size shared by all samples, a footer (the bytes every sample ends with), or, when none of these exists, "up to the
//! next header". The proposal is checked against the samples (`self_test`) so the user sees what it would carve.

use hfs_fs::Extent;
use hfs_image::MemImage;

use crate::custom::{fixed_bytes, format_pattern, CustomSignature, SizeRule, MAX_HEADER};
use crate::{carve, Options};

/// A sample file.
#[derive(Debug, Clone)]
pub struct Sample {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Good,
    Strong,
}

#[derive(Debug, Clone)]
pub struct Proposal {
    pub signature: CustomSignature,
    pub strength: Strength,
    /// What was found and what to be careful about, in plain words.
    pub notes: Vec<String>,
}

/// How distinctive a header with this many fixed bytes is.
pub fn strength(fixed: usize) -> Strength {
    match fixed {
        0..=1 => Strength::VeryWeak,
        2 => Strength::Weak,
        3 => Strength::Fair,
        4..=5 => Strength::Good,
        _ => Strength::Strong,
    }
}

/// A sentence about how often the header would match by chance.
pub fn strength_text(fixed: usize) -> String {
    let word = match strength(fixed) {
        Strength::VeryWeak => "very weak",
        Strength::Weak => "weak",
        Strength::Fair => "fair",
        Strength::Good => "good",
        Strength::Strong => "strong",
    };
    let odds = match fixed {
        0 => "it would match everywhere".to_string(),
        1..=7 => format!("about one chance match per {} clusters of other data", group(256u64.pow(fixed as u32))),
        _ => "chance matches are astronomically rare".to_string(),
    };
    format!("{fixed} fixed byte(s): {word}; {odds}")
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn printable(b: u8) -> bool {
    (0x20..0x7F).contains(&b)
}

struct Field {
    offset: u64,
    width: u8,
    big_endian: bool,
    adjust: i64,
}

fn read_int(d: &[u8], off: usize, width: usize, big_endian: bool) -> Option<u64> {
    let b = d.get(off..off + width)?;
    let mut v = 0u64;
    for i in 0..width {
        v = (v << 8) | u64::from(if big_endian { b[i] } else { b[width - 1 - i] });
    }
    Some(v)
}

/// A number near the start of every sample that equals the file's size (plus the same small constant in every
/// sample): `size = value + adjust`. With few samples a field can match by accident (a PNG's first data chunk is
/// "the file minus 57 bytes" only while it has no other chunks), so one or two samples must show an adjustment of at
/// most 16, which covers real headers (BMP 0, RIFF 8) and not such coincidences; narrow fields need several samples.
fn find_length_field(samples: &[Sample]) -> Option<Field> {
    let n = samples.len();
    let max_adjust: i128 = if n >= 3 { 64 } else { 16 };
    let shortest = samples.iter().map(|s| s.data.len()).min()?;
    let last_offset = shortest.saturating_sub(8).min(256);
    let mut best: Option<((u64, u64, usize, bool), Field)> = None;
    for (rank, width) in [4usize, 8, 2].into_iter().enumerate() {
        if width == 2 && n < 3 {
            continue;
        }
        for big_endian in [false, true] {
            for offset in 0..=last_offset {
                let mut adjust: Option<i64> = None;
                let mut ok = true;
                for s in samples {
                    let Some(v) = read_int(&s.data, offset, width, big_endian) else {
                        ok = false;
                        break;
                    };
                    let a = s.data.len() as i128 - v as i128;
                    if a.abs() > max_adjust || v < 32 || adjust.is_some_and(|p| i128::from(p) != a) {
                        ok = false;
                        break;
                    }
                    adjust = Some(a as i64);
                }
                if let (true, Some(adjust)) = (ok, adjust) {
                    let key = (adjust.unsigned_abs(), offset as u64, rank, big_endian);
                    if best.as_ref().is_none_or(|(k, _)| key < *k) {
                        best = Some((key, Field { offset: offset as u64, width: width as u8, big_endian, adjust }));
                    }
                }
            }
        }
    }
    best.map(|(_, f)| f)
}

/// The header pattern and where it starts.
fn learn_header(samples: &[Sample], field: Option<&Field>, notes: &mut Vec<String>) -> Result<(u64, Vec<Option<u8>>), String> {
    let shortest = samples.iter().map(|s| s.data.len()).min().unwrap_or(0);
    let in_field = |i: usize| field.is_some_and(|f| (i as u64) >= f.offset && (i as u64) < f.offset + u64::from(f.width));
    let mut raw: Vec<Option<u8>>;
    let mut start = 0usize;
    if samples.len() >= 2 {
        let span = shortest.min(64);
        let fixed: Vec<Option<u8>> = (0..span)
            .map(|i| {
                let b = samples[0].data[i];
                (!in_field(i) && samples.iter().all(|s| s.data[i] == b)).then_some(b)
            })
            .collect();
        start = (0..span.saturating_sub(1))
            .find(|&i| fixed[i].is_some() && fixed[i + 1].is_some())
            .ok_or("these files have no two bytes in common near their start")?;
        raw = Vec::new();
        let mut gap = 0;
        for slot in &fixed[start..span.min(start + 32)] {
            match slot {
                Some(b) => {
                    gap = 0;
                    raw.push(Some(*b));
                }
                None => {
                    gap += 1;
                    if gap > 4 {
                        break;
                    }
                    raw.push(None);
                }
            }
        }
        if raw.iter().any(Option::is_none) {
            notes.push("Some header bytes differ between the samples; they are shown as ?? (any byte).".into());
        }
    } else {
        let d = &samples[0].data;
        let mut window = if field.is_some() {
            8
        } else if d.iter().take(4).all(|&b| printable(b)) {
            // A text magic: up to the first space, at most 8 characters; a markup tag (`<doc>`) up to its `>`, so the
            // first characters of the content are not mistaken for the header.
            let word = d.iter().take(8).take_while(|&&b| printable(b) && b != b' ').count();
            let tag = (d[0] == b'<').then(|| d.iter().take(16).position(|&b| b == b'>').map(|p| p + 1)).flatten();
            tag.unwrap_or(word.max(4))
        } else {
            4
        };
        // A size followed by a four-letter tag (MP4/MOV boxes, many chunk formats): the size varies from file to file,
        // so the tag after it is the header.
        let size_then_tag = field.is_none() && d.len() >= 8 && d[..3] == [0, 0, 0] && d[3] >= 8 && d[4..8].iter().all(|&b| printable(b));
        let build = |window: usize| -> Vec<Option<u8>> { (0..window.min(d.len())).map(|i| (!in_field(i) && !(size_then_tag && i < 4)).then_some(d[i])).collect() };
        if size_then_tag {
            window = 12;
            notes.push("The file starts with a number and then a four-letter tag; the number is taken to vary from file to file, so the header is the tag and the bytes after it.".into());
        }
        raw = build(window);
        if fixed_bytes(&raw) < 3 && window < 16 {
            window = 16;
            raw = build(window);
        }
    }
    // Leading wildcards move the start; trailing ones are dropped.
    let lead = raw.iter().take_while(|b| b.is_none()).count();
    raw.drain(..lead);
    start += lead;
    while raw.last().is_some_and(Option::is_none) {
        raw.pop();
    }
    raw.truncate(MAX_HEADER);
    if fixed_bytes(&raw) < 2 {
        return Err("the start of this file has too few fixed bytes to make a signature from; choose more sample files or write the header by hand".into());
    }
    // A header of zero bytes matches empty space everywhere (the shared start of unlike files is often just padding).
    if informative_bytes(&raw) < 2 {
        return Err("the bytes these files share at the start are all zero (padding), which would match empty space everywhere".into());
    }
    if start > 16 {
        notes.push(format!("The header starts {start} bytes into the file, because the files share nothing earlier. Check that this is really where the format's identifying bytes are."));
    }
    Ok((start as u64, raw))
}

/// Fixed header bytes that carry information: not zero, which fills padding and empty space.
fn informative_bytes(p: &[Option<u8>]) -> usize {
    p.iter().flatten().filter(|&&b| b != 0).count()
}

/// When the samples share no usable start, find out whether one odd file is the reason and say so.
fn explain_start(samples: &[Sample], reason: &str) -> String {
    if samples.len() >= 3 {
        for i in 0..samples.len() {
            let rest: Vec<Sample> = samples.iter().enumerate().filter(|&(j, _)| j != i).map(|(_, s)| s.clone()).collect();
            if let Ok((0, pat)) = learn_header(&rest, None, &mut Vec::new()) {
                if informative_bytes(&pat) >= 3 {
                    return format!(
                        "{reason}. The other {} files all start with {}: '{}' looks like a different kind of file. Remove it and try again.",
                        rest.len(),
                        format_pattern(&pat),
                        samples[i].name
                    );
                }
            }
        }
    }
    format!("{reason}. If the files are of more than one kind (or one format with several different headers, such as MP3 with and without an ID3 tag), learn a signature from each kind separately.")
}

fn occurrences(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() {
        return Vec::new();
    }
    memchr::memmem::find_iter(hay, needle).collect()
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// `d` without up to four white-space bytes at its end.
fn strip_space(d: &[u8]) -> &[u8] {
    let mut end = d.len();
    let mut n = 0;
    while n < 4 && end > 0 && is_space(d[end - 1]) {
        end -= 1;
        n += 1;
    }
    &d[..end]
}

/// A closing tag such as `</doc>` at the end of a text file (without the line break after it), the one recognisable
/// text footer in a single sample.
fn closing_tag(d: &[u8]) -> Option<Vec<u8>> {
    let d = strip_space(d);
    let end = d.len();
    if end < 4 || d[end - 1] != b'>' {
        return None;
    }
    let lt = (end.saturating_sub(41)..end - 1).rev().find(|&i| d[i] == b'<')?;
    let name = &d[lt + 2..end - 1];
    (d[lt + 1] == b'/' && !name.is_empty() && name.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'-'))).then(|| d[lt..].to_vec())
}

/// A `%%EOF` marker at the end of the file (without the line break after it).
fn eof_marker(d: &[u8]) -> Option<Vec<u8>> {
    let d = strip_space(d);
    (d.len() >= 5 && d.ends_with(b"%%EOF")).then(|| b"%%EOF".to_vec())
}

/// How many of the last bytes (at most `cap`) all the slices share.
fn common_suffix(slices: &[&[u8]], cap: usize) -> usize {
    let shortest = slices.iter().map(|s| s.len()).min().unwrap_or(0).min(cap);
    let mut f = 0;
    while f < shortest && slices.iter().all(|s| s[s.len() - 1 - f] == slices[0][slices[0].len() - 1 - f]) {
        f += 1;
    }
    f
}

/// The footer all the samples end with: its bytes, whether the *last* occurrence (not the first) is the one that ends a
/// file, and whether a line break after it belongs to the file (the files end `%%EOF\n` or `%%EOF\r\n`).
fn learn_footer(samples: &[Sample], header_end: usize, notes: &mut Vec<String>) -> Option<(Vec<u8>, bool, bool)> {
    let (footer, eat): (Vec<u8>, bool) = if samples.len() >= 2 {
        let all: Vec<&[u8]> = samples.iter().map(|s| s.data.as_slice()).collect();
        let f = common_suffix(&all, 16);
        let exact = &samples[0].data[samples[0].data.len() - f..];
        if f >= 2 && !exact.iter().all(|&b| b == exact[0] && (b == 0 || b == 0xFF)) {
            (exact.to_vec(), false)
        } else {
            // The same last bytes followed by a different line break in each file: compare without the white space.
            let stripped: Vec<&[u8]> = samples.iter().map(|s| strip_space(&s.data)).collect();
            let f = common_suffix(&stripped, 16);
            let tail = &stripped[0][stripped[0].len() - f..];
            if f >= 4 && tail.iter().filter(|&&b| b != 0).count() >= 3 {
                (tail.to_vec(), true)
            } else {
                return None;
            }
        }
    } else {
        let d = &samples[0].data;
        if let Some(f) = closing_tag(d).or_else(|| eof_marker(d)) {
            (f, true)
        } else if d.ends_with(&[0xFF, 0xD9]) {
            (vec![0xFF, 0xD9], false)
        } else if d.ends_with(b"IEND\xAE\x42\x60\x82") {
            (b"IEND\xAE\x42\x60\x82".to_vec(), false)
        } else if d.ends_with(&[0x00, 0x3B]) {
            (vec![0x00, 0x3B], false)
        } else {
            return None;
        }
    };
    // Where a file ends if it ends at a footer occurrence at `at` (counting from the start of the data after the header).
    let end_after = |s: &Sample, at: usize| {
        let mut e = header_end + at + footer.len();
        if eat {
            for _ in 0..4 {
                if s.data.get(e).is_some_and(|&b| is_space(b)) {
                    e += 1;
                } else {
                    break;
                }
            }
        }
        e
    };
    // Does the end of every sample fall exactly at the first (or last) occurrence of the footer after the header?
    let mut last = false;
    for s in samples {
        if s.data.len() < header_end + footer.len() {
            return None;
        }
        if occurrences(&s.data[header_end..], &footer).len() > 1 {
            last = true;
        }
    }
    let ends_ok = samples.iter().all(|s| {
        let occ = occurrences(&s.data[header_end..], &footer);
        let at = if last { occ.last() } else { occ.first() };
        at.is_some_and(|&a| end_after(s, a) == s.data.len())
    });
    if !ends_ok {
        notes.push(format!("The files share the ending bytes {}, but they do not mark the end of every file consistently, so they are not used as a footer.", format_pattern(&footer.iter().map(|&b| Some(b)).collect::<Vec<_>>())));
        return None;
    }
    Some((footer, last, eat))
}

/// Propose a signature from `samples`. `name` and `ext` are for the new signature (the extension without a dot).
pub fn learn(samples: &[Sample], name: &str, ext: &str) -> Result<Proposal, String> {
    if samples.is_empty() {
        return Err("choose at least one sample file".into());
    }
    for s in samples {
        if s.data.len() < 16 {
            return Err(format!("{} is only {} bytes: too small to learn a signature from", s.name, s.data.len()));
        }
    }
    let mut notes = Vec::new();
    if samples.len() == 1 {
        notes.push("Learned from one file: only its first few bytes are used for the header, because one file cannot show which bytes are the same in every file of this type. Add more samples of the same type for a tighter signature.".to_string());
    }
    let lens: Vec<u64> = samples.iter().map(|s| s.data.len() as u64).collect();
    let largest = *lens.iter().max().unwrap_or(&0);
    let same_len = samples.len() >= 2 && lens.iter().all(|&l| l == lens[0]);
    let field = if same_len { None } else { find_length_field(samples) };
    let (header_offset, pattern) = learn_header(samples, field.as_ref(), &mut notes).map_err(|e| explain_start(samples, &e))?;
    let header_end = header_offset as usize + pattern.len();

    let mut max_len = (largest * 8).max(16 << 20);
    let size = if same_len {
        notes.push(format!("All {} samples are exactly {} bytes, so every file of this type is taken to be {} bytes.", samples.len(), lens[0], lens[0]));
        SizeRule::Fixed { length: lens[0] }
    } else if let Some(f) = field {
        notes.push(format!(
            "The file's length is stored in the file: {} bytes at offset {} ({} endian){}. That gives every carved file its exact size.",
            f.width,
            f.offset,
            if f.big_endian { "big" } else { "little" },
            if f.adjust != 0 { format!(", plus {}", f.adjust) } else { String::new() }
        ));
        max_len = (largest * 16).max(64 << 20);
        SizeRule::LengthField { offset: f.offset, width: f.width, big_endian: f.big_endian, adjust: f.adjust }
    } else if let Some((footer, last, eat)) = learn_footer(samples, header_end, &mut notes) {
        let hex = format_pattern(&footer.iter().map(|&b| Some(b)).collect::<Vec<_>>());
        let br = if eat { " (and the line break after it, if there is one)" } else { "" };
        notes.push(if last {
            // Searching for the last occurrence can run on into whatever follows, so the size limit is kept tight.
            max_len = (largest * 2).max(1 << 20);
            format!("Every sample ends with {hex}{br}, and that byte sequence also occurs inside the files, so a carved file ends at the last {hex} before the next file of this type (and at most twice the largest sample long). If another kind of file follows closely, a carved file can include some of it.")
        } else {
            format!("Every sample ends with {hex}{br}; a carved file ends at the first {hex} after its header.")
        });
        SizeRule::Footer { footer: hex, last, trailing: 0, eat_whitespace: eat }
    } else {
        notes.push("No stored length, fixed size or common ending was found, so the length cannot be known. Carved files run to the next file of this type (at a cluster boundary) or the maximum size, and may include extra bytes after the real end. Several samples of different sizes help the tool find a length field or footer.".to_string());
        SizeRule::UntilNext
    };
    let max_len = max_len.min(4 << 30).max(header_end as u64 + 1);
    let sig = CustomSignature {
        name: if name.trim().is_empty() { format!("{} files", ext.to_uppercase()) } else { name.trim().to_string() },
        ext: ext.to_lowercase(),
        header: format_pattern(&pattern),
        header_offset,
        size,
        max_len,
    };
    let fixed = fixed_bytes(&pattern);
    let st = strength(fixed);
    if st <= Strength::Weak {
        notes.push(format!("The header is short ({fixed} fixed bytes), so unrelated data will sometimes match it. {}", if matches!(sig.size, SizeRule::LengthField { .. } | SizeRule::Fixed { .. }) { "The length rule filters most of those out." } else { "Expect false positives; edit the header to add more bytes if the format has them." }));
    }
    Ok(Proposal { signature: sig, strength: st, notes })
}

/// What carving a sample with a signature gives.
#[derive(Debug, Clone)]
pub struct SampleResult {
    pub name: String,
    pub size: u64,
    /// The length carved from the sample lying in empty space, followed by a second copy (`None`: not found).
    pub carved: Option<u64>,
    /// The length carved when other data (noise) follows the sample, as it usually does in real unallocated space.
    pub carved_with_data_after: Option<u64>,
    /// Both carves gave exactly the sample's size.
    pub exact: bool,
}

fn carve_at_4096(sig: &CustomSignature, buf: Vec<u8>) -> Option<u64> {
    let total = buf.len() as u64;
    let opts = Options { align: 4096, types: Some(Vec::new()), custom: vec![sig.clone()] };
    let mut found = None;
    carve(&MemImage(buf), &[Extent { start: 0, len: total }], &opts, &mut |_, _| Ok(()), &mut |h| {
        if h.offset == 4096 {
            found = Some(h.len);
        }
        Ok(())
    })
    .ok()?;
    found
}

/// Carve each sample with only `sig` and report what came out: once in empty space (followed by a second copy of the
/// file) and once with other data right after it. A rule that only works when nothing follows is shown as not exact.
pub fn self_test(sig: &CustomSignature, samples: &[Sample]) -> Vec<SampleResult> {
    const CLUSTER: usize = 4096;
    samples
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let slot = s.data.len().div_ceil(CLUSTER) * CLUSTER;
            let mut empty = vec![0u8; CLUSTER + 2 * slot + 2 * CLUSTER];
            empty[CLUSTER..CLUSTER + s.data.len()].copy_from_slice(&s.data);
            empty[CLUSTER + slot..CLUSTER + slot + s.data.len()].copy_from_slice(&s.data);
            // Other data after the sample: deterministic noise that does not repeat from one sample to the next.
            let mut noisy = vec![0u8; CLUSTER + slot];
            noisy[CLUSTER..CLUSTER + s.data.len()].copy_from_slice(&s.data);
            let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ (i as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            noisy.extend((0..16 * CLUSTER).map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            }));
            let (carved, with_data) = (carve_at_4096(sig, empty), carve_at_4096(sig, noisy));
            let size = s.data.len() as u64;
            SampleResult { name: s.name.clone(), size, carved, carved_with_data_after: with_data, exact: carved == Some(size) && with_data == Some(size) }
        })
        .collect()
}
