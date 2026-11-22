//! Single-pass file analysis: hashes, entropy, all-zero detection and file-signature check.
//!
//! Feed a file's bytes to a [`Scanner`] (it implements `io::Write`), then call
//! [`Scanner::finish`] with the file name.

#![allow(clippy::chunks_exact_to_as_chunks, clippy::collapsible_match)]

pub mod entropy;
pub mod ese;
pub mod evtx;
pub mod evtx_summary;
pub mod archive;
pub mod cfb;
pub mod hashlib;
pub mod jumplist;
pub mod keyword;
pub mod lnk;
pub mod logfile;
pub mod mail;
pub mod prefetch;
pub mod pst;
pub mod metadata;
pub mod msoffice;
pub mod native;
pub mod pdf;
pub mod recyclebin;
pub mod regcloud;
pub mod registry;
pub mod regshell;
pub mod regviews;
pub mod shellitem;
pub mod shimcache;
pub mod tasks;
pub mod text;
pub mod thumbcache;
pub mod thumbsdb;
pub mod hashset;
pub mod sigs;

use std::fmt;
use std::io;

use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

/// Bytes of file header kept for signature detection (enough for the ISO 9660 marker at 0x8001).
const HEAD_LEN: usize = 64 * 1024;
/// Entropy above this, with no recognised signature, is reported as "high entropy".
pub const HIGH_ENTROPY: f64 = 7.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigStatus {
    /// Zero bytes long.
    Empty,
    /// Every byte is zero (blanked, sparse or never written).
    AllZero,
    /// Signature found and the extension is one that type normally uses.
    Match,
    /// Signature found but the extension does not fit, or the extension implies a type that is absent.
    Mismatch,
    /// No extension to compare.
    NoExt,
    /// Nothing recognised and nothing to compare against.
    Unknown,
}

impl fmt::Display for SigStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SigStatus::Empty => "Empty",
            SigStatus::AllZero => "AllZero",
            SigStatus::Match => "Match",
            SigStatus::Mismatch => "MISMATCH",
            SigStatus::NoExt => "NoExt",
            SigStatus::Unknown => "Unknown",
        })
    }
}

#[derive(Debug, Clone)]
pub struct SigResult {
    pub status: SigStatus,
    /// Detected type name, `"Text"`, or `"(unrecognized)"`.
    pub detected: String,
    pub category: &'static str,
    /// Type implied by the extension, when it disagrees with `detected`.
    pub expected: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct FileScan {
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// Shannon entropy in bits per byte over the whole file (0.0 to 8.0).
    pub entropy: f64,
    pub sig: SigResult,
}

impl FileScan {
    pub fn high_entropy(&self) -> bool {
        self.entropy >= HIGH_ENTROPY && self.size >= 1024
    }
}

pub struct Scanner {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    head: Vec<u8>,
    hist: Box<[u64; 256]>,
    size: u64,
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner {
    pub fn new() -> Self {
        Self {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            head: Vec::with_capacity(HEAD_LEN),
            hist: Box::new([0; 256]),
            size: 0,
        }
    }

    pub fn finish(self, file_name: &str) -> FileScan {
        let entropy = if self.size == 0 {
            0.0
        } else {
            let n = self.size as f64;
            self.hist.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n).map(|p| -p * p.log2()).sum()
        };
        let all_zero = self.size > 0 && self.hist[0] == self.size;
        let sig = classify(&self.head, self.size, all_zero, entropy, file_name);
        FileScan {
            size: self.size,
            md5: hex(&self.md5.finalize()),
            sha1: hex(&self.sha1.finalize()),
            sha256: hex(&self.sha256.finalize()),
            entropy,
            sig,
        }
    }
}

impl io::Write for Scanner {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.md5.update(buf);
        self.sha1.update(buf);
        self.sha256.update(buf);
        if self.head.len() < HEAD_LEN {
            let take = (HEAD_LEN - self.head.len()).min(buf.len());
            self.head.extend_from_slice(&buf[..take]);
        }
        for &b in buf {
            self.hist[b as usize] += 1;
        }
        self.size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lower-case extension of the final path component (no dot); empty if none.
pub fn extension(file_name: &str) -> String {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    match base.rfind('.') {
        Some(i) if i > 0 && i + 1 < base.len() => base[i + 1..].to_lowercase(),
        _ => String::new(),
    }
}

/// The extension the signature check compares with. Windows servicing keeps copies named `x.dll_9c499789` or
/// `x.mui_0da4e682` (extension, underscore, 8 hex digits): those are the same kind of file as `dll` / `mui`.
fn check_extension(file_name: &str) -> String {
    let ext = extension(file_name);
    match ext.split_once('_') {
        Some((base, tail)) if !base.is_empty() && tail.len() == 8 && tail.bytes().all(|b| b.is_ascii_hexdigit()) => base.to_string(),
        _ => ext,
    }
}

/// Heuristic: UTF-8/ASCII (or BOM-marked UTF-16) text with few control characters.
fn looks_like_text(head: &[u8]) -> bool {
    if head.starts_with(&[0xEF, 0xBB, 0xBF]) || head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) {
        return true;
    }
    let sample = &head[..head.len().min(4096)];
    if sample.is_empty() {
        return false;
    }
    let valid = match std::str::from_utf8(sample) {
        Ok(_) => true,
        // A multi-byte character cut at the end of the sample is fine.
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 > sample.len(),
    };
    let controls = sample.iter().filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B)).count();
    valid && controls * 100 <= sample.len()
}

/// Extensions that hold whatever the servicing stack extracted (`.rsrc` is a raw resource section: PNGs, icons, version
/// blocks, strings), so the content never says anything about the name.
const NEUTRAL_EXTS: &[&str] = &["rsrc"];

/// Component-store (WinSxS) and servicing paths keep resource-only and delta-compressed copies under the names of the
/// programs they belong to, so unreadable content there under a program extension is expected, not a disguise.
fn in_component_store(file_name: &str) -> bool {
    let p = file_name.to_lowercase().replace('\\', "/");
    p.contains("/winsxs/") || p.contains("/servicing/")
}

fn classify(head: &[u8], size: u64, all_zero: bool, entropy: f64, file_name: &str) -> SigResult {
    let ext = check_extension(file_name);
    let mk = |status, detected: &str, category, expected| SigResult { status, detected: detected.to_string(), category, expected };
    if size == 0 {
        return mk(SigStatus::Empty, "(empty)", "", None);
    }
    if all_zero {
        return mk(SigStatus::AllZero, "(all zeros)", "", None);
    }
    if let Some(g) = sigs::detect(head) {
        if ext.is_empty() {
            return mk(SigStatus::NoExt, g.name, g.category, None);
        }
        // Text-family signatures (XML) accept any extension that is not claimed by a binary type.
        let fits = g.exts.contains(&ext.as_str())
            || g.exts.contains(&"*")
            || NEUTRAL_EXTS.contains(&ext.as_str())
            || (g.category == "Text" && sigs::expected_for_ext(&ext).is_none());
        return if fits {
            mk(SigStatus::Match, g.name, g.category, None)
        } else {
            mk(SigStatus::Mismatch, g.name, g.category, sigs::expected_for_ext(&ext))
        };
    }
    let expected = if NEUTRAL_EXTS.contains(&ext.as_str()) || in_component_store(file_name) { None } else { sigs::expected_for_ext(&ext) };
    let (detected, category) = if looks_like_text(head) {
        ("Text", "Text")
    } else if entropy >= HIGH_ENTROPY && size >= 1024 {
        ("(unrecognized, high entropy)", "")
    } else {
        ("(unrecognized)", "")
    };
    let status = match (expected, ext.is_empty()) {
        (Some(_), _) => SigStatus::Mismatch,
        (None, true) => SigStatus::NoExt,
        (None, false) if category == "Text" => SigStatus::Match,
        (None, false) => SigStatus::Unknown,
    };
    mk(status, detected, category, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scan(name: &str, data: &[u8]) -> FileScan {
        let mut s = Scanner::new();
        s.write_all(data).unwrap();
        s.finish(name)
    }

    #[test]
    fn known_hash_vectors() {
        let r = scan("abc.txt", b"abc");
        assert_eq!(r.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(r.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(r.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let e = scan("empty", b"");
        assert_eq!(e.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(e.sig.status, SigStatus::Empty);
    }

    #[test]
    fn hashing_is_independent_of_write_chunking() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
        let whole = scan("x.bin", &data);
        let mut s = Scanner::new();
        for c in data.chunks(777) {
            s.write_all(c).unwrap();
        }
        let parts = s.finish("x.bin");
        assert_eq!((whole.md5, whole.sha256), (parts.md5, parts.sha256));
    }

    #[test]
    fn jpeg_match_and_mismatch() {
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F', b'I', b'F'];
        assert_eq!(scan("a.JPG", &jpeg).sig.status, SigStatus::Match);
        let r = scan("a.txt", &jpeg);
        assert_eq!(r.sig.status, SigStatus::Mismatch);
        assert_eq!(r.sig.detected, "JPEG image");
        assert_eq!(scan("noext", &jpeg).sig.status, SigStatus::NoExt);
    }

    #[test]
    fn zip_family_and_pe() {
        let zip = b"PK\x03\x04rest";
        assert_eq!(scan("doc.docx", zip).sig.status, SigStatus::Match);
        assert_eq!(scan("x.jar", zip).sig.status, SigStatus::Match);
        assert_eq!(scan("x.png", zip).sig.status, SigStatus::Mismatch);
        assert_eq!(scan("x.exe", b"MZ\x90\x00\x03").sig.status, SigStatus::Match);
    }

    #[test]
    fn riff_subtypes() {
        let mut wav = b"RIFF\x24\x00\x00\x00WAVEfmt ".to_vec();
        wav.extend_from_slice(&[1, 2, 3]);
        let r = scan("a.wav", &wav);
        assert_eq!((r.sig.status, r.sig.detected.as_str()), (SigStatus::Match, "WAV audio"));
        let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 ";
        assert_eq!(scan("a.webp", webp).sig.detected, "WebP image");
    }

    #[test]
    fn text_with_wrong_binary_extension_is_a_mismatch() {
        let t = b"hello world\nthis is plain text\n";
        assert_eq!(scan("notes.txt", t).sig.status, SigStatus::Match);
        let r = scan("photo.jpg", t);
        assert_eq!(r.sig.status, SigStatus::Mismatch);
        assert_eq!(r.sig.detected, "Text");
        assert_eq!(r.sig.expected, Some("JPEG image"));
    }

    #[test]
    fn random_data_with_image_extension_is_flagged_high_entropy() {
        // xorshift: deterministic pseudo-random bytes, close to 8 bits/byte.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let data: Vec<u8> = (0..65_536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let r = scan("IMPORTANT.jpg", &data);
        assert_eq!(r.sig.status, SigStatus::Mismatch);
        assert!(r.high_entropy(), "entropy {}", r.entropy);
        assert!(r.sig.detected.contains("high entropy"));
    }

    #[test]
    fn all_zero_and_ambiguous_extension() {
        let z = vec![0u8; 5000];
        assert_eq!(scan("notepad.exe", &z).sig.status, SigStatus::AllZero);
        // .dat says little about content, so an unrecognised .dat file is just Unknown.
        let junk: Vec<u8> = (0..3000u32).map(|i| (i * 31 % 256) as u8 | 0x80).collect();
        assert_eq!(scan("blob.dat", &junk).sig.status, SigStatus::Unknown);
    }

    #[test]
    fn windows_delta_patch_fits_any_extension() {
        // 4 bytes of CRC, then "PA30".
        let mut d = vec![0xAB, 0xCD, 0xEF, 0x01];
        d.extend_from_slice(b"PA30");
        d.extend_from_slice(&[7u8; 40]);
        let r = scan("smalltile.scale-100.png", &d);
        assert_eq!((r.sig.status, r.sig.detected.as_str()), (SigStatus::Match, "Windows delta patch (PA30)"));
        assert_eq!(scan("x.dll", &d).sig.status, SigStatus::Match);
    }

    #[test]
    fn extension_parsing() {
        assert_eq!(extension("a/b/c.TXT"), "txt");
        assert_eq!(extension("archive.tar.gz"), "gz");
        assert_eq!(extension(".hidden"), "");
        assert_eq!(extension("trailing."), "");
        assert_eq!(extension("dir.d/file"), "");
    }

    #[test]
    fn rsrc_and_component_store_files_are_not_mismatches() {
        let png: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R'];
        assert_eq!(scan("x.rsrc", png).sig.status, SigStatus::Match);
        let junk: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8 | 0x80).collect();
        assert_eq!(scan("/Windows/WinSxS/Backup/a_bootmgr.efi", &junk).sig.status, SigStatus::Unknown);
        assert_eq!(scan("/Windows/System32/a.efi", &junk).sig.status, SigStatus::Mismatch);
        assert_eq!(scan("x.xyz", png).sig.status, SigStatus::Mismatch);
    }

    #[test]
    fn windows_servicing_names_and_more_program_extensions_are_not_mismatches() {
        let mz = b"MZ\x90\x00\x03\x00\x00\x00 not a real program but the header is what counts";
        for name in ["a.dll_9c499789", "a.mui_0da4e682", "x.vdm", "x.msstyles", "x.com", "x.exe", "x.cpl"] {
            assert_eq!(scan(name, mz).sig.status, SigStatus::Match, "{name}");
        }
        // a program under another kind's extension is still a mismatch, and so is a hash-like tail on it
        assert_eq!(scan("x.jpg", mz).sig.status, SigStatus::Mismatch);
        assert_eq!(scan("x.jpg_9c499789", mz).sig.status, SigStatus::Mismatch);
        // a MOF file is text, not a program
        assert_eq!(scan("x.mof", b"#pragma namespace(\"\\\\\\\\.\\\\root\\\\cimv2\")\r\n").sig.status, SigStatus::Match);
    }
}
