//! Known-hash lists ("hash sets"): MD5, SHA-1 and SHA-256 values loaded from a plain list
//! (one hash per line, optionally followed by a file name, `#` comments allowed) or from a
//! `hfs scan --csv` file. The algorithm is told from the hash length (32, 40 or 64 hex digits).

use std::collections::HashSet;
use std::io::{self, BufRead};
use std::path::Path;

use crate::FileScan;

#[derive(Default)]
pub struct KnownHashes {
    set: HashSet<String>,
}

fn valid_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Split one CSV line, honouring double quotes (`""` is an escaped quote).
pub fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) => quoted = true,
            (',', false) => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

/// Is this a header line naming hash columns (`md5`, `sha1` / `SHA-1`, `sha256`)? Returns their indexes.
fn hash_header(fields: &[String]) -> Option<Vec<usize>> {
    let idx: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, h)| matches!(h.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str(), "md5" | "sha1" | "sha256"))
        .map(|(i, _)| i)
        .collect();
    (!idx.is_empty()).then_some(idx)
}

/// Read hashes from a text file and give each to `add` (which says whether it was a valid hash). Understood: one
/// hash per line (anything after the first space, tab, comma or semicolon is ignored; `#` comments), and CSV files
/// whose first line names the columns `md5`, `sha1` / `SHA-1` or `sha256` (this program's scan CSV, NSRL RDS 2.x
/// `NSRLFile.txt`, most exports from other tools). Returns the number of lines that contributed a hash.
pub fn read_hashes(path: &Path, add: &mut dyn FnMut(&str) -> bool) -> io::Result<usize> {
    let file = std::fs::File::open(path)?;
    let mut cols: Option<Vec<usize>> = None;
    let mut first = true;
    let mut added = 0;
    let mut reader = io::BufReader::with_capacity(1 << 20, file);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw)? == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&raw);
        let line = text.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if first {
            first = false;
            if let Some(idx) = hash_header(&split_csv_line(line)) {
                cols = Some(idx);
                continue;
            }
        }
        let mut hit = false;
        match &cols {
            Some(idx) => {
                let fields = split_csv_line(line);
                for &i in idx {
                    hit |= fields.get(i).is_some_and(|f| add(f));
                }
            }
            None => hit = add(line.split([' ', '\t', ',', ';']).next().unwrap_or("")),
        }
        added += usize::from(hit);
    }
    Ok(added)
}

impl KnownHashes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Add one hash; returns false if it is not 32, 40 or 64 hex digits.
    pub fn insert(&mut self, hash: &str) -> bool {
        let h = hash.trim().trim_matches('"');
        if !valid_hash(h) {
            return false;
        }
        self.set.insert(h.to_ascii_lowercase());
        true
    }

    /// Load hashes from a file; returns how many lines contributed at least one hash.
    pub fn load(&mut self, path: &Path) -> io::Result<usize> {
        read_hashes(path, &mut |h| self.insert(h))
    }

    /// True if any of the file's MD5, SHA-1 or SHA-256 is in the set.
    pub fn contains(&self, scan: &FileScan) -> bool {
        self.set.contains(&scan.md5) || self.set.contains(&scan.sha1) || self.set.contains(&scan.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Scanner;
    use std::io::Write;

    fn scan(data: &[u8]) -> FileScan {
        let mut s = Scanner::new();
        s.write_all(data).unwrap();
        s.finish("x.bin")
    }

    fn tmp(name: &str, content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("hfs-hashset-{}-{name}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn plain_list_with_comments_names_and_bad_lines() {
        let p = tmp(
            "plain.txt",
            "# known good\n\
             900150983CD24FB0D6963F7D28E17F72  abc.txt\n\
             not-a-hash line\n\
             \n\
             \"a9993e364706816aba3e25717850c26c9cd0d89d\",\"extra\"\n",
        );
        let mut k = KnownHashes::new();
        assert_eq!(k.load(&p).unwrap(), 2);
        assert_eq!(k.len(), 2);
        // The sample "abc" has both an MD5 and a SHA-1 in the list; any one match counts.
        assert!(k.contains(&scan(b"abc")));
        assert!(!k.contains(&scan(b"abd")));
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn scan_csv_with_quoted_fields_uses_hash_columns() {
        // The type contains a comma and the path a quote, which shift naive splitting.
        let abc = scan(b"abc");
        let csv = format!(
            "status,type,size,md5,sha1,sha256,entropy,deleted,record,modified,path,error,stream\n\
             Match,\"(unrecognized, high entropy)\",3,{},{},{},1.58,false,1,2026-01-01 00:00:00,\"dir/a \"\"b\"\".txt\",,\n\
             ERROR,,0,,,,,false,2,,x,boom,\n",
            abc.md5, abc.sha1, abc.sha256
        );
        let p = tmp("scan.csv", &csv);
        let mut k = KnownHashes::new();
        assert_eq!(k.load(&p).unwrap(), 1); // the ERROR row has no hashes
        assert_eq!(k.len(), 3);
        assert!(k.contains(&abc));
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn csv_splitting() {
        assert_eq!(split_csv_line("a,\"b,c\",\"d\"\"e\",,f"), vec!["a", "b,c", "d\"e", "", "f"]);
    }

    #[test]
    fn insert_validates_length_and_digits() {
        let mut k = KnownHashes::new();
        assert!(!k.insert("abc"));
        assert!(!k.insert(&"g".repeat(32)));
        assert!(k.insert(&"A".repeat(40)));
        assert!(k.contains(&FileScan { sha1: "a".repeat(40), ..scan(b"zzz") }));
    }
}
