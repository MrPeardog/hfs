//! Saved keyword lists: named lists of keywords or regular expressions, with the options they are meant to be searched
//! with, kept on this computer (`%APPDATA%\hfs\keywords`, or `$HFS_KEYWORDS`) so they can be used on any case. A list
//! is a small JSON file; plain text lists (one keyword per line) can be imported and exported.

#![allow(clippy::chunks_exact_to_as_chunks)]

use std::path::{Path, PathBuf};

use hfs_analyze::keyword::{Encoding, Options};

use crate::{other, Error, Result};

#[derive(Debug, Clone, PartialEq)]
pub struct KeywordList {
    pub name: String,
    pub description: String,
    pub terms: Vec<String>,
    /// How the list is meant to be searched (`context` is not stored; it is a display choice).
    pub options: Options,
}

impl KeywordList {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "description": self.description,
            "regex": self.options.regex,
            "case_insensitive": self.options.case_insensitive,
            "whole_word": self.options.whole_word,
            "encodings": self.options.encodings().iter().map(|e| e.key()).collect::<Vec<_>>(),
            "terms": self.terms,
        })
    }

    fn from_json(v: &serde_json::Value) -> Option<KeywordList> {
        let name = v.get("name")?.as_str()?.to_string();
        let terms = v.get("terms")?.as_array()?.iter().filter_map(|t| t.as_str().map(str::to_string)).collect();
        let flag = |k: &str, d: bool| v.get(k).and_then(|x| x.as_bool()).unwrap_or(d);
        let encs: Vec<Encoding> = v.get("encodings").and_then(|e| e.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().and_then(Encoding::from_key)).collect()).unwrap_or_else(|| vec![Encoding::Ascii, Encoding::Utf16Le]);
        let defaults = Options::default();
        Some(KeywordList {
            name,
            description: v.get("description").and_then(|d| d.as_str()).unwrap_or("").to_string(),
            terms,
            options: Options {
                regex: flag("regex", false),
                case_insensitive: flag("case_insensitive", true),
                whole_word: flag("whole_word", false),
                ascii: encs.contains(&Encoding::Ascii),
                utf16le: encs.contains(&Encoding::Utf16Le),
                utf16be: encs.contains(&Encoding::Utf16Be),
                context: defaults.context,
            },
        })
    }
}

/// Where the lists live: `$HFS_KEYWORDS`, else `%APPDATA%\hfs\keywords` (`~/.config/hfs/keywords` elsewhere).
pub fn library_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_KEYWORDS") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("keywords")
}

fn file_for(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{}.json", crate::hashsets::file_stem_for(name)))
}

/// The keywords of a text list: one per line, blank lines and lines starting with `# ` skipped.
pub fn terms_from_text(text: &str) -> Vec<String> {
    text.trim_start_matches('\u{feff}').lines().map(|l| l.trim_end_matches('\r').trim()).filter(|l| !l.is_empty() && !l.starts_with("# ") && *l != "#").map(str::to_string).collect()
}

pub fn read_text_list(path: &Path) -> Result<Vec<String>> {
    let bytes = std::fs::read(path)?;
    // UTF-16 text files (a byte-order mark) are common from Windows tools.
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let le = bytes[0] == 0xff;
        char::decode_utf16(bytes[2..].chunks_exact(2).map(|p| if le { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) })).map(|r| r.unwrap_or('\u{fffd}')).collect()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let terms = terms_from_text(&text);
    if terms.is_empty() {
        return other(format!("{}: no keywords found in it", path.display()));
    }
    Ok(terms)
}

pub fn library_in(dir: &Path) -> Vec<KeywordList> {
    let mut v: Vec<KeywordList> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice::<serde_json::Value>(&std::fs::read(e.path()).ok()?).ok().and_then(|j| KeywordList::from_json(&j)))
        .collect();
    v.sort_by_key(|l| l.name.to_lowercase());
    v
}

pub fn library() -> Vec<KeywordList> {
    library_in(&library_dir())
}

/// Save (or replace) a list in `dir`. A different list that maps to the same file name is not overwritten.
pub fn save_into(dir: &Path, list: &KeywordList) -> Result<PathBuf> {
    if list.name.trim().is_empty() {
        return other("a keyword list needs a name");
    }
    if list.terms.iter().all(|t| t.trim().is_empty()) {
        return other("a keyword list needs at least one keyword");
    }
    let path = file_for(dir, &list.name);
    if let Ok(old) = std::fs::read(&path) {
        let other_name = serde_json::from_slice::<serde_json::Value>(&old).ok().and_then(|j| KeywordList::from_json(&j)).map(|l| l.name);
        if other_name.is_some_and(|n| !n.eq_ignore_ascii_case(list.name.trim())) {
            return other(format!("{} already holds another list; choose another name", path.display()));
        }
    }
    std::fs::create_dir_all(dir)?;
    let mut clean = list.clone();
    clean.name = list.name.trim().to_string();
    clean.terms = list.terms.iter().map(|t| t.trim_end_matches(['\r', '\n']).to_string()).filter(|t| !t.trim().is_empty()).collect();
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&clean.to_json()).map_err(|e| Error::Other(e.to_string()))?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

pub fn save(list: &KeywordList) -> Result<PathBuf> {
    save_into(&library_dir(), list)
}

pub fn find_in(dir: &Path, name: &str) -> Option<KeywordList> {
    library_in(dir).into_iter().find(|l| l.name.eq_ignore_ascii_case(name.trim()))
}

pub fn find(name: &str) -> Result<KeywordList> {
    find_in(&library_dir(), name).ok_or_else(|| Error::Other(format!("no keyword list called \"{name}\" (see `hfs keywords list`)")))
}

pub fn remove_from(dir: &Path, name: &str) -> Result<bool> {
    match find_in(dir, name) {
        Some(l) => {
            std::fs::remove_file(file_for(dir, &l.name))?;
            Ok(true)
        }
        None => Ok(false),
    }
}

pub fn remove(name: &str) -> Result<bool> {
    remove_from(&library_dir(), name)
}

/// Write a list as plain text, one keyword per line.
pub fn export_text(list: &KeywordList, path: &Path) -> Result<()> {
    let mut s = list.terms.join("\n");
    s.push('\n');
    std::fs::write(path, s)?;
    Ok(())
}
