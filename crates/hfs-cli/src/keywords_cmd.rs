//! `hfs keywords ...`: the library of saved keyword lists.

use std::io;
use std::path::Path;
use std::process::ExitCode;

use hfs_analyze::keyword::{Encoding, Options};
use hfs_case::keywords::{self, KeywordList};

pub const KEYWORDS_USAGE: &str = "  hfs keywords list                                          the saved keyword lists (%APPDATA%\\\\hfs\\\\keywords, or $HFS_KEYWORDS)
  hfs keywords show <name>
  hfs keywords save <name> (--terms a,b | --list FILE) [--description TEXT] [--regex] [--match-case] [--word] [--enc ascii,utf16le,utf16be]
                                                             save a list (replaces one of the same name); --list reads a text file, one keyword per line
  hfs keywords remove <name>
  hfs keywords export <name> <file>                          write the keywords as a text file, one per line";

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

fn db(e: hfs_case::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn describe(o: &Options) -> String {
    format!(
        "{}, {}{}, {}",
        if o.regex { "regular expressions" } else { "keywords" },
        if o.case_insensitive { "ignore case" } else { "match case" },
        if o.whole_word { ", whole words" } else { "" },
        o.encodings().iter().map(|e| e.label()).collect::<Vec<_>>().join(" + ")
    )
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("usage:\n{KEYWORDS_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let (mut pos, mut terms, mut list, mut description) = (Vec::new(), None::<String>, None::<String>, String::new());
    let mut o = Options::default();
    let mut it = rest.iter();
    while let Some(t) = it.next() {
        let mut value = |what: &str| it.next().cloned().ok_or_else(|| invalid(format!("{what} needs a value")));
        match t.as_str() {
            "--terms" => terms = Some(value("--terms")?),
            "--list" => list = Some(value("--list")?),
            "--description" => description = value("--description")?,
            "--regex" => o.regex = true,
            "--match-case" => o.case_insensitive = false,
            "--word" => o.whole_word = true,
            "--enc" => {
                let v = value("--enc")?;
                let mut encs = Vec::new();
                for k in v.split(',') {
                    encs.push(Encoding::from_key(k).ok_or_else(|| invalid(format!("--enc: unknown encoding \"{k}\"")))?);
                }
                (o.ascii, o.utf16le, o.utf16be) = (encs.contains(&Encoding::Ascii), encs.contains(&Encoding::Utf16Le), encs.contains(&Encoding::Utf16Be));
            }
            f if f.starts_with("--") => return Err(invalid(format!("unknown option {f}"))),
            _ => pos.push(t.clone()),
        }
    }
    match (sub.as_str(), pos.len()) {
        ("list", 0) => {
            let lib = keywords::library();
            if lib.is_empty() {
                println!("no saved keyword lists in {} (see `hfs keywords save`)", keywords::library_dir().display());
            }
            for l in lib {
                println!("{:<30} {:>5} keyword(s)  {}  {}", l.name, l.terms.len(), describe(&l.options), l.description);
            }
        }
        ("show", 1) => {
            let l = keywords::find(&pos[0]).map_err(db)?;
            println!("{}  ({})  {}", l.name, describe(&l.options), l.description);
            for t in &l.terms {
                println!("  {t}");
            }
        }
        ("save", 1) => {
            let mut all: Vec<String> = terms.map(|t| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
            if let Some(f) = list {
                all.extend(keywords::read_text_list(Path::new(&f)).map_err(db)?);
            }
            if all.is_empty() {
                return Err(invalid("give keywords: --terms a,b or --list FILE"));
            }
            // Check regular expressions now, not at search time.
            hfs_analyze::keyword::Matcher::new(&all, &o).map_err(invalid)?;
            let l = KeywordList { name: pos[0].clone(), description, terms: all, options: o };
            let p = keywords::save(&l).map_err(db)?;
            println!("saved {} keyword(s) as \"{}\" in {}", l.terms.len(), l.name, p.display());
        }
        ("remove", 1) => {
            if !keywords::remove(&pos[0]).map_err(db)? {
                return Err(invalid(format!("no keyword list called \"{}\"", pos[0])));
            }
            println!("removed {}", pos[0]);
        }
        ("export", 2) => {
            let l = keywords::find(&pos[0]).map_err(db)?;
            keywords::export_text(&l, Path::new(&pos[1])).map_err(db)?;
            println!("wrote {} keyword(s) to {}", l.terms.len(), pos[1]);
        }
        _ => {
            eprintln!("usage:\n{KEYWORDS_USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
