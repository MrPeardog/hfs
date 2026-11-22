//! `hfs text FILE`: the text the index would take from a file on disk (also handy for checking an extractor).

use std::io;
use std::process::ExitCode;

use hfs_analyze::text::{extract, Extraction, Limits, StringsOptions};

pub const TEXT_USAGE: &str = "  hfs text <file> [--strings] [--min-len N]                   print the text extracted from a file (text, HTML, RTF, zip-based
                                                             documents, PDF, old Word/Excel/PowerPoint/Outlook files), part by part;
                                                             --strings also gives the readable strings of files that are not text";

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let mut file = None;
    let mut lim = Limits::default();
    let mut min_len = 6usize;
    let mut strings = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--strings" => strings = true,
            "--min-len" => min_len = it.next().and_then(|v| v.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--min-len needs a number"))?,
            f if f.starts_with("--") => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown option {f}"))),
            _ => file = Some(a.clone()),
        }
    }
    let Some(file) = file else {
        eprintln!("usage:\n{TEXT_USAGE}");
        return Ok(ExitCode::from(2));
    };
    if strings {
        lim.strings = Some(StringsOptions { min_len, ..Default::default() });
    }
    let data = std::fs::read(&file)?;
    let name = std::path::Path::new(&file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match extract(&name, &data, &lim) {
        Extraction::Skipped(s) => println!("no text: {}", s.label()),
        Extraction::Docs { docs, truncated, notes } => {
            for d in docs {
                println!("=== {}", if d.part.is_empty() { "(file)" } else { &d.part });
                println!("{}", d.text);
            }
            if truncated {
                eprintln!("note: text was cut at the size limit");
            }
            for n in notes {
                eprintln!("note: {n}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub const META_USAGE: &str = "  hfs meta <file>                                           the metadata read from a file on disk: photo EXIF and GPS, Office and PDF
                                                             properties, program headers and version info, media tags";

pub fn run_meta(args: &[String]) -> io::Result<ExitCode> {
    let Some(file) = args.first() else {
        eprintln!("usage:\n{META_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let data = std::fs::read(file)?;
    let name = std::path::Path::new(file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let items = hfs_analyze::metadata::read(&name, &data);
    if items.is_empty() {
        println!("no metadata found");
    }
    for i in items {
        println!("{}\t{}\t{}", i.group, i.key, i.value);
    }
    Ok(ExitCode::SUCCESS)
}
