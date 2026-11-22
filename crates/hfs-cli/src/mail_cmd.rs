//! `hfs mail FILE... [--jsonl] [--attachments DIR]`: read email files on disk (`.eml`, mbox) and list their messages.

use std::io;
use std::path::Path;
use std::process::ExitCode;

use hfs_analyze::mail::{sha256_hex, looks_like_mbox, parse_message, split_mbox, unescape_from, Address, Message};
use hfs_analyze::regviews::unix_text;

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn addrs(a: &[Address]) -> String {
    format!("[{}]", a.iter().map(|x| js(&x.display())).collect::<Vec<_>>().join(","))
}

fn sha(b: &[u8]) -> String {
    sha256_hex(b)
}

fn jsonl(file: &str, n: usize, m: &Message, envelope: Option<i64>) -> String {
    let text = m.text.replace("\r\n", "\n");
    let atts: Vec<String> = m.attachments.iter().map(|a| format!("{{\"name\":{},\"type\":{},\"size\":{},\"sha256\":\"{}\"}}", js(&a.name), js(&a.content_type), a.size, a.sha256)).collect();
    format!(
        "{{\"file\":{},\"n\":{},\"subject\":{},\"from\":{},\"to\":{},\"cc\":{},\"date\":{},\"message_id\":{},\"envelope\":{},\"labels\":{},\"hops\":{},\"text_len\":{},\"text_sha256\":\"{}\",\"html_len\":{},\"attachments\":[{}],\"notes\":{}}}",
        js(file),
        n,
        js(&m.subject),
        addrs(&m.from),
        addrs(&m.to),
        addrs(&m.cc),
        m.date.map_or("null".to_string(), |d| d.to_string()),
        js(&m.message_id),
        envelope.map_or("null".to_string(), |d| d.to_string()),
        format!("[{}]", m.labels.iter().map(|l| js(l)).collect::<Vec<_>>().join(",")),
        m.received.len(),
        text.chars().count(),
        sha(text.as_bytes()),
        m.html.chars().count(),
        atts.join(","),
        format!("[{}]", m.notes.iter().map(|l| js(l)).collect::<Vec<_>>().join(",")),
    )
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let mut files: Vec<&str> = Vec::new();
    let (mut as_json, mut out_dir, mut bodies_dir) = (false, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--jsonl" => as_json = true,
            "--bodies" => bodies_dir = Some(it.next().ok_or_else(|| invalid("--bodies needs a folder"))?.as_str()),
            "--attachments" => out_dir = Some(it.next().ok_or_else(|| invalid("--attachments needs a folder"))?.as_str()),
            f if !f.starts_with("--") => files.push(f),
            other => return Err(invalid(format!("unknown option {other}"))),
        }
    }
    if files.is_empty() {
        eprintln!("usage: hfs mail FILE... [--jsonl] [--attachments DIR] [--bodies DIR]   (.eml or mbox files; --attachments / --bodies write each attachment / text body, never overwriting attachments)");
        return Ok(ExitCode::from(2));
    }
    for f in files {
        let data = std::fs::read(f)?;
        let items: Vec<(Vec<u8>, Option<i64>)> = if looks_like_mbox(&data) { split_mbox(&data).iter().map(|e| (unescape_from(&data[e.start..e.end]), e.envelope_time)).collect() } else { vec![(data, None)] };
        for (i, (raw, env)) in items.iter().enumerate() {
            let m = parse_message(raw);
            if as_json {
                println!("{}", jsonl(f, i + 1, &m, *env));
            } else {
                println!("#{} {}", i + 1, m.subject);
                println!("  From: {}", m.from.iter().map(Address::display).collect::<Vec<_>>().join(", "));
                println!("  To:   {}", m.to.iter().map(Address::display).collect::<Vec<_>>().join(", "));
                println!("  Date: {}", m.date.map(unix_text).unwrap_or_else(|| m.date_text.clone()));
                if !m.labels.is_empty() {
                    println!("  Labels: {}", m.labels.join(", "));
                }
                for a in &m.attachments {
                    println!("  Attachment: {} ({}, {} bytes, SHA-256 {})", a.name, a.content_type, a.size, a.sha256);
                }
                for n in &m.notes {
                    println!("  Note: {n}");
                }
            }
            if let Some(dir) = bodies_dir {
                std::fs::create_dir_all(dir)?;
                let stem = Path::new(f).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                std::fs::write(Path::new(dir).join(format!("{stem}-{}.txt", i + 1)), m.text.as_bytes())?;
                if !m.html.is_empty() {
                    std::fs::write(Path::new(dir).join(format!("{stem}-{}.html", i + 1)), m.html.as_bytes())?;
                }
            }
            if let Some(dir) = out_dir {
                std::fs::create_dir_all(dir)?;
                for (k, a) in m.attachments.iter().enumerate() {
                    let base = hfs_case::export::safe_component(if a.name.is_empty() { "attachment" } else { &a.name });
                    let mut p = Path::new(dir).join(format!("{}-{}-{base}", Path::new(f).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), i + 1));
                    let mut n = 1;
                    while p.exists() {
                        n += 1;
                        p = Path::new(dir).join(format!("{}-{}-{k}-{n}-{base}", Path::new(f).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), i + 1));
                    }
                    std::fs::write(&p, &a.data)?;
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
