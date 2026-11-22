//! `hfs evtx FILE ...`: read a Windows event log file on disk.

use std::io;
use std::process::ExitCode;

use hfs_analyze::evtx::{filetime_text, Evtx};

pub const EVTX_USAGE: &str = "  hfs evtx <file.evtx> [--id N[,N...]] [--limit N] [--xml | --jsonl | --count]
                                                             list the events of a log (newest last in file order); --xml prints each event's XML,
                                                             --jsonl one JSON object per event, --count only the totals and the problems found";

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

pub(crate) fn json(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 32 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn run(args: &[String]) -> io::Result<ExitCode> {
    let (mut file, mut ids, mut limit) = (None, Vec::<u32>::new(), usize::MAX);
    let (mut xml, mut jsonl, mut count) = (false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--id" => ids = it.next().ok_or_else(|| invalid("--id needs a list"))?.split(',').filter_map(|x| x.trim().parse().ok()).collect(),
            "--limit" => limit = it.next().and_then(|v| v.parse().ok()).ok_or_else(|| invalid("--limit needs a number"))?,
            "--xml" => xml = true,
            "--jsonl" => jsonl = true,
            "--count" => count = true,
            f if f.starts_with("--") => return Err(invalid(format!("unknown option {f}"))),
            _ => file = Some(a.clone()),
        }
    }
    let Some(file) = file else {
        eprintln!("usage:\n{EVTX_USAGE}");
        return Ok(ExitCode::from(2));
    };
    let log = Evtx::parse(std::fs::read(&file)?).map_err(invalid)?;
    let (mut shown, mut total) = (0usize, 0usize);
    let problems = log.for_each(&mut |e| {
        total += 1;
        if count || shown >= limit || (!ids.is_empty() && !ids.contains(&e.event_id)) {
            return;
        }
        shown += 1;
        if xml {
            println!("{}", e.xml.to_xml());
        } else if jsonl {
            let data = e.data.iter().map(|(k, v)| format!("{}:{}", json(k), json(v))).collect::<Vec<_>>().join(",");
            println!(
                "{{\"record\":{},\"time\":{},\"event_id\":{},\"qualifiers\":{},\"version\":{},\"level\":{},\"task\":{},\"opcode\":{},\"keywords\":{},\"provider\":{},\"channel\":{},\"computer\":{},\"user\":{},\"pid\":{},\"tid\":{},\"data\":{{{}}}}}",
                e.record_id, json(&filetime_text(e.created)), e.event_id, e.qualifiers.map_or("null".to_string(), |q| q.to_string()), e.version, e.level, e.task, e.opcode, e.keywords, json(&e.provider), json(&e.channel), json(&e.computer), json(&e.user_sid), e.process_id, e.thread_id, data
            );
        } else {
            let t = e.unix_time().map(hfs_analyze::regviews::unix_text).unwrap_or_default();
            let data = e.data.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            println!("{:>8}  {t}  {:>5}  L{}  {}  {}", e.record_id, e.event_id, e.level, e.provider, data);
        }
    });
    eprintln!("{total} event(s){}, {} problem(s)", if shown != total { format!(", {shown} shown") } else { String::new() }, problems.len());
    for n in log.notes.iter().chain(problems.iter()).take(20) {
        eprintln!("note: {n}");
    }
    Ok(ExitCode::SUCCESS)
}
