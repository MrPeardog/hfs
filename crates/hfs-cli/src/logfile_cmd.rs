//! `hfs logfile FILE [--list N] [--events] [--csv]`: look inside an exported NTFS `$LogFile`.

use std::collections::BTreeMap;
use std::io;
use std::process::ExitCode;

use hfs_analyze::logfile::{op_name, parse};

pub fn run(rest: &[String]) -> io::Result<ExitCode> {
    let Some(file) = rest.first() else {
        eprintln!("usage: hfs logfile FILE [--list N]");
        return Ok(ExitCode::from(2));
    };
    let list: usize = rest.iter().position(|a| a == "--list").and_then(|i| rest.get(i + 1)).and_then(|n| n.parse().ok()).unwrap_or(0);
    let data = std::fs::read(file)?;
    let lf = match parse(&data) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hfs: {e}");
            return Ok(ExitCode::FAILURE);
        }
    };
    println!("pages {} (usable {}), page size {}, sequence bits {}, restart LSN {}", lf.pages, lf.valid_pages, lf.page_size, lf.seq_bits, lf.restart_lsn);
    println!("records {}  truncated {}", lf.ops.len(), lf.truncated);
    if let (Some(a), Some(b)) = (lf.ops.first(), lf.ops.last()) {
        println!("LSN range {} .. {}", a.lsn, b.lsn);
    }
    let mut hist: BTreeMap<(u16, u16), usize> = BTreeMap::new();
    for o in &lf.ops {
        *hist.entry((o.redo_op, o.undo_op)).or_default() += 1;
    }
    let mut h: Vec<_> = hist.into_iter().collect();
    h.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for ((r, u), n) in h.iter().take(30) {
        println!("{n:8}  redo {r:2} {:<30} undo {u:2} {}", op_name(*r), op_name(*u));
    }
    if rest.iter().any(|a| a == "--usn") {
        for e in hfs_case::ntfslog::events(&lf, &hfs_case::ntfslog::Geometry::default()) {
            if let Some(u) = &e.usn {
                println!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", u.usn, u.file_record(), u.file_seq(), u.parent_record(), u.parent_seq(), u.unix_time().unwrap_or(0), u.reason, u.name);
            }
        }
    }
    if rest.iter().any(|a| a == "--events") {
        let ev = hfs_case::ntfslog::events(&lf, &hfs_case::ntfslog::Geometry::default());
        for e in &ev {
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                e.lsn,
                e.action,
                e.record.map(|r| r.to_string()).unwrap_or_default(),
                e.seq.map(|r| r.to_string()).unwrap_or_default(),
                e.name,
                e.parent.map(|p| p.0.to_string()).unwrap_or_default(),
                e.time.map(hfs_analyze::regviews::unix_text).unwrap_or_default()
            );
        }
    }
    if rest.iter().any(|a| a == "--records") {
        for o in lf.ops.iter().filter(|o| o.redo_op == 2 || o.redo_op == 3).take(40) {
            let body = if o.redo_op == 2 { &o.redo } else { &o.undo };
            let r = hfs_analyze::logfile::parse_record(body);
            println!(
                "op{} lsn {} vcn {} ci {} recofs {} attrofs {} lcns {:?} len {} -> {:?}",
                o.redo_op, o.lsn, o.target_vcn, o.cluster_index, o.record_offset, o.attribute_offset, o.lcns, body.len(),
                r.map(|r| (r.record, r.seq, r.in_use, r.directory, r.names.first().map(|n| n.name.clone()), r.names.first().map(|n| n.parent_record)))
            );
        }
    }
    for o in lf.ops.iter().take(list) {
        println!(
            "lsn {} prev {} tx {:#x} redo {}({}B) undo {}({}B) attr {:#x} recofs {} attrofs {} vcn {} ci {} lcns {:?}",
            o.lsn, o.prev_lsn, o.transaction, op_name(o.redo_op), o.redo.len(), op_name(o.undo_op), o.undo.len(), o.target_attribute, o.record_offset, o.attribute_offset, o.target_vcn, o.cluster_index, o.lcns
        );
    }
    Ok(ExitCode::SUCCESS)
}
