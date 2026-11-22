//! `hfs pst FILE [--messages] [--eml DIR]`: look inside an Outlook PST or OST file.

use std::io;
use std::path::Path;
use std::process::ExitCode;

use hfs_analyze::pst::msg::{AttachData, Pst};
use hfs_analyze::pst::ndb::FileSource;

const USAGE: &str = "usage: hfs pst FILE [--messages] [--tsv] [--eml DIR]
  FILE            a .pst or .ost file (taken out of an image first, e.g. with `hfs case export`)
  (nothing else)  format, store name and the folders with their message counts
  --messages      also every message: folder, time, from, subject, attachments
  --tsv           machine-readable lines (used to compare with other readers)
  --eml DIR       write every message as an .eml file under DIR (never overwrites)";

fn fmt_time(t: Option<i64>) -> String {
    t.map(hfs_fs::time::format_utc).unwrap_or_default()
}

pub fn run(rest: &[String]) -> io::Result<ExitCode> {
    let Some(file) = rest.first().filter(|a| !a.starts_with("--")) else {
        eprintln!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    let messages = rest.iter().any(|a| a == "--messages");
    let tsv = rest.iter().any(|a| a == "--tsv");
    let eml_dir = rest.iter().position(|a| a == "--eml").and_then(|i| rest.get(i + 1)).cloned();
    let mut pst = Pst::open(Box::new(FileSource::open(Path::new(file))?))?;
    if let Some(n) = rest.iter().position(|a| a == "--node").and_then(|i| rest.get(i + 1)) {
        let nid = u32::from_str_radix(n.trim_start_matches("0x"), if n.starts_with("0x") { 16 } else { 10 }).map_err(|_| io::Error::other("--node takes a node id such as 0x122 or 290"))?;
        if rest.iter().any(|a| a == "--raw") {
            let e = *pst.ndb.nbt.get(&nid).ok_or_else(|| io::Error::other("no such node"))?;
            println!("node {nid:#x}: data bid {:#x} sub bid {:#x} parent {:#x}", e.data, e.sub, e.parent);
            if let Some(b) = pst.ndb.bbt.get(&(e.data & !1)) {
                println!("block entry: ib {:#x} cb {} cref {}", b.ib, b.cb, b.cref);
            }
            for (n, d, s) in pst.ndb.subnodes(e.sub)? {
                println!("subnode {n:#x}: data bid {d:#x} sub bid {s:#x}");
            }
            for (i, b) in pst.ndb.data_blocks(e.data)?.iter().enumerate() {
                println!("data block {i}: {} bytes: {}", b.len(), b.iter().take(48).map(|x| format!("{x:02x}")).collect::<String>());
            }
            return Ok(ExitCode::SUCCESS);
        }
        for (id, ty, text) in pst.node_properties(nid)? {
            println!("{id:#06x} type {ty:#06x}  {text}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let info = pst.info().clone();
    let store = pst.store_info();
    if !tsv {
        println!(
            "{}: {} v{} {:?}, {} protection, {} nodes, {} blocks, CRC checked {} failed {}{}",
            file,
            match &info.client_magic {
                b"SM" => "personal folders (PST)",
                b"SO" => "offline folders (OST)",
                b"AB" => "address book",
                _ => "unknown kind",
            },
            info.version,
            info.variant,
            ["no", "compressible (permute)", "high (cyclic)"].get(info.crypt as usize).copied().unwrap_or("?"),
            pst.ndb.nbt.len(),
            pst.ndb.bbt.len(),
            pst.ndb.crc_checked,
            pst.ndb.crc_failed,
            if store.password_set { ", a password is set (only a check value; the data is readable)" } else { "" }
        );
        println!("store name: {}", store.display_name);
    }
    let folders = pst.folders();
    for f in &folders {
        if tsv {
            println!("F\t{}\t{}\t{}", f.path, f.nid, f.messages);
        } else {
            println!("{:<60} {:>6} message(s)  {}{}", f.path, f.messages, f.class, if f.search_folder { " [search folder]" } else { "" });
        }
    }
    if rest.iter().any(|a| a == "--recover") {
        let started = std::time::Instant::now();
        let found = pst.recover_deleted(&mut |_, _| true)?;
        println!("recovered {} deleted message(s) from unused space in {:.1}s", found.len(), started.elapsed().as_secs_f64());
        for (nid, parent) in found {
            let folder = folders.iter().find(|f| f.nid == parent).map(|f| f.path.clone()).unwrap_or_else(|| format!("(folder {parent:#x} no longer exists)"));
            match pst.read_message(nid) {
                Ok(m) => println!("  {nid:#07x}  {}  was in: {folder}  | {} | from {} | {} attachment(s) | {} chars of text", fmt_time(m.when()), m.subject, m.sender_name, m.attachments.len(), m.text.chars().count()),
                Err(e) => println!("  {nid:#07x}  {e}"),
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(out) = rest.iter().position(|a| a == "--json").and_then(|i| rest.get(i + 1)) {
        // every message's text fields, for comparing with other readers
        let mut all = Vec::new();
        let mut nids: Vec<u32> = Vec::new();
        for f in &folders {
            nids.extend(pst.message_nids(f.nid, false));
        }
        for nid in nids {
            if let Ok(m) = pst.read_message(nid) {
                all.push(serde_json::json!({
                    "nid": nid, "subject": m.subject, "plain_text_body": m.text, "html_body": m.html, "headers": m.transport_headers,
                    "recipients": m.recipients.iter().map(|r| serde_json::json!([r.name, r.email])).collect::<Vec<_>>(),
                }));
            }
        }
        std::fs::write(out, serde_json::to_string(&all).unwrap_or_default())?;
        return Ok(ExitCode::SUCCESS);
    }
    if messages || eml_dir.is_some() {
        let mut jobs: Vec<(String, u32)> = Vec::new();
        for f in &folders {
            for n in pst.message_nids(f.nid, false) {
                jobs.push((f.path.clone(), n));
            }
        }
        for n in pst.orphan_message_nids(&folders) {
            jobs.push(("(orphaned)".into(), n));
        }
        for (path, nid) in jobs {
            match pst.read_message(nid) {
                Ok(m) => {
                    let atts: Vec<String> = m
                        .attachments
                        .iter()
                        .map(|a| {
                            let n = match &a.data {
                                AttachData::Bytes(b) => b.len() as i64,
                                AttachData::Message(_) => -1,
                                _ => 0,
                            };
                            format!("{}:{}", a.name, n)
                        })
                        .collect();
                    if tsv {
                        println!(
                            "M\t{path}\t{nid}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            m.subject.replace(['\t', '\r', '\n'], " "),
                            m.sender_name.replace(['\t', '\r', '\n'], " "),
                            m.delivery_time.or(m.submit_time).unwrap_or(0),
                            "-",
                            m.text.chars().count(),
                            m.html.chars().count(),
                            m.rtf.chars().count(),
                            atts.join("|")
                        );
                    } else {
                        println!("  {nid:#07x} {}  {:<24} {}  [{}]", fmt_time(m.when()), m.sender_name, m.subject, atts.join(", "));
                    }
                    if let Some(dir) = &eml_dir {
                        let eml = hfs_analyze::pst::eml::to_eml(&m, &path);
                        let safe: String = path.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
                        let folder = Path::new(dir).join(safe);
                        std::fs::create_dir_all(&folder)?;
                        let target = folder.join(format!("{nid:08x}.eml"));
                        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
                        io::Write::write_all(&mut f, &eml)?;
                    }
                }
                Err(e) => eprintln!("message {nid:#x}: {e}"),
            }
        }
    }
    for n in pst.ndb.notes.iter().take(10) {
        eprintln!("note: {n}");
    }
    Ok(ExitCode::SUCCESS)
}
