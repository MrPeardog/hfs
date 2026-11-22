//! Email of a volume: find the mail files in the loaded file listing (`.eml`, mbox files, Thunderbird folders),
//! read them out of the image, parse every message (`hfs_analyze::mail`) and keep them in the case (`mail_sources`,
//! `messages`, `message_raw`, `message_attachments`, view `mail_rows`).
//!
//! What is kept per message: the header fields people search and sort by, the plain text of the body (for search),
//! the attachments' names, types, sizes and SHA-256, and the whole message (zlib) so the viewer can show every header,
//! the HTML and the attachments exactly. Deleted mail files that can still be read are included unless asked
//! otherwise; a message from a deleted file says so (and its data may be partly overwritten).

use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hfs_analyze::mail::{looks_like_mbox, parse_message, split_mbox, unescape_from, Address, Message};
use hfs_fs::Entry;
use rusqlite::params;

use crate::ops::{check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result};

/// Longest body text kept for searching.
const BODY_MAX: usize = 1_000_000;
/// Largest mail file read (it is read into memory).
const FILE_MAX: u64 = 1 << 30;
const BATCH: usize = 500;

#[derive(Debug, Clone)]
pub struct MailOptions {
    /// Also read mail files that were deleted but can still be read.
    pub include_deleted: bool,
    /// Look in unused space of PST/OST files for messages that were deleted from them (they are labelled `(recovered)`).
    pub recover_pst: bool,
}

impl Default for MailOptions {
    fn default() -> Self {
        Self { include_deleted: true, recover_pst: true }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MailReport {
    pub files: usize,
    pub messages: usize,
    pub attachments: usize,
    pub notes: Vec<String>,
    pub seconds: f64,
}

/// What kind of mail file this is, from its name and place: `eml`, `mbox`, `pst`, `ost`, or `None`.
pub fn kind_of(e: &Entry) -> Option<&'static str> {
    if e.is_dir || e.size == 0 {
        return None;
    }
    let lc = e.path.to_lowercase();
    let leaf = lc.rsplit('/').next().unwrap_or("");
    if leaf.ends_with(".pst") || leaf.ends_with(".nst") {
        Some("pst")
    } else if leaf.ends_with(".ost") {
        Some("ost")
    } else if leaf.ends_with(".eml") {
        Some("eml")
    } else if leaf.ends_with(".mbox") || leaf.ends_with(".mbx") {
        Some("mbox")
    } else if (lc.contains("/thunderbird/") || lc.contains("/imapmail/") || lc.contains("/mail/local folders/")) && !leaf.contains('.') && !lc.ends_with('/') {
        // Thunderbird folders are mbox files without an extension (next to .msf index files).
        Some("mbox")
    } else {
        None
    }
}

fn compress(b: &[u8]) -> Vec<u8> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    let _ = z.write_all(b);
    z.finish().unwrap_or_default()
}

/// The stored message, as it was in the file (an mbox message with its `>From ` quoting removed).
pub fn raw_of(case: &Case, message_pk: i64) -> Result<Vec<u8>> {
    let blob: Vec<u8> = case.conn.query_row("SELECT raw FROM message_raw WHERE message_id = ?", [message_pk], |r| r.get(0))?;
    let mut out = Vec::new();
    ZlibDecoder::new(&blob[..]).read_to_end(&mut out).map_err(Error::Io)?;
    Ok(out)
}

/// The stored message, parsed again (headers, HTML, attachments with their bytes).
pub fn message_of(case: &Case, message_pk: i64) -> Result<Message> {
    Ok(parse_message(&raw_of(case, message_pk)?))
}

fn join(a: &[Address]) -> String {
    a.iter().map(Address::display).collect::<Vec<_>>().join("; ")
}

struct Pending {
    n: usize,
    m: Message,
    envelope: Option<i64>,
    raw: Vec<u8>,
}

fn flush(case: &Case, source_id: i64, batch: &mut Vec<Pending>) -> Result<usize> {
    let mut attachments = 0;
    if batch.is_empty() {
        return Ok(0);
    }
    let tx = case.conn.unchecked_transaction()?;
    {
        let mut ins = tx.prepare(
            "INSERT INTO messages(source_id, n, subject, sender, recipients, cc, date, envelope_date, message_id, in_reply_to, labels, size, attachments, hops, body, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )?;
        let mut raw = tx.prepare("INSERT INTO message_raw(message_id, raw) VALUES (?, ?)")?;
        let mut att = tx.prepare("INSERT INTO message_attachments(message_id, name, content_type, size, sha256) VALUES (?, ?, ?, ?, ?)")?;
        for p in batch.iter() {
            let body: String = p.m.body_text().chars().take(BODY_MAX).collect();
            let notes = if p.m.notes.is_empty() { None } else { Some(p.m.notes.join("\n")) };
            ins.execute(params![
                source_id,
                p.n as i64,
                p.m.subject,
                join(&p.m.from),
                join(&p.m.to),
                join(&p.m.cc),
                p.m.date,
                p.envelope,
                p.m.message_id,
                p.m.in_reply_to,
                p.m.labels.join(", "),
                p.raw.len() as i64,
                p.m.attachments.len() as i64,
                p.m.received.len() as i64,
                body,
                notes
            ])?;
            let id = tx.last_insert_rowid();
            raw.execute(params![id, compress(&p.raw)])?;
            for a in &p.m.attachments {
                att.execute(params![id, a.name, a.content_type, a.size as i64, a.sha256])?;
                attachments += 1;
            }
        }
    }
    tx.commit()?;
    batch.clear();
    Ok(attachments)
}

/// Read the mail files of the chosen volumes `(evidence id, partition)`, replacing what was stored for them before.
pub fn collect(case: &mut Case, targets: &[(i64, usize)], o: &MailOptions, progress: &mut dyn FnMut(Progress)) -> Result<MailReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    case.log("mail-start", &format!("{} volume(s){}", targets.len(), if o.include_deleted { ", with deleted files" } else { "" }))?;
    let mut report = MailReport::default();
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            check_cancel().map_err(Error::Io)?;
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("mail of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
            let files: Vec<(&Entry, &'static str)> = entries.iter().filter(|e| o.include_deleted || !e.deleted).filter_map(|e| kind_of(e).map(|k| (e, k))).collect();
            case.conn.execute("DELETE FROM mail_sources WHERE volume_id = ?", [vol.id])?;
            if files.is_empty() {
                report.notes.push(format!("{} partition {}: no mail files found", row.label, vol.idx));
                continue;
            }
            for (i, (e, kind)) in files.iter().enumerate() {
                check_cancel().map_err(Error::Io)?;
                progress(Progress::Scanning { done: i, total: files.len() });
                if matches!(*kind, "pst" | "ost") {
                    read_pst(case, vol.id, e, kind, fs.as_ref(), o.recover_pst, progress, &mut report)?;
                    continue;
                }
                if e.size > FILE_MAX {
                    report.notes.push(format!("{}: {} bytes is too large to read here", e.path, e.size));
                    continue;
                }
                let mut data = Vec::new();
                if let Err(err) = fs.copy_to(e.record, &mut data) {
                    report.notes.push(format!("{}: could not be read ({err})", e.path));
                    continue;
                }
                // A name that looks like a mail folder may hold something else.
                let is_mbox = *kind == "mbox" && looks_like_mbox(&data);
                if *kind == "mbox" && !is_mbox {
                    if e.path.to_lowercase().ends_with(".mbox") || e.path.to_lowercase().ends_with(".mbx") {
                        report.notes.push(format!("{}: does not start like an mbox file", e.path));
                    }
                    continue;
                }
                case.conn.execute(
                    "INSERT INTO mail_sources(volume_id, path, kind, size, deleted, messages, notes, read_at) VALUES (?, ?, ?, ?, ?, 0, NULL, ?)",
                    params![vol.id, e.path, kind, e.size as i64, e.deleted as i64, now_utc()],
                )?;
                let source_id = case.conn.last_insert_rowid();
                let mut batch: Vec<Pending> = Vec::new();
                let (mut count, mut atts) = (0usize, 0usize);
                let mut notes: Vec<String> = Vec::new();
                let mut push = |case: &Case, batch: &mut Vec<Pending>, p: Pending, notes: &mut Vec<String>| -> Result<()> {
                    for n in &p.m.notes {
                        if notes.len() < 50 {
                            notes.push(format!("message {}: {n}", p.n));
                        }
                    }
                    batch.push(p);
                    count += 1;
                    if batch.len() >= BATCH {
                        atts += flush(case, source_id, batch)?;
                    }
                    Ok(())
                };
                if is_mbox {
                    for (k, m) in split_mbox(&data).iter().enumerate() {
                        let raw = unescape_from(&data[m.start..m.end]);
                        push(case, &mut batch, Pending { n: k + 1, m: parse_message(&raw), envelope: m.envelope_time, raw }, &mut notes)?;
                    }
                } else {
                    push(case, &mut batch, Pending { n: 1, m: parse_message(&data), envelope: None, raw: data }, &mut notes)?;
                }
                atts += flush(case, source_id, &mut batch)?;
                if e.deleted {
                    notes.push("the file was deleted; what was read is what the file's clusters still hold (parts may be overwritten)".to_string());
                }
                case.conn.execute("UPDATE mail_sources SET messages = ?, notes = ? WHERE id = ?", params![count as i64, if notes.is_empty() { None } else { Some(notes.join("\n")) }, source_id])?;
                report.files += 1;
                report.messages += count;
                report.attachments += atts;
                for n in notes {
                    report.notes.push(format!("{}: {n}", e.path));
                }
            }
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("mail", &format!("{} file(s), {} message(s), {} attachment(s) in {:.1}s", report.files, report.messages, report.attachments, report.seconds))?,
        Err(e) => case.log("mail-stopped", &format!("stopped: {e}; what was read is kept"))?,
    }
    outcome?;
    Ok(report)
}

/// Largest PST/OST taken out of an image (it is copied to a temporary file, not held in memory).
const PST_MAX: u64 = 200 << 30;

/// Item classes that are mail: messages, posts, meeting requests and responses, reports, recalls. Contacts, appointments,
/// tasks, notes and the like are counted in the source's notes instead of being stored as messages.
fn is_mail_class(class: &str) -> bool {
    let c = class.to_ascii_lowercase();
    c.is_empty() || c.starts_with("ipm.note") || c.starts_with("ipm.post") || c.starts_with("ipm.schedule") || c.starts_with("report.") || c.starts_with("ipm.recall") || c.starts_with("ipm.outlook.recall")
}

/// Read an Outlook PST/OST of the volume: copy it out of the image to a temporary file, read every folder and message, and store
/// each message as the mail file Outlook would have produced (see `hfs_analyze::pst::eml`), with its folder as the label.
fn read_pst(case: &mut Case, volume_id: i64, e: &Entry, kind: &str, fs: &dyn hfs_fs::FileSystem, recover: bool, progress: &mut dyn FnMut(Progress), report: &mut MailReport) -> Result<()> {
    if e.size > PST_MAX {
        report.notes.push(format!("{}: {} bytes is too large to read here", e.path, e.size));
        return Ok(());
    }
    case.conn.execute(
        "INSERT INTO mail_sources(volume_id, path, kind, size, deleted, messages, notes, read_at) VALUES (?, ?, ?, ?, ?, 0, NULL, ?)",
        params![volume_id, e.path, kind, e.size as i64, e.deleted as i64, now_utc()],
    )?;
    let source_id = case.conn.last_insert_rowid();
    let mut notes: Vec<String> = Vec::new();
    // out of the image, to disk beside the case (large files must not sit in memory)
    let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
    dir_name.push_str(".hfsout");
    let dir = std::path::absolute(case.path())?.with_file_name(dir_name).join("tmp");
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!("pst-{}-{}.tmp", std::process::id(), e.record));
    let result = (|| -> Result<(usize, usize)> {
        {
            let mut f = std::fs::File::create(&tmp)?;
            if let Err(err) = fs.copy_to(e.record, &mut f) {
                notes.push(format!("the file could not be read completely ({err}); what was read is used"));
            }
        }
        store_pst_file(case, source_id, &tmp, recover, progress, &mut notes)
    })();
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_dir(&dir);
    let (count, atts) = result?;
    if e.deleted {
        notes.push("the file was deleted; what was read is what the file's clusters still hold (parts may be overwritten)".to_string());
    }
    case.conn.execute("UPDATE mail_sources SET messages = ?, notes = ? WHERE id = ?", params![count as i64, if notes.is_empty() { None } else { Some(notes.join("\n")) }, source_id])?;
    report.files += 1;
    report.messages += count;
    report.attachments += atts;
    for n in notes {
        report.notes.push(format!("{}: {n}", e.path));
    }
    Ok(())
}

/// Read the folders and messages of a PST/OST file on disk into the case as the messages of mail source `source_id`.
pub(crate) fn store_pst_file(case: &Case, source_id: i64, path: &std::path::Path, recover: bool, progress: &mut dyn FnMut(Progress), notes: &mut Vec<String>) -> Result<(usize, usize)> {
    use hfs_analyze::pst::{eml::to_eml, msg::Pst, ndb::FileSource};
    let mut pst = match Pst::open(Box::new(FileSource::open(path)?)) {
        Ok(p) => p,
        Err(err) => {
            notes.push(format!("not read: {err}"));
            return Ok((0, 0));
        }
    };
    let info = pst.info().clone();
    let store = pst.store_info();
    notes.push(format!(
        "{} version {} ({:?}){}{}",
        match &info.client_magic {
            b"SM" => "Outlook personal folders (PST)",
            b"SO" => "Outlook offline folders (OST)",
            _ => "Outlook data file",
        },
        info.version,
        info.variant,
        if store.display_name.is_empty() { String::new() } else { format!(", store \"{}\"", store.display_name) },
        if store.password_set { "; a password is set (it is only a check value, the data is not encrypted by it)" } else { "" }
    ));
    let folders = pst.folders();
    let mut jobs: Vec<(String, u32)> = Vec::new();
    for f in folders.iter().filter(|f| !f.search_folder) {
        for n in pst.message_nids(f.nid, false) {
            jobs.push((f.path.clone(), n));
        }
    }
    for n in pst.orphan_message_nids(&folders) {
        jobs.push(("(orphaned)".to_string(), n));
    }
    let mut skipped: std::collections::BTreeMap<String, usize> = Default::default();
    let mut batch: Vec<Pending> = Vec::new();
    let (mut count, mut atts) = (0usize, 0usize);
    let total = jobs.len();
    for (i, (path, nid)) in jobs.into_iter().enumerate() {
        check_cancel().map_err(Error::Io)?;
        if i % 25 == 0 {
            progress(Progress::Scanning { done: i, total });
        }
        let m = match pst.read_message(nid) {
            Ok(m) => m,
            Err(err) => {
                if notes.len() < 60 {
                    notes.push(format!("item {nid:#x} in {path}: {err}"));
                }
                continue;
            }
        };
        if !is_mail_class(&m.class) {
            *skipped.entry(m.class.clone()).or_default() += 1;
            continue;
        }
        let raw = to_eml(&m, &path);
        let mut parsed = parse_message(&raw);
        parsed.labels = vec![path];
        parsed.notes.extend(m.notes.iter().cloned());
        count += 1;
        batch.push(Pending { n: count, m: parsed, envelope: None, raw });
        if batch.len() >= BATCH {
            atts += flush(case, source_id, &mut batch)?;
        }
    }
    if recover {
        progress(Progress::Note("looking for deleted messages in unused space of the PST/OST..."));
        match pst.recover_deleted(&mut |_, _| check_cancel().is_ok()) {
            Ok(found) => {
                let mut kept = 0usize;
                for (nid, parent) in found {
                    check_cancel().map_err(Error::Io)?;
                    let Ok(m) = pst.read_message(nid) else { continue };
                    if !is_mail_class(&m.class) {
                        continue;
                    }
                    let was = folders.iter().find(|f| f.nid == parent).map(|f| f.path.clone()).unwrap_or_else(|| "(unknown folder)".to_string());
                    let label = format!("(recovered)/{was}");
                    let raw = to_eml(&m, &label);
                    let mut parsed = parse_message(&raw);
                    parsed.labels = vec![label];
                    parsed.notes.extend(m.notes.iter().cloned());
                    count += 1;
                    kept += 1;
                    batch.push(Pending { n: count, m: parsed, envelope: None, raw });
                    if batch.len() >= BATCH {
                        atts += flush(case, source_id, &mut batch)?;
                    }
                }
                if kept > 0 {
                    notes.push(format!("{kept} deleted message(s) were found again in unused space of the file and are labelled (recovered); they are leftovers, so parts may be missing or older than the last version"));
                }
            }
            Err(err) => notes.push(format!("the search for deleted messages failed: {err}")),
        }
    }
    atts += flush(case, source_id, &mut batch)?;
    if !skipped.is_empty() {
        let list: Vec<String> = skipped.iter().map(|(c, n)| format!("{} {}", n, if c.is_empty() { "(no class)" } else { c })).collect();
        notes.push(format!("not stored as messages (not mail): {}", list.join(", ")));
    }
    if pst.ndb.crc_failed > 0 {
        notes.push(format!("{} page/block checksum(s) did not match: parts of the file are damaged or were changed", pst.ndb.crc_failed));
    }
    for n in pst.ndb.notes.iter().take(10) {
        notes.push(n.clone());
    }
    Ok((count, atts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, size: u64) -> Entry {
        Entry { record: 1, seq: 1, parent: 0, parent_seq: 0, name: path.rsplit('/').next().unwrap().into(), path: path.into(), is_dir: false, deleted: false, size, created: None, modified: None, accessed: None, mft_modified: None, floating: Default::default(), streams: Vec::new() }
    }

    /// Real PST/OST files (see `_work/pst_samples`, skipped if absent) go in as messages with their folders as labels.
    #[test]
    fn pst_and_ost_messages_are_stored_with_folder_labels_attachments_and_bodies() {
        let samples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/pst_samples");
        let Some(pst) = Some(samples.join("tika-variousBodyTypes.pst")).filter(|p| p.is_file()) else { return };
        let dir = std::env::temp_dir().join(format!("hfs_pst_ingest_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let case = Case::create(&dir.join("p.hfscase"), "p", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id, label, path, format, size_bytes, added_at, tz) VALUES (1, 'Laptop', 'x.e01', 'E01', 1, 't', 'UTC');
                 INSERT INTO volumes(id, evidence_id, idx, scheme, start_lba, sectors, fs) VALUES (1, 1, 0, 'MBR', 0, 1, 'NTFS');
                 INSERT INTO mail_sources(id, volume_id, path, kind, size, deleted, messages, read_at) VALUES (1, 1, 'Users/a/x.pst', 'pst', 1, 0, 0, 't');",
            )
            .unwrap();
        let mut notes = Vec::new();
        let (count, _atts) = store_pst_file(&case, 1, &pst, false, &mut |_| {}, &mut notes).unwrap();
        assert_eq!(count, 4, "{notes:?}");
        let rows: Vec<(String, String, String, i64)> = {
            let mut st = case.conn.prepare("SELECT subject, labels, body, attachments FROM messages ORDER BY n").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().map(|r| r.unwrap()).collect()
        };
        assert_eq!(rows[0].0, "original email");
        assert_eq!(rows[0].1, "Top of Outlook data file/Inbox/tmp", "the folder is the label");
        assert!(rows.iter().all(|r| !r.2.trim().is_empty()), "every message has body text (RTF-only ones too): {rows:?}");
        let pk: i64 = case.conn.query_row("SELECT id FROM messages WHERE n = 3", [], |r| r.get(0)).unwrap();
        let m = message_of(&case, pk).unwrap();
        assert_eq!(m.subject, "FW: original email");
        assert_eq!(m.header("X-HFS-Source"), Some("Outlook PST/OST"));
        assert!(m.html.is_empty() && !m.text.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_pst_messages_are_stored_labelled_recovered() {
        let samples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/pst_samples");
        let Some(ost) = Some(samples.join("example-2013.ost")).filter(|p| p.is_file()) else { return };
        let dir = std::env::temp_dir().join(format!("hfs_ost_ingest_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let case = Case::create(&dir.join("o.hfscase"), "o", "e").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id, label, path, format, size_bytes, added_at, tz) VALUES (1, 'Laptop', 'x.e01', 'E01', 1, 't', 'UTC');
                 INSERT INTO volumes(id, evidence_id, idx, scheme, start_lba, sectors, fs) VALUES (1, 1, 0, 'MBR', 0, 1, 'NTFS');
                 INSERT INTO mail_sources(id, volume_id, path, kind, size, deleted, messages, read_at) VALUES (1, 1, 'Users/a/x.ost', 'ost', 1, 0, 0, 't');",
            )
            .unwrap();
        let mut notes = Vec::new();
        let (count, _) = store_pst_file(&case, 1, &ost, true, &mut |_| {}, &mut notes).unwrap();
        assert_eq!(count, 3 + 5, "3 live and 5 recovered: {notes:?}");
        let recovered: i64 = case.conn.query_row("SELECT COUNT(*) FROM messages WHERE labels LIKE '(recovered)/%'", [], |r| r.get(0)).unwrap();
        assert_eq!(recovered, 5);
        let (label, atts): (String, i64) = case.conn.query_row("SELECT labels, attachments FROM messages WHERE subject = 'Test Attachment'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((label.as_str(), atts), ("(recovered)/Root - Mailbox/IPM_SUBTREE/Inbox/Testing/Sampler", 2));
        let pk: i64 = case.conn.query_row("SELECT id FROM messages WHERE subject = 'Test Attachment'", [], |r| r.get(0)).unwrap();
        assert!(message_of(&case, pk).unwrap().header("X-HFS-Recovered").is_some());
        assert!(notes.iter().any(|n| n.contains("5 deleted message(s)")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mail_files_are_recognised_by_name_and_place() {
        assert_eq!(kind_of(&entry("Users/a/Documents/x.EML", 5)), Some("eml"));
        assert_eq!(kind_of(&entry("Users/a/Downloads/All mail.mbox", 5)), Some("mbox"));
        assert_eq!(kind_of(&entry("Users/a/AppData/Roaming/Thunderbird/Profiles/p.default/Mail/Local Folders/Inbox", 5)), Some("mbox"));
        assert_eq!(kind_of(&entry("Users/a/AppData/Roaming/Thunderbird/Profiles/p.default/Mail/Local Folders/Inbox.msf", 5)), None);
        assert_eq!(kind_of(&entry("Users/a/notes.txt", 5)), None);
        assert_eq!(kind_of(&entry("Users/a/empty.eml", 0)), None);
    }

    #[test]
    fn messages_are_stored_with_their_raw_bytes_attachments_and_a_view() {
        let dir = std::env::temp_dir().join(format!("hfs_mail_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let case = Case::create(&dir.join("m.hfscase"), "m", "e").unwrap();
        case.conn.execute_batch(
            "INSERT INTO evidence(id, label, path, format, size_bytes, added_at, tz) VALUES (1, 'Laptop', 'x.e01', 'E01', 1, 't', 'America/New_York');
             INSERT INTO volumes(id, evidence_id, idx, scheme, start_lba, sectors, fs) VALUES (1, 1, 0, 'MBR', 0, 1, 'NTFS');
             INSERT INTO mail_sources(id, volume_id, path, kind, size, deleted, messages, read_at) VALUES (1, 1, 'a/b.mbox', 'mbox', 1, 1, 1, 't');",
        )
        .unwrap();
        let raw = b"From: Ann <ann@x.org>\r\nTo: bob@y.org\r\nSubject: =?utf-8?Q?Caf=C3=A9?=\r\nDate: Fri, 1 Nov 2019 05:26:25 -0700\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--B--\r\n".to_vec();
        let mut batch = vec![Pending { n: 1, m: parse_message(&raw), envelope: Some(5), raw: raw.clone() }];
        assert_eq!(flush(&case, 1, &mut batch).unwrap(), 1);
        assert!(batch.is_empty());
        let pk: i64 = case.conn.query_row("SELECT id FROM messages", [], |r| r.get(0)).unwrap();
        assert_eq!(raw_of(&case, pk).unwrap(), raw, "the stored message is the original bytes");
        let m = message_of(&case, pk).unwrap();
        assert_eq!((m.subject.as_str(), m.attachments.len(), m.attachments[0].data.as_slice()), ("Café", 1, &[0u8, 1, 2][..]));
        let (subject, sender, date, att, deleted): (String, String, String, i64, i64) =
            case.conn.query_row("SELECT subject, sender, date, attachments, deleted FROM mail_rows", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap();
        assert_eq!((subject.as_str(), sender.as_str(), att, deleted), ("Café", "Ann <ann@x.org>", 1, 1));
        assert!(date.starts_with("2019-11-01 08:26:25"), "shown in the evidence's zone (New York): {date}");
        let (name, size): (String, i64) = case.conn.query_row("SELECT name, size FROM message_attachments", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((name.as_str(), size), ("a.pdf", 3));
        // Deleting a source takes its messages, raw bytes and attachments with it.
        case.conn.execute("DELETE FROM mail_sources", []).unwrap();
        for t in ["messages", "message_raw", "message_attachments"] {
            let n: i64 = case.conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "{t}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
