//! Windows event logs of a volume: find the `.evtx` files in the loaded file listing, read them out of the image,
//! decode every record (`hfs_analyze::evtx`) and keep the events in the case (`events`, `event_xml`, view
//! `event_rows`), with the filter presets examiners start from (logons, Remote Desktop, services, scheduled tasks,
//! log clearing, ...).

use std::collections::BTreeMap;
use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use hfs_analyze::evtx::Evtx;
use hfs_analyze::evtx_summary::summary;
use hfs_fs::Entry;
use rusqlite::params;

use crate::ops::{check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result};

/// Longest value kept per field in the `data` column (the full text is in the XML).
const DATA_VALUE_MAX: usize = 4000;
const BATCH: usize = 20_000;

#[derive(Debug, Clone, Default)]
pub struct EventsOptions {
    /// Also read event logs of deleted files that can still be read.
    pub include_deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EventsReport {
    pub logs: usize,
    pub events: usize,
    /// Events per log name.
    pub by_log: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    pub seconds: f64,
}

/// A saved view of the events: some (provider, event ids) pairs; an empty provider means any provider.
pub struct Preset {
    pub name: &'static str,
    pub about: &'static str,
    pub filters: &'static [(&'static str, &'static [u32])],
    /// If not empty, the event's data or summary must also contain one of these words (to cut device noise).
    pub like: &'static [&'static str],
}

const SEC: &str = "Microsoft-Windows-Security-Auditing";
const SCM: &str = "Service Control Manager";
const TS_LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager";
const TS_RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
const TASK: &str = "Microsoft-Windows-TaskScheduler";
const PS: &str = "Microsoft-Windows-PowerShell";
const DEF: &str = "Microsoft-Windows-Windows Defender";

pub const PRESETS: &[Preset] = &[
    Preset { name: "logons", about: "Logons, failed logons, logoffs, explicit credentials, special privileges", like: &[], filters: &[(SEC, &[4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4771, 4776, 4800, 4801])] },
    Preset { name: "failed-logons", about: "Failed logons and failed credential checks", like: &[], filters: &[(SEC, &[4625, 4771, 4776, 4740])] },
    Preset {
        name: "rdp",
        about: "Remote Desktop: sessions, authentication, reconnects",
        like: &[], filters: &[(TS_LSM, &[21, 22, 23, 24, 25, 39, 40]), (TS_RCM, &[1149, 1158, 1102]), (SEC, &[4778, 4779]), ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", &[131, 98, 140])],
    },
    Preset { name: "services", about: "Services installed, started, stopped, crashed or reconfigured", like: &[], filters: &[(SCM, &[7045, 7036, 7040, 7034, 7031, 7000, 7009, 7023, 7024]), (SEC, &[4697])] },
    Preset { name: "new-services", about: "Service installations only (7045, 4697)", like: &[], filters: &[(SCM, &[7045]), (SEC, &[4697])] },
    Preset { name: "tasks", about: "Scheduled tasks created, changed, deleted, started", like: &[], filters: &[(SEC, &[4698, 4699, 4700, 4701, 4702]), (TASK, &[106, 140, 141, 129, 200, 201])] },
    Preset { name: "processes", about: "Process creation and exit (Security 4688/4689, Sysmon 1)", like: &[], filters: &[(SEC, &[4688, 4689]), ("Microsoft-Windows-Sysmon", &[1, 5])] },
    Preset { name: "cleared", about: "Logs cleared and audit policy changed", like: &[], filters: &[(SEC, &[1102, 4719]), ("Microsoft-Windows-Eventlog", &[104, 1102])] },
    Preset { name: "accounts", about: "Accounts created, changed, enabled, disabled, deleted; group membership; passwords", like: &[], filters: &[(SEC, &[4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4731, 4732, 4733, 4738, 4740, 4756, 4757])] },
    Preset { name: "powershell", about: "PowerShell script blocks, pipelines and engine events", like: &[], filters: &[(PS, &[4103, 4104, 4105, 4106]), ("PowerShell", &[400, 403, 600, 800]), ("Microsoft-Windows-WinRM", &[91, 168])] },
    Preset { name: "usb", about: "USB and removable-storage device events (virtual devices left out)", like: &["USB", "WPD", "STORAGE", "Disk&Ven", "WUDF"], filters: &[("Microsoft-Windows-Kernel-PnP", &[400, 410, 430]), ("Microsoft-Windows-DriverFrameworks-UserMode", &[2003, 2004, 2100, 2101, 2102, 2105, 2106]), ("Microsoft-Windows-UserPnp", &[20001, 20003]), ("Microsoft-Windows-Storage-ClassPnP", &[507])] },
    Preset { name: "defender", about: "Defender detections, actions and protection changes", like: &[], filters: &[(DEF, &[1006, 1007, 1008, 1013, 1116, 1117, 1118, 1119, 1121, 5001, 5004, 5007, 5010, 5012])] },
    Preset {
        name: "boot",
        about: "Start up, shut down, restart, crash",
        like: &[], filters: &[("EventLog", &[6005, 6006, 6008, 6009]), ("User32", &[1074]), ("Microsoft-Windows-Kernel-Power", &[41, 42, 107, 109]), ("Microsoft-Windows-Kernel-General", &[12, 13]), ("Microsoft-Windows-Kernel-Boot", &[27, 153])],
    },
    Preset { name: "installs", about: "Software installed or removed, Windows Update", like: &[], filters: &[("MsiInstaller", &[1033, 1034, 11707, 11724]), ("Microsoft-Windows-WindowsUpdateClient", &[19, 20, 43]), ("Microsoft-Windows-Servicing", &[2, 3, 4])] },
    Preset { name: "shares", about: "Network share access and firewall changes", like: &[], filters: &[(SEC, &[5140, 5142, 5143, 5144, 5145, 4946, 4947, 4948, 4950, 4954, 4956])] },
];

pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name.eq_ignore_ascii_case(name))
}

impl Preset {
    /// A SQL condition over `events` (columns `provider`, `event_id`) for this preset.
    pub fn condition(&self) -> String {
        let parts: Vec<String> = self
            .filters
            .iter()
            .map(|(prov, ids)| {
                let list = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                if prov.is_empty() {
                    format!("(event_id IN ({list}))")
                } else {
                    format!("(provider = '{}' AND event_id IN ({list}))", prov.replace('\'', "''"))
                }
            })
            .collect();
        let mut c = format!("({})", parts.join(" OR "));
        if !self.like.is_empty() {
            let l: Vec<String> = self.like.iter().map(|w| format!("data LIKE '%{0}%' OR summary LIKE '%{0}%'", w.replace('\'', "''"))).collect();
            c = format!("({c} AND ({}))", l.join(" OR "));
        }
        c
    }
}

fn is_event_log(e: &Entry) -> bool {
    let p = e.path.to_lowercase();
    !e.is_dir && p.ends_with(".evtx") && p.contains("/winevt/logs/")
}

fn compress(s: &str) -> Vec<u8> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    let _ = z.write_all(s.as_bytes());
    z.finish().unwrap_or_default()
}

/// The XML of a stored event.
pub fn xml_of(case: &Case, event_pk: i64) -> Result<String> {
    use std::io::Read;
    let blob: Vec<u8> = case.conn.query_row("SELECT xml FROM event_xml WHERE event_id = ?", [event_pk], |r| r.get(0))?;
    let mut s = String::new();
    flate2::read::ZlibDecoder::new(&blob[..]).read_to_string(&mut s).map_err(Error::Io)?;
    Ok(s)
}

struct Row {
    record_id: u64,
    filetime: u64,
    time: Option<i64>,
    event_id: u32,
    level: u32,
    provider: String,
    channel: String,
    computer: String,
    user: String,
    summary: String,
    data: String,
    xml: Vec<u8>,
}

fn flush(case: &Case, log_id: i64, batch: &mut Vec<Row>) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let tx = case.conn.unchecked_transaction()?;
    {
        let mut ins = tx.prepare("INSERT INTO events(log_id, record_id, filetime, time, event_id, level, provider, channel, computer, user_sid, summary, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")?;
        let mut xml = tx.prepare("INSERT INTO event_xml(event_id, xml) VALUES (?, ?)")?;
        for r in batch.iter() {
            ins.execute(params![log_id, r.record_id as i64, r.filetime as i64, r.time, r.event_id, r.level, r.provider, r.channel, r.computer, r.user, r.summary, r.data])?;
            xml.execute(params![tx.last_insert_rowid(), r.xml])?;
        }
    }
    tx.commit()?;
    batch.clear();
    Ok(())
}

/// Read the event logs of the chosen volumes `(evidence id, partition)`, replacing what was stored for them before.
pub fn collect(case: &mut Case, targets: &[(i64, usize)], o: &EventsOptions, progress: &mut dyn FnMut(Progress)) -> Result<EventsReport> {
    let started = std::time::Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    case.log("events-start", &format!("{} volume(s)", targets.len()))?;
    let mut report = EventsReport::default();
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            check_cancel().map_err(Error::Io)?;
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("event logs of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
            let logs: Vec<&Entry> = entries.iter().filter(|e| is_event_log(e) && e.size > 0 && (o.include_deleted || !e.deleted)).collect();
            case.conn.execute("DELETE FROM event_logs WHERE volume_id = ?", [vol.id])?;
            if logs.is_empty() {
                report.notes.push(format!("{} partition {}: no event logs found", row.label, vol.idx));
                continue;
            }
            for (i, e) in logs.iter().enumerate() {
                check_cancel().map_err(Error::Io)?;
                progress(Progress::Scanning { done: i, total: logs.len() });
                let name = e.path.rsplit('/').next().unwrap_or(&e.path).to_string();
                let mut data = Vec::new();
                if let Err(err) = fs.copy_to(e.record, &mut data) {
                    report.notes.push(format!("{}: could not be read ({err})", e.path));
                    continue;
                }
                let log = match Evtx::parse(data) {
                    Ok(l) => l,
                    Err(err) => {
                        report.notes.push(format!("{}: {err}", e.path));
                        continue;
                    }
                };
                case.conn.execute(
                    "INSERT INTO event_logs(volume_id, path, name, size, events, problems, notes, first_time, last_time, deleted, read_at) VALUES (?, ?, ?, ?, 0, 0, NULL, NULL, NULL, ?, ?)",
                    params![vol.id, e.path, name, e.size as i64, e.deleted as i64, now_utc()],
                )?;
                let log_id = case.conn.last_insert_rowid();
                let mut batch: Vec<Row> = Vec::new();
                let mut stored = 0usize;
                let (mut first, mut last): (Option<i64>, Option<i64>) = (None, None);
                let mut failure: Option<Error> = None;
                let problems = log.for_each(&mut |ev| {
                    if failure.is_some() {
                        return;
                    }
                    let time = ev.unix_time();
                    if let Some(t) = time {
                        first = Some(first.map_or(t, |f| f.min(t)));
                        last = Some(last.map_or(t, |l| l.max(t)));
                    }
                    let data_text = ev.data.iter().map(|(k, v)| format!("{k}={}", v.chars().take(DATA_VALUE_MAX).collect::<String>())).collect::<Vec<_>>().join("; ");
                    batch.push(Row {
                        record_id: ev.record_id,
                        filetime: if ev.created != 0 { ev.created } else { ev.filetime },
                        time,
                        event_id: ev.event_id,
                        level: ev.level,
                        provider: ev.provider.clone(),
                        channel: ev.channel.clone(),
                        computer: ev.computer.clone(),
                        user: ev.user_sid.clone(),
                        summary: summary(&ev),
                        data: data_text,
                        xml: compress(&ev.xml.to_xml()),
                    });
                    stored += 1;
                    if batch.len() >= BATCH {
                        if let Err(err) = flush(case, log_id, &mut batch) {
                            failure = Some(err);
                        }
                    }
                });
                if let Some(err) = failure {
                    return Err(err);
                }
                flush(case, log_id, &mut batch)?;
                let mut notes: Vec<String> = log.notes.clone();
                notes.extend(problems.iter().take(50).cloned());
                if problems.len() > 50 {
                    notes.push(format!("... and {} more problem(s)", problems.len() - 50));
                }
                case.conn.execute(
                    "UPDATE event_logs SET events = ?, problems = ?, notes = ?, first_time = ?, last_time = ? WHERE id = ?",
                    params![stored as i64, problems.len() as i64, if notes.is_empty() { None } else { Some(notes.join("\n")) }, first, last, log_id],
                )?;
                report.logs += 1;
                report.events += stored;
                *report.by_log.entry(name.clone()).or_default() += stored;
                for n in &notes {
                    report.notes.push(format!("{}: {n}", e.path));
                }
            }
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("events", &format!("{} log(s), {} event(s) in {:.1}s", report.logs, report.events, report.seconds))?,
        Err(e) => case.log("events-stopped", &format!("stopped: {e}; what was read is kept"))?,
    }
    outcome?;
    Ok(report)
}
