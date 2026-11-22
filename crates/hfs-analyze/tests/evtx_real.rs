//! Event logs of the laptop and the clean install (`_work/evtx_laptop`, `_work/evtx_clean`; skipped if absent).
//!
//! `_work/evtx_laptop/compare_wevt.py` compared every event of all of these logs with Windows' own rendering
//! (`wevtutil qe /lf:true /f:xml`) as XML trees: 46,103 + 32,796 events parsed by both, no event missing or extra and
//! no difference (a few events whose XML has invalid characters cannot be parsed by Python on either side; Windows
//! console output shows characters outside its code page as '?'). These tests keep the counts, the structure and a
//! few facts that were also confirmed elsewhere (the USB sticks of the registry and setupapi.dev.log).

use std::path::PathBuf;

use hfs_analyze::evtx::Evtx;
use hfs_analyze::evtx_summary::summary;

fn logs(dir: &str) -> Option<Vec<PathBuf>> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work").join(dir).join("Logs");
    let mut v: Vec<PathBuf> = std::fs::read_dir(&d).ok()?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "evtx")).collect();
    v.sort();
    (!v.is_empty()).then_some(v)
}

fn read(p: &PathBuf) -> (Vec<hfs_analyze::evtx::Event>, Vec<String>) {
    Evtx::parse(std::fs::read(p).unwrap()).unwrap().events()
}

#[test]
fn every_log_decodes_without_problems_and_counts_match_windows() {
    for (dir, want) in [("evtx_laptop", 46_106usize), ("evtx_clean", 32_797)] {
        let Some(files) = logs(dir) else { continue };
        let mut total = 0;
        for f in &files {
            let (events, problems) = read(f);
            assert!(problems.is_empty(), "{}: {problems:?}", f.display());
            total += events.len();
        }
        assert_eq!(total, want, "{dir}");
    }
}

#[test]
fn known_events_and_summaries() {
    let Some(files) = logs("evtx_laptop") else { return };
    let find = |name: &str| files.iter().find(|p| p.file_name().is_some_and(|n| n == name)).unwrap();
    let (sys, _) = read(find("System.evtx"));
    assert_eq!(sys.len(), 1370);
    // The log as Windows shows it: record 1 is the EventLog service start, 2019-10-29 19:50:33 UTC.
    let first = sys.iter().find(|e| e.record_id == 1).unwrap();
    assert_eq!((first.provider.as_str(), first.event_id), ("EventLog", 6009));
    assert_eq!(first.computer, "WIN-S895EDA7RJU", "the name before the machine was renamed during setup");
    assert_eq!(first.unix_time().map(hfs_analyze::regviews::unix_text).as_deref(), Some("2019-10-29 19:50:33 UTC"));
    // The WPD driver of the PNY stick, installed three seconds after the registry's first-connected time.
    let wpd = sys.iter().find(|e| e.provider == "Service Control Manager" && e.event_id == 7045 && e.get("ServiceName").is_some_and(|n| n.contains("WPD"))).unwrap();
    assert_eq!(wpd.unix_time().map(hfs_analyze::regviews::unix_text).as_deref(), Some("2019-11-05 00:31:36 UTC"));
    assert!(summary(wpd).starts_with("Service installed: WPD File System driver"));
    // Windows' own XML conventions: unpadded hex, lower-case GUIDs.
    let (sec, _) = read(find("Security.evtx"));
    assert_eq!(sec.len(), 3983);
    let logon = sec.iter().find(|e| e.event_id == 4624 && e.get("LogonType") == Some("2")).unwrap();
    assert!(logon.get("TargetLogonId").is_some_and(|v| v.starts_with("0x") && !v.starts_with("0x0000")), "{:?}", logon.get("TargetLogonId"));
    assert!(summary(logon).starts_with("Logon (interactive) of "));
    // An array value becomes one element per item (Windows' behaviour), anonymous data is numbered.
    let (app, _) = read(find("Application.evtx"));
    let wer = app.iter().find(|e| e.record_id == 660).unwrap();
    assert!(wer.data.len() >= 20 && wer.data[0].0 == "Data1" && wer.data[0].1.is_empty() && wer.data[1].1 == "0", "{:?}", &wer.data[..3]);
}

#[test]
fn damaged_logs_are_reported_not_fatal() {
    let Some(files) = logs("evtx_laptop") else { return };
    let mut d = std::fs::read(files.iter().find(|p| p.file_name().is_some_and(|n| n == "System.evtx")).unwrap()).unwrap();
    // Flip bytes in the middle of chunk 3 and wipe the signature of chunk 5.
    for i in (4096 + 3 * 65536 + 600..4096 + 3 * 65536 + 40_000).step_by(97) {
        d[i] ^= 0xFF;
    }
    d[4096 + 5 * 65536..4096 + 5 * 65536 + 8].fill(0);
    let log = Evtx::parse(d).unwrap();
    let (events, problems) = log.events();
    assert!(!problems.is_empty(), "damage must be reported");
    assert!(events.len() > 700 && events.len() < 1370, "the other chunks still decode ({})", events.len());
}
