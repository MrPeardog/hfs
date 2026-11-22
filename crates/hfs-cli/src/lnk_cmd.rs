//! `hfs lnk FILE...` and `hfs jumplist FILE...`: read shortcut files and Jump Lists on disk (exported from evidence).

use std::io;
use std::process::ExitCode;

use hfs_analyze::jumplist::{parse_automatic, parse_custom, DestEntry};
use hfs_analyze::lnk::{self, Lnk};
use hfs_analyze::regviews::unix_text;

fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.into())
}

fn t(v: Option<i64>) -> String {
    v.map(unix_text).unwrap_or_default()
}

fn text(l: &Lnk, indent: &str) {
    let line = |k: &str, v: &str| {
        if !v.is_empty() {
            println!("{indent}{k:<22}{v}");
        }
    };
    line("Target", &l.target_path);
    line("Target from", l.path_source);
    line("Item list path", &l.item_path);
    line("Environment path", &l.env_target);
    line("Target created", &t(l.target_created));
    line("Target accessed", &t(l.target_accessed));
    line("Target written", &t(l.target_written));
    line("Target size", &l.target_size.to_string());
    line("Attributes", &lnk::attribute_text(l.attributes));
    line("Arguments", &l.arguments);
    line("Working directory", &l.working_dir);
    line("Relative path", &l.relative_path);
    line("Description", &l.description);
    line("Icon", &l.icon_location);
    line("Drive type", &l.drive_type.map(|d| lnk::drive_type_text(d).to_string()).unwrap_or_default());
    line("Volume serial", &l.volume_serial.map(|s| format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF)).unwrap_or_default());
    line("Volume label", &l.volume_label);
    line("Network share", &l.network_share);
    if let Some(tr) = &l.tracker {
        line("Computer (tracker)", &tr.machine_id);
        line("MAC (file droid)", &tr.mac);
        line("File droid made", &t(tr.file_droid_time));
        line("File droid", &tr.file_droid);
        line("Volume droid", &tr.volume_droid);
    }
}

fn lnk_json(l: &Lnk) -> String {
    let j = crate::evtx_cmd::json;
    let tt = |v: Option<i64>| v.map(|x| x.to_string()).unwrap_or_else(|| "null".into());
    format!(
        "{{\"target\":{},\"source\":{},\"item_path\":{},\"env_target\":{},\"created\":{},\"accessed\":{},\"written\":{},\"size\":{},\"arguments\":{},\"working_dir\":{},\"relative_path\":{},\"description\":{},\"icon\":{},\"drive_type\":{},\"volume_serial\":{},\"volume_label\":{},\"network_share\":{},\"machine\":{},\"mac\":{},\"droid_time\":{}}}",
        j(&l.target_path),
        j(l.path_source),
        j(&l.item_path),
        j(&l.env_target),
        tt(l.target_created),
        tt(l.target_accessed),
        tt(l.target_written),
        l.target_size,
        j(&l.arguments),
        j(&l.working_dir),
        j(&l.relative_path),
        j(&l.description),
        j(&l.icon_location),
        l.drive_type.map(|d| d.to_string()).unwrap_or_else(|| "null".into()),
        l.volume_serial.map(|d| d.to_string()).unwrap_or_else(|| "null".into()),
        j(&l.volume_label),
        j(&l.network_share),
        j(l.tracker.as_ref().map(|x| x.machine_id.as_str()).unwrap_or("")),
        j(l.tracker.as_ref().map(|x| x.mac.as_str()).unwrap_or("")),
        tt(l.tracker.as_ref().and_then(|x| x.file_droid_time)),
    )
}

pub fn run_lnk(args: &[String]) -> io::Result<ExitCode> {
    let jsonl = args.iter().any(|a| a == "--jsonl");
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if files.is_empty() {
        return Err(invalid("usage: hfs lnk <file.lnk>... [--jsonl]"));
    }
    let mut bad = 0;
    for f in files {
        let data = std::fs::read(f)?;
        match lnk::parse(&data) {
            Ok(l) if jsonl => println!("{{\"file\":{},{}", crate::evtx_cmd::json(f), &lnk_json(&l)[1..]),
            Ok(l) => {
                println!("{f}");
                text(&l, "  ");
            }
            Err(e) => {
                bad += 1;
                if jsonl {
                    println!("{{\"file\":{},\"error\":{}}}", crate::evtx_cmd::json(f), crate::evtx_cmd::json(&e));
                } else {
                    println!("{f}\n  not read: {e}");
                }
            }
        }
    }
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn entry_text(e: &DestEntry) {
    println!("  item {:x}{}", e.entry_id, if e.in_destlist { "" } else { "  (not in the DestList)" });
    println!("    Path                  {}", e.path);
    if e.in_destlist {
        println!("    Last used             {}", t(e.last_access));
        println!("    Access count          {}", e.access_count);
        println!("    Pinned                {}", e.pin.map(|p| format!("yes, position {p}")).unwrap_or_else(|| "no".into()));
        if !e.host.is_empty() {
            println!("    Computer              {}", e.host);
        }
        println!("    MAC (file droid)      {}  (droid made {})", e.mac, t(e.droid_time));
    }
    match (&e.lnk, &e.lnk_error) {
        (Some(l), _) => text(l, "    "),
        (None, Some(err)) => println!("    shortcut not read: {err}"),
        _ => {}
    }
}

pub fn run_jumplist(args: &[String]) -> io::Result<ExitCode> {
    let jsonl = args.iter().any(|a| a == "--jsonl");
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if files.is_empty() {
        return Err(invalid("usage: hfs jumplist <file>... [--jsonl]"));
    }
    let j = crate::evtx_cmd::json;
    for f in files {
        let data = std::fs::read(f)?;
        let name = f.rsplit(['\\', '/']).next().unwrap_or(f).to_lowercase();
        if name.ends_with(".customdestinations-ms") {
            let items = parse_custom(&data);
            if !jsonl {
                println!("{f}\n  custom list: {} shortcut(s) (categories are not decoded)", items.len());
            }
            for (off, l) in items {
                if jsonl {
                    println!("{{\"file\":{},\"kind\":\"custom\",\"offset\":{off},{}", j(f), &lnk_json(&l)[1..]);
                } else {
                    println!("  shortcut at offset {off}");
                    text(&l, "    ");
                }
            }
            continue;
        }
        match parse_automatic(&data) {
            Ok(a) => {
                if !jsonl {
                    println!("{f}\n  DestList version {}, {} item(s), {} pinned", a.version.map(|v| v.to_string()).unwrap_or_else(|| "none".into()), a.entries.len(), a.pinned_count);
                    for n in &a.notes {
                        println!("  note: {n}");
                    }
                }
                for e in &a.entries {
                    if jsonl {
                        let l = e.lnk.as_ref().map(lnk_json).unwrap_or_else(|| "null".into());
                        println!(
                            "{{\"file\":{},\"kind\":\"automatic\",\"id\":{},\"path\":{},\"last_access\":{},\"pin\":{},\"count\":{},\"host\":{},\"mac\":{},\"in_destlist\":{},\"lnk\":{}}}",
                            j(f),
                            e.entry_id,
                            j(&e.path),
                            e.last_access.map(|x| x.to_string()).unwrap_or_else(|| "null".into()),
                            e.pin.map(|x| x.to_string()).unwrap_or_else(|| "null".into()),
                            e.access_count,
                            j(&e.host),
                            j(&e.mac),
                            e.in_destlist,
                            l
                        );
                    } else {
                        entry_text(e);
                    }
                }
            }
            Err(e) => println!("{f}\n  not read: {e}"),
        }
    }
    Ok(ExitCode::SUCCESS)
}
