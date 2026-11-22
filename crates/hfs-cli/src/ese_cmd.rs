//! `hfs ese tables FILE` and `hfs ese json FILE OUT`: look inside an ESE database file (WebCacheV01.dat, SRUDB.dat,
//! Windows.edb ...). `json` writes every table with its columns and rows, one value per column, in a layout that
//! is easy to compare with another reader's output.

use std::io;
use std::process::ExitCode;

use hfs_analyze::ese::{Database, Value};

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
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

fn json_value(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Int(i) => i.to_string(),
        Value::Text(t) => json_str(t),
        Value::Bytes(b) => json_str(&format!("hex:{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())),
    }
}

pub fn run(rest: &[String]) -> io::Result<ExitCode> {
    let (Some(cmd), Some(file)) = (rest.first(), rest.get(1)) else {
        eprintln!("usage: hfs ese tables FILE | hfs ese json FILE OUT");
        return Ok(ExitCode::from(2));
    };
    let data = std::fs::read(file)?;
    let db = Database::open(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    match cmd.as_str() {
        "tables" => {
            println!("page size {}, state {} ({})", db.page_size(), db.state(), if db.state() == 3 { "clean shutdown" } else { "not cleanly shut down: newer changes may be in the log files" });
            for t in &db.tables {
                println!("{:<32} {:>3} columns {:>8} rows", t.name, t.columns.len(), db.rows(t).len());
            }
        }
        "json" => {
            let Some(out) = rest.get(2) else {
                eprintln!("usage: hfs ese json FILE OUT");
                return Ok(ExitCode::from(2));
            };
            if std::path::Path::new(out).exists() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{out} exists; not overwriting")));
            }
            let mut s = String::from("{");
            for (ti, t) in db.tables.iter().enumerate() {
                if ti > 0 {
                    s.push(',');
                }
                s.push_str(&format!("{}:{{\"columns\":[", json_str(&t.name)));
                s.push_str(&t.columns.iter().map(|c| format!("[{},{}]", json_str(&c.name), json_str(c.type_name()))).collect::<Vec<_>>().join(","));
                s.push_str("],\"rows\":[");
                let rows = db.rows(t);
                for (ri, r) in rows.iter().enumerate() {
                    if ri > 0 {
                        s.push(',');
                    }
                    s.push('{');
                    s.push_str(&t.columns.iter().zip(&r.0).map(|(c, v)| format!("{}:{}", json_str(&c.name), json_value(v))).collect::<Vec<_>>().join(","));
                    s.push('}');
                }
                s.push_str("]}");
            }
            s.push('}');
            std::fs::write(out, s)?;
            println!("wrote {out}");
        }
        _ => {
            eprintln!("usage: hfs ese tables FILE | hfs ese json FILE OUT");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
