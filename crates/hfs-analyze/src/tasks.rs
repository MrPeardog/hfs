//! Scheduled task definitions: the XML files under `Windows\System32\Tasks` (Windows Vista and later).
//!
//! A task file is UTF-16 (with a byte-order mark) or UTF-8 XML. It says who registered the task and when, what
//! starts it (triggers), as which account and with which privileges, and what it runs (actions). The registration
//! date is written by the registering program and carries no zone, so it is the machine's local clock.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trigger {
    /// `LogonTrigger`, `BootTrigger`, `TimeTrigger`, `CalendarTrigger`, `EventTrigger`, ...
    pub kind: String,
    pub start: String,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Action {
    /// `Exec`, `ComHandler`, `SendEmail` or `ShowMessage`.
    pub kind: String,
    /// The program (or, for a COM handler, its class id).
    pub command: String,
    pub arguments: String,
    pub working_dir: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Task {
    pub author: String,
    /// RegistrationInfo date as written (`2019-11-01T22:00:00`, no zone).
    pub date: String,
    pub uri: String,
    pub description: String,
    pub triggers: Vec<Trigger>,
    pub user_id: String,
    pub group_id: String,
    pub run_level: String,
    pub logon_type: String,
    pub enabled: Option<bool>,
    pub hidden: Option<bool>,
    pub actions: Vec<Action>,
}

/// Decode the file's bytes to text: UTF-16 LE/BE by byte-order mark, otherwise UTF-8.
pub fn decode(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = raw[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        let u: Vec<u16> = raw[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(raw.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(raw)).into_owned()
    }
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#xD;", "").replace("&#xA;", "\n").replace("&amp;", "&")
}

#[derive(Debug)]
enum Ev {
    Start(String),
    End,
    Text(String),
}

/// Flat XML events: element names without namespace prefixes, attributes dropped, comments and declarations skipped.
fn events(x: &str) -> Vec<Ev> {
    let mut out = Vec::new();
    let b = x.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'<' {
            if x[i..].starts_with("<!--") {
                i = x[i..].find("-->").map(|e| i + e + 3).unwrap_or(b.len());
                continue;
            }
            if x[i..].starts_with("<![CDATA[") {
                let end = x[i..].find("]]>").map(|e| i + e).unwrap_or(b.len());
                out.push(Ev::Text(x[i + 9..end].to_string()));
                i = (end + 3).min(b.len());
                continue;
            }
            let Some(end) = x[i..].find('>').map(|e| i + e) else { break };
            let inner = &x[i + 1..end];
            i = end + 1;
            if inner.starts_with('?') || inner.starts_with('!') {
                continue;
            }
            if inner.starts_with('/') {
                out.push(Ev::End);
            } else {
                let self_closing = inner.ends_with('/');
                let name = inner.trim_end_matches('/').split_whitespace().next().unwrap_or("");
                out.push(Ev::Start(local(name)));
                if self_closing {
                    out.push(Ev::End);
                }
            }
        } else {
            let end = x[i..].find('<').map(|e| i + e).unwrap_or(b.len());
            let t = x[i..end].trim();
            if !t.is_empty() {
                out.push(Ev::Text(unescape(t)));
            }
            i = end;
        }
    }
    out
}

fn local(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

fn yes(t: &str) -> Option<bool> {
    match t.to_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

const TRIGGERS: &[&str] = &["BootTrigger", "LogonTrigger", "TimeTrigger", "CalendarTrigger", "IdleTrigger", "EventTrigger", "RegistrationTrigger", "SessionStateChangeTrigger", "WnfStateChangeTrigger"];
const ACTIONS: &[&str] = &["Exec", "ComHandler", "SendEmail", "ShowMessage"];

/// Read a task definition. `Err` when the text is not a task (no `Task` element).
pub fn parse(raw: &[u8]) -> Result<Task, String> {
    let text = decode(raw);
    let ev = events(&text);
    if !ev.iter().any(|e| matches!(e, Ev::Start(n) if n == "Task")) {
        return Err("not a scheduled task definition (no Task element)".into());
    }
    let mut t = Task::default();
    let mut stack: Vec<String> = Vec::new();
    for e in ev {
        match e {
            Ev::Start(n) => {
                if TRIGGERS.contains(&n.as_str()) && stack.last().map(String::as_str) == Some("Triggers") {
                    t.triggers.push(Trigger { kind: n.clone(), ..Default::default() });
                } else if ACTIONS.contains(&n.as_str()) && stack.last().map(String::as_str) == Some("Actions") {
                    t.actions.push(Action { kind: n.clone(), ..Default::default() });
                }
                stack.push(n);
            }
            Ev::End => {
                stack.pop();
            }
            Ev::Text(v) => {
                let n = stack.last().map(String::as_str).unwrap_or("");
                let parent = if stack.len() >= 2 { stack[stack.len() - 2].as_str() } else { "" };
                match (parent, n) {
                    ("RegistrationInfo", "Author") => t.author = v,
                    ("RegistrationInfo", "Date") => t.date = v,
                    ("RegistrationInfo", "URI") => t.uri = v,
                    ("RegistrationInfo", "Description") => t.description = v,
                    ("Principal", "UserId") => t.user_id = v,
                    ("Principal", "GroupId") => t.group_id = v,
                    ("Principal", "RunLevel") => t.run_level = v,
                    ("Principal", "LogonType") => t.logon_type = v,
                    ("Settings", "Enabled") => t.enabled = yes(&v),
                    ("Settings", "Hidden") => t.hidden = yes(&v),
                    (p, "StartBoundary") if TRIGGERS.contains(&p) => {
                        if let Some(tr) = t.triggers.last_mut() {
                            tr.start = v;
                        }
                    }
                    (p, "Enabled") if TRIGGERS.contains(&p) => {
                        if let Some(tr) = t.triggers.last_mut() {
                            tr.enabled = yes(&v);
                        }
                    }
                    ("Exec", "Command") => {
                        if let Some(a) = t.actions.last_mut() {
                            a.command = v;
                        }
                    }
                    ("Exec", "Arguments") => {
                        if let Some(a) = t.actions.last_mut() {
                            a.arguments = v;
                        }
                    }
                    ("Exec", "WorkingDirectory") => {
                        if let Some(a) = t.actions.last_mut() {
                            a.working_dir = v;
                        }
                    }
                    ("ComHandler", "ClassId") => {
                        if let Some(a) = t.actions.last_mut() {
                            a.command = v;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(t)
}

/// A registration date such as `2019-11-01T22:00:00.1234567` as Unix seconds, taken as written (no zone: local
/// clock) unless it ends with `Z` or an offset, in which case it is converted to UTC.
pub fn date_to_unix(s: &str) -> Option<(i64, bool)> {
    let s = s.trim();
    let (date, rest) = s.split_once('T')?;
    let d: Vec<i64> = date.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if d.len() != 3 {
        return None;
    }
    let time_end = rest.find(['Z', '+', '-']).unwrap_or(rest.len());
    let (clock, zone) = rest.split_at(time_end);
    let clock = clock.split('.').next().unwrap_or("");
    let tv: Vec<i64> = clock.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if tv.len() < 2 {
        return None;
    }
    let (y, m, dd) = (d[0], d[1], d[2]);
    if !(1990..=2100).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
        return None;
    }
    // days from civil (Howard Hinnant)
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut secs = days * 86_400 + tv[0] * 3600 + tv[1] * 60 + tv.get(2).copied().unwrap_or(0);
    let mut floating = true;
    if zone == "Z" {
        floating = false;
    } else if zone.len() >= 6 && (zone.starts_with('+') || zone.starts_with('-')) {
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let h: i64 = zone[1..3].parse().ok()?;
        let mi: i64 = zone[4..6].parse().ok()?;
        secs -= sign * (h * 3600 + mi * 60);
        floating = false;
    }
    Some((secs, floating))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2019-11-01T22:00:00.5</Date>
    <Author>DESKTOP\bob</Author>
    <URI>\Updater</URI>
    <Description>a &amp; b</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>bob</UserId></LogonTrigger>
    <CalendarTrigger><StartBoundary>2019-11-02T08:00:00</StartBoundary></CalendarTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>C:\Users\bob\AppData\Local\Temp\x.exe</Command><Arguments>-q &quot;go&quot;</Arguments></Exec>
    <ComHandler><ClassId>{ABC}</ClassId></ComHandler>
  </Actions>
</Task>"#;

    #[test]
    fn a_task_file_gives_registration_triggers_principal_and_actions() {
        let t = parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!((t.author.as_str(), t.uri.as_str(), t.description.as_str()), ("DESKTOP\\bob", "\\Updater", "a & b"));
        assert_eq!(t.triggers.len(), 2);
        assert_eq!(t.triggers[0].kind, "LogonTrigger");
        assert_eq!(t.triggers[0].enabled, Some(true));
        assert_eq!(t.triggers[1].start, "2019-11-02T08:00:00");
        assert_eq!((t.user_id.as_str(), t.run_level.as_str()), ("S-1-5-18", "HighestAvailable"));
        assert_eq!((t.enabled, t.hidden), (Some(true), Some(true)));
        assert_eq!(t.actions.len(), 2);
        assert_eq!(t.actions[0].command, "C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe");
        assert_eq!(t.actions[0].arguments, "-q \"go\"");
        assert_eq!((t.actions[1].kind.as_str(), t.actions[1].command.as_str()), ("ComHandler", "{ABC}"));
    }

    #[test]
    fn utf16_files_and_non_tasks_are_handled() {
        let mut raw = vec![0xFF, 0xFE];
        raw.extend(SAMPLE.encode_utf16().flat_map(|c| c.to_le_bytes()));
        assert_eq!(parse(&raw).unwrap().actions.len(), 2);
        assert!(parse(b"<html></html>").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn registration_dates_are_floating_unless_they_carry_a_zone() {
        // 2019-11-01 22:00:00 UTC = 1572645600
        assert_eq!(date_to_unix("2019-11-01T22:00:00.5"), Some((1_572_645_600, true)));
        assert_eq!(date_to_unix("2019-11-01T22:00:00Z"), Some((1_572_645_600, false)));
        assert_eq!(date_to_unix("2019-11-01T17:00:00-05:00"), Some((1_572_645_600, false)));
        assert_eq!(date_to_unix("garbage"), None);
    }
}
