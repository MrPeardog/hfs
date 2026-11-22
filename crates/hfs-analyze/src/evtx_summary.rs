//! One-line plain-language summaries of event log records. Windows builds these from message tables in
//! provider DLLs, which are not available when reading evidence offline, so the common security-relevant events are
//! described here from their own fields; anything else falls back to the provider and its first fields.

use crate::evtx::Event;

const SECURITY: &str = "Microsoft-Windows-Security-Auditing";
const SCM: &str = "Service Control Manager";
const MAX: usize = 400;

fn logon_type(t: &str) -> String {
    match t.trim() {
        "2" => "interactive".into(),
        "3" => "network".into(),
        "4" => "batch".into(),
        "5" => "service".into(),
        "7" => "unlock".into(),
        "8" => "network, clear text".into(),
        "9" => "new credentials".into(),
        "10" => "remote interactive (RDP)".into(),
        "11" => "cached interactive".into(),
        "12" => "cached remote interactive".into(),
        "13" => "cached unlock".into(),
        other => format!("type {other}"),
    }
}

/// `DOMAIN\user`, leaving out an empty or "-" part.
fn account(e: &Event, domain: &str, user: &str) -> String {
    let (d, u) = (clean(e.get(domain)), clean(e.get(user)));
    match (d.is_empty(), u.is_empty()) {
        (false, false) => format!("{d}\\{u}"),
        (true, false) => u,
        (false, true) => d,
        _ => String::new(),
    }
}

fn clean(v: Option<&str>) -> String {
    match v.map(str::trim) {
        Some("-") | Some("") | None => String::new(),
        Some(s) => s.to_string(),
    }
}

fn g(e: &Event, k: &str) -> String {
    clean(e.get(k))
}

fn from_where(e: &Event) -> String {
    let ip = g(e, "IpAddress");
    let ws = g(e, "WorkstationName");
    match (ip.is_empty() || ip == "::1" || ip == "127.0.0.1", ws.is_empty()) {
        (false, false) => format!(" from {ip} ({ws})"),
        (false, true) => format!(" from {ip}"),
        (true, false) => format!(" from {ws}"),
        _ => String::new(),
    }
}

fn first(s: &str, n: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > n {
        format!("{}...", flat.chars().take(n).collect::<String>())
    } else {
        flat
    }
}

pub fn summary(e: &Event) -> String {
    let s = specific(e).unwrap_or_else(|| generic(e));
    first(&s, MAX)
}

fn generic(e: &Event) -> String {
    let data: Vec<String> = e.data.iter().filter(|(_, v)| !v.trim().is_empty()).take(4).map(|(k, v)| format!("{k}={}", first(v, 60))).collect();
    if data.is_empty() {
        e.provider.clone()
    } else {
        format!("{}: {}", e.provider, data.join("; "))
    }
}

fn specific(e: &Event) -> Option<String> {
    let id = e.event_id;
    Some(match (e.provider.as_str(), id) {
        (SECURITY, 4624) => format!("Logon ({}) of {}{}", logon_type(e.get("LogonType").unwrap_or("")), account(e, "TargetDomainName", "TargetUserName"), from_where(e)),
        (SECURITY, 4625) => format!(
            "Failed logon ({}) for {}{}; status {} / {}",
            logon_type(e.get("LogonType").unwrap_or("")),
            account(e, "TargetDomainName", "TargetUserName"),
            from_where(e),
            g(e, "Status"),
            g(e, "SubStatus")
        ),
        (SECURITY, 4634) => format!("Logoff of {} ({})", account(e, "TargetDomainName", "TargetUserName"), logon_type(e.get("LogonType").unwrap_or(""))),
        (SECURITY, 4647) => format!("Logoff started by the user {}", account(e, "TargetDomainName", "TargetUserName")),
        (SECURITY, 4648) => format!("{} used explicit credentials of {} to reach {} ({})", account(e, "SubjectDomainName", "SubjectUserName"), account(e, "TargetDomainName", "TargetUserName"), g(e, "TargetServerName"), g(e, "ProcessName")),
        (SECURITY, 4672) => format!("Special privileges assigned to {}", account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4688) => format!("Process started: {} {} (by {}, parent {})", g(e, "NewProcessName"), g(e, "CommandLine"), account(e, "SubjectDomainName", "SubjectUserName"), g(e, "ParentProcessName")),
        (SECURITY, 4689) => format!("Process ended: {} (by {})", g(e, "ProcessName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4697) => format!("Service installed: {} ({}) by {}", g(e, "ServiceName"), g(e, "ServiceFileName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4698) => format!("Scheduled task created: {} by {}", g(e, "TaskName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4699) => format!("Scheduled task deleted: {} by {}", g(e, "TaskName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4700) => format!("Scheduled task enabled: {}", g(e, "TaskName")),
        (SECURITY, 4701) => format!("Scheduled task disabled: {}", g(e, "TaskName")),
        (SECURITY, 4702) => format!("Scheduled task updated: {} by {}", g(e, "TaskName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4719) => format!("System audit policy changed by {}", account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4720) => format!("Account created: {} by {}", account(e, "TargetDomainName", "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4722) => format!("Account enabled: {}", account(e, "TargetDomainName", "TargetUserName")),
        (SECURITY, 4723) => format!("Password change attempted for {} by {}", account(e, "TargetDomainName", "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4724) => format!("Password reset for {} by {}", account(e, "TargetDomainName", "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4725) => format!("Account disabled: {}", account(e, "TargetDomainName", "TargetUserName")),
        (SECURITY, 4726) => format!("Account deleted: {} by {}", account(e, "TargetDomainName", "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4731 | 4732 | 4728 | 4756) => format!("Member {} added to group {} by {}", g(e, "MemberName").trim_start_matches("CN=").split(',').next().unwrap_or(""), g(e, "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4733 | 4729 | 4757) => format!("Member {} removed from group {} by {}", g(e, "MemberName").trim_start_matches("CN=").split(',').next().unwrap_or(""), g(e, "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4738) => format!("Account changed: {} by {}", account(e, "TargetDomainName", "TargetUserName"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SECURITY, 4740) => format!("Account locked out: {}{}", g(e, "TargetUserName"), if g(e, "TargetDomainName").is_empty() { String::new() } else { format!(" (from {})", g(e, "TargetDomainName")) }),
        (SECURITY, 4768) => format!("Kerberos ticket requested for {}{}", account(e, "TargetDomainName", "TargetUserName"), from_where(e)),
        (SECURITY, 4769) => format!("Kerberos service ticket requested for {} by {}", g(e, "ServiceName"), g(e, "TargetUserName")),
        (SECURITY, 4771) => format!("Kerberos pre-authentication failed for {}{}", g(e, "TargetUserName"), from_where(e)),
        (SECURITY, 4776) => format!("NTLM credential check for {} from {} (status {})", g(e, "TargetUserName"), g(e, "Workstation"), g(e, "Status")),
        (SECURITY, 4778) => format!("Session reconnected: {} to {} from {} ({})", account(e, "AccountDomain", "AccountName"), g(e, "SessionName"), g(e, "ClientName"), g(e, "ClientAddress")),
        (SECURITY, 4779) => format!("Session disconnected: {} from {} ({})", account(e, "AccountDomain", "AccountName"), g(e, "ClientName"), g(e, "ClientAddress")),
        (SECURITY, 4800) => format!("Workstation locked: {}", account(e, "TargetDomainName", "TargetUserName")),
        (SECURITY, 4801) => format!("Workstation unlocked: {}", account(e, "TargetDomainName", "TargetUserName")),
        (SECURITY, 5140 | 5145) => format!("Network share {} accessed by {}{}", g(e, "ShareName"), account(e, "SubjectDomainName", "SubjectUserName"), from_where(e)),
        (SECURITY, 1102) | ("Microsoft-Windows-Eventlog", 1102) => format!("The Security audit log was cleared by {}", account(e, "SubjectDomainName", "SubjectUserName")),
        ("Microsoft-Windows-Eventlog", 104) => format!("The {} log was cleared by {}", g(e, "Channel"), account(e, "SubjectDomainName", "SubjectUserName")),
        (SCM, 7045) => format!("Service installed: {} ({}); type {}, start {}, account {}", g(e, "ServiceName"), g(e, "ImagePath"), g(e, "ServiceType"), g(e, "StartType"), g(e, "AccountName")),
        (SCM, 7036) => format!("Service {} entered the {} state", g(e, "param1"), g(e, "param2")),
        (SCM, 7040) => format!("Service {}: start type changed from {} to {}", g(e, "param1"), g(e, "param2"), g(e, "param3")),
        (SCM, 7034) => format!("Service {} terminated unexpectedly", g(e, "param1")),
        (SCM, 7031) => format!("Service {} terminated unexpectedly and will be restarted", g(e, "param1")),
        (SCM, 7000 | 7009) => format!("Service {} failed to start", g(e, "param1")),
        ("EventLog", 6005) => "The Event Log service started (system start)".into(),
        ("EventLog", 6006) => "The Event Log service stopped (clean shutdown)".into(),
        ("EventLog", 6008) => "The previous system shutdown was unexpected".into(),
        ("EventLog", 6009) => format!("Windows started: {}", g(e, "Data1")),
        ("User32", 1074) => format!("{} initiated a {} of {} (reason: {})", g(e, "param7"), g(e, "param5"), g(e, "param1"), g(e, "param3")),
        ("Microsoft-Windows-Kernel-Power", 41) => "The system rebooted without cleanly shutting down first".into(),
        ("Microsoft-Windows-Kernel-General", 12) => "The operating system started".into(),
        ("Microsoft-Windows-Kernel-General", 13) => "The operating system is shutting down".into(),
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager", 1149) => format!("Remote Desktop authentication succeeded for {} from {}", account(e, "Param2", "Param1"), g(e, "Param3")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 21) => format!("Session logon succeeded: {} from {} (session {}; LOCAL means the console)", g(e, "User"), g(e, "Address"), g(e, "SessionID")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 22) => format!("Session shell started: {} from {}", g(e, "User"), g(e, "Address")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 23) => format!("Session logoff: {}", g(e, "User")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 24) => format!("Session disconnected: {} from {}", g(e, "User"), g(e, "Address")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager", 25) => format!("Session reconnected: {} from {}", g(e, "User"), g(e, "Address")),
        ("Microsoft-Windows-TaskScheduler", 106) => format!("Scheduled task registered: {} by {}", g(e, "TaskName"), g(e, "UserContext")),
        ("Microsoft-Windows-TaskScheduler", 140) => format!("Scheduled task updated: {} by {}", g(e, "TaskName"), g(e, "UserName")),
        ("Microsoft-Windows-TaskScheduler", 141) => format!("Scheduled task deleted: {} by {}", g(e, "TaskName"), g(e, "UserName")),
        ("Microsoft-Windows-TaskScheduler", 200) => format!("Scheduled task action started: {} ({})", g(e, "TaskName"), g(e, "ActionName")),
        ("Microsoft-Windows-TaskScheduler", 201) => format!("Scheduled task action completed: {} ({})", g(e, "TaskName"), g(e, "ActionName")),
        ("Microsoft-Windows-PowerShell", 4104) => format!("PowerShell script block: {}", g(e, "ScriptBlockText")),
        ("Microsoft-Windows-PowerShell", 4103) => format!("PowerShell pipeline execution: {}", g(e, "ContextInfo")),
        ("Microsoft-Windows-Windows Defender", 1116 | 1006) => format!("Malware detected: {} ({}) {}", g(e, "Threat Name"), g(e, "Severity Name"), g(e, "Path")),
        ("Microsoft-Windows-Windows Defender", 1117 | 1007) => format!("Action taken on malware: {} ({})", g(e, "Threat Name"), g(e, "Action Name")),
        ("Microsoft-Windows-Windows Defender", 5001) => "Defender real-time protection was disabled".into(),
        ("Microsoft-Windows-Windows Defender", 5007) => format!("Defender configuration changed: {}", g(e, "New Value")),
        ("Microsoft-Windows-Kernel-PnP", 400 | 410 | 430) => format!("Device {}: {}", if id == 410 { "started" } else if id == 400 { "configured" } else { "requested" }, g(e, "DeviceInstanceId")),
        ("Microsoft-Windows-DriverFrameworks-UserMode", 2003 | 2004 | 2100 | 2101 | 2102 | 2105 | 2106) => format!("User-mode device driver event {}: {}", id, first(&e.data.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "), 160)),
        ("MsiInstaller", 1033 | 1034 | 11707 | 11724) => format!("{}: {}", match id { 1033 => "Installed", 1034 => "Removed", 11707 => "Installation completed", _ => "Removal completed" }, g(e, "Data1")),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(provider: &str, id: u32, data: &[(&str, &str)]) -> Event {
        Event { provider: provider.into(), event_id: id, data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() }
    }

    #[test]
    fn known_events_read_naturally() {
        let e = ev(SECURITY, 4624, &[("LogonType", "10"), ("TargetUserName", "bob"), ("TargetDomainName", "CORP"), ("IpAddress", "10.1.2.3"), ("WorkstationName", "PC7")]);
        assert_eq!(summary(&e), "Logon (remote interactive (RDP)) of CORP\\bob from 10.1.2.3 (PC7)");
        let e = ev(SECURITY, 4624, &[("LogonType", "5"), ("TargetUserName", "SYSTEM"), ("TargetDomainName", "NT AUTHORITY"), ("IpAddress", "-"), ("WorkstationName", "-")]);
        assert_eq!(summary(&e), "Logon (service) of NT AUTHORITY\\SYSTEM");
        let e = ev(SCM, 7045, &[("ServiceName", "evil"), ("ImagePath", "C:\\x.exe"), ("ServiceType", "user mode service"), ("StartType", "auto start"), ("AccountName", "LocalSystem")]);
        assert!(summary(&e).starts_with("Service installed: evil (C:\\x.exe)"));
        let e = ev("Some-Provider", 1, &[("A", "1"), ("B", ""), ("C", "3")]);
        assert_eq!(summary(&e), "Some-Provider: A=1; C=3");
        assert_eq!(summary(&ev("Bare", 5, &[])), "Bare");
        let long = ev("Microsoft-Windows-PowerShell", 4104, &[("ScriptBlockText", &"x ".repeat(500))]);
        assert!(summary(&long).chars().count() <= MAX + 3);
    }
}
