//! Quick views over Windows registry hives: each turns known keys into plain rows (`Artifact`) that say
//! what a person looking at the machine wants to know: who and what the computer is, what is installed and
//! starts by itself, which USB storage was plugged in and when, networks joined, programs run (BAM, UserAssist,
//! Amcache), and the local accounts. Only registry facts are reported; where a time is an approximation
//! (a key's last-write time) the row says so in its `time_note`.
//!
//! Locations follow the public descriptions of these keys (Windows 7 to 11). A view whose key is absent
//! simply gives no rows.

use crate::registry::{filetime_to_unix, Hive, Key, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// Group shown in the Artifacts tab: System, Installed program, Autorun, USB device, Network, ...
    pub category: String,
    pub name: String,
    pub detail: String,
    pub time: Option<i64>,
    /// True when `time` is the machine's local wall clock written as if it were UTC (the registry stores some
    /// times without a zone); convert it with the evidence's time zone, as for FAT times.
    pub floating: bool,
    /// What `time` is (last write of the key, last arrival, last execution, ...).
    pub time_note: String,
    /// Windows account (name or SID) the row belongs to, if any.
    pub user: String,
    /// Hive and key (or value) the row came from.
    pub source: String,
}

/// The hives of one user profile.
pub struct UserHives<'a> {
    pub name: String,
    pub ntuser: Option<&'a Hive>,
    pub usrclass: Option<&'a Hive>,
}

#[derive(Default)]
pub struct Hives<'a> {
    pub system: Option<&'a Hive>,
    pub software: Option<&'a Hive>,
    pub sam: Option<&'a Hive>,
    pub amcache: Option<&'a Hive>,
    pub users: Vec<UserHives<'a>>,
}

pub(crate) struct Out(pub(crate) Vec<Artifact>);

impl Out {
    pub(crate) fn add(&mut self, category: &str, name: impl Into<String>, parts: &[(&str, String)], time: Option<i64>, time_note: &str, user: &str, source: String) {
        let detail = parts.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("; ");
        self.0.push(Artifact { category: category.into(), name: name.into(), detail, time, floating: false, time_note: time_note.into(), user: user.into(), source });
    }

    /// Mark the row just added as carrying a local (floating) time.
    fn floating(&mut self) {
        if let Some(a) = self.0.last_mut() {
            a.floating = true;
        }
    }
}

fn s(k: &Key, name: &str) -> String {
    k.value(name).map(|v| v.as_string()).unwrap_or_default()
}

/// A value that is a number in real hives (REG_QWORD / REG_DWORD, e.g. Amcache Size and Usn) as decimal text; a text
/// value (older layouts keep numbers as strings) is returned as it is.
fn num(k: &Key, name: &str) -> String {
    match k.value(name) {
        Some(v) => match v.kind {
            crate::registry::ValueKind::Qword | crate::registry::ValueKind::Dword => v.as_u64().map(|n| n.to_string()).unwrap_or_default(),
            _ => v.as_string(),
        },
        None => String::new(),
    }
}

fn d(k: &Key, name: &str) -> Option<u32> {
    k.value(name).and_then(|v| v.as_u32())
}

fn ft(v: &Value) -> Option<i64> {
    (v.data.len() >= 8).then(|| filetime_to_unix(u64::from_le_bytes(v.data[..8].try_into().unwrap()))).flatten()
}

fn rot13(t: &str) -> String {
    t.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// SYSTEMTIME (8 little-endian 16-bit fields) as Unix seconds.
fn systemtime(b: &[u8]) -> Option<i64> {
    if b.len() < 16 {
        return None;
    }
    let f = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]) as i64;
    let (y, m, day, h, mi, sec) = (f(0), f(1), f(3), f(4), f(5), f(6));
    if !(1601..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let (yy, mm) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// The control set the machine booted from: `Select\Current`, else ControlSet001.
fn control_set<'a>(system: &'a Hive) -> Option<Key<'a>> {
    let n = system.open("Select").and_then(|k| d(&k, "Current")).unwrap_or(1);
    system.open(&format!("ControlSet{n:03}")).or_else(|| system.open("ControlSet001"))
}

pub fn run_all(h: &Hives) -> Vec<Artifact> {
    let mut o = Out(Vec::new());
    let profiles = h.software.map(profile_names).unwrap_or_default();
    let mounted = h.system.map(mounted_entries).unwrap_or_default();
    if let Some(sw) = h.software {
        system_info(&mut o, sw);
        installed(&mut o, sw, "SOFTWARE", "");
        autoruns(&mut o, sw, "SOFTWARE", "");
        networks(&mut o, sw);
    }
    if let Some(sys) = h.system {
        computer(&mut o, sys);
        usb(&mut o, sys);
        interfaces(&mut o, sys);
        let system_drive = h.software.and_then(|sw| sw.open("Microsoft\\Windows NT\\CurrentVersion")).map(|k| s(&k, "SystemRoot")).and_then(|r| r.get(..2).map(str::to_string)).filter(|d| d.ends_with(':'));
        bam(&mut o, sys, &profiles, system_drive.as_deref());
        mounted_devices(&mut o, &mounted);
        shimcache(&mut o, sys);
    }
    if let Some(sam) = h.sam {
        sam_users(&mut o, sam);
        sam_policy(&mut o, sam);
    }
    if let Some(am) = h.amcache {
        amcache(&mut o, am);
    }
    for u in &h.users {
        if let Some(nt) = u.ntuser {
            installed(&mut o, nt, "NTUSER.DAT", &u.name);
            autoruns(&mut o, nt, "NTUSER.DAT", &u.name);
            userassist(&mut o, nt, &u.name);
            mount_points(&mut o, nt, &u.name, &mounted);
            crate::regshell::mru_lists(&mut o, nt, &u.name);
            crate::regcloud::cloud_accounts(&mut o, nt, &u.name);
            crate::regshell::shellbags(&mut o, nt, "NTUSER.DAT", &u.name);
        }
        if let Some(uc) = u.usrclass {
            crate::regshell::shellbags(&mut o, uc, "UsrClass.dat", &u.name);
        }
    }
    o.0
}

/// SID -> profile folder name from `ProfileList`.
pub fn profile_names(sw: &Hive) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(k) = sw.open("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
        for p in k.subkeys() {
            let path = s(&p, "ProfileImagePath");
            let name = path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
            v.push((p.name(), name));
        }
    }
    v
}

pub fn user_of(sid: &str, profiles: &[(String, String)]) -> String {
    match profiles.iter().find(|(s, _)| s.eq_ignore_ascii_case(sid)) {
        Some((_, n)) if !n.is_empty() => format!("{n} ({sid})"),
        _ => match sid {
            "S-1-5-18" => "SYSTEM (S-1-5-18)".into(),
            "S-1-5-19" => "LOCAL SERVICE (S-1-5-19)".into(),
            "S-1-5-20" => "NETWORK SERVICE (S-1-5-20)".into(),
            _ => sid.to_string(),
        },
    }
}

fn system_info(o: &mut Out, sw: &Hive) {
    let Some(k) = sw.open("Microsoft\\Windows NT\\CurrentVersion") else { return };
    let build = {
        let b = s(&k, "CurrentBuild");
        match d(&k, "UBR") {
            Some(u) => format!("{b}.{u}"),
            None => b,
        }
    };
    let ver = {
        let v = s(&k, "DisplayVersion");
        if v.is_empty() { s(&k, "ReleaseId") } else { v }
    };
    let install = d(&k, "InstallDate").map(i64::from);
    o.add(
        "System",
        "Operating system",
        &[("Product", s(&k, "ProductName")), ("Version", ver), ("Build", build), ("Edition", s(&k, "EditionID")), ("Registered owner", s(&k, "RegisteredOwner")), ("Organization", s(&k, "RegisteredOrganization")), ("System root", s(&k, "SystemRoot")), ("Product ID", s(&k, "ProductId"))],
        install,
        "install date",
        "",
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion".into(),
    );
}

fn computer(o: &mut Out, sys: &Hive) {
    let Some(cs) = control_set(sys) else { return };
    if let Some(k) = cs.open("Control\\ComputerName\\ComputerName") {
        o.add("System", "Computer name", &[("Name", s(&k, "ComputerName"))], k.last_written_unix(), "key last written", "", "SYSTEM\\...\\Control\\ComputerName\\ComputerName".into());
    }
    if let Some(k) = cs.open("Control\\TimeZoneInformation") {
        let bias = d(&k, "ActiveTimeBias").map(|b| b as i32);
        let off = bias.map(|b| {
            let m = -b;
            format!("UTC{}{:02}:{:02}", if m < 0 { "-" } else { "+" }, m.abs() / 60, m.abs() % 60)
        });
        o.add("System", "Time zone", &[("Zone", s(&k, "TimeZoneKeyName")), ("Offset now (active bias)", off.unwrap_or_default())], k.last_written_unix(), "key last written", "", "SYSTEM\\...\\Control\\TimeZoneInformation".into());
    }
    if let Some(k) = cs.open("Control\\Windows") {
        if let Some(v) = k.value("ShutdownTime") {
            o.add("System", "Last shutdown", &[], ft(&v), "shutdown time", "", "SYSTEM\\...\\Control\\Windows\\ShutdownTime".into());
        }
    }
}

fn installed(o: &mut Out, h: &Hive, hive_name: &str, user: &str) {
    let bases: [&str; 3] = if hive_name == "SOFTWARE" {
        ["Microsoft\\Windows\\CurrentVersion\\Uninstall", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", ""]
    } else {
        ["Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", ""]
    };
    for base in bases.iter().filter(|b| !b.is_empty()) {
        let Some(k) = h.open(base) else { continue };
        for p in k.subkeys() {
            let name = s(&p, "DisplayName");
            if name.is_empty() {
                continue;
            }
            o.add(
                "Installed program",
                name,
                &[("Version", s(&p, "DisplayVersion")), ("Publisher", s(&p, "Publisher")), ("Install date", s(&p, "InstallDate")), ("Location", s(&p, "InstallLocation")), ("Uninstall", s(&p, "UninstallString"))],
                p.last_written_unix(),
                "key last written",
                user,
                format!("{hive_name}\\{base}\\{}", p.name()),
            );
        }
    }
}

fn autoruns(o: &mut Out, h: &Hive, hive_name: &str, user: &str) {
    let (pre, wow) = if hive_name == "SOFTWARE" { ("", "Wow6432Node\\") } else { ("Software\\", "Software\\Wow6432Node\\") };
    let mut keys: Vec<(String, &str)> = Vec::new();
    for (root, tag) in [(pre.to_string(), ""), (wow.to_string(), " (32-bit)")] {
        for sub in ["Run", "RunOnce", "RunServices", "RunServicesOnce"] {
            keys.push((format!("{root}Microsoft\\Windows\\CurrentVersion\\{sub}"), tag));
        }
        keys.push((format!("{root}Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"), tag));
    }
    for (path, tag) in &keys {
        let Some(k) = h.open(path) else { continue };
        for v in k.values() {
            o.add(
                "Autorun",
                if v.name.is_empty() { "(Default)".to_string() } else { v.name.clone() },
                &[("Command", v.display()), ("Where", format!("{}{tag}", path.rsplit('\\').next().unwrap_or("")))],
                k.last_written_unix(),
                "key last written",
                user,
                format!("{hive_name}\\{path}"),
            );
        }
    }
    if hive_name == "SOFTWARE" {
        if let Some(k) = h.open("Microsoft\\Windows NT\\CurrentVersion\\Winlogon") {
            for n in ["Shell", "Userinit", "Taskman", "AppSetup"] {
                let v = s(&k, n);
                if !v.is_empty() {
                    o.add("Autorun", n, &[("Command", v), ("Where", "Winlogon".into())], k.last_written_unix(), "key last written", "", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon".into());
                }
            }
        }
    } else if let Some(k) = h.open("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon") {
        for n in ["Shell", "Userinit"] {
            let v = s(&k, n);
            if !v.is_empty() {
                o.add("Autorun", n, &[("Command", v), ("Where", "Winlogon (user)".into())], k.last_written_unix(), "key last written", user, "NTUSER.DAT\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon".into());
            }
        }
    }
}

/// USB mass storage from USBSTOR: device, serial, and the connection times Windows keeps as device properties.
fn usb(o: &mut Out, sys: &Hive) {
    let Some(cs) = control_set(sys) else { return };
    let Some(root) = cs.open("Enum\\USBSTOR") else { return };
    const PROPS: &str = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}";
    for dev in root.subkeys() {
        // Disk&Ven_PNY&Prod_USB_2.0_FD&Rev_1100
        let id = dev.name();
        let part = |tag: &str| id.split('&').find_map(|p| p.strip_prefix(tag)).unwrap_or("").replace('_', " ");
        for inst in dev.subkeys() {
            let (vendor, product, rev) = (part("Ven_"), part("Prod_"), part("Rev_"));
            let time = |n: &str| inst.open(&format!("{PROPS}\\{n}")).and_then(|k| k.value("")).and_then(|v| ft(&v));
            let fmt_t = |t: Option<i64>| t.map(unix_text).unwrap_or_default();
            let (first_install, last_arrival, last_removal) = (time("0064"), time("0066"), time("0067"));
            let serial = inst.name();
            let friendly = s(&inst, "FriendlyName");
            o.add(
                "USB device",
                if friendly.is_empty() { format!("{vendor} {product}").trim().to_string() } else { friendly },
                &[
                    ("Vendor", vendor),
                    ("Product", product),
                    ("Revision", rev),
                    ("Serial", serial.trim_end_matches("&0").to_string()),
                    ("First connected", fmt_t(first_install)),
                    ("Last connected", fmt_t(last_arrival)),
                    ("Last removed", fmt_t(last_removal)),
                    ("Container ID", s(&inst, "ContainerID")),
                ],
                last_arrival.or(first_install).or_else(|| inst.last_written_unix()),
                if last_arrival.is_some() { "last connected" } else if first_install.is_some() { "first connected" } else { "key last written" },
                "",
                format!("SYSTEM\\...\\Enum\\USBSTOR\\{id}\\{}", inst.name()),
            );
        }
    }
}

/// A floating (zone-less) time: `YYYY-MM-DD HH:MM:SS (device local time)`.
pub fn local_text(t: i64) -> String {
    unix_text(t).replace(" UTC", " (device local time)")
}

/// `YYYY-MM-DD HH:MM:SS UTC`.
pub fn unix_text(t: i64) -> String {
    let (days, sec) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{day:02} {:02}:{:02}:{:02} UTC", sec / 3600, sec % 3600 / 60, sec % 60)
}

fn networks(o: &mut Out, sw: &Hive) {
    let Some(nl) = sw.open("Microsoft\\Windows NT\\CurrentVersion\\NetworkList") else { return };
    // Signatures give the gateway MAC and DNS suffix of each profile.
    let mut sigs: Vec<(String, String, String)> = Vec::new(); // (profile guid, gateway mac, dns suffix)
    for kind in ["Unmanaged", "Managed"] {
        if let Some(k) = nl.open(&format!("Signatures\\{kind}")) {
            for sg in k.subkeys() {
                let mac = sg.value("DefaultGatewayMac").map(|v| v.data.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")).unwrap_or_default();
                sigs.push((s(&sg, "ProfileGuid"), mac, s(&sg, "DnsSuffix")));
            }
        }
    }
    let Some(profiles) = nl.open("Profiles") else { return };
    for p in profiles.subkeys() {
        let kind = match d(&p, "NameType") {
            Some(6) => "wired".to_string(),
            Some(23) => "VPN".to_string(),
            Some(71) => "wireless".to_string(),
            Some(243) => "mobile broadband".to_string(),
            Some(n) => format!("type {n}"),
            None => String::new(),
        };
        let created = p.value("DateCreated").and_then(|v| systemtime(&v.data));
        let last = p.value("DateLastConnected").and_then(|v| systemtime(&v.data));
        let sig = sigs.iter().find(|(g, ..)| g.eq_ignore_ascii_case(&p.name()));
        let name = s(&p, "ProfileName");
        o.add(
            "Network",
            if name.is_empty() { p.name() } else { name },
            &[
                ("Type", kind),
                ("First connected", created.map(local_text).unwrap_or_default()),
                ("Last connected", last.map(local_text).unwrap_or_default()),
                ("Gateway MAC", sig.map(|x| x.1.clone()).unwrap_or_default()),
                ("DNS suffix", sig.map(|x| x.2.clone()).unwrap_or_default()),
                ("Category", match d(&p, "Category") { Some(0) => "public", Some(1) => "private", Some(2) => "domain", _ => "" }.into()),
            ],
            last.or(created),
            "last connected",
            "",
            format!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{}", p.name()),
        );
        o.floating();
    }
}

fn interfaces(o: &mut Out, sys: &Hive) {
    let Some(cs) = control_set(sys) else { return };
    let Some(k) = cs.open("Services\\Tcpip\\Parameters\\Interfaces") else { return };
    let multi = |k: &Key, n: &str| k.value(n).map(|v| if v.kind == crate::registry::ValueKind::MultiSz { v.as_multi().join(", ") } else { v.as_string() }).unwrap_or_default();
    for i in k.subkeys() {
        let ip = {
            let a = multi(&i, "DhcpIPAddress");
            if a.is_empty() { multi(&i, "IPAddress") } else { a }
        };
        if ip.is_empty() && multi(&i, "NameServer").is_empty() && multi(&i, "DhcpServer").is_empty() {
            continue;
        }
        let lease = |n: &str| d(&i, n).map(|t| unix_text(t as i64)).unwrap_or_default();
        o.add(
            "Network interface",
            i.name(),
            &[
                ("IP address", ip),
                ("Subnet mask", { let a = multi(&i, "DhcpSubnetMask"); if a.is_empty() { multi(&i, "SubnetMask") } else { a } }),
                ("Gateway", { let a = multi(&i, "DhcpDefaultGateway"); if a.is_empty() { multi(&i, "DefaultGateway") } else { a } }),
                ("DHCP server", multi(&i, "DhcpServer")),
                ("DNS", { let a = multi(&i, "DhcpNameServer"); if a.is_empty() { multi(&i, "NameServer") } else { a } }),
                ("Domain", multi(&i, "DhcpDomain")),
                ("Lease obtained", lease("LeaseObtainedTime")),
                ("Lease expires", lease("LeaseTerminatesTime")),
            ],
            d(&i, "LeaseObtainedTime").map(i64::from).or_else(|| i.last_written_unix()),
            "lease obtained",
            "",
            format!("SYSTEM\\...\\Services\\Tcpip\\Parameters\\Interfaces\\{}", i.name()),
        );
    }
}

/// Background Activity Moderator: last run time of programs per user (Windows 10 1709 and later).
fn bam(o: &mut Out, sys: &Hive, profiles: &[(String, String)], system_drive: Option<&str>) {
    let Some(cs) = control_set(sys) else { return };
    let mut rows: Vec<(String, Value, String, &str, String)> = Vec::new(); // (name, value, user, which, source)
    for base in ["Services\\bam\\State\\UserSettings", "Services\\bam\\UserSettings", "Services\\dam\\State\\UserSettings", "Services\\dam\\UserSettings"] {
        let Some(k) = cs.open(base) else { continue };
        let which = if base.contains("dam\\") { "DAM" } else { "BAM" };
        for u in k.subkeys() {
            let user = user_of(&u.name(), profiles);
            for v in u.values() {
                if v.data.len() < 8 || v.kind != crate::registry::ValueKind::Binary {
                    continue;
                }
                rows.push((v.name.clone(), v.clone(), user.clone(), which, format!("SYSTEM\\...\\{base}\\{}", u.name())));
            }
        }
    }
    // BAM names volumes as \Device\HarddiskVolumeN, a number given at boot that the hive does not map to a drive
    // letter. The volume that holds \Windows\ is the system drive: infer that one only, and say so.
    let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    let windows_vol = system_drive.and(windows_volume(&names));
    for (name, v, user, which, source) in &rows {
        let mut parts: Vec<(&str, String)> = vec![("Source", (*which).into())];
        if let (Some(vol), Some(drive), Some((n, rest))) = (windows_vol, system_drive, volume_rest(name)) {
            if n == vol {
                parts.push(("Path with drive letter (inferred)", format!("{drive}{rest}")));
            }
        }
        o.add("Program execution", name.clone(), &parts, ft(v), "last execution (BAM)", user, source.clone());
    }
}

/// `\Device\HarddiskVolume3\Windows\x.exe` -> (3, `\Windows\x.exe`).
fn volume_rest(name: &str) -> Option<(u32, &str)> {
    let rest = name.get(..16).filter(|p| p.eq_ignore_ascii_case("\\Device\\Harddisk")).map(|_| &name[16..])?;
    let rest = rest.get(..6).filter(|p| p.eq_ignore_ascii_case("Volume")).map(|_| &rest[6..])?;
    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    Some((rest[..digits].parse().ok()?, &rest[digits..]))
}

/// The volume number that holds `\Windows\...` programs most often among the names, if one clearly leads.
fn windows_volume(names: &[&str]) -> Option<u32> {
    let mut count: Vec<(u32, usize)> = Vec::new();
    for n in names {
        if let Some((vol, rest)) = volume_rest(n) {
            if rest.get(..9).is_some_and(|p| p.eq_ignore_ascii_case("\\Windows\\")) {
                match count.iter_mut().find(|c| c.0 == vol) {
                    Some(c) => c.1 += 1,
                    None => count.push((vol, 1)),
                }
            }
        }
    }
    count.sort_by(|a, b| b.1.cmp(&a.1));
    match count.as_slice() {
        [(v, _)] => Some(*v),
        [(v, a), (_, b), ..] if a > b => Some(*v),
        _ => None,
    }
}

/// MountedDevices: which disk (MBR signature + offset, GPT partition GUID, or USB device) each drive letter and
/// volume GUID was given.
struct Mounted {
    /// `C:` or `Volume{guid}`.
    name: String,
    what: String,
    /// Serial of a USB storage device, as in the USB device rows.
    serial: String,
    source: String,
}

fn mounted_entries(sys: &Hive) -> Vec<Mounted> {
    let Some(k) = sys.open("MountedDevices") else { return Vec::new() };
    let mut out = Vec::new();
    for v in k.values() {
        let name = v.name.trim_start_matches("\\DosDevices\\").trim_start_matches("\\??\\").to_string();
        let d = &v.data;
        let mut serial = String::new();
        let what = if d.len() == 12 {
            let sig = u32::from_le_bytes(d[..4].try_into().unwrap());
            let off = u64::from_le_bytes(d[4..12].try_into().unwrap());
            format!("MBR disk signature {sig:08X}, partition starts at byte {off} (sector {})", off / 512)
        } else if d.len() == 24 && d.starts_with(b"DMIO:ID:") {
            format!("GPT partition GUID {}", crate::shellitem::guid_text(&d[8..24]))
        } else {
            // Removable and other devices are stored as their device path: \??\USBSTOR#Disk&Ven_..#SERIAL&0#{guid}
            let u: Vec<u16> = d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let t = String::from_utf16_lossy(&u).trim_end_matches('\0').to_string();
            if t.contains('#') {
                if t.contains("USBSTOR") {
                    serial = t.split('#').nth(2).map(|x| x.trim_end_matches("&0").to_string()).unwrap_or_default();
                }
                format!("device {t}")
            } else {
                let hex: Vec<String> = d.iter().take(32).map(|b| format!("{b:02x}")).collect();
                format!("unrecognised data ({} bytes): {}", d.len(), hex.join(" "))
            }
        };
        out.push(Mounted { name, what, serial, source: format!("SYSTEM\\MountedDevices\\{}", v.name) });
    }
    out
}

fn mounted_devices(o: &mut Out, entries: &[Mounted]) {
    for m in entries {
        o.add("Mounted device", m.name.clone(), &[("Assigned to", m.what.clone()), ("USB serial (as in the USB device rows)", m.serial.clone())], None, "", "", m.source.clone());
    }
}

/// A user's MountPoints2: volumes and network shares their Explorer session saw (key last write = last time).
/// A volume GUID is matched to the device MountedDevices says it is, which names a USB stick by its serial.
fn mount_points(o: &mut Out, nt: &Hive, user: &str, mounted: &[Mounted]) {
    let Some(k) = nt.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2") else { return };
    for s in k.subkeys() {
        let n = s.name();
        let kind = if n.starts_with('{') { "volume GUID" } else if n.starts_with("##") { "network share" } else { "drive" };
        let m = n.starts_with('{').then(|| mounted.iter().find(|m| m.name.strip_prefix("Volume").is_some_and(|g| g.eq_ignore_ascii_case(&n)))).flatten();
        let parts = [("Seen by user", "yes".to_string()), ("Type", kind.to_string()), ("Assigned to (MountedDevices)", m.map(|m| m.what.clone()).unwrap_or_default()), ("USB serial (as in the USB device rows)", m.map(|m| m.serial.clone()).unwrap_or_default())];
        o.add("Mounted device", n.replace('#', "\\"), &parts, s.last_written_unix(), "key last written (last seen by this user)", user, format!("NTUSER.DAT\\...\\Explorer\\MountPoints2\\{n}"));
    }
}

/// ShimCache: files Windows looked at, with their last-modified time (see `shimcache.rs` for what it proves).
fn shimcache(o: &mut Out, sys: &Hive) {
    let Some(cs) = control_set(sys) else { return };
    let Some(k) = cs.open("Control\\Session Manager\\AppCompatCache") else { return };
    let Some(v) = k.value("AppCompatCache") else { return };
    let written = k.last_written_unix().map(unix_text).unwrap_or_default();
    match crate::shimcache::parse(&v.data) {
        Ok(entries) => {
            for e in entries {
                let mut parts = vec![("Position (1 = newest)", (e.position + 1).to_string()), ("Cache written to registry", written.clone())];
                let mut name = e.path.clone();
                // Packaged (Store/UWP) apps are not paths: `flags<TAB>version<TAB>version<TAB>arch<TAB>package<TAB>publisher id<TAB>language`.
                let f: Vec<&str> = e.path.split('\t').collect();
                if f.len() >= 6 && !e.path.contains('\\') {
                    name = f[4].to_string();
                    parts.push(("Type", "packaged app".into()));
                    parts.push(("Publisher ID", f[5].to_string()));
                    parts.push(("Architecture", if f[3] == "8664" { "x64 (0x8664)".into() } else { f[3].to_string() }));
                    parts.push(("Raw fields", f[..3].join(" ")));
                } else if let Some(p) = e.path.strip_prefix("\\\\?\\") {
                    name = p.to_string();
                }
                o.add("ShimCache", name, &parts, e.modified, "file last modified when Windows cached it (not when it ran)", "", "SYSTEM\\...\\Session Manager\\AppCompatCache".into());
            }
        }
        Err(why) => o.add("ShimCache", "(not read)", &[("Reason", why)], None, "", "", "SYSTEM\\...\\Session Manager\\AppCompatCache".into()),
    }
}

fn userassist(o: &mut Out, nt: &Hive, user: &str) {
    let Some(k) = nt.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist") else { return };
    for g in k.subkeys() {
        let Some(c) = g.subkey("Count") else { continue };
        for v in c.values() {
            let name = rot13(&v.name);
            let n = v.data.len();
            // Windows 7 and later: 72 bytes (run count @4, focus count @8, focus time ms @12, last run @60).
            let (runs, focus, ms, last) = if n >= 68 {
                let u = |i: usize| u32::from_le_bytes(v.data[i..i + 4].try_into().unwrap());
                (Some(u(4)), Some(u(8)), Some(u(12)), filetime_to_unix(u64::from_le_bytes(v.data[60..68].try_into().unwrap())))
            } else if n >= 16 {
                let u = |i: usize| u32::from_le_bytes(v.data[i..i + 4].try_into().unwrap());
                (Some(u(4).saturating_sub(5)), None, None, filetime_to_unix(u64::from_le_bytes(v.data[8..16].try_into().unwrap())))
            } else {
                continue;
            };
            if name.starts_with("UEME_") {
                continue; // session counters, not programs
            }
            o.add(
                "Program execution",
                name,
                &[
                    ("Source", "UserAssist".into()),
                    ("Run count", runs.map(|x| x.to_string()).unwrap_or_default()),
                    ("Focus count", focus.map(|x| x.to_string()).unwrap_or_default()),
                    ("Focus time", ms.map(|x| format!("{}.{:03} s", x / 1000, x % 1000)).unwrap_or_default()),
                ],
                last,
                "last execution (UserAssist)",
                user,
                format!("NTUSER.DAT\\...\\UserAssist\\{}\\Count", g.name()),
            );
        }
    }
}

/// A negative 100 ns interval (how the SAM stores ages and durations) as words; 0 or "never" values say so.
fn sam_interval(raw: i64) -> String {
    if raw == i64::MIN || raw == 0 {
        return if raw == 0 { "none (0)".into() } else { "never".into() };
    }
    let secs = raw.unsigned_abs() / 10_000_000;
    if secs % 86_400 == 0 {
        format!("{} day(s)", secs / 86_400)
    } else if secs % 60 == 0 {
        format!("{} minute(s)", secs / 60)
    } else {
        format!("{secs} second(s)")
    }
}

/// The local password and lockout policy from the SAM's account domain (`Domains\Account`, value F): when the
/// policy was created, maximum and minimum password age, minimum length, history, lockout threshold, duration and
/// observation window, and the complexity and related flags.
fn sam_policy(o: &mut Out, sam: &Hive) {
    let Some(k) = sam.open("SAM\\Domains\\Account") else { return };
    let f = k.value("F").map(|v| v.data).unwrap_or_default();
    if f.len() < 0x58 {
        return;
    }
    let q = |off: usize| i64::from_le_bytes(f[off..off + 8].try_into().unwrap());
    let w = |off: usize| u16::from_le_bytes([f[off], f[off + 1]]);
    let created = filetime_to_unix(q(0x08) as u64);
    let props = u32::from_le_bytes(f[0x4C..0x50].try_into().unwrap());
    let mut flags = Vec::new();
    for (bit, text) in [(0x01, "password complexity required"), (0x02, "no anonymous password change"), (0x04, "no clear-text password change"), (0x08, "administrator account can be locked out"), (0x10, "passwords stored with reversible encryption"), (0x20, "password change refused")] {
        if props & bit != 0 {
            flags.push(text);
        }
    }
    let threshold = w(0x54);
    o.add(
        "Password policy",
        "Local password and lockout policy",
        &[
            ("Maximum password age", sam_interval(q(0x18))),
            ("Minimum password age", sam_interval(q(0x20))),
            ("Minimum length", w(0x50).to_string()),
            ("Password history", w(0x52).to_string()),
            ("Lockout threshold", if threshold == 0 { "0 (accounts are never locked out)".into() } else { threshold.to_string() }),
            ("Lockout duration", sam_interval(q(0x30))),
            ("Lockout observation window", sam_interval(q(0x38))),
            ("Force logoff", sam_interval(q(0x28))),
            ("Flags", if flags.is_empty() { "none".into() } else { flags.join(", ") }),
        ],
        created,
        "policy created (account domain)",
        "",
        "SAM\\SAM\\Domains\\Account (F)".to_string(),
    );
}

/// Local accounts from the SAM: name, RID, logon counts and times.
fn sam_users(o: &mut Out, sam: &Hive) {
    let Some(names) = sam.open("SAM\\Domains\\Account\\Users\\Names") else { return };
    for n in names.subkeys() {
        // The default value's *type* field holds the RID.
        let rid = n.value("").map(|v| match v.kind {
            crate::registry::ValueKind::Other(t) => t,
            crate::registry::ValueKind::None => 0,
            crate::registry::ValueKind::Sz => 1,
            crate::registry::ValueKind::ExpandSz => 2,
            crate::registry::ValueKind::Binary => 3,
            crate::registry::ValueKind::Dword => 4,
            crate::registry::ValueKind::DwordBe => 5,
            crate::registry::ValueKind::Link => 6,
            crate::registry::ValueKind::MultiSz => 7,
            crate::registry::ValueKind::Qword => 11,
            _ => 0,
        });
        let Some(rid) = rid else { continue };
        let Some(u) = sam.open(&format!("SAM\\Domains\\Account\\Users\\{rid:08X}")) else { continue };
        let f = u.value("F").map(|v| v.data).unwrap_or_default();
        let t = |off: usize| f.get(off..off + 8).and_then(|b| filetime_to_unix(u64::from_le_bytes(b.try_into().unwrap())));
        let (last_logon, pw_set, failed_at) = (t(8), t(24), t(40));
        let flags = f.get(56..58).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
        let fail_count = f.get(64..66).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let logons = f.get(66..68).map(|b| u16::from_le_bytes([b[0], b[1]]));
        // V: a table of (offset, length) pairs; the user name is entry 1, the full name entry 2 (offsets start at 0xCC).
        let v = u.value("V").map(|v| v.data).unwrap_or_default();
        let text = |i: usize| -> String {
            let (Some(off), Some(len)) = (v.get(i * 12 + 12..i * 12 + 16), v.get(i * 12 + 16..i * 12 + 20)) else { return String::new() };
            let (off, len) = (u32::from_le_bytes(off.try_into().unwrap()) as usize + 0xCC, u32::from_le_bytes(len.try_into().unwrap()) as usize);
            v.get(off..off + len).map(|b| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())).unwrap_or_default()
        };
        let mut state = Vec::new();
        if flags & 0x0001 != 0 {
            state.push("disabled");
        }
        if flags & 0x0002 != 0 {
            state.push("home dir required");
        }
        if flags & 0x0004 != 0 {
            state.push("no password required");
        }
        if flags & 0x0200 != 0 {
            state.push("password does not expire");
        }
        if flags & 0x0400 != 0 {
            state.push("locked");
        }
        o.add(
            "Local account",
            n.name(),
            &[
                ("RID", rid.to_string()),
                ("Full name", text(2)),
                ("Logon count", logons.map(|x| x.to_string()).unwrap_or_default()),
                ("Last logon", last_logon.map(unix_text).unwrap_or_default()),
                ("Password last set", pw_set.map(unix_text).unwrap_or_default()),
                ("Last failed logon", failed_at.map(unix_text).unwrap_or_default()),
                ("Failed logons", fail_count.map(|x| x.to_string()).unwrap_or_default()),
                ("State", state.join(", ")),
            ],
            last_logon,
            "last logon",
            "",
            format!("SAM\\SAM\\Domains\\Account\\Users\\{rid:08X}"),
        );
    }
}

/// Amcache.hve gives a program's SHA-1 and compile time. Windows 10 (1709 and later) keeps `InventoryApplicationFile`
/// (files seen executing or inventoried), `InventoryApplication` (installed programs) and `InventoryDriverBinary`
/// (drivers); Windows 7 / 8 keep `File\{volume GUID}\{file reference}` with numbered values. The entry's key time is
/// when Windows last wrote the entry, not an execution time; the SHA-1 is of the file at that moment and, for the
/// older layout, so are the file times. The LinkDate is the compile (linker) time the file claims for itself.
fn amcache(o: &mut Out, am: &Hive) {
    if let Some(k) = am.open("Root\\InventoryApplicationFile") {
        for f in k.subkeys() {
            let path = s(&f, "LowerCaseLongPath");
            if path.is_empty() {
                continue;
            }
            // FileId is the SHA-1 of the file with four leading zeros.
            let id = s(&f, "FileId");
            let sha1 = if id.len() >= 40 { id[id.len() - 40..].to_string() } else { String::new() };
            let os = match d(&f, "IsOsComponent") {
                Some(1) => "yes",
                Some(0) => "no",
                _ => "",
            };
            o.add(
                "Program execution",
                path,
                &[
                    ("Source", "Amcache".into()),
                    ("SHA-1", sha1),
                    ("Product", s(&f, "ProductName")),
                    ("Publisher", s(&f, "Publisher")),
                    ("Version", s(&f, "Version")),
                    ("Size", num(&f, "Size")),
                    ("Compile time (link date, UTC)", link_date(&s(&f, "LinkDate"))),
                    ("Binary type", s(&f, "BinaryType")),
                    ("Windows component", os.into()),
                    ("Program ID", s(&f, "ProgramId")),
                    ("USN", num(&f, "Usn")),
                ],
                f.last_written_unix(),
                "Amcache entry written",
                "",
                format!("Amcache.hve\\Root\\InventoryApplicationFile\\{}", f.name()),
            );
        }
    }
    if let Some(k) = am.open("Root\\InventoryApplication") {
        for a in k.subkeys() {
            let name = s(&a, "Name");
            if name.is_empty() {
                continue;
            }
            o.add(
                "Installed program",
                name,
                &[
                    ("Source", "Amcache".into()),
                    ("Version", s(&a, "Version")),
                    ("Publisher", s(&a, "Publisher")),
                    ("Install date", s(&a, "InstallDate")),
                    ("Location", s(&a, "RootDirPath")),
                    ("Type", s(&a, "Type")),
                    ("Uninstall command", s(&a, "UninstallString")),
                    ("Package", s(&a, "PackageFullName")),
                ],
                a.last_written_unix(),
                "Amcache entry written",
                "",
                format!("Amcache.hve\\Root\\InventoryApplication\\{}", a.name()),
            );
        }
    }
    if let Some(k) = am.open("Root\\InventoryDriverBinary") {
        for dr in k.subkeys() {
            let name = s(&dr, "DriverName");
            if name.is_empty() {
                continue;
            }
            let id = s(&dr, "DriverId");
            let sha1 = if id.len() >= 40 { id[id.len() - 40..].to_string() } else { String::new() };
            let yn = |n: &str| match d(&dr, n) {
                Some(0) => "no".to_string(),
                Some(_) => "yes".to_string(),
                None => String::new(),
            };
            o.add(
                "Amcache driver",
                name,
                &[
                    ("Source", "Amcache".into()),
                    ("SHA-1", sha1),
                    ("Company", s(&dr, "DriverCompany")),
                    ("Product", s(&dr, "Product")),
                    ("Version", s(&dr, "DriverVersion")),
                    ("Signed", yn("DriverSigned")),
                    ("Windows driver", yn("DriverInBox")),
                    ("Kernel mode", yn("DriverIsKernelMode")),
                    ("Service", s(&dr, "Service")),
                    ("Driver time stamp", s(&dr, "DriverTimeStamp")),
                ],
                dr.last_written_unix(),
                "Amcache entry written",
                "",
                format!("Amcache.hve\\Root\\InventoryDriverBinary\\{}", dr.name()),
            );
        }
    }
    // The older layout (Windows 7 and 8): a File key, then a volume GUID key, then a file reference key, with values named by number.
    if let Some(k) = am.open("Root\\File") {
        for vol in k.subkeys() {
            for f in vol.subkeys() {
                let path = s(&f, "15");
                if path.is_empty() {
                    continue;
                }
                let sha1 = s(&f, "101");
                let sha1 = if sha1.len() >= 40 { sha1[sha1.len() - 40..].to_string() } else { String::new() };
                let times = |n: &str| f.value(n).as_ref().and_then(ft).map(unix_text).unwrap_or_default();
                let compile = d(&f, "f").filter(|&t| t != 0).map(|t| unix_text(t as i64)).unwrap_or_default();
                let last = f.value("17").as_ref().and_then(ft).or_else(|| f.value("11").as_ref().and_then(ft)).or_else(|| f.last_written_unix());
                o.add(
                    "Program execution",
                    path,
                    &[
                        ("Source", "Amcache (Windows 7/8 layout)".into()),
                        ("SHA-1", sha1),
                        ("Product", s(&f, "0")),
                        ("Company", s(&f, "1")),
                        ("Version", s(&f, "5")),
                        ("Size", s(&f, "6")),
                        ("Description", s(&f, "c")),
                        ("Compile time (UTC)", compile),
                        ("File created", times("12")),
                        ("File modified", times("11")),
                        ("Program ID", s(&f, "100")),
                    ],
                    last,
                    "file's last modified time recorded by Amcache",
                    "",
                    format!("Amcache.hve\\Root\\File\\{}\\{}", vol.name(), f.name()),
                );
            }
        }
    }
}

/// `LinkDate` is written as `MM/DD/YYYY HH:MM:SS` (UTC); give it as `YYYY-MM-DD HH:MM:SS UTC`, or as it is if it
/// is not in that shape.
fn link_date(v: &str) -> String {
    let (date, time) = match v.split_once(' ') {
        Some(p) => p,
        None => return v.to_string(),
    };
    let d: Vec<&str> = date.split('/').collect();
    if d.len() == 3 && d[2].len() == 4 && time.len() >= 7 && d.iter().all(|x| x.chars().all(|c| c.is_ascii_digit())) {
        format!("{}-{:0>2}-{:0>2} {} UTC", d[2], d[0], d[1], time)
    } else {
        v.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amcache_link_dates_are_read_as_utc_text() {
        assert_eq!(link_date("10/20/2019 00:10:11"), "2019-10-20 00:10:11 UTC");
        assert_eq!(link_date("1/2/2019 3:04:05"), "2019-01-02 3:04:05 UTC");
        assert_eq!(link_date(""), "");
        assert_eq!(link_date("not a date"), "not a date");
    }

    #[test]
    fn small_helpers() {
        assert_eq!(rot13("HRZR_EHACNGU:P:\\Jvaqbjf\\abgrcnq.rkr"), "UEME_RUNPATH:C:\\Windows\\notepad.exe");
        // 2019-11-05 22:14:07 as a SYSTEMTIME
        let mut b = [0u8; 16];
        for (i, v) in [2019u16, 11, 2, 5, 22, 14, 7, 0].iter().enumerate() {
            b[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        assert_eq!(systemtime(&b).map(unix_text).unwrap(), "2019-11-05 22:14:07 UTC");
        assert_eq!(unix_text(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(unix_text(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert!(systemtime(&[0; 16]).is_none());
    }
}
