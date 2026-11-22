//! Quick views against the real hives of the laptop image (`_work/reg_corpus_laptop`; skipped if absent).
//! The USB times were cross-checked with Windows' own setupapi.dev.log, which records the install of each device
//! in local time: PNY stick 2019/11/04 16:31:34 PST (registry: 2019-11-05 00:31:33 UTC), Generic stick
//! 2019/11/05 14:14:08 PST (registry: 22:14:07 UTC); the zone is Pacific (UTC-8 in November).

use std::path::PathBuf;

use hfs_analyze::registry::Hive;
use hfs_analyze::regviews::{run_all, unix_text, Artifact, Hives, UserHives};

fn root() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../_work/reg_corpus_laptop");
    d.join("Windows/System32/config/SYSTEM").is_file().then_some(d)
}

fn load(root: &std::path::Path, rel: &str) -> Hive {
    let p = root.join(rel);
    let mut h = Hive::parse(std::fs::read(&p).unwrap()).unwrap();
    let mut logs = Vec::new();
    for ext in ["LOG1", "LOG2"] {
        let mut q = p.clone().into_os_string();
        q.push(format!(".{ext}"));
        if let Ok(b) = std::fs::read(PathBuf::from(q)) {
            logs.push(b);
        }
    }
    let refs: Vec<&[u8]> = logs.iter().map(|l| l.as_slice()).collect();
    h.apply_logs(&refs);
    h
}

fn rows() -> Option<Vec<Artifact>> {
    let r = root()?;
    let (sys, sw, sam, am) = (load(&r, "Windows/System32/config/SYSTEM"), load(&r, "Windows/System32/config/SOFTWARE"), load(&r, "Windows/System32/config/SAM"), load(&r, "Windows/appcompat/Programs/Amcache.hve"));
    let nt = load(&r, "Users/AntiRenzik/NTUSER.DAT");
    let uc = load(&r, "Users/AntiRenzik/AppData/Local/Microsoft/Windows/UsrClass.dat");
    let hives = Hives { system: Some(&sys), software: Some(&sw), sam: Some(&sam), amcache: Some(&am), users: vec![UserHives { name: "AntiRenzik".into(), ntuser: Some(&nt), usrclass: Some(&uc) }] };
    Some(run_all(&hives))
}

#[test]
fn laptop_facts() {
    let Some(rows) = rows() else { return };
    let find = |cat: &str, name: &str| rows.iter().find(|a| a.category == cat && a.name.contains(name)).unwrap_or_else(|| panic!("no {cat} row containing {name}"));

    let os = find("System", "Operating system");
    assert!(os.detail.contains("Windows 10 Pro") && os.detail.contains("Build: 18362"), "{}", os.detail);
    assert!(find("System", "Computer name").detail.contains("DESKTOP-JEI7853"));
    assert!(find("System", "Time zone").detail.contains("Pacific Standard Time"));

    let pny = find("USB device", "PNY");
    assert!(pny.detail.contains("Serial: AFA27H33YD35000553"), "{}", pny.detail);
    assert_eq!(pny.time.map(unix_text).as_deref(), Some("2019-11-05 00:31:33 UTC"));
    let generic = find("USB device", "Generic");
    assert!(generic.detail.contains("Serial: E432151F"));
    assert_eq!(generic.time.map(unix_text).as_deref(), Some("2019-11-05 22:14:07 UTC"));
    assert!(generic.detail.contains("Last removed: 2019-11-05 22:14:57 UTC"));

    let me = find("Local account", "AntiRenzik");
    assert!(me.detail.contains("RID: 1001") && me.detail.contains("Logon count: 8"), "{}", me.detail);
    assert_eq!(rows.iter().filter(|a| a.category == "Local account").count(), 5);

    // Zone-less network times are flagged so the case can convert them with the evidence zone.
    let net = rows.iter().find(|a| a.category == "Network").unwrap();
    assert!(net.floating && net.detail.contains("wired"));
    assert!(rows.iter().filter(|a| a.category != "Network").all(|a| !a.floating));

    // Program execution from BAM, UserAssist and Amcache, per user where it has one.
    assert!(rows.iter().any(|a| a.category == "Program execution" && a.detail.contains("Source: BAM") && a.user.starts_with("AntiRenzik (S-1-5-21-")));
    assert!(rows.iter().any(|a| a.category == "Program execution" && a.detail.contains("Source: UserAssist") && a.user == "AntiRenzik"));
    assert!(rows.iter().any(|a| a.category == "Program execution" && a.detail.contains("Source: Amcache")));
    assert!(rows.iter().any(|a| a.category == "Installed program"));
    assert!(rows.iter().any(|a| a.category == "Autorun" && a.name == "OneDrive" && a.user == "AntiRenzik"));

    // OneDrive is installed but nobody ever signed in (checked by hand: the Personal account key has no UserEmail,
    // and global.ini has an empty cid).
    let od = find("Cloud storage", "OneDrive client");
    assert!(od.detail.contains("nobody signed in") && od.detail.contains("Version: 19.174.0902.0013") && od.detail.contains("Sync folder: C:\\Users\\AntiRenzik\\OneDrive"), "{}", od.detail);
    assert_eq!(od.user, "AntiRenzik");
    assert!(!rows.iter().any(|a| a.category == "Cloud storage" && a.detail.contains("E-mail:")));
}

/// ShellBags, MRU lists, MountedDevices and ShimCache on the laptop. The NTFS file references inside the shell
/// items (record + sequence) were compared with the image's own MFT records: all 15 distinct references
/// (C:\Windows, System32, config, Users, the user's folder, Downloads, Desktop\Pictures and its files) matched.
#[test]
fn laptop_explorer_activity() {
    let Some(rows) = rows() else { return };
    let find = |cat: &str, name: &str| rows.iter().find(|a| a.category == cat && a.name == name).unwrap_or_else(|| panic!("no {cat} row named {name}"));

    let config = find("Shellbag", "This PC\\C:\\Windows\\System32\\config");
    assert!(config.detail.contains("MFT entry: 3427 (sequence 1)"), "{}", config.detail);
    assert_eq!(config.user, "AntiRenzik");
    // A folder on a removable drive (a delegate item) keeps its drive letter; a FAT folder has no NTFS reference.
    assert!(rows.iter().any(|a| a.category == "Shellbag" && a.name == "E:\\MUSIC" && !a.detail.contains("MFT entry")));
    assert!(rows.iter().any(|a| a.category == "Shellbag" && a.name.starts_with("This PC\\Downloads\\takeout-")));

    // Open/Save dialog and recent documents; only the newest entry of a list carries the key's time.
    let note = rows.iter().find(|a| a.category == "MRU list" && a.name == "This PC\\Desktop\\In order to ensure that Renzik is treated properly (1).docx").unwrap();
    assert!(note.detail.contains("OpenSavePidlMRU") && note.detail.contains("MFT entry: 22961 (sequence 9)"), "{}", note.detail);
    assert!(rows.iter().any(|a| a.category == "MRU list" && a.detail.contains("LastVisitedPidlMRU") && a.detail.contains("Application: chrome.exe")));
    assert!(rows.iter().filter(|a| a.category == "MRU list" && a.detail.contains("RecentDocs") && !a.detail.contains("Extension")).all(|a| (a.detail.contains("Position: 1;") || a.detail.ends_with("Position: 1")) == a.time.is_some()));

    // The USB sticks again, now through MountedDevices and the user's MountPoints2.
    let usb = rows.iter().find(|a| a.category == "Mounted device" && a.name == "E:").unwrap();
    assert!(usb.detail.contains("USB serial (as in the USB device rows): E432151F"), "{}", usb.detail);
    assert!(rows.iter().any(|a| a.category == "Mounted device" && a.name == "C:" && a.detail.contains("GPT partition GUID {D75BBAF1-6F00-483C-A2A1-810349E009E9}")));
    assert!(rows.iter().any(|a| a.category == "Mounted device" && a.name.starts_with('{') && a.detail.contains("AFA27H33YD35000553") && a.user == "AntiRenzik"));

    // ShimCache: Windows 10 format, newest first.
    let shim: Vec<&Artifact> = rows.iter().filter(|a| a.category == "ShimCache").collect();
    assert!(shim.len() > 100, "{} shimcache rows", shim.len());
    assert!(shim.iter().all(|a| a.name != "(not read)"));
}
