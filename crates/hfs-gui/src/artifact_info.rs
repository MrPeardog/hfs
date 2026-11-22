//! Plain-language definitions of the artifact categories HFS lists (ShimCache, Shellbag, Jump List ...): what each one
//! is, where it lives, what it is good for and what it cannot prove. Any right-click menu can offer "What is this
//! artifact?" with [`menu`]; the window is drawn once per frame by [`show`].

use eframe::egui::{self, RichText};

pub struct Info {
    pub title: &'static str,
    pub what: &'static str,
    pub where_: &'static str,
    pub good_for: &'static str,
    pub caution: &'static str,
}

/// The definition for a category name or a tool name/CSV file name that stands for one (case-insensitive).
pub fn lookup(name: &str) -> Option<&'static Info> {
    let n = name.to_lowercase();
    let key = [
        // Specific names first: the first fragment found wins.
        ("amcache driver", "amcachedrv"),
        ("password policy", "passpol"),
        ("web form", "webform"),
        ("web saved login", "websaved"),
        ("saved login", "websaved"),
        ("ntfs log", "ntfslog"),
        ("logfile", "ntfslog"),
        ("keyword", "keyword"),
        ("carved", "carved"),
        ("imported", "imported"),
        ("email", "email"),
        ("failed-logons", "ev_failed"),
        ("events-logons", "ev_logons"),
        ("account-changes", "ev_acct"),
        ("remote-desktop", "ev_rdp"),
        ("events-services", "ev_services"),
        ("events-scheduled", "task"),
        ("powershell", "ev_ps"),
        ("process-creation", "ev_proc"),
        ("logs-cleared", "ev_cleared"),
        ("defender", "ev_defender"),
        ("events-usb", "usb"),
        ("usn-bursts", "usnburst"),
        ("timestamp-candidates", "stomp"),
        ("user-writable", "writable"),
        ("artifact-locations", "locations"),
        ("internet-history-by-user", "webhist"),
        ("03-web", "webhist"),
        ("all-changes", "vss"),
        ("findings", "findings"),
        ("triage-summary", "triagesum"),
        ("recmd", "registry"),
        ("shimcache", "shimcache"),
        ("appcompatcache", "shimcache"),
        ("amcache", "amcache"),
        ("bam", "bam"),
        ("userassist", "userassist"),
        ("prefetch", "prefetch"),
        ("pecmd", "prefetch"),
        ("program execution", "execution"),
        ("autorun", "autorun"),
        ("jump list", "jumplist"),
        ("jumplist", "jumplist"),
        ("jlecmd", "jumplist"),
        ("lnk", "lnk"),
        ("lecmd", "lnk"),
        ("mru", "mru"),
        ("shellbag", "shellbag"),
        ("sbecmd", "shellbag"),
        ("windows timeline", "timeline"),
        ("recycle", "recycle"),
        ("rbcmd", "recycle"),
        ("usb device", "usb"),
        ("mounted device", "mounted"),
        ("network interface", "netif"),
        ("network", "network"),
        ("local account", "account"),
        ("installed program", "installed"),
        ("thumbnail", "thumbs"),
        ("scheduled task", "task"),
        ("event log", "evtx"),
        ("evtx", "evtx"),
        ("web history", "webhist"),
        ("web download", "webdl"),
        ("web search", "websearch"),
        ("web cookie", "webcookie"),
        ("web bookmark", "webbm"),
        ("cloud storage", "cloud"),
        ("mftecmd", "mft"),
        ("$mft", "mft"),
        ("usn", "usn"),
        ("system", "system"),
    ]
    .iter()
    .find(|(frag, _)| n.contains(frag))
    .map(|(_, k)| *k)?;
    INFO.iter().find(|(k, _)| *k == key).map(|(_, i)| i)
}

/// The definitions named by the cells of a table row: a short cell that reads like a category name ("ShimCache", "Jump
/// List"). Paths, long text and file names are ignored so a folder called System32 does not match "System".
pub fn for_cells<'a>(cells: impl Iterator<Item = &'a str>) -> Vec<(&'a str, &'static Info)> {
    let mut out: Vec<(&str, &'static Info)> = Vec::new();
    for c in cells {
        let t = c.trim();
        if t.is_empty() || t.len() > 24 || t.chars().any(|c| c.is_ascii_digit()) || t.contains(['\\', '/', '.', ':', '$']) {
            continue;
        }
        if let Some(i) = lookup(t) {
            if !out.iter().any(|(_, o)| o.title == i.title) {
                out.push((t, i));
            }
        }
    }
    out
}

/// Add one "What is ...?" item for each of the definitions `for_cells` found. Returns how many were offered.
pub fn menu_for_cells<'a>(ui: &mut egui::Ui, cells: impl Iterator<Item = &'a str>) -> usize {
    let found = for_cells(cells);
    for (name, _) in &found {
        menu(ui, name);
    }
    found.len()
}

const INFO: &[(&str, Info)] = &[
    ("shimcache", Info {
        title: "ShimCache (AppCompatCache)",
        what: "A Windows list of executable files the system looked at for application-compatibility checks. Each entry has the file's full path, its last-modified time (from the file system, not the time it ran) and, on older Windows, an 'executed' flag.",
        where_: "SYSTEM registry hive: ControlSet001\\Control\\Session Manager\\AppCompatCache. It is written to the registry mainly at shutdown or restart.",
        good_for: "Showing that a program file existed on the machine and was seen by Windows, even if it has since been deleted. Good for finding tools and malware that were present, and for the order programs were encountered (newest first).",
        caution: "An entry does NOT prove the program ran: on Windows 10 and later, browsing a folder can add files. The time is the file's modified time, not the execution time. Pair it with Prefetch, Amcache or BAM before saying a program was executed.",
    }),
    ("amcache", Info {
        title: "Amcache",
        what: "A registry hive that records programs and drivers that were run or installed. Entries carry the file path, size, publisher, product name, a first-seen time, and usually the file's SHA-1 hash.",
        where_: "C:\\Windows\\AppCompat\\Programs\\Amcache.hve (a separate hive file).",
        good_for: "Identifying programs that were on the system, with a hash you can look up in known-file sets or threat intelligence, and an approximate time the file was first seen or installed.",
        caution: "Presence is strong evidence the file was on disk, but it is not by itself proof of execution for every entry type. The timestamps are about the entry (first seen / file modified), so read each column's meaning.",
    }),
    ("bam", Info {
        title: "BAM / DAM (Background Activity Moderator)",
        what: "A Windows 10 and later service that keeps, per user (by SID), the full path of each program it moderated and the last time it ran.",
        where_: "SYSTEM hive: ControlSet001\\Services\\bam\\State\\UserSettings (and dam\\...).",
        good_for: "A last-execution time tied to a specific user account. Useful to say who ran a program and when it last ran.",
        caution: "Only the most recent run is kept, entries are removed after a few days or at reboot in some versions, and it covers executables, not every kind of file. Time is UTC.",
    }),
    ("userassist", Info {
        title: "UserAssist",
        what: "Per-user counters of programs and shortcuts launched through Explorer (double-click, Start menu): run count, last run time and focus time. Names are stored ROT13-encoded; HFS decodes them.",
        where_: "NTUSER.DAT of each user: Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist.",
        good_for: "Showing that a particular user deliberately launched a program from the desktop, how many times and when last.",
        caution: "Programs started from a command line, script or service usually do not appear. Counts can be reset and entries can be cleaned by privacy tools.",
    }),
    ("prefetch", Info {
        title: "Prefetch",
        what: "Files Windows writes to speed up program start-up. Each .pf file names one executable and records its run count, the last (up to eight) run times, the folders and files it loaded, and the volume it ran from.",
        where_: "C:\\Windows\\Prefetch\\NAME-HASH.pf. Normally enabled on workstations, often disabled on servers and on SSD-only systems in some configurations.",
        good_for: "Strong proof that a program executed, how often, and when. The list of loaded files can reveal what the program touched, including files on removable or network drives.",
        caution: "Only the newest 128 (older Windows 1024) files are kept, so old activity is lost. The first-run time is approximated by the .pf file's creation time.",
    }),
    ("execution", Info {
        title: "Program execution",
        what: "Rows that show a program was run: Prefetch files, UserAssist, BAM, Amcache and similar sources gathered into one list.",
        where_: "Each row names its source in the Source column (a Prefetch file, a registry hive...).",
        good_for: "Answering 'what ran on this machine, as which user and when' from several independent sources at once.",
        caution: "Sources differ in how strongly they prove execution. Check the source of each row and confirm important points with a second source.",
    }),
    ("autorun", Info {
        title: "Autorun (persistence)",
        what: "Places Windows and programs can be told to start something automatically: Run and RunOnce keys, services, scheduled tasks, startup folders, Winlogon values and similar.",
        where_: "SOFTWARE, SYSTEM and NTUSER.DAT hives, the Startup folders and the Tasks folder.",
        good_for: "Finding how malware or a remote-access tool keeps itself running after a restart or logon. A short, unusual entry in a Run key is a classic lead.",
        caution: "Most entries are legitimate software. Judge by the path (user-writable folders such as AppData or Temp are suspicious), the signer and the first-seen date.",
    }),
    ("jumplist", Info {
        title: "Jump List",
        what: "The recent and pinned items shown when you right-click a program on the taskbar. Each file lists items the program opened, with the target path, times and sometimes the volume and computer name.",
        where_: "%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations and CustomDestinations (.automaticDestinations-ms / .customDestinations-ms).",
        good_for: "Showing which files a user opened with which program, including files on USB or network drives that are no longer attached. The AppID in the file name identifies the program.",
        caution: "Entries record that the item was opened through that program, not what was done to it. The list is per user and per program and can be cleared.",
    }),
    ("lnk", Info {
        title: "LNK (shortcut) file",
        what: "A Windows shortcut. Windows makes one automatically when a user opens a file or folder. It stores the target's path, size and timestamps, the volume (type, label, serial number) and often the machine name.",
        where_: "%APPDATA%\\Microsoft\\Windows\\Recent, the Desktop, the Start menu and Office 'Recent' folders.",
        good_for: "Proving a user opened a specific file, even one that is now deleted or was on removable media (the volume serial ties it to a device). The LNK's own created time is roughly the first time the target was opened.",
        caution: "Shortcuts can also be created by hand or sent in by an attacker; check who made the LNK before treating it as proof of what that user opened.",
    }),
    ("mru", Info {
        title: "MRU list (Most Recently Used)",
        what: "Registry lists of recent things a user did: files opened or saved in dialogs (OpenSavePidlMRU), commands typed in Run (RunMRU), documents opened by Office and other programs, and similar.",
        where_: "NTUSER.DAT of each user (Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\...).",
        good_for: "Showing what a user opened, saved or ran, in order of use, even after the file is gone. The key's last-written time dates the most recent item.",
        caution: "Only the key as a whole has a time, so older items in a list cannot be dated individually. Lists are capped and can be cleared.",
    }),
    ("shellbag", Info {
        title: "Shellbags",
        what: "Explorer's memory of how each folder window was viewed (size, sort, icon view). To do this it records the folder path, so it keeps a trail of folders a user browsed.",
        where_: "NTUSER.DAT and UsrClass.dat of each user: ...\\Shell\\BagMRU and Bags.",
        good_for: "Proving a user opened or browsed a folder, including folders on USB drives, network shares and encrypted containers, even after they are deleted or unmounted.",
        caution: "Shows the folder was browsed, not which files in it were opened. Timestamps are the folder's recorded times and the key's last write; read the columns carefully.",
    }),
    ("timeline", Info {
        title: "Windows Timeline (Activities cache)",
        what: "A database of user activity Windows 10 kept for the Timeline / Task View feature: apps used, documents opened and web pages visited, with start and end times and duration.",
        where_: "%LOCALAPPDATA%\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db (SQLite).",
        good_for: "A detailed picture of what a user did and for how long, often covering days or weeks and sometimes several devices.",
        caution: "Only present when the feature was on; Microsoft removed it in Windows 11. Not every activity is stored.",
    }),
    ("recycle", Info {
        title: "Recycle Bin",
        what: "When a user deletes a file normally, Windows moves it into $Recycle.Bin with a renamed copy ($R file) and a small info file ($I file) holding the original path, size and deletion time.",
        where_: "C:\\$Recycle.Bin\\<user SID>\\ on each volume.",
        good_for: "Showing what was deleted, from where, when, and by which user (the SID folder). The $R file is the recoverable content.",
        caution: "Files deleted with Shift+Delete, from the command line, or from removable drives skip the Recycle Bin. Emptying it removes the entries.",
    }),
    ("usb", Info {
        title: "USB device",
        what: "Records Windows keeps about every USB storage device ever connected: make, model, serial number, and first / last connection times.",
        where_: "SYSTEM hive (USBSTOR, USB, MountedDevices), SOFTWARE (Windows Portable Devices) and setupapi.dev.log.",
        good_for: "Showing a particular device was attached, when, and (by linking with the user's MountPoints2 key) by which user. The serial number identifies the physical device.",
        caution: "Shows connection, not that files were copied. Combine with LNK files, Jump Lists and Shellbags to see what was accessed on it.",
    }),
    ("mounted", Info {
        title: "Mounted device",
        what: "The drive letters and volumes Windows has assigned over time, linked to disk signatures or device identifiers.",
        where_: "SYSTEM hive: MountedDevices.",
        good_for: "Tying a drive letter in a path (for example E:\\) to a specific disk or USB device, to explain where a file really was.",
        caution: "Only the latest assignment of a letter is kept, so a letter may have been used by different devices at different times.",
    }),
    ("netif", Info {
        title: "Network interface",
        what: "Settings of each network adapter: IP address or DHCP lease, gateway, DNS servers and the network it last joined.",
        where_: "SYSTEM hive: Services\\Tcpip\\Parameters\\Interfaces, and SOFTWARE NetworkList.",
        good_for: "Placing the computer on a particular network (office, home, public Wi-Fi) and finding the address it used.",
        caution: "Addresses are the last ones used. Dates of connection are limited.",
    }),
    ("network", Info {
        title: "Network (profiles and connections)",
        what: "Networks the computer has joined: the profile name (often the Wi-Fi name), type, and first and last connected times.",
        where_: "SOFTWARE hive: Microsoft\\Windows NT\\CurrentVersion\\NetworkList.",
        good_for: "Showing where a laptop has been (Wi-Fi networks) and when it first and last connected.",
        caution: "Times in this key are in local time stored as raw date values; check the time zone shown in HFS.",
    }),
    ("account", Info {
        title: "Local account",
        what: "User accounts held in the SAM hive: name, SID, last logon, last password change, logon count, and whether a password is set or the account is disabled.",
        where_: "SAM hive (C:\\Windows\\System32\\config\\SAM), together with SOFTWARE ProfileList.",
        good_for: "Knowing who could log on, which accounts were used recently, and any account created near the time of an incident.",
        caution: "Domain accounts are not in the local SAM. Logon counts and times only reflect local logons.",
    }),
    ("installed", Info {
        title: "Installed program",
        what: "Software registered with Windows Add/Remove Programs: name, version, publisher, install date and install folder.",
        where_: "SOFTWARE hive Uninstall keys (and each user's NTUSER.DAT for per-user installs).",
        good_for: "An inventory of the software present, including remote-access, wiping and encryption tools, and when each was installed.",
        caution: "Portable programs and malware usually do not register here. The install date may be just a date with no time.",
    }),
    ("thumbs", Info {
        title: "Thumbnail cache",
        what: "Windows stores small pictures of images, videos and documents it has shown in Explorer. The cache can keep a thumbnail after the original is deleted.",
        where_: "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db (and Thumbs.db in older folders).",
        good_for: "Showing that an image existed and was viewed in a folder window, even when the file itself is gone.",
        caution: "A thumbnail alone often does not give the original file name or path; HFS matches it where it can.",
    }),
    ("task", Info {
        title: "Scheduled task",
        what: "A job set to run a program at a time or event. Each task is an XML file giving its trigger, the program and arguments, and the account it runs as.",
        where_: "C:\\Windows\\System32\\Tasks and the TaskCache keys in the SOFTWARE hive.",
        good_for: "Persistence and delayed execution: attackers often use tasks to restart a tool or run a script on a schedule.",
        caution: "Windows and many applications create tasks of their own. Look at the command, the creator and the creation time.",
    }),
    ("evtx", Info {
        title: "Event log",
        what: "Windows event logs (.evtx): records of logons, service changes, program installs, PowerShell and many other events, each with an Event ID, time and details.",
        where_: "C:\\Windows\\System32\\winevt\\Logs.",
        good_for: "Building a time-ordered account of logons (4624/4625), account changes, service installs (7045), log clearing (1102) and more.",
        caution: "Logs roll over and can be cleared. Auditing settings decide which events exist at all.",
    }),
    ("webhist", Info {
        title: "Web history",
        what: "Pages a browser recorded as visited: address, title, visit time and visit count, per browser profile.",
        where_: "The browser's profile folder (Chrome and Edge History, Firefox places.sqlite) under each user's AppData.",
        good_for: "Showing what a user looked at and when, including search terms in the address, and leads to downloads and accounts.",
        caution: "Private browsing leaves no history. A visit shows a page was loaded, not who was at the keyboard.",
    }),
    ("webdl", Info {
        title: "Web download",
        what: "Files a browser downloaded: source address, where it was saved, size and start / end times.",
        where_: "The browser's History database (downloads table).",
        good_for: "Showing where a file came from and when it arrived, which links it to the file's presence in the File System.",
        caution: "The file may since have been moved or deleted. The record does not prove it was opened.",
    }),
    ("websearch", Info {
        title: "Web search",
        what: "Search terms a user typed into a browser or a search engine, taken from the browser's search records and from search addresses in the history.",
        where_: "The browser's History database.",
        good_for: "Showing intent or knowledge at a given time.",
        caution: "A search shows what was typed, not why. Auto-complete and shared computers can mislead.",
    }),
    ("webcookie", Info {
        title: "Web cookie",
        what: "Small data a website stored in the browser: site, name, creation and last-access times.",
        where_: "The browser's Cookies database in the user's profile.",
        good_for: "Showing that a site was visited and was used while signed in, even if history was cleared.",
        caution: "Cookie values are often protected. A cookie can be set by third-party content on a page the user never chose to open.",
    }),
    ("webbm", Info {
        title: "Web bookmark",
        what: "Pages a user saved as bookmarks or favourites, with the date added.",
        where_: "The browser's profile folder (Chrome Bookmarks file, Firefox places.sqlite).",
        good_for: "Showing sites a user cared enough to save, and when.",
        caution: "Bookmarks can be imported or synced from another device.",
    }),
    ("cloud", Info {
        title: "Cloud storage",
        what: "Traces of OneDrive, Dropbox, Google Drive and similar sync clients: accounts, synced folders and file lists.",
        where_: "The client's database and settings in the user's AppData, and the sync folder itself.",
        good_for: "Showing that data could have left the machine, which account was used, and which files were synced.",
        caution: "A synced file is not proof it was shared. Check the client's own logs for uploads and sharing.",
    }),
    ("mft", Info {
        title: "$MFT (Master File Table)",
        what: "NTFS's table of every file and folder: name, size, parent folder and four timestamps (created, modified, MFT-changed, accessed) in two attributes, $STANDARD_INFORMATION and $FILE_NAME.",
        where_: "The $MFT file at the root of an NTFS volume.",
        good_for: "Finding files (including deleted ones whose entry is not yet reused) and spotting time-stomping, where $STANDARD_INFORMATION times are older than the $FILE_NAME times.",
        caution: "Entries are reused and timestamps are changed by normal activity. A mismatch is a lead, not proof.",
    }),
    ("usn", Info {
        title: "USN change journal",
        what: "An NTFS log of changes to files and folders: creates, deletes, renames, writes and more, with the file name and a time.",
        where_: "$Extend\\$UsnJrnl:$J on each NTFS volume.",
        good_for: "A time-ordered record of file activity, including files that no longer exist (what was created, renamed or deleted).",
        caution: "The journal is a fixed size and wraps, so only recent changes remain. It shows that a change happened, not who made it.",
    }),
    ("system", Info {
        title: "System information",
        what: "General facts about the installed Windows: version, install date, computer name, time zone, last shutdown time and similar settings.",
        where_: "SOFTWARE and SYSTEM registry hives.",
        good_for: "Orienting the whole case: which Windows, when it was installed, and the time zone that applies to every other time.",
        caution: "Settings can be changed after the events you care about. Check dates against other evidence.",
    }),
    ("amcachedrv", Info {
        title: "Amcache driver",
        what: "Drivers recorded in the Amcache hive: driver file name and path, version, signer, whether it is signed, and a first-seen time.",
        where_: "C:\\Windows\\AppCompat\\Programs\\Amcache.hve (InventoryDriverBinary).",
        good_for: "Spotting unsigned or unusual drivers, including rootkits and vulnerable drivers loaded to disable security tools (BYOVD), and seeing when a driver first appeared.",
        caution: "Almost every entry is a normal Windows or hardware driver. Focus on unsigned drivers, odd paths and recent first-seen times.",
    }),
    ("passpol", Info {
        title: "Password policy",
        what: "The local password rules from the SAM hive: minimum length, maximum and minimum age, history and lockout settings.",
        where_: "SAM hive (Domains\\Account).",
        good_for: "Judging how easily a local account could be guessed or brute-forced, and whether the policy was weakened.",
        caution: "Only local policy is here. A domain policy (Group Policy) can override it on a domain-joined machine.",
    }),
    ("webform", Info {
        title: "Web form entry",
        what: "Text a user typed into web forms (names, addresses, search boxes, user names) that the browser saved for autofill.",
        where_: "The browser profile (Chrome and Edge Web Data, Firefox formhistory.sqlite).",
        good_for: "Showing what a user typed into a site, including e-mail addresses, names and account names, with use counts and dates.",
        caution: "It records what the browser offered to remember, not every keystroke. Autofill may include entries imported from another device.",
    }),
    ("websaved", Info {
        title: "Web saved login",
        what: "Sites and user names for which the browser saved a password. HFS lists the site and user name; it does not recover passwords.",
        where_: "The browser profile (Chrome and Edge Login Data, Firefox logins.json).",
        good_for: "Showing which accounts a user had on which sites, and when each login was created and last used.",
        caution: "A saved login proves the user stored it, not that the person using it now is the owner. Treat as sensitive data.",
    }),
    ("ntfslog", Info {
        title: "NTFS $LogFile",
        what: "NTFS's transaction log. It records recent low-level changes to the file system (file creates, deletes, renames and timestamp changes) so the volume can be repaired after a crash.",
        where_: "The $LogFile file at the root of an NTFS volume.",
        good_for: "Seeing very recent file activity that the USN journal or MFT may no longer show, and catching time-stomping that rewrote timestamps.",
        caution: "It is small and rolls over within minutes to hours on a busy system, so it covers only the most recent activity before the image was taken.",
    }),
    ("keyword", Info {
        title: "Keyword search hit",
        what: "A place where a word or phrase you searched for was found in a file, with the file and the text around the hit.",
        where_: "Made by HFS when you run a keyword search or build the index.",
        good_for: "Finding files that mention a name, account number or phrase, including in unallocated areas when those were searched.",
        caution: "A hit shows the text is there, not that it matters. Check the context, and remember a word may be stored in another encoding or hidden inside a compressed file.",
    }),
    ("carved", Info {
        title: "Carved file",
        what: "A file recovered by looking for its file-type signature in unallocated space or raw data, without help from the file system.",
        where_: "Made by HFS when you run Carve.",
        good_for: "Recovering deleted files whose directory entry is gone.",
        caution: "Carved files have no name, path or times of their own, and may be partial or fragmented. Say so when reporting them.",
    }),
    ("imported", Info {
        title: "Imported tool CSV",
        what: "Rows from another tool's CSV that you added to the Timeline from Tool Results, using the time column you picked.",
        where_: "The CSV you imported; it is kept inside the case.",
        good_for: "Putting another tool's results on the same time line as everything else.",
        caution: "Times are only as good as the column and time zone you chose. Check them against the original tool output.",
    }),
    ("email", Info {
        title: "Email",
        what: "Messages read from mail files (PST, OST, MBOX, EML and similar): sender, recipients, subject, date, body and attachments.",
        where_: "Outlook data files under each user's profile, Thunderbird profiles, or loose .eml files.",
        good_for: "Showing who communicated with whom and when, and what was attached.",
        caution: "Date headers are set by the sending program and can be wrong or forged. Deleted messages may remain in the file; check the folder.",
    }),
    ("ev_logons", Info {
        title: "Logons (Event 4624)",
        what: "Successful logons from the Security log, with the account, the logon type and the source address.",
        where_: "Security.evtx.",
        good_for: "Who logged on and how: type 2 at the keyboard, 3 over the network, 10 by Remote Desktop. Also finds logons at odd hours or from unexpected addresses.",
        caution: "Very many are system and service logons. Filter by type and account. If auditing was off, nothing is recorded.",
    }),
    ("ev_failed", Info {
        title: "Failed logons (Event 4625)",
        what: "Logon attempts that failed, with the account tried, the reason and the source address.",
        where_: "Security.evtx.",
        good_for: "Detecting password guessing and brute force (many failures from one address or against one account), especially when followed by a success.",
        caution: "Users mistype passwords. Look for patterns, not single events.",
    }),
    ("ev_acct", Info {
        title: "Account changes",
        what: "Events for accounts being created, enabled, disabled, deleted, added to groups or having passwords reset or changed.",
        where_: "Security.evtx (for example 4720, 4722, 4724, 4726, 4732).",
        good_for: "Finding a new local administrator or a backdoor account created during an incident, and who made the change.",
        caution: "Routine administration produces these too. Compare the time with the other findings.",
    }),
    ("ev_rdp", Info {
        title: "Remote Desktop",
        what: "Events showing Remote Desktop sessions connecting, disconnecting and reconnecting, with the user and the client address.",
        where_: "Security.evtx (logon type 10 and 7), TerminalServices-RemoteConnectionManager and LocalSessionManager logs.",
        good_for: "Showing that someone connected remotely, from where, and for how long.",
        caution: "An address may be a gateway or VPN. A session shows access, not what was done during it.",
    }),
    ("ev_services", Info {
        title: "Services (Event 7045 and others)",
        what: "Services installed, started, stopped, crashed or reconfigured.",
        where_: "System.evtx (Service Control Manager).",
        good_for: "Spotting a new service created to run malware or a remote-access tool (7045), and services that crash.",
        caution: "Installers add services all the time. Check the service name, path and who created it.",
    }),
    ("ev_ps", Info {
        title: "PowerShell",
        what: "Events recording PowerShell use: engine start, script block text, and module logging.",
        where_: "Microsoft-Windows-PowerShell/Operational.evtx and Windows PowerShell.evtx (for example 4104, 4103, 400).",
        good_for: "Seeing the commands and scripts that ran, including encoded and downloaded ones.",
        caution: "Script block logging must be enabled for the text to exist. Administrators use PowerShell legitimately.",
    }),
    ("ev_proc", Info {
        title: "Process creation (Event 4688)",
        what: "Each program started, with the account and, if enabled, the full command line and parent process.",
        where_: "Security.evtx.",
        good_for: "A precise record of what ran and with which arguments, such as command shells started from Office or a browser.",
        caution: "Only exists if process-creation auditing was turned on. Command-line capture is a separate setting.",
    }),
    ("ev_cleared", Info {
        title: "Logs cleared",
        what: "Events showing an event log was cleared: Security 1102 and System 104.",
        where_: "Security.evtx and System.evtx.",
        good_for: "Evidence that someone tried to remove traces. The event records the account that cleared the log and the time.",
        caution: "Administrators sometimes clear logs for housekeeping. The time and account matter.",
    }),
    ("ev_defender", Info {
        title: "Windows Defender",
        what: "Defender events: detections, quarantines, protection turned off and exclusions added.",
        where_: "Microsoft-Windows-Windows Defender/Operational.evtx.",
        good_for: "Seeing what was detected and when, and whether security protection was disabled or an exclusion folder was added to hide a tool.",
        caution: "A detection shows what Defender saw, and a removal may have succeeded or failed. Check the action taken.",
    }),
    ("usnburst", Info {
        title: "USN bursts",
        what: "Short periods with an unusually large number of file changes in the USN journal.",
        where_: "$UsnJrnl on NTFS volumes.",
        good_for: "Locating mass copying, deletion, encryption (ransomware) or installation, since they leave a spike of activity.",
        caution: "Updates, backups and installs also cause bursts. Look at which files and folders were involved.",
    }),
    ("stomp", Info {
        title: "Timestamp candidates (time-stomping)",
        what: "Files whose recorded times look altered: for example $STANDARD_INFORMATION older than $FILE_NAME, or times with zero fractions of a second.",
        where_: "The $MFT.",
        good_for: "Finding files whose dates were changed to blend in, which is a common way to hide a tool.",
        caution: "Copies, restores and some installers produce the same pattern. These are leads to check, not proof.",
    }),
    ("writable", Info {
        title: "Programs in user-writable places",
        what: "Executable files found in folders any user can write to (Temp, Downloads, AppData, Public, ProgramData).",
        where_: "The file system listing.",
        good_for: "A quick list of what malware and unapproved tools often look like, since normal software installs under Program Files.",
        caution: "Many legitimate programs, such as updaters and portable tools, live in these folders. Check names, signers and times.",
    }),
    ("locations", Info {
        title: "Artifact locations",
        what: "A list of where on the evidence each kind of artifact was found: the hive, log or database file for each.",
        where_: "Made by HFS during triage.",
        good_for: "Showing a reviewer which files were read and where they are, so each result can be checked in another tool.",
        caution: "It lists locations only; it says nothing about what is inside the files.",
    }),
    ("vss", Info {
        title: "Volume Shadow Copy comparison",
        what: "The differences found between a volume and its earlier Volume Shadow Copy snapshot, or between two volumes: added, deleted, changed and renamed files.",
        where_: "Made by HFS from the volume's files and the snapshot's files.",
        good_for: "Showing what changed between two moments in time, including files that were later deleted.",
        caution: "It only goes back to the oldest snapshot. Hash both sides if you need to tell changed contents from changed times.",
    }),
    ("findings", Info {
        title: "Findings",
        what: "HFS's list of things worth a look, ranked High, Medium and Info, each with the area and where to look next.",
        where_: "Made by HFS triage from the other tables.",
        good_for: "Deciding where to start. Go to evidence opens the row each finding is about.",
        caution: "Findings are pointers, not conclusions. Confirm each against the underlying evidence before reporting it.",
    }),
    ("triagesum", Info {
        title: "Triage summary",
        what: "What a triage run read and produced: counts for each area and the output files written.",
        where_: "Made by HFS triage.",
        good_for: "Checking that every area was read, and finding which files hold the detail.",
        caution: "An area with zero rows may mean nothing was found, or that the source was missing or could not be read. Check the notes.",
    }),
    ("registry", Info {
        title: "Registry (RECmd output)",
        what: "Values pulled from registry hives by Registry Explorer's command-line tool using a batch file of keys to read.",
        where_: "SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT and UsrClass.dat hives.",
        good_for: "Reading many settings at once: autoruns, USB devices, recent files, installed software and more.",
        caution: "The key's last-written time is the time anything under it last changed, not when a given value was set.",
    }),
];

/// The definition being shown (the name it was asked for by), if any.
static OPEN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Add "What is this artifact?" to a context menu for a category, tool or file name. Does nothing when there is no
/// definition for it. Returns true when the item was offered (so a caller can place a separator).
pub fn menu(ui: &mut egui::Ui, name: &str) -> bool {
    let Some(info) = lookup(name) else { return false };
    if ui.button(format!("What is {}?", info.title)).on_hover_text("A definition: what this artifact is, where it comes from and what it is good for").clicked() {
        if let Ok(mut o) = OPEN.lock() {
            *o = Some(name.to_string());
        }
        ui.ctx().request_repaint();
        ui.close();
    }
    true
}

/// Draw the definition window when one was asked for. Call once per frame.
pub fn show(ctx: &egui::Context) {
    let Some(name) = OPEN.lock().ok().and_then(|o| o.clone()) else { return };
    let Some(info) = lookup(&name) else {
        if let Ok(mut o) = OPEN.lock() {
            *o = None;
        }
        return;
    };
    let mut open = true;
    egui::Window::new(RichText::new(info.title).strong()).open(&mut open).default_width(520.0).collapsible(false).show(ctx, |ui| {
        egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
            for (head, text) in [("WHAT IT IS", info.what), ("WHERE IT COMES FROM", info.where_), ("WHAT IT IS GOOD FOR", info.good_for), ("KEEP IN MIND", info.caution)] {
                ui.label(RichText::new(head).strong().small());
                ui.label(text);
                ui.add_space(6.0);
            }
        });
    });
    if !open {
        if let Ok(mut o) = OPEN.lock() {
            *o = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_tools_and_files_find_their_definition() {
        assert_eq!(lookup("ShimCache").unwrap().title, "ShimCache (AppCompatCache)");
        assert_eq!(lookup("AppCompatCacheParser").unwrap().title, "ShimCache (AppCompatCache)");
        assert_eq!(lookup("Network interface").unwrap().title, "Network interface");
        assert_eq!(lookup("Web history").unwrap().title, "Web history");
        assert!(lookup("Tool result").is_none() && lookup("Accounts").is_none());
        assert!(INFO.iter().all(|(_, i)| !i.what.is_empty() && !i.where_.is_empty() && !i.good_for.is_empty() && !i.caution.is_empty()));
    }
}

#[cfg(test)]
mod cell_tests {
    use super::*;

    #[test]
    fn only_category_like_cells_give_a_definition() {
        let row = ["ShimCache", r"C:\Windows\System32\cmd.exe", "System32", "2026-01-01 10:00:00", "Jump List", "LECmd output.csv"];
        let t: Vec<&str> = for_cells(row.iter().copied()).iter().map(|(_, i)| i.title).collect();
        assert_eq!(t, vec!["ShimCache (AppCompatCache)", "Jump List"]);
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    /// Every category HFS writes to the artifacts table, every tool it runs and every triage sheet has a definition.
    #[test]
    fn every_category_tool_and_triage_sheet_has_a_definition() {
        let categories = [
            "System", "Installed program", "Autorun", "USB device", "Mounted device", "Network", "Network interface", "Program execution", "Password policy", "Local account", "Amcache driver", "ShimCache", "MRU list", "Shellbag", "Cloud storage", "Prefetch", "Jump List", "LNK file", "Recycle Bin", "Scheduled task", "Thumbnail cache", "Windows Timeline", "Event log", "NTFS log", "Web history", "Web download", "Web search", "Web cookie", "Web bookmark", "Web form entry", "Web saved login", "Keyword search", "Carved file", "Imported (tool CSV)", "Email",
        ];
        let tools = ["PECmd", "MFTECmd", "JLECmd", "LECmd", "RBCmd", "EvtxECmd", "AmcacheParser", "AppCompatCacheParser", "SBECmd", "RECmd"];
        let sheets = [
            "00-triage-summary.csv", "01-findings.csv", "01-findings-general-order.csv", "01-all-changes.csv", "03-web.csv", "30-events-logons.csv", "31-events-failed-logons.csv", "32-events-account-changes.csv", "33-events-remote-desktop.csv", "34-events-services.csv", "35-events-scheduled-tasks.csv", "36-events-powershell.csv", "37-events-process-creation.csv", "38-events-logs-cleared.csv", "39-events-defender.csv", "40-events-usb.csv", "50-files-programs-in-user-writable-places.csv", "51-usn-bursts.csv", "52-timestamp-candidates.csv", "60-artifact-locations.csv", "70-internet-history-by-user.csv",
        ];
        for n in categories.iter().chain(&tools).chain(&sheets) {
            assert!(lookup(n).is_some(), "no definition for {n}");
        }
        // Specific names must not be swallowed by a general one.
        assert_eq!(lookup("Amcache driver").unwrap().title, "Amcache driver");
        assert_eq!(lookup("Web saved login").unwrap().title, "Web saved login");
        assert_eq!(lookup("31-events-failed-logons.csv").unwrap().title, "Failed logons (Event 4625)");
        assert_eq!(lookup("40-events-usb.csv").unwrap().title, "USB device");
    }
}
