//! Cloud-storage clients in a user's registry hive (NTUSER.DAT): OneDrive (client version, sync folder, and every
//! account it holds with e-mail, tenant and device id), and the presence of Dropbox and Google Drive. All rows
//! are category "Cloud storage". What a key holds is reported as found; "signed in" is only said when an account key
//! carries a user name or e-mail address, and "no account" only when the client's keys exist without one.

use crate::registry::{Hive, Key};
use crate::regviews::Out;

const CAT: &str = "Cloud storage";

fn s(k: &Key, name: &str) -> String {
    k.value(name).map(|v| v.as_string()).unwrap_or_default()
}

fn n(k: &Key, name: &str) -> String {
    k.value(name).and_then(|v| v.as_u64()).map(|x| x.to_string()).unwrap_or_default()
}

pub(crate) fn cloud_accounts(o: &mut Out, nt: &Hive, user: &str) {
    onedrive(o, nt, user);
    for (path, name) in [("Software\\Dropbox", "Dropbox"), ("Software\\Google\\DriveFS", "Google Drive"), ("Software\\Google\\Drive", "Google Drive (Backup and Sync)")] {
        if let Some(k) = nt.open(path) {
            let subs: Vec<String> = k.subkeys().iter().map(|x| x.name()).collect();
            o.add(
                CAT,
                format!("{name} has registry keys for this user"),
                &[("Subkeys", subs.join(", ")), ("Values", k.values().iter().map(|v| v.name.clone()).collect::<Vec<_>>().join(", "))],
                k.last_written_unix(),
                "key last written",
                user,
                format!("NTUSER.DAT\\{path}"),
            );
        }
    }
}

fn onedrive(o: &mut Out, nt: &Hive, user: &str) {
    let base = "Software\\Microsoft\\OneDrive";
    let Some(root) = nt.open(base) else { return };
    let mut signed_in = 0usize;
    let mut accounts = 0usize;
    if let Some(acc) = root.subkey("Accounts") {
        for a in acc.subkeys() {
            accounts += 1;
            let email = s(&a, "UserEmail");
            let uname = s(&a, "UserName");
            if !email.is_empty() || !uname.is_empty() {
                signed_in += 1;
            }
            let mut libs: Vec<String> = Vec::new();
            if let Some(t) = a.subkey("Tenants") {
                for tn in t.subkeys() {
                    for v in tn.values() {
                        libs.push(format!("{}: {}", tn.name(), v.name));
                    }
                }
            }
            let kind = if a.name().eq_ignore_ascii_case("personal") { "personal" } else { "work or school" };
            o.add(
                CAT,
                format!("OneDrive {kind} account ({})", a.name()),
                &[
                    ("E-mail", email),
                    ("User name", uname),
                    ("Display name", s(&a, "DisplayName")),
                    ("Sync folder", s(&a, "UserFolder")),
                    ("cid", s(&a, "cid")),
                    ("Tenant", s(&a, "ConfiguredTenantId")),
                    ("Tenant id", s(&a, "TenantId")),
                    ("SharePoint", s(&a, "ServiceEndpointUri")),
                    ("Device id", s(&a, "OneDriveDeviceId")),
                    ("Ever signed in", n(&a, "ClientEverSignedIn")),
                    ("Mounted libraries", libs.join(" | ")),
                ],
                a.last_written_unix(),
                "account key last written",
                user,
                format!("NTUSER.DAT\\{base}\\Accounts\\{}", a.name()),
            );
        }
    }
    // A bare key (the Default profile's template) says nothing about a client that ran.
    if accounts == 0 && s(&root, "Version").is_empty() && s(&root, "UserFolder").is_empty() {
        return;
    }
    let state = if signed_in > 0 {
        format!("{signed_in} account(s) signed in")
    } else if accounts > 0 {
        "account key present but no user name or e-mail: nobody signed in".to_string()
    } else {
        "no account key".to_string()
    };
    o.add(
        CAT,
        "OneDrive client",
        &[
            ("State", state),
            ("Version", s(&root, "Version")),
            ("Sync folder", s(&root, "UserFolder")),
            ("Program", s(&root, "OneDriveTrigger")),
            ("Installed under", s(&root, "CurrentVersionPath")),
        ],
        root.last_written_unix(),
        "key last written",
        user,
        format!("NTUSER.DAT\\{base}"),
    );
}
