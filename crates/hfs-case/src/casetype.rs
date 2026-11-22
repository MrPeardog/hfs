//! Case types: what kind of matter the examiner is working on, and what that changes in triage.
//!
//! The examiner picks one or more types from a fixed list (or none: "General"). Triage then
//!  * adds findings for evidence typical of that kind of matter (indicators, below), marked "Targeted";
//!  * lists targeted findings first within their severity, and adds a Relevance column.
//!
//! **Nothing is ever hidden.** Every finding that a General run would show is still shown, in the same row set; the
//! type only adds rows and changes the order. A copy in General order is written next to the targeted one, the case
//! type and the profile version are written to the audit log and the run record, and the indicators are pointers
//! for the examiner (names and places to look at), not conclusions.
//!
//! The indicators are data (`INDICATORS`), so a type is a list of rows rather than code. HFS can also suggest types
//! from what the case holds (`suggest`): a type is suggested when the weights of its indicators that were found add up
//! to `SUGGEST_AT` and there is one strong indicator (weight 3) or two different moderate ones (weight 2 or more),
//! because the weak signals (mail files, webmail, social sites, a torrent file) and a single moderate one (one Tor
//! search) are common in any case; the examiner decides.

use std::collections::BTreeMap;

use rusqlite::params_from_iter;

use crate::{Case, Result};

/// Version of the indicator lists; written with every triage run so a result can be traced to the rules that made it.
pub const PROFILE_VERSION: u32 = 1;

/// A type is suggested when the weights of the indicators found for it add up to this (and one is strong).
pub const SUGGEST_AT: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CaseType {
    SoftwarePiracy,
    EmailHarassment,
}

/// Every type, in the order the pick list shows them. (General is "no type chosen".)
pub const ALL: &[CaseType] = &[CaseType::SoftwarePiracy, CaseType::EmailHarassment];

impl CaseType {
    /// Stable name used in the case file, the command line and the run record.
    pub fn key(self) -> &'static str {
        match self {
            CaseType::SoftwarePiracy => "software-piracy",
            CaseType::EmailHarassment => "email-harassment",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CaseType::SoftwarePiracy => "Software piracy",
            CaseType::EmailHarassment => "Email harassment",
        }
    }

    /// One line shown under the choice.
    pub fn blurb(self) -> &'static str {
        match self {
            CaseType::SoftwarePiracy => "Cracks, key generators and activators, torrent and peer-to-peer clients, and their traces.",
            CaseType::EmailHarassment => "Email accounts and data, webmail, burner and spoofing services, messaging apps, and anonymity tools.",
        }
    }

    /// Accepts the key, the label and a short form ("piracy", "harassment"), in any case.
    pub fn from_name(s: &str) -> Option<CaseType> {
        let s = s.trim().to_lowercase().replace(['_', ' '], "-");
        match s.as_str() {
            "software-piracy" | "piracy" => Some(CaseType::SoftwarePiracy),
            "email-harassment" | "harassment" => Some(CaseType::EmailHarassment),
            _ => None,
        }
    }
}

/// "software-piracy,email-harassment", "general" or "" (no type): the types named, or the first name that is not one.
pub fn parse_list(s: &str) -> std::result::Result<Vec<CaseType>, String> {
    let mut out = Vec::new();
    for part in s.split([',', ';']) {
        let p = part.trim();
        if p.is_empty() || p.eq_ignore_ascii_case("general") || p.eq_ignore_ascii_case("none") {
            continue;
        }
        let t = CaseType::from_name(p).ok_or_else(|| format!("\"{p}\" is not a case type (choose from: {}, or general)", ALL.iter().map(|t| t.key()).collect::<Vec<_>>().join(", ")))?;
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out.sort();
    Ok(out)
}

pub fn keys(types: &[CaseType]) -> String {
    types.iter().map(|t| t.key()).collect::<Vec<_>>().join(",")
}

pub fn labels(types: &[CaseType]) -> String {
    if types.is_empty() {
        "General".into()
    } else {
        types.iter().map(|t| t.label()).collect::<Vec<_>>().join(" + ")
    }
}

/// The types chosen for this case (empty = General).
pub fn selected(case: &Case) -> Result<Vec<CaseType>> {
    let v = case.meta("case_types")?.unwrap_or_default();
    Ok(parse_list(&v).unwrap_or_default())
}

/// Choose the case types (empty = General). Recorded in the audit log.
pub fn set_selected(case: &Case, types: &[CaseType]) -> Result<()> {
    let mut t = types.to_vec();
    t.sort();
    t.dedup();
    case.set_meta("case_types", &keys(&t))?;
    case.log("case-type", &format!("case type set to {} (indicator list version {PROFILE_VERSION})", labels(&t)))
}

/// Where an indicator looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// The file listing (names, or whole paths when `path` is set).
    File,
    /// Artifact rows: category, name and detail.
    Artifact,
}

/// One kind of evidence typical of a case type.
#[derive(Debug)]
pub struct Indicator {
    pub ty: CaseType,
    pub id: &'static str,
    pub area: &'static str,
    pub severity: &'static str,
    /// How much this alone counts towards suggesting the type (1 weak, 3 strong).
    pub weight: u8,
    pub what: &'static str,
    pub look: Look,
    /// Files: match the whole path, not only the name.
    pub path: bool,
    /// Files: only deleted entries.
    pub deleted_only: bool,
    /// Artifacts: lowercase pieces of the category name, any of which must be in it (empty: any category).
    pub categories: &'static [&'static str],
    /// Lowercase pieces of text, any of which matches. A leading `$` means "ends with" (files only).
    pub patterns: &'static [&'static str],
    /// Lowercase pieces that rule a row out even when a pattern matches: of the path (files, with `/` between folders)
    /// or of the name and detail (artifacts). Windows' own files and tools (`ssh-keygen`, `ActivatorPolicy`) live here.
    pub ignore: &'static [&'static str],
    /// Shown as "Where to look"; starts with "Case type" so a finding can be told from the general ones.
    pub source: &'static str,
}

const NONE: &[&str] = &[];

pub static INDICATORS: &[Indicator] = &[
    // ---- software piracy ----
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-keygen-files",
        area: "Piracy indicators",
        severity: "Medium",
        weight: 3,
        what: "Files named like key generators, cracks or activators",
        look: Look::File,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["keygen", "key gen", "key-gen", "kmspico", "kmsauto", "kms-auto", "activator", "patcher", "crack.exe", "crack.dll", "_crack", "-crack", " crack", "crack-", "crack_", "warez", "x-force", "xforce"],
        ignore: &["windows/winsxs/", "windows/system32/", "windows/syswow64/", "windows/servicing/", "windows/softwaredistribution/", "windows/installer/", "ssh-keygen", "activatorpolicy"],
        source: "Case type (software piracy): file names",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-release-groups",
        area: "Piracy indicators",
        severity: "Medium",
        weight: 2,
        what: "Folders or files named after well-known release groups or repackers",
        look: Look::File,
        path: true,
        deleted_only: false,
        categories: NONE,
        patterns: &["skidrow", "fitgirl", "dodi repack", "razor1911", "/codex/", "-codex", "_codex", "cracked by", "repack by"],
        ignore: NONE,
        source: "Case type (software piracy): file paths",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-nfo",
        area: "Piracy indicators",
        severity: "Info",
        weight: 1,
        what: "Release information files (.nfo)",
        look: Look::File,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["$.nfo"],
        ignore: NONE,
        source: "Case type (software piracy): file names",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-torrent-files",
        area: "Piracy indicators",
        severity: "Info",
        weight: 1,
        what: "Torrent files (.torrent)",
        look: Look::File,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["$.torrent"],
        ignore: NONE,
        source: "Case type (software piracy): file names",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-p2p-clients",
        area: "Piracy indicators",
        severity: "Medium",
        weight: 2,
        what: "Peer-to-peer or torrent client traces (installed, run or set to start)",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["utorrent", "bittorrent", "qbittorrent", "vuze", "bitcomet", "deluge", "frostwire", "limewire", "emule", "shareaza", "tixati", "soulseek"],
        ignore: NONE,
        source: "Case type (software piracy): artifacts",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-torrent-sites",
        area: "Piracy indicators",
        severity: "Info",
        weight: 1,
        what: "Visits to well-known torrent index sites",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: &["web"],
        patterns: &["thepiratebay", "1337x", "rarbg", "nyaa.si", "rutracker", "limetorrents", "torrentz", "kickass"],
        ignore: NONE,
        source: "Case type (software piracy): web history",
    },
    Indicator {
        ty: CaseType::SoftwarePiracy,
        id: "pir-activation-tools-ran",
        area: "Piracy indicators",
        severity: "Medium",
        weight: 3,
        what: "A program with a key-generator, activator or crack style name ran or is recorded as present",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: &["execution", "prefetch", "shimcache", "amcache", "autorun", "install"],
        patterns: &["keygen", "kmspico", "kmsauto", "activator", "patcher", "crack.exe", "crack."],
        ignore: &["windows/winsxs/", "windows\\winsxs\\", "windows/system32/", "windows\\system32\\", "windows/syswow64/", "windows\\syswow64\\", "ssh-keygen", "activatorpolicy"],
        source: "Case type (software piracy): execution artifacts",
    },
    // ---- email harassment ----
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-mail-files",
        area: "Email indicators",
        severity: "Info",
        weight: 1,
        what: "Email data files (PST, OST, mbox, EML, MSG)",
        look: Look::File,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["$.pst", "$.ost", "$.mbox", "$.eml", "$.msg", "$.emlx"],
        ignore: NONE,
        source: "Case type (email harassment): file names",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-mail-files-deleted",
        area: "Email indicators",
        severity: "Medium",
        weight: 1,
        what: "Deleted email data files",
        look: Look::File,
        path: false,
        deleted_only: true,
        categories: NONE,
        patterns: &["$.pst", "$.ost", "$.mbox", "$.eml", "$.msg", "$.emlx"],
        ignore: NONE,
        source: "Case type (email harassment): deleted files",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-mail-clients",
        area: "Email indicators",
        severity: "Info",
        weight: 1,
        what: "Email client traces",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["outlook.exe", "thunderbird", "windows mail", "mailbird", "emclient", "postbox"],
        ignore: NONE,
        source: "Case type (email harassment): artifacts",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-webmail",
        area: "Email indicators",
        severity: "Info",
        weight: 1,
        what: "Webmail use in the browser history",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: &["web"],
        patterns: &["mail.google.com", "outlook.live.com", "outlook.office", "mail.yahoo", "mail.aol", "protonmail", "mail.proton", "tutanota", "gmx.", "icloud.com/mail"],
        ignore: NONE,
        source: "Case type (email harassment): web history",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-disposable-mail",
        area: "Email indicators",
        severity: "Medium",
        weight: 3,
        what: "Disposable, anonymous or spoofing email sites visited",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: &["web"],
        patterns: &["guerrillamail", "mailinator", "temp-mail", "tempmail", "10minutemail", "yopmail", "sharklasers", "getnada", "maildrop.cc", "burnermail", "anonymousemail", "emkei.cz", "anonymouse"],
        ignore: NONE,
        source: "Case type (email harassment): web history",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-burner-numbers",
        area: "Email indicators",
        severity: "Medium",
        weight: 2,
        what: "Burner phone number or caller-ID spoofing services",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["spoofcard", "spoofbox", "textnow", "textfree", "talkatone", "hushed", "voice.google.com"],
        ignore: NONE,
        source: "Case type (email harassment): artifacts",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-messaging",
        area: "Email indicators",
        severity: "Info",
        weight: 1,
        what: "Messaging application traces",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["whatsapp", "telegram", "^signal.exe", "discord", "snapchat", "kik messenger", "wickr", "viber", "groupme"],
        ignore: NONE,
        source: "Case type (email harassment): artifacts",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-anonymity",
        area: "Email indicators",
        severity: "Medium",
        weight: 2,
        what: "Anonymity tools (Tor, VPN clients)",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: NONE,
        patterns: &["tor browser", "torbrowser", "^tor.exe", "nordvpn", "expressvpn", "protonvpn", "mullvad", "windscribe", "surfshark", "cyberghost", "privateinternetaccess"],
        ignore: NONE,
        source: "Case type (email harassment): artifacts",
    },
    Indicator {
        ty: CaseType::EmailHarassment,
        id: "har-social-sites",
        area: "Email indicators",
        severity: "Info",
        weight: 1,
        what: "Visits to social media sites",
        look: Look::Artifact,
        path: false,
        deleted_only: false,
        categories: &["web"],
        patterns: &["facebook.com", "instagram.com", "twitter.com", "//x.com", "//www.x.com", "tiktok.com", "reddit.com", "snapchat.com"],
        ignore: NONE,
        source: "Case type (email harassment): web history",
    },
];

/// One indicator that matched: how many rows, and a few examples.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: &'static Indicator,
    pub count: usize,
    pub examples: Vec<String>,
}

/// Does lowercase `hay` match the pattern (`$x` = ends with x, otherwise contains)?
pub(crate) fn pattern_matches(p: &str, hay: &str) -> bool {
    if let Some(end) = p.strip_prefix('$') {
        return hay.ends_with(end);
    }
    if let Some(word) = p.strip_prefix('^') {
        // Starts a word: at the start, or after a space, a path separator, a quote, a bracket or a separator.
        return hay.match_indices(word).any(|(i, _)| i == 0 || hay[..i].chars().next_back().is_some_and(|c| matches!(c, ' ' | '\\' | '/' | '(' | '"' | '\'' | ';' | ':' | ',' | '[')));
    }
    hay.contains(p)
}

/// A SQL LIKE pattern (with `\` as the escape character) for a pattern. (`^` is only a boundary check done in Rust,
/// so the SQL side is a plain "contains".)
fn like_of(p: &str) -> String {
    let (end, body) = match p.strip_prefix('$') {
        Some(b) => (true, b),
        None => (false, p.strip_prefix('^').unwrap_or(p)),
    };
    let esc: String = body.chars().flat_map(|c| if matches!(c, '%' | '_' | '\\') { vec!['\\', c] } else { vec![c] }).collect();
    if end {
        format!("%{esc}")
    } else {
        format!("%{esc}%")
    }
}

fn category_ok(rule: &Indicator, category: &str) -> bool {
    if rule.categories.is_empty() {
        return true;
    }
    let c = category.to_lowercase();
    rule.categories.iter().any(|p| c.contains(p))
}

const EXAMPLES: usize = 5;

fn note(hits: &mut BTreeMap<&'static str, Hit>, rule: &'static Indicator, example: String) {
    let h = hits.entry(rule.id).or_insert_with(|| Hit { rule, count: 0, examples: Vec::new() });
    h.count += 1;
    if h.examples.len() < EXAMPLES && !h.examples.contains(&example) {
        h.examples.push(example);
    }
}

/// Run the indicators of `types` over the case (one volume, or all when `volume_id` is None): one pass over the
/// file listing and one over the artifacts, whatever the number of indicators. Hits come back in indicator order.
pub fn scan(case: &Case, volume_id: Option<i64>, types: &[CaseType]) -> Result<Vec<Hit>> {
    let rules: Vec<&'static Indicator> = INDICATORS.iter().filter(|r| types.contains(&r.ty)).collect();
    let mut hits: BTreeMap<&'static str, Hit> = BTreeMap::new();

    // Files: names (or paths), one scan.
    let file_rules: Vec<&'static Indicator> = rules.iter().copied().filter(|r| r.look == Look::File).collect();
    if !file_rules.is_empty() {
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<String> = Vec::new();
        for r in &file_rules {
            for p in r.patterns {
                conds.push(format!("lower({}) LIKE ? ESCAPE '\\'", if r.path { "path" } else { "name" }));
                args.push(like_of(p));
            }
        }
        let sql = format!("SELECT name, path, deleted FROM files WHERE (?1 IS NULL OR volume_id = ?1) AND is_dir = 0 AND ({})", conds.join(" OR "));
        let mut st = case.conn.prepare(&sql)?;
        let all: Vec<rusqlite::types::Value> = std::iter::once(volume_id.map_or(rusqlite::types::Value::Null, rusqlite::types::Value::Integer)).chain(args.into_iter().map(rusqlite::types::Value::Text)).collect();
        let mut rows = st.query(params_from_iter(all))?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let path: String = r.get(1)?;
            let deleted: i64 = r.get(2)?;
            let (ln, lp) = (name.to_lowercase(), path.to_lowercase());
            for rule in &file_rules {
                if rule.deleted_only && deleted == 0 {
                    continue;
                }
                if rule.ignore.iter().any(|g| lp.contains(g)) {
                    continue;
                }
                let hay = if rule.path { &lp } else { &ln };
                if rule.patterns.iter().any(|p| pattern_matches(p, hay)) {
                    note(&mut hits, rule, path.clone());
                }
            }
        }
    }

    // Artifacts: category, name and detail, one scan.
    let art_rules: Vec<&'static Indicator> = rules.iter().copied().filter(|r| r.look == Look::Artifact).collect();
    if !art_rules.is_empty() {
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<String> = Vec::new();
        for r in &art_rules {
            for p in r.patterns {
                conds.push("lower(name || ' ' || COALESCE(detail, '')) LIKE ? ESCAPE '\\'".into());
                args.push(like_of(p));
            }
        }
        let sql = format!("SELECT category, name, COALESCE(detail, '') FROM artifacts WHERE (?1 IS NULL OR volume_id = ?1) AND ({})", conds.join(" OR "));
        let mut st = case.conn.prepare(&sql)?;
        let all: Vec<rusqlite::types::Value> = std::iter::once(volume_id.map_or(rusqlite::types::Value::Null, rusqlite::types::Value::Integer)).chain(args.into_iter().map(rusqlite::types::Value::Text)).collect();
        let mut rows = st.query(params_from_iter(all))?;
        while let Some(r) = rows.next()? {
            let category: String = r.get(0)?;
            let name: String = r.get(1)?;
            let detail: String = r.get(2)?;
            let hay = format!("{} {}", name, detail).to_lowercase();
            for rule in &art_rules {
                if category_ok(rule, &category) && rule.patterns.iter().any(|p| pattern_matches(p, &hay)) && !rule.ignore.iter().any(|g| hay.contains(g)) {
                    let shown: String = name.chars().take(90).collect();
                    note(&mut hits, rule, format!("{shown} ({category})"));
                }
            }
        }
    }

    let mut out: Vec<Hit> = hits.into_values().collect();
    out.sort_by_key(|h| INDICATORS.iter().position(|r| r.id == h.rule.id).unwrap_or(usize::MAX));
    Ok(out)
}

/// A finding made by an indicator, for triage to add.
#[derive(Debug, Clone)]
pub struct Targeted {
    pub severity: &'static str,
    pub area: &'static str,
    pub what: String,
    pub detail: String,
    pub source: &'static str,
}

/// One finding per indicator that matched.
pub fn targeted_findings(case: &Case, volume_id: Option<i64>, types: &[CaseType]) -> Result<Vec<Targeted>> {
    Ok(scan(case, volume_id, types)?
        .into_iter()
        .map(|h| Targeted {
            severity: h.rule.severity,
            area: h.rule.area,
            what: format!("{}: {} found", h.rule.what, h.count),
            detail: format!("examples: {}", h.examples.join("; ")),
            source: h.rule.source,
        })
        .collect())
}

/// Is a finding relevant to the chosen types? True for findings the indicators made, for findings in an area the
/// type cares about, and for findings whose text matches one of the type's indicator words.
pub fn is_targeted(types: &[CaseType], area: &str, text: &str, source: &str) -> bool {
    if types.is_empty() {
        return false;
    }
    if source.starts_with("Case type") {
        return true;
    }
    let lower = text.to_lowercase();
    types.iter().any(|t| {
        let areas: &[&str] = match t {
            CaseType::SoftwarePiracy => &["Execution", "Web activity"],
            CaseType::EmailHarassment => &["Web activity", "Accounts", "Anti-forensics"],
        };
        let in_area = areas.contains(&area);
        // An indicator word in the finding's own text. Short words (under 6 letters) only count inside an area the
        // type cares about, so a stray "vuze" in an unrelated finding does not make it targeted.
        let word_hit = |min_len: usize| INDICATORS.iter().filter(|r| r.ty == *t).any(|r| r.patterns.iter().filter(|p| !p.starts_with('$') && p.trim_start_matches('^').len() >= min_len).any(|p| pattern_matches(p, &lower)));
        (in_area && word_hit(1)) || word_hit(6)
    })
}

/// A type HFS suggests from what the case holds.
#[derive(Debug, Clone)]
pub struct Suggestion {
    pub ty: CaseType,
    /// Sum of the weights of the indicators found.
    pub score: u32,
    /// The score reaches `SUGGEST_AT` and there is a strong indicator (weight 3) or two different moderate ones (weight 2+).
    pub suggested: bool,
    /// What was found, one line each.
    pub reasons: Vec<String>,
}

/// Look for the indicators of every type (one volume, or all) and say which types the case suggests, strongest first.
/// Types with nothing found are left out.
pub fn suggest(case: &Case, volume_id: Option<i64>) -> Result<Vec<Suggestion>> {
    let hits = scan(case, volume_id, ALL)?;
    let mut out: Vec<Suggestion> = Vec::new();
    for t in ALL {
        let mine: Vec<&Hit> = hits.iter().filter(|h| h.rule.ty == *t).collect();
        if mine.is_empty() {
            continue;
        }
        let score: u32 = mine.iter().map(|h| u32::from(h.rule.weight)).sum();
        out.push(Suggestion {
            ty: *t,
            score,
            suggested: score >= SUGGEST_AT && (mine.iter().any(|h| h.rule.weight >= 3) || mine.iter().filter(|h| h.rule.weight >= 2).count() >= 2),
            reasons: mine.iter().map(|h| format!("{}: {} (e.g. {})", h.rule.what, h.count, h.examples.first().cloned().unwrap_or_default())).collect(),
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_parse_and_round_trip() {
        assert_eq!(parse_list("").unwrap(), vec![]);
        assert_eq!(parse_list("general").unwrap(), vec![]);
        assert_eq!(parse_list("Piracy").unwrap(), vec![CaseType::SoftwarePiracy]);
        assert_eq!(parse_list("email harassment; software_piracy").unwrap(), vec![CaseType::SoftwarePiracy, CaseType::EmailHarassment]);
        assert_eq!(parse_list("software-piracy,software-piracy").unwrap().len(), 1);
        assert!(parse_list("fraud").unwrap_err().contains("not a case type"));
        for t in ALL {
            assert_eq!(CaseType::from_name(t.key()), Some(*t));
            assert_eq!(CaseType::from_name(t.label()), Some(*t));
        }
        assert_eq!(labels(&[]), "General");
        assert_eq!(labels(ALL), "Software piracy + Email harassment");
    }

    #[test]
    fn patterns_match_by_contains_or_ending() {
        assert!(pattern_matches("keygen", "adobe keygen v2.exe"));
        assert!(pattern_matches("$.pst", "archive.pst"));
        assert!(!pattern_matches("$.pst", "archive.pst.bak"));
        assert_eq!(like_of("a_b%"), "%a\\_b\\%%");
        assert_eq!(like_of("$.pst"), "%.pst");
        assert_eq!(like_of("^tor.exe"), "%tor.exe%", "the word-start check is done in Rust, SQL only narrows");
        // `^` = starts a word: not the tail of another name.
        assert!(pattern_matches("^tor.exe", "tor.exe"));
        assert!(pattern_matches("^tor.exe", r"c:\users\a\desktop\tor browser\browser\tor.exe (shimcache)"));
        assert!(pattern_matches("^tor.exe", "run: /opt/tor.exe"));
        assert!(!pattern_matches("^tor.exe", r"c:\windows\system32\hvsievaluator.exe"), "evaluator.exe ends in tor.exe");
        assert!(!pattern_matches("^signal.exe", "c:\\x\\digitalsignal.exe"));
    }

    #[test]
    fn indicator_lists_are_well_formed() {
        let mut ids = std::collections::BTreeSet::new();
        for r in INDICATORS {
            assert!(ids.insert(r.id), "duplicate id {}", r.id);
            assert!(r.source.starts_with("Case type"), "{}", r.id);
            assert!((1..=3).contains(&r.weight), "{}", r.id);
            assert!(["High", "Medium", "Info"].contains(&r.severity), "{}", r.id);
            assert!(!r.patterns.is_empty(), "{}", r.id);
            for p in r.patterns {
                assert_eq!(*p, p.to_lowercase(), "patterns are lowercase: {p}");
                if p.starts_with('$') {
                    assert_eq!(r.look, Look::File, "{}: `$` is for files", r.id);
                }
                assert!(!(p.starts_with('$') && p[1..].starts_with('^')), "{p}: `$` and `^` are not combined");
            }
            for c in r.categories {
                assert_eq!(*c, c.to_lowercase());
            }
        }
        for t in ALL {
            assert!(INDICATORS.iter().any(|r| r.ty == *t), "{} has no indicators", t.key());
            assert!(INDICATORS.iter().filter(|r| r.ty == *t).map(|r| u32::from(r.weight)).sum::<u32>() >= SUGGEST_AT);
            assert!(INDICATORS.iter().any(|r| r.ty == *t && r.weight >= 3) || INDICATORS.iter().filter(|r| r.ty == *t && r.weight >= 2).count() >= 2, "{} needs a strong indicator (or two moderate ones) to be suggestible", t.key());
        }
    }

    /// A case with one volume holding the given files (path, deleted) and artifacts (category, name, detail).
    fn case_with(tag: &str, files: &[(&str, i64)], arts: &[(&str, &str, &str)]) -> Case {
        let dir = std::env::temp_dir().join(format!("hfs-casetype-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let case = Case::create(&dir.join("t.hfscase"), "T", "E").unwrap();
        case.conn
            .execute_batch(
                "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'Laptop','x','E01',1,'t');
                 INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');",
            )
            .unwrap();
        for (i, (path, deleted)) in files.iter().enumerate() {
            let name = path.rsplit('/').next().unwrap();
            case.conn
                .execute("INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size) VALUES (?,1,?,1,5,?,?,0,?,10)", rusqlite::params![i as i64 + 1, i as i64 + 10, name, path, deleted])
                .unwrap();
        }
        for (cat, name, detail) in arts {
            case.conn.execute("INSERT INTO artifacts(volume_id,category,name,detail) VALUES (1,?,?,?)", rusqlite::params![cat, name, detail]).unwrap();
        }
        case
    }

    #[test]
    fn indicators_find_what_is_typical_and_say_where() {
        let case = case_with(
            "scan",
            &[("Users/a/Downloads/Photoshop KeyGen v2.exe", 0), ("Users/a/Documents/report.docx", 0), ("Users/a/Mail/old.pst", 1), ("Users/a/Mail/inbox.PST", 0), ("Users/a/Downloads/file.torrent", 0)],
            &[("Web history", "http://thepiratebay.org/search", "visit"), ("Program execution", "UTORRENT.EXE", "Run count: 4"), ("Web history", "https://news.example.com", "visit")],
        );
        let piracy = scan(&case, None, &[CaseType::SoftwarePiracy]).unwrap();
        let ids: Vec<&str> = piracy.iter().map(|h| h.rule.id).collect();
        assert_eq!(ids, ["pir-keygen-files", "pir-torrent-files", "pir-p2p-clients", "pir-torrent-sites"]);
        assert_eq!(piracy[0].count, 1);
        assert!(piracy[0].examples[0].contains("Photoshop KeyGen"), "the file's whole path is the example");
        // Only the chosen type's indicators run.
        assert!(scan(&case, None, &[CaseType::EmailHarassment]).unwrap().iter().all(|h| h.rule.ty == CaseType::EmailHarassment));
        let mail = scan(&case, None, &[CaseType::EmailHarassment]).unwrap();
        let mf = mail.iter().find(|h| h.rule.id == "har-mail-files").unwrap();
        assert_eq!(mf.count, 2, "both PST files, whatever the case of the extension");
        assert_eq!(mail.iter().find(|h| h.rule.id == "har-mail-files-deleted").unwrap().count, 1, "only the deleted one");
        // A volume that is not there has nothing.
        assert!(scan(&case, Some(99), ALL).unwrap().is_empty());
        // No type, no indicators.
        assert!(scan(&case, None, &[]).unwrap().is_empty());
        let t = targeted_findings(&case, None, &[CaseType::SoftwarePiracy]).unwrap();
        assert_eq!(t.len(), 4);
        assert!(t.iter().all(|f| f.source.starts_with("Case type")));
        assert!(t[0].what.contains("found") && t[0].detail.starts_with("examples: "));
    }

    #[test]
    fn a_type_is_suggested_from_what_the_case_holds() {
        // One weak indicator is not enough.
        let weak = case_with("weak", &[("Users/a/file.torrent", 0)], &[]);
        let s = suggest(&weak, None).unwrap();
        assert_eq!(s.len(), 1);
        assert!(!s[0].suggested, "score {} is under {SUGGEST_AT}", s[0].score);
        // A strong indicator (a keygen) alone suggests piracy; the reasons say what was found.
        let strong = case_with("strong", &[("Users/a/Downloads/office keygen.exe", 0)], &[("Program execution", "KMSPICO.EXE", "")]);
        let s = suggest(&strong, None).unwrap();
        assert_eq!(s[0].ty, CaseType::SoftwarePiracy);
        assert!(s[0].suggested && s[0].score >= SUGGEST_AT);
        assert!(s[0].reasons.iter().any(|r| r.contains("key generators")), "{:?}", s[0].reasons);
        // Windows' own files that happen to carry the words do not count (OpenSSH's ssh-keygen, ActivatorPolicy manifests).
        let os = case_with("os", &[("Windows/System32/OpenSSH/ssh-keygen.exe", 0), ("Windows/WinSxS/Manifests/amd64_microsoft-windows-pdc-activatorpolicy_x.manifest", 0), ("Windows/WinSxS/amd64_openssh-common_x/ssh-keygen.exe", 0)], &[("Program execution", "SSH-KEYGEN.EXE", r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")]);
        assert!(scan(&os, None, &[CaseType::SoftwarePiracy]).unwrap().is_empty(), "{:?}", scan(&os, None, &[CaseType::SoftwarePiracy]).unwrap());
        // ... but the same word outside Windows' folders still does.
        let out = case_with("outside", &[("Users/a/Downloads/ssh-keygen-gui.exe", 0)], &[]);
        assert_eq!(scan(&out, None, &[CaseType::SoftwarePiracy]).unwrap().len(), 0, "ssh-keygen is excluded by name wherever it is");
        // Weak signals alone never suggest a type, however many: a mailbox file, webmail and a deleted mailbox.
        let mailbox = case_with("mailbox", &[("Users/a/Mail/All mail.mbox", 1), ("Users/a/Mail/old.pst", 0)], &[("Web history", "https://mail.google.com/mail", ""), ("Web history", "https://www.facebook.com/", "")]);
        let s = suggest(&mailbox, None).unwrap();
        assert_eq!(s.len(), 1);
        assert!(s[0].score >= SUGGEST_AT && !s[0].suggested, "score {} is high enough but nothing strong was found", s[0].score);
        // One moderate indicator (a Tor browser trace) plus weak ones is still only "possible"; two different moderate ones suggest.
        let one = case_with("one", &[("Users/a/Mail/inbox.pst", 0)], &[("Program execution", "TOR.EXE", ""), ("Web history", "https://mail.google.com/mail", "")]);
        let s = suggest(&one, None).unwrap();
        assert!(s[0].score >= SUGGEST_AT && !s[0].suggested, "score {}", s[0].score);
        let two = case_with("two", &[], &[("Program execution", "TOR.EXE", ""), ("Program execution", "SPOOFCARD.EXE", "")]);
        let s = suggest(&two, None).unwrap();
        assert_eq!(s[0].ty, CaseType::EmailHarassment);
        assert!(s[0].suggested, "two moderate indicators: {:?}", s[0].reasons);
        // An ordinary case suggests nothing.
        let plain = case_with("plain", &[("Users/a/Documents/budget.xlsx", 0)], &[("Web history", "https://news.example.com", "")]);
        assert!(suggest(&plain, None).unwrap().is_empty());
    }

    #[test]
    fn the_chosen_type_is_kept_in_the_case_and_logged() {
        let case = case_with("meta", &[], &[]);
        assert_eq!(selected(&case).unwrap(), vec![]);
        set_selected(&case, &[CaseType::EmailHarassment, CaseType::SoftwarePiracy, CaseType::EmailHarassment]).unwrap();
        assert_eq!(selected(&case).unwrap(), vec![CaseType::SoftwarePiracy, CaseType::EmailHarassment], "sorted, no duplicates");
        set_selected(&case, &[]).unwrap();
        assert_eq!(selected(&case).unwrap(), vec![], "general again");
        let logged: i64 = case.conn.query_row("SELECT COUNT(*) FROM log WHERE action = 'case-type'", [], |r| r.get(0)).unwrap();
        assert_eq!(logged, 2, "each change is in the audit log");
    }

    #[test]
    fn relevance_never_applies_without_a_type() {
        assert!(!is_targeted(&[], "Execution", "keygen.exe ran", ""));
        assert!(is_targeted(&[CaseType::SoftwarePiracy], "Execution", "A program ran from a user-writable place: C:/Users/a/Downloads/photoshop keygen.exe", "Artifacts: Prefetch"));
        assert!(!is_targeted(&[CaseType::SoftwarePiracy], "Logons", "5 failed logons", "Events"));
        assert!(is_targeted(&[CaseType::EmailHarassment], "X", "y", "Case type (email harassment): file names"));
    }
}
