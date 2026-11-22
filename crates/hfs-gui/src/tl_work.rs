//! Background reading for the Timeline tab (rows, graph counts, source counts) and the pure helpers behind its grouping,
//! relative time ranges and saved filters. The queries run on a worker thread so a big case never freezes the window;
//! only the newest request of each kind is answered when several pile up.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use eframe::egui;

use crate::tl_data::{self, Bucket, Filter, Row, Sources, NG};

/// Something for the worker to read.
pub enum Req {
    /// The span of the whole filtered timeline and its rows, and (when `sources_for` is `Some`) the per-source counts for that volume.
    Full { gen: u64, case: PathBuf, filter: Filter, limit: usize, sources_for: Option<Option<i64>> },
    /// Only the rows (the span did not change).
    Rows { gen: u64, case: PathBuf, filter: Filter, limit: usize },
    /// Counts per bucket and category for the graph, between `qa` and `qb`.
    Hist { gen: u64, case: PathBuf, filter: Filter, bucket: Bucket, qa: i64, qb: i64 },
}

pub enum Resp {
    Full { gen: u64, sources: Option<(Option<i64>, Sources)>, span: Option<(i64, i64, i64)>, rows: Result<Vec<Row>, String> },
    Rows { gen: u64, rows: Result<Vec<Row>, String> },
    Hist { gen: u64, hist: Vec<(i64, [i64; NG])> },
}

/// Answer one request (on whichever thread calls it).
pub fn run(req: Req) -> Resp {
    match req {
        Req::Full { gen, case, filter, limit, sources_for } => {
            let sources = sources_for.map(|v| (v, tl_data::sources(&case, v).unwrap_or_default()));
            let span = tl_data::span(&case, &filter).unwrap_or(None);
            let rows = tl_data::rows(&case, &filter, limit).map_err(|e| e.to_string());
            Resp::Full { gen, sources, span, rows }
        }
        Req::Rows { gen, case, filter, limit } => Resp::Rows { gen, rows: tl_data::rows(&case, &filter, limit).map_err(|e| e.to_string()) },
        Req::Hist { gen, case, filter, bucket, qa, qb } => {
            let f = Filter { from: Some(qa), to: Some(qb), ..filter };
            Resp::Hist { gen, hist: tl_data::histogram(&case, &f, bucket).unwrap_or_default() }
        }
    }
}

/// Fold a newer request into the one being held: the newest of each kind wins, but a held `Full` is never lost (its span and
/// source counts are still wanted), it just takes the newer rows request's filter.
fn fold(held: &mut Option<Req>, new: Req) {
    *held = Some(match (held.take(), new) {
        (Some(Req::Full { sources_for: old, .. }), Req::Rows { gen, case, filter, limit }) => Req::Full { gen, case, filter, limit, sources_for: old },
        (Some(Req::Full { sources_for: old, .. }), Req::Full { gen, case, filter, limit, sources_for }) => Req::Full { gen, case, filter, limit, sources_for: sources_for.or(old) },
        (_, new) => new,
    });
}

pub struct Worker {
    tx: Sender<Req>,
    pub rx: Receiver<Resp>,
}

impl Worker {
    pub fn start(ctx: egui::Context) -> Self {
        let (tx, jobs) = channel::<Req>();
        let (out, rx) = channel();
        thread::spawn(move || {
            while let Ok(first) = jobs.recv() {
                let (mut main, mut hist): (Option<Req>, Option<Req>) = (None, None);
                let mut file = |r: Req| match r {
                    Req::Hist { .. } => hist = Some(r),
                    r => fold(&mut main, r),
                };
                file(first);
                while let Ok(more) = jobs.try_recv() {
                    file(more);
                }
                for r in [main, hist].into_iter().flatten() {
                    if out.send(run(r)).is_err() {
                        return;
                    }
                    ctx.request_repaint();
                }
            }
        });
        Self { tx, rx }
    }

    pub fn send(&self, r: Req) {
        let _ = self.tx.send(r);
    }
}

// ---------------------------------------------------------------- grouping

/// How the list can be grouped (each group is one collapsible line with a count and the time span).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupBy {
    None,
    Category,
    Source,
    Day,
    Hour,
    Folder,
    Item,
}

pub const GROUP_CHOICES: [(GroupBy, &str); 7] = [
    (GroupBy::None, "No grouping"),
    (GroupBy::Category, "Category"),
    (GroupBy::Source, "Source"),
    (GroupBy::Day, "Day (UTC)"),
    (GroupBy::Hour, "Hour (UTC)"),
    (GroupBy::Folder, "Folder"),
    (GroupBy::Item, "Same item"),
];

impl GroupBy {
    /// The group a row belongs to.
    pub fn key(self, r: &Row) -> String {
        match self {
            GroupBy::None => String::new(),
            GroupBy::Category => tl_data::GROUPS[r.group].to_string(),
            GroupBy::Source => r.source.clone(),
            GroupBy::Day => crate::fmt::time(Some(r.time)).chars().take(10).collect(),
            GroupBy::Hour => format!("{}:00", crate::fmt::time(Some(r.time)).chars().take(13).collect::<String>()),
            // File, journal and keyword rows name a path: group by the folder it is in. Everything else by its category.
            GroupBy::Folder => match r.origin {
                'f' | 'j' | 'k' => match r.name.rsplit_once('/') {
                    Some((dir, _)) if !dir.is_empty() => dir.to_string(),
                    _ => "(volume root)".to_string(),
                },
                _ => format!("({})", tl_data::GROUPS[r.group]),
            },
            GroupBy::Item => r.name.clone(),
        }
    }
}

/// One group's line.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupHead {
    pub key: String,
    pub count: usize,
    pub first: i64,
    pub last: i64,
}

/// One line of the grouped list.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Item {
    /// The group's heading line (index into the group list).
    Head(usize),
    /// A row (position in the row list).
    Row(usize),
}

/// Lay the rows (in the order shown, `order`) out in groups: groups in order of their first row, rows inside a group in the
/// order shown, rows only for the groups `is_open` says are open.
pub fn build_groups(rows: &[Row], order: &[usize], by: GroupBy, is_open: &dyn Fn(&str) -> bool) -> (Vec<GroupHead>, Vec<Item>) {
    if by == GroupBy::None {
        return (Vec::new(), order.iter().map(|&p| Item::Row(p)).collect());
    }
    let mut heads: Vec<GroupHead> = Vec::new();
    let mut members: Vec<Vec<usize>> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for &p in order {
        let r = &rows[p];
        let k = by.key(r);
        let g = *index.entry(k.clone()).or_insert_with(|| {
            heads.push(GroupHead { key: k, count: 0, first: r.time, last: r.time });
            members.push(Vec::new());
            heads.len() - 1
        });
        let h = &mut heads[g];
        h.count += 1;
        h.first = h.first.min(r.time);
        h.last = h.last.max(r.time);
        members[g].push(p);
    }
    let mut items = Vec::with_capacity(heads.len());
    for (g, h) in heads.iter().enumerate() {
        items.push(Item::Head(g));
        if is_open(&h.key) {
            items.extend(members[g].iter().map(|&p| Item::Row(p)));
        }
    }
    (heads, items)
}

// ---------------------------------------------------------------- relative ranges

/// Units for "last N ..." (a month is 30 days, a year 365.25 days).
pub const REL_UNITS: [(&str, i64); 6] = [("minutes", 60), ("hours", 3_600), ("days", 86_400), ("weeks", 604_800), ("months", 2_592_000), ("years", 31_557_600)];

/// What a relative range is measured from.
pub const REL_ANCHORS: [&str; 4] = ["the newest event", "the earliest event", "the selected row", "now"];

/// A relative time filter: the `n` `unit`s before (or after) an anchor.
#[derive(Debug, Clone, PartialEq)]
pub struct Rel {
    /// Before the anchor (the last N) rather than after it (the first N).
    pub before: bool,
    pub n: i64,
    /// Index into `REL_UNITS`.
    pub unit: usize,
    /// Index into `REL_ANCHORS`.
    pub anchor: usize,
}

/// The range (inclusive, Unix seconds) of `n` units before or after `anchor`.
pub fn relative_range(anchor: i64, before: bool, n: i64, unit_secs: i64) -> (i64, i64) {
    let len = n.max(1).saturating_mul(unit_secs);
    if before {
        (anchor.saturating_sub(len), anchor)
    } else {
        (anchor, anchor.saturating_add(len))
    }
}

/// Work out the range a `Rel` means now: from the data's span, the selected row's time, or the clock.
pub fn resolve_rel(rel: &Rel, span: Option<(i64, i64, i64)>, selected: Option<i64>, now: i64) -> Option<(i64, i64)> {
    let anchor = match rel.anchor {
        0 => span?.1,
        1 => span?.0,
        2 => selected?,
        _ => now,
    };
    Some(relative_range(anchor, rel.before, rel.n, REL_UNITS.get(rel.unit)?.1))
}

// ---------------------------------------------------------------- saved filters

/// A filter (and its relative range) as the JSON stored in the case. Imported CSVs are saved by name: their ids belong to
/// this case only.
pub fn settings_to_json(f: &Filter, imports: &[(i64, String, i64)], rel: Option<&Rel>) -> String {
    let off: Vec<&str> = f.imports_off.iter().filter_map(|id| imports.iter().find(|i| i.0 == *id).map(|i| i.1.as_str())).collect();
    let v = serde_json::json!({
        "volume": f.volume,
        "text": f.text,
        "groups": f.groups,
        "file_times": f.file_times,
        "journal": f.journal,
        "artifacts_off": f.artifacts_off,
        "events": f.events,
        "email": f.email,
        "keywords": f.keywords,
        "carved": f.carved,
        "imports_off": off,
        "from": f.from,
        "to": f.to,
        "rel": rel.map(|r| serde_json::json!({"before": r.before, "n": r.n, "unit": r.unit, "anchor": r.anchor})),
    });
    v.to_string()
}

/// Read saved settings back. A missing key keeps its default, so filters saved by an older version still load.
pub fn settings_from_json(text: &str, imports: &[(i64, String, i64)]) -> Option<(Filter, Option<Rel>)> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let d = Filter::default();
    let b = |k: &str, dflt: bool| v.get(k).and_then(|x| x.as_bool()).unwrap_or(dflt);
    let i = |k: &str| v.get(k).and_then(|x| x.as_i64());
    let bools = |k: &str, out: &mut [bool]| {
        if let Some(a) = v.get(k).and_then(|x| x.as_array()) {
            for (slot, x) in out.iter_mut().zip(a) {
                if let Some(t) = x.as_bool() {
                    *slot = t;
                }
            }
        }
    };
    let mut f = Filter { volume: i("volume"), from: i("from"), to: i("to"), text: v.get("text").and_then(|x| x.as_str()).unwrap_or("").to_string(), ..d.clone() };
    f.groups = d.groups;
    bools("groups", &mut f.groups);
    f.file_times = d.file_times;
    bools("file_times", &mut f.file_times);
    f.journal = b("journal", d.journal);
    f.events = b("events", d.events);
    f.email = b("email", d.email);
    f.keywords = b("keywords", d.keywords);
    f.carved = b("carved", d.carved);
    f.artifacts_off = v.get("artifacts_off").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let names: Vec<&str> = v.get("imports_off").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    f.imports_off = imports.iter().filter(|im| names.contains(&im.1.as_str())).map(|im| im.0).collect();
    let rel = v.get("rel").filter(|r| r.is_object()).map(|r| Rel {
        before: r.get("before").and_then(|x| x.as_bool()).unwrap_or(true),
        n: r.get("n").and_then(|x| x.as_i64()).unwrap_or(1).max(1),
        unit: (r.get("unit").and_then(|x| x.as_u64()).unwrap_or(2) as usize).min(REL_UNITS.len() - 1),
        anchor: (r.get("anchor").and_then(|x| x.as_u64()).unwrap_or(0) as usize).min(REL_ANCHORS.len() - 1),
    });
    Some((f, rel))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(time: i64, group: usize, source: &str, name: &str, origin: char) -> Row {
        Row { time, group, source: source.into(), name: name.into(), detail: String::new(), volume_id: 1, deleted: false, is_dir: false, origin, ref_id: 0 }
    }

    #[test]
    fn rows_group_by_category_source_day_and_folder() {
        let rows = vec![
            row(86_400 + 10, 0, "Created", "Users/a/x.txt", 'f'),
            row(86_400 + 20, 1, "Program execution", "notepad.exe", 'a'),
            row(2 * 86_400 + 5, 0, "Modified", "Users/a/y.txt", 'f'),
            row(2 * 86_400 + 3_700, 0, "Modified", "Users/b/z.txt", 'f'),
            row(100, 8, "Sec 4624", "logon", 'e'),
        ];
        let order: Vec<usize> = (0..rows.len()).collect();
        let open_none = |_: &str| false;
        let open_all = |_: &str| true;

        let (heads, items) = build_groups(&rows, &order, GroupBy::Category, &open_none);
        assert_eq!(heads.iter().map(|h| (h.key.as_str(), h.count)).collect::<Vec<_>>(), [("File system", 3), ("Program execution", 1), ("Event log", 1)]);
        assert_eq!(items, vec![Item::Head(0), Item::Head(1), Item::Head(2)], "closed groups show only their lines");
        assert_eq!((heads[0].first, heads[0].last), (86_410, 2 * 86_400 + 3_700));

        let (_, items) = build_groups(&rows, &order, GroupBy::Category, &|k: &str| k == "File system");
        assert_eq!(items, vec![Item::Head(0), Item::Row(0), Item::Row(2), Item::Row(3), Item::Head(1), Item::Head(2)], "an open group lists its rows in the order shown");

        let (heads, _) = build_groups(&rows, &order, GroupBy::Day, &open_none);
        assert_eq!(heads.iter().map(|h| (h.key.as_str(), h.count)).collect::<Vec<_>>(), [("1970-01-02", 2), ("1970-01-03", 2), ("1970-01-01", 1)]);
        let (heads, _) = build_groups(&rows, &order, GroupBy::Hour, &open_none);
        assert!(heads.iter().any(|h| h.key == "1970-01-03 00:00" && h.count == 1) && heads.iter().any(|h| h.key == "1970-01-03 01:00"), "{heads:?}");
        let (heads, _) = build_groups(&rows, &order, GroupBy::Folder, &open_none);
        assert_eq!(heads.iter().map(|h| (h.key.as_str(), h.count)).collect::<Vec<_>>(), [("Users/a", 2), ("(Program execution)", 1), ("Users/b", 1), ("(Event log)", 1)]);
        let (heads, _) = build_groups(&rows, &order, GroupBy::Source, &open_none);
        assert_eq!(heads.len(), 4);
        let (heads, items) = build_groups(&rows, &order, GroupBy::None, &open_all);
        assert!(heads.is_empty());
        assert_eq!(items.len(), 5);

        // The order given is the order the groups and rows follow (a table sorted newest first).
        let rev: Vec<usize> = order.iter().rev().copied().collect();
        let (heads, items) = build_groups(&rows, &rev, GroupBy::Category, &|k: &str| k == "File system");
        assert_eq!(heads[0].key, "Event log");
        assert!(items.contains(&Item::Row(3)) && items.iter().position(|i| *i == Item::Row(3)) < items.iter().position(|i| *i == Item::Row(0)));
        // The same item at several times is one group.
        let twice = vec![row(1, 0, "Created", "a/b.txt", 'f'), row(2, 0, "Modified", "a/b.txt", 'f'), row(3, 0, "Created", "a/c.txt", 'f')];
        let (heads, _) = build_groups(&twice, &[0, 1, 2], GroupBy::Item, &open_none);
        assert_eq!(heads.iter().map(|h| (h.key.as_str(), h.count)).collect::<Vec<_>>(), [("a/b.txt", 2), ("a/c.txt", 1)]);
    }

    #[test]
    fn relative_ranges() {
        assert_eq!(relative_range(1_000_000, true, 7, 86_400), (1_000_000 - 7 * 86_400, 1_000_000));
        assert_eq!(relative_range(1_000_000, false, 2, 3_600), (1_000_000, 1_000_000 + 7_200));
        assert_eq!(relative_range(1_000_000, true, 0, 60), (999_940, 1_000_000), "at least one unit");
        let span = Some((100, 5_000_000, 12));
        let rel = |before, n, unit, anchor| Rel { before, n, unit, anchor };
        assert_eq!(resolve_rel(&rel(true, 1, 2, 0), span, None, 0), Some((5_000_000 - 86_400, 5_000_000)));
        assert_eq!(resolve_rel(&rel(false, 1, 1, 1), span, None, 0), Some((100, 3_700)));
        assert_eq!(resolve_rel(&rel(true, 30, 0, 2), span, Some(10_000), 0), Some((10_000 - 1_800, 10_000)));
        assert_eq!(resolve_rel(&rel(true, 1, 2, 2), span, None, 0), None, "no row is selected");
        assert_eq!(resolve_rel(&rel(true, 1, 2, 3), None, None, 777_000), Some((777_000 - 86_400, 777_000)));
        assert_eq!(resolve_rel(&rel(true, 1, 2, 0), None, None, 0), None, "no data, no newest event");
    }

    #[test]
    fn saved_filters_round_trip_and_survive_missing_keys() {
        let imports = vec![(7, "AmCache".to_string(), 10), (9, "Prefetch".to_string(), 4)];
        let mut f = Filter { volume: Some(3), text: "evil".into(), from: Some(100), to: Some(200), journal: false, email: false, keywords: true, carved: true, ..Default::default() };
        f.groups[2] = false;
        f.groups[13] = false;
        f.file_times = [true, false, true, true];
        f.artifacts_off = vec!["Jump List".into(), "Web cookie".into()];
        f.imports_off = vec![9];
        let rel = Rel { before: true, n: 7, unit: 2, anchor: 0 };
        let json = settings_to_json(&f, &imports, Some(&rel));
        // Imports are saved by name, and read back to this case's ids (also when the ids differ).
        assert!(json.contains("Prefetch") && !json.contains("\"imports_off\":[9]"), "{json}");
        let (g, r) = settings_from_json(&json, &imports).unwrap();
        assert_eq!((g.volume, g.text.as_str(), g.from, g.to, g.journal, g.email, g.keywords, g.carved), (Some(3), "evil", Some(100), Some(200), false, false, true, true));
        assert_eq!((g.groups, g.file_times, g.artifacts_off.clone(), g.imports_off.clone()), (f.groups, f.file_times, f.artifacts_off.clone(), vec![9]));
        assert_eq!(r, Some(rel));
        let moved = vec![(70, "Prefetch".to_string(), 4)];
        assert_eq!(settings_from_json(&json, &moved).unwrap().0.imports_off, vec![70]);
        assert!(settings_from_json(&json, &[]).unwrap().0.imports_off.is_empty(), "an import that no longer exists is simply on");
        // Older or hand-written settings: whatever is missing keeps its default.
        let (old, none) = settings_from_json("{\"text\":\"x\",\"groups\":[true,false]}", &imports).unwrap();
        assert_eq!((old.text.as_str(), old.groups[1], old.groups[2], old.email, old.keywords), ("x", false, true, true, false));
        assert_eq!(none, None);
        assert!(settings_from_json("not json", &imports).is_none());
    }

    #[test]
    fn the_worker_answers_and_keeps_the_newest_request() {
        let (path, _, _) = crate::tl_data::tests::case_for_sources();
        let ctx = egui::Context::default();
        let w = Worker::start(ctx);
        let f = Filter::default();
        // Three row requests in a row: only the newest has to be answered, and a held Full keeps its source counts.
        w.send(Req::Full { gen: 1, case: path.clone(), filter: f.clone(), limit: 100, sources_for: Some(None) });
        w.send(Req::Rows { gen: 2, case: path.clone(), filter: Filter { text: "gone".into(), ..f.clone() }, limit: 100 });
        w.send(Req::Hist { gen: 3, case: path.clone(), filter: f.clone(), bucket: Bucket::Day, qa: 0, qb: i64::MAX / 4 });
        let mut got_full = None;
        let mut got_hist = None;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while (got_full.is_none() || got_hist.is_none()) && std::time::Instant::now() < deadline {
            match w.rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(Resp::Full { gen, sources, span, rows }) => got_full = Some((gen, sources.is_some(), span.is_some(), rows.unwrap().len())),
                Ok(Resp::Hist { gen, hist, .. }) => got_hist = Some((gen, hist.is_empty())),
                Ok(Resp::Rows { .. }) | Err(_) => {}
            }
        }
        let (gen, had_sources, had_span, n) = got_full.expect("the rows were read");
        assert!(had_sources && had_span, "the Full request's source counts and span survive a newer Rows request");
        // Whichever requests the worker saw together, the answer is for the newest one it answered.
        assert!(gen == 1 || gen == 2);
        assert!(n == 12 || n == 2, "all rows, or just the two that mention gone (got {n})");
        assert_eq!(got_hist, Some((3, false)));
    }
}
