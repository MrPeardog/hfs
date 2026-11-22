//! Threaded hash and signature scan over the files of a mounted volume.
//!
//! Workers read files in parallel; results are handed to the caller strictly in item order, as soon
//! as every earlier item has finished, so output is stable and can be streamed.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use hfs_analyze::{FileScan, Scanner};
use hfs_fs::{Entry, FileSystem};

/// The error a stopped operation returns. It is not `ErrorKind::Interrupted` on purpose: `write_all` and friends
/// retry that kind forever.
#[derive(Debug)]
struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped by the user")
    }
}

impl std::error::Error for Stopped {}

/// The error for "the user stopped this".
pub fn stopped() -> io::Error {
    io::Error::other(Stopped)
}

/// Is this the error made by [`stopped`]?
pub fn is_stopped(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Stopped>())
}

/// One thing to hash: a file's main data or one of its alternate data streams.
#[derive(Debug, Clone)]
pub struct ScanItem {
    /// File-system record id (`Entry::record`).
    pub record: u64,
    /// Empty for the main stream.
    pub stream: String,
    /// The file's name; used for the extension check of a main stream.
    pub name: String,
    /// Full path inside the volume (lets the signature check recognise component-store copies).
    pub path: String,
    pub size: u64,
}

pub enum Outcome {
    /// Not read, because it was larger than the size limit.
    Skipped,
    Failed(String),
    Done(FileScan),
}

/// An item chosen from a directory walk, remembering which entry it came from.
pub struct Planned {
    /// Index into the `entries` slice given to [`plan`].
    pub entry: usize,
    pub item: ScanItem,
}

/// Choose what to scan: every file (and, optionally, each alternate stream) under `prefix`.
/// Folders are skipped, but a folder's alternate streams are included.
pub fn plan(entries: &[Entry], include_deleted: bool, prefix: Option<&str>, include_streams: bool) -> Vec<Planned> {
    let prefix = prefix.map(|p| p.replace('\\', "/").trim_matches('/').to_lowercase()).filter(|p| !p.is_empty());
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if e.deleted && !include_deleted {
            continue;
        }
        if let Some(p) = &prefix {
            let lp = e.path.to_lowercase();
            if !(lp == *p || lp.starts_with(&format!("{p}/"))) {
                continue;
            }
        }
        if !e.is_dir {
            out.push(Planned { entry: i, item: ScanItem { record: e.record, stream: String::new(), name: e.name.clone(), path: e.path.clone(), size: e.size } });
        }
        if include_streams {
            for s in &e.streams {
                out.push(Planned { entry: i, item: ScanItem { record: e.record, stream: s.name.clone(), name: e.name.clone(), path: e.path.clone(), size: s.size } });
            }
        }
    }
    out
}

/// Feeds a scanner, but refuses more data once `stop` says so (so a huge file does not have to finish first).
struct Stoppable<'a> {
    sc: &'a mut Scanner,
    stop: &'a (dyn Fn() -> bool + Sync),
}

impl io::Write for Stoppable<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if (self.stop)() {
            return Err(stopped());
        }
        self.sc.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn scan_one(fs: &dyn FileSystem, it: &ScanItem, stop: &(dyn Fn() -> bool + Sync)) -> io::Result<FileScan> {
    let mut sc = Scanner::new();
    fs.copy_stream_to(it.record, &it.stream, &mut Stoppable { sc: &mut sc, stop })?;
    // A stream is typed by its own name, not by the extension of the file that carries it.
    // The whole path is passed for a file so the check can tell component-store (WinSxS) copies apart.
    Ok(sc.finish(if it.stream.is_empty() { &it.path } else { &it.stream }))
}

/// Scan `items` with `threads` workers. `on_result(index, item, outcome)` is called in item order; if it
/// returns an error the scan stops handing out work and that error is returned.
pub fn scan(
    fs: &dyn FileSystem,
    items: &[ScanItem],
    threads: usize,
    max_bytes: Option<u64>,
    on_result: &mut dyn FnMut(usize, &ScanItem, Outcome) -> io::Result<()>,
) -> io::Result<()> {
    scan_stoppable(fs, items, threads, max_bytes, &|| false, on_result)
}

/// Like [`scan`], and `stop` is polled by every worker (before each file and while a file is being read): once it
/// returns true no more work is started, files in progress are abandoned, and the result is an error for which [`is_stopped`] is true.
/// Results already handed to `on_result` stand.
pub fn scan_stoppable(
    fs: &dyn FileSystem,
    items: &[ScanItem],
    threads: usize,
    max_bytes: Option<u64>,
    stop: &(dyn Fn() -> bool + Sync),
    on_result: &mut dyn FnMut(usize, &ScanItem, Outcome) -> io::Result<()>,
) -> io::Result<()> {
    map_stoppable(
        fs,
        items,
        threads,
        max_bytes,
        stop,
        &|fs, it, stop| scan_one(fs, it, stop),
        &mut |i, it, r| {
            let outcome = match r {
                None => Outcome::Skipped,
                Some(Ok(s)) => Outcome::Done(s),
                Some(Err(e)) => Outcome::Failed(e.to_string()),
            };
            on_result(i, it, outcome)
        },
    )
}

/// Receives the results of [`map_stoppable`] in item order.
pub type OnResult<'a, T> = dyn FnMut(usize, &ScanItem, Option<io::Result<T>>) -> io::Result<()> + 'a;

/// What a worker does with one item: read it from the file system and return a result. `stop` is the same poll
/// the workers use; a worker that loops over data should check it so a huge file does not delay a stop.
pub type Work<'a, T> = &'a (dyn Fn(&dyn FileSystem, &ScanItem, &(dyn Fn() -> bool + Sync)) -> io::Result<T> + Sync);

/// The general form of [`scan_stoppable`]: run `work` on every item with `threads` workers and hand the results to
/// `on_result(index, item, result)` in item order. `result` is `None` for an item larger than `max_bytes` (never
/// read), otherwise the outcome of `work`. A callback error, or `stop` turning true, ends the run as described for
/// [`scan_stoppable`].
pub fn map_stoppable<T: Send>(
    fs: &dyn FileSystem,
    items: &[ScanItem],
    threads: usize,
    max_bytes: Option<u64>,
    stop: &(dyn Fn() -> bool + Sync),
    work: Work<'_, T>,
    on_result: &mut OnResult<'_, T>,
) -> io::Result<()> {
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, Option<io::Result<T>>)>();
    let mut result = Ok(());
    std::thread::scope(|sc| {
        for _ in 0..threads.clamp(1, 64) {
            let (tx, next) = (tx.clone(), &next);
            sc.spawn(move || loop {
                if stop() {
                    break;
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(it) = items.get(i) else { break };
                let out = if max_bytes.is_some_and(|m| it.size > m) { None } else { Some(work(fs, it, stop)) };
                if tx.send((i, out)).is_err() {
                    break;
                }
            });
        }
        drop(tx);

        let mut pending: Vec<Option<Option<io::Result<T>>>> = (0..items.len()).map(|_| None).collect();
        let mut delivered = 0;
        for (i, out) in rx {
            pending[i] = Some(out);
            while delivered < items.len() && pending[delivered].is_some() {
                let out = pending[delivered].take().unwrap();
                if result.is_ok() {
                    if let Err(e) = on_result(delivered, &items[delivered], out) {
                        result = Err(e);
                        next.store(usize::MAX / 2, Ordering::SeqCst); // stop handing out work
                    }
                }
                delivered += 1;
            }
        }
    });
    if result.is_ok() && stop() {
        result = Err(stopped());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfs_fs::StreamInfo;

    fn entry(record: u64, path: &str, is_dir: bool, deleted: bool, streams: &[(&str, u64)]) -> Entry {
        Entry {
            record,
            seq: 1,
            parent: 5,
            parent_seq: 5,
            name: path.rsplit('/').next().unwrap().into(),
            path: path.into(),
            is_dir,
            deleted,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            mft_modified: None,
            floating: hfs_fs::Floating::default(),
            streams: streams.iter().map(|(n, s)| StreamInfo { name: n.to_string(), size: *s }).collect(),
        }
    }

    #[test]
    fn plan_filters_by_prefix_deleted_and_streams() {
        let entries = vec![
            entry(1, "docs", true, false, &[]),
            entry(2, "docs/a.txt", false, false, &[("Zone.Identifier", 26)]),
            entry(3, "docs/b.txt", false, true, &[]),
            entry(4, "docsx/c.txt", false, false, &[]), // shares the prefix text but is another folder
            entry(5, "other.txt", false, false, &[]),
        ];
        let names = |p: &[Planned]| p.iter().map(|x| (x.item.record, x.item.stream.clone())).collect::<Vec<_>>();
        let all = plan(&entries, false, None, true);
        assert_eq!(names(&all), vec![(2, "".into()), (2, "Zone.Identifier".into()), (4, "".into()), (5, "".into())]);
        assert_eq!(names(&plan(&entries, true, Some("\\Docs\\"), false)), vec![(2, "".into()), (3, "".into())]);
        assert_eq!(names(&plan(&entries, false, Some("docs"), true)), vec![(2, "".into()), (2, "Zone.Identifier".into())]);
        assert_eq!(all[1].entry, 1, "a stream item points back to the entry that carries it");
    }

    /// A tiny in-memory file system for exercising the scanner.
    struct Mem(Vec<(u64, Vec<u8>)>);
    impl FileSystem for Mem {
        fn cluster_size(&self) -> u64 {
            512
        }
        fn unallocated(&self) -> io::Result<Vec<hfs_fs::Extent>> {
            Ok(Vec::new())
        }
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn root_id(&self) -> u64 {
            0
        }
        fn entries(&self) -> io::Result<Vec<Entry>> {
            Ok(Vec::new())
        }
        fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
            match self.0.iter().find(|(r, _)| *r == id) {
                Some((_, data)) => out.write_all(data).map(|_| data.len() as u64),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "no such file")),
            }
        }
    }

    fn item(record: u64, name: &str, size: u64) -> ScanItem {
        ScanItem { record, stream: String::new(), name: name.into(), path: name.into(), size }
    }

    #[test]
    fn results_arrive_in_order_with_skips_and_failures() {
        let fs = Mem((1..=40u64).map(|i| (i, vec![i as u8; (i * 100) as usize])).collect());
        let mut items: Vec<ScanItem> = (1..=40u64).map(|i| item(i, &format!("f{i}.bin"), i * 100)).collect();
        items.push(item(999, "missing.bin", 5)); // read fails
        let mut seen = Vec::new();
        scan(&fs, &items, 8, Some(3000), &mut |i, it, o| {
            seen.push((i, it.record, match o {
                Outcome::Skipped => "skipped".to_string(),
                Outcome::Failed(_) => "failed".to_string(),
                Outcome::Done(s) => format!("{}", s.size),
            }));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen.iter().map(|s| s.0).collect::<Vec<_>>(), (0..41).collect::<Vec<_>>(), "strictly in order");
        assert_eq!(seen[0].2, "100");
        assert_eq!(seen[29].2, "3000"); // exactly at the limit: read
        assert_eq!(seen[30].2, "skipped"); // over the limit
        assert_eq!(seen[40].2, "failed");
    }

    #[test]
    fn a_callback_error_stops_the_scan_and_is_returned() {
        let fs = Mem((1..=200u64).map(|i| (i, vec![1u8; 1000])).collect());
        let items: Vec<ScanItem> = (1..=200u64).map(|i| item(i, "x.bin", 1000)).collect();
        let mut calls = 0;
        let err = scan(&fs, &items, 4, None, &mut |_, _, _| {
            calls += 1;
            if calls == 5 { Err(io::Error::other("disk full")) } else { Ok(()) }
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "disk full");
        assert_eq!(calls, 5, "no further results are delivered after the error");
    }

    #[test]
    fn a_stop_request_ends_the_scan_part_way_with_an_interrupted_error() {
        use std::sync::atomic::AtomicUsize;
        let fs = Mem((1..=200u64).map(|i| (i, vec![1u8; 1000])).collect());
        let items: Vec<ScanItem> = (1..=200u64).map(|i| item(i, "x.bin", 1000)).collect();
        let delivered = AtomicUsize::new(0);
        let stop = || delivered.load(Ordering::SeqCst) >= 10;
        let err = scan_stoppable(&fs, &items, 4, None, &stop, &mut |_, _, _| {
            delivered.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap_err();
        assert!(is_stopped(&err));
        let n = delivered.load(Ordering::SeqCst);
        assert!(n >= 10, "the first ten results were delivered before the stop: {n}");
        // A stop that is already up delivers nothing.
        let mut calls = 0;
        assert!(scan_stoppable(&fs, &items, 4, None, &|| true, &mut |_, _, _| { calls += 1; Ok(()) }).is_err());
        assert_eq!(calls, 0);
    }
}
