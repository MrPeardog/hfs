//! Background work: reading file contents out of images, and the long case operations.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

use hfs_case::ops::{self, Progress, ScanOptions};
use hfs_case::Case;
use hfs_fs::FileSystem;
use hfs_process::Evidence;

use crate::fmt;

// ---- file contents ----

pub struct ReadRequest {
    pub seq: u64,
    pub evidence_path: String,
    pub partition: usize,
    pub record: u64,
    pub stream: String,
    pub limit: usize,
    /// When set, read this byte range (offset, length) of the partition directly, not a file: a carved file.
    pub raw_range: Option<(u64, u64)>,
}

pub struct Loaded {
    pub bytes: Arc<[u8]>,
    /// The file is longer than what was read.
    pub truncated: bool,
}

pub struct ReadResponse {
    pub seq: u64,
    pub result: Result<Loaded, String>,
}

/// Collects up to `limit` bytes, then fails so the copy stops early.
struct Limited {
    buf: Vec<u8>,
    limit: usize,
    full: bool,
}

impl io::Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = self.limit - self.buf.len();
        if data.len() > room {
            self.buf.extend_from_slice(&data[..room]);
            self.full = true;
            return Err(io::Error::other("read limit reached"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A thread that keeps the volumes it has mounted and answers read requests in order.
pub struct Reader {
    tx: Sender<ReadRequest>,
    pub rx: Receiver<ReadResponse>,
}

impl Reader {
    pub fn start(ctx: eframe::egui::Context) -> Self {
        let (tx, jobs) = channel::<ReadRequest>();
        let (out, rx) = channel();
        thread::spawn(move || {
            let mut mounted: HashMap<(String, usize), Arc<dyn FileSystem>> = HashMap::new();
            while let Ok(mut req) = jobs.recv() {
                // Only the newest request matters when several have queued up behind a slow one.
                while let Ok(newer) = jobs.try_recv() {
                    req = newer;
                }
                let result = read(&mut mounted, &req);
                if out.send(ReadResponse { seq: req.seq, result }).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
        });
        Self { tx, rx }
    }

    pub fn request(&self, req: ReadRequest) {
        let _ = self.tx.send(req);
    }
}

/// Read a byte range of a partition (a carved file), at most `req.limit` bytes of it.
fn read_range(req: &ReadRequest, offset: u64, length: u64) -> Result<Loaded, String> {
    let ev = Evidence::open(Path::new(&req.evidence_path)).map_err(|e| format!("{}: {e}", req.evidence_path))?;
    let part = ev.partition(req.partition).ok_or_else(|| format!("partition {} not found", req.partition))?;
    let vol = ev.volume_image(part);
    let n = length.min(req.limit as u64) as usize;
    let mut buf = vec![0u8; n];
    hfs_image::ImageSource::read_exact_at(vol.as_ref(), offset, &mut buf).map_err(|e| e.to_string())?;
    Ok(Loaded { bytes: buf.into(), truncated: length > n as u64 })
}

pub(crate) fn read(mounted: &mut HashMap<(String, usize), Arc<dyn FileSystem>>, req: &ReadRequest) -> Result<Loaded, String> {
    if let Some((offset, length)) = req.raw_range {
        return read_range(req, offset, length);
    }
    let key = (req.evidence_path.clone(), req.partition);
    let fs = match mounted.get(&key) {
        Some(fs) => fs.clone(),
        None => {
            let ev = Evidence::open(Path::new(&req.evidence_path)).map_err(|e| format!("{}: {e}", req.evidence_path))?;
            let part = ev.partition(req.partition).ok_or_else(|| format!("partition {} not found", req.partition))?;
            let fs: Arc<dyn FileSystem> = Arc::from(ev.mount(part).map_err(|e| e.to_string())?);
            mounted.insert(key, fs.clone());
            fs
        }
    };
    let mut sink = Limited { buf: Vec::new(), limit: req.limit, full: false };
    match fs.copy_stream_to(req.record, &req.stream, &mut sink) {
        Ok(_) => Ok(Loaded { bytes: sink.buf.into(), truncated: false }),
        Err(_) if sink.full => Ok(Loaded { bytes: sink.buf.into(), truncated: true }),
        Err(e) => Err(e.to_string()),
    }
}

// ---- long operations ----

#[derive(Debug, Clone)]
pub enum Job {
    AddImage(PathBuf),
    Verify(i64),
    Reload(i64, usize),
    /// Look for Volume Shadow Copies in an evidence item and list them as volumes (nothing is loaded).
    FindShadow(i64),
    /// Compare two loaded volumes of an evidence item (partition numbers); the result goes to the Tool Results tab.
    ShadowCompare(i64, usize, usize),
    Scan(i64, usize),
    /// Hash and signature scan (mismatches get the MISMATCH status; they are no longer bookmarked automatically).
    SignatureScan(i64, usize),
    Journal(i64, usize),
    /// Set an evidence item's time zone (an IANA name) and re-read its floating (FAT) times in it.
    SetTimeZone(i64, String),
    /// Read an evidence item's container details from the image file again.
    RefreshInfo(i64),
    /// Take an evidence item out of the case's views (reason, examiner); nothing is deleted.
    RemoveEvidence(i64, String, String),
    /// Undo a removal (examiner).
    RestoreEvidence(i64, String),
    /// Carve the chosen volumes for the chosen kinds of file.
    Carve(Vec<CarveTarget>, CarveChoice),
    /// Copy files and folders of a volume to a folder on disk, with a manifest.
    Export(ExportRequest),
    /// Test files of a volume, or the whole volume, for signs of encryption.
    Entropy(EntropyRequest),
    /// Make a hash set (or add to one) from files of the case.
    HashSetCreate(HsCreate),
    /// Search the files of the chosen volumes for keywords.
    KeywordSearch(crate::keyword_ui::KeywordRequest),
    /// Build (or extend) the case's full-text index.
    IndexBuild(crate::index_ui::IndexRequest),
    /// Read the metadata inside files (photo EXIF, document properties, ...) of these volumes.
    Metadata(Vec<(i64, usize)>),
    /// Read the Zone.Identifier streams ("downloaded from") of these volumes.
    Zone(Vec<(i64, usize)>),
    /// Scan the files of these volumes with ClamAV; infected files are flagged in the file tables.
    AvScan(Vec<(i64, usize)>),
    /// Download the newest ClamAV virus definitions (needs internet).
    AvUpdate,
    /// Read the internet history (browsers) of these volumes.
    History(Vec<(i64, usize)>),
    /// Read the Windows registry artifacts of these volumes.
    Artifacts(Vec<(i64, usize)>),
    /// Read the Windows event logs of these volumes.
    Events(Vec<(i64, usize)>),
    /// Read the email files of these volumes (and whether deleted files are included).
    Mail(Vec<(i64, usize)>, bool),
    /// Match the case's stored hashes against these hash set files.
    HashMatch(Vec<PathBuf>),
    /// Run one of Eric Zimmerman's tools on the selected files ("Send to").
    EzTool(EzRequest),
    /// Collect a KAPE target from a volume and run KAPE modules on it.
    Kape(crate::kape_ui::KapeRequest),
    /// Triage of a Windows volume (evidence, partition, read artifacts and events again). With a choice from the Triage
    /// Wizard (case types, and a note for the audit log of what HFS suggested) the choice is kept in the case first;
    /// without one, the case types stored in the case are used.
    Triage(i64, usize, bool, Option<(Vec<hfs_case::casetype::CaseType>, String)>),
}

/// A "Send to" request: the tool, the volume and the selected volume paths.
#[derive(Debug, Clone)]
pub struct EzRequest {
    pub evidence: i64,
    pub part: usize,
    pub tool: String,
    pub paths: Vec<String>,
    /// A window program ("Open with") and not a command-line tool ("Send to").
    pub window: bool,
}

/// Which files of the case go into a custom hash set.
#[derive(Debug, Clone)]
pub enum HsSource {
    /// Files at or under these volume paths (`""` = the whole volume).
    Paths { volume_id: i64, paths: Vec<String> },
    /// The files that carry a bookmark.
    Bookmarks,
    /// These case file ids.
    FileIds(Vec<i64>),
}

/// A custom hash set to make.
#[derive(Debug, Clone)]
pub struct HsCreate {
    pub source: HsSource,
    pub name: String,
    pub kind: hfs_analyze::hashlib::Kind,
    /// Add to the set of that name instead of making a new one.
    pub add: bool,
    /// Hash selected files that were not hashed yet.
    pub hash_missing: bool,
    /// Include deleted files under selected folders.
    pub deleted: bool,
}

/// What to entropy-test.
#[derive(Debug, Clone)]
pub struct EntropyRequest {
    pub evidence: i64,
    pub part: usize,
    /// Volume paths to test; empty = the files the hash scan found to have high entropy.
    pub paths: Vec<String>,
    /// Test the volume's raw bytes instead of its files.
    pub whole_volume: bool,
}

/// What to export, and how.
#[derive(Debug, Clone)]
pub struct ExportRequest {
    pub evidence: i64,
    pub part: usize,
    /// Volume paths (`""` = the whole volume).
    pub paths: Vec<String>,
    pub dest: PathBuf,
    pub deleted: bool,
    pub streams: bool,
    pub full_paths: bool,
    /// Leave out files the antivirus scan flagged (otherwise they are copied and the manifest records the verdict).
    pub leave_out_malware: bool,
}

/// One volume to carve.
#[derive(Debug, Clone)]
pub struct CarveTarget {
    pub evidence: i64,
    pub part: usize,
    /// Search the whole partition instead of the file system's unallocated space.
    pub raw: bool,
}

/// What to carve for, chosen before the carve starts.
#[derive(Debug, Clone, Default)]
pub struct CarveChoice {
    /// Extensions from `hfs_carve::catalog()`; `None` = every kind.
    pub types: Option<Vec<String>>,
    /// Keep each volume's earlier carving results and add to them.
    pub append: bool,
    /// Also save the carved files in this folder.
    pub export_dir: Option<PathBuf>,
    /// The user's own signatures to look for as well.
    pub custom: Vec<hfs_carve::CustomSignature>,
}

impl Job {
    /// Can the user stop this job part way? (The others are short, and stopping them would leave a half-written table.)
    pub fn cancellable(&self) -> bool {
        matches!(self, Job::AddImage(_) | Job::Verify(_) | Job::Scan(..) | Job::SignatureScan(..) | Job::Carve(..) | Job::Export(_) | Job::Entropy(_) | Job::HashMatch(_) | Job::HashSetCreate(_) | Job::KeywordSearch(_) | Job::IndexBuild(_) | Job::Metadata(_) | Job::AvScan(_) | Job::History(_) | Job::Artifacts(_) | Job::Events(_) | Job::Mail(..) | Job::Triage(..))
    }

    /// What a stop leaves behind, for the status line and the audit trail.
    fn stop_note(&self) -> &'static str {
        match self {
            Job::AddImage(_) => "the image is registered, but partitions not reached have no file listing yet (use Reload on them)",
            Job::Verify(_) => "no hash was recorded",
            Job::Scan(..) => "results already stored are kept; run the scan again to finish",
            Job::SignatureScan(..) => "scan results already stored are kept, but nothing was flagged; run the analysis again to finish",
            Job::Carve(..) => "volumes already finished keep their results; the volume being carved was not stored (files already saved to the folder stay there)",
            Job::Export(_) => "files already exported stay in the folder and are listed in the manifest; the file being written was removed",
            Job::Entropy(_) => "results already stored are kept",
            Job::HashMatch(_) => "nothing was changed",
            Job::KeywordSearch(_) => "the hits found so far are kept in the search",
            Job::Metadata(_) => "what was read so far is kept",
            Job::AvUpdate => "freshclam keeps the definitions it had",
            Job::History(_) => "volumes already read keep their history rows",
            Job::AvScan(_) => "verdicts already stored are kept; files not reached have no verdict",
            Job::Artifacts(_) => "volumes already read keep their rows",
            Job::Events(_) => "logs already read keep their events",
            Job::Triage(..) => "artifacts and events already read are kept; no triage run folder was finished",
            Job::Mail(..) => "mail files already read keep their messages",
            Job::IndexBuild(_) => "what was indexed so far is kept and searchable; the volume being indexed is marked incomplete (build it again to finish)",
            Job::HashSetCreate(_) => "the hash set was not saved (files already hashed keep their new hashes)",
            _ => "",
        }
    }

    pub fn title(&self) -> String {
        match self {
            Job::AddImage(p) => format!("Adding {}", p.display()),
            Job::Verify(e) => format!("Verifying evidence {e}"),
            Job::Reload(e, p) => format!("Reloading evidence {e} partition {p}"),
            Job::FindShadow(e) => format!("Looking for shadow copies in evidence {e}"),
            Job::ShadowCompare(e, a, b) => format!("Comparing partition {a} with partition {b} of evidence {e}"),
            Job::Scan(e, p) => format!("Scanning evidence {e} partition {p}"),
            Job::SignatureScan(e, p) => format!("File signature analysis of evidence {e} partition {p}"),
            Job::Journal(e, p) => format!("Loading journal of evidence {e} partition {p}"),
            Job::SetTimeZone(e, z) => format!("Setting the time zone of evidence {e} to {z}"),
            Job::RefreshInfo(e) => format!("Reading the image details of evidence {e}"),
            Job::RemoveEvidence(e, ..) => format!("Removing evidence {e} from the case"),
            Job::RestoreEvidence(e, _) => format!("Restoring evidence {e} to the case"),
            Job::Entropy(r) if r.whole_volume => format!("Entropy test of evidence {} partition {} (whole volume)", r.evidence, r.part),
            Job::Entropy(r) => format!("Entropy test of {} in evidence {} partition {}", if r.paths.is_empty() { "high-entropy files".to_string() } else { format!("{} selected item(s)", r.paths.len()) }, r.evidence, r.part),
            Job::HashSetCreate(r) => format!("{} hash set \"{}\"", if r.add { "Adding to" } else { "Making" }, r.name),
            Job::Metadata(t) => format!("Reading file metadata of {} volume(s)", t.len()),
            Job::Zone(t) => format!("Reading Zone.Identifier (downloaded-from) streams of {} volume(s)", t.len()),
            Job::AvScan(t) => format!("Antivirus scan (ClamAV) of {} volume(s)", t.len()),
            Job::AvUpdate => "Updating the antivirus definitions (ClamAV)".to_string(),
            Job::History(t) => format!("Reading internet history of {} volume(s)", t.len()),
            Job::Artifacts(t) => format!("Reading Windows artifacts of {} volume(s)", t.len()),
            Job::Events(t) => format!("Reading Windows event logs of {} volume(s)", t.len()),
            Job::Triage(e, p, _, _) => format!("Triage of evidence {e} partition {p}"),
            Job::Mail(t, _) => format!("Reading email of {} volume(s)", t.len()),
            Job::IndexBuild(r) => format!("Building the full-text index of {} volume(s)", r.targets.len()),
            Job::KeywordSearch(r) => format!("Keyword search for {} term(s) in {} volume(s)", r.terms.len(), r.targets.len()),
            Job::HashMatch(s) => format!("Matching {} hash set(s) against the case", s.len()),
            Job::EzTool(r) if r.window => format!("Opening {} selected item(s) of evidence {} partition {} in {}", r.paths.len(), r.evidence, r.part, r.tool),
            Job::EzTool(r) => format!("Running {} on {} selected item(s) of evidence {} partition {}", r.tool, r.paths.len(), r.evidence, r.part),
            Job::Kape(r) => format!("KAPE target {}{} on evidence {} partition {}", r.target, if r.modules.is_empty() { String::new() } else { format!(" with {} module(s)", r.modules.len()) }, r.evidence, r.part),
            Job::Export(r) => format!("Exporting {} to {}", if r.paths.iter().all(String::is_empty) { "the whole volume".to_string() } else { format!("{} selected item(s)", r.paths.len()) }, r.dest.display()),
            Job::Carve(targets, choice) => {
                let mut what = choice.types.as_ref().map_or_else(|| "all kinds of file".to_string(), |t| t.join(", "));
                if !choice.custom.is_empty() {
                    let names = choice.custom.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ");
                    what = if choice.types.as_ref().is_some_and(Vec::is_empty) { names } else { format!("{what} and {names}") };
                }
                format!("Carving {} volume(s) for {what}", targets.len())
            }
        }
    }
}

pub enum JobMsg {
    Progress { text: String, fraction: Option<f32> },
    Done(Result<String, String>),
    /// The user stopped the job; says what was kept.
    Stopped(String),
}

pub fn run_job(job: Job, case_path: PathBuf, ctx: eframe::egui::Context, cancel: Arc<AtomicBool>) -> Receiver<JobMsg> {
    let (tx, rx) = channel();
    thread::spawn(move || {
        ops::set_cancel_flag(Some(cancel));
        let send = |m: JobMsg| {
            let _ = tx.send(m);
            ctx.request_repaint();
        };
        let mut progress = |p: Progress<'_>| {
            send(match p {
                Progress::Note(n) => JobMsg::Progress { text: n.to_string(), fraction: None },
                Progress::Hashing { done, total } => {
                    JobMsg::Progress { text: format!("Hashing {} of {}", fmt::human(done), fmt::human(total)), fraction: Some(done as f32 / total.max(1) as f32) }
                }
                Progress::Scanning { done, total } => {
                    JobMsg::Progress { text: format!("Scanning {} of {} files", fmt::thousands(done as u64), fmt::thousands(total as u64)), fraction: Some(done as f32 / total.max(1) as f32) }
                }
                Progress::Entropy { done, total } => {
                    JobMsg::Progress { text: format!("Entropy test {} of {}", fmt::thousands(done as u64), fmt::thousands(total as u64)), fraction: Some(done as f32 / total.max(1) as f32) }
                }
                Progress::Exporting { done, total, bytes } => {
                    JobMsg::Progress { text: format!("Exporting {} of {} items ({} written)", fmt::thousands(done as u64), fmt::thousands(total as u64), fmt::human(bytes)), fraction: Some(done as f32 / total.max(1) as f32) }
                }
                Progress::Carving { done, total } => {
                    JobMsg::Progress { text: format!("Searching unallocated space: {} of {}", fmt::human(done), fmt::human(total)), fraction: Some(done as f32 / total.max(1) as f32) }
                }
            });
        };
        let (title, note) = (job.title(), job.stop_note());
        let stopped = std::cell::Cell::new(false);
        let result = (|| -> Result<String, String> {
            let mut case = Case::open(&case_path).map_err(|e| e.to_string())?;
            let err = |e: hfs_case::Error| {
                stopped.set(stopped.get() || ops::is_cancel(&e));
                e.to_string()
            };
            let r = match job {
                Job::AddImage(p) => ops::add_image(&mut case, &p, None, false, &mut progress).map(|r| format!("{r:?}")).map_err(err),
                Job::Verify(e) => ops::verify_evidence(&mut case, e, &mut progress).map(|r| format!("{r:?}")).map_err(err),
                Job::Reload(e, p) => ops::reload_volume(&mut case, e, Some(p)).map(|r| format!("{} entries in {:.1}s", fmt::thousands(r.entries as u64), r.seconds)).map_err(err),
                Job::FindShadow(e) => hfs_case::vss::register_snapshots(&mut case, e).map(|n| format!("{n} new shadow copy volume(s) listed (load the ones you want from the Evidence tab)")).map_err(err),
                Job::ShadowCompare(e, a, b) => hfs_case::vss::compare_to_results(&mut case, e, a, b)
                    .map(|r| format!("{} change(s): {} (see the Tool Results tab)", r.total, r.counts.iter().map(|(k, n)| format!("{n} {}", k.label().to_lowercase())).collect::<Vec<_>>().join(", ")))
                    .map_err(err),
                Job::Scan(e, p) => ops::scan_volume(&mut case, e, Some(p), &ScanOptions::default(), &mut progress)
                    .map(|r| format!("{} items in {:.0}s {:?}", fmt::thousands(r.items as u64), r.seconds, r.counts))
                    .map_err(err),
                Job::SignatureScan(e, p) => ops::scan_volume(&mut case, e, Some(p), &ScanOptions::default(), &mut progress)
                    .map_err(err)
                    // Mismatches are not bookmarked any more (too many false positives): the MISMATCH status
                    // is stored and can be filtered in the file list, and the examiner bookmarks what matters.
                    .map(|r| format!("{} items in {:.0}s {:?}", fmt::thousands(r.items as u64), r.seconds, r.counts)),
                Job::Journal(e, p) => ops::load_journal(&mut case, e, Some(p)).map(|r| format!("{r:?}")).map_err(err),
                Job::RemoveEvidence(e, reason, by) => case.remove_evidence(e, &reason, &by).map(|_| "removed from the case (nothing deleted)".to_string()).map_err(err),
                Job::RestoreEvidence(e, by) => case.restore_evidence(e, &by).map(|_| "restored to the case".to_string()).map_err(err),
                Job::RefreshInfo(e) => case.refresh_evidence_info(e).map(|n| format!("{n} image details read")).map_err(err),
                Job::SetTimeZone(e, zone) => case.set_evidence_tz(e, &zone).map(|n| format!("{n} files with local times re-read")).map_err(err),
                Job::Entropy(r) if r.whole_volume => hfs_case::entropy::test_volume(&mut case, r.evidence, Some(r.part), 512, &mut progress)
                    .map(|x| format!("{}: {:.4} bits per byte over {}", x.verdict.label(), x.entropy, fmt::human(x.bytes)))
                    .map_err(err),
                Job::Entropy(r) => {
                    let opts = hfs_case::entropy::EntropyOptions { paths: r.paths, ..Default::default() };
                    hfs_case::entropy::test_files(&mut case, r.evidence, Some(r.part), &opts, &mut progress)
                        .map(|s| format!("{} file(s) tested, {} unreadable {:?}", s.tested, s.failed, s.by_verdict))
                        .map_err(err)
                }
                Job::HashSetCreate(r) => (|| {
                    let ids = match &r.source {
                        HsSource::Paths { volume_id, paths } => hfs_case::hashsets::files_under(&case, *volume_id, paths, r.deleted)?,
                        HsSource::Bookmarks => hfs_case::hashsets::bookmarked_files(&case)?,
                        HsSource::FileIds(ids) => ids.clone(),
                    };
                    let opts = hfs_case::hashsets::FromFilesOptions { add_to_existing: r.add, hash_missing: r.hash_missing };
                    hfs_case::hashsets::create_from_files(&mut case, &hfs_case::hashsets::library_dir(), &r.name, r.kind, &ids, &opts, &mut progress)
                })()
                .map(|x| format!("{}: {} of {} file(s) contributed ({} hashed now, {} left out); {} hashes", x.meta.name, x.contributed, x.selected, x.hashed_now, x.skipped, fmt::thousands(x.meta.total())))
                .map_err(err),
                Job::Metadata(targets) => hfs_case::metadata::extract_volumes(&mut case, &targets, &hfs_case::metadata::MetadataOptions::default(), &mut progress)
                    .map(|x| format!("{} file(s) read, {} with metadata, {} item(s)", fmt::thousands(x.files_read as u64), fmt::thousands(x.files_with as u64), fmt::thousands(x.items as u64)))
                    .map_err(err),
                Job::Zone(targets) => hfs_case::zone::collect(&mut case, &targets, &mut progress)
                    .map(|x| format!("{} Zone.Identifier stream(s) read, {} with a zone", fmt::thousands(x.streams_read as u64), fmt::thousands(x.with_zone as u64)))
                    .map_err(err),
                Job::History(targets) => hfs_case::history::collect(&mut case, &targets, &mut progress)
                    .map(|x| format!("{} history row(s): {}", fmt::thousands(x.rows as u64), if x.by_browser.is_empty() { "no browsers found".to_string() } else { x.by_browser.iter().map(|(b, n)| format!("{b} {n}")).collect::<Vec<_>>().join(", ") }))
                    .map_err(err),
                Job::AvUpdate => hfs_case::av::update_definitions(&mut |m| progress(hfs_case::ops::Progress::Note(m))).map(|t| t.lines().last().unwrap_or("done").to_string()).map_err(err),
                Job::AvScan(targets) => hfs_case::av::scan_volumes(&mut case, &targets, &hfs_case::av::AvOptions::default(), &mut progress)
                    .map(|x| {
                        let skipped = if x.skipped > 0 { format!(", {} too large to scan", x.skipped) } else { String::new() };
                        let errors = if x.errors > 0 { format!(", {} could not be scanned", x.errors) } else { String::new() };
                        format!("{} file(s) scanned, {} FLAGGED as malware{skipped}{errors}. Engine: {}. A clean result is not proof a file is safe.", fmt::thousands(x.scanned as u64), x.infected, x.engine)
                    })
                    .map_err(err),
                Job::Triage(ev, part, refresh, choice) => (|| {
                    // The Triage Wizard's choice is kept in the case (audit-logged when it changes), with what HFS suggested.
                    if let Some((types, note)) = &choice {
                        if hfs_case::casetype::selected(&case)? != *types {
                            hfs_case::casetype::set_selected(&case, types)?;
                        }
                        if !note.is_empty() {
                            case.log("case-type-suggestion", note)?;
                        }
                    }
                    hfs_case::triage::run(&mut case, &hfs_case::triage::Options { evidence_id: ev, part: Some(part), refresh, case_types: None }, &mut progress)
                })()
                .map(|x| {
                    let typed = if x.case_types.is_empty() { String::new() } else { format!("; case type {}: {} targeted", hfs_case::casetype::labels(&x.case_types), x.targeted) };
                    format!("{} finding(s) ({} high, {} medium){typed}; {} output file(s) in {} (see the Tool Results tab)", x.findings, x.high, x.medium, x.outputs.len(), x.folder.join("out").display())
                })
                .map_err(err),
                Job::Events(targets) => hfs_case::events::collect(&mut case, &targets, &hfs_case::events::EventsOptions::default(), &mut progress)
                    .map(|x| format!("{} log(s), {} event(s){}", x.logs, fmt::thousands(x.events as u64), if x.notes.is_empty() { String::new() } else { format!(", {} note(s) (see the Events tab)", x.notes.len()) }))
                    .map_err(err),
                Job::Mail(targets, deleted) => hfs_case::mail::collect(&mut case, &targets, &hfs_case::mail::MailOptions { include_deleted: deleted, ..Default::default() }, &mut progress)
                    .map(|x| format!("{} mail file(s), {} message(s), {} attachment(s){}", x.files, fmt::thousands(x.messages as u64), fmt::thousands(x.attachments as u64), if x.notes.is_empty() { String::new() } else { format!(", {} note(s) (see the Email tab)", x.notes.len()) }))
                    .map_err(err),
                Job::Artifacts(targets) => hfs_case::artifacts::collect(&mut case, &targets, &mut progress)
                    .map(|x| format!("{} hive(s) read, {} row(s){}", x.hives, fmt::thousands(x.rows as u64), if x.notes.is_empty() { String::new() } else { format!(", {} note(s) (see the Artifacts tab)", x.notes.len()) }))
                    .map_err(err),
                Job::IndexBuild(r) => {
                    let o = hfs_case::index::IndexOptions { tokenizer: r.tokenizer, include_deleted: r.deleted, max_file_bytes: r.max_file_mb * 1024 * 1024, strings: r.strings.clone(), unallocated: r.unallocated, exclude: r.exclude.clone(), ..Default::default() };
                    hfs_case::index::build(&mut case, &r.targets, &o, &mut progress)
                        .map(|x| format!("{} file(s) seen, {} with text, {} document(s), {} of text", fmt::thousands(x.files_seen as u64), fmt::thousands(x.files_read as u64), fmt::thousands(x.docs as u64), fmt::human(x.text_bytes)))
                        .map_err(err)
                }
                Job::KeywordSearch(r) => {
                    let o = hfs_case::keyword::SearchOptions {
                        name: r.name.clone(),
                        terms: r.terms.clone(),
                        options: r.options.clone(),
                        folder: r.folder.clone(),
                        include_deleted: r.deleted,
                        include_streams: r.streams,
                        ..Default::default()
                    };
                    hfs_case::keyword::search_volumes(&mut case, &r.targets, &o, &mut progress)
                        .map(|x| {
                            let per: Vec<String> = x.per_term.iter().map(|(t, n)| format!("{t}: {n}")).collect();
                            format!("{} hit(s) in {} of {} file(s) read ({}){}", fmt::thousands(x.hits as u64), fmt::thousands(x.files_with_hits as u64), fmt::thousands(x.files as u64), per.join("; "), if x.notes.is_empty() { String::new() } else { format!("; {} note(s), see the search's notes", x.notes.len()) })
                        })
                        .map_err(err)
                }
                Job::HashMatch(sets) => hfs_case::hashsets::match_case(&mut case, &sets, &mut progress)
                    .map(|r| r.sets.iter().map(|s| format!("{}: {} file(s), {} carved", s.name, fmt::thousands(s.files), s.carved)).collect::<Vec<_>>().join("; "))
                    .map_err(err),
                Job::EzTool(r) => {
                    let dir = hfs_case::eztools::tools_dir().ok_or_else(|| "no Zimmerman tools folder is set".to_string())?;
                    if r.window {
                        hfs_case::eztools::open_with(&case, &r.tool, &dir, r.evidence, Some(r.part), &r.paths, &mut progress)
                            .map(|x| format!("{} started on a copy in {}{}", x.tool, x.folder.join("in").display(), if x.loaded_by_argument { "" } else { ": open the copy from its File menu (File Explorer shows it)" }))
                            .map_err(err)
                    } else {
                        hfs_case::eztools::run_selected(&case, &r.tool, &dir, r.evidence, Some(r.part), &r.paths, &mut progress)
                            .map(|x| format!("{} {} finished (exit code {}): {} output file(s) in {}", x.tool, x.version, x.exit_code.map_or("none".to_string(), |c| c.to_string()), x.outputs.len(), x.folder.join("out").display()))
                            .map_err(err)
                    }
                }
                Job::Kape(r) => {
                    let job = hfs_case::kape::Job { kape: &r.dir, evidence_id: r.evidence, part: Some(r.part), target: Some(&r.target), modules: &r.modules };
                    hfs_case::kape::run(&case, &job, &mut progress)
                        .map(|x| format!("{} file(s) collected, {} output file(s) in {} (see the Tool Results tab)", x.inputs, x.outputs.len(), x.folder.join("out").display()))
                        .map_err(err)
                }
                Job::Export(r) => {
                    let opts = hfs_case::export::ExportOptions { dest: &r.dest, include_deleted: r.deleted, include_streams: r.streams, full_paths: r.full_paths, flagged: if r.leave_out_malware { hfs_case::export::Flagged::LeaveOut } else { hfs_case::export::Flagged::Include } };
                    hfs_case::export::export_paths(&case, r.evidence, Some(r.part), &r.paths, &opts, &mut progress)
                        .map(|x| format!("{} file(s), {} folder(s), {}, {} failed; manifest {}", x.files, x.folders, fmt::human(x.bytes), x.failed, x.manifest.display()))
                        .map_err(err)
                }
                Job::Carve(targets, choice) => {
                    let (mut files, mut bytes) = (0usize, 0u64);
                    let mut by_ext: std::collections::BTreeMap<String, usize> = Default::default();
                    for (i, t) in targets.iter().enumerate() {
                        progress(Progress::Note(&format!("Volume {} of {}: evidence {} partition {}", i + 1, targets.len(), t.evidence, t.part)));
                        let opts = ops::CarveOptions { raw: t.raw, types: choice.types.clone(), append: choice.append, export_dir: choice.export_dir.as_deref(), custom: choice.custom.clone(), ..Default::default() };
                        let r = ops::carve_volume(&mut case, t.evidence, Some(t.part), &opts, &mut progress)
                            .map_err(|e| format!("evidence {} partition {}: {}", t.evidence, t.part, err(e)))?;
                        files += r.hits;
                        bytes += r.space_bytes;
                        for (k, v) in r.by_ext {
                            *by_ext.entry(k).or_default() += v;
                        }
                    }
                    Ok(format!("{} files from {} in {} volume(s) {:?}", fmt::thousands(files as u64), fmt::human(bytes), targets.len(), by_ext))
                }
            };
            if stopped.get() {
                let _ = case.log("stopped", &format!("{title}: stopped by the user; {note}"));
            }
            r
        })();
        send(if stopped.get() { JobMsg::Stopped(note.to_string()) } else { JobMsg::Done(result) });
    });
    rx
}
