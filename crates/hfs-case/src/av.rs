//! Antivirus scan of the files of a volume with ClamAV (the `clamd` daemon, started by HFS or already running).
//!
//! Each file is streamed from the evidence straight to `clamd` over a local socket (the INSTREAM command), so nothing is
//! written to disk and Windows Defender has nothing to quarantine. The verdict of every file is kept in the case
//! (`av_results`), with the engine and signature-database version, so a result can always be explained later.
//! A "Clean" verdict only says the scanner found nothing; it is never proof that a file is safe.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use hfs_process::scan as pscan;
use rusqlite::params;

use crate::ops::{cancel_handle, check_cancel, open_image, pick_volume, Progress};
use crate::{now_utc, other, Case, Error, Result, SCAN_BATCH};

/// The port a ClamAV daemon started by hand listens on by default.
pub const DEFAULT_PORT: u16 = 3310;
/// INSTREAM chunk size.
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Infected(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct AvOptions {
    pub include_deleted: bool,
    /// Files larger than this are not scanned (recorded as "Skipped"); clamd's own stream limit applies as well.
    pub max_file_bytes: u64,
    pub threads: Option<usize>,
    /// Use the clamd already listening here instead of starting one.
    pub address: Option<SocketAddr>,
}

impl Default for AvOptions {
    fn default() -> Self {
        AvOptions { include_deleted: false, max_file_bytes: 100 << 20, threads: None, address: None }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AvReport {
    pub scanned: usize,
    pub infected: usize,
    pub errors: usize,
    pub skipped: usize,
    pub seconds: f64,
    /// "ClamAV 1.4.2/27500/Tue Nov 4 ..." as clamd reports it.
    pub engine: String,
}

// ---- the clamd protocol ----

fn read_reply(s: &mut TcpStream) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 512];
    loop {
        let n = s.read(&mut b)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[..n]);
        if out.contains(&0) {
            break;
        }
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    Ok(String::from_utf8_lossy(&out[..end]).trim().to_string())
}

fn command(addr: SocketAddr, cmd: &str, timeout: Duration) -> io::Result<String> {
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(format!("z{cmd}\0").as_bytes())?;
    read_reply(&mut s)
}

/// Is a clamd answering at `addr`?
pub fn ping(addr: SocketAddr) -> bool {
    command(addr, "PING", Duration::from_secs(3)).is_ok_and(|r| r == "PONG")
}

/// The engine, signature database and database date, as clamd reports them.
pub fn version(addr: SocketAddr) -> io::Result<String> {
    command(addr, "VERSION", Duration::from_secs(10))
}

/// Sends what is written to it as INSTREAM chunks.
struct Chunked<'a> {
    s: &'a mut TcpStream,
}

impl Write for Chunked<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for part in b.chunks(CHUNK) {
            self.s.write_all(&(part.len() as u32).to_be_bytes())?;
            self.s.write_all(part)?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Turn clamd's reply to a scan into a verdict: "stream: OK", "stream: Name FOUND" or "... ERROR".
pub fn parse_reply(reply: &str) -> Verdict {
    let r = reply.trim();
    if let Some(rest) = r.strip_suffix(" FOUND") {
        let name = rest.split_once(": ").map_or(rest, |(_, n)| n);
        Verdict::Infected(name.trim().to_string())
    } else if r.ends_with(" OK") || r == "OK" {
        Verdict::Clean
    } else {
        Verdict::Error(r.strip_suffix(" ERROR").unwrap_or(r).to_string())
    }
}

/// Scan data produced by `feed` (it writes the file's bytes to the writer it is given).
pub fn scan_with(addr: SocketAddr, feed: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>) -> io::Result<Verdict> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    s.set_read_timeout(Some(Duration::from_secs(600)))?;
    s.set_write_timeout(Some(Duration::from_secs(600)))?;
    s.write_all(b"zINSTREAM\0")?;
    let fed = feed(&mut Chunked { s: &mut s });
    match fed {
        Ok(()) => {
            s.write_all(&0u32.to_be_bytes())?;
        }
        // The file could not be read (or the job was stopped): drop the connection, nothing is judged.
        Err(e) if !matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => return Err(e),
        // clamd closed the connection early (its size limit): its reply says why.
        Err(_) => {}
    }
    Ok(parse_reply(&read_reply(&mut s)?))
}

/// Scan a buffer (used by the tests and for small things).
pub fn scan_bytes(addr: SocketAddr, data: &[u8]) -> io::Result<Verdict> {
    scan_with(addr, &mut |w| w.write_all(data))
}

// ---- finding and starting the engine ----

/// Where the ClamAV programs are: `$HFS_AV`, an `av` folder beside the program, or `av` in the tools folder.
pub fn av_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("HFS_AV").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("av")));
    let in_tools = crate::eztools::tools_dir().map(|t| t.join("av"));
    [beside, in_tools].into_iter().flatten().find(|d| d.join("clamd.exe").is_file() || d.join("clamd").is_file())
}

fn clamd_exe(dir: &Path) -> Option<PathBuf> {
    ["clamd.exe", "clamd"].iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

/// Where the signature database lives: `$HFS_AV_DB` or `%APPDATA%\hfs\av\db`.
pub fn db_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_AV_DB").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("hfs").join("av").join("db")
}

/// Has the database folder any signature files?
pub fn has_definitions(db: &Path) -> bool {
    std::fs::read_dir(db).is_ok_and(|d| d.flatten().any(|e| matches!(e.path().extension().and_then(|x| x.to_str()), Some("cvd" | "cld" | "cud"))))
}

/// Download or refresh the virus definitions with `freshclam` (needs internet). Returns freshclam's output.
/// The configuration is written by HFS (database folder `db_dir()`, official mirror), so no user config is needed.
pub fn update_definitions(progress: &mut dyn FnMut(&str)) -> Result<String> {
    let Some(dir) = av_dir() else {
        return other("ClamAV was not found (no `av` folder with freshclam beside HFS); install the Antivirus component or set HFS_AV");
    };
    let exe = ["freshclam.exe", "freshclam"].iter().map(|n| dir.join(n)).find(|p| p.is_file()).ok_or_else(|| Error::Other(format!("freshclam was not found in {}", dir.display())))?;
    let db = db_dir();
    std::fs::create_dir_all(&db)?;
    let conf_dir = std::env::temp_dir().join(format!("hfs-freshclam-{}", std::process::id()));
    std::fs::create_dir_all(&conf_dir)?;
    let conf = conf_dir.join("freshclam.conf");
    std::fs::write(&conf, format!("DatabaseDirectory {}\nDatabaseMirror database.clamav.net\nConnectTimeout 30\nReceiveTimeout 0\n", db.display()))?;
    progress("downloading virus definitions with freshclam (the first download is about 200 MB)");
    let out = Command::new(&exe).arg("--config-file").arg(&conf).current_dir(&dir).stdin(Stdio::null()).output();
    let _ = std::fs::remove_dir_all(&conf_dir);
    let out = out?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return other(format!("freshclam failed ({}): {}", out.status, text.trim()));
    }
    Ok(text)
}

/// A running clamd: one found already listening, or one HFS started (and stops again when this is dropped).
pub struct Engine {
    pub addr: SocketAddr,
    child: Option<Child>,
}

impl Engine {
    /// Use `wanted` if given, else a daemon already listening on the default port, else start one from the ClamAV folder.
    pub fn start(wanted: Option<SocketAddr>, progress: &mut dyn FnMut(&str)) -> Result<Engine> {
        let local = SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT));
        for addr in wanted.into_iter().chain(std::iter::once(local)) {
            if ping(addr) {
                return Ok(Engine { addr, child: None });
            }
            if wanted == Some(addr) {
                return other(format!("no ClamAV daemon answers at {addr}"));
            }
        }
        let Some(dir) = av_dir() else {
            return other("ClamAV was not found. Put its programs (clamd, freshclam) in an `av` folder beside HFS or in the tools folder, or start clamd yourself.");
        };
        let exe = clamd_exe(&dir).ok_or_else(|| Error::Other(format!("clamd was not found in {}", dir.display())))?;
        let db = db_dir();
        if !has_definitions(&db) {
            return other(format!("there are no virus definitions in {}; update them first (freshclam)", db.display()));
        }
        // A free port on this machine only.
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let conf_dir = std::env::temp_dir().join(format!("hfs-clamd-{}", std::process::id()));
        std::fs::create_dir_all(&conf_dir)?;
        let conf = conf_dir.join("clamd.conf");
        std::fs::write(
            &conf,
            format!("TCPSocket {port}\nTCPAddr 127.0.0.1\nDatabaseDirectory {}\nForeground yes\nStreamMaxLength 400M\nMaxThreads 8\nMaxScanSize 400M\nMaxFileSize 400M\n", db.display()),
        )?;
        progress("starting the ClamAV engine and loading its signatures (this can take a minute)");
        let child = Command::new(&exe).arg("--config-file").arg(&conf).current_dir(&dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        let mut engine = Engine { addr: SocketAddr::from(([127, 0, 0, 1], port)), child: Some(child) };
        let began = Instant::now();
        loop {
            if ping(engine.addr) {
                return Ok(engine);
            }
            if let Some(c) = engine.child.as_mut() {
                if let Ok(Some(status)) = c.try_wait() {
                    return other(format!("clamd stopped while starting ({status}); check the definitions in {}", db.display()));
                }
            }
            if began.elapsed() > Duration::from_secs(600) {
                return other("clamd did not become ready within 10 minutes");
            }
            check_cancel().map_err(Error::Io)?;
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = command(self.addr, "SHUTDOWN", Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(300));
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

// ---- the job ----

pub(crate) struct Stored {
    pub(crate) file_id: i64,
    pub(crate) verdict: &'static str,
    pub(crate) signature: Option<String>,
    pub(crate) detail: Option<String>,
}

pub(crate) fn flush_batch(case: &mut Case, batch: &mut Vec<Stored>, engine: &str) -> Result<()> {
    let tx = case.conn.transaction()?;
    {
        let mut st = tx.prepare("INSERT OR REPLACE INTO av_results(file_id, stream, verdict, signature, detail, scanned_at, engine) VALUES (?, '', ?, ?, ?, ?, ?)")?;
        let now = now_utc();
        for r in batch.iter() {
            st.execute(params![r.file_id, r.verdict, r.signature, r.detail, now, engine])?;
        }
    }
    tx.commit()?;
    batch.clear();
    Ok(())
}

struct Poll<'a>(&'a mut dyn Write, &'a (dyn Fn() -> bool + Sync));

impl Write for Poll<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if (self.1)() {
            return Err(pscan::stopped());
        }
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Scan the files of the chosen volumes `(evidence id, partition)`, replacing the results stored for them before.
pub fn scan_volumes(case: &mut Case, targets: &[(i64, usize)], o: &AvOptions, progress: &mut dyn FnMut(Progress)) -> Result<AvReport> {
    let started = Instant::now();
    if targets.is_empty() {
        return other("no volumes chosen");
    }
    let mut note = |t: &str| progress(Progress::Note(t));
    let engine = Engine::start(o.address, &mut note)?;
    let version = version(engine.addr).unwrap_or_else(|_| "unknown ClamAV version".into());
    case.log("av-start", &format!("{} volume(s); engine: {version}", targets.len()))?;
    let mut report = AvReport { engine: version.clone(), ..Default::default() };
    let outcome = (|| -> Result<()> {
        for (evidence_id, part) in targets {
            let row = case.evidence_by_id(*evidence_id)?;
            let vol = pick_volume(case, *evidence_id, Some(*part))?;
            progress(Progress::Note(&format!("antivirus scan of {} partition {}", row.label, vol.idx)));
            let ev = open_image(&row)?;
            let partition = ev.partition(vol.idx).ok_or_else(|| Error::Other(format!("partition {} is not in the image", vol.idx)))?;
            let fs = ev.mount(partition)?;
            let (ids, entries): (Vec<i64>, Vec<_>) = case.load_entries(vol.id)?.into_iter().unzip();
            let all = pscan::plan(&entries, o.include_deleted, None, false);
            let (planned, big): (Vec<_>, Vec<_>) = all.into_iter().filter(|p| p.item.size > 0).partition(|p| p.item.size <= o.max_file_bytes);
            let items: Vec<pscan::ScanItem> = planned.iter().map(|p| p.item.clone()).collect();
            case.conn.execute("DELETE FROM av_results WHERE file_id IN (SELECT id FROM files WHERE volume_id = ?)", [vol.id])?;
            let mut batch: Vec<Stored> = Vec::new();
            for p in &big {
                report.skipped += 1;
                batch.push(Stored { file_id: ids[p.entry], verdict: "Skipped", signature: None, detail: Some(format!("larger than {} MB", o.max_file_bytes >> 20)) });
            }
            let handle = cancel_handle();
            let stop = move || handle.as_ref().is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));
            let threads = o.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get().min(4)));
            let addr = engine.addr;
            let work = |fs: &dyn hfs_fs::FileSystem, it: &pscan::ScanItem, stop: &(dyn Fn() -> bool + Sync)| -> io::Result<Verdict> {
                scan_with(addr, &mut |w| fs.copy_stream_to(it.record, &it.stream, &mut Poll(w, stop)).map(|_| ()))
            };
            let (mut done, total) = (0usize, items.len());
            let res = pscan::map_stoppable(fs.as_ref(), &items, threads, Some(o.max_file_bytes), &stop, &work, &mut |i, _it, r| {
                check_cancel()?;
                done += 1;
                let id = ids[planned[i].entry];
                let stored = match r {
                    Some(Ok(Verdict::Clean)) => {
                        report.scanned += 1;
                        Stored { file_id: id, verdict: "Clean", signature: None, detail: None }
                    }
                    Some(Ok(Verdict::Infected(sig))) => {
                        report.scanned += 1;
                        report.infected += 1;
                        Stored { file_id: id, verdict: "Infected", signature: Some(sig), detail: None }
                    }
                    Some(Ok(Verdict::Error(why))) => {
                        report.errors += 1;
                        Stored { file_id: id, verdict: "Error", signature: None, detail: Some(why) }
                    }
                    Some(Err(e)) => {
                        report.errors += 1;
                        Stored { file_id: id, verdict: "Error", signature: None, detail: Some(e.to_string()) }
                    }
                    None => return Ok(()),
                };
                batch.push(stored);
                if batch.len() >= SCAN_BATCH {
                    flush_batch(case, &mut batch, &version).map_err(|e| io::Error::other(e.to_string()))?;
                }
                if done.is_multiple_of(100) {
                    progress(Progress::Scanning { done, total });
                }
                Ok(())
            });
            flush_batch(case, &mut batch, &version)?;
            case.conn.execute(
                "INSERT OR REPLACE INTO av_runs(volume_id, ran_at, files_scanned, infected, errors, skipped, engine) VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![vol.id, now_utc(), report.scanned as i64, report.infected as i64, report.errors as i64, report.skipped as i64, version],
            )?;
            res?;
        }
        Ok(())
    })();
    report.seconds = started.elapsed().as_secs_f64();
    match &outcome {
        Ok(()) => case.log("av-scan", &format!("{} file(s) scanned, {} flagged, {} error(s), {} too large, in {:.1}s; engine: {version}", report.scanned, report.infected, report.errors, report.skipped, report.seconds))?,
        Err(e) => case.log("av-stopped", &format!("stopped: {e}; results so far are kept"))?,
    }
    outcome?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A stand-in for clamd that speaks the same protocol: PING, VERSION and INSTREAM (EICAR is "found").
    fn fake_clamd() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut s) = conn else { break };
                std::thread::spawn(move || {
                    let mut cmd = Vec::new();
                    let mut b = [0u8; 1];
                    while s.read(&mut b).unwrap_or(0) == 1 {
                        if b[0] == 0 {
                            break;
                        }
                        cmd.push(b[0]);
                    }
                    match &cmd[..] {
                        b"zPING" => {
                            let _ = s.write_all(b"PONG\0");
                        }
                        b"zVERSION" => {
                            let _ = s.write_all(b"ClamAV 1.4.2/27500/Tue Nov  4 08:00:00 2026\0");
                        }
                        b"zINSTREAM" => {
                            let mut data = Vec::new();
                            loop {
                                let mut len = [0u8; 4];
                                if s.read_exact(&mut len).is_err() {
                                    return;
                                }
                                let n = u32::from_be_bytes(len) as usize;
                                if n == 0 {
                                    break;
                                }
                                let mut part = vec![0u8; n];
                                if s.read_exact(&mut part).is_err() {
                                    return;
                                }
                                data.extend_from_slice(&part);
                            }
                            let found = data.windows(EICAR.len()).any(|w| w == EICAR);
                            let _ = s.write_all(if found { b"stream: Eicar-Test-Signature FOUND\0" } else { b"stream: OK\0" });
                        }
                        _ => {
                            let _ = s.write_all(b"UNKNOWN COMMAND\0");
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn replies_become_verdicts() {
        assert_eq!(parse_reply("stream: OK"), Verdict::Clean);
        assert_eq!(parse_reply("stream: Win.Trojan.Agent-123 FOUND"), Verdict::Infected("Win.Trojan.Agent-123".into()));
        assert_eq!(parse_reply("INSTREAM size limit exceeded. ERROR"), Verdict::Error("INSTREAM size limit exceeded.".into()));
    }

    #[test]
    fn the_client_speaks_the_clamd_protocol() {
        let addr = fake_clamd();
        assert!(ping(addr));
        assert!(version(addr).unwrap().starts_with("ClamAV 1.4.2"));
        assert_eq!(scan_bytes(addr, b"an ordinary document").unwrap(), Verdict::Clean);
        let mut bad = vec![b'a'; 200_000]; // spans several chunks
        bad.extend_from_slice(EICAR);
        bad.extend_from_slice(&[b'z'; 5000]);
        assert_eq!(scan_bytes(addr, &bad).unwrap(), Verdict::Infected("Eicar-Test-Signature".into()));
        // nothing listening: an error, not a verdict
        let dead = SocketAddr::from(([127, 0, 0, 1], 1));
        assert!(!ping(dead));
        assert!(scan_bytes(dead, b"x").is_err());
    }

    /// Needs the real ClamAV (`HFS_AV` set) and downloaded definitions: `cargo test -p hfs-case real_clamd -- --ignored`.
    #[test]
    #[ignore]
    fn real_clamd_detects_eicar_and_passes_clean_data() {
        let mut engine = Engine::start(None, &mut |_| {}).expect("engine starts");
        assert!(version(engine.addr).unwrap().starts_with("ClamAV"));
        assert_eq!(scan_bytes(engine.addr, b"an ordinary document").unwrap(), Verdict::Clean);
        // The real EICAR signature is anchored at the start of the data (padding in front hides it), so scan it alone.
        match scan_bytes(engine.addr, EICAR).unwrap() {
            Verdict::Infected(sig) => assert!(sig.contains("Eicar"), "{sig}"),
            v => panic!("EICAR not detected: {v:?}"),
        }
        let _ = &mut engine;
    }

    #[test]
    fn an_unreadable_file_is_an_error_and_not_a_verdict() {
        let addr = fake_clamd();
        let r = scan_with(addr, &mut |_| Err(io::Error::other("read failed")));
        assert!(r.is_err());
    }
}
