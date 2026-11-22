//! Hand-off to Eric Zimmerman's command-line tools (PECmd, MFTECmd, ...), which the examiner installs themselves.
//!
//! HFS never bundles or downloads the tools. A run: the files the tool reads are exported from the evidence into a
//! work folder (hashed, manifest, audit-logged by `export`), the tool is run as a separate process on that copy, and
//! what it wrote is hashed. `run.json` in the run's folder records the tool, its version and SHA-256, the command
//! line, the input manifest and the outputs with their SHA-256; the case's audit log gets one line pointing to it.
//! The evidence is only ever read.
//!
//! Work folder: `<case file>.hfsout/eztools/<UTC time>-<tool>/{in,out,log.txt,run.json}`.
//! Tools folder: `$HFS_EZTOOLS`, else the path written in `%APPDATA%\hfs\eztools.txt`. Each tool may sit directly in
//! it or in a folder of its own up to two levels down (the zips unpack that way).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hfs_fs::time::format_utc;
use hfs_fs::Entry;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::export::{export_paths, ExportOptions};
use crate::ops::Progress;
use crate::{other, Case, Result};

/// Where things are for one run, handed to a tool's argument builder.
pub struct Ctx<'a> {
    /// The folder the selected paths were exported into.
    pub input: &'a Path,
    /// Each selected path as exported, in selection order.
    pub staged: &'a [PathBuf],
    pub output: &'a Path,
    /// The CSV name to ask for (`<Tool>.csv`).
    pub csv: &'a str,
    /// The folder holding the tool's program (maps, batch files and the like sit next to it).
    pub exe_dir: &'a Path,
}

/// A tool HFS knows how to feed.
pub struct Tool {
    pub name: &'static str,
    pub exe: &'static str,
    pub reads: &'static str,
    /// Volume paths to export for it, from the file listing (empty when the volume has nothing for it).
    select: fn(&[Entry]) -> Vec<String>,
    /// Keep each selected path's whole path under the input folder (needed when the tool looks at a tree).
    full_paths: bool,
    args: fn(&Ctx) -> Vec<String>,
    /// Run on real evidence data here (otherwise the argument syntax is from the tool's own help only).
    pub checked: bool,
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn live(entries: &[Entry], pred: impl Fn(&str, &Entry) -> bool) -> Vec<String> {
    let mut v: Vec<String> = entries.iter().filter(|e| !e.deleted && pred(&e.path.to_lowercase(), e)).map(|e| e.path.clone()).collect();
    v.sort();
    v
}

fn dir_ending(entries: &[Entry], suffix: &str) -> Vec<String> {
    live(entries, |lc, e| e.is_dir && (lc == suffix || lc.ends_with(&format!("/{suffix}"))))
}

fn prefetch(entries: &[Entry]) -> Vec<String> {
    dir_ending(entries, "windows/prefetch").into_iter().take(1).collect()
}

fn mft(entries: &[Entry]) -> Vec<String> {
    live(entries, |_, e| !e.is_dir && e.path == "$MFT")
}

/// A hive and its two transaction logs.
fn with_logs(lc: &str, hive: &str) -> bool {
    lc == hive || lc.ends_with(&format!("/{hive}")) || [".log1", ".log2"].iter().any(|x| lc.ends_with(&format!("/{hive}{x}")) || lc == format!("{hive}{x}"))
}

fn system_hive(entries: &[Entry]) -> Vec<String> {
    live(entries, |lc, e| !e.is_dir && with_logs(lc, "windows/system32/config/system"))
}

fn amcache(entries: &[Entry]) -> Vec<String> {
    live(entries, |lc, e| !e.is_dir && with_logs(lc, "windows/appcompat/programs/amcache.hve"))
}

fn user_hives(entries: &[Entry]) -> Vec<String> {
    live(entries, |lc, e| {
        if e.is_dir || !lc.starts_with("users/") {
            return false;
        }
        let rest = lc.splitn(3, '/').nth(2).unwrap_or("");
        let exact = |h: &str| rest == h || rest == format!("{h}.log1") || rest == format!("{h}.log2");
        exact("ntuser.dat") || exact("appdata/local/microsoft/windows/usrclass.dat")
    })
}

fn all_hives(entries: &[Entry]) -> Vec<String> {
    let mut v = live(entries, |lc, e| !e.is_dir && ["software", "sam", "security", "system"].iter().any(|h| with_logs(lc, &format!("windows/system32/config/{h}"))));
    v.extend(amcache(entries));
    v.extend(user_hives(entries));
    v
}

fn recent(entries: &[Entry]) -> Vec<String> {
    live(entries, |lc, e| e.is_dir && lc.starts_with("users/") && lc.ends_with("/appdata/roaming/microsoft/windows/recent"))
}

fn recycle_bin(entries: &[Entry]) -> Vec<String> {
    live(entries, |lc, e| e.is_dir && lc == "$recycle.bin")
}

fn event_logs(entries: &[Entry]) -> Vec<String> {
    dir_ending(entries, "windows/system32/winevt/logs").into_iter().take(1).collect()
}

/// `-d`/`-f` plus the usual CSV switches.
fn csv(c: &Ctx) -> Vec<String> {
    vec!["--csv".into(), s(c.output), "--csvf".into(), c.csv.into()]
}

fn with(mut first: Vec<String>, c: &Ctx) -> Vec<String> {
    first.extend(csv(c));
    first
}

pub const TOOLS: &[Tool] = &[
    Tool { name: "PECmd", exe: "PECmd.exe", reads: "Prefetch files (Windows/Prefetch)", select: prefetch, full_paths: false, args: |c| with(vec!["-d".into(), s(c.input), "-q".into()], c), checked: true },
    Tool { name: "MFTECmd", exe: "MFTECmd.exe", reads: "the $MFT file", select: mft, full_paths: false, args: |c| with(vec!["-f".into(), s(&c.staged[0])], c), checked: true },
    Tool { name: "JLECmd", exe: "JLECmd.exe", reads: "Jump Lists in each user's Recent folder", select: recent, full_paths: true, args: |c| with(vec!["-d".into(), s(c.input), "-q".into()], c), checked: true },
    Tool { name: "LECmd", exe: "LECmd.exe", reads: "shortcut (.lnk) files in each user's Recent folder", select: recent, full_paths: true, args: |c| with(vec!["-d".into(), s(c.input), "-q".into()], c), checked: true },
    Tool { name: "RBCmd", exe: "RBCmd.exe", reads: "the $Recycle.Bin folder", select: recycle_bin, full_paths: true, args: |c| with(vec!["-d".into(), s(c.input)], c), checked: true },
    Tool {
        name: "EvtxECmd",
        exe: "EvtxECmd.exe",
        reads: "event logs (Windows/System32/winevt/Logs)",
        select: event_logs,
        full_paths: false,
        args: |c| with(vec!["-d".into(), s(c.input), "--maps".into(), s(&c.exe_dir.join("Maps"))], c),
        checked: true,
    },
    Tool { name: "AmcacheParser", exe: "AmcacheParser.exe", reads: "Amcache.hve with its logs", select: amcache, full_paths: true, args: |c| with(vec!["-f".into(), s(&c.staged[0])], c), checked: true },
    Tool { name: "AppCompatCacheParser", exe: "AppCompatCacheParser.exe", reads: "the SYSTEM hive (ShimCache) with its logs", select: system_hive, full_paths: true, args: |c| with(vec!["-f".into(), s(&c.staged[0])], c), checked: true },
    Tool { name: "SBECmd", exe: "SBECmd.exe", reads: "NTUSER.DAT and UsrClass.dat of each user, with logs (ShellBags)", select: user_hives, full_paths: true, args: |c| vec!["-d".into(), s(c.input), "--csv".into(), s(c.output)], checked: true },
    Tool {
        name: "RECmd",
        exe: "RECmd.exe",
        reads: "the registry hives of the volume, with logs, through the batch file BatchExamples/BasicSystemInfo.reb",
        select: all_hives,
        full_paths: true,
        args: |c| with(vec!["-d".into(), s(c.input), "--bn".into(), s(&c.exe_dir.join("BatchExamples").join("BasicSystemInfo.reb"))], c),
        checked: true,
    },
];

pub fn tool(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name.eq_ignore_ascii_case(name))
}

fn settings_file() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("eztools.txt")
}

/// The folder the examiner keeps the tools in, if one was set.
pub fn tools_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("HFS_EZTOOLS").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let saved = std::fs::read_to_string(settings_file()).ok().and_then(|t| t.lines().next().map(|l| l.trim().to_string())).filter(|l| !l.is_empty()).map(PathBuf::from);
    if saved.as_ref().is_some_and(|d| d.is_dir()) {
        return saved;
    }
    // Nothing saved (or the saved folder is gone): a `tools` or `ZimmermanTools` folder beside the program.
    let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
    beside.into_iter().flat_map(|b| [b.join("tools"), b.join("ZimmermanTools")]).find(|d| d.is_dir()).or(saved)
}

pub fn set_tools_dir(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return other(format!("{} is not a folder", dir.display()));
    }
    let f = settings_file();
    if let Some(p) = f.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(f, s(dir))?;
    Ok(())
}

/// Where HFS keeps the tools it unpacked from the examiner's zip files: `%APPDATA%\hfs\tools` (or `$HFS_TOOLCACHE`).
pub fn cache_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_TOOLCACHE").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    settings_file().with_file_name("tools")
}

/// The tool's program: in the tools folder, in the folder HFS unpacked its zip into, or (for the folder) in a folder
/// of its own up to two levels down.
pub fn find_exe(dir: &Path, exe: &str) -> Option<PathBuf> {
    find_in(dir, exe).or_else(|| find_in(&cache_dir(), exe))
}

/// Is the tool's program only available as a zip file in `dir` (named like the program, `PECmd.zip` for `PECmd.exe`)?
pub fn zip_for(dir: &Path, exe: &str) -> Option<PathBuf> {
    let stem = exe.strip_suffix(".exe").unwrap_or(exe);
    std::fs::read_dir(dir).ok()?.flatten().map(|d| d.path()).find(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")) && p.file_stem().is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(stem)))
}

/// What became of one zip file in [`unpack_tools`].
#[derive(Debug, Clone, PartialEq)]
pub enum Unpacked {
    /// Extracted now (number of files).
    Done(usize),
    /// Already extracted earlier from this same zip.
    Current,
    Failed(String),
}

const MARKER: &str = ".hfs-unpacked";

/// Extract every `*.zip` in the tools folder into the cache folder (one sub-folder per zip), unless that was done
/// already for the same zip. The examiner's own files are only read; nothing is downloaded. Zips that unpack to
/// no program are still extracted (they may hold a map or a data file the tool needs).
pub fn unpack_tools(dir: &Path) -> Vec<(String, Unpacked)> {
    let mut zips: Vec<PathBuf> = std::fs::read_dir(dir).map(|r| r.flatten().map(|d| d.path()).collect()).unwrap_or_default();
    zips.retain(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")));
    zips.sort();
    zips.into_iter().map(|z| {
        let stem = z.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        (stem.clone(), unpack_one(&z, &cache_dir().join(&stem)))
    }).collect()
}

fn unpack_one(zip: &Path, dest: &Path) -> Unpacked {
    let stamp = |p: &Path| std::fs::metadata(p).map(|m| format!("{} {}", m.len(), m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs()))).unwrap_or_default();
    let want = stamp(zip);
    if std::fs::read_to_string(dest.join(MARKER)).is_ok_and(|t| t.trim() == want) {
        return Unpacked::Current;
    }
    let run = || -> std::result::Result<usize, String> {
        let data = std::fs::read(zip).map_err(|e| e.to_string())?;
        let entries = hfs_analyze::archive::zip_entries(&data).ok_or("not a readable zip file")?;
        let _ = std::fs::remove_dir_all(dest);
        std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
        let mut n = 0;
        for e in entries.iter().filter(|e| !e.is_dir()) {
            let name = e.name.replace('\\', "/");
            // Only plain relative names: nothing may land outside the destination.
            if name.starts_with('/') || name.split('/').any(|p| p == ".." || p.contains(':')) {
                return Err(format!("unsafe path in the zip: {}", e.name));
            }
            let bytes = hfs_analyze::archive::zip_read(&data, e, 4 << 30).map_err(|x| format!("{}: {x}", e.name))?;
            let out = dest.join(&name);
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p).map_err(|x| x.to_string())?;
            }
            std::fs::write(&out, bytes).map_err(|x| format!("{}: {x}", out.display()))?;
            n += 1;
        }
        std::fs::write(dest.join(MARKER), &want).map_err(|e| e.to_string())?;
        Ok(n)
    };
    match run() {
        Ok(n) => Unpacked::Done(n),
        Err(e) => {
            let _ = std::fs::remove_dir_all(dest);
            Unpacked::Failed(e)
        }
    }
}

/// How one tool stands: ready to run, only a zip away, or not there.
#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Ready(PathBuf),
    /// Its zip is in the tools folder and has not been unpacked yet.
    InZip(PathBuf),
    Missing,
}

pub fn status(dir: Option<&Path>, exe: &str) -> Status {
    if let Some(p) = dir.and_then(|d| find_exe(d, exe)).or_else(|| find_in(&cache_dir(), exe)) {
        return Status::Ready(p);
    }
    match dir.and_then(|d| zip_for(d, exe)) {
        Some(z) => Status::InZip(z),
        None => Status::Missing,
    }
}

fn find_in(dir: &Path, exe: &str) -> Option<PathBuf> {
    fn look(dir: &Path, exe: &str, depth: u32) -> Option<PathBuf> {
        let direct = dir.join(exe);
        if direct.is_file() {
            return Some(direct);
        }
        if depth == 0 {
            return None;
        }
        let mut subs: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|d| d.path()).filter(|p| p.is_dir()).collect();
        subs.sort();
        subs.iter().find_map(|d| look(d, exe, depth - 1))
    }
    look(dir, exe, 2)
}

pub fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Start a window program on a file (or none) without waiting for it. Used for a tool's own results; for evidence
/// files use `open_with`, which works on a copy.
pub fn launch(exe: &Path, file: Option<&Path>) -> Result<()> {
    let mut cmd = Command::new(exe);
    cmd.env("DOTNET_ROLL_FORWARD", "Major").current_dir(exe.parent().unwrap_or(Path::new("."))).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(f) = file {
        cmd.arg(std::path::absolute(f)?);
    }
    cmd.spawn()?;
    Ok(())
}

/// "PECmd version 2026.5.0" from the tool's own help text.
fn version_of(exe: &Path) -> String {
    let out = crate::no_window(Command::new(exe).arg("--help").env("DOTNET_ROLL_FORWARD", "Major").stdin(Stdio::null())).output();
    let Ok(out) = out else { return "unknown".into() };
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().take(8).find_map(|l| l.split_once(" version ").map(|(_, v)| v.split_whitespace().next().unwrap_or("").to_string())).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into())
}

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub folder: PathBuf,
    pub tool: String,
    pub version: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub inputs: usize,
    pub outputs: Vec<Output>,
    pub seconds: f64,
}

/// Can `name` read this item (lower-case volume path, folder or file)? Used to offer a tool for a selection.
pub fn accepts(name: &str, path_lc: &str, is_dir: bool) -> bool {
    let leaf = path_lc.rsplit('/').next().unwrap_or("");
    let hive_name = |l: &str| ["system", "software", "sam", "security", "default", "components", "ntuser.dat", "usrclass.dat", "amcache.hve"].contains(&l) || l.ends_with(".hve");
    match name {
        "PECmd" => if is_dir { leaf == "prefetch" } else { leaf.ends_with(".pf") },
        "MFTECmd" => !is_dir && leaf == "$mft",
        "JLECmd" => is_dir || leaf.ends_with(".automaticdestinations-ms") || leaf.ends_with(".customdestinations-ms"),
        "LECmd" => is_dir || leaf.ends_with(".lnk"),
        "RBCmd" => is_dir || leaf.starts_with("$i"),
        "EvtxECmd" => is_dir || leaf.ends_with(".evtx"),
        "AmcacheParser" => !is_dir && leaf == "amcache.hve",
        "AppCompatCacheParser" => !is_dir && leaf == "system",
        "SBECmd" => is_dir || leaf == "ntuser.dat" || leaf == "usrclass.dat",
        "RECmd" => is_dir || hive_name(leaf),
        _ => false,
    }
}

/// Tools that read exactly one file.
pub fn reads_one_file(name: &str) -> bool {
    matches!(name, "MFTECmd" | "AmcacheParser" | "AppCompatCacheParser")
}

fn reads_hives(name: &str) -> bool {
    matches!(name, "AmcacheParser" | "AppCompatCacheParser" | "SBECmd" | "RECmd")
}

/// The tools that can read all of a selection (`(lower-case path, is a folder)` pairs).
pub fn tools_for(selection: &[(String, bool)]) -> Vec<&'static Tool> {
    if selection.is_empty() {
        return Vec::new();
    }
    TOOLS.iter().filter(|t| selection.iter().all(|(p, d)| accepts(t.name, p, *d)) && (!reads_one_file(t.name) || selection.len() == 1)).collect()
}

/// What to export for a selection: the selected items, and for registry hives their `.LOG1`/`.LOG2` beside them
/// (the tools replay them).
fn user_paths(t: &Tool, entries: &[Entry], selected: &[String]) -> Result<Vec<String>> {
    pick_items(t.name, accepts, reads_one_file(t.name), reads_hives(t.name), entries, selected)
}

/// The selected items by name, checked against what the tool accepts, plus the logs of selected hives.
fn pick_items(name: &str, accept: fn(&str, &str, bool) -> bool, one: bool, hives: bool, entries: &[Entry], selected: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for p in selected {
        let key = p.trim_matches('/');
        let Some(e) = entries.iter().filter(|e| e.path.eq_ignore_ascii_case(key)).min_by_key(|e| e.deleted) else {
            return other(format!("{p} is not in the file listing"));
        };
        if !accept(name, &e.path.to_lowercase(), e.is_dir) {
            return other(format!("{name} cannot read {}", e.path));
        }
        if !out.contains(&e.path) {
            out.push(e.path.clone());
        }
    }
    if one && out.len() != 1 {
        return other(format!("{name} reads one file at a time"));
    }
    if hives {
        for primary in out.clone().iter().filter(|p| entries.iter().any(|e| &e.path == *p && !e.is_dir)) {
            for ext in [".log1", ".log2"] {
                let want = format!("{}{ext}", primary.to_lowercase());
                if let Some(l) = entries.iter().filter(|e| !e.is_dir && e.path.to_lowercase() == want).min_by_key(|e| e.deleted) {
                    if !out.contains(&l.path) {
                        out.push(l.path.clone());
                    }
                }
            }
        }
    }
    Ok(out)
}

// ---- the Zimmerman programs with a window ("Open with") ----

/// A program with a window. HFS copies the selected items out of the evidence and starts it; it never reads the
/// evidence itself.
pub struct GuiTool {
    pub name: &'static str,
    pub exe: &'static str,
    pub reads: &'static str,
    /// The program loads the first file given on its command line (checked by starting it). Otherwise HFS starts it
    /// and shows the copied files in a File Explorer window to open with the program's File menu or drag and drop.
    pub file_argument: bool,
    /// Loads one file at a time.
    pub single: bool,
}

pub const GUI_TOOLS: &[GuiTool] = &[
    GuiTool { name: "Registry Explorer", exe: "RegistryExplorer.exe", reads: "registry hives (with their logs)", file_argument: true, single: true },
    GuiTool { name: "JumpList Explorer", exe: "JumpListExplorer.exe", reads: "Jump List files", file_argument: false, single: false },
    GuiTool { name: "MFT Explorer", exe: "MFTExplorer.exe", reads: "the $MFT file", file_argument: false, single: true },
    GuiTool { name: "ShellBags Explorer", exe: "ShellBagsExplorer.exe", reads: "NTUSER.DAT and UsrClass.dat", file_argument: false, single: false },
];

pub fn gui_tool(name: &str) -> Option<&'static GuiTool> {
    GUI_TOOLS.iter().find(|t| t.name.eq_ignore_ascii_case(name))
}

/// Can this window program open the item (lower-case volume path, is a folder)? Folders are never opened.
pub fn gui_accepts(name: &str, path_lc: &str, is_dir: bool) -> bool {
    let leaf = path_lc.rsplit('/').next().unwrap_or("");
    if is_dir {
        return false;
    }
    match name {
        "Registry Explorer" => ["system", "software", "sam", "security", "default", "components", "ntuser.dat", "usrclass.dat", "amcache.hve"].contains(&leaf) || leaf.ends_with(".hve"),
        "JumpList Explorer" => leaf.ends_with(".automaticdestinations-ms") || leaf.ends_with(".customdestinations-ms"),
        "MFT Explorer" => leaf == "$mft",
        "ShellBags Explorer" => leaf == "ntuser.dat" || leaf == "usrclass.dat",
        _ => false,
    }
}

/// The window programs that can open the whole selection.
pub fn gui_tools_for(selection: &[(String, bool)]) -> Vec<&'static GuiTool> {
    if selection.is_empty() {
        return Vec::new();
    }
    GUI_TOOLS.iter().filter(|t| selection.iter().all(|(p, d)| gui_accepts(t.name, p, *d)) && (!t.single || selection.len() == 1)).collect()
}

#[derive(Debug, Clone, Default)]
pub struct OpenReport {
    pub folder: PathBuf,
    pub tool: String,
    pub staged: Vec<PathBuf>,
    /// The program was given the first file on its command line.
    pub loaded_by_argument: bool,
}

/// Copy the selected items out of the evidence (hashed, manifest, audit-logged by the export) and start `name` on the
/// copy. Hives bring their `.LOG1`/`.LOG2`. The work folder is `<case>.hfsout/eztools/<time>-<tool>/in`.
pub fn open_with(case: &Case, name: &str, tools: &Path, evidence_id: i64, part: Option<usize>, selected: &[String], progress: &mut dyn FnMut(Progress<'_>)) -> Result<OpenReport> {
    let Some(t) = gui_tool(name) else {
        return other(format!("unknown program \"{name}\" (known: {})", GUI_TOOLS.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")));
    };
    if selected.is_empty() {
        return other("nothing selected".to_string());
    }
    let tools = std::path::absolute(tools)?;
    let Some(exe) = find_exe(&tools, t.exe) else {
        return other(format!("{} was not found in {}: unpack it there or point HFS at the folder that holds it", t.exe, tools.display()));
    };
    let vol = crate::ops::pick_volume(case, evidence_id, part)?;
    let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
    let paths = pick_items(t.name, gui_accepts, t.single, t.name == "Registry Explorer" || t.name == "ShellBags Explorer", &entries, selected)?;

    let stamp = format_utc(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)).replace([' ', ':'], "-");
    let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
    dir_name.push_str(".hfsout");
    let folder = std::path::absolute(case.path())?.with_file_name(dir_name).join("eztools").join(format!("{stamp}-{}", t.name.replace(' ', "")));
    let input = folder.join("in");
    std::fs::create_dir_all(&input)?;
    // Whole paths are kept so a hive stays beside its logs and two users' NTUSER.DAT do not collide.
    let opts = ExportOptions { dest: &input, include_deleted: false, include_streams: false, full_paths: true, flagged: Default::default() };
    let ex = export_paths(case, evidence_id, Some(vol.idx), &paths, &opts, progress)?;
    let staged: Vec<PathBuf> = paths.iter().map(|p| p.split('/').fold(input.clone(), |a, c| a.join(crate::export::safe_component(c)))).collect();
    let primary = staged.iter().find(|p| p.is_file()).cloned().ok_or_else(|| crate::Error::Other("none of the selected files could be copied".to_string()))?;

    let exe_dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let exe_sha = sha256_file(&exe)?;
    case.log("eztool-open", &format!("{} ({}, SHA-256 {exe_sha}) on a copy of {} item(s) of evidence {evidence_id} partition {}; staged in {}; manifest SHA-256 {}", t.name, exe.display(), ex.files, vol.idx, input.display(), ex.manifest_sha256))?;
    progress(Progress::Note(&format!("Starting {}...", t.name)));
    let mut cmd = Command::new(&exe);
    cmd.env("DOTNET_ROLL_FORWARD", "Major").current_dir(&exe_dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if t.file_argument {
        cmd.arg(&primary);
    }
    cmd.spawn()?;
    if !t.file_argument {
        // File Explorer with the copied file selected, to drag into the program or pick from its File menu.
        let _ = Command::new("explorer.exe").arg(format!("/select,{}", primary.display())).spawn();
    }
    Ok(OpenReport { folder, tool: t.name.into(), staged: vec![primary], loaded_by_argument: t.file_argument })
}

/// Run `name` on the files it normally reads in one volume of the case. `tools` is the folder holding the tool.
pub fn run(case: &Case, name: &str, tools: &Path, evidence_id: i64, part: Option<usize>, progress: &mut dyn FnMut(Progress<'_>)) -> Result<RunReport> {
    execute(case, name, tools, evidence_id, part, None, progress)
}

/// Run `name` on the items the examiner selected in one volume ("Send to"): files or folders by volume path.
pub fn run_selected(case: &Case, name: &str, tools: &Path, evidence_id: i64, part: Option<usize>, selected: &[String], progress: &mut dyn FnMut(Progress<'_>)) -> Result<RunReport> {
    if selected.is_empty() {
        return other("nothing selected".to_string());
    }
    execute(case, name, tools, evidence_id, part, Some(selected), progress)
}

fn execute(case: &Case, name: &str, tools: &Path, evidence_id: i64, part: Option<usize>, selected: Option<&[String]>, progress: &mut dyn FnMut(Progress<'_>)) -> Result<RunReport> {
    let Some(t) = tool(name) else {
        return other(format!("unknown tool \"{name}\" (known: {})", TOOLS.iter().map(|t| t.name).collect::<Vec<_>>().join(", ")));
    };
    // The tool runs with its own folder as the working directory, so every path given to it must be absolute.
    let tools = std::path::absolute(tools)?;
    let tools = tools.as_path();
    let Some(exe) = find_exe(tools, t.exe) else {
        return other(format!("{} was not found in {}: unpack it there (the official download is from Eric Zimmerman's site) or point HFS at the folder that holds it", t.exe, tools.display()));
    };
    let vol = crate::ops::pick_volume(case, evidence_id, part)?;
    let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
    let (paths, full_paths) = match selected {
        None => ((t.select)(&entries), t.full_paths),
        Some(sel) => (user_paths(t, &entries, sel)?, t.full_paths || reads_hives(t.name)),
    };
    if paths.is_empty() {
        return other(format!("evidence {evidence_id} partition {} has nothing for {} to read ({})", vol.idx, t.name, t.reads));
    }

    let started = std::time::Instant::now();
    let stamp = format_utc(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)).replace([' ', ':'], "-");
    let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
    dir_name.push_str(".hfsout");
    let folder = std::path::absolute(case.path())?.with_file_name(dir_name).join("eztools").join(format!("{stamp}-{}", t.name));
    let (input, output) = (folder.join("in"), folder.join("out"));
    std::fs::create_dir_all(&output)?;

    let opts = ExportOptions { dest: &input, include_deleted: false, include_streams: false, full_paths, flagged: Default::default() };
    let ex = export_paths(case, evidence_id, Some(vol.idx), &paths, &opts, progress)?;
    if ex.failed > 0 {
        progress(Progress::Note(&format!("{} item(s) could not be copied and are not given to the tool", ex.failed)));
    }
    let staged: Vec<PathBuf> = paths.iter().map(|p| if full_paths { p.split('/').fold(input.clone(), |a, c| a.join(crate::export::safe_component(c))) } else { input.join(crate::export::safe_component(p.rsplit('/').next().unwrap_or(""))) }).collect();
    let exe_dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let csv_name = format!("{}.csv", t.name);
    let args = (t.args)(&Ctx { input: &input, staged: &staged, output: &output, csv: &csv_name, exe_dir: &exe_dir });
    let command = format!("{} {}", exe.display(), args.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" "));
    let exe_sha = sha256_file(&exe)?;
    let version = version_of(&exe);
    progress(Progress::Note(&format!("Running {} on {} input file(s)...", t.name, ex.files)));
    case.log("eztool-start", &format!("{} {version} (SHA-256 {exe_sha}) on evidence {evidence_id} partition {}: {} input file(s), manifest SHA-256 {}", t.name, vol.idx, ex.files, ex.manifest_sha256))?;

    let result = crate::no_window(Command::new(&exe).args(&args).env("DOTNET_ROLL_FORWARD", "Major").current_dir(&exe_dir).stdin(Stdio::null())).output()?;
    let mut log = String::from_utf8_lossy(&result.stdout).into_owned();
    log.push_str(&String::from_utf8_lossy(&result.stderr));
    std::fs::write(folder.join("log.txt"), &log)?;

    let mut outputs = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![output.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)?.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    for f in files {
        let name = f.strip_prefix(&output).unwrap_or(&f).to_string_lossy().into_owned();
        outputs.push(Output { name, size: f.metadata()?.len(), sha256: sha256_file(&f)? });
    }
    let report = RunReport { folder: folder.clone(), tool: t.name.into(), version, command, exit_code: result.status.code(), inputs: ex.files, outputs, seconds: started.elapsed().as_secs_f64() };
    let record = json!({
        "tool": report.tool,
        "version": report.version,
        "program": s(&exe),
        "program_sha256": exe_sha,
        "command": report.command,
        "evidence_id": evidence_id,
        "partition": vol.idx,
        "input_files": report.inputs,
        "input_manifest": s(&ex.manifest),
        "input_manifest_sha256": ex.manifest_sha256,
        "exit_code": report.exit_code,
        "seconds": report.seconds,
        "checked_syntax": t.checked,
        "outputs": report.outputs.iter().map(|o| json!({"name": o.name, "size": o.size, "sha256": o.sha256})).collect::<Vec<_>>(),
    });
    std::fs::write(folder.join("run.json"), serde_json::to_string_pretty(&record).unwrap_or_default())?;
    case.log("eztool-run", &format!("{} exit {:?}, {} output file(s): {}", report.tool, report.exit_code, report.outputs.len(), report.outputs.iter().map(|o| format!("{} {}", o.name, o.sha256)).collect::<Vec<_>>().join("; ")))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str, dir: bool) -> Entry {
        Entry { record: 0, seq: 1, parent: 0, parent_seq: 0, name: path.rsplit('/').next().unwrap().into(), path: path.into(), is_dir: dir, deleted: false, size: 0, created: None, modified: None, accessed: None, mft_modified: None, floating: Default::default(), streams: Vec::new() }
    }

    #[test]
    fn window_programs_are_offered_for_what_they_open() {
        let names = |l: &[(&str, bool)]| gui_tools_for(&l.iter().map(|(p, d)| (p.to_string(), *d)).collect::<Vec<_>>()).iter().map(|t| t.name).collect::<Vec<_>>();
        assert_eq!(names(&[("users/a/ntuser.dat", false)]), vec!["Registry Explorer", "ShellBags Explorer"]);
        assert_eq!(names(&[("users/a/ntuser.dat", false), ("users/b/ntuser.dat", false)]), vec!["ShellBags Explorer"], "Registry Explorer takes one hive");
        assert_eq!(names(&[("$mft", false)]), vec!["MFT Explorer"]);
        assert_eq!(names(&[("x/a.automaticdestinations-ms", false)]), vec!["JumpList Explorer"]);
        assert!(names(&[("x/out.csv", false)]).is_empty(), "CSV files are read in the Tool Results tab, not handed to another program");
        assert!(names(&[("windows/prefetch", true)]).is_empty(), "folders are never opened");
        assert!(names(&[]).is_empty());
    }

    #[test]
    fn selectors_pick_hives_with_their_logs() {
        let v = vec![
            e("Windows/System32/config/SYSTEM", false),
            e("Windows/System32/config/SYSTEM.LOG1", false),
            e("Windows/System32/config/SYSTEM.LOG2", false),
            e("Windows/System32/config/SYSTEM.bak", false),
            e("Windows/System32/config/SOFTWARE", false),
            e("Users/a/NTUSER.DAT", false),
            e("Users/a/ntuser.dat.LOG1", false),
            e("Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", false),
            e("Users/a/Documents/NTUSER.DAT", false),
            e("Users/a/AppData/Roaming/Microsoft/Windows/Recent", true),
            e("Windows/Prefetch", true),
            e("$MFT", false),
        ];
        assert_eq!(system_hive(&v).len(), 3);
        assert_eq!(user_hives(&v).len(), 3, "{:?}", user_hives(&v));
        assert_eq!(all_hives(&v).len(), 3 + 1 + 3);
        assert_eq!(recent(&v), vec!["Users/a/AppData/Roaming/Microsoft/Windows/Recent"]);
        assert_eq!(prefetch(&v), vec!["Windows/Prefetch"]);
        assert_eq!(mft(&v), vec!["$MFT"]);
        let kinds = |l: &[(&str, bool)]| tools_for(&l.iter().map(|(p, d)| (p.to_string(), *d)).collect::<Vec<_>>()).iter().map(|t| t.name).collect::<Vec<_>>();
        assert_eq!(kinds(&[("windows/system32/config/system", false)]), vec!["AppCompatCacheParser", "RECmd"]);
        assert_eq!(kinds(&[("users/a/ntuser.dat", false), ("users/b/ntuser.dat", false)]), vec!["SBECmd", "RECmd"], "single-file tools need exactly one file");
        assert_eq!(kinds(&[("windows/prefetch/a.pf", false), ("windows/prefetch/b.pf", false)]), vec!["PECmd"]);
        assert_eq!(kinds(&[("$mft", false)]), vec!["MFTECmd"]);
        assert!(kinds(&[("notes.txt", false)]).is_empty() && kinds(&[]).is_empty());
        assert!(event_logs(&v).is_empty() && recycle_bin(&v).is_empty() && amcache(&v).is_empty());
    }
}
