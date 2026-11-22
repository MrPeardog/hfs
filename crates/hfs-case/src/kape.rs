//! Hand-off to KAPE (Kroll Artifact Parser and Extractor), which the examiner installs themselves.
//!
//! HFS never bundles, downloads or starts `kape.exe` (it insists on running elevated and wants a mounted drive, and
//! a disk image is neither). It reads KAPE's own definition files, which are plain text in the examiner's KAPE
//! folder, and does the two jobs itself:
//!
//! * **Targets** (`Targets\*.tkape`): which files to collect. A target is a list of rules (path, file mask,
//!   recursive); a compound target names other targets. HFS matches the rules against the evidence's file listing and
//!   copies what matches out of the evidence (hashed, manifest, audit-logged by the export), keeping the paths.
//! * **Modules** (`Modules\*.mkape`): what to run on the collected files. A module is a list of command lines for
//!   programs in KAPE's `Modules\bin` folder. HFS runs the ones that process files (variables
//!   `%sourceDirectory%`, `%destinationDirectory%`, `%kapeDirectory%`, `%sourceFile%`) and says why it skipped the
//!   others (live-system commands, volatility, variables HFS does not fill in).
//!
//! The evidence is only ever read. A run goes to `<case>.hfsout/eztools/<UTC time>-KAPE-<target>/{in,out,log.txt,
//! run.json}`, the same layout as the Zimmerman tool runs, so the Tool Results tab shows it.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hfs_fs::time::format_utc;
use hfs_fs::Entry;
use serde_json::json;

use crate::eztools::{sha256_file, Output, RunReport};
use crate::export::{export_paths, ExportOptions};
use crate::ops::Progress;
use crate::{other, Case, Result};

fn settings_file() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("kape.txt")
}

/// The examiner's KAPE folder (the one holding `Targets` and `Modules`): `$HFS_KAPE`, else the saved path.
pub fn kape_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("HFS_KAPE").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let t = std::fs::read_to_string(settings_file()).ok()?;
    let l = t.lines().next()?.trim();
    (!l.is_empty()).then(|| PathBuf::from(l))
}

pub fn set_kape_dir(dir: &Path) -> Result<()> {
    if !dir.join("Targets").is_dir() {
        return other(format!("{} has no Targets folder: choose the folder KAPE was unpacked into", dir.display()));
    }
    let f = settings_file();
    if let Some(p) = f.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(f, dir.to_string_lossy().as_bytes())?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------- the file format

/// One `Key: value` line's value: surrounding quotes removed, `\\` and `\"` unescaped inside double quotes.
fn unquote(v: &str) -> String {
    let v = v.trim();
    let b = v.as_bytes();
    if b.len() >= 2 && b[0] == b'\'' && b[b.len() - 1] == b'\'' {
        return v[1..v.len() - 1].replace("''", "'");
    }
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        let inner = &v[1..v.len() - 1];
        let mut o = String::new();
        let mut it = inner.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\' && matches!(it.peek(), Some('\\') | Some('"')) {
                o.push(it.next().unwrap());
            } else {
                o.push(c);
            }
        }
        return o;
    }
    v.to_string()
}

/// A KAPE definition file: the top-level keys, and the list under `Targets:` or `Processors:`.
#[derive(Debug, Default)]
struct Def {
    head: Vec<(String, String)>,
    items: Vec<Vec<(String, String)>>,
}

impl Def {
    fn get(&self, k: &str) -> Option<&str> {
        self.head.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
}

fn item_get<'a>(item: &'a [(String, String)], k: &str) -> Option<&'a str> {
    item.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
}

/// The small part of YAML these files use: `Key: value` lines, and a list of `-` items with indented `Key: value`
/// lines. Comments (`#`) and blank lines are ignored.
fn parse_def(text: &str) -> Def {
    let mut d = Def::default();
    let mut in_list = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indented = line.len() != t.len();
        if !indented {
            in_list = false;
            if let Some((k, v)) = t.split_once(':') {
                if v.trim().is_empty() && (k == "Targets" || k == "Processors") {
                    in_list = true;
                } else {
                    d.head.push((k.trim().to_string(), unquote(v)));
                }
            }
            continue;
        }
        if !in_list {
            continue;
        }
        if t == "-" {
            d.items.push(Vec::new());
        } else if let Some(rest) = t.strip_prefix("- ") {
            d.items.push(Vec::new());
            if let Some((k, v)) = rest.split_once(':') {
                d.items.last_mut().unwrap().push((k.trim().to_string(), unquote(v)));
            }
        } else if let Some((k, v)) = t.split_once(':') {
            if let Some(cur) = d.items.last_mut() {
                cur.push((k.trim().to_string(), unquote(v)));
            }
        }
    }
    d
}

fn read_def(p: &Path) -> Result<Def> {
    let bytes = std::fs::read(p)?;
    Ok(parse_def(&String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes))))
}

fn files_under(root: &Path, ext: &str, skip: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !skip.iter().any(|s| s.eq_ignore_ascii_case(&name)) && name != "bin" {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext)) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------- targets

#[derive(Debug, Clone)]
pub struct TargetInfo {
    /// File name without `.tkape`: what `--target` takes.
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    /// Made of other targets (`Targets\Compound`).
    pub compound: bool,
}

/// The targets of a KAPE folder (the disabled ones excluded).
pub fn list_targets(kape: &Path) -> Vec<TargetInfo> {
    let root = kape.join("Targets");
    let mut all: Vec<TargetInfo> = files_under(&root, "tkape", &["!Disabled"])
        .into_iter()
        .map(|p| {
            let d = read_def(&p).unwrap_or_default();
            let compound = p.parent().is_some_and(|x| x.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Compound")));
            TargetInfo { name: p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), description: d.get("Description").unwrap_or("").to_string(), path: p, compound }
        })
        .collect();
    // Compound targets (the ready-made sets) first, then everything else, each by name.
    all.sort_by_key(|t| (!t.compound, t.name.to_lowercase()));
    all
}

/// One thing to collect.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub category: String,
    /// Folder (or file) path as lower-case segments without the drive: `["windows","system32","config"]`.
    pub segments: Vec<String>,
    /// The path named a folder (it ended in a backslash) rather than a file.
    pub is_folder: bool,
    /// File name mask (`*`, `?`); empty means every file.
    pub mask: String,
    pub recursive: bool,
    /// The target file the rule came from.
    pub from: String,
}

fn rule_segments(path: &str) -> (Vec<String>, bool) {
    let p = path.trim().replace('\\', "/");
    let is_folder = p.ends_with('/');
    // "C:/Windows/..." or "C:\..." : the drive letter means nothing for an image.
    let p = match p.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &p[2..],
        _ => &p[..],
    };
    (p.split('/').filter(|s| !s.is_empty()).map(str::to_lowercase).collect(), is_folder)
}

/// All rules of a target, compound targets expanded (a loop between targets is cut).
pub fn rules_for(kape: &Path, target: &str) -> Result<Vec<Rule>> {
    let all = list_targets(kape);
    let mut rules = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    fn walk(t: &TargetInfo, all: &[TargetInfo], rules: &mut Vec<Rule>, seen: &mut Vec<String>, depth: u32) -> Result<()> {
        if depth > 8 || seen.iter().any(|s| s.eq_ignore_ascii_case(&t.name)) {
            return Ok(());
        }
        seen.push(t.name.clone());
        let d = read_def(&t.path)?;
        for it in &d.items {
            let path = item_get(it, "Path").unwrap_or("");
            if path.to_lowercase().ends_with(".tkape") {
                let stem = path.get(..path.len() - 6).unwrap_or(path);
                if let Some(sub) = all.iter().find(|x| x.name.eq_ignore_ascii_case(stem)) {
                    walk(sub, all, rules, seen, depth + 1)?;
                }
                continue;
            }
            if path.is_empty() {
                continue;
            }
            let (segments, is_folder) = rule_segments(path);
            rules.push(Rule {
                name: item_get(it, "Name").unwrap_or("").to_string(),
                category: item_get(it, "Category").unwrap_or("").to_string(),
                segments,
                is_folder,
                mask: item_get(it, "FileMask").unwrap_or("").to_string(),
                recursive: item_get(it, "Recursive").is_some_and(|v| v.eq_ignore_ascii_case("true")),
                from: t.name.clone(),
            });
        }
        Ok(())
    }
    let want = target.strip_suffix(".tkape").unwrap_or(target);
    let Some(t) = all.iter().find(|x| x.name.eq_ignore_ascii_case(want)) else {
        return other(format!("no target named \"{target}\" in {}", kape.join("Targets").display()));
    };
    walk(t, &all, &mut rules, &mut seen, 0)?;
    Ok(rules)
}

/// `*` (any run) and `?` (one character) against `text`, ignoring case. Everything else is literal.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.to_lowercase().chars().collect(), text.to_lowercase().chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Rule {
    /// Does the file at `path` (a volume path, `/`-separated) fall under the rule?
    pub fn matches(&self, path: &str) -> bool {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let Some((name, parents)) = segs.split_last() else { return false };
        let n = self.segments.len();
        if !self.is_folder && self.mask.is_empty() {
            // A path to one file (`C:\$MFT`, `C:\Windows\System32\config\SYSTEM`), or a folder named without the slash.
            if segs.len() == n && segs.iter().zip(&self.segments).all(|(a, b)| glob(b, a)) {
                return true;
            }
            return self.recursive && segs.len() > n && segs.iter().zip(&self.segments).all(|(a, b)| glob(b, a));
        }
        if parents.len() < n || (!self.recursive && parents.len() != n) {
            return false;
        }
        parents.iter().zip(&self.segments).all(|(a, b)| glob(b, a)) && (self.mask.is_empty() || glob(&self.mask, name))
    }
}

/// The live files of a volume that the rules collect (volume paths, sorted, each once), and how many each rule found.
pub fn match_rules(entries: &[Entry], rules: &[Rule]) -> (Vec<String>, Vec<usize>) {
    let mut counts = vec![0usize; rules.len()];
    let mut paths: Vec<String> = Vec::new();
    for e in entries.iter().filter(|e| !e.is_dir && !e.deleted) {
        let mut hit = false;
        for (i, r) in rules.iter().enumerate() {
            if r.matches(&e.path) {
                counts[i] += 1;
                hit = true;
            }
        }
        if hit {
            paths.push(e.path.clone());
        }
    }
    paths.sort_by_key(|p| p.to_lowercase());
    paths.dedup();
    (paths, counts)
}

// ---------------------------------------------------------------------------------------------- modules

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub description: String,
    pub category: String,
    pub path: PathBuf,
    /// Made of other modules.
    pub compound: bool,
}

pub fn list_modules(kape: &Path) -> Vec<ModuleInfo> {
    let mut all: Vec<ModuleInfo> = files_under(&kape.join("Modules"), "mkape", &["!Disabled"])
        .into_iter()
        .map(|p| {
            let d = read_def(&p).unwrap_or_default();
            let compound = p.parent().is_some_and(|x| x.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Compound")));
            ModuleInfo { name: p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), description: d.get("Description").unwrap_or("").to_string(), category: d.get("Category").unwrap_or("").to_string(), path: p, compound }
        })
        .collect();
    all.sort_by_key(|m| (!m.compound, m.name.to_lowercase()));
    all
}

/// One command of a module, ready to run.
#[derive(Debug, Clone)]
pub struct Command1 {
    pub module: String,
    pub exe: PathBuf,
    /// The command line with `%kapeDirectory%` filled in; `%sourceDirectory%`, `%destinationDirectory%` and
    /// `%sourceFile%` are filled in per run.
    pub args: String,
    /// Run once for every file under the source folder that matches this mask (the command uses `%sourceFile%`).
    pub per_file: Option<String>,
    pub export_format: String,
}

/// What a module needs, or why HFS will not run it.
#[derive(Debug, Clone)]
pub struct ModulePlan {
    pub commands: Vec<Command1>,
    /// Why part or all of the module is skipped.
    pub skipped: Vec<String>,
}

const KNOWN_VARS: [&str; 4] = ["%sourcedirectory%", "%destinationdirectory%", "%kapedirectory%", "%sourcefile%"];

fn unknown_vars(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '%' {
            if let Some(j) = b[i + 1..].iter().position(|&c| c == '%') {
                let var: String = b[i..i + j + 2].iter().collect();
                let inner = &var[1..var.len() - 1];
                if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !KNOWN_VARS.contains(&var.to_lowercase().as_str()) && !out.contains(&var) {
                    out.push(var);
                }
                i += j + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The commands of a module (compound modules expanded), after checking that each can run on collected files.
pub fn plan_module(kape: &Path, name: &str) -> Result<ModulePlan> {
    let mods = list_modules(kape);
    let want = name.strip_suffix(".mkape").unwrap_or(name);
    let Some(root) = mods.iter().find(|m| m.name.eq_ignore_ascii_case(want)) else {
        return other(format!("no module named \"{name}\" in {}", kape.join("Modules").display()));
    };
    let mut plan = ModulePlan { commands: Vec::new(), skipped: Vec::new() };
    let mut seen: Vec<String> = Vec::new();
    fn walk(kape: &Path, m: &ModuleInfo, mods: &[ModuleInfo], plan: &mut ModulePlan, seen: &mut Vec<String>, depth: u32) -> Result<()> {
        if depth > 6 || seen.iter().any(|s| s.eq_ignore_ascii_case(&m.name)) {
            return Ok(());
        }
        seen.push(m.name.clone());
        let d = read_def(&m.path)?;
        let file_mask = d.get("FileMask").unwrap_or("").to_string();
        let has_csv = d.items.iter().any(|it| item_get(it, "ExportFormat").is_some_and(|f| f.eq_ignore_ascii_case("csv")));
        for it in &d.items {
            let exe = item_get(it, "Executable").unwrap_or("");
            let cmd = item_get(it, "CommandLine").unwrap_or("");
            let fmt = item_get(it, "ExportFormat").unwrap_or("").to_lowercase();
            if exe.to_lowercase().ends_with(".mkape") {
                let stem = exe.get(..exe.len() - 6).unwrap_or(exe);
                if let Some(sub) = mods.iter().find(|x| x.name.eq_ignore_ascii_case(stem)) {
                    walk(kape, sub, mods, plan, seen, depth + 1)?;
                } else {
                    plan.skipped.push(format!("{}: module {exe} not found", m.name));
                }
                continue;
            }
            // The same result is written in several formats; one is enough when a CSV exists.
            if has_csv && !fmt.is_empty() && fmt != "csv" && fmt != "txt" {
                continue;
            }
            let exe_path = kape.join("Modules").join("bin").join(exe.replace('\\', "/"));
            if !exe_path.is_file() {
                plan.skipped.push(format!("{}: {exe} is not in Modules\\bin (live-system command or program not installed)", m.name));
                continue;
            }
            let bad = unknown_vars(cmd);
            if !bad.is_empty() {
                plan.skipped.push(format!("{}: needs {} (HFS does not fill that in)", m.name, bad.join(", ")));
                continue;
            }
            let per_file = cmd.to_lowercase().contains("%sourcefile%");
            if per_file && file_mask.is_empty() {
                plan.skipped.push(format!("{}: uses %sourceFile% without a FileMask", m.name));
                continue;
            }
            plan.commands.push(Command1 {
                module: m.name.clone(),
                exe: exe_path,
                args: replace_ci(cmd, "%kapeDirectory%", &kape.to_string_lossy()),
                per_file: per_file.then_some(file_mask.clone()),
                export_format: fmt,
            });
        }
        Ok(())
    }
    walk(kape, root, &mods, &mut plan, &mut seen, 0)?;
    Ok(plan)
}

fn replace_ci(text: &str, pat: &str, with: &str) -> String {
    let (lt, lp) = (text.to_lowercase(), pat.to_lowercase());
    let mut out = String::new();
    let mut at = 0;
    while let Some(i) = lt[at..].find(&lp) {
        out.push_str(&text[at..at + i]);
        out.push_str(with);
        at += i + pat.len();
    }
    out.push_str(&text[at..]);
    out
}

/// Split a command line into arguments the way Windows programs read it (quotes group, nothing else is special).
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn files_matching(root: &Path, mask: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if mask.split('|').any(|m| glob(m.trim(), &e.file_name().to_string_lossy())) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------- a run

/// What to do on one volume: collect a target, run modules, or both.
pub struct Job<'a> {
    pub kape: &'a Path,
    pub evidence_id: i64,
    pub part: Option<usize>,
    pub target: Option<&'a str>,
    pub modules: &'a [String],
}

/// Collect `target` from the volume (if given), then run the modules on what was collected. Writes the run folder
/// and `run.json` (so the Tool Results tab lists it) and logs both steps in the audit log.
pub fn run(case: &Case, job: &Job, progress: &mut dyn FnMut(Progress<'_>)) -> Result<RunReport> {
    if job.target.is_none() {
        return other("choose a target to collect (modules run on collected files)".to_string());
    }
    let kape = std::path::absolute(job.kape)?;
    let target = job.target.unwrap();
    let vol = crate::ops::pick_volume(case, job.evidence_id, job.part)?;
    let entries: Vec<Entry> = case.load_entries(vol.id)?.into_iter().map(|(_, e)| e).collect();
    let rules = rules_for(&kape, target)?;
    let (paths, counts) = match_rules(&entries, &rules);
    if paths.is_empty() {
        return other(format!("target {target} matches no file in evidence {} partition {}", job.evidence_id, vol.idx));
    }
    // Plan the modules first so a mistake is reported before anything is copied.
    let mut commands = Vec::new();
    let mut skipped = Vec::new();
    for m in job.modules {
        let plan = plan_module(&kape, m)?;
        if plan.commands.is_empty() {
            return other(format!("module {m} cannot run here: {}", plan.skipped.join("; ")));
        }
        commands.extend(plan.commands);
        skipped.extend(plan.skipped);
    }

    let started = std::time::Instant::now();
    let stamp = format_utc(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)).replace([' ', ':'], "-");
    let mut dir_name = case.path().file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "case".into());
    dir_name.push_str(".hfsout");
    let folder = std::path::absolute(case.path())?.with_file_name(dir_name).join("eztools").join(format!("{stamp}-KAPE-{}", crate::export::safe_component(target)));
    let (input, output) = (folder.join("in"), folder.join("out"));
    std::fs::create_dir_all(&output)?;

    // KAPE keeps collected files under a folder named for the drive; so does this.
    let dest = input.join("C");
    let opts = ExportOptions { dest: &dest, include_deleted: false, include_streams: false, full_paths: true, flagged: Default::default() };
    case.log("kape-collect", &format!("target {target} on evidence {} partition {}: {} rule(s), {} file(s) match", job.evidence_id, vol.idx, rules.len(), paths.len()))?;
    let ex = export_paths(case, job.evidence_id, Some(vol.idx), &paths, &opts, progress)?;
    // What each rule found, beside the collection.
    let mut summary = String::from("Target,Rule,Category,Path,Mask,Recursive,Files\r\n");
    for (r, n) in rules.iter().zip(&counts) {
        let f = |s: &str| if s.contains([',', '"']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() };
        summary.push_str(&format!("{},{},{},{},{},{},{n}\r\n", f(&r.from), f(&r.name), f(&r.category), f(&format!("{}{}", r.segments.join("/"), if r.is_folder { "/" } else { "" })), f(&r.mask), r.recursive));
    }
    std::fs::write(output.join("collection-rules.csv"), summary)?;
    if ex.manifest.is_file() {
        std::fs::copy(&ex.manifest, output.join("collection-manifest.csv"))?;
    }

    let mut log = String::new();
    let mut command_text = format!("collect target {target}");
    let mut worst: Option<i32> = Some(0);
    let mut program_hashes = Vec::new();
    for c in &commands {
        let sub = output.join(crate::export::safe_component(&c.module));
        std::fs::create_dir_all(&sub)?;
        let sha = sha256_file(&c.exe)?;
        program_hashes.push(format!("{} {sha}", c.exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
        let sources: Vec<Option<PathBuf>> = match &c.per_file {
            Some(mask) => files_matching(&input, mask).into_iter().map(Some).collect(),
            None => vec![None],
        };
        progress(Progress::Note(&format!("Running {} ({}){}...", c.module, c.exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), if c.per_file.is_some() { format!(" on {} file(s)", sources.len()) } else { String::new() })));
        let exe_dir = c.exe.parent().map(Path::to_path_buf).unwrap_or_default();
        for src in sources {
            let mut line = replace_ci(&c.args, "%sourceDirectory%", &input.to_string_lossy());
            line = replace_ci(&line, "%destinationDirectory%", &sub.to_string_lossy());
            if let Some(f) = &src {
                line = replace_ci(&line, "%sourceFile%", &f.to_string_lossy());
            }
            let args = split_args(&line);
            command_text.push_str(&format!("; {} {line}", c.exe.display()));
            case.log("kape-module-start", &format!("{} ({}), SHA-256 {sha}", c.module, c.exe.display()))?;
            let r = crate::no_window(Command::new(&c.exe).args(&args).env("DOTNET_ROLL_FORWARD", "Major").current_dir(&exe_dir).stdin(Stdio::null())).output()?;
            log.push_str(&format!("==== {} {line}\r\n", c.exe.display()));
            log.push_str(&String::from_utf8_lossy(&r.stdout));
            log.push_str(&String::from_utf8_lossy(&r.stderr));
            if r.status.code() != Some(0) {
                worst = r.status.code();
            }
        }
    }
    for s in &skipped {
        log.push_str(&format!("skipped: {s}\r\n"));
    }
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
    let version = std::fs::read_to_string(kape.join("Documentation").join("version.txt")).ok().unwrap_or_default().trim().to_string();
    let report = RunReport { folder: folder.clone(), tool: format!("KAPE target {target}"), version: if version.is_empty() { "KAPE files".into() } else { version }, command: command_text, exit_code: worst, inputs: ex.files, outputs, seconds: started.elapsed().as_secs_f64() };
    let record = json!({
        "tool": report.tool,
        "version": report.version,
        "program": "HFS applying the KAPE definition files in the examiner's KAPE folder",
        "kape_folder": kape.to_string_lossy(),
        "target": target,
        "modules": job.modules,
        "module_programs": program_hashes,
        "skipped": skipped,
        "command": report.command,
        "evidence_id": job.evidence_id,
        "partition": vol.idx,
        "input_files": report.inputs,
        "input_manifest": ex.manifest.to_string_lossy(),
        "input_manifest_sha256": ex.manifest_sha256,
        "exit_code": report.exit_code,
        "seconds": report.seconds,
        "outputs": report.outputs.iter().map(|o| json!({"name": o.name, "size": o.size, "sha256": o.sha256})).collect::<Vec<_>>(),
    });
    std::fs::write(folder.join("run.json"), serde_json::to_string_pretty(&record).unwrap_or_default())?;
    case.log("kape-run", &format!("target {target}: {} file(s) collected, {} module command(s), {} output file(s), manifest SHA-256 {}", ex.files, commands.len(), report.outputs.len(), ex.manifest_sha256))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "Description: Registry\nAuthor: x\nRecreateDirectories: true\nTargets:\n    -\n        Name: SAM logs\n        Category: Registry\n        Path: C:\\Windows\\System32\\config\\\n        FileMask: SAM.LOG*\n    -\n        Name: MFT\n        Category: File System\n        Path: C:\\$MFT\n    -\n        Name: Deep\n        Category: X\n        Path: C:\\Users\\*\\AppData\\\n        FileMask: '*.db'\n        Recursive: true\n";

    #[test]
    fn the_definition_format_is_read() {
        let d = parse_def(TARGET);
        assert_eq!(d.get("Description"), Some("Registry"));
        assert_eq!(d.items.len(), 3);
        assert_eq!(item_get(&d.items[0], "FileMask"), Some("SAM.LOG*"));
        assert_eq!(item_get(&d.items[2], "FileMask"), Some("*.db"));
        assert_eq!(unquote("\"a\\\\b \\\"c\\\"\""), "a\\b \"c\"");
    }

    #[test]
    fn rules_match_paths_like_kape() {
        let d = parse_def(TARGET);
        let rules: Vec<Rule> = d
            .items
            .iter()
            .map(|it| {
                let (segments, is_folder) = rule_segments(item_get(it, "Path").unwrap());
                Rule { name: String::new(), category: String::new(), segments, is_folder, mask: item_get(it, "FileMask").unwrap_or("").to_string(), recursive: item_get(it, "Recursive") == Some("true"), from: String::new() }
            })
            .collect();
        assert!(rules[0].matches("Windows/System32/config/SAM.LOG1") && rules[0].matches("windows/system32/CONFIG/sam.log2"));
        assert!(!rules[0].matches("Windows/System32/config/SAM") && !rules[0].matches("Windows/System32/config/sub/SAM.LOG1"));
        assert!(rules[1].matches("$MFT") && !rules[1].matches("$MFTMirr") && !rules[1].matches("x/$MFT"));
        assert!(rules[2].matches("Users/Bob/AppData/Local/Deep/er/a.DB") && !rules[2].matches("Users/Bob/Documents/a.db") && !rules[2].matches("Users/AppData/a.db"));
    }

    #[test]
    fn glob_basics_and_arguments() {
        assert!(glob("*.evtx", "Security.EVTX") && glob("a?c", "abc") && glob("{*", "{abc}") && !glob("a?c", "ac") && glob("*", ""));
        assert_eq!(split_args("-d \"C:\\a b\" --csv x -q"), vec!["-d", "C:\\a b", "--csv", "x", "-q"]);
        assert_eq!(unknown_vars("-d %sourceDirectory% %user% %kapeDirectory%\\x"), vec!["%user%"]);
        assert_eq!(replace_ci("A %SourceDirectory% B", "%sourceDirectory%", "X"), "A X B");
    }
}
