//! The Scripts window: run your own Python scripts against the open case, from inside the program.
//!
//! A script is an ordinary `.py` file. It runs in a separate Python process (`python -m hfs run SCRIPT --case CASE`),
//! so a mistake in it cannot crash the program, and Stop simply ends the process. `case` is the open case, `hfs` the
//! library and `args` the arguments typed in the window; `hfs.context()` tells it what the examiner was looking at
//! (evidence, partition, folder, selected file). Output appears live in the console. Each run is recorded in the case's
//! audit log with the SHA-256 of the script, so the result can be tied to the exact code that produced it.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui::{self, Color32, RichText};

const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const BAD: Color32 = Color32::from_rgb(210, 90, 90);
const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const MAX_LINES: usize = 20_000;

/// What a script is told about the program's state when it starts.
pub struct ScriptEnv {
    pub case_path: PathBuf,
    /// `HFS_EVIDENCE`, `HFS_PART`, `HFS_VOLUME`, `HFS_FOLDER`, `HFS_SELECTED`, as far as known.
    pub vars: Vec<(String, String)>,
}

#[derive(Clone)]
struct PythonInfo {
    exe: PathBuf,
    prefix: Vec<String>,
    version: String,
    source: String,
}

/// A ready-made script from the library that ships with the `hfs` Python package.
#[derive(Clone)]
struct LibItem {
    category: String,
    file: String,
    path: PathBuf,
    title: String,
    needs: String,
    description: String,
}

fn fetch_library(py: &PythonInfo) -> Vec<LibItem> {
    let mut cmd = Command::new(&py.exe);
    quiet(cmd.args(&py.prefix).args(["-m", "hfs", "library", "--tsv"]).env("PYTHONIOENCODING", "utf-8").env("PYTHONUTF8", "1").stdin(Stdio::null()));
    let Ok(out) = cmd.output() else { return Vec::new() };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\x1f').collect();
            (f.len() >= 6).then(|| LibItem { category: f[0].into(), file: f[1].into(), path: PathBuf::from(f[2]), title: f[3].into(), needs: f[4].into(), description: f[5].replace('\x1e', "\n") })
        })
        .collect()
}

enum Msg {
    Out(String),
    Err(String),
    Exit(Option<i32>),
}

struct Run {
    child: Arc<Mutex<Child>>,
    rx: Receiver<Msg>,
    started: Instant,
    script: PathBuf,
    stopped: bool,
}

/// Something the window wants the app to do.
#[derive(PartialEq, Eq)]
pub enum Event {
    None,
    /// A script ended; the case may have changed, so refresh the views.
    Finished,
}

pub struct ScriptPanel {
    open: bool,
    folder: PathBuf,
    scripts: Vec<PathBuf>,
    selected: Option<usize>,
    library: Vec<LibItem>,
    lib_rx: Option<Receiver<Vec<LibItem>>>,
    lib_sel: Option<usize>,
    args: String,
    python: Option<Result<PythonInfo, String>>,
    python_rx: Option<Receiver<Result<PythonInfo, String>>>,
    run: Option<Run>,
    console: Vec<(bool, String)>,
    status: String,
    new_name: Option<String>,
    /// Script to start as soon as Python is ready (screenshot and test hook).
    auto_run: Option<PathBuf>,
}

pub fn scripts_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_SCRIPTS") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("scripts")
}

fn settings_file() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs").join("python.txt")
}

/// Keep a console window from flashing up on Windows when a child process starts.
fn quiet(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

fn probe(exe: &Path, prefix: &[String]) -> Result<String, String> {
    let mut cmd = Command::new(exe);
    quiet(cmd.args(prefix).args(["-c", "import hfs; print(hfs.__version__)"]).stdin(Stdio::null()));
    match cmd.output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            Err(if err.contains("No module named") { "Python is there but the `hfs` package is not installed in it".to_string() } else { err.lines().last().unwrap_or("failed").to_string() })
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Look for a Python that can `import hfs`: the one the user chose, HFS_PYTHON, the one installed with HFS, a `.venv` beside the program's
/// folder or above it, then `py -3` and `python` from the PATH.
fn find_python() -> Result<PythonInfo, String> {
    let mut candidates: Vec<(PathBuf, Vec<String>, String)> = Vec::new();
    if let Ok(chosen) = std::fs::read_to_string(settings_file()) {
        let p = chosen.trim();
        if !p.is_empty() {
            candidates.push((PathBuf::from(p), Vec::new(), "your choice".into()));
        }
    }
    if let Some(p) = std::env::var_os("HFS_PYTHON") {
        candidates.push((PathBuf::from(p), Vec::new(), "HFS_PYTHON".into()));
    }
    if let Ok(exe) = std::env::current_exe() {
        // The "Scripting (Python)" component of the installer: python\python.exe beside the program.
        if let Some(d) = exe.parent() {
            let p = d.join("python").join("python.exe");
            if p.exists() {
                candidates.push((p, Vec::new(), "installed with HFS".into()));
            }
        }
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..6 {
            let Some(d) = dir else { break };
            for rel in [".venv/Scripts/python.exe", ".venv/bin/python", "venv/Scripts/python.exe"] {
                let p = d.join(rel);
                if p.exists() {
                    candidates.push((p, Vec::new(), format!("{} beside the program", rel.split('/').next().unwrap_or(""))));
                }
            }
            dir = d.parent().map(Path::to_path_buf);
        }
    }
    candidates.push((PathBuf::from("py"), vec!["-3".into()], "the py launcher".into()));
    candidates.push((PathBuf::from("python"), Vec::new(), "python on the PATH".into()));
    let mut first_problem = None;
    for (exe, prefix, source) in candidates {
        match probe(&exe, &prefix) {
            Ok(version) => return Ok(PythonInfo { exe, prefix, version, source }),
            Err(e) => {
                first_problem.get_or_insert(format!("{} ({source}): {e}", exe.display()));
            }
        }
    }
    Err(format!(
        "No Python with the `hfs` package was found{}. Install it (pip install hfs-*.whl, or `maturin develop` in crates/hfs-py) or choose a python.exe that has it.",
        first_problem.map(|p| format!(" - first tried {p}")).unwrap_or_default()
    ))
}

const TEMPLATE: &str = "\"\"\"NAME: say what this script does.

Run it from the Scripts window. These are already set up for you:
  hfs    the library (help(hfs), or crates/hfs-py/README.md)
  case   the open case
  args   the arguments typed in the Scripts window
hfs.context() says what you were looking at: ctx.evidence, ctx.part, ctx.folder, ctx.selected.
\"\"\"

ctx = hfs.context()
print(\"case:\", case.name, \"| looking at evidence\", ctx.evidence, \"partition\", ctx.part, \"| folder:\", repr(ctx.folder), \"| selected:\", ctx.selected)

shown = 0
for f in case.files(evidence=ctx.evidence, deleted=False):
    print(f\"{f.size:>12,}  {f.path}\")
    shown += 1
    if shown == 10:
        break

# Ideas: case.sql(\"SELECT ...\"), f.read() for a file's bytes, hfs.entropy(bytes), case.bookmark(\"why\", path=...),
# case.save_table(\"my_results\", rows) to keep results in the case, case.export(...) to copy files out.
";

impl ScriptPanel {
    pub fn new() -> Self {
        Self {
            open: false,
            folder: scripts_dir(),
            scripts: Vec::new(),
            selected: None,
            library: Vec::new(),
            lib_rx: None,
            lib_sel: None,
            args: String::new(),
            python: None,
            python_rx: None,
            run: None,
            console: Vec::new(),
            status: String::new(),
            new_name: None,
            auto_run: None,
        }
    }

    pub fn running(&self) -> bool {
        self.run.is_some()
    }

    pub fn show(&mut self) {
        self.open = true;
        self.refresh_list();
        if self.python.is_none() && self.python_rx.is_none() {
            self.detect_python();
        }
    }

    /// Open the window and run this script once Python is found (for automated checks).
    pub fn show_and_run(&mut self, script: PathBuf, args: String) {
        self.show();
        self.args = args;
        self.auto_run = Some(script);
    }

    fn detect_python(&mut self) {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(find_python());
        });
        self.python = None;
        self.python_rx = Some(rx);
    }

    fn refresh_list(&mut self) {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.folder)
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("py"))).collect())
            .unwrap_or_default();
        v.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()));
        self.selected = self.selected.and_then(|i| self.scripts.get(i)).and_then(|old| v.iter().position(|p| p == old));
        self.scripts = v;
    }

    fn push(&mut self, is_err: bool, line: String) {
        if self.console.len() >= MAX_LINES {
            self.console.drain(..MAX_LINES / 10);
        }
        self.console.push((is_err, line));
    }

    fn start(&mut self, ctx: &egui::Context, env: &ScriptEnv, script: PathBuf, args: &str) {
        let Some(Ok(py)) = self.python.clone() else { return };
        // The audit trail names the exact code that ran.
        let code = std::fs::read(&script).unwrap_or_default();
        let mut sc = hfs_analyze::Scanner::new();
        std::io::Write::write_all(&mut sc, &code).ok();
        let sha = sc.finish("").sha256;
        if let Ok(case) = hfs_case::Case::open(&env.case_path) {
            let _ = case.log("script-start", &format!("{} (SHA-256 {sha}) args: {}", script.display(), args.trim()));
        }
        let mut cmd = Command::new(&py.exe);
        cmd.args(&py.prefix).args(["-u", "-m", "hfs", "run"]).arg(&script).arg("--case").arg(&env.case_path);
        cmd.args(args.split_whitespace());
        cmd.env("PYTHONUTF8", "1").env("PYTHONIOENCODING", "utf-8").env("HFS_CASE", &env.case_path);
        for (k, v) in &env.vars {
            cmd.env(k, v);
        }
        cmd.current_dir(script.parent().unwrap_or(Path::new("."))).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        quiet(&mut cmd);
        match cmd.spawn() {
            Err(e) => {
                self.status = format!("Could not start Python: {e}");
                self.push(true, self.status.clone());
            }
            Ok(mut child) => {
                let (tx, rx) = channel();
                let (out, err) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
                for (reader, is_err) in [(Box::new(out) as Box<dyn std::io::Read + Send>, false), (Box::new(err), true)] {
                    let (tx, ctx) = (tx.clone(), ctx.clone());
                    std::thread::spawn(move || {
                        for line in BufReader::new(reader).lines().map_while(Result::ok) {
                            let _ = tx.send(if is_err { Msg::Err(line) } else { Msg::Out(line) });
                            ctx.request_repaint();
                        }
                    });
                }
                let child = Arc::new(Mutex::new(child));
                let (waiter, ctx2) = (child.clone(), ctx.clone());
                std::thread::spawn(move || loop {
                    let status = waiter.lock().ok().and_then(|mut c| c.try_wait().ok().flatten());
                    if let Some(s) = status {
                        // Let the readers deliver what is left in the pipes before the exit is reported.
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        let _ = tx.send(Msg::Exit(s.code()));
                        ctx2.request_repaint();
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(60));
                });
                self.push(false, format!("--- {} started ---", script.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
                self.status = format!("Running {}", script.display());
                self.run = Some(Run { child, rx, started: Instant::now(), script, stopped: false });
            }
        }
    }

    fn poll(&mut self, env: Option<&ScriptEnv>) -> Event {
        if let Some(rx) = &self.python_rx {
            if let Ok(r) = rx.try_recv() {
                if let Ok(py) = &r {
                    let py = py.clone();
                    let (tx, lrx) = channel();
                    std::thread::spawn(move || {
                        let _ = tx.send(fetch_library(&py));
                    });
                    self.lib_rx = Some(lrx);
                }
                self.python = Some(r);
                self.python_rx = None;
            }
        }
        if let Some(rx) = &self.lib_rx {
            if let Ok(items) = rx.try_recv() {
                self.library = items;
                self.lib_rx = None;
            }
        }
        let mut lines = Vec::new();
        let mut exit = None;
        if let Some(run) = &self.run {
            while let Ok(m) = run.rx.try_recv() {
                match m {
                    Msg::Out(l) => lines.push((false, l)),
                    Msg::Err(l) => lines.push((true, l)),
                    Msg::Exit(c) => exit = Some(c),
                }
            }
        }
        for (e, l) in lines {
            self.push(e, l);
        }
        let Some(code) = exit else { return Event::None };
        let run = self.run.take().expect("a run was in progress");
        let secs = run.started.elapsed().as_secs_f64();
        let name = run.script.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let outcome = if run.stopped { "stopped by you".to_string() } else { format!("exit code {}", code.map_or("?".to_string(), |c| c.to_string())) };
        self.push(code != Some(0) || run.stopped, format!("--- {name} finished: {outcome}, {secs:.1}s ---"));
        self.status = format!("{name} finished: {outcome}");
        if let Some(env) = env {
            if let Ok(case) = hfs_case::Case::open(&env.case_path) {
                let _ = case.log("script-end", &format!("{} {outcome}, {secs:.1}s", run.script.display()));
            }
        }
        Event::Finished
    }

    /// Stop the running script, if any (also reachable from the Scripts menu while the window is closed).
    pub fn stop_running(&mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if let Some(run) = self.run.as_mut() {
            run.stopped = true;
            if let Ok(mut c) = run.child.lock() {
                let _ = c.kill();
            }
        }
    }

    /// Draw the window (when open) and keep running scripts moving. `busy` is true while another job runs.
    pub fn window(&mut self, ctx: &egui::Context, env: Option<&ScriptEnv>, busy: bool) -> Event {
        let event = self.poll(env);
        if !self.open {
            return event;
        }
        if let (Some(script), Some(Ok(_)), Some(env)) = (self.auto_run.clone(), &self.python, env) {
            self.auto_run = None;
            let args = self.args.clone();
            self.start(ctx, env, script, &args);
        }
        let mut open = true;
        let mut run_now: Option<PathBuf> = None;
        let mut show_options = false;
        let mut copy_lib = false;
        let mut choose_python = false;
        let mut rescan_python = false;
        egui::Window::new("Scripts").open(&mut open).default_size([940.0, 600.0]).show(ctx, |ui| {
            match &self.python {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Looking for Python...");
                    });
                }
                Some(Ok(p)) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("Python: {} (hfs {}, from {})", p.exe.display(), p.version, p.source)).color(GOOD));
                        choose_python = ui.small_button("Choose python.exe...").clicked();
                    });
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(BAD));
                    ui.horizontal(|ui| {
                        choose_python = ui.button("Choose python.exe...").clicked();
                        rescan_python = ui.button("Look again").clicked();
                    });
                }
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("Scripts folder: {}", self.folder.display())).weak());
                if ui.small_button("Open folder").clicked() {
                    let _ = std::fs::create_dir_all(&self.folder);
                    let _ = Command::new("explorer").arg(&self.folder).spawn();
                }
                if ui.small_button("Refresh").clicked() {
                    self.refresh_list();
                }
                if ui.small_button("Add the example scripts").on_hover_text("Copies the scripts that come with hfs into the folder (nothing already there is replaced)").clicked() {
                    if let Some(Ok(py)) = &self.python {
                        let mut cmd = Command::new(&py.exe);
                        quiet(cmd.args(&py.prefix).args(["-m", "hfs", "examples"]).arg(&self.folder).stdin(Stdio::null()));
                        match cmd.output() {
                            Ok(o) => self.status = String::from_utf8_lossy(&o.stdout).lines().map(str::to_string).collect::<Vec<_>>().join("; "),
                            Err(e) => self.status = format!("Could not add the examples: {e}"),
                        }
                    }
                    self.refresh_list();
                }
                if ui.small_button("New script...").clicked() {
                    self.new_name = Some(String::new());
                }
                if ui.small_button("Run a file...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("Python", &["py"]).pick_file() {
                        run_now = Some(p);
                    }
                }
            });
            if let Some(name) = self.new_name.as_mut() {
                let mut create = false;
                let mut cancel = false;
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.text_edit_singleline(name);
                    ui.label(".py");
                    create = ui.add_enabled(!name.trim().is_empty(), egui::Button::new("Create")).clicked();
                    cancel = ui.button("Cancel").clicked();
                });
                if create {
                    let stem: String = name.trim().trim_end_matches(".py").chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
                    let path = self.folder.join(format!("{stem}.py"));
                    let _ = std::fs::create_dir_all(&self.folder);
                    if path.exists() {
                        self.status = format!("{} already exists", path.display());
                    } else if let Err(e) = std::fs::write(&path, TEMPLATE.replace("NAME", &stem)) {
                        self.status = format!("Could not create {}: {e}", path.display());
                    } else {
                        self.status = format!("Created {}", path.display());
                        let _ = hfs_case::no_window(Command::new("cmd").args(["/C", "start", ""]).arg(&path)).spawn();
                    }
                    self.new_name = None;
                    self.refresh_list();
                    self.selected = self.scripts.iter().position(|p| *p == path);
                } else if cancel {
                    self.new_name = None;
                }
            }
            ui.separator();
            let running = self.run.is_some();
            let ready = matches!(self.python, Some(Ok(_)));
            ui.horizontal(|ui| {
                let sel = self.selected.and_then(|i| self.scripts.get(i)).cloned().or_else(|| self.lib_sel.and_then(|i| self.library.get(i)).map(|l| l.path.clone()));
                if ui.add_enabled(ready && !running && !busy && env.is_some() && sel.is_some(), egui::Button::new("Run")).on_hover_text(if env.is_none() { "Open a case first" } else { "Run the selected script on the open case" }).clicked() {
                    run_now = sel.clone();
                }
                if ui.add_enabled(running, egui::Button::new("Stop")).clicked() {
                    self.stop();
                }
                if ui.add_enabled(ready && !running && !busy && env.is_some() && self.lib_sel.is_some(), egui::Button::new("Options")).on_hover_text("Show the options of the selected library script").clicked() {
                    show_options = true;
                }
                if ui.add_enabled(self.lib_sel.is_some(), egui::Button::new("Copy to my scripts")).on_hover_text("Copy it into your scripts folder so you can change it").clicked() {
                    copy_lib = true;
                }
                if ui.add_enabled(sel.is_some(), egui::Button::new("Edit")).clicked() {
                    if let Some(p) = &sel {
                        let _ = hfs_case::no_window(Command::new("cmd").args(["/C", "start", ""]).arg(p)).spawn();
                    }
                }
                ui.label("Arguments:");
                ui.add(egui::TextEdit::singleline(&mut self.args).desired_width(260.0).hint_text("passed to the script as args"));
                if ui.button("Clear output").clicked() {
                    self.console.clear();
                }
                if ui.button("Copy output").clicked() {
                    let text = self.console.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
                    ui.ctx().copy_text(text);
                }
            });
            if busy && !running {
                ui.label(RichText::new("Another job is running; scripts wait until it ends.").color(WARN));
            }
            if env.is_none() {
                ui.label(RichText::new("No case is open. Scripts run against the open case.").color(WARN));
            }
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                cols[0].label(RichText::new("Your scripts (double-click to run)").strong());
                egui::ScrollArea::vertical().id_salt("scripts_list").max_height(110.0).show(&mut cols[0], |ui| {
                    if self.scripts.is_empty() {
                        ui.label(RichText::new("None yet. Use New script..., or Copy to my scripts from the library.").weak());
                    }
                    for (i, p) in self.scripts.iter().enumerate() {
                        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        let r = ui.selectable_label(self.selected == Some(i), name);
                        if r.clicked() {
                            self.selected = Some(i);
                            self.lib_sel = None;
                        }
                        if r.double_clicked() && ready && !running && !busy && env.is_some() {
                            run_now = Some(p.clone());
                        }
                    }
                });
                cols[0].add_space(4.0);
                cols[0].label(RichText::new(format!("Library: ready-made scripts ({})", self.library.len())).strong());
                egui::ScrollArea::vertical().id_salt("library_list").max_height(190.0).show(&mut cols[0], |ui| {
                    if self.library.is_empty() && ready {
                        ui.label(RichText::new("Loading...").weak());
                    }
                    let mut category = String::new();
                    for (i, it) in self.library.iter().enumerate() {
                        if it.category != category {
                            category = it.category.clone();
                            ui.label(RichText::new(&category).weak().small());
                        }
                        let r = ui.selectable_label(self.lib_sel == Some(i), format!("  {}", it.title));
                        if r.clicked() {
                            self.lib_sel = Some(i);
                            self.selected = None;
                        }
                        if r.double_clicked() && ready && !running && !busy && env.is_some() {
                            run_now = Some(it.path.clone());
                        }
                    }
                });
                if let Some(it) = self.lib_sel.and_then(|i| self.library.get(i)) {
                    cols[0].add_space(4.0);
                    egui::ScrollArea::vertical().id_salt("library_text").max_height(120.0).show(&mut cols[0], |ui| {
                        ui.label(RichText::new(&it.title).strong());
                        if !it.needs.is_empty() {
                            ui.label(RichText::new(format!("Needs: {}", it.needs)).color(WARN).small());
                        }
                        ui.label(RichText::new(&it.description).small());
                    });
                }
                cols[1].label(RichText::new("Output").strong());
                egui::ScrollArea::both().id_salt("scripts_console").max_height(380.0).stick_to_bottom(true).auto_shrink([false, false]).show(&mut cols[1], |ui| {
                    for (is_err, line) in &self.console {
                        ui.add(egui::Label::new(RichText::new(line).monospace().color(if *is_err { BAD } else { ui.visuals().text_color() })).wrap_mode(egui::TextWrapMode::Extend));
                    }
                });
            });
            if !self.status.is_empty() {
                ui.separator();
                ui.label(RichText::new(&self.status).weak());
            }
        });
        if choose_python {
            if let Some(p) = rfd::FileDialog::new().set_title("Choose the python.exe to use").pick_file() {
                let _ = std::fs::create_dir_all(settings_file().parent().unwrap_or(Path::new(".")));
                let _ = std::fs::write(settings_file(), p.to_string_lossy().as_bytes());
                rescan_python = true;
            }
        }
        if rescan_python {
            self.detect_python();
        }
        if let (Some(script), Some(env)) = (run_now.clone(), env) {
            let args = self.args.clone();
            self.start(ctx, env, script, &args);
        } else if let (true, Some(env), Some(item)) = (show_options, env, self.lib_sel.and_then(|i| self.library.get(i)).cloned()) {
            self.start(ctx, env, item.path, "-h");
        }
        if copy_lib {
            if let Some(item) = self.lib_sel.and_then(|i| self.library.get(i)).cloned() {
                let target = self.folder.join(&item.file);
                let _ = std::fs::create_dir_all(&self.folder);
                self.status = if target.exists() {
                    format!("{} already exists in your scripts folder", item.file)
                } else {
                    match std::fs::copy(&item.path, &target) {
                        Ok(_) => format!("Copied {} to {}", item.file, target.display()),
                        Err(e) => format!("Could not copy: {e}"),
                    }
                };
                self.refresh_list();
            }
        }
        if !open {
            self.open = false;
        }
        if self.run.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        event
    }
}
