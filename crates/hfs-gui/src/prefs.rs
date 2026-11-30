//! Small per-user preferences kept in `%APPDATA%\hfs` (or `$HFS_PREFS`): the examiners used before, offered when a
//! new case is made.

use std::path::PathBuf;

/// Most names remembered.
const MAX: usize = 20;

fn dir() -> PathBuf {
    if let Some(d) = std::env::var_os("HFS_PREFS").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("APPDATA").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("hfs")
}

fn file() -> PathBuf {
    dir().join("examiners.txt")
}

/// The examiners used before, the latest first.
pub fn recent_examiners() -> Vec<String> {
    std::fs::read_to_string(file()).map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

/// Put `name` first in the list (a name already there moves up); empty names are ignored.
pub fn remember_examiner(name: &str) {
    let name = name.trim();
    if name.is_empty() {
        return;
    }
    let mut all = recent_examiners();
    all.retain(|n| !n.eq_ignore_ascii_case(name));
    all.insert(0, name.to_string());
    all.truncate(MAX);
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(file(), all.join("\n"));
    }
}

/// Most cases remembered in File > Recent cases.
const MAX_RECENT: usize = 15;

fn recent_file() -> PathBuf {
    dir().join("recent_cases.txt")
}

/// The cases opened before, the latest first.
pub fn recent_cases() -> Vec<PathBuf> {
    std::fs::read_to_string(recent_file()).map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(PathBuf::from).collect()).unwrap_or_default()
}

fn write_recent(list: &[PathBuf]) {
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(recent_file(), list.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join("\n"));
    }
}

/// Put `case` first in the list (a case already there moves up).
pub fn remember_case(case: &std::path::Path) {
    let case = std::path::absolute(case).unwrap_or_else(|_| case.to_path_buf());
    let same = |a: &std::path::Path, b: &std::path::Path| a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy());
    let mut all = recent_cases();
    all.retain(|p| !same(p, &case));
    all.insert(0, case);
    all.truncate(MAX_RECENT);
    write_recent(&all);
}

/// Take one case out of the list (it was moved or deleted).
pub fn forget_case(case: &std::path::Path) {
    let mut all = recent_cases();
    all.retain(|p| p != case);
    write_recent(&all);
}

pub fn clear_recent_cases() {
    write_recent(&[]);
}

fn cases_file() -> PathBuf {
    dir().join("cases.txt")
}

/// The folder every case lives in (one sub-folder per case), if the examiner chose one.
pub fn cases_dir() -> Option<PathBuf> {
    let t = std::fs::read_to_string(cases_file()).ok()?;
    let line = t.lines().next()?.trim();
    (!line.is_empty()).then(|| PathBuf::from(line))
}

pub fn set_cases_dir(d: &std::path::Path) {
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(cases_file(), d.to_string_lossy().as_bytes());
    }
}

/// A name usable as a folder or file name on Windows: forbidden characters become `_`, no trailing dots or spaces.
pub fn safe_name(s: &str) -> String {
    let bs = char::from(92u8);
    let t: String = s.trim().chars().map(|c| if c.is_control() || c == bs || "<>:\"/|?*".contains(c) { '_' } else { c }).collect();
    let t = t.trim_end_matches(['.', ' ']).to_string();
    if t.is_empty() {
        "case".to_string()
    } else {
        t
    }
}

/// The folder name of a case: "<number> - <name>", or just the name when there is no number.
pub fn case_folder_name(number: &str, name: &str) -> String {
    let (number, name) = (number.trim(), name.trim());
    safe_name(&if number.is_empty() { name.to_string() } else { format!("{number} - {name}") })
}

/// How the window looks: dark or light, and how large the text is (a zoom factor for the whole interface).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Look {
    pub dark: bool,
    pub zoom: f32,
}

pub const ZOOMS: [(&str, f32); 5] = [("Small", 0.85), ("Normal", 1.0), ("Large", 1.2), ("Larger", 1.4), ("Largest", 1.7)];

impl Default for Look {
    fn default() -> Self {
        Look { dark: true, zoom: 1.0 }
    }
}

fn look_file() -> PathBuf {
    dir().join("look.txt")
}

/// The saved look (dark, normal size when nothing is saved).
pub fn look() -> Look {
    let mut l = Look::default();
    if let Ok(t) = std::fs::read_to_string(look_file()) {
        for line in t.lines() {
            match line.split_once('=') {
                Some(("theme", v)) => l.dark = !v.trim().eq_ignore_ascii_case("light"),
                Some(("zoom", v)) => {
                    if let Ok(z) = v.trim().parse::<f32>() {
                        l.zoom = z.clamp(0.5, 3.0);
                    }
                }
                _ => {}
            }
        }
    }
    l
}

pub fn save_look(l: Look) {
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(look_file(), format!("theme={}\nzoom={}\n", if l.dark { "dark" } else { "light" }, l.zoom));
    }
}

/// Navy blue for windows and panels, deeper navy for text boxes and plots, a lighter navy for striped rows.
pub const NAVY: eframe::egui::Color32 = eframe::egui::Color32::from_rgb(0x0F, 0x23, 0x4F);
pub const NAVY_DEEP: eframe::egui::Color32 = eframe::egui::Color32::from_rgb(0x08, 0x16, 0x35);
pub const NAVY_FAINT: eframe::egui::Color32 = eframe::egui::Color32::from_rgb(0x15, 0x2D, 0x62);
/// Forest green for the toolbars (menu bar, tab bar and ribbon).
pub const FOREST: eframe::egui::Color32 = eframe::egui::Color32::from_rgb(0x1F, 0x5E, 0x34);

/// The frame of a toolbar panel: the usual top-panel frame in forest green (dark theme only).
pub fn toolbar_frame(ui: &eframe::egui::Ui) -> eframe::egui::Frame {
    let f = eframe::egui::Frame::side_top_panel(ui.style());
    if ui.visuals().dark_mode {
        f.fill(FOREST)
    } else {
        f
    }
}

/// Put the look on the window.
pub fn apply_look(ctx: &eframe::egui::Context, l: Look) {
    // The chosen theme wins over the system's light/dark setting, which egui would otherwise follow.
    ctx.set_theme(if l.dark { eframe::egui::ThemePreference::Dark } else { eframe::egui::ThemePreference::Light });
    // Dark theme: navy windows and panels (the light theme keeps egui's own colours).
    ctx.style_mut_of(eframe::egui::Theme::Dark, |st| {
        let v = &mut st.visuals;
        v.panel_fill = NAVY;
        v.window_fill = NAVY;
        v.extreme_bg_color = NAVY_DEEP;
        v.faint_bg_color = NAVY_FAINT;
        v.window_stroke = eframe::egui::Stroke::new(1.0, FOREST);
    });
    ctx.set_zoom_factor(l.zoom);
    // Solid scroll bars take their own strip; the default floating ones are drawn over the last row of a table.
    ctx.all_styles_mut(|st| st.spacing.scroll = eframe::egui::style::ScrollStyle::solid());
    // Plain labels are not text-selectable: a selectable label in a table cell takes the right-click over its text, so a
    // row's menu only opened on the empty strip below the text (B2-04). Panes that want copyable text opt in with
    // `Label::selectable(true)`, which still works.
    ctx.all_styles_mut(|st| st.interaction.selectable_labels = false);
}

/// Tests that set `HFS_PREFS` (here and in `columns`) take turns on this lock.
#[cfg(test)]
pub(crate) static TEST_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ---- File System tab layout ----

/// Sizes and state of the File System tab's panels, kept per user (not per case): the folder tree's width, the bottom
/// area's height, the side pane's width, whether the side pane is open and which of its tabs is active.
#[derive(Debug, Clone, PartialEq)]
pub struct Layout {
    pub tree: f32,
    pub detail: f32,
    pub actions: f32,
    pub pane_open: bool,
    pub pane_tab: String,
    /// The ribbon under the tabs is shown.
    pub ribbon: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Layout { tree: 280.0, detail: 300.0, actions: 330.0, pane_open: true, pane_tab: "Details".to_string(), ribbon: true }
    }
}

fn layout_file() -> PathBuf {
    dir().join("layout.txt")
}

/// The saved layout (the defaults for what is missing or unreadable). Sizes are kept inside sensible limits.
pub fn layout() -> Layout {
    let mut l = Layout::default();
    if let Ok(t) = std::fs::read_to_string(layout_file()) {
        for line in t.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "tree" => l.tree = v.parse().map_or(l.tree, |n: f32| n.clamp(160.0, 600.0)),
                "detail" => l.detail = v.parse().map_or(l.detail, |n: f32| n.clamp(260.0, 700.0)),
                "actions" => l.actions = v.parse().map_or(l.actions, |n: f32| n.clamp(200.0, 700.0)),
                "pane_open" => l.pane_open = !v.eq_ignore_ascii_case("false"),
                "pane_tab" if !v.is_empty() => l.pane_tab = v.to_string(),
                "ribbon" => l.ribbon = !v.eq_ignore_ascii_case("false"),
                _ => {}
            }
        }
    }
    l
}

pub fn save_layout(l: &Layout) {
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(layout_file(), format!("tree={}
detail={}
actions={}
pane_open={}
pane_tab={}
ribbon={}
", l.tree.round(), l.detail.round(), l.actions.round(), l.pane_open, l.pane_tab, l.ribbon));
    }
}

// ---- table column layouts ----

fn columns_file() -> PathBuf {
    dir().join("columns.txt")
}

/// What the examiner chose for a table's columns: `(order, hidden)`, one line per table in `columns.txt`
/// (`key|2,0,1|1` = show column 2, then 0, then 1; the numbers after the second bar are the hidden ones).
/// `None` when nothing is saved for `key` or it does not fit a table of `columns` columns.
pub fn column_layout(key: &str, columns: usize) -> Option<(Vec<usize>, Vec<bool>)> {
    let text = std::fs::read_to_string(columns_file()).ok()?;
    let line = text.lines().find(|l| l.split('|').next() == Some(key))?;
    let mut parts = line.split('|').skip(1);
    let order: Vec<usize> = parts.next()?.split(',').filter_map(|n| n.trim().parse().ok()).collect();
    let mut hidden = vec![false; columns];
    for n in parts.next().unwrap_or("").split(',').filter_map(|n| n.trim().parse::<usize>().ok()) {
        *hidden.get_mut(n)? = true;
    }
    let mut sorted = order.clone();
    sorted.sort_unstable();
    (sorted == (0..columns).collect::<Vec<_>>() && hidden.iter().any(|h| !h)).then_some((order, hidden))
}

/// Remember a table's column layout (replacing its earlier line).
pub fn save_column_layout(key: &str, order: &[usize], hidden: &[bool]) {
    let mut lines: Vec<String> = std::fs::read_to_string(columns_file()).map(|t| t.lines().filter(|l| l.split('|').next() != Some(key) && !l.trim().is_empty()).map(str::to_string).collect()).unwrap_or_default();
    let join = |v: Vec<usize>| v.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",");
    let hid: Vec<usize> = hidden.iter().enumerate().filter(|(_, h)| **h).map(|(i, _)| i).collect();
    let default = order.iter().enumerate().all(|(i, c)| i == *c) && hid.is_empty();
    if !default {
        lines.push(format!("{key}|{}|{}", join(order.to_vec()), join(hid)));
    }
    if std::fs::create_dir_all(dir()).is_ok() {
        let _ = std::fs::write(columns_file(), lines.join("\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests share the `HFS_PREFS` variable, so they take turns.
    use super::TEST_ENV as ENV;

    #[test]
    fn examiners_are_remembered_latest_first_without_duplicates() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("hfs_prefs_test_{}", std::process::id()));
        std::env::set_var("HFS_PREFS", &d);
        assert!(recent_examiners().is_empty());
        remember_examiner("R. Pearson");
        remember_examiner("  A. Other ");
        remember_examiner("r. pearson");
        remember_examiner("");
        assert_eq!(recent_examiners(), vec!["r. pearson", "A. Other"]);
        for i in 0..30 {
            remember_examiner(&format!("E{i}"));
        }
        assert_eq!(recent_examiners().len(), MAX);
        assert_eq!(recent_examiners()[0], "E29");
        let _ = std::fs::remove_dir_all(&d);
        std::env::remove_var("HFS_PREFS");
    }

    #[test]
    fn recent_cases_keep_the_latest_first() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("hfs_recent_test_{}", std::process::id()));
        std::env::set_var("HFS_PREFS", &d);
        assert!(recent_cases().is_empty());
        remember_case(std::path::Path::new("C:/cases/a/a.hfscase"));
        remember_case(std::path::Path::new("C:/cases/b/b.hfscase"));
        remember_case(std::path::Path::new("c:/CASES/a/a.hfscase"));
        let r = recent_cases();
        assert_eq!(r.len(), 2);
        assert!(r[0].to_string_lossy().to_lowercase().contains("/a.hfscase") || r[0].to_string_lossy().to_lowercase().contains("\\a.hfscase"));
        forget_case(&r[0]);
        assert_eq!(recent_cases().len(), 1);
        clear_recent_cases();
        assert!(recent_cases().is_empty());
        let _ = std::fs::remove_dir_all(&d);
        std::env::remove_var("HFS_PREFS");
    }

    #[test]
    fn case_folders_get_safe_names() {
        assert_eq!(case_folder_name("2026-014", "Smith / laptop?"), "2026-014 - Smith _ laptop_");
        assert_eq!(case_folder_name("", "  Jones. "), "Jones");
        assert_eq!(safe_name("..."), "case");
    }

    #[test]
    fn the_panel_layout_is_saved_clamped_and_read_back() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("hfs_layout_test_{}", std::process::id()));
        std::env::set_var("HFS_PREFS", &d);
        assert_eq!(layout(), Layout::default());
        let l = Layout { tree: 350.0, detail: 410.0, actions: 260.0, pane_open: false, pane_tab: "Bookmark".into(), ribbon: false };
        save_layout(&l);
        assert_eq!(layout(), l);
        std::fs::write(layout_file(), "tree=5
actions=99999
pane_open=true
nonsense
").unwrap();
        let r = layout();
        assert_eq!((r.tree, r.actions, r.detail, r.pane_open), (160.0, 700.0, 300.0, true));
        let _ = std::fs::remove_dir_all(&d);
        std::env::remove_var("HFS_PREFS");
    }

    #[test]
    fn the_look_is_saved_and_read_back() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("hfs_look_test_{}", std::process::id()));
        std::env::set_var("HFS_PREFS", &d);
        assert_eq!(look(), Look::default());
        save_look(Look { dark: false, zoom: 1.4 });
        assert_eq!(look(), Look { dark: false, zoom: 1.4 });
        let _ = std::fs::remove_dir_all(&d);
        std::env::remove_var("HFS_PREFS");
    }
}
