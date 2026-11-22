//! The "New file signature from sample files" window: browse for files of a kind the carver does not know, see the
//! signature the tool works out from them (header, where a file ends), edit anything, check what it carves from the
//! samples themselves, and save it for carving.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use hfs_carve::{CustomSignature, Sample, SampleResult, SizeRule, Strength};

use crate::fmt;

const GOOD: Color32 = Color32::from_rgb(90, 180, 110);
const WARN: Color32 = Color32::from_rgb(220, 160, 60);
const BAD: Color32 = Color32::from_rgb(210, 90, 90);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    LengthField,
    Footer,
    Fixed,
    UntilNext,
}

/// What the window wants next.
pub enum Outcome {
    Open,
    /// The signature was saved to the library.
    Saved(CustomSignature),
    Closed,
}

pub struct SigDialog {
    samples: Vec<Sample>,
    name: String,
    ext: String,
    header: String,
    header_offset: String,
    rule: Rule,
    field_offset: String,
    field_width: u8,
    field_big_endian: bool,
    field_adjust: String,
    footer: String,
    footer_last: bool,
    footer_trailing: String,
    footer_eat: bool,
    fixed_len: String,
    max_mb: String,
    notes: Vec<String>,
    tests: Vec<SampleResult>,
    tested_for: Option<CustomSignature>,
    /// A message under the fields: `(is_error, text)`.
    message: Option<(bool, String)>,
}

impl SigDialog {
    pub fn new() -> Self {
        Self {
            samples: Vec::new(),
            name: String::new(),
            ext: String::new(),
            header: String::new(),
            header_offset: "0".into(),
            rule: Rule::UntilNext,
            field_offset: "0".into(),
            field_width: 4,
            field_big_endian: false,
            field_adjust: "0".into(),
            footer: String::new(),
            footer_last: false,
            footer_trailing: "0".into(),
            footer_eat: false,
            fixed_len: "0".into(),
            max_mb: "16".into(),
            notes: Vec::new(),
            tests: Vec::new(),
            tested_for: None,
            message: None,
        }
    }

    /// Read sample files into the window and work out a signature from them all.
    pub fn add_samples(&mut self, paths: &[PathBuf]) {
        for p in paths {
            match std::fs::read(p) {
                Ok(data) => self.samples.push(Sample { name: p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned()), data }),
                Err(e) => self.message = Some((true, format!("{}: {e}", p.display()))),
            }
            if self.ext.is_empty() {
                if let Some(e) = p.extension() {
                    self.ext = e.to_string_lossy().chars().filter(char::is_ascii_alphanumeric).take(8).collect::<String>().to_lowercase();
                }
            }
        }
        self.relearn();
    }

    /// Replace the rule and header with the tool's own suggestion for the samples now loaded.
    fn relearn(&mut self) {
        self.notes.clear();
        self.tests.clear();
        self.tested_for = None;
        if self.samples.is_empty() {
            self.message = None;
            return;
        }
        match hfs_carve::learn(&self.samples, &self.name, &self.ext) {
            Ok(p) => {
                self.fill(&p.signature);
                if self.name.trim().is_empty() {
                    self.name = p.signature.name.clone();
                }
                self.notes = p.notes;
                self.message = None;
            }
            Err(e) => self.message = Some((true, e)),
        }
    }

    fn fill(&mut self, sig: &CustomSignature) {
        self.header = sig.header.clone();
        self.header_offset = sig.header_offset.to_string();
        self.max_mb = format!("{}", (sig.max_len as f64 / 1_048_576.0 * 10.0).ceil() / 10.0);
        match &sig.size {
            SizeRule::LengthField { offset, width, big_endian, adjust } => {
                self.rule = Rule::LengthField;
                self.field_offset = offset.to_string();
                self.field_width = *width;
                self.field_big_endian = *big_endian;
                self.field_adjust = adjust.to_string();
            }
            SizeRule::Footer { footer, last, trailing, eat_whitespace } => {
                self.rule = Rule::Footer;
                self.footer = footer.clone();
                self.footer_last = *last;
                self.footer_trailing = trailing.to_string();
                self.footer_eat = *eat_whitespace;
            }
            SizeRule::Fixed { length } => {
                self.rule = Rule::Fixed;
                self.fixed_len = length.to_string();
            }
            SizeRule::UntilNext => self.rule = Rule::UntilNext,
        }
    }

    /// The signature the fields describe, checked.
    fn signature(&self) -> Result<CustomSignature, String> {
        let num = |s: &str, what: &str| s.trim().parse::<u64>().map_err(|_| format!("{what} must be a whole number"));
        let size = match self.rule {
            Rule::LengthField => SizeRule::LengthField {
                offset: num(&self.field_offset, "the length field's position")?,
                width: self.field_width,
                big_endian: self.field_big_endian,
                adjust: self.field_adjust.trim().parse::<i64>().map_err(|_| "the length adjustment must be a whole number (it may be negative)".to_string())?,
            },
            Rule::Footer => SizeRule::Footer { footer: self.footer.clone(), last: self.footer_last, trailing: num(&self.footer_trailing, "the number of bytes after the footer")?, eat_whitespace: self.footer_eat },
            Rule::Fixed => SizeRule::Fixed { length: num(&self.fixed_len, "the fixed size")? },
            Rule::UntilNext => SizeRule::UntilNext,
        };
        let mb: f64 = self.max_mb.trim().parse().map_err(|_| "the largest file size must be a number of megabytes".to_string())?;
        let sig = CustomSignature {
            name: self.name.trim().to_string(),
            ext: self.ext.trim().trim_start_matches('.').to_lowercase(),
            header: self.header.trim().to_string(),
            header_offset: num(&self.header_offset, "where the header starts")?,
            size,
            max_len: (mb * 1_048_576.0) as u64,
        };
        sig.validate()?;
        Ok(sig)
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        let mut open = true;
        let (mut relearn, mut save, mut close, mut browse) = (false, false, false, false);
        let mut remove = None;
        egui::Window::new("New file signature from sample files")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(740.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(ctx.content_rect().height() - 180.0).auto_shrink([false, true]).show(ui, |ui| {
                    ui.label(RichText::new("Choose one or more sample files of a kind the tool does not know. It works out how such files start and where they end, tests that on your samples, and keeps it so you can carve for that kind of file. More samples of the same kind give a better signature.").weak());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        browse = ui.button("Browse for sample file(s)...").clicked();
                        ui.label(RichText::new(format!("{} sample file(s)", self.samples.len())).weak());
                    });
                    for (i, s) in self.samples.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(format!("{}  ({})", s.name, fmt::human(s.data.len() as u64)));
                            if ui.small_button("Remove").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                    if self.samples.is_empty() {
                        return;
                    }
                    ui.add_space(8.0);
                    ui.heading("The signature");
                    egui::Grid::new("sigfields").num_columns(2).spacing([12.0, 5.0]).show(ui, |ui| {
                        ui.label("Name");
                        ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(300.0));
                        ui.end_row();
                        ui.label("File extension");
                        ui.add(egui::TextEdit::singleline(&mut self.ext).desired_width(100.0).hint_text("e.g. xyz"));
                        ui.end_row();
                        ui.label("Header (hex)");
                        ui.add(egui::TextEdit::singleline(&mut self.header).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
                        ui.end_row();
                        ui.label("Header starts at byte");
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.header_offset).desired_width(60.0));
                            ui.label(RichText::new("?? stands for any byte").weak());
                        });
                        ui.end_row();
                    });
                    if let Ok(pat) = hfs_carve::parse_pattern(&self.header) {
                        let fixed = hfs_carve::fixed_bytes(&pat);
                        let color = match hfs_carve::strength(fixed) {
                            Strength::Strong | Strength::Good => GOOD,
                            Strength::Fair => WARN,
                            _ => BAD,
                        };
                        ui.label(RichText::new(hfs_carve::strength_text(fixed)).color(color));
                    }
                    ui.add_space(8.0);
                    ui.heading("Where a file ends");
                    ui.radio_value(&mut self.rule, Rule::LengthField, "The file's length is stored in the file");
                    if self.rule == Rule::LengthField {
                        ui.horizontal(|ui| {
                            ui.add_space(24.0);
                            ui.label("at byte");
                            ui.add(egui::TextEdit::singleline(&mut self.field_offset).desired_width(50.0));
                            egui::ComboBox::from_id_salt("fieldwidth").selected_text(format!("{} bytes wide", self.field_width)).show_ui(ui, |ui| {
                                for w in [1u8, 2, 4, 8] {
                                    ui.selectable_value(&mut self.field_width, w, format!("{w} bytes wide"));
                                }
                            });
                            ui.checkbox(&mut self.field_big_endian, "big endian");
                            ui.label("file length = value +");
                            ui.add(egui::TextEdit::singleline(&mut self.field_adjust).desired_width(50.0));
                        });
                    }
                    ui.radio_value(&mut self.rule, Rule::Footer, "The file ends with a footer");
                    if self.rule == Rule::Footer {
                        ui.horizontal(|ui| {
                            ui.add_space(24.0);
                            ui.label("footer (hex)");
                            ui.add(egui::TextEdit::singleline(&mut self.footer).font(egui::TextStyle::Monospace).desired_width(260.0));
                            ui.label("then");
                            ui.add(egui::TextEdit::singleline(&mut self.footer_trailing).desired_width(36.0));
                            ui.label("more byte(s)");
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(24.0);
                            ui.checkbox(&mut self.footer_eat, "include a line break after it");
                            ui.checkbox(&mut self.footer_last, "use the last one before the next file (the footer also occurs inside the file)");
                        });
                    }
                    ui.radio_value(&mut self.rule, Rule::Fixed, "Every file is the same size");
                    if self.rule == Rule::Fixed {
                        ui.horizontal(|ui| {
                            ui.add_space(24.0);
                            ui.add(egui::TextEdit::singleline(&mut self.fixed_len).desired_width(90.0));
                            ui.label("bytes");
                        });
                    }
                    ui.radio_value(&mut self.rule, Rule::UntilNext, "Not known: up to the next file of this kind, or the largest size (carved files may include extra bytes)");
                    ui.horizontal(|ui| {
                        ui.label("No file is larger than");
                        ui.add(egui::TextEdit::singleline(&mut self.max_mb).desired_width(60.0));
                        ui.label("MB");
                    });

                    if !self.notes.is_empty() {
                        ui.add_space(6.0);
                        for n in &self.notes {
                            ui.label(RichText::new(n).weak());
                        }
                    }
                    match &self.message {
                        Some((true, m)) => {
                            ui.add_space(4.0);
                            ui.label(RichText::new(m).color(BAD));
                        }
                        Some((false, m)) => {
                            ui.add_space(4.0);
                            ui.label(RichText::new(m).color(GOOD));
                        }
                        None => {}
                    }
                    let problem = self.signature().err();
                    if let Some(p) = &problem {
                        ui.add_space(4.0);
                        ui.label(RichText::new(p).color(WARN));
                    }
                    if !self.tests.is_empty() {
                        ui.add_space(8.0);
                        ui.heading("Test on your samples");
                        ui.label(RichText::new("Each sample is placed in empty space, and then with other data right after it, and carved with only this signature.").weak());
                        egui::Grid::new("sigtests").num_columns(5).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                            for h in ["Sample", "Size", "In empty space", "With data after it", "Result"] {
                                ui.label(RichText::new(h).strong());
                            }
                            ui.end_row();
                            for t in &self.tests {
                                ui.label(&t.name);
                                ui.label(fmt::thousands(t.size));
                                let cell = |c: Option<u64>| c.map_or("not found".to_string(), fmt::thousands);
                                ui.label(cell(t.carved));
                                ui.label(cell(t.carved_with_data_after));
                                if t.exact {
                                    ui.label(RichText::new("exact").color(GOOD));
                                } else if t.carved.is_none() {
                                    ui.label(RichText::new("not found").color(BAD));
                                } else {
                                    ui.label(RichText::new("length differs from the file's").color(WARN));
                                }
                                ui.end_row();
                            }
                        });
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    let ready = !self.samples.is_empty() && self.signature().is_ok();
                    save = ui.add_enabled(ready, egui::Button::new("Save signature")).clicked();
                    relearn = ui.add_enabled(!self.samples.is_empty(), egui::Button::new("Reset to the tool's suggestion")).clicked();
                    close = ui.button("Close").clicked();
                });
            });
        if browse {
            if let Some(paths) = rfd::FileDialog::new().set_title("Choose sample files of the same kind").pick_files() {
                self.add_samples(&paths);
            }
        }
        if let Some(i) = remove {
            self.samples.remove(i);
            self.relearn();
        }
        if relearn {
            self.relearn();
        }
        // Check the signature against the samples whenever it changed (not on every frame).
        if let Ok(sig) = self.signature() {
            if self.tested_for.as_ref() != Some(&sig) && !self.samples.is_empty() {
                self.tests = hfs_carve::self_test(&sig, &self.samples);
                self.tested_for = Some(sig);
            }
        }
        if save {
            match self.signature().and_then(|sig| hfs_carve::save_signature(sig.clone()).map(|()| sig)) {
                Ok(sig) => return Outcome::Saved(sig),
                Err(e) => self.message = Some((true, e)),
            }
        }
        if close || !open {
            return Outcome::Closed;
        }
        Outcome::Open
    }
}
