//! Dates for the Timeline: calendar arithmetic (UTC, proleptic Gregorian) and the Start/End date picker popup.
//!
//! A date is a day number (days since 1970-01-01), so ranges are plain integers; `civil_from_days` and
//! `days_from_civil` convert. The picker shows two month grids side by side, like a hotel-booking calendar: click a
//! day in the left grid for the start, in the right grid for the end, or type either date.

use eframe::egui::{self, Color32, RichText};

pub const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const SHORT: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Days since 1970-01-01 of a calendar date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Calendar date (year, month 1-12, day) of a day number.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, d as u32)
}

/// Day of the week of a day number: 0 = Sunday ... 6 = Saturday (1970-01-01 was a Thursday).
pub fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The month after moving `delta` months from (year, month).
pub fn shift_month(y: i64, m: u32, delta: i64) -> (i64, u32) {
    let n = y * 12 + i64::from(m) - 1 + delta;
    (n.div_euclid(12), (n.rem_euclid(12) + 1) as u32)
}

/// The 6 x 7 grid of a month, Sunday first: (day number, whether it belongs to the month).
pub fn month_cells(y: i64, m: u32) -> [(i64, bool); 42] {
    let first = days_from_civil(y, m, 1);
    let start = first - i64::from(weekday(first));
    let len = i64::from(days_in_month(y, m));
    let mut cells = [(0, false); 42];
    for (i, c) in cells.iter_mut().enumerate() {
        let d = start + i as i64;
        *c = (d, d >= first && d < first + len);
    }
    cells
}

/// `Jan 1, 2002`.
pub fn format_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{} {d}, {y}", SHORT[m as usize - 1])
}

/// Read `Jan 1, 2002`, `January 1 2002` or `2002-01-01` as a day number.
pub fn parse_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let valid = |y: i64, m: u32, d: u32| ((1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d) && (1601..=9999).contains(&y)).then(|| days_from_civil(y, m, d));
    if let Some((y, rest)) = s.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        return valid(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    }
    let mut it = s.split([' ', ',']).filter(|p| !p.is_empty());
    let name = it.next()?.to_lowercase();
    let m = MONTHS.iter().position(|n| n.to_lowercase() == name || n[..3].to_lowercase() == name)? as u32 + 1;
    let d: u32 = it.next()?.parse().ok()?;
    let y: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    valid(y, m, d)
}

pub enum PickerResult {
    /// Still open (or closed).
    None,
    Cancel,
    /// The chosen range, inclusive day numbers, start <= end.
    Ok(i64, i64),
    /// "View all dates".
    All,
}

/// The two-calendar popup. `open_with` shows it; `show` draws it each frame and reports what was chosen.
pub struct DatePicker {
    pub open: bool,
    start: i64,
    end: i64,
    start_text: String,
    end_text: String,
    start_month: (i64, u32),
    end_month: (i64, u32),
}

impl DatePicker {
    pub fn new() -> Self {
        Self { open: false, start: 0, end: 0, start_text: String::new(), end_text: String::new(), start_month: (1970, 1), end_month: (1970, 1) }
    }

    pub fn open_with(&mut self, start: i64, end: i64) {
        self.open = true;
        self.start = start;
        self.end = end.max(start);
        self.start_text = format_date(self.start);
        self.end_text = format_date(self.end);
        let (sy, sm, _) = civil_from_days(self.start);
        let (ey, em, _) = civil_from_days(self.end);
        self.start_month = (sy, sm);
        self.end_month = (ey, em);
    }

    /// One month grid with a header; returns the clicked day.
    fn grid(ui: &mut egui::Ui, month: &mut (i64, u32), start: i64, end: i64, id: &str) -> Option<i64> {
        let mut picked = None;
        ui.horizontal(|ui| {
            if ui.small_button("\u{25C0}").clicked() {
                *month = shift_month(month.0, month.1, -1);
            }
            ui.label(RichText::new(format!("{} {}", MONTHS[month.1 as usize - 1], month.0)).strong());
            if ui.small_button("\u{25B6}").clicked() {
                *month = shift_month(month.0, month.1, 1);
            }
        });
        egui::Grid::new(id).num_columns(7).spacing([2.0, 2.0]).show(ui, |ui| {
            for d in ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"] {
                ui.label(RichText::new(d).strong().small());
            }
            ui.end_row();
            for (i, (day, inside)) in month_cells(month.0, month.1).into_iter().enumerate() {
                let (_, _, dom) = civil_from_days(day);
                let edge = day == start || day == end;
                let between = day > start && day < end;
                let text = if inside { RichText::new(dom.to_string()) } else { RichText::new(dom.to_string()).weak() };
                let fill = if edge {
                    ui.visuals().selection.bg_fill
                } else if between {
                    ui.visuals().selection.bg_fill.gamma_multiply(0.35)
                } else {
                    Color32::TRANSPARENT
                };
                if ui.add(egui::Button::new(text).fill(fill).frame(edge || between).min_size(egui::vec2(28.0, 22.0))).clicked() {
                    picked = Some(day);
                }
                if i % 7 == 6 {
                    ui.end_row();
                }
            }
        });
        picked
    }

    pub fn show(&mut self, ctx: &egui::Context, pos: egui::Pos2) -> PickerResult {
        if !self.open {
            return PickerResult::None;
        }
        let mut result = PickerResult::None;
        egui::Window::new("goto_date").title_bar(false).collapsible(false).resizable(false).fixed_pos(pos).show(ctx, |ui| {
            ui.set_min_width(560.0);
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("START DATE").strong().small());
                    if ui.add(egui::TextEdit::singleline(&mut self.start_text).desired_width(160.0)).changed() {
                        if let Some(d) = parse_date(&self.start_text) {
                            self.start = d;
                            let (y, m, _) = civil_from_days(d);
                            self.start_month = (y, m);
                        }
                    }
                    if let Some(d) = Self::grid(ui, &mut self.start_month, self.start, self.end, "cal_start") {
                        self.start = d;
                        self.start_text = format_date(d);
                    }
                });
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("END DATE").strong().small());
                    if ui.add(egui::TextEdit::singleline(&mut self.end_text).desired_width(160.0)).changed() {
                        if let Some(d) = parse_date(&self.end_text) {
                            self.end = d;
                            let (y, m, _) = civil_from_days(d);
                            self.end_month = (y, m);
                        }
                    }
                    if let Some(d) = Self::grid(ui, &mut self.end_month, self.start, self.end, "cal_end") {
                        self.end = d;
                        self.end_text = format_date(d);
                    }
                });
            });
            ui.add_space(6.0);
            if ui.link("VIEW ALL DATES").clicked() {
                result = PickerResult::All;
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    result = PickerResult::Cancel;
                }
                ui.add_space((ui.available_width() - 76.0).max(0.0));
                if ui.add(egui::Button::new(RichText::new("OKAY").strong()).fill(ui.visuals().selection.bg_fill).min_size(egui::vec2(70.0, 22.0))).clicked() {
                    result = PickerResult::Ok(self.start.min(self.end), self.start.max(self.end));
                }
            });
        });
        if !matches!(result, PickerResult::None) {
            self.open = false;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_numbers_round_trip_and_weekdays_are_right() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        for d in (-200_000..200_000).step_by(997) {
            let (y, m, day) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, day), d);
        }
        assert_eq!(weekday(0), 4, "1970-01-01 was a Thursday");
        assert_eq!(weekday(days_from_civil(2000, 1, 1)), 6, "a Saturday");
        // Facts visible in the reference screenshot: January 2002 starts on a Tuesday, December 2028 on a Friday.
        assert_eq!(weekday(days_from_civil(2002, 1, 1)), 2);
        assert_eq!(weekday(days_from_civil(2028, 12, 1)), 5);
        assert_eq!((days_in_month(2000, 2), days_in_month(1900, 2), days_in_month(2024, 2), days_in_month(2023, 2), days_in_month(2023, 4)), (29, 28, 29, 28, 30));
    }

    #[test]
    fn month_grids_match_the_reference_screenshot() {
        // January 2002 as drawn: 30 31 [1] 2 3 4 5 on the first row, a last row of 3 4 5 6 7 8 9 (February).
        let g = month_cells(2002, 1);
        let dom = |i: usize| civil_from_days(g[i].0).2;
        assert_eq!([dom(0), dom(1), dom(2), dom(6)], [30, 31, 1, 5]);
        assert_eq!((g[0].1, g[2].1), (false, true));
        assert_eq!(civil_from_days(g[0].0), (2001, 12, 30));
        assert_eq!([dom(35), dom(41)], [3, 9]);
        // December 2028: first row 26 27 28 29 30 [1] 2, and 31 sits under Su in the 6th row.
        let g = month_cells(2028, 12);
        assert_eq!([civil_from_days(g[0].0).2, civil_from_days(g[5].0).2, civil_from_days(g[35].0).2], [26, 1, 31]);
        assert_eq!(g.iter().filter(|c| c.1).count(), 31);
    }

    #[test]
    fn months_shift_and_dates_parse_both_ways() {
        assert_eq!(shift_month(2002, 1, -1), (2001, 12));
        assert_eq!(shift_month(2002, 12, 1), (2003, 1));
        assert_eq!(shift_month(2002, 5, 25), (2004, 6));
        let d = days_from_civil(2002, 1, 1);
        assert_eq!(format_date(d), "Jan 1, 2002");
        for s in ["Jan 1, 2002", "January 1 2002", "2002-01-01", "jan 1,2002", " 2002-1-1 "] {
            assert_eq!(parse_date(s), Some(d), "{s}");
        }
        for s in ["", "Feb 30, 2002", "2002-13-01", "Foo 1, 2002", "Jan 1", "Jan 1, 2002 x", "1000-01-01"] {
            assert_eq!(parse_date(s), None, "{s}");
        }
        assert_eq!(parse_date("Feb 29, 2024"), Some(days_from_civil(2024, 2, 29)));
        assert_eq!(parse_date("Feb 29, 2023"), None);
    }
}
