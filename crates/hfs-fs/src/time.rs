//! Timestamp helpers.

const FILETIME_UNIX_DIFF_SECS: i64 = 11_644_473_600;

/// Windows FILETIME (100 ns ticks since 1601-01-01) to Unix seconds. Zero means "not set".
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        None
    } else {
        Some((ft / 10_000_000) as i64 - FILETIME_UNIX_DIFF_SECS)
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// FAT date/time words to Unix seconds, treating the (zone-less) value as UTC.
/// Returns `None` for a zero date or out-of-range fields.
pub fn fat_to_unix(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let (y, m, d) = (1980 + i64::from(date >> 9), i64::from((date >> 5) & 0xF), i64::from(date & 0x1F));
    let (hh, mm, ss) = (i64::from(time >> 11), i64::from((time >> 5) & 0x3F), i64::from(time & 0x1F) * 2);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// A time zone from the IANA database (with its daylight-saving rules), or UTC.
///
/// Used for two things: showing an instant as the wall-clock time of the zone, and reading a *floating* time
/// (FAT and exFAT entries without a UTC offset store the device's local wall clock, with no zone) as an instant.
/// The wall clock is carried as "Unix seconds as if UTC", the form the file-system readers produce.
#[derive(Clone, Debug)]
pub struct Zone {
    tz: jiff::tz::TimeZone,
    name: String,
}

impl Zone {
    pub fn utc() -> Self {
        Self { tz: jiff::tz::TimeZone::UTC, name: "UTC".into() }
    }

    /// An IANA name such as `America/New_York` (case-insensitive), or `UTC`.
    pub fn parse(name: &str) -> Result<Self, String> {
        let name = name.trim();
        if name.eq_ignore_ascii_case("utc") {
            return Ok(Self::utc());
        }
        let tz = jiff::tz::TimeZone::get(name).map_err(|_| format!("unknown time zone '{name}' (use an IANA name such as America/New_York, or UTC)"))?;
        // The database spells the name with its canonical capitalisation.
        let name = tz.iana_name().unwrap_or(name).to_string();
        Ok(Self { tz, name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn timestamp(unix: i64) -> Option<jiff::Timestamp> {
        jiff::Timestamp::from_second(unix).ok()
    }

    /// Seconds east of UTC at this instant.
    pub fn offset_secs(&self, unix: i64) -> i64 {
        Self::timestamp(unix).map_or(0, |t| i64::from(self.tz.to_offset(t).seconds()))
    }

    /// The zone's abbreviation at this instant (`EST`, `EDT`, ...; `+0530` where the database has none).
    pub fn abbreviation(&self, unix: i64) -> String {
        match Self::timestamp(unix) {
            Some(t) => t.to_zoned(self.tz.clone()).strftime("%Z").to_string(),
            None => self.name.clone(),
        }
    }

    /// An instant as the zone's wall clock (Unix seconds as if UTC).
    pub fn unix_to_wall(&self, unix: i64) -> i64 {
        unix + self.offset_secs(unix)
    }

    /// A wall-clock time in this zone as the instant it names. When the clock was set back and the time happened
    /// twice, the earlier instant is returned; when it was set forward and the time never happened, the time is
    /// read with the offset in force before the change. (A FAT time cannot say which.)
    pub fn wall_to_unix(&self, wall: i64) -> i64 {
        let Some(civil) = Self::timestamp(wall).map(|t| t.to_zoned(jiff::tz::TimeZone::UTC).datetime()) else { return wall };
        match self.tz.to_ambiguous_timestamp(civil).compatible() {
            Ok(t) => t.as_second(),
            Err(_) => wall,
        }
    }

    /// `YYYY-MM-DD HH:MM:SS` on the zone's wall clock.
    pub fn format(&self, unix: i64) -> String {
        format_utc(self.unix_to_wall(unix))
    }
}

/// Format Unix seconds as `YYYY-MM-DD HH:MM:SS` (UTC).
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_000_000_000), "2001-09-09 01:46:40");
        assert_eq!(format_utc(-1), "1969-12-31 23:59:59");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00");
    }

    #[test]
    fn fat_times() {
        // 2019-11-13 18:29:52 -> date = (39<<9)|(11<<5)|13, time = (18<<11)|(29<<5)|26
        let d = (39u16 << 9) | (11 << 5) | 13;
        let t = (18u16 << 11) | (29 << 5) | 26;
        assert_eq!(format_utc(fat_to_unix(d, t).unwrap()), "2019-11-13 18:29:52");
        assert_eq!(fat_to_unix(0, 0), None);
        assert_eq!(fat_to_unix((1 << 9) | (13 << 5) | 1, 0), None);
    }

    #[test]
    fn zones_follow_daylight_saving() {
        let ny = Zone::parse("america/new_york").unwrap();
        assert_eq!(ny.name(), "America/New_York");
        // 2019-11-05 17:00:00 UTC is 12:00 EST; 2019-07-01 16:00:00 UTC is 12:00 EDT.
        assert_eq!(ny.format(1_572_973_200), "2019-11-05 12:00:00");
        assert_eq!(ny.abbreviation(1_572_973_200), "EST");
        assert_eq!(ny.format(1_561_996_800), "2019-07-01 12:00:00");
        assert_eq!(ny.abbreviation(1_561_996_800), "EDT");
        assert_eq!(ny.offset_secs(1_572_973_200), -18_000);
        assert_eq!(ny.offset_secs(1_561_996_800), -14_400);
        // Half-hour and southern-hemisphere zones.
        assert_eq!(Zone::parse("Asia/Kolkata").unwrap().offset_secs(0), 19_800);
        assert_eq!(Zone::parse("Australia/Sydney").unwrap().offset_secs(1_561_996_800), 36_000); // July: AEST
        assert_eq!(Zone::parse("Australia/Sydney").unwrap().offset_secs(1_577_836_800), 39_600); // January: AEDT
        assert_eq!(Zone::parse(" utc ").unwrap().name(), "UTC");
        assert!(Zone::parse("Mars/Olympus").is_err());
        assert!(Zone::parse("").is_err());
    }

    #[test]
    fn floating_times_become_instants() {
        let ny = Zone::parse("America/New_York").unwrap();
        let wall = |s: &str| {
            let (d, t) = s.split_once(' ').unwrap();
            let d: Vec<i64> = d.split('-').map(|x| x.parse().unwrap()).collect();
            let t: Vec<i64> = t.split(':').map(|x| x.parse().unwrap()).collect();
            days_from_civil(d[0], d[1], d[2]) * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]
        };
        // Winter and summer wall clocks.
        assert_eq!(format_utc(ny.wall_to_unix(wall("2019-11-05 12:00:00"))), "2019-11-05 17:00:00");
        assert_eq!(format_utc(ny.wall_to_unix(wall("2019-07-01 12:00:00"))), "2019-07-01 16:00:00");
        // Clocks went back at 02:00 EDT on 2019-11-03: 01:30 happened twice; the earlier one (EDT) is chosen.
        assert_eq!(format_utc(ny.wall_to_unix(wall("2019-11-03 01:30:00"))), "2019-11-03 05:30:00");
        // Clocks went forward on 2019-03-10: 02:30 never happened; it is read with the earlier offset (EST).
        assert_eq!(format_utc(ny.wall_to_unix(wall("2019-03-10 02:30:00"))), "2019-03-10 07:30:00");
        // UTC leaves a floating time alone, and showing an instant then reading it back is the identity.
        let utc = Zone::utc();
        assert_eq!(utc.wall_to_unix(1_573_669_792), 1_573_669_792);
        for t in (0..2_000_000_000i64).step_by(7_654_321) {
            let w = ny.unix_to_wall(t);
            assert_eq!(ny.wall_to_unix(w), t, "round trip at {t}");
        }
    }

    #[test]
    fn filetime() {
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), Some(0));
    }
}
