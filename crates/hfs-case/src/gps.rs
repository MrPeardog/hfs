//! Pictures with GPS positions (read from EXIF by the metadata engine, stored as the `Position` item of group `GPS`):
//! a list, a KML file for Google Earth (offline, nothing is sent anywhere) and a link that shows one position on
//! an online map. Opening the online map sends the coordinates to the map provider, so callers make that a
//! deliberate action and log it (`Case::log_map_opened`).

use std::path::{Path, PathBuf};

use crate::report::esc;
use crate::{other, Case, Result};

#[derive(Debug, Clone, PartialEq)]
pub struct GpsPicture {
    pub file_id: i64,
    pub evidence: String,
    pub partition: i64,
    pub path: String,
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    /// EXIF date taken, as stored.
    pub taken: String,
    pub md5: String,
    pub sha256: String,
    pub deleted: bool,
}

/// Parse the stored position text `"34.058333, -118.245833"`. Out-of-range values and (0, 0) are refused (a camera
/// with no fix often writes zeros).
pub fn parse_position(text: &str) -> Option<(f64, f64)> {
    let (a, b) = text.split_once(',')?;
    let (lat, lon) = (a.trim().parse::<f64>().ok()?, b.trim().parse::<f64>().ok()?);
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) || (lat == 0.0 && lon == 0.0) {
        return None;
    }
    Some((lat, lon))
}

/// The address that shows one position on Google Maps.
pub fn map_url(lat: f64, lon: f64) -> String {
    format!("https://www.google.com/maps?q={lat:.6},{lon:.6}")
}

impl Case {
    /// Every file with a usable GPS position, in path order (evidence still in the case only).
    pub fn gps_pictures(&self) -> Result<Vec<GpsPicture>> {
        let mut st = self.conn.prepare(
            "SELECT f.id, e.label, v.idx, f.path, f.name, m.value, f.deleted,
                    COALESCE((SELECT value FROM file_metadata t WHERE t.file_id = f.id AND t.key = 'Taken (EXIF DateTimeOriginal)' LIMIT 1), ''),
                    COALESCE(h.md5, ''), COALESCE(h.sha256, '')
             FROM file_metadata m
             JOIN files f ON f.id = m.file_id JOIN volumes v ON v.id = f.volume_id JOIN evidence e ON e.id = v.evidence_id
             LEFT JOIN hashes h ON h.file_id = f.id AND h.stream = ''
             WHERE m.grp = 'GPS' AND m.key = 'Position' AND e.removed_at IS NULL
             ORDER BY e.id, v.idx, f.path",
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, i64>(6)?, r.get::<_, String>(7)?, r.get::<_, String>(8)?, r.get::<_, String>(9)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (file_id, evidence, partition, path, name, pos, deleted, taken, md5, sha256) = r?;
            if let Some((lat, lon)) = parse_position(&pos) {
                out.push(GpsPicture { file_id, evidence, partition, path, name, lat, lon, taken, md5, sha256, deleted: deleted != 0 });
            }
        }
        Ok(out)
    }

    /// Write the GPS pictures as a KML file (one placemark each: name, time taken, path, hashes). Never overwrites;
    /// returns the file written and the number of placemarks. The export goes in the audit log.
    pub fn export_gps_kml(&self, out: &Path) -> Result<(PathBuf, usize)> {
        if out.exists() {
            return other(format!("{} already exists; choose another name", out.display()));
        }
        let pics = self.gps_pictures()?;
        let name = self.meta("name")?.unwrap_or_default();
        let kml = kml_text(&format!("{name} - pictures with GPS"), &pics);
        std::fs::write(out, kml.as_bytes())?;
        self.log("export-gps-kml", &format!("{} picture position(s) written to {} ({} bytes)", pics.len(), out.display(), kml.len()))?;
        Ok((out.to_path_buf(), pics.len()))
    }

    /// Record that the examiner opened a picture's position on an online map (the coordinates go to the provider).
    pub fn log_map_opened(&self, file_id: i64, lat: f64, lon: f64) -> Result<()> {
        self.log("map-opened", &format!("file {file_id}: position {lat:.6}, {lon:.6} opened in Google Maps (online; the coordinates were sent to Google)"))
    }
}

/// The KML document text.
pub fn kml_text(title: &str, pics: &[GpsPicture]) -> String {
    let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<kml xmlns=\"http://www.opengis.net/kml/2.2\">\n<Document>\n");
    s.push_str(&format!("<name>{}</name>\n", esc(title)));
    for p in pics {
        let mut desc = format!("Path: {}\nEvidence: {} (partition {})", p.path, p.evidence, p.partition);
        if !p.taken.is_empty() {
            desc.push_str(&format!("\nTaken: {}", p.taken));
        }
        if !p.md5.is_empty() {
            desc.push_str(&format!("\nMD5: {}", p.md5));
        }
        if !p.sha256.is_empty() {
            desc.push_str(&format!("\nSHA-256: {}", p.sha256));
        }
        if p.deleted {
            desc.push_str("\nDeleted file");
        }
        s.push_str("<Placemark>\n");
        s.push_str(&format!("<name>{}</name>\n<description>{}</description>\n", esc(&p.name), esc(&desc)));
        // KML order is longitude, latitude, altitude.
        s.push_str(&format!("<Point><coordinates>{:.6},{:.6},0</coordinates></Point>\n</Placemark>\n", p.lon, p.lat));
    }
    s.push_str("</Document>\n</kml>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_parse_and_bad_ones_are_refused() {
        assert_eq!(parse_position("34.058333, -118.245833"), Some((34.058333, -118.245833)));
        assert_eq!(parse_position("0.000000, 0.000000"), None);
        assert_eq!(parse_position("91, 10"), None);
        assert_eq!(parse_position("10, 181"), None);
        assert_eq!(parse_position("north"), None);
        assert_eq!(map_url(34.058333, -118.245833), "https://www.google.com/maps?q=34.058333,-118.245833");
    }

    #[test]
    fn kml_has_lon_lat_order_and_escaped_text() {
        let p = GpsPicture { file_id: 1, evidence: "Phone & card".into(), partition: 0, path: "DCIM/<a>.jpg".into(), name: "<a>.jpg".into(), lat: 34.0, lon: -118.0, taken: "2019:10:24 15:57:44".into(), md5: "ab".into(), sha256: String::new(), deleted: false };
        let k = kml_text("T", &[p]);
        assert!(k.contains("<coordinates>-118.000000,34.000000,0</coordinates>"));
        assert!(k.contains("Phone &amp; card") && k.contains("&lt;a&gt;.jpg") && !k.contains("<a>"));
    }
}
