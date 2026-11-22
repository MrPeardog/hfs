//! Linux LVM2: the logical volumes of a physical volume, so the file systems inside them can be read.
//!
//! A physical volume (PV) starts with a label (`LABELONE`, in one of its first four sectors) that points to a header
//! and to a metadata area. The metadata area holds the volume group's configuration as text: the PVs, and for each
//! logical volume (LV) a list of segments that map a range of the LV's extents onto extents of a PV. Linear
//! (single-stripe) segments on this PV are supported; striped, mirrored, RAID, snapshot and thin volumes are listed
//! as skipped, and so are volumes that use another PV (the other disk is not part of this image).

use hfs_image::ImageSource;

fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// A logical volume found on a physical volume.
#[derive(Debug, Clone, PartialEq)]
pub struct Lv {
    pub vg: String,
    pub name: String,
    /// Byte ranges of the physical volume (offset, length), in the LV's order.
    pub segments: Vec<(u64, u64)>,
}

impl Lv {
    pub fn size(&self) -> u64 {
        self.segments.iter().map(|s| s.1).sum()
    }
}

/// What was found: the usable volumes and why others were left out.
#[derive(Debug, Default)]
pub struct Found {
    pub volumes: Vec<Lv>,
    pub skipped: Vec<String>,
}

// ------------------------------------------------------------------------------ the metadata text

#[derive(Debug, Clone, PartialEq)]
enum V {
    Int(i64),
    Str(String),
    List(Vec<V>),
    Sec(Vec<(String, V)>),
}

impl V {
    fn get(&self, k: &str) -> Option<&V> {
        match self {
            V::Sec(items) => items.iter().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        if let V::Int(i) = self { Some(*i) } else { None }
    }
    fn str(&self) -> Option<&str> {
        if let V::Str(s) = self { Some(s) } else { None }
    }
}

struct Lexer<'a> {
    b: &'a [u8],
    p: usize,
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Sym(u8),
    End,
}

impl Lexer<'_> {
    fn next(&mut self) -> Tok {
        loop {
            while self.p < self.b.len() && (self.b[self.p].is_ascii_whitespace() || self.b[self.p] == 0) {
                self.p += 1;
            }
            if self.p < self.b.len() && self.b[self.p] == b'#' {
                while self.p < self.b.len() && self.b[self.p] != b'\n' {
                    self.p += 1;
                }
                continue;
            }
            break;
        }
        let Some(&c) = self.b.get(self.p) else { return Tok::End };
        match c {
            b'{' | b'}' | b'[' | b']' | b',' | b'=' => {
                self.p += 1;
                Tok::Sym(c)
            }
            b'"' => {
                self.p += 1;
                let mut s = Vec::new();
                while self.p < self.b.len() && self.b[self.p] != b'"' {
                    if self.b[self.p] == b'\\' && self.p + 1 < self.b.len() {
                        self.p += 1;
                    }
                    s.push(self.b[self.p]);
                    self.p += 1;
                }
                self.p += 1;
                Tok::Str(String::from_utf8_lossy(&s).into_owned())
            }
            _ => {
                let start = self.p;
                while self.p < self.b.len() && !self.b[self.p].is_ascii_whitespace() && !matches!(self.b[self.p], b'{' | b'}' | b'[' | b']' | b',' | b'=' | b'"' | b'#') {
                    self.p += 1;
                }
                Tok::Word(String::from_utf8_lossy(&self.b[start..self.p]).into_owned())
            }
        }
    }
}

fn parse_value(lx: &mut Lexer, first: Tok) -> Option<V> {
    match first {
        Tok::Str(s) => Some(V::Str(s)),
        Tok::Word(w) => Some(w.parse::<i64>().map(V::Int).unwrap_or(V::Str(w))),
        Tok::Sym(b'[') => {
            let mut items = Vec::new();
            loop {
                match lx.next() {
                    Tok::Sym(b']') | Tok::End => return Some(V::List(items)),
                    Tok::Sym(b',') => {}
                    t => items.push(parse_value(lx, t)?),
                }
            }
        }
        _ => None,
    }
}

fn parse_section(lx: &mut Lexer, depth: u32) -> Option<V> {
    if depth > 12 {
        return None;
    }
    let mut items = Vec::new();
    loop {
        let name = match lx.next() {
            Tok::Word(w) => w,
            Tok::Sym(b'}') | Tok::End => return Some(V::Sec(items)),
            _ => return None,
        };
        match lx.next() {
            Tok::Sym(b'=') => {
                let t = lx.next();
                items.push((name, parse_value(lx, t)?));
            }
            Tok::Sym(b'{') => items.push((name, parse_section(lx, depth + 1)?)),
            _ => return None,
        }
    }
}

fn parse_text(text: &[u8]) -> Option<V> {
    parse_section(&mut Lexer { b: text, p: 0 }, 0)
}

// ------------------------------------------------------------------------------ the physical volume

/// Does this volume start with an LVM2 label?
pub fn has_label(pv: &dyn ImageSource) -> bool {
    let mut b = [0u8; 2048];
    pv.read_exact_at(0, &mut b).is_ok() && (0..4).any(|s| &b[s * 512..s * 512 + 8] == b"LABELONE")
}

/// The logical volumes described by the metadata of the physical volume `pv` (a whole partition's bytes).
pub fn read(pv: &dyn ImageSource) -> Option<Found> {
    let mut head = [0u8; 2048];
    pv.read_exact_at(0, &mut head).ok()?;
    let label = (0..4).map(|s| s * 512).find(|&o| &head[o..o + 8] == b"LABELONE")?;
    let hdr = label + le32(&head, label + 20) as usize;
    if hdr + 40 > head.len() {
        return None;
    }
    let pv_uuid: String = head[hdr..hdr + 32].iter().map(|&b| b as char).filter(|c| *c != '-' && *c != '\0').collect();
    // After the 32-byte id and the 8-byte device size: data areas (offset, size) up to a zero pair, then metadata areas.
    let mut o = hdr + 40;
    let mut lists: Vec<Vec<(u64, u64)>> = vec![Vec::new(), Vec::new()];
    for list in lists.iter_mut() {
        while o + 16 <= head.len() {
            let (off, size) = (le64(&head, o), le64(&head, o + 8));
            o += 16;
            if off == 0 && size == 0 {
                break;
            }
            list.push((off, size));
        }
    }
    let (mda_off, mda_size) = *lists[1].first()?;
    let mut mh = [0u8; 512];
    pv.read_exact_at(mda_off, &mut mh).ok()?;
    if &mh[4..20] != b" LVM2 x[5A%r0N*>" {
        return None;
    }
    // The newest copy of the text: raw location 0 (offset from the start of the area, length).
    let (loc_off, loc_len) = (le64(&mh, 40), le64(&mh, 48));
    if loc_len == 0 || loc_len > 64 << 20 || mda_size == 0 {
        return None;
    }
    let mut text = vec![0u8; loc_len as usize];
    let first = loc_len.min(mda_size.saturating_sub(loc_off));
    pv.read_exact_at(mda_off + loc_off, &mut text[..first as usize]).ok()?;
    if first < loc_len {
        // The text wraps round the end of the circular area to just after its header.
        pv.read_exact_at(mda_off + 512, &mut text[first as usize..]).ok()?;
    }
    let root = parse_text(&text)?;
    let V::Sec(top) = &root else { return None };
    let (vg_name, vg) = top.iter().find(|(_, v)| matches!(v, V::Sec(_)) && v.get("logical_volumes").is_some() || v.get("physical_volumes").is_some())?;
    let extent_size = vg.get("extent_size")?.int()? as u64; // in sectors
    // Which PV of the group is this one?
    let mut pe_start = None;
    if let Some(V::Sec(pvs)) = vg.get("physical_volumes") {
        for (name, p) in pvs {
            let id: String = p.get("id").and_then(V::str).unwrap_or("").chars().filter(|c| *c != '-').collect();
            if id == pv_uuid {
                pe_start = Some((name.clone(), p.get("pe_start")?.int()? as u64));
            }
        }
    }
    let (pv_name, pe_start) = pe_start?;
    let mut found = Found::default();
    let Some(V::Sec(lvs)) = vg.get("logical_volumes") else { return Some(found) };
    'lv: for (name, lv) in lvs {
        let count = lv.get("segment_count").and_then(V::int).unwrap_or(0);
        let mut segs: Vec<(u64, u64, u64)> = Vec::new(); // (start extent, extent count, physical start extent)
        for i in 1..=count {
            let Some(seg) = lv.get(&format!("segment{i}")) else {
                found.skipped.push(format!("{vg_name}/{name}: segment {i} is missing"));
                continue 'lv;
            };
            let ty = seg.get("type").and_then(V::str).unwrap_or("");
            let stripes = seg.get("stripe_count").and_then(V::int).unwrap_or(1);
            if ty != "striped" || stripes != 1 {
                found.skipped.push(format!("{vg_name}/{name}: {ty} volumes ({stripes} stripe(s)) are not supported"));
                continue 'lv;
            }
            let Some(V::List(st)) = seg.get("stripes") else {
                found.skipped.push(format!("{vg_name}/{name}: no stripes entry"));
                continue 'lv;
            };
            let (Some(V::Str(on)), Some(V::Int(first))) = (st.first(), st.get(1)) else {
                found.skipped.push(format!("{vg_name}/{name}: unreadable stripes entry"));
                continue 'lv;
            };
            if *on != pv_name {
                found.skipped.push(format!("{vg_name}/{name}: lives on {on}, which is not part of this disk"));
                continue 'lv;
            }
            segs.push((seg.get("start_extent").and_then(V::int).unwrap_or(0) as u64, seg.get("extent_count").and_then(V::int).unwrap_or(0) as u64, *first as u64));
        }
        segs.sort();
        let ranges: Vec<(u64, u64)> = segs.iter().map(|&(_, n, p)| ((pe_start + p * extent_size) * 512, n * extent_size * 512)).collect();
        if ranges.is_empty() {
            continue;
        }
        found.volumes.push(Lv { vg: vg_name.clone(), name: name.clone(), segments: ranges });
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "# Generated\ncontents = \"Text Format Volume Group\"\nversion = 1\n\nvg0 {\nid = \"abc-def\"\nextent_size = 8192\nphysical_volumes {\npv0 {\nid = \"AAAAAA-BBBB\"\nstatus = [\"ALLOCATABLE\"]\npe_start = 2048\npe_count = 100\n}\n}\nlogical_volumes {\nroot {\nsegment_count = 2\nsegment1 {\nstart_extent = 0\nextent_count = 10\ntype = \"striped\"\nstripe_count = 1\nstripes = [\n\"pv0\", 0\n]\n}\nsegment2 {\nstart_extent = 10\nextent_count = 5\ntype = \"striped\"\nstripe_count = 1\nstripes = [\"pv0\", 40]\n}\n}\n}\n}\n";

    #[test]
    fn the_volume_group_text_is_parsed() {
        let v = parse_text(TEXT.as_bytes()).unwrap();
        let vg = v.get("vg0").unwrap();
        assert_eq!(vg.get("extent_size").unwrap().int(), Some(8192));
        let seg = vg.get("logical_volumes").unwrap().get("root").unwrap().get("segment2").unwrap();
        assert_eq!(seg.get("stripes"), Some(&V::List(vec![V::Str("pv0".into()), V::Int(40)])));
        assert_eq!(v.get("version").unwrap().int(), Some(1));
    }

    /// A whole physical volume in memory: label, header, metadata area with the text above.
    fn pv_image() -> hfs_image::MemImage {
        let mut d = vec![0u8; 1 << 20];
        d[512..520].copy_from_slice(b"LABELONE");
        d[512 + 20..512 + 24].copy_from_slice(&32u32.to_le_bytes());
        d[512 + 24..512 + 32].copy_from_slice(b"LVM2 001");
        let h = 512 + 32;
        d[h..h + 32].copy_from_slice(b"AAAAAABBBB\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        // data area list: one (offset, size), terminator; metadata area list: one (offset, size), terminator
        let mut o = h + 40;
        for v in [1u64 << 20, 0, 0, 0, 4096, 65536, 0, 0] {
            d[o..o + 8].copy_from_slice(&v.to_le_bytes());
            o += 8;
        }
        let m = 4096usize;
        d[m + 4..m + 20].copy_from_slice(b" LVM2 x[5A%r0N*>");
        d[m + 40..m + 48].copy_from_slice(&512u64.to_le_bytes());
        d[m + 48..m + 56].copy_from_slice(&(TEXT.len() as u64).to_le_bytes());
        d[m + 512..m + 512 + TEXT.len()].copy_from_slice(TEXT.as_bytes());
        hfs_image::MemImage(d)
    }

    #[test]
    fn linear_volumes_map_to_byte_ranges_of_the_physical_volume() {
        let img = pv_image();
        assert!(has_label(&img));
        let f = read(&img).unwrap();
        assert_eq!(f.volumes.len(), 1, "{:?}", f.skipped);
        let lv = &f.volumes[0];
        assert_eq!((lv.vg.as_str(), lv.name.as_str()), ("vg0", "root"));
        // extent = 8192 sectors = 4 MiB; pe_start = 2048 sectors = 1 MiB
        assert_eq!(lv.segments, vec![(1 << 20, 10 * (4 << 20)), ((1 << 20) + 40 * (4 << 20), 5 * (4 << 20))]);
        assert_eq!(lv.size(), 15 * (4 << 20));
    }
}
