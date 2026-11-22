//! Reading OLE2 / Compound File Binary containers (legacy Word, Excel and PowerPoint files, Outlook .msg, installers):
//! the header, the FAT and mini FAT, the directory tree, and the streams. Read only, tolerant of damage (loops and
//! out-of-range sectors end a chain instead of failing).

const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FREE: u32 = 0xFFFF_FFFF;
const NO_STREAM: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    /// 1 storage, 2 stream, 5 root.
    pub kind: u8,
    pub start: u32,
    pub size: u64,
    left: u32,
    right: u32,
    child: u32,
}

pub struct Cfb<'a> {
    data: &'a [u8],
    sector_size: usize,
    mini_size: usize,
    mini_cutoff: u64,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    pub entries: Vec<DirEntry>,
    mini_stream: Vec<u8>,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

impl<'a> Cfb<'a> {
    pub fn is_cfb(data: &[u8]) -> bool {
        data.starts_with(&SIGNATURE)
    }

    pub fn parse(data: &'a [u8]) -> Option<Cfb<'a>> {
        if !Self::is_cfb(data) || data.len() < 512 {
            return None;
        }
        let sector_size = 1usize << u16_at(data, 0x1E)?.clamp(7, 16);
        let mini_size = 1usize << u16_at(data, 0x20)?.clamp(4, 12);
        if !(512..=65536).contains(&sector_size) {
            return None;
        }
        let sector = |n: u32| -> Option<&[u8]> {
            let start = (n as usize).checked_add(1)?.checked_mul(sector_size)?;
            data.get(start..start + sector_size)
        };
        // The FAT sectors: the first 109 from the header, then the DIFAT chain.
        let mut fat_sectors: Vec<u32> = (0..109).filter_map(|i| u32_at(data, 0x4C + 4 * i)).filter(|&s| s < END_OF_CHAIN).collect();
        let mut difat = u32_at(data, 0x44)?;
        let mut guard = 0;
        while difat < END_OF_CHAIN && guard < 100_000 {
            let s = sector(difat)?;
            let n = sector_size / 4 - 1;
            fat_sectors.extend((0..n).filter_map(|i| u32_at(s, 4 * i)).filter(|&x| x < END_OF_CHAIN));
            difat = u32_at(s, 4 * n)?;
            guard += 1;
        }
        let mut fat = Vec::with_capacity(fat_sectors.len() * sector_size / 4);
        for fs in fat_sectors {
            if let Some(s) = sector(fs) {
                fat.extend((0..sector_size / 4).filter_map(|i| u32_at(s, 4 * i)));
            }
        }
        let mut cfb = Cfb { data, sector_size, mini_size, mini_cutoff: u32_at(data, 0x38)? as u64, fat, minifat: Vec::new(), entries: Vec::new(), mini_stream: Vec::new() };
        // Directory.
        let dir = cfb.chain(u32_at(data, 0x30)?);
        let bytes = cfb.read_sectors(&dir, None);
        for rec in bytes.chunks_exact(128) {
            let name_len = (u16_at(rec, 64)? as usize).min(64);
            let units: Vec<u16> = rec[..name_len.saturating_sub(2)].chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
            let kind = rec[66];
            let size = if sector_size >= 4096 { u64::from_le_bytes(rec[120..128].try_into().ok()?) } else { u32_at(rec, 120)? as u64 };
            cfb.entries.push(DirEntry { name: String::from_utf16_lossy(&units), kind, start: u32_at(rec, 116)?, size, left: u32_at(rec, 68)?, right: u32_at(rec, 72)?, child: u32_at(rec, 76)? });
        }
        let root = cfb.entries.first().filter(|e| e.kind == 5)?.clone();
        // Mini FAT and the mini stream (held in the root entry's chain).
        let mf = cfb.chain(u32_at(data, 0x3C)?);
        let mfb = cfb.read_sectors(&mf, None);
        cfb.minifat = mfb.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let chain = cfb.chain(root.start);
        cfb.mini_stream = cfb.read_sectors(&chain, Some(root.size));
        Some(cfb)
    }

    fn chain(&self, start: u32) -> Vec<u32> {
        let (mut out, mut s) = (Vec::new(), start);
        while s < END_OF_CHAIN && out.len() <= self.fat.len() {
            out.push(s);
            s = self.fat.get(s as usize).copied().unwrap_or(END_OF_CHAIN);
        }
        out
    }

    fn read_sectors(&self, chain: &[u32], size: Option<u64>) -> Vec<u8> {
        let mut out = Vec::with_capacity(chain.len() * self.sector_size);
        for &s in chain {
            let start = (s as usize + 1) * self.sector_size;
            if let Some(b) = self.data.get(start..start + self.sector_size) {
                out.extend_from_slice(b);
            } else if let Some(b) = self.data.get(start..) {
                out.extend_from_slice(b); // a last sector cut short
                break;
            } else {
                break;
            }
        }
        if let Some(n) = size {
            out.truncate(n as usize);
        }
        out
    }

    /// The bytes of a stream by directory index.
    pub fn read(&self, idx: usize) -> Vec<u8> {
        let Some(e) = self.entries.get(idx) else { return Vec::new() };
        if e.kind != 2 && e.kind != 5 {
            return Vec::new();
        }
        if e.size < self.mini_cutoff && e.kind == 2 {
            let (mut out, mut s) = (Vec::new(), e.start);
            let mut guard = 0;
            while s < END_OF_CHAIN && guard <= self.minifat.len() {
                let start = s as usize * self.mini_size;
                match self.mini_stream.get(start..start + self.mini_size) {
                    Some(b) => out.extend_from_slice(b),
                    None => break,
                }
                s = self.minifat.get(s as usize).copied().unwrap_or(END_OF_CHAIN);
                guard += 1;
            }
            out.truncate(e.size as usize);
            out
        } else {
            self.read_sectors(&self.chain(e.start), Some(e.size))
        }
    }

    /// Every stream with its path (`Storage/Stream`), in directory-tree order.
    pub fn streams(&self) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        let mut seen = vec![false; self.entries.len()];
        if let Some(root) = self.entries.first() {
            self.walk(root.child, "", &mut out, &mut seen);
        }
        out
    }

    fn walk(&self, id: u32, prefix: &str, out: &mut Vec<(String, usize)>, seen: &mut [bool]) {
        if id == NO_STREAM || id == FREE || id as usize >= self.entries.len() || seen[id as usize] {
            return;
        }
        seen[id as usize] = true;
        let e = &self.entries[id as usize];
        self.walk(e.left, prefix, out, seen);
        let path = if prefix.is_empty() { e.name.clone() } else { format!("{prefix}/{}", e.name) };
        match e.kind {
            2 => out.push((path, id as usize)),
            1 => self.walk(e.child, &path, out, seen),
            _ => {}
        }
        self.walk(e.right, prefix, out, seen);
    }

    /// The first stream whose path equals `path` (case-insensitive).
    pub fn find(&self, path: &str) -> Option<usize> {
        self.streams().into_iter().find(|(p, _)| p.eq_ignore_ascii_case(path)).map(|(_, i)| i)
    }

    pub fn read_path(&self, path: &str) -> Option<Vec<u8>> {
        self.find(path).map(|i| self.read(i))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a version 3 compound file (512-byte sectors) holding `streams` (name, bytes) in the root. Streams under
    /// 4096 bytes go to the mini stream, the rest to ordinary sectors.
    pub fn build(streams: &[(&str, &[u8])]) -> Vec<u8> {
        const SS: usize = 512;
        let mut mini = Vec::new();
        let mut minifat: Vec<u32> = Vec::new();
        let mut big: Vec<Vec<u8>> = Vec::new();
        // (start, size) per stream; mini streams are placed first.
        let mut loc: Vec<(u32, u64, bool)> = Vec::new();
        for (_, d) in streams {
            if d.len() < 4096 {
                let start = minifat.len() as u32;
                let n = d.len().div_ceil(64).max(1);
                for i in 0..n {
                    minifat.push(if i + 1 == n { END_OF_CHAIN } else { start + i as u32 + 1 });
                }
                let mut padded = d.to_vec();
                padded.resize(n * 64, 0);
                mini.extend(padded);
                loc.push((start, d.len() as u64, true));
            } else {
                loc.push((0, d.len() as u64, false));
                big.push(d.to_vec());
            }
        }
        // Sector plan: [FAT][directory...][minifat][mini stream][big streams...]
        let dir_sectors = (streams.len() + 1).div_ceil(4);
        let minifat_sectors = (minifat.len() * 4).div_ceil(SS);
        let mini_sectors = mini.len().div_ceil(SS);
        let big_sectors: Vec<usize> = big.iter().map(|b| b.len().div_ceil(SS)).collect();
        let mut fat_sectors = 1;
        loop {
            let total = fat_sectors + dir_sectors + minifat_sectors + mini_sectors + big_sectors.iter().sum::<usize>();
            if total <= fat_sectors * (SS / 4) {
                break;
            }
            fat_sectors += 1;
        }
        let mut fat: Vec<u32> = vec![FREE; fat_sectors * (SS / 4)];
        let mut next = 0u32;
        let mut alloc = |fat: &mut Vec<u32>, n: usize, special: Option<u32>| -> u32 {
            let start = next;
            for i in 0..n {
                fat[(next as usize) + i] = if let Some(s) = special { s } else if i + 1 == n { END_OF_CHAIN } else { next + i as u32 + 1 };
            }
            next += n as u32;
            start
        };
        let fat_start = alloc(&mut fat, fat_sectors, Some(0xFFFF_FFFD));
        let dir_start = alloc(&mut fat, dir_sectors, None);
        let minifat_start = if minifat_sectors > 0 { alloc(&mut fat, minifat_sectors, None) } else { END_OF_CHAIN };
        let mini_start = if mini_sectors > 0 { alloc(&mut fat, mini_sectors, None) } else { END_OF_CHAIN };
        let big_starts: Vec<u32> = big_sectors.iter().map(|&n| alloc(&mut fat, n, None)).collect();
        let mut out = vec![0u8; 512];
        out[..8].copy_from_slice(&SIGNATURE);
        out[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes());
        out[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
        out[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        out[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        out[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        out[0x2C..0x30].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
        out[0x30..0x34].copy_from_slice(&dir_start.to_le_bytes());
        out[0x38..0x3C].copy_from_slice(&4096u32.to_le_bytes());
        out[0x3C..0x40].copy_from_slice(&minifat_start.to_le_bytes());
        out[0x40..0x44].copy_from_slice(&(minifat_sectors as u32).to_le_bytes());
        out[0x44..0x48].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        for i in 0..109 {
            let v = if i < fat_sectors { fat_start + i as u32 } else { FREE };
            out[0x4C + 4 * i..0x50 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        for v in &fat {
            out.extend_from_slice(&v.to_le_bytes());
        }
        // Directory: root, then the streams as a right-leaning chain (names sorted by the caller, if it matters).
        let mut dir = vec![0u8; dir_sectors * SS];
        let put = |dir: &mut Vec<u8>, i: usize, name: &str, kind: u8, left: u32, right: u32, child: u32, start: u32, size: u64| {
            let r = &mut dir[i * 128..(i + 1) * 128];
            let units: Vec<u16> = name.encode_utf16().collect();
            for (k, u) in units.iter().enumerate() {
                r[2 * k..2 * k + 2].copy_from_slice(&u.to_le_bytes());
            }
            r[64..66].copy_from_slice(&(((units.len() + 1) * 2) as u16).to_le_bytes());
            r[66] = kind;
            r[68..72].copy_from_slice(&left.to_le_bytes());
            r[72..76].copy_from_slice(&right.to_le_bytes());
            r[76..80].copy_from_slice(&child.to_le_bytes());
            r[116..120].copy_from_slice(&start.to_le_bytes());
            r[120..128].copy_from_slice(&size.to_le_bytes());
        };
        put(&mut dir, 0, "Root Entry", 5, NO_STREAM, NO_STREAM, if streams.is_empty() { NO_STREAM } else { 1 }, if mini_sectors > 0 { mini_start } else { END_OF_CHAIN }, mini.len() as u64);
        let mut bi = 0;
        for (i, (name, _)) in streams.iter().enumerate() {
            let (start, size, is_mini) = loc[i];
            let start = if is_mini {
                start
            } else {
                bi += 1;
                big_starts[bi - 1]
            };
            put(&mut dir, i + 1, name, 2, NO_STREAM, if i + 1 < streams.len() { (i + 2) as u32 } else { NO_STREAM }, NO_STREAM, start, size);
        }
        for i in streams.len() + 1..dir_sectors * 4 {
            dir[i * 128 + 66] = 0;
            dir[i * 128 + 68..i * 128 + 80].copy_from_slice(&[0xFF; 12]);
        }
        out.extend(dir);
        let mut mf: Vec<u8> = minifat.iter().flat_map(|v| v.to_le_bytes()).collect();
        mf.resize(minifat_sectors * SS, 0xFF);
        out.extend(mf);
        mini.resize(mini_sectors * SS, 0);
        out.extend(mini);
        for (b, n) in big.iter().zip(&big_sectors) {
            let mut x = b.clone();
            x.resize(n * SS, 0);
            out.extend(x);
        }
        out
    }

    #[test]
    fn reads_mini_and_ordinary_streams_by_name() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let small = b"hello mini stream, shorter than 4096 bytes".to_vec();
        let medium: Vec<u8> = (0..3000u32).map(|i| (i % 7) as u8).collect();
        let f = build(&[("Small", &small), ("Big", &big), ("Medium", &medium), ("Empty", b"")]);
        let c = Cfb::parse(&f).unwrap();
        let names: Vec<String> = c.streams().into_iter().map(|s| s.0).collect();
        assert_eq!(names, vec!["Small", "Big", "Medium", "Empty"]);
        assert_eq!(c.read_path("small").unwrap(), small);
        assert_eq!(c.read_path("BIG").unwrap(), big);
        assert_eq!(c.read_path("Medium").unwrap(), medium);
        assert_eq!(c.read_path("Empty").unwrap(), Vec::<u8>::new());
        assert!(c.read_path("nothing").is_none());
    }

    #[test]
    fn damaged_files_do_not_panic() {
        assert!(Cfb::parse(b"not a compound file at all").is_none());
        let f = build(&[("A", &vec![7u8; 9000][..]), ("B", b"x")]);
        for cut in [511, 600, 1200, 3000, f.len() - 100] {
            if let Some(c) = Cfb::parse(&f[..cut]) {
                let _ = c.streams().into_iter().map(|(_, i)| c.read(i).len()).sum::<usize>();
            }
        }
        // A FAT that loops on itself ends the chain.
        let mut g = f.clone();
        let fat_off = 512;
        g[fat_off + 4..fat_off + 8].copy_from_slice(&1u32.to_le_bytes());
        if let Some(c) = Cfb::parse(&g) {
            let _ = c.streams().len();
        }
    }
}
