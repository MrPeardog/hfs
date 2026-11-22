//! VMware VMDK reader: monolithic and split sparse extents (`KDMV`, little-endian), flat extents
//! named by a text descriptor, zero extents, stream-optimised (deflate) grains, and delta links to
//! a parent disk. Not handled: ESXi `SESPARSE` / vSAN, `vmfs*` raw device mappings.
//!
//! A sparse extent has a grain directory (GD) of sector numbers of grain tables (GT); a GT entry is
//! the sector of one grain (0 = not allocated: parent or zeros; 1 = zeroed). In a stream-optimised
//! extent every grain is `lba (u64), size (u32)` followed by zlib data.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use flate2::read::ZlibDecoder;

use crate::pfile::PFile;
use crate::ImageSource;

const SECTOR: u64 = 512;
const FLAG_COMPRESSED: u32 = 1 << 16;
const FLAG_MARKERS: u32 = 1 << 17;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// The file a descriptor names, looked for next to the descriptor: as written, by its bare name when it was written
/// with a path (an ESXi datastore path, a Windows path), and ignoring case. A file that is not there is an error that
/// says which file it was, so an examiner knows what to copy beside the descriptor.
fn find_extent(dir: &Path, name: &str) -> io::Result<PathBuf> {
    let as_written = dir.join(name);
    if as_written.is_file() {
        return Ok(as_written);
    }
    let bare = name.replace('\\', "/");
    let bare = bare.rsplit('/').next().unwrap_or("").to_string();
    let by_name = dir.join(&bare);
    if !bare.is_empty() && by_name.is_file() {
        return Ok(by_name);
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        if let Some(e) = rd.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(&bare) && e.path().is_file()) {
            return Ok(e.path());
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, format!("the VMDK descriptor names the extent file \"{name}\", which is not in {}: copy every file of the virtual disk (the .vmdk and its -flat or -s001... files) into one folder", dir.display())))
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

pub fn is_sparse_extent(path: &Path) -> bool {
    PFile::open(path).ok().and_then(|f| f.read_vec(0, 4).ok()).map(|b| b == b"KDMV").unwrap_or(false)
}

/// A text descriptor (`# Disk DescriptorFile`) is small and starts with that comment.
pub fn is_descriptor(path: &Path) -> bool {
    let Ok(f) = PFile::open(path) else { return false };
    if f.len() > 1 << 20 || f.len() < 20 {
        return false;
    }
    f.read_vec(0, f.len() as usize)
        .map(|b| String::from_utf8_lossy(&b).contains("# Disk DescriptorFile"))
        .unwrap_or(false)
}

struct SparseHeader {
    flags: u32,
    capacity: u64,
    grain_sectors: u64,
    desc_offset: u64,
    desc_size: u64,
    gtes_per_gt: u64,
    gd_offset: u64,
    compressed: bool,
}

fn parse_header(b: &[u8]) -> io::Result<SparseHeader> {
    if b.len() < 512 || &b[..4] != b"KDMV" {
        return Err(bad("not a VMDK sparse extent"));
    }
    let version = le32(b, 4);
    if !(1..=3).contains(&version) {
        return Err(bad(format!("unsupported VMDK version {version}")));
    }
    let flags = le32(b, 8);
    let compress = u16::from_le_bytes([b[77], b[78]]);
    if flags & FLAG_COMPRESSED != 0 && compress != 1 {
        return Err(bad(format!("unsupported VMDK compression {compress}")));
    }
    let h = SparseHeader {
        flags,
        capacity: le64(b, 12),
        grain_sectors: le64(b, 20),
        desc_offset: le64(b, 28),
        desc_size: le64(b, 36),
        gtes_per_gt: le32(b, 44) as u64,
        gd_offset: le64(b, 56),
        compressed: flags & FLAG_COMPRESSED != 0,
    };
    if h.grain_sectors == 0 || !h.grain_sectors.is_power_of_two() || h.gtes_per_gt == 0 {
        return Err(bad("VMDK header has an invalid grain size"));
    }
    Ok(h)
}

struct Sparse {
    file: PFile,
    grain_bytes: u64,
    gtes: u64,
    compressed: bool,
    gd: Vec<u32>,
    gt_cache: Mutex<HashMap<u32, std::sync::Arc<Vec<u32>>>>,
    grain_cache: Mutex<Option<(u64, std::sync::Arc<Vec<u8>>)>>,
}

enum Backing {
    Sparse(Sparse),
    Flat { file: PFile, offset: u64 },
    Zero,
}

struct Extent {
    /// First byte of the disk covered by this extent, and its length.
    start: u64,
    len: u64,
    backing: Backing,
}

pub struct VmdkImage {
    extents: Vec<Extent>,
    size: u64,
    parent: Option<Box<dyn ImageSource>>,
    meta: Vec<(String, String)>,
}

fn descriptor_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

impl VmdkImage {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_depth(path, 0)
    }

    fn open_depth(path: &Path, depth: u32) -> io::Result<Self> {
        if depth > 16 {
            return Err(bad("VMDK parent chain is too deep (or loops)"));
        }
        let dir = path.parent().unwrap_or(Path::new("."));
        let (text, own_sparse): (String, Option<PathBuf>) = if is_sparse_extent(path) {
            let f = PFile::open(path)?;
            let mut h = parse_header(&f.read_vec(0, 512)?)?;
            if h.gd_offset == u64::MAX {
                // Stream-optimised file: the real header is the copy near the end.
                if f.len() < 1024 {
                    return Err(bad("VMDK footer missing"));
                }
                h = parse_header(&f.read_vec(f.len() - 1024, 512)?)?;
            }
            let t = if h.desc_offset != 0 && h.desc_size != 0 {
                let raw = f.read_vec(h.desc_offset * SECTOR, (h.desc_size * SECTOR) as usize)?;
                String::from_utf8_lossy(&raw).trim_end_matches('\0').to_string()
            } else {
                String::new()
            };
            (t, Some(path.to_path_buf()))
        } else if is_descriptor(path) {
            let raw = std::fs::read(path)?;
            (String::from_utf8_lossy(&raw).to_string(), None)
        } else {
            return Err(bad("not a VMDK file"));
        };

        let mut extents = Vec::new();
        let mut pos = 0u64;
        let mut lines_found = 0;
        for line in text.lines() {
            let line = line.trim();
            let mut it = line.split_whitespace();
            let Some(access) = it.next() else { continue };
            if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
                continue;
            }
            let (Some(sectors), Some(kind)) = (it.next().and_then(|s| s.parse::<u64>().ok()), it.next()) else {
                continue;
            };
            lines_found += 1;
            let len = sectors * SECTOR;
            let name = line.split('"').nth(1).unwrap_or("").to_string();
            let backing = match kind {
                "ZERO" => Backing::Zero,
                "FLAT" | "VMFS" => {
                    let off: u64 = line.rsplit_once('"').and_then(|(_, r)| r.trim().parse().ok()).unwrap_or(0);
                    Backing::Flat { file: PFile::open(&find_extent(dir, &name)?)?, offset: off * SECTOR }
                }
                "SPARSE" | "VMFSSPARSE" => {
                    let p = if name.is_empty() { own_sparse.clone().ok_or_else(|| bad("a SPARSE extent without a file name"))? } else { find_extent(dir, &name)? };
                    Backing::Sparse(open_sparse(&p, sectors)?)
                }
                other => return Err(bad(format!("unsupported VMDK extent type {other}"))),
            };
            extents.push(Extent { start: pos, len, backing });
            pos += len;
        }
        if lines_found == 0 {
            // A monolithic sparse file with no usable descriptor: the extent is the file itself.
            let Some(p) = own_sparse else { return Err(bad("VMDK descriptor lists no extents")) };
            let s = open_sparse(&p, 0)?;
            let len = s.gd.len() as u64 * s.gtes * s.grain_bytes;
            let f = PFile::open(&p)?;
            let cap = le64(&f.read_vec(0, 512)?, 12) * SECTOR;
            extents.push(Extent { start: 0, len: cap.min(len.max(cap)), backing: Backing::Sparse(s) });
            pos = cap;
        }

        let mut meta = vec![("Container".to_string(), "VMware VMDK".to_string())];
        if let Some(t) = descriptor_value(&text, "createType") {
            meta.push(("VMDK type".to_string(), t));
        }
        if let Some(v) = descriptor_value(&text, "CID") {
            meta.push(("VMDK CID".to_string(), v));
        }
        let mut parent = None;
        if let Some(hint) = descriptor_value(&text, "parentFileNameHint") {
            let name = hint.replace('\\', "/");
            let name = name.rsplit('/').next().unwrap_or("").to_string();
            let cands = [dir.join(&hint), dir.join(&name)];
            let found = cands.iter().find(|p| p.is_file()).cloned().map(Ok).unwrap_or_else(|| find_extent(dir, &hint));
            let Ok(pp) = found.as_ref() else {
                return Err(bad(format!("this VMDK is a delta link (a snapshot); its parent {hint} was not found next to it: copy the whole chain of disk files into one folder")));
            };
            let p: Box<dyn ImageSource> = if is_sparse_extent(pp) || is_descriptor(pp) {
                Box::new(VmdkImage::open_depth(pp, depth + 1)?)
            } else {
                crate::open(pp)?
            };
            meta.push(("VMDK parent".to_string(), pp.display().to_string()));
            parent = Some(p);
        }
        Ok(Self { extents, size: pos, parent, meta })
    }

    fn fill_from_parent(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.parent {
            Some(p) => {
                let mut done = 0;
                while done < buf.len() {
                    let n = p.read_at(offset + done as u64, &mut buf[done..])?;
                    if n == 0 {
                        buf[done..].fill(0);
                        break;
                    }
                    done += n;
                }
            }
            None => buf.fill(0),
        }
        Ok(())
    }
}

fn open_sparse(path: &Path, expect_sectors: u64) -> io::Result<Sparse> {
    let file = PFile::open(path)?;
    let mut h = parse_header(&file.read_vec(0, 512)?)?;
    if h.gd_offset == u64::MAX {
        h = parse_header(&file.read_vec(file.len().saturating_sub(1024), 512)?)?;
    }
    if expect_sectors != 0 && h.capacity < expect_sectors {
        return Err(bad("VMDK extent is smaller than its descriptor says"));
    }
    let grain_bytes = h.grain_sectors * SECTOR;
    let gd_entries = h.capacity.div_ceil(h.gtes_per_gt * h.grain_sectors);
    let raw = file.read_vec(h.gd_offset * SECTOR, (gd_entries * 4) as usize)?;
    let gd = raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let _ = (h.flags & FLAG_MARKERS, h.desc_size);
    Ok(Sparse {
        file,
        grain_bytes,
        gtes: h.gtes_per_gt,
        compressed: h.compressed,
        gd,
        gt_cache: Mutex::new(HashMap::new()),
        grain_cache: Mutex::new(None),
    })
}

impl Sparse {
    fn table(&self, gt_sector: u32) -> io::Result<std::sync::Arc<Vec<u32>>> {
        if let Some(t) = self.gt_cache.lock().map_err(|_| io::Error::other("lock"))?.get(&gt_sector) {
            return Ok(t.clone());
        }
        let raw = self.file.read_vec(gt_sector as u64 * SECTOR, (self.gtes * 4) as usize)?;
        let t: std::sync::Arc<Vec<u32>> =
            std::sync::Arc::new(raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect());
        let mut c = self.gt_cache.lock().map_err(|_| io::Error::other("lock"))?;
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(gt_sector, t.clone());
        Ok(t)
    }

    /// Sector of the grain holding byte `pos`: None = not allocated, Some(1) = zeroed.
    fn grain_sector(&self, pos: u64) -> io::Result<Option<u32>> {
        let g = pos / self.grain_bytes;
        let gd = (g / self.gtes) as usize;
        let Some(&gt) = self.gd.get(gd) else { return Ok(None) };
        if gt == 0 {
            return Ok(None);
        }
        let e = self.table(gt)?[(g % self.gtes) as usize];
        Ok(if e == 0 { None } else { Some(e) })
    }

    /// Read within one grain. Returns false if the grain is not allocated (caller uses the parent).
    fn read(&self, pos: u64, out: &mut [u8]) -> io::Result<bool> {
        let Some(sec) = self.grain_sector(pos)? else { return Ok(false) };
        let in_grain = pos % self.grain_bytes;
        if sec == 1 {
            out.fill(0);
            return Ok(true);
        }
        if !self.compressed {
            self.file.read_exact_at(sec as u64 * SECTOR + in_grain, out)?;
            return Ok(true);
        }
        let key = sec as u64;
        {
            let c = self.grain_cache.lock().map_err(|_| io::Error::other("lock"))?;
            if let Some((k, data)) = c.as_ref() {
                if *k == key {
                    out.copy_from_slice(&data[in_grain as usize..in_grain as usize + out.len()]);
                    return Ok(true);
                }
            }
        }
        let head = self.file.read_vec(key * SECTOR, 12)?;
        let size = le32(&head, 8) as usize;
        if size == 0 || size > (self.grain_bytes as usize) * 2 + 1024 {
            return Err(bad("VMDK compressed grain has a bad size"));
        }
        let comp = self.file.read_vec(key * SECTOR + 12, size)?;
        let mut data = Vec::with_capacity(self.grain_bytes as usize);
        ZlibDecoder::new(&comp[..]).read_to_end(&mut data)?;
        data.resize(self.grain_bytes as usize, 0);
        out.copy_from_slice(&data[in_grain as usize..in_grain as usize + out.len()]);
        *self.grain_cache.lock().map_err(|_| io::Error::other("lock"))? = Some((key, std::sync::Arc::new(data)));
        Ok(true)
    }
}

impl ImageSource for VmdkImage {
    fn size(&self) -> u64 {
        self.size
    }

    fn metadata(&self) -> Vec<(String, String)> {
        self.meta.clone()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let total = buf.len().min((self.size - offset) as usize);
        let mut done = 0usize;
        while done < total {
            let pos = offset + done as u64;
            let ext = self
                .extents
                .iter()
                .find(|e| pos >= e.start && pos < e.start + e.len)
                .ok_or_else(|| bad("VMDK read outside its extents"))?;
            let in_ext = pos - ext.start;
            let mut want = (total - done).min((ext.len - in_ext) as usize);
            let out_range = done..done + want;
            match &ext.backing {
                Backing::Zero => buf[out_range].fill(0),
                Backing::Flat { file, offset } => file.read_exact_at(offset + in_ext, &mut buf[out_range])?,
                Backing::Sparse(s) => {
                    want = want.min((s.grain_bytes - in_ext % s.grain_bytes) as usize);
                    let out = &mut buf[done..done + want];
                    if !s.read(in_ext, out)? {
                        self.fill_from_parent(pos, out)?;
                    }
                }
            }
            done += want;
        }
        Ok(total)
    }
}
