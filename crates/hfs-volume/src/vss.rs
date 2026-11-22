//! Volume Shadow Copy (VSS) snapshots of an NTFS volume.
//!
//! Windows keeps its snapshots *inside* the volume they protect. The volume header at byte 0x1E00 points to a catalog
//! (blocks of 16 KiB). Every snapshot ("store") has a header, a list of block descriptors, a bitmap and the old data it
//! preserved (copy on write: the first time a block is changed after the snapshot, its old content is copied into the
//! volume's diff area, and a descriptor records where). To show the volume as it was at snapshot time, each 16 KiB block
//! is taken from the snapshot's own copy if it has one, else from the next newer snapshot (which then holds the
//! block as it was unchanged in between), else from the volume itself.
//!
//! [`VssSnapshot`] is an [`ImageSource`], so the NTFS reader (and carving, hashing, artifacts) work on it unchanged.
//! Layout notes follow the public libvshadow documentation; the code is original and is checked against Windows'
//! own view of the snapshots (see `docs/11-vss.md`).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

use hfs_image::ImageSource;

const HEADER_OFFSET: u64 = 0x1E00;
const BLOCK: u64 = 0x4000;
const IDENT: [u8; 16] = [0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52];

const F_FORWARDER: u32 = 1;
const F_OVERLAY: u32 = 2;
const F_UNUSED: u32 = 4;

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn guid_text(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        u16::from_le_bytes(b[4..6].try_into().unwrap()),
        u16::from_le_bytes(b[6..8].try_into().unwrap()),
        b[8],
        b[9],
        b[10..16].iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}
fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

/// Windows FILETIME (100 ns since 1601) to Unix seconds.
fn filetime_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

/// What is known about one snapshot without reading its data.
#[derive(Debug, Clone)]
pub struct StoreInfo {
    /// 0 = oldest.
    pub index: usize,
    pub id: String,
    /// The shadow copy id (the GUID Windows shows, `{...}` in `vssadmin list shadows`).
    pub copy_id: String,
    pub copy_set_id: String,
    /// Creation time, Unix seconds (UTC) and the raw FILETIME.
    pub created: i64,
    pub created_filetime: u64,
    /// Size of the volume when the snapshot was taken.
    pub volume_size: u64,
    /// `VSS_VOLUME_SNAPSHOT_ATTRIBUTES` flags.
    pub attributes: u32,
    pub operating_machine: String,
    pub service_machine: String,
    /// Number of blocks (16 KiB) that have their own copy in this snapshot.
    pub blocks_stored: usize,
}

impl StoreInfo {
    /// A short readable label of the attributes that matter to an examiner.
    pub fn attribute_text(&self) -> String {
        let names = [
            (0x1, "persistent"),
            (0x4, "client-accessible"),
            (0x10, "no writers"),
            (0x40, "not surfaced"),
            (0x20000, "differential"),
            (0x400000, "autorecover"),
        ];
        let v: Vec<&str> = names.iter().filter(|(m, _)| self.attributes & m != 0).map(|(_, n)| *n).collect();
        v.join(", ")
    }
}

#[derive(Clone)]
struct Desc {
    original: u64,
    relative: u64,
    store: u64,
    flags: u32,
    bitmap: u32,
    /// Index of the overlay descriptor (in the owning store's arena) that patches sectors of this block.
    overlay: Option<usize>,
}

impl Desc {
    fn overlay_flag(&self) -> bool {
        self.flags & F_OVERLAY != 0
    }
    fn forwarder(&self) -> bool {
        self.flags & F_FORWARDER != 0
    }
}

struct Store {
    info: StoreInfo,
    arena: Vec<Desc>,
    /// block number -> arena index
    map: HashMap<u64, usize>,
    /// block number of a forwarder's target -> arena index
    reverse: HashMap<u64, usize>,
    bitmap: Option<Vec<u8>>,
    previous_bitmap: Option<Vec<u8>>,
}

impl Store {
    fn add(&mut self, mut d: Desc) {
        if d.flags & F_UNUSED != 0 {
            return;
        }
        let key = d.original / BLOCK;
        if !d.overlay_flag() {
            let revkey = d.relative / BLOCK;
            if let Some(ex) = self.reverse.remove(&revkey) {
                d.original = self.arena[ex].relative;
            }
        }
        if d.forwarder() && d.original == d.relative {
            return;
        }
        if let Some(&ex) = self.map.get(&key) {
            if d.overlay_flag() {
                let ov = if self.arena[ex].overlay_flag() { Some(ex) } else { self.arena[ex].overlay };
                match ov {
                    Some(o) => self.arena[o].bitmap |= d.bitmap,
                    None => {
                        self.arena.push(d);
                        let n = self.arena.len() - 1;
                        self.arena[ex].overlay = Some(n);
                    }
                }
                return;
            }
            d.overlay = if self.arena[ex].overlay_flag() { Some(ex) } else { self.arena[ex].overlay };
        }
        let forwarder = d.forwarder();
        let rel = d.relative / BLOCK;
        self.arena.push(d);
        let n = self.arena.len() - 1;
        self.map.insert(key, n);
        if forwarder {
            self.reverse.insert(rel, n);
        }
    }

    /// Bit set in the store bitmap = the block was not in use when the snapshot was made.
    fn free_in(bm: &Option<Vec<u8>>, block: u64) -> Option<bool> {
        let b = bm.as_ref()?;
        let i = (block / 8) as usize;
        Some(b.get(i).map(|v| v & (1 << (block % 8)) != 0).unwrap_or(false))
    }
}

/// All snapshots of one volume, parsed once and shared by every [`VssSnapshot`].
pub struct VssSet {
    vol: Arc<dyn ImageSource>,
    stores: Vec<Store>,
    pub volume_id: String,
    pub storage_volume_id: String,
    /// Catalog entries that could not be used (a snapshot being created or deleted, a damaged store).
    pub skipped: Vec<String>,
}

/// Quick check: does the volume header at 0x1E00 carry the VSS identifier?
pub fn has_header(vol: &dyn ImageSource) -> bool {
    let mut b = [0u8; 24];
    vol.read_exact_at(HEADER_OFFSET, &mut b).is_ok() && b[..16] == IDENT && le32(&b, 20) == 1
}

fn read_chain(vol: &dyn ImageSource, mut off: u64, want_type: Option<u32>) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    while off != 0 {
        if !seen.insert(off) || seen.len() > 100_000 {
            return Err(bad("VSS block chain loops"));
        }
        let mut blk = vec![0u8; BLOCK as usize];
        vol.read_exact_at(off, &mut blk)?;
        if blk[..16] != IDENT {
            return Err(bad(format!("VSS block at {off:#x} has no VSS identifier")));
        }
        if let Some(t) = want_type {
            if le32(&blk, 20) != t {
                return Err(bad(format!("VSS block at {off:#x} has record type {} (wanted {t})", le32(&blk, 20))));
            }
        }
        off = le64(&blk, 40);
        out.extend_from_slice(&blk[128..]);
    }
    Ok(out)
}

/// What a volume's catalog says, without keeping the volume open.
pub struct Listing {
    pub volume_id: String,
    pub storage_volume_id: String,
    pub snapshots: Vec<StoreInfo>,
    pub skipped: Vec<String>,
}

/// List the snapshots of an NTFS volume. `Ok(None)` when it has no shadow copy header.
pub fn list(vol: &dyn ImageSource) -> io::Result<Option<Listing>> {
    Ok(parse(vol)?.map(|p| Listing { volume_id: p.volume_id, storage_volume_id: p.storage_volume_id, snapshots: p.stores.iter().map(|s| s.info.clone()).collect(), skipped: p.skipped }))
}

struct Parsed {
    stores: Vec<Store>,
    volume_id: String,
    storage_volume_id: String,
    skipped: Vec<String>,
}

impl VssSet {
    /// Read the catalog of an NTFS volume. `Ok(None)` when the volume has no shadow copy structures.
    pub fn open(vol: Arc<dyn ImageSource>) -> io::Result<Option<Self>> {
        Ok(parse(vol.as_ref())?.map(|p| Self { vol, stores: p.stores, volume_id: p.volume_id, storage_volume_id: p.storage_volume_id, skipped: p.skipped }))
    }
}

fn parse(vol: &dyn ImageSource) -> io::Result<Option<Parsed>> {
    {
        if !has_header(vol) {
            return Ok(None);
        }
        let mut h = [0u8; 512];
        vol.read_exact_at(HEADER_OFFSET, &mut h)?;
        let catalog_off = le64(&h, 48);
        let volume_id = guid_text(&h[64..80]);
        let storage_volume_id = guid_text(&h[80..96]);
        if catalog_off == 0 {
            return Ok(Some(Parsed { stores: Vec::new(), volume_id, storage_volume_id, skipped: Vec::new() }));
        }
        let cat = read_chain(vol, catalog_off, Some(2))?;
        // entries are 128 bytes; type 2 (size/time) and type 3 (where the store's lists are) share a store id
        struct E2 {
            size: u64,
            created: u64,
        }
        struct E3 {
            header: u64,
            blocks: u64,
            bitmap: u64,
            prev_bitmap: u64,
        }
        let mut e2: HashMap<[u8; 16], E2> = HashMap::new();
        let mut e3: HashMap<[u8; 16], E3> = HashMap::new();
        let mut order: Vec<[u8; 16]> = Vec::new();
        for c in cat.chunks_exact(128) {
            let ty = le64(c, 0);
            let mut id = [0u8; 16];
            id.copy_from_slice(&c[16..32]);
            match ty {
                2 => {
                    e2.insert(id, E2 { size: le64(c, 8), created: le64(c, 48) });
                    if !order.contains(&id) {
                        order.push(id);
                    }
                }
                3 => {
                    e3.insert(id, E3 { header: le64(c, 32), blocks: le64(c, 8), bitmap: le64(c, 48), prev_bitmap: le64(c, 72) });
                    if !order.contains(&id) {
                        order.push(id);
                    }
                }
                _ => {}
            }
        }
        let mut skipped = Vec::new();
        let mut stores: Vec<Store> = Vec::new();
        for id in order {
            let (Some(a), Some(b)) = (e2.get(&id), e3.get(&id)) else {
                skipped.push(format!("{}: catalog entry incomplete (snapshot being created or deleted)", guid_text(&id)));
                continue;
            };
            match read_store(vol, &id, a.size, a.created, b.header, b.blocks, b.bitmap, b.prev_bitmap) {
                Ok(s) => stores.push(s),
                Err(e) => skipped.push(format!("{}: {e}", guid_text(&id))),
            }
        }
        stores.sort_by_key(|s| s.info.created_filetime);
        for (i, s) in stores.iter_mut().enumerate() {
            s.info.index = i;
        }
        Ok(Some(Parsed { stores, volume_id, storage_volume_id, skipped }))
    }
}

impl VssSet {
    pub fn infos(&self) -> Vec<StoreInfo> {
        self.stores.iter().map(|s| s.info.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.stores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stores.is_empty()
    }

    /// The volume as it was when snapshot `index` (0 = oldest) was taken.
    pub fn snapshot(self: &Arc<Self>, index: usize) -> Option<VssSnapshot> {
        let s = self.stores.get(index)?;
        Some(VssSnapshot { set: self.clone(), index, size: s.info.volume_size })
    }

    fn read_block_part(&self, k: usize, block: u64, within: u64, buf: &mut [u8], active: usize, depth: usize) -> io::Result<()> {
        if depth > self.stores.len() + 4 {
            return Err(bad("VSS forwarder chain loops"));
        }
        let s = &self.stores[k];
        let d = s.map.get(&block).map(|&i| &s.arena[i]);
        // Windows does not preserve blocks that were free when the snapshot was made, so what the volume holds there
        // now (or what a newer snapshot saw) was not part of this snapshot: show zeros, never later data.
        if depth == 0 && d.is_none() && Store::free_in(&s.bitmap, block) == Some(true) {
            buf.fill(0);
            return Ok(());
        }
        let vol_read = |off: u64, buf: &mut [u8]| -> io::Result<()> {
            // a short read at the very end of the volume leaves zeros
            buf.fill(0);
            let n = self.vol.read_at(off, buf)?;
            let _ = n;
            Ok(())
        };
        let mut done = false;
        if let Some(d) = d {
            if d.forwarder() {
                if k + 1 < self.stores.len() {
                    self.read_block_part(k + 1, d.relative / BLOCK, within + (d.relative % BLOCK), buf, k, depth + 1)?;
                } else {
                    vol_read(d.relative + within, buf)?;
                }
                done = true;
            } else if !d.overlay_flag() {
                vol_read(d.store + within, buf)?;
                done = true;
            }
        }
        if !done {
            if k + 1 < self.stores.len() {
                self.read_block_part(k + 1, block, within, buf, k, depth + 1)?;
            } else if s.reverse.contains_key(&block) {
                vol_read(block * BLOCK + within, buf)?;
            } else {
                // Unchanged since the snapshot, so the volume itself still holds it. (A block that was free when the
                // snapshot was made is not preserved by Windows; the volume's present content is shown, as Windows does.)
                vol_read(block * BLOCK + within, buf)?;
            }
        }
        if let Some(d) = d {
            if active == k {
                let ov = if d.overlay_flag() { Some(d) } else { d.overlay.map(|i| &s.arena[i]) };
                if let Some(ov) = ov {
                    for bit in 0..32u64 {
                        if (ov.bitmap >> bit) & 1 == 0 {
                            continue;
                        }
                        let (s0, s1) = (bit * 512, bit * 512 + 512);
                        let (lo, hi) = (s0.max(within), s1.min(within + buf.len() as u64));
                        if lo >= hi {
                            continue;
                        }
                        let dst = &mut buf[(lo - within) as usize..(hi - within) as usize];
                        vol_read(ov.store + lo, dst)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn read_store(vol: &dyn ImageSource, id: &[u8; 16], size: u64, created: u64, header: u64, blocks: u64, bitmap: u64, prev_bitmap: u64) -> io::Result<Store> {
    let mut hb = vec![0u8; BLOCK as usize];
    vol.read_exact_at(header, &mut hb)?;
    if hb[..16] != IDENT || le32(&hb, 20) != 4 {
        return Err(bad("store header is not a VSS store header"));
    }
    let i = &hb[128..];
    let copy_id = guid_text(&i[16..32]);
    let copy_set_id = guid_text(&i[32..48]);
    let attributes = le32(i, 56);
    let mut p = 64usize;
    let mlen = u16::from_le_bytes([i[p], i[p + 1]]) as usize;
    p += 2;
    let operating = utf16(&i[p..(p + mlen).min(i.len())]);
    p += mlen;
    let slen = if p + 2 <= i.len() { u16::from_le_bytes([i[p], i[p + 1]]) as usize } else { 0 };
    p += 2;
    let service = if slen > 0 { utf16(&i[p..(p + slen).min(i.len())]) } else { String::new() };

    let mut st = Store {
        info: StoreInfo {
            index: 0,
            id: guid_text(id),
            copy_id,
            copy_set_id,
            created: filetime_unix(created),
            created_filetime: created,
            volume_size: size,
            attributes,
            operating_machine: operating,
            service_machine: service,
            blocks_stored: 0,
        },
        arena: Vec::new(),
        map: HashMap::new(),
        reverse: HashMap::new(),
        bitmap: None,
        previous_bitmap: None,
    };
    let list = read_chain(vol, blocks, Some(3))?;
    for c in list.chunks_exact(32) {
        if c.iter().all(|&b| b == 0) {
            break;
        }
        st.add(Desc { original: le64(c, 0), relative: le64(c, 8), store: le64(c, 16), flags: le32(c, 24), bitmap: le32(c, 28), overlay: None });
    }
    st.info.blocks_stored = st.map.len();
    if bitmap != 0 {
        st.bitmap = read_chain(vol, bitmap, Some(6)).ok();
    }
    if prev_bitmap != 0 {
        st.previous_bitmap = read_chain(vol, prev_bitmap, Some(6)).ok();
    }
    Ok(st)
}

/// The volume as it was when one snapshot was taken.
pub struct VssSnapshot {
    set: Arc<VssSet>,
    index: usize,
    size: u64,
}

impl VssSnapshot {
    pub fn info(&self) -> StoreInfo {
        self.set.stores[self.index].info.clone()
    }
}

impl ImageSource for VssSnapshot {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let block = offset / BLOCK;
        let within = offset % BLOCK;
        let n = (buf.len() as u64).min(BLOCK - within).min(self.size - offset) as usize;
        self.set.read_block_part(self.index, block, within, &mut buf[..n], self.index, 0)?;
        Ok(n)
    }

    fn metadata(&self) -> Vec<(String, String)> {
        let i = self.info();
        vec![("Shadow copy".into(), i.copy_id), ("Created (UTC)".into(), i.created.to_string())]
    }
}

impl VssSet {
    /// Diagnostic: how a block of snapshot `k` is resolved ("own copy", "forwarder", "overlay", "newer snapshot", "volume").
    pub fn explain(&self, k: usize, block: u64) -> String {
        let s = &self.stores[k];
        match s.map.get(&block).map(|&i| &s.arena[i]) {
            Some(d) if d.forwarder() => "forwarder".into(),
            Some(d) if d.overlay_flag() => "overlay".into(),
            Some(d) if d.overlay.is_some() => "own copy + overlay".into(),
            Some(_) => "own copy".into(),
            None if k + 1 < self.stores.len() => "newer snapshot".into(),
            None => match Store::free_in(&s.bitmap, block) {
                Some(true) => "volume (block free at snapshot)".into(),
                _ => "volume".into(),
            },
        }
    }

    pub fn free_at_snapshot(&self, k: usize, block: u64) -> Option<bool> {
        Store::free_in(&self.stores[k].bitmap, block)
    }
}
