//! Read-only ext2 / ext3 / ext4 parser (the kernel's published on-disk layout), with recovery of deleted names.
//!
//! Layout: a superblock at byte 1024, then a table of group descriptors; each group holds a block bitmap, an inode
//! bitmap and a slice of the inode table. An inode names its data either by the classic block map (12 direct
//! pointers and single, double, triple indirect blocks) or, on ext4, by an extent tree stored in the inode's
//! 60-byte block field. Directories are lists of `inode, rec_len, name_len, type, name` records; an indexed
//! (htree) directory is the same list with index blocks that look like one empty record, so reading the blocks in
//! order is enough. Small files may live inside the inode ("inline data").
//!
//! Deleted files: removing a name merges its record into the previous one (the bytes stay in that record's slack
//! space), and the kernel clears the inode's link count and sets its deletion time. A name found in slack space whose
//! inode is in that deleted state is reported as a deleted entry, with the inode's times. ext4 also truncates the
//! file on delete, so the data is usually gone; what an inode still maps is read as it stands (size comes from the
//! inode, bytes from whatever blocks it still names).
//!
//! Not handled: meta_bg group descriptor layout, encrypted names or contents (read as stored), the journal, and
//! the data of files stored in a separate xattr inode.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

use hfs_image::ImageSource;

use crate::extent::free_runs;
use crate::{Entry, Extent, FileSystem, Floating};

const MAGIC: u16 = 0xEF53;
const ROOT_INO: u64 = 2;
const MAX_DIR_BYTES: u64 = 512 << 20;
const MAX_RUNS: usize = 4_000_000;

// incompat features
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_FLEX_BG: u32 = 0x200;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const COMPAT_HAS_JOURNAL: u32 = 0x4;
// inode flags
const FL_EXTENTS: u32 = 0x8_0000;
const FL_INLINE: u32 = 0x1000_0000;
// group descriptor flags
const BG_BLOCK_UNINIT: u16 = 0x2;
// modes
const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
fn u16le(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Debug, Clone, Copy)]
struct Group {
    block_bitmap: u64,
    inode_table: u64,
    flags: u16,
}

#[derive(Debug, Clone)]
struct Inode {
    mode: u16,
    size: u64,
    atime: i64,
    ctime: i64,
    mtime: i64,
    crtime: Option<i64>,
    dtime: u32,
    links: u16,
    flags: u32,
    block: [u8; 60],
    /// The inode's extra bytes past the 128 fixed ones (extended attributes may start here).
    extra: Vec<u8>,
}

impl Inode {
    fn kind(&self) -> u16 {
        self.mode & S_IFMT
    }
    fn is_dir(&self) -> bool {
        self.kind() == S_IFDIR
    }
}

/// A piece of a file: `len` blocks starting at `physical`, covering file blocks from `logical`. `unwritten` blocks
/// are allocated but read as zero.
#[derive(Debug, Clone, Copy)]
struct Run {
    logical: u64,
    physical: u64,
    len: u64,
    unwritten: bool,
}

pub struct Ext {
    img: Arc<dyn ImageSource>,
    block_size: u64,
    blocks_count: u64,
    first_data_block: u64,
    blocks_per_group: u64,
    inodes_per_group: u64,
    inodes_count: u64,
    inode_size: u64,
    incompat: u32,
    groups: Vec<Group>,
    kind: &'static str,
    pub label: String,
}

impl Ext {
    pub fn open(img: Arc<dyn ImageSource>) -> io::Result<Self> {
        let mut sb = [0u8; 1024];
        img.read_exact_at(1024, &mut sb)?;
        if u16le(&sb, 56) != MAGIC {
            return Err(bad("not an ext2/3/4 volume"));
        }
        let log_bs = u32le(&sb, 24);
        if log_bs > 6 {
            return Err(bad("not an ext volume (implausible block size)"));
        }
        let block_size = 1024u64 << log_bs;
        let (compat, incompat) = (u32le(&sb, 92), u32le(&sb, 96));
        if incompat & INCOMPAT_META_BG != 0 {
            return Err(bad("this ext volume uses the meta_bg layout, which is not supported yet"));
        }
        let is64 = incompat & INCOMPAT_64BIT != 0;
        let blocks_count = u32le(&sb, 4) as u64 | if is64 { (u32le(&sb, 336) as u64) << 32 } else { 0 };
        let first_data_block = u32le(&sb, 20) as u64;
        let (blocks_per_group, inodes_per_group, inodes_count) = (u32le(&sb, 32) as u64, u32le(&sb, 40) as u64, u32le(&sb, 0) as u64);
        let rev = u32le(&sb, 76);
        let inode_size = if rev >= 1 { u16le(&sb, 88) as u64 } else { 128 };
        if blocks_per_group == 0 || inodes_per_group == 0 || !(128..=4096).contains(&inode_size) || !inode_size.is_power_of_two() || blocks_count == 0 {
            return Err(bad("not an ext volume (implausible geometry)"));
        }
        let desc_size = if is64 { (u16le(&sb, 254) as u64).max(64) } else { 32 };
        let group_count = (blocks_count - first_data_block).div_ceil(blocks_per_group);
        if group_count == 0 || group_count > 4_000_000 {
            return Err(bad("not an ext volume (implausible group count)"));
        }
        let gdt = img_read(&*img, (first_data_block + 1) * block_size, group_count * desc_size)?;
        let mut groups = Vec::with_capacity(group_count as usize);
        for g in 0..group_count as usize {
            let d = &gdt[g * desc_size as usize..(g + 1) * desc_size as usize];
            let hi = |lo: u64, o: usize| lo | if is64 && desc_size >= 64 { (u32le(d, o) as u64) << 32 } else { 0 };
            groups.push(Group { block_bitmap: hi(u32le(d, 0) as u64, 0x20), inode_table: hi(u32le(d, 8) as u64, 0x28), flags: u16le(d, 0x12) });
        }
        let kind = if incompat & (INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG | INCOMPAT_INLINE_DATA) != 0 {
            "ext4"
        } else if compat & COMPAT_HAS_JOURNAL != 0 {
            "ext3"
        } else {
            "ext2"
        };
        let label = String::from_utf8_lossy(&sb[120..136]).trim_end_matches('\0').trim().to_string();
        Ok(Self { img, block_size, blocks_count, first_data_block, blocks_per_group, inodes_per_group, inodes_count, inode_size, incompat, groups, kind, label })
    }

    fn read_block(&self, block: u64) -> io::Result<Vec<u8>> {
        if block >= self.blocks_count {
            return Err(bad(format!("block {block} is outside the volume")));
        }
        img_read(&*self.img, block * self.block_size, self.block_size)
    }

    fn inode(&self, ino: u64) -> io::Result<Inode> {
        let ino = ino & INO_MASK; // a second name of the same inode carries an alias counter above bit 32
        if ino == 0 || ino > self.inodes_count {
            return Err(bad(format!("inode {ino} does not exist")));
        }
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let idx = (ino - 1) % self.inodes_per_group;
        let grp = self.groups.get(g).ok_or_else(|| bad("inode in a group that does not exist"))?;
        let raw = img_read(&*self.img, grp.inode_table * self.block_size + idx * self.inode_size, self.inode_size)?;
        let signed = |o: usize, extra: Option<u32>| -> i64 {
            let base = u32le(&raw, o) as i32 as i64;
            base + extra.map_or(0, |e| ((e & 3) as i64) << 32)
        };
        let extra_isize = if self.inode_size > 128 { u16le(&raw, 128) as usize } else { 0 };
        let has = |end: usize| extra_isize + 128 >= end && raw.len() >= end;
        let mode = u16le(&raw, 0);
        let regular = mode & S_IFMT == S_IFREG;
        let size = u32le(&raw, 4) as u64 | if regular { (u32le(&raw, 108) as u64) << 32 } else { 0 };
        let crtime = has(152).then(|| signed(144, Some(u32le(&raw, 148)))).filter(|&t| t != 0);
        let mut block = [0u8; 60];
        block.copy_from_slice(&raw[40..100]);
        Ok(Inode {
            mode,
            size,
            atime: signed(8, has(144).then(|| u32le(&raw, 140))),
            ctime: signed(12, has(136).then(|| u32le(&raw, 132))),
            mtime: signed(16, has(140).then(|| u32le(&raw, 136))),
            crtime,
            dtime: u32le(&raw, 20),
            links: u16le(&raw, 26),
            flags: u32le(&raw, 32),
            block,
            extra: if raw.len() > 128 + extra_isize { raw[128 + extra_isize..].to_vec() } else { Vec::new() },
        })
    }

    /// Where a file's data is: runs of blocks in file order.
    fn runs(&self, ino: &Inode) -> io::Result<Vec<Run>> {
        let mut out = Vec::new();
        if ino.flags & FL_EXTENTS != 0 {
            self.extent_node(&ino.block, 0, &mut out)?;
            out.sort_by_key(|r| r.logical);
        } else {
            let mut logical = 0u64;
            let ptr = |i: usize| u32le(&ino.block, i * 4) as u64;
            for i in 0..12 {
                push_block(&mut out, logical, ptr(i), self.blocks_count);
                logical += 1;
            }
            let per = self.block_size / 4;
            for (level, slot) in [(1u32, 12usize), (2, 13), (3, 14)] {
                self.indirect(ptr(slot), level, &mut logical, &mut out)?;
                let _ = per;
            }
        }
        Ok(out)
    }

    fn indirect(&self, block: u64, level: u32, logical: &mut u64, out: &mut Vec<Run>) -> io::Result<()> {
        let per = self.block_size / 4;
        if block == 0 || block >= self.blocks_count {
            // A hole: all the blocks it would have mapped.
            *logical += per.pow(level);
            return Ok(());
        }
        let data = self.read_block(block)?;
        for i in 0..per as usize {
            let p = u32le(&data, i * 4) as u64;
            if level == 1 {
                push_block(out, *logical, p, self.blocks_count);
                *logical += 1;
            } else {
                self.indirect(p, level - 1, logical, out)?;
            }
            if out.len() > MAX_RUNS {
                return Err(bad("file map is implausibly large"));
            }
        }
        Ok(())
    }

    fn extent_node(&self, node: &[u8], depth_seen: u32, out: &mut Vec<Run>) -> io::Result<()> {
        if depth_seen > 6 || u16le(node, 0) != 0xF30A {
            return Err(bad("damaged extent tree"));
        }
        let (entries, depth) = (u16le(node, 2) as usize, u16le(node, 6));
        for i in 0..entries {
            let e = node.get(12 + i * 12..24 + i * 12).ok_or_else(|| bad("extent entry past the end of its node"))?;
            if depth == 0 {
                let mut len = u16le(e, 4) as u64;
                let unwritten = len > 32768;
                if unwritten {
                    len -= 32768;
                }
                let start = u32le(e, 8) as u64 | (u16le(e, 6) as u64) << 32;
                if start + len <= self.blocks_count && len > 0 {
                    out.push(Run { logical: u32le(e, 0) as u64, physical: start, len, unwritten });
                }
            } else {
                let child = u32le(e, 4) as u64 | (u16le(e, 8) as u64) << 32;
                let data = self.read_block(child)?;
                self.extent_node(&data, depth_seen + 1, out)?;
            }
            if out.len() > MAX_RUNS {
                return Err(bad("file map is implausibly large"));
            }
        }
        Ok(())
    }

    /// The in-inode extended attribute `system.data` (the tail of an inline file or directory), if there is one.
    fn inline_tail(&self, ino: &Inode) -> Vec<u8> {
        let x = &ino.extra;
        if u32le(x, 0) != 0xEA02_0000 {
            return Vec::new();
        }
        let mut o = 4;
        while o + 16 <= x.len() && u32le(x, o) != 0 {
            let (name_len, index, voff, vsize) = (x[o] as usize, x[o + 1], u16le(x, o + 2) as usize, u32le(x, o + 8) as usize);
            let name = x.get(o + 16..o + 16 + name_len).unwrap_or(b"");
            if index == 7 && name == b"data" {
                return x.get(4 + voff..4 + voff + vsize).map(<[u8]>::to_vec).unwrap_or_default();
            }
            o += (16 + name_len + 3) & !3;
        }
        Vec::new()
    }

    /// Stream `size` bytes of the inode's data.
    fn write_data(&self, ino: &Inode, out: &mut dyn io::Write) -> io::Result<u64> {
        if ino.kind() == S_IFLNK && ino.size < 60 && ino.flags & FL_EXTENTS == 0 && ino.flags & FL_INLINE == 0 {
            let n = ino.size as usize;
            out.write_all(&ino.block[..n])?;
            return Ok(n as u64);
        }
        if ino.flags & FL_INLINE != 0 {
            let mut data = ino.block[..(ino.size as usize).min(60)].to_vec();
            if ino.size > 60 {
                data.extend_from_slice(&self.inline_tail(ino));
            }
            data.truncate(ino.size as usize);
            out.write_all(&data)?;
            return Ok(data.len() as u64);
        }
        let runs = self.runs(ino)?;
        let bs = self.block_size;
        let total = ino.size;
        let mut written = 0u64;
        let zeros = vec![0u8; 1 << 16];
        let mut buf = vec![0u8; 1 << 20];
        let zero = |out: &mut dyn io::Write, mut n: u64| -> io::Result<()> {
            while n > 0 {
                let k = n.min(zeros.len() as u64) as usize;
                out.write_all(&zeros[..k])?;
                n -= k as u64;
            }
            Ok(())
        };
        for r in &runs {
            let start = r.logical * bs;
            if start >= total {
                break;
            }
            if start > written {
                zero(out, start - written)?;
                written = start;
            }
            let want = (r.len * bs).min(total - start);
            if r.unwritten {
                zero(out, want)?;
            } else {
                let mut done = 0u64;
                while done < want {
                    let k = (want - done).min(buf.len() as u64) as usize;
                    // A block that cannot be read stops the file there rather than inventing bytes.
                    self.img.read_exact_at(r.physical * bs + done, &mut buf[..k])?;
                    out.write_all(&buf[..k])?;
                    done += k as u64;
                }
            }
            written += want;
        }
        if written < total {
            zero(out, total - written)?;
            written = total;
        }
        Ok(written)
    }

    fn data_bytes(&self, ino: &Inode, cap: u64) -> io::Result<Vec<u8>> {
        if ino.size > cap {
            return Err(bad("directory is implausibly large"));
        }
        let mut v = Vec::new();
        self.write_data(ino, &mut v)?;
        Ok(v)
    }

    /// The entries directly inside one directory (live names, and deleted names recovered from its slack).
    fn dir_entries(&self, dir_ino: u64, dir_path: &str) -> Vec<Entry> {
        let mut out: Vec<Entry> = Vec::new();
        let filetype = self.incompat & INCOMPAT_FILETYPE != 0;
        let Ok(dir) = self.inode(dir_ino) else { return out };
        if !dir.is_dir() {
            return out;
        }
        let Ok(recs) = self.dir_records(&dir) else { return out };
        let live: HashSet<(u64, &[u8])> = recs.iter().filter(|r| !r.deleted).map(|r| (r.ino, r.name.as_slice())).collect();
        let live_names: HashSet<&[u8]> = recs.iter().filter(|r| !r.deleted).map(|r| r.name.as_slice()).collect();
        let mut deleted_seen: HashSet<(u64, &[u8])> = HashSet::new();
        for r in &recs {
            if r.name == b"." || r.name == b".." {
                continue;
            }
            if r.deleted && (live.contains(&(r.ino, r.name.as_slice())) || live_names.contains(r.name.as_slice()) || !deleted_seen.insert((r.ino, r.name.as_slice()))) {
                continue;
            }
            let Ok(ino) = self.inode(r.ino) else { return out };
            if r.deleted {
                // Only a name whose inode is in the deleted state, and still agrees on the kind of file.
                let kind_matches = !filetype || r.file_type == 0 || ino_type(&ino) == r.file_type;
                if !(ino.links == 0 && ino.dtime != 0 && ino.mode != 0 && kind_matches) {
                    continue;
                }
            }
            let name = String::from_utf8_lossy(&r.name).into_owned();
            let path = if dir_path.is_empty() { name.clone() } else { format!("{dir_path}/{name}") };
            let is_dir = ino.is_dir();
            out.push(Entry {
                record: r.ino,
                seq: 0,
                parent: dir_ino,
                parent_seq: 0,
                name,
                path,
                is_dir,
                deleted: r.deleted,
                size: if is_dir { 0 } else { ino.size },
                created: ino.crtime,
                modified: Some(ino.mtime),
                accessed: Some(ino.atime),
                mft_modified: Some(ino.ctime),
                floating: Floating::default(),
                streams: Vec::new(),
            });
        }
        out
    }

    /// The live and deleted names in a directory's data.
    fn dir_records(&self, dir: &Inode) -> io::Result<Vec<Record>> {
        let mut recs = Vec::new();
        if dir.flags & FL_INLINE != 0 {
            // First 4 bytes: the parent inode; then records in the rest of the 60 bytes and then in the xattr.
            parse_block(&dir.block[4..], &mut recs, false);
            let tail = self.inline_tail(dir);
            parse_block(&tail, &mut recs, false);
            return Ok(recs);
        }
        let data = self.data_bytes(dir, MAX_DIR_BYTES)?;
        let bs = self.block_size as usize;
        let big = self.block_size == 65536;
        for chunk in data.chunks(bs) {
            parse_block(chunk, &mut recs, big);
        }
        Ok(recs)
    }
}

fn push_block(out: &mut Vec<Run>, logical: u64, phys: u64, blocks_count: u64) {
    if phys == 0 || phys >= blocks_count {
        return;
    }
    if let Some(last) = out.last_mut() {
        if !last.unwritten && last.logical + last.len == logical && last.physical + last.len == phys {
            last.len += 1;
            return;
        }
    }
    out.push(Run { logical, physical: phys, len: 1, unwritten: false });
}

fn img_read(img: &dyn ImageSource, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    if len > (1 << 31) {
        return Err(bad("implausible read size"));
    }
    let mut v = vec![0u8; len as usize];
    img.read_exact_at(offset, &mut v)?;
    Ok(v)
}

/// One directory record.
#[derive(Debug, Clone, PartialEq)]
struct Record {
    ino: u64,
    name: Vec<u8>,
    file_type: u8,
    deleted: bool,
}

fn name_ok(n: &[u8]) -> bool {
    !n.is_empty() && !n.contains(&b'/') && !n.contains(&0)
}

/// Read the records of one directory block: the live chain, and old records still sitting in the slack of live ones.
fn parse_block(block: &[u8], out: &mut Vec<Record>, big_block: bool) {
    let mut p = 0usize;
    while p + 8 <= block.len() {
        let ino = u32le(block, p) as u64;
        let mut rec_len = u16le(block, p + 4) as usize;
        let name_len = block[p + 6] as usize;
        let ftype = block[p + 7];
        if big_block && (rec_len == 0 || rec_len == 65535) {
            rec_len = block.len() - p;
        }
        if rec_len < 8 || rec_len % 4 != 0 || p + rec_len > block.len() || 8 + name_len > rec_len {
            break;
        }
        if ino != 0 && name_ok(&block[p + 8..p + 8 + name_len]) {
            out.push(Record { ino, name: block[p + 8..p + 8 + name_len].to_vec(), file_type: ftype, deleted: false });
        }
        // Slack: what follows this record's own bytes inside its rec_len.
        let own = (8 + name_len + 3) & !3;
        let mut q = p + own.max(if ino == 0 { 8 } else { own });
        let end = p + rec_len;
        if ino == 0 {
            q = p + 8 + ((name_len + 3) & !3);
            // A record whose inode was cleared (first in its block) still has its name, but no inode to look up.
        }
        while q + 8 <= end {
            let (i2, r2, n2, t2) = (u32le(block, q) as u64, u16le(block, q + 4) as usize, block[q + 6] as usize, block[q + 7]);
            if r2 >= 8 && r2 % 4 == 0 && q + r2 <= end && 8 + n2 <= r2 && n2 > 0 && i2 != 0 && name_ok(&block[q + 8..q + 8 + n2]) {
                out.push(Record { ino: i2, name: block[q + 8..q + 8 + n2].to_vec(), file_type: t2, deleted: true });
                q += r2;
            } else {
                break;
            }
        }
        p += rec_len;
    }
}

impl FileSystem for Ext {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn root_id(&self) -> u64 {
        ROOT_INO
    }

    fn cluster_size(&self) -> u64 {
        self.block_size
    }

    fn lookup(&self, path: &str) -> io::Result<Option<Entry>> {
        let want = path.replace('\\', "/");
        let (mut dir, mut dir_path) = (ROOT_INO, String::new());
        let mut found: Option<Entry> = None;
        for part in want.split('/').filter(|p| !p.is_empty()) {
            if let Some(d) = &found {
                if !d.is_dir {
                    return Ok(None);
                }
                dir = d.record;
                dir_path = d.path.clone();
            }
            let kids = self.dir_entries(dir, &dir_path);
                        let lower = part.to_lowercase();
            let mut hit = kids.into_iter().filter(|e| e.name.to_lowercase() == lower).collect::<Vec<_>>();
            // An exact-case match first (Linux names differ by case), then live before deleted.
            hit.sort_by_key(|e| (e.name != part, e.deleted));
            match hit.into_iter().next() {
                Some(e) => found = Some(e),
                None => return Ok(None),
            }
        }
        Ok(found)
    }

    fn list_dir(&self, dir: u64, dir_path: &str) -> io::Result<Vec<Entry>> {
        Ok(self.dir_entries(dir, dir_path))
    }

    fn entries(&self) -> io::Result<Vec<Entry>> {
        let mut out: Vec<Entry> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut seen_dirs: HashSet<u64> = HashSet::new();
        // (directory inode, its path)
        let mut queue: Vec<(u64, String)> = vec![(ROOT_INO, String::new())];
        while let Some((dir_ino, dir_path)) = queue.pop() {
            if !seen.insert(dir_ino) {
                continue;
            }
            for e in self.dir_entries(dir_ino, &dir_path) {
                // A folder has one name; a second name for the same folder inode is damage, not a hard link.
                if e.is_dir && !e.deleted && !seen_dirs.insert(e.record) {
                    continue;
                }
                if e.is_dir && !e.deleted {
                    queue.push((e.record, e.path.clone()));
                }
                out.push(e);
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        // Hard links (and deleted names whose inode is still in use) share an inode, but the case needs a unique
        // `record` per entry: live names keep the real inode number, each further name gets an alias counter above
        // bit 32 (`inode()` masks it off, so every name still reads the same data).
        let mut used: HashMap<u64, u64> = HashMap::new();
        for deleted_pass in [false, true] {
            for e in out.iter_mut().filter(|e| e.deleted == deleted_pass) {
                let n = used.entry(e.record).or_insert(0);
                if *n > 0 {
                    e.record |= *n << 32;
                }
                *n += 1;
            }
        }
        Ok(out)
    }

    fn unallocated(&self) -> io::Result<Vec<Extent>> {
        let mut out: Vec<Extent> = Vec::new();
        for (g, grp) in self.groups.iter().enumerate() {
            let first = self.first_data_block + g as u64 * self.blocks_per_group;
            let in_group = self.blocks_per_group.min(self.blocks_count - first);
            let runs: Vec<(u64, u64)> = if grp.flags & BG_BLOCK_UNINIT != 0 {
                // Never initialised: nothing in it has been allocated except its own metadata, which is not carved anyway.
                vec![(0, in_group)]
            } else {
                let bitmap = self.read_block(grp.block_bitmap)?;
                free_runs(&bitmap, in_group)
            };
            for (start, n) in runs {
                let (s, l) = ((first + start) * self.block_size, n * self.block_size);
                match out.last_mut() {
                    Some(last) if last.end() == s => last.len += l,
                    _ => out.push(Extent { start: s, len: l }),
                }
            }
        }
        Ok(out)
    }

    fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64> {
        let ino = self.inode(id)?;
        self.write_data(&ino, out)
    }
}

/// The inode number inside a record id (see `entries`).
const INO_MASK: u64 = 0xFFFF_FFFF;

fn ino_type(i: &Inode) -> u8 {
    match i.kind() {
        S_IFREG => 1,
        S_IFDIR => 2,
        0x2000 => 3,
        0x6000 => 4,
        0x1000 => 5,
        0xC000 => 6,
        S_IFLNK => 7,
        _ => 0,
    }
}

/// A map of inode numbers by path, handy for tests and tools.
pub fn paths_by_record(entries: &[Entry]) -> HashMap<u64, String> {
    entries.iter().filter(|e| !e.deleted).map(|e| (e.record, e.path.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ino: u32, name: &str, rec_len: u16, ft: u8) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ino.to_le_bytes());
        v.extend_from_slice(&rec_len.to_le_bytes());
        v.push(name.len() as u8);
        v.push(ft);
        v.extend_from_slice(name.as_bytes());
        v.resize(rec_len as usize, 0);
        v
    }

    #[test]
    fn live_names_and_names_left_in_slack_are_read() {
        // "a" (live, rec_len grown to swallow a deleted "secret.txt" and "x"), then "b".
        let mut blk = Vec::new();
        let first = rec(12, "a", 8 + 4 + (8 + 12) + (8 + 4), 1);
        blk.extend_from_slice(&first[..12]);
        blk.extend_from_slice(&rec(13, "secret.txt", 20, 1)[..20]);
        blk.extend_from_slice(&rec(14, "x", 12, 1)[..12]);
        // fix the first record's rec_len to cover all three
        let total = 12 + 20 + 12;
        blk[4..6].copy_from_slice(&(total as u16).to_le_bytes());
        blk.extend_from_slice(&rec(15, "b", 24, 1));
        let mut out = Vec::new();
        parse_block(&blk, &mut out, false);
        let live: Vec<&str> = out.iter().filter(|r| !r.deleted).map(|r| std::str::from_utf8(&r.name).unwrap()).collect();
        let dead: Vec<(u64, &str)> = out.iter().filter(|r| r.deleted).map(|r| (r.ino, std::str::from_utf8(&r.name).unwrap())).collect();
        assert_eq!(live, vec!["a", "b"]);
        assert_eq!(dead, vec![(13, "secret.txt"), (14, "x")]);
    }

    #[test]
    fn a_block_of_garbage_yields_nothing() {
        let mut out = Vec::new();
        parse_block(&[0xFF; 64], &mut out, false);
        assert!(out.is_empty());
    }
}
