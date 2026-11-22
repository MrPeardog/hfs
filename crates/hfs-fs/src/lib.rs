//! File-system readers behind a common interface.

pub mod exfat;
pub mod ext4;
pub mod extent;
pub mod fat;
mod huffman;
pub mod lznt1;
pub mod lzx;
pub mod ntfs;
pub mod time;
pub mod usn;
pub mod wof;

use std::io;

pub use extent::Extent;

/// A named (alternate) data stream attached to a file or directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    pub name: String,
    pub size: u64,
}

/// Which of an entry's `created` / `modified` / `accessed` times are *floating*: the device's local wall clock
/// with no zone (every FAT time; an exFAT time whose UTC-offset field is not valid), stored by the readers as
/// "Unix seconds as if UTC". Such a time names an instant only once a zone is chosen (`time::Zone::wall_to_unix`).
/// NTFS times, journal times and exFAT times with an offset are true UTC and are never floating.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Floating {
    pub created: bool,
    pub modified: bool,
    pub accessed: bool,
}

impl Floating {
    pub const ALL: Self = Self { created: true, modified: true, accessed: true };

    pub fn any(self) -> bool {
        self.created || self.modified || self.accessed
    }
}

/// One file or directory found while walking a file system.
#[derive(Debug, Clone)]
pub struct Entry {
    /// File-system-specific unique id (NTFS MFT record number; a walk-order id on FAT).
    pub record: u64,
    /// NTFS sequence number of the MFT record (changes when the record is freed or reused); 0 on FAT.
    pub seq: u16,
    /// `record` of the containing directory (the file system's `root_id()` for top-level items).
    pub parent: u64,
    /// Sequence number of the parent as recorded in this entry's own name attribute (NTFS; 0 elsewhere).
    /// It lets a reused parent record be told from the folder that really contained the file.
    /// Not stored in a case database.
    pub parent_seq: u16,
    pub name: String,
    /// Slash-separated path from the volume root. Prefixed with `<orphan>/` when
    /// the parent chain does not reach the root.
    pub path: String,
    pub is_dir: bool,
    pub deleted: bool,
    pub size: u64,
    /// Unix seconds. FAT stores local time with no zone; it is reported as if UTC.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub mft_modified: Option<i64>,
    /// Which of the three times above are floating local wall-clock times rather than UTC.
    pub floating: Floating,
    /// Alternate data streams (NTFS), excluding internal ones such as `WofCompressedData`.
    pub streams: Vec<StreamInfo>,
}

/// The raw NTFS time stamps of one MFT record, kept at full 100 ns precision: `$STANDARD_INFORMATION` (`si`) and the
/// `$FILE_NAME` attribute (`fname`, Win32 name preferred). Order in both: created, modified, MFT modified, accessed.
/// Used to compare the two sets (a file whose `$STANDARD_INFORMATION` times were set by a tool differs from its name times).
#[derive(Debug, Clone)]
pub struct NameTimes {
    pub record: u64,
    pub seq: u16,
    pub deleted: bool,
    pub si: [u64; 4],
    pub fname: [u64; 4],
}

pub trait FileSystem: Send + Sync {
    /// Short name such as `"NTFS"` or `"FAT32"`.
    fn kind(&self) -> &'static str;
    /// `Entry::parent` value used for items directly under the root.
    fn root_id(&self) -> u64;
    /// Walk the whole volume, including deleted entries that can still be recognised.
    fn entries(&self) -> io::Result<Vec<Entry>>;
    /// Size in bytes of the allocation unit (cluster).
    fn cluster_size(&self) -> u64;
    /// Both time stamp sets of every base record (NTFS only; other file systems return nothing).
    fn name_times(&self) -> io::Result<Vec<NameTimes>> {
        Ok(Vec::new())
    }
    /// Find one entry by path without listing the whole volume where the file system can avoid it (the default lists everything).
    fn lookup(&self, path: &str) -> io::Result<Option<Entry>> {
        Ok(find_path(&self.entries()?, path).cloned())
    }
    /// The entries directly inside directory `dir` (whose path is `dir_path`), deleted ones included. The default lists everything.
    fn list_dir(&self, dir: u64, _dir_path: &str) -> io::Result<Vec<Entry>> {
        let all = self.entries()?;
        Ok(children_of(&all, dir).cloned().collect())
    }
    /// The space no file owns, from the file system's own allocation map, as byte extents of the volume in
    /// ascending order (adjacent runs merged). The clusters of deleted files are free space, so they are in it.
    fn unallocated(&self) -> io::Result<Vec<Extent>>;
    /// Stream a file's contents (the unnamed data stream) to `out`; returns bytes written.
    fn copy_to(&self, id: u64, out: &mut dyn io::Write) -> io::Result<u64>;
    /// Like `copy_to`, for a named (alternate) data stream; an empty name is the main stream.
    fn copy_stream_to(&self, id: u64, stream: &str, out: &mut dyn io::Write) -> io::Result<u64> {
        if stream.is_empty() {
            self.copy_to(id, out)
        } else {
            Err(io::Error::new(io::ErrorKind::Unsupported, "alternate data streams are not supported on this file system"))
        }
    }
}

/// Entries whose parent is `dir`.
pub fn children_of(entries: &[Entry], dir: u64) -> impl Iterator<Item = &Entry> {
    entries.iter().filter(move |e| e.parent == dir && e.record != dir)
}

/// Find an entry by path (case-insensitive; `/` or `\` separators). The empty path is the root and returns `None`.
pub fn find_path<'a>(entries: &'a [Entry], path: &str) -> Option<&'a Entry> {
    let want = path.replace('\\', "/");
    let want = want.trim_matches('/').to_lowercase();
    if want.is_empty() {
        return None;
    }
    entries.iter().find(|e| e.path.to_lowercase() == want)
}
