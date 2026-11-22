//! Opening an evidence image, finding its volumes, and mounting them.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hfs_fs::exfat::ExFat;
use hfs_fs::ext4::Ext;
use hfs_fs::fat::Fat;
use hfs_fs::ntfs::Ntfs;
use hfs_fs::FileSystem;
use hfs_image::{Format, ImageSource, SegmentImage, SubImage};
use hfs_volume::vss::VssSet;
use hfs_volume::{FsKind, Layout, Partition, SnapshotRef};
use std::collections::HashMap;
use std::sync::Mutex;

/// File systems this program can read.
pub fn is_mountable(fs: FsKind) -> bool {
    matches!(fs, FsKind::Ntfs | FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 | FsKind::ExFat | FsKind::Ext)
}

/// An opened evidence image and its partition layout.
pub struct Evidence {
    pub path: PathBuf,
    pub format: Format,
    pub image: Arc<dyn ImageSource>,
    pub layout: Layout,
    /// Parsed shadow copy catalogs by the index of the volume they belong to (read once, on first use).
    vss: Mutex<HashMap<usize, Arc<VssSet>>>,
}

impl Evidence {
    pub fn open(path: &Path) -> io::Result<Self> {
        let format = hfs_image::detect_format(path)?;
        let image: Arc<dyn ImageSource> = Arc::from(hfs_image::open(path)?);
        let layout = hfs_volume::scan(image.as_ref())?;
        Ok(Self { path: path.to_path_buf(), format, image, layout, vss: Mutex::new(HashMap::new()) })
    }

    pub fn size(&self) -> u64 {
        self.image.size()
    }

    /// The partition with this index.
    pub fn partition(&self, index: usize) -> Option<&Partition> {
        self.layout.partitions.iter().find(|p| p.index == index)
    }

    /// The first partition whose file system can be read.
    pub fn default_partition(&self) -> Option<&Partition> {
        self.layout.partitions.iter().find(|p| is_mountable(p.fs))
    }

    /// The partition's bytes as an image of its own (offset 0 is the volume's first sector).
    pub fn volume_image(&self, p: &Partition) -> Arc<dyn ImageSource> {
        if let Some(s) = &p.snapshot {
            if let Some(img) = self.snapshot_image(s) {
                return img;
            }
            // The catalog was readable when the layout was made; if it is not now, an empty image fails cleanly at mount.
            return Arc::new(hfs_image::MemImage(Vec::new()));
        }
        match &p.segments {
            Some(ranges) => Arc::new(SegmentImage::new(self.image.clone(), ranges)),
            None => Arc::new(SubImage::new(self.image.clone(), p.offset(), p.size())),
        }
    }

    /// The volume as it was when this shadow copy was made.
    pub fn snapshot_image(&self, s: &SnapshotRef) -> Option<Arc<dyn ImageSource>> {
        let parent = self.partition(s.parent)?;
        let set = {
            let mut cache = self.vss.lock().ok()?;
            match cache.get(&s.parent) {
                Some(set) => set.clone(),
                None => {
                    let plain = Partition { snapshot: None, ..parent.clone() };
                    let set = Arc::new(VssSet::open(self.volume_image(&plain)).ok()??);
                    cache.insert(s.parent, set.clone());
                    set
                }
            }
        };
        let snap = set.snapshot(s.store)?;
        Some(Arc::new(snap))
    }

    pub fn mount(&self, p: &Partition) -> io::Result<Box<dyn FileSystem>> {
        let vol = self.volume_image(p);
        match p.fs {
            FsKind::Ntfs => Ok(Box::new(Ntfs::open(vol)?)),
            FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => Ok(Box::new(Fat::open(vol)?)),
            FsKind::ExFat => Ok(Box::new(ExFat::open(vol)?)),
            FsKind::Ext => Ok(Box::new(Ext::open(vol)?)),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("partition {} is {other}; only NTFS, FAT, exFAT and ext2/3/4 are supported so far", p.index),
            )),
        }
    }

    /// Mount as NTFS specifically (for NTFS-only features such as the change journal).
    pub fn mount_ntfs(&self, p: &Partition) -> io::Result<Ntfs> {
        if p.fs != FsKind::Ntfs {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("partition {} is {}, not NTFS", p.index, p.fs)));
        }
        Ntfs::open(self.volume_image(p))
    }
}
