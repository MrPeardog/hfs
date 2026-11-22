//! Hashing a whole evidence image, to compare with the hashes stored in its container.

use std::io;

use hfs_image::ImageSource;
use md5::{Digest, Md5};
use sha1::Sha1;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// MD5 and SHA-1 (lower-case hex) of the image's logical contents. `progress(done, total)` is called as it goes.
pub fn hash_image(img: &dyn ImageSource, progress: &mut dyn FnMut(u64, u64) -> io::Result<()>) -> io::Result<(String, String)> {
    let (mut md5, mut sha1) = (Md5::new(), Sha1::new());
    let mut buf = vec![0u8; 1 << 20];
    let total = img.size();
    let mut off = 0u64;
    while off < total {
        let n = img.read_at(off, &mut buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("image ended early at byte {off}")));
        }
        md5.update(&buf[..n]);
        sha1.update(&buf[..n]);
        off += n as u64;
        progress(off, total)?;
    }
    Ok((hex(&md5.finalize()), hex(&sha1.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfs_image::MemImage;

    #[test]
    fn known_vectors_and_progress() {
        let img = MemImage(b"abc".to_vec());
        let mut calls = Vec::new();
        let (md5, sha1) = hash_image(&img, &mut |d, t| Ok(calls.push((d, t)))).unwrap();
        assert_eq!(md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(calls, vec![(3, 3)]);
        let empty = hash_image(&MemImage(Vec::new()), &mut |_, _| Ok(())).unwrap();
        assert_eq!(empty.0, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn spans_several_reads() {
        let data: Vec<u8> = (0..(3 << 20) + 17).map(|i| (i % 251) as u8).collect();
        let (md5, _) = hash_image(&MemImage(data.clone()), &mut |_, _| Ok(())).unwrap();
        let mut one_shot = Md5::new();
        one_shot.update(&data);
        assert_eq!(md5, hex(&one_shot.finalize()));
    }
}
