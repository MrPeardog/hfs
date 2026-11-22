//! `dump IMAGE OUT` reads the whole image with awkward chunk sizes, checks 20,000 random reads
//! against that copy, writes the bytes to OUT and prints the size and container properties.

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = match hfs_image::open(std::path::Path::new(&args[1])) {
        Ok(i) => i,
        Err(e) => {
            println!("OPEN ERROR: {e}");
            std::process::exit(2);
        }
    };
    let size = img.size();
    println!("size {size}");
    for (k, v) in img.metadata() {
        println!("  {k}: {v}");
    }
    let mut all = vec![0u8; size as usize];
    let mut pos = 0usize;
    let mut i = 0usize;
    while pos < all.len() {
        let want = (1 + (i * 7919) % 300_000).min(all.len() - pos);
        let n = img.read_at(pos as u64, &mut all[pos..pos + want]).expect("read");
        assert!(n > 0, "zero-length read at {pos}");
        pos += n;
        i += 1;
    }
    let mut x = 88172645463325252u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..20_000 {
        let off = next() % size;
        let len = 1 + (next() % 200_000) as usize;
        let mut b = vec![0u8; len];
        let end = (off as usize + len).min(all.len());
        let want = end - off as usize;
        img.read_exact_at(off, &mut b[..want]).expect("random read");
        assert_eq!(&b[..want], &all[off as usize..end], "random read mismatch at {off}");
    }
    assert_eq!(img.read_at(size, &mut [0u8; 4]).unwrap(), 0);
    std::fs::File::create(&args[2]).unwrap().write_all(&all).unwrap();
    println!("ok");
}
