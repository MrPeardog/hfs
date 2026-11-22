//! Lists the streams of an OLE2 file with their sizes and SHA-256 (to compare with another reader).
use hfs_analyze::cfb::Cfb;
use sha2::{Digest, Sha256};

fn main() {
    let path = std::env::args().nth(1).expect("file");
    let data = std::fs::read(path).expect("read");
    let cfb = Cfb::parse(&data).expect("not an OLE2 file");
    let mut rows: Vec<(String, usize, String)> = cfb
        .streams()
        .into_iter()
        .map(|(p, i)| {
            let b = cfb.read(i);
            (p, b.len(), Sha256::digest(&b).iter().map(|x| format!("{x:02x}")).collect())
        })
        .collect();
    rows.sort();
    for (p, n, h) in rows {
        println!("{p}\t{n}\t{h}");
    }
}
