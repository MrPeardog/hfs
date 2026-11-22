//! Byte ranges of a volume, and turning allocation bitmaps into lists of them.

/// A byte range of a volume (offsets count from the volume's first byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub len: u64,
}

impl Extent {
    pub fn end(&self) -> u64 {
        self.start + self.len
    }
}

/// Runs of free clusters in an allocation bitmap as `(first bit, number of bits)`. Bit `i` is bit `i % 8`
/// (least significant first) of byte `i / 8`; a clear bit is a free cluster. Only the first `bits` bits count;
/// bits the bitmap is too short to hold are treated as allocated.
pub fn free_runs(bitmap: &[u8], bits: u64) -> Vec<(u64, u64)> {
    let total = bits.min(bitmap.len() as u64 * 8);
    let mut out = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut i = 0u64;
    while i < total {
        let byte = bitmap[(i / 8) as usize];
        if i.is_multiple_of(8) && i + 8 <= total {
            // Whole bytes at once: most of a bitmap is all ones or all zeros.
            if byte == 0xFF {
                if let Some(s) = run_start.take() {
                    out.push((s, i - s));
                }
                i += 8;
                continue;
            }
            if byte == 0x00 {
                run_start.get_or_insert(i);
                i += 8;
                continue;
            }
        }
        let used = (byte >> (i % 8)) & 1 == 1;
        match (used, run_start) {
            (false, None) => run_start = Some(i),
            (true, Some(s)) => {
                out.push((s, i - s));
                run_start = None;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(s) = run_start {
        out.push((s, total - s));
    }
    out
}

/// Free runs (in clusters) as byte extents: run bit `b` starts at `base + b * cluster_size`.
pub fn extents_from_runs(runs: &[(u64, u64)], base: u64, cluster_size: u64) -> Vec<Extent> {
    runs.iter().map(|&(first, n)| Extent { start: base + first * cluster_size, len: n * cluster_size }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_runs_of_clear_bits() {
        // bits: 0-3 used, 4-5 free, 6-7 used | all free byte | 0xFF | bit 0 free then used
        let bitmap = [0b1100_1111u8, 0x00, 0xFF, 0b1111_1110];
        assert_eq!(free_runs(&bitmap, 32), vec![(4, 2), (8, 8), (24, 1)]);
        // Only the first `bits` bits count.
        assert_eq!(free_runs(&bitmap, 12), vec![(4, 2), (8, 4)]);
        // A run that reaches the end is closed, and a bitmap that is too short counts as allocated beyond it.
        assert_eq!(free_runs(&[0x00, 0x00], 16), vec![(0, 16)]);
        assert_eq!(free_runs(&[0x00], 64), vec![(0, 8)]);
        assert!(free_runs(&[0xFF, 0xFF], 16).is_empty());
        assert!(free_runs(&[], 8).is_empty());
        // A free run that straddles a byte boundary.
        assert_eq!(free_runs(&[0b0011_1111, 0b1111_1100], 16), vec![(6, 4)]);
    }

    #[test]
    fn runs_become_byte_extents() {
        let e = extents_from_runs(&[(4, 2), (10, 1)], 1000, 512);
        assert_eq!(e, vec![Extent { start: 1000 + 4 * 512, len: 1024 }, Extent { start: 1000 + 10 * 512, len: 512 }]);
        assert_eq!(e[0].end(), 1000 + 6 * 512);
    }
}
