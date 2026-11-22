//! Windows Overlay Filter (WOF) file compression, as used by Windows 10 "Compact OS".
//!
//! A WOF file has a reparse point (tag `0x80000017`) naming the algorithm, and its
//! real contents live in the named stream `WofCompressedData`: a table of chunk
//! offsets followed by independently compressed chunks. A chunk whose stored size
//! equals its uncompressed size is stored raw.

use std::io;

use crate::huffman::Huffman;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Xpress4K,
    Lzx32K,
    Xpress8K,
    Xpress16K,
}

impl Algorithm {
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            0 => Some(Self::Xpress4K),
            1 => Some(Self::Lzx32K),
            2 => Some(Self::Xpress8K),
            3 => Some(Self::Xpress16K),
            _ => None,
        }
    }

    pub fn chunk_size(self) -> usize {
        match self {
            Self::Xpress4K => 4096,
            Self::Xpress8K => 8192,
            Self::Xpress16K => 16384,
            Self::Lzx32K => 32768,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Xpress4K => "XPRESS4K",
            Self::Xpress8K => "XPRESS8K",
            Self::Xpress16K => "XPRESS16K",
            Self::Lzx32K => "LZX",
        }
    }
}

/// Decompress one chunk to exactly `out_len` bytes.
pub fn decompress_chunk(alg: Algorithm, input: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    if input.len() == out_len {
        return Ok(input.to_vec()); // stored
    }
    if input.len() > out_len {
        return Err(bad("WOF chunk is larger than its uncompressed size"));
    }
    if input.iter().all(|&b| b == 0) {
        // No compressor emits an all-zero chunk; this is a region that was never imaged.
        return Err(bad("compressed data is zero-filled (not present in the image)"));
    }
    match alg {
        Algorithm::Xpress4K | Algorithm::Xpress8K | Algorithm::Xpress16K => xpress_huffman(input, out_len),
        Algorithm::Lzx32K => crate::lzx::decompress(input, out_len),
    }
}

const NUM_SYMBOLS: usize = 512;
const MAX_CODE_LEN: usize = 15;

/// Bit reader for XPRESS Huffman: little-endian 16-bit words, consumed most significant bit first.
///
/// Words are loaded lazily, one at a time, only when `ensure(n)` finds fewer than `n` bits buffered
/// (the decoder asks for 15 bits before a symbol and 16 before a match offset). That policy decides
/// where the byte-aligned extra match-length bytes sit: right after the words loaded so far.
/// (Verified against real WOF data; an eager refill policy decodes wrongly after the first
/// extended-length match.)
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bits: u32,
    left: u32,
    /// Past the end of the input, extra length bytes read as zero (Prefetch streams can end that way).
    lenient: bool,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], lenient: bool) -> Self {
        Self { data, pos: 0, bits: 0, left: 0, lenient }
    }

    /// Make sure at least `n` (at most 16) bits are buffered.
    fn ensure(&mut self, n: u32) {
        if self.left < n {
            let w = match self.data.get(self.pos..self.pos + 2) {
                Some(s) => u16::from_le_bytes([s[0], s[1]]) as u32,
                None => 0, // reading past the end yields zero bits
            };
            self.pos += 2;
            self.bits |= w << (16 - self.left);
            self.left += 16;
        }
    }

    fn consume(&mut self, n: u32) {
        self.bits <<= n;
        self.left -= n;
    }

    /// Take the next `n` bits; the caller must have called `ensure(16)` since the last read.
    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.bits >> (32 - n);
        self.consume(n);
        v
    }

    fn byte(&mut self) -> io::Result<u8> {
        let b = match self.data.get(self.pos) {
            Some(b) => *b,
            None if self.lenient => 0, // like the bit reader, read zeros past the end
            None => return Err(bad("XPRESS: input ended early")),
        };
        self.pos += 1;
        Ok(b)
    }
}

/// XPRESS with Huffman coding (MS-XCA 2.2), as used by WOF and WIM, and (as one stream of any length behind an 8-byte
/// `MAM` header) by Windows 10 Prefetch files.
pub fn xpress_huffman(input: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    xpress_huffman_impl(input, out_len, true)
}

/// Like [`xpress_huffman`], but a final match that runs past `out_len` is cut off there instead of being an error.
/// The compressor behind Windows 10 Prefetch files can end its stream that way, with the size in the header being the
/// real length; for WOF data such an overrun means corruption, so [`xpress_huffman`] stays strict.
pub fn xpress_huffman_prefetch(input: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    xpress_huffman_impl(input, out_len, false)
}

fn xpress_huffman_impl(input: &[u8], out_len: usize, strict: bool) -> io::Result<Vec<u8>> {
    if input.len() < 256 {
        return Err(bad("XPRESS: chunk shorter than its Huffman table"));
    }
    let mut lengths = [0u8; NUM_SYMBOLS];
    for i in 0..256 {
        lengths[2 * i] = input[i] & 0xF;
        lengths[2 * i + 1] = input[i] >> 4;
    }
    let huff = Huffman::new(&lengths, MAX_CODE_LEN)?;
    if huff.is_empty() {
        return Err(bad("XPRESS: empty Huffman table"));
    }
    let mut r = Bits::new(&input[256..], !strict);
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    while out.len() < out_len {
        r.ensure(15);
        let (sym, used) = huff.decode(r.bits >> 17).ok_or_else(|| bad("XPRESS: invalid Huffman code"))?;
        r.consume(used);
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let sym = sym as u32 - 256;
        let mut len = (sym & 0xF) as usize;
        let offset_bits = sym >> 4;
        r.ensure(16); // done even for a zero-bit offset: it decides where the length byte sits
        let offset = (1usize << offset_bits) + r.read_bits(offset_bits) as usize;
        if len == 0xF {
            len += r.byte()? as usize;
            if len == 0xF + 0xFF {
                len = r.byte()? as usize | (r.byte()? as usize) << 8;
                if len == 0 {
                    // Runs longer than 65,535 bytes (long stretches of zeros) are written with a 32-bit length.
                    len = u32::from_le_bytes([r.byte()?, r.byte()?, r.byte()?, r.byte()?]) as usize;
                }
            }
        }
        len += 3;
        if offset > out.len() {
            return Err(bad("XPRESS: match offset points before the start of the chunk"));
        }
        if out.len() + len > out_len {
            if strict {
                return Err(bad("XPRESS: match runs past the end of the chunk"));
            }
            len = out_len - out.len();
        }
        let from = out.len() - offset;
        for i in 0..len {
            out.push(out[from + i]);
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Compress one chunk with the test encoder (usable from other modules' tests).
    pub(crate) fn compress(data: &[u8]) -> Vec<u8> {
        encode(&tokenize(data))
    }

    #[derive(Clone, Copy, Debug)]
    enum Item {
        Lit(u8),
        Match { offset: usize, len: usize },
    }

    /// Test-only encoder. Every one of the 512 symbols gets a 9-bit code (a complete canonical
    /// code, so symbol `s` is simply the 9-bit value `s`). Extra match-length bytes are placed
    /// where the decoder's lazy word loading expects them: right after the words it has loaded
    /// so far. The encoder replays the decoder's `ensure(15)` / `ensure(16)` calls to know that.
    fn encode(items: &[Item]) -> Vec<u8> {
        let mut bits: Vec<u8> = Vec::new();
        let mut inserts: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut loaded = 0usize; // words the decoder has pulled in
        let put = |bits: &mut Vec<u8>, v: u32, n: u32| {
            for i in (0..n).rev() {
                bits.push(((v >> i) & 1) as u8);
            }
        };
        let ensure = |loaded: &mut usize, consumed: usize, n: usize| {
            if 16 * *loaded - consumed < n {
                *loaded += 1;
            }
        };
        for it in items {
            ensure(&mut loaded, bits.len(), 15);
            match *it {
                Item::Lit(b) => put(&mut bits, b as u32, 9),
                Item::Match { offset, len } => {
                    let bsr = 31 - (offset as u32).leading_zeros();
                    let l = len - 3;
                    put(&mut bits, 256 + ((bsr << 4) | l.min(15) as u32), 9);
                    ensure(&mut loaded, bits.len(), 16);
                    put(&mut bits, offset as u32 - (1 << bsr), bsr);
                    if l >= 15 {
                        let extra = if l < 15 + 255 {
                            vec![(l - 15) as u8]
                        } else {
                            vec![255, (l & 0xFF) as u8, (l >> 8) as u8]
                        };
                        inserts.push((loaded, extra));
                    }
                }
            }
        }
        let mut words: Vec<u16> = bits
            .chunks(16)
            .map(|c| c.iter().enumerate().fold(0u16, |w, (i, &b)| w | (b as u16) << (15 - i)))
            .collect();
        let need = inserts.iter().map(|i| i.0).max().unwrap_or(0);
        words.resize(words.len().max(need), 0);
        let mut out = vec![0x99u8; 256]; // all 512 code lengths = 9
        for i in 0..=words.len() {
            for (_, bytes) in inserts.iter().filter(|(w, _)| *w == i) {
                out.extend_from_slice(bytes);
            }
            if let Some(w) = words.get(i) {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out
    }

    /// Greedy LZ77 tokeniser (window 64 KiB), enough to exercise short, long and far matches.
    fn tokenize(data: &[u8]) -> Vec<Item> {
        let mut items = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let (mut best_len, mut best_off) = (0, 0);
            for start in i.saturating_sub(65_535)..i {
                let mut l = 0;
                while i + l < data.len() && data[start + l] == data[i + l] && l < 400 {
                    l += 1;
                }
                if l > best_len {
                    (best_len, best_off) = (l, i - start);
                }
            }
            if best_len >= 3 {
                items.push(Item::Match { offset: best_off, len: best_len });
                i += best_len;
            } else {
                items.push(Item::Lit(data[i]));
                i += 1;
            }
        }
        items
    }

    #[test]
    fn literals_only() {
        let text = b"hello, wof";
        let items: Vec<Item> = text.iter().map(|&b| Item::Lit(b)).collect();
        assert_eq!(xpress_huffman(&encode(&items), text.len()).unwrap(), text);
    }

    #[test]
    fn short_match_with_overlap() {
        let items = [Item::Lit(b'a'), Item::Lit(b'b'), Item::Match { offset: 2, len: 6 }];
        assert_eq!(xpress_huffman(&encode(&items), 8).unwrap(), b"abababab");
    }

    #[test]
    fn extended_match_lengths_use_inline_bytes() {
        // 40 = 3 + 15 + 22 (one extra byte); 300 = 3 + 297 (255 marker plus 16-bit length).
        let mut want = b"xyz".to_vec();
        for len in [40usize, 300] {
            let from = want.len() - 3;
            for i in 0..len {
                want.push(want[from + i]);
            }
        }
        let items = [
            Item::Lit(b'x'),
            Item::Lit(b'y'),
            Item::Lit(b'z'),
            Item::Match { offset: 3, len: 40 },
            Item::Match { offset: 3, len: 300 },
        ];
        assert_eq!(xpress_huffman(&encode(&items), want.len()).unwrap(), want);
    }

    #[test]
    fn roundtrip_of_structured_data() {
        // Mixture of repeats at assorted distances plus pseudo-random literals.
        let mut x = 0x1234_5678u32;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        let mut data = Vec::new();
        while data.len() < 4096 {
            if data.len() > 64 && rnd() % 3 == 0 {
                let off = 1 + (rnd() as usize % data.len().min(3000));
                let len = 3 + (rnd() as usize % 90);
                let from = data.len() - off;
                for i in 0..len {
                    data.push(data[from + i]);
                }
            } else {
                data.push(rnd() as u8);
            }
        }
        data.truncate(4096);
        let items = tokenize(&data);
        assert!(items.iter().any(|i| matches!(i, Item::Match { len, .. } if *len >= 18)), "needs long matches");
        assert_eq!(xpress_huffman(&encode(&items), data.len()).unwrap(), data);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(xpress_huffman(&[0u8; 10], 5).is_err()); // too short for the table
        assert!(xpress_huffman(&[0u8; 300], 5).is_err()); // empty table
        let enc = encode(&[Item::Match { offset: 4, len: 3 }]);
        assert!(xpress_huffman(&enc, 3).is_err()); // match before the start of output
        let enc = encode(&[Item::Lit(b'a'), Item::Match { offset: 1, len: 10 }]);
        assert!(xpress_huffman(&enc, 5).is_err()); // match past the end of the chunk
    }

    #[test]
    fn zero_filled_chunk_is_reported_as_missing_data() {
        let err = decompress_chunk(Algorithm::Xpress8K, &vec![0u8; 3328], 6656).unwrap_err();
        assert!(err.to_string().contains("zero-filled"), "{err}");
        // A stored chunk that really is all zeros is legitimate data (length equals the output size).
        assert_eq!(decompress_chunk(Algorithm::Xpress4K, &[0u8; 4096], 4096).unwrap(), vec![0u8; 4096]);
    }

    #[test]
    fn stored_chunk_passthrough() {
        let raw = vec![7u8; 4096];
        assert_eq!(decompress_chunk(Algorithm::Xpress4K, &raw, 4096).unwrap(), raw);
        assert!(decompress_chunk(Algorithm::Xpress4K, &raw, 100).is_err());
    }

    #[test]
    fn algorithm_ids() {
        assert_eq!(Algorithm::from_id(1), Some(Algorithm::Lzx32K));
        assert_eq!(Algorithm::from_id(2).unwrap().chunk_size(), 8192);
        assert_eq!(Algorithm::from_id(9), None);
    }
}

