//! LZX as used inside WIM files and by WOF's `LZX` algorithm: 32 KiB window, every 32 KiB chunk
//! compressed independently (fresh match history and no state carried between chunks).
//!
//! Bits are read from little-endian 16-bit words, most significant bit first. A chunk is a series
//! of blocks: verbatim (type 1), aligned-offset (type 2) or uncompressed (type 3). After
//! decompression, x86 `CALL` operands (after `0xE8`) are translated back from absolute to
//! relative addresses.

use std::io;

use crate::huffman::Huffman;

const WINDOW: usize = 32768;
const NUM_SLOTS: usize = 30;
const MAIN_ELEMS: usize = 256 + 8 * NUM_SLOTS;
const LEN_ELEMS: usize = 249;
const MIN_MATCH: usize = 2;
/// File size LZX uses to decide which `CALL` operands to translate (fixed for WIM/WOF).
const E8_FILE_SIZE: i32 = 12_000_000;

/// Extra offset bits and base formatted offset for each position slot.
static EXTRA_BITS: [u8; NUM_SLOTS] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
static BASE: [u32; NUM_SLOTS] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
    16384, 24576,
];

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Reads bits by absolute position, so alignment for uncompressed blocks is exact.
struct Bits<'a> {
    data: &'a [u8],
    /// Position in bits from the start of the data.
    pos: usize,
}

impl<'a> Bits<'a> {
    fn word(&self, w: usize) -> u32 {
        match self.data.get(w * 2..w * 2 + 2) {
            Some(s) => u16::from_le_bytes([s[0], s[1]]) as u32,
            None => 0, // reading past the end yields zero bits
        }
    }

    /// The next `n` bits (0..=16) without consuming them.
    fn peek(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let (w, sh) = (self.pos / 16, (self.pos % 16) as u32);
        ((self.word(w) << 16 | self.word(w + 1)) << sh) >> (32 - n)
    }

    fn read(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.pos += n as usize;
        v
    }

    fn decode(&mut self, h: &Huffman, max_len: u32) -> io::Result<u16> {
        let (sym, used) = h.decode(self.peek(max_len)).ok_or_else(|| bad("LZX: invalid Huffman code"))?;
        self.pos += used as usize;
        Ok(sym)
    }

    /// True once reading has gone well past the end of the input.
    fn overrun(&self) -> bool {
        self.pos > self.data.len() * 8 + 32
    }
}

/// Read one set of code lengths, encoded relative to the previous block's lengths through a pretree.
fn read_lengths(r: &mut Bits, lens: &mut [u8]) -> io::Result<()> {
    let mut pre = [0u8; 20];
    for l in pre.iter_mut() {
        *l = r.read(4) as u8;
    }
    let pretree = Huffman::new(&pre, 15)?;
    let delta = |prev: u8, sym: u16| ((prev as i32 - sym as i32 + 17) % 17) as u8;
    let mut i = 0;
    while i < lens.len() {
        let sym = r.decode(&pretree, 15)?;
        let (run, value) = match sym {
            0..=16 => (1, delta(lens[i], sym)),
            17 => (4 + r.read(4) as usize, 0),
            18 => (20 + r.read(5) as usize, 0),
            19 => {
                let run = 4 + r.read(1) as usize;
                let s2 = r.decode(&pretree, 15)?;
                if s2 > 16 {
                    return Err(bad("LZX: invalid repeat symbol in length tree"));
                }
                (run, delta(lens[i], s2))
            }
            _ => return Err(bad("LZX: invalid pretree symbol")),
        };
        if i + run > lens.len() {
            return Err(bad("LZX: code length run overflows the table"));
        }
        lens[i..i + run].fill(value);
        i += run;
    }
    Ok(())
}

/// Undo the encoder's x86 `CALL` preprocessing on one decompressed chunk.
fn undo_e8(data: &mut [u8]) {
    if data.len() <= 10 {
        return;
    }
    let end = data.len() - 10;
    let mut i = 0;
    while i < end {
        if data[i] != 0xE8 {
            i += 1;
            continue;
        }
        let abs = i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
        if abs >= -(i as i32) && abs < E8_FILE_SIZE {
            let rel = if abs >= 0 { abs - i as i32 } else { abs + E8_FILE_SIZE };
            data[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
        }
        i += 5;
    }
}

/// Decompress one WOF/WIM LZX chunk to exactly `out_len` bytes (at most 32768).
pub fn decompress(input: &[u8], out_len: usize) -> io::Result<Vec<u8>> {
    if out_len > WINDOW {
        return Err(bad("LZX: chunk larger than the window"));
    }
    let mut r = Bits { data: input, pos: 0 };
    let mut main_lens = [0u8; MAIN_ELEMS];
    let mut len_lens = [0u8; LEN_ELEMS];
    let mut reps = [1usize; 3];
    let mut out: Vec<u8> = Vec::with_capacity(out_len);

    while out.len() < out_len {
        let block_type = r.read(3);
        let size = if r.read(1) == 1 { WINDOW } else { r.read(16) as usize };
        if size == 0 || out.len() + size > out_len {
            return Err(bad("LZX: block size is zero or runs past the end of the chunk"));
        }
        let end = out.len() + size;
        match block_type {
            1 | 2 => {
                let aligned = if block_type == 2 {
                    let mut al = [0u8; 8];
                    for l in al.iter_mut() {
                        *l = r.read(3) as u8;
                    }
                    Some(Huffman::new(&al, 7)?)
                } else {
                    None
                };
                read_lengths(&mut r, &mut main_lens[..256])?;
                read_lengths(&mut r, &mut main_lens[256..])?;
                read_lengths(&mut r, &mut len_lens)?;
                let main = Huffman::new(&main_lens, 16)?;
                let length_tree = Huffman::new(&len_lens, 16)?;
                while out.len() < end {
                    if r.overrun() {
                        return Err(bad("LZX: input ended early"));
                    }
                    let sym = r.decode(&main, 16)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                        continue;
                    }
                    let s = sym - 256;
                    let (header, slot) = (s & 7, s >> 3);
                    let len = if header == 7 { 9 + r.decode(&length_tree, 16)? as usize } else { header + MIN_MATCH };
                    let offset = match slot {
                        0 => reps[0],
                        1 | 2 => {
                            reps.swap(0, slot);
                            reps[0]
                        }
                        _ => {
                            let extra = EXTRA_BITS[slot] as u32;
                            let value = match &aligned {
                                Some(a) if extra >= 3 => {
                                    let verbatim = if extra > 3 { r.read(extra - 3) } else { 0 };
                                    (verbatim << 3) + r.decode(a, 7)? as u32
                                }
                                _ => r.read(extra),
                            };
                            // Formatted offsets carry a bias of 2 over the real distance.
                            let off = (BASE[slot] + value) as usize - 2;
                            reps = [off, reps[0], reps[1]];
                            off
                        }
                    };
                    if offset == 0 || offset > out.len() {
                        return Err(bad("LZX: match offset points before the start of the chunk"));
                    }
                    if len > end - out.len() {
                        return Err(bad("LZX: match runs past the end of the block"));
                    }
                    for _ in 0..len {
                        out.push(out[out.len() - offset]);
                    }
                }
            }
            3 => {
                // Pad to a 16-bit boundary; a stream already on a boundary gets a full 16 bits of padding.
                r.pos = if r.pos.is_multiple_of(16) { r.pos + 16 } else { (r.pos + 15) & !15 };
                let at = r.pos / 8;
                let header = input.get(at..at + 12).ok_or_else(|| bad("LZX: truncated uncompressed block header"))?;
                for (i, rep) in reps.iter_mut().enumerate() {
                    *rep = u32::from_le_bytes([header[i * 4], header[i * 4 + 1], header[i * 4 + 2], header[i * 4 + 3]]) as usize;
                }
                let raw = input.get(at + 12..at + 12 + size).ok_or_else(|| bad("LZX: truncated uncompressed block"))?;
                out.extend_from_slice(raw);
                r.pos = (at + 12 + size + (size & 1)) * 8;
            }
            t => return Err(bad(format!("LZX: invalid block type {t}"))),
        }
        if r.overrun() {
            return Err(bad("LZX: input ended early"));
        }
    }
    undo_e8(&mut out);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Writes bits MSB-first into little-endian 16-bit words.
    #[derive(Default)]
    struct Writer {
        /// Finished bytes (bit-stream words and raw byte runs, in stream order).
        out: Vec<u8>,
        /// Pending bits of the current bit-stream word group.
        bits: Vec<u8>,
    }

    impl Writer {
        fn put(&mut self, v: u32, n: u32) {
            for i in (0..n).rev() {
                self.bits.push(((v >> i) & 1) as u8);
            }
        }
        /// Flush pending bits as little-endian 16-bit words, zero-padded to a word boundary.
        fn pad_to_16(&mut self) {
            while !self.bits.len().is_multiple_of(16) {
                self.bits.push(0);
            }
            for c in self.bits.chunks(16) {
                self.out.extend_from_slice(&c.iter().fold(0u16, |w, &b| w << 1 | b as u16).to_le_bytes());
            }
            self.bits.clear();
        }
        /// Raw bytes (uncompressed block contents): plain bytes, not word-swapped.
        fn bytes(&mut self, b: &[u8]) {
            assert!(self.bits.is_empty(), "raw bytes must start on a flushed boundary");
            self.out.extend_from_slice(b);
        }
        fn finish(mut self) -> Vec<u8> {
            self.pad_to_16();
            self.out
        }
    }

    /// Canonical code assignment (independent of the decoder's table builder).
    fn codes(lens: &[u8]) -> Vec<(u32, u32)> {
        let mut out = vec![(0u32, 0u32); lens.len()];
        let mut code = 0u32;
        for len in 1..=16u32 {
            for (s, &l) in lens.iter().enumerate() {
                if l as u32 == len {
                    out[s] = (code, len);
                    code += 1;
                }
            }
            code <<= 1;
        }
        out
    }

    /// Encode `new` lengths relative to `prev` through a pretree whose 20 symbols all have 5-bit
    /// codes (so symbol `s` is the 5-bit value `s`), using zero runs and repeat runs where possible.
    fn put_lengths(w: &mut Writer, prev: &[u8], new: &[u8]) {
        for _ in 0..20 {
            w.put(5, 4);
        }
        let delta = |p: u8, n: u8| ((p as i32 - n as i32 + 17) % 17) as u32;
        let mut i = 0;
        while i < new.len() {
            let v = new[i];
            let run = new[i..].iter().take_while(|&&x| x == v).count();
            if v == 0 && run >= 20 {
                let n = run.min(51);
                w.put(18, 5);
                w.put(n as u32 - 20, 5);
                i += n;
            } else if v == 0 && run >= 4 {
                let n = run.min(19);
                w.put(17, 5);
                w.put(n as u32 - 4, 4);
                i += n;
            } else if v != 0 && run >= 4 {
                let n = run.min(5);
                w.put(19, 5);
                w.put(n as u32 - 4, 1);
                w.put(delta(prev[i], v), 5);
                i += n;
            } else {
                w.put(delta(prev[i], v), 5);
                i += 1;
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Item {
        Lit(u8),
        Match { off: usize, len: usize },
    }

    fn slot_for(formatted: u32) -> usize {
        (3..NUM_SLOTS).rev().find(|&s| BASE[s] <= formatted).unwrap()
    }

    /// Everything a block needs to be encoded: its type and code lengths.
    struct Block<'a> {
        aligned: bool,
        main: &'a [u8; MAIN_ELEMS],
        length: &'a [u8; LEN_ELEMS],
    }

    fn put_block(w: &mut Writer, b: &Block, items: &[Item], prev_main: &[u8; MAIN_ELEMS], prev_len: &[u8; LEN_ELEMS], reps: &mut [usize; 3]) {
        let size: usize = items.iter().map(|i| if let Item::Match { len, .. } = i { *len } else { 1 }).sum();
        w.put(if b.aligned { 2 } else { 1 }, 3);
        if size == WINDOW {
            w.put(1, 1);
        } else {
            w.put(0, 1);
            w.put(size as u32, 16);
        }
        if b.aligned {
            for _ in 0..8 {
                w.put(3, 3);
            }
        }
        put_lengths(w, &prev_main[..256], &b.main[..256]);
        put_lengths(w, &prev_main[256..], &b.main[256..]);
        put_lengths(w, prev_len, b.length);
        let (mc, lc) = (codes(b.main), codes(b.length));
        for it in items {
            match *it {
                Item::Lit(x) => {
                    let (c, l) = mc[x as usize];
                    assert!(l > 0, "literal without a code");
                    w.put(c, l);
                }
                Item::Match { off, len } => {
                    let header = if len < 9 { len - 2 } else { 7 };
                    let (slot, extra) = if off == reps[0] {
                        (0, 0)
                    } else if off == reps[1] {
                        reps.swap(0, 1);
                        (1, 0)
                    } else if off == reps[2] {
                        reps.swap(0, 2);
                        (2, 0)
                    } else {
                        let f = off as u32 + 2;
                        let s = slot_for(f);
                        *reps = [off, reps[0], reps[1]];
                        (s, f - BASE[s])
                    };
                    let (c, l) = mc[256 + (slot << 3 | header)];
                    assert!(l > 0);
                    w.put(c, l);
                    if header == 7 {
                        let (c, l) = lc[len - 9];
                        assert!(l > 0);
                        w.put(c, l);
                    }
                    if slot >= 3 {
                        let bits = EXTRA_BITS[slot] as u32;
                        if b.aligned && bits >= 3 {
                            w.put(extra >> 3, bits - 3);
                            w.put(extra & 7, 3); // aligned tree: 8 symbols of length 3, code = symbol
                        } else {
                            w.put(extra, bits);
                        }
                    }
                }
            }
        }
    }

    fn apply(items: &[Item], out: &mut Vec<u8>) {
        for it in items {
            match *it {
                Item::Lit(x) => out.push(x),
                Item::Match { off, len } => {
                    for _ in 0..len {
                        out.push(out[out.len() - off]);
                    }
                }
            }
        }
    }

    #[test]
    fn uncompressed_block_with_and_without_extra_padding() {
        // The 3-bit type and 1-bit size flag + 16-bit size end off a boundary (20 bits) -> pad to 32.
        let mut w = Writer::default();
        w.put(3, 3);
        w.put(0, 1);
        w.put(5, 16);
        w.pad_to_16();
        w.bytes(&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]); // R0 R1 R2
        w.bytes(b"hello");
        w.bytes(&[0]); // odd size: one pad byte
        assert_eq!(decompress(&w.finish(), 5).unwrap(), b"hello");

        // Full-window flag: 4 bits, so the header ends at bit 4 -> pad to 16 (no extra word).
        let mut w = Writer::default();
        w.put(3, 3);
        w.put(1, 1);
        w.pad_to_16();
        w.bytes(&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        let data: Vec<u8> = (0..WINDOW).map(|i| (i % 253) as u8).collect();
        w.bytes(&data);
        assert_eq!(decompress(&w.finish(), WINDOW).unwrap(), data);
        // Not covered: a header that ends exactly on a 16-bit boundary (the decoder then skips a full
        // 16 bits). That follows the LZX specification but has not been seen in real data.
    }

    #[test]
    fn verbatim_blocks_with_matches_repeats_and_length_tree() {
        let mut main = [0u8; MAIN_ELEMS];
        main.fill(9);
        let length = [8u8; LEN_ELEMS];
        let zero_main = [0u8; MAIN_ELEMS];
        let zero_len = [0u8; LEN_ELEMS];
        let mut items: Vec<Item> = b"hello hello world, hello again! ".iter().map(|&b| Item::Lit(b)).collect();
        items.push(Item::Match { off: 32, len: 5 }); // new offset (slot >= 3)
        items.push(Item::Match { off: 32, len: 6 }); // R0 repeat (slot 0)
        items.push(Item::Lit(b'!'));
        items.push(Item::Match { off: 32, len: 40 }); // long: uses the length tree
        items.push(Item::Match { off: 20, len: 3 }); // another new offset
        items.push(Item::Match { off: 32, len: 3 }); // now R1 (slot 1)
        items.push(Item::Match { off: 20, len: 2 }); // now R1 again after the swap
        items.push(Item::Match { off: 32, len: 257 }); // maximum length
        let mut expected = Vec::new();
        apply(&items, &mut expected);
        let mut w = Writer::default();
        let mut reps = [1usize; 3];
        put_block(&mut w, &Block { aligned: false, main: &main, length: &length }, &items, &zero_main, &zero_len, &mut reps);
        let bytes = w.finish();
        assert_eq!(decompress(&bytes, expected.len()).unwrap(), expected);
    }

    #[test]
    fn aligned_and_follow_on_blocks_use_previous_lengths_as_the_baseline() {
        let (mut main1, mut main2) = ([9u8; MAIN_ELEMS], [0u8; MAIN_ELEMS]);
        main1[300] = 8; // exercise non-run deltas
        main2[..256].fill(8); // second block: literals only, 8-bit codes (complete tree)
        let length1 = [8u8; LEN_ELEMS];
        let length2 = [0u8; LEN_ELEMS];
        let zero_main = [0u8; MAIN_ELEMS];
        let zero_len = [0u8; LEN_ELEMS];

        // A far offset in an aligned block (slot with >= 3 extra bits uses the aligned tree).
        let mut items1: Vec<Item> = (0..2000u32).map(|i| Item::Lit((i * 7 % 251) as u8)).collect();
        items1.push(Item::Match { off: 1500, len: 12 });
        items1.push(Item::Match { off: 700, len: 4 });
        items1.push(Item::Match { off: 5, len: 3 }); // small offset: < 3 extra bits
        let items2: Vec<Item> = b"second block, literals only".iter().map(|&b| Item::Lit(b)).collect();
        let mut expected = Vec::new();
        apply(&items1, &mut expected);
        apply(&items2, &mut expected);

        let mut w = Writer::default();
        let mut reps = [1usize; 3];
        put_block(&mut w, &Block { aligned: true, main: &main1, length: &length1 }, &items1, &zero_main, &zero_len, &mut reps);
        put_block(&mut w, &Block { aligned: false, main: &main2, length: &length2 }, &items2, &main1, &length1, &mut reps);
        assert_eq!(decompress(&w.finish(), expected.len()).unwrap(), expected);
    }

    #[test]
    fn runs_of_zero_lengths_and_repeats_roundtrip() {
        // A 10-entry hole among the literal lengths (pretree symbol 17), a 240-entry zero tail
        // (symbol 18) and long runs of equal lengths (symbol 19).
        let mut main = [0u8; MAIN_ELEMS];
        main[..256].fill(8);
        main[50..60].fill(0);
        let length = [0u8; LEN_ELEMS];
        let zero_main = [0u8; MAIN_ELEMS];
        let zero_len = [0u8; LEN_ELEMS];
        let expected: Vec<u8> = (0..=255u8).filter(|b| !(50..60).contains(b)).collect();
        let items: Vec<Item> = expected.iter().map(|&b| Item::Lit(b)).collect();
        let mut w = Writer::default();
        put_block(&mut w, &Block { aligned: false, main: &main, length: &length }, &items, &zero_main, &zero_len, &mut [1; 3]);
        assert_eq!(decompress(&w.finish(), expected.len()).unwrap(), expected);
    }

    #[test]
    fn e8_translation_is_undone() {
        // CALL at offset 3 with absolute target 0x1000 -> relative 0x1000 - 3. Bytes after it are padding
        // (the last 10 bytes of a chunk are never translated).
        let mut d = vec![0u8; 40];
        d[3] = 0xE8;
        d[4..8].copy_from_slice(&0x1000i32.to_le_bytes());
        undo_e8(&mut d);
        assert_eq!(i32::from_le_bytes([d[4], d[5], d[6], d[7]]), 0x1000 - 3);
        // A value outside the translated range is left alone.
        let mut d = vec![0u8; 40];
        d[0] = 0xE8;
        d[1..5].copy_from_slice(&12_000_000i32.to_le_bytes());
        undo_e8(&mut d);
        assert_eq!(i32::from_le_bytes([d[1], d[2], d[3], d[4]]), 12_000_000);
        // A negative absolute value >= -position gets the file size added back.
        let mut d = vec![0u8; 40];
        d[5] = 0xE8;
        d[6..10].copy_from_slice(&(-3i32).to_le_bytes());
        undo_e8(&mut d);
        assert_eq!(i32::from_le_bytes([d[6], d[7], d[8], d[9]]), -3 + 12_000_000);
        // E8 within the last 10 bytes is untouched.
        let mut d = vec![0u8; 20];
        d[15] = 0xE8;
        d[16..20].copy_from_slice(&5i32.to_le_bytes());
        undo_e8(&mut d);
        assert_eq!(i32::from_le_bytes([d[16], d[17], d[18], d[19]]), 5);
    }

    #[test]
    fn corrupt_input_is_an_error_not_garbage() {
        assert!(decompress(&[0xFF; 64], 100).is_err()); // block type 7
        assert!(decompress(&[], 100).is_err()); // nothing to read: zero bits -> block type 0
        // Size larger than the chunk.
        let mut w = Writer::default();
        w.put(1, 3);
        w.put(0, 1);
        w.put(500, 16);
        assert!(decompress(&w.finish(), 100).is_err());
    }
}
