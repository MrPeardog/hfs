//! Canonical Huffman decoding shared by the XPRESS and LZX decoders.
//!
//! Codes are assigned in order of increasing length and, within a length, increasing symbol value.
//! Incomplete trees are accepted (decoding an unassigned code fails); over-subscribed trees are not.

use std::io;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub(crate) struct Huffman {
    max_len: usize,
    count: Vec<u32>,
    first: Vec<u32>,
    offset: Vec<u32>,
    /// Symbols sorted by (length, value).
    symbols: Vec<u16>,
}

impl Huffman {
    pub(crate) fn new(lengths: &[u8], max_len: usize) -> io::Result<Self> {
        let mut count = vec![0u32; max_len + 1];
        for &l in lengths {
            if l as usize > max_len {
                return Err(bad("Huffman code length exceeds the maximum"));
            }
            count[l as usize] += 1;
        }
        count[0] = 0;
        let mut first = vec![0u32; max_len + 1];
        let mut offset = vec![0u32; max_len + 1];
        let (mut code, mut idx) = (0u32, 0u32);
        for len in 1..=max_len {
            code = (code + count[len - 1]) << 1;
            first[len] = code;
            offset[len] = idx;
            idx += count[len];
            if code + count[len] > 1 << len {
                return Err(bad("over-subscribed Huffman table"));
            }
        }
        let mut symbols = vec![0u16; idx as usize];
        let mut next = offset.clone();
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[next[l as usize] as usize] = sym as u16;
                next[l as usize] += 1;
            }
        }
        Ok(Self { max_len, count, first, offset, symbols })
    }

    /// True when no symbol has a code.
    pub(crate) fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Decode one symbol from `peek`, the next `max_len` bits of the stream (first bit most significant).
    /// Returns the symbol and how many bits it used.
    pub(crate) fn decode(&self, peek: u32) -> Option<(u16, u32)> {
        for len in 1..=self.max_len {
            let code = peek >> (self.max_len - len);
            let c = self.count[len];
            if c > 0 && code >= self.first[len] && code - self.first[len] < c {
                let i = self.offset[len] as usize + (code - self.first[len]) as usize;
                return Some((self.symbols[i], len as u32));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_codes_follow_length_then_symbol() {
        // Lengths: A=2, B=1, C=3, D=3 -> B=0, A=10, C=110, D=111
        let h = Huffman::new(&[2, 1, 3, 3], 3).unwrap();
        assert_eq!(h.decode(0b000), Some((1, 1)));
        assert_eq!(h.decode(0b101), Some((0, 2)));
        assert_eq!(h.decode(0b110), Some((2, 3)));
        assert_eq!(h.decode(0b111), Some((3, 3)));
    }

    #[test]
    fn incomplete_and_empty_tables_are_accepted_but_oversubscribed_are_not() {
        let single = Huffman::new(&[0, 1, 0], 3).unwrap();
        assert_eq!(single.decode(0b000), Some((1, 1)));
        assert_eq!(single.decode(0b100), None); // unassigned code
        assert!(Huffman::new(&[0, 0, 0], 3).unwrap().is_empty());
        assert!(Huffman::new(&[1, 1, 1], 3).is_err());
        assert!(Huffman::new(&[4], 3).is_err());
    }
}
