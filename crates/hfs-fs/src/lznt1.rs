//! LZNT1, the compression used by NTFS-compressed files (`flags & 0x0001`).
//!
//! The input is a series of chunks, each decoding to at most 4096 bytes. A chunk starts with a
//! 16-bit header: bits 0-11 hold the chunk's data length minus one, bit 15 says whether it is
//! compressed. A header of zero ends the stream. In a compressed chunk, a flag byte describes the
//! next eight items (low bit first): 0 = literal byte, 1 = two-byte match token whose
//! offset/length split depends on how many bytes of the chunk have been produced so far.

use std::io;

const CHUNK_OUT: usize = 4096;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Decompress `input`, returning at most `limit` bytes.
pub fn decompress(input: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(limit);
    let mut pos = 0;
    while pos + 2 <= input.len() && out.len() < limit {
        let header = u16::from_le_bytes([input[pos], input[pos + 1]]);
        if header == 0 {
            break;
        }
        pos += 2;
        let data_len = (header & 0x0FFF) as usize + 1;
        if pos + data_len > input.len() {
            return Err(bad("LZNT1: chunk runs past the end of the data"));
        }
        let chunk = &input[pos..pos + data_len];
        pos += data_len;
        if header & 0x8000 == 0 {
            out.extend_from_slice(chunk);
            continue;
        }
        let start = out.len();
        let mut i = 0;
        'chunk: while i < chunk.len() {
            let flags = chunk[i];
            i += 1;
            for bit in 0..8 {
                if i >= chunk.len() {
                    break 'chunk;
                }
                if flags >> bit & 1 == 0 {
                    out.push(chunk[i]);
                    i += 1;
                } else {
                    if i + 2 > chunk.len() {
                        return Err(bad("LZNT1: truncated match token"));
                    }
                    let token = u16::from_le_bytes([chunk[i], chunk[i + 1]]) as usize;
                    i += 2;
                    let done = out.len() - start;
                    if done == 0 {
                        return Err(bad("LZNT1: match at the start of a chunk"));
                    }
                    // The number of offset bits grows with the position: 4 up to 16 bytes, then one more per doubling.
                    let mut lg = 0;
                    let mut t = done - 1;
                    while t >= 0x10 {
                        t >>= 1;
                        lg += 1;
                    }
                    let len = (token & (0x0FFF >> lg)) + 3;
                    let off = (token >> (12 - lg)) + 1;
                    if off > done {
                        return Err(bad("LZNT1: match offset points before the start of the chunk"));
                    }
                    for _ in 0..len {
                        out.push(out[out.len() - off]);
                    }
                }
                if out.len() - start > CHUNK_OUT {
                    return Err(bad("LZNT1: chunk decodes to more than 4096 bytes"));
                }
            }
        }
    }
    out.truncate(limit);
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Test-only greedy compressor producing the same token layout the decoder expects.
    fn compress_chunk(data: &[u8]) -> Option<Vec<u8>> {
        let mut body: Vec<u8> = Vec::new();
        let (mut i, mut flags_at, mut bit) = (0usize, usize::MAX, 8);
        while i < data.len() {
            if bit == 8 {
                flags_at = body.len();
                body.push(0);
                bit = 0;
            }
            let mut lg = 0;
            let mut t = i.saturating_sub(1);
            while t >= 0x10 {
                t >>= 1;
                lg += 1;
            }
            let max_len = (0x0FFF >> lg) + 3;
            let max_off = 1usize << (4 + lg); // displacement bits grow as the chunk fills
            let (mut best_len, mut best_off) = (0, 0);
            for off in 1..=i.min(max_off) {
                let mut l = 0;
                while i + l < data.len() && l < max_len && data[i + l] == data[i + l - off] {
                    l += 1;
                }
                if l > best_len {
                    (best_len, best_off) = (l, off);
                }
            }
            if best_len >= 3 {
                body[flags_at] |= 1 << bit;
                let token = ((best_off - 1) << (12 - lg)) | (best_len - 3);
                body.extend_from_slice(&(token as u16).to_le_bytes());
                i += best_len;
            } else {
                body.push(data[i]);
                i += 1;
            }
            bit += 1;
        }
        (body.len() < data.len()).then_some(body)
    }

    /// Compress `data` (any length) into LZNT1 chunks, storing chunks that do not shrink.
    pub(crate) fn compress(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in data.chunks(CHUNK_OUT) {
            match compress_chunk(chunk) {
                Some(body) => {
                    out.extend_from_slice(&((0xB000 | (body.len() - 1)) as u16).to_le_bytes());
                    out.extend_from_slice(&body);
                }
                None => {
                    out.extend_from_slice(&((0x3000 | (chunk.len() - 1)) as u16).to_le_bytes());
                    out.extend_from_slice(chunk);
                }
            }
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn hand_built_chunk_with_a_match() {
        // "abc" as literals, then one match (offset 3, length 9): token = (3-1) << 12 | (9-3) = 0x2006.
        // Flag byte 0b00001000 marks the fourth item as a match. Data length 6 -> header 0xB005.
        let input = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
        assert_eq!(decompress(&input, 4096).unwrap(), b"abcabcabcabc");
    }

    #[test]
    fn stored_chunk_and_terminator() {
        let mut input = vec![0x03, 0x30]; // stored, data length 4
        input.extend_from_slice(b"wxyz");
        input.extend_from_slice(&[0, 0, 0x99, 0x99]); // terminator, then junk that must be ignored
        assert_eq!(decompress(&input, 4096).unwrap(), b"wxyz");
    }

    #[test]
    fn limit_truncates_output() {
        let input = [0x05, 0xB0, 0x08, b'a', b'b', b'c', 0x06, 0x20];
        assert_eq!(decompress(&input, 5).unwrap(), b"abcab");
    }

    #[test]
    fn offset_bits_grow_with_position() {
        // Random-ish prefix longer than 16 bytes forces the 5-bit-offset split, then far matches.
        let mut data: Vec<u8> = (0..300u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let copy = data[40..140].to_vec();
        data.extend_from_slice(&copy);
        data.extend_from_slice(&copy[10..60]);
        let packed = compress(&data);
        assert!(packed.len() < data.len());
        assert_eq!(decompress(&packed, data.len()).unwrap(), data);
    }

    #[test]
    fn multi_chunk_roundtrip_with_incompressible_chunk() {
        let mut x = 0x2468_ACE1u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 7) as u8
            })
            .collect();
        let text: Vec<u8> = b"the quick brown fox ".iter().cycle().take(4096).copied().collect();
        let tail: Vec<u8> = b"short tail, ".iter().cycle().take(1000).copied().collect();
        let data = [noise, text, tail].concat();
        assert_eq!(decompress(&compress(&data), data.len()).unwrap(), data);
    }

    #[test]
    fn corrupt_input_is_an_error() {
        assert!(decompress(&[0x05, 0xB0, 0x08, b'a'], 100).is_err()); // chunk longer than the data
        assert!(decompress(&[0x03, 0xB0, 0x01, 0x00, 0x00, 0x00], 100).is_err()); // match with nothing to copy
        // Literal 'a', then a match with offset 5 when only one byte has been produced:
        // flags 0b10, token (5-1) << 12 | 0 = 0x4000, data length 4 -> header 0xB003.
        assert!(decompress(&[0x03, 0xB0, 0x02, b'a', 0x00, 0x40], 100).is_err());
    }
}
