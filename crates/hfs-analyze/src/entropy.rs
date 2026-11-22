//! Entropy test: does this data look like it is encrypted?
//!
//! Strong encryption (and a good random number generator) produces bytes that are statistically uniform. Ordinary
//! files are not, and neither is compressed data, although compressed data comes close on a single number. So the
//! test reports several independent measures, in the manner of the classic `ent` program, plus a per-block view:
//!
//! * **Shannon entropy** in bits per byte (8.0 is perfectly uniform);
//! * **chi-square** of the byte histogram against uniform, with its p-value (random data gives any p-value from
//!   0 to 1 with equal probability; compressed data and text give p near 0);
//! * **serial correlation** between each byte and the next (about 0 for random data);
//! * **Monte Carlo pi**: byte triples as points in a square, the share inside the circle estimating pi;
//! * **per-block entropy** over 64 KiB blocks: encryption is uniform from the first block to the last, a
//!   compressed or structured file is not, and a partly encrypted file shows as a share of random blocks.
//!
//! A verdict is only a pointer for the examiner. Nothing here can prove encryption (a wiped file or a random
//! generator's output looks the same), and an encrypted payload inside a recognised container format (an encrypted
//! ZIP, a PDF) is reported as that format.

use std::fmt;
use std::io;

use crate::sigs;

/// Block size of the per-block view.
pub const BLOCK: usize = 64 * 1024;
/// Entropy of a 64 KiB block of random bytes is about 7.9972; this is the line below which a block does not count
/// as random-looking.
pub const RANDOM_BLOCK_ENTROPY: f64 = 7.99;
/// Below this many bytes the statistics say too little to judge.
pub const MIN_BYTES: u64 = 4096;
/// Number of bins in the stored profile.
pub const PROFILE_BINS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Too short for the tests to mean anything.
    TooSmall,
    /// Empty or all zeros.
    Blank,
    /// Entropy is low or moderate: ordinary structured data or text.
    Structured,
    /// High entropy in a recognised file format: compressed data is normal there.
    KnownFormat,
    /// High entropy, no recognised format, but not uniform: probably compressed, or only partly random.
    HighNotUniform,
    /// Uniform from end to end, no recognised format: consistent with encryption. Well-compressed data without a
    /// recognisable header and plain random data give the same result, so this is a pointer, not a finding.
    LooksEncrypted,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::TooSmall => "Too small to judge",
            Verdict::Blank => "Blank",
            Verdict::Structured => "Structured data",
            Verdict::KnownFormat => "High entropy, known format",
            Verdict::HighNotUniform => "High entropy, not uniform",
            Verdict::LooksEncrypted => "Possible encryption",
        }
    }

    /// Stable short word for databases and CSV.
    pub fn key(self) -> &'static str {
        match self {
            Verdict::TooSmall => "too-small",
            Verdict::Blank => "blank",
            Verdict::Structured => "structured",
            Verdict::KnownFormat => "known-format",
            Verdict::HighNotUniform => "not-uniform",
            Verdict::LooksEncrypted => "encrypted",
        }
    }

    pub fn from_key(k: &str) -> Option<Self> {
        [Verdict::TooSmall, Verdict::Blank, Verdict::Structured, Verdict::KnownFormat, Verdict::HighNotUniform, Verdict::LooksEncrypted].into_iter().find(|v| v.key() == k)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How much the statistics can be trusted, which depends on how much data there was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Under 64 KiB: random-looking small compressed files are common.
    Low,
    /// 64 KiB to 1 MiB.
    Medium,
    /// 1 MiB or more, in 16 or more whole blocks.
    High,
}

impl Confidence {
    pub fn key(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }

    pub fn from_key(k: &str) -> Option<Self> {
        [Confidence::Low, Confidence::Medium, Confidence::High].into_iter().find(|c| c.key() == k)
    }

    fn of(bytes: u64, blocks: usize) -> Self {
        if bytes >= 1 << 20 && blocks >= 16 {
            Confidence::High
        } else if bytes >= 64 * 1024 {
            Confidence::Medium
        } else {
            Confidence::Low
        }
    }
}

#[derive(Debug, Clone)]
pub struct EntropyReport {
    pub bytes: u64,
    /// Bits per byte, 0 to 8.
    pub entropy: f64,
    pub chi_square: f64,
    /// Probability that uniform random data would give a chi-square at least this large.
    pub chi_p: f64,
    /// Correlation of each byte with the next; about 0 for random data.
    pub serial_correlation: f64,
    /// Monte Carlo estimate of pi and its error in percent (`None` when there is too little data).
    pub pi_estimate: Option<f64>,
    pub pi_error_percent: Option<f64>,
    pub mean: f64,
    /// Whole 64 KiB blocks examined, and how many of them looked random.
    pub blocks: usize,
    pub random_blocks: usize,
    /// Entropy of the data split into [`PROFILE_BINS`] equal parts (each part's average block entropy), for drawing.
    pub profile: Vec<f32>,
    /// The recognised file format, if the first bytes match one.
    pub format: Option<&'static str>,
    pub verdict: Verdict,
    pub confidence: Confidence,
    /// Plain-language observations behind the verdict.
    pub notes: Vec<String>,
}

impl EntropyReport {
    /// Share of examined blocks that looked random, 0 to 100 (0 when there was no whole block).
    pub fn random_block_percent(&self) -> f64 {
        if self.blocks == 0 {
            0.0
        } else {
            self.random_blocks as f64 * 100.0 / self.blocks as f64
        }
    }
}

/// Upper-tail probability of a chi-square value with `k` degrees of freedom (Wilson-Hilferty normal approximation,
/// accurate to a few thousandths for k = 255).
pub fn chi_square_p(chi: f64, k: f64) -> f64 {
    let t = (chi / k).cbrt();
    let mu = 1.0 - 2.0 / (9.0 * k);
    let sd = (2.0 / (9.0 * k)).sqrt();
    0.5 * erfc((t - mu) / sd / std::f64::consts::SQRT_2)
}

/// Complementary error function (Numerical Recipes' Chebyshev fit, relative error below 1.2e-7).
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t * (-z * z - 1.26551223 + t * (1.00002368 + t * (0.37409196 + t * (0.09678418 + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277))))))))).exp();
    if x >= 0.0 {
        r
    } else {
        2.0 - r
    }
}

fn entropy_of(hist: &[u64; 256], n: u64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    let e: f64 = hist.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n).map(|p| -p * p.log2()).sum();
    if e <= 0.0 {
        0.0 // not -0.0, which would print as "-0.0000"
    } else {
        e
    }
}

/// Feed bytes with `io::Write` (or [`EntropyTester::update`]), then call [`EntropyTester::finish`].
pub struct EntropyTester {
    hist: Box<[u64; 256]>,
    size: u64,
    head: Vec<u8>,
    // current block
    block_hist: Box<[u64; 256]>,
    block_fill: usize,
    block_entropy: Vec<f32>,
    // serial correlation (sums as in `ent`)
    first: Option<u8>,
    last: u8,
    sum_xy: f64,
    sum_x: f64,
    sum_x2: f64,
    // Monte Carlo pi
    mc: [u8; 6],
    mc_fill: usize,
    mc_in: u64,
    mc_total: u64,
}

impl Default for EntropyTester {
    fn default() -> Self {
        Self::new()
    }
}

impl EntropyTester {
    pub fn new() -> Self {
        Self {
            hist: Box::new([0; 256]),
            size: 0,
            head: Vec::new(),
            block_hist: Box::new([0; 256]),
            block_fill: 0,
            block_entropy: Vec::new(),
            first: None,
            last: 0,
            sum_xy: 0.0,
            sum_x: 0.0,
            sum_x2: 0.0,
            mc: [0; 6],
            mc_fill: 0,
            mc_in: 0,
            mc_total: 0,
        }
    }

    pub fn update(&mut self, buf: &[u8]) {
        if self.head.len() < 4096 {
            let take = (4096 - self.head.len()).min(buf.len());
            self.head.extend_from_slice(&buf[..take]);
        }
        for &b in buf {
            self.hist[b as usize] += 1;
            self.block_hist[b as usize] += 1;
            self.block_fill += 1;
            if self.block_fill == BLOCK {
                self.block_entropy.push(entropy_of(&self.block_hist, BLOCK as u64) as f32);
                self.block_hist.fill(0);
                self.block_fill = 0;
            }
            // serial correlation
            let x = b as f64;
            match self.first {
                None => self.first = Some(b),
                Some(_) => self.sum_xy += self.last as f64 * x,
            }
            self.sum_x += x;
            self.sum_x2 += x * x;
            self.last = b;
            // Monte Carlo pi from 3 + 3 bytes
            self.mc[self.mc_fill] = b;
            self.mc_fill += 1;
            if self.mc_fill == 6 {
                let coord = |a: u8, b: u8, c: u8| ((a as u32) << 16 | (b as u32) << 8 | c as u32) as f64;
                let (px, py) = (coord(self.mc[0], self.mc[1], self.mc[2]), coord(self.mc[3], self.mc[4], self.mc[5]));
                let r = 16_777_215.0_f64;
                if px * px + py * py <= r * r {
                    self.mc_in += 1;
                }
                self.mc_total += 1;
                self.mc_fill = 0;
            }
        }
        self.size += buf.len() as u64;
    }

    pub fn finish(self) -> EntropyReport {
        let n = self.size;
        let nf = n as f64;
        let entropy = entropy_of(&self.hist, n);
        let (mut chi, mut mean) = (0.0, 0.0);
        if n > 0 {
            let exp = nf / 256.0;
            chi = self.hist.iter().map(|&c| (c as f64 - exp).powi(2) / exp).sum();
            mean = self.hist.iter().enumerate().map(|(i, &c)| i as f64 * c as f64).sum::<f64>() / nf;
        }
        let chi_p = if n > 0 { chi_square_p(chi, 255.0) } else { 1.0 };
        // Serial correlation as the `ent` program computes it (the data is treated as circular).
        let serial_correlation = if n > 1 {
            let first = self.first.unwrap_or(0) as f64;
            let sum_xy = self.sum_xy + self.last as f64 * first;
            let num = nf * sum_xy - self.sum_x * self.sum_x;
            let den = nf * self.sum_x2 - self.sum_x * self.sum_x;
            if den == 0.0 {
                0.0
            } else {
                num / den
            }
        } else {
            0.0
        };
        let (pi_estimate, pi_error_percent) = if self.mc_total >= 1000 {
            let pi = 4.0 * self.mc_in as f64 / self.mc_total as f64;
            (Some(pi), Some((pi - std::f64::consts::PI).abs() / std::f64::consts::PI * 100.0))
        } else {
            (None, None)
        };

        let blocks = self.block_entropy.len();
        let random_blocks = self.block_entropy.iter().filter(|&&e| e as f64 >= RANDOM_BLOCK_ENTROPY).count();
        // The profile: average block entropy in equal parts; a file shorter than a block gets its single value.
        let mut block_values: Vec<f32> = self.block_entropy.clone();
        if self.block_fill >= 4096 || blocks == 0 {
            block_values.push(entropy_of(&self.block_hist, self.block_fill as u64) as f32);
        }
        let profile: Vec<f32> = if block_values.is_empty() {
            Vec::new()
        } else {
            let bins = PROFILE_BINS.min(block_values.len());
            (0..bins)
                .map(|b| {
                    let (lo, hi) = (b * block_values.len() / bins, ((b + 1) * block_values.len() / bins).max(b * block_values.len() / bins + 1));
                    block_values[lo..hi].iter().sum::<f32>() / (hi - lo) as f32
                })
                .collect()
        };
        let all_zero = n > 0 && self.hist[0] == n;
        let format = sigs::detect(&self.head).map(|s| s.name);

        let mut report = EntropyReport {
            bytes: n,
            entropy,
            chi_square: chi,
            chi_p,
            serial_correlation,
            pi_estimate,
            pi_error_percent,
            mean,
            blocks,
            random_blocks,
            profile,
            format,
            verdict: Verdict::Structured,
            confidence: Confidence::of(n, blocks),
            notes: Vec::new(),
        };
        report.verdict = judge(&mut report, all_zero);
        report
    }
}

impl io::Write for EntropyTester {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn judge(r: &mut EntropyReport, all_zero: bool) -> Verdict {
    if r.bytes == 0 || all_zero {
        r.notes.push(if r.bytes == 0 { "The data is empty.".into() } else { "Every byte is zero.".into() });
        return Verdict::Blank;
    }
    if r.bytes < MIN_BYTES {
        r.notes.push(format!("Only {} bytes: too few for the statistics to mean anything (at least {MIN_BYTES} are needed).", r.bytes));
        return Verdict::TooSmall;
    }
    let n = r.bytes as f64;
    // Uniform data: chi-square p-value away from both extremes, serial correlation within a few standard errors of 0,
    // and (for data of some size) a pi estimate close to the true value.
    let chi_ok = (0.001..=0.999).contains(&r.chi_p);
    let serial_ok = r.serial_correlation.abs() <= 4.0 / n.sqrt() + 0.001;
    let pi_ok = r.pi_error_percent.is_none_or(|e| e < 1.0 || r.bytes < 256 * 1024);
    let blocks_ok = r.blocks == 0 || r.random_block_percent() >= 95.0;
    if r.entropy >= 7.0 {
        r.notes.push(format!("Entropy {:.4} bits per byte (8 is perfectly uniform).", r.entropy));
        r.notes.push(if chi_ok { format!("Byte counts are as even as random data's (chi-square p = {:.3}).", r.chi_p) } else { format!("Byte counts are not even enough for random data (chi-square p = {:.4}); compressed data and text do this.", r.chi_p) });
        r.notes.push(if serial_ok { "Neighbouring bytes are uncorrelated.".into() } else { format!("Neighbouring bytes are correlated (r = {:.4}).", r.serial_correlation) });
        if let Some(e) = r.pi_error_percent {
            r.notes.push(format!("Monte Carlo pi {:.5} ({:.3}% off).", r.pi_estimate.unwrap_or(0.0), e));
        }
        if r.blocks > 0 {
            r.notes.push(format!("{} of {} whole 64 KiB blocks ({:.1}%) look random.", r.random_blocks, r.blocks, r.random_block_percent()));
        }
        if r.bytes.is_multiple_of(512) {
            r.notes.push(format!("The size is a whole number of 512-byte sectors{}; disk-encryption containers are sized that way.", if r.bytes.is_multiple_of(1 << 20) { " and of MiB" } else { "" }));
        }
    } else {
        r.notes.push(format!("Entropy {:.2} bits per byte: ordinary structured data or text, not random.", r.entropy));
        return Verdict::Structured;
    }
    if r.entropy < 7.5 {
        return Verdict::Structured;
    }
    if let Some(f) = r.format {
        r.notes.push(format!("It starts like a {f}; high entropy is normal for that, so this alone is no sign of encryption (an encrypted payload inside such a file cannot be told apart this way)."));
        return Verdict::KnownFormat;
    }
    r.notes.push("No known file signature at the start.".into());
    if chi_ok && serial_ok && pi_ok && blocks_ok {
        r.notes.push("Well-compressed data with no recognisable header, and plain random data, give the same result: this is a pointer, not proof.".into());
        if r.confidence == Confidence::Low {
            r.notes.push(format!("Only {} bytes: small compressed files often pass these tests, so treat this as weak.", r.bytes));
        }
        Verdict::LooksEncrypted
    } else {
        Verdict::HighNotUniform
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Uniform bytes: SHA-256 in counter mode (a stand-in for ciphertext).
    fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 32);
        let mut ctr = 0u64;
        while out.len() < n {
            let mut h = Sha256::new();
            h.update(seed.to_le_bytes());
            h.update(ctr.to_le_bytes());
            out.extend_from_slice(&h.finalize());
            ctr += 1;
        }
        out.truncate(n);
        out
    }

    fn test(data: &[u8]) -> EntropyReport {
        let mut t = EntropyTester::new();
        // Odd-sized pieces: the result must not depend on how the data arrives.
        for c in data.chunks(7919) {
            t.update(c);
        }
        t.finish()
    }

    #[test]
    fn random_data_looks_encrypted() {
        let r = test(&random_bytes(4 << 20, 1));
        assert_eq!(r.verdict, Verdict::LooksEncrypted, "{r:?}");
        assert!(r.entropy > 7.9999, "{}", r.entropy);
        assert!((0.001..0.999).contains(&r.chi_p));
        assert!(r.serial_correlation.abs() < 0.005);
        assert!(r.pi_error_percent.unwrap() < 0.5);
        assert_eq!((r.blocks, r.random_blocks), (64, 64));
        assert_eq!(r.profile.len(), PROFILE_BINS);
        assert!(r.profile.iter().all(|&e| e > 7.99));
    }

    #[test]
    fn many_random_files_are_nearly_all_judged_random() {
        // The chi-square window rejects about 0.2% of truly random data; with 60 files expect none or one.
        let bad = (0..60u64).filter(|s| test(&random_bytes(300_000, 100 + s)).verdict != Verdict::LooksEncrypted).count();
        assert!(bad <= 2, "{bad} of 60 random samples were not recognised");
    }

    #[test]
    fn text_is_structured() {
        let text: Vec<u8> = "The quick brown fox jumps over the lazy dog. ".repeat(20_000).into_bytes();
        let r = test(&text);
        assert_eq!(r.verdict, Verdict::Structured);
        assert!(r.entropy < 5.0);
    }

    #[test]
    fn a_recognised_format_with_random_content_is_not_flagged() {
        let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
        data.extend(random_bytes(1 << 20, 2));
        let r = test(&data);
        assert_eq!(r.verdict, Verdict::KnownFormat);
        assert_eq!(r.format, Some("PNG image"));
    }

    #[test]
    fn uneven_high_entropy_is_not_called_encrypted() {
        // Random bytes drawn from only 200 of the 256 values: entropy about 7.64, chi-square hopeless.
        let data: Vec<u8> = random_bytes(1 << 20, 3).into_iter().map(|b| b % 200).collect();
        let r = test(&data);
        assert!(r.entropy > 7.5 && r.entropy < 7.7, "{}", r.entropy);
        assert_eq!(r.verdict, Verdict::HighNotUniform);
    }

    #[test]
    fn half_random_data_is_not_uniform_end_to_end() {
        let mut data = random_bytes(1 << 20, 4);
        data[1 << 19..].fill(0x41);
        let r = test(&data);
        assert_eq!(r.blocks, 16);
        assert_eq!(r.random_blocks, 8);
        assert_ne!(r.verdict, Verdict::LooksEncrypted);
        // The profile shows where: random in the first half, flat after.
        assert!(r.profile[0] > 7.99 && *r.profile.last().unwrap() < 0.1);
    }

    #[test]
    fn small_blank_and_empty_inputs_are_labelled() {
        assert_eq!(test(&[]).verdict, Verdict::Blank);
        assert_eq!(test(&vec![0u8; 100_000]).verdict, Verdict::Blank);
        assert_eq!(test(&random_bytes(1000, 5)).verdict, Verdict::TooSmall);
    }

    #[test]
    fn chi_square_p_matches_exact_values() {
        // Exact upper tails for 255 degrees of freedom (regularised incomplete gamma, computed independently).
        for (chi, want) in [(255.0, 0.48822), (284.8, 0.09669), (320.0, 0.00353), (220.0, 0.94488), (200.0, 0.99543)] {
            let got = chi_square_p(chi, 255.0);
            assert!((got - want).abs() < 0.003, "chi {chi}: got {got}, want {want}");
        }
    }

    #[test]
    fn confidence_follows_the_amount_of_data() {
        assert_eq!(test(&random_bytes(8000, 6)).confidence, Confidence::Low);
        assert_eq!(test(&random_bytes(200_000, 6)).confidence, Confidence::Medium);
        assert_eq!(test(&random_bytes(4 << 20, 6)).confidence, Confidence::High);
        assert_eq!(Confidence::from_key("medium"), Some(Confidence::Medium));
    }

    #[test]
    fn verdict_keys_round_trip() {
        for v in [Verdict::TooSmall, Verdict::Blank, Verdict::Structured, Verdict::KnownFormat, Verdict::HighNotUniform, Verdict::LooksEncrypted] {
            assert_eq!(Verdict::from_key(v.key()), Some(v));
        }
    }
}
