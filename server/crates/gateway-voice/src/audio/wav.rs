//! Uncompressed audio in WAV chunks.

use std::time::Duration;

use super::{RawAudio, SAMPLE_RATES};

const PCM: u16 = 1;
const FLOAT: u16 = 3;
const A_LAW: u16 = 6;
const MU_LAW: u16 = 7;
/// The real format is in the first two bytes of a GUID, and these are its other bytes.
const EXTENSIBLE: u16 = 0xFFFE;
const GUID_END: [u8; 14] = *b"\0\0\0\0\x10\0\x80\0\0\xAA\0\x38\x9B\x71";

#[derive(Debug, Clone, Default)]
pub(super) struct Wav {
    header: Vec<u8>,
    skip: u64,
    seen_riff: bool,
    format: Option<RawAudio>,
    is_broken: bool,
    /// Bytes left in the `data` chunk, or `None` outside it.
    data_left: Option<u64>,
    data_bytes: u64,
    /// A byte that fills a chunk of odd length must come next.
    padding: bool,
}

impl Wav {
    pub(super) fn push(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && !self.is_broken {
            if let Some(left) = self.data_left {
                let taken = left.min(chunk.len() as u64);
                self.data_bytes += taken;
                self.data_left = (left > taken).then_some(left - taken);
                chunk = &chunk[taken as usize..];
                continue;
            }
            if self.skip > 0 {
                let taken = self.skip.min(chunk.len() as u64);
                self.skip -= taken;
                chunk = &chunk[taken as usize..];
                continue;
            }
            let byte = chunk[0];
            chunk = &chunk[1..];
            if std::mem::take(&mut self.padding) {
                // Some writers and decoders do not know this byte. Then the next chunk starts here.
                self.is_broken = byte != 0;
                continue;
            }
            self.header.push(byte);
            self.parse_header();
        }
    }

    fn parse_header(&mut self) {
        let header = &self.header;
        if !self.seen_riff {
            if header.len() == 12 {
                self.is_broken = &header[..4] != b"RIFF" || &header[8..12] != b"WAVE";
                self.seen_riff = true;
                self.header.clear();
            }
            return;
        }
        if header.len() < 8 {
            return;
        }
        let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        match &header[..4] {
            b"fmt " => {
                // A decoder uses the first or the last of two formats.
                if self.format.is_some() || !(16..=1_024).contains(&size) {
                    self.is_broken = true;
                } else if header.len() == 8 + size as usize {
                    self.format = format(&header[8..]);
                    self.is_broken = self.format.is_none();
                    self.skip = u64::from(size % 2);
                    self.header.clear();
                }
            }
            b"data" => {
                self.is_broken = self.format.is_none();
                // A streaming encoder writes 0 or the maximum because it does not know the size.
                self.data_left = Some(match size {
                    0 | u32::MAX => u64::MAX,
                    known => u64::from(known),
                });
                self.padding = size % 2 == 1 && size != u32::MAX;
                self.header.clear();
            }
            _ => {
                self.skip = u64::from(size) + u64::from(size % 2);
                self.header.clear();
            }
        }
    }

    pub(super) fn is_broken(&self) -> bool {
        self.is_broken
    }

    pub(super) fn elapsed(&self) -> Option<Duration> {
        self.format.map(|format| format.duration(self.data_bytes))
    }
}

fn format(chunk: &[u8]) -> Option<RawAudio> {
    let half = |at: usize| u16::from_le_bytes([chunk[at], chunk[at + 1]]);
    let rate = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
    let (channels, block_align, bits) = (half(2), half(12), half(14));
    let tag = match half(0) {
        EXTENSIBLE => {
            if chunk.len() < 40 || half(16) < 22 || chunk[26..40] != GUID_END {
                return None;
            }
            // Some decoders read samples of this size, and others the size of the container.
            let valid_bits = half(18);
            if valid_bits != 0 && valid_bits.div_ceil(8) * 8 != bits {
                return None;
            }
            half(24)
        }
        tag => tag,
    };
    // A decoder ignores a sample size that its codec cannot have, and plays the bytes at another
    // rate than the meter.
    let has_known_size = match tag {
        PCM => matches!(bits, 8 | 16 | 24 | 32),
        FLOAT => matches!(bits, 32 | 64),
        A_LAW | MU_LAW => bits == 8,
        _ => false,
    };
    let frame_size = u32::from(channels) * u32::from(bits / 8);
    let is_valid = has_known_size
        && SAMPLE_RATES.contains(&rate)
        && block_align > 0
        && u32::from(block_align) == frame_size;
    is_valid.then(|| RawAudio::new(rate, 1, block_align))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    fn fmt(tag: u16, channels: u16, rate: u32) -> Vec<u8> {
        let align = channels * 2;
        let mut out = b"fmt \x10\0\0\0".to_vec();
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&rate.to_le_bytes());
        out.extend_from_slice(&(rate.wrapping_mul(u32::from(align))).to_le_bytes());
        out.extend_from_slice(&align.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out
    }

    fn data(len: usize, declared: u32) -> Vec<u8> {
        let mut out = b"data".to_vec();
        out.extend_from_slice(&declared.to_le_bytes());
        out.resize(8 + len, 0);
        out
    }

    fn file(chunks: &[&[u8]]) -> Vec<u8> {
        [
            &b"RIFF\0\0\0\0WAVELIST\x03\0\0\0abc\0"[..],
            &chunks.concat(),
        ]
        .concat()
    }

    #[test]
    fn the_format_and_the_data_give_the_length() {
        let file = file(&[
            &fmt(1, 2, 16_000),
            &data(64_000, 64_000),
            b"LIST\x04\0\0\0tail",
        ]);
        assert_duration(&file, Duration::from_secs(1));
    }

    #[test]
    fn a_stream_of_unknown_size_counts_every_byte() {
        for declared in [0, u32::MAX] {
            let file = file(&[&fmt(1, 1, 24_000), &data(24_000, declared)]);
            assert_duration(&file, Duration::from_millis(500));
        }
    }

    #[test]
    fn all_data_chunks_count() {
        let format = fmt(1, 1, 16_000);
        let twice = file(&[&format, &data(16_000, 16_000), &data(16_000, 16_000)]);
        assert_duration(&twice, Duration::from_secs(1));
        let padded = file(&[&format, &data(1, 1), b"\0", &data(31_999, 32_000)]);
        assert_duration(&padded, Duration::from_secs(1));
        // Not all decoders find the second chunk at the same place.
        assert_refused(&file(&[&format, &data(1, 1), &data(32_000, 32_000)]));
    }

    #[test]
    fn a_second_format_is_refused() {
        let forged = [fmt(1, 1, 192_000), fmt(1, 1, 4_000_000_000)];
        for second in &forged {
            assert_refused(&file(&[&fmt(1, 1, 16_000), &data(3_200, 3_200), second]));
            assert_refused(&file(&[&fmt(1, 1, 16_000), second, &data(3_200, 3_200)]));
        }
    }

    /// A mono format at 8 kHz with this size of the samples.
    fn sized(tag: u16, bits: u16) -> Vec<u8> {
        let mut out = fmt(tag, 1, 8_000);
        out[20..22].copy_from_slice(&bits.div_ceil(8).to_le_bytes());
        out[22..24].copy_from_slice(&bits.to_le_bytes());
        out
    }

    fn extensible(tag: u16, bits: u16, valid_bits: u16) -> Vec<u8> {
        let mut out = sized(EXTENSIBLE, bits);
        out[4] = 40;
        out.extend_from_slice(&22u16.to_le_bytes());
        out.extend_from_slice(&valid_bits.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&GUID_END);
        out
    }

    #[test]
    fn each_codec_has_its_own_sample_sizes() {
        let audio = data(64_000, 64_000);
        for (tag, sizes) in [
            (PCM, &[8, 16, 24, 32][..]),
            (FLOAT, &[32, 64]),
            (A_LAW, &[8]),
            (MU_LAW, &[8]),
            (0x55, &[]),
        ] {
            for bits in [0, 1, 7, 8, 12, 16, 20, 24, 32, 48, 64, 128, 512, 65_528] {
                let plain = file(&[&sized(tag, bits), &audio]);
                let extended = file(&[&extensible(tag, bits, bits), &audio]);
                for file in [plain, extended] {
                    if sizes.contains(&bits) {
                        let seconds = 64.0 / f64::from(bits);
                        assert_duration(&file, Duration::from_secs_f64(seconds));
                    } else {
                        assert_refused(&file);
                    }
                }
            }
        }
    }

    #[test]
    fn an_extensible_format_has_one_sample_size() {
        let audio = data(64_000, 64_000);
        for (bits, valid_bits) in [(16, 0), (16, 16), (16, 12), (24, 20)] {
            let file = file(&[&extensible(PCM, bits, valid_bits), &audio]);
            assert_duration(&file, Duration::from_secs_f64(64.0 / f64::from(bits)));
        }
        let mut other_guid = extensible(PCM, 16, 16);
        other_guid[47] ^= 1;
        let mut short_extension = extensible(PCM, 16, 16);
        short_extension[24] = 0;
        for format in [
            extensible(PCM, 64, 8),
            extensible(PCM, 32, 8),
            extensible(PCM, 32, 24),
            extensible(PCM, 16, 24),
            other_guid,
            short_extension,
        ] {
            assert_refused(&file(&[&format, &audio]));
        }
    }

    #[test]
    fn unusual_formats_are_refused() {
        let mut align = fmt(1, 1, 16_000);
        align[20] = 64;
        for format in [
            fmt(0x11, 1, 16_000),
            fmt(1, 1, 7_999),
            fmt(1, 1, 192_001),
            fmt(1, 1, 4_000_000_000),
            fmt(1, 0, 16_000),
            fmt(0xFFFE, 1, 16_000),
            align,
            vec![],
        ] {
            assert_refused(&file(&[&format, &data(3_200, 3_200)]));
        }
    }
}
