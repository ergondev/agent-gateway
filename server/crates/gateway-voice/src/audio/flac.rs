//! FLAC (RFC 9639).

use std::time::Duration;

use super::{big_endian, samples_to_duration, SAMPLE_RATES};

/// Audio can look like a header with another sample rate by accident, about once in 50 MB. So this
/// many are permitted, and one more for each `BYTES_PER_FALSE_HEADER` bytes.
const FALSE_HEADERS: usize = 3;
const BYTES_PER_FALSE_HEADER: usize = 4 << 20;

/// Adds up the frames of a file.
///
/// The number of samples at the start of the file is not used, because the client can write any
/// number there. The length of a frame is not in its header, so this looks for a header at each
/// byte. The checksum of a header makes a wrong one so rare that it adds next to nothing.
///
/// A frame with another sample rate than the file is refused, because decoders do not agree how
/// long it is. The audio can look like such a header by accident, but only inside a frame whose own
/// checksum is right.
pub(super) fn duration(file: &[u8]) -> Option<Duration> {
    let (stream_rate, frames) = metadata(file.strip_prefix(b"fLaC")?)?;
    let is_usual = |header: &Header| header.rate == stream_rate;
    header(frames, stream_rate).filter(is_usual)?;
    let mut samples = 0u64;
    let (mut false_headers, mut unusual) = (0, 0);
    // The checksum since the last start of a frame. It is 0 after a complete frame.
    let mut crc = 0;
    for (at, &byte) in frames.iter().enumerate() {
        if let Some(header) = header(&frames[at..], stream_rate) {
            let follows_a_frame = crc == 0;
            samples = samples.saturating_add(header.samples);
            if !is_usual(&header) {
                if follows_a_frame {
                    return None;
                }
                unusual += 1;
            }
            if follows_a_frame {
                false_headers += std::mem::take(&mut unusual);
            }
        }
        crc = crc16(crc, byte);
    }
    if crc == 0 {
        false_headers += std::mem::take(&mut unusual);
    }
    let max = FALSE_HEADERS + frames.len() / BYTES_PER_FALSE_HEADER;
    let is_known = false_headers <= max && unusual == 0;
    is_known.then(|| samples_to_duration(samples, stream_rate))
}

/// Adds a byte to the checksum of a frame.
fn crc16(crc: u16, byte: u8) -> u16 {
    const TABLE: [u16; 256] = {
        let mut table = [0; 256];
        let mut at = 0;
        while at < 256 {
            let mut crc = (at as u16) << 8;
            let mut bit = 0;
            while bit < 8 {
                crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x8005 } else { 0 };
                bit += 1;
            }
            table[at] = crc;
            at += 1;
        }
        table
    };
    (crc << 8) ^ TABLE[usize::from((crc >> 8) as u8 ^ byte)]
}

/// Reads the sample rate of the stream. Returns it with the bytes after the metadata.
fn metadata(mut blocks: &[u8]) -> Option<(u64, &[u8])> {
    let mut rate = None;
    loop {
        let (header, rest) = blocks.split_at_checked(4)?;
        let (block, rest) = rest.split_at_checked(big_endian(&header[1..]) as usize)?;
        let is_stream_info = header[0] & 0x7F == 0;
        // It must be the first block, and there can be only one.
        if is_stream_info != rate.is_none() {
            return None;
        }
        if is_stream_info {
            let block_rate = big_endian(block.get(10..13)?) >> 4;
            let block_rate = u32::try_from(block_rate).ok()?;
            rate = SAMPLE_RATES
                .contains(&block_rate)
                .then_some(u64::from(block_rate));
            rate?;
        }
        if header[0] & 0x80 != 0 {
            return Some((rate?, rest));
        }
        blocks = rest;
    }
}

struct Header {
    samples: u64,
    /// 0 when no decoder knows the rate.
    rate: u64,
}

/// Reads a frame header with a valid checksum.
fn header(bytes: &[u8], stream_rate: u64) -> Option<Header> {
    if bytes.first() != Some(&0xFF) {
        return None;
    }
    let head = bytes.get(..5)?;
    let (size_code, rate_code) = (head[2] >> 4, head[2] & 0x0F);
    let is_valid = head[0] == 0xFF
        && head[1] & 0xFE == 0xF8
        && head[3] >> 4 <= 10
        && (head[3] >> 1) & 0b111 != 3
        && head[3] & 1 == 0;
    if !is_valid {
        return None;
    }
    // The number of the frame, in the style of UTF-8.
    let mut at = 4 + match head[4].leading_ones() as usize {
        0 => 1,
        len @ 2..=7 => len,
        _ => return None,
    };
    if bytes.get(5..at)?.iter().any(|byte| byte & 0xC0 != 0x80) {
        return None;
    }
    let mut number = |len: usize| {
        let value = bytes.get(at..at + len).map(big_endian);
        at += len;
        value
    };
    let samples = match size_code {
        1 => 192,
        2..=5 => 576 << (size_code - 2),
        6 => number(1)? + 1,
        7 => number(2)? + 1,
        8.. => 256 << (size_code - 8),
        0 => return None,
    };
    const RATES: [u64; 11] = [
        88_200, 176_400, 192_000, 8_000, 16_000, 22_050, 24_000, 32_000, 44_100, 48_000, 96_000,
    ];
    let rate = match rate_code {
        0 => stream_rate,
        12 => number(1)? * 1_000,
        13 => number(2)?,
        14 => number(2)? * 10,
        15 => 0,
        code => RATES[usize::from(code) - 1],
    };
    let crc = bytes[..at].iter().fold(0, |crc: u8, &byte| {
        (0..8).fold(crc ^ byte, |crc, _| {
            (crc << 1) ^ if crc & 0x80 != 0 { 0x07 } else { 0 }
        })
    });
    (*bytes.get(at)? == crc).then_some(Header { samples, rate })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    fn start(rate: u32, samples: u32) -> Vec<u8> {
        let mut file = b"fLaC\0\0\0\x22".to_vec();
        file.extend_from_slice(&[0; 10]);
        file.extend_from_slice(&(rate << 12 | 0x0F0).to_be_bytes());
        file.extend_from_slice(&samples.to_be_bytes());
        file.extend_from_slice(&[0; 16]);
        // The last block is a comment that looks like a frame.
        file.extend_from_slice(&[0x84, 0, 0, 6, 0xFF, 0xF8, 0xC9, 0x08, 0, 0]);
        file
    }

    /// A frame of 4096 samples, or of another number that the code and its bytes give.
    fn flac_frame(codes: u8, more: &[u8]) -> Vec<u8> {
        let mut frame = vec![0xFF, 0xF8, codes, 0x08, 0xC2, 0x80];
        frame.extend_from_slice(more);
        let crc = (0..=255).find(|&crc| {
            let header = [frame.as_slice(), &[crc]].concat();
            super::header(&header, 44_100).is_some()
        });
        frame.push(crc.unwrap());
        frame.resize(198, 0x55);
        let crc = frame.iter().fold(0, |crc, &byte| crc16(crc, byte));
        frame.extend_from_slice(&crc.to_be_bytes());
        frame
    }

    #[test]
    fn frames_give_the_length() {
        // The header can say that there is one sample, or that the number is not known.
        for samples in [40_960, 1, 0] {
            let file = [start(44_100, samples), flac_frame(0xC0, &[]).repeat(10)].concat();
            assert_duration(&file, samples_to_duration(40_960, 44_100));
        }
    }

    #[test]
    fn each_frame_can_have_its_own_size() {
        let frames = [
            flac_frame(0x10, &[]),
            flac_frame(0x60, &[99]),
            // The rate of the stream in Hz.
            flac_frame(0x7D, &[0x0F, 0x9F, 0xAC, 0x44]),
            flac_frame(0x19, &[]),
        ];
        let expected = samples_to_duration(192 + 100 + 4_000 + 192, 44_100);
        assert_duration(&[start(44_100, 0), frames.concat()].concat(), expected);
    }

    /// Frames with the rate 0, an invalid rate, and rates below and above that of the stream.
    fn frames_with_other_rates() -> [Vec<u8>; 6] {
        [
            flac_frame(0xCC, &[0]),
            flac_frame(0xCD, &[0, 0]),
            flac_frame(0xCF, &[]),
            flac_frame(0xCD, &[0, 1]),
            flac_frame(0xC4, &[]),
            flac_frame(0xC3, &[]),
        ]
    }

    #[test]
    fn a_frame_with_another_rate_is_refused() {
        let good = flac_frame(0xC0, &[]);
        for other in frames_with_other_rates() {
            let mut broken = good.clone();
            broken[100] ^= 1;
            for frames in [
                [other.clone(), good.clone()],
                [good.clone(), other.clone()],
                // The checksum of the frame before it is wrong.
                [broken, other.clone()],
            ] {
                assert_refused(&[start(44_100, 0), frames.concat()].concat());
                let more = [frames.concat(), good.clone()].concat();
                assert_refused(&[start(44_100, 0), more].concat());
            }
        }
    }

    #[test]
    fn audio_can_look_like_a_few_headers() {
        let false_header = &frames_with_other_rates()[4][..8];
        let mut frame = flac_frame(0xC0, &[]);
        frame.truncate(198);
        frame[50..58].copy_from_slice(false_header);
        let crc = frame.iter().fold(0, |crc, &byte| crc16(crc, byte));
        frame.extend_from_slice(&crc.to_be_bytes());
        // They count as audio, so nobody can hide a frame like this.
        for (count, passes) in [(1, true), (3, true), (4, false)] {
            let file = [start(44_100, 0), frame.repeat(count)].concat();
            match passes {
                true => {
                    assert_duration(&file, samples_to_duration(2 * 4_096 * count as u64, 44_100))
                }
                false => assert_refused(&file),
            }
        }
    }

    #[test]
    fn broken_files_are_refused() {
        let frames = flac_frame(0xC0, &[]).repeat(10);
        let mut late = b"fLaC\x04\0\0\0".to_vec();
        late.extend_from_slice(&start(44_100, 0)[4..]);
        for file in [
            [start(655_350, 0), frames.clone()].concat(),
            [start(44_100, 0), b"x".to_vec(), frames.clone()].concat(),
            [late, frames].concat(),
            start(44_100, 88_200),
        ] {
            assert_refused(&file);
        }
    }
}
