//! FLAC (RFC 9639).

use std::time::Duration;

use super::{big_endian, samples_to_duration, SAMPLE_RATES};

/// Adds up the frames of a file.
///
/// The number of samples at the start of the file is not used, because the client can write any
/// number there. The length of a frame is not in its header, so this looks for a header at each
/// byte. The checksum of a header makes a wrong one so rare that it adds next to nothing.
pub(super) fn duration(file: &[u8]) -> Option<Duration> {
    let (stream_rate, frames) = metadata(file.strip_prefix(b"fLaC")?)?;
    frame(frames, stream_rate)?;
    let mut total = Duration::ZERO;
    for (at, pair) in frames.windows(2).enumerate() {
        if pair[0] == 0xFF && pair[1] & 0xFE == 0xF8 {
            let audio = frame(&frames[at..], stream_rate).unwrap_or_default();
            total = total.saturating_add(audio);
        }
    }
    Some(total)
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

/// Reads a frame header, and returns the length of the audio in the frame.
fn frame(bytes: &[u8], stream_rate: u64) -> Option<Duration> {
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
        15 => return None,
        code => RATES[usize::from(code) - 1],
    };
    let crc = bytes[..at].iter().fold(0, |crc: u8, &byte| {
        (0..8).fold(crc ^ byte, |crc, _| {
            (crc << 1) ^ if crc & 0x80 != 0 { 0x07 } else { 0 }
        })
    });
    if rate == 0 || *bytes.get(at)? != crc {
        return None;
    }
    // Decoders do not agree which of two rates counts.
    Some(samples_to_duration(samples, rate.min(stream_rate)))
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
            super::frame(&header, 44_100).is_some()
        });
        frame.push(crc.unwrap());
        frame.resize(200, 0x55);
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
    fn each_frame_can_have_its_own_size_and_rate() {
        let frames = [
            flac_frame(0x10, &[]),
            flac_frame(0x60, &[99]),
            flac_frame(0x7D, &[0x0F, 0x9F, 0x3E, 0x80]),
            // A frame that claims to be faster than the stream.
            flac_frame(0x13, &[]),
        ];
        let expected =
            samples_to_duration(192 + 100 + 192, 44_100) + samples_to_duration(4_000, 16_000);
        assert_duration(&[start(44_100, 0), frames.concat()].concat(), expected);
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
