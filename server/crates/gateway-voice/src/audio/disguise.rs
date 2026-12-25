//! Finds compressed audio in a file that claims to be something else.
//!
//! Decoders look for these formats in the samples of a WAV file and in rows of frames, and then
//! play them. The declared byte rate would make such audio almost free.

use super::frames;

/// How many frames in a row show a format at the start of the audio. Decoders need no more.
const FRAMES_AT_START: usize = 3;
/// The same at any other place, where normal samples can look like some frames.
const FRAMES_ANYWHERE: usize = 7;

/// Marks of IEC 61937 bursts in both byte orders, and of TrueHD.
const MARKS: [[u8; 4]; 3] = [
    [0x72, 0xF8, 0x1F, 0x4E],
    [0xF8, 0x72, 0x4E, 0x1F],
    [0xF8, 0x72, 0x6F, 0xBA],
];
const MIN_MARKS: usize = 4;

type FrameLen = fn(&[u8]) -> Option<usize>;

/// Formats that no upload may have.
const OTHERS: [FrameLen; 3] = [loas, ac3, dts];

/// Whether the samples of a WAV file are compressed audio.
pub(super) fn in_samples(file: &[u8]) -> bool {
    let formats: [FrameLen; 5] = [frames::mpeg_len, frames::adts_len, loas, ac3, dts];
    let starts = file.windows(4).enumerate().filter(|(_, id)| *id == b"data");
    let starts = starts.map(|(at, _)| start_of_audio(file, at + 8));
    starts
        .take(16)
        .any(|at| has_row(file, at, &formats, FRAMES_AT_START))
        || anywhere(file, &formats)
}

/// Whether a file with MP3 or AAC frames has frames of a third format.
pub(super) fn in_frames(file: &[u8]) -> bool {
    anywhere(file, &OTHERS)
}

/// Decoders skip zeros and a tag before the first frame.
fn start_of_audio(file: &[u8], at: usize) -> usize {
    let zeros = |at: usize| {
        let rest = file.get(at..).unwrap_or_default();
        at + rest.iter().take_while(|&&byte| byte == 0).count()
    };
    let at = zeros(at);
    match file.get(at..at + 10) {
        Some(tag) if tag.starts_with(b"ID3") => {
            let size = tag[6..].iter();
            let size = size.fold(0, |size, &byte| (size << 7) | usize::from(byte & 0x7F));
            zeros(at + 10 + size)
        }
        _ => at,
    }
}

fn anywhere(file: &[u8], formats: &[FrameLen]) -> bool {
    let mut marks = 0;
    (0..file.len()).any(|at| {
        // The first bytes of all formats and marks.
        if !matches!(
            file[at],
            0xFF | 0x56 | 0x0B | 0x77 | 0x7F | 0xFE | 0x1F | 0x72 | 0xF8
        ) {
            return false;
        }
        marks += usize::from(MARKS.iter().any(|mark| file[at..].starts_with(mark)));
        marks >= MIN_MARKS || has_row(file, at, formats, FRAMES_ANYWHERE)
    })
}

fn has_row(file: &[u8], start: usize, formats: &[FrameLen], frames: usize) -> bool {
    formats.iter().any(|frame_len| {
        let mut at = start;
        (0..frames).all(|_| {
            let len = file.get(at..).and_then(frame_len);
            at = at.saturating_add(len.unwrap_or_default());
            len.is_some()
        })
    })
}

/// AAC with the LOAS transport.
fn loas(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(..3)?;
    let is_sync = header[0] == 0x56 && header[1] & 0xE0 == 0xE0;
    is_sync.then(|| (usize::from(header[1] & 0x1F) << 8 | usize::from(header[2])) + 3)
}

/// AC-3 and E-AC-3, in both byte orders.
fn ac3(bytes: &[u8]) -> Option<usize> {
    const KBPS: [usize; 19] = [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 576, 640,
    ];
    let mut header: [u8; 6] = bytes.get(..6)?.try_into().ok()?;
    if header.starts_with(&[0x77, 0x0B]) {
        header
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .for_each(|pair| pair.reverse());
    }
    if !header.starts_with(&[0x0B, 0x77]) {
        return None;
    }
    let version = header[5] >> 3;
    if (11..=16).contains(&version) {
        return Some(((usize::from(header[2] & 0b111) << 8 | usize::from(header[3])) + 1) * 2);
    }
    let kbps = *KBPS.get(usize::from(header[4] & 0x3F) >> 1)?;
    let words = match header[4] >> 6 {
        0 => kbps * 2,
        1 => kbps * 320 / 147 + usize::from(header[4] & 1),
        2 => kbps * 3,
        _ => return None,
    };
    (version <= 10).then_some(words * 2)
}

/// DTS in words of 16 or 14 bits, in both byte orders.
fn dts(bytes: &[u8]) -> Option<usize> {
    let mut header: [u8; 10] = bytes.get(..10)?.try_into().ok()?;
    if matches!(header[..2], [0xFE, 0x7F] | [0xFF, 0x1F]) {
        header
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .for_each(|pair| pair.reverse());
    }
    let (bits, word_bits) = match header[..4] {
        [0x7F, 0xFE, 0x80, 0x01] => (16, 16),
        [0x1F, 0xFF, 0xE8, 0x00] => (14, 14),
        _ => return None,
    };
    let words = header.as_chunks::<2>().0.iter();
    let packed = words.fold(0u128, |packed, &word| {
        packed << bits | u128::from(u16::from_be_bytes(word)) & ((1 << bits) - 1)
    });
    // The size has 14 bits, after 46 others.
    let size = (packed >> (5 * bits - 60)) & 0x3FFF;
    let size = size as usize + 1;
    (size >= 96).then_some(size * 16 / word_bits)
}

#[cfg(test)]
mod tests {
    use super::super::tests::assert_refused;
    use super::super::{measure, FileFormat};
    use super::*;

    /// A stereo file with 192 kHz, which has the highest byte rate.
    fn wav(data: &[u8]) -> Vec<u8> {
        let mut file =
            b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\0\xee\x02\0\0\xb8\x0b\0\x04\0\x10\0data"
                .to_vec();
        file.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file.extend_from_slice(data);
        file
    }

    fn frame(header: &[u8], len: usize) -> Vec<u8> {
        let mut frame = header.to_vec();
        frame.resize(len, 0x11);
        frame
    }

    fn compressed() -> Vec<Vec<u8>> {
        vec![
            frame(&[0xFF, 0xFB, 0x90, 0x00], 417),
            frame(&[0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC], 100),
            frame(&[0x56, 0xE0, 0x61], 100),
            // AC-3 with 32 kbps and 48 kHz, in both byte orders.
            frame(&[0x0B, 0x77, 0, 0, 0, 0x40], 128),
            frame(&[0x77, 0x0B, 0, 0, 0x40, 0], 128),
            // E-AC-3.
            frame(&[0x0B, 0x77, 0, 49, 0, 0x80], 100),
            // DTS with a frame size of 112 bytes.
            frame(&[0x7F, 0xFE, 0x80, 0x01, 0, 0, 0x06, 0xF0], 112),
            frame(&[0xFE, 0x7F, 0x01, 0x80, 0, 0, 0xF0, 0x06], 112),
        ]
    }

    #[test]
    fn compressed_audio_in_samples_is_refused() {
        for frame in compressed() {
            assert_refused(&wav(&frame.repeat(3)));
            assert_refused(&wav(&[&[0; 9][..], &frame.repeat(3)].concat()));
            let tagged = [b"ID3\x04\0\0\0\0\0\x02ab", &frame.repeat(3)[..]].concat();
            assert_refused(&wav(&tagged));
            assert_refused(&wav(&[&[0x22; 999][..], &frame.repeat(7)].concat()));
        }
        for mark in MARKS {
            assert_refused(&wav(&frame(&mark, 512).repeat(4)));
        }
    }

    #[test]
    fn a_third_format_in_a_row_of_frames_is_refused() {
        let frames = compressed();
        for start in &frames[..2] {
            for other in &frames[2..] {
                assert_refused(&[start.repeat(50), other.repeat(7)].concat());
            }
        }
    }

    #[test]
    fn normal_samples_pass() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for amplitude in [2, 20, 60, 300, 3_000, 65_536] {
            let noise = (0..100_000).flat_map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let sample = (state % amplitude) as i64 - (amplitude / 2) as i64;
                (sample as i16).to_le_bytes()
            });
            let file = wav(&noise.collect::<Vec<_>>());
            let (format, _) = measure(&file).expect("normal samples");
            assert_eq!(format, FileFormat::Wav, "{amplitude}");
        }
    }
}
