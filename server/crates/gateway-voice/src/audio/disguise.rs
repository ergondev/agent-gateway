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

/// Whether a file with MP3 or AAC frames has frames of a third format or embedded MPEG containers.
pub(super) fn in_frames(file: &[u8]) -> bool {
    anywhere(file, &OTHERS) || has_mpeg_ts(file) || has_mpeg_ps(file)
}

/// Returns `true` when `file` contains an MPEG-TS packet stream (`0x47` with `AFC != 0`
/// at a consistent 188, 192, or 204 byte offset modulo stride, even with gaps or TEI set).
///
/// Uses sliding-window density per phase (>= 6 of 10 consecutive slots, or >= 8 of 20)
/// plus header variation so long normal MP3/AAC files and periodic signals never false-positive.
fn has_mpeg_ts(file: &[u8]) -> bool {
    const WIN10_MASK: u32 = (1u32 << 10) - 1;
    const WIN20_MASK: u32 = (1u32 << 20) - 1;
    const MIN_IN_10: u32 = 6;
    const MIN_IN_20: u32 = 8;
    if file.len() < 4 {
        return false;
    }
    let last = file.len() - 4;
    for stride in [188usize, 192, 204] {
        if file.len() < stride * (MIN_IN_10 as usize - 1) + 4 {
            continue;
        }
        let mut window = [0u32; 204];
        let mut diff_mask = [0u32; 204];
        let mut last_hdr = [[0u8; 4]; 204];
        for i in 0..=last {
            let slot = i % stride;
            // Ignore TEI (bit 7 of byte 1) because FFmpeg still probes and decodes TEI=1 packets.
            let is_ts = file[i] == 0x47 && (file[i + 3] & 0x30) != 0;
            if is_ts {
                let hdr = [file[i], file[i + 1], file[i + 2], file[i + 3]];
                let is_diff = last_hdr[slot] != [0; 4] && last_hdr[slot] != hdr;
                last_hdr[slot] = hdr;
                window[slot] = (window[slot] << 1) | 1;
                diff_mask[slot] = (diff_mask[slot] << 1) | u32::from(is_diff);
                let w10 = window[slot] & WIN10_MASK;
                let w20 = window[slot] & WIN20_MASK;
                if (w10.count_ones() >= MIN_IN_10 && (diff_mask[slot] & WIN10_MASK) != 0)
                    || (w20.count_ones() >= MIN_IN_20 && (diff_mask[slot] & WIN20_MASK) != 0)
                {
                    return true;
                }
            } else {
                window[slot] <<= 1;
                diff_mask[slot] <<= 1;
                if (window[slot] & WIN20_MASK) == 0 {
                    last_hdr[slot] = [0; 4];
                }
            }
        }
    }
    false
}

/// Returns `true` when `file` contains MPEG-PS pack headers (`0x00 0x00 0x01 0xBA` with valid
/// MPEG-1 `(b4 & 0xF1) == 0x21` or MPEG-2 `(b4 & 0xC0) == 0x40` prefix) alongside PES/system
/// start codes (`0x00 0x00 0x01 0xBB` or `0xC0..=0xDF`).
fn has_mpeg_ps(file: &[u8]) -> bool {
    const MIN_PS_PACKS: usize = 3;
    const MIN_PES_HEADERS: usize = 3;
    if file.len() < 5 {
        return false;
    }
    let mut packs = 0usize;
    let mut pes = 0usize;
    for w in file.windows(5) {
        if w[0] == 0x00 && w[1] == 0x00 && w[2] == 0x01 {
            if w[3] == 0xBA && ((w[4] & 0xC0) == 0x40 || (w[4] & 0xF1) == 0x21) {
                packs += 1;
            } else if w[3] == 0xBB || (0xC0..=0xDF).contains(&w[3]) {
                pes += 1;
            }
            if packs >= MIN_PS_PACKS && pes >= MIN_PES_HEADERS {
                return true;
            }
        }
    }
    false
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
    fn mpeg_ts_and_ps_in_frames_are_refused() {
        let adts = frame(&[0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC], 100);
        // MPEG-TS packets at 188, 192, and 204 byte strides (both TEI=0 and TEI=1).
        for tei_bit in [0x00u8, 0x80u8] {
            for stride in [188usize, 192, 204] {
                let mut ts_stream = Vec::new();
                for cc in 0u8..12 {
                    let mut ts_pkt = vec![0x11u8; stride];
                    ts_pkt[0] = 0x47;
                    ts_pkt[1] = tei_bit | 0x01;
                    ts_pkt[2] = 0x00;
                    ts_pkt[3] = 0x10 | (cc & 0x0F); // AFC=01 (payload), varying CC
                    ts_stream.extend_from_slice(&ts_pkt);
                }
                assert!(in_frames(&[adts.repeat(5), ts_stream].concat()));
            }
        }
        // Long normal MP3 (~60 s of pseudo-random frames) must not trigger MPEG-TS false positive.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut long_mp3 = Vec::with_capacity(2_400 * 417);
        for _ in 0..2_400 {
            let mut f = vec![0xFFu8, 0xFB, 0x90, 0x00];
            f.resize_with(417, || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            });
            long_mp3.extend_from_slice(&f);
        }
        assert!(!has_mpeg_ts(&long_mp3));
        // MPEG-PS MPEG-2 pack headers (including 0x40 prefix) with PES audio headers.
        for prefix in [0x44u8, 0x40, 0x21] {
            let mut ps_pack = vec![
                0x00, 0x00, 0x01, 0xBA, prefix, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00,
                0x10,
            ];
            ps_pack.resize(64, 0x22);
            assert!(in_frames(&[adts.repeat(5), ps_pack.repeat(3)].concat()));
        }
        // Invalid MPEG-1 prefix 0x20 (marker bit unset) must not trigger MPEG-PS detection.
        let mut bad_ps = vec![
            0x00, 0x00, 0x01, 0xBA, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00, 0x10,
        ];
        bad_ps.resize(64, 0x22);
        assert!(!in_frames(&[adts.repeat(5), bad_ps.repeat(3)].concat()));
    }

    #[test]
    fn id3v23_footer_flag_is_refused() {
        let adts_silent = [
            0xFF, 0xF1, 0x40, 0x40, 0x01, 0x7F, 0xFC, 0x00, 0x00, 0x20, 0x07,
        ];
        // Leading ID3v2.3 with undefined footer flag 0x10 on MP3 must be refused.
        let mp3_frame = frame(&[0xFF, 0xFB, 0x90, 0x00], 417);
        let mut bad_mp3 = b"ID3\x03\x00\x10\x00\x00\x00\x04test".to_vec();
        bad_mp3.extend_from_slice(&mp3_frame.repeat(5));
        assert_refused(&bad_mp3);
        let mut ok_mp3 = b"ID3\x03\x00\x00\x00\x00\x00\x04test".to_vec();
        ok_mp3.extend_from_slice(&mp3_frame.repeat(5));
        assert!(measure(&ok_mp3).is_some());

        // Mid-stream ID3v2.3 with undefined footer flag 0x10 or non-empty payload on ADTS must be refused.
        let mut bad_adts = adts_silent.to_vec();
        bad_adts.extend_from_slice(b"ID3\x03\x00\x10\x00\x00\x00\x00");
        bad_adts.extend_from_slice(&adts_silent);
        assert_refused(&bad_adts);
        let mut non_empty_mid = adts_silent.to_vec();
        non_empty_mid.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x04test");
        non_empty_mid.extend_from_slice(&adts_silent);
        assert_refused(&non_empty_mid);
        let mut ok_adts = adts_silent.to_vec();
        ok_adts.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x00");
        ok_adts.extend_from_slice(&adts_silent);
        assert!(measure(&ok_adts).is_some());
    }

    #[test]
    fn periodic_pcm_sine_wav_is_not_refused_as_mpeg_ts() {
        // 48 kHz mono 1 kHz sine wave (period = 48 samples = 96 bytes -> repeats every 192 bytes).
        let samples: Vec<u8> = (0..48_000)
            .flat_map(|i| {
                let s = (12_000.0
                    * (2.0 * std::f64::consts::PI * 1_000.0 * i as f64 / 48_000.0).sin())
                .round() as i16;
                s.to_le_bytes()
            })
            .collect();
        let mut file =
            b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x80\xbb\0\0\x00\x77\x01\0\x02\0\x10\0data"
                .to_vec();
        file.extend_from_slice(&(samples.len() as u32).to_le_bytes());
        file.extend_from_slice(&samples);
        let (format, _) = measure(&file).expect("periodic 48 kHz sine WAV must pass");
        assert_eq!(format, FileFormat::Wav);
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
