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

/// Returns `true` when `file` contains an MPEG-TS stream that can deliver playable audio:
/// 1. Density: at least 6 of 10 or 8 of 20 consecutive slots at a 188, 192, or 204 byte stride
///    have `0x47` and either `AFC != 0` or null packet `PID == 0x1FFF` (any adaptation length,
///    TEI ignored, no variation requirement).
/// 2. PES start: anywhere in the file, a TS packet with `PUSI == 1` and a payload (`AFC & 0x10`)
///    begins with the PES start-code prefix `00 00 01` (or a shorter payload that is a prefix of
///    `00 00 01`).
fn has_mpeg_ts(file: &[u8]) -> bool {
    has_mpeg_ts_density(file) && has_mpeg_ts_pes_start(file)
}

fn has_mpeg_ts_density(file: &[u8]) -> bool {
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
        for i in 0..=last {
            let slot = i % stride;
            let is_null_pid = (file[i + 1] & 0x1F) == 0x1F && file[i + 2] == 0xFF;
            let is_ts = file[i] == 0x47 && ((file[i + 3] & 0x30) != 0 || is_null_pid);
            window[slot] = (window[slot] << 1) | u32::from(is_ts);
            if is_ts
                && ((window[slot] & WIN10_MASK).count_ones() >= MIN_IN_10
                    || (window[slot] & WIN20_MASK).count_ones() >= MIN_IN_20)
            {
                return true;
            }
        }
    }
    false
}

fn has_mpeg_ts_pes_start(file: &[u8]) -> bool {
    if file.len() < 5 {
        return false;
    }
    let last = file.len() - 5;
    for i in 0..=last {
        if file[i] != 0x47 {
            continue;
        }
        let b1 = file[i + 1];
        let b3 = file[i + 3];
        // Require PUSI=1 and payload present (AFC bit 4 set).
        if (b1 & 0x40) == 0 || (b3 & 0x10) == 0 {
            continue;
        }
        let payload_off = if (b3 & 0x20) != 0 {
            5 + usize::from(file[i + 4])
        } else {
            4
        };
        if payload_off >= 188 {
            continue;
        }
        let start = i + payload_off;
        let end = (i + 188).min(start + 3).min(file.len());
        if start < end && [0x00, 0x00, 0x01].starts_with(&file[start..end]) {
            return true;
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
        // MPEG-TS packets at 188, 192, and 204 byte strides (both TEI=0 and TEI=1) with PES start.
        for tei_bit in [0x00u8, 0x80u8] {
            for stride in [188usize, 192, 204] {
                let mut ts_stream = Vec::new();
                for cc in 0u8..12 {
                    let mut ts_pkt = vec![0x11u8; stride];
                    ts_pkt[0] = 0x47;
                    ts_pkt[1] = tei_bit | if cc == 0 { 0x41 } else { 0x01 }; // PUSI=1 on first packet
                    ts_pkt[2] = 0x00;
                    ts_pkt[3] = 0x10 | (cc & 0x0F); // AFC=01 (payload)
                    if cc == 0 {
                        ts_pkt[4] = 0x00;
                        ts_pkt[5] = 0x00;
                        ts_pkt[6] = 0x01; // PES start code prefix
                    }
                    ts_stream.extend_from_slice(&ts_pkt);
                }
                assert!(in_frames(&[adts.repeat(5), ts_stream].concat()));
            }
        }
        // Constant-header MPEG-TS with adaptation field and PES start must be refused.
        let mut const_hdr_ts = Vec::new();
        for _ in 0u8..8 {
            let mut pkt = vec![0x11u8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x41; // PUSI=1
            pkt[2] = 0x00;
            pkt[3] = 0x30; // AFC=11 (adaptation + payload)
            pkt[4] = 0x07; // adaptation_field_length = 7
            pkt[12] = 0x00;
            pkt[13] = 0x00;
            pkt[14] = 0x01;
            const_hdr_ts.extend_from_slice(&pkt);
        }
        assert!(has_mpeg_ts(&const_hdr_ts));

        // Identical-packet preamble + AFC=0 gap + sparse PES packet must be refused.
        let mut preamble_ts = Vec::new();
        let mut null_pkt = vec![0xFFu8; 188];
        null_pkt[0] = 0x47;
        null_pkt[1] = 0x1F;
        null_pkt[2] = 0xFF;
        null_pkt[3] = 0x10;
        for _ in 0..10 {
            preamble_ts.extend_from_slice(&null_pkt);
        }
        preamble_ts.resize(preamble_ts.len() + 22 * 188, 0x00);
        let mut pes_pkt = vec![0x22u8; 188];
        pes_pkt[0] = 0x47;
        pes_pkt[1] = 0x41;
        pes_pkt[2] = 0x00;
        pes_pkt[3] = 0x10;
        pes_pkt[4] = 0x00;
        pes_pkt[5] = 0x00;
        pes_pkt[6] = 0x01;
        preamble_ts.extend_from_slice(&pes_pkt);
        assert!(has_mpeg_ts(&preamble_ts));

        // Dense 0x47 + AFC!=0 filler with adaptation length > 183 plus a PES packet must be refused.
        let mut afl184_ts = Vec::new();
        for _ in 0..8 {
            let mut pkt = vec![0x11u8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x1F;
            pkt[2] = 0xFF;
            pkt[3] = 0x30;
            pkt[4] = 184;
            afl184_ts.extend_from_slice(&pkt);
        }
        afl184_ts.extend_from_slice(&pes_pkt);
        assert!(has_mpeg_ts(&afl184_ts));

        // Null packets (PID 0x1FFF) with AFC=00 count toward density, matching FFmpeg's probe.
        let mut null_afc0_ts = Vec::new();
        for _ in 0..8 {
            let mut pkt = vec![0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x1F;
            pkt[2] = 0xFF;
            pkt[3] = 0x00; // AFC=00 (reserved), PID=0x1FFF (null packet)
            null_afc0_ts.extend_from_slice(&pkt);
        }
        assert!(has_mpeg_ts_density(&null_afc0_ts));
        // Without a PES start, null packets alone must not be refused.
        assert!(!has_mpeg_ts(&null_afc0_ts));
        null_afc0_ts.extend_from_slice(&pes_pkt);
        assert!(has_mpeg_ts(&null_afc0_ts));

        // Non-null packets (PID != 0x1FFF) with AFC=00 must still not count toward density.
        let mut non_null_afc0 = Vec::new();
        for _ in 0..8 {
            let mut pkt = vec![0x22u8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x01;
            pkt[2] = 0x00;
            pkt[3] = 0x00; // AFC=00, PID=0x0100
            non_null_afc0.extend_from_slice(&pkt);
        }
        assert!(!has_mpeg_ts_density(&non_null_afc0));

        // Dense 0x47 + AFC!=0 WITHOUT any PES start (e.g. periodic tones) must NOT be refused.
        let mut no_pes = Vec::new();
        for cc in 0u8..12 {
            let mut pkt = vec![0x22u8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x01;
            pkt[2] = 0x00;
            pkt[3] = 0x10 | (cc & 0x0F);
            no_pes.extend_from_slice(&pkt);
        }
        assert!(!has_mpeg_ts(&no_pes));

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
