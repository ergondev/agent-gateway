//! MP3 and AAC, which are a row of frames without a container.

use std::time::Duration;

use super::{samples_to_duration, Parsed};

/// Boxes that can start an MP4 file. A decoder takes a file with one of them for MP4, also when it
/// starts with a valid frame.
const MP4_BOXES: [&[u8]; 12] = [
    b"ediw", b"free", b"ftyp", b"junk", b"mdat", b"moov", b"pict", b"pnot", b"skip", b"udta",
    b"uuid", b"wide",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Mp3,
    Adts,
}

enum Header {
    NeedMore(usize),
    Invalid,
    Frame { len: usize, duration: Duration },
}

/// Adds up the frames. Between them it does what decoders do: it looks for the next frame at each
/// byte, also inside a tag, so that a tag in the middle cannot hide audio.
#[derive(Debug, Clone)]
pub(super) struct Frames {
    codec: Codec,
    /// `None` before the first frame.
    total: Option<Duration>,
    frame_bytes: u64,
    noise_bytes: u64,
}

impl Frames {
    pub(super) fn mp3() -> Self {
        Self::new(Codec::Mp3)
    }

    pub(super) fn adts() -> Self {
        Self::new(Codec::Adts)
    }

    /// Also finds frames after a start that is not a tag or a frame.
    pub(super) fn anywhere(mut self) -> Self {
        self.total = Some(Duration::ZERO);
        self
    }

    fn new(codec: Codec) -> Self {
        Self {
            codec,
            total: None,
            frame_bytes: 0,
            noise_bytes: 0,
        }
    }

    pub(super) fn parse(&mut self, bytes: &[u8]) -> Parsed {
        if self.total.is_none() {
            if let Some(parsed) = before_the_first_frame(bytes) {
                return parsed;
            }
        }
        match self.codec.header(bytes) {
            Header::NeedMore(len) => Parsed::NeedMore(len),
            Header::Frame { len, duration } => {
                self.total = Some(self.total.unwrap_or_default().saturating_add(duration));
                self.frame_bytes += len as u64;
                Parsed::Unit(len)
            }
            Header::Invalid if self.total.is_none() => Parsed::Broken,
            Header::Invalid => {
                self.noise_bytes += 1;
                Parsed::Unit(1)
            }
        }
    }

    /// Whether most of the bytes are not frames. Then it can be audio in a format that the gateway
    /// does not know.
    pub(super) fn is_noise(&self) -> bool {
        self.noise_bytes > self.frame_bytes
    }

    pub(super) fn elapsed(&self) -> Option<Duration> {
        self.total
    }
}

/// Reads the tags and the zeros at the start of a file. Returns `None` at the first frame.
fn before_the_first_frame(bytes: &[u8]) -> Option<Parsed> {
    if bytes[0] == 0 {
        return Some(Parsed::Unit(1));
    }
    if b"ID3".starts_with(&bytes[..bytes.len().min(3)]) {
        if bytes.len() < 10 {
            return Some(Parsed::NeedMore(10));
        }
        // A decoder does not take this for a tag.
        if bytes[3] == 0xFF || bytes[4] == 0xFF || bytes[6..10].iter().any(|&byte| byte > 0x7F) {
            return Some(Parsed::Broken);
        }
        let size = bytes[6..10]
            .iter()
            .fold(0, |size, &byte| (size << 7) | usize::from(byte));
        let has_footer = bytes[3] == 4 && bytes[5] & 0x10 != 0;
        return Some(Parsed::Unit(10 + size + if has_footer { 10 } else { 0 }));
    }
    if bytes.len() < 8 {
        return Some(Parsed::NeedMore(8));
    }
    MP4_BOXES.contains(&&bytes[4..8]).then_some(Parsed::Broken)
}

/// Length of an MPEG audio frame.
pub(super) fn mpeg_len(bytes: &[u8]) -> Option<usize> {
    Codec::Mp3.frame_len(bytes)
}

/// Length of an AAC frame.
pub(super) fn adts_len(bytes: &[u8]) -> Option<usize> {
    Codec::Adts.frame_len(bytes)
}

impl Codec {
    fn frame_len(self, bytes: &[u8]) -> Option<usize> {
        match self.header(bytes) {
            Header::Frame { len, .. } => Some(len),
            _ => None,
        }
    }

    fn header(self, bytes: &[u8]) -> Header {
        // The first 11 bits are the start of a frame in both formats.
        if bytes.first() != Some(&0xFF) || bytes.get(1).is_some_and(|&byte| byte < 0xE0) {
            return Header::Invalid;
        }
        let len = match self {
            Self::Mp3 => 4,
            Self::Adts => 7,
        };
        if bytes.len() < len {
            return Header::NeedMore(len);
        }
        let header = match self {
            Self::Mp3 => mpeg_header(bytes),
            Self::Adts => adts_header(bytes),
        };
        header.map_or(Header::Invalid, |(len, duration)| Header::Frame {
            len,
            duration,
        })
    }
}

/// Reads a frame of MPEG audio layer I, II or III. A decoder for MP3 plays all of them.
fn mpeg_header(header: &[u8]) -> Option<(usize, Duration)> {
    const V1_L1: [usize; 14] = [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const V1_L2: [usize; 14] = [
        32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ];
    const V1_L3: [usize; 14] = [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const V2_L1: [usize; 14] = [
        32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ];
    const V2_L2_L3: [usize; 14] = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

    let rate_index = usize::from((header[2] >> 2) & 0b11);
    let rate = *[44_100, 48_000, 32_000].get(rate_index)?;
    let (is_v1, rate) = match (header[1] >> 3) & 0b11 {
        0b11 => (true, rate),
        0b10 => (false, rate / 2),
        0b00 => (false, rate / 4),
        _ => return None,
    };
    let (table, samples, slot) = match ((header[1] >> 1) & 0b11, is_v1) {
        (0b11, true) => (V1_L1, 384, 4),
        (0b11, false) => (V2_L1, 384, 4),
        (0b10, true) => (V1_L2, 1_152, 1),
        (0b10, false) => (V2_L2_L3, 1_152, 1),
        (0b01, true) => (V1_L3, 1_152, 1),
        (0b01, false) => (V2_L2_L3, 576, 1),
        _ => return None,
    };
    let kbps = *table.get(usize::from(header[2] >> 4).checked_sub(1)?)?;
    let padding = usize::from((header[2] >> 1) & 1);
    let len = (samples / 8 / slot * kbps * 1_000 / rate + padding) * slot;
    Some((len, samples_to_duration(samples as u64, rate as u64)))
}

fn adts_header(header: &[u8]) -> Option<(usize, Duration)> {
    const RATES: [u64; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    if header[1] & 0xF6 != 0xF0 {
        return None;
    }
    let rate = *RATES.get(usize::from((header[2] >> 2) & 0x0F))?;
    let len = (usize::from(header[3] & 0b11) << 11)
        | (usize::from(header[4]) << 3)
        | usize::from(header[5] >> 5);
    let samples = 1_024 * (u64::from(header[6] & 0b11) + 1);
    (len >= 7).then(|| (len, samples_to_duration(samples, rate)))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    /// MPEG-1 layer III, 128 kbps, 44.1 kHz, no padding: 417 bytes, 1152 samples.
    fn mp3(frames: usize) -> Vec<u8> {
        let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
        frame.resize(417, 0);
        frame.repeat(frames)
    }

    fn mp3_length(frames: u32) -> Duration {
        frames * samples_to_duration(1_152, 44_100)
    }

    #[test]
    fn mp3_sums_frames_and_skips_tags() {
        let mut file = b"ID3\x04\0\0\0\0\0\x05hello\0\0\0".to_vec();
        file.extend(mp3(100));
        file.extend_from_slice(b"TAG");
        file.resize(file.len() + 125, 0);
        assert_duration(&file, mp3_length(100));
    }

    #[test]
    fn a_tag_in_the_middle_hides_nothing() {
        for tag in [&b"ID3\x04\0\0\x7f\x7f\x7f\x7f"[..], b"TAG", b"APETAGEX"] {
            let file = [&mp3(1), tag, &mp3(99)].concat();
            assert_duration(&file, mp3_length(100));
            // The same before each frame.
            let file = [mp3(1), [tag, &mp3(1)].concat().repeat(99)].concat();
            assert_duration(&file, mp3_length(100));
        }
    }

    #[test]
    fn a_file_can_end_in_a_frame() {
        let mut file = mp3(10);
        file.truncate(file.len() - 100);
        assert_duration(&file, mp3_length(10));
    }

    #[test]
    fn all_layers_count() {
        for (header, len, samples, rate) in [
            // MPEG-1 layer I, 32 kbps, 48 kHz.
            ([0xFF, 0xFF, 0x14, 0x00], 32, 384, 48_000),
            // MPEG-1 layer II, 32 kbps, 48 kHz.
            ([0xFF, 0xFD, 0x14, 0x00], 96, 1_152, 48_000),
            // MPEG-2 layer II, 8 kbps, 16 kHz.
            ([0xFF, 0xF5, 0x18, 0x00], 72, 1_152, 16_000),
            // MPEG-2.5 layer III, 8 kbps, 8 kHz.
            ([0xFF, 0xE3, 0x18, 0x00], 72, 576, 8_000),
        ] {
            let mut frame = header.to_vec();
            frame.resize(len, 0);
            let expected = 50 * samples_to_duration(samples, rate);
            assert_duration(&frame.repeat(50), expected);
        }
    }

    #[test]
    fn files_that_can_hide_audio_are_refused() {
        let mut mp4 = mp3(10);
        mp4[4..8].copy_from_slice(b"moov");
        for file in [
            // The whole file is a tag, or not a tag for all decoders.
            [b"ID3\x04\0\0\0\x7f\x7f\x7f", &mp3(9)[..]].concat(),
            [b"ID3\x04\0\0\0\0\0\xff", &mp3(9)[..]].concat(),
            // Another format after the tag, or after some frames.
            [b"ID3\x04\0\0\0\0\0\0", &b"fLaC"[..], &mp3(9)].concat(),
            [mp3(9), vec![0x42; 417 * 9 + 1]].concat(),
            mp4,
        ] {
            assert_refused(&file);
        }
    }

    #[test]
    fn one_frame_of_the_other_codec_hides_nothing() {
        let mut large = vec![0xFF, 0xF1, 0x40, 0x43, 0xFF, 0xFF, 0xFC];
        large.extend(mp3(19));
        large.resize(8_191, 0);
        // Each AAC frame has 19 frames of MP3 in it.
        assert_duration(&large.repeat(5), mp3_length(95));
    }

    #[test]
    fn adts_sums_frames() {
        // 24 kHz, frame length 100, one raw data block: 1024 samples.
        let mut frame = vec![0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC];
        frame.resize(100, 0);
        let file = [frame.repeat(24), b"ID3\x04".to_vec(), frame.repeat(24)].concat();
        assert_duration(&file, 48 * samples_to_duration(1_024, 24_000));
    }
}
