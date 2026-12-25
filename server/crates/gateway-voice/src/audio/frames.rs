//! MP3 and AAC, which are a row of frames without a container.

use std::time::Duration;

use super::{samples_to_duration, Parsed};

/// Boxes that can start an MP4 file. A decoder takes a file with one of them for MP4, also when it
/// starts with a valid frame.
const MP4_BOXES: [&[u8]; 12] = [
    b"ediw", b"free", b"ftyp", b"junk", b"mdat", b"moov", b"pict", b"pnot", b"skip", b"udta",
    b"uuid", b"wide",
];

/// The most bytes that one AAC block has for a channel. The standard permits 6144 bits, which are 768
/// bytes (ISO/IEC 14496-3), but FFmpeg writes up to 785 at its highest bit rate.
const AAC_BLOCK_PER_CHANNEL: usize = 800;

/// How many formats a codec can have.
const FORMATS: usize = 32;

/// Normal audio has bytes that look like headers. In a test with tones, noise and silence they had at
/// most a tenth of the length of the file in one format, so a quarter is permitted.
const PERMITTED_PART: u32 = 4;
/// The same for a file with a few frames.
const PERMITTED_MIN: Duration = Duration::from_secs(1);

/// The most bytes in one AAC block.
///
/// A client can claim more channels than the blocks have, and then put more blocks into a frame. So
/// this counts two at most. Files with more channels stay below that at usual bit rates.
pub(super) fn max_aac_block(channels: u8) -> usize {
    match channels {
        1 => AAC_BLOCK_PER_CHANNEL,
        _ => 2 * AAC_BLOCK_PER_CHANNEL,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Mp3,
    Adts,
}

enum Header {
    NeedMore(usize),
    Invalid,
    Frame(Frame),
    /// An AAC frame that is larger than its blocks can be. A decoder plays all that is in it.
    TooLarge(Frame),
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    len: usize,
    duration: Duration,
    /// A number below `FORMATS` for the version, the layer and the sample rate. An encoder does not
    /// change them.
    format: u8,
}

/// Adds up the frames. Between them it does what decoders do: it looks for the next frame at each
/// byte, also inside a tag, so that a tag in the middle cannot hide audio.
#[derive(Debug, Clone)]
pub(super) struct Frames {
    codec: Codec,
    /// `None` before the first frame.
    total: Option<Duration>,
    is_anywhere: bool,
    frame_bytes: u64,
    noise_bytes: u64,
    /// The format of the first frame.
    format: Option<u8>,
    changes_format: bool,
    /// The length of the headers at all places, for each format.
    found: [Duration; FORMATS],
    /// The part of it that the total has.
    counted: [Duration; FORMATS],
    /// The last bytes that `scan` had.
    window: u64,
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
        self.is_anywhere = true;
        self
    }

    fn new(codec: Codec) -> Self {
        Self {
            codec,
            total: None,
            is_anywhere: false,
            frame_bytes: 0,
            noise_bytes: 0,
            format: None,
            changes_format: false,
            found: [Duration::ZERO; FORMATS],
            counted: [Duration::ZERO; FORMATS],
            window: 0,
        }
    }

    /// Looks for headers at each byte. `parse` does not see the inside of a frame, but a decoder
    /// that does not accept the frame looks there for others.
    pub(super) fn scan(&mut self, bytes: &[u8]) {
        let len = self.codec.header_len();
        for &byte in bytes {
            self.window = self.window << 8 | u64::from(byte);
            let last = self.window.to_be_bytes();
            let header = &last[last.len() - len..];
            if header[0] == 0xFF {
                if let Header::Frame(frame) | Header::TooLarge(frame) = self.codec.header(header) {
                    add(&mut self.found, frame);
                }
            }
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
            Header::Frame(frame) => {
                let total = self.total.unwrap_or_default();
                self.total = Some(total.saturating_add(frame.duration));
                self.frame_bytes += frame.len as u64;
                self.changes_format |= *self.format.get_or_insert(frame.format) != frame.format;
                add(&mut self.counted, frame);
                Parsed::Unit(frame.len)
            }
            // Other audio can look like one frame of this kind by accident.
            Header::TooLarge(_) if !self.is_anywhere => Parsed::Broken,
            Header::Invalid if self.total.is_none() => Parsed::Broken,
            Header::Invalid | Header::TooLarge(_) => {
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

    /// Whether the format is not the same in all frames. A decoder can then drop the frame, and
    /// look for others inside it.
    pub(super) fn changes_format(&self) -> bool {
        self.changes_format
    }

    /// Whether there are frames that the total does not have. The headers have one format, because
    /// a decoder needs some of them to find the next.
    pub(super) fn hides_frames(&self, total: Duration) -> bool {
        let pairs = self.found.iter().zip(&self.counted);
        let hidden = pairs.map(|(found, counted)| found.saturating_sub(*counted));
        hidden.max().unwrap_or_default() > total / PERMITTED_PART + PERMITTED_MIN
    }

    /// Whether this frame scanner parses raw ADTS AAC frames.
    pub(super) fn is_adts(&self) -> bool {
        self.codec == Codec::Adts
    }

    pub(super) fn elapsed(&self) -> Option<Duration> {
        self.total
    }
}

fn add(lengths: &mut [Duration; FORMATS], frame: Frame) {
    let length = &mut lengths[usize::from(frame.format)];
    *length = length.saturating_add(frame.duration);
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
        // A decoder does not take this for a tag. Also refuse footer flag (0x10) on versions
        // other than ID3v2.4, where decoders disagree on whether a 10-byte footer follows.
        if bytes[3] == 0xFF
            || bytes[4] == 0xFF
            || (bytes[3] != 4 && bytes[5] & 0x10 != 0)
            || bytes[6..10].iter().any(|&byte| byte > 0x7F)
        {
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

/// Returns `true` when `file` contains chained MPEG audio frames of the same
/// `(version, layer, sample_rate)` format that could represent hidden audio longer than the
/// measured ADTS `aac_duration`.
///
/// Checking consecutive chained frames (`>= 2` for Layer II/III, `>= 3` for Layer I) against
/// `aac_duration` prevents false positives from incidental sync words or repeated AAC bitstream
/// headers (e.g. 96 kHz stereo 32 kbit/s `ms_mask` bytes coinciding with short MPEG-1 Layer I
/// frames) while refusing MP2/MP3-in-ADTS polyglots.
pub(super) fn hides_mp3_chain(file: &[u8], aac_duration: Duration) -> bool {
    if file.len() < 4 {
        return false;
    }
    let last_start = file.len() - 4;
    let mut covered_until = [0usize; FORMATS];
    let mut format_total = [Duration::ZERO; FORMATS];
    let budget = (aac_duration / PERMITTED_PART).saturating_add(PERMITTED_MIN);

    for start in 0..=last_start {
        if file[start] != 0xFF || file[start + 1] < 0xE0 {
            continue;
        }
        let Some(first) = mpeg_header(&file[start..]) else {
            continue;
        };
        // Layer II / III chains of >= 2 frames are refused (catches MP2/MP3 packed in pairs).
        // Layer I (`layer == 0b11`) requires >= 3 to avoid false positives from repeated 96 kHz
        // stereo 32 kbit/s `ms_mask` bytes (`ff ff e0 00`).
        let min_chain = if (file[start + 1] & 0x06) == 0x06 {
            3
        } else {
            2
        };
        let fmt_idx = usize::from(first.format);
        if start < covered_until[fmt_idx] {
            continue;
        }
        let mut pos = start.saturating_add(first.len);
        let mut count = 1usize;
        let mut chain_duration = first.duration;
        while pos <= last_start {
            if file[pos] != 0xFF || file[pos + 1] < 0xE0 {
                break;
            }
            let Some(next) = mpeg_header(&file[pos..]) else {
                break;
            };
            if next.format != first.format {
                break;
            }
            count += 1;
            chain_duration = chain_duration.saturating_add(next.duration);
            pos = pos.saturating_add(next.len);
        }
        if count >= min_chain {
            if chain_duration > aac_duration {
                return true;
            }
            covered_until[fmt_idx] = pos;
            format_total[fmt_idx] = format_total[fmt_idx].saturating_add(chain_duration);
            if format_total[fmt_idx] > budget {
                return true;
            }
        }
    }
    false
}

/// Parses an ADTS frame header and returns `(frame_len, header_len, sample_rate, channels, blocks)`.
pub(super) fn adts_frame_info(bytes: &[u8]) -> Option<(usize, usize, u64, u8, usize)> {
    const RATES: [u64; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let header = bytes.get(..7)?;
    if header[0] != 0xFF || (header[1] & 0xF6) != 0xF0 {
        return None;
    }
    let rate_idx = usize::from((header[2] >> 2) & 0x0F);
    let rate = *RATES.get(rate_idx)?;
    let frame_len = (usize::from(header[3] & 0b11) << 11)
        | (usize::from(header[4]) << 3)
        | usize::from(header[5] >> 5);
    let blocks = usize::from(header[6] & 0b11) + 1;
    let channels = (header[2] & 1) << 2 | header[3] >> 6;
    let header_len = match header[1] & 1 {
        1 => 7,
        _ => 7 + 2 * blocks,
    };
    if frame_len < header_len || frame_len > header_len + blocks * max_aac_block(channels) {
        return None;
    }
    Some((frame_len, header_len, rate, channels, blocks))
}

impl Codec {
    fn frame_len(self, bytes: &[u8]) -> Option<usize> {
        match self.header(bytes) {
            Header::Frame(frame) | Header::TooLarge(frame) => Some(frame.len),
            _ => None,
        }
    }

    fn header_len(self) -> usize {
        match self {
            Self::Mp3 => 4,
            Self::Adts => 7,
        }
    }

    fn header(self, bytes: &[u8]) -> Header {
        // The first 11 bits are the start of a frame in both formats.
        if bytes.first() != Some(&0xFF) || bytes.get(1).is_some_and(|&byte| byte < 0xE0) {
            return Header::Invalid;
        }
        let len = self.header_len();
        if bytes.len() < len {
            return Header::NeedMore(len);
        }
        match self {
            Self::Mp3 => mpeg_header(bytes).map_or(Header::Invalid, Header::Frame),
            Self::Adts => adts_header(bytes),
        }
    }
}

/// Reads a frame of MPEG audio layer I, II or III. A decoder for MP3 plays all of them.
fn mpeg_header(header: &[u8]) -> Option<Frame> {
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
    Some(Frame {
        len,
        duration: samples_to_duration(samples as u64, rate as u64),
        format: {
            let version_and_layer = match (header[1] >> 1) & 0b1111 {
                // The version 2.5 has the bits 00, and 01 is not a version.
                bits @ 0b0001..=0b0011 => bits - 1,
                bits => bits % 4 + if is_v1 { 5 } else { 2 },
            };
            3 * version_and_layer + rate_index as u8
        },
    })
}

fn adts_header(header: &[u8]) -> Header {
    const RATES: [u64; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let format = (header[2] >> 2) & 0x0F;
    let rate = match RATES.get(usize::from(format)) {
        Some(&rate) if header[1] & 0xF6 == 0xF0 => rate,
        _ => return Header::Invalid,
    };
    let len = (usize::from(header[3] & 0b11) << 11)
        | (usize::from(header[4]) << 3)
        | usize::from(header[5] >> 5);
    let blocks = usize::from(header[6] & 0b11) + 1;
    let channels = (header[2] & 1) << 2 | header[3] >> 6;
    // A decoder plays all blocks in a frame, also those that the header does not count. Without a
    // checksum the header has 7 bytes. With one it has 9, and two more for each other block.
    let header_len = match header[1] & 1 {
        1 => 7,
        _ => 7 + 2 * blocks,
    };
    let frame = Frame {
        len,
        duration: samples_to_duration(1_024 * blocks as u64, rate),
        format,
    };
    match len {
        0..7 => Header::Invalid,
        _ if len > header_len + blocks * max_aac_block(channels) => Header::TooLarge(frame),
        _ => Header::Frame(frame),
    }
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
        // Each AAC frame has 3 frames of MP3 in it instead of valid AAC-LC: refused.
        let mut large = adts(2, 1_543);
        large.truncate(7);
        large.extend(mp3(3));
        large.resize(1_543, 0);
        assert_refused(&large.repeat(5));
    }

    /// A valid silent AAC-LC ADTS frame at 24 kHz padded to `len` bytes.
    fn adts(channels: u8, len: usize) -> Vec<u8> {
        let mut frame = vec![
            0xFF,
            0xF1,
            0x58 | channels >> 2,
            channels << 6 | (len >> 11) as u8,
            (len >> 3) as u8,
            (len as u8) << 5 | 0x1F,
            0xFC,
        ];
        if len >= 7 + 6 {
            frame.extend(super::super::aac::padded_silent_block(channels, len - 7));
        } else {
            frame.resize(len, 0);
        }
        frame
    }

    #[test]
    fn an_aac_frame_has_the_size_of_its_blocks_at_most() {
        for (channels, max) in [(1, 800), (2, 1_600)] {
            let block = samples_to_duration(1_024, 24_000);
            assert_duration(&adts(channels, 7 + max).repeat(5), 5 * block);
            let large = adts(channels, 7 + max + 1);
            assert_refused(&large.repeat(5));
            // One of them is enough, also in the middle.
            assert_refused(&[adts(1, 700).repeat(9), large, adts(1, 700).repeat(9)].concat());
            // Multi-block ADTS frames are refused when strict per-packet decoding is enabled.
            let mut two = adts(channels, 7 + 2 * max);
            two[6] |= 1;
            assert_refused(&two.repeat(5));
        }
        // Unknown channel counts (0, 7) cannot be validated as AAC-LC mono/stereo.
        for channels in [0, 7] {
            let block = adts(channels, 7 + 1_600);
            assert_refused(&block.repeat(5));
        }
    }

    #[test]
    fn frames_inside_other_frames_are_refused() {
        // MPEG-2.5 layer III, 8 kbps, 8 kHz: 72 bytes. The same with 160 kbps: 1440 bytes.
        let mut inner = vec![0xFF, 0xE3, 0x18, 0xC4];
        inner.resize(72, 0);
        let same_format = [0xFF, 0xE3, 0xE8, 0xC4];
        // MPEG-1 layer I, 448 kbps, 32 kHz: 672 bytes.
        let layer_1 = [0xFF, 0xFF, 0xE8, 0xC0];
        for (outer, len, gap) in [
            (same_format, 1_440, 0),
            (same_format, 1_440, 5),
            (layer_1, 672, 0),
            (layer_1, 672, 1),
        ] {
            let mut file = [&[0; 4][..], &inner.repeat(400)].concat();
            for start in (0..file.len() - 4).step_by(len + gap) {
                file[start..start + 4].copy_from_slice(&outer);
            }
            assert_refused(&file);
            // The same after a frame of the other codec.
            assert_refused(&[adts(1, 100), file].concat());
        }
        let row = adts(1, 100).repeat(7);
        let outer = [&adts(1, 768)[..7], &row, &[0; 61]].concat();
        assert_refused(&outer.repeat(5));
    }

    #[test]
    fn another_layer_or_sample_rate_is_refused() {
        for (header, len) in [
            // Layer I, and layer III with 48 kHz and in MPEG-2.
            ([0xFF, 0xFF, 0x10, 0x00], 32),
            ([0xFF, 0xFB, 0x94, 0x00], 384),
            ([0xFF, 0xF3, 0x90, 0x00], 261),
        ] {
            let mut other = header.to_vec();
            other.resize(len, 0);
            assert_refused(&[mp3(9), other.clone(), mp3(9)].concat());
            assert_refused(&[other, mp3(9)].concat());
        }
        // The bit rate and the channels can change.
        let mut other = vec![0xFF, 0xFB, 0xA0, 0xC0];
        other.resize(522, 0);
        let file = [mp3(9), other, mp3(9)].concat();
        assert_duration(&file, mp3_length(19));
    }

    #[test]
    fn each_format_has_its_own_number() {
        let mut formats = Vec::new();
        for (version_and_layer, rate) in (0..16u8).flat_map(|v| (0..4).map(move |r| (v, r))) {
            let header = [0xFF, 0xE1 | version_and_layer << 1, 0x10 | rate << 2, 0];
            formats.extend(mpeg_header(&header).map(|frame| frame.format));
        }
        assert_eq!(formats.len(), 27);
        assert!(formats.iter().all(|&format| usize::from(format) < FORMATS));
        formats.sort_unstable();
        formats.dedup();
        assert_eq!(formats.len(), 27);
    }

    #[test]
    fn adts_sums_frames() {
        // 24 kHz mono, frame length 100, one valid silent raw data block: 1024 samples.
        let mut frame = vec![0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC];
        frame.extend(super::super::aac::padded_silent_block(1, 93));
        let file = [
            frame.repeat(24),
            b"ID3\x04\0\0\0\0\0\0".to_vec(),
            frame.repeat(24),
        ]
        .concat();
        assert_duration(&file, 48 * samples_to_duration(1_024, 24_000));
    }

    #[test]
    fn mp3_chain_inside_valid_adts_dse_is_refused_while_isolated_sync_bytes_pass() {
        // Build a valid 96 kHz stereo ADTS frame whose ID_DSE holds arbitrary payload bytes.
        let build_adts_with_dse = |dse_payload: &[u8]| -> Vec<u8> {
            assert!(dse_payload.len() <= 254);
            let mut block = Vec::with_capacity(2 + dse_payload.len() + 6);
            // Byte-aligned ID_DSE (tag=0, align=1, count=dse_payload.len())
            block.push(0x81);
            block.push(dse_payload.len() as u8);
            block.extend_from_slice(dse_payload);
            // Valid silent stereo CPE + ID_END
            block.extend_from_slice(&[0x21, 0x10, 0x00, 0x00, 0x00, 0x1C]);
            let frame_len = 7 + block.len();
            let mut frame = vec![
                0xFF,
                0xF1,
                0x40, // profile=LC (01), sfi=0 (96 kHz), chan_hi=0
                0x80 | ((frame_len >> 11) as u8 & 0x03), // chan_lo=2 (stereo)
                ((frame_len >> 3) & 0xFF) as u8,
                (((frame_len & 0x07) as u8) << 5) | 0x1F,
                0xFC,
            ];
            frame.extend_from_slice(&block);
            frame
        };

        // 1. Incidental isolated 4-byte MPEG-2.5 8 kHz Layer III sync header (`FF E3 18 00`)
        // repeated across many 96 kHz stereo frames (not chained at 72-byte frame boundaries):
        // must NOT trigger false positives in `hides_mp3_chain`!
        let incidental = [0xFF, 0xE3, 0x18, 0x00, 0x01, 0x02, 0x03, 0x04];
        let clean = build_adts_with_dse(&incidental).repeat(40);
        assert!(!hides_mp3_chain(
            &clean,
            40 * samples_to_duration(1_024, 96_000)
        ));

        // 2. Repeated `FF FF E0 00` (all-1s `ms_mask` bytes in 96 kHz stereo 32 kbit/s AAC)
        // landing exactly 484 bytes apart (coinciding with 8.7 ms MPEG-1 Layer I frames):
        // total coincidental duration (~35 ms) is far below the ~1.07 s ADTS duration, so it
        // must NOT trigger false positives in `hides_mp3_chain`!
        let mut frame_54 = vec![0xFF, 0xFF, 0xE0, 0x00];
        frame_54.resize(39, 0); // 7 ADTS + 2 DSE hdr + 39 payload + 6 CPE = 54 bytes
        let mut frame_52 = vec![0xFF, 0xFF, 0xE0, 0x00];
        frame_52.resize(37, 0); // 52 bytes -> 8*54 + 52 = 484 bytes exactly!
        let mut group_484 = build_adts_with_dse(&frame_54).repeat(8);
        group_484.extend_from_slice(&build_adts_with_dse(&frame_52));
        assert_eq!(group_484.len(), 484);
        assert!(!hides_mp3_chain(
            &group_484.repeat(10),
            90 * samples_to_duration(1_024, 96_000)
        ));

        // 3. Three consecutive chained 72-byte MPEG-2.5 8 kHz Layer III frames hidden inside a
        // valid AAC ID_DSE: MUST be refused as an MP3 polyglot.
        let mut mp3_8k = vec![0xFF, 0xE3, 0x18, 0x00];
        mp3_8k.resize(72, 0);
        let polyglot = build_adts_with_dse(&mp3_8k.repeat(3));
        assert_refused(&polyglot);

        // 4. Two-frame chained MPEG Layer III pairs hidden inside valid AAC ID_DSE elements:
        // MUST also be refused (closes short-chain MP2/MP3 polyglots).
        let short_chain = build_adts_with_dse(&mp3_8k.repeat(2)).repeat(20);
        assert_refused(&short_chain);
    }
}
