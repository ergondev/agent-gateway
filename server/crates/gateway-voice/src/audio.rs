//! Audio duration measurement without a decoder.
//!
//! The gateway meters audio before it forwards it, so every duration here comes from byte counts
//! or container headers. Formats that the gateway cannot measure report `None`.

use std::time::Duration;

const NANOS_PER_SEC: u128 = 1_000_000_000;
const OPUS_SAMPLE_RATE: u64 = 48_000;
/// The longest Opus packet. A WebM block carries its start time only.
const LAST_WEBM_BLOCK: Duration = Duration::from_millis(120);

/// Sample rates that raw audio may declare.
pub(crate) const SAMPLE_RATES: std::ops::RangeInclusive<u32> = 8_000..=192_000;

/// Uncompressed or companded audio with a constant byte rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawAudio {
    bytes_per_second: u64,
}

impl RawAudio {
    /// Builds a format from its sample rate, channel count and bytes in one sample.
    pub(crate) fn new(sample_rate: u32, channels: u16, bytes_per_sample: u16) -> Self {
        let bytes_per_second =
            u64::from(sample_rate) * u64::from(channels) * u64::from(bytes_per_sample);
        Self {
            bytes_per_second: bytes_per_second.max(1),
        }
    }

    /// Mono 16-bit PCM.
    pub(crate) fn pcm16(sample_rate: u32) -> Self {
        Self::new(sample_rate, 1, 2)
    }

    /// Mono G.711 at 8 kHz (mu-law or A-law).
    pub(crate) fn g711() -> Self {
        Self::new(8_000, 1, 1)
    }

    /// Duration of `bytes`, rounded up to the next nanosecond.
    pub(crate) fn duration(self, bytes: u64) -> Duration {
        nanos_to_duration(
            (u128::from(bytes) * NANOS_PER_SEC).div_ceil(u128::from(self.bytes_per_second)),
        )
    }

    /// Returns the format that gives the longer duration for the same bytes.
    pub(crate) fn slower(self, other: Self) -> Self {
        if other.bytes_per_second < self.bytes_per_second {
            other
        } else {
            self
        }
    }
}

/// Measures an audio stream that arrives in chunks of any size.
#[derive(Debug, Clone)]
pub(crate) struct AudioClock {
    kind: ClockKind,
}

#[derive(Debug, Clone)]
enum ClockKind {
    Raw { format: RawAudio, bytes: u64 },
    Wav(WavClock),
    Framed(FramedClock),
    Flac { header: Vec<u8> },
    Unknown,
}

impl AudioClock {
    pub(crate) fn raw(format: RawAudio) -> Self {
        Self {
            kind: ClockKind::Raw { format, bytes: 0 },
        }
    }

    pub(crate) fn wav() -> Self {
        Self {
            kind: ClockKind::Wav(WavClock::default()),
        }
    }

    pub(crate) fn mp3() -> Self {
        Self::framed(Container::Mp3)
    }

    /// AAC in ADTS frames.
    pub(crate) fn aac() -> Self {
        Self::framed(Container::Adts)
    }

    /// Opus in Ogg pages.
    pub(crate) fn ogg_opus() -> Self {
        Self::framed(Container::Ogg {
            pre_skip: None,
            position: 0,
            finished: 0,
        })
    }

    /// WebM or Matroska.
    pub(crate) fn webm() -> Self {
        Self::framed(Container::WebM {
            tick_nanos: 1_000_000,
            cluster: 0,
            last_block: None,
        })
    }

    /// MP4 or M4A. A fragmented file has no duration in its header, so it is not measurable.
    pub(crate) fn mp4() -> Self {
        Self::framed(Container::Mp4 { duration: None })
    }

    pub(crate) fn unknown() -> Self {
        Self {
            kind: ClockKind::Unknown,
        }
    }

    fn framed(container: Container) -> Self {
        Self {
            kind: ClockKind::Framed(FramedClock::new(container)),
        }
    }

    /// Chooses a clock from the first bytes of a complete file.
    pub(crate) fn sniff(head: &[u8]) -> Self {
        if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WAVE") {
            Self::wav()
        } else if head.starts_with(b"OggS") {
            Self::ogg_opus()
        } else if head.starts_with(b"fLaC") {
            Self {
                kind: ClockKind::Flac { header: Vec::new() },
            }
        } else if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            Self::webm()
        } else if head.get(4..8) == Some(b"ftyp") {
            Self::mp4()
        } else if matches!(parse_adts(head), Parsed::Frame { .. }) {
            Self::aac()
        } else if head.starts_with(b"ID3") || matches!(parse_mp3(head), Parsed::Frame { .. }) {
            Self::mp3()
        } else {
            Self::unknown()
        }
    }

    /// Whether the clock runs while the audio arrives. FLAC and MP4 have the length in a header.
    pub(crate) fn is_live(&self) -> bool {
        match &self.kind {
            ClockKind::Raw { .. } | ClockKind::Wav(_) => true,
            ClockKind::Framed(framed) => !matches!(framed.container, Container::Mp4 { .. }),
            ClockKind::Flac { .. } | ClockKind::Unknown => false,
        }
    }

    /// Adds a chunk, and returns the duration that it adds.
    pub(crate) fn advance(&mut self, chunk: &[u8]) -> Duration {
        let before = self.elapsed().unwrap_or_default();
        self.push(chunk);
        self.elapsed().unwrap_or_default().saturating_sub(before)
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        match &mut self.kind {
            ClockKind::Raw { bytes, .. } => *bytes = bytes.saturating_add(chunk.len() as u64),
            ClockKind::Wav(wav) => wav.push(chunk),
            ClockKind::Framed(framed) => framed.push(chunk),
            ClockKind::Flac { header } => {
                let missing = FLAC_HEADER_LEN
                    .saturating_sub(header.len())
                    .min(chunk.len());
                header.extend_from_slice(&chunk[..missing]);
            }
            ClockKind::Unknown => {}
        }
    }

    /// Duration of everything pushed so far, or `None` when the format is not measurable.
    pub(crate) fn elapsed(&self) -> Option<Duration> {
        match &self.kind {
            ClockKind::Raw { format, bytes } => Some(format.duration(*bytes)),
            ClockKind::Wav(wav) => wav.elapsed(),
            ClockKind::Framed(framed) => framed.elapsed(),
            ClockKind::Flac { header } => flac_duration(header),
            ClockKind::Unknown => None,
        }
    }
}

fn nanos_to_duration(nanos: u128) -> Duration {
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

fn samples_to_duration(samples: u64, sample_rate: u64) -> Duration {
    nanos_to_duration((u128::from(samples) * NANOS_PER_SEC).div_ceil(u128::from(sample_rate)))
}

#[derive(Debug, Clone, Default)]
struct WavClock {
    header: Vec<u8>,
    skip: u64,
    seen_riff: bool,
    format: Option<RawAudio>,
    unsupported: bool,
    /// Bytes left in the `data` chunk, or `None` outside it.
    data_left: Option<u64>,
    data_bytes: u64,
}

impl WavClock {
    fn push(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && !self.unsupported {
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
            self.header.push(chunk[0]);
            chunk = &chunk[1..];
            self.parse_header();
        }
    }

    fn parse_header(&mut self) {
        let header = &self.header;
        if !self.seen_riff {
            if header.len() == 12 {
                self.unsupported = &header[..4] != b"RIFF" || &header[8..12] != b"WAVE";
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
                if size < 16 {
                    self.unsupported = true;
                } else if header.len() == 24 {
                    let tag = u16::from_le_bytes([header[8], header[9]]);
                    let channels = u16::from_le_bytes([header[10], header[11]]);
                    let rate = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
                    let block_align = u16::from_le_bytes([header[20], header[21]]);
                    let bits = u16::from_le_bytes([header[22], header[23]]);
                    // Decoders derive the frame size from the channels and the bits, so a
                    // different `block_align` would hide audio from the meter.
                    let frame_size = u32::from(channels) * u32::from(bits.div_ceil(8));
                    // PCM, IEEE float, A-law, mu-law and WAVE_FORMAT_EXTENSIBLE.
                    self.unsupported = !matches!(tag, 1 | 3 | 6 | 7 | 0xFFFE)
                        || rate == 0
                        || block_align == 0
                        || u32::from(block_align) != frame_size;
                    self.format = Some(RawAudio::new(rate, 1, block_align));
                    self.skip = u64::from(size - 16) + u64::from(size % 2);
                    self.header.clear();
                }
            }
            b"data" => {
                // A streaming encoder writes 0 or the maximum because it does not know the size.
                self.data_left = Some(match size {
                    0 | u32::MAX => u64::MAX,
                    known => u64::from(known),
                });
                self.header.clear();
            }
            _ => {
                self.skip = u64::from(size) + u64::from(size % 2);
                self.header.clear();
            }
        }
    }

    fn elapsed(&self) -> Option<Duration> {
        if self.unsupported {
            return None;
        }
        self.format.map(|format| format.duration(self.data_bytes))
    }
}

/// A container format, with the state that its headers build up.
#[derive(Debug, Clone, Copy)]
enum Container {
    Mp3,
    Adts,
    Ogg {
        pre_skip: Option<u64>,
        position: u64,
        /// Samples of the earlier streams in a chained file. Each stream counts from zero.
        finished: u64,
    },
    WebM {
        tick_nanos: u64,
        cluster: u64,
        last_block: Option<u64>,
    },
    Mp4 {
        duration: Option<Duration>,
    },
}

enum Parsed {
    NeedMore,
    Invalid,
    /// One unit of the container. `audio` is set when the unit itself has a duration.
    Frame {
        len: usize,
        audio: Option<Duration>,
    },
}

impl Parsed {
    /// A unit without a duration of its own.
    fn skip(len: usize) -> Self {
        Self::Frame { len, audio: None }
    }
}

impl Container {
    fn parse(&mut self, header: &[u8]) -> Parsed {
        match self {
            Self::Mp3 => parse_mp3(header),
            Self::Adts => parse_adts(header),
            Self::Ogg {
                pre_skip,
                position,
                finished,
            } => parse_ogg(header, pre_skip, position, finished),
            Self::WebM {
                tick_nanos,
                cluster,
                last_block,
            } => parse_webm(header, tick_nanos, cluster, last_block),
            Self::Mp4 { duration } => parse_mp4(header, duration),
        }
    }
}

/// Reads the headers of a container. It keeps only a partial header between chunks.
#[derive(Debug, Clone)]
struct FramedClock {
    container: Container,
    header: Vec<u8>,
    skip: usize,
    /// Sum of the frame durations, or `None` before the first frame.
    total: Option<Duration>,
}

impl FramedClock {
    fn new(container: Container) -> Self {
        Self {
            container,
            header: Vec::new(),
            skip: 0,
            total: None,
        }
    }

    fn push(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            if self.skip > 0 {
                let taken = self.skip.min(chunk.len());
                self.skip -= taken;
                chunk = &chunk[taken..];
                continue;
            }
            self.header.push(chunk[0]);
            chunk = &chunk[1..];
            self.parse_header();
        }
    }

    fn parse_header(&mut self) {
        while !self.header.is_empty() {
            match self.container.parse(&self.header) {
                Parsed::NeedMore => return,
                Parsed::Invalid => {
                    self.header.remove(0);
                }
                Parsed::Frame { len, audio } => {
                    if let Some(audio) = audio {
                        self.total = Some(self.total.unwrap_or_default().saturating_add(audio));
                    }
                    self.skip = len.saturating_sub(self.header.len());
                    self.header.clear();
                }
            }
        }
    }

    fn elapsed(&self) -> Option<Duration> {
        match self.container {
            Container::Mp3 | Container::Adts => self.total,
            Container::Ogg {
                pre_skip,
                position,
                finished,
            } => pre_skip.map(|pre_skip| {
                let samples = finished.saturating_add(position.saturating_sub(pre_skip));
                samples_to_duration(samples, OPUS_SAMPLE_RATE)
            }),
            Container::WebM {
                tick_nanos,
                last_block,
                ..
            } => last_block.map(|ticks| {
                nanos_to_duration(u128::from(ticks) * u128::from(tick_nanos))
                    .saturating_add(LAST_WEBM_BLOCK)
            }),
            Container::Mp4 { duration } => duration,
        }
    }
}

/// Reads a big-endian number of at most 8 bytes.
fn big_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

fn parse_ogg(
    page: &[u8],
    pre_skip: &mut Option<u64>,
    last_position: &mut u64,
    finished: &mut u64,
) -> Parsed {
    if !b"OggS".starts_with(&page[..page.len().min(4)]) {
        return Parsed::Invalid;
    }
    if page.len() < 27 {
        return Parsed::NeedMore;
    }
    let body_start = 27 + usize::from(page[26]);
    if page.len() < body_start {
        return Parsed::NeedMore;
    }
    let body_len: usize = page[27..body_start].iter().map(|&s| usize::from(s)).sum();
    let begins_stream = page[5] & 0x02 != 0;
    if begins_stream && body_len >= 19 {
        if page.len() < body_start + 12 {
            return Parsed::NeedMore;
        }
        let body = &page[body_start..];
        if body.starts_with(b"OpusHead") {
            let skipped = u64::from(u16::from_le_bytes([body[10], body[11]]));
            if let Some(previous) = pre_skip.replace(skipped) {
                let samples = last_position.saturating_sub(previous);
                *finished = finished.saturating_add(samples);
                *last_position = 0;
            }
        }
    }
    let mut granule = [0u8; 8];
    granule.copy_from_slice(&page[6..14]);
    let position = u64::from_le_bytes(granule);
    // All bits set means that no packet ends on this page.
    if position != u64::MAX {
        *last_position = position.max(*last_position);
    }
    Parsed::skip(body_start + body_len)
}

/// Reads one EBML element. Parent elements count as their header only, so that the clock reads
/// their children next.
fn parse_webm(
    header: &[u8],
    tick_nanos: &mut u64,
    cluster: &mut u64,
    last_block: &mut Option<u64>,
) -> Parsed {
    const SEGMENT: u64 = 0x1853_8067;
    const INFO: u64 = 0x1549_A966;
    const TIMESTAMP_SCALE: u64 = 0x2A_D7B1;
    const CLUSTER: u64 = 0x1F43_B675;
    const CLUSTER_TIMESTAMP: u64 = 0xE7;
    const BLOCK_GROUP: u64 = 0xA0;
    const BLOCK: u64 = 0xA1;
    const SIMPLE_BLOCK: u64 = 0xA3;

    /// Length of a variable-size integer, from its first byte.
    fn vint_len(first: u8) -> Option<usize> {
        (first != 0).then(|| first.leading_zeros() as usize + 1)
    }

    let Some(id_len) = vint_len(header[0]).filter(|&len| len <= 4) else {
        return Parsed::Invalid;
    };
    let Some(&size_byte) = header.get(id_len) else {
        return Parsed::NeedMore;
    };
    let Some(size_len) = vint_len(size_byte) else {
        return Parsed::Invalid;
    };
    let body_start = id_len + size_len;
    if header.len() < body_start {
        return Parsed::NeedMore;
    }
    let id = big_endian(&header[..id_len]);
    let size = big_endian(&header[id_len..body_start]) & ((1 << (7 * size_len)) - 1);
    let len = body_start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
    let body = &header[body_start..];
    match id {
        SEGMENT | INFO | CLUSTER | BLOCK_GROUP => return Parsed::skip(body_start),
        TIMESTAMP_SCALE | CLUSTER_TIMESTAMP if size <= 8 => {
            if header.len() < len {
                return Parsed::NeedMore;
            }
            let target = if id == TIMESTAMP_SCALE {
                tick_nanos
            } else {
                cluster
            };
            *target = big_endian(body);
        }
        BLOCK | SIMPLE_BLOCK => {
            let Some(&track) = body.first() else {
                return Parsed::NeedMore;
            };
            let Some(offset) = vint_len(track) else {
                return Parsed::Invalid;
            };
            let Some(relative) = body.get(offset..offset + 2) else {
                return Parsed::NeedMore;
            };
            let relative = i16::from_be_bytes([relative[0], relative[1]]);
            let start = cluster.saturating_add_signed(i64::from(relative));
            *last_block = Some(last_block.map_or(start, |last| last.max(start)));
        }
        _ => {}
    }
    Parsed::skip(len)
}

/// Reads one MP4 box. Only the movie header has the duration.
fn parse_mp4(header: &[u8], duration: &mut Option<Duration>) -> Parsed {
    if header.len() < 8 {
        return Parsed::NeedMore;
    }
    let (body_start, size) = match big_endian(&header[..4]) {
        // The box continues to the end of the file.
        0 => (8, u64::MAX),
        1 if header.len() < 16 => return Parsed::NeedMore,
        1 => (16, big_endian(&header[8..16])),
        size => (8, size),
    };
    if size < body_start as u64 {
        return Parsed::Invalid;
    }
    let body = &header[body_start..];
    match &header[4..8] {
        b"moov" => return Parsed::skip(body_start),
        b"mvhd" => {
            // Version 1 has 64-bit times.
            let (scale_at, ticks_len) = if body.first() == Some(&1) {
                (20, 8)
            } else {
                (12, 4)
            };
            let ticks_at = scale_at + 4;
            if body.len() < ticks_at + ticks_len {
                return Parsed::NeedMore;
            }
            let scale = big_endian(&body[scale_at..ticks_at]);
            let ticks = &body[ticks_at..ticks_at + ticks_len];
            // Zero or all ones means that the writer did not know the duration.
            let known = ticks.iter().any(|&b| b != 0) && ticks.iter().any(|&b| b != 0xFF);
            if scale > 0 && known {
                *duration = Some(samples_to_duration(big_endian(ticks), scale));
            }
        }
        _ => {}
    }
    Parsed::skip(usize::try_from(size).unwrap_or(usize::MAX))
}

fn parse_mp3(header: &[u8]) -> Parsed {
    const MPEG1_KBPS: [usize; 14] = [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2_KBPS: [usize; 14] = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

    let len = header.len();
    if b"ID3".starts_with(&header[..len.min(3)]) {
        if len < 10 {
            return Parsed::NeedMore;
        }
        let size = header[6..10]
            .iter()
            .fold(0usize, |acc, &b| (acc << 7) | usize::from(b & 0x7F));
        let footer = if header[5] & 0x10 != 0 { 10 } else { 0 };
        return Parsed::skip(10 + size + footer);
    }
    if b"TAG".starts_with(&header[..len.min(3)]) {
        return if len < 3 {
            Parsed::NeedMore
        } else {
            Parsed::skip(128)
        };
    }
    if header[0] != 0xFF {
        return Parsed::Invalid;
    }
    if len < 2 {
        return Parsed::NeedMore;
    }
    let version = (header[1] >> 3) & 0b11;
    let layer = (header[1] >> 1) & 0b11;
    if header[1] & 0xE0 != 0xE0 || version == 0b01 || layer != 0b01 {
        return Parsed::Invalid;
    }
    if len < 4 {
        return Parsed::NeedMore;
    }
    let bitrate_index = usize::from(header[2] >> 4);
    let rate_index = usize::from((header[2] >> 2) & 0b11);
    if !(1..=14).contains(&bitrate_index) || rate_index == 3 {
        return Parsed::Invalid;
    }
    let (kbps, rates, samples) = match version {
        0b11 => (MPEG1_KBPS, [44_100, 48_000, 32_000], 1_152),
        0b10 => (MPEG2_KBPS, [22_050, 24_000, 16_000], 576),
        _ => (MPEG2_KBPS, [11_025, 12_000, 8_000], 576),
    };
    let sample_rate = rates[rate_index];
    let padding = usize::from((header[2] >> 1) & 1);
    Parsed::Frame {
        len: samples / 8 * kbps[bitrate_index - 1] * 1_000 / sample_rate + padding,
        audio: Some(samples_to_duration(samples as u64, sample_rate as u64)),
    }
}

fn parse_adts(header: &[u8]) -> Parsed {
    const RATES: [u64; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    if header.first() != Some(&0xFF) {
        return Parsed::Invalid;
    }
    if header.len() < 2 {
        return Parsed::NeedMore;
    }
    if header[1] & 0xF6 != 0xF0 {
        return Parsed::Invalid;
    }
    if header.len() < 7 {
        return Parsed::NeedMore;
    }
    let Some(&sample_rate) = RATES.get(usize::from((header[2] >> 2) & 0x0F)) else {
        return Parsed::Invalid;
    };
    let len = (usize::from(header[3] & 0b11) << 11)
        | (usize::from(header[4]) << 3)
        | usize::from(header[5] >> 5);
    if len < 7 {
        return Parsed::Invalid;
    }
    Parsed::Frame {
        len,
        audio: Some(samples_to_duration(
            1_024 * (u64::from(header[6] & 0b11) + 1),
            sample_rate,
        )),
    }
}

const FLAC_HEADER_LEN: usize = 26;

fn flac_duration(header: &[u8]) -> Option<Duration> {
    if header.len() < FLAC_HEADER_LEN || !header.starts_with(b"fLaC") {
        return None;
    }
    let sample_rate =
        (u64::from(header[18]) << 12) | (u64::from(header[19]) << 4) | (u64::from(header[20]) >> 4);
    let samples = (u64::from(header[21] & 0x0F) << 32)
        | u64::from(u32::from_be_bytes([
            header[22], header[23], header[24], header[25],
        ]));
    // Zero means that the encoder did not know the length.
    (sample_rate > 0 && samples > 0).then(|| samples_to_duration(samples, sample_rate))
}

/// Clock for an ElevenLabs output format, such as `pcm_24000` or `mp3_44100_128`.
pub(crate) fn elevenlabs_clock(format: &str) -> Option<AudioClock> {
    let mut parts = format.split('_');
    let codec = parts.next()?;
    let sample_rate = parts.next()?.parse().ok()?;
    if !SAMPLE_RATES.contains(&sample_rate) {
        return None;
    }
    match codec {
        "mp3" => Some(AudioClock::mp3()),
        "opus" => Some(AudioClock::ogg_opus()),
        "wav" => Some(AudioClock::wav()),
        "pcm" => Some(AudioClock::raw(RawAudio::pcm16(sample_rate))),
        "ulaw" | "alaw" => Some(AudioClock::raw(RawAudio::new(sample_rate, 1, 1))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measure(clock: AudioClock, data: &[u8], chunk: usize) -> Option<Duration> {
        let mut clock = clock;
        for part in data.chunks(chunk) {
            clock.push(part);
        }
        clock.elapsed()
    }

    /// Every chunk size must give the same answer, because networks split audio at any byte.
    fn assert_duration(clock: AudioClock, data: &[u8], expected: Duration) {
        for chunk in [1, 2, 3, 7, 64, 1_000, data.len()] {
            let measured = measure(clock.clone(), data, chunk).expect("measurable audio");
            let drift = measured.abs_diff(expected);
            assert!(
                drift < Duration::from_micros(1),
                "chunk size {chunk}: measured {measured:?}, expected {expected:?}"
            );
        }
    }

    fn wav(sample_rate: u32, channels: u16, data: &[u8], declared: u32) -> Vec<u8> {
        let block_align = channels * 2;
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF\0\0\0\0WAVE");
        out.extend_from_slice(b"LIST\x03\0\0\0abc\0");
        out.extend_from_slice(b"fmt \x10\0\0\0\x01\0");
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&(sample_rate * u32::from(block_align)).to_le_bytes());
        out.extend_from_slice(&block_align.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn raw_audio_duration_is_exact() {
        assert_eq!(
            RawAudio::pcm16(16_000).duration(640),
            Duration::from_millis(20)
        );
        assert_eq!(RawAudio::g711().duration(8_000), Duration::from_secs(1));
        assert_eq!(
            RawAudio::new(48_000, 2, 2).duration(192_000),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn slower_format_gives_the_longer_duration() {
        let pcm = RawAudio::pcm16(24_000);
        assert_eq!(pcm.slower(RawAudio::g711()), RawAudio::g711());
        assert_eq!(RawAudio::g711().slower(pcm), RawAudio::g711());
    }

    #[test]
    fn wav_uses_the_format_chunk_and_the_declared_data_size() {
        let mut file = wav(16_000, 2, &vec![0; 64_000], 64_000);
        file.extend_from_slice(b"LIST\x04\0\0\0tail");
        assert_duration(AudioClock::wav(), &file, Duration::from_secs(1));
    }

    #[test]
    fn streaming_wav_with_unknown_size_counts_every_byte() {
        for declared in [0, u32::MAX] {
            let file = wav(24_000, 1, &vec![0; 24_000], declared);
            assert_duration(AudioClock::wav(), &file, Duration::from_millis(500));
        }
    }

    #[test]
    fn compressed_wav_is_not_measurable() {
        let mut file = wav(16_000, 1, &[0; 100], 100);
        let format_tag = file.windows(4).position(|w| w == b"fmt ").unwrap() + 8;
        file[format_tag] = 0x11;
        assert_eq!(measure(AudioClock::wav(), &file, 16), None);
    }

    #[test]
    fn mp3_sums_frames_and_skips_tags() {
        // MPEG-1 Layer III, 128 kbps, 44.1 kHz, no padding: 417 bytes, 1152 samples.
        let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
        frame.resize(417, 0);
        let mut file = b"ID3\x04\0\0\0\0\0\x05hello".to_vec();
        for _ in 0..100 {
            file.extend_from_slice(&frame);
        }
        file.extend_from_slice(b"TAG");
        file.resize(file.len() + 125, 0);
        let expected = Duration::from_secs_f64(100.0 * 1_152.0 / 44_100.0);
        assert_duration(AudioClock::mp3(), &file, expected);
        assert_duration(AudioClock::sniff(&file), &file, expected);
    }

    #[test]
    fn adts_sums_frames() {
        // 24 kHz, frame length 100, one raw data block: 1024 samples.
        let mut frame = vec![0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC];
        frame.resize(100, 0);
        let file = frame.repeat(48);
        let expected = Duration::from_secs_f64(48.0 * 1_024.0 / 24_000.0);
        assert_duration(AudioClock::aac(), &file, expected);
        assert_duration(AudioClock::sniff(&file), &file, expected);
    }

    fn ogg_page(flags: u8, granule: u64, body: &[u8]) -> Vec<u8> {
        let mut page = b"OggS\0".to_vec();
        page.push(flags);
        page.extend_from_slice(&granule.to_le_bytes());
        page.extend_from_slice(&[0; 12]);
        page.push(1);
        page.push(body.len() as u8);
        page.extend_from_slice(body);
        page
    }

    #[test]
    fn ogg_opus_uses_the_last_granule_minus_the_pre_skip() {
        let mut head = b"OpusHead\x01\x01".to_vec();
        head.extend_from_slice(&312u16.to_le_bytes());
        head.extend_from_slice(&[0; 7]);
        let mut file = ogg_page(0x02, 0, &head);
        file.extend(ogg_page(0, 48_312, &[1; 200]));
        file.extend(ogg_page(0, u64::MAX, &[2; 200]));
        file.extend(ogg_page(0x04, 96_312, &[3; 200]));
        assert_duration(AudioClock::sniff(&file), &file, Duration::from_secs(2));
    }

    #[test]
    fn chained_ogg_streams_add_up() {
        let mut head = b"OpusHead\x01\x01".to_vec();
        head.extend_from_slice(&312u16.to_le_bytes());
        head.extend_from_slice(&[0; 7]);
        let mut stream = ogg_page(0x02, 0, &head);
        stream.extend(ogg_page(0x04, 48_312, &[1; 200]));
        let file = stream.repeat(3);
        assert_duration(AudioClock::sniff(&file), &file, Duration::from_secs(3));
    }

    #[test]
    fn ogg_without_opus_is_not_measurable() {
        let file = ogg_page(0x02, 0, b"\x01vorbis-and-more-bytes");
        assert_eq!(measure(AudioClock::sniff(&file), &file, 5), None);
    }

    #[test]
    fn flac_reads_stream_info() {
        let mut file = b"fLaC\0\0\0\x22".to_vec();
        file.extend_from_slice(&[0; 10]);
        // 44.1 kHz, mono, 16-bit, 88_200 samples.
        file.extend_from_slice(&[0x0A, 0xC4, 0x40, 0xF0, 0x00, 0x01, 0x58, 0x88]);
        file.extend_from_slice(&[0; 16]);
        assert_duration(AudioClock::sniff(&file), &file, Duration::from_secs(2));
    }

    #[test]
    fn wav_with_an_inconsistent_frame_size_is_not_measurable() {
        let mut file = wav(16_000, 1, &[0; 3_200], 3_200);
        let block_align = file.windows(4).position(|w| w == b"fmt ").unwrap() + 20;
        file[block_align] = 64;
        assert_eq!(measure(AudioClock::wav(), &file, 16), None);
    }

    fn element(id: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        // A two-byte size.
        out.extend_from_slice(&(0x4000 | body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn webm_block(relative: i16) -> Vec<u8> {
        let mut body = vec![0x81];
        body.extend_from_slice(&relative.to_be_bytes());
        body.extend_from_slice(&[0x80; 200]);
        element(&[0xA3], &body)
    }

    #[test]
    fn webm_uses_the_last_block_of_the_last_cluster() {
        const UNKNOWN_SIZE: [u8; 8] = [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        // A browser recorder writes a segment and clusters of unknown size, without a duration.
        let mut file = element(&[0x1A, 0x45, 0xDF, 0xA3], &[0; 20]);
        file.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]);
        file.extend_from_slice(&UNKNOWN_SIZE);
        file.extend(element(
            &[0x15, 0x49, 0xA9, 0x66],
            &element(&[0x2A, 0xD7, 0xB1], &1_000_000u32.to_be_bytes()),
        ));
        file.extend(element(&[0x16, 0x54, 0xAE, 0x6B], &[0; 60]));
        for start in [0u16, 5_000] {
            file.extend_from_slice(&[0x1F, 0x43, 0xB6, 0x75]);
            file.extend_from_slice(&UNKNOWN_SIZE);
            file.extend(element(&[0xE7], &start.to_be_bytes()));
            for block in 0..50 {
                file.extend(webm_block(block * 60));
            }
        }
        // The last block starts at 5_000 + 49 * 60 ms.
        let expected = Duration::from_millis(7_940) + LAST_WEBM_BLOCK;
        assert_duration(AudioClock::sniff(&file), &file, expected);
    }

    fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    fn mp4_file(movie_header: &[u8]) -> Vec<u8> {
        let mut file = mp4_box(b"ftyp", b"M4A \0\0\0\0");
        file.extend(mp4_box(b"mdat", &[7; 500]));
        let mut movie = mp4_box(b"mvhd", movie_header);
        movie.extend(mp4_box(b"trak", &[0; 40]));
        file.extend(mp4_box(b"moov", &movie));
        file
    }

    #[test]
    fn mp4_reads_the_movie_header() {
        let mut version_0 = vec![0; 12];
        version_0.extend_from_slice(&1_000u32.to_be_bytes());
        version_0.extend_from_slice(&12_345u32.to_be_bytes());
        version_0.resize(100, 0);
        let file = mp4_file(&version_0);
        assert_duration(
            AudioClock::sniff(&file),
            &file,
            Duration::from_millis(12_345),
        );

        let mut version_1 = vec![1];
        version_1.resize(20, 0);
        version_1.extend_from_slice(&44_100u32.to_be_bytes());
        version_1.extend_from_slice(&88_200u64.to_be_bytes());
        version_1.resize(112, 0);
        let file = mp4_file(&version_1);
        assert_duration(AudioClock::sniff(&file), &file, Duration::from_secs(2));
    }

    #[test]
    fn fragmented_mp4_is_not_measurable() {
        let mut header = vec![0; 12];
        header.extend_from_slice(&1_000u32.to_be_bytes());
        header.resize(100, 0);
        let file = mp4_file(&header);
        assert_eq!(measure(AudioClock::sniff(&file), &file, 9), None);
    }

    #[test]
    fn unknown_containers_have_no_duration() {
        let data = [0x42; 64];
        assert_eq!(measure(AudioClock::sniff(&data), &data, 8), None);
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let data: Vec<u8> = std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .take(20_000)
        .collect();
        for clock in [
            AudioClock::wav(),
            AudioClock::mp3(),
            AudioClock::aac(),
            AudioClock::ogg_opus(),
            AudioClock::webm(),
            AudioClock::mp4(),
        ] {
            for offset in 0..64 {
                measure(clock.clone(), &data[offset..], 777);
            }
        }
    }
}
