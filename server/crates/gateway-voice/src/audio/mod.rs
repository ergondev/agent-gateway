//! Audio duration measurement without a decoder.
//!
//! The gateway meters audio before it forwards it, and the client can write any duration into the
//! header of a container. So a duration here is the sum of the audio frames that a decoder plays.
//! Audio that the gateway cannot measure like this has no duration, and the gateway refuses it.

mod aac;
mod aac_tables;
mod disguise;
mod flac;
mod frames;
mod mp4;
mod ogg;
mod opus;
mod wav;
mod webm;

use std::time::Duration;

use self::frames::Frames;
use self::ogg::Ogg;
use self::wav::Wav;
use self::webm::Webm;

const NANOS_PER_SEC: u128 = 1_000_000_000;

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

/// A kind of audio file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileFormat {
    Wav,
    Mp3,
    /// AAC in ADTS frames.
    Aac,
    Flac,
    /// Opus in Ogg pages.
    Ogg,
    /// WebM or Matroska.
    Webm,
    /// MP4 or M4A.
    Mp4,
}

impl FileFormat {
    /// Finds the format from the first bytes of a file.
    pub(crate) fn detect(head: &[u8]) -> Option<Self> {
        if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WAVE") {
            Some(Self::Wav)
        } else if head.starts_with(b"OggS") {
            Some(Self::Ogg)
        } else if head.starts_with(b"fLaC") {
            Some(Self::Flac)
        } else if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            Some(Self::Webm)
        } else if head.get(4..8) == Some(b"ftyp") {
            Some(Self::Mp4)
        } else if head.starts_with(b"ID3") || frames::mpeg_len(head).is_some() {
            Some(Self::Mp3)
        } else if frames::adts_len(head).is_some() {
            Some(Self::Aac)
        } else {
            None
        }
    }

    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Wav => "audio/wav",
            Self::Mp3 => "audio/mpeg",
            Self::Aac => "audio/aac",
            Self::Flac => "audio/flac",
            Self::Ogg => "audio/ogg",
            Self::Webm => "audio/webm",
            Self::Mp4 => "audio/mp4",
        }
    }

    /// A clock for a format that the gateway can measure while it arrives.
    pub(crate) fn clock(self) -> Option<AudioClock> {
        match self {
            Self::Wav => Some(AudioClock::wav()),
            Self::Mp3 => Some(AudioClock::mp3()),
            Self::Aac => Some(AudioClock::aac()),
            Self::Ogg => Some(AudioClock::ogg_opus()),
            Self::Webm => Some(AudioClock::webm()),
            Self::Flac | Self::Mp4 => None,
        }
    }
}

/// Measures a complete file including deep per-sample AAC validation.
pub(crate) fn measure(file: &[u8]) -> Option<(FileFormat, Duration)> {
    let (format, duration) = measure_header(file)?;
    validate_deep(file, format).then_some((format, duration))
}

/// Measures a complete file using cheap container/header checks only.
///
/// For MP4/M4A and raw ADTS `.aac`, per-sample `symphonia-codec-aac` decoding is deferred to
/// [`validate_deep`] so callers can reject over-budget durations with `429` before spending CPU on
/// decoding. For all other formats, this performs the full validation.
pub(crate) fn measure_header(file: &[u8]) -> Option<(FileFormat, Duration)> {
    let format = FileFormat::detect(file)?;
    let duration = match format {
        FileFormat::Flac => flac::duration(file)?,
        FileFormat::Mp4 => mp4::header_duration(file)?,
        _ => {
            let mut clock = format.clock()?;
            clock.push(file);
            clock.finish()?
        }
    };
    let duration = match format {
        FileFormat::Wav if disguise::in_samples(file) => return None,
        FileFormat::Mp3 | FileFormat::Aac if disguise::in_frames(file) => return None,
        // A decoder can choose the codec that the first frame does not have.
        FileFormat::Mp3 => with_frames(file, duration, Frames::adts())?,
        // Raw ADTS files are already decoded frame-by-frame in `validate_deep`; check for
        // chained MP3 frames whose duration could under-bill the stream rather than isolated
        // 4-byte sync coincidences inside AAC payloads.
        FileFormat::Aac if frames::hides_mp3_chain(file, duration) => return None,
        _ => duration,
    };
    Some((format, duration))
}

/// Runs deep per-sample AAC validation for formats deferred by [`measure_header`].
pub(crate) fn validate_deep(file: &[u8], format: FileFormat) -> bool {
    match format {
        FileFormat::Mp4 => mp4::validate_samples(file),
        FileFormat::Aac => aac_adts_valid(file),
        _ => true,
    }
}

/// Validates every ADTS frame payload in a raw `.aac` file with `symphonia-codec-aac`.
///
/// Refuses files where any frame fails AAC-LC decoding or carries trailing bytes after `ID_END`
/// (such as nested ADTS headers with non-zero layer bits or extra packed blocks).
fn aac_adts_valid(file: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut validator: Option<aac::AacValidator> = None;
    let mut expected_rate: Option<u64> = None;
    let mut expected_channels: Option<u8> = None;
    let mut frames_seen = 0usize;

    // Skip leading ID3v2 tag or zero padding matching `frames::before_the_first_frame`.
    while pos < file.len() {
        if file[pos] == 0 {
            pos += 1;
            continue;
        }
        if file[pos..].starts_with(b"ID3") {
            let Some(hdr) = file.get(pos..pos + 10) else {
                return false;
            };
            if hdr[3] == 0xFF
                || hdr[4] == 0xFF
                || (hdr[3] != 4 && hdr[5] & 0x10 != 0)
                || hdr[6..10].iter().any(|&b| b > 0x7F)
            {
                return false;
            }
            let size = hdr[6..10]
                .iter()
                .fold(0usize, |acc, &b| (acc << 7) | usize::from(b));
            let footer = if hdr[3] == 4 && hdr[5] & 0x10 != 0 {
                10
            } else {
                0
            };
            pos = match pos.checked_add(10 + size + footer) {
                Some(next) if next <= file.len() => next,
                _ => return false,
            };
            continue;
        }
        break;
    }

    while pos < file.len() {
        let rest = &file[pos..];
        if rest.starts_with(b"ID3") {
            let Some(hdr) = rest.get(..10) else {
                return false;
            };
            if hdr[3] == 0xFF
                || hdr[4] == 0xFF
                || (hdr[3] != 4 && hdr[5] & 0x10 != 0)
                || hdr[6..10].iter().any(|&b| b > 0x7F)
            {
                return false;
            }
            let size = hdr[6..10]
                .iter()
                .fold(0usize, |acc, &b| (acc << 7) | usize::from(b));
            let footer = if hdr[3] == 4 && hdr[5] & 0x10 != 0 {
                10
            } else {
                0
            };
            // Refuse non-empty mid-stream ID3 tags in raw ADTS so containers cannot be hidden
            // between AAC frames.
            if size > 0 || footer > 0 {
                return false;
            }
            pos = match pos.checked_add(10) {
                Some(next) if next <= file.len() => next,
                _ => return false,
            };
            continue;
        }
        let Some((frame_len, header_len, rate, channels, blocks)) = frames::adts_frame_info(rest)
        else {
            return false;
        };
        // Only single-block ADTS frames can be strictly validated per packet.
        if blocks != 1 {
            return false;
        }
        let Some(end) = pos.checked_add(frame_len) else {
            return false;
        };
        // Allow truncated final frame only? No: refuse incomplete frames for exact payload checks.
        let Some(payload) = file.get(pos + header_len..end) else {
            return false;
        };
        if let Some(prev_rate) = expected_rate {
            if prev_rate != rate {
                return false;
            }
        } else {
            expected_rate = Some(rate);
        }
        if let Some(prev_ch) = expected_channels {
            if prev_ch != channels {
                return false;
            }
        } else {
            expected_channels = Some(channels);
        }
        if validator.is_none() {
            let Ok(rate_u32) = u32::try_from(rate) else {
                return false;
            };
            validator = aac::AacValidator::from_adts(rate_u32, channels);
        }
        let Some(dec) = validator.as_mut() else {
            return false;
        };
        if !dec.validate_sample(payload) {
            return false;
        }
        frames_seen += 1;
        pos = end;
    }
    frames_seen > 0
}

/// The longer one of a duration and the frames of another codec, at any place in the file. `None` when
/// more of those are inside others.
fn with_frames(file: &[u8], duration: Duration, other: Frames) -> Option<Duration> {
    let mut units = UnitClock::new(Container::Frames(Box::new(other.anywhere())));
    units.push(file);
    let Container::Frames(other) = &units.container else {
        return None;
    };
    let total = duration.max(other.elapsed().unwrap_or_default());
    (!other.hides_frames(total)).then_some(total)
}

/// Measures an audio stream that arrives in chunks of any size.
#[derive(Debug, Clone)]
pub(crate) struct AudioClock {
    kind: ClockKind,
}

#[derive(Debug, Clone)]
enum ClockKind {
    Raw { format: RawAudio, bytes: u64 },
    Wav(Wav),
    Units(Box<UnitClock>),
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
            kind: ClockKind::Wav(Wav::default()),
        }
    }

    pub(crate) fn mp3() -> Self {
        Self::units(Container::Frames(Box::new(Frames::mp3())))
    }

    /// AAC in ADTS frames.
    pub(crate) fn aac() -> Self {
        Self::units(Container::Frames(Box::new(Frames::adts())))
    }

    /// Opus in Ogg pages.
    pub(crate) fn ogg_opus() -> Self {
        Self::units(Container::Ogg(Ogg::default()))
    }

    fn webm() -> Self {
        Self::units(Container::Webm(Webm::default()))
    }

    pub(crate) fn unknown() -> Self {
        Self {
            kind: ClockKind::Unknown,
        }
    }

    fn units(container: Container) -> Self {
        Self {
            kind: ClockKind::Units(Box::new(UnitClock::new(container))),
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
            ClockKind::Units(units) => units.push(chunk),
            ClockKind::Unknown => {}
        }
    }

    /// Whether the audio has something that the clock cannot measure. A client could hide audio
    /// there.
    pub(crate) fn is_broken(&self) -> bool {
        match &self.kind {
            ClockKind::Raw { .. } => false,
            ClockKind::Wav(wav) => wav.is_broken(),
            ClockKind::Units(units) => units.is_broken(),
            ClockKind::Unknown => true,
        }
    }

    /// Duration of the audio so far, or `None` before the first audio.
    pub(crate) fn elapsed(&self) -> Option<Duration> {
        match &self.kind {
            ClockKind::Raw { format, bytes } => Some(format.duration(*bytes)),
            ClockKind::Wav(wav) => wav.elapsed(),
            ClockKind::Units(units) => units.container.elapsed(),
            ClockKind::Unknown => None,
        }
    }

    /// Duration of a complete file, or `None` when the gateway cannot measure all of it.
    fn finish(&self) -> Option<Duration> {
        let is_complete = match &self.kind {
            ClockKind::Units(units) => units.is_complete(),
            _ => true,
        };
        (is_complete && !self.is_broken())
            .then(|| self.elapsed())
            .flatten()
    }
}

fn nanos_to_duration(nanos: u128) -> Duration {
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

fn samples_to_duration(samples: u64, sample_rate: u64) -> Duration {
    nanos_to_duration((u128::from(samples) * NANOS_PER_SEC).div_ceil(u128::from(sample_rate)))
}

/// Reads a big-endian number of at most 8 bytes.
fn big_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

/// What a container finds at the start of some bytes.
enum Parsed {
    /// The container needs this many bytes to know, which is more than it has.
    NeedMore(usize),
    /// A unit of this length, such as a page or a frame.
    Unit(usize),
    /// The container does not know what a decoder does with these bytes.
    Broken,
}

#[derive(Debug, Clone)]
enum Container {
    Frames(Box<Frames>),
    Ogg(Ogg),
    Webm(Webm),
}

impl Container {
    /// Sees all bytes of the file before `parse` does, also those inside a unit.
    fn scan(&mut self, bytes: &[u8]) {
        match self {
            Self::Frames(frames) => frames.scan(bytes),
            Self::Ogg(_) => {}
            Self::Webm(webm) => webm.scan(bytes),
        }
    }

    fn parse(&mut self, at: u64, bytes: &[u8]) -> Parsed {
        match self {
            Self::Frames(frames) => frames.parse(bytes),
            Self::Ogg(ogg) => ogg.parse(bytes),
            Self::Webm(webm) => webm.parse(at, bytes),
        }
    }

    fn elapsed(&self) -> Option<Duration> {
        match self {
            Self::Frames(frames) => frames.elapsed(),
            Self::Ogg(ogg) => ogg.elapsed(),
            Self::Webm(webm) => webm.elapsed(),
        }
    }
}

/// Splits a stream into the units of its container. It keeps only the start of a unit in memory.
#[derive(Debug, Clone)]
struct UnitClock {
    container: Container,
    /// The place of `start` in the file.
    at: u64,
    start: Vec<u8>,
    wanted: usize,
    /// Bytes of the last unit that did not arrive yet.
    skip: usize,
    is_broken: bool,
}

impl UnitClock {
    fn new(container: Container) -> Self {
        Self {
            container,
            at: 0,
            start: Vec::new(),
            wanted: 1,
            skip: 0,
            is_broken: false,
        }
    }

    fn push(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && !self.is_broken {
            let wanted = match self.skip {
                0 => self.wanted - self.start.len(),
                skip => skip,
            };
            let (taken, rest) = chunk.split_at(wanted.min(chunk.len()));
            chunk = rest;
            self.container.scan(taken);
            if self.skip > 0 {
                self.skip -= taken.len();
                self.at += taken.len() as u64;
                continue;
            }
            self.start.extend_from_slice(taken);
            if self.start.len() == self.wanted {
                self.parse();
            }
        }
    }

    fn parse(&mut self) {
        self.wanted = 1;
        while !self.start.is_empty() {
            match self.container.parse(self.at, &self.start) {
                Parsed::NeedMore(wanted) => {
                    self.wanted = wanted;
                    return;
                }
                Parsed::Unit(len) => {
                    let here = len.min(self.start.len());
                    self.start.drain(..here);
                    self.at += here as u64;
                    self.skip = len - here;
                }
                Parsed::Broken => {
                    self.is_broken = true;
                    return;
                }
            }
        }
    }

    fn is_broken(&self) -> bool {
        self.is_broken
            || match &self.container {
                Container::Frames(frames) => {
                    let total = frames.elapsed().unwrap_or_default();
                    frames.is_noise()
                        || frames.changes_format()
                        || (!frames.is_adts() && frames.hides_frames(total))
                }
                Container::Ogg(_) => false,
                Container::Webm(webm) => webm.hides_audio(self.at),
            }
    }

    /// A stream of frames can end in the middle of one, because recorders just stop.
    fn is_complete(&self) -> bool {
        matches!(self.container, Container::Frames(_)) || (self.skip == 0 && self.start.is_empty())
    }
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

    /// Every chunk size must give the same answer, because networks split audio at any byte.
    fn measure_in_chunks(file: &[u8]) -> Option<Duration> {
        let whole = measure(file).map(|(_, duration)| duration);
        if let Some(clock) = FileFormat::detect(file).and_then(FileFormat::clock) {
            let mut alone = None;
            for size in [file.len().max(1), 1, 2, 3, 7, 64, 1_000] {
                let mut clock = clock.clone();
                file.chunks(size).for_each(|chunk| clock.push(chunk));
                let measured = clock.finish();
                assert!(whole.is_none() || measured.is_some(), "chunk size {size}");
                let expected = *alone.get_or_insert(measured);
                assert_eq!(measured, expected, "chunk size {size}");
            }
        }
        whole
    }

    pub(super) fn assert_duration(file: &[u8], expected: Duration) {
        let measured = measure_in_chunks(file).expect("measurable audio");
        let drift = measured.abs_diff(expected);
        assert!(
            drift < Duration::from_micros(10),
            "measured {measured:?}, expected {expected:?}"
        );
    }

    pub(super) fn assert_refused(file: &[u8]) {
        assert_eq!(measure_in_chunks(file), None);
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
    fn unknown_formats_have_no_duration() {
        assert_refused(&[0x42; 64]);
        assert_refused(b"");
        assert!(AudioClock::unknown().is_broken());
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
        let starts: [&[u8]; 8] = [
            b"RIFF\0\0\0\0WAVE",
            b"OggS\0\x02",
            b"fLaC\x80\0\0\x22",
            &[0x1A, 0x45, 0xDF, 0xA3, 0x80, 0x18, 0x53, 0x80, 0x67, 0xFF],
            b"\0\0\0\x08ftyp\0\0\x20\0moov",
            b"ID3\x04\0\0\0\0\0\0",
            &[0xFF, 0xFB, 0x90, 0x00],
            &[0xFF, 0xF1, 0x58, 0x40, 0x0C, 0x9F, 0xFC],
        ];
        for start in starts {
            for offset in 0..64 {
                measure(&[start, &data[offset..]].concat());
            }
        }
    }
}
