//! AAC in MP4 or M4A files (ISO/IEC 14496-12 and 14496-14).

use std::time::Duration;

use super::frames::max_aac_block;
use super::{big_endian, samples_to_duration};

/// Samples in one AAC frame. Some encoders use 960.
const FRAME_SAMPLES: u64 = 1_024;

/// Counts the AAC frames of a file.
///
/// The duration at the start of the file is not used, because the client can write any number
/// there. A decoder plays all entries of the sample size table.
///
/// Decoders look for boxes at different places. So a box that matters must be there once, at any
/// depth. A fragmented file has more tables, and is not supported.
pub(super) fn duration(file: &[u8]) -> Option<Duration> {
    let mut movie = None;
    for part in boxes(file) {
        match part? {
            (b"mdat", _) => {}
            (b"moov", body) if movie.is_none() => movie = Some(body),
            (b"moov" | b"moof", _) => return None,
            (_, body) => {
                if ["moov", "moof", "trak"].iter().any(|name| has(body, name)) {
                    return None;
                }
            }
        }
    }
    let movie = movie?;
    if ["moof", "mvex", "cmov"].iter().any(|name| has(movie, name)) {
        return None;
    }
    let mut longest = None;
    let mut tracks = 0;
    for part in boxes(movie) {
        if let (b"trak", body) = part? {
            tracks += 1;
            if !is_other_media(body) {
                longest = longest.max(Some(track(body)?));
            }
        }
    }
    (find(movie, "trak").count() == tracks)
        .then_some(longest)
        .flatten()
}

type Box<'a> = (&'a [u8; 4], &'a [u8]);

/// The boxes in a file or in a parent box, with their content. `None` is a broken one.
fn boxes(mut bytes: &[u8]) -> impl Iterator<Item = Option<Box<'_>>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let next = split(bytes);
        bytes = next.map_or(&[], |(_, rest)| rest);
        Some(next.map(|(first, _)| first))
    })
}

fn split(bytes: &[u8]) -> Option<(Box<'_>, &[u8])> {
    let name = bytes.get(4..8)?.try_into().ok()?;
    let (start, len) = match big_endian(&bytes[..4]) {
        // The box continues to the end.
        0 => (8, bytes.len()),
        1 => (16, usize::try_from(big_endian(bytes.get(8..16)?)).ok()?),
        len => (8, len as usize),
    };
    Some(((name, bytes.get(start..len)?), &bytes[len..]))
}

/// The places of a name at any depth.
fn find<'a>(bytes: &'a [u8], name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let is_name = move |(_, bytes): &(usize, &[u8])| *bytes == name.as_bytes();
    bytes
        .windows(4)
        .enumerate()
        .filter(is_name)
        .map(|(at, _)| at)
}

fn has(bytes: &[u8], name: &str) -> bool {
    find(bytes, name).next().is_some()
}

/// The content of the only box with this name at any depth.
fn only<'a>(bytes: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let mut places = find(bytes, name);
    let (Some(at), None) = (places.next(), places.next()) else {
        return None;
    };
    let ((_, body), _) = split(&bytes[at.checked_sub(4)?..])?;
    Some(body)
}

/// Whether a track is a video, or a text such as the names of chapters.
fn is_other_media(track: &[u8]) -> bool {
    let is_text = || {
        let description = only(track, "stsd").unwrap_or_default();
        let format = description.get(12..16).unwrap_or_default();
        number(description, 4) == Some(1)
            && [&b"text"[..], b"tx3g", b"tmcd", b"mebx"].contains(&format)
    };
    !has(track, "soun") && (has(track, "vide") || is_text())
}

/// The 32-bit number at a place.
fn number(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at.checked_add(4)?).map(big_endian)
}

fn track(track: &[u8]) -> Option<Duration> {
    let description = only(track, "stsd")?;
    if number(description, 4)? != 1 || description.get(12..16)? != b"mp4a" {
        return None;
    }
    let (rate, channels) = aac_config(only(description, "esds")?)?;
    let sizes = only(track, "stsz")?;
    let frames = number(sizes, 8)?;
    // A decoder plays all blocks in an entry, but an encoder writes one.
    if largest_frame(sizes)? > max_aac_block(channels) as u64 {
        return None;
    }
    if has(track, "stz2") || !plays_once(track) {
        return None;
    }

    // The times must agree with the frames, because some decoders split the audio by them.
    let header = only(track, "mdhd")?;
    let scale = number(header, if header.first()? == &1 { 20 } else { 12 })?;
    let times = only(track, "stts")?;
    let (mut timed, mut ticks) = (0u64, 0u64);
    for entry in 0..usize::try_from(number(times, 4)?).ok()? {
        let at = 8 + 8 * entry;
        let (count, length) = (number(times, at)?, number(times, at + 4)?);
        if entry == 0 && length <= 1 {
            return None;
        }
        timed = timed.checked_add(count)?;
        ticks = ticks.checked_add(count * length)?;
    }
    if scale == 0 || timed != frames {
        return None;
    }
    let audio = samples_to_duration(frames * FRAME_SAMPLES, rate);
    let last_frame = samples_to_duration(FRAME_SAMPLES + 1, rate);
    (audio <= samples_to_duration(ticks, scale).saturating_add(last_frame)).then_some(audio)
}

/// The size of the largest entry in a sample size table.
fn largest_frame(sizes: &[u8]) -> Option<u64> {
    let (size_of_all, count) = (number(sizes, 4)?, number(sizes, 8)?);
    if size_of_all != 0 {
        return Some(size_of_all);
    }
    let len = usize::try_from(count).ok()?.checked_mul(4)?;
    let entries = sizes.get(12..12usize.checked_add(len)?)?;
    Some(entries.chunks(4).map(big_endian).max().unwrap_or_default())
}

/// An edit list can play the same audio again and again.
fn plays_once(track: &[u8]) -> bool {
    if !has(track, "elst") {
        return true;
    }
    let played = || {
        let list = only(track, "elst")?;
        // The place of the media time in an entry, and the length of both.
        let (time_at, len) = if list.first()? == &1 {
            (8, 20)
        } else {
            (4, 12)
        };
        let count = usize::try_from(number(list, 4)?).ok()?;
        let entries = list.get(8..8usize.checked_add(count.checked_mul(len)?)?)?;
        // A negative time is silence.
        let is_audio = |entry: &&[u8]| entry[time_at] & 0x80 == 0;
        Some(entries.chunks(len).filter(is_audio).count())
    };
    played().is_some_and(|count| count <= 1)
}

/// The sample rate and the channels in the configuration of the AAC decoder.
fn aac_config(esds: &[u8]) -> Option<(u64, u8)> {
    const RATES: [u64; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let stream = descriptor(esds.get(4..)?, 3)?;
    // Optional fields, which no encoder writes to a file.
    if stream.get(2)? & 0xE0 != 0 {
        return None;
    }
    let decoder = descriptor(&stream[3..], 4)?;
    // AAC of MPEG-4, or of MPEG-2.
    if !matches!(decoder.first()?, 0x40 | 0x66..=0x68) {
        return None;
    }
    let config = descriptor(decoder.get(13..)?, 5)?;

    let mut bits = config
        .iter()
        .take(8)
        .fold(0, |all, &b| (all << 8) | u64::from(b));
    bits <<= 8 * (8 - config.len().min(8));
    let mut take = |count: u32| {
        let value = bits >> (64 - count);
        bits <<= count;
        value
    };
    let mut kind = take(5);
    let rate = match take(4) {
        15 => take(24),
        index => *RATES.get(index as usize)?,
    };
    let channels = take(4) as u8;
    // HE-AAC. The rate above is the one of its AAC part, which has the same length.
    if matches!(kind, 5 | 29) {
        if take(4) == 15 {
            take(24);
        }
        kind = take(5);
    }
    // Main, LC and LTP.
    let is_known = matches!(kind, 1 | 2 | 4) && (7_350..=96_000).contains(&rate);
    is_known.then_some((rate, channels))
}

/// The content of an MPEG-4 descriptor with this tag.
fn descriptor(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    let (&first, mut rest) = bytes.split_first()?;
    let mut len = 0;
    for _ in 0..4 {
        let (&byte, more) = rest.split_first()?;
        rest = more;
        len = (len << 7) | usize::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            break;
        }
    }
    (first == tag).then(|| rest.get(..len)).flatten()
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    fn boxed(name: &str, body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
        out
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    struct Track {
        handler: &'static str,
        format: &'static str,
        /// The configuration of the decoder: LC at 16 kHz.
        config: Vec<u8>,
        frames: u32,
        /// The size of all frames, or 0 and the size of each one.
        sizes: Vec<u32>,
        times: Vec<u32>,
        edits: Vec<u32>,
        extra: Vec<u8>,
    }

    impl Default for Track {
        fn default() -> Self {
            Self {
                handler: "soun",
                format: "mp4a",
                config: vec![0x14, 0x08],
                frames: 125,
                sizes: vec![100],
                times: vec![0, 1, 125, 1_024],
                edits: vec![0, 1, 8_000, 0, 0x1_0000],
                extra: vec![],
            }
        }
    }

    impl Track {
        fn size_table(&self) -> Vec<u8> {
            let (all, each) = match self.sizes[..] {
                [size] => (size, &[][..]),
                _ => (0, &self.sizes[1..]),
            };
            [words(&[0, all, self.frames]), words(each)].concat()
        }

        fn build(&self) -> Vec<u8> {
            let config = [&[5, self.config.len() as u8][..], &self.config].concat();
            let decoder = [&[4, 13 + config.len() as u8, 0x40][..], &[0; 12], &config].concat();
            let stream = [&[3, 0x80, 3 + decoder.len() as u8, 0, 1, 0][..], &decoder].concat();
            let esds = boxed("esds", &[&[0; 4][..], &stream].concat());
            let entry = boxed(self.format, &[&[0; 28][..], &esds].concat());
            let table = [
                boxed("stsd", &[words(&[0, 1]), entry].concat()),
                boxed("stts", &words(&self.times)),
                boxed("stsz", &self.size_table()),
            ];
            let name = [&[0; 8][..], self.handler.as_bytes(), &[0; 13]].concat();
            let media = [
                boxed("mdhd", &words(&[0, 0, 0, 16_000, 1, 0])),
                boxed("hdlr", &name),
                boxed("minf", &boxed("stbl", &table.concat())),
            ];
            let parts = [
                boxed("edts", &boxed("elst", &words(&self.edits))),
                boxed("mdia", &media.concat()),
                self.extra.clone(),
            ];
            boxed("trak", &parts.concat())
        }
    }

    fn file(tracks: &[Track]) -> Vec<u8> {
        // The movie header claims one tick.
        let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
        tracks.iter().for_each(|track| movie.extend(track.build()));
        let parts = [
            boxed("ftyp", b"M4A \0\0\0\0"),
            boxed("mdat", &[7; 500]),
            boxed("moov", &movie),
        ];
        parts.concat()
    }

    #[test]
    fn frames_give_the_length() {
        assert_duration(&file(&[Track::default()]), Duration::from_secs(8));
        // HE-AAC with 16 kHz inside 32 kHz, and a sample rate that is not in the table.
        for config in [
            vec![0x2C, 0x0A, 0x88, 0x00],
            vec![0x17, 0x80, 0x1F, 0x40, 0x08],
        ] {
            let track = Track {
                config,
                ..Track::default()
            };
            assert_duration(&file(&[track]), Duration::from_secs(8));
        }
    }

    #[test]
    fn the_longest_audio_track_counts() {
        let longer = Track {
            frames: 250,
            times: vec![0, 2, 249, 1_024, 1, 500],
            edits: vec![0, 2, 500, u32::MAX, 0x1_0000, 16_000, 0, 0x1_0000],
            ..Track::default()
        };
        let video = Track {
            handler: "vide",
            format: "avc1",
            frames: 9_000,
            ..Track::default()
        };
        let chapters = Track {
            handler: "text",
            format: "text",
            ..Track::default()
        };
        let file = file(&[Track::default(), video, longer, chapters]);
        assert_duration(&file, Duration::from_secs(16));
    }

    #[test]
    fn a_frame_has_one_block_at_most() {
        let mono = vec![0x14, 0x08];
        let (stereo, surround) = (vec![0x14, 0x10], vec![0x14, 0x38]);
        for (config, max) in [(mono, 800), (stereo, 1_600), (surround, 1_600)] {
            let each = |size: u32| [vec![0, size], vec![100; 124]].concat();
            for (sizes, passes) in [
                (vec![max], true),
                (vec![max + 1], false),
                (each(max), true),
                (each(max + 1), false),
                // The table ends too early.
                (vec![0, 100, 100], false),
            ] {
                let track = Track {
                    config: config.clone(),
                    sizes,
                    ..Track::default()
                };
                match passes {
                    true => assert_duration(&file(&[track]), Duration::from_secs(8)),
                    false => assert_refused(&file(&[track])),
                }
            }
        }
    }

    #[test]
    fn files_that_can_hide_audio_are_refused() {
        let good = || Track::default();
        for track in [
            // More frames than times, and times that make decoders split by bytes.
            Track {
                frames: 9_999,
                ..good()
            },
            Track {
                times: vec![0, 1, 125, 1],
                ..good()
            },
            Track {
                times: vec![0, 1, 125, 100],
                ..good()
            },
            // The same audio twice.
            Track {
                edits: vec![0, 2, 8_000, 0, 0x1_0000, 8_000, 0, 0x1_0000],
                ..good()
            },
            Track {
                format: "Opus",
                ..good()
            },
            Track {
                handler: "text",
                format: "Opus",
                ..good()
            },
            Track {
                handler: "vide",
                ..good()
            },
            // xHE-AAC, and a sample rate that no decoder has.
            Track {
                config: vec![0xF9, 0x48],
                ..good()
            },
            Track {
                config: vec![0x17, 0xFF, 0xFF, 0xFF, 0x88],
                ..good()
            },
            Track {
                extra: boxed("stsz", &words(&[0, 0, 9])),
                ..good()
            },
            Track {
                extra: boxed("udta", &good().build()),
                ..good()
            },
            Track {
                extra: boxed("mvex", &[]),
                ..good()
            },
        ] {
            assert_refused(&file(&[track]));
        }
        let file = file(&[good()]);
        for extra in [
            boxed("moof", &[]),
            boxed("moov", &[]),
            boxed("free", &boxed("moov", &[])),
            vec![0; 3],
        ] {
            assert_refused(&[file.as_slice(), &extra].concat());
        }
        assert_refused(&file[..file.len() - 1]);
    }
}
