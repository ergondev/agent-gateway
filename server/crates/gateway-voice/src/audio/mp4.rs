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
                longest = longest.max(Some(track(file, body)?));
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

fn track(file: &[u8], track: &[u8]) -> Option<Duration> {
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
    if !samples_lack_adts(file, track, sizes, frames)? {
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

/// Checks every sample payload using `stsc`, `stco`/`co64`, and `stsz`.
///
/// Validates that samples are non-zero in size, chunk byte ranges fit in `file`, and chunks do
/// not overlap so total work is bounded by `file.len()`.
///
/// A raw AAC access unit in MP4 cannot start with the ADTS sync word (`0xFFF`), cannot contain
/// trailing bytes after an `END` element (such as `0xE0` or `0xC1 0xC0`), and cannot end with a
/// structurally valid ADTS frame. If FFmpeg sees an ADTS header in a sample, it switches to the
/// sample rate in that header instead of `esds`, which can bypass the duration cap.
fn samples_lack_adts(file: &[u8], track: &[u8], sizes: &[u8], frames: u64) -> Option<bool> {
    if frames == 0 {
        return Some(true);
    }
    let frame_count = usize::try_from(frames).ok()?;
    // Every sample must be at least 1 byte and fit inside the file without overlap.
    if frame_count > file.len() {
        return None;
    }
    let size_of_all = number(sizes, 4)?;
    let fixed_size = if size_of_all != 0 {
        let size = usize::try_from(size_of_all).ok()?;
        if size == 0 || frame_count.checked_mul(size)? > file.len() {
            return None;
        }
        Some(size)
    } else {
        let needed = 12usize.checked_add(frame_count.checked_mul(4)?)?;
        if sizes.len() < needed {
            return None;
        }
        None
    };
    let sample_size = |index: usize| -> Option<usize> {
        if let Some(size) = fixed_size {
            Some(size)
        } else {
            let at = 12usize.checked_add(index.checked_mul(4)?)?;
            let size = usize::try_from(number(sizes, at)?).ok()?;
            (size > 0).then_some(size)
        }
    };

    let has_stco = has(track, "stco");
    let has_co64 = has(track, "co64");
    if has_stco == has_co64 {
        return None;
    }
    let (chunks_box, offset_width) = if has_stco {
        (only(track, "stco")?, 4usize)
    } else {
        (only(track, "co64")?, 8usize)
    };
    let chunk_count = usize::try_from(number(chunks_box, 4)?).ok()?;
    if chunk_count == 0 || chunk_count > file.len() {
        return None;
    }
    let chunks_len = chunk_count.checked_mul(offset_width)?;
    let chunk_entries = chunks_box.get(8..8usize.checked_add(chunks_len)?)?;
    let chunk_offset = |index: usize| -> Option<usize> {
        let start = index.checked_mul(offset_width)?;
        let raw = big_endian(chunk_entries.get(start..start.checked_add(offset_width)?)?);
        usize::try_from(raw).ok()
    };

    let stsc = only(track, "stsc")?;
    let sc_count = usize::try_from(number(stsc, 4)?).ok()?;
    if sc_count == 0 {
        return None;
    }
    let sc_len = sc_count.checked_mul(12)?;
    let sc_entries = stsc.get(8..8usize.checked_add(sc_len)?)?;
    let sc_entry = |index: usize| -> Option<(usize, usize)> {
        let start = index.checked_mul(12)?;
        let first_chunk = usize::try_from(number(sc_entries, start)?).ok()?;
        let per_chunk = usize::try_from(number(sc_entries, start.checked_add(4)?)?).ok()?;
        Some((first_chunk, per_chunk))
    };

    let mut prev_first = 0usize;
    for index in 0..sc_count {
        let (first_chunk, per_chunk) = sc_entry(index)?;
        if first_chunk <= prev_first || first_chunk > chunk_count || per_chunk == 0 {
            return None;
        }
        if index == 0 && first_chunk != 1 {
            return None;
        }
        prev_first = first_chunk;
    }

    // First pass: compute every chunk's byte range, enforce total_sample_bytes <= file.len(),
    // and refuse any overlapping chunks so the sample scan is strictly O(file.len()).
    let mut chunk_ranges: Vec<(usize, usize)> = Vec::new();
    let mut chunk_plans: Vec<(usize, usize, usize)> = Vec::new(); // (offset, first_sample, count)
    let mut total_bytes = 0usize;
    let mut sample_index = 0usize;
    let mut sc_index = 0usize;
    for chunk_index in 0..chunk_count {
        if sample_index == frame_count {
            break;
        }
        let chunk_number = chunk_index.checked_add(1)?;
        if sc_index + 1 < sc_count && sc_entry(sc_index + 1)?.0 == chunk_number {
            sc_index += 1;
        }
        let (_, per_chunk) = sc_entry(sc_index)?;
        let count = per_chunk.min(frame_count - sample_index);
        let start = chunk_offset(chunk_index)?;
        let mut chunk_bytes = 0usize;
        for i in 0..count {
            let len = sample_size(sample_index + i)?;
            chunk_bytes = chunk_bytes.checked_add(len)?;
            total_bytes = total_bytes.checked_add(len)?;
            if total_bytes > file.len() {
                return None;
            }
        }
        let end = start.checked_add(chunk_bytes)?;
        if end > file.len() {
            return None;
        }
        chunk_ranges.push((start, end));
        chunk_plans.push((start, sample_index, count));
        sample_index += count;
    }
    if sample_index != frame_count {
        return None;
    }
    chunk_ranges.sort_unstable_by_key(|&(start, _)| start);
    if chunk_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }

    // Second pass: inspect every sample payload (total bytes visited <= file.len()).
    for (start, first_sample, count) in chunk_plans {
        let mut offset = start;
        for i in 0..count {
            let len = sample_size(first_sample + i)?;
            let end = offset.checked_add(len)?;
            let sample = file.get(offset..end)?;
            if sample_has_adts(sample) {
                return Some(false);
            }
            offset = end;
        }
    }
    Some(true)
}

/// Checks whether a single raw AAC access unit begins with an ADTS sync word, has trailing bytes
/// after a leading `END` element (possibly preceded by `FIL`/`DSE` elements), or ends with a
/// structurally valid ADTS frame.
fn sample_has_adts(sample: &[u8]) -> bool {
    if sample.len() >= 2 && sample[0] == 0xFF && (sample[1] & 0xF0) == 0xF0 {
        return true;
    }
    if has_trailing_bytes_after_end(sample) {
        return true;
    }
    has_trailing_adts_frame(sample)
}

struct BitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            let byte = *self.bytes.get(self.pos / 8)?;
            let shift = 7 - (self.pos % 8);
            value = (value << 1) | u32::from((byte >> shift) & 1);
            self.pos += 1;
        }
        Some(value)
    }

    fn byte_align(&mut self) {
        let rem = self.pos % 8;
        if rem != 0 {
            self.pos += 8 - rem;
        }
    }

    fn skip_bytes(&mut self, count: usize) -> Option<()> {
        let bits = count.checked_mul(8)?;
        let next = self.pos.checked_add(bits)?;
        if next > self.bytes.len().checked_mul(8)? {
            return None;
        }
        self.pos = next;
        Some(())
    }

    fn remaining_bytes(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos.div_ceil(8))
    }
}

/// Walks leading `ID_FIL` (110) and `ID_DSE` (100) AAC syntactic elements. If an `ID_END` (111)
/// element is reached and bytes remain after byte alignment, returns `true`.
fn has_trailing_bytes_after_end(sample: &[u8]) -> bool {
    let mut bits = BitReader::new(sample);
    loop {
        let Some(element_id) = bits.read_bits(3) else {
            return false;
        };
        match element_id {
            // ID_DSE: 4-bit instance tag, 1-bit align flag, 8-bit count (+8-bit esc if 255).
            4 => {
                let Some(_) = bits.read_bits(4) else {
                    return false;
                };
                let Some(align) = bits.read_bits(1) else {
                    return false;
                };
                let Some(mut count) = bits.read_bits(8) else {
                    return false;
                };
                if count == 255 {
                    let Some(esc) = bits.read_bits(8) else {
                        return false;
                    };
                    count += esc;
                }
                if align != 0 {
                    bits.byte_align();
                }
                if bits.skip_bytes(count as usize).is_none() {
                    return false;
                }
            }
            // ID_FIL: 4-bit count (+8-bit esc_count - 1 if 15).
            6 => {
                let Some(mut count) = bits.read_bits(4) else {
                    return false;
                };
                if count == 15 {
                    let Some(esc) = bits.read_bits(8) else {
                        return false;
                    };
                    count = count + esc - 1;
                }
                if bits.skip_bytes(count as usize).is_none() {
                    return false;
                }
            }
            // ID_END: byte-align and refuse if any trailing bytes follow.
            7 => {
                bits.byte_align();
                return bits.remaining_bytes() > 0;
            }
            // Any other element (SCE/CPE/CCE/LFE/PCE): stop walking leading elements.
            _ => return false,
        }
    }
}

/// Returns `true` if any structurally valid ADTS frame inside `sample` ends exactly at
/// `sample.len()`. (Equivalent to any valid consecutive ADTS frame chain ending at `sample.len()`,
/// since the last frame in such a chain ends at `sample.len()`.)
fn has_trailing_adts_frame(sample: &[u8]) -> bool {
    let n = sample.len();
    if n < 7 {
        return false;
    }
    for pos in 0..=n - 7 {
        if let Some(frame_len) = adts_frame_len(sample, pos) {
            if pos.checked_add(frame_len) == Some(n) {
                return true;
            }
        }
    }
    false
}

/// Parses a 7-byte ADTS header at `pos` and returns `aac_frame_length` if structurally valid.
fn adts_frame_len(bytes: &[u8], pos: usize) -> Option<usize> {
    let hdr = bytes.get(pos..pos.checked_add(7)?)?;
    // 12-bit syncword 0xFFF and 2-bit layer 0b00.
    if hdr[0] != 0xFF || (hdr[1] & 0xF6) != 0xF0 {
        return None;
    }
    let sampling_freq_index = (hdr[2] >> 2) & 0x0F;
    if sampling_freq_index > 12 {
        return None;
    }
    let protection_absent = hdr[1] & 0x01;
    let min_header = if protection_absent == 0 { 9 } else { 7 };
    let frame_len = ((usize::from(hdr[3] & 0x03)) << 11)
        | (usize::from(hdr[4]) << 3)
        | usize::from(hdr[5] >> 5);
    (frame_len >= min_header).then_some(frame_len)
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

        fn sample_bytes_len(&self) -> usize {
            match self.sizes[..] {
                [size] => (self.frames as usize).saturating_mul(size as usize),
                _ => self.sizes[1..]
                    .iter()
                    .map(|&size| size as usize)
                    .sum::<usize>(),
            }
        }

        fn build_with_offset(&self, offset: u32) -> Vec<u8> {
            let config = [&[5, self.config.len() as u8][..], &self.config].concat();
            let decoder = [&[4, 13 + config.len() as u8, 0x40][..], &[0; 12], &config].concat();
            let stream = [&[3, 0x80, 3 + decoder.len() as u8, 0, 1, 0][..], &decoder].concat();
            let esds = boxed("esds", &[&[0; 4][..], &stream].concat());
            let entry = boxed(self.format, &[&[0; 28][..], &esds].concat());
            let table = [
                boxed("stsd", &[words(&[0, 1]), entry].concat()),
                boxed("stts", &words(&self.times)),
                boxed("stsc", &words(&[0, 1, 1, self.frames.max(1), 1])),
                boxed("stsz", &self.size_table()),
                boxed("stco", &words(&[0, 1, offset])),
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
        file_with_mdat(tracks, &[])
    }

    fn file_with_mdat(tracks: &[Track], mdat_prefix: &[u8]) -> Vec<u8> {
        let ftyp = boxed("ftyp", b"M4A \0\0\0\0");
        let needed = tracks
            .iter()
            .map(Track::sample_bytes_len)
            .max()
            .unwrap_or(0)
            .max(mdat_prefix.len())
            .clamp(500, 500_000);
        let mut mdat_body = vec![7u8; needed];
        let copy_len = mdat_prefix.len().min(mdat_body.len());
        mdat_body[..copy_len].copy_from_slice(&mdat_prefix[..copy_len]);
        let mdat_offset = (ftyp.len() + 8) as u32;
        // The movie header claims one tick.
        let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
        tracks
            .iter()
            .for_each(|track| movie.extend(track.build_with_offset(mdat_offset)));
        let parts = [ftyp, boxed("mdat", &mdat_body), boxed("moov", &movie)];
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
                extra: boxed("udta", &good().build_with_offset(0)),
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

    #[test]
    fn samples_with_adts_headers_are_refused() {
        let track = Track::default();
        // Clean raw samples pass.
        assert_duration(&file(&[Track::default()]), Duration::from_secs(8));

        // Only the first sample starts with an ADTS sync word (0xFFF1).
        let mut first_adts = vec![7u8; track.sample_bytes_len()];
        first_adts[0] = 0xFF;
        first_adts[1] = 0xF1;
        assert_refused(&file_with_mdat(&[Track::default()], &first_adts));

        // Only a later sample (index 10) starts with an ADTS sync word (0xFFF9).
        let mut later_adts = vec![7u8; track.sample_bytes_len()];
        let at = 10 * 100;
        later_adts[at] = 0xFF;
        later_adts[at + 1] = 0xF9;
        assert_refused(&file_with_mdat(&[Track::default()], &later_adts));
    }

    #[test]
    fn malformed_chunk_tables_are_refused() {
        let ftyp = boxed("ftyp", b"M4A \0\0\0\0");
        let mdat = boxed("mdat", &[7u8; 12_500]);
        let mdat_offset = (ftyp.len() + 8) as u32;
        let build_with_extra_box = |name: &str, body: &[u8]| {
            let track = Track {
                extra: boxed(name, body),
                ..Track::default()
            };
            let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
            movie.extend(track.build_with_offset(mdat_offset));
            [ftyp.clone(), mdat.clone(), boxed("moov", &movie)].concat()
        };
        // Both stco and co64 present.
        assert_refused(&build_with_extra_box(
            "co64",
            &[words(&[0, 1]), (mdat_offset as u64).to_be_bytes().to_vec()].concat(),
        ));
        // Duplicate stsc.
        assert_refused(&build_with_extra_box("stsc", &words(&[0, 1, 1, 1, 1])));
    }

    #[test]
    fn overlapping_chunks_and_zero_size_samples_are_refused_quickly() {
        let ftyp = boxed("ftyp", b"M4A \0\0\0\0");
        let mdat = boxed("mdat", &[7u8; 4_096]);
        let mdat_offset = (ftyp.len() + 8) as u32;

        // 4096 chunks of 4096 1-byte samples all pointing to the same offset (~16M claimed samples).
        let chunks: u32 = 4_096;
        let per_chunk: u32 = 4_096;
        let frames = chunks * per_chunk;
        let mut stco_body = words(&[0, chunks]);
        stco_body
            .extend(std::iter::repeat_n(mdat_offset, chunks as usize).flat_map(u32::to_be_bytes));
        let config = [0x12, 0x08]; // AAC-LC 44.1kHz mono -> valid
        let config_desc = [&[5, config.len() as u8][..], &config].concat();
        let decoder = [
            &[4, 13 + config_desc.len() as u8, 0x40][..],
            &[0; 12],
            &config_desc,
        ]
        .concat();
        let stream = [&[3, 0x80, 3 + decoder.len() as u8, 0, 1, 0][..], &decoder].concat();
        let esds = boxed("esds", &[&[0; 4][..], &stream].concat());
        let entry = boxed("mp4a", &[&[0; 28][..], &esds].concat());
        let table = [
            boxed("stsd", &[words(&[0, 1]), entry].concat()),
            boxed("stts", &words(&[0, 1, frames, 1_024])),
            boxed("stsc", &words(&[0, 1, 1, per_chunk, 1])),
            boxed("stsz", &words(&[0, 1, frames])),
            boxed("stco", &stco_body),
        ];
        let name = [&[0; 8][..], b"soun", &[0; 13]].concat();
        let media = [
            boxed("mdhd", &words(&[0, 0, 0, 44_100, 1, 0])),
            boxed("hdlr", &name),
            boxed("minf", &boxed("stbl", &table.concat())),
        ];
        let mut movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
        movie.push(0); // dummy popped below
        movie.pop();
        movie.extend(boxed("trak", &boxed("mdia", &media.concat())));
        let forged = [ftyp.clone(), mdat.clone(), boxed("moov", &movie)].concat();

        let start = std::time::Instant::now();
        assert_refused(&forged);
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "overlapping chunk check took {:?}",
            start.elapsed()
        );

        // Two small overlapping chunks (chunk 2 starts 50 bytes into chunk 1).
        let mut small_stco = words(&[0, 2, mdat_offset, mdat_offset + 50]);
        small_stco.truncate(16);
        let small_table = [
            boxed(
                "stsd",
                &[
                    words(&[0, 1]),
                    boxed("mp4a", &[&[0; 28][..], &esds].concat()),
                ]
                .concat(),
            ),
            boxed("stts", &words(&[0, 1, 2, 1_024])),
            boxed("stsc", &words(&[0, 1, 1, 1, 1])),
            boxed("stsz", &words(&[0, 100, 2])),
            boxed("stco", &small_stco),
        ];
        let small_media = [
            boxed("mdhd", &words(&[0, 0, 0, 44_100, 1, 0])),
            boxed("hdlr", &name),
            boxed("minf", &boxed("stbl", &small_table.concat())),
        ];
        let mut small_movie = boxed("mvhd", &words(&[0, 0, 0, 1_000, 1]));
        small_movie.extend(boxed("trak", &boxed("mdia", &small_media.concat())));
        assert_refused(&[ftyp, mdat, boxed("moov", &small_movie)].concat());

        // Zero-size sample entry is refused.
        let zero_sizes = [vec![0, 0], vec![100; 124]].concat();
        let zero_track = Track {
            sizes: zero_sizes,
            ..Track::default()
        };
        assert_refused(&file(&[zero_track]));
    }

    #[test]
    fn adts_after_empty_aac_elements_and_trailing_adts_are_refused() {
        /// Builds a valid ADTS frame (7-byte header + `payload_len` bytes) for 16 kHz mono AAC-LC.
        fn make_adts(payload_len: usize) -> Vec<u8> {
            let total = 7 + payload_len;
            let sfi: u8 = 8; // 16 kHz
            let h = [
                0xFF,
                0xF1, // sync + MPEG-4 + layer 0 + protection_absent=1
                (1 << 6) | (sfi << 2),
                (1 << 6) | ((total >> 11) as u8 & 0x03),
                ((total >> 3) & 0xFF) as u8,
                (((total & 0x07) as u8) << 5) | 0x1F,
                0xFC,
            ];
            [&h[..], &vec![0x11u8; payload_len]].concat()
        }

        let track = Track::default();
        let adts_99 = make_adts(92); // 99 bytes
        let adts_98 = make_adts(91); // 98 bytes
        let adts_97 = make_adts(90); // 97 bytes
        let adts_96 = make_adts(89); // 96 bytes
        let adts_50 = make_adts(43); // 50 bytes

        // E0 (END) + ADTS in 1st sample.
        let mut s0_e0 = vec![7u8; track.sample_bytes_len()];
        s0_e0[0] = 0xE0;
        s0_e0[1..100].copy_from_slice(&adts_99);
        assert_refused(&file_with_mdat(&[Track::default()], &s0_e0));

        // E0 (END) + ADTS in 4th sample (index 3).
        let mut s3_e0 = vec![7u8; track.sample_bytes_len()];
        let at = 3 * 100;
        s3_e0[at] = 0xE0;
        s3_e0[at + 1..at + 100].copy_from_slice(&adts_99);
        assert_refused(&file_with_mdat(&[Track::default()], &s3_e0));

        // C1 C0 (empty FIL + END) + ADTS in 1st sample.
        let mut s0_fil = vec![7u8; track.sample_bytes_len()];
        s0_fil[0] = 0xC1;
        s0_fil[1] = 0xC0;
        s0_fil[2..100].copy_from_slice(&adts_98);
        assert_refused(&file_with_mdat(&[Track::default()], &s0_fil));

        // DSE (empty, unaligned) + END + ADTS in 1st sample.
        let mut s0_dse = vec![7u8; track.sample_bytes_len()];
        s0_dse[0..3].copy_from_slice(&[0x80, 0x00, 0xE0]);
        s0_dse[3..100].copy_from_slice(&adts_97);
        assert_refused(&file_with_mdat(&[Track::default()], &s0_dse));

        // DSE (1 byte, aligned) + END + ADTS in 1st sample.
        let mut s0_dse_aligned = vec![7u8; track.sample_bytes_len()];
        s0_dse_aligned[0..4].copy_from_slice(&[0x81, 0x01, 0x42, 0xE0]);
        s0_dse_aligned[4..100].copy_from_slice(&adts_96);
        assert_refused(&file_with_mdat(&[Track::default()], &s0_dse_aligned));

        // Raw audio bytes followed by a structurally valid ADTS frame ending at sample.len().
        let mut trailing = vec![7u8; track.sample_bytes_len()];
        trailing[50..100].copy_from_slice(&adts_50);
        assert_refused(&file_with_mdat(&[Track::default()], &trailing));

        // Raw audio with a coincidental 0xFF 0xF1 whose frame length does not end at sample.len() passes.
        let mut benign = vec![7u8; track.sample_bytes_len()];
        benign[20] = 0xFF;
        benign[21] = 0xF1;
        benign[22] = 0x50; // sfi = 4 (44.1 kHz)
        benign[23] = 0x40;
        benign[24] = 0x10; // length != 80
        benign[25] = 0x1F;
        assert_duration(
            &file_with_mdat(&[Track::default()], &benign),
            Duration::from_secs(8),
        );
    }
}
