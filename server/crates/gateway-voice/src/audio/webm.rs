//! Opus in WebM or Matroska (RFC 9559).

use std::collections::HashMap;
use std::time::Duration;

use super::{big_endian, opus, samples_to_duration, Parsed};

const SEGMENT: u64 = 0x1853_8067;
const TRACKS: u64 = 0x1654_AE6B;
const TRACK_ENTRY: u64 = 0xAE;
const TRACK_NUMBER: u64 = 0xD7;
const TRACK_TYPE: u64 = 0x83;
const CODEC_ID: u64 = 0x86;
const CONTENT_ENCODINGS: u64 = 0x6D80;
const CLUSTER: u64 = 0x1F43_B675;
const BLOCK_GROUP: u64 = 0xA0;
const BLOCK: u64 = 0xA1;
const SIMPLE_BLOCK: u64 = 0xA3;

const AUDIO: u64 = 2;

/// The gateway keeps the description of the tracks in memory. A larger one is not from a recorder.
const MAX_TRACKS_LEN: usize = 65_536;

/// A block is in a group, a cluster and a segment.
const MAX_DEPTH: usize = 3;

/// Adds up the packets of the audio tracks.
///
/// The time of a block is not used, because the client can write any number there, and a decoder
/// plays all blocks.
#[derive(Debug, Clone, Default)]
pub(super) struct Webm {
    /// Track numbers, and whether the track is audio. `None` before the description of the tracks.
    tracks: Option<HashMap<u64, bool>>,
    samples: u64,
    /// Where the open parent elements end. One without a size is not here.
    ends: Vec<u64>,
}

struct Element {
    id: u64,
    body_start: usize,
    /// `None` when the writer did not know the size.
    size: Option<usize>,
}

enum Header {
    NeedMore(usize),
    Invalid,
    Element(Element),
}

fn header(bytes: &[u8]) -> Header {
    let Some(id_len) = bytes.first().and_then(|&b| vint_len(b, 4)) else {
        return Header::Invalid;
    };
    let Some(&size_byte) = bytes.get(id_len) else {
        return Header::NeedMore(id_len + 1);
    };
    let Some(size_len) = vint_len(size_byte, 8) else {
        return Header::Invalid;
    };
    let body_start = id_len + size_len;
    if bytes.len() < body_start {
        return Header::NeedMore(body_start);
    }
    let unknown = (1 << (7 * size_len)) - 1;
    let size = big_endian(&bytes[id_len..body_start]) & unknown;
    let known = (size != unknown).then(|| usize::try_from(size).unwrap_or(usize::MAX));
    Header::Element(Element {
        id: big_endian(&bytes[..id_len]),
        body_start,
        size: known,
    })
}

/// Length of a variable-size integer, from its first byte.
fn vint_len(first: u8, max: usize) -> Option<usize> {
    let len = first.leading_zeros() as usize + 1;
    (len <= max).then_some(len)
}

impl Webm {
    /// Reads one element, which starts `at` this place in the file. Of a parent element it reads
    /// only the header, so that its children come next.
    pub(super) fn parse(&mut self, at: u64, bytes: &[u8]) -> Parsed {
        let element = match header(bytes) {
            Header::NeedMore(len) => return Parsed::NeedMore(len),
            Header::Invalid => return Parsed::Broken,
            Header::Element(element) => element,
        };
        let Element {
            id,
            body_start,
            size,
        } = element;
        let is_parent = matches!(id, SEGMENT | CLUSTER | BLOCK_GROUP);
        let len = size.map(|size| body_start.saturating_add(size));
        self.ends.retain(|&end| end > at);
        match len {
            // A decoder does not trust an element that is larger than its parent, and looks for
            // others inside it.
            Some(len) => {
                let end = at.saturating_add(len as u64);
                if self.ends.iter().any(|&parent| end > parent) {
                    return Parsed::Broken;
                }
                if is_parent {
                    if self.ends.len() == MAX_DEPTH {
                        return Parsed::Broken;
                    }
                    self.ends.push(end);
                }
            }
            None if is_parent => {}
            None => return Parsed::Broken,
        }
        let len = len.unwrap_or(body_start);
        let read = match id {
            _ if is_parent => return Parsed::Unit(body_start),
            TRACKS if len > MAX_TRACKS_LEN || self.tracks.is_some() => None,
            TRACKS if bytes.len() < len => return Parsed::NeedMore(len),
            TRACKS => tracks(&bytes[body_start..len]).map(|tracks| self.tracks = Some(tracks)),
            BLOCK | SIMPLE_BLOCK => {
                // The track number, the time, the flags, and the start of the packet.
                let wanted = len.min(body_start + 8 + 3 + 2);
                if bytes.len() < wanted {
                    return Parsed::NeedMore(wanted);
                }
                self.block(&bytes[body_start..wanted])
            }
            _ => Some(()),
        };
        read.map_or(Parsed::Broken, |()| Parsed::Unit(len))
    }

    fn block(&mut self, block: &[u8]) -> Option<()> {
        let number_len = vint_len(*block.first()?, 8)?;
        let number = big_endian(block.get(..number_len)?) & ((1 << (7 * number_len)) - 1);
        let flags = *block.get(number_len + 2)?;
        if !*self.tracks.as_ref()?.get(&number)? {
            return Some(());
        }
        // Some packets in one block, which no recorder of Opus writes.
        if flags & 0x06 != 0 {
            return None;
        }
        let packet = &block[number_len + 3..];
        self.samples = self.samples.saturating_add(opus::samples(packet));
        Some(())
    }

    /// `None` before an audio track.
    pub(super) fn elapsed(&self) -> Option<Duration> {
        let has_audio = self.tracks.as_ref()?.values().any(|&is_audio| is_audio);
        has_audio.then(|| samples_to_duration(self.samples, opus::SAMPLE_RATE))
    }
}

/// Reads the track numbers. Returns `None` when an audio track is not plain Opus.
fn tracks(mut body: &[u8]) -> Option<HashMap<u64, bool>> {
    let mut tracks = HashMap::new();
    while !body.is_empty() {
        let (id, entry) = child(&mut body)?;
        if id != TRACK_ENTRY {
            continue;
        }
        let (number, is_audio) = track(entry)?;
        if tracks.insert(number, is_audio).is_some() {
            return None;
        }
    }
    Some(tracks)
}

fn track(mut entry: &[u8]) -> Option<(u64, bool)> {
    let (mut number, mut kind, mut codec) = (None, None, None);
    let mut is_encoded = false;
    while !entry.is_empty() {
        let (id, value) = child(&mut entry)?;
        // A decoder could use the other of two values.
        let is_double = match id {
            TRACK_NUMBER => number.replace(big_endian(value)).is_some(),
            TRACK_TYPE => kind.replace(big_endian(value)).is_some(),
            CODEC_ID => codec.replace(value).is_some(),
            CONTENT_ENCODINGS => std::mem::replace(&mut is_encoded, true),
            _ => false,
        };
        if is_double {
            return None;
        }
    }
    let codec = codec?;
    let is_audio = kind? == AUDIO;
    let is_opus = codec == b"A_OPUS";
    let is_valid = if is_audio {
        is_opus && !is_encoded
    } else {
        !codec.starts_with(b"A_")
    };
    is_valid.then_some((number?, is_audio))
}

/// Takes the first element of a complete parent.
fn child<'a>(body: &mut &'a [u8]) -> Option<(u64, &'a [u8])> {
    let Header::Element(element) = header(body) else {
        return None;
    };
    let end = element.body_start.checked_add(element.size?)?;
    let value = body.get(element.body_start..end)?;
    *body = &body[end..];
    Some((element.id, value))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    const UNKNOWN_SIZE: [u8; 8] = [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

    fn element(id: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        // A three-byte size.
        out.extend_from_slice(&(0x20_0000 | body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    fn entry(number: u8, kind: u8, codec: &[u8]) -> Vec<u8> {
        let fields = [
            element(&[0xD7], &[number]),
            element(&[0x83], &[kind]),
            element(&[0x86], codec),
        ];
        element(&[0xAE], &fields.concat())
    }

    /// A packet of 20 ms.
    fn block(track: u8, time: i16) -> Vec<u8> {
        let mut body = vec![0x80 | track];
        body.extend_from_slice(&time.to_be_bytes());
        body.extend_from_slice(&[0x80, 31 << 3, 1, 2, 3]);
        element(&[0xA3], &body)
    }

    fn start(scale: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut file = element(&[0x1A, 0x45, 0xDF, 0xA3], &[0; 20]);
        file.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]);
        file.extend_from_slice(&UNKNOWN_SIZE);
        let scale = element(&[0x2A, 0xD7, 0xB1], &scale.to_be_bytes());
        file.extend(element(&[0x15, 0x49, 0xA9, 0x66], &scale));
        file.extend(element(&[0x16, 0x54, 0xAE, 0x6B], &entries.concat()));
        file
    }

    fn cluster(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x1F, 0x43, 0xB6, 0x75];
        out.extend_from_slice(&UNKNOWN_SIZE);
        out.extend(element(&[0xE7], &[0]));
        out.extend(blocks.concat());
        out
    }

    #[test]
    fn packets_give_the_length() {
        // A browser recorder writes a segment and clusters of unknown size, without a duration.
        for scale in [1_000_000, 1] {
            let mut file = start(scale, &[entry(1, 2, b"A_OPUS")]);
            for _ in 0..3 {
                file.extend(cluster(&vec![block(1, 0); 100]));
            }
            assert_duration(&file, Duration::from_secs(6));
        }
    }

    #[test]
    fn a_video_has_the_length_of_its_audio() {
        let mut file = start(1_000_000, &[entry(1, 1, b"V_VP9"), entry(2, 2, b"A_OPUS")]);
        let group = element(&[0xA0], &block(2, 0)).to_vec();
        file.extend(cluster(&[block(1, 0), block(2, 0), block(1, 20), group]));
        assert_duration(&file, Duration::from_millis(40));
    }

    #[test]
    fn files_that_can_hide_audio_are_refused() {
        let opus = || entry(1, 2, b"A_OPUS");
        let good = [start(1, &[opus()]), cluster(&[block(1, 0)])].concat();
        assert_duration(&good, Duration::from_millis(20));

        let encoded = {
            let fields = [
                element(&[0xD7], &[1]),
                element(&[0x83], &[2]),
                element(&[0x86], b"A_OPUS"),
                element(&[0x6D, 0x80], &[0]),
            ];
            element(&[0xAE], &fields.concat())
        };
        for entries in [
            vec![entry(1, 2, b"A_VORBIS")],
            vec![opus(), entry(2, 2, b"A_AAC")],
            vec![opus(), opus()],
            vec![entry(1, 1, b"A_OPUS")],
            vec![entry(1, 1, b"V_VP9")],
            vec![encoded],
            vec![],
        ] {
            assert_refused(&[start(1, &entries), cluster(&[block(1, 0)])].concat());
        }

        let mut laced = block(1, 0);
        laced[7] |= 0x02;
        // An element that is larger than the cluster around it.
        let large = element(&[0xEC], &block(1, 0));
        let cluster_id = &[0x1F, 0x43, 0xB6, 0x75];
        let mut small = element(cluster_id, &large[..large.len() - 4]);
        small.extend_from_slice(&large[large.len() - 4..]);
        for bad in [
            laced,
            block(3, 0),
            small,
            element(&[0x16, 0x54, 0xAE, 0x6B], &opus()),
            // The rest of the file is inside an element that does not end.
            vec![0xEC, 0x10, 0xFF, 0xFF, 0xFF, 1, 2, 3],
            vec![0; 10],
        ] {
            assert_refused(&[good.as_slice(), &bad].concat());
        }
    }
}
