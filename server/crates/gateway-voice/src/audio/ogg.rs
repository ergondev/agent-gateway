//! Opus in Ogg pages (RFC 3533 and RFC 7845).

use std::collections::HashMap;
use std::time::Duration;

use super::{opus, samples_to_duration, Parsed};

const HEADER_LEN: usize = 27;
/// Decoders drop these samples at the start. Encoders use 80 ms at most, and a larger number would
/// hide audio.
const MAX_PRE_SKIP: u64 = 3_840;

/// Adds up the packets of all streams in the file.
///
/// The position in the page header is not used, because the client can write any number there, and a
/// decoder plays all packets.
#[derive(Debug, Clone, Default)]
pub(super) struct Ogg {
    streams: HashMap<u32, Stream>,
    samples: u64,
}

#[derive(Debug, Clone, Default)]
struct Stream {
    /// Samples that a decoder still drops.
    pre_skip: u64,
    /// The packets before the audio: `OpusHead` and `OpusTags`.
    headers: u8,
    /// The last packet continues on the next page.
    is_open: bool,
}

impl Ogg {
    pub(super) fn parse(&mut self, page: &[u8]) -> Parsed {
        if !b"OggS".starts_with(&page[..page.len().min(4)]) {
            return Parsed::Broken;
        }
        if page.len() < HEADER_LEN {
            return Parsed::NeedMore(HEADER_LEN);
        }
        let body_start = HEADER_LEN + usize::from(page[26]);
        if page.len() < body_start {
            return Parsed::NeedMore(body_start);
        }
        let segments = &page[HEADER_LEN..body_start];
        let body_len: usize = segments.iter().map(|&len| usize::from(len)).sum();
        let len = body_start + body_len;
        if page.len() < len {
            return Parsed::NeedMore(len);
        }
        let page = &page[..len];
        // Decoders ignore a page with a wrong checksum, and look for real pages inside it.
        if checksum(page) != u32::from_le_bytes([page[22], page[23], page[24], page[25]]) {
            return Parsed::Broken;
        }
        if self.read_packets(page, segments, &page[body_start..]) {
            Parsed::Unit(len)
        } else {
            Parsed::Broken
        }
    }

    /// Returns `false` for a stream that is not Opus. A decoder could choose that one.
    fn read_packets(&mut self, page: &[u8], segments: &[u8], body: &[u8]) -> bool {
        let serial = u32::from_le_bytes([page[14], page[15], page[16], page[17]]);
        let continues = page[5] & 0x01 != 0;
        let begins_stream = page[5] & 0x02 != 0;
        if begins_stream {
            if !body.starts_with(b"OpusHead") || body.len() < 19 {
                return false;
            }
            let stream = Stream {
                pre_skip: u64::from(u16::from_le_bytes([body[10], body[11]])).min(MAX_PRE_SKIP),
                ..Stream::default()
            };
            self.streams.insert(serial, stream);
        }
        let Some(stream) = self.streams.get_mut(&serial) else {
            return false;
        };
        let mut in_packet = continues && stream.is_open;
        let mut at = 0;
        for &segment in segments {
            let segment = usize::from(segment);
            if !in_packet {
                let packet = &body[at..];
                if stream.headers < 2 {
                    let magic: &[u8] = [b"OpusHead", b"OpusTags"][usize::from(stream.headers)];
                    if !packet.starts_with(magic) {
                        return false;
                    }
                    stream.headers += 1;
                } else if segment > 0 {
                    let samples = opus::samples(&packet[..segment]);
                    let dropped = stream.pre_skip.min(samples);
                    stream.pre_skip -= dropped;
                    self.samples = self.samples.saturating_add(samples - dropped);
                }
            }
            at += segment;
            // A shorter segment ends the packet.
            in_packet = segment == 255;
        }
        if !segments.is_empty() {
            stream.is_open = in_packet;
        }
        true
    }

    /// `None` before the first stream.
    pub(super) fn elapsed(&self) -> Option<Duration> {
        let has_audio = !self.streams.is_empty();
        has_audio.then(|| samples_to_duration(self.samples, opus::SAMPLE_RATE))
    }
}

/// The CRC-32 of a page, with zeros in place of its checksum field.
fn checksum(page: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut at = 0;
        while at < 256 {
            let mut crc = (at as u32) << 24;
            let mut bit = 0;
            while bit < 8 {
                let carry = crc & 0x8000_0000 != 0;
                crc = (crc << 1) ^ if carry { 0x04C1_1DB7 } else { 0 };
                bit += 1;
            }
            table[at] = crc;
            at += 1;
        }
        table
    };
    page.iter().enumerate().fold(0, |crc, (at, &byte)| {
        let byte = if (22..26).contains(&at) { 0 } else { byte };
        (crc << 8) ^ TABLE[usize::from((crc >> 24) as u8 ^ byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{assert_duration, assert_refused};
    use super::*;

    /// A page with complete packets of less than 255 bytes.
    fn page(flags: u8, serial: u32, position: u64, packets: &[&[u8]]) -> Vec<u8> {
        let mut page = b"OggS\0".to_vec();
        page.push(flags);
        page.extend_from_slice(&position.to_le_bytes());
        page.extend_from_slice(&serial.to_le_bytes());
        page.extend_from_slice(&[0; 8]);
        page.push(packets.len() as u8);
        page.extend(packets.iter().map(|packet| packet.len() as u8));
        packets.iter().for_each(|packet| page.extend(*packet));
        sign(&mut page);
        page
    }

    fn sign(page: &mut [u8]) {
        let crc = checksum(page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
    }

    fn head(pre_skip: u16) -> Vec<u8> {
        let mut head = b"OpusHead\x01\x01".to_vec();
        head.extend_from_slice(&pre_skip.to_le_bytes());
        head.extend_from_slice(&[0; 7]);
        head
    }

    /// Pages of 50 packets with 20 ms each. `position` gives the position of each page.
    fn file(serial: u32, seconds: u64, position: impl Fn(u64) -> u64) -> Vec<u8> {
        let packet = [[31 << 3].as_slice(), &[7; 40]].concat();
        let mut file = page(0x02, serial, 0, &[&head(312)]);
        file.extend(page(0, serial, 0, &[b"OpusTags\0\0\0\0\0\0\0\0"]));
        for second in 1..=seconds {
            let packets = [packet.as_slice(); 50];
            file.extend(page(0, serial, position(second), &packets));
        }
        file
    }

    const PRE_SKIP: Duration = Duration::from_micros(6_500);

    #[test]
    fn packets_give_the_length() {
        let file = file(1, 3, |second| second * 48_000);
        assert_duration(&file, Duration::from_secs(3) - PRE_SKIP);
    }

    #[test]
    fn a_forged_position_does_not_matter() {
        let file = file(1, 60, |_| 400);
        assert_duration(&file, Duration::from_secs(60) - PRE_SKIP);
    }

    #[test]
    fn chained_and_parallel_streams_add_up() {
        let one = file(1, 1, |_| 0);
        for second in [&one, &file(2, 1, |_| 0)] {
            let both = [one.as_slice(), second].concat();
            assert_duration(&both, 2 * (Duration::from_secs(1) - PRE_SKIP));
        }
    }

    #[test]
    fn a_large_pre_skip_does_not_hide_audio() {
        let mut file = page(0x02, 1, 0, &[&head(u16::MAX)]);
        file.extend(page(0, 1, 0, &[b"OpusTags"]));
        file.extend(page(0, 1, 0, &[&[31 << 3][..]; 50]));
        assert_duration(&file, Duration::from_millis(920));
    }

    #[test]
    fn a_packet_on_two_pages_counts_once() {
        let mut file = file(1, 0, |_| 0);
        let mut first = page(0, 1, 0, &[&[31 << 3; 255]]);
        first[27] = 255;
        sign(&mut first);
        let mut second = page(0x01, 1, 0, &[&[31 << 3; 10], &[31 << 3; 10]]);
        file.extend(&first);
        file.extend(&second);
        assert_duration(&file, Duration::from_millis(40) - PRE_SKIP);
        // Without the flag, the first bytes of the second page are a new packet.
        file.truncate(file.len() - second.len());
        second[5] = 0;
        sign(&mut second);
        file.extend(second);
        assert_duration(&file, Duration::from_millis(60) - PRE_SKIP);
    }

    #[test]
    fn pages_that_can_hide_audio_are_refused() {
        let good = file(1, 1, |_| 0);
        // A page with a wrong checksum around real pages.
        let mut around = page(0, 1, 0, &[&good[..200]]);
        around[22] ^= 1;
        let vorbis = page(0x02, 2, 0, &[b"\x01vorbis-and-more-bytes"]);
        let unknown = page(0, 9, 0, &[&[31 << 3]]);
        for bad in [&around, &vorbis, &unknown, &b"junk".to_vec()] {
            assert_refused(&[good.as_slice(), bad].concat());
        }
        assert_refused(&vorbis);
        // The end of the file cuts a page.
        assert_refused(&good[..good.len() - 1]);
    }
}
