//! Pure-Rust AAC-LC packet validation backed by `symphonia-codec-aac`.
//!
//! `symphonia_codec_aac::AacDecoder` validates the `AudioSpecificConfig` (AAC-LC, no SBR, 1024
//! samples/frame, <= 2 channels) and decodes each access unit's syntactic elements (Huffman codes,
//! scalefactors, ICS/CPE/SCE/DSE/FIL).
//!
//! Because `AacDecoder::decode_ga` stops reading on `ID_END` (`111`) without exposing remaining
//! bits, [`AacValidator::validate_sample`] also verifies that a truncated prefix of the packet
//! cannot decode to a complete block. Any trailing ADTS header (>= 7 bytes) or extra packed AAC
//! block appended after `ID_END` leaves a complete valid block inside `&sample[..sample.len() - 2]`
//! and is refused.

use symphonia_codec_aac::AacDecoder;
use symphonia_core::audio::layouts::{CHANNEL_LAYOUT_MONO, CHANNEL_LAYOUT_STEREO};
use symphonia_core::codecs::audio::well_known::CODEC_ID_AAC;
use symphonia_core::codecs::audio::{AudioCodecParameters, AudioDecoder, AudioDecoderOptions};
use symphonia_core::packet::PacketRef;
use symphonia_core::units::{Duration as SymDuration, Timestamp};

/// Minimum bytes after `ID_END` that a truncated-prefix check guarantees cannot hide an extra
/// payload. `ID_END` (3 bits) plus byte-alignment padding (0..=7 bits) spans at most 2 bytes,
/// so stripping 2 bytes from any valid single-block AAC access unit breaks the block itself.
const MIN_TRUNCATE_BYTES: usize = 2;

/// Validates raw AAC-LC access units against an `AudioSpecificConfig` (MP4/M4A `esds`) or
/// ADTS parameters (sample rate + channel count).
pub(super) struct AacValidator {
    decoder: AacDecoder,
    probe: AacDecoder,
}

impl AacValidator {
    /// Creates a validator from raw MP4 `esds` `AudioSpecificConfig` bytes.
    pub(super) fn from_asc(asc: &[u8]) -> Option<Self> {
        let mut params = AudioCodecParameters::new();
        params
            .for_codec(CODEC_ID_AAC)
            .with_extra_data(asc.to_vec().into_boxed_slice());
        Self::from_params(params)
    }

    /// Creates a validator from ADTS header parameters (AAC-LC, 1024 samples/frame).
    pub(super) fn from_adts(sample_rate: u32, channels: u8) -> Option<Self> {
        let layout = match channels {
            1 => CHANNEL_LAYOUT_MONO,
            2 => CHANNEL_LAYOUT_STEREO,
            _ => return None,
        };
        let mut params = AudioCodecParameters::new();
        params
            .for_codec(CODEC_ID_AAC)
            .with_sample_rate(sample_rate)
            .with_channels(layout);
        Self::from_params(params)
    }

    fn from_params(params: AudioCodecParameters) -> Option<Self> {
        let opts = AudioDecoderOptions::default();
        let decoder = AacDecoder::try_new(&params, &opts).ok()?;
        let probe = AacDecoder::try_new(&params, &opts).ok()?;
        Some(Self { decoder, probe })
    }

    /// Validates a single raw AAC access unit.
    ///
    /// Returns `true` only when:
    /// 1. The full sample does not start with an ADTS sync word (`0xFFF`).
    /// 2. `AacDecoder::decode_ref` succeeds on the full sample.
    /// 3. The decoded buffer has the expected 1024 frames (when non-empty).
    /// 4. No valid complete AAC block ends strictly before the last 2 bytes of the sample
    ///    (which catches `E0 + ADTS`, `FIL + E0 + ADTS`, `00002007 + ADTS`, `block + ADTS` with
    ///    forged length or layer bits, and packed multi-block AAC samples).
    pub(super) fn validate_sample(&mut self, sample: &[u8]) -> bool {
        if sample.is_empty() {
            return false;
        }
        // Reject raw samples beginning with an ADTS sync word (0xFFF), regardless of layer bits.
        if sample.len() >= 2 && sample[0] == 0xFF && (sample[1] & 0xF0) == 0xF0 {
            return false;
        }
        let pkt = PacketRef::new(0, Timestamp::new(0), SymDuration::new(1_024), sample);
        let Ok(buf) = self.decoder.decode_ref(&pkt) else {
            return false;
        };
        let frames = buf.frames();
        if frames != 1_024 && frames != 0 {
            return false;
        }
        // Verify no complete block ends before the last 2 bytes.
        // If `sample[..len - 2]` also decodes cleanly, the sample carries trailing bytes
        // (such as an embedded ADTS header, a second raw_data_block, or padding after ID_END).
        if sample.len() > MIN_TRUNCATE_BYTES {
            let prefix = &sample[..sample.len() - MIN_TRUNCATE_BYTES];
            let prefix_pkt = PacketRef::new(0, Timestamp::new(0), SymDuration::new(1_024), prefix);
            if self.probe.decode_ref(&prefix_pkt).is_ok() {
                return false;
            }
        }
        true
    }
}

/// Builds a valid silent AAC-LC raw data block padded with byte-aligned `ID_DSE` elements to
/// exactly `len` bytes. Used by unit tests across `audio::*`.
#[cfg(test)]
pub(super) fn padded_silent_block(channels: u8, len: usize) -> Vec<u8> {
    let base: &[u8] = match channels {
        1 => &[0x00, 0x00, 0x20, 0x07],
        _ => &[0x21, 0x10, 0x00, 0x00, 0x00, 0x1C],
    };
    assert!(len >= base.len(), "block length {len} < {}", base.len());
    let mut rem = len - base.len();
    let mut out = Vec::with_capacity(len);
    while rem > 0 {
        if rem == 1 {
            // Cannot encode a 1-byte DSE; this helper requires rem != 1.
            panic!("cannot pad AAC block by exactly 1 byte");
        } else if rem == 2 {
            out.extend_from_slice(&[0x81, 0x00]);
            rem = 0;
        } else if rem <= 256 {
            let count = rem - 2;
            out.extend_from_slice(&[0x81, count as u8]);
            out.resize(out.len() + count, 0);
            rem = 0;
        } else if rem == 257 {
            // Split off a 2-byte empty DSE so the remainder fits cleanly.
            out.extend_from_slice(&[0x81, 0x00]);
            rem -= 2;
        } else if rem <= 513 {
            let count = rem - 3;
            out.extend_from_slice(&[0x81, 0xFF, (count - 255) as u8]);
            out.resize(out.len() + count, 0);
            rem = 0;
        } else {
            out.extend_from_slice(&[0x81, 0xFF, 0xFF]);
            out.resize(out.len() + 510, 0);
            rem -= 513;
        }
    }
    out.extend_from_slice(base);
    assert_eq!(out.len(), len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_adts(sfi: u8, frame_len: usize, layer_bits: u8) -> Vec<u8> {
        let h = [
            0xFF,
            0xF1 | (layer_bits << 1),
            (1 << 6) | (sfi << 2),
            (1 << 6) | ((frame_len >> 11) as u8 & 0x03),
            ((frame_len >> 3) & 0xFF) as u8,
            (((frame_len & 0x07) as u8) << 5) | 0x1F,
            0xFC,
        ];
        h.to_vec()
    }

    #[test]
    fn r5_bypass_samples_are_refused_and_valid_blocks_pass() {
        let asc_96k_mono = [0x10, 0x08];
        let mut v = AacValidator::from_asc(&asc_96k_mono).expect("valid AAC-LC 96k mono");

        // Clean silent block and DSE-padded blocks pass.
        let lead = [0x00, 0x00, 0x20, 0x07];
        assert!(v.validate_sample(&lead));
        assert!(v.validate_sample(&padded_silent_block(1, 100)));
        assert!(v.validate_sample(&padded_silent_block(1, 800)));

        // Round 5 attack payloads: 4-byte silent block + 8 kHz ADTS header (normal, forged len=7,
        // layer bits set, or followed by E0).
        let mut adts_8k = make_adts(11, 11, 0);
        adts_8k.extend_from_slice(&lead);
        assert!(!v.validate_sample(&[&lead[..], &adts_8k].concat()));
        assert!(!v.validate_sample(&[&lead[..], &adts_8k, &[0xE0]].concat()));

        let mut adts_forged = make_adts(11, 7, 0);
        adts_forged.extend_from_slice(&lead);
        assert!(!v.validate_sample(&[&lead[..], &adts_forged].concat()));

        let mut adts_layer = make_adts(11, 11, 3);
        adts_layer.extend_from_slice(&lead);
        assert!(!v.validate_sample(&[&lead[..], &adts_layer].concat()));

        // E0 / C1 C0 + ADTS and packed blocks are refused.
        assert!(!v.validate_sample(&[&[0xE0][..], &adts_8k].concat()));
        assert!(!v.validate_sample(&[&[0xC1, 0xC0][..], &adts_8k].concat()));
        assert!(!v.validate_sample(&[&lead[..], &lead[..]].concat()));
    }
}
