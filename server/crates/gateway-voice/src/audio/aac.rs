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
    /// 2. No leading SBR fill element (`ID_FIL` with `extension_type` `0xD`/`0xE`) appears before
    ///    the first audio channel element (`SCE`/`CPE`/etc.).
    /// 3. `AacDecoder::decode_ref` succeeds on the full sample.
    /// 4. The decoded buffer has the expected 1024 frames (when non-empty).
    /// 5. No valid complete AAC block ends strictly before the last 2 bytes of the sample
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
        // Reject leading SBR fill elements before the first audio channel element.
        if has_leading_sbr_fil(sample) {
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

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        let mut val = 0u32;
        for _ in 0..count {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = 7 - (self.bit_pos % 8);
            let byte = *self.data.get(byte_idx)?;
            val = (val << 1) | u32::from((byte >> bit_idx) & 1);
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn align_byte(&mut self) {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            self.bit_pos = self.bit_pos.saturating_add(8 - rem);
        }
    }

    fn skip_bits(&mut self, count: usize) -> bool {
        let Some(next) = self.bit_pos.checked_add(count) else {
            return false;
        };
        if next > self.data.len().saturating_mul(8) {
            return false;
        }
        self.bit_pos = next;
        true
    }
}

/// Refuses AAC access units that carry a leading SBR fill element (`ID_FIL` with
/// `extension_type` `0xD` or `0xE`) before the first audio channel element (`SCE`/`CPE`/etc.).
///
/// FFmpeg logs "SBR was found before the first channel element" and does not skip the fill
/// payload, allowing an attacker to smuggle an `ID_END` and an 8 kHz ADTS frame inside it while
/// `symphonia` skips the fill payload and decodes the trailing silent block.
fn has_leading_sbr_fil(sample: &[u8]) -> bool {
    const ID_DSE: u32 = 0b100;
    const ID_FIL: u32 = 0b110;
    const EXT_SBR_DATA: u32 = 0xD;
    const EXT_SBR_DATA_CRC: u32 = 0xE;

    let mut bits = BitReader::new(sample);
    loop {
        let Some(id) = bits.read_bits(3) else {
            return false;
        };
        match id {
            ID_DSE => {
                let Some(_element_instance_tag) = bits.read_bits(4) else {
                    return false;
                };
                let Some(data_byte_align_flag) = bits.read_bits(1) else {
                    return false;
                };
                let Some(mut count) = bits.read_bits(8) else {
                    return false;
                };
                if count == 255 {
                    let Some(esc_count) = bits.read_bits(8) else {
                        return false;
                    };
                    count += esc_count;
                }
                if data_byte_align_flag == 1 {
                    bits.align_byte();
                }
                if !bits.skip_bits(count as usize * 8) {
                    return false;
                }
            }
            ID_FIL => {
                let Some(mut count) = bits.read_bits(4) else {
                    return false;
                };
                if count == 15 {
                    let Some(esc_count) = bits.read_bits(8) else {
                        return false;
                    };
                    count = 15 + esc_count - 1;
                }
                if count > 0 {
                    let Some(ext_type) = bits.read_bits(4) else {
                        return false;
                    };
                    if ext_type == EXT_SBR_DATA || ext_type == EXT_SBR_DATA_CRC {
                        return true;
                    }
                    if !bits.skip_bits(count as usize * 8 - 4) {
                        return false;
                    }
                }
            }
            _ => return false,
        }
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

    #[test]
    fn leading_sbr_fil_before_first_channel_element_is_refused() {
        let asc_96k_mono = [0x10, 0x08];
        let mut v = AacValidator::from_asc(&asc_96k_mono).expect("valid AAC-LC 96k mono");

        // Build `ID_FIL` (count=2, ext_type=0xD or 0xE or 0x0) followed by a valid silent SCE+END.
        let make_fil = |ext_type: u8, count: u8| -> Vec<u8> {
            // 3 bits ID_FIL (110) + 4 bits count + 4 bits ext_type + remaining fill bits + END(111)
            let total_bits = 3 + 4 + (count as usize) * 8;
            let mut bits = Vec::with_capacity(total_bits + 40);
            for b in [1, 1, 0] {
                bits.push(b);
            }
            for i in (0..4).rev() {
                bits.push((count >> i) & 1);
            }
            if count > 0 {
                for i in (0..4).rev() {
                    bits.push((ext_type >> i) & 1);
                }
                bits.extend(std::iter::repeat_n(0, count as usize * 8 - 4));
            }
            // Append silent block 0x00 0x00 0x20 0x07
            for byte in [0x00u8, 0x00, 0x20, 0x07] {
                for i in (0..8).rev() {
                    bits.push((byte >> i) & 1);
                }
            }
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (idx, bit) in bits.into_iter().enumerate() {
                out[idx / 8] |= bit << (7 - (idx % 8));
            }
            out
        };

        // Leading SBR fill (0xD and 0xE) must be refused directly.
        assert!(has_leading_sbr_fil(&make_fil(0xD, 2)));
        assert!(has_leading_sbr_fil(&make_fil(0xE, 2)));
        assert!(!v.validate_sample(&make_fil(0xD, 2)));
        assert!(!v.validate_sample(&make_fil(0xE, 2)));

        // Leading DSE followed by SBR fill (0xD) must also be refused.
        let mut dse_then_sbr = vec![0x81, 0x00]; // byte-aligned empty ID_DSE
        dse_then_sbr.extend_from_slice(&make_fil(0xD, 2));
        assert!(has_leading_sbr_fil(&dse_then_sbr));
        assert!(!v.validate_sample(&dse_then_sbr));

        // Leading non-SBR fill (0x0) followed by silent block is NOT flagged as leading SBR.
        assert!(!has_leading_sbr_fil(&make_fil(0x0, 2)));

        // Leading empty fill (count=0) followed by silent block is NOT flagged as leading SBR.
        assert!(!has_leading_sbr_fil(&make_fil(0x0, 0)));

        // Trailing SBR fill AFTER the first SCE element is allowed (not leading).
        let sce_then_sbr = {
            // 0000 0000 0000 0000 0010 0000 0000 0 (29-bit silent SCE) + ID_FIL(110) + count(2) + 0xD
            let mut bits = Vec::new();
            for byte in [0x00u8, 0x00, 0x20, 0x00] {
                for i in (0..8).rev() {
                    bits.push((byte >> i) & 1);
                }
            }
            bits.truncate(29);
            for b in [1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1] {
                bits.push(b);
            }
            bits.extend(std::iter::repeat_n(0, 12));
            for b in [1, 1, 1] {
                bits.push(b);
            }
            let mut out = vec![0u8; bits.len().div_ceil(8)];
            for (idx, bit) in bits.into_iter().enumerate() {
                out[idx / 8] |= bit << (7 - (idx % 8));
            }
            out
        };
        assert!(!has_leading_sbr_fil(&sce_then_sbr));
    }
}
