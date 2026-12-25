//! Pure-Rust ISO/IEC 14496-3 AAC-LC packet validation backed by a bit-exact `raw_data_block`
//! syntax walker and `symphonia-codec-aac` as defense-in-depth.
//!
//! Walking every syntactic element in `raw_data_block` (including all 11 ISO spectral Huffman
//! codebooks and the scalefactor codebook) guarantees that:
//! 1. Every `ID_FIL` element at any position (before or after `SCE`/`CPE`/`LFE`/`DSE`) is either
//!    empty (`count == 0`) or pure fill padding (`EXT_FILL` `0x0` / `EXT_FILL_DATA` `0x1`),
//!    refusing DRC (`0xB`), SBR (`0xD`), SBR_CRC (`0xE`), and all other non-padding extensions.
//! 2. An explicit `ID_END` (`111`) element is present, followed only by 0..=7 zero byte-alignment
//!    bits and zero trailing bytes (`bit_pos == sample.len() * 8`).
//! 3. `symphonia_codec_aac::AacDecoder` also decodes the access unit cleanly as defense-in-depth.

use symphonia_codec_aac::AacDecoder;
use symphonia_core::audio::layouts::{CHANNEL_LAYOUT_MONO, CHANNEL_LAYOUT_STEREO};
use symphonia_core::codecs::audio::well_known::CODEC_ID_AAC;
use symphonia_core::codecs::audio::{AudioCodecParameters, AudioDecoder, AudioDecoderOptions};
use symphonia_core::packet::PacketRef;
use symphonia_core::units::{Duration as SymDuration, Timestamp};

use super::aac_tables::{codebooks, SubbandInfo};

const MAX_WINDOWS: usize = 8;
const MAX_SFBS: usize = 64;

const ID_SCE: u32 = 0b000;
const ID_CPE: u32 = 0b001;
const ID_CCE: u32 = 0b010;
const ID_LFE: u32 = 0b011;
const ID_DSE: u32 = 0b100;
const ID_PCE: u32 = 0b101;
const ID_FIL: u32 = 0b110;
const ID_END: u32 = 0b111;

const EXT_FILL: u32 = 0x0;
const EXT_FILL_DATA: u32 = 0x1;

const EIGHT_SHORT_SEQUENCE: u32 = 2;

const ZERO_HCB: u8 = 0;
const RESERVED_HCB: u8 = 12;
const NOISE_HCB: u8 = 13;
const INTENSITY_HCB2: u8 = 14;
const INTENSITY_HCB: u8 = 15;

/// Validates raw AAC-LC access units against an `AudioSpecificConfig` (MP4/M4A `esds`) or
/// ADTS parameters (sample rate + channel count).
pub(super) struct AacValidator {
    decoder: AacDecoder,
    sbinfo: SubbandInfo,
    max_channels: usize,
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
        let sample_rate = decoder.codec_params().sample_rate?;
        let max_channels = decoder.codec_params().channels.as_ref()?.count();
        if max_channels == 0 {
            return None;
        }
        let sbinfo = SubbandInfo::find(sample_rate);
        Some(Self {
            decoder,
            sbinfo,
            max_channels,
        })
    }

    /// Validates a single raw AAC-LC access unit.
    ///
    /// Returns `true` only when:
    /// 1. The sample is non-empty and does not begin with an ADTS sync word (`0xFFF`).
    /// 2. The ISO/IEC 14496-3 `raw_data_block` syntax walker parses every syntactic element,
    ///    allows only pure padding `ID_FIL` (`count == 0`, `0x0`, or `0x1`) at any position,
    ///    encounters an explicit `ID_END` (`111`), sees only zero byte-alignment bits after
    ///    `ID_END`, and ends at `bit_pos == sample.len() * 8` (zero trailing bytes).
    /// 3. `AacDecoder::decode_ref` succeeds on the full sample with 1024 (or 0) frames.
    pub(super) fn validate_sample(&mut self, sample: &[u8]) -> bool {
        if sample.is_empty() {
            return false;
        }
        // Reject raw samples beginning with an ADTS sync word (0xFFF), regardless of layer bits.
        if sample.len() >= 2 && sample[0] == 0xFF && (sample[1] & 0xF0) == 0xF0 {
            return false;
        }
        if !walk_raw_data_block(sample, self.sbinfo, self.max_channels) {
            return false;
        }
        let pkt = PacketRef::new(0, Timestamp::new(0), SymDuration::new(1_024), sample);
        let Ok(buf) = self.decoder.decode_ref(&pkt) else {
            return false;
        };
        let frames = buf.frames();
        frames == 1_024 || frames == 0
    }
}

pub(super) struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[inline]
    pub(super) fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    fn total_bits(&self) -> usize {
        self.data.len().saturating_mul(8)
    }

    #[inline]
    pub(super) fn bits_left(&self) -> usize {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    /// Peeks the next 8 bits MSB-first. Caller must ensure `self.bits_left() >= 8`.
    #[inline]
    pub(super) fn peek_u8(&self) -> u8 {
        let byte_idx = self.bit_pos / 8;
        let bit_off = self.bit_pos % 8;
        if bit_off == 0 {
            self.data[byte_idx]
        } else {
            (self.data[byte_idx] << bit_off) | (self.data[byte_idx + 1] >> (8 - bit_off))
        }
    }

    /// Advances the cursor by `count` bits. Caller must ensure `count <= self.bits_left()`.
    #[inline]
    pub(super) fn advance_unchecked(&mut self, count: usize) {
        self.bit_pos += count;
    }

    #[inline]
    pub(super) fn read_bit(&mut self) -> Option<u8> {
        if self.bit_pos >= self.total_bits() {
            return None;
        }
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Some((self.data[byte_idx] >> bit_idx) & 1)
    }

    #[inline]
    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        if count > self.bits_left() {
            return None;
        }
        let mut val = 0u32;
        let mut rem = count;
        while rem > 0 {
            let byte_idx = self.bit_pos / 8;
            let bit_off = self.bit_pos % 8;
            let avail = 8 - bit_off;
            let take = rem.min(avail);
            let shift = avail - take;
            let mask = (1u16 << take) - 1;
            let chunk = u32::from((self.data[byte_idx] >> shift) & (mask as u8));
            val = (val << take) | chunk;
            self.bit_pos += take;
            rem -= take;
        }
        Some(val)
    }

    fn align_byte(&mut self) -> bool {
        let rem = self.bit_pos % 8;
        if rem == 0 {
            return true;
        }
        self.skip_bits(8 - rem)
    }

    #[inline]
    fn skip_bits(&mut self, count: usize) -> bool {
        if count > self.bits_left() {
            return false;
        }
        self.bit_pos += count;
        true
    }
}

#[derive(Clone, Copy)]
struct IcsInfo {
    is_short: bool,
    max_sfb: usize,
    window_groups: usize,
    group_len: [usize; MAX_WINDOWS],
}

/// Walks an ISO/IEC 14496-3 AAC-LC `raw_data_block` bit-for-bit without running IMDCT/filterbank.
fn walk_raw_data_block(sample: &[u8], sbinfo: SubbandInfo, max_channels: usize) -> bool {
    let mut bits = BitReader::new(sample);
    let mut cur_channels = 0usize;

    loop {
        let Some(id) = bits.read_bits(3) else {
            return false;
        };
        match id {
            ID_SCE => {
                // element_instance_tag (4 bits)
                if !bits.skip_bits(4) {
                    return false;
                }
                cur_channels += 1;
                if cur_channels > max_channels {
                    return false;
                }
                if !walk_ics(&mut bits, sbinfo, None) {
                    return false;
                }
            }
            ID_CPE => {
                // element_instance_tag (4 bits)
                if !bits.skip_bits(4) {
                    return false;
                }
                cur_channels += 2;
                if cur_channels > max_channels {
                    return false;
                }
                let Some(common_window) = bits.read_bit() else {
                    return false;
                };
                let shared_info = if common_window == 1 {
                    let Some(info) = parse_ics_info(&mut bits, sbinfo) else {
                        return false;
                    };
                    let Some(ms_mask_present) = bits.read_bits(2) else {
                        return false;
                    };
                    match ms_mask_present {
                        0 | 2 => {}
                        1 => {
                            if !bits.skip_bits(info.window_groups * info.max_sfb) {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                    Some(info)
                } else {
                    None
                };
                if !walk_ics(&mut bits, sbinfo, shared_info)
                    || !walk_ics(&mut bits, sbinfo, shared_info)
                {
                    return false;
                }
            }
            ID_LFE => {
                // element_instance_tag (4 bits)
                if !bits.skip_bits(4) {
                    return false;
                }
                cur_channels += 1;
                if cur_channels > max_channels {
                    return false;
                }
                if !walk_ics(&mut bits, sbinfo, None) {
                    return false;
                }
            }
            ID_DSE => {
                // element_instance_tag (4 bits)
                if !bits.skip_bits(4) {
                    return false;
                }
                let Some(data_byte_align_flag) = bits.read_bit() else {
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
                if data_byte_align_flag == 1 && !bits.align_byte() {
                    return false;
                }
                // Refuse non-zero data inside ID_DSE to prevent hiding container or codec
                // streams inside opaque AAC data-stream elements.
                for _ in 0..count {
                    match bits.read_bits(8) {
                        Some(0) => {}
                        _ => return false,
                    }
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
                    count = 14 + esc_count;
                }
                if count > 0 {
                    let Some(ext_type) = bits.read_bits(4) else {
                        return false;
                    };
                    // Allow only pure fill padding (EXT_FILL / EXT_FILL_DATA) at any position.
                    // Reject DRC (0xB), SBR (0xD), SBR_CRC (0xE), and all other extension types.
                    if ext_type != EXT_FILL && ext_type != EXT_FILL_DATA {
                        return false;
                    }
                    let rem_bits = (count as usize) * 8 - 4;
                    if ext_type == EXT_FILL_DATA {
                        let Some(nibble) = bits.read_bits(4) else {
                            return false;
                        };
                        let mut all_fill_data = nibble == 0;
                        for _ in 1..count {
                            let Some(byte) = bits.read_bits(8) else {
                                return false;
                            };
                            let b = byte as u8;
                            all_fill_data &= b == 0xA5 || b == 0;
                        }
                        if !all_fill_data {
                            return false;
                        }
                    } else {
                        // EXT_FILL (0x0): allow all-zero padding of any length, or a short
                        // (count <= 32) byte-aligned printable ASCII encoder tag (e.g. FFmpeg's
                        // `Lavc63.24.100`) with zero alignment bits before and zero tail bits after.
                        let pad_bits = (8 - (bits.bit_pos() % 8)) % 8;
                        if pad_bits > rem_bits {
                            let Some(rem) = bits.read_bits(rem_bits) else {
                                return false;
                            };
                            if rem != 0 {
                                return false;
                            }
                        } else {
                            let Some(lead) = bits.read_bits(pad_bits) else {
                                return false;
                            };
                            if lead != 0 {
                                return false;
                            }
                            let aligned_bits = rem_bits - pad_bits;
                            let full_bytes = aligned_bits / 8;
                            let tail_bits = aligned_bits % 8;
                            let mut all_zero = true;
                            let mut printable_ascii = true;
                            for _ in 0..full_bytes {
                                let Some(byte) = bits.read_bits(8) else {
                                    return false;
                                };
                                let b = byte as u8;
                                all_zero &= b == 0;
                                printable_ascii &= b == 0 || (0x20..=0x7E).contains(&b);
                            }
                            let Some(tail) = bits.read_bits(tail_bits) else {
                                return false;
                            };
                            if tail != 0 {
                                return false;
                            }
                            if !(all_zero || (count <= 32 && printable_ascii)) {
                                return false;
                            }
                        }
                    }
                }
            }
            ID_END => {
                // Require 0..=7 zero byte-alignment bits and exact consumption of the sample.
                let pad_bits = (8 - (bits.bit_pos() % 8)) % 8;
                let Some(pad) = bits.read_bits(pad_bits) else {
                    return false;
                };
                return pad == 0 && bits.bits_left() == 0;
            }
            ID_CCE | ID_PCE => return false,
            _ => return false,
        }
    }
}

fn parse_ics_info(bits: &mut BitReader<'_>, sbinfo: SubbandInfo) -> Option<IcsInfo> {
    // ics_reserved_bit must be 0
    if bits.read_bit()? != 0 {
        return None;
    }
    let window_sequence = bits.read_bits(2)?;
    // window_shape (1 bit)
    bits.read_bit()?;

    if window_sequence == EIGHT_SHORT_SEQUENCE {
        let max_sfb = bits.read_bits(4)? as usize;
        if max_sfb >= sbinfo.short_bands.len() {
            return None;
        }
        let sfg = bits.read_bits(7)?;
        let mut window_groups = 1usize;
        let mut group_len = [0usize; MAX_WINDOWS];
        group_len[0] = 1;
        for i in 0..7 {
            if (sfg & (1 << (6 - i))) != 0 {
                group_len[window_groups - 1] += 1;
            } else {
                group_len[window_groups] = 1;
                window_groups += 1;
            }
        }
        Some(IcsInfo {
            is_short: true,
            max_sfb,
            window_groups,
            group_len,
        })
    } else {
        let max_sfb = bits.read_bits(6)? as usize;
        if max_sfb >= sbinfo.long_bands.len() {
            return None;
        }
        // predictor_data_present is forbidden for AAC-LC.
        if bits.read_bit()? != 0 {
            return None;
        }
        let mut group_len = [0usize; MAX_WINDOWS];
        group_len[0] = 1;
        Some(IcsInfo {
            is_short: false,
            max_sfb,
            window_groups: 1,
            group_len,
        })
    }
}

fn walk_ics(bits: &mut BitReader<'_>, sbinfo: SubbandInfo, common: Option<IcsInfo>) -> bool {
    // global_gain (8 bits)
    if !bits.skip_bits(8) {
        return false;
    }
    let info = match common {
        Some(info) => info,
        None => {
            let Some(info) = parse_ics_info(bits, sbinfo) else {
                return false;
            };
            info
        }
    };

    // section_data()
    let mut sfb_cb = [[0u8; MAX_SFBS]; MAX_WINDOWS];
    let sect_bits = if info.is_short { 3 } else { 5 };
    let sect_esc = (1usize << sect_bits) - 1;
    for sfb_row in sfb_cb.iter_mut().take(info.window_groups) {
        let mut k = 0usize;
        while k < info.max_sfb {
            let Some(cb) = bits.read_bits(4) else {
                return false;
            };
            let cb = cb as u8;
            if cb == RESERVED_HCB {
                return false;
            }
            let mut sect_len = 0usize;
            loop {
                let Some(incr) = bits.read_bits(sect_bits) else {
                    return false;
                };
                let incr = incr as usize;
                let Some(next_len) = sect_len.checked_add(incr) else {
                    return false;
                };
                sect_len = next_len;
                if k + sect_len > info.max_sfb {
                    return false;
                }
                if incr != sect_esc {
                    break;
                }
            }
            if sect_len == 0 {
                return false;
            }
            sfb_row[k..k + sect_len].fill(cb);
            k += sect_len;
        }
    }

    // scale_factor_data()
    let books = codebooks();
    let mut noise_pcm_flag = true;
    for sfb_row in sfb_cb.iter().take(info.window_groups) {
        for &cb in sfb_row.iter().take(info.max_sfb) {
            match cb {
                ZERO_HCB => {}
                NOISE_HCB => {
                    if noise_pcm_flag {
                        noise_pcm_flag = false;
                        if !bits.skip_bits(9) {
                            return false;
                        }
                    } else if books.scf.decode(bits).is_none() {
                        return false;
                    }
                }
                INTENSITY_HCB2 | INTENSITY_HCB | 1..=11 => {
                    if books.scf.decode(bits).is_none() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    // pulse_data()
    let Some(pulse_present) = bits.read_bit() else {
        return false;
    };
    if pulse_present == 1 {
        if info.is_short {
            return false;
        }
        let Some(num_pulse) = bits.read_bits(2) else {
            return false;
        };
        let Some(pulse_start_sfb) = bits.read_bits(6) else {
            return false;
        };
        let start_sfb = pulse_start_sfb as usize;
        if start_sfb >= sbinfo.long_bands.len() - 1 {
            return false;
        }
        let mut k = sbinfo.long_bands[start_sfb];
        for _ in 0..=num_pulse {
            let Some(offset) = bits.read_bits(5) else {
                return false;
            };
            k += offset as usize;
            if k >= 1_024 {
                return false;
            }
            // pulse_amp (4 bits)
            if !bits.skip_bits(4) {
                return false;
            }
        }
    }

    // tns_data()
    let Some(tns_present) = bits.read_bit() else {
        return false;
    };
    if tns_present == 1 {
        let (num_windows, n_filt_bits, length_bits, order_bits, max_order) = if info.is_short {
            (8usize, 1usize, 4usize, 3usize, 7u32)
        } else {
            (1usize, 2usize, 6usize, 5usize, 12u32)
        };
        for _ in 0..num_windows {
            let Some(n_filt) = bits.read_bits(n_filt_bits) else {
                return false;
            };
            let coef_res = if n_filt != 0 {
                let Some(res) = bits.read_bit() else {
                    return false;
                };
                res == 1
            } else {
                false
            };
            for _ in 0..n_filt {
                if !bits.skip_bits(length_bits) {
                    return false;
                }
                let Some(order) = bits.read_bits(order_bits) else {
                    return false;
                };
                if order > max_order {
                    return false;
                }
                if order > 0 {
                    // direction (1 bit) + coef_compress (1 bit)
                    if bits.read_bit().is_none() {
                        return false;
                    }
                    let Some(compress) = bits.read_bit() else {
                        return false;
                    };
                    let coef_bits = (if coef_res { 4 } else { 3 }) - usize::from(compress);
                    if !bits.skip_bits(order as usize * coef_bits) {
                        return false;
                    }
                }
            }
        }
    }

    // gain_control_data_present is forbidden for AAC-LC.
    if bits.read_bit() != Some(0) {
        return false;
    }

    // spectral_data()
    let bands = if info.is_short {
        sbinfo.short_bands
    } else {
        sbinfo.long_bands
    };
    for (g, sfb_row) in sfb_cb.iter().enumerate().take(info.window_groups) {
        let group_windows = info.group_len[g];
        for (sfb, &cb) in sfb_row.iter().enumerate().take(info.max_sfb) {
            let count = group_windows * (bands[sfb + 1] - bands[sfb]);
            match cb {
                ZERO_HCB | NOISE_HCB | INTENSITY_HCB2 | INTENSITY_HCB => {}
                1 | 2 => {
                    let table = &books.spectrum[usize::from(cb - 1)];
                    for _ in 0..(count / 4) {
                        if table.decode(bits).is_none() {
                            return false;
                        }
                    }
                }
                3 | 4 => {
                    let table = &books.spectrum[usize::from(cb - 1)];
                    for _ in 0..(count / 4) {
                        let Some(cw) = table.decode(bits) else {
                            return false;
                        };
                        let sign_bits = usize::from(cw / 27 != 0)
                            + usize::from((cw / 9) % 3 != 0)
                            + usize::from((cw / 3) % 3 != 0)
                            + usize::from(cw % 3 != 0);
                        if !bits.skip_bits(sign_bits) {
                            return false;
                        }
                    }
                }
                5 | 6 => {
                    let table = &books.spectrum[usize::from(cb - 1)];
                    for _ in 0..(count / 2) {
                        if table.decode(bits).is_none() {
                            return false;
                        }
                    }
                }
                7 | 8 => {
                    let table = &books.spectrum[usize::from(cb - 1)];
                    for _ in 0..(count / 2) {
                        let Some(cw) = table.decode(bits) else {
                            return false;
                        };
                        let sign_bits = usize::from(cw / 8 != 0) + usize::from(cw % 8 != 0);
                        if !bits.skip_bits(sign_bits) {
                            return false;
                        }
                    }
                }
                9 | 10 => {
                    let table = &books.spectrum[usize::from(cb - 1)];
                    for _ in 0..(count / 2) {
                        let Some(cw) = table.decode(bits) else {
                            return false;
                        };
                        let sign_bits = usize::from(cw / 13 != 0) + usize::from(cw % 13 != 0);
                        if !bits.skip_bits(sign_bits) {
                            return false;
                        }
                    }
                }
                11 => {
                    let table = &books.spectrum[10];
                    for _ in 0..(count / 2) {
                        let Some(cw) = table.decode(bits) else {
                            return false;
                        };
                        let a = cw / 17;
                        let b = cw % 17;
                        let sign_bits = usize::from(a != 0) + usize::from(b != 0);
                        if !bits.skip_bits(sign_bits) {
                            return false;
                        }
                        if a == 16 && !skip_escape(bits) {
                            return false;
                        }
                        if b == 16 && !skip_escape(bits) {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
    }

    true
}

fn skip_escape(bits: &mut BitReader<'_>) -> bool {
    let mut n = 0usize;
    loop {
        let Some(bit) = bits.read_bit() else {
            return false;
        };
        if bit == 0 {
            break;
        }
        n += 1;
        if n >= 9 {
            return false;
        }
    }
    bits.skip_bits(n + 4)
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

    struct BitWriter {
        bits: Vec<u8>,
    }

    impl BitWriter {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }

        fn put(&mut self, val: u32, count: usize) {
            for i in (0..count).rev() {
                self.bits.push(((val >> i) & 1) as u8);
            }
        }

        fn put_bytes(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.put(u32::from(b), 8);
            }
        }

        fn finish(self) -> Vec<u8> {
            let mut out = vec![0u8; self.bits.len().div_ceil(8)];
            for (idx, bit) in self.bits.into_iter().enumerate() {
                out[idx / 8] |= bit << (7 - (idx % 8));
            }
            out
        }
    }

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

    fn write_silent_sce(w: &mut BitWriter) {
        w.put(ID_SCE, 3);
        w.put(0, 4); // tag
        w.put(0, 8); // global_gain
        w.put(0, 1); // ics_reserved_bit
        w.put(0, 2); // ONLY_LONG_SEQUENCE
        w.put(0, 1); // window_shape
        w.put(0, 6); // max_sfb = 0
        w.put(0, 1); // predictor_data_present = 0
        w.put(0, 1); // pulse_data_present = 0
        w.put(0, 1); // tns_data_present = 0
        w.put(0, 1); // gain_control_data_present = 0
    }

    fn write_fil(w: &mut BitWriter, ext_type: u32, payload: &[u8]) {
        if ext_type == EXT_FILL {
            // Byte-aligned EXT_FILL encoder tag (matches FFmpeg's `put_bitstream_info`).
            let count = 2 + payload.len();
            w.put(ID_FIL, 3);
            if count < 15 {
                w.put(count as u32, 4);
            } else {
                w.put(15, 4);
                w.put((count - 14) as u32, 8);
            }
            w.put(ext_type, 4);
            let rem_bits = count * 8 - 4;
            let pad_bits = (8 - (w.bits.len() % 8)) % 8;
            w.put(0, pad_bits);
            w.put_bytes(payload);
            let tail_bits = rem_bits - pad_bits - payload.len() * 8;
            w.put(0, tail_bits);
        } else {
            let count = 1 + payload.len();
            w.put(ID_FIL, 3);
            if count < 15 {
                w.put(count as u32, 4);
            } else {
                w.put(15, 4);
                w.put((count - 14) as u32, 8);
            }
            w.put(ext_type, 4);
            w.put(0, 4);
            w.put_bytes(payload);
        }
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
    fn non_padding_fil_at_any_position_and_missing_id_end_are_refused() {
        let asc_96k_mono = [0x10, 0x08];
        let mut v = AacValidator::from_asc(&asc_96k_mono).expect("valid AAC-LC 96k mono");

        // 1. Leading DRC (0xB) followed by SBR (0xD) fill before SCE -> refused.
        let mut w = BitWriter::new();
        write_fil(&mut w, 0xB, &[0x00]);
        write_fil(&mut w, 0xD, &[0x00]);
        write_silent_sce(&mut w);
        w.put(ID_END, 3);
        assert!(!v.validate_sample(&w.finish()));

        // 2. Leading 1-byte DRC overrun (count=1, ext_type=0xB, payload=0xFF) -> refused.
        let mut w = BitWriter::new();
        w.put(ID_FIL, 3);
        w.put(1, 4);
        w.put(0xB, 4);
        w.put(0xF, 4);
        write_silent_sce(&mut w);
        w.put(ID_END, 3);
        assert!(!v.validate_sample(&w.finish()));

        // 3. Post-SCE DRC (0xB) fill -> refused.
        let mut w = BitWriter::new();
        write_silent_sce(&mut w);
        w.put(ID_FIL, 3);
        w.put(1, 4);
        w.put(0xB, 4);
        w.put(0xF, 4);
        w.put(ID_END, 3);
        assert!(!v.validate_sample(&w.finish()));

        // 4. Post-SCE SBR (0xD) and SBR_CRC (0xE) fill -> refused.
        for ext in [0xD, 0xE] {
            let mut w = BitWriter::new();
            write_silent_sce(&mut w);
            write_fil(&mut w, ext, &[0x00]);
            w.put(ID_END, 3);
            assert!(!v.validate_sample(&w.finish()), "ext 0x{ext:X}");
        }

        // 5. Missing ID_END (valid silent SCE with zero padding at EOF instead of 111) -> refused.
        let mut w = BitWriter::new();
        write_silent_sce(&mut w);
        assert!(!v.validate_sample(&w.finish()));

        // 6. Non-zero padding bits after ID_END -> refused.
        let mut w = BitWriter::new();
        write_silent_sce(&mut w);
        w.put(ID_END, 3);
        // 29 + 3 = 32 bits -> already aligned; add a 1-byte EXT_FILL so ID_END lands mid-byte.
        let mut w2 = BitWriter::new();
        w2.put(ID_FIL, 3);
        w2.put(0, 4); // count=0 -> 7 bits
        write_silent_sce(&mut w2); // +29 = 36 bits
        w2.put(ID_END, 3); // +3 = 39 bits, 1 pad bit left
        w2.put(1, 1); // non-zero pad bit
        assert!(!v.validate_sample(&w2.finish()));

        // 7. Pure padding ID_FIL (count=0, EXT_FILL 0x0 with ASCII tag, EXT_FILL_DATA 0x1 with 0xA5)
        // before & after SCE -> accepted; non-padding ID_FIL and non-zero ID_DSE -> refused.
        for (ext, payload) in [
            (EXT_FILL, &b"Lavc"[..]),
            (EXT_FILL_DATA, &[0xA5, 0xA5, 0xA5, 0xA5][..]),
        ] {
            let mut w = BitWriter::new();
            write_fil(&mut w, ext, payload);
            write_silent_sce(&mut w);
            w.put(ID_FIL, 3);
            w.put(0, 4);
            w.put(ID_END, 3);
            assert!(v.validate_sample(&w.finish()), "ext 0x{ext:X}");
        }
        // Non-0xA5 payload in EXT_FILL_DATA is refused.
        let mut bad_fill = BitWriter::new();
        write_fil(&mut bad_fill, EXT_FILL_DATA, b"Lavc");
        write_silent_sce(&mut bad_fill);
        bad_fill.put(ID_END, 3);
        assert!(!v.validate_sample(&bad_fill.finish()));
        // Non-zero payload in ID_DSE is refused.
        let mut bad_dse = padded_silent_block(1, 20);
        bad_dse[5] = 0x47;
        assert!(!v.validate_sample(&bad_dse));
    }

    #[test]
    fn valid_aac_lc_frames_mono_stereo_short_tns_ms_pass() {
        // 1. Stereo CPE with common_window, M/S stereo mask (ms_mask_present=1), and TNS on long window.
        let asc_48k_stereo = [0x11, 0x90];
        let mut stereo = AacValidator::from_asc(&asc_48k_stereo).expect("valid AAC-LC 48k stereo");

        let mut w = BitWriter::new();
        w.put(ID_CPE, 3);
        w.put(0, 4); // tag
        w.put(1, 1); // common_window = 1
                     // ics_info (long, max_sfb = 2)
        w.put(0, 1); // reserved
        w.put(0, 2); // ONLY_LONG_SEQUENCE
        w.put(0, 1); // window_shape
        w.put(2, 6); // max_sfb = 2
        w.put(0, 1); // predictor = 0
                     // ms_mask_present = 1 -> 1 group * 2 sfbs = 2 bits
        w.put(1, 2);
        w.put(0b10, 2);
        // Left & right ICS (common_window = true)
        for ch in 0..2 {
            w.put(120, 8); // global_gain
                           // section_data: 1 section covering sfb 0..2 with ZERO_HCB (0)
            w.put(0, 4); // cb = 0
            w.put(2, 5); // sect_len = 2
                         // scale_factor_data: none (cb == 0)
            w.put(0, 1); // pulse = 0
            if ch == 0 {
                // tns_data on left channel: 1 filter, coef_res=1 (4-bit), order=2, compress=1 (3-bit coefs)
                w.put(1, 1); // tns_present = 1
                w.put(1, 2); // n_filt = 1
                w.put(1, 1); // coef_res = 1
                w.put(2, 6); // length = 2
                w.put(2, 5); // order = 2
                w.put(0, 1); // direction = 0
                w.put(1, 1); // coef_compress = 1 -> 3-bit coefs
                w.put(0, 3);
                w.put(0, 3);
            } else {
                w.put(0, 1); // tns_present = 0
            }
            w.put(0, 1); // gain_control = 0
        }
        w.put(ID_END, 3);
        assert!(stereo.validate_sample(&w.finish()));

        // 2. Mono SCE with EIGHT_SHORT_SEQUENCE (2 window groups: 3 + 5), codebook 1 & codebook 11 with escape.
        let asc_48k_mono = [0x11, 0x88];
        let mut mono = AacValidator::from_asc(&asc_48k_mono).expect("valid AAC-LC 48k mono");

        let mut w = BitWriter::new();
        w.put(ID_SCE, 3);
        w.put(0, 4); // tag
        w.put(120, 8); // global_gain
                       // ics_info (EIGHT_SHORT, max_sfb = 1, sfg = 0b1101111 -> groups of 3 and 5)
        w.put(0, 1); // reserved
        w.put(EIGHT_SHORT_SEQUENCE, 2);
        w.put(0, 1); // window_shape
        w.put(1, 4); // max_sfb = 1 (width = 4 bins per short window)
        w.put(0b110_1111, 7);
        // section_data: group 0 -> cb=1 (len 1), group 1 -> cb=11 (len 1)
        w.put(1, 4);
        w.put(1, 3);
        w.put(11, 4);
        w.put(1, 3);
        // scale_factor_data: 2 scalefactors, delta=0 (codeword 0b0, len 1 in SCF codebook)
        w.put(0, 1);
        w.put(0, 1);
        w.put(0, 1); // pulse = 0
        w.put(0, 1); // tns = 0
        w.put(0, 1); // gain_control = 0
                     // spectral_data:
                     // group 0: 3 windows * 4 bins = 12 bins -> 3 quads in cb 1; sym 40 = (0,0,0,0) has code 0b0 (1 bit)
        for _ in 0..3 {
            w.put(0, 1);
        }
        // group 1: 5 windows * 4 bins = 20 bins -> 10 pairs in cb 11.
        // Emit 9 zero pairs (sym 0 -> code 0b0000, 4 bits) and 1 escape pair (sym 288 = (16,16) -> code 0x004, 5 bits).
        for _ in 0..9 {
            w.put(0b0000, 4);
        }
        w.put(0x004, 5); // sym 288: a=16, b=16
        w.put(0, 1); // sign a
        w.put(1, 1); // sign b
                     // escape a: unary 0 (n=0) + 4 bits
        w.put(0, 1);
        w.put(0b0101, 4);
        // escape b: unary 10 (n=1) + 5 bits
        w.put(0b10, 2);
        w.put(0b10101, 5);
        w.put(ID_END, 3);
        assert!(mono.validate_sample(&w.finish()));
    }
}
