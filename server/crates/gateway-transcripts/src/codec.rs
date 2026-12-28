//! Content-defined chunking (Gear-hash FastCDC) and gzip compression for space-efficient
//! forever transcript storage.
//!
//! Why FastCDC + content-addressed chunks:
//! - Multi-turn agent conversations resend the same system prompt, tool definitions, and prior
//!   message history on every turn.
//! - Deterministic content-defined chunk boundaries realign automatically even when leading bytes
//!   (such as `model`, `max_tokens`, or `request_id`) change between requests.
//! - Concatenating the decompressed chunks reproduces the exact raw payload bit-for-bit, verified
//!   against the full payload SHA-256 digest.

use std::io::{Read, Write};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};

use crate::model::TranscriptError;

/// Payloads at or below this size are stored as a single chunk.
pub const SINGLE_CHUNK_THRESHOLD: usize = 4 * 1024;
/// Minimum chunk size for FastCDC splitting.
pub const CDC_MIN_CHUNK: usize = 2 * 1024;
/// Normal (target average) chunk size for FastCDC splitting (8 KiB).
pub const CDC_AVG_CHUNK: usize = 8 * 1024;
/// Maximum chunk size for FastCDC splitting (32 KiB).
pub const CDC_MAX_CHUNK: usize = 32 * 1024;

/// Bitmask for normalized chunking before `CDC_AVG_CHUNK` (14 bits -> ~16 KiB expected).
const MASK_S: u64 = 0x0000_d903_0353_0000;
/// Bitmask for normalized chunking at/after `CDC_AVG_CHUNK` (11 bits -> ~2 KiB expected).
const MASK_L: u64 = 0x0000_d900_0351_0000;

/// Maximum decompressed size of a single chunk (defends against gzip bombs on corrupted storage).
const MAX_DECOMPRESSED_CHUNK_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCodec {
    None,
    Gzip,
}

impl CompressionCodec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, TranscriptError> {
        match raw {
            "none" => Ok(Self::None),
            "gzip" => Ok(Self::Gzip),
            other => Err(TranscriptError::Integrity(format!(
                "unsupported transcript blob codec '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkBlob {
    pub sha256: String,
    pub codec: CompressionCodec,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedPayload {
    pub sha256: String,
    pub raw_bytes: usize,
    pub stored_bytes: usize,
    pub chunk_hashes: Vec<String>,
    pub chunks: Vec<ChunkBlob>,
    pub content_type: Option<String>,
}

/// Computes lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Deterministic Gear hash table generated at compile time via SplitMix64.
const GEAR_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Finds the next FastCDC cut point within `slice`.
fn next_cut_point(slice: &[u8]) -> usize {
    let len = slice.len();
    if len <= CDC_MIN_CHUNK {
        return len;
    }
    let max_pos = len.min(CDC_MAX_CHUNK);
    let normal_pos = max_pos.min(CDC_AVG_CHUNK);
    let mut fp: u64 = 0;

    let mut pos = CDC_MIN_CHUNK;
    while pos < normal_pos {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[slice[pos] as usize]);
        if (fp & MASK_S) == 0 {
            return pos + 1;
        }
        pos += 1;
    }
    while pos < max_pos {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[slice[pos] as usize]);
        if (fp & MASK_L) == 0 {
            return pos + 1;
        }
        pos += 1;
    }
    max_pos
}

/// Splits `data` into content-defined slices.
pub fn split_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.len() <= SINGLE_CHUNK_THRESHOLD {
        return vec![data];
    }
    let mut chunks = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let cut = next_cut_point(&data[offset..]);
        chunks.push(&data[offset..offset + cut]);
        offset += cut;
    }
    chunks
}

/// Compresses one chunk with gzip, falling back to `CompressionCodec::None` if gzip does not
/// shrink the payload (for example, already-compressed audio or tiny slices).
fn compress_chunk(raw: &[u8]) -> Result<ChunkBlob, TranscriptError> {
    let sha256 = sha256_hex(raw);
    if raw.len() < 64 {
        return Ok(ChunkBlob {
            sha256,
            codec: CompressionCodec::None,
            raw_bytes: raw.len(),
            compressed_bytes: raw.len(),
            payload: raw.to_vec(),
        });
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(raw)
        .map_err(|e| TranscriptError::Store(format!("gzip write failed: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| TranscriptError::Store(format!("gzip finish failed: {e}")))?;
    if compressed.len() < raw.len() {
        Ok(ChunkBlob {
            sha256,
            codec: CompressionCodec::Gzip,
            raw_bytes: raw.len(),
            compressed_bytes: compressed.len(),
            payload: compressed,
        })
    } else {
        Ok(ChunkBlob {
            sha256,
            codec: CompressionCodec::None,
            raw_bytes: raw.len(),
            compressed_bytes: raw.len(),
            payload: raw.to_vec(),
        })
    }
}

/// Splits and compresses a raw payload into content-addressed chunks.
pub fn chunk_and_compress(
    raw: &[u8],
    content_type: Option<String>,
) -> Result<EncodedPayload, TranscriptError> {
    let payload_sha256 = sha256_hex(raw);
    let slices = split_chunks(raw);
    let mut chunk_hashes = Vec::with_capacity(slices.len());
    let mut chunks = Vec::with_capacity(slices.len());
    let mut stored_bytes = 0usize;

    for slice in slices {
        let blob = compress_chunk(slice)?;
        stored_bytes = stored_bytes.saturating_add(blob.compressed_bytes);
        chunk_hashes.push(blob.sha256.clone());
        chunks.push(blob);
    }

    Ok(EncodedPayload {
        sha256: payload_sha256,
        raw_bytes: raw.len(),
        stored_bytes,
        chunk_hashes,
        chunks,
        content_type,
    })
}

/// Decompresses a single chunk and verifies its SHA-256 digest.
pub fn decompress_chunk(
    expected_sha256: &str,
    codec: CompressionCodec,
    payload: &[u8],
) -> Result<Vec<u8>, TranscriptError> {
    let raw = match codec {
        CompressionCodec::None => payload.to_vec(),
        CompressionCodec::Gzip => {
            let mut decoder = GzDecoder::new(payload);
            let mut out = Vec::new();
            let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_CHUNK_BYTES + 1) as u64);
            limited
                .read_to_end(&mut out)
                .map_err(|e| TranscriptError::Integrity(format!("gzip decode failed: {e}")))?;
            if out.len() > MAX_DECOMPRESSED_CHUNK_BYTES {
                return Err(TranscriptError::Integrity(
                    "decompressed chunk exceeded safety bound".to_string(),
                ));
            }
            out
        }
    };
    let actual = sha256_hex(&raw);
    if actual != expected_sha256 {
        return Err(TranscriptError::Integrity(format!(
            "chunk sha256 mismatch: expected {expected_sha256}, got {actual}"
        )));
    }
    Ok(raw)
}

/// Reconstructs a full payload from ordered `(sha256, codec, bytes)` chunks and verifies the
/// full payload SHA-256 digest.
pub fn reconstruct_payload<'a>(
    expected_payload_sha256: &str,
    chunks: impl IntoIterator<Item = (&'a str, CompressionCodec, &'a [u8])>,
) -> Result<Vec<u8>, TranscriptError> {
    let mut out = Vec::new();
    for (chunk_sha, codec, payload) in chunks {
        let part = decompress_chunk(chunk_sha, codec, payload)?;
        out.extend_from_slice(&part);
    }
    let actual = sha256_hex(&out);
    if actual != expected_payload_sha256 {
        return Err(TranscriptError::Integrity(format!(
            "payload sha256 mismatch: expected {expected_payload_sha256}, got {actual}"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn round_trip_small_and_large_payloads() {
        for size in [0usize, 17, 4096, 4097, 32 * 1024, 128 * 1024] {
            let data: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
            let encoded = chunk_and_compress(&data, Some("application/json".into())).unwrap();
            let reconstructed = reconstruct_payload(
                &encoded.sha256,
                encoded
                    .chunks
                    .iter()
                    .map(|c| (c.sha256.as_str(), c.codec, c.payload.as_slice())),
            )
            .unwrap();
            assert_eq!(reconstructed, data);
        }
    }

    #[test]
    fn fastcdc_deduplicates_repeated_system_prompt_and_history_across_turns() {
        let system_prompt: String = (0..400)
            .map(|i| {
                format!(
                    "Rule #{i}: Always verify schema invariants, handle tool call {i} safely, \
                     and preserve exact audit trails for session tracking. "
                )
            })
            .collect();
        let turn1 = format!(
            r#"{{"model":"claude-sonnet-4","system":"{system_prompt}","messages":[{{"role":"user","content":"Hello world"}}]}}"#
        );
        let turn2 = format!(
            r#"{{"model":"claude-opus-4","system":"{system_prompt}","messages":[{{"role":"user","content":"Hello world"}},{{"role":"assistant","content":"Hi!"}},{{"role":"user","content":"Next question"}}]}}"#
        );

        let e1 = chunk_and_compress(turn1.as_bytes(), None).unwrap();
        let e2 = chunk_and_compress(turn2.as_bytes(), None).unwrap();

        let h1: HashSet<&str> = e1.chunk_hashes.iter().map(String::as_str).collect();
        let shared = e2
            .chunk_hashes
            .iter()
            .filter(|h| h1.contains(h.as_str()))
            .count();
        assert!(
            shared >= 2,
            "expected shared CDC chunks across turns with different leading model field (e1={}, e2={}, shared={shared})",
            e1.chunk_hashes.len(),
            e2.chunk_hashes.len(),
        );
        // Compression should shrink stored bytes substantially.
        assert!(e1.stored_bytes * 2 < e1.raw_bytes);
    }
}
