//! Digests that every replica computes in the same way.

use sha2::{Digest, Sha256};

/// SHA-256 of `parts`. The lengths are part of it, so `["ab", "c"]` and `["a", "bc"]` differ.
pub(crate) fn digest(parts: &[&str]) -> [u8; 32] {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update((part.len() as u64).to_be_bytes());
        sha.update(part);
    }
    sha.finalize().into()
}

/// A number between 0 and 1 (never 0 or 1) that depends only on `parts`.
pub(crate) fn fraction(parts: &[&str]) -> f64 {
    let bits = digest(parts)[..8]
        .iter()
        .fold(0u64, |n, byte| n << 8 | u64::from(*byte));
    ((bits >> 12) as f64 + 0.5) / (1u64 << 52) as f64
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractions_are_even_and_never_reach_the_ends() {
        let mut buckets = [0u32; 10];
        for n in 0..10_000 {
            let f = fraction(&["key", &n.to_string()]);
            assert!(f > 0.0 && f < 1.0);
            buckets[(f * 10.0) as usize] += 1;
        }
        assert!(
            buckets.iter().all(|n| (900..1100).contains(n)),
            "{buckets:?}"
        );
        assert_ne!(digest(&["ab", "c"]), digest(&["a", "bc"]));
        // The formula itself stays below 1 for the largest digest.
        assert!((((u64::MAX >> 12) as f64) + 0.5) / ((1u64 << 52) as f64) < 1.0);
    }
}
