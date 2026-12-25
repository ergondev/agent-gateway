//! The length of an Opus packet, from its first two bytes (RFC 6716, section 3.1).

pub(super) const SAMPLE_RATE: u64 = 48_000;

/// Samples at 48 kHz that a decoder makes from the packet. The packet says this itself, so no
/// container around it can claim less.
pub(super) fn samples(packet: &[u8]) -> u64 {
    let Some(&toc) = packet.first() else {
        return 0;
    };
    let config = usize::from(toc >> 3);
    let frame = match config {
        0..=11 => [480, 960, 1_920, 2_880][config % 4],
        12..=15 => [480, 960][config % 2],
        _ => [120, 240, 480, 960][config % 4],
    };
    let frames = match toc & 0b11 {
        0 => 1,
        1 | 2 => 2,
        _ => packet.get(1).map_or(0, |count| u64::from(count & 0x3F)),
    };
    frame * frames
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_bytes_give_the_length() {
        for (packet, milliseconds) in [
            (&[][..], 0),
            // SILK, one frame of 60 ms.
            (&[3 << 3], 60),
            // Hybrid, two frames of 20 ms.
            (&[(13 << 3) | 1], 40),
            // CELT, one frame of 20 ms.
            (&[31 << 3], 20),
            // CELT, 48 frames of 2.5 ms.
            (&[(16 << 3) | 3, 48], 120),
            (&[3], 0),
        ] {
            assert_eq!(samples(packet), milliseconds * 48, "{packet:?}");
        }
    }
}
