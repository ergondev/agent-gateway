//! Exact conversion of decimal USD text to integer micro-USD.

use thiserror::Error;

/// A USD amount rounded half up to whole micro-USD.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsdAmount {
    pub micros: i64,
    /// The exact amount minus `micros`, in nano-USD. Summed over a run it shows the total rounding drift.
    pub residual_nanos: i64,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum MoneyError {
    #[error("is not a decimal number")]
    NotDecimal,
    #[error("is negative")]
    Negative,
    #[error("is out of range")]
    OutOfRange,
}

/// Parses a JSON number such as `0.0123`, `1.5e-7` or `12` without going through a binary float.
pub fn parse_usd(text: &str) -> Result<UsdAmount, MoneyError> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => {
            let exponent = unsigned[at + 1..]
                .parse::<i32>()
                .map_err(|_| MoneyError::NotDecimal)?;
            (&unsigned[..at], i64::from(exponent))
        }
        None => (unsigned, 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((_, "")) => return Err(MoneyError::NotDecimal),
        Some(parts) => parts,
        None => (mantissa, ""),
    };
    let all_digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !all_digits(whole) || !all_digits(fraction) {
        return Err(MoneyError::NotDecimal);
    }

    let joined = format!("{whole}{fraction}");
    let digits = joined.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(UsdAmount::default());
    }
    if negative {
        return Err(MoneyError::Negative);
    }

    let scale = exponent - fraction.len() as i64;
    let micros = scale_half_up(digits, scale + 6)?;
    let nanos = scale_half_up(digits, scale + 9)?;
    Ok(UsdAmount {
        micros,
        residual_nanos: nanos - micros.checked_mul(1_000).ok_or(MoneyError::OutOfRange)?,
    })
}

/// Returns `digits * 10^shift` rounded half up. `digits` is non-empty and has no leading zero.
fn scale_half_up(digits: &str, shift: i64) -> Result<i64, MoneyError> {
    const MAX_I64_DIGITS: i64 = 19;
    let kept_len = digits.len() as i64 + shift;
    if kept_len > MAX_I64_DIGITS {
        return Err(MoneyError::OutOfRange);
    }
    if kept_len < 0 {
        return Ok(0);
    }
    let kept_len = kept_len as usize;
    if shift >= 0 {
        return format!("{digits:0<kept_len$}")
            .parse()
            .map_err(|_| MoneyError::OutOfRange);
    }
    let (kept, dropped) = digits.split_at(kept_len);
    let base: i64 = if kept.is_empty() {
        0
    } else {
        kept.parse().map_err(|_| MoneyError::OutOfRange)?
    };
    let carry = i64::from(dropped.as_bytes()[0] >= b'5');
    base.checked_add(carry).ok_or(MoneyError::OutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(text: &str) -> i64 {
        parse_usd(text).expect(text).micros
    }

    #[test]
    fn converts_plain_and_exponent_decimals_exactly() {
        assert_eq!(micros("0"), 0);
        assert_eq!(micros("-0.0"), 0);
        assert_eq!(micros("1"), 1_000_000);
        assert_eq!(micros("0.0123"), 12_300);
        assert_eq!(micros("12.5"), 12_500_000);
        assert_eq!(micros("1.5e-5"), 15);
        assert_eq!(micros("2E3"), 2_000_000_000);
        assert_eq!(micros("1e+2"), 100_000_000);
    }

    #[test]
    fn shortest_float_text_with_binary_noise_rounds_to_the_real_amount() {
        // 0.1 + 0.2 as an IEEE double prints with 17 digits.
        assert_eq!(micros("0.30000000000000004"), 300_000);
        assert_eq!(micros("0.8999999999999999"), 900_000);
    }

    #[test]
    fn rounds_half_up_at_the_micro_boundary() {
        assert_eq!(micros("0.0000005"), 1);
        assert_eq!(micros("0.00000049999"), 0);
        assert_eq!(micros("0.0000015"), 2);
        assert_eq!(micros("1e-9"), 0);
        assert_eq!(micros("1e-400"), 0);
    }

    #[test]
    fn residual_keeps_the_exact_amount_recoverable() {
        let below = parse_usd("0.0000004").unwrap();
        assert_eq!((below.micros, below.residual_nanos), (0, 400));
        let above = parse_usd("0.0000006").unwrap();
        assert_eq!((above.micros, above.residual_nanos), (1, -400));
    }

    #[test]
    fn rejects_text_that_is_not_a_plain_non_negative_amount() {
        for text in [
            "", "abc", "1.", ".5", "NaN", "Infinity", "1e", "1e5x", "0x10", "1 ",
        ] {
            assert_eq!(parse_usd(text), Err(MoneyError::NotDecimal), "{text:?}");
        }
        assert_eq!(parse_usd("-0.01"), Err(MoneyError::Negative));
        assert_eq!(parse_usd("1e30"), Err(MoneyError::OutOfRange));
        assert_eq!(
            parse_usd("99999999999999999999"),
            Err(MoneyError::OutOfRange)
        );
    }
}
