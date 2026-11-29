//! # `verified-asn1-rs`
//!
//! Zero-dependency, `#![forbid(unsafe_code)]` strictly canonical ASN.1 DER TLV parser
//! mirroring the formally verified Lean 4 specification in `src/VerifiedAsn1.lean`.
//!
//! ## Eliminated Vulnerabilities
//! - **CWE-190 (Integer Overflow)**: Caps multi-byte length octets to 4 bytes (`u32`)
//!   with checked arithmetic.
//! - **CWE-125 (Out-of-Bounds Read)**: Every header, length, and value slice is bounds-checked.
//! - **DER Malleability (Signature Bypass)**: Strictly rejects BER indefinite length (`0x80`),
//!   leading zero length octets (`0x82 0x00 ...`), and non-minimal long-form lengths `< 128`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum permitted length-of-length octets (32-bit length cap, prevents CWE-190).
pub const MAX_LENGTH_OCTETS: usize = 4;

/// Structured ASN.1 DER parse errors mirroring Lean 4's `VerifiedAsn1.DerError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerError {
    /// Input ended before tag or length bytes could be read.
    UnexpectedEof,
    /// BER indefinite length (`0x80`) is forbidden in canonical DER.
    IndefiniteLength,
    /// Length-of-length exceeds 4 octets (CWE-190 integer overflow guard).
    LengthOverflow,
    /// Non-minimal long-form length (`< 128`) or leading `0x00` length byte.
    NonCanonicalLength,
    /// Declared value length extends beyond input buffer (CWE-125).
    TruncatedValue,
}

/// Borrowed ASN.1 DER Tag-Length-Value slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerTlv<'a> {
    /// Raw ASN.1 identifier tag byte (e.g. `0x02` INTEGER, `0x04` OCTET STRING, `0x30` SEQUENCE).
    pub tag: u8,
    /// Borrowed value bytes (guaranteed in-bounds).
    pub value: &'a [u8],
}

/// Parses one strictly canonical ASN.1 DER TLV element (`VerifiedAsn1.parseDer`).
///
/// Returns `(tlv, next_offset)` where `2 <= next_offset <= buf.len()`.
pub fn parse_der(buf: &[u8]) -> Result<(DerTlv<'_>, usize), DerError> {
    if buf.len() < 2 {
        return Err(DerError::UnexpectedEof);
    }

    let tag = buf[0];
    let len_byte = buf[1] as usize;

    if len_byte < 0x80 {
        let val_end = 2 + len_byte;
        if val_end > buf.len() {
            return Err(DerError::TruncatedValue);
        }
        return Ok((
            DerTlv {
                tag,
                value: &buf[2..val_end],
            },
            val_end,
        ));
    }

    if len_byte == 0x80 {
        return Err(DerError::IndefiniteLength);
    }

    let num_octets = len_byte - 0x80;
    if num_octets > MAX_LENGTH_OCTETS {
        return Err(DerError::LengthOverflow);
    }
    let val_start = 2 + num_octets;
    if val_start > buf.len() {
        return Err(DerError::UnexpectedEof);
    }
    if buf[2] == 0x00 {
        return Err(DerError::NonCanonicalLength);
    }

    let mut len: usize = 0;
    for &b in &buf[2..val_start] {
        len = (len << 8) | usize::from(b);
    }
    if len < 0x80 {
        return Err(DerError::NonCanonicalLength);
    }

    let val_end = val_start.checked_add(len).ok_or(DerError::LengthOverflow)?;
    if val_end > buf.len() {
        return Err(DerError::TruncatedValue);
    }

    Ok((
        DerTlv {
            tag,
            value: &buf[val_start..val_end],
        },
        val_end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_short_buffers() {
        assert_eq!(parse_der(&[]), Err(DerError::UnexpectedEof));
        assert_eq!(parse_der(&[0x30]), Err(DerError::UnexpectedEof));
    }

    #[test]
    fn rejects_indefinite_length_matches_lean() {
        assert_eq!(
            parse_der(&[0x30, 0x80, 0x00, 0x00]),
            Err(DerError::IndefiniteLength)
        );
    }

    #[test]
    fn rejects_length_overflow_cwe_190_matches_lean() {
        assert_eq!(
            parse_der(&[0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(DerError::LengthOverflow)
        );
    }

    #[test]
    fn rejects_non_canonical_lengths_matches_lean() {
        // Non-minimal long-form encoding for length 5
        assert_eq!(
            parse_der(&[0x04, 0x81, 0x05, 0x41, 0x42, 0x43, 0x44, 0x45]),
            Err(DerError::NonCanonicalLength)
        );
        // Leading zero octet in multi-byte length
        assert_eq!(
            parse_der(&[0x04, 0x82, 0x00, 0x80]),
            Err(DerError::NonCanonicalLength)
        );
    }

    #[test]
    fn rejects_truncated_value_cwe_125_matches_lean() {
        assert_eq!(
            parse_der(&[0x04, 0x0A, 0x41, 0x42]),
            Err(DerError::TruncatedValue)
        );
    }

    #[test]
    fn parses_valid_short_and_long_form_der() {
        // Short form: OCTET STRING "Hi"
        let (tlv, next) = parse_der(&[0x04, 0x02, b'H', b'i', 0xFF]).unwrap();
        assert_eq!(tlv.tag, 0x04);
        assert_eq!(tlv.value, b"Hi");
        assert_eq!(next, 4);

        // Canonical long form: 128-byte OCTET STRING (`0x81 0x80`)
        let mut long_buf = vec![0x04, 0x81, 0x80];
        long_buf.extend_from_slice(&[0xAB; 128]);
        let (tlv2, next2) = parse_der(&long_buf).unwrap();
        assert_eq!(tlv2.tag, 0x04);
        assert_eq!(tlv2.value.len(), 128);
        assert_eq!(next2, 131);
    }
}
