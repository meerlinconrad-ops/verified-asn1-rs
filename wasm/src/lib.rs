//! Minimal zero-dependency WebAssembly FFI shim around the `#![forbid(unsafe_code)]`
//! `verified-asn1-rs` crate for the live browser security playground.

use verified_asn1_rs::{parse_der, DerError};

const BUF_CAP: usize = 4096;
static mut INPUT: [u8; BUF_CAP] = [0u8; BUF_CAP];
static mut OUTPUT: [u8; BUF_CAP] = [0u8; BUF_CAP];

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    core::ptr::addr_of!(OUTPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn max_buf_len() -> usize {
    BUF_CAP
}

fn tag_name(tag: u8) -> &'static str {
    match tag {
        0x01 => "BOOLEAN",
        0x02 => "INTEGER",
        0x03 => "BIT STRING",
        0x04 => "OCTET STRING",
        0x05 => "NULL",
        0x06 => "OBJECT IDENTIFIER",
        0x0C => "UTF8String",
        0x13 => "PrintableString",
        0x17 => "UTCTime",
        0x30 => "SEQUENCE",
        0x31 => "SET",
        _ => "ASN.1 TAG",
    }
}

/// Parses `INPUT[..len]` using the verified canonical ASN.1 DER Rust parser.
///
/// Returns:
/// - `>= 0`: byte length of the parsed TLV summary written to `OUTPUT`
/// - `-1`: UnexpectedEof
/// - `-2`: IndefiniteLength (BER 0x80)
/// - `-3`: LengthOverflow (CWE-190)
/// - `-4`: NonCanonicalLength (DER Malleability)
/// - `-5`: TruncatedValue (CWE-125)
#[no_mangle]
pub extern "C" fn parse_der_wasm(len: usize) -> i32 {
    let safe_len = len.min(BUF_CAP);
    // SAFETY: Single-threaded WASM linear memory; JS writes INPUT before calling.
    let slice = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(INPUT).cast::<u8>(), safe_len)
    };

    match parse_der(slice) {
        Ok((tlv, next_off)) => {
            let preview_bytes = tlv.value.iter().take(12).map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
            let suffix = if tlv.value.len() > 12 { " ..." } else { "" };
            let formatted = format!(
                "tag=0x{:02X} ({}), value_len={}, next_offset={}, preview=[{}{}]",
                tlv.tag,
                tag_name(tlv.tag),
                tlv.value.len(),
                next_off,
                preview_bytes,
                suffix
            );
            let bytes = formatted.as_bytes();
            let copy_len = bytes.len().min(BUF_CAP);
            // SAFETY: Single-threaded WASM linear memory; JS reads OUTPUT after return.
            unsafe {
                let dst = core::slice::from_raw_parts_mut(
                    core::ptr::addr_of_mut!(OUTPUT).cast::<u8>(),
                    copy_len,
                );
                dst.copy_from_slice(&bytes[..copy_len]);
            }
            copy_len as i32
        }
        Err(DerError::UnexpectedEof) => -1,
        Err(DerError::IndefiniteLength) => -2,
        Err(DerError::LengthOverflow) => -3,
        Err(DerError::NonCanonicalLength) => -4,
        Err(DerError::TruncatedValue) => -5,
    }
}
