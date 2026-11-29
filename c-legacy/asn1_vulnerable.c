/*
 * Legacy C ASN.1 DER TLV Parser (EDUCATIONAL / VULNERABLE — DO NOT USE)
 *
 * Demonstrates three classic X.509 / OpenSSL / TLS ASN.1 parser CVEs:
 *   1. CWE-190 (Integer Overflow): multi-byte length loop shifts into 32/64-bit integer
 *      without capping octet count (e.g. `0x85 ...` or `0x89 ...` wraps around).
 *   2. BER/DER Malleability: accepts indefinite length `0x80`, leading zeros (`0x82 0x00 0x80`),
 *      and non-minimal lengths (`0x81 0x05`) -> signature verification bypasses.
 *   3. CWE-125 (Out-of-Bounds Read): missing bounds check before reading length/value bytes.
 */

#include <stddef.h>
#include <stdint.h>

int asn1_parse_tlv_unsafe(const uint8_t *buf, size_t buf_len, uint8_t *out_tag, size_t *out_len) {
    *out_tag = buf[0];
    uint8_t lb = buf[1];
    if (lb < 0x80) {
        *out_len = lb;
        /* VULN 3: never checks `2 + lb <= buf_len` */
        return 2;
    }
    /* VULN 2: accepts indefinite length 0x80 and non-canonical encodings */
    size_t n = lb & 0x7F;
    size_t len = 0;
    for (size_t i = 0; i < n; i++) {
        /* VULN 1: shifts past 32/64 bits if n > 4/8 -> integer overflow wrap-around */
        /* VULN 3: unchecked `buf[2 + i]` OOB read */
        len = (len << 8) | buf[2 + i];
    }
    *out_len = len;
    return (int)(2 + n);
}
