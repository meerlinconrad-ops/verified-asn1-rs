# 🔏 `verified-asn1-rs` — Formally Verified Canonical ASN.1 DER Parser (Lean 4 + `#![forbid(unsafe_code)]` Rust)

[![CI](https://github.com/meerlinconrad-ops/verified-asn1-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/meerlinconrad-ops/verified-asn1-rs/actions/workflows/ci.yml)
[![Live WASM Playground](https://img.shields.io/badge/Live_Demo-17KB_WASM_Playground-38bdf8.svg)](https://meerlinconrad-ops.github.io/verified-asn1-rs/)
[![Lean 4](https://img.shields.io/badge/Lean-4.35.0_(Pure)-blue.svg)](https://lean-lang.org/)
[![Rust](https://img.shields.io/badge/Rust-forbid(unsafe__code)-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Universal pure-Lean-4 formal proofs eliminating classic X.509 / TLS / OpenSSL ASN.1 DER parser CVEs (CWE-190 integer overflow, CWE-125 out-of-bounds reads, and DER malleability), paired 1:1 with a zero-dependency `#![forbid(unsafe_code)]` Rust crate and a [17 KB Rust-to-WASM Live Security Playground](https://meerlinconrad-ops.github.io/verified-asn1-rs/).**

---

## 🌐 Live Browser Security Playground

Test malicious X.509 / ASN.1 DER payloads (CWE-190 length overflow, BER `0x80` indefinite length, leading-zero malleability, CWE-125 truncated TLV) live in your browser against the real Rust crate compiled to WebAssembly (`docs/verified_asn1.wasm`) side-by-side with the vulnerable C parser:

👉 **[Launch `verified-asn1-rs` Live WASM Playground](https://meerlinconrad-ops.github.io/verified-asn1-rs/)**

---

## Why This Exists

ASN.1 DER parsers sit inside every X.509 certificate validator and TLS handshake and have caused decades of critical CVEs in C/C++ implementations (`OpenSSL`, `NSS`, `mbedTLS`):
- **CWE-190 (Integer Overflow):** Unbounded multi-byte length fields wrap 32/64-bit length calculations.
- **CWE-125 (Out-of-Bounds Read):** Declared TLV lengths exceeding the remaining buffer read adjacent heap/stack memory.
- **BER/DER Malleability:** Non-canonical leading-zero lengths or indefinite-length encodings (`0x80`) enable signature-verification bypasses.

Compare [`c-legacy/asn1_vulnerable.c`](c-legacy/asn1_vulnerable.c) against our formally verified Lean 4 specification ([`src/VerifiedAsn1.lean`](src/VerifiedAsn1.lean)) and `#![forbid(unsafe_code)]` Rust crate ([`rust/src/lib.rs`](rust/src/lib.rs)).

---

## Universal Machine-Checked Theorems ([`src/VerifiedAsn1.lean`](src/VerifiedAsn1.lean))

Zero Mathlib dependencies, zero `sorry`, builds in ~2s:

| Theorem | Universal Security Guarantee |
|---|---|
| `parseDer_short_fails` / `parseDer_empty_fails` | Every buffer `< 2` bytes fails with `.unexpectedEof` |
| `parseDer_indefinite_rejected` | **Every** buffer with BER indefinite length `0x80` is rejected (`.indefiniteLength`) |
| `parseDer_length_overflow_rejected` | **Every** buffer with `> 4` length octets (`> 0x84`) is rejected (`.lengthOverflow`, eliminates **CWE-190**) |
| `parseDer_leading_zero_rejected` | **Every** multi-byte length starting with `0x00` is rejected (`.nonCanonicalLength`, prevents signature malleability) |
| `parseDer_truncated_short_rejected` | **Every** short-form TLV declaring length past EOF is rejected (`.truncatedValue`, eliminates **CWE-125**) |
| `parseDer_bounds_and_progress` | **Every** successful parse `(tlv, nextOff)` satisfies `2 ≤ nextOff ≤ buf.size ∧ tlv.value.size < nextOff` (bounds safety + strict forward progress for nested TLV parsing) |

```bash
lake build VerifiedAsn1
```

## `#![forbid(unsafe_code)]` Rust Crate ([`rust/src/lib.rs`](rust/src/lib.rs))

Compare against [`c-legacy/asn1_vulnerable.c`](c-legacy/asn1_vulnerable.c):

```bash
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

## Part of the Verified Security & Local-AI Ecosystem
- 🛡️ [`agent-audit`](https://github.com/meerlinconrad-ops/agent-audit) — Zero-dependency `#![forbid(unsafe_code)]` Rust CLI security scanner for AI agents, MCP configs & local LLMs
- 🔐 [`otp-verification`](https://github.com/meerlinconrad-ops/otp-verification) — Lean 4 Cryptography + Affine-Key Rust + MLX LoRA v2 Release (`v0.2.0`)
- 🌐 [`verified-dns-rs`](https://github.com/meerlinconrad-ops/verified-dns-rs) — Pure Lean 4 RFC 1035 DNS Parser + [18KB Rust-to-WASM Live Playground](https://meerlinconrad-ops.github.io/verified-dns-rs/)
- 🔏 [`verified-asn1-rs`](https://github.com/meerlinconrad-ops/verified-asn1-rs) — Pure Lean 4 Canonical ASN.1 DER Parser + Safe Rust
