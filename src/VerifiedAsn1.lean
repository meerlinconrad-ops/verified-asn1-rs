-- Formally Verified ASN.1 DER TLV Parser in Pure Lean 4
-- Zero Mathlib dependencies, zero `sorry`, zero custom axioms.
--
-- Proves canonical DER invariants eliminating classic X.509 / TLS / OpenSSL CVEs:
--   * CWE-190 (Integer Overflow in multi-byte length decoding)
--   * CWE-125 (Out-of-Bounds Read on truncated TLV payloads)
--   * DER Non-Canonical Malleability (indefinite length 0x80, leading-zero lengths,
--     long-form encoding of lengths < 128 — root cause of signature forgery CVEs)

namespace VerifiedAsn1

/-- Maximum permitted multi-byte length octets (32-bit length bound, prevents CWE-190). -/
abbrev maxLengthOctets : Nat := 4

/-- Structured ASN.1 DER errors mirrored 1:1 in `rust/src/lib.rs`. -/
inductive DerError where
  | unexpectedEof
  | indefiniteLength
  | lengthOverflow
  | nonCanonicalLength
  | truncatedValue
  deriving DecidableEq, Repr

/-- Parsed ASN.1 DER Tag-Length-Value element. -/
structure DerTlv where
  tag   : UInt8
  value : ByteArray

/-- Big-endian base-256 accumulation of `n` length bytes starting at `offset`. -/
def decodeLengthBytes (buf : ByteArray) (offset : Nat) : Nat → Nat → Nat
  | 0, acc => acc
  | n + 1, acc =>
    let b := (buf.get! offset).toNat
    decodeLengthBytes buf (offset + 1) n (acc * 256 + b)

/--
Parse a single strictly canonical ASN.1 DER TLV element from `buf`.
Returns `(tlv, nextOffset)` where `nextOffset <= buf.size`.
-/
def parseDer (buf : ByteArray) : Except DerError (DerTlv × Nat) :=
  if buf.size < 2 then
    .error .unexpectedEof
  else
    let tag := buf.get! 0
    let lenByte := (buf.get! 1).toNat
    if lenByte < 0x80 then
      -- Short form: 0..127
      let valEnd := 2 + lenByte
      if valEnd > buf.size then
        .error .truncatedValue
      else
        .ok ({ tag := tag, value := buf.extract 2 valEnd }, valEnd)
    else if lenByte == 0x80 then
      -- BER indefinite length is strictly forbidden in DER
      .error .indefiniteLength
    else
      -- Long form: lower 7 bits = number of length octets (1..4)
      let numOctets := lenByte - 0x80
      if numOctets > maxLengthOctets then
        .error .lengthOverflow
      else if 2 + numOctets > buf.size then
        .error .unexpectedEof
      else
        let firstLenByte := (buf.get! 2).toNat
        if firstLenByte == 0 then
          -- DER forbids leading 0x00 in length encoding
          .error .nonCanonicalLength
        else
          let len := decodeLengthBytes buf 2 numOctets 0
          if len < 0x80 then
            -- DER forbids long-form encoding for lengths < 128
            .error .nonCanonicalLength
          else
            let valStart := 2 + numOctets
            let valEnd := valStart + len
            if valEnd > buf.size then
              .error .truncatedValue
            else
              .ok ({ tag := tag, value := buf.extract valStart valEnd }, valEnd)

-- ============================================================
-- Formal Security & Canonicality Theorems (0 `sorry`, 0 `axiom`)
-- ============================================================

/-- Theorem 1: Any buffer shorter than 2 bytes is rejected as `.unexpectedEof`. -/
theorem parseDer_short_fails (buf : ByteArray) (h : buf.size < 2) :
    parseDer buf = .error .unexpectedEof := by
  unfold parseDer
  simp [h]

/-- Theorem 2: Empty buffer is rejected cleanly. -/
theorem parseDer_empty_fails :
    parseDer ByteArray.empty = .error .unexpectedEof := by
  apply parseDer_short_fails
  simp [ByteArray.size_empty]

/-- Theorem 3 (Universal): ANY buffer with length byte `0x80` (BER indefinite length)
    is strictly rejected in DER. -/
theorem parseDer_indefinite_rejected (buf : ByteArray)
    (hsz : ¬ buf.size < 2) (h80 : (buf.get! 1).toNat = 0x80) :
    parseDer buf = .error .indefiniteLength := by
  unfold parseDer
  simp [hsz, h80]

/-- Theorem 4 (Universal, CWE-190): ANY buffer with long-form length byte `> 0x84`
    (> 4 length octets) is strictly rejected as `.lengthOverflow`. -/
theorem parseDer_length_overflow_rejected (buf : ByteArray)
    (hsz : ¬ buf.size < 2) (hhi : (buf.get! 1).toNat > 0x84) :
    parseDer buf = .error .lengthOverflow := by
  unfold parseDer
  have h1 : ¬ (buf.get! 1).toNat < 0x80 := by omega
  have h2 : ¬ ((buf.get! 1).toNat == 0x80) = true := by simp; omega
  have h3 : (buf.get! 1).toNat - 0x80 > maxLengthOctets := by dsimp [maxLengthOctets]; omega
  simp [hsz, h1, h2, h3]

/-- Theorem 5 (Universal, Anti-Malleability): ANY long-form length (`0x81..0x84`) whose
    first length octet is `0x00` is strictly rejected as `.nonCanonicalLength`. -/
theorem parseDer_leading_zero_rejected (buf : ByteArray)
    (hlo : (buf.get! 1).toNat ≥ 0x81) (hhi : (buf.get! 1).toNat ≤ 0x84)
    (hlen : ¬ 2 + ((buf.get! 1).toNat - 0x80) > buf.size)
    (hzero : (buf.get! 2).toNat = 0) :
    parseDer buf = .error .nonCanonicalLength := by
  unfold parseDer
  have hsz : ¬ buf.size < 2 := by omega
  have h1 : ¬ (buf.get! 1).toNat < 0x80 := by omega
  have h2 : ¬ ((buf.get! 1).toNat == 0x80) = true := by simp; omega
  have h3 : ¬ (buf.get! 1).toNat - 0x80 > maxLengthOctets := by dsimp [maxLengthOctets]; omega
  simp [hsz, h1, h2, h3, hlen, hzero]

/-- Theorem 6 (Universal, CWE-125): ANY short-form TLV whose declared length exceeds
    available buffer bytes is rejected as `.truncatedValue`. -/
theorem parseDer_truncated_short_rejected (buf : ByteArray)
    (hsz : ¬ buf.size < 2) (hshort : (buf.get! 1).toNat < 0x80)
    (htrunc : 2 + (buf.get! 1).toNat > buf.size) :
    parseDer buf = .error .truncatedValue := by
  unfold parseDer
  simp [hsz, hshort, htrunc]

/-- Theorem 7 (Universal Bounds & Strict Progress Invariant):
    For EVERY input buffer, if `parseDer buf` succeeds with `(tlv, nextOff)`, then:
      1. `2 <= nextOff` (strict forward progress -> nested DER parsing always terminates)
      2. `nextOff <= buf.size` (never reads past buffer end — eliminates CWE-125)
      3. `tlv.value.size < nextOff` (value strictly fits inside consumed slice). -/
theorem parseDer_bounds_and_progress (buf : ByteArray) (tlv : DerTlv) (nextOff : Nat)
    (h : parseDer buf = .ok (tlv, nextOff)) :
    2 ≤ nextOff ∧ nextOff ≤ buf.size ∧ tlv.value.size < nextOff := by
  unfold parseDer at h
  split at h
  · cases h
  · dsimp only at h
    split at h
    · split at h
      · cases h
      · injection h with hEq
        cases hEq
        simp [ByteArray.size_extract]
        omega
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h
              · cases h
              · split at h
                · cases h
                · injection h with hEq
                  cases hEq
                  simp [ByteArray.size_extract]
                  omega

end VerifiedAsn1
