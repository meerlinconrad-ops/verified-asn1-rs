import Lake
open Lake DSL

package "verified-asn1-rs" where
  leanOptions := #[
    ⟨`pp.unicode.fun, true⟩
  ]

lean_lib VerifiedAsn1 where
  srcDir := "src"
