//! FFLonk protocol — bridge-mode only in v1.0.
//!
//! In v1.0 `zac-pack pack-proof` stores raw snarkjs FFLonk output as
//! `ProofData::Raw { protocol: Protocol::Fflonk, .. }`. A native Rust
//! verifier is planned for v1.1.

#[derive(Debug, Clone)]
pub struct FflonkProofBytes(pub Vec<u8>);
