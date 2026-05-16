//! PLONK protocol — bridge-mode only in v1.0.
//!
//! In v1.0 `zac-pack pack-proof` stores raw snarkjs PLONK output as
//! `ProofData::Raw { protocol: Protocol::Plonk, .. }`. A native Rust
//! verifier (jellyfish-plonk or a custom implementation) is planned
//! for v1.1.

#[derive(Debug, Clone)]
pub struct PlonkProofBytes(pub Vec<u8>);
