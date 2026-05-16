//! Core ZAC library — binary format parser/writer for `.zac` and
//! `.zacproof`, plus Groth16 verifier and prover (BN254 and BLS12-381).
//!
//! Halo2 lives in the separate `zac-halo2` crate because its dependency
//! tree pins a different revision of arkworks-compatible types.
//!
//! See `SPEC.md` for the binary format and §4 verification rules.

#![forbid(unsafe_code)]

pub mod error;
pub mod protocols;
pub mod prover;
#[cfg(test)]
mod tests;
pub mod types;
pub mod verifier;
pub mod zac_file;
pub mod zac_proof;

pub use error::{ZacError, ZacResult};
pub use prover::prove_from_zkey;
pub use types::{Curve, InterfaceSection, MetaSection, Protocol, SectionType, SignalDef};
pub use verifier::verify;
pub use zac_file::ZacFile;
pub use zac_proof::{
    G1Bytes, G1BytesBls, G2Bytes, G2BytesBls, Groth16ProofBytes, Groth16ProofBytesBls12381,
    Halo2ProofBytes, ProofData, ZacProofFile,
};
