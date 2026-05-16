//! Core ZAC library — binary format parser/writer for `.zac` and
//! `.zacproof`, plus Groth16 verifier and prover (BN254 and BLS12-381).
//!
//! Halo2 lives in the separate `zac-halo2` crate because its dependency
//! tree pins a different revision of arkworks-compatible types.
//!
//! See `SPEC.md` for the binary format and §4 verification rules.

#![forbid(unsafe_code)]

pub mod error;
pub mod types;
#[cfg(test)]
mod tests;
pub mod zac_file;
pub mod zac_proof;
pub mod protocols;
pub mod verifier;
pub mod prover;

pub use error::{ZacError, ZacResult};
pub use types::{Curve, InterfaceSection, MetaSection, Protocol, SectionType, SignalDef};
pub use zac_file::ZacFile;
pub use zac_proof::{
    Groth16ProofBytes, Groth16ProofBytesBls12381,
    Halo2ProofBytes, ProofData,
    G1Bytes, G2Bytes, G1BytesBls, G2BytesBls,
    ZacProofFile,
};
pub use verifier::verify;
pub use prover::prove_from_zkey;