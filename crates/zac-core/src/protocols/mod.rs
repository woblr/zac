//! Per-protocol verifier and prover implementations.
//!
//! `verifier.rs` and `prover.rs` dispatch on `(protocol, curve)` and call these
//! modules' free functions directly.

pub mod fflonk;
pub mod groth16;
pub mod halo2;
pub(crate) mod kzg;
pub mod plonk;
