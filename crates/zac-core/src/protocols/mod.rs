//! Per-protocol verifier and prover implementations.
//!
//! Dispatch happens in `verifier.rs` and `prover.rs` via direct calls into
//! these modules' free functions (`verify_bytes`, `build_proving_key`,
//! `prove`). Earlier revisions defined a `ProofSystem` trait here but
//! never used it — `match (protocol, curve)` in the dispatcher was the
//! only place that could have invoked it, and it called the free functions
//! directly. The trait was deleted as dead code.

pub mod fflonk;
pub mod groth16;
pub mod halo2;
pub mod plonk;
