pub mod groth16;
pub mod plonk;
pub mod fflonk;
pub mod halo2;

use crate::{
    error::ZacResult,
    types::{Curve, Protocol},
};

// ── Core trait ────────────────────────────────────────────────────────────────

/// Every ZK proof system supported by ZAC implements this trait.
///
/// Type parameters:
/// - `ProvingKey`  — parsed proving key (never leaves local machine)
/// - `ProofBytes`  — raw proof bytes ready for `.zacproof` serialization
pub trait ProofSystem: Send + Sync {
    type ProvingKey: Send + Sync;
    type ProofBytes: Send + Sync;

    /// Identifier pair this implementation handles.
    fn protocol() -> Protocol;
    fn curve()    -> Curve;

    /// Generate a proof.
    ///
    /// `witness` — full witness assignment as LE 32-byte field elements.
    ///              witness[0] is always "1" (the constant wire).
    /// `public_inputs` — the first `n_public` witness elements (redundant but
    ///                   explicit for verification cross-check).
    fn prove(
        pk:            &Self::ProvingKey,
        witness:       &[Vec<u8>],
        public_inputs: &[[u8; 32]],
    ) -> ZacResult<Self::ProofBytes>;

    /// Verify a proof against the verifying-key bytes from a `.zac` VKEY section.
    fn verify(
        vkey_bytes:    &[u8],
        proof_bytes:   &Self::ProofBytes,
        public_inputs: &[[u8; 32]],
    ) -> ZacResult<bool>;
}

// ── Dispatch helpers (called from verifier.rs / prover.rs) ───────────────────

pub use groth16::bn254::Groth16Bn254;
pub use groth16::bls12_381::Groth16Bls12381;