//! PLONK protocol stub — planned for ZAC v1.1.
//!
//! Backend will use `jellyfish-plonk` (Espresso Systems) for BN254/BLS12-381
//! and snarkjs PLONK `.zkey` format for proving key import.

use crate::{
    error::{ZacError, ZacResult},
    protocols::ProofSystem,
    types::{Curve, Protocol},
};

// ── Placeholder proof bytes ───────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct PlonkProofBytes(pub Vec<u8>);

// ── BN254 stub ────────────────────────────────────────────────────────────────

pub struct PlonkBn254;

impl ProofSystem for PlonkBn254 {
    type ProvingKey = Vec<u8>;   // raw .zkey bytes — not yet parsed
    type ProofBytes = PlonkProofBytes;

    fn protocol() -> Protocol { Protocol::Plonk }
    fn curve()    -> Curve    { Curve::Bn128 }

    fn prove(
        _pk:            &Self::ProvingKey,
        _witness:       &[Vec<u8>],
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<Self::ProofBytes> {
        Err(ZacError::UnknownProtocol(Protocol::Plonk.to_byte()))
    }

    fn verify(
        _vkey_bytes:    &[u8],
        _proof_bytes:   &Self::ProofBytes,
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<bool> {
        Err(ZacError::UnknownProtocol(Protocol::Plonk.to_byte()))
    }
}

// ── BLS12-381 stub ────────────────────────────────────────────────────────────

pub struct PlonkBls12381;

impl ProofSystem for PlonkBls12381 {
    type ProvingKey = Vec<u8>;
    type ProofBytes = PlonkProofBytes;

    fn protocol() -> Protocol { Protocol::Plonk }
    fn curve()    -> Curve    { Curve::Bls12_381 }

    fn prove(
        _pk:            &Self::ProvingKey,
        _witness:       &[Vec<u8>],
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<Self::ProofBytes> {
        Err(ZacError::UnknownProtocol(Protocol::Plonk.to_byte()))
    }

    fn verify(
        _vkey_bytes:    &[u8],
        _proof_bytes:   &Self::ProofBytes,
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<bool> {
        Err(ZacError::UnknownProtocol(Protocol::Plonk.to_byte()))
    }
}