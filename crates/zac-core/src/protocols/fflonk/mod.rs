//! FFLonk protocol stub — planned for ZAC v1.1.
//!
//! Backend will use Polygon's `fflonk` crate.
//! Proving key format: snarkjs FFLonk `.zkey`.

use crate::{
    error::{ZacError, ZacResult},
    protocols::ProofSystem,
    types::{Curve, Protocol},
};

#[derive(Debug, Clone)]
pub struct FflonkProofBytes(pub Vec<u8>);

pub struct FflonkBn254;

impl ProofSystem for FflonkBn254 {
    type ProvingKey = Vec<u8>;
    type ProofBytes = FflonkProofBytes;

    fn protocol() -> Protocol { Protocol::Fflonk }
    fn curve()    -> Curve    { Curve::Bn128 }

    fn prove(
        _pk: &Self::ProvingKey,
        _witness: &[Vec<u8>],
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<Self::ProofBytes> {
        Err(ZacError::UnknownProtocol(Protocol::Fflonk.to_byte()))
    }

    fn verify(
        _vkey_bytes: &[u8],
        _proof_bytes: &Self::ProofBytes,
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<bool> {
        Err(ZacError::UnknownProtocol(Protocol::Fflonk.to_byte()))
    }
}