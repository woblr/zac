//! Top-level prove dispatcher — routes to the prover for the `.zac`'s curve.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    error::{ZacError, ZacResult},
    protocols::groth16::{
        prover::prove,
        zkey::{WtnsFile, ZkeyFile},
    },
    types::{Curve, Protocol},
    verifier::verify,
    zac_file::ZacFile,
    zac_proof::{Groth16ProofBytes, Groth16ProofBytesBls12381, ZacProofFile},
};

/// Generate a `.zacproof` from a `.zac` file + snarkjs `.zkey` + `.wtns`.
///
/// This is the native Rust proving path for Groth16 circuits.
/// For Halo2, use `zac_halo2::pack_proof()` instead.
pub fn prove_from_zkey(
    zac: &ZacFile,
    zkey_path: impl AsRef<Path>,
    wtns_path: impl AsRef<Path>,
) -> ZacResult<ZacProofFile> {
    let protocol = zac.meta.protocol()?;
    let curve = zac.meta.curve()?;
    match protocol {
        Protocol::Groth16 => {}
        Protocol::Halo2 => {
            return Err(ZacError::MissingSection {
                section_type: "Halo2 proving requires the zac-halo2 crate".into(),
            })
        }
        p => return Err(ZacError::UnknownProtocol(p.to_byte())),
    }

    let zkey_bytes = fs::read(zkey_path)?;
    let wtns_bytes = fs::read(wtns_path)?;
    let zkey = ZkeyFile::parse(&zkey_bytes)?;
    let wtns = WtnsFile::parse(&wtns_bytes)?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let file = match curve {
        Curve::Bn128 => {
            let p = prove::<ark_bn254::Bn254, _, _>(&zkey, &wtns, &zac.vkey_bytes)?;
            ZacProofFile::new_groth16(
                zac.file_hash,
                curve,
                timestamp,
                Groth16ProofBytes::parse(&p.proof)?,
                p.public_signals,
            )
        }
        Curve::Bls12_381 => {
            let p = prove::<ark_bls12_381::Bls12_381, _, _>(&zkey, &wtns, &zac.vkey_bytes)?;
            ZacProofFile::new_groth16_bls(
                zac.file_hash,
                timestamp,
                Groth16ProofBytesBls12381::parse(&p.proof)?,
                p.public_signals,
            )
        }
        c => return Err(ZacError::UnknownCurve(c.to_byte())),
    };

    // The arithmetic above does not notice a witness that breaks a constraint;
    // it just yields a proof nobody accepts. Report that here, not downstream.
    match verify(zac, &file) {
        Ok(()) => Ok(file),
        Err(ZacError::InvalidProof) => Err(ZacError::UnsatisfiedWitness),
        Err(e) => Err(e),
    }
}
