//! Top-level prove dispatcher — routes to the correct `ProofSystem` impl.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    error::{ZacError, ZacResult},
    protocols::groth16::zkey::{
        Groth16Header, R1csCoeffs, WtnsFile, ZkeyFile, SECTION_COEFFS, SECTION_G16_HEADER,
    },
    types::{Curve, Protocol},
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

    let zkey_bytes = fs::read(zkey_path)?;
    let wtns_bytes = fs::read(wtns_path)?;

    let zkey = ZkeyFile::parse(&zkey_bytes)?;
    let wtns = WtnsFile::parse(&wtns_bytes)?;

    // Parse header to get n_public and n8r
    let hdr = Groth16Header::parse(zkey.get(SECTION_G16_HEADER)?)?;
    let n_public = hdr.n_public as usize;

    // Parse R1CS coefficients (Section 4) — critical for correct proof generation
    let r1cs = R1csCoeffs::parse(zkey.get(SECTION_COEFFS)?, hdr.n8r).ok();

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Public signals: witness[1..=n_public] (index 0 is constant "1")
    let public_signals: Vec<[u8; 32]> = wtns
        .witness
        .iter()
        .skip(1)
        .take(n_public)
        .copied()
        .collect();

    match (protocol, curve) {
        (Protocol::Groth16, Curve::Bn128) => {
            use crate::protocols::groth16::bn254::{build_proving_key, proof_to_bytes, prove};
            let pk = build_proving_key(&zkey)?;
            let proof = prove(&pk, &wtns, n_public, r1cs)?;
            let bytes: Groth16ProofBytes = proof_to_bytes(&proof)?;
            Ok(ZacProofFile::new_groth16(
                zac.file_hash,
                curve,
                timestamp,
                bytes,
                public_signals,
            ))
        }
        (Protocol::Groth16, Curve::Bls12_381) => {
            use crate::protocols::groth16::bls12_381::{build_proving_key, proof_to_bytes, prove};
            let pk = build_proving_key(&zkey)?;
            let proof = prove(&pk, &wtns, n_public, r1cs)?;
            let bytes: Groth16ProofBytesBls12381 = proof_to_bytes(&proof)?;
            Ok(ZacProofFile::new_groth16_bls(
                zac.file_hash,
                timestamp,
                bytes,
                public_signals,
            ))
        }
        (Protocol::Halo2, _) => Err(ZacError::MissingSection {
            section_type: "Halo2 proving requires the zac-halo2 crate".into(),
        }),
        (p, _) => Err(ZacError::UnknownProtocol(p.to_byte())),
    }
}
