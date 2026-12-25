//! Top-level verify dispatcher — routes to the verifier
//! based on the protocol + curve bytes from the `.zacproof` header.

use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    types::{Curve, Protocol},
    zac_file::ZacFile,
    zac_proof::{ProofData, ZacProofFile},
};

/// Full verification pipeline (spec §4). Returns `Ok(())` only when the
/// proof binds to this `.zac` and the cryptographic check accepts.
///
/// Failures are surfaced as typed errors:
/// - structural / binding: `HashMismatch`, `ProtocolMismatch`, `CurveMismatch`,
///   `InputCountMismatch`, `PointDeserialize` (incl. vk fingerprint).
/// - mathematical: `InvalidProof`.
pub fn verify(zac: &ZacFile, proof_file: &ZacProofFile) -> ZacResult<()> {
    if proof_file.zac_hash != zac.file_hash {
        return Err(ZacError::HashMismatch);
    }

    let circuit_protocol = zac.meta.protocol()?;
    let circuit_curve = zac.meta.curve()?;

    if proof_file.protocol != circuit_protocol {
        return Err(ZacError::ProtocolMismatch {
            proof: proof_file.protocol,
            circuit: circuit_protocol,
        });
    }
    if proof_file.curve != circuit_curve {
        return Err(ZacError::CurveMismatch {
            proof: proof_file.curve,
            circuit: circuit_curve,
        });
    }

    let expected = zac.interface.public_input_count();
    let actual = proof_file.public_signal_count();
    if actual != expected {
        return Err(ZacError::InputCountMismatch {
            proof: actual,
            interface: expected,
        });
    }

    if let Some(declared) = zac.meta.vk_fingerprint.as_deref() {
        let actual = format!("0x{}", hex::encode(Sha256::digest(&zac.vkey_bytes)));
        if !declared.eq_ignore_ascii_case(&actual) {
            return Err(ZacError::PointDeserialize(format!(
                "VK fingerprint mismatch: meta={declared} actual={actual}"
            )));
        }
    }

    let valid = dispatch_verify(
        circuit_protocol,
        circuit_curve,
        &zac.vkey_bytes,
        &proof_file.proof,
        &proof_file.public_signals,
    )?;
    if !valid {
        return Err(ZacError::InvalidProof);
    }
    Ok(())
}

fn dispatch_verify(
    protocol: Protocol,
    curve: Curve,
    vkey_bytes: &[u8],
    proof: &ProofData,
    public_inputs: &[[u8; 32]],
) -> ZacResult<bool> {
    use crate::protocols::{
        fflonk,
        groth16::{bls12_381, bn254},
        plonk,
    };
    use ark_bls12_381::Bls12_381;
    use ark_bn254::Bn254;

    match (protocol, curve, proof) {
        (Protocol::Groth16, Curve::Bn128, ProofData::Groth16(raw)) => {
            bn254::verify_bytes(vkey_bytes, raw, public_inputs)
        }

        (Protocol::Groth16, Curve::Bls12_381, ProofData::Groth16Bls12381(raw)) => {
            bls12_381::verify_bytes(vkey_bytes, raw, public_inputs)
        }

        (Protocol::Plonk, Curve::Bn128, ProofData::Raw { data, .. }) => {
            plonk::verify::<Bn254, _, _>(vkey_bytes, raw_payload(data)?, public_inputs)
        }
        (Protocol::Plonk, Curve::Bls12_381, ProofData::Raw { data, .. }) => {
            plonk::verify::<Bls12_381, _, _>(vkey_bytes, raw_payload(data)?, public_inputs)
        }
        (Protocol::Fflonk, Curve::Bn128, ProofData::Raw { data, .. }) => {
            fflonk::verify::<Bn254, _, _>(vkey_bytes, raw_payload(data)?, public_inputs)
        }

        (Protocol::Halo2, _, _) => Err(ZacError::MissingSection {
            section_type: "Halo2 verification requires the zac-halo2 crate".into(),
        }),

        // The parser ties the ProofData variant to protocol and curve, so what is
        // left is a combination this library has no verifier for.
        _ => Err(ZacError::PointDeserialize(format!(
            "no verifier for {protocol} on {curve}"
        ))),
    }
}

/// Strip the length prefix that `ProofData::Raw` keeps (SPEC §3.3).
fn raw_payload(data: &[u8]) -> ZacResult<&[u8]> {
    match data.split_first_chunk::<4>() {
        Some((len, payload)) if u32::from_le_bytes(*len) as usize == payload.len() => Ok(payload),
        _ => Err(ZacError::UnexpectedEof { offset: data.len() }),
    }
}
