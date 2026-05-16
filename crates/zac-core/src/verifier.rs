//! Top-level verify dispatcher — routes to the correct `ProofSystem` impl
//! based on the protocol + curve bytes from the `.zacproof` header.

use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    types::{Curve, Protocol},
    zac_file::ZacFile,
    zac_proof::{ProofData, ZacProofFile},
};

/// Full verification pipeline (spec §5).
///
/// Enforces rules in order:
/// 1. Magic / version — handled by parsers
/// 2. ZAC_HASH
/// 3. Protocol + curve match
/// 4. Public signal count match
/// 5. CRC32 — handled by parsers
/// 6. Mathematical proof check
pub fn verify(zac: &ZacFile, proof_file: &ZacProofFile) -> ZacResult<bool> {
    // ── 2. ZAC hash ───────────────────────────────────────────────────────────
    if proof_file.zac_hash != zac.file_hash {
        return Err(ZacError::HashMismatch);
    }

    // ── 3. Protocol + curve ───────────────────────────────────────────────────
    let circuit_protocol = zac.meta.protocol()?;
    let circuit_curve    = zac.meta.curve()?;

    if proof_file.protocol != circuit_protocol {
        return Err(ZacError::ProtocolMismatch {
            proof:   proof_file.protocol,
            circuit: circuit_protocol,
        });
    }
    if proof_file.curve != circuit_curve {
        return Err(ZacError::CurveMismatch {
            proof:   proof_file.curve,
            circuit: circuit_curve,
        });
    }

    // ── 4. Public signal count ────────────────────────────────────────────────
    let expected = zac.interface.public_input_count();
    let actual   = proof_file.public_signal_count();
    if actual != expected {
        return Err(ZacError::InputCountMismatch { proof: actual, interface: expected });
    }

    // ── 5. VK fingerprint (if META binds one) ─────────────────────────────────
    //
    // file_hash already binds VKEY content into the .zac, but verifying the
    // META-declared fingerprint matches the embedded VKey bytes catches
    // out-of-band tampering and supports CDN/registry workflows where the
    // META and VKEY may be cross-referenced independently.
    if let Some(declared) = zac.meta.vk_fingerprint.as_deref() {
        let actual = format!("0x{}", hex::encode(Sha256::digest(&zac.vkey_bytes)));
        if !declared.eq_ignore_ascii_case(&actual) {
            return Err(ZacError::PointDeserialize(format!(
                "VK fingerprint mismatch: meta={declared} actual={actual}"
            )));
        }
    }

    // ── 6. Mathematical verification ──────────────────────────────────────────
    dispatch_verify(
        circuit_protocol,
        circuit_curve,
        &zac.vkey_bytes,
        &proof_file.proof,
        &proof_file.public_signals,
    )
}

fn dispatch_verify(
    protocol:      Protocol,
    curve:         Curve,
    vkey_bytes:    &[u8],
    proof:         &ProofData,
    public_inputs: &[[u8; 32]],
) -> ZacResult<bool> {
    use crate::protocols::{
        groth16::{bn254, bls12_381},
        ProofSystem,
    };

    match (protocol, curve) {
        (Protocol::Groth16, Curve::Bn128) => {
            let ProofData::Groth16(ref raw) = proof else {
                return Err(ZacError::ProtocolMismatch {
                    proof:   Protocol::Halo2,
                    circuit: Protocol::Groth16,
                });
            };
            bn254::Groth16Bn254::verify(vkey_bytes, raw, public_inputs)
        }
        (Protocol::Groth16, Curve::Bls12_381) => {
            let ProofData::Groth16Bls12381(ref raw) = proof else {
                return Err(ZacError::ProtocolMismatch {
                    proof:   Protocol::Halo2,
                    circuit: Protocol::Groth16,
                });
            };
            bls12_381::Groth16Bls12381::verify(vkey_bytes, raw, public_inputs)
        }
        (Protocol::Halo2, _) => {
            // Delegate to zac-halo2; return a clear error when called from zac-core directly
            Err(ZacError::MissingSection {
                section_type: "Halo2 verification requires the zac-halo2 crate".into(),
            })
        }
        (p, _) => Err(ZacError::UnknownProtocol(p.to_byte())),
    }
}