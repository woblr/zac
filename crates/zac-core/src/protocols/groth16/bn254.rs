//! Groth16 on BN254 — concrete implementation.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    zac_proof::{G1Bytes, G2Bytes, Groth16ProofBytes},
};

// ── Point parsing ─────────────────────────────────────────────────────────────

/// Decode a big-endian base-field element, rejecting values >= the modulus.
/// Reducing them instead would give every point several valid encodings.
fn parse_fq(b: &[u8; 32]) -> ZacResult<Fq> {
    let mut le = *b;
    le.reverse();
    Fq::deserialize_compressed(&le[..])
        .map_err(|e| ZacError::PointDeserialize(format!("non-canonical BN254 coordinate: {e}")))
}

/// Validate a constructed curve point: must be on curve, not the identity,
/// and in the prime-order subgroup. Together these block forgery vectors that
/// exploit cofactor torsion or identity injection.
fn validate_g1(p: G1Affine, label: &'static str) -> ZacResult<G1Affine> {
    if !p.is_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not on curve (BN254)"
        )));
    }
    if p.is_zero() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} is identity (BN254)"
        )));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not in prime-order subgroup (BN254)"
        )));
    }
    Ok(p)
}

fn validate_g2(p: G2Affine, label: &'static str) -> ZacResult<G2Affine> {
    if !p.is_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not on curve (BN254)"
        )));
    }
    if p.is_zero() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} is identity (BN254)"
        )));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not in prime-order subgroup (BN254)"
        )));
    }
    Ok(p)
}

pub fn parse_g1(b: &G1Bytes) -> ZacResult<G1Affine> {
    let x = parse_fq(&b.0[0..32].try_into().unwrap())?;
    let y = parse_fq(&b.0[32..64].try_into().unwrap())?;
    validate_g1(G1Affine::new_unchecked(x, y), "G1")
}

pub fn parse_g2(b: &G2Bytes) -> ZacResult<G2Affine> {
    let x0 = parse_fq(&b.0[0..32].try_into().unwrap())?;
    let x1 = parse_fq(&b.0[32..64].try_into().unwrap())?;
    let y0 = parse_fq(&b.0[64..96].try_into().unwrap())?;
    let y1 = parse_fq(&b.0[96..128].try_into().unwrap())?;
    validate_g2(
        G2Affine::new_unchecked(Fq2::new(x0, x1), Fq2::new(y0, y1)),
        "G2",
    )
}

fn parse_g1_at(data: &[u8], offset: usize) -> ZacResult<G1Affine> {
    if data.len() < offset + 64 {
        return Err(ZacError::UnexpectedEof {
            offset: offset + 64,
        });
    }
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&data[offset..offset + 64]);
    parse_g1(&G1Bytes(buf))
}

fn parse_g2_at(data: &[u8], offset: usize) -> ZacResult<G2Affine> {
    if data.len() < offset + 128 {
        return Err(ZacError::UnexpectedEof {
            offset: offset + 128,
        });
    }
    let mut buf = [0u8; 128];
    buf.copy_from_slice(&data[offset..offset + 128]);
    parse_g2(&G2Bytes(buf))
}

// ── VKEY section (§1.5) parser ────────────────────────────────────────────────

pub fn parse_vkey(data: &[u8]) -> ZacResult<VerifyingKey<Bn254>> {
    let min = 64 + 128 * 3 + 4;
    if data.len() < min {
        return Err(ZacError::UnexpectedEof { offset: min });
    }

    let mut c = 0usize;
    let alpha_g1 = parse_g1_at(data, c)?;
    c += 64;
    let beta_g2 = parse_g2_at(data, c)?;
    c += 128;
    let gamma_g2 = parse_g2_at(data, c)?;
    c += 128;
    let delta_g2 = parse_g2_at(data, c)?;
    c += 128;

    let ic_len = u32::from_le_bytes(data[c..c + 4].try_into().unwrap()) as usize;
    c += 4;

    if data.len() < c + ic_len * 64 {
        return Err(ZacError::UnexpectedEof {
            offset: c + ic_len * 64,
        });
    }
    let mut gamma_abc_g1 = Vec::with_capacity(ic_len);
    for _ in 0..ic_len {
        gamma_abc_g1.push(parse_g1_at(data, c)?);
        c += 64;
    }
    Ok(VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    })
}

// ── Verification ──────────────────────────────────────────────────────────────

/// Process-wide cache: SHA-256(vkey_bytes) → PreparedVerifyingKey.
///
/// Skipping `parse_vkey` + `prepare_verifying_key` (alpha·beta pairing
/// precompute) on every call removes ~30% of single-proof verify latency
/// when the same `.zac` is reused. Bounded by the number of distinct
/// circuits the process sees; honest use sits in the low hundreds.
const MAX_CACHED_VKEYS: usize = 256;

fn pvk_cache() -> &'static Mutex<HashMap<[u8; 32], PreparedVerifyingKey<Bn254>>> {
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], PreparedVerifyingKey<Bn254>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_or_build_pvk(vkey_data: &[u8]) -> ZacResult<PreparedVerifyingKey<Bn254>> {
    let key: [u8; 32] = Sha256::digest(vkey_data).into();
    {
        let cache = pvk_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = cache.get(&key) {
            return Ok(p.clone());
        }
    }
    let vk = parse_vkey(vkey_data)?;
    let pvk = prepare_verifying_key(&vk);
    let mut cache = pvk_cache().lock().unwrap_or_else(|e| e.into_inner());
    // A service fed many distinct .zac files must not grow without bound.
    if cache.len() >= MAX_CACHED_VKEYS {
        cache.clear();
    }
    Ok(cache.entry(key).or_insert(pvk).clone())
}

pub fn verify_bytes(
    vkey_data: &[u8],
    proof_raw: &Groth16ProofBytes,
    public_inputs: &[[u8; 32]],
) -> ZacResult<bool> {
    let pvk = get_or_build_pvk(vkey_data)?;

    let proof = Proof::<Bn254> {
        a: parse_g1(&proof_raw.pi_a)?,
        b: parse_g2(&proof_raw.pi_b)?,
        c: parse_g1(&proof_raw.pi_c)?,
    };
    // Canonical decode: reject 32-byte LE values that are >= Fr modulus.
    // `from_le_bytes_mod_order` silently reduces non-canonical values, which would let
    // an attacker substitute distinct byte encodings for the same logical public input.
    let public: Vec<Fr> = public_inputs
        .iter()
        .map(|b| {
            Fr::deserialize_compressed(&b[..]).map_err(|e| {
                ZacError::PointDeserialize(format!("non-canonical Fr public input: {e}"))
            })
        })
        .collect::<ZacResult<Vec<_>>>()?;

    Groth16::<Bn254>::verify_proof(&pvk, &proof, &public).map_err(|_| ZacError::InvalidProof)
}
