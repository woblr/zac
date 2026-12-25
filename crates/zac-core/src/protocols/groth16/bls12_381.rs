//! Groth16 on BLS12-381 — concrete implementation.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    zac_proof::{G1BytesBls, G2BytesBls, Groth16ProofBytesBls12381},
};

// ── Point parsing (BLS12-381 uses 48-byte Fq coordinates) ────────────────────

/// Decode a big-endian base-field element, rejecting values >= the modulus.
/// Reducing them instead would give every point several valid encodings.
fn parse_fq48(b: &[u8; 48]) -> ZacResult<Fq> {
    let mut le = *b;
    le.reverse();
    Fq::deserialize_compressed(&le[..])
        .map_err(|e| ZacError::PointDeserialize(format!("non-canonical BLS12-381 coordinate: {e}")))
}

fn validate_g1(p: G1Affine, label: &'static str) -> ZacResult<G1Affine> {
    if !p.is_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not on curve (BLS12-381)"
        )));
    }
    if p.is_zero() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} is identity (BLS12-381)"
        )));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not in prime-order subgroup (BLS12-381)"
        )));
    }
    Ok(p)
}

fn validate_g2(p: G2Affine, label: &'static str) -> ZacResult<G2Affine> {
    if !p.is_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not on curve (BLS12-381)"
        )));
    }
    if p.is_zero() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} is identity (BLS12-381)"
        )));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(ZacError::PointDeserialize(format!(
            "{label} not in prime-order subgroup (BLS12-381)"
        )));
    }
    Ok(p)
}

pub fn parse_g1(b: &G1BytesBls) -> ZacResult<G1Affine> {
    let x = parse_fq48(b.0[0..48].try_into().unwrap())?;
    let y = parse_fq48(b.0[48..96].try_into().unwrap())?;
    validate_g1(G1Affine::new_unchecked(x, y), "G1")
}

pub fn parse_g2(b: &G2BytesBls) -> ZacResult<G2Affine> {
    let x0 = parse_fq48(b.0[0..48].try_into().unwrap())?;
    let x1 = parse_fq48(b.0[48..96].try_into().unwrap())?;
    let y0 = parse_fq48(b.0[96..144].try_into().unwrap())?;
    let y1 = parse_fq48(b.0[144..192].try_into().unwrap())?;
    validate_g2(
        G2Affine::new_unchecked(Fq2::new(x0, x1), Fq2::new(y0, y1)),
        "G2",
    )
}

fn parse_g1_at(data: &[u8], offset: usize) -> ZacResult<G1Affine> {
    if data.len() < offset + 96 {
        return Err(ZacError::UnexpectedEof {
            offset: offset + 96,
        });
    }
    let mut buf = [0u8; 96];
    buf.copy_from_slice(&data[offset..offset + 96]);
    parse_g1(&G1BytesBls(buf))
}

fn parse_g2_at(data: &[u8], offset: usize) -> ZacResult<G2Affine> {
    if data.len() < offset + 192 {
        return Err(ZacError::UnexpectedEof {
            offset: offset + 192,
        });
    }
    let mut buf = [0u8; 192];
    buf.copy_from_slice(&data[offset..offset + 192]);
    parse_g2(&G2BytesBls(buf))
}

// ── VKEY section parser ───────────────────────────────────────────────────────
//
// ZAC VKEY for BLS12-381 uses 48-byte coordinates.
// Layout: alpha_g1(96) ‖ beta_g2(192) ‖ gamma_g2(192) ‖ delta_g2(192) ‖ ic_len(4) ‖ ic[]

pub fn parse_vkey(data: &[u8]) -> ZacResult<VerifyingKey<Bls12_381>> {
    let min = 96 + 192 * 3 + 4;
    if data.len() < min {
        return Err(ZacError::UnexpectedEof { offset: min });
    }

    let mut c = 0usize;
    let alpha_g1 = parse_g1_at(data, c)?;
    c += 96;
    let beta_g2 = parse_g2_at(data, c)?;
    c += 192;
    let gamma_g2 = parse_g2_at(data, c)?;
    c += 192;
    let delta_g2 = parse_g2_at(data, c)?;
    c += 192;

    let ic_len = u32::from_le_bytes(data[c..c + 4].try_into().unwrap()) as usize;
    c += 4;

    if data.len() < c + ic_len * 96 {
        return Err(ZacError::UnexpectedEof {
            offset: c + ic_len * 96,
        });
    }
    let mut gamma_abc_g1 = Vec::with_capacity(ic_len);
    for _ in 0..ic_len {
        gamma_abc_g1.push(parse_g1_at(data, c)?);
        c += 96;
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

const MAX_CACHED_VKEYS: usize = 256;

fn pvk_cache() -> &'static Mutex<HashMap<[u8; 32], PreparedVerifyingKey<Bls12_381>>> {
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], PreparedVerifyingKey<Bls12_381>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_or_build_pvk(vkey_data: &[u8]) -> ZacResult<PreparedVerifyingKey<Bls12_381>> {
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
    proof_raw: &Groth16ProofBytesBls12381,
    public_inputs: &[[u8; 32]],
) -> ZacResult<bool> {
    let pvk = get_or_build_pvk(vkey_data)?;

    let proof = Proof::<Bls12_381> {
        a: parse_g1(&proof_raw.pi_a)?,
        b: parse_g2(&proof_raw.pi_b)?,
        c: parse_g1(&proof_raw.pi_c)?,
    };
    // Canonical decode: reject 32-byte LE values that are >= Fr modulus.
    let public: Vec<Fr> = public_inputs
        .iter()
        .map(|b| {
            Fr::deserialize_compressed(&b[..]).map_err(|e| {
                ZacError::PointDeserialize(format!("non-canonical Fr public input: {e}"))
            })
        })
        .collect::<ZacResult<Vec<_>>>()?;

    Groth16::<Bls12_381>::verify_proof(&pvk, &proof, &public).map_err(|_| ZacError::InvalidProof)
}
