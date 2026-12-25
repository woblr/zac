//! Groth16 on BLS12-381 — concrete implementation.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{
    prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK as _;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    protocols::groth16::zkey::{
        read_g1_batch, read_g2_batch, Groth16Header, WtnsFile, ZkeyFile, SECTION_G16_HEADER,
        SECTION_IC, SECTION_POINTS_A, SECTION_POINTS_B1, SECTION_POINTS_B2, SECTION_POINTS_C,
        SECTION_POINTS_H,
    },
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

// ── ProvingKey reconstruction ─────────────────────────────────────────────────
//
// .zkey stores BLS12-381 coordinates as n8q=48 byte big-endian chunks.
// We parse them directly using Fq::from_be_bytes_mod_order (no truncation).

fn g1_from_48(x_be: &[u8], y_be: &[u8]) -> ZacResult<G1Affine> {
    let x = Fq::from_be_bytes_mod_order(x_be);
    let y = Fq::from_be_bytes_mod_order(y_be);
    validate_g1(G1Affine::new_unchecked(x, y), "G1 (.zkey)")
}

fn g2_from_48x4(coords: [&[u8]; 4]) -> ZacResult<G2Affine> {
    let x0 = Fq::from_be_bytes_mod_order(coords[0]);
    let x1 = Fq::from_be_bytes_mod_order(coords[1]);
    let y0 = Fq::from_be_bytes_mod_order(coords[2]);
    let y1 = Fq::from_be_bytes_mod_order(coords[3]);
    validate_g2(
        G2Affine::new_unchecked(Fq2::new(x0, x1), Fq2::new(y0, y1)),
        "G2 (.zkey)",
    )
}

fn g1_batch(raw: &[Vec<u8>], count: usize) -> ZacResult<Vec<G1Affine>> {
    (0..count)
        .map(|i| {
            // Each entry is exactly n8q bytes (48 for BLS12-381) — no truncation.
            g1_from_48(&raw[i * 2], &raw[i * 2 + 1])
        })
        .collect()
}

fn g2_batch(raw: &[Vec<u8>], count: usize) -> ZacResult<Vec<G2Affine>> {
    (0..count)
        .map(|i| {
            g2_from_48x4([
                &raw[i * 4],
                &raw[i * 4 + 1],
                &raw[i * 4 + 2],
                &raw[i * 4 + 3],
            ])
        })
        .collect()
}

fn g1_from_hdr(bytes: &[u8], n8q: usize) -> ZacResult<G1Affine> {
    g1_from_48(&bytes[0..n8q], &bytes[n8q..2 * n8q])
}

fn g2_from_hdr(bytes: &[u8], n8q: usize) -> ZacResult<G2Affine> {
    g2_from_48x4([
        &bytes[0..n8q],
        &bytes[n8q..2 * n8q],
        &bytes[2 * n8q..3 * n8q],
        &bytes[3 * n8q..4 * n8q],
    ])
}

pub fn build_proving_key(zkey: &ZkeyFile) -> ZacResult<ProvingKey<Bls12_381>> {
    let hdr = Groth16Header::parse(zkey.get(SECTION_G16_HEADER)?)?;
    let n8q = hdr.n8q;
    let n_vars = hdr.n_vars as usize;
    let n_public = hdr.n_public as usize;
    let ic_count = n_public + 1;

    let ic_raw = read_g1_batch(zkey.get(SECTION_IC)?, n8q, ic_count)?;
    let gamma_abc_g1 = g1_batch(&ic_raw, ic_count)?;

    let vk = VerifyingKey::<Bls12_381> {
        alpha_g1: g1_from_hdr(&hdr.alpha1_bytes, n8q)?,
        beta_g2: g2_from_hdr(&hdr.beta2_bytes, n8q)?,
        gamma_g2: g2_from_hdr(&hdr.gamma2_bytes, n8q)?,
        delta_g2: g2_from_hdr(&hdr.delta2_bytes, n8q)?,
        gamma_abc_g1,
    };

    let load_g1 = |sec: u32, n: usize| -> ZacResult<Vec<G1Affine>> {
        if n == 0 {
            return Ok(vec![]);
        }
        g1_batch(&read_g1_batch(zkey.get(sec)?, n8q, n)?, n)
    };
    let load_g2 = |sec: u32, n: usize| -> ZacResult<Vec<G2Affine>> {
        if n == 0 {
            return Ok(vec![]);
        }
        g2_batch(&read_g2_batch(zkey.get(sec)?, n8q, n)?, n)
    };

    Ok(ProvingKey {
        vk,
        beta_g1: g1_from_hdr(&hdr.beta1_bytes, n8q)?,
        delta_g1: g1_from_hdr(&hdr.delta1_bytes, n8q)?,
        a_query: load_g1(SECTION_POINTS_A, n_vars)?,
        b_g1_query: load_g1(SECTION_POINTS_B1, n_vars)?,
        b_g2_query: load_g2(SECTION_POINTS_B2, n_vars)?,
        l_query: load_g1(SECTION_POINTS_C, n_vars.saturating_sub(n_public + 1))?,
        h_query: load_g1(SECTION_POINTS_H, hdr.domain_size as usize)?,
    })
}

// ── Prover ────────────────────────────────────────────────────────────────────

use crate::protocols::groth16::zkey::{Matrix, R1csCoeffs};
use ark_relations::r1cs::{LinearCombination, Variable};

struct CircomCircuit {
    witness: Vec<Fr>,
    n_public: usize,
    r1cs: Option<R1csCoeffs>,
}

impl ConstraintSynthesizer<Fr> for CircomCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let w = &self.witness;
        let mut vars: Vec<Variable> = Vec::with_capacity(w.len());
        vars.push(Variable::One);

        for (i, val) in w.iter().enumerate().skip(1) {
            let val = *val;
            let var = if i <= self.n_public {
                cs.new_input_variable(|| Ok(val))?
            } else {
                cs.new_witness_variable(|| Ok(val))?
            };
            vars.push(var);
        }

        if let Some(r1cs) = self.r1cs {
            let n = r1cs
                .coeffs
                .iter()
                .map(|c| c.constraint)
                .max()
                .map(|m| m as usize + 1)
                .unwrap_or(0);
            let mut a_lcs = vec![LinearCombination::zero(); n];
            let mut b_lcs = vec![LinearCombination::zero(); n];
            let mut c_lcs = vec![LinearCombination::zero(); n];

            for coeff in &r1cs.coeffs {
                let ci = coeff.constraint as usize;
                let sig = coeff.signal as usize;
                let fr = Fr::from_le_bytes_mod_order(&coeff.value);
                // Out-of-range signal: see bn254.rs for why this must error rather than skip.
                let var = *vars.get(sig).ok_or(SynthesisError::AssignmentMissing)?;
                match coeff.matrix {
                    Matrix::A => a_lcs[ci] += (fr, var),
                    Matrix::B => b_lcs[ci] += (fr, var),
                    Matrix::C => c_lcs[ci] += (fr, var),
                }
            }
            for i in 0..n {
                cs.enforce_constraint(a_lcs[i].clone(), b_lcs[i].clone(), c_lcs[i].clone())?;
            }
        }
        Ok(())
    }
}

pub fn prove(
    pk: &ProvingKey<Bls12_381>,
    wtns: &WtnsFile,
    n_public: usize,
    r1cs: Option<R1csCoeffs>,
) -> ZacResult<Proof<Bls12_381>> {
    let witness: Vec<Fr> = wtns
        .witness
        .iter()
        .map(|b| Fr::from_le_bytes_mod_order(b))
        .collect();
    Groth16::<Bls12_381>::prove(
        pk,
        CircomCircuit {
            witness,
            n_public,
            r1cs,
        },
        &mut OsRng,
    )
    .map_err(|e| ZacError::PointDeserialize(format!("prove: {e:?}")))
}

// ── Proof → bytes ─────────────────────────────────────────────────────────────

/// Encode a G1 point as two 48-byte big-endian coordinates.
fn g1_to_bytes48(p: &G1Affine) -> G1BytesBls {
    let xb = p.x.into_bigint().to_bytes_be(); // up to 48 bytes
    let yb = p.y.into_bigint().to_bytes_be();
    let mut buf = [0u8; 96];
    // Right-align into 48-byte slots
    let xlen = xb.len().min(48);
    let ylen = yb.len().min(48);
    buf[48 - xlen..48].copy_from_slice(&xb[xb.len() - xlen..]);
    buf[96 - ylen..96].copy_from_slice(&yb[yb.len() - ylen..]);
    G1BytesBls(buf)
}

/// Encode a G2 point as four 48-byte big-endian coordinates.
fn g2_to_bytes192(p: &G2Affine) -> G2BytesBls {
    let coords = [
        p.x.c0.into_bigint().to_bytes_be(),
        p.x.c1.into_bigint().to_bytes_be(),
        p.y.c0.into_bigint().to_bytes_be(),
        p.y.c1.into_bigint().to_bytes_be(),
    ];
    let mut buf = [0u8; 192];
    for (i, c) in coords.iter().enumerate() {
        let clen = c.len().min(48);
        let slot_end = (i + 1) * 48;
        buf[slot_end - clen..slot_end].copy_from_slice(&c[c.len() - clen..]);
    }
    G2BytesBls(buf)
}

pub fn proof_to_bytes(proof: &Proof<Bls12_381>) -> ZacResult<Groth16ProofBytesBls12381> {
    Ok(Groth16ProofBytesBls12381 {
        pi_a: g1_to_bytes48(&proof.a),
        pi_b: g2_to_bytes192(&proof.b),
        pi_c: g1_to_bytes48(&proof.c),
    })
}
