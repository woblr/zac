//! Groth16 on BN254 — concrete implementation.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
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

// ── ProvingKey reconstruction from .zkey ──────────────────────────────────────

fn coord32(c: &[u8], who: &'static str) -> ZacResult<[u8; 32]> {
    if c.len() != 32 {
        return Err(ZacError::PointDeserialize(format!(
            "BN254 {who} coordinate must be 32 bytes, got {}",
            c.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c);
    Ok(out)
}

fn g1_from_raw_batch(raw: &[Vec<u8>], count: usize) -> ZacResult<Vec<G1Affine>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let x = coord32(&raw[i * 2], "G1.x")?;
        let y = coord32(&raw[i * 2 + 1], "G1.y")?;
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&x);
        buf[32..64].copy_from_slice(&y);
        out.push(parse_g1_at(&buf, 0)?);
    }
    Ok(out)
}

fn g2_from_raw_batch(raw: &[Vec<u8>], count: usize) -> ZacResult<Vec<G2Affine>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut buf = [0u8; 128];
        for j in 0..4 {
            let part = coord32(&raw[i * 4 + j], "G2 coord")?;
            buf[j * 32..(j + 1) * 32].copy_from_slice(&part);
        }
        out.push(parse_g2_at(&buf, 0)?);
    }
    Ok(out)
}

fn g1_from_slice(bytes: &[u8], n8q: usize) -> ZacResult<G1Affine> {
    use crate::protocols::groth16::zkey::be_slice_to_32;
    let x = be_slice_to_32(&bytes[0..n8q])?;
    let y = be_slice_to_32(&bytes[n8q..2 * n8q])?;
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(&x);
    buf[32..64].copy_from_slice(&y);
    parse_g1_at(&buf, 0)
}

fn g2_from_slice(bytes: &[u8], n8q: usize) -> ZacResult<G2Affine> {
    use crate::protocols::groth16::zkey::be_slice_to_32;
    let parts: Vec<[u8; 32]> = (0..4)
        .map(|i| be_slice_to_32(&bytes[i * n8q..(i + 1) * n8q]).unwrap_or([0u8; 32]))
        .collect();
    let mut buf = [0u8; 128];
    for (i, p) in parts.iter().enumerate() {
        buf[i * 32..(i + 1) * 32].copy_from_slice(p);
    }
    parse_g2_at(&buf, 0)
}

pub fn build_proving_key(zkey: &ZkeyFile) -> ZacResult<ProvingKey<Bn254>> {
    let hdr = Groth16Header::parse(zkey.get(SECTION_G16_HEADER)?)?;
    let n8q = hdr.n8q;
    let n_vars = hdr.n_vars as usize;
    let n_public = hdr.n_public as usize;

    // IC points (section 3) → VerifyingKey.gamma_abc_g1
    let ic_count = n_public + 1;
    let ic_raw = read_g1_batch(zkey.get(SECTION_IC)?, n8q, ic_count)?;
    let gamma_abc_g1 = g1_from_raw_batch(&ic_raw, ic_count)?;

    let vk = VerifyingKey::<Bn254> {
        alpha_g1: g1_from_slice(&hdr.alpha1_bytes, n8q)?,
        beta_g2: g2_from_slice(&hdr.beta2_bytes, n8q)?,
        gamma_g2: g2_from_slice(&hdr.gamma2_bytes, n8q)?,
        delta_g2: g2_from_slice(&hdr.delta2_bytes, n8q)?,
        gamma_abc_g1,
    };

    let beta_g1 = g1_from_slice(&hdr.beta1_bytes, n8q)?;
    let delta_g1 = g1_from_slice(&hdr.delta1_bytes, n8q)?;

    let load_g1_sec = |sec: u32, count: usize| -> ZacResult<Vec<G1Affine>> {
        if count == 0 {
            return Ok(vec![]);
        }
        g1_from_raw_batch(&read_g1_batch(zkey.get(sec)?, n8q, count)?, count)
    };
    let load_g2_sec = |sec: u32, count: usize| -> ZacResult<Vec<G2Affine>> {
        if count == 0 {
            return Ok(vec![]);
        }
        g2_from_raw_batch(&read_g2_batch(zkey.get(sec)?, n8q, count)?, count)
    };

    Ok(ProvingKey {
        vk,
        beta_g1,
        delta_g1,
        a_query: load_g1_sec(SECTION_POINTS_A, n_vars)?,
        b_g1_query: load_g1_sec(SECTION_POINTS_B1, n_vars)?,
        b_g2_query: load_g2_sec(SECTION_POINTS_B2, n_vars)?,
        l_query: load_g1_sec(SECTION_POINTS_C, n_vars.saturating_sub(n_public + 1))?,
        h_query: load_g1_sec(SECTION_POINTS_H, hdr.domain_size as usize)?,
    })
}

// ── Prover ────────────────────────────────────────────────────────────────────

use crate::protocols::groth16::zkey::{Matrix, R1csCoeffs};
use ark_relations::r1cs::{LinearCombination, Variable};

/// Circom-compatible circuit that enforces the R1CS constraints from the .zkey
/// coefficient section against the pre-computed witness.
struct CircomCircuit {
    witness: Vec<Fr>,
    n_public: usize,
    /// None → no constraints enforced (for testing only)
    r1cs: Option<R1csCoeffs>,
}

impl ConstraintSynthesizer<Fr> for CircomCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let w = &self.witness;

        // Index 0 is always the constant "1" wire — skip it.
        // Indices 1..=n_public  → public input variables
        // Indices n_public+1..  → private witness variables
        let mut vars: Vec<Variable> = Vec::with_capacity(w.len());
        vars.push(Variable::One); // signal 0 = constant 1

        for (i, val) in w.iter().enumerate().skip(1) {
            let val = *val;
            let var = if i <= self.n_public {
                cs.new_input_variable(|| Ok(val))?
            } else {
                cs.new_witness_variable(|| Ok(val))?
            };
            vars.push(var);
        }

        // Enforce constraints if R1CS coefficients are available
        if let Some(r1cs) = self.r1cs {
            // Group coefficients by constraint index
            let n_constraints = r1cs
                .coeffs
                .iter()
                .map(|c| c.constraint)
                .max()
                .map(|m| m as usize + 1)
                .unwrap_or(0);

            let mut a_lcs: Vec<LinearCombination<Fr>> =
                vec![LinearCombination::zero(); n_constraints];
            let mut b_lcs: Vec<LinearCombination<Fr>> =
                vec![LinearCombination::zero(); n_constraints];
            let mut c_lcs: Vec<LinearCombination<Fr>> =
                vec![LinearCombination::zero(); n_constraints];

            for coeff in &r1cs.coeffs {
                let ci = coeff.constraint as usize;
                let sig = coeff.signal as usize;
                let fr = Fr::from_le_bytes_mod_order(&coeff.value);

                // A signal index past the witness vector means the .zkey references
                // a wire the .wtns did not provide. Silently dropping such terms
                // would let the prover produce a "valid" proof for an R1CS that
                // does not fully constrain the witness.
                let var = *vars.get(sig).ok_or(SynthesisError::AssignmentMissing)?;

                match coeff.matrix {
                    Matrix::A => a_lcs[ci] += (fr, var),
                    Matrix::B => b_lcs[ci] += (fr, var),
                    Matrix::C => c_lcs[ci] += (fr, var),
                }
            }

            for i in 0..n_constraints {
                cs.enforce_constraint(a_lcs[i].clone(), b_lcs[i].clone(), c_lcs[i].clone())?;
            }
        }

        Ok(())
    }
}

pub fn prove(
    pk: &ProvingKey<Bn254>,
    wtns: &WtnsFile,
    n_public: usize,
    r1cs: Option<R1csCoeffs>,
) -> ZacResult<Proof<Bn254>> {
    let witness: Vec<Fr> = wtns
        .witness
        .iter()
        .map(|b| Fr::from_le_bytes_mod_order(b))
        .collect();

    let circuit = CircomCircuit {
        witness,
        n_public,
        r1cs,
    };

    Groth16::<Bn254>::prove(pk, circuit, &mut OsRng)
        .map_err(|e| ZacError::PointDeserialize(format!("prove: {e:?}")))
}

// ── Proof → bytes ─────────────────────────────────────────────────────────────

pub fn proof_to_bytes(proof: &Proof<Bn254>) -> ZacResult<Groth16ProofBytes> {
    let g1_bytes = |p: &G1Affine| -> G1Bytes {
        let xb = p.x.into_bigint().to_bytes_be();
        let yb = p.y.into_bigint().to_bytes_be();
        let mut buf = [0u8; 64];
        let px = 32usize.saturating_sub(xb.len());
        let py = 32usize.saturating_sub(yb.len());
        buf[px..32].copy_from_slice(&xb[xb.len().saturating_sub(32)..]);
        buf[32 + py..64].copy_from_slice(&yb[yb.len().saturating_sub(32)..]);
        G1Bytes(buf)
    };
    let g2_bytes = |p: &G2Affine| -> G2Bytes {
        let parts = [
            p.x.c0.into_bigint().to_bytes_be(),
            p.x.c1.into_bigint().to_bytes_be(),
            p.y.c0.into_bigint().to_bytes_be(),
            p.y.c1.into_bigint().to_bytes_be(),
        ];
        let mut buf = [0u8; 128];
        for (i, c) in parts.iter().enumerate() {
            let src = &c[c.len().saturating_sub(32)..];
            let dst = i * 32 + (32 - src.len());
            buf[dst..i * 32 + 32].copy_from_slice(src);
        }
        G2Bytes(buf)
    };
    Ok(Groth16ProofBytes {
        pi_a: g1_bytes(&proof.a),
        pi_b: g2_bytes(&proof.b),
        pi_c: g1_bytes(&proof.c),
    })
}
