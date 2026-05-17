//! `pack-proof` — bridge snarkjs `proof.json` + `public.json` → `.zacproof`
//!
//! Works for ALL protocols supported by snarkjs: groth16, plonk, fflonk.
//! The raw proof data is stored as `ProofData::Raw` for plonk/fflonk (no
//! native Rust verifier yet) and as `ProofData::Groth16` for groth16.

use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde_json::Value;
use zac_core::{
    types::{Curve, Protocol},
    zac_proof::{
        G1Bytes, G1BytesBls, G2Bytes, G2BytesBls, Groth16ProofBytes, Groth16ProofBytesBls12381,
        ProofData,
    },
    ZacFile, ZacProofFile,
};

// ── Args ──────────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct PackProofArgs {
    /// Path to the .zac circuit file
    #[arg(long)]
    zac: PathBuf,

    /// Path to snarkjs proof.json
    #[arg(long)]
    proof: PathBuf,

    /// Path to snarkjs public.json
    #[arg(long)]
    public: PathBuf,

    /// Output .zacproof path
    #[arg(long, short)]
    output: PathBuf,
}

// ── decimal string → field element encodings ────────────────────────────────
//
// Proof point coordinates are stored as 32-byte big-endian Fq values
// (the on-disk format the .zac verifier reads via `Fq::from_be_bytes_mod_order`).
//
// Public signals are stored as 32-byte little-endian Fr values, because the
// verifier decodes them with `Fr::deserialize_compressed` (LE, canonical).
// Mixing endianness for these two paths was a real bug — proofs bridged from
// snarkjs verified for non-zero inputs only when the signal was a byte-order
// palindrome.

fn decimal_to_be32_fq_bn(s: &str) -> Result<[u8; 32]> {
    use ark_bn254::Fq;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fq = Fq::from_str(s).map_err(|_| anyhow::anyhow!("invalid BN254 Fq: {s}"))?;
    let be = fq.into_bigint().to_bytes_be();
    let src = &be[be.len().saturating_sub(32)..];
    let mut out = [0u8; 32];
    out[32 - src.len()..].copy_from_slice(src);
    Ok(out)
}

fn decimal_to_be48_fq_bls(s: &str) -> Result<[u8; 48]> {
    use ark_bls12_381::Fq;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fq = Fq::from_str(s).map_err(|_| anyhow::anyhow!("invalid BLS12-381 Fq: {s}"))?;
    let be = fq.into_bigint().to_bytes_be();
    let src = &be[be.len().saturating_sub(48)..];
    let mut out = [0u8; 48];
    out[48 - src.len()..].copy_from_slice(src);
    Ok(out)
}

fn decimal_to_le32_fr_bn(s: &str) -> Result<[u8; 32]> {
    use ark_bn254::Fr;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fr = Fr::from_str(s).map_err(|_| anyhow::anyhow!("invalid BN254 Fr: {s}"))?;
    let le = fr.into_bigint().to_bytes_le();
    let mut out = [0u8; 32];
    let n = le.len().min(32);
    out[..n].copy_from_slice(&le[..n]);
    Ok(out)
}

fn decimal_to_le32_fr_bls(s: &str) -> Result<[u8; 32]> {
    use ark_bls12_381::Fr;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fr = Fr::from_str(s).map_err(|_| anyhow::anyhow!("invalid BLS12-381 Fr: {s}"))?;
    let le = fr.into_bigint().to_bytes_le();
    let mut out = [0u8; 32];
    let n = le.len().min(32);
    out[..n].copy_from_slice(&le[..n]);
    Ok(out)
}

fn parse_g1_bn_json(coords: &[String]) -> Result<G1Bytes> {
    let x = decimal_to_be32_fq_bn(coords.first().context("G1 x missing")?)?;
    let y = decimal_to_be32_fq_bn(coords.get(1).context("G1 y missing")?)?;
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(&x);
    buf[32..64].copy_from_slice(&y);
    Ok(G1Bytes(buf))
}

fn parse_g2_bn_json(coords: &[Vec<String>]) -> Result<G2Bytes> {
    let x0 = decimal_to_be32_fq_bn(coords[0].first().context("G2 x.c0 missing")?)?;
    let x1 = decimal_to_be32_fq_bn(coords[0].get(1).context("G2 x.c1 missing")?)?;
    let y0 = decimal_to_be32_fq_bn(coords[1].first().context("G2 y.c0 missing")?)?;
    let y1 = decimal_to_be32_fq_bn(coords[1].get(1).context("G2 y.c1 missing")?)?;
    let mut buf = [0u8; 128];
    buf[0..32].copy_from_slice(&x0);
    buf[32..64].copy_from_slice(&x1);
    buf[64..96].copy_from_slice(&y0);
    buf[96..128].copy_from_slice(&y1);
    Ok(G2Bytes(buf))
}

fn parse_g1_bls_json(coords: &[String]) -> Result<G1BytesBls> {
    let x = decimal_to_be48_fq_bls(coords.first().context("G1 x missing")?)?;
    let y = decimal_to_be48_fq_bls(coords.get(1).context("G1 y missing")?)?;
    let mut buf = [0u8; 96];
    buf[0..48].copy_from_slice(&x);
    buf[48..96].copy_from_slice(&y);
    Ok(G1BytesBls(buf))
}

fn parse_g2_bls_json(coords: &[Vec<String>]) -> Result<G2BytesBls> {
    let x0 = decimal_to_be48_fq_bls(coords[0].first().context("G2 x.c0 missing")?)?;
    let x1 = decimal_to_be48_fq_bls(coords[0].get(1).context("G2 x.c1 missing")?)?;
    let y0 = decimal_to_be48_fq_bls(coords[1].first().context("G2 y.c0 missing")?)?;
    let y1 = decimal_to_be48_fq_bls(coords[1].get(1).context("G2 y.c1 missing")?)?;
    let mut buf = [0u8; 192];
    buf[0..48].copy_from_slice(&x0);
    buf[48..96].copy_from_slice(&x1);
    buf[96..144].copy_from_slice(&y0);
    buf[144..192].copy_from_slice(&y1);
    Ok(G2BytesBls(buf))
}

// ── Command ───────────────────────────────────────────────────────────────────

pub fn run(args: PackProofArgs) -> Result<()> {
    let zac =
        ZacFile::load(&args.zac).with_context(|| format!("loading {}", args.zac.display()))?;

    let proof_json: Value = serde_json::from_str(
        &std::fs::read_to_string(&args.proof)
            .with_context(|| format!("reading {}", args.proof.display()))?,
    )?;

    let public_json: Value = serde_json::from_str(
        &std::fs::read_to_string(&args.public)
            .with_context(|| format!("reading {}", args.public.display()))?,
    )?;

    // Detect protocol from proof.json
    let protocol_str = proof_json["protocol"]
        .as_str()
        .unwrap_or("groth16")
        .to_lowercase();

    let curve_str = proof_json["curve"]
        .as_str()
        .unwrap_or("bn128")
        .to_lowercase();

    let circuit_curve = zac.meta.curve().map_err(|e| anyhow::anyhow!("{e}"))?;

    // Public signals: LE-encoded Fr, matching `Fr::deserialize_compressed`.
    // The Fr modulus depends on the curve, so we parse with the matching crate.
    let signal_decoder: fn(&str) -> Result<[u8; 32]> = match circuit_curve {
        Curve::Bn128 => decimal_to_le32_fr_bn,
        Curve::Bls12_381 => decimal_to_le32_fr_bls,
        c => bail!("unsupported curve for pack-proof: {c}"),
    };

    let public_signals: Vec<[u8; 32]> = public_json
        .as_array()
        .context("public.json must be an array")?
        .iter()
        .map(|v| {
            let s = v.as_str().context("public signal must be a string")?;
            signal_decoder(s)
        })
        .collect::<Result<Vec<_>>>()?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Helper: pull pi_a/pi_b/pi_c decimal-string coords out of proof.json.
    type Groth16Coords = (Vec<String>, Vec<Vec<String>>, Vec<String>);
    let groth16_coords = |json: &Value| -> Result<Groth16Coords> {
        let pi_a = json["pi_a"]
            .as_array()
            .context("pi_a missing")?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("pi_a[{i}] must be a decimal string"))
            })
            .collect::<Result<Vec<_>>>()?;
        let pi_b: Vec<Vec<String>> = json["pi_b"]
            .as_array()
            .context("pi_b missing")?
            .iter()
            .enumerate()
            .map(|(i, row)| {
                row.as_array()
                    .with_context(|| format!("pi_b[{i}] must be an array"))?
                    .iter()
                    .enumerate()
                    .map(|(j, v)| {
                        v.as_str().map(str::to_string).ok_or_else(|| {
                            anyhow::anyhow!("pi_b[{i}][{j}] must be a decimal string")
                        })
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let pi_c = json["pi_c"]
            .as_array()
            .context("pi_c missing")?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("pi_c[{i}] must be a decimal string"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((pi_a, pi_b, pi_c))
    };

    // Build proof data based on protocol (and curve, for Groth16)
    let (proof_data, protocol, curve) = match protocol_str.as_str() {
        "groth16" => {
            let (pi_a, pi_b, pi_c) = groth16_coords(&proof_json)?;
            match circuit_curve {
                Curve::Bn128 => {
                    let g16 = Groth16ProofBytes {
                        pi_a: parse_g1_bn_json(&pi_a)?,
                        pi_b: parse_g2_bn_json(&pi_b)?,
                        pi_c: parse_g1_bn_json(&pi_c)?,
                    };
                    (ProofData::Groth16(g16), Protocol::Groth16, Curve::Bn128)
                }
                Curve::Bls12_381 => {
                    let g16 = Groth16ProofBytesBls12381 {
                        pi_a: parse_g1_bls_json(&pi_a)?,
                        pi_b: parse_g2_bls_json(&pi_b)?,
                        pi_c: parse_g1_bls_json(&pi_c)?,
                    };
                    (
                        ProofData::Groth16Bls12381(g16),
                        Protocol::Groth16,
                        Curve::Bls12_381,
                    )
                }
                c => bail!("Groth16 unsupported on curve {c}"),
            }
        }

        "plonk" => {
            // PLONK proof — store entire proof.json as length-prefixed bytes.
            // Native verifier will be added in v1.1 via jf-plonk or similar.
            let raw = serde_json::to_vec(&proof_json)?;
            let mut data = Vec::with_capacity(4 + raw.len());
            data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            data.extend_from_slice(&raw);
            (
                ProofData::Raw {
                    protocol: Protocol::Plonk,
                    data,
                },
                Protocol::Plonk,
                circuit_curve,
            )
        }

        "fflonk" => {
            let raw = serde_json::to_vec(&proof_json)?;
            let mut data = Vec::with_capacity(4 + raw.len());
            data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            data.extend_from_slice(&raw);
            (
                ProofData::Raw {
                    protocol: Protocol::Fflonk,
                    data,
                },
                Protocol::Fflonk,
                circuit_curve,
            )
        }

        other => bail!("unsupported protocol in proof.json: '{other}'"),
    };

    // Build ZacProofFile manually for non-Groth16 protocols
    let proof_file = ZacProofFile {
        version_major: 1,
        version_minor: 0,
        flags: 0,
        zac_hash: zac.file_hash,
        protocol,
        curve,
        timestamp,
        public_signals,
        proof: proof_data,
    };

    proof_file
        .save(&args.output)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    println!("  protocol       : {protocol_str} / {curve_str}");
    println!("  public signals : {}", proof_file.public_signal_count());
    println!("  zac hash       : 0x{}", proof_file.zac_hash_hex());
    println!("  proof written  : {}", args.output.display());

    Ok(())
}
