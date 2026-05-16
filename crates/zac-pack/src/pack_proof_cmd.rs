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
    types::Protocol,
    ZacFile, ZacProofFile,
    zac_proof::{G1Bytes, G2Bytes, Groth16ProofBytes, ProofData},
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

// ── decimal string → 32-byte big-endian ──────────────────────────────────────

fn decimal_to_be32(s: &str) -> Result<[u8; 32]> {
    use ark_bn254::Fq;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fq  = Fq::from_str(s).map_err(|_| anyhow::anyhow!("invalid field element: {s}"))?;
    let be  = fq.into_bigint().to_bytes_be();
    let src = &be[be.len().saturating_sub(32)..];
    let mut out = [0u8; 32];
    out[32 - src.len()..].copy_from_slice(src);
    Ok(out)
}

fn parse_g1_json(coords: &[String]) -> Result<G1Bytes> {
    let x = decimal_to_be32(coords.get(0).context("G1 x missing")?)?;
    let y = decimal_to_be32(coords.get(1).context("G1 y missing")?)?;
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(&x);
    buf[32..64].copy_from_slice(&y);
    Ok(G1Bytes(buf))
}

fn parse_g2_json(coords: &[Vec<String>]) -> Result<G2Bytes> {
    let x0 = decimal_to_be32(coords[0].get(0).context("G2 x.c0 missing")?)?;
    let x1 = decimal_to_be32(coords[0].get(1).context("G2 x.c1 missing")?)?;
    let y0 = decimal_to_be32(coords[1].get(0).context("G2 y.c0 missing")?)?;
    let y1 = decimal_to_be32(coords[1].get(1).context("G2 y.c1 missing")?)?;
    let mut buf = [0u8; 128];
    buf[0..32].copy_from_slice(&x0);
    buf[32..64].copy_from_slice(&x1);
    buf[64..96].copy_from_slice(&y0);
    buf[96..128].copy_from_slice(&y1);
    Ok(G2Bytes(buf))
}

// ── Command ───────────────────────────────────────────────────────────────────

pub fn run(args: PackProofArgs) -> Result<()> {
    let zac = ZacFile::load(&args.zac)
        .with_context(|| format!("loading {}", args.zac.display()))?;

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

    // Parse public signals
    let public_signals: Vec<[u8; 32]> = public_json
        .as_array()
        .context("public.json must be an array")?
        .iter()
        .map(|v| {
            let s = v.as_str().context("public signal must be a string")?;
            decimal_to_be32(s)
        })
        .collect::<Result<Vec<_>>>()?;

    let circuit_curve = zac.meta.curve().map_err(|e| anyhow::anyhow!("{e}"))?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Build proof data based on protocol
    let (proof_data, protocol, curve) = match protocol_str.as_str() {
        "groth16" => {
            let pi_a = proof_json["pi_a"]
                .as_array().context("pi_a missing")?
                .iter().map(|v| v.as_str().unwrap_or("0").to_string()).collect::<Vec<_>>();
            let pi_b: Vec<Vec<String>> = proof_json["pi_b"]
                .as_array().context("pi_b missing")?
                .iter()
                .map(|row| row.as_array().unwrap_or(&vec![]).iter()
                    .map(|v| v.as_str().unwrap_or("0").to_string()).collect())
                .collect();
            let pi_c = proof_json["pi_c"]
                .as_array().context("pi_c missing")?
                .iter().map(|v| v.as_str().unwrap_or("0").to_string()).collect::<Vec<_>>();

            let g16 = Groth16ProofBytes {
                pi_a: parse_g1_json(&pi_a)?,
                pi_b: parse_g2_json(&pi_b)?,
                pi_c: parse_g1_json(&pi_c)?,
            };
            (ProofData::Groth16(g16), Protocol::Groth16, circuit_curve)
        }

        "plonk" => {
            // PLONK proof — store entire proof.json as length-prefixed bytes.
            // Native verifier will be added in v1.1 via jf-plonk or similar.
            let raw = serde_json::to_vec(&proof_json)?;
            let mut data = Vec::with_capacity(4 + raw.len());
            data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            data.extend_from_slice(&raw);
            (ProofData::Raw { protocol: Protocol::Plonk, data }, Protocol::Plonk, circuit_curve)
        }

        "fflonk" => {
            let raw = serde_json::to_vec(&proof_json)?;
            let mut data = Vec::with_capacity(4 + raw.len());
            data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            data.extend_from_slice(&raw);
            (ProofData::Raw { protocol: Protocol::Fflonk, data }, Protocol::Fflonk, circuit_curve)
        }

        other => bail!("unsupported protocol in proof.json: '{other}'"),
    };

    // Build ZacProofFile manually for non-Groth16 protocols
    let proof_file = ZacProofFile {
        version_major: 1,
        version_minor: 0,
        flags:         0,
        zac_hash:      zac.file_hash,
        protocol,
        curve,
        timestamp,
        public_signals,
        proof:         proof_data,
    };

    proof_file.save(&args.output).map_err(|e| anyhow::anyhow!("{e}"))?;

    println!("  protocol       : {protocol_str} / {curve_str}");
    println!("  public signals : {}", proof_file.public_signal_count());
    println!("  zac hash       : 0x{}", proof_file.zac_hash_hex());
    println!("  proof written  : {}", args.output.display());

    Ok(())
}