use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zac_core::{
    types::{
        InterfaceSection, MetaSection, ZacFlags,
    },
    ZacFile,
};

// ── Args ──────────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct BuildArgs {
    /// Circuit name (stored in META)
    #[arg(long)]
    name: String,

    /// ZK protocol: groth16 | plonk | fflonk
    #[arg(long, default_value = "groth16")]
    protocol: String,

    /// Elliptic curve: bn128 | bls12_381
    #[arg(long, default_value = "bn128")]
    curve: String,

    /// Path to the compiled .r1cs file (used for r1cs_hash in META)
    #[arg(long)]
    r1cs: PathBuf,

    /// Path to the circuit .wasm witness calculator
    #[arg(long)]
    wasm: PathBuf,

    /// Path to the snarkjs-exported vkey.json
    #[arg(long)]
    vkey: PathBuf,

    /// Optional path to interface.json describing public/private inputs
    #[arg(long)]
    interface: Option<PathBuf>,

    /// Circom compiler version stored in META
    #[arg(long, default_value = "2.1.6")]
    compiler_version: String,

    /// Compress sections with zstd
    #[arg(long, default_value_t = true)]
    compress: bool,

    /// Output .zac file path
    #[arg(long, short)]
    output: PathBuf,
}

// ── vkey.json schema (snarkjs export format) ──────────────────────────────────

#[derive(Deserialize)]
struct SnarkjsVkey {
    protocol:   String,
    curve:      String,
    #[serde(rename = "nPublic")]
    n_public:   u32,
    vk_alpha_1: Vec<String>,
    vk_beta_2:  Vec<Vec<String>>,
    vk_gamma_2: Vec<Vec<String>>,
    vk_delta_2: Vec<Vec<String>>,
    #[serde(rename = "IC")]
    ic:         Vec<Vec<String>>,
}

// ── Decimal-string → big-endian Fq encodings (per curve) ────────────────────

fn decimal_to_be_fq_bn(s: &str) -> Result<[u8; 32]> {
    use ark_bn254::Fq;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fq = Fq::from_str(s).map_err(|_| anyhow::anyhow!("invalid BN254 Fq: {s}"))?;
    let bytes = fq.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let src = &bytes[bytes.len().saturating_sub(32)..];
    out[32 - src.len()..].copy_from_slice(src);
    Ok(out)
}

fn decimal_to_be_fq_bls(s: &str) -> Result<[u8; 48]> {
    use ark_bls12_381::Fq;
    use ark_ff::{BigInteger, PrimeField};
    use std::str::FromStr;
    let fq = Fq::from_str(s).map_err(|_| anyhow::anyhow!("invalid BLS12-381 Fq: {s}"))?;
    let bytes = fq.into_bigint().to_bytes_be();
    let mut out = [0u8; 48];
    let src = &bytes[bytes.len().saturating_sub(48)..];
    out[48 - src.len()..].copy_from_slice(src);
    Ok(out)
}

// ── BN254 G1/G2 encoders (64 / 128 bytes) ────────────────────────────────────

fn encode_g1_bn(coords: &[String]) -> Result<[u8; 64]> {
    if coords.len() < 3 {
        bail!("G1 point needs 3 coords, got {}", coords.len());
    }
    let x = decimal_to_be_fq_bn(&coords[0])?;
    let y = decimal_to_be_fq_bn(&coords[1])?;
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&x);
    out[32..64].copy_from_slice(&y);
    Ok(out)
}

fn encode_g2_bn(coords: &[Vec<String>]) -> Result<[u8; 128]> {
    if coords.len() < 3 {
        bail!("G2 point needs 3 coord pairs, got {}", coords.len());
    }
    let x0 = decimal_to_be_fq_bn(coords[0].get(0).context("G2 x.c0 missing")?)?;
    let x1 = decimal_to_be_fq_bn(coords[0].get(1).context("G2 x.c1 missing")?)?;
    let y0 = decimal_to_be_fq_bn(coords[1].get(0).context("G2 y.c0 missing")?)?;
    let y1 = decimal_to_be_fq_bn(coords[1].get(1).context("G2 y.c1 missing")?)?;
    let mut out = [0u8; 128];
    out[0..32].copy_from_slice(&x0);
    out[32..64].copy_from_slice(&x1);
    out[64..96].copy_from_slice(&y0);
    out[96..128].copy_from_slice(&y1);
    Ok(out)
}

// ── BLS12-381 G1/G2 encoders (96 / 192 bytes) ────────────────────────────────

fn encode_g1_bls(coords: &[String]) -> Result<[u8; 96]> {
    if coords.len() < 3 {
        bail!("G1 point needs 3 coords, got {}", coords.len());
    }
    let x = decimal_to_be_fq_bls(&coords[0])?;
    let y = decimal_to_be_fq_bls(&coords[1])?;
    let mut out = [0u8; 96];
    out[0..48].copy_from_slice(&x);
    out[48..96].copy_from_slice(&y);
    Ok(out)
}

fn encode_g2_bls(coords: &[Vec<String>]) -> Result<[u8; 192]> {
    if coords.len() < 3 {
        bail!("G2 point needs 3 coord pairs, got {}", coords.len());
    }
    let x0 = decimal_to_be_fq_bls(coords[0].get(0).context("G2 x.c0 missing")?)?;
    let x1 = decimal_to_be_fq_bls(coords[0].get(1).context("G2 x.c1 missing")?)?;
    let y0 = decimal_to_be_fq_bls(coords[1].get(0).context("G2 y.c0 missing")?)?;
    let y1 = decimal_to_be_fq_bls(coords[1].get(1).context("G2 y.c1 missing")?)?;
    let mut out = [0u8; 192];
    out[0..48].copy_from_slice(&x0);
    out[48..96].copy_from_slice(&x1);
    out[96..144].copy_from_slice(&y0);
    out[144..192].copy_from_slice(&y1);
    Ok(out)
}

// ── Vkey binary serialization (§1.5, curve-aware) ───────────────────────────

fn serialize_vkey_binary(vk: &SnarkjsVkey, curve: zac_core::types::Curve) -> Result<Vec<u8>> {
    use zac_core::types::Curve;
    match curve {
        Curve::Bn128 => {
            let alpha  = encode_g1_bn(&vk.vk_alpha_1).context("alpha_g1")?;
            let beta   = encode_g2_bn(&vk.vk_beta_2).context("beta_g2")?;
            let gamma  = encode_g2_bn(&vk.vk_gamma_2).context("gamma_g2")?;
            let delta  = encode_g2_bn(&vk.vk_delta_2).context("delta_g2")?;

            let ic_len = vk.ic.len() as u32;
            let mut ic_bytes = Vec::with_capacity(vk.ic.len() * 64);
            for (i, pt) in vk.ic.iter().enumerate() {
                let encoded = encode_g1_bn(pt).with_context(|| format!("IC[{i}]"))?;
                ic_bytes.extend_from_slice(&encoded);
            }

            let mut out = Vec::with_capacity(64 + 128 * 3 + 4 + ic_bytes.len());
            out.extend_from_slice(&alpha);
            out.extend_from_slice(&beta);
            out.extend_from_slice(&gamma);
            out.extend_from_slice(&delta);
            out.extend_from_slice(&ic_len.to_le_bytes());
            out.extend_from_slice(&ic_bytes);
            Ok(out)
        }
        Curve::Bls12_381 => {
            let alpha  = encode_g1_bls(&vk.vk_alpha_1).context("alpha_g1")?;
            let beta   = encode_g2_bls(&vk.vk_beta_2).context("beta_g2")?;
            let gamma  = encode_g2_bls(&vk.vk_gamma_2).context("gamma_g2")?;
            let delta  = encode_g2_bls(&vk.vk_delta_2).context("delta_g2")?;

            let ic_len = vk.ic.len() as u32;
            let mut ic_bytes = Vec::with_capacity(vk.ic.len() * 96);
            for (i, pt) in vk.ic.iter().enumerate() {
                let encoded = encode_g1_bls(pt).with_context(|| format!("IC[{i}]"))?;
                ic_bytes.extend_from_slice(&encoded);
            }

            let mut out = Vec::with_capacity(96 + 192 * 3 + 4 + ic_bytes.len());
            out.extend_from_slice(&alpha);
            out.extend_from_slice(&beta);
            out.extend_from_slice(&gamma);
            out.extend_from_slice(&delta);
            out.extend_from_slice(&ic_len.to_le_bytes());
            out.extend_from_slice(&ic_bytes);
            Ok(out)
        }
        c => bail!("vkey serialization not supported for curve {c}"),
    }
}

// ── Default INTERFACE (derived from vkey nPublic) ─────────────────────────────

fn default_interface(n_public: u32) -> InterfaceSection {
    use zac_core::types::SignalDef;

    let public_inputs = (0..n_public)
        .map(|i| SignalDef {
            name:  format!("public_{i}"),
            kind:  "field".into(),
            index: Some(i),
        })
        .collect();

    InterfaceSection {
        public_inputs,
        private_inputs: vec![],
        outputs:        vec![],
        constraints:    0,
        wires:          0,
    }
}

// ── Build command ─────────────────────────────────────────────────────────────

pub fn run(args: BuildArgs) -> Result<()> {
    // ── Read inputs ───────────────────────────────────────────────────────────
    let r1cs_bytes = fs::read(&args.r1cs)
        .with_context(|| format!("reading r1cs: {}", args.r1cs.display()))?;
    let wasm_bytes = fs::read(&args.wasm)
        .with_context(|| format!("reading wasm: {}", args.wasm.display()))?;
    let vkey_json  = fs::read_to_string(&args.vkey)
        .with_context(|| format!("reading vkey: {}", args.vkey.display()))?;

    // ── Parse vkey.json ───────────────────────────────────────────────────────
    let snarkjs_vk: SnarkjsVkey = serde_json::from_str(&vkey_json)
        .context("parsing vkey.json (expected snarkjs export format)")?;

    if snarkjs_vk.protocol.to_lowercase() != args.protocol.to_lowercase() {
        bail!(
            "protocol mismatch: vkey says '{}', you specified '{}'",
            snarkjs_vk.protocol, args.protocol
        );
    }
    if snarkjs_vk.curve.to_lowercase() != args.curve.to_lowercase() {
        bail!(
            "curve mismatch: vkey says '{}', you specified '{}'",
            snarkjs_vk.curve, args.curve
        );
    }

    // ── Convert vkey to binary ────────────────────────────────────────────────
    let curve = zac_core::types::Curve::from_str_meta(&snarkjs_vk.curve.to_lowercase())
        .map_err(|e| anyhow::anyhow!("unknown curve in vkey.json: {e}"))?;
    let vkey_binary = serialize_vkey_binary(&snarkjs_vk, curve)
        .context("serializing vkey to binary")?;

    // ── Build META ────────────────────────────────────────────────────────────
    let r1cs_hash = format!("0x{}", hex::encode(Sha256::digest(&r1cs_bytes)));
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // Bind the META to a specific VKey by hashing its canonical bytes.
    // Lets external systems (CDN, registry) verify a .zac embeds the
    // expected VKey without re-running the whole circuit.
    let vk_fingerprint = format!("0x{}", hex::encode(Sha256::digest(&vkey_binary)));

    let meta = MetaSection {
        name:             args.name.clone(),
        version:          "1.0.0".into(),
        protocol:         args.protocol.to_lowercase(),
        curve:            snarkjs_vk.curve.to_lowercase(),
        compiler:         "circom".into(),
        compiler_version: args.compiler_version.clone(),
        created_at,
        r1cs_hash,
        author:           None,
        description:      None,
        wasm_url:         None,
        wasm_hash:        None,
        vk_fingerprint:   Some(vk_fingerprint),
    };

    // ── Build INTERFACE ───────────────────────────────────────────────────────
    let interface: InterfaceSection = if let Some(ref iface_path) = args.interface {
        let json = fs::read_to_string(iface_path)
            .with_context(|| format!("reading interface: {}", iface_path.display()))?;
        serde_json::from_str(&json).context("parsing interface.json")?
    } else {
        eprintln!(
            "info: no --interface provided; generating default from vkey nPublic={}",
            snarkjs_vk.n_public
        );
        default_interface(snarkjs_vk.n_public)
    };

    // ── Assemble flags ────────────────────────────────────────────────────────
    let mut flags: u16 = ZacFlags::HAS_VKEY | ZacFlags::HAS_WASM;
    if args.compress {
        flags |= ZacFlags::COMPRESSED;
    }

    // ── Build ZacFile ─────────────────────────────────────────────────────────
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags,
        meta,
        interface,
        vkey_bytes:  vkey_binary,
        wasm_bytes:  Some(wasm_bytes),
        file_hash:   [0u8; 32], // recomputed by to_bytes()
    };

    // ── Serialize + save ──────────────────────────────────────────────────────
    let bytes = zac.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?;

    // Re-parse to get the correct file_hash (round-trip validates the output)
    let verified = ZacFile::parse(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let final_hash = hex::encode(verified.file_hash);

    fs::write(&args.output, &bytes)
        .with_context(|| format!("writing {}", args.output.display()))?;

    println!("  built  : {}", args.output.display());
    println!("  size   : {} bytes", bytes.len());
    println!("  hash   : 0x{final_hash}");
    println!("  sections: META, INTERFACE, VKEY, WASM");

    Ok(())
}