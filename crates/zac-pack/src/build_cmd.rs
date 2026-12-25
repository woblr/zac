use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zac_core::{
    types::{InterfaceSection, MetaSection, ZacFlags, MAX_PUBLIC_SIGNALS},
    ZacFile,
};

use crate::snarkjs;

// ── Args ──────────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct BuildArgs {
    /// Circuit name (stored in META)
    #[arg(long)]
    name: String,

    /// Circuit version (stored in META)
    #[arg(long, default_value = "1.0.0")]
    circuit_version: String,

    /// ZK protocol: groth16 | plonk | fflonk
    #[arg(long, default_value = "groth16")]
    protocol: String,

    /// Elliptic curve: bn128 | bls12_381
    #[arg(long, default_value = "bn128")]
    curve: String,

    /// Path to the compiled .r1cs file (used for r1cs_hash in META)
    #[arg(long)]
    r1cs: PathBuf,

    /// Path to the circuit .wasm witness calculator (optional)
    #[arg(long)]
    wasm: Option<PathBuf>,

    /// Path to the snarkjs-exported vkey.json
    #[arg(long)]
    vkey: PathBuf,

    /// Optional path to interface.json describing public/private inputs
    #[arg(long)]
    interface: Option<PathBuf>,

    /// Circom compiler version stored in META
    #[arg(long, default_value = "2.1.6")]
    compiler_version: String,

    /// Store sections uncompressed (default: zstd)
    #[arg(long)]
    no_compress: bool,

    /// Output .zac file path
    #[arg(long, short)]
    output: PathBuf,
}

// ── Default INTERFACE (derived from vkey nPublic) ─────────────────────────────

fn default_interface(n_public: usize) -> InterfaceSection {
    use zac_core::types::SignalDef;

    let public_inputs = (0..n_public)
        .map(|i| SignalDef {
            name: format!("public_{i}"),
            kind: "field".into(),
            index: Some(i as u32),
        })
        .collect();

    InterfaceSection {
        public_inputs,
        private_inputs: vec![],
        outputs: vec![],
        constraints: 0,
        wires: 0,
    }
}

// ── Build command ─────────────────────────────────────────────────────────────

pub fn run(args: BuildArgs) -> Result<()> {
    // ── Read inputs ───────────────────────────────────────────────────────────
    let r1cs_bytes =
        fs::read(&args.r1cs).with_context(|| format!("reading r1cs: {}", args.r1cs.display()))?;
    let wasm_bytes = args
        .wasm
        .as_ref()
        .map(|p| fs::read(p).with_context(|| format!("reading wasm: {}", p.display())))
        .transpose()?;
    let vkey_json = fs::read_to_string(&args.vkey)
        .with_context(|| format!("reading vkey: {}", args.vkey.display()))?;

    // ── Convert vkey.json ─────────────────────────────────────────────────────
    let vkey_json: Value =
        serde_json::from_str(&vkey_json).context("vkey.json is not valid JSON")?;
    let protocol = snarkjs::parse_protocol(&args.protocol).context("--protocol")?;
    let vkey_protocol = snarkjs::parse_protocol(snarkjs::text(&vkey_json, "protocol")?)
        .context("protocol in vkey.json")?;
    if vkey_protocol != protocol {
        bail!("protocol mismatch: vkey says '{vkey_protocol}', you specified '{protocol}'");
    }
    let requested = snarkjs::parse_curve(&args.curve).context("--curve")?;
    let curve =
        snarkjs::parse_curve(snarkjs::text(&vkey_json, "curve")?).context("curve in vkey.json")?;
    if curve != requested {
        bail!("curve mismatch: vkey says '{curve}', you specified '{requested}'");
    }
    let vkey_binary = snarkjs::encode_vkey(protocol, curve, &vkey_json)
        .with_context(|| format!("converting {}", args.vkey.display()))?;
    let n_public = vkey_json["nPublic"].as_u64().context("nPublic")? as usize;
    if n_public > MAX_PUBLIC_SIGNALS {
        bail!("circuit has {n_public} public signals, the format allows {MAX_PUBLIC_SIGNALS}");
    }

    // ── Build META ────────────────────────────────────────────────────────────
    let r1cs_hash = format!("0x{}", hex::encode(Sha256::digest(&r1cs_bytes)));
    // SOURCE_DATE_EPOCH (reproducible-builds.org) makes equal inputs give an
    // equal file hash.
    let created_at = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(t) => t
            .parse()
            .context("SOURCE_DATE_EPOCH must be a Unix time in seconds")?,
        Err(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    };

    // Bind the META to a specific VKey by hashing its canonical bytes.
    // Lets external systems (CDN, registry) verify a .zac embeds the
    // expected VKey without re-running the whole circuit.
    let vk_fingerprint = format!("0x{}", hex::encode(Sha256::digest(&vkey_binary)));

    let meta = MetaSection {
        name: args.name.clone(),
        version: args.circuit_version.clone(),
        protocol: protocol.to_string(),
        curve: curve.to_string(),
        compiler: "circom".into(),
        compiler_version: args.compiler_version.clone(),
        created_at,
        r1cs_hash,
        author: None,
        description: None,
        wasm_url: None,
        wasm_hash: None,
        vk_fingerprint: Some(vk_fingerprint),
    };

    // ── Build INTERFACE ───────────────────────────────────────────────────────
    let interface: InterfaceSection = if let Some(ref iface_path) = args.interface {
        let json = fs::read_to_string(iface_path)
            .with_context(|| format!("reading interface: {}", iface_path.display()))?;
        let interface: InterfaceSection =
            serde_json::from_str(&json).context("parsing interface.json")?;
        if interface.public_inputs.len() != n_public {
            bail!(
                "interface.json lists {} public inputs, the verification key expects {n_public}",
                interface.public_inputs.len()
            );
        }
        interface
    } else {
        eprintln!(
            "info: no --interface provided; generating default from vkey nPublic={}",
            n_public
        );
        default_interface(n_public)
    };

    // ── Assemble flags ────────────────────────────────────────────────────────
    let mut flags: u16 = ZacFlags::HAS_VKEY;
    if wasm_bytes.is_some() {
        flags |= ZacFlags::HAS_WASM;
    }
    if !args.no_compress {
        flags |= ZacFlags::COMPRESSED;
    }

    // ── Build ZacFile ─────────────────────────────────────────────────────────
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags,
        meta,
        interface,
        vkey_bytes: vkey_binary,
        wasm_bytes,
        file_hash: [0u8; 32], // recomputed by to_bytes()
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
    println!(
        "  sections: META, INTERFACE, VKEY{}",
        if verified.wasm_bytes.is_some() {
            ", WASM"
        } else {
            ""
        }
    );

    Ok(())
}
