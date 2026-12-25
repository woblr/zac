//! `pack-proof` — convert snarkjs `proof.json` + `public.json` to `.zacproof`.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde_json::Value;
use zac_core::{ZacFile, ZacProofFile};

use crate::snarkjs;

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

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

pub fn run(args: PackProofArgs) -> Result<()> {
    let zac =
        ZacFile::load(&args.zac).with_context(|| format!("loading {}", args.zac.display()))?;
    let protocol = zac.meta.protocol()?;
    let curve = zac.meta.curve()?;

    // The .zac decides protocol and curve; a proof for anything else could
    // never verify against it.
    let proof_json = read_json(&args.proof)?;
    let proof_protocol = snarkjs::parse_protocol(snarkjs::text(&proof_json, "protocol")?)?;
    if proof_protocol != protocol {
        bail!("protocol mismatch: proof is {proof_protocol}, circuit is {protocol}");
    }
    // Older snarkjs versions leave the curve out.
    if proof_json.get("curve").is_some() {
        let proof_curve = snarkjs::parse_curve(snarkjs::text(&proof_json, "curve")?)?;
        if proof_curve != curve {
            bail!("curve mismatch: proof is on {proof_curve}, circuit is on {curve}");
        }
    }

    let proof = snarkjs::encode_proof(protocol, curve, &proof_json)
        .with_context(|| format!("converting {}", args.proof.display()))?;
    let public_signals = snarkjs::encode_public_signals(curve, &read_json(&args.public)?)
        .with_context(|| format!("converting {}", args.public.display()))?;
    let expected = usize::from(zac.public_input_count());
    if public_signals.len() != expected {
        bail!(
            "{} has {} public signals, the circuit expects {expected}",
            args.public.display(),
            public_signals.len()
        );
    }

    let proof_file = ZacProofFile {
        version_major: 1,
        version_minor: 0,
        flags: 0,
        zac_hash: zac.file_hash,
        protocol,
        curve,
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        public_signals,
        proof,
    };
    proof_file
        .save(&args.output)
        .with_context(|| format!("writing {}", args.output.display()))?;

    println!("  protocol       : {protocol} / {curve}");
    println!("  public signals : {}", proof_file.public_signal_count());
    println!("  zac hash       : 0x{}", proof_file.zac_hash_hex());
    println!("  proof written  : {}", args.output.display());

    Ok(())
}
