use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;
use zac_core::{ZacFile, ZacProofFile};

#[derive(Args)]
pub struct InspectArgs {
    /// Path to a .zac or .zacproof file
    file: PathBuf,
}

pub fn run(args: InspectArgs) -> Result<()> {
    let path = &args.file;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    match ext {
        "zac" => inspect_zac(path),
        "zacproof" => inspect_zacproof(path),
        other => bail!("unknown extension '.{other}' — expected .zac or .zacproof"),
    }
}

fn inspect_zac(path: &PathBuf) -> Result<()> {
    let zac = ZacFile::load(path).with_context(|| format!("loading {}", path.display()))?;

    let m = &zac.meta;
    let i = &zac.interface;

    println!("╔══════════════════════════════════════╗");
    println!("║           .zac  file  info           ║");
    println!("╚══════════════════════════════════════╝");
    println!();
    println!("  File      : {}", path.display());
    println!("  ZAC ver   : {}", zac.version_string());
    println!("  Hash      : 0x{}", hex::encode(zac.file_hash));
    println!();
    println!("  ── META ─────────────────────────────");
    println!("  Name      : {}", m.name);
    println!("  Version   : {}", m.version);
    println!("  Protocol  : {}", m.protocol);
    println!("  Curve     : {}", m.curve);
    println!("  Compiler  : {} v{}", m.compiler, m.compiler_version);
    println!("  Created   : {}", m.created_at);
    println!("  R1CS hash : {}", m.r1cs_hash);
    if let Some(ref a) = m.author {
        println!("  Author    : {a}");
    }
    if let Some(ref d) = m.description {
        println!("  Desc      : {d}");
    }
    println!();
    println!("  ── INTERFACE ────────────────────────");
    println!("  Public inputs  ({}):", i.public_inputs.len());
    for s in &i.public_inputs {
        println!("    [{}] {} : {}", s.index.unwrap_or(0), s.name, s.kind);
    }
    println!("  Private inputs ({}):", i.private_inputs.len());
    for s in &i.private_inputs {
        println!("    - {} : {}", s.name, s.kind);
    }
    println!("  Outputs        ({}):", i.outputs.len());
    for s in &i.outputs {
        println!("    - {} : {}", s.name, s.kind);
    }
    println!("  Constraints : {}", i.constraints);
    println!("  Wires       : {}", i.wires);
    println!();
    println!("  ── SECTIONS ─────────────────────────");
    println!("  VKEY  : {} bytes", zac.vkey_bytes.len());
    match &zac.wasm_bytes {
        Some(w) => println!("  WASM  : {} bytes", w.len()),
        None if m.wasm_url.is_some() => println!("  WASM  : (external reference)"),
        None => println!("  WASM  : not present"),
    }
    if let Some(ref url) = m.wasm_url {
        println!("  WASM URL : {url}");
    }

    Ok(())
}

fn inspect_zacproof(path: &PathBuf) -> Result<()> {
    let proof = ZacProofFile::load(path).with_context(|| format!("loading {}", path.display()))?;

    println!("╔══════════════════════════════════════╗");
    println!("║        .zacproof  file  info         ║");
    println!("╚══════════════════════════════════════╝");
    println!();
    println!("  File        : {}", path.display());
    println!("  ZAP ver     : {}", proof.version_string());
    println!("  Protocol    : {:?}", proof.protocol);
    println!("  Curve       : {:?}", proof.curve);
    println!("  Timestamp   : {}", proof.timestamp);
    println!("  ZAC hash    : 0x{}", proof.zac_hash_hex());
    println!();
    println!("  ── PROOF ────────────────────────────");
    match &proof.proof {
        zac_core::ProofData::Groth16(g) => {
            println!("  π_A : {}", hex::encode(&g.pi_a.0[..8]));
            println!("  π_B : {}", hex::encode(&g.pi_b.0[..8]));
            println!("  π_C : {}", hex::encode(&g.pi_c.0[..8]));
            println!("  (Groth16/BN254, showing first 8 bytes of each point)");
        }
        zac_core::ProofData::Groth16Bls12381(g) => {
            println!("  π_A : {}", hex::encode(&g.pi_a.0[..8]));
            println!("  π_B : {}", hex::encode(&g.pi_b.0[..8]));
            println!("  π_C : {}", hex::encode(&g.pi_c.0[..8]));
            println!("  (Groth16/BLS12-381, 48-byte coords, showing first 8 bytes)");
        }
        zac_core::ProofData::Halo2(h) => {
            println!("  transcript : {} bytes", h.proof.len());
            println!("  columns    : {}", h.instances.len());
            for (i, col) in h.instances.iter().enumerate() {
                println!("    col[{i}] : {} values", col.len());
            }
        }
        zac_core::ProofData::Raw { protocol, data } => {
            println!("  protocol : {protocol:?}  (raw, {} bytes)", data.len());
        }
    }
    println!();
    println!(
        "  ── PUBLIC SIGNALS ({}) ────────────",
        proof.public_signals.len()
    );
    for (i, sig) in proof.public_signals.iter().enumerate() {
        println!("  [{}] 0x{}", i, hex::encode(sig));
    }

    Ok(())
}
