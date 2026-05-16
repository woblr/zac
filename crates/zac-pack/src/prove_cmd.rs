use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use zac_core::{prove_from_zkey, ZacFile};

#[derive(Args)]
pub struct ProveArgs {
    /// Path to the .zac circuit file
    #[arg(long)]
    zac: PathBuf,

    /// Path to the snarkjs .zkey proving key
    #[arg(long)]
    zkey: PathBuf,

    /// Path to the .wtns witness file (from snarkjs / circom witness calculator)
    #[arg(long)]
    wtns: PathBuf,

    /// Output .zacproof path
    #[arg(long, short)]
    output: PathBuf,
}

pub fn run(args: ProveArgs) -> Result<()> {
    println!("  loading  {}", args.zac.display());
    let zac =
        ZacFile::load(&args.zac).with_context(|| format!("loading {}", args.zac.display()))?;

    println!(
        "  circuit  : {} ({} / {})",
        zac.meta.name, zac.meta.protocol, zac.meta.curve
    );
    println!("  proving  …");

    let proof_file =
        prove_from_zkey(&zac, &args.zkey, &args.wtns).with_context(|| "proof generation failed")?;

    proof_file
        .save(&args.output)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    println!();
    println!("  proof written  : {}", args.output.display());
    println!("  public signals : {}", proof_file.public_signal_count());
    println!("  zac hash       : 0x{}", proof_file.zac_hash_hex());

    Ok(())
}
