use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use zac_core::{verify, ZacFile, ZacProofFile};

#[derive(Args)]
pub struct VerifyArgs {
    /// Path to the .zac circuit file
    #[arg(long)]
    zac: PathBuf,

    /// Path to the .zacproof file
    #[arg(long)]
    proof: PathBuf,
}

pub fn run(args: VerifyArgs) -> Result<()> {
    println!("  loading  {}", args.zac.display());
    let zac = ZacFile::load(&args.zac)
        .with_context(|| format!("loading {}", args.zac.display()))?;

    println!("  loading  {}", args.proof.display());
    let proof = ZacProofFile::load(&args.proof)
        .with_context(|| format!("loading {}", args.proof.display()))?;

    println!("  circuit  : {} ({} / {})", zac.meta.name, zac.meta.protocol, zac.meta.curve);
    println!("  public signals : {}", proof.public_signal_count());

    println!("  verifying …");

    match verify(&zac, &proof) {
        Ok(true)  => {
            println!();
            println!("  ✓  VALID  — proof is accepted");
            Ok(())
        }
        Ok(false) => {
            println!();
            eprintln!("  ✗  INVALID — proof rejected (mathematical check failed)");
            std::process::exit(2);
        }
        Err(e) => {
            println!();
            Err(anyhow::anyhow!(e))
        }
    }
}