use std::path::PathBuf;

use anyhow::{bail, Context, Result};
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

    /// Fail unless the .zac has this hash (as printed by `build` and `inspect`)
    #[arg(long, value_name = "0xHASH")]
    zac_hash: Option<String>,
}

pub fn run(args: VerifyArgs) -> Result<()> {
    println!("  loading  {}", args.zac.display());
    let zac =
        ZacFile::load(&args.zac).with_context(|| format!("loading {}", args.zac.display()))?;

    if let Some(expected) = &args.zac_hash {
        let digits = expected.strip_prefix("0x").unwrap_or(expected);
        let actual = hex::encode(zac.file_hash);
        if !digits.eq_ignore_ascii_case(&actual) {
            bail!(
                "{} is not the expected circuit: its hash is 0x{actual}",
                args.zac.display()
            );
        }
    }

    println!("  loading  {}", args.proof.display());
    let proof = ZacProofFile::load(&args.proof)
        .with_context(|| format!("loading {}", args.proof.display()))?;

    println!(
        "  circuit  : {} ({} / {})",
        zac.meta.name, zac.meta.protocol, zac.meta.curve
    );
    println!("  public signals : {}", proof.public_signal_count());

    println!("  verifying …");

    // Exit codes:
    //   0  → proof accepted
    //   2  → proof rejected (mathematical check failed: InvalidProof)
    //   1  → structural / I/O / parser error (handled by main.rs)
    match verify(&zac, &proof) {
        Ok(()) => {
            println!();
            println!("  ✓  VALID  — proof is accepted");
            Ok(())
        }
        Err(zac_core::ZacError::InvalidProof) => {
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
