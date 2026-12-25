//! `zac-pack export` — write a proof's public signals as snarkjs `public.json`.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use clap::Args;
use zac_core::ZacProofFile;

use crate::snarkjs;

#[derive(Args)]
pub struct ExportArgs {
    /// Path to the .zacproof file
    #[arg(value_name = "INPUT.zacproof")]
    input: PathBuf,

    /// Output file (default: stdout)
    #[arg(long, short)]
    output: Option<PathBuf>,
}

pub fn run(args: ExportArgs) -> Result<()> {
    let proof = ZacProofFile::load(&args.input)
        .with_context(|| format!("loading {}", args.input.display()))?;
    let signals = snarkjs::decode_public_signals(proof.curve, &proof.public_signals)?;
    let json = serde_json::to_string_pretty(&signals)?;
    match args.output {
        Some(path) => {
            fs::write(&path, json + "\n").with_context(|| format!("writing {}", path.display()))?
        }
        None => println!("{json}"),
    }
    // Exporting is not verifying, and stdout must stay valid JSON.
    eprintln!("note: signals are exported without checking the proof; run `zac-pack verify` first");
    Ok(())
}
