//! `zac-pack extract` — unpack sections from a `.zac` file.

use std::{fs, path::PathBuf};

use anyhow::{bail, Context, Result};
use clap::Args;
use zac_core::ZacFile;

#[derive(Args)]
pub struct ExtractArgs {
    /// Path to the `.zac` file
    #[arg(value_name = "INPUT.zac")]
    pub input: PathBuf,

    /// Extract the verification key section to this file
    #[arg(long, value_name = "FILE")]
    pub vkey: Option<PathBuf>,

    /// Extract the WASM section to this file (only present when embedded)
    #[arg(long, value_name = "FILE")]
    pub wasm: Option<PathBuf>,

    /// Print a hex dump of the VKEY section to stdout (first N bytes)
    #[arg(long, value_name = "N", default_value = "0")]
    pub hex_preview: usize,
}

pub fn run(args: ExtractArgs) -> Result<()> {
    let bytes = fs::read(&args.input)
        .with_context(|| format!("reading {}", args.input.display()))?;
    let zac = ZacFile::parse(&bytes)
        .with_context(|| format!("parsing {}", args.input.display()))?;

    let mut extracted = 0usize;

    // ── VKEY extraction ──────────────────────────────────────────────────────
    if let Some(ref vkey_out) = args.vkey {
        if zac.vkey_bytes.is_empty() {
            bail!("no VKEY section in {}", args.input.display());
        }
        fs::write(vkey_out, &zac.vkey_bytes)
            .with_context(|| format!("writing {}", vkey_out.display()))?;
        println!(
            "  VKEY → {} ({} bytes)",
            vkey_out.display(),
            zac.vkey_bytes.len()
        );
        extracted += 1;
    }

    // ── WASM extraction ──────────────────────────────────────────────────────
    if let Some(ref wasm_out) = args.wasm {
        match &zac.wasm_bytes {
            Some(wasm) => {
                fs::write(wasm_out, wasm)
                    .with_context(|| format!("writing {}", wasm_out.display()))?;
                println!(
                    "  WASM → {} ({} bytes)",
                    wasm_out.display(),
                    wasm.len()
                );
                extracted += 1;
            }
            None => {
                // Check if wasm_url is set (externally referenced)
                if let Some(url) = &zac.meta.wasm_url {
                    println!("  WASM not embedded; referenced at: {url}");
                } else {
                    bail!("no WASM section in {}", args.input.display());
                }
            }
        }
    }

    // ── Hex preview ──────────────────────────────────────────────────────────
    if args.hex_preview > 0 {
        let n = args.hex_preview.min(zac.vkey_bytes.len());
        println!(
            "  VKEY hex preview ({n} bytes): {}{}",
            hex::encode(&zac.vkey_bytes[..n]),
            if n < zac.vkey_bytes.len() { "…" } else { "" }
        );
    }

    // ── Nothing requested ────────────────────────────────────────────────────
    if extracted == 0 && args.hex_preview == 0 {
        println!("  Hint: use --vkey <file>, --wasm <file>, or --hex-preview <N>");
        println!();
        println!("  Available sections in {}:", args.input.display());
        println!("    VKEY   : {} bytes", zac.vkey_bytes.len());
        match &zac.wasm_bytes {
            Some(w)  => println!("    WASM   : {} bytes (embedded)", w.len()),
            None => match &zac.meta.wasm_url {
                Some(u) => println!("    WASM   : not embedded, url = {u}"),
                None    => println!("    WASM   : not present"),
            },
        }
    }

    Ok(())
}