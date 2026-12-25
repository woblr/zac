//! `zac-pack` — command-line tool for building, inspecting, proving,
//! and verifying ZAC zero-knowledge artifact files.

#![forbid(unsafe_code)]

mod build_cmd;
mod export_cmd;
mod extract_cmd;
mod inspect_cmd;
mod pack_proof_cmd;
mod prove_cmd;
mod registry_cmd;
mod snarkjs;
mod verify_cmd;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name    = "zac-pack",
    version = env!("CARGO_PKG_VERSION"),
    about   = "Build, inspect, prove, and verify ZAC zero-knowledge artifact files",
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Package a circuit into a .zac file  (from snarkjs artifacts)
    Build(build_cmd::BuildArgs),

    /// Inspect a .zac or .zacproof file
    Inspect(inspect_cmd::InspectArgs),

    /// Generate a .zacproof natively  (Groth16: .zkey + .wtns)
    Prove(prove_cmd::ProveArgs),

    /// Convert snarkjs proof.json + public.json → .zacproof  (groth16 / plonk / fflonk)
    PackProof(pack_proof_cmd::PackProofArgs),

    /// Write a .zacproof's public signals as snarkjs public.json
    Export(export_cmd::ExportArgs),

    /// Extract sections (VKEY, WASM) from a .zac file
    Extract(extract_cmd::ExtractArgs),

    /// Verify a .zacproof against its .zac circuit file
    Verify(verify_cmd::VerifyArgs),

    /// Add .zac files to a static registry directory
    RegistryAdd(registry_cmd::RegistryAddArgs),
}

fn main() {
    let cli = Cli::parse();

    let result: Result<()> = match cli.command {
        Commands::Build(args) => build_cmd::run(args),
        Commands::Export(args) => export_cmd::run(args),
        Commands::Extract(args) => extract_cmd::run(args),
        Commands::Inspect(args) => inspect_cmd::run(args),
        Commands::Prove(args) => prove_cmd::run(args),
        Commands::PackProof(args) => pack_proof_cmd::run(args),
        Commands::RegistryAdd(args) => registry_cmd::run(args),
        Commands::Verify(args) => verify_cmd::run(args),
    };

    if let Err(e) = result {
        // {:#} prints the whole cause chain, not just the outermost context.
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
