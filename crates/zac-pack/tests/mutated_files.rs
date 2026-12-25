//! Feeds randomly damaged files to the parsers and verifiers. They must return
//! an error, never panic, and never accept a proof whose content changed.
//!
//! The seed is fixed, so a failure is reproducible. For a longer run:
//! `ZAC_MUTATIONS=100000 cargo test --release -p zac-pack --test mutated_files`

use std::{fs, path::Path, process::Command};

use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use zac_core::{verify, ZacFile, ZacProofFile};

fn run(command: &str, args: &[(&str, &Path)]) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zac-pack"));
    cmd.arg(command);
    for (flag, value) in args {
        cmd.arg(flag).arg(value);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Serialized `.zac` and `.zacproof` made from a snarkjs fixture.
fn valid_pair(curve: &str, protocol: &str) -> (Vec<u8>, Vec<u8>) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snarkjs")
        .join(curve);
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("mutated");
    fs::create_dir_all(&out).unwrap();
    let zac = out.join(format!("{curve}-{protocol}.zac"));
    let proof = zac.with_extension("zacproof");
    let json = |kind: &str| fixtures.join(format!("{protocol}.{kind}.json"));
    run(
        "build",
        &[
            ("--name", Path::new("test")),
            ("--protocol", Path::new(protocol)),
            ("--curve", Path::new(&curve.replace('-', "_"))),
            ("--r1cs", &fixtures.join("circuit.r1cs")),
            ("--vkey", &json("vkey")),
            ("--output", &zac),
        ],
    );
    run(
        "pack-proof",
        &[
            ("--zac", &zac),
            ("--proof", &json("proof")),
            ("--public", &json("public")),
            ("--output", &proof),
        ],
    );
    // Uncompressed sections let mutations reach the VKEY and the JSON.
    let mut zac = ZacFile::load(zac).unwrap();
    zac.flags &= !zac_core::types::ZacFlags::COMPRESSED;
    let zac = zac.to_bytes().unwrap();
    let mut proof = ZacProofFile::load(proof).unwrap();
    proof.zac_hash = ZacFile::parse(&zac).unwrap().file_hash;
    (zac, proof.to_bytes())
}

/// Damage the file, then fix the CRC32 so the change gets past the checksum.
fn mutate(rng: &mut StdRng, original: &[u8]) -> Vec<u8> {
    const EDGES: [u32; 8] = [0, 1, 28, 29, 0xffff, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    let mut b = original[..original.len() - 4].to_vec();
    for _ in 0..rng.gen_range(1..4) {
        if b.len() < 8 {
            break;
        }
        // Half of the changes go to the headers, where lengths and types are.
        let end = if rng.gen() { b.len().min(80) } else { b.len() };
        let i = rng.gen_range(0..end);
        let tail = (i + rng.gen_range(1..64)).min(b.len());
        match rng.gen_range(0..6) {
            0 => b[i] ^= 1 << rng.gen_range(0..8),
            1 => {
                let i = i.min(b.len() - 4);
                b[i..i + 4].copy_from_slice(&EDGES.choose(rng).unwrap().to_le_bytes());
            }
            2 => b.truncate(i),
            3 => b.extend_from_within(i..tail),
            4 => drop(b.drain(i..tail)),
            _ => {
                let fill = if rng.gen() { 0 } else { 0xff };
                b[i..tail].fill(fill);
            }
        }
    }
    b.extend(crc32fast::hash(&b).to_le_bytes());
    b
}

fn check(curve: &str, protocol: &str) {
    let rounds: u64 = std::env::var("ZAC_MUTATIONS").map_or(300, |n| n.parse().unwrap());
    let (zac_bytes, proof_bytes) = valid_pair(curve, protocol);
    let zac = ZacFile::parse(&zac_bytes).unwrap();
    let mut proof = ZacProofFile::parse(&proof_bytes).unwrap();
    verify(&zac, &proof).expect("the undamaged pair verifies");

    let (mut parsed_zacs, mut parsed_proofs) = (0, 0);
    for seed in 0..rounds {
        let mut rng = StdRng::seed_from_u64(seed);

        if let Ok(damaged) = ZacFile::parse(&mutate(&mut rng, &zac_bytes)) {
            parsed_zacs += 1;
            proof.zac_hash = damaged.file_hash;
            if verify(&damaged, &proof).is_ok() {
                // Only META or INTERFACE text changed.
                assert_eq!(damaged.vkey_bytes, zac.vkey_bytes, "seed {seed}");
            }
        }

        let bytes = mutate(&mut rng, &proof_bytes);
        if let Ok(damaged) = ZacProofFile::parse(&bytes) {
            parsed_proofs += 1;
            if verify(&zac, &damaged).is_ok() {
                // Everything after the header is the proof and its signals.
                // The header holds a version, flags and an informative time.
                let body = |b: &[u8]| b[52..b.len() - 4].to_vec();
                assert_eq!(body(&bytes), body(&proof_bytes), "seed {seed}");
            }
        }
    }
    // Guard against a mutator that never gets past the parsers.
    assert!(parsed_zacs > 0 && parsed_proofs > 0);
}

// One test per pair, so they run in parallel.
macro_rules! damaged_files_never_panic_or_verify {
    ($($name:ident: $curve:literal, $protocol:literal;)*) => {
        $(#[test] fn $name() { check($curve, $protocol) })*
    };
}

damaged_files_never_panic_or_verify! {
    bn128_groth16: "bn128", "groth16";
    bn128_plonk: "bn128", "plonk";
    bn128_fflonk: "bn128", "fflonk";
    bls12_381_groth16: "bls12-381", "groth16";
    bls12_381_plonk: "bls12-381", "plonk";
}
