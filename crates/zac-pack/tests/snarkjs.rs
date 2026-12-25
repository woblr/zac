//! End-to-end CLI tests against files produced by real snarkjs
//! (see `fixtures/snarkjs/generate.sh`).

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CURVES: [&str; 2] = ["bn128", "bls12-381"];

fn fixture(curve: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/snarkjs")
        .join(curve)
        .join(name)
}

/// Fresh output directory for one test.
fn out_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn zac_pack<'a>(command: &str, args: impl IntoIterator<Item = (&'a str, &'a Path)>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zac-pack"));
    cmd.arg(command);
    for (flag, path) in args {
        cmd.arg(flag).arg(path);
    }
    cmd.output().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn ok(out: Output) {
    assert!(out.status.success(), "{}", stderr(&out));
}

fn build(curve: &str, protocol: &str, dir: &Path) -> PathBuf {
    let zac = dir.join(format!("{curve}-{protocol}.zac"));
    let wasm = dir.join("circuit.wasm");
    fs::write(&wasm, b"\0asm\x01\0\0\0").unwrap();
    ok(zac_pack(
        "build",
        [
            ("--name", Path::new("test")),
            ("--protocol", Path::new(protocol)),
            ("--curve", Path::new(&curve.replace('-', "_"))),
            ("--r1cs", &fixture(curve, "circuit.r1cs")),
            ("--wasm", &wasm),
            ("--vkey", &fixture(curve, &format!("{protocol}.vkey.json"))),
            ("--output", &zac),
        ],
    ));
    zac
}

fn prove(zac: &Path, zkey: &Path, wtns: &Path, proof: &Path) -> Output {
    zac_pack(
        "prove",
        [
            ("--zac", zac),
            ("--zkey", zkey),
            ("--wtns", wtns),
            ("--output", proof),
        ],
    )
}

fn verify(zac: &Path, proof: &Path) -> Output {
    zac_pack("verify", [("--zac", zac), ("--proof", proof)])
}

#[test]
fn groth16_native_proof_from_snarkjs_key_verifies() {
    let dir = out_dir("native");
    for curve in CURVES {
        let zac = build(curve, "groth16", &dir);
        let proof = dir.join(format!("{curve}.zacproof"));
        ok(prove(
            &zac,
            &fixture(curve, "groth16.zkey"),
            &fixture(curve, "circuit.wtns"),
            &proof,
        ));
        ok(verify(&zac, &proof));
    }
}

#[test]
fn groth16_snarkjs_proof_verifies() {
    let dir = out_dir("bridge");
    for curve in CURVES {
        let zac = build(curve, "groth16", &dir);
        let proof = dir.join(format!("{curve}.zacproof"));
        ok(zac_pack(
            "pack-proof",
            [
                ("--zac", zac.as_path()),
                ("--proof", &fixture(curve, "groth16.proof.json")),
                ("--public", &fixture(curve, "groth16.public.json")),
                ("--output", &proof),
            ],
        ));
        ok(verify(&zac, &proof));
    }
}

#[test]
fn prove_explains_a_bad_witness() {
    let dir = out_dir("bad_witness");
    let zac = build("bn128", "groth16", &dir);
    // Wire 1 is c = a * b; the last 32-byte value is the unused wire 5.
    let mut wtns = fs::read(fixture("bn128", "circuit.wtns")).unwrap();
    let wire_c = wtns.len() - 5 * 32;
    assert_eq!(wtns[wire_c], 12);
    wtns[wire_c] = 13;
    let bad = dir.join("bad.wtns");
    fs::write(&bad, wtns).unwrap();

    let proof = dir.join("bad.zacproof");
    let out = prove(&zac, &fixture("bn128", "groth16.zkey"), &bad, &proof);
    assert_eq!(out.status.code(), Some(1));
    let msg = stderr(&out);
    assert!(msg.contains("does not satisfy the circuit"), "got: {msg}");
    assert!(!proof.exists(), "no proof file may be written");
}

#[test]
fn prove_rejects_a_key_for_another_circuit_or_curve() {
    let dir = out_dir("wrong_key");
    let zac = build("bn128", "groth16", &dir);
    let wtns = fixture("bn128", "circuit.wtns");
    let proof = dir.join("out.zacproof");

    let out = prove(&zac, &fixture("bls12-381", "groth16.zkey"), &wtns, &proof);
    assert!(stderr(&out).contains("different curve"), "{}", stderr(&out));

    // Same curve, but swap alpha1 and beta1 (both valid points) in the header,
    // so the embedded verification key differs.
    let mut zkey = fs::read(fixture("bn128", "groth16.zkey")).unwrap();
    let alpha1 = {
        let q_le = [0x47, 0xfd, 0x7c, 0xd8, 0x16, 0x8c, 0x20, 0x3c];
        let q = zkey.windows(8).position(|w| w == q_le).unwrap();
        q + 32 + 4 + 32 + 12
    };
    let (alpha, beta) = zkey[alpha1..alpha1 + 128].split_at_mut(64);
    alpha.swap_with_slice(beta);
    let other = dir.join("other.zkey");
    fs::write(&other, zkey).unwrap();
    let out = prove(&zac, &other, &wtns, &proof);
    assert!(
        stderr(&out).contains("different circuit or setup"),
        "{}",
        stderr(&out)
    );
}
