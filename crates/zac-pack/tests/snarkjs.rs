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

fn pack(curve: &str, protocol: &str, zac: &Path, public: &Path, proof: &Path) -> Output {
    zac_pack(
        "pack-proof",
        [
            ("--zac", zac),
            (
                "--proof",
                &fixture(curve, &format!("{protocol}.proof.json")),
            ),
            ("--public", public),
            ("--output", proof),
        ],
    )
}

#[test]
fn snarkjs_proofs_verify() {
    let dir = out_dir("bridge");
    for (curve, protocol) in [
        ("bn128", "groth16"),
        ("bn128", "plonk"),
        ("bn128", "fflonk"),
        ("bls12-381", "groth16"),
        ("bls12-381", "plonk"),
    ] {
        let zac = build(curve, protocol, &dir);
        let proof = dir.join(format!("{curve}-{protocol}.zacproof"));
        let public = fixture(curve, &format!("{protocol}.public.json"));
        ok(pack(curve, protocol, &zac, &public, &proof));
        let out = verify(&zac, &proof);
        assert!(out.status.success(), "{curve} {protocol}: {}", stderr(&out));

        // `export` gives back exactly the public.json that went in.
        let out = Command::new(env!("CARGO_BIN_EXE_zac-pack"))
            .arg("export")
            .arg(&proof)
            .output()
            .unwrap();
        let json = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).unwrap();
        assert_eq!(json(&out.stdout), json(&fs::read(&public).unwrap()));

        // Same proof, different claim: circuit has c = 12, d = 147.
        let wrong = dir.join("wrong.json");
        fs::write(&wrong, r#"["12","148"]"#).unwrap();
        ok(pack(curve, protocol, &zac, &wrong, &proof));
        assert_eq!(
            verify(&zac, &proof).status.code(),
            Some(2),
            "{curve} {protocol} accepted a false statement"
        );
    }
}

/// Every group element and scalar of a proof must influence the result.
#[test]
fn tampered_plonk_and_fflonk_proofs_are_rejected() {
    use zac_core::{ProofData, ZacFile, ZacProofFile};
    let dir = out_dir("tamper");
    for (protocol, points, scalars) in [("plonk", 9, 6), ("fflonk", 4, 15)] {
        let zac_path = build("bn128", protocol, &dir);
        let proof_path = dir.join(format!("{protocol}.zacproof"));
        let public = fixture("bn128", &format!("{protocol}.public.json"));
        ok(pack("bn128", protocol, &zac_path, &public, &proof_path));
        let zac = ZacFile::load(&zac_path).unwrap();
        let good = ZacProofFile::load(&proof_path).unwrap();
        zac_core::verify(&zac, &good).unwrap();

        let with_data = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut bad = good.clone();
            let ProofData::Raw { data, .. } = &mut bad.proof else {
                panic!("expected a raw proof");
            };
            assert_eq!(data.len(), 4 + points * 64 + scalars * 32);
            edit(data);
            zac_core::verify(&zac, &bad)
        };
        for i in 0..points {
            // Replace the point with the G1 generator (1, 2).
            let at = 4 + i * 64;
            let result = with_data(&|d| {
                d[at..at + 64].fill(0);
                d[at + 31] = 1;
                d[at + 63] = 2;
            });
            assert!(result.is_err(), "{protocol}: point {i} is not checked");
        }
        for i in 0..scalars {
            let at = 4 + points * 64 + i * 32;
            let result = with_data(&|d| d[at] ^= 1);
            assert!(result.is_err(), "{protocol}: scalar {i} is not checked");
        }
        assert!(with_data(&|d| d.truncate(d.len() - 1)).is_err());
        assert!(with_data(&|d| d.push(0)).is_err());
    }
}

#[test]
fn pack_proof_rejects_a_proof_for_another_protocol_or_curve() {
    let dir = out_dir("mismatch");
    let zac = build("bn128", "groth16", &dir);
    let public = fixture("bn128", "groth16.public.json");
    let proof = dir.join("out.zacproof");
    let out = pack("bn128", "plonk", &zac, &public, &proof);
    assert!(
        stderr(&out).contains("protocol mismatch"),
        "{}",
        stderr(&out)
    );
    let out = pack("bls12-381", "groth16", &zac, &public, &proof);
    assert!(stderr(&out).contains("curve mismatch"), "{}", stderr(&out));
    assert!(!proof.exists());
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
