//! End-to-end Groth16 round-trip on both curves without depending on
//! snarkjs/circom fixtures: keygen → prove → serialize → parse → verify.
//!
//! These tests exercise the full happy path the previous suite did not
//! cover. Combined with `forgery_vectors.rs` they catch regressions in
//! both the cryptographic checks and the binary format.

use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
};
use ark_snark::SNARK as _;
use rand::rngs::OsRng;
use zac_core::{
    types::{Curve, InterfaceSection, MetaSection, SignalDef, ZacFlags},
    verify,
    zac_proof::{
        G1Bytes, G1BytesBls, G2Bytes, G2BytesBls, Groth16ProofBytes, Groth16ProofBytesBls12381,
    },
    ZacFile, ZacProofFile,
};

// One-public-input circuit:  pub x == priv x.
struct EqualCircuit<F: PrimeField> {
    x: F,
}
impl<F: PrimeField> ConstraintSynthesizer<F> for EqualCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let p = cs.new_input_variable(|| Ok(self.x))?;
        let w = cs.new_witness_variable(|| Ok(self.x))?;
        cs.enforce_constraint(lc!() + p, lc!() + Variable::One, lc!() + w)?;
        Ok(())
    }
}

fn one_input_interface() -> InterfaceSection {
    InterfaceSection {
        public_inputs: vec![SignalDef {
            name: "x".into(),
            kind: "field".into(),
            index: Some(0),
        }],
        private_inputs: vec![],
        outputs: vec![],
        constraints: 1,
        wires: 3,
    }
}

fn meta(curve: &str) -> MetaSection {
    MetaSection {
        name: "rt".into(),
        version: "1.0.0".into(),
        protocol: "groth16".into(),
        curve: curve.into(),
        compiler: "test".into(),
        compiler_version: "0.0".into(),
        created_at: 0,
        r1cs_hash: "0x0".into(),
        author: None,
        description: None,
        wasm_url: None,
        wasm_hash: None,
        vk_fingerprint: None,
    }
}

fn fq_be<F: PrimeField, const N: usize>(f: F) -> [u8; N] {
    let bytes = f.into_bigint().to_bytes_be();
    let mut out = [0u8; N];
    let src = &bytes[bytes.len().saturating_sub(N)..];
    out[N - src.len()..].copy_from_slice(src);
    out
}

fn fr_le<F: PrimeField>(f: F) -> [u8; 32] {
    let bytes = f.into_bigint().to_bytes_le();
    let mut out = [0u8; 32];
    let n = bytes.len().min(32);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

// ── BN254 round-trip ──────────────────────────────────────────────────────────

#[test]
fn groth16_bn254_roundtrip() {
    use ark_bn254::{Bn254, Fr};

    let x = Fr::from(7u64);
    let mut rng = OsRng;
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(EqualCircuit { x }, &mut rng).unwrap();
    let proof = Groth16::<Bn254>::prove(&pk, EqualCircuit { x }, &mut rng).unwrap();

    // Encode VK to ZAC binary layout (BN254: 64-byte G1, 128-byte G2)
    let vkey_bytes = encode_bn254_vk(&vk);

    let zac_file = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: meta("bn128"),
        interface: one_input_interface(),
        vkey_bytes,
        wasm_bytes: None,
        file_hash: [0u8; 32],
    };
    let bytes = zac_file.to_bytes().unwrap();
    let parsed = ZacFile::parse(&bytes).unwrap();

    let proof_bytes = encode_bn254_proof(&proof);
    let zacproof = ZacProofFile::new_groth16(
        parsed.file_hash,
        Curve::Bn128,
        0,
        proof_bytes,
        vec![fr_le(x)],
    );

    verify(&parsed, &zacproof).expect("BN254 roundtrip verify");

    // Negative: tamper a public signal to a different (still canonical) value.
    let bad = ZacProofFile::new_groth16(
        parsed.file_hash,
        Curve::Bn128,
        0,
        encode_bn254_proof(&proof),
        vec![fr_le(Fr::from(8u64))],
    );
    assert!(
        verify(&parsed, &bad).is_err(),
        "wrong public input must fail"
    );
}

fn encode_bn254_vk(vk: &VerifyingKey<ark_bn254::Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&g1_64(&vk.alpha_g1));
    out.extend_from_slice(&g2_128(&vk.beta_g2));
    out.extend_from_slice(&g2_128(&vk.gamma_g2));
    out.extend_from_slice(&g2_128(&vk.delta_g2));
    out.extend_from_slice(&(vk.gamma_abc_g1.len() as u32).to_le_bytes());
    for ic in &vk.gamma_abc_g1 {
        out.extend_from_slice(&g1_64(ic));
    }
    out
}

fn encode_bn254_proof(p: &Proof<ark_bn254::Bn254>) -> Groth16ProofBytes {
    Groth16ProofBytes {
        pi_a: G1Bytes(g1_64(&p.a)),
        pi_b: G2Bytes(g2_128(&p.b)),
        pi_c: G1Bytes(g1_64(&p.c)),
    }
}

fn g1_64(p: &ark_bn254::G1Affine) -> [u8; 64] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fq_be::<_, 32>(*x));
    out[32..].copy_from_slice(&fq_be::<_, 32>(*y));
    out
}

fn g2_128(p: &ark_bn254::G2Affine) -> [u8; 128] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 128];
    out[..32].copy_from_slice(&fq_be::<_, 32>(x.c0));
    out[32..64].copy_from_slice(&fq_be::<_, 32>(x.c1));
    out[64..96].copy_from_slice(&fq_be::<_, 32>(y.c0));
    out[96..128].copy_from_slice(&fq_be::<_, 32>(y.c1));
    out
}

// ── BLS12-381 round-trip ──────────────────────────────────────────────────────

#[test]
fn groth16_bls12_381_roundtrip() {
    use ark_bls12_381::{Bls12_381, Fr};

    let x = Fr::from(9u64);
    let mut rng = OsRng;
    let (pk, vk) =
        Groth16::<Bls12_381>::circuit_specific_setup(EqualCircuit { x }, &mut rng).unwrap();
    let proof = Groth16::<Bls12_381>::prove(&pk, EqualCircuit { x }, &mut rng).unwrap();

    let vkey_bytes = encode_bls12_381_vk(&vk);
    let zac_file = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: meta("bls12_381"),
        interface: one_input_interface(),
        vkey_bytes,
        wasm_bytes: None,
        file_hash: [0u8; 32],
    };
    let bytes = zac_file.to_bytes().unwrap();
    let parsed = ZacFile::parse(&bytes).unwrap();

    let proof_bytes = encode_bls12_381_proof(&proof);
    let zacproof = ZacProofFile::new_groth16_bls(parsed.file_hash, 0, proof_bytes, vec![fr_le(x)]);

    verify(&parsed, &zacproof).expect("BLS12-381 roundtrip verify");
}

fn encode_bls12_381_vk(vk: &VerifyingKey<ark_bls12_381::Bls12_381>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&g1_96(&vk.alpha_g1));
    out.extend_from_slice(&g2_192(&vk.beta_g2));
    out.extend_from_slice(&g2_192(&vk.gamma_g2));
    out.extend_from_slice(&g2_192(&vk.delta_g2));
    out.extend_from_slice(&(vk.gamma_abc_g1.len() as u32).to_le_bytes());
    for ic in &vk.gamma_abc_g1 {
        out.extend_from_slice(&g1_96(ic));
    }
    out
}

fn encode_bls12_381_proof(p: &Proof<ark_bls12_381::Bls12_381>) -> Groth16ProofBytesBls12381 {
    Groth16ProofBytesBls12381 {
        pi_a: G1BytesBls(g1_96(&p.a)),
        pi_b: G2BytesBls(g2_192(&p.b)),
        pi_c: G1BytesBls(g1_96(&p.c)),
    }
}

fn g1_96(p: &ark_bls12_381::G1Affine) -> [u8; 96] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 96];
    out[..48].copy_from_slice(&fq_be::<_, 48>(*x));
    out[48..].copy_from_slice(&fq_be::<_, 48>(*y));
    out
}

fn g2_192(p: &ark_bls12_381::G2Affine) -> [u8; 192] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 192];
    out[..48].copy_from_slice(&fq_be::<_, 48>(x.c0));
    out[48..96].copy_from_slice(&fq_be::<_, 48>(x.c1));
    out[96..144].copy_from_slice(&fq_be::<_, 48>(y.c0));
    out[144..192].copy_from_slice(&fq_be::<_, 48>(y.c1));
    out
}
