//! Regression coverage for the cryptographic and parser-hardening fixes.
//!
//! Each test exercises a path that previously accepted malicious or
//! malformed input. They are written against the public API only —
//! adding a new internal helper that re-introduces the bug would still
//! be caught here.

use ark_bn254::{Bn254, Fr};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, Proof, VerifyingKey};
use ark_snark::SNARK as _;
use rand::rngs::OsRng;
use zac_core::{
    types::{Curve, InterfaceSection, MetaSection, Protocol, SignalDef, ZacFlags},
    verify,
    zac_proof::{G1Bytes, G2Bytes, Groth16ProofBytes, ProofData},
    ZacError, ZacFile, ZacProofFile,
};

// ── Fixture helpers ───────────────────────────────────────────────────────────

fn dummy_meta(curve: &str) -> MetaSection {
    MetaSection {
        name: "fixture".into(),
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

fn one_input_interface() -> InterfaceSection {
    InterfaceSection {
        public_inputs: vec![SignalDef {
            name: "x".into(),
            kind: "field".into(),
            index: Some(0),
        }],
        private_inputs: vec![],
        outputs: vec![],
        constraints: 0,
        wires: 0,
    }
}

/// Produce a real BN254 Groth16 (vkey_bytes, proof, public input) tuple.
/// Uses arkworks' synthetic test circuit so the math is sound.
fn real_groth16_artifacts() -> (Vec<u8>, Groth16ProofBytes, [u8; 32]) {
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

    struct EqualCircuit {
        x: Fr,
    }
    impl ConstraintSynthesizer<Fr> for EqualCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let pub_var = cs.new_input_variable(|| Ok(self.x))?;
            let priv_var = cs.new_witness_variable(|| Ok(self.x))?;
            cs.enforce_constraint(
                ark_relations::lc!() + pub_var,
                ark_relations::lc!() + ark_relations::r1cs::Variable::One,
                ark_relations::lc!() + priv_var,
            )?;
            Ok(())
        }
    }

    let x = Fr::from(42u64);
    let mut rng = OsRng;
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(EqualCircuit { x }, &mut rng).unwrap();
    let proof = Groth16::<Bn254>::prove(&pk, EqualCircuit { x }, &mut rng).unwrap();

    let pvk = prepare_verifying_key(&vk);
    assert!(Groth16::<Bn254>::verify_proof(&pvk, &proof, &[x]).unwrap());

    let vkey_bytes = encode_bn254_vkey(&vk);
    let proof_bytes = encode_bn254_proof(&proof);

    let mut x_le = [0u8; 32];
    let bytes = x.into_bigint().to_bytes_le();
    x_le[..bytes.len()].copy_from_slice(&bytes);

    (vkey_bytes, proof_bytes, x_le)
}

fn encode_bn254_vkey(vk: &VerifyingKey<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&g1_to_64(&vk.alpha_g1));
    out.extend_from_slice(&g2_to_128(&vk.beta_g2));
    out.extend_from_slice(&g2_to_128(&vk.gamma_g2));
    out.extend_from_slice(&g2_to_128(&vk.delta_g2));
    out.extend_from_slice(&(vk.gamma_abc_g1.len() as u32).to_le_bytes());
    for ic in &vk.gamma_abc_g1 {
        out.extend_from_slice(&g1_to_64(ic));
    }
    out
}

fn encode_bn254_proof(p: &Proof<Bn254>) -> Groth16ProofBytes {
    Groth16ProofBytes {
        pi_a: G1Bytes(g1_to_64(&p.a)),
        pi_b: G2Bytes(g2_to_128(&p.b)),
        pi_c: G1Bytes(g1_to_64(&p.c)),
    }
}

fn fq_to_32_be<F: PrimeField>(f: F) -> [u8; 32] {
    let bytes = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let src = &bytes[bytes.len().saturating_sub(32)..];
    out[32 - src.len()..].copy_from_slice(src);
    out
}

fn g1_to_64(p: &ark_bn254::G1Affine) -> [u8; 64] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fq_to_32_be(*x));
    out[32..].copy_from_slice(&fq_to_32_be(*y));
    out
}

fn g2_to_128(p: &ark_bn254::G2Affine) -> [u8; 128] {
    let (x, y) = p.xy().expect("not identity");
    let mut out = [0u8; 128];
    out[..32].copy_from_slice(&fq_to_32_be(x.c0));
    out[32..64].copy_from_slice(&fq_to_32_be(x.c1));
    out[64..96].copy_from_slice(&fq_to_32_be(y.c0));
    out[96..128].copy_from_slice(&fq_to_32_be(y.c1));
    out
}

fn build_zac(vkey_bytes: Vec<u8>, interface: InterfaceSection) -> ZacFile {
    let bytes = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: dummy_meta("bn128"),
        interface,
        vkey_bytes,
        wasm_bytes: None,
        file_hash: [0u8; 32],
    }
    .to_bytes()
    .unwrap();
    ZacFile::parse(&bytes).unwrap()
}

// ── Forgery / soundness fixes ────────────────────────────────────────────────

#[test]
fn verify_rejects_off_curve_proof_a() {
    let (vkey_bytes, mut proof, x_le) = real_groth16_artifacts();
    // Tamper pi_a so the (x, y) pair is no longer on y² = x³ + 3 (BN254 G1).
    // Flipping the high byte of x almost surely breaks the curve equation.
    proof.pi_a.0[0] ^= 0x01;

    let zac = build_zac(vkey_bytes, one_input_interface());
    let zacproof = ZacProofFile::new_groth16(zac.file_hash, Curve::Bn128, 0, proof, vec![x_le]);

    let err = verify(&zac, &zacproof).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("not on curve") || msg.contains("not in prime-order subgroup"),
        "expected on-curve / subgroup rejection, got: {msg}",
    );
}

#[test]
fn verify_rejects_non_canonical_public_input() {
    let (vkey_bytes, proof, _x_le) = real_groth16_artifacts();
    // [0xFF; 32] interpreted as LE is 2^256 - 1, which is >= Fr modulus.
    // Pre-fix, `Fr::from_le_bytes_mod_order` would silently reduce mod p
    // and the verifier might accept a value the prover never claimed.
    let non_canonical = [0xFFu8; 32];

    let zac = build_zac(vkey_bytes, one_input_interface());
    let zacproof =
        ZacProofFile::new_groth16(zac.file_hash, Curve::Bn128, 0, proof, vec![non_canonical]);

    let err = verify(&zac, &zacproof).unwrap_err();
    assert!(
        matches!(err, ZacError::PointDeserialize(ref m) if m.contains("non-canonical")),
        "expected non-canonical Fr rejection, got: {err}",
    );
}

#[test]
fn verify_rejects_identity_proof_point() {
    let (vkey_bytes, mut proof, x_le) = real_groth16_artifacts();
    // (0, 0) is not the encoding the format uses for the identity, but it
    // is the input pattern attackers reach for. is_on_curve already fails
    // here; is_zero adds defense in depth.
    proof.pi_c.0 = [0u8; 64];

    let zac = build_zac(vkey_bytes, one_input_interface());
    let zacproof = ZacProofFile::new_groth16(zac.file_hash, Curve::Bn128, 0, proof, vec![x_le]);

    assert!(verify(&zac, &zacproof).is_err());
}

#[test]
fn verify_rejects_non_canonical_point_coordinate() {
    let (vkey_bytes, mut proof, x_le) = real_groth16_artifacts();
    // y + q encodes the same point as y. BN254's q leaves room for it in 32
    // bytes, so accepting it would make every proof malleable.
    let q = ark_bn254::Fq::MODULUS.to_bytes_be();
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = proof.pi_a.0[32 + i] as u16 + q[i] as u16 + carry;
        proof.pi_a.0[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "y + q must fit in 32 bytes");

    let zac = build_zac(vkey_bytes, one_input_interface());
    let zacproof = ZacProofFile::new_groth16(zac.file_hash, Curve::Bn128, 0, proof, vec![x_le]);
    let msg = verify(&zac, &zacproof).unwrap_err().to_string();
    assert!(msg.contains("non-canonical"), "got: {msg}");
}

// ── Parser hardening fixes ────────────────────────────────────────────────────

#[test]
fn proof_parser_rejects_reserved_flag_bits() {
    let mut bytes = ZacProofFile::new_groth16(
        [0u8; 32],
        Curve::Bn128,
        0,
        Groth16ProofBytes {
            pi_a: G1Bytes([0u8; 64]),
            pi_b: G2Bytes([0u8; 128]),
            pi_c: G1Bytes([0u8; 64]),
        },
        vec![],
    )
    .to_bytes();
    // Flip a reserved flag bit and recompute CRC32 (mimicking an attacker
    // who controls the file). Pre-fix, the verifier ignored these bits.
    bytes[6] = 0x01;
    let crc_off = bytes.len() - 4;
    let new_crc = crc32fast_hash(&bytes[..crc_off]);
    bytes[crc_off..].copy_from_slice(&new_crc.to_le_bytes());

    let err = ZacProofFile::parse(&bytes).unwrap_err();
    assert!(
        matches!(err, ZacError::PointDeserialize(ref m) if m.contains("reserved flags")),
        "expected reserved-flag rejection, got: {err}",
    );
}

#[test]
fn proof_parser_rejects_oversized_public_count() {
    // Construct a .zacproof header where `public_count` claims more
    // signals than `MAX_PUBLIC_SIGNALS`. Truncated body — we only need
    // to fail at the bound check, not parse further.
    let mut bytes = vec![0u8; 56];
    bytes[0..4].copy_from_slice(b"ZAP!");
    bytes[4..6].copy_from_slice(&0x0100u16.to_le_bytes()); // v1.0
    bytes[6..8].copy_from_slice(&0u16.to_le_bytes()); // flags = 0
    bytes[8..40].copy_from_slice(&[0u8; 32]); // zac_hash
    bytes[40] = 0x01; // protocol = Groth16
    bytes[41] = 0x01; // curve = BN128
    bytes[42..50].copy_from_slice(&0u64.to_le_bytes()); // timestamp
    bytes[50..52].copy_from_slice(&u16::MAX.to_le_bytes()); // public_count = 65535 (> 4096)
                                                            // CRC32 must be valid for the parser to reach the public_count check.
    let crc = crc32fast_hash(&bytes[..bytes.len() - 4]);
    let len = bytes.len();
    bytes[len - 4..].copy_from_slice(&crc.to_le_bytes());

    let err = ZacProofFile::parse(&bytes).unwrap_err();
    assert!(
        matches!(err, ZacError::PointDeserialize(ref m) if m.contains("public_count")),
        "expected public_count cap rejection, got: {err}",
    );
}

#[test]
fn proof_parser_rejects_unknown_curve_byte() {
    let mut bytes = ZacProofFile::new_groth16(
        [0u8; 32],
        Curve::Bn128,
        0,
        Groth16ProofBytes {
            pi_a: G1Bytes([0u8; 64]),
            pi_b: G2Bytes([0u8; 128]),
            pi_c: G1Bytes([0u8; 64]),
        },
        vec![],
    )
    .to_bytes();
    // Curve byte at offset 41 — set to 0xEE (no defined value).
    bytes[41] = 0xEE;
    let crc_off = bytes.len() - 4;
    let new_crc = crc32fast_hash(&bytes[..crc_off]);
    bytes[crc_off..].copy_from_slice(&new_crc.to_le_bytes());

    let err = ZacProofFile::parse(&bytes).unwrap_err();
    assert!(matches!(err, ZacError::UnknownCurve(0xEE)));
}

#[test]
fn parser_rejects_old_zero_magic() {
    // Pre-v1.0 the magic bytes were ZAC\0 / ZAP\0. The reference parser
    // now expects ZAC! / ZAP!. A producer stuck on the old form should
    // be rejected outright, not silently parsed under v1.0 semantics.
    let mut bytes = ZacProofFile::new_groth16(
        [0u8; 32],
        Curve::Bn128,
        0,
        Groth16ProofBytes {
            pi_a: G1Bytes([0u8; 64]),
            pi_b: G2Bytes([0u8; 128]),
            pi_c: G1Bytes([0u8; 64]),
        },
        vec![],
    )
    .to_bytes();
    bytes[3] = 0x00; // "ZAP\0" instead of "ZAP!"
    let crc_off = bytes.len() - 4;
    let new_crc = crc32fast_hash(&bytes[..crc_off]);
    bytes[crc_off..].copy_from_slice(&new_crc.to_le_bytes());

    let err = ZacProofFile::parse(&bytes).unwrap_err();
    assert!(matches!(err, ZacError::InvalidMagic));
}

// ── Local CRC helper (avoid pulling crc32fast into [dev-dependencies]) ───────

fn crc32fast_hash(bytes: &[u8]) -> u32 {
    // Inline IEEE 802.3 CRC-32, table-driven.
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ── ProofData curve dispatch ─────────────────────────────────────────────────

#[test]
fn proof_data_rejects_unsupported_curve() {
    // Build a minimal .zacproof body claiming Groth16 / Bls12_377 (curve 0x03),
    // a combination the format does not define. Encoding the magic + header
    // around `ProofData::parse` would surface as `PointDeserialize`.
    let payload = [0u8; 256];
    let err = ProofData::parse(Protocol::Groth16, Curve::Bls12_377, &payload, 0).unwrap_err();
    assert!(
        matches!(err, ZacError::PointDeserialize(ref m) if m.contains("not implemented")),
        "expected unsupported-curve rejection, got: {err}",
    );
}
