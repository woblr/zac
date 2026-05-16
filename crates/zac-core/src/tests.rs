use crate::{
    types::{Curve, InterfaceSection, MetaSection, Protocol, SignalDef, ZacFlags},
    verify,
    zac_file::ZacFile,
    zac_proof::{G1Bytes, G2Bytes, Groth16ProofBytes, ProofData, ZacProofFile},
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn sample_meta() -> MetaSection {
    MetaSection {
        name: "test_circuit".into(),
        version: "1.0.0".into(),
        protocol: "groth16".into(),
        curve: "bn128".into(),
        compiler: "circom".into(),
        compiler_version: "2.1.6".into(),
        created_at: 1_735_689_600,
        r1cs_hash: "0xdeadbeef".into(),
        author: Some("test".into()),
        description: None,
        wasm_url: None,
        wasm_hash: None,
        vk_fingerprint: None,
    }
}

fn sample_interface() -> InterfaceSection {
    InterfaceSection {
        public_inputs: vec![
            SignalDef {
                name: "min_age".into(),
                kind: "uint32".into(),
                index: Some(0),
            },
            SignalDef {
                name: "merkle_root".into(),
                kind: "bytes32".into(),
                index: Some(1),
            },
        ],
        private_inputs: vec![
            SignalDef {
                name: "age".into(),
                kind: "uint32".into(),
                index: None,
            },
            SignalDef {
                name: "secret".into(),
                kind: "bytes32".into(),
                index: None,
            },
        ],
        outputs: vec![],
        constraints: 12_483,
        wires: 12_500,
    }
}

/// Minimal but valid Groth16/BN254 vkey binary (§1.5):
/// alpha_g1 (64) + beta_g2 (128) + gamma_g2 (128) + delta_g2 (128) +
/// ic_length=3 (4) + ic[0..2] (3 × 64) = 644 bytes
fn dummy_vkey(n_ic: usize) -> Vec<u8> {
    let mut v = vec![0u8; 64 + 128 + 128 + 128 + 4 + n_ic * 64];
    // write ic_length
    let ic_offset = 64 + 128 + 128 + 128;
    v[ic_offset..ic_offset + 4].copy_from_slice(&(n_ic as u32).to_le_bytes());
    v
}

fn dummy_proof() -> Groth16ProofBytes {
    Groth16ProofBytes {
        pi_a: G1Bytes([1u8; 64]),
        pi_b: G2Bytes([2u8; 128]),
        pi_c: G1Bytes([3u8; 64]),
    }
}

// ── ZacFile round-trip ────────────────────────────────────────────────────────

#[test]
fn zac_roundtrip_uncompressed() {
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY | ZacFlags::HAS_WASM,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(3),
        wasm_bytes: Some(b"fake wasm bytes".to_vec()),
        file_hash: [0u8; 32],
    };

    let bytes = zac.to_bytes().expect("serialize");
    let parsed = ZacFile::parse(&bytes).expect("parse");

    assert_eq!(parsed.version_major, 1);
    assert_eq!(parsed.version_minor, 0);
    assert_eq!(parsed.meta.name, "test_circuit");
    assert_eq!(parsed.meta.protocol, "groth16");
    assert_eq!(parsed.meta.curve, "bn128");
    assert_eq!(parsed.interface.public_inputs.len(), 2);
    assert_eq!(parsed.interface.private_inputs.len(), 2);
    assert_eq!(parsed.interface.constraints, 12_483);
    assert_eq!(parsed.vkey_bytes.len(), dummy_vkey(3).len());
    assert_eq!(
        parsed.wasm_bytes.as_deref(),
        Some(b"fake wasm bytes".as_ref())
    );
    // file_hash is SHA-256 of file body — just verify it's non-zero
    assert_ne!(parsed.file_hash, [0u8; 32]);
}

#[test]
fn zac_roundtrip_compressed() {
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY | ZacFlags::COMPRESSED,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(2),
        wasm_bytes: None,
        file_hash: [0u8; 32],
    };

    let bytes = zac.to_bytes().expect("serialize compressed");
    let parsed = ZacFile::parse(&bytes).expect("parse compressed");

    assert_eq!(parsed.meta.name, "test_circuit");
    assert_eq!(parsed.vkey_bytes.len(), dummy_vkey(2).len());
    assert!(parsed.wasm_bytes.is_none());
}

#[test]
fn zac_magic_check() {
    let mut bytes = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(1),
        wasm_bytes: None,
        file_hash: [0u8; 32],
    }
    .to_bytes()
    .unwrap();

    // Corrupt magic
    bytes[0] = 0xFF;
    assert!(ZacFile::parse(&bytes).is_err());
}

#[test]
fn zac_checksum_detects_corruption() {
    let mut bytes = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(1),
        wasm_bytes: None,
        file_hash: [0u8; 32],
    }
    .to_bytes()
    .unwrap();

    // Flip a byte in the middle
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    assert!(ZacFile::parse(&bytes).is_err());
}

// ── ZacProofFile round-trip ───────────────────────────────────────────────────

#[test]
fn zacproof_roundtrip_groth16() {
    let zac_hash = [0xABu8; 32];
    let public_signals: Vec<[u8; 32]> = vec![[18u8; 32], [0xDEu8; 32]];

    let pf = ZacProofFile::new_groth16(
        zac_hash,
        Curve::Bn128,
        1_735_689_600,
        dummy_proof(),
        public_signals.clone(),
    );

    let bytes = pf.to_bytes();
    let parsed = ZacProofFile::parse(&bytes).expect("parse proof");

    assert_eq!(parsed.zac_hash, zac_hash);
    assert_eq!(parsed.protocol, Protocol::Groth16);
    assert_eq!(parsed.curve, Curve::Bn128);
    assert_eq!(parsed.timestamp, 1_735_689_600);
    assert_eq!(parsed.public_signals, public_signals);

    let ProofData::Groth16(ref g) = parsed.proof else {
        panic!("wrong variant")
    };
    assert_eq!(g.pi_a.0, [1u8; 64]);
    assert_eq!(g.pi_b.0, [2u8; 128]);
    assert_eq!(g.pi_c.0, [3u8; 64]);
}

#[test]
fn zacproof_magic_check() {
    let mut bytes =
        ZacProofFile::new_groth16([0u8; 32], Curve::Bn128, 0, dummy_proof(), vec![]).to_bytes();

    bytes[0] = 0xFF;
    assert!(ZacProofFile::parse(&bytes).is_err());
}

#[test]
fn zacproof_checksum_detects_corruption() {
    let mut bytes =
        ZacProofFile::new_groth16([0u8; 32], Curve::Bn128, 0, dummy_proof(), vec![]).to_bytes();

    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    assert!(ZacProofFile::parse(&bytes).is_err());
}

// ── Verify — error path (hash mismatch) ──────────────────────────────────────

#[test]
fn verify_rejects_hash_mismatch() {
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(3),
        wasm_bytes: None,
        file_hash: [0u8; 32],
    };
    // Serialize to get the real file_hash
    let bytes = zac.to_bytes().unwrap();
    let zac = ZacFile::parse(&bytes).unwrap();

    // Build proof with wrong zac_hash
    let proof = ZacProofFile::new_groth16(
        [0xFFu8; 32], // ← wrong hash
        Curve::Bn128,
        0,
        dummy_proof(),
        vec![[0u8; 32], [0u8; 32]],
    );

    let err = verify(&zac, &proof).unwrap_err();
    assert!(matches!(err, crate::ZacError::HashMismatch));
}

#[test]
fn verify_rejects_input_count_mismatch() {
    let zac = ZacFile {
        version_major: 1,
        version_minor: 0,
        flags: ZacFlags::HAS_VKEY,
        meta: sample_meta(),
        interface: sample_interface(),
        vkey_bytes: dummy_vkey(3),
        wasm_bytes: None,
        file_hash: [0u8; 32],
    };
    let bytes = zac.to_bytes().unwrap();
    let zac = ZacFile::parse(&bytes).unwrap();

    // interface has 2 public inputs, proof has 1
    let proof = ZacProofFile::new_groth16(
        zac.file_hash,
        Curve::Bn128,
        0,
        dummy_proof(),
        vec![[0u8; 32]], // ← only 1 signal, interface expects 2
    );

    let err = verify(&zac, &proof).unwrap_err();
    assert!(matches!(err, crate::ZacError::InputCountMismatch { .. }));
}
