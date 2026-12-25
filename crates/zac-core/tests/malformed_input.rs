//! Hand-built malformed files: every one must be a typed error, never a
//! panic, an abort, or a silently misread value.

use zac_core::{
    protocols::groth16::zkey::{WtnsFile, ZkeyFile},
    types::{Curve, Protocol},
    zac_proof::{G1Bytes, G2Bytes, Groth16ProofBytes, ProofData},
    ZacError, ZacFile, ZacProofFile,
};

fn with_crc(mut body: Vec<u8>) -> Vec<u8> {
    let crc = crc32fast::hash(&body);
    body.extend_from_slice(&crc.to_le_bytes());
    body
}

fn proof_header(protocol: Protocol, public_count: u16) -> Vec<u8> {
    let mut h = b"ZAP!".to_vec();
    h.extend_from_slice(&0x0100u16.to_le_bytes());
    h.extend_from_slice(&[0; 2 + 32]); // flags, zac_hash
    h.push(protocol.to_byte());
    h.push(Curve::Bn128.to_byte());
    h.extend_from_slice(&[0; 8]); // timestamp
    h.extend_from_slice(&public_count.to_le_bytes());
    h
}

const META: &[u8] = br#"{"name":"x","version":"1","protocol":"groth16","curve":"bn128","compiler":"c","compiler_version":"1","created_at":0,"r1cs_hash":"0x0"}"#;
const IFACE: &[u8] =
    br#"{"public_inputs":[],"private_inputs":[],"outputs":[],"constraints":0,"wires":0}"#;

/// `.zac` with META + INTERFACE plus one extra index entry `(type, offset, size)`.
/// An offset of `None` points at four extra bytes placed after INTERFACE.
fn zac_with_extra(kind: u8, offset: Option<u32>, size: u32) -> Vec<u8> {
    let start = 9 + 3 * 12;
    let entries = [
        (1u8, start, META.len() as u32),
        (2, start + META.len() as u32, IFACE.len() as u32),
        (
            kind,
            offset.unwrap_or(start + (META.len() + IFACE.len()) as u32),
            size,
        ),
    ];
    let mut b = b"ZAC!".to_vec();
    b.extend_from_slice(&0x0100u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.push(entries.len() as u8);
    for (t, o, s) in entries {
        b.push(t);
        b.extend_from_slice(&o.to_le_bytes());
        b.extend_from_slice(&s.to_le_bytes());
        b.extend_from_slice(&[0; 3]);
    }
    b.extend_from_slice(META);
    b.extend_from_slice(IFACE);
    b.extend_from_slice(b"{}{}");
    with_crc(b)
}

fn rejected(bytes: &[u8], needle: &str) {
    let msg = ZacFile::parse(bytes).unwrap_err().to_string();
    assert!(msg.contains(needle), "expected '{needle}', got: {msg}");
}

#[test]
fn zac_section_layout_is_enforced() {
    // Reserved section type: the control case that must keep parsing.
    ZacFile::parse(&zac_with_extra(0xFF, None, 4)).expect("well-formed layout");

    rejected(&zac_with_extra(0xFF, Some(0), 9), "overlaps header");
    rejected(&zac_with_extra(1, None, 4), "duplicate META");
    rejected(&zac_with_extra(3, None, 4), "VKEY section present");
    rejected(&zac_with_extra(4, None, 4), "WASM section present");
}

#[test]
fn halo2_column_count_cannot_force_a_huge_allocation() {
    let mut b = proof_header(Protocol::Halo2, 0);
    b.extend_from_slice(&0u32.to_le_bytes()); // proof_len
    b.extend_from_slice(&u32::MAX.to_le_bytes()); // ncols: ~100 GB of Vec headers
    assert!(matches!(
        ZacProofFile::parse(&with_crc(b)),
        Err(ZacError::UnexpectedEof { .. })
    ));
}

#[test]
fn raw_proofs_round_trip() {
    for protocol in [Protocol::Plonk, Protocol::Fflonk] {
        let payload = br#"{"protocol":"plonk"}"#;
        let mut data = (payload.len() as u32).to_le_bytes().to_vec();
        data.extend_from_slice(payload);
        let mut signal = [0u8; 32];
        signal[0] = 12;

        let mut b = proof_header(protocol, 1);
        b.extend_from_slice(&data);
        b.extend_from_slice(&signal);
        let bytes = with_crc(b);

        let parsed = ZacProofFile::parse(&bytes).unwrap();
        assert_eq!(parsed.public_signals, vec![signal]);
        assert!(matches!(&parsed.proof, ProofData::Raw { data: d, .. } if *d == data));
        assert_eq!(parsed.to_bytes(), bytes);

        // Declared payload longer than the file.
        let mut b = proof_header(protocol, 0);
        b.extend_from_slice(&500u32.to_le_bytes());
        assert!(ZacProofFile::parse(&with_crc(b)).is_err());
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let proof = Groth16ProofBytes {
        pi_a: G1Bytes([0; 64]),
        pi_b: G2Bytes([0; 128]),
        pi_c: G1Bytes([0; 64]),
    };
    let good = ZacProofFile::new_groth16([0; 32], Curve::Bn128, 0, proof, vec![]).to_bytes();
    ZacProofFile::parse(&good).unwrap();

    let mut body = good[..good.len() - 4].to_vec();
    body.extend_from_slice(b"junk");
    let msg = ZacProofFile::parse(&with_crc(body))
        .unwrap_err()
        .to_string();
    assert!(msg.contains("trailing"), "got: {msg}");
}

#[test]
fn iden3_containers_with_bad_section_sizes_are_errors() {
    for size in [1_000u64, u64::MAX, u64::MAX - 20] {
        let mut tail = 2u32.to_le_bytes().to_vec(); // version
        tail.extend_from_slice(&1u32.to_le_bytes()); // one section
        tail.extend_from_slice(&1u32.to_le_bytes()); // type
        tail.extend_from_slice(&size.to_le_bytes());
        tail.push(0);
        assert!(WtnsFile::parse(&[b"wtns", tail.as_slice()].concat()).is_err());
        assert!(ZkeyFile::parse(&[b"zkey", tail.as_slice()].concat()).is_err());
    }
}
