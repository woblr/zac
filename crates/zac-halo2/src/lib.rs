//! Halo2 (PSE fork) integration for the ZAC file format.
//!
//! ## Workflow
//!
//! ### Circuit author (build time)
//! ```rust,ignore
//! use zac_halo2::ZacHalo2Builder;
//!
//! // After keygen:
//! let zac = ZacHalo2Builder::new("my_circuit")
//!     .params(&params)          // serialized KZG params
//!     .vk(&vk)                  // VerifyingKey
//!     .interface(interface_json) // optional — from interface.json
//!     .build()?;
//! zac.save("my_circuit.zac")?;
//! ```
//!
//! ### Prover (runtime)
//! ```rust,ignore
//! use zac_halo2::pack_proof;
//!
//! // After create_proof():
//! let zacproof = pack_proof(&zac, proof_bytes, instances)?;
//! zacproof.save("output.zacproof")?;
//! ```
//!
//! ### Verifier
//! ```rust,ignore
//! use zac_halo2::verify;
//!
//! verify::<MyCircuit>(&zac, &zacproof)?;  // Ok(()) on success
//! ```

#![forbid(unsafe_code)]

use std::{
    io::BufReader,
    time::{SystemTime, UNIX_EPOCH},
};

use halo2_proofs::{
    plonk::{verify_proof, Circuit, VerifyingKey},
    poly::{
        commitment::Params,
        kzg::{
            commitment::{KZGCommitmentScheme, ParamsKZG},
            multiopen::VerifierSHPLONK,
            strategy::SingleStrategy,
        },
    },
    transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer},
    SerdeFormat,
};
use halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2curves::ff::PrimeField;
use sha2::{Digest, Sha256};

use zac_core::{
    error::{ZacError, ZacResult},
    protocols::halo2::Halo2ProofBytes,
    types::{Curve, InterfaceSection, MetaSection, Protocol, ZacFlags},
    ZacFile, ZacProofFile,
};

// ── VKEY section binary layout ────────────────────────────────────────────────
//
// 4 bytes  : params_len  (u32_le)
// N bytes  : KZG params (serialized ParamsKZG)
// 4 bytes  : vk_len      (u32_le)
// M bytes  : VerifyingKey bytes

fn encode_vkey_section(
    params: &ParamsKZG<Bn256>,
    vk: &VerifyingKey<G1Affine>,
) -> ZacResult<Vec<u8>> {
    let mut params_buf = Vec::new();
    params
        .write(&mut params_buf)
        .map_err(|e| ZacError::PointDeserialize(format!("Halo2 params serialize: {e}")))?;

    let mut vk_buf = Vec::new();
    vk.write(&mut vk_buf, SerdeFormat::RawBytes)
        .map_err(|e| ZacError::PointDeserialize(format!("Halo2 vk serialize: {e}")))?;

    let mut out = Vec::with_capacity(8 + params_buf.len() + vk_buf.len());
    out.extend_from_slice(&(params_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&params_buf);
    out.extend_from_slice(&(vk_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&vk_buf);
    Ok(out)
}

/// Split `len (u32_le) ‖ bytes[len]` off the front of `data`.
fn split_prefixed(data: &[u8]) -> ZacResult<(&[u8], &[u8])> {
    let eof = || ZacError::UnexpectedEof { offset: data.len() };
    let (len, rest) = data.split_first_chunk::<4>().ok_or_else(eof)?;
    rest.split_at_checked(u32::from_le_bytes(*len) as usize)
        .ok_or_else(eof)
}

fn decode_vkey_section<ConcreteCircuit: Circuit<Fr>>(
    data: &[u8],
) -> ZacResult<(ParamsKZG<Bn256>, VerifyingKey<G1Affine>)> {
    let (params_bytes, rest) = split_prefixed(data)?;
    let (vk_bytes, rest) = split_prefixed(rest)?;
    if !rest.is_empty() {
        return Err(ZacError::PointDeserialize(format!(
            "{} trailing bytes in Halo2 VKEY section",
            rest.len()
        )));
    }

    // `ParamsKZG::read` computes `1 << k` from the file without a bound, and
    // `VerifyingKey::read` allocates 2^k flags per selector. Pin both k values
    // to the number of bytes actually present before calling them.
    // Params: k (u32_le) ‖ g[2^k] ‖ g_lagrange[2^k] ‖ g2 ‖ s_g2, uncompressed.
    let k = params_bytes
        .first_chunk::<4>()
        .map(|b| u32::from_le_bytes(*b))
        .ok_or(ZacError::UnexpectedEof { offset: 4 })?;
    let expected = 1usize
        .checked_shl(k)
        .and_then(|n| n.checked_mul(2 * 64))
        .and_then(|n| n.checked_add(4 + 2 * 128));
    if k > <Fr as PrimeField>::S || expected != Some(params_bytes.len()) {
        return Err(ZacError::PointDeserialize(format!(
            "params: k={k} does not match {} bytes",
            params_bytes.len()
        )));
    }
    // VK: version (u8) ‖ k (u8) ‖ …
    if vk_bytes.get(1).map(|b| u32::from(*b)) != Some(k) {
        return Err(ZacError::PointDeserialize(
            "vk: circuit size does not match the KZG params".into(),
        ));
    }

    let params = ParamsKZG::<Bn256>::read(&mut BufReader::new(params_bytes))
        .map_err(|e| ZacError::PointDeserialize(format!("params: {e}")))?;
    let vk = VerifyingKey::<G1Affine>::read::<_, ConcreteCircuit>(
        &mut BufReader::new(vk_bytes),
        SerdeFormat::RawBytes,
    )
    .map_err(|e| ZacError::PointDeserialize(format!("vk: {e}")))?;

    Ok((params, vk))
}

// ── Builder ───────────────────────────────────────────────────────────────────

/// Build a `.zac` file from Halo2 keygen artifacts.
pub struct ZacHalo2Builder {
    name: String,
    params: Option<ParamsKZG<Bn256>>,
    vk: Option<VerifyingKey<G1Affine>>,
    interface: Option<InterfaceSection>,
    compress: bool,
}

impl ZacHalo2Builder {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            params: None,
            vk: None,
            interface: None,
            compress: true,
        }
    }

    pub fn params(mut self, p: ParamsKZG<Bn256>) -> Self {
        self.params = Some(p);
        self
    }

    pub fn vk(mut self, vk: VerifyingKey<G1Affine>) -> Self {
        self.vk = Some(vk);
        self
    }

    pub fn interface(mut self, iface: InterfaceSection) -> Self {
        self.interface = Some(iface);
        self
    }

    pub fn compress(mut self, c: bool) -> Self {
        self.compress = c;
        self
    }

    pub fn build(self) -> ZacResult<ZacFile> {
        let params = self.params.ok_or_else(|| ZacError::MissingSection {
            section_type: "KZG params".into(),
        })?;
        let vk = self.vk.ok_or_else(|| ZacError::MissingSection {
            section_type: "VerifyingKey".into(),
        })?;

        let vkey_bytes = encode_vkey_section(&params, &vk)?;

        let interface = self.interface.unwrap_or_else(|| InterfaceSection {
            public_inputs: vec![],
            private_inputs: vec![],
            outputs: vec![],
            constraints: 0,
            wires: 0,
        });

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let vk_fingerprint = format!("0x{}", hex::encode(Sha256::digest(&vkey_bytes)));

        let meta = MetaSection {
            name: self.name,
            version: "1.0.0".into(),
            protocol: "halo2".into(),
            curve: "bn128".into(),
            compiler: "halo2_proofs".into(),
            compiler_version: "0.3".into(),
            created_at,
            r1cs_hash: "0x0".into(),
            author: None,
            description: None,
            wasm_url: None,
            wasm_hash: None,
            vk_fingerprint: Some(vk_fingerprint),
        };

        let mut flags: u16 = ZacFlags::HAS_VKEY;
        if self.compress {
            flags |= ZacFlags::COMPRESSED;
        }

        Ok(ZacFile {
            version_major: 1,
            version_minor: 0,
            flags,
            meta,
            interface,
            vkey_bytes,
            wasm_bytes: None,
            file_hash: [0u8; 32],
        })
    }
}

// ── Proof packing ─────────────────────────────────────────────────────────────

/// Wrap raw Halo2 proof bytes + instance columns into a `.zacproof`.
///
/// `proof_bytes` — the transcript produced by `halo2_proofs::create_proof`.
/// `instances`   — `instances[col][row]` as 32-byte LE field elements.
pub fn pack_proof(
    zac: &ZacFile,
    proof_bytes: Vec<u8>,
    instances: Vec<Vec<[u8; 32]>>,
) -> ZacResult<ZacProofFile> {
    let h2_proof = Halo2ProofBytes {
        proof: proof_bytes,
        instances,
    };

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // A parsed `.zac` knows the hash of its own bytes. Re-serializing it could
    // yield different bytes (another zstd version, unknown META fields), so only
    // do that for a freshly built ZacFile, whose hash is still zero.
    let file_hash = if zac.file_hash == [0u8; 32] {
        ZacFile::parse(&zac.to_bytes()?)?.file_hash
    } else {
        zac.file_hash
    };

    Ok(ZacProofFile::new_halo2(file_hash, timestamp, h2_proof))
}

// ── Verification ──────────────────────────────────────────────────────────────

/// Verify a Halo2 `.zacproof` against a `.zac` file.
///
/// The `ConcreteCircuit` type parameter must match the circuit used during keygen.
/// Use `circuit.without_witnesses()` to produce the circuit instance if needed.
pub fn verify<ConcreteCircuit: Circuit<Fr>>(
    zac: &ZacFile,
    proof_file: &ZacProofFile,
) -> ZacResult<()> {
    // 1. zac_hash binds the proof to this exact .zac.
    if proof_file.zac_hash != zac.file_hash {
        return Err(ZacError::HashMismatch);
    }

    // 2. Protocol / curve must match what META declares. Without this, a
    //    .zac with `protocol=groth16, curve=bn128` could be paired with a
    //    .zacproof tagged Halo2 and slip through this verifier.
    let meta_proto = zac.meta.protocol()?;
    let meta_curve = zac.meta.curve()?;
    if meta_proto != Protocol::Halo2 {
        return Err(ZacError::ProtocolMismatch {
            proof: Protocol::Halo2,
            circuit: meta_proto,
        });
    }
    if meta_curve != Curve::Bn128 {
        return Err(ZacError::CurveMismatch {
            proof: Curve::Bn128,
            circuit: meta_curve,
        });
    }
    if proof_file.protocol != Protocol::Halo2 {
        return Err(ZacError::ProtocolMismatch {
            proof: proof_file.protocol,
            circuit: Protocol::Halo2,
        });
    }
    if proof_file.curve != Curve::Bn128 {
        return Err(ZacError::CurveMismatch {
            proof: proof_file.curve,
            circuit: Curve::Bn128,
        });
    }

    // 3. The number of declared public signals must match what INTERFACE expects.
    let expected = zac.interface.public_input_count();
    let actual = proof_file.public_signal_count();
    if actual != expected {
        return Err(ZacError::InputCountMismatch {
            proof: actual,
            interface: expected,
        });
    }

    let zac_core::zac_proof::ProofData::Halo2(ref h2) = proof_file.proof else {
        return Err(ZacError::ProtocolMismatch {
            proof: proof_file.protocol,
            circuit: Protocol::Halo2,
        });
    };

    // The parser enforces this too, but a ZacProofFile can be built in memory.
    if h2.flat_instances() != proof_file.public_signals {
        return Err(ZacError::PublicSignalMismatch);
    }

    // 4. If META carries a VK fingerprint, the embedded VKEY bytes must
    //    hash to that fingerprint. Defense in depth — file_hash already
    //    binds the whole .zac, but this also flags out-of-band swaps.
    if let Some(declared) = zac.meta.vk_fingerprint.as_deref() {
        let actual = format!("0x{}", hex::encode(Sha256::digest(&zac.vkey_bytes)));
        if !declared.eq_ignore_ascii_case(&actual) {
            return Err(ZacError::PointDeserialize(format!(
                "VK fingerprint mismatch: meta={declared} actual={actual}"
            )));
        }
    }

    let (params, vk) = decode_vkey_section::<ConcreteCircuit>(&zac.vkey_bytes)?;

    // Rebuild instance columns as Fr elements.
    // `Fr::from_bytes` returns CtOption::None for non-canonical encodings (value >= modulus).
    // Reject such inputs explicitly — silently substituting Fr::zero() would let an attacker
    // swap the public output by submitting a non-canonical 32-byte representation.
    let instances: Vec<Vec<Fr>> = h2
        .instances
        .iter()
        .map(|col| {
            col.iter()
                .map(|b| {
                    Option::<Fr>::from(Fr::from_bytes(b)).ok_or_else(|| {
                        ZacError::PointDeserialize(
                            "Halo2 instance: non-canonical Fr encoding (value >= modulus)".into(),
                        )
                    })
                })
                .collect::<ZacResult<Vec<Fr>>>()
        })
        .collect::<ZacResult<Vec<Vec<Fr>>>>()?;

    let instance_refs: Vec<&[Fr]> = instances.iter().map(|c: &Vec<Fr>| c.as_slice()).collect();

    let strategy = SingleStrategy::new(&params);
    let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(h2.proof.as_slice());

    verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<Bn256>, _, _, _>(
        &params,
        &vk,
        strategy,
        &[instance_refs.as_slice()],
        &mut transcript,
    )
    .map_err(|_| ZacError::InvalidProof)
}

// ── Integration tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use halo2_proofs::{
        circuit::{Layouter, SimpleFloorPlanner, Value},
        plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Instance, Selector,
        },
        poly::{kzg::multiopen::ProverSHPLONK, Rotation},
        transcript::{Blake2bWrite, Challenge255, TranscriptWriterBuffer},
    };
    use rand::rngs::OsRng;

    // ── MulCircuit ────────────────────────────────────────────────────────────
    //
    // Proves: a * b = out  where `out` is public.
    //
    // Columns:
    //   advice[0]  = a
    //   advice[1]  = b
    //   advice[2]  = out
    //   instance[0] = public out
    //   selector    = enables the mul gate

    #[derive(Clone)]
    struct MulConfig {
        a: Column<Advice>,
        b: Column<Advice>,
        out: Column<Advice>,
        pub_out: Column<Instance>,
        sel: Selector,
    }

    #[derive(Clone, Default)]
    struct MulCircuit {
        a: Value<Fr>,
        b: Value<Fr>,
    }

    impl Circuit<Fr> for MulCircuit {
        type Config = MulConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> MulConfig {
            let a = meta.advice_column();
            let b = meta.advice_column();
            let out = meta.advice_column();
            let pub_out = meta.instance_column();
            let sel = meta.selector();

            meta.enable_equality(out);
            meta.enable_equality(pub_out);

            // Gate: sel * (a * b - out) = 0
            meta.create_gate("mul", |v| {
                let sa = v.query_advice(a, Rotation::cur());
                let sb = v.query_advice(b, Rotation::cur());
                let so = v.query_advice(out, Rotation::cur());
                let sel = v.query_selector(sel);
                vec![sel * (sa * sb - so)]
            });

            MulConfig {
                a,
                b,
                out,
                pub_out,
                sel,
            }
        }

        fn synthesize(&self, cfg: MulConfig, mut ly: impl Layouter<Fr>) -> Result<(), PlonkError> {
            let out_cell = ly.assign_region(
                || "mul",
                |mut region| {
                    cfg.sel.enable(&mut region, 0)?;

                    region.assign_advice(|| "a", cfg.a, 0, || self.a)?;
                    region.assign_advice(|| "b", cfg.b, 0, || self.b)?;

                    let out_val = self.a * self.b;
                    let cell = region.assign_advice(|| "out", cfg.out, 0, || out_val)?;
                    Ok(cell)
                },
            )?;

            // Constrain out_cell == instance[col=0][row=0]
            ly.constrain_instance(out_cell.cell(), cfg.pub_out, 0)
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Serialize ParamsKZG to bytes then deserialize — gives an independent copy.
    fn clone_params(p: &ParamsKZG<Bn256>) -> ParamsKZG<Bn256> {
        let mut buf = Vec::new();
        p.write(&mut buf).unwrap();
        ParamsKZG::<Bn256>::read(&mut std::io::BufReader::new(buf.as_slice())).unwrap()
    }

    /// Serialize VerifyingKey to bytes then deserialize — gives an independent copy.
    fn clone_vk(vk: &VerifyingKey<G1Affine>) -> VerifyingKey<G1Affine> {
        let mut buf = Vec::new();
        vk.write(&mut buf, SerdeFormat::RawBytes).unwrap();
        VerifyingKey::<G1Affine>::read::<_, MulCircuit>(
            &mut std::io::BufReader::new(buf.as_slice()),
            SerdeFormat::RawBytes,
        )
        .unwrap()
    }

    // ── Test: full ZAC round-trip ─────────────────────────────────────────────

    fn one_pub_interface() -> InterfaceSection {
        use zac_core::types::SignalDef;
        InterfaceSection {
            public_inputs: vec![SignalDef {
                name: "out".into(),
                kind: "field".into(),
                index: Some(0),
            }],
            private_inputs: vec![],
            outputs: vec![],
            constraints: 1,
            wires: 3,
        }
    }

    #[test]
    fn halo2_mul_circuit_end_to_end() {
        // Witness: a=3, b=4, out=12 (public)
        let a_val = Fr::from(3u64);
        let b_val = Fr::from(4u64);
        let out_val = Fr::from(12u64);

        let circuit = MulCircuit {
            a: Value::known(a_val),
            b: Value::known(b_val),
        };

        // k=4 → 2^4=16 rows (more than enough for a 1-row circuit)
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);

        // Key generation
        let vk = keygen_vk(&params, &circuit).expect("keygen_vk");
        let pk = keygen_pk(&params, clone_vk(&vk), &circuit).expect("keygen_pk");

        // ── Build .zac ────────────────────────────────────────────────────────
        let zac = ZacHalo2Builder::new("mul_circuit")
            .params(clone_params(&params))
            .vk(clone_vk(&vk))
            .interface(one_pub_interface())
            .compress(false) // skip compression in tests for speed
            .build()
            .expect("ZacHalo2Builder::build");

        // Serialize + re-parse so file_hash is populated
        let zac_bytes = zac.to_bytes().expect("zac.to_bytes");
        let zac_parsed = ZacFile::parse(&zac_bytes).expect("ZacFile::parse");

        // Sanity: protocol and curve metadata
        assert_eq!(zac_parsed.meta.protocol, "halo2");
        assert_eq!(zac_parsed.meta.curve, "bn128");

        // ── Prove ─────────────────────────────────────────────────────────────
        let instances: &[&[Fr]] = &[&[out_val]];

        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);

        create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<Bn256>, _, _, _, _>(
            &params,
            &pk,
            &[circuit],
            &[instances],
            OsRng,
            &mut transcript,
        )
        .expect("create_proof");

        let proof_bytes: Vec<u8> = transcript.finalize();

        // ── Pack .zacproof ────────────────────────────────────────────────────
        let out_le: [u8; 32] = out_val.to_bytes();
        let zacproof = pack_proof(
            &zac_parsed,
            proof_bytes,
            vec![vec![out_le]], // instances[col][row]
        )
        .expect("pack_proof");

        // ── Verify ────────────────────────────────────────────────────────────
        verify::<MulCircuit>(&zac_parsed, &zacproof).expect("verify");
    }

    // ── Test: tampered proof fails ────────────────────────────────────────────

    #[test]
    fn halo2_tampered_proof_fails() {
        let circuit = MulCircuit {
            a: Value::known(Fr::from(2u64)),
            b: Value::known(Fr::from(5u64)),
        };
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);
        let vk = keygen_vk(&params, &circuit).expect("keygen_vk");
        let pk = keygen_pk(&params, clone_vk(&vk), &circuit).expect("keygen_pk");

        let zac_bytes = ZacHalo2Builder::new("mul")
            .params(clone_params(&params))
            .vk(clone_vk(&vk))
            .interface(one_pub_interface())
            .compress(false)
            .build()
            .unwrap()
            .to_bytes()
            .unwrap();
        let zac = ZacFile::parse(&zac_bytes).unwrap();

        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
        let out = Fr::from(10u64);
        create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<Bn256>, _, _, _, _>(
            &params,
            &pk,
            &[circuit],
            &[&[&[out]]],
            OsRng,
            &mut transcript,
        )
        .unwrap();
        let mut proof_bytes = transcript.finalize();

        // Tamper: flip a byte in the middle of the proof
        let mid = proof_bytes.len() / 2;
        proof_bytes[mid] ^= 0xFF;

        let out_le: [u8; 32] = out.to_bytes();
        let zacproof = pack_proof(&zac, proof_bytes, vec![vec![out_le]]).unwrap();

        let result = verify::<MulCircuit>(&zac, &zacproof);
        assert!(result.is_err(), "Tampered proof must fail verification");
    }

    // ── Tests: untrusted input ────────────────────────────────────────────────

    /// A valid (.zac, .zacproof) pair proving 3 * 4 = 12.
    fn proven_mul() -> (ZacFile, ZacProofFile) {
        let circuit = MulCircuit {
            a: Value::known(Fr::from(3u64)),
            b: Value::known(Fr::from(4u64)),
        };
        let out = Fr::from(12u64);
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);
        let vk = keygen_vk(&params, &circuit).unwrap();
        let pk = keygen_pk(&params, clone_vk(&vk), &circuit).unwrap();
        let bytes = ZacHalo2Builder::new("mul")
            .params(clone_params(&params))
            .vk(vk)
            .interface(one_pub_interface())
            .build()
            .unwrap()
            .to_bytes()
            .unwrap();
        let zac = ZacFile::parse(&bytes).unwrap();
        let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
        create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<Bn256>, _, _, _, _>(
            &params,
            &pk,
            &[circuit],
            &[&[&[out]]],
            OsRng,
            &mut transcript,
        )
        .unwrap();
        let proof = pack_proof(&zac, transcript.finalize(), vec![vec![out.to_bytes()]]).unwrap();
        (zac, proof)
    }

    #[test]
    fn rejects_public_signals_that_differ_from_verified_instances() {
        let (zac, mut proof) = proven_mul();
        verify::<MulCircuit>(&zac, &proof).expect("untouched proof is valid");

        // The proof is still valid for 12, but the header now advertises 13.
        proof.public_signals[0] = Fr::from(13u64).to_bytes();
        assert!(matches!(
            verify::<MulCircuit>(&zac, &proof),
            Err(ZacError::PublicSignalMismatch)
        ));
        assert!(matches!(
            ZacProofFile::parse(&proof.to_bytes()),
            Err(ZacError::PublicSignalMismatch)
        ));
    }

    #[test]
    fn malformed_vkey_sections_are_errors_not_panics() {
        let (zac, _) = proven_mul();
        let good = zac.vkey_bytes;
        decode_vkey_section::<MulCircuit>(&good).expect("untouched section decodes");

        for len in (0..good.len()).step_by(7) {
            assert!(decode_vkey_section::<MulCircuit>(&good[..len]).is_err());
        }
        // params k = 40, 63, 64, u32::MAX: 2^k must never be allocated.
        for k in [40u32, 63, 64, u32::MAX] {
            let mut bad = good.clone();
            bad[4..8].copy_from_slice(&k.to_le_bytes());
            assert!(decode_vkey_section::<MulCircuit>(&bad).is_err());
        }
        // vk length prefix past the end of the section.
        let params_len = u32::from_le_bytes(good[..4].try_into().unwrap()) as usize;
        let mut bad = good.clone();
        bad[4 + params_len..8 + params_len].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_vkey_section::<MulCircuit>(&bad).is_err());
        // vk k = 28 would reserve 2^28 flags per selector.
        let mut bad = good;
        bad[8 + params_len + 1] = 28;
        assert!(decode_vkey_section::<MulCircuit>(&bad).is_err());
    }
}
