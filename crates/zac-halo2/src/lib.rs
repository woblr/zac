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
//!     .params(&params)          // KZG setup; only its verifier part is stored
//!     .vk(vk)                   // VerifyingKey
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
    borrow::Borrow,
    time::{SystemTime, UNIX_EPOCH},
};

use halo2_proofs::{
    plonk::{verify_proof, Circuit, ConstraintSystem, VerifyingKey},
    poly::{
        commitment::{Params, ParamsProver},
        kzg::{
            commitment::{KZGCommitmentScheme, ParamsKZG},
            multiopen::VerifierSHPLONK,
            strategy::SingleStrategy,
        },
    },
    transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer},
    SerdeFormat,
};
use halo2curves::{
    bn256::{Bn256, Fr, G1Affine, G2Affine, G2},
    ff::PrimeField,
    group::{cofactor::CofactorGroup, prime::PrimeCurveAffine},
    serde::SerdeObject,
};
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
// N bytes  : KZG verifier params, or a full ParamsKZG in early files
// 4 bytes  : vk_len      (u32_le)
// M bytes  : VerifyingKey bytes
//
// A SHPLONK verifier reads four values from the KZG setup, so only those are
// stored. The full setup holds 2^(k+1) points and is only needed for proving.
//
// KZG verifier params, uncompressed points in halo2 RawBytes form:
//   k (u32_le) ‖ g[0] (64) ‖ g2 (128) ‖ s_g2 (128)

const G1_SIZE: usize = 64;
const G2_SIZE: usize = 128;

/// Size of the KZG verifier params. A full ParamsKZG is never this small: with
/// k = 0 it already takes 388 bytes.
pub const VERIFIER_PARAMS_SIZE: usize = 4 + G1_SIZE + 2 * G2_SIZE;

fn encode_verifier_params(params: &ParamsKZG<Bn256>) -> Vec<u8> {
    let mut out = Vec::with_capacity(VERIFIER_PARAMS_SIZE);
    out.extend_from_slice(&params.k().to_le_bytes());
    out.extend(params.get_g()[0].to_raw_bytes());
    out.extend(params.g2().to_raw_bytes());
    out.extend(params.s_g2().to_raw_bytes());
    out
}

/// Decode KZG params that are good for verification only.
///
/// Accepts the verifier params and the full ParamsKZG that early files hold. The result
/// has `g = [g[0]]` and no Lagrange basis, so it must not leave this crate:
/// committing with it would panic.
fn decode_verifier_params(data: &[u8]) -> ZacResult<ParamsKZG<Bn256>> {
    let bad = |what: String| ZacError::PointDeserialize(format!("params: {what}"));
    let (k, points) = data
        .split_first_chunk::<4>()
        .ok_or(ZacError::UnexpectedEof { offset: data.len() })?;
    let k = u32::from_le_bytes(*k);
    if k > Fr::S {
        return Err(bad(format!("k={k} is larger than {}", Fr::S)));
    }
    let full_size = 4 + (2usize << k) * G1_SIZE + 2 * G2_SIZE;
    if data.len() != VERIFIER_PARAMS_SIZE && data.len() != full_size {
        return Err(bad(format!("k={k} does not match {} bytes", data.len())));
    }
    let g = &points[..G1_SIZE];
    let g2s = &points[points.len() - 2 * G2_SIZE..];

    // `ParamsKZG` has no public constructor. Read a one-point setup (k = 0, where
    // g and g_lagrange are both [g[0]]), then give it the real circuit size.
    let one_point = [&0u32.to_le_bytes()[..], g, g, g2s].concat();
    let one_point =
        ParamsKZG::<Bn256>::read(&mut one_point.as_slice()).map_err(|e| bad(e.to_string()))?;
    let (g, g2, s_g2) = (one_point.get_g()[0], one_point.g2(), one_point.s_g2());

    // `read` checks that points are on the curve. G1 has prime order, G2 does not.
    let good_g2 =
        |p: G2Affine| !bool::from(p.is_identity()) && bool::from(G2::from(p).is_torsion_free());
    if bool::from(g.is_identity()) || !good_g2(g2) || !good_g2(s_g2) {
        return Err(bad("identity or low-order point".into()));
    }
    Ok(one_point.from_parts(k, vec![g], Some(vec![]), g2, s_g2))
}

fn encode_vkey_section(params: &[u8], vk: &VerifyingKey<G1Affine>) -> ZacResult<Vec<u8>> {
    let mut vk_buf = Vec::new();
    vk.write(&mut vk_buf, SerdeFormat::RawBytes)
        .map_err(|e| ZacError::PointDeserialize(format!("Halo2 vk serialize: {e}")))?;
    if params[..4] != u32::from(vk_buf[1]).to_le_bytes() {
        return Err(ZacError::PointDeserialize(
            "vk: circuit size does not match the KZG params".into(),
        ));
    }

    let mut out = Vec::with_capacity(8 + params.len() + vk_buf.len());
    out.extend_from_slice(&(params.len() as u32).to_le_bytes());
    out.extend_from_slice(params);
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

    let params = decode_verifier_params(params_bytes)?;
    check_vk_size::<ConcreteCircuit>(vk_bytes, params.k())?;
    let mut unread = vk_bytes;
    let vk =
        VerifyingKey::<G1Affine>::read::<_, ConcreteCircuit>(&mut unread, SerdeFormat::RawBytes)
            .map_err(|e| ZacError::PointDeserialize(format!("vk: {e}")))?;
    // halo2 takes the number of commitments from the file and later indexes them
    // by the circuit's fixed columns, so a short list would panic in verify_proof.
    if !unread.is_empty() || vk.fixed_commitments().len() != vk.cs().num_fixed_columns() {
        return Err(ZacError::PointDeserialize(
            "vk: does not have the shape of this circuit".into(),
        ));
    }

    Ok((params, vk))
}

/// Reject a VK whose `k` would make `VerifyingKey::read` panic or allocate far
/// more than the file holds.
fn check_vk_size<ConcreteCircuit: Circuit<Fr>>(vk_bytes: &[u8], k: u32) -> ZacResult<()> {
    let bad = |what: &str| Err(ZacError::PointDeserialize(format!("vk: {what}")));
    // version (u8) ‖ k (u8) ‖ compress_selectors (u8) ‖ …
    let Some(&[_, vk_k, compress_selectors]) = vk_bytes.first_chunk::<3>() else {
        return bad("truncated");
    };
    if u32::from(vk_k) != k {
        return bad("circuit size does not match the KZG params");
    }

    let mut cs = ConstraintSystem::default();
    ConcreteCircuit::configure(&mut cs);

    // halo2 asserts that the extended domain, n * (degree - 1) rounded up to a
    // power of two, fits the 2-adicity of Fr.
    let extension = (cs.degree() as u64 - 1).next_power_of_two().ilog2();
    if k + extension > Fr::S {
        return bad("circuit size is too large for its degree");
    }
    // It then allocates 2^k flags per selector, which are stored 8 to a byte.
    let selector_bytes = cs.num_selectors().saturating_mul((1usize << k).div_ceil(8));
    if compress_selectors != 0 && selector_bytes > vk_bytes.len() {
        return bad("truncated selectors");
    }
    Ok(())
}

// ── Builder ───────────────────────────────────────────────────────────────────

/// Build a `.zac` file from Halo2 keygen artifacts.
pub struct ZacHalo2Builder {
    name: String,
    params: Option<Vec<u8>>,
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

    /// The KZG setup used for keygen, by value or by reference. Only the
    /// [`VERIFIER_PARAMS_SIZE`] bytes a verifier needs go into the `.zac`.
    pub fn params(mut self, p: impl Borrow<ParamsKZG<Bn256>>) -> Self {
        self.params = Some(encode_verifier_params(p.borrow()));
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
    let mut unread = h2.proof.as_slice();
    let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut unread);

    verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<Bn256>, _, _, _>(
        &params,
        &vk,
        strategy,
        &[instance_refs.as_slice()],
        &mut transcript,
    )
    .map_err(|_| ZacError::InvalidProof)?;

    // The transcript stops reading once it has what it needs.
    if !unread.is_empty() {
        return Err(ZacError::PointDeserialize(format!(
            "{} trailing bytes in Halo2 proof",
            unread.len()
        )));
    }
    Ok(())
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
    use halo2curves::{bn256::Fq2, ff::Field, CurveAffine};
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
            .params(&params)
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
            .params(&params)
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
        proven_mul_with(|_, _| {})
    }

    /// Like [`proven_mul`], with a change to the `.zac` before it is serialized.
    fn proven_mul_with(
        edit: impl FnOnce(&mut ZacFile, &ParamsKZG<Bn256>),
    ) -> (ZacFile, ZacProofFile) {
        let circuit = MulCircuit {
            a: Value::known(Fr::from(3u64)),
            b: Value::known(Fr::from(4u64)),
        };
        let out = Fr::from(12u64);
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);
        let vk = keygen_vk(&params, &circuit).unwrap();
        let pk = keygen_pk(&params, clone_vk(&vk), &circuit).unwrap();
        let mut zac = ZacHalo2Builder::new("mul")
            .params(&params)
            .vk(vk)
            .interface(one_pub_interface())
            .build()
            .unwrap();
        edit(&mut zac, &params);
        let zac = ZacFile::parse(&zac.to_bytes().unwrap()).unwrap();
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
        // Params and vk that agree on k: 27 would reserve 2^27 flags per selector,
        // 28 would trip an assertion on the extended domain inside halo2.
        for k in [27u8, 28] {
            let mut bad = good.clone();
            bad[4] = k;
            assert!(decode_vkey_section::<MulCircuit>(&bad).is_err());
            bad[8 + params_len + 1] = k;
            assert!(decode_vkey_section::<MulCircuit>(&bad).is_err());
            // Same without compressed selectors, which skips the flag check.
            bad[8 + params_len + 2] = 0;
            let _ = decode_vkey_section::<MulCircuit>(&bad);
        }
    }

    #[test]
    fn vk_with_another_number_of_fixed_columns_is_an_error() {
        let (zac, _) = proven_mul();
        let vk = 8 + VERIFIER_PARAMS_SIZE;
        // version ‖ k ‖ compress_selectors ‖ count (u32_le) ‖ commitments
        let count = vk + 3;
        assert_eq!(zac.vkey_bytes[count..count + 4], 1u32.to_le_bytes());
        let first = count + 4..count + 4 + G1_SIZE;

        let mut fewer = zac.vkey_bytes.clone();
        fewer.drain(first.clone());
        fewer[count] = 0;
        let mut more = zac.vkey_bytes.clone();
        more.splice(first.start..first.start, zac.vkey_bytes[first].to_vec());
        more[count] = 2;
        let mut trailing = zac.vkey_bytes.clone();
        trailing.push(0);

        for mut section in [fewer, more, trailing] {
            let vk_len = (section.len() - vk) as u32;
            section[vk - 4..vk].copy_from_slice(&vk_len.to_le_bytes());
            let err = decode_vkey_section::<MulCircuit>(&section).unwrap_err();
            assert!(err.to_string().contains("shape of this circuit"), "{err}");
        }
    }

    #[test]
    fn trailing_proof_bytes_are_rejected() {
        let (zac, mut proof) = proven_mul();
        let zac_core::zac_proof::ProofData::Halo2(ref mut h2) = proof.proof else {
            unreachable!()
        };
        h2.proof.push(0);
        let err = verify::<MulCircuit>(&zac, &proof).unwrap_err();
        assert!(err.to_string().contains("trailing bytes"), "{err}");
    }

    // ── Tests: KZG verifier params ────────────────────────────────────────────

    #[test]
    fn stored_params_do_not_grow_with_the_circuit() {
        for k in [4, 9] {
            let params = ParamsKZG::<Bn256>::setup(k, OsRng);
            let vk = keygen_vk(&params, &MulCircuit::default()).unwrap();
            let vk_size = vk.to_bytes(SerdeFormat::RawBytes).len();
            let zac = ZacHalo2Builder::new("mul").params(&params).vk(vk).build();
            assert_eq!(
                zac.unwrap().vkey_bytes.len(),
                8 + VERIFIER_PARAMS_SIZE + vk_size
            );
        }
    }

    #[test]
    fn full_params_of_early_files_still_verify() {
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);
        let mut full = Vec::new();
        params.write(&mut full).unwrap();

        let decoded = decode_verifier_params(&full).unwrap();
        let compact = decode_verifier_params(&encode_verifier_params(&params)).unwrap();
        for p in [decoded, compact] {
            assert_eq!(p.k(), params.k());
            assert_eq!(p.get_g()[0], params.get_g()[0]);
            assert_eq!((p.g2(), p.s_g2()), (params.g2(), params.s_g2()));
        }

        // And through the whole pipeline.
        let (zac, proof) = proven_mul_with(|zac, params| {
            let (_, vk) = split_prefixed(&zac.vkey_bytes).unwrap();
            let mut full = Vec::new();
            params.write(&mut full).unwrap();
            let section = [&(full.len() as u32).to_le_bytes()[..], &full, vk].concat();
            zac.meta.vk_fingerprint = Some(format!("0x{}", hex::encode(Sha256::digest(&section))));
            zac.vkey_bytes = section;
        });
        assert!(zac.vkey_bytes.len() > 2048);
        verify::<MulCircuit>(&zac, &proof).expect("early layout verifies");
    }

    #[test]
    fn params_from_another_setup_are_rejected() {
        let (zac, proof) = proven_mul_with(|zac, _| {
            let other = encode_verifier_params(&ParamsKZG::<Bn256>::setup(4, OsRng));
            zac.vkey_bytes[4..4 + VERIFIER_PARAMS_SIZE].copy_from_slice(&other);
            zac.meta.vk_fingerprint = None;
        });
        assert!(matches!(
            verify::<MulCircuit>(&zac, &proof),
            Err(ZacError::InvalidProof)
        ));
    }

    #[test]
    fn builder_rejects_params_of_another_size() {
        let params = ParamsKZG::<Bn256>::setup(4, OsRng);
        let vk = keygen_vk(&params, &MulCircuit::default()).unwrap();
        let other = ParamsKZG::<Bn256>::setup(5, OsRng);
        let built = ZacHalo2Builder::new("mul").params(&other).vk(vk).build();
        assert!(built.is_err());
    }

    #[test]
    fn degenerate_verifier_params_are_rejected() {
        let good = encode_verifier_params(&ParamsKZG::<Bn256>::setup(4, OsRng));
        decode_verifier_params(&good).unwrap();
        // The all-zero encoding is the identity; an identity s_g2 or g2 makes
        // one side of the pairing check vanish.
        for range in [4..68, 68..196, 196..324] {
            let mut bad = good.clone();
            bad[range].fill(0);
            assert!(decode_verifier_params(&bad).is_err());
        }
        // On the twist, but outside the order-r subgroup.
        let low_order = (1u64..)
            .find_map(|x| {
                let x = Fq2::from(x);
                let y = (x.square() * x + G2Affine::b()).sqrt();
                let y = Option::<Fq2>::from(y)?;
                Option::<G2Affine>::from(G2Affine::from_xy(x, y))
            })
            .unwrap();
        assert!(!bool::from(G2::from(low_order).is_torsion_free()));
        let mut bad = good;
        bad[196..].copy_from_slice(&low_order.to_raw_bytes());
        assert!(decode_verifier_params(&bad).is_err());
    }
}
