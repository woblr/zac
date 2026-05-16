//! Halo2 protocol interface for ZAC.
//!
//! The full implementation lives in the `zac-halo2` crate which depends on
//! `halo2_proofs` (PSE fork). This module only defines the shared types and
//! the ZAC binary serialization format for Halo2 proofs / vkeys.
//!
//! ## Halo2 in ZAC
//!
//! Unlike Groth16/PLONK, Halo2 circuits are written **directly in Rust** —
//! there is no circom. The workflow is:
//!
//! ```text
//! Rust circuit (halo2_proofs) ──► zac-halo2::build_zac(params, vk)
//!                                          │
//!                                          ▼
//!                                   circuit.zac   (SECTION_VKEY = serialized VK)
//!
//! circuit.zac + inputs ──► zac-halo2::pack_proof(proof_bytes, instances)
//!                                 │
//!                                 ▼
//!                          output.zacproof   (PROOF DATA = length-prefixed)
//! ```
//!
//! ## Binary layout differences vs Groth16
//!
//! **VKEY section** — raw bytes from `halo2_proofs::VerifyingKey::to_bytes()`,
//! prefixed with a 4-byte LE length.
//!
//! **PROOF DATA** in `.zacproof`:
//! ```text
//! proof_len    : u32_le   (byte length of the proof)
//! proof_bytes  : [u8; proof_len]
//! ncols        : u32_le   (number of instance columns)
//! for each col:
//!   col_len    : u32_le   (number of instance values in this column)
//!   values     : col_len × 32 bytes  (LE field elements)
//! ```
//!
//! v1 widened `ncols` / `col_len` from u16 to u32 to match the SPEC and to
//! avoid a 65535-column ceiling for large circuits.
//!
//! PUBLIC_COUNT in the outer `.zacproof` header equals the **total** number
//! of instance values across all columns.

use crate::{
    error::{ZacError, ZacResult},
    protocols::ProofSystem,
    types::{Curve, Protocol, MAX_HALO2_PROOF_SIZE, MAX_PUBLIC_SIGNALS},
};

// ── Halo2 proof bytes (variable-length) ───────────────────────────────────────

/// Raw Halo2 proof as stored in a `.zacproof` file.
#[derive(Debug, Clone)]
pub struct Halo2ProofBytes {
    /// The raw transcript bytes produced by `halo2_proofs`.
    pub proof:     Vec<u8>,
    /// Instance columns: `instances[col][row]` = 32-byte LE field element.
    pub instances: Vec<Vec<[u8; 32]>>,
}

impl Halo2ProofBytes {
    /// Serialize to the ZAC `.zacproof` PROOF DATA layout.
    pub fn to_bytes(&self) -> Vec<u8> {
        let proof_len = self.proof.len() as u32;
        let ncols     = self.instances.len() as u32;

        let mut out = Vec::new();
        out.extend_from_slice(&proof_len.to_le_bytes());
        out.extend_from_slice(&self.proof);
        out.extend_from_slice(&ncols.to_le_bytes());

        for col in &self.instances {
            out.extend_from_slice(&(col.len() as u32).to_le_bytes());
            for val in col {
                out.extend_from_slice(val);
            }
        }
        out
    }

    /// Deserialize from the ZAC `.zacproof` PROOF DATA layout.
    pub fn from_bytes(data: &[u8]) -> ZacResult<Self> {
        // proof_len(4) + ncols(4) = 8 byte minimum header.
        if data.len() < 8 {
            return Err(ZacError::UnexpectedEof { offset: 8 });
        }
        let proof_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        // Cap the declared transcript size before any allocation. A `u32::MAX`
        // here would otherwise force a ~4 GiB allocation on parse.
        if proof_len > MAX_HALO2_PROOF_SIZE {
            return Err(ZacError::PointDeserialize(format!(
                "Halo2 proof_len {proof_len} exceeds limit {MAX_HALO2_PROOF_SIZE}"
            )));
        }
        if data.len() < 4 + proof_len + 4 {
            return Err(ZacError::UnexpectedEof { offset: 4 + proof_len + 4 });
        }

        let proof = data[4..4 + proof_len].to_vec();
        let ncols = u32::from_le_bytes(
            data[4 + proof_len..8 + proof_len].try_into().unwrap(),
        ) as usize;

        let mut cursor = 8 + proof_len;
        let mut instances = Vec::with_capacity(ncols);
        let mut total_instance_count: usize = 0;

        for _ in 0..ncols {
            if data.len() < cursor + 4 {
                return Err(ZacError::UnexpectedEof { offset: cursor + 4 });
            }
            let col_len = u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;

            total_instance_count = total_instance_count.saturating_add(col_len);
            if total_instance_count > MAX_PUBLIC_SIGNALS {
                return Err(ZacError::PointDeserialize(format!(
                    "Halo2 instances exceed cap of {MAX_PUBLIC_SIGNALS}"
                )));
            }

            if data.len() < cursor + col_len * 32 {
                return Err(ZacError::UnexpectedEof { offset: cursor + col_len * 32 });
            }
            let mut col = Vec::with_capacity(col_len);
            for _ in 0..col_len {
                let mut val = [0u8; 32];
                val.copy_from_slice(&data[cursor..cursor + 32]);
                col.push(val);
                cursor += 32;
            }
            instances.push(col);
        }

        Ok(Self { proof, instances })
    }

    /// Flat list of all instance values across all columns.
    pub fn flat_instances(&self) -> Vec<[u8; 32]> {
        self.instances.iter().flatten().copied().collect()
    }
}

// ── ProofSystem stub ──────────────────────────────────────────────────────────

/// Marker for Halo2 / BN254 (PSE halo2_proofs default curve).
///
/// Full implementation in `zac-halo2`.
pub struct Halo2Bn254;

impl ProofSystem for Halo2Bn254 {
    /// Raw `.zkey`-equivalent: serialized `halo2_proofs::VerifyingKey` bytes.
    type ProvingKey = Vec<u8>;
    type ProofBytes = Halo2ProofBytes;

    fn protocol() -> Protocol { Protocol::Halo2 }
    fn curve()    -> Curve    { Curve::Bn128 }

    fn prove(
        _pk:            &Self::ProvingKey,
        _witness:       &[Vec<u8>],
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<Self::ProofBytes> {
        // Use zac-halo2::prove() which has access to halo2_proofs
        Err(ZacError::MissingSection {
            section_type: "use zac-halo2 crate for Halo2 proving".into(),
        })
    }

    fn verify(
        _vkey_bytes:    &[u8],
        _proof_bytes:   &Self::ProofBytes,
        _public_inputs: &[[u8; 32]],
    ) -> ZacResult<bool> {
        // Use zac-halo2::verify()
        Err(ZacError::MissingSection {
            section_type: "use zac-halo2 crate for Halo2 verification".into(),
        })
    }
}