use std::{fs, path::Path};

pub use crate::protocols::halo2::Halo2ProofBytes;

use ark_ff::PrimeField;

use crate::{
    error::{ZacError, ZacResult},
    types::{Curve, Protocol, MAGIC_ZAP, MAX_PUBLIC_SIGNALS, MAX_RAW_PROOF_SIZE, SUPPORTED_MAJOR},
};

// ── Raw curve points (big-endian bytes, as stored in file) ────────────────────

/// G1 point for BN254:  64 bytes  = x (32 BE) ‖ y (32 BE)
#[derive(Debug, Clone)]
pub struct G1Bytes(pub [u8; 64]);

/// G2 point for BN254: 128 bytes  = x0 (32 BE) ‖ x1 (32 BE) ‖ y0 (32 BE) ‖ y1 (32 BE)
#[derive(Debug, Clone)]
pub struct G2Bytes(pub [u8; 128]);

/// G1 point for BLS12-381:  96 bytes  = x (48 BE) ‖ y (48 BE)
#[derive(Debug, Clone)]
pub struct G1BytesBls(pub [u8; 96]);

/// G2 point for BLS12-381: 192 bytes  = x0 (48 BE) ‖ x1 (48 BE) ‖ y0 (48 BE) ‖ y1 (48 BE)
#[derive(Debug, Clone)]
pub struct G2BytesBls(pub [u8; 192]);

// ── Groth16 proof (BN254) ─────────────────────────────────────────────────────

/// Raw proof elements for Groth16/BN254 (256 bytes total).
#[derive(Debug, Clone)]
pub struct Groth16ProofBytes {
    pub pi_a: G1Bytes, //  64 bytes
    pub pi_b: G2Bytes, // 128 bytes
    pub pi_c: G1Bytes, //  64 bytes
}

impl Groth16ProofBytes {
    pub const SIZE: usize = 64 + 128 + 64; // 256

    pub fn parse(data: &[u8]) -> ZacResult<Self> {
        if data.len() < Self::SIZE {
            return Err(ZacError::UnexpectedEof { offset: data.len() });
        }
        let mut pi_a = [0u8; 64];
        let mut pi_b = [0u8; 128];
        let mut pi_c = [0u8; 64];
        pi_a.copy_from_slice(&data[0..64]);
        pi_b.copy_from_slice(&data[64..192]);
        pi_c.copy_from_slice(&data[192..256]);
        Ok(Self {
            pi_a: G1Bytes(pi_a),
            pi_b: G2Bytes(pi_b),
            pi_c: G1Bytes(pi_c),
        })
    }

    pub fn to_bytes_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        out.extend_from_slice(&self.pi_a.0);
        out.extend_from_slice(&self.pi_b.0);
        out.extend_from_slice(&self.pi_c.0);
        out
    }
}

// ── Groth16 proof (BLS12-381) ─────────────────────────────────────────────────

/// Raw proof elements for Groth16/BLS12-381 (384 bytes total).
///
/// BLS12-381 Fq is 48 bytes, so each coordinate takes 48 bytes instead of 32.
#[derive(Debug, Clone)]
pub struct Groth16ProofBytesBls12381 {
    pub pi_a: G1BytesBls, //  96 bytes
    pub pi_b: G2BytesBls, // 192 bytes
    pub pi_c: G1BytesBls, //  96 bytes
}

impl Groth16ProofBytesBls12381 {
    pub const SIZE: usize = 96 + 192 + 96; // 384

    pub fn parse(data: &[u8]) -> ZacResult<Self> {
        if data.len() < Self::SIZE {
            return Err(ZacError::UnexpectedEof { offset: data.len() });
        }
        let mut pi_a = [0u8; 96];
        let mut pi_b = [0u8; 192];
        let mut pi_c = [0u8; 96];
        pi_a.copy_from_slice(&data[0..96]);
        pi_b.copy_from_slice(&data[96..288]);
        pi_c.copy_from_slice(&data[288..384]);
        Ok(Self {
            pi_a: G1BytesBls(pi_a),
            pi_b: G2BytesBls(pi_b),
            pi_c: G1BytesBls(pi_c),
        })
    }

    pub fn to_bytes_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        out.extend_from_slice(&self.pi_a.0);
        out.extend_from_slice(&self.pi_b.0);
        out.extend_from_slice(&self.pi_c.0);
        out
    }
}

// ── Proof data enum ───────────────────────────────────────────────────────────

/// Protocol-specific proof payload stored inside a `.zacproof` file.
///
/// Groth16/BN254      → 256 bytes  (32-byte coordinates).
/// Groth16/BLS12-381  → 384 bytes  (48-byte coordinates).
/// Halo2              → variable-length (length-prefixed).
/// Plonk / Fflonk     → reserved, stored as raw bytes.
#[derive(Debug, Clone)]
pub enum ProofData {
    /// Groth16 on BN254 — 256-byte fixed encoding.
    Groth16(Groth16ProofBytes),
    /// Groth16 on BLS12-381 — 384-byte fixed encoding (48-byte Fq coordinates).
    Groth16Bls12381(Groth16ProofBytesBls12381),
    Halo2(Halo2ProofBytes),
    /// Raw bytes for protocols not yet fully parsed (PLONK, FFLonk).
    Raw {
        protocol: Protocol,
        data: Vec<u8>,
    },
}

impl ProofData {
    /// Serialize the proof payload to bytes (without header / public signals).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Groth16(g) => g.to_bytes_vec(),
            Self::Groth16Bls12381(g) => g.to_bytes_vec(),
            Self::Halo2(h) => h.to_bytes(),
            Self::Raw { data, .. } => data.clone(),
        }
    }

    /// Parse the proof payload from a byte slice at `offset`.
    /// `curve` is required for Groth16 to select the correct coordinate size.
    /// Returns `(ProofData, bytes_consumed)`.
    pub fn parse(
        protocol: Protocol,
        curve: Curve,
        data: &[u8],
        offset: usize,
    ) -> ZacResult<(Self, usize)> {
        match protocol {
            Protocol::Groth16 => match curve {
                Curve::Bn128 => {
                    let g = Groth16ProofBytes::parse(&data[offset..])?;
                    Ok((Self::Groth16(g), Groth16ProofBytes::SIZE))
                }
                Curve::Bls12_381 => {
                    let g = Groth16ProofBytesBls12381::parse(&data[offset..])?;
                    Ok((Self::Groth16Bls12381(g), Groth16ProofBytesBls12381::SIZE))
                }
                // Bls12_377 / Pasta have no defined Groth16 binary layout yet —
                // explicit error beats silently parsing them as BN254 and
                // returning garbage.
                c => Err(ZacError::PointDeserialize(format!(
                    "Groth16 proof parsing not implemented for curve {c}"
                ))),
            },
            Protocol::Halo2 => {
                let h = Halo2ProofBytes::from_bytes(&data[offset..])?;
                let consumed = h.to_bytes().len();
                Ok((Self::Halo2(h), consumed))
            }
            // data_len (u32_le) ‖ payload. `Raw::data` keeps the length prefix so
            // that `to_bytes` reproduces the on-disk bytes exactly.
            Protocol::Plonk | Protocol::Fflonk => {
                let body = &data[offset..];
                let Some(prefix) = body.first_chunk::<4>() else {
                    return Err(ZacError::UnexpectedEof { offset: offset + 4 });
                };
                let len = u32::from_le_bytes(*prefix) as usize;
                if len > MAX_RAW_PROOF_SIZE {
                    return Err(ZacError::PointDeserialize(format!(
                        "{protocol} proof is {len} bytes, exceeds limit of {MAX_RAW_PROOF_SIZE}"
                    )));
                }
                let end = 4 + len;
                if body.len() < end {
                    return Err(ZacError::UnexpectedEof {
                        offset: offset + end,
                    });
                }
                Ok((
                    Self::Raw {
                        protocol,
                        data: body[..end].to_vec(),
                    },
                    end,
                ))
            }
        }
    }
}

// ── ZacProofFile ──────────────────────────────────────────────────────────────

/// A parsed `.zacproof` file.
#[derive(Debug, Clone)]
pub struct ZacProofFile {
    pub version_major: u8,
    pub version_minor: u8,
    pub flags: u16,
    /// SHA-256 of the `.zac` file (excluding its checksum).
    pub zac_hash: [u8; 32],
    pub protocol: Protocol,
    pub curve: Curve,
    /// Unix timestamp of proof generation.
    pub timestamp: u64,
    /// Flat list of public signals (one entry per public input).
    /// For Halo2 this is derived from the instance columns.
    pub public_signals: Vec<[u8; 32]>,
    pub proof: ProofData,
}

impl ZacProofFile {
    // ── Constructors ──────────────────────────────────────────────────────────

    pub fn load(path: impl AsRef<Path>) -> ZacResult<Self> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes)
    }

    /// Build a `ZacProofFile` for a Groth16 proof.
    pub fn new_groth16(
        zac_hash: [u8; 32],
        curve: Curve,
        timestamp: u64,
        proof: Groth16ProofBytes,
        public_signals: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            version_major: 1,
            version_minor: 0,
            flags: 0,
            zac_hash,
            protocol: Protocol::Groth16,
            curve,
            timestamp,
            public_signals,
            proof: ProofData::Groth16(proof),
        }
    }

    /// Build a `ZacProofFile` for a Groth16/BLS12-381 proof (384-byte encoding).
    pub fn new_groth16_bls(
        zac_hash: [u8; 32],
        timestamp: u64,
        proof: Groth16ProofBytesBls12381,
        public_signals: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            version_major: 1,
            version_minor: 0,
            flags: 0,
            zac_hash,
            protocol: Protocol::Groth16,
            curve: Curve::Bls12_381,
            timestamp,
            public_signals,
            proof: ProofData::Groth16Bls12381(proof),
        }
    }

    /// Build a `ZacProofFile` for a Halo2 proof.
    pub fn new_halo2(zac_hash: [u8; 32], timestamp: u64, proof: Halo2ProofBytes) -> Self {
        let public_signals = proof.flat_instances();
        Self {
            version_major: 1,
            version_minor: 0,
            flags: 0,
            zac_hash,
            protocol: Protocol::Halo2,
            curve: Curve::Bn128,
            timestamp,
            public_signals,
            proof: ProofData::Halo2(proof),
        }
    }

    // ── Parse ─────────────────────────────────────────────────────────────────

    pub fn parse(bytes: &[u8]) -> ZacResult<Self> {
        if bytes.len() < 56 {
            return Err(ZacError::UnexpectedEof { offset: 0 });
        }

        if bytes[0..4] != MAGIC_ZAP {
            return Err(ZacError::InvalidMagic);
        }

        let version_raw = u16::from_le_bytes([bytes[4], bytes[5]]);
        let version_major = (version_raw >> 8) as u8;
        let version_minor = (version_raw & 0xFF) as u8;

        if version_major != SUPPORTED_MAJOR {
            return Err(ZacError::UnsupportedVersion {
                major: version_major,
                minor: version_minor,
            });
        }

        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        // .zacproof header flags are reserved in v1; reject non-zero values
        // so a future bit cannot quietly change verifier semantics on an old
        // verifier that didn't know what the bit meant.
        if flags != 0 {
            return Err(ZacError::PointDeserialize(format!(
                ".zacproof reserved flags must be 0, got 0x{flags:04X}"
            )));
        }

        let protocol = Protocol::from_byte(bytes[40])?;
        let curve = Curve::from_byte(bytes[41])?;

        let mut zac_hash = [0u8; 32];
        zac_hash.copy_from_slice(&bytes[8..40]);

        let timestamp = u64::from_le_bytes(bytes[42..50].try_into().unwrap());
        let public_count = u16::from_le_bytes([bytes[50], bytes[51]]) as usize;
        if public_count > MAX_PUBLIC_SIGNALS {
            return Err(ZacError::PointDeserialize(format!(
                "public_count {public_count} exceeds cap of {MAX_PUBLIC_SIGNALS}"
            )));
        }

        // CRC32 (last 4 bytes)
        let checksum_offset = bytes.len() - 4;
        let stored_crc = u32::from_le_bytes(
            bytes[checksum_offset..checksum_offset + 4]
                .try_into()
                .unwrap(),
        );
        if crc32fast::hash(&bytes[..checksum_offset]) != stored_crc {
            return Err(ZacError::CorruptChecksum);
        }

        // Proof data @ offset 52 — curve required for Groth16 coordinate width
        let (proof, proof_consumed) =
            ProofData::parse(protocol, curve, &bytes[..checksum_offset], 52)?;

        // Public signals
        let sigs_start = 52 + proof_consumed;
        let sigs_end = sigs_start + public_count * 32;
        if checksum_offset < sigs_end {
            return Err(ZacError::UnexpectedEof { offset: sigs_end });
        }
        // Unparsed bytes would let one proof circulate as many distinct files.
        if checksum_offset > sigs_end {
            return Err(ZacError::PointDeserialize(format!(
                "{} unexpected trailing bytes after public signals",
                checksum_offset - sigs_end
            )));
        }

        let mut public_signals = Vec::with_capacity(public_count);
        for i in 0..public_count {
            let off = sigs_start + i * 32;
            let mut sig = [0u8; 32];
            sig.copy_from_slice(&bytes[off..off + 32]);
            public_signals.push(sig);
        }

        // Halo2 stores the instances twice. The verifier checks the columns, so
        // the flat list must agree or readers could be shown unverified values.
        if let ProofData::Halo2(h) = &proof {
            if h.flat_instances() != public_signals {
                return Err(ZacError::PublicSignalMismatch);
            }
        }

        Ok(Self {
            version_major,
            version_minor,
            flags,
            zac_hash,
            protocol,
            curve,
            timestamp,
            public_signals,
            proof,
        })
    }

    // ── Write ─────────────────────────────────────────────────────────────────

    pub fn save(&self, path: impl AsRef<Path>) -> ZacResult<()> {
        fs::write(path, self.to_bytes())?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let public_count = self.public_signals.len() as u16;
        let proof_bytes = self.proof.to_bytes();

        let mut out = Vec::with_capacity(52 + proof_bytes.len() + public_count as usize * 32 + 4);

        out.extend_from_slice(&MAGIC_ZAP);

        let version_raw = ((self.version_major as u16) << 8) | self.version_minor as u16;
        out.extend_from_slice(&version_raw.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.zac_hash);
        out.push(self.protocol.to_byte());
        out.push(self.curve.to_byte());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&public_count.to_le_bytes());

        out.extend_from_slice(&proof_bytes);

        for sig in &self.public_signals {
            out.extend_from_slice(sig);
        }

        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());

        out
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    pub fn version_string(&self) -> String {
        format!("{}.{}", self.version_major, self.version_minor)
    }
    pub fn zac_hash_hex(&self) -> String {
        hex::encode(self.zac_hash)
    }
    /// Public signals as decimal strings, the format of snarkjs' `public.json`.
    /// This does not verify the proof.
    pub fn public_signals_decimal(&self) -> ZacResult<Vec<String>> {
        fn decode<F: PrimeField>(signals: &[[u8; 32]]) -> ZacResult<Vec<String>> {
            signals
                .iter()
                .map(|s| {
                    let value = F::deserialize_compressed(&s[..]).map_err(|_| {
                        ZacError::PointDeserialize("non-canonical Fr public signal".into())
                    })?;
                    Ok(value.into_bigint().to_string())
                })
                .collect()
        }
        match self.curve {
            Curve::Bn128 => decode::<ark_bn254::Fr>(&self.public_signals),
            Curve::Bls12_381 => decode::<ark_bls12_381::Fr>(&self.public_signals),
            c => Err(ZacError::UnknownCurve(c.to_byte())),
        }
    }

    pub fn public_signal_count(&self) -> u16 {
        self.public_signals.len() as u16
    }
}
