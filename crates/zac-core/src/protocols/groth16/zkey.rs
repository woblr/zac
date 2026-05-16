//! snarkjs `.zkey` binary format parser.
//!
//! Format (all integers little-endian):
//! ```text
//! Magic     : 4 bytes  "zkey"
//! Version   : u32
//! nSections : u32
//! Sections  : nSections × { type: u32, size: u64, data: [u8; size] }
//! ```
//!
//! Groth16 section types:
//!   1  ZkeyType   — protocol identifier (1 = groth16)
//!   2  G16Header  — curve params, var counts, key G1/G2 points
//!   3  IC         — (nPublic+1) G1 points  →  VerifyingKey.gamma_abc_g1
//!   4  Coeffs     — R1CS coefficients (needed for witness expansion)
//!   5  PointsA    — nVars G1             →  ProvingKey.a_query
//!   6  PointsB1   — nVars G1             →  ProvingKey.b_g1_query
//!   7  PointsB2   — nVars G2             →  ProvingKey.b_g2_query
//!   8  PointsC    — (nVars-nPublic-1) G1 →  ProvingKey.l_query
//!   9  PointsH    — domainSize G1        →  ProvingKey.h_query
//!  10  Contributions

use std::{collections::HashMap, io::Cursor};

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::{ZacError, ZacResult};

// ── Constants ─────────────────────────────────────────────────────────────────

const MAGIC: &[u8; 4] = b"zkey";

pub const SECTION_ZKEY_TYPE: u32 = 1;
pub const SECTION_G16_HEADER: u32 = 2;
pub const SECTION_IC: u32 = 3;
pub const SECTION_COEFFS: u32 = 4;
pub const SECTION_POINTS_A: u32 = 5;
pub const SECTION_POINTS_B1: u32 = 6;
pub const SECTION_POINTS_B2: u32 = 7;
pub const SECTION_POINTS_C: u32 = 8;
pub const SECTION_POINTS_H: u32 = 9;
pub const SECTION_CONTRIBUTIONS: u32 = 10;

// ── R1CS coefficient (Section 4) ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matrix {
    A = 0,
    B = 1,
    C = 2,
}

/// A single non-zero entry in the R1CS matrices A, B, or C.
#[derive(Debug, Clone)]
pub struct Coeff {
    pub matrix: Matrix,
    /// Which R1CS constraint (row).
    pub constraint: u32,
    /// Which witness signal (column / variable index).
    pub signal: u32,
    /// Field element value, 32-byte little-endian.
    pub value: [u8; 32],
}

/// Parsed Section 4 — all R1CS coefficients.
#[derive(Debug, Clone)]
pub struct R1csCoeffs {
    pub coeffs: Vec<Coeff>,
}

impl R1csCoeffs {
    /// Parse from raw section bytes.
    ///
    /// Binary layout (snarkjs format):
    /// ```text
    /// nCoeffs  : u32_le
    /// for each coeff:
    ///   matrix      : u32_le    (0=A, 1=B, 2=C)
    ///   constraint  : u32_le
    ///   signal      : u32_le
    ///   value       : n8r bytes (Fr LE)
    /// ```
    pub fn parse(data: &[u8], n8r: usize) -> crate::error::ZacResult<Self> {
        if data.len() < 4 {
            return Err(crate::error::ZacError::UnexpectedEof { offset: 4 });
        }
        let n_coeffs = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        // snarkjs writes matrix as u32_le, not a single byte — the previous
        // 1-byte read silently shifted every subsequent field by 3 bytes,
        // producing garbage constraint/signal indices.
        let entry_size = 4 + 4 + 4 + n8r; // m(4) + c(4) + s(4) + value(n8r)
        let needed = 4 + n_coeffs * entry_size;

        if data.len() < needed {
            return Err(crate::error::ZacError::UnexpectedEof { offset: needed });
        }

        let mut coeffs = Vec::with_capacity(n_coeffs);
        let mut off = 4usize;

        for _ in 0..n_coeffs {
            let matrix_tag = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            let matrix = match matrix_tag {
                0 => Matrix::A,
                1 => Matrix::B,
                2 => Matrix::C,
                m => {
                    return Err(crate::error::ZacError::PointDeserialize(format!(
                        ".zkey: invalid R1CS matrix tag {m} (expected 0=A, 1=B, 2=C)"
                    )))
                }
            };
            off += 4;

            let constraint = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            off += 4;
            let signal = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            off += 4;

            // Pad field element to 32 bytes (asserts src.len() <= 32 — silent truncation rejected)
            let value = le_slice_to_32(&data[off..off + n8r])?;
            off += n8r;

            coeffs.push(Coeff {
                matrix,
                constraint,
                signal,
                value,
            });
        }

        Ok(Self { coeffs })
    }
}

// ── Raw file sections ─────────────────────────────────────────────────────────

/// Parsed but not yet deserialized `.zkey` section data.
#[derive(Debug)]
pub struct ZkeySection {
    pub section_type: u32,
    pub data: Vec<u8>,
}

/// All sections from a `.zkey` file keyed by type.
#[derive(Debug)]
pub struct ZkeyFile {
    pub version: u32,
    sections: HashMap<u32, Vec<u8>>,
}

impl ZkeyFile {
    pub fn parse(bytes: &[u8]) -> ZacResult<Self> {
        if bytes.len() < 12 {
            return Err(ZacError::UnexpectedEof { offset: 0 });
        }

        // Magic
        if &bytes[0..4] != MAGIC {
            return Err(ZacError::InvalidMagic);
        }

        let mut cur = Cursor::new(bytes);
        cur.set_position(4);

        let version = cur.read_u32::<LittleEndian>()?;
        let n_sections = cur.read_u32::<LittleEndian>()?;

        let mut sections: HashMap<u32, Vec<u8>> = HashMap::new();

        for _ in 0..n_sections {
            let stype = cur.read_u32::<LittleEndian>()?;
            let size = cur.read_u64::<LittleEndian>()? as usize;
            let start = cur.position() as usize;

            if bytes.len() < start + size {
                return Err(ZacError::UnexpectedEof {
                    offset: start + size,
                });
            }

            sections.insert(stype, bytes[start..start + size].to_vec());
            cur.set_position((start + size) as u64);
        }

        Ok(Self { version, sections })
    }

    pub fn get(&self, section_type: u32) -> ZacResult<&[u8]> {
        self.sections
            .get(&section_type)
            .map(|v| v.as_slice())
            .ok_or_else(|| ZacError::MissingSection {
                section_type: format!("zkey section {section_type}"),
            })
    }

    pub fn version(&self) -> u32 {
        self.version
    }
}

// ── Groth16 header ────────────────────────────────────────────────────────────

/// Parsed contents of section 2 (G16Header).
#[derive(Debug, Clone)]
pub struct Groth16Header {
    /// Base field size in bytes (32 for BN254 / BLS12-381).
    pub n8q: usize,
    /// Scalar field size in bytes (32).
    pub n8r: usize,
    pub n_vars: u32,
    pub n_public: u32,
    pub domain_size: u32,

    // Key group elements — raw big-endian bytes
    pub alpha1_bytes: Vec<u8>, // G1 (2 × n8q)
    pub beta1_bytes: Vec<u8>,  // G1
    pub delta1_bytes: Vec<u8>, // G1
    pub beta2_bytes: Vec<u8>,  // G2 (4 × n8q)
    pub gamma2_bytes: Vec<u8>, // G2
    pub delta2_bytes: Vec<u8>, // G2
}

impl Groth16Header {
    pub fn parse(data: &[u8]) -> ZacResult<Self> {
        let mut cur = Cursor::new(data);

        let n8q = cur.read_u32::<LittleEndian>()? as usize;
        // skip q (field prime) — we trust the curve from META
        let _q = read_bytes(&mut cur, n8q)?;

        let n8r = cur.read_u32::<LittleEndian>()? as usize;
        // skip r
        let _r = read_bytes(&mut cur, n8r)?;

        let n_vars = cur.read_u32::<LittleEndian>()?;
        let n_public = cur.read_u32::<LittleEndian>()?;
        let domain_size = cur.read_u32::<LittleEndian>()?;

        let alpha1_bytes = read_bytes(&mut cur, 2 * n8q)?;
        let beta1_bytes = read_bytes(&mut cur, 2 * n8q)?;
        let delta1_bytes = read_bytes(&mut cur, 2 * n8q)?;
        let beta2_bytes = read_bytes(&mut cur, 4 * n8q)?;
        let gamma2_bytes = read_bytes(&mut cur, 4 * n8q)?;
        let delta2_bytes = read_bytes(&mut cur, 4 * n8q)?;

        Ok(Self {
            n8q,
            n8r,
            n_vars,
            n_public,
            domain_size,
            alpha1_bytes,
            beta1_bytes,
            delta1_bytes,
            beta2_bytes,
            gamma2_bytes,
            delta2_bytes,
        })
    }
}

// ── G1/G2 point batch readers ─────────────────────────────────────────────────

/// Read `count` G1 points (2 × n8q bytes each) from `data`. Returns a flat
/// `[x0, y0, x1, y1, …]` list where each entry is exactly `n8q` big-endian
/// bytes. The previous shape (`Vec<[u8; 32]>`) silently truncated BLS12-381
/// coordinates from 48 bytes to 32.
pub fn read_g1_batch(data: &[u8], n8q: usize, count: usize) -> ZacResult<Vec<Vec<u8>>> {
    let point_size = 2 * n8q;
    if data.len() < count * point_size {
        return Err(ZacError::UnexpectedEof {
            offset: count * point_size,
        });
    }
    let mut out = Vec::with_capacity(count * 2);
    for i in 0..count {
        let base = i * point_size;
        out.push(data[base..base + n8q].to_vec());
        out.push(data[base + n8q..base + 2 * n8q].to_vec());
    }
    Ok(out)
}

/// Read `count` G2 points (4 × n8q bytes each).
/// Returns flat `[x0, x1, y0, y1, …]` — each entry exactly `n8q` BE bytes.
pub fn read_g2_batch(data: &[u8], n8q: usize, count: usize) -> ZacResult<Vec<Vec<u8>>> {
    let point_size = 4 * n8q;
    if data.len() < count * point_size {
        return Err(ZacError::UnexpectedEof {
            offset: count * point_size,
        });
    }
    let mut out = Vec::with_capacity(count * 4);
    for i in 0..count {
        let base = i * point_size;
        for j in 0..4 {
            out.push(data[base + j * n8q..base + (j + 1) * n8q].to_vec());
        }
    }
    Ok(out)
}

// ── Witness file (.wtns) parser ───────────────────────────────────────────────

/// snarkjs `.wtns` format:
/// ```text
/// Magic     : "wtns" (4 bytes)
/// Version   : u32
/// nSections : u32
/// Sections  : { type: u32, size: u64, data }
///
/// Section 1 (Header):  n8 u32 | prime n8 bytes | nWitness u32
/// Section 2 (Data):    nWitness × n8 bytes (LE field elements)
/// ```
pub struct WtnsFile {
    pub n8: usize,
    pub n_witness: usize,
    /// Each witness element as 32-byte LE field element.
    pub witness: Vec<[u8; 32]>,
}

impl WtnsFile {
    pub fn parse(bytes: &[u8]) -> ZacResult<Self> {
        if bytes.len() < 12 {
            return Err(ZacError::UnexpectedEof { offset: 0 });
        }
        if &bytes[0..4] != b"wtns" {
            return Err(ZacError::InvalidMagic);
        }

        let mut cur = Cursor::new(bytes);
        cur.set_position(4);
        let _version = cur.read_u32::<LittleEndian>()?;
        let n_sections = cur.read_u32::<LittleEndian>()?;

        let mut sections: HashMap<u32, Vec<u8>> = HashMap::new();
        for _ in 0..n_sections {
            let stype = cur.read_u32::<LittleEndian>()?;
            let size = cur.read_u64::<LittleEndian>()? as usize;
            let start = cur.position() as usize;
            sections.insert(stype, bytes[start..start + size].to_vec());
            cur.set_position((start + size) as u64);
        }

        // Section 1: header
        let hdr = sections.get(&1).ok_or_else(|| ZacError::MissingSection {
            section_type: "wtns header".into(),
        })?;
        let mut hcur = Cursor::new(hdr.as_slice());
        let n8 = hcur.read_u32::<LittleEndian>()? as usize;
        let _prime = read_bytes(&mut hcur, n8)?;
        let n_witness = hcur.read_u32::<LittleEndian>()? as usize;

        // Section 2: witness values (LE field elements, each n8 bytes)
        let wdata = sections.get(&2).ok_or_else(|| ZacError::MissingSection {
            section_type: "wtns data".into(),
        })?;

        if wdata.len() < n_witness * n8 {
            return Err(ZacError::UnexpectedEof {
                offset: n_witness * n8,
            });
        }

        let mut witness = Vec::with_capacity(n_witness);
        for i in 0..n_witness {
            let base = i * n8;
            witness.push(le_slice_to_32(&wdata[base..base + n8])?);
        }

        Ok(Self {
            n8,
            n_witness,
            witness,
        })
    }
}

// ── Low-level helpers ─────────────────────────────────────────────────────────

fn read_bytes(cur: &mut Cursor<&[u8]>, n: usize) -> ZacResult<Vec<u8>> {
    let pos = cur.position() as usize;
    let total = cur.get_ref().len();
    if total < pos + n {
        return Err(ZacError::UnexpectedEof { offset: pos + n });
    }
    let out = cur.get_ref()[pos..pos + n].to_vec();
    cur.set_position((pos + n) as u64);
    Ok(out)
}

/// Pad or truncate a big-endian slice to exactly 32 bytes.
pub fn be_slice_to_32(src: &[u8]) -> ZacResult<[u8; 32]> {
    let mut out = [0u8; 32];
    if src.len() > 32 {
        return Err(ZacError::PointDeserialize(format!(
            "field element too large: {} bytes",
            src.len()
        )));
    }
    let pad = 32 - src.len();
    out[pad..].copy_from_slice(src);
    Ok(out)
}

/// Pad a little-endian slice to exactly 32 bytes. Rejects oversized inputs:
/// silent truncation would discard high-order bytes of a field element and
/// produce a different value, which is a soundness hazard.
pub fn le_slice_to_32(src: &[u8]) -> ZacResult<[u8; 32]> {
    if src.len() > 32 {
        return Err(ZacError::PointDeserialize(format!(
            "LE field element too large: {} bytes (max 32)",
            src.len()
        )));
    }
    let mut out = [0u8; 32];
    out[..src.len()].copy_from_slice(src);
    Ok(out)
}
