//! Parsers for snarkjs `.zkey` (Groth16) and `.wtns` files.
//!
//! Both use the iden3 container format, all integers little-endian:
//! ```text
//! magic     : 4 bytes  "zkey" / "wtns"
//! version   : u32
//! nSections : u32
//! sections  : nSections × { type: u32, size: u64, data: [u8; size] }
//! ```
//!
//! Groth16 `.zkey` sections:
//! ```text
//!   1  protocol    u32, 1 = groth16
//!   2  header      primes, counts, alpha1 beta1 beta2 gamma2 delta1 delta2
//!   3  IC          (nPublic+1) G1
//!   4  coeffs      A and B matrix entries
//!   5  A           nVars G1
//!   6  B1          nVars G1
//!   7  B2          nVars G2
//!   8  C           (nVars-nPublic-1) G1
//!   9  H           domainSize G1, in the Lagrange basis of the odd coset
//! ```
//!
//! Points are affine, each coordinate little-endian **in Montgomery form**,
//! and the identity is all zeros. This module only slices bytes; decoding
//! them into curve types happens in [`super::prover`].

use std::{collections::HashMap, io::Cursor};

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::{ZacError, ZacResult};

pub const SECTION_PROTOCOL: u32 = 1;
pub const SECTION_G16_HEADER: u32 = 2;
pub const SECTION_IC: u32 = 3;
pub const SECTION_COEFFS: u32 = 4;
pub const SECTION_POINTS_A: u32 = 5;
pub const SECTION_POINTS_B1: u32 = 6;
pub const SECTION_POINTS_B2: u32 = 7;
pub const SECTION_POINTS_C: u32 = 8;
pub const SECTION_POINTS_H: u32 = 9;

const PROTOCOL_GROTH16: u32 = 1;

/// Largest field element the supported curves use (BLS12-381 Fq).
const MAX_FIELD_BYTES: usize = 48;

// ── Container ─────────────────────────────────────────────────────────────────

type Sections<'a> = HashMap<u32, &'a [u8]>;

fn read_container<'a>(bytes: &'a [u8], magic: &[u8; 4]) -> ZacResult<Sections<'a>> {
    let mut cur = Cursor::new(bytes);
    if read_bytes(&mut cur, 4)? != magic {
        return Err(ZacError::InvalidMagic);
    }
    let _version = cur.read_u32::<LittleEndian>()?;
    let n_sections = cur.read_u32::<LittleEndian>()?;

    let mut sections = HashMap::new();
    for _ in 0..n_sections {
        let kind = cur.read_u32::<LittleEndian>()?;
        let size = usize::try_from(cur.read_u64::<LittleEndian>()?).unwrap_or(usize::MAX);
        if sections.insert(kind, read_bytes(&mut cur, size)?).is_some() {
            return Err(ZacError::PointDeserialize(format!(
                "duplicate section {kind}"
            )));
        }
    }
    Ok(sections)
}

fn read_bytes<'a>(cur: &mut Cursor<&'a [u8]>, n: usize) -> ZacResult<&'a [u8]> {
    let start = cur.position() as usize;
    let end = start.saturating_add(n);
    let out = cur
        .get_ref()
        .get(start..end)
        .ok_or(ZacError::UnexpectedEof { offset: end })?;
    cur.set_position(end as u64);
    Ok(out)
}

fn read_field_size(cur: &mut Cursor<&[u8]>) -> ZacResult<usize> {
    let n = cur.read_u32::<LittleEndian>()? as usize;
    if n == 0 || n > MAX_FIELD_BYTES {
        return Err(ZacError::PointDeserialize(format!(
            "unsupported field size: {n} bytes"
        )));
    }
    Ok(n)
}

// ── .zkey ─────────────────────────────────────────────────────────────────────

/// Sections of a Groth16 `.zkey`, borrowed from the file bytes.
#[derive(Debug)]
pub struct ZkeyFile<'a> {
    sections: Sections<'a>,
}

impl<'a> ZkeyFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> ZacResult<Self> {
        let zkey = Self {
            sections: read_container(bytes, b"zkey")?,
        };
        let protocol = zkey.get(SECTION_PROTOCOL)?;
        if protocol != PROTOCOL_GROTH16.to_le_bytes() {
            return Err(ZacError::PointDeserialize(
                ".zkey is not a Groth16 proving key".into(),
            ));
        }
        Ok(zkey)
    }

    pub fn get(&self, kind: u32) -> ZacResult<&'a [u8]> {
        self.sections
            .get(&kind)
            .copied()
            .ok_or_else(|| ZacError::MissingSection {
                section_type: format!("zkey section {kind}"),
            })
    }
}

/// Section 2 of a Groth16 `.zkey`.
#[derive(Debug, Clone)]
pub struct Groth16Header<'a> {
    /// Base field modulus, little-endian. Its length is the coordinate size.
    pub q: &'a [u8],
    /// Scalar field modulus, little-endian.
    pub r: &'a [u8],
    pub n_vars: usize,
    pub n_public: usize,
    pub domain_size: usize,
    pub alpha1: &'a [u8],
    pub beta1: &'a [u8],
    pub beta2: &'a [u8],
    pub gamma2: &'a [u8],
    pub delta1: &'a [u8],
    pub delta2: &'a [u8],
}

impl<'a> Groth16Header<'a> {
    pub fn parse(data: &'a [u8]) -> ZacResult<Self> {
        let mut cur = Cursor::new(data);
        let n8q = read_field_size(&mut cur)?;
        let q = read_bytes(&mut cur, n8q)?;
        let n8r = read_field_size(&mut cur)?;
        let r = read_bytes(&mut cur, n8r)?;

        let n_vars = cur.read_u32::<LittleEndian>()? as usize;
        let n_public = cur.read_u32::<LittleEndian>()? as usize;
        let domain_size = cur.read_u32::<LittleEndian>()? as usize;
        if n_public >= n_vars {
            return Err(ZacError::PointDeserialize(format!(
                ".zkey: {n_public} public signals but only {n_vars} wires"
            )));
        }

        Ok(Self {
            q,
            r,
            n_vars,
            n_public,
            domain_size,
            alpha1: read_bytes(&mut cur, 2 * n8q)?,
            beta1: read_bytes(&mut cur, 2 * n8q)?,
            beta2: read_bytes(&mut cur, 4 * n8q)?,
            gamma2: read_bytes(&mut cur, 4 * n8q)?,
            delta1: read_bytes(&mut cur, 2 * n8q)?,
            delta2: read_bytes(&mut cur, 4 * n8q)?,
        })
    }
}

// ── Coefficients (section 4) ──────────────────────────────────────────────────

/// Which matrix a coefficient belongs to. snarkjs does not store C: for a
/// satisfying witness its evaluations are the products of A's and B's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matrix {
    A,
    B,
}

/// One non-zero entry of the A or B matrix.
#[derive(Debug, Clone, Copy)]
pub struct Coeff<'a> {
    pub matrix: Matrix,
    /// Row (constraint index).
    pub constraint: usize,
    /// Column (wire index).
    pub signal: usize,
    /// Little-endian `value · R²`, where R is the Montgomery radix.
    pub value: &'a [u8],
}

/// Iterate over section 4: `nCoeffs: u32`, then
/// `{ matrix: u32, constraint: u32, signal: u32, value: [u8; n8r] }`.
pub fn coeffs(
    data: &[u8],
    n8r: usize,
) -> ZacResult<impl ExactSizeIterator<Item = ZacResult<Coeff<'_>>>> {
    let (count, rest) = data
        .split_first_chunk::<4>()
        .ok_or(ZacError::UnexpectedEof { offset: 4 })?;
    let count = u32::from_le_bytes(*count) as usize;
    let entry = 12 + n8r;
    let needed = count.saturating_mul(entry);
    let body = rest
        .get(..needed)
        .ok_or(ZacError::UnexpectedEof { offset: needed })?;

    Ok(body.chunks_exact(entry).map(|e| {
        let word = |i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
        let matrix = match word(0) {
            0 => Matrix::A,
            1 => Matrix::B,
            m => {
                return Err(ZacError::PointDeserialize(format!(
                    ".zkey: invalid coefficient matrix {m}"
                )))
            }
        };
        Ok(Coeff {
            matrix,
            constraint: word(4) as usize,
            signal: word(8) as usize,
            value: &e[12..],
        })
    }))
}

// ── .wtns ─────────────────────────────────────────────────────────────────────

/// A snarkjs `.wtns` witness, borrowed from the file bytes.
///
/// ```text
/// section 1: n8 u32 | prime [u8; n8] | nWitness u32
/// section 2: nWitness × n8 bytes, little-endian (not Montgomery)
/// ```
#[derive(Debug)]
pub struct WtnsFile<'a> {
    /// Field modulus, little-endian. Its length is the element size.
    pub prime: &'a [u8],
    pub n_witness: usize,
    values: &'a [u8],
}

impl<'a> WtnsFile<'a> {
    pub fn parse(bytes: &'a [u8]) -> ZacResult<Self> {
        let sections = read_container(bytes, b"wtns")?;
        let section = |kind: u32, name: &str| {
            sections
                .get(&kind)
                .copied()
                .ok_or_else(|| ZacError::MissingSection {
                    section_type: format!("wtns {name}"),
                })
        };

        let mut cur = Cursor::new(section(1, "header")?);
        let n8 = read_field_size(&mut cur)?;
        let prime = read_bytes(&mut cur, n8)?;
        let n_witness = cur.read_u32::<LittleEndian>()? as usize;

        let needed = n_witness.saturating_mul(n8);
        let values = section(2, "data")?
            .get(..needed)
            .ok_or(ZacError::UnexpectedEof { offset: needed })?;

        Ok(Self {
            prime,
            n_witness,
            values,
        })
    }

    /// Witness values in wire order. Wire 0 is the constant 1.
    pub fn values(&self) -> impl Iterator<Item = &'a [u8]> {
        self.values.chunks_exact(self.prime.len())
    }
}
