use crate::error::{ZacError, ZacResult};
use serde::{Deserialize, Serialize};

// ── Constants ────────────────────────────────────────────────────────────────

pub const MAGIC_ZAC: [u8; 4] = *b"ZAC!"; // [0x5A, 0x41, 0x43, 0x21] — sniff-friendly
pub const MAGIC_ZAP: [u8; 4] = *b"ZAP!"; // [0x5A, 0x41, 0x50, 0x21]
pub const SUPPORTED_MAJOR: u8 = 1;

/// Size of a single section index entry in bytes.
pub const SECTION_INDEX_ENTRY_SIZE: usize = 12;

// ── Parser safety limits ─────────────────────────────────────────────────────
//
// These bound the work an attacker-controlled `.zac` / `.zacproof` can force
// us to perform during parsing. Honest files are well below all of these.

/// Maximum size of a single decompressed section. Caps zstd decompression
/// bombs (a tiny compressed payload that expands to gigabytes).
pub const MAX_SECTION_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024; // 256 MiB

/// Maximum size for the META JSON section. META is a small descriptor —
/// 1 MiB is two orders of magnitude above realistic use.
pub const MAX_META_JSON_SIZE: usize = 1024 * 1024; // 1 MiB

/// Maximum number of public signals in a `.zacproof`. Real circuits have
/// dozens; 4096 absorbs application-circuit lookups without being exploitable.
pub const MAX_PUBLIC_SIGNALS: usize = 4096;

/// Maximum Halo2 transcript length in a `.zacproof`.
pub const MAX_HALO2_PROOF_SIZE: usize = 16 * 1024 * 1024; // 16 MiB

/// Maximum PLONK / FFLonk payload in a `.zacproof`. snarkjs proofs are ~2 KB.
pub const MAX_RAW_PROOF_SIZE: usize = 1024 * 1024; // 1 MiB

// ── Flags ────────────────────────────────────────────────────────────────────

pub struct ZacFlags(pub u16);

impl ZacFlags {
    pub const HAS_WASM: u16 = 1 << 0;
    pub const HAS_VKEY: u16 = 1 << 1;
    pub const COMPRESSED: u16 = 1 << 2;

    pub fn has_wasm(&self) -> bool {
        self.0 & Self::HAS_WASM != 0
    }
    pub fn has_vkey(&self) -> bool {
        self.0 & Self::HAS_VKEY != 0
    }
    pub fn compressed(&self) -> bool {
        self.0 & Self::COMPRESSED != 0
    }
}

// ── Protocol ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Groth16,
    Plonk,
    Fflonk,
    Halo2,
}

impl Protocol {
    pub fn from_byte(b: u8) -> ZacResult<Self> {
        match b {
            0x01 => Ok(Self::Groth16),
            0x02 => Ok(Self::Plonk),
            0x03 => Ok(Self::Fflonk),
            0x04 => Ok(Self::Halo2),
            _ => Err(ZacError::UnknownProtocol(b)),
        }
    }

    pub fn to_byte(self) -> u8 {
        match self {
            Self::Groth16 => 0x01,
            Self::Plonk => 0x02,
            Self::Fflonk => 0x03,
            Self::Halo2 => 0x04,
        }
    }

    pub fn from_str_meta(s: &str) -> ZacResult<Self> {
        match s {
            "groth16" => Ok(Self::Groth16),
            "plonk" => Ok(Self::Plonk),
            "fflonk" => Ok(Self::Fflonk),
            "halo2" => Ok(Self::Halo2),
            _ => Err(ZacError::UnknownProtocol(0xFF)),
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Groth16 => "groth16",
            Self::Plonk => "plonk",
            Self::Fflonk => "fflonk",
            Self::Halo2 => "halo2",
        };
        write!(f, "{s}")
    }
}

// ── Curve ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Curve {
    Bn128,
    Bls12_381,
    Bls12_377,
    Pasta,
}

impl Curve {
    pub fn from_byte(b: u8) -> ZacResult<Self> {
        match b {
            0x01 => Ok(Self::Bn128),
            0x02 => Ok(Self::Bls12_381),
            0x03 => Ok(Self::Bls12_377),
            0x04 => Ok(Self::Pasta),
            _ => Err(ZacError::UnknownCurve(b)),
        }
    }

    pub fn to_byte(self) -> u8 {
        match self {
            Self::Bn128 => 0x01,
            Self::Bls12_381 => 0x02,
            Self::Bls12_377 => 0x03,
            Self::Pasta => 0x04,
        }
    }

    pub fn from_str_meta(s: &str) -> ZacResult<Self> {
        match s {
            "bn128" => Ok(Self::Bn128),
            // snarkjs writes "bls12381"; "bls12_381" is the name META uses.
            "bls12_381" | "bls12381" => Ok(Self::Bls12_381),
            "bls12_377" => Ok(Self::Bls12_377),
            "pasta" => Ok(Self::Pasta),
            _ => Err(ZacError::UnknownCurve(0xFF)),
        }
    }
}

impl std::fmt::Display for Curve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Bn128 => "bn128",
            Self::Bls12_381 => "bls12_381",
            Self::Bls12_377 => "bls12_377",
            Self::Pasta => "pasta",
        };
        write!(f, "{s}")
    }
}

// ── Section type ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionType {
    Meta,
    Interface,
    Vkey,
    Wasm,
    Reserved,
}

impl SectionType {
    pub fn from_byte(b: u8) -> ZacResult<Self> {
        match b {
            0x01 => Ok(Self::Meta),
            0x02 => Ok(Self::Interface),
            0x03 => Ok(Self::Vkey),
            0x04 => Ok(Self::Wasm),
            0xFF => Ok(Self::Reserved),
            _ => Err(ZacError::UnknownSectionType(b)),
        }
    }

    pub fn to_byte(self) -> u8 {
        match self {
            Self::Meta => 0x01,
            Self::Interface => 0x02,
            Self::Vkey => 0x03,
            Self::Wasm => 0x04,
            Self::Reserved => 0xFF,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Meta => "META",
            Self::Interface => "INTERFACE",
            Self::Vkey => "VKEY",
            Self::Wasm => "WASM",
            Self::Reserved => "RESERVED",
        }
    }
}

// ── Section index entry ───────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct SectionEntry {
    pub section_type: SectionType,
    /// Absolute offset from start of file.
    pub offset: u32,
    pub size: u32,
    /// Per-section flags (3 bytes); bit 0 = compressed, bit 1 = optional.
    pub section_flags: [u8; 3],
}

impl SectionEntry {
    pub fn is_compressed(&self) -> bool {
        self.section_flags[0] & 0x01 != 0
    }
    pub fn is_optional(&self) -> bool {
        self.section_flags[0] & 0x02 != 0
    }
}

// ── META section JSON ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaSection {
    pub name: String,
    pub version: String,
    pub protocol: String,
    pub curve: String,
    pub compiler: String,
    pub compiler_version: String,
    pub created_at: i64,
    pub r1cs_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// External WASM URL (large-circuit case, §1.7)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_hash: Option<String>,
    /// Lowercase hex `0x...` SHA-256 of the canonical VKEY section bytes
    /// (decompressed). Lets an external party verify that a given .zac
    /// embeds a specific VKey without parsing the whole file, and lets
    /// the verifier double-check that VKEY hasn't been swapped for a
    /// different one with the same circuit shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vk_fingerprint: Option<String>,
}

impl MetaSection {
    pub fn protocol(&self) -> ZacResult<Protocol> {
        Protocol::from_str_meta(&self.protocol)
    }

    pub fn curve(&self) -> ZacResult<Curve> {
        Curve::from_str_meta(&self.curve)
    }
}

// ── INTERFACE section JSON ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalDef {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceSection {
    pub public_inputs: Vec<SignalDef>,
    pub private_inputs: Vec<SignalDef>,
    pub outputs: Vec<SignalDef>,
    pub constraints: u64,
    pub wires: u64,
}

impl InterfaceSection {
    pub fn public_input_count(&self) -> u16 {
        self.public_inputs.len() as u16
    }
}

// ── Raw section bytes ─────────────────────────────────────────────────────────

/// Decompressed payload of a section.
#[derive(Debug, Clone)]
pub struct SectionData {
    pub section_type: SectionType,
    pub data: Vec<u8>,
}
