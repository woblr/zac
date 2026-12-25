use thiserror::Error;

/// Spec-defined error codes (§6)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidMagic = 0x01,
    UnsupportedVersion = 0x02,
    CorruptChecksum = 0x03,
    HashMismatch = 0x04,
    ProtocolMismatch = 0x05,
    CurveMismatch = 0x06,
    InputCountMismatch = 0x07,
    InvalidProof = 0x08,
    MissingSection = 0x09,
    DecompressError = 0x0A,
}

#[derive(Debug, Error)]
pub enum ZacError {
    #[error("[0x01] Invalid magic bytes — expected ZAC! or ZAP!")]
    InvalidMagic,

    #[error("[0x02] Unsupported version: {major}.{minor}")]
    UnsupportedVersion { major: u8, minor: u8 },

    #[error("[0x03] Corrupt checksum — file is damaged")]
    CorruptChecksum,

    #[error("[0x04] ZAC hash mismatch — proof does not belong to this circuit")]
    HashMismatch,

    #[error("[0x05] Protocol mismatch: proof={proof:?}, circuit={circuit:?}")]
    ProtocolMismatch {
        proof: crate::types::Protocol,
        circuit: crate::types::Protocol,
    },

    #[error("[0x06] Curve mismatch: proof={proof:?}, circuit={circuit:?}")]
    CurveMismatch {
        proof: crate::types::Curve,
        circuit: crate::types::Curve,
    },

    #[error(
        "[0x07] Public signal count mismatch: proof has {proof}, interface expects {interface}"
    )]
    InputCountMismatch { proof: u16, interface: u16 },

    #[error("[0x08] Proof verification failed — invalid proof")]
    InvalidProof,

    #[error("[0x09] Missing required section: {section_type}")]
    MissingSection { section_type: String },

    #[error("[0x0A] Decompression error: {0}")]
    DecompressError(String),

    // Non-spec I/O and parse errors
    #[error("Public signals do not match the proof's Halo2 instance columns")]
    PublicSignalMismatch,

    #[error("The witness does not satisfy the circuit")]
    UnsatisfiedWitness,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("Curve/point deserialization error: {0}")]
    PointDeserialize(String),

    #[error("Unexpected end of file at offset {offset}")]
    UnexpectedEof { offset: usize },

    #[error("Invalid section type byte: 0x{0:02X}")]
    UnknownSectionType(u8),

    #[error("Invalid protocol byte: 0x{0:02X}")]
    UnknownProtocol(u8),

    #[error("Invalid curve byte: 0x{0:02X}")]
    UnknownCurve(u8),
}

pub type ZacResult<T> = Result<T, ZacError>;
