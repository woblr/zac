use std::{
    fs,
    io::Cursor,
    path::Path,
};

use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    types::{
        InterfaceSection, MetaSection, SectionData, SectionEntry, SectionType,
        ZacFlags, MAGIC_ZAC, SECTION_INDEX_ENTRY_SIZE, SUPPORTED_MAJOR,
    },
};

// ── Public struct ─────────────────────────────────────────────────────────────

/// A parsed `.zac` file held entirely in memory.
#[derive(Debug)]
pub struct ZacFile {
    pub version_major: u8,
    pub version_minor: u8,
    pub flags:         u16,
    pub meta:          MetaSection,
    pub interface:     InterfaceSection,
    /// Raw (decompressed) verification key bytes.
    pub vkey_bytes:    Vec<u8>,
    /// Raw (decompressed) WASM bytes, absent when HAS_WASM flag is 0.
    pub wasm_bytes:    Option<Vec<u8>>,
    /// SHA-256 of the entire file excluding the final 4-byte checksum.
    pub file_hash:     [u8; 32],
}

impl ZacFile {
    // ── Load ──────────────────────────────────────────────────────────────────

    pub fn load(path: impl AsRef<Path>) -> ZacResult<Self> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> ZacResult<Self> {
        if bytes.len() < 9 {
            return Err(ZacError::UnexpectedEof { offset: 0 });
        }

        // ── Magic ─────────────────────────────────────────────────────────────
        if bytes[0..4] != MAGIC_ZAC {
            return Err(ZacError::InvalidMagic);
        }

        // ── Version ───────────────────────────────────────────────────────────
        let version_raw    = u16::from_le_bytes([bytes[4], bytes[5]]);
        let version_major  = (version_raw >> 8) as u8;
        let version_minor  = (version_raw & 0xFF) as u8;

        if version_major != SUPPORTED_MAJOR {
            return Err(ZacError::UnsupportedVersion { major: version_major, minor: version_minor });
        }

        // ── Flags ─────────────────────────────────────────────────────────────
        let flags      = u16::from_le_bytes([bytes[6], bytes[7]]);
        let zac_flags  = ZacFlags(flags);

        // ── Section count ─────────────────────────────────────────────────────
        let section_count = bytes[8] as usize;
        let index_start   = 9_usize;
        let index_end     = index_start + section_count * SECTION_INDEX_ENTRY_SIZE;

        if bytes.len() < index_end + 4 {
            return Err(ZacError::UnexpectedEof { offset: index_end });
        }

        // ── CRC32 checksum ────────────────────────────────────────────────────
        let checksum_offset = bytes.len() - 4;
        let stored_crc = u32::from_le_bytes(
            bytes[checksum_offset..checksum_offset + 4].try_into().unwrap(),
        );
        let computed_crc = crc32fast::hash(&bytes[..checksum_offset]);
        if stored_crc != computed_crc {
            return Err(ZacError::CorruptChecksum);
        }

        // ── File hash (for ZAC_HASH in .zacproof) ─────────────────────────────
        let mut hasher = Sha256::new();
        hasher.update(&bytes[..checksum_offset]);
        let file_hash: [u8; 32] = hasher.finalize().into();

        // ── Parse section index ───────────────────────────────────────────────
        let mut entries = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let base = index_start + i * SECTION_INDEX_ENTRY_SIZE;
            let e = &bytes[base..base + SECTION_INDEX_ENTRY_SIZE];

            let section_type  = SectionType::from_byte(e[0])?;
            let offset        = u32::from_le_bytes(e[1..5].try_into().unwrap());
            let size          = u32::from_le_bytes(e[5..9].try_into().unwrap());
            let section_flags = [e[9], e[10], e[11]];

            entries.push(SectionEntry { section_type, offset, size, section_flags });
        }

        // ── Read + decompress each section ────────────────────────────────────
        let global_compressed = zac_flags.compressed();

        let read_section = |entry: &SectionEntry| -> ZacResult<SectionData> {
            let start = entry.offset as usize;
            let end   = start + entry.size as usize;

            if bytes.len() < end {
                return Err(ZacError::UnexpectedEof { offset: end });
            }

            let raw = &bytes[start..end];

            let data = if entry.is_compressed() || global_compressed {
                zstd::decode_all(Cursor::new(raw))
                    .map_err(|e| ZacError::DecompressError(e.to_string()))?
            } else {
                raw.to_vec()
            };

            Ok(SectionData { section_type: entry.section_type, data })
        };

        // ── Locate required sections ──────────────────────────────────────────
        let find = |t: SectionType| entries.iter().find(|e| e.section_type == t);

        let meta_entry = find(SectionType::Meta).ok_or_else(|| ZacError::MissingSection {
            section_type: "META".into(),
        })?;
        let iface_entry = find(SectionType::Interface).ok_or_else(|| ZacError::MissingSection {
            section_type: "INTERFACE".into(),
        })?;

        // VKEY is required when HAS_VKEY flag is set
        let vkey_entry = if zac_flags.has_vkey() {
            Some(find(SectionType::Vkey).ok_or_else(|| ZacError::MissingSection {
                section_type: "VKEY".into(),
            })?)
        } else {
            None
        };

        let wasm_entry = if zac_flags.has_wasm() {
            Some(find(SectionType::Wasm).ok_or_else(|| ZacError::MissingSection {
                section_type: "WASM".into(),
            })?)
        } else {
            None
        };

        // ── Deserialize ───────────────────────────────────────────────────────
        let meta_sec  = read_section(meta_entry)?;
        let iface_sec = read_section(iface_entry)?;

        let meta:      MetaSection      = serde_json::from_slice(&meta_sec.data)?;
        let interface: InterfaceSection = serde_json::from_slice(&iface_sec.data)?;

        let vkey_bytes = match vkey_entry {
            Some(e) => read_section(e)?.data,
            None    => Vec::new(),
        };

        let wasm_bytes = match wasm_entry {
            Some(e) => Some(read_section(e)?.data),
            None    => None,
        };

        Ok(Self {
            version_major,
            version_minor,
            flags,
            meta,
            interface,
            vkey_bytes,
            wasm_bytes,
            file_hash,
        })
    }

    // ── Write ─────────────────────────────────────────────────────────────────

    /// Serialize the `ZacFile` back to binary and write to `path`.
    pub fn save(&self, path: impl AsRef<Path>) -> ZacResult<()> {
        let bytes = self.to_bytes()?;
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Serialize to binary bytes.
    pub fn to_bytes(&self) -> ZacResult<Vec<u8>> {
        let compress = ZacFlags(self.flags).compressed();

        // Prepare section payloads
        let meta_json  = serde_json::to_vec(&self.meta)?;
        let iface_json = serde_json::to_vec(&self.interface)?;

        let maybe_compress = |raw: &[u8]| -> ZacResult<Vec<u8>> {
            if compress {
                zstd::encode_all(raw, 3)
                    .map_err(|e| ZacError::DecompressError(e.to_string()))
            } else {
                Ok(raw.to_vec())
            }
        };

        let meta_data  = maybe_compress(&meta_json)?;
        let iface_data = maybe_compress(&iface_json)?;
        let vkey_data  = maybe_compress(&self.vkey_bytes)?;
        let wasm_data: Option<Vec<u8>> = self.wasm_bytes
            .as_deref()
            .map(|w| maybe_compress(w))
            .transpose()?;

        // Build section list
        struct Section {
            kind: SectionType,
            data: Vec<u8>,
        }

        let mut sections = vec![
            Section { kind: SectionType::Meta,      data: meta_data  },
            Section { kind: SectionType::Interface, data: iface_data },
            Section { kind: SectionType::Vkey,      data: vkey_data  },
        ];
        if let Some(w) = wasm_data {
            sections.push(Section { kind: SectionType::Wasm, data: w });
        }

        let section_count = sections.len() as u8;
        let index_size    = section_count as usize * SECTION_INDEX_ENTRY_SIZE;
        let header_size   = 9 + index_size;

        // Calculate offsets for each section
        let mut cursor = header_size;
        let mut offsets = Vec::with_capacity(sections.len());
        for s in &sections {
            offsets.push(cursor);
            cursor += s.data.len();
        }

        // Write header
        let mut out = Vec::with_capacity(cursor + 4);
        out.extend_from_slice(&MAGIC_ZAC);

        let version_raw = ((self.version_major as u16) << 8) | self.version_minor as u16;
        out.extend_from_slice(&version_raw.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.push(section_count);

        // Write section index
        let per_section_flag: u8 = if compress { 0x01 } else { 0x00 };
        for (i, s) in sections.iter().enumerate() {
            out.push(s.kind.to_byte());
            out.extend_from_slice(&(offsets[i] as u32).to_le_bytes());
            out.extend_from_slice(&(s.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&[per_section_flag, 0x00, 0x00]);
        }

        // Write section data
        for s in &sections {
            out.extend_from_slice(&s.data);
        }

        // Append CRC32
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());

        Ok(out)
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    pub fn version_string(&self) -> String {
        format!("{}.{}", self.version_major, self.version_minor)
    }

    pub fn public_input_count(&self) -> u16 {
        self.interface.public_input_count()
    }
}