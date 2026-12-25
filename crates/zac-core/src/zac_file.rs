use std::{fs, io::Read, path::Path};

use sha2::{Digest, Sha256};

use crate::{
    error::{ZacError, ZacResult},
    types::{
        InterfaceSection, MetaSection, SectionData, SectionEntry, SectionType, ZacFlags, MAGIC_ZAC,
        MAX_META_JSON_SIZE, MAX_SECTION_DECOMPRESSED_SIZE, SECTION_INDEX_ENTRY_SIZE,
        SUPPORTED_MAJOR,
    },
};

// ── Bounded zstd decompression ───────────────────────────────────────────────
//
// `zstd::decode_all` has no output cap. A malicious `.zac` can carry a
// kilobyte-sized compressed section that decompresses to gigabytes and OOM
// the verifier. Read at most MAX+1 bytes; if MAX+1 were produced, the source
// was over the limit (any honest section fits inside MAX).
fn bounded_decompress(raw: &[u8]) -> ZacResult<Vec<u8>> {
    let cap = MAX_SECTION_DECOMPRESSED_SIZE as u64;
    let mut out = Vec::new();
    zstd_reader(raw)?
        .take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|e| ZacError::DecompressError(e.to_string()))?;
    if out.len() > MAX_SECTION_DECOMPRESSED_SIZE {
        return Err(ZacError::DecompressError(format!(
            "section decompresses to more than {MAX_SECTION_DECOMPRESSED_SIZE} bytes (cap)",
        )));
    }
    Ok(out)
}

#[cfg(not(target_family = "wasm"))]
fn zstd_reader(raw: &[u8]) -> ZacResult<impl Read + '_> {
    zstd::Decoder::new(raw).map_err(|e| ZacError::DecompressError(e.to_string()))
}

#[cfg(target_family = "wasm")]
fn zstd_reader(raw: &[u8]) -> ZacResult<impl Read + '_> {
    ruzstd::decoding::StreamingDecoder::new(raw)
        .map_err(|e| ZacError::DecompressError(e.to_string()))
}

#[cfg(not(target_family = "wasm"))]
fn compress(raw: &[u8]) -> ZacResult<Vec<u8>> {
    zstd::encode_all(raw, 3).map_err(|e| ZacError::DecompressError(e.to_string()))
}

#[cfg(target_family = "wasm")]
fn compress(raw: &[u8]) -> ZacResult<Vec<u8>> {
    use ruzstd::encoding::{compress_to_vec, CompressionLevel};
    Ok(compress_to_vec(raw, CompressionLevel::Fastest))
}

// ── Public struct ─────────────────────────────────────────────────────────────

/// A parsed `.zac` file held entirely in memory.
#[derive(Debug)]
pub struct ZacFile {
    pub version_major: u8,
    pub version_minor: u8,
    pub flags: u16,
    pub meta: MetaSection,
    pub interface: InterfaceSection,
    /// Raw (decompressed) verification key bytes.
    pub vkey_bytes: Vec<u8>,
    /// Raw (decompressed) WASM bytes, absent when HAS_WASM flag is 0.
    pub wasm_bytes: Option<Vec<u8>>,
    /// SHA-256 of the entire file excluding the final 4-byte checksum.
    pub file_hash: [u8; 32],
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
        let version_raw = u16::from_le_bytes([bytes[4], bytes[5]]);
        let version_major = (version_raw >> 8) as u8;
        let version_minor = (version_raw & 0xFF) as u8;

        if version_major != SUPPORTED_MAJOR {
            return Err(ZacError::UnsupportedVersion {
                major: version_major,
                minor: version_minor,
            });
        }

        // ── Flags ─────────────────────────────────────────────────────────────
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let zac_flags = ZacFlags(flags);

        // ── Section count ─────────────────────────────────────────────────────
        let section_count = bytes[8] as usize;
        let index_start = 9_usize;
        let index_end = index_start + section_count * SECTION_INDEX_ENTRY_SIZE;

        if bytes.len() < index_end + 4 {
            return Err(ZacError::UnexpectedEof { offset: index_end });
        }

        // ── CRC32 checksum ────────────────────────────────────────────────────
        let checksum_offset = bytes.len() - 4;
        let stored_crc = u32::from_le_bytes(
            bytes[checksum_offset..checksum_offset + 4]
                .try_into()
                .unwrap(),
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

            let section_type = SectionType::from_byte(e[0])?;
            let offset = u32::from_le_bytes(e[1..5].try_into().unwrap());
            let size = u32::from_le_bytes(e[5..9].try_into().unwrap());
            let section_flags = [e[9], e[10], e[11]];

            entries.push(SectionEntry {
                section_type,
                offset,
                size,
                section_flags,
            });
        }

        // Every section must live entirely between the header and the trailing
        // CRC, and sections must not overlap. Overlap is not just sloppy: it
        // lets a single byte range be reinterpreted under multiple section
        // types, which would let a malicious file present different content
        // to different parsers.
        {
            for (i, e) in entries.iter().enumerate() {
                if entries[..i]
                    .iter()
                    .any(|p| p.section_type == e.section_type)
                {
                    return Err(ZacError::PointDeserialize(format!(
                        "duplicate {} section",
                        e.section_type.name()
                    )));
                }
            }
            let mut by_offset = entries.clone();
            by_offset.sort_by_key(|e| e.offset);
            for w in by_offset.windows(2) {
                let end = (w[0].offset as usize).saturating_add(w[0].size as usize);
                if end > w[1].offset as usize {
                    return Err(ZacError::PointDeserialize(format!(
                        "sections overlap: {:?} [{}..{}) into {:?} @ {}",
                        w[0].section_type, w[0].offset, end, w[1].section_type, w[1].offset,
                    )));
                }
            }
            // Final section's end must not exceed the body (before checksum).
            if let Some(last) = by_offset.last() {
                let end = (last.offset as usize).saturating_add(last.size as usize);
                if end > checksum_offset {
                    return Err(ZacError::PointDeserialize(format!(
                        "section {:?} runs past file body ({} > {})",
                        last.section_type, end, checksum_offset,
                    )));
                }
            }
            // The first section must start after the header and index.
            if let Some(first) = by_offset.first() {
                if (first.offset as usize) < index_end {
                    return Err(ZacError::PointDeserialize(format!(
                        "section {:?} overlaps header/index (offset {} < {})",
                        first.section_type, first.offset, index_end,
                    )));
                }
            }
        }

        // ── Read + decompress each section ────────────────────────────────────
        let global_compressed = zac_flags.compressed();

        let read_section = |entry: &SectionEntry| -> ZacResult<SectionData> {
            let start = entry.offset as usize;
            let end = start + entry.size as usize;

            if bytes.len() < end {
                return Err(ZacError::UnexpectedEof { offset: end });
            }

            let raw = &bytes[start..end];

            let data = if entry.is_compressed() || global_compressed {
                bounded_decompress(raw)?
            } else {
                raw.to_vec()
            };

            Ok(SectionData {
                section_type: entry.section_type,
                data,
            })
        };

        // ── Locate required sections ──────────────────────────────────────────
        let find = |t: SectionType| entries.iter().find(|e| e.section_type == t);

        let meta_entry = find(SectionType::Meta).ok_or_else(|| ZacError::MissingSection {
            section_type: "META".into(),
        })?;
        let iface_entry = find(SectionType::Interface).ok_or_else(|| ZacError::MissingSection {
            section_type: "INTERFACE".into(),
        })?;

        // Flags and index must agree in both directions (SPEC §2.3).
        for (flag, kind) in [
            (zac_flags.has_vkey(), SectionType::Vkey),
            (zac_flags.has_wasm(), SectionType::Wasm),
        ] {
            if !flag && find(kind).is_some() {
                return Err(ZacError::PointDeserialize(format!(
                    "{} section present but its header flag is not set",
                    kind.name()
                )));
            }
        }

        // VKEY is required when HAS_VKEY flag is set
        let vkey_entry = if zac_flags.has_vkey() {
            Some(
                find(SectionType::Vkey).ok_or_else(|| ZacError::MissingSection {
                    section_type: "VKEY".into(),
                })?,
            )
        } else {
            None
        };

        let wasm_entry = if zac_flags.has_wasm() {
            Some(
                find(SectionType::Wasm).ok_or_else(|| ZacError::MissingSection {
                    section_type: "WASM".into(),
                })?,
            )
        } else {
            None
        };

        // ── Deserialize ───────────────────────────────────────────────────────
        let meta_sec = read_section(meta_entry)?;
        let iface_sec = read_section(iface_entry)?;

        // META is a small descriptor; reject pathologically large blobs that
        // would force serde_json to allocate before any structural validation.
        if meta_sec.data.len() > MAX_META_JSON_SIZE {
            return Err(ZacError::DecompressError(format!(
                "META JSON section is {} bytes, exceeds limit of {}",
                meta_sec.data.len(),
                MAX_META_JSON_SIZE,
            )));
        }
        if iface_sec.data.len() > MAX_META_JSON_SIZE {
            return Err(ZacError::DecompressError(format!(
                "INTERFACE JSON section is {} bytes, exceeds limit of {}",
                iface_sec.data.len(),
                MAX_META_JSON_SIZE,
            )));
        }

        let meta: MetaSection = serde_json::from_slice(&meta_sec.data)?;
        let interface: InterfaceSection = serde_json::from_slice(&iface_sec.data)?;

        let vkey_bytes = match vkey_entry {
            Some(e) => read_section(e)?.data,
            None => Vec::new(),
        };

        let wasm_bytes = match wasm_entry {
            Some(e) => Some(read_section(e)?.data),
            None => None,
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
        let compressed = ZacFlags(self.flags).compressed();

        // Prepare section payloads
        let meta_json = serde_json::to_vec(&self.meta)?;
        let iface_json = serde_json::to_vec(&self.interface)?;

        let maybe_compress = |raw: &[u8]| -> ZacResult<Vec<u8>> {
            if compressed {
                compress(raw)
            } else {
                Ok(raw.to_vec())
            }
        };

        let meta_data = maybe_compress(&meta_json)?;
        let iface_data = maybe_compress(&iface_json)?;
        let vkey_data = maybe_compress(&self.vkey_bytes)?;
        let wasm_data: Option<Vec<u8>> =
            self.wasm_bytes.as_deref().map(maybe_compress).transpose()?;

        // Build section list
        struct Section {
            kind: SectionType,
            data: Vec<u8>,
        }

        // Derive the presence flags from the content so the header can never
        // contradict the section index.
        let has_vkey = ZacFlags(self.flags).has_vkey() || !self.vkey_bytes.is_empty();
        let mut flags = self.flags & !(ZacFlags::HAS_VKEY | ZacFlags::HAS_WASM);
        if has_vkey {
            flags |= ZacFlags::HAS_VKEY;
        }
        if wasm_data.is_some() {
            flags |= ZacFlags::HAS_WASM;
        }

        let mut sections = vec![
            Section {
                kind: SectionType::Meta,
                data: meta_data,
            },
            Section {
                kind: SectionType::Interface,
                data: iface_data,
            },
        ];
        if has_vkey {
            sections.push(Section {
                kind: SectionType::Vkey,
                data: vkey_data,
            });
        }
        if let Some(w) = wasm_data {
            sections.push(Section {
                kind: SectionType::Wasm,
                data: w,
            });
        }

        let section_count = sections.len() as u8;
        let index_size = section_count as usize * SECTION_INDEX_ENTRY_SIZE;
        let header_size = 9 + index_size;

        // Calculate offsets for each section
        let mut cursor = header_size;
        let mut offsets = Vec::with_capacity(sections.len());
        for s in &sections {
            offsets.push(cursor);
            cursor += s.data.len();
        }
        // Offsets and sizes are u32 on disk; refuse to write truncated ones.
        if u32::try_from(cursor).is_err() {
            return Err(ZacError::PointDeserialize(format!(
                "file body is {cursor} bytes, exceeds the format's 4 GiB limit"
            )));
        }

        // Write header
        let mut out = Vec::with_capacity(cursor + 4);
        out.extend_from_slice(&MAGIC_ZAC);

        let version_raw = ((self.version_major as u16) << 8) | self.version_minor as u16;
        out.extend_from_slice(&version_raw.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.push(section_count);

        // Write section index
        let per_section_flag: u8 = if compressed { 0x01 } else { 0x00 };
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
