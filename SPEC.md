# ZAC File Format Specification — v1.0

> **Status:** Draft  
> **Authors:** ZAC contributors  
> **Date:** 2026-05-17

---

## Overview

The ZAC ecosystem defines two binary file formats for packaging and distributing
zero-knowledge proof circuits and their corresponding proofs:

| File       | Extension    | Purpose |
|------------|--------------|---------|
| Circuit    | `.zac`       | Verification key, circuit metadata, optional WASM witness generator |
| Proof      | `.zacproof`  | Cryptographic proof + public signals + circuit fingerprint |

The two-file design is intentional:

- **`.zac` files** are large (KB–MB) and change rarely; they are published once and cached.
- **`.zacproof` files** are small (KB) and are produced per-witness; they are passed around at runtime.
- **Security:** the `.zacproof` embeds the SHA-256 hash of the `.zac` it was proven against.
  A verifier can reject mismatched proofs without doing any elliptic-curve work.

---

## 1. Common Header Fields

### 1.1 Magic Bytes

| Format    | Magic           | Hex |
|-----------|-----------------|-----|
| `.zac`    | `ZAC!`          | `5A 41 43 21` |
| `.zacproof` | `ZAP!`        | `5A 41 50 21` |

### 1.2 Version

Bytes 4–5 (u16 little-endian): `(major << 8) | minor`.

This specification defines **version 1.0** (`0x01 0x00`).

A parser MUST reject any file whose major version differs from its own.

### 1.3 Checksum

All files end with a 4-byte CRC32 (IEEE 802.3 polynomial) computed over all
preceding bytes.  A parser MUST verify this before processing any other field.

---

## 2. `.zac` File Layout

```
Offset  Size  Type      Field
──────  ────  ────────  ─────────────────────────────────────────────
0       4     u8[4]     magic = "ZAC!"
4       2     u16_le    version  (major << 8 | minor)
6       2     u16_le    flags
8       2     u16_le    section_count
10      4     u32_le    file_size  (total bytes including checksum)
14      4     u32_le    meta_offset
18      4     u32_le    meta_len
22      4     u32_le    interface_offset
26      4     u32_le    interface_len
30      4     u32_le    vkey_offset
34      4     u32_le    vkey_len
38      4     u32_le    wasm_offset   (0 if not present)
42      4     u32_le    wasm_len      (0 if not present)
46      32    u8[32]    file_hash  (SHA-256 of bytes [0..end-4], i.e. excl. checksum)
78      …               section data  (META, INTERFACE, VKEY, WASM)
end-4   4     u32_le    crc32
```

### 2.1 Flags

| Bit | Name          | Meaning |
|-----|---------------|---------|
| 0   | `HAS_VKEY`    | VKEY section present |
| 1   | `HAS_WASM`    | WASM section embedded |
| 2   | `COMPRESSED`  | Section data is zstd-compressed |

### 2.2 META Section (JSON UTF-8)

```json
{
  "name":             "multiplier2",
  "version":          "1.0.0",
  "protocol":         "groth16",
  "curve":            "bn128",
  "compiler":         "circom",
  "compiler_version": "2.1.8",
  "created_at":       1715000000,
  "r1cs_hash":        "0xabc...",
  "author":           "Alice",
  "description":      "Proves a * b = c",
  "wasm_url":         null,
  "wasm_hash":        null
}
```

`protocol` values: `"groth16"`, `"plonk"`, `"fflonk"`, `"halo2"`  
`curve` values: `"bn128"`, `"bls12_381"`

### 2.3 INTERFACE Section (JSON UTF-8)

```json
{
  "public_inputs":  [{"name": "c", "type": "field"}],
  "private_inputs": [{"name": "a", "type": "field"}, {"name": "b", "type": "field"}],
  "outputs":        [],
  "constraints":    1,
  "wires":          4
}
```

### 2.4 VKEY Section (binary)

The VKEY section layout depends on the protocol and curve:

#### Groth16 / BN254

```
alpha_g1  : G1  =  64 bytes  (x: 32 BE, y: 32 BE)
beta_g2   : G2  = 128 bytes  (x0: 32, x1: 32, y0: 32, y1: 32 — all BE)
gamma_g2  : G2  = 128 bytes
delta_g2  : G2  = 128 bytes
ic_len    : u32_le
ic[]      : G1[ic_len]  (64 bytes each)
```

#### Groth16 / BLS12-381

Same structure but 48-byte coordinates:

```
alpha_g1  : G1  =  96 bytes  (x: 48 BE, y: 48 BE)
beta_g2   : G2  = 192 bytes  (x0: 48, x1: 48, y0: 48, y1: 48 — all BE)
gamma_g2  : G2  = 192 bytes
delta_g2  : G2  = 192 bytes
ic_len    : u32_le
ic[]      : G1[ic_len]  (96 bytes each)
```

#### Halo2 / BN254 (KZG)

```
params_len : u32_le
params[]   : ParamsKZG<Bn256>  (halo2_proofs serialization)
vk_len     : u32_le
vk[]       : VerifyingKey<G1Affine>  (halo2_proofs RawBytes format)
```

### 2.5 WASM Section

Raw WebAssembly binary.  If the circuit's WASM is too large to embed (typically
>2 MB), the `.zac` file omits it and stores a URL + hash in the META section:

```json
"wasm_url":  "https://example.com/circuits/mul.wasm",
"wasm_hash": "0xabc123…"
```

The `file_hash` field in the `.zac` header covers the file content **excluding**
the final 4-byte checksum.  It allows a `.zacproof` to bind to a specific `.zac`
version without re-hashing at verify time.

---

## 3. `.zacproof` File Layout

```
Offset  Size  Type     Field
──────  ────  ───────  ─────────────────────────────────────────────
0       4     u8[4]    magic = "ZAP!"
4       2     u16_le   version  (major << 8 | minor)
6       2     u16_le   flags    (reserved, 0)
8       32    u8[32]   zac_hash  (must equal ZacFile.file_hash)
40      1     u8       protocol  (see §3.1)
41      1     u8       curve     (see §3.2)
42      8     u64_le   timestamp (Unix seconds)
50      2     u16_le   public_count
52      …              proof_data  (see §3.3)
52+P    32*N           public_signals  (N = public_count)
end-4   4     u32_le   crc32
```

### 3.1 Protocol byte

| Value | Protocol  |
|-------|-----------|
| 0x01  | Groth16   |
| 0x02  | PLONK     |
| 0x03  | FFLonk    |
| 0x04  | Halo2     |

### 3.2 Curve byte

| Value | Curve       |
|-------|-------------|
| 0x01  | BN128/BN254 |
| 0x02  | BLS12-381   |

### 3.3 Proof data

#### Groth16 / BN254 — 256 bytes fixed

```
pi_a : G1  =  64 bytes
pi_b : G2  = 128 bytes
pi_c : G1  =  64 bytes
```

#### Groth16 / BLS12-381 — 384 bytes fixed

```
pi_a : G1  =  96 bytes  (48-byte coordinates)
pi_b : G2  = 192 bytes
pi_c : G1  =  96 bytes
```

#### Halo2 — variable length

```
proof_len  : u32_le
proof[]    : u8[proof_len]   (Blake2b transcript bytes)
n_cols     : u32_le
for each column:
  col_len  : u32_le
  values[] : u8[32 * col_len]  (Fr elements, LE)
```

#### PLONK / FFLonk — raw (bridge mode)

```
data_len : u32_le
data[]   : u8[data_len]  (raw snarkjs JSON bytes)
```

---

## 4. Verification Rules

A verifier MUST check these conditions before accepting a proof:

1. **Magic bytes** match the expected value.
2. **CRC32** checksum is correct.
3. **Version** major matches the supported major version.
4. **`zac_hash`** in the `.zacproof` equals the `file_hash` of the `.zac` file being verified against.
5. **Protocol and curve** in both files must match.
6. **`public_count`** in the `.zacproof` equals the number of public inputs declared in the `.zac` INTERFACE.
7. **Cryptographic proof** verifies against the VKEY and public signals.

---

## 5. Error Codes

| Code | Meaning |
|------|---------|
| 0x01 | Invalid magic bytes |
| 0x02 | Unsupported version |
| 0x03 | CRC32 checksum failure |
| 0x04 | SHA-256 hash mismatch (wrong `.zac` for this proof) |
| 0x05 | Protocol/curve mismatch |
| 0x06 | Public signal count mismatch |
| 0x07 | Invalid proof (verifier rejection) |
| 0x08 | Missing required section |
| 0x09 | Point deserialization failure |
| 0xFF | Unknown / internal error |

---

## 6. File Size Reference

| Protocol      | Curve      | `.zac` (typ.) | `.zacproof` |
|---------------|------------|---------------|-------------|
| Groth16       | BN254      | 1–5 MB        | 312–600 B   |
| Groth16       | BLS12-381  | 1–7 MB        | 456–900 B   |
| Halo2 (KZG)   | BN254      | 2–50 MB*      | 2–20 KB     |
| PLONK         | BN254      | 1–5 MB        | ~1 KB (raw) |

\* Halo2 `.zac` files embed KZG SRS parameters; for large circuits (k≥20) these
can exceed 1 GB.  Use `wasm_url` / `params_url` to reference externally hosted
parameters instead.

---

## 7. Design Decisions

**Why two files?**  
A single file would mix a large, rarely-changing artifact (the verification key)
with a small, frequently-produced one (the proof).  This conflicts with caching,
CDN delivery, and streaming workflows.

**Why CRC32 + SHA-256?**  
CRC32 is for fast corruption detection on read.  SHA-256 in the `.zacproof`'s
`zac_hash` field provides cryptographic binding — it proves the proof was
generated against a specific `.zac` without requiring the verifier to re-hash.

**Why zstd?**  
zstd achieves the best compression ratio among fast compressors, reaching
30–60% reduction on typical elliptic-curve point arrays, with minimal CPU
overhead during decompression.