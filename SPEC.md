# ZAC File Format Specification — v1.0

> **Status:** Stable v1.0
> **Authors:** ZAC contributors
> **Date:** 2026-05-17

---

## Overview

The ZAC ecosystem defines two binary file formats for packaging and distributing
zero-knowledge proof circuits and their corresponding proofs:

| File       | Extension    | Purpose                                                             |
|------------|--------------|---------------------------------------------------------------------|
| Circuit    | `.zac`       | Verification key, circuit metadata, optional WASM witness generator |
| Proof      | `.zacproof`  | Cryptographic proof + public signals + circuit fingerprint          |

The two-file design is intentional:

- **`.zac` files** are large (KB–MB) and change rarely; they are published once and cached.
- **`.zacproof` files** are small (B–KB) and are produced per-witness.
- **Cryptographic binding:** every `.zacproof` embeds `SHA-256(.zac body)`. A
  verifier can reject mismatched proofs without doing any elliptic-curve work.

---

## 1. Common Header Fields

### 1.1 Magic Bytes

| Format       | Magic   | Hex             |
|--------------|---------|-----------------|
| `.zac`       | `ZAC!`  | `5A 41 43 21`   |
| `.zacproof`  | `ZAP!`  | `5A 41 50 21`   |

### 1.2 Version

Bytes 4–5 (u16 little-endian): `(major << 8) | minor`. This specification
defines **version 1.0** (`0x0100`).

A parser **MUST** reject any file whose major version differs from its own
supported major (error `0x02`).

A parser **MUST** accept files with `major == self.major && minor != self.minor`
and read them under the v1 layout rules.

### 1.3 Checksum

All files end with a 4-byte CRC32 (IEEE 802.3 polynomial) over all preceding
bytes. A parser **MUST** verify this before processing any other field.

CRC32 is an *accidental-corruption check*, not a cryptographic integrity
guarantee — an attacker can recompute it trivially. Cryptographic binding
comes from `file_hash` (§2.8) and the optional `vk_fingerprint` (§2.5).

---

## 2. `.zac` File Layout

### 2.1 Header + Section Index

```
Offset  Size      Type      Field
──────  ────────  ────────  ────────────────────────────────────────────
0       4         u8[4]     magic = "ZAC!"
4       2         u16_le    version
6       2         u16_le    flags                 (see §2.2)
8       1         u8        section_count         (1–255)
9       N * 12              section_index         (N = section_count, §2.3)
9+N*12  …                   section payloads
end-4   4         u32_le    crc32
```

Total header size: `9 + section_count * 12` bytes.

The layout is *section-index-driven*, not fixed-offset: each section
declares its own absolute offset and size, allowing arbitrary section
ordering and per-file extensibility.

### 2.2 Flags (u16_le)

| Bit  | Name          | Meaning                                                  |
|------|---------------|----------------------------------------------------------|
| 0    | `HAS_WASM`    | A WASM section is present in the index                   |
| 1    | `HAS_VKEY`    | A VKEY section is present in the index                   |
| 2    | `COMPRESSED`  | All section payloads are zstd-compressed by default      |
| 3–15 | reserved      | Producers **MUST** write 0; readers MAY ignore unknown bits in minor bumps |

Per-section flags (§2.3) override the global `COMPRESSED` bit for individual
sections.

### 2.3 Section Index Entry (12 bytes)

```
Offset  Size  Type      Field
──────  ────  ────────  ─────────────────────────────────────────────
0       1     u8        section_type           (§2.4)
1       4     u32_le    offset                 (absolute, from file start)
5       4     u32_le    size                   (on-disk bytes, post-compression)
9       3     u8[3]     section_flags          (byte 0 bit 0 = compressed,
                                                byte 0 bit 1 = optional,
                                                bits 2–7 + bytes 1–2 reserved)
```

Constraints (parser **MUST** enforce):

- Section entries do not overlap, and no section type appears twice.
- Every section lies entirely within `[9 + section_count*12, file_size - 4)`.
- `META` and `INTERFACE` sections **MUST** be present.
- `VKEY` section **MUST** be present iff `HAS_VKEY` is set.
- `WASM` section **MUST** be present iff `HAS_WASM` is set.

### 2.4 Section Types

| Byte | Symbol      | Required          | Content                                    |
|------|-------------|-------------------|--------------------------------------------|
| 0x01 | `META`      | yes               | UTF-8 JSON (§2.5)                          |
| 0x02 | `INTERFACE` | yes               | UTF-8 JSON (§2.6)                          |
| 0x03 | `VKEY`      | if `HAS_VKEY`     | Binary, per protocol + curve (§2.7)        |
| 0x04 | `WASM`      | if `HAS_WASM`     | Raw WebAssembly                            |
| 0xFF | Reserved    | —                 | Reserved for future critical sections      |

Unknown section type bytes: a v1 parser **MUST** reject the file. (Future
minor revisions of v1 do not introduce new mandatory section types; a major
bump is required for breaking additions.)

### 2.5 META Section (JSON UTF-8)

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
  "wasm_hash":        null,
  "vk_fingerprint":   "0x..."
}
```

Fields:

- `protocol` ∈ `{"groth16", "plonk", "fflonk", "halo2"}`.
- `curve`    ∈ `{"bn128", "bls12_381"}` (additional curves are reserved for
  future minor versions).
- `r1cs_hash`: SHA-256 hex of the input `.r1cs` file (informational; the
  verifier does not check this).
- `vk_fingerprint` (optional): `"0x" + SHA-256(canonical VKEY bytes)`. When
  present, the verifier **MUST** recompute and compare. This binds META to a
  specific VKEY for CDN / registry workflows.

### 2.6 INTERFACE Section (JSON UTF-8)

```json
{
  "public_inputs":  [{"name": "c", "type": "field"}],
  "private_inputs": [{"name": "a", "type": "field"}, {"name": "b", "type": "field"}],
  "outputs":        [],
  "constraints":    1,
  "wires":          4
}
```

`public_inputs.length` is the authoritative count used in verification rule
§4.7.

### 2.7 VKEY Section (binary)

#### Groth16 / BN254

```
alpha_g1   : G1  =  64 bytes  (x: 32 BE, y: 32 BE)
beta_g2    : G2  = 128 bytes  (x0, x1, y0, y1 — 32 BE each)
gamma_g2   : G2  = 128 bytes
delta_g2   : G2  = 128 bytes
ic_len     : u32_le
ic[]       : G1[ic_len]       (64 bytes each)
```

#### Groth16 / BLS12-381

```
alpha_g1   : G1  =  96 bytes  (x: 48 BE, y: 48 BE)
beta_g2    : G2  = 192 bytes  (x0, x1, y0, y1 — 48 BE each)
gamma_g2   : G2  = 192 bytes
delta_g2   : G2  = 192 bytes
ic_len     : u32_le
ic[]       : G1[ic_len]       (96 bytes each)
```

#### Halo2 / BN254 (KZG/SHPLONK)

```
params_len : u32_le            (324)
k          : u32_le            (circuit size is 2^k; at most 28)
g          : G1                (g[0] of the KZG setup)
g2         : G2                (g2 of the KZG setup)
s_g2       : G2                (g2 multiplied by the setup's secret)
vk_len     : u32_le
vk[]       : VerifyingKey<G1Affine>  (halo2_proofs RawBytes format)
```

`g`, `g2` and `s_g2` use the halo2_proofs RawBytes encoding: uncompressed
coordinates in little-endian Montgomery form. They are everything a SHPLONK
verifier reads from the KZG setup, so the size does not depend on `k`. The full
setup is needed for proving only and is not part of a `.zac`.

Files written by early versions hold a complete `ParamsKZG<Bn256>` instead, with
`params_len = 260 + 128 * 2^k`. A reader **SHOULD** accept that form, using its
`k`, `g[0]`, `g2` and `s_g2`; a producer **MUST NOT** write it. A reader **MUST**
reject any other `params_len`, a VKEY whose `k` differs from the `k` in `vk`, and
a `vk` with trailing bytes or another number of fixed columns than the circuit.

#### PLONK (BN254 and BLS12-381)

```
power      : u32_le            (domain size is 2^power)
n_public   : u32_le
k1, k2     : Fr                (32 bytes LE each)
Qm Ql Qr Qo Qc S1 S2 S3 : G1
X_2        : G2
```

#### FFLonk / BN254

```
power      : u32_le
n_public   : u32_le
k1, k2     : Fr
w3         : Fr                (primitive cube root of unity)
wr         : Fr                (cube root of the domain generator)
C0         : G1
X_2        : G2
```

G1 and G2 use the coordinate sizes and order of the Groth16 layouts above. A
G1 or G2 value of all zeros is the identity, which is legal in PLONK and FFLonk
keys and proofs: a selector the circuit never uses commits to zero. The domain
generator is not stored; it is `g^((r-1)/2^power)` where `g` is the smallest
quadratic non-residue of Fr, as in snarkjs.

### 2.8 file_hash

`file_hash` is `SHA-256(.zac bytes [0..file_size - 4])` — i.e. the entire
file body excluding the trailing CRC32. It is **computed at parse time**
and held in the in-memory `ZacFile` representation; it is not serialized as
a header field. The `.zacproof.zac_hash` field embeds this value for
cryptographic binding.

---

## 3. `.zacproof` File Layout

```
Offset  Size  Type      Field
──────  ────  ────────  ─────────────────────────────────────────────
0       4     u8[4]     magic = "ZAP!"
4       2     u16_le    version
6       2     u16_le    flags          (reserved, MUST be 0 in v1)
8       32    u8[32]    zac_hash       (= file_hash of the bound .zac)
40      1     u8        protocol       (§3.1)
41      1     u8        curve          (§3.2)
42      8     u64_le    timestamp      (Unix seconds, informational)
50      2     u16_le    public_count
52      …               proof_data     (§3.3)
52+P    32*N            public_signals (N = public_count, LE Fr each)
end-4   4     u32_le    crc32
```

### 3.1 Protocol Byte

| Value | Protocol  |
|-------|-----------|
| 0x01  | Groth16   |
| 0x02  | PLONK     |
| 0x03  | FFLonk    |
| 0x04  | Halo2     |

### 3.2 Curve Byte

| Value | Curve       |
|-------|-------------|
| 0x01  | BN128/BN254 |
| 0x02  | BLS12-381   |

### 3.3 Proof Data

#### Groth16 / BN254 — 256 bytes fixed

```
pi_a : G1 =  64 bytes
pi_b : G2 = 128 bytes
pi_c : G1 =  64 bytes
```

Coordinates are 32-byte big-endian Fq values. They **MUST** be canonical
(`< Fq_modulus`); verifiers **MUST** reject other encodings.

#### Groth16 / BLS12-381 — 384 bytes fixed

```
pi_a : G1 =  96 bytes  (48-byte BE coordinates)
pi_b : G2 = 192 bytes
pi_c : G1 =  96 bytes
```

#### Halo2 — variable length

```
proof_len  : u32_le
proof[]    : u8[proof_len]      (Blake2b transcript bytes)
ncols      : u32_le
for each column:
  col_len  : u32_le
  values[] : u8[32 * col_len]   (Fr elements, LE, canonical < modulus)
```

`ncols` and `col_len` are u32 (not u16) — sized for arbitrary Halo2
instance shapes. A verifier **MUST** reject `proof` bytes that the transcript
does not read.

#### PLONK / FFLonk — length-prefixed

```
data_len : u32_le
data[]   : u8[data_len]
```

`data` for PLONK:

```
A B C Z T1 T2 T3 Wxi Wxiw                        : G1
eval_a eval_b eval_c eval_s1 eval_s2 eval_zw     : Fr (32 bytes LE)
```

`data` for FFLonk:

```
C1 C2 W1 W2                                      : G1
ql qr qm qo qc s1 s2 s3 a b c z zw t1w t2w       : Fr (32 bytes LE)
```

Both use the Keccak-256 transcript of snarkjs 0.7. A verifier **MUST** reject
trailing bytes. Earlier drafts stored snarkjs JSON here; no released parser
could read those files back, so that form is not supported.

### 3.4 public_signals encoding

The CRC32 follows the last public signal directly; a parser **MUST** reject
extra bytes in between. For Halo2, `public_signals` **MUST** equal the instance
values of §3.3 concatenated in column order.

Each public signal is a **32-byte little-endian** field element of the
scalar field `Fr` of the curve in §3.2. Values **MUST** be canonical
(`< Fr_modulus`); verifiers **MUST** reject non-canonical encodings rather
than silently reducing — that would let an attacker substitute distinct
byte encodings for the same logical input.

---

## 4. Verification

A verifier **MUST** check these conditions in order and stop on the first
failure:

1. **Magic bytes** match the expected value for the file type.
2. **CRC32** checksum is correct.
3. **Major version** matches the verifier's supported major.
4. `.zacproof.zac_hash` equals `SHA-256(.zac body without CRC32)`.
5. `.zacproof.protocol` byte (decoded) equals `.zac.META.protocol`.
6. `.zacproof.curve` byte (decoded) equals `.zac.META.curve`.
7. `.zacproof.public_count` equals `.zac.INTERFACE.public_inputs.length`.
8. If `.zac.META.vk_fingerprint` is present, it equals
   `"0x" + SHA-256(.zac.VKEY canonical bytes)`.
9. For each G1/G2 point in VKEY and proof: on curve and in the prime-order
   subgroup. For Groth16 it must also not be the identity.
10. Each public signal decodes canonically as `Fr` (`< modulus`).
11. **Cryptographic proof** verifies against VKEY, public signals, and (for
    Halo2) the Blake2b transcript.

---

## 5. Error Codes

The reference Rust implementation tags each error with one of these codes
in the form `[0xNN] description`:

| Code | Symbol               | Meaning                                           |
|------|----------------------|---------------------------------------------------|
| 0x01 | `InvalidMagic`       | Magic bytes do not match `ZAC!` / `ZAP!`          |
| 0x02 | `UnsupportedVersion` | Major version differs from supported              |
| 0x03 | `CorruptChecksum`    | CRC32 body checksum mismatch                      |
| 0x04 | `HashMismatch`       | `.zacproof.zac_hash` ≠ `.zac.file_hash`           |
| 0x05 | `ProtocolMismatch`   | Proof protocol differs from circuit protocol     |
| 0x06 | `CurveMismatch`      | Proof curve differs from circuit curve            |
| 0x07 | `InputCountMismatch` | Public signal count ≠ INTERFACE expectation       |
| 0x08 | `InvalidProof`       | Cryptographic verification failed                 |
| 0x09 | `MissingSection`     | A required section is absent from the index      |
| 0x0A | `DecompressError`    | zstd decode failed or section exceeds size cap   |

Additional non-numbered errors (point deserialization, JSON parse,
I/O) are surfaced as protocol-internal failures.

---

## 6. Parser Safety Limits

These bound the work an attacker-controlled file can force on parse.
Honest files sit well below all of them.

| Limit                          | Value     | Applies to                                            |
|--------------------------------|-----------|-------------------------------------------------------|
| `MAX_SECTION_DECOMPRESSED_SIZE`| 256 MiB   | Single section's zstd output                          |
| `MAX_META_JSON_SIZE`           | 1 MiB     | META and INTERFACE JSON before deserialization        |
| `MAX_PUBLIC_SIGNALS`           | 4096      | `.zacproof.public_count`; total Halo2 instance values |
| `MAX_HALO2_PROOF_SIZE`         | 16 MiB    | Halo2 `proof_len` field                               |
| `MAX_RAW_PROOF_SIZE`           | 1 MiB     | PLONK / FFLonk `data_len` field                       |

A parser **MAY** enforce stricter limits. A parser **SHOULD NOT** relax
these on untrusted input.

---

## 7. File Size Reference

| Protocol       | Curve       | `.zac` (typ.) | `.zacproof`  |
|----------------|-------------|---------------|--------------|
| Groth16        | BN254       | 1–5 MB        | 312–600 B    |
| Groth16        | BLS12-381   | 1–7 MB        | 456–900 B    |
| Halo2 (KZG)    | BN254       | 1 KB–1 MB *   | 2–20 KB      |
| PLONK          | BN254       | 1–5 MB        | 828 B + signals |
| PLONK          | BLS12-381   | 1–5 MB        | 1116 B + signals |
| FFLonk         | BN254       | 1–5 MB        | 796 B + signals |

\* Before compression, a Halo2 VKEY takes 64 bytes per fixed or permutation
column, plus `2^k / 8` bytes per selector if the key uses selector compression.

---

## 8. Versioning and Compatibility

- **Major version** is incremented when the format becomes unparseable by
  prior readers. A v1.x parser **MUST** reject any v2 file.
- **Minor version** is incremented for backward-compatible additions
  (new optional META fields, refinement of optional flag bits). Minor bumps
  do not change required-section semantics or wire layout.
- **Reserved bits** in flags: producers **MUST** write 0; v1 readers
  **MUST** reject non-zero reserved bits in the `.zacproof` header
  (prevents semantic drift on legacy verifiers).

---

## 9. Design Decisions

**Why two files?**
A single file would mix a large, rarely-changing artifact (the verification
key) with a small, frequently-produced one (the proof). This conflicts with
caching, CDN delivery, and streaming workflows.

**Why CRC32 *and* SHA-256?**
CRC32 is fast and catches accidental corruption on read. It is NOT a
cryptographic integrity check — any attacker can recompute it. The
authoritative binding is the SHA-256 `file_hash` (and optional
`vk_fingerprint`).

**Why a section-index header instead of fixed offsets?**
The early draft of this spec used fixed offsets for the four built-in
sections. That forecloses any future section type without a major bump.
The index-table design lets minor versions add optional sections
(e.g., `KZG_PARAMS_REF`) without breaking older readers — they encounter
an unknown type byte and reject the file, while v1 producers can keep
writing the older form for compatibility.

**Why zstd?**
zstd achieves the best compression ratio among fast compressors,
reaching 30–60% reduction on typical elliptic-curve point arrays, with
minimal CPU overhead during decompression. The `MAX_SECTION_DECOMPRESSED_SIZE`
cap defends against decompression bombs.

**Why per-curve native types (`G1Bytes` vs `G1BytesBls`)?**
BN254 and BLS12-381 have different coordinate sizes (32 vs 48 bytes). A
shared "G1 = 64 bytes" type historically led to silent truncation bugs in
related ecosystems. ZAC's type system encodes the distinction so the curve
mismatch cannot compile.

---

## 10. Static Registry

A registry distributes `.zac` files over HTTP. It is a directory of static
files, so any web server, object store or CDN can host one without extra code.

```
<base>/index.json
<base>/sha256/<hash>.zac
```

`<hash>` is the `file_hash` (§2.8) as 64 lowercase hex digits without `0x`.

### 10.1 index.json

```json
{
  "zac_registry": 1,
  "circuits": [
    {
      "name":     "multiplier2",
      "version":  "1.0.0",
      "hash":     "0x3f2a...",
      "size":     1874,
      "protocol": "groth16",
      "curve":    "bn128"
    }
  ]
}
```

- `zac_registry` is the version of this layout. A client **MUST** reject other
  values, and **MUST** ignore fields it does not know.
- `name`, `version`, `protocol` and `curve` are copied from META. `size` is the
  file size in bytes.
- `name` and `version` together **MUST** be unique, and **MUST NOT** change
  their `hash` once published. A changed circuit gets a new version.

### 10.2 Clients

After a download, a client **MUST** compute the `file_hash` and compare it with
the hash it asked for. The host is therefore not trusted with file contents.

The index is not signed: whoever controls the host decides which hash a name
points to. An application **SHOULD** ship the hashes of the circuits it accepts
and use the index for discovery only.

`.zacproof.zac_hash` is enough to locate the circuit of a proof. It says nothing
about whether that circuit is the right one: anyone can publish a circuit that
accepts everything. A verifier **MUST** compare the hash with the circuit it
expects before relying on the result.

### 10.3 Hosting

- Files under `sha256/` never change. Serve them with
  `Cache-Control: public, max-age=31536000, immutable`.
- `index.json` changes. Serve it with a short lifetime or `no-cache`.
- Send `Access-Control-Allow-Origin: *` if browsers should read the registry.
- Upload new files under `sha256/` before the new `index.json`.
