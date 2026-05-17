# ZAC — Zero-Knowledge Artifact Container

A portable binary format and Rust toolkit for packaging, distributing, proving, and verifying zero-knowledge circuits — without Node.js.

```
circuit.r1cs + vkey.json + circuit.wasm
              ↓  zac-pack build
          circuit.zac          ← share this once
              ↓  zac-pack prove / pack-proof
          output.zacproof      ← produce per witness
              ↓  zac-pack verify
              ✓
```

---

## Why ZAC?

| Problem | ZAC solution |
|---|---|
| snarkjs artifacts are loose files with no standard layout | Single `.zac` bundle with metadata, VKey, and optional WASM |
| Proof verification in Rust requires Node.js sidecar or manual JSON parsing | Native Rust verifier via `zac-core` — no runtime dependencies |
| BN254 and BLS12-381 use different coordinate sizes, causing silent truncation bugs | Separate 64/96-byte G1 and 128/192-byte G2 types per curve |
| Halo2 VKeys are incompatible with Groth16 tooling | First-class Halo2 support via `zac-halo2` crate |
| No way to detect a proof generated for a different circuit | SHA-256 circuit fingerprint embedded in every `.zacproof` |

---

## Supported Protocols

| Protocol | Curve | Build | Prove | Verify |
|---|---|---|---|---|
| Groth16 | BN254 | ✓ | ✓ native | ✓ native |
| Groth16 | BLS12-381 | ✓ | ✓ native | ✓ native |
| Halo2 (KZG/SHPLONK) | BN254 | ✓ (`zac-halo2`) | ✓ (`zac-halo2`) | ✓ (`zac-halo2`) |
| PLONK | BN254 | — | bridge only | — |
| FFLonk | BN254 | — | bridge only | — |

*Bridge = wrap snarkjs `proof.json` output via `zac-pack pack-proof`.*

---

## Workspace

| Crate | Type | Description |
|---|---|---|
| `zac-core` | lib | Binary parser/writer, Groth16 prover and verifier, format types |
| `zac-halo2` | lib | Halo2 (PSE/KZG) integration — separate crate due to incompatible dependency trees |
| `zac-pack` | bin | CLI: `build`, `inspect`, `prove`, `pack-proof`, `extract`, `verify` |

---

## Quick Start

### Prerequisites

- Rust 1.75+ (`rustup update stable`)
- A circuit compiled with [circom](https://docs.circom.io) or [halo2](https://zcash.github.io/halo2/)

### Build

```bash
git clone <repo>
cd Zac
cargo build --release
# binary at: target/release/zac-pack
```

### Run tests

```bash
cargo test --workspace
```

Expected output: **21 tests, 0 failures**.

The suite includes:

- 9 unit tests in `zac-core` (binary round-trip, magic, CRC, error paths).
- 8 forgery-vector regression tests (off-curve / identity / non-canonical
  Fr / reserved-flag / oversized public_count / curve-byte / magic-byte).
- 2 Groth16 end-to-end round-trips (BN254 and BLS12-381).
- 2 Halo2 PSE round-trips (valid + tampered).

---

## CLI Reference

### `build` — Create a `.zac` file from snarkjs artifacts

```bash
zac-pack build \
  --name     "age_proof"   \
  --protocol groth16        \
  --r1cs     age_proof.r1cs \
  --wasm     age_proof_js/age_proof.wasm \
  --vkey     verification_key.json \
  --output   age_proof.zac
```

Optional flags:
- `--interface interface.json` — embed named signal definitions
- `--no-compress` — disable zstd compression (larger file, faster read)

---

### `prove` — Generate a `.zacproof` natively (Groth16)

Requires the snarkjs `.zkey` proving key and a `.wtns` witness file.

```bash
zac-pack prove \
  --zac    age_proof.zac   \
  --zkey   age_proof.zkey  \
  --wtns   witness.wtns    \
  --output output.zacproof
```

The prover enforces R1CS constraints from the `.zkey` coefficient section, producing
a cryptographically valid Groth16 proof without Node.js.

---

### `pack-proof` — Convert snarkjs output to `.zacproof`

For cases where you already have a snarkjs proof (Groth16, PLONK, FFLonk):

```bash
zac-pack pack-proof \
  --zac    age_proof.zac       \
  --proof  proof.json          \
  --public public.json         \
  --output output.zacproof
```

---

### `verify` — Verify a `.zacproof` against its `.zac`

```bash
zac-pack verify \
  --zac   age_proof.zac   \
  --proof output.zacproof
```

Exit codes:

| Code | Meaning |
|------|---------|
| `0`  | Proof accepted |
| `2`  | Proof rejected by the mathematical check (`InvalidProof`) |
| `1`  | Structural / I/O / parse error |

The verifier checks (in order):

1. Magic bytes and version
2. CRC32 checksum of both files
3. SHA-256 fingerprint — proof must reference this exact `.zac`
4. Protocol and curve match between `.zacproof` header and `.zac` META
5. `vk_fingerprint` in META matches `SHA-256(VKEY)` (when present)
6. Public input count matches INTERFACE declaration
7. Each G1/G2 point: on curve, not the identity, in the prime-order subgroup
8. Each public signal decodes as canonical Fr (< modulus)
9. Cryptographic pairing check (arkworks)

The CLI dispatches Groth16 directly. Halo2 verification is exposed only
through the library API (`zac_halo2::verify::<C>(zac, proof)`), because
the circuit type must be supplied as a generic parameter — see the
"Halo2 — Rust devresi" example below.

---

### `inspect` — Human-readable dump

```bash
zac-pack inspect age_proof.zac
zac-pack inspect output.zacproof
```

Sample output:
```
  ── ZAC FILE ──────────────────────────────────
  Name        : age_proof
  Protocol    : Groth16
  Curve       : BN254
  Version     : 1.0.0
  Compiler    : circom 2.1.8
  File hash   : 0x3fa1c8…
  VKEY size   : 1824 bytes
  WASM size   : 289 KB (embedded)
  Pub. inputs : 1
```

---

### `extract` — Unpack sections from a `.zac`

```bash
# Extract the verification key
zac-pack extract age_proof.zac --vkey vkey.bin

# Extract the embedded WASM witness generator
zac-pack extract age_proof.zac --wasm circuit.wasm

# Preview first 32 bytes of VKEY as hex
zac-pack extract age_proof.zac --hex-preview 32

# List available sections
zac-pack extract age_proof.zac
```

---

## End-to-End Examples

### Groth16 — circom devresi → .zac → .zacproof → verify

**Adım 1: circom ile devreyi derle**

```bash
# multiplier2.circom:  signal input a; signal input b; signal output c; c <== a * b;
circom multiplier2.circom --r1cs --wasm --sym
```

**Adım 2: snarkjs ile trusted setup ve VKey üret**

```bash
# Powers of Tau
snarkjs powersoftau new bn128 12 pot12_0000.ptau
snarkjs powersoftau contribute pot12_0000.ptau pot12_0001.ptau --name="Alice"
snarkjs powersoftau prepare phase2 pot12_0001.ptau pot12_final.ptau

# Groth16 setup
snarkjs groth16 setup multiplier2.r1cs pot12_final.ptau multiplier2_0000.zkey
snarkjs zkey contribute multiplier2_0000.zkey multiplier2_final.zkey --name="Bob"
snarkjs zkey export verificationkey multiplier2_final.zkey verification_key.json
```

**Adım 3: .zac dosyası oluştur**

```bash
zac-pack build \
  --name     "multiplier2"                   \
  --protocol groth16                          \
  --r1cs     multiplier2.r1cs                 \
  --wasm     multiplier2_js/multiplier2.wasm  \
  --vkey     verification_key.json            \
  --output   multiplier2.zac
```

**Adım 4: Witness üret ve kanıtla**

Seçenek A — snarkjs ile witness, sonra native Rust prover:
```bash
# Witness üret (snarkjs)
echo '{"a":"3","b":"4"}' > input.json
node multiplier2_js/generate_witness.js multiplier2_js/multiplier2.wasm input.json witness.wtns

# Native Rust ile kanıtla (.zkey + .wtns → .zacproof)
zac-pack prove \
  --zac    multiplier2.zac          \
  --zkey   multiplier2_final.zkey   \
  --wtns   witness.wtns             \
  --output output.zacproof
```

Seçenek B — snarkjs ile hem witness hem proof, bridge ile paketle:
```bash
snarkjs groth16 prove multiplier2_final.zkey witness.wtns proof.json public.json
zac-pack pack-proof \
  --zac    multiplier2.zac  \
  --proof  proof.json       \
  --public public.json      \
  --output output.zacproof
```

**Adım 5: Doğrula**

```bash
zac-pack verify --zac multiplier2.zac --proof output.zacproof
# ✓ Proof is valid
```

---

### Halo2 — Rust devresi → .zac → .zacproof → verify

Halo2 için `zac-halo2` crate'ini `Cargo.toml`'a ekle:

```toml
[dependencies]
zac-halo2    = { path = "path/to/zac-halo2" }
halo2_proofs = { git = "https://github.com/privacy-scaling-explorations/halo2", tag = "v0.3.0" }
halo2curves  = "0.6"
```

**Adım 1–2: Key generation**

```rust
use halo2_proofs::{
    plonk::{keygen_pk, keygen_vk},
    poly::kzg::commitment::ParamsKZG,
};
use halo2curves::bn256::Bn256;
use rand::rngs::OsRng;

// k = 2^k satır kapasitesi (devre büyüklüğüne göre ayarla)
let params = ParamsKZG::<Bn256>::setup(10, OsRng);

let circuit   = MyCircuit::default(); // without_witnesses() versiyonu
let vk        = keygen_vk(&params, &circuit)?;
let pk        = keygen_pk(&params, vk.clone(), &circuit)?;
```

**Adım 3: .zac dosyası oluştur**

```rust
use zac_halo2::ZacHalo2Builder;

let zac = ZacHalo2Builder::new("my_circuit")
    .params(params.clone())
    .vk(vk.clone())
    .compress(true)       // zstd ile sıkıştır
    .build()?;

zac.save("my_circuit.zac")?;
```

**Adım 4: Kanıtla**

```rust
use halo2_proofs::{
    plonk::create_proof,
    poly::kzg::{commitment::KZGCommitmentScheme, multiopen::ProverSHPLONK},
    transcript::{Blake2bWrite, Challenge255, TranscriptWriterBuffer},
};
use halo2curves::bn256::G1Affine;

let public_out = Fr::from(12u64); // public input
let instances: &[&[Fr]] = &[&[public_out]];

let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<Bn256>, _, _, _, _>(
    &params, &pk,
    &[circuit_with_witness],
    &[instances],
    OsRng,
    &mut transcript,
)?;
let proof_bytes = transcript.finalize();
```

**Adım 5: .zacproof paketle**

```rust
use zac_halo2::pack_proof;
use zac_core::ZacFile;

let zac_bytes  = std::fs::read("my_circuit.zac")?;
let zac        = ZacFile::parse(&zac_bytes)?;

// instance değerlerini 32-byte LE olarak ver
let out_le: [u8; 32] = public_out.to_bytes();
let zacproof = pack_proof(&zac, proof_bytes, vec![vec![out_le]])?;
zacproof.save("output.zacproof")?;
```

**Adım 6: Doğrula**

```rust
use zac_halo2::verify;

let valid = verify::<MyCircuit>(&zac, &zacproof)?;
assert!(valid);
```

> `verify::<MyCircuit>` — tür parametresi keygen'de kullanılan devre tipiyle eşleşmeli.

---

## Library Usage

### Groth16 verification in Rust

```rust
use zac_core::{ZacFile, ZacProofFile, verify};

let zac   = ZacFile::load("age_proof.zac")?;
let proof = ZacProofFile::load("output.zacproof")?;

println!("circuit  : {}", zac.meta.name);
println!("protocol : {}", zac.meta.protocol);
println!("curve    : {}", zac.meta.curve);

match verify(&zac, &proof)? {
    true  => println!("✓ proof valid"),
    false => println!("✗ proof invalid"),
}
```

### Halo2 — build, prove, verify

```rust
use zac_halo2::{ZacHalo2Builder, pack_proof, verify};

// After keygen:
let zac = ZacHalo2Builder::new("my_circuit")
    .params(params)
    .vk(vk)
    .build()?;
zac.save("my_circuit.zac")?;

// After create_proof():
let zacproof = pack_proof(&zac_parsed, proof_bytes, instances)?;
zacproof.save("output.zacproof")?;

// Verify (ConcreteCircuit must match the keygen circuit type):
let valid = verify::<MyCircuit>(&zac_parsed, &zacproof)?;
```

### Parse a `.zacproof` manually

```rust
use zac_core::{ZacProofFile, ProofData};

let proof = ZacProofFile::load("output.zacproof")?;

println!("zac_hash : 0x{}", proof.zac_hash_hex());
println!("timestamp: {}", proof.timestamp);

match &proof.proof {
    ProofData::Groth16(g) => {
        println!("π_A: {}", hex::encode(&g.pi_a.0[..8]));
    }
    ProofData::Halo2(h) => {
        println!("transcript: {} bytes", h.proof.len());
    }
    _ => {}
}
```

---

## File Format Summary

| | `.zac` | `.zacproof` |
|---|---|---|
| Magic | `ZAC!` | `ZAP!` |
| Contains | VKey · Metadata · WASM (opt.) | Proof · Public signals · Circuit fingerprint |
| Groth16/BN254 size | 1–5 MB | 312 bytes |
| Groth16/BLS12-381 size | 1–7 MB | 456 bytes |
| Halo2/BN254 size | 2–50 MB* | 2–20 KB |
| Integrity | CRC32 + SHA-256 file hash | CRC32 + SHA-256 zac_hash |
| Compression | zstd (optional) | — |

*Halo2 embeds KZG SRS — use external params for large circuits.*

Full binary layout: [SPEC.md](SPEC.md)

---

## Architecture

```
zac-core
├── zac_file.rs       — .zac parse / serialize
├── zac_proof.rs      — .zacproof parse / serialize
├── verifier.rs       — top-level verify() dispatcher
├── prover.rs         — top-level prove_from_zkey() dispatcher
├── error.rs          — ZacError / ZacResult
├── types.rs          — Protocol, Curve, flags, section types
└── protocols/
    ├── mod.rs        — ProofSystem trait
    ├── groth16/
    │   ├── zkey.rs       — .zkey / .wtns parser + R1CS coefficient parser
    │   ├── bn254.rs      — Groth16/BN254 prover + verifier (arkworks)
    │   └── bls12_381.rs  — Groth16/BLS12-381 prover + verifier (arkworks)
    ├── plonk/        — stub (bridge mode)
    ├── fflonk/       — stub (bridge mode)
    └── halo2/        — Halo2ProofBytes format definition

zac-halo2
└── lib.rs            — ZacHalo2Builder, pack_proof, verify (PSE halo2_proofs)

zac-pack
├── build_cmd.rs
├── extract_cmd.rs
├── inspect_cmd.rs
├── prove_cmd.rs
├── pack_proof_cmd.rs
└── verify_cmd.rs
```

---

## Roadmap

- [ ] PLONK native verifier (jf-plonk or custom)
- [ ] FFLonk native verifier
- [ ] `zac-pack export` — extract public signals to JSON
- [ ] KZG params externalization for Halo2 (params_url + params_hash)
- [ ] WASM-compiled verifier for browser use
- [ ] Registry / CDN spec for `.zac` distribution