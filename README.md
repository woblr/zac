<div align="center">

<img src="docs/assets/cover.png" alt="ZAC — Universal container format for zero-knowledge proof artifacts" width="100%" />

# ZAC — Zero-Knowledge Artifact Container

**Pack once. Verify anywhere. No Node.**

A portable binary format and Rust toolkit for packaging, distributing, proving, and verifying zero-knowledge circuits — without Node.js.

[![Website](https://img.shields.io/badge/website-zacprotocol.com-2563EB?style=flat-square&logo=googlechrome&logoColor=white)](https://zacprotocol.com)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Protocols](https://img.shields.io/badge/protocols-Groth16%20·%20Halo2%20·%20PLONK%20·%20FFLonk-purple?style=flat-square)](#supported-protocols)

</div>

---

## The Problem

<img src="docs/assets/scene-problem.png" alt="Fragmented ZK artifact files: .r1cs .zkey .wasm vkey.json proof.json" align="right" width="380" />

A typical circom workflow produces five loose files that must travel together, be parsed in the right order, and processed through snarkjs — a Node.js dependency chain in every deployment.

```
.r1cs   .zkey   .wasm   vkey.json   proof.json
```

There is no standard bundle format, no integrity check, and no way to verify a proof in pure Rust without a Node.js sidecar.

**ZAC solves this.**

<br clear="right"/>

---

## The Solution

<img src="docs/assets/scene-formats.png" alt=".zac and .zacproof file icons" align="right" width="380" />

ZAC introduces two portable binary formats:

**`.zac`** — the circuit bundle. Contains the verification key, metadata, circuit fingerprint, and optionally the WASM witness generator. Share once, distribute anywhere.

**`.zacproof`** — the proof artifact. A compact binary containing the cryptographic proof, public signals, and a SHA-256 fingerprint binding it to its `.zac`. Cannot be replayed against a different circuit.

```
circuit.r1cs + vkey.json + circuit.wasm
              ↓  zac-pack build
          circuit.zac          ← share this once
              ↓  zac-pack prove / pack-proof
          output.zacproof          ← produce per witness
              ↓  zac-pack verify
              ✓
```

<br clear="right"/>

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
| PLONK | BN254, BLS12-381 | ✓ | snarkjs | ✓ native |
| FFLonk | BN254 | ✓ | snarkjs | ✓ native |

*snarkjs = prove with snarkjs, then convert `proof.json` with `zac-pack pack-proof`. Works for Groth16 too.*

Tested against files made by snarkjs 0.7.5. The code has not been audited.

---

## Workspace

| Crate | Type | Description |
|---|---|---|
| `zac-core` | lib | Binary parser/writer, Groth16 prover and verifier, format types |
| `zac-halo2` | lib | Halo2 (PSE/KZG) integration — separate crate due to incompatible dependency trees |
| `zac-pack` | bin | CLI: `build`, `inspect`, `prove`, `pack-proof`, `export`, `extract`, `verify`, `registry-add` |
| `zac-wasm` | cdylib | JavaScript bindings: verify proofs in the browser or Node.js |

---

## Quick Start

### Download

The [releases page](https://github.com/woblr/zac/releases) has `zac-pack` for Linux, macOS and Windows, and the `zac-wasm` package for browsers and Node.js. `SHA256SUMS` lists the checksums. The macOS and Windows binaries are not code-signed, so the system may ask for confirmation on first use.

To build from source instead:

### Prerequisites

- Rust 1.85+ (`rustup update stable`)
- A circuit compiled with [circom](https://docs.circom.io) or [halo2](https://zcash.github.io/halo2/)

### Build

```bash
git clone https://github.com/woblr/zac.git
cd zac
cargo build --release
# binary at: target/release/zac-pack
```

### Run tests

```bash
cargo test --workspace
```

The suite covers format round-trips, forged and malformed files, every point and scalar of PLONK and FFLonk proofs, Halo2 proofs, and end-to-end CLI runs on real snarkjs files (`fixtures/snarkjs`).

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
- `--protocol plonk|fflonk`, `--curve bls12_381` (default: `groth16`, `bn128`)
- `--wasm` can be left out to build a bundle without the witness generator
- `--interface interface.json` — embed named signal definitions
- `--no-compress` — disable zstd compression (larger file, faster read)
- `--circuit-version 1.2.0` — version stored in META (default: `1.0.0`)

Set `SOURCE_DATE_EPOCH` to a fixed Unix time to get the same file, and so the same hash, from the same inputs.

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

The key must belong to the circuit and setup in the `.zac`. The prover checks its own proof before writing it, so a witness that breaks a constraint gives an error and no file.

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

Add `--zac-hash 0x68d0b0af…` to accept only that exact circuit. Do this whenever the `.zac` comes from someone else: a valid proof only says something about the `.zac` it came with.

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
7. Each G1/G2 point: on curve, in the prime-order subgroup and, for Groth16, not the identity
8. Each public signal decodes as canonical Fr (< modulus)
9. Cryptographic pairing check (arkworks)

The CLI verifies Groth16, PLONK and FFLonk. Halo2 verification is exposed only through the library API (`zac_halo2::verify::<C>(zac, proof)`), because the circuit type must be supplied as a generic parameter — see the Halo2 example below.

---

### `inspect` — Human-readable dump

```bash
zac-pack inspect age_proof.zac
zac-pack inspect output.zacproof
```

Sample output:
```
  ZAC ver   : 1.0
  Hash      : 0x68d0b0af…

  ── META ─────────────────────────────
  Name      : age_proof
  Version   : 1.0.0
  Protocol  : groth16
  Curve     : bn128
  Compiler  : circom v2.1.6
  …

  ── INTERFACE ────────────────────────
  Public inputs  (2):
    [0] public_0 : field
    [1] public_1 : field
  …

  ── SECTIONS ─────────────────────────
  VKEY  : 644 bytes
  WASM  : not present
```

---

### `export` — Public signals as JSON

```bash
zac-pack export output.zacproof                       # print
zac-pack export output.zacproof --output public.json  # write a file
```

The output has the format of snarkjs' `public.json`. `export` does not check the proof, so run `verify` first.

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

### `registry-add` — Publish circuits as static files

```bash
zac-pack registry-add --registry ./registry age_proof.zac other.zac
```

This stores each file as `sha256/<hash>.zac` and lists it in `index.json`. Upload the directory to any web server or CDN. A published name and version cannot be replaced; build changed circuits with a new `--circuit-version`. Clients fetch by hash and check it, see [SPEC §10](SPEC.md#10-static-registry):

```bash
curl -fO https://zac.example.com/sha256/$HASH.zac
zac-pack verify --zac $HASH.zac --zac-hash $HASH --proof output.zacproof
```

---

## End-to-End Examples

### Groth16 — circom circuit → `.zac` → `.zacproof` → verify

**Step 1: Compile circuit**

```bash
# multiplier2.circom:  signal input a; signal input b; signal output c; c <== a * b;
circom multiplier2.circom --r1cs --wasm --sym
```

**Step 2: Trusted setup and VKey with snarkjs**

```bash
snarkjs powersoftau new bn128 12 pot12_0000.ptau
snarkjs powersoftau contribute pot12_0000.ptau pot12_0001.ptau --name="Alice"
snarkjs powersoftau prepare phase2 pot12_0001.ptau pot12_final.ptau

snarkjs groth16 setup multiplier2.r1cs pot12_final.ptau multiplier2_0000.zkey
snarkjs zkey contribute multiplier2_0000.zkey multiplier2_final.zkey --name="Bob"
snarkjs zkey export verificationkey multiplier2_final.zkey verification_key.json
```

**Step 3: Create `.zac` bundle**

```bash
zac-pack build \
  --name     "multiplier2"                   \
  --protocol groth16                          \
  --r1cs     multiplier2.r1cs                 \
  --wasm     multiplier2_js/multiplier2.wasm  \
  --vkey     verification_key.json            \
  --output   multiplier2.zac
```

**Step 4: Witness and prove**

Option A — snarkjs witness, then native Rust prover:
```bash
echo '{"a":"3","b":"4"}' > input.json
node multiplier2_js/generate_witness.js multiplier2_js/multiplier2.wasm input.json witness.wtns

zac-pack prove \
  --zac    multiplier2.zac          \
  --zkey   multiplier2_final.zkey   \
  --wtns   witness.wtns             \
  --output output.zacproof
```

Option B — snarkjs proof, bridge to `.zacproof`:
```bash
snarkjs groth16 prove multiplier2_final.zkey witness.wtns proof.json public.json
zac-pack pack-proof \
  --zac    multiplier2.zac  \
  --proof  proof.json       \
  --public public.json      \
  --output output.zacproof
```

**Step 5: Verify**

```bash
zac-pack verify --zac multiplier2.zac --proof output.zacproof
# ✓ Proof is valid
```

---

### Halo2 — Rust circuit → `.zac` → `.zacproof` → verify

Add to `Cargo.toml`:

```toml
[dependencies]
zac-halo2    = { path = "path/to/zac-halo2" }
halo2_proofs = { git = "https://github.com/privacy-scaling-explorations/halo2", rev = "73408a140737d8336490452193b21f5a7a94e7de" }
halo2curves  = "0.6"
```

**Key generation:**

```rust
use halo2_proofs::{
    plonk::{keygen_pk, keygen_vk},
    poly::kzg::commitment::ParamsKZG,
};
use halo2curves::bn256::Bn256;
use rand::rngs::OsRng;

let params = ParamsKZG::<Bn256>::setup(10, OsRng);
let circuit = MyCircuit::default();
let vk      = keygen_vk(&params, &circuit)?;
let pk      = keygen_pk(&params, vk.clone(), &circuit)?;
```

**Build `.zac`:**

```rust
use zac_halo2::ZacHalo2Builder;

let zac = ZacHalo2Builder::new("my_circuit")
    .params(&params) // stores the 324 bytes a verifier needs, not the whole setup
    .vk(vk.clone())
    .interface(interface) // one public_inputs entry per public instance value
    .compress(true)
    .build()?;

zac.save("my_circuit.zac")?;
```

**Prove and pack:**

```rust
use zac_halo2::pack_proof;
use zac_core::ZacFile;

// After create_proof() with halo2_proofs:
let zac_bytes = std::fs::read("my_circuit.zac")?;
let zac       = ZacFile::parse(&zac_bytes)?;

let out_le: [u8; 32] = public_out.to_bytes();
let zacproof = pack_proof(&zac, proof_bytes, vec![vec![out_le]])?;
zacproof.save("output.zacproof")?;
```

**Verify:**

```rust
use zac_halo2::verify;

verify::<MyCircuit>(&zac, &zacproof)?; // Ok(()) means valid
```

> `verify::<MyCircuit>` — the type parameter must match the circuit type used during keygen.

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

// Ok(()) means valid. ZacError::InvalidProof means the math check failed;
// other errors mean the files are malformed or do not belong together.
verify(&zac, &proof)?;
println!("✓ proof valid");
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

### Verify in the browser

`zac-wasm` verifies Groth16, PLONK and FFLonk proofs from JavaScript. Build it with the [`wasm-bindgen` CLI](https://rustwasm.github.io/wasm-bindgen/) in the version `Cargo.lock` pins:

```bash
rustup target add wasm32-unknown-unknown
cargo build --release -p zac-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/zac_wasm.wasm
```

```js
import init, { verify } from "./pkg/zac_wasm.js";
await init();

const result = verify(zacBytes, proofBytes); // Uint8Array; throws if not valid
if (result.zacHash !== "0x68d0b0af…") throw new Error("unknown circuit");
console.log(result.publicSignals); // ["12", "147"]
```

Compare `zacHash` with the circuit you expect. A valid proof only says something about the `.zac` it came with.

---

## File Format

<div align="center">
<img src="docs/assets/scene-brand.png" alt="ZAC — Zero-Knowledge Artifact Container" width="600" />
</div>

| | `.zac` | `.zacproof` |
|---|---|---|
| Magic | `ZAC!` | `ZAP!` |
| Contains | VKey · Metadata · WASM (opt.) | Proof · Public signals · Circuit fingerprint |
| Groth16/BN254 size | 1–5 MB | 312 bytes |
| Groth16/BLS12-381 size | 1–7 MB | 456 bytes |
| Halo2/BN254 size | 1 KB–1 MB | 2–20 KB |
| Integrity | CRC32 + SHA-256 file hash | CRC32 + SHA-256 zac_hash |
| Compression | zstd (optional) | — |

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
    ├── kzg.rs        — shared transcript, decoding and pairing code
    ├── groth16/
    │   ├── zkey.rs       — .zkey / .wtns parser
    │   ├── prover.rs     — prover for snarkjs keys, generic over the curve
    │   ├── bn254.rs      — Groth16/BN254 verifier
    │   └── bls12_381.rs  — Groth16/BLS12-381 verifier
    ├── plonk.rs      — PLONK verifier
    ├── fflonk.rs     — FFLonk verifier
    └── halo2/        — Halo2ProofBytes format definition

zac-halo2
└── lib.rs            — ZacHalo2Builder, pack_proof, verify (PSE halo2_proofs)

zac-pack
├── snarkjs.rs         — snarkjs JSON → binary layouts
├── build_cmd.rs
├── export_cmd.rs
├── extract_cmd.rs
├── inspect_cmd.rs
├── prove_cmd.rs
├── pack_proof_cmd.rs
├── registry_cmd.rs
└── verify_cmd.rs
```

---

## Roadmap

- [x] PLONK native verifier
- [x] FFLonk native verifier
- [x] `zac-pack export` — extract public signals to JSON
- [x] Compact Halo2 files — store only the KZG values a verifier needs
- [x] WASM-compiled verifier for browser use
- [x] Registry spec for `.zac` distribution ([SPEC §10](SPEC.md#10-static-registry))

---

<div align="center">

<img src="docs/assets/banner.gif" alt="ZAC — Zero-Knowledge Artifact Container" width="100%" />

### Build on a standard, not a pile of files.

[**zacprotocol.com**](https://zacprotocol.com) · [Documentation](https://zacprotocol.com) · [GitHub](https://github.com/woblr/zac)

Built with [arkworks](https://arkworks.rs) · [PSE halo2](https://github.com/privacy-scaling-explorations/halo2) · [zstd](https://github.com/facebook/zstd)

</div>
