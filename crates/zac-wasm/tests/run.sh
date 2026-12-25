#!/usr/bin/env bash
# Build the WASM package and verify real snarkjs proofs with it in Node.js.
# Needs the wasm32-unknown-unknown target and the wasm-bindgen CLI in the
# version Cargo.lock pins.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=target/wasm-test
rm -rf "$out"
mkdir -p "$out/files"

cargo build --locked --release -p zac-wasm --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir "$out/pkg" \
    target/wasm32-unknown-unknown/release/zac_wasm.wasm

cargo build --locked -p zac-pack
for pair in bn128/groth16 bn128/plonk bn128/fflonk bls12-381/groth16 bls12-381/plonk; do
    curve=${pair%/*} protocol=${pair#*/} name=${pair/\//-}
    src=fixtures/snarkjs/$curve
    target/debug/zac-pack build --name "$name" --protocol "$protocol" --curve "${curve/-/_}" \
        --r1cs "$src/circuit.r1cs" --vkey "$src/$protocol.vkey.json" -o "$out/files/$name.zac"
    target/debug/zac-pack pack-proof --zac "$out/files/$name.zac" --proof "$src/$protocol.proof.json" \
        --public "$src/$protocol.public.json" -o "$out/files/$name.zacproof"
done >/dev/null

node crates/zac-wasm/tests/verify.mjs "$out/pkg" "$out/files"
