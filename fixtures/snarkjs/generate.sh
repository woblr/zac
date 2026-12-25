#!/usr/bin/env bash
# Regenerate the fixtures in this directory with real snarkjs.
#   npm install --prefix /tmp/snarkjs --ignore-scripts snarkjs@0.7.5
#   SNARKJS=/tmp/snarkjs/node_modules/.bin/snarkjs ./generate.sh
# The keys use throwaway entropy: test data only, never use them for real.
set -euo pipefail
cd "$(dirname "$0")"
S=${SNARKJS:-snarkjs}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

for curve in bn128 bls12-381; do
    mkdir -p "$curve"
    python3 circuit.py "$curve" "$curve/circuit"
    $S powersoftau new "$curve" 8 "$T/0.ptau"
    $S powersoftau contribute "$T/0.ptau" "$T/1.ptau" --name=test -e=test
    $S powersoftau prepare phase2 "$T/1.ptau" "$T/final.ptau"

    protocols="groth16 plonk"
    # snarkjs implements FFLonk for BN254 only.
    [ "$curve" = bn128 ] && protocols="$protocols fflonk"
    for p in $protocols; do
        key="$T/$p.zkey"
        $S "$p" setup "$curve/circuit.r1cs" "$T/final.ptau" "$key"
        if [ "$p" = groth16 ]; then
            $S zkey contribute "$key" "$curve/groth16.zkey" --name=test -e=test
            key="$curve/groth16.zkey"
        fi
        $S zkey export verificationkey "$key" "$curve/$p.vkey.json"
        $S "$p" prove "$key" "$curve/circuit.wtns" "$curve/$p.proof.json" "$curve/$p.public.json"
        $S "$p" verify "$curve/$p.vkey.json" "$curve/$p.public.json" "$curve/$p.proof.json"
    done
done
