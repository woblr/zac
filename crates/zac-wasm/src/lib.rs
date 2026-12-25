//! JavaScript bindings for verifying `.zacproof` files.
//!
//! ```js
//! import init, { verify } from "./zac_wasm.js";
//! await init();
//! const result = verify(zacBytes, proofBytes); // throws if not valid
//! console.log(result.publicSignals);           // ["12", "147"]
//! ```
//!
//! Supports Groth16, PLONK and FFLonk. Halo2 needs the circuit's Rust type.

use wasm_bindgen::prelude::*;
use zac_core::{ZacFile, ZacProofFile};

/// What a valid proof proves, and for which circuit.
#[wasm_bindgen]
pub struct Verified {
    name: String,
    protocol: String,
    curve: String,
    zac_hash: String,
    public_signals: Vec<String>,
}

#[wasm_bindgen]
impl Verified {
    /// Circuit name from the `.zac`. Chosen by its author, so do not use it
    /// to decide whether to trust the circuit; compare `zacHash` instead.
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.name.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn protocol(&self) -> String {
        self.protocol.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn curve(&self) -> String {
        self.curve.clone()
    }

    /// Hex SHA-256 of the `.zac` the proof was checked against.
    #[wasm_bindgen(getter, js_name = zacHash)]
    pub fn zac_hash(&self) -> String {
        self.zac_hash.clone()
    }

    /// Public signals as decimal strings, like snarkjs' `public.json`.
    #[wasm_bindgen(getter, js_name = publicSignals)]
    pub fn public_signals(&self) -> Vec<String> {
        self.public_signals.clone()
    }
}

/// Verify a proof against its circuit. Throws an `Error` if the proof is
/// invalid, malformed, or made for another `.zac`.
#[wasm_bindgen]
pub fn verify(zac: &[u8], proof: &[u8]) -> Result<Verified, JsError> {
    let zac = ZacFile::parse(zac)?;
    let proof = ZacProofFile::parse(proof)?;
    zac_core::verify(&zac, &proof)?;
    Ok(Verified {
        public_signals: proof.public_signals_decimal()?,
        zac_hash: format!("0x{}", proof.zac_hash_hex()),
        name: zac.meta.name,
        protocol: zac.meta.protocol,
        curve: zac.meta.curve,
    })
}
