//! Convert snarkjs JSON (verification keys, proofs, public signals) into the
//! binary layouts of SPEC §2.7, §3.3 and §3.4.

use anyhow::{anyhow, bail, Context, Result};
use ark_ff::{BigInteger, PrimeField};
use serde::de::DeserializeOwned;
use serde_json::Value;
use zac_core::{
    zac_proof::{Groth16ProofBytes, Groth16ProofBytesBls12381, ProofData},
    Curve, Protocol,
};

/// Projective G1 point as snarkjs writes it: `[x, y, z]` in decimal.
type G1 = [String; 3];
/// Projective G2 point: `[[x0, x1], [y0, y1], [z0, z1]]`.
type G2 = [[String; 2]; 3];

pub fn parse_curve(name: &str) -> Result<Curve> {
    Curve::from_str_meta(&name.to_lowercase()).map_err(|_| anyhow!("unknown curve '{name}'"))
}

pub fn parse_protocol(name: &str) -> Result<Protocol> {
    Protocol::from_str_meta(&name.to_lowercase()).map_err(|_| anyhow!("unknown protocol '{name}'"))
}

/// Read a string field such as `protocol` or `curve`.
pub fn text<'a>(json: &'a Value, key: &str) -> Result<&'a str> {
    json[key]
        .as_str()
        .with_context(|| format!("'{key}' is missing or not a string"))
}

fn field<T: DeserializeOwned>(json: &Value, key: &str) -> Result<T> {
    let value = json
        .get(key)
        .with_context(|| format!("'{key}' is missing"))?;
    serde_json::from_value(value.clone()).with_context(|| format!("'{key}' is malformed"))
}

// ── Field elements and points ─────────────────────────────────────────────────

/// Parse a decimal, rejecting values >= the modulus. `FromStr` reduces them,
/// which would silently store a different number than the file says.
fn decimal<F: PrimeField>(s: &str) -> Result<F> {
    let value = F::from_str(s).map_err(|_| anyhow!("invalid field element '{s}'"))?;
    if value.into_bigint().to_string() != s {
        bail!("field element '{s}' is not in canonical form");
    }
    Ok(value)
}

/// Append-only encoder for one curve: `Q` is the base field, `R` the scalar field.
struct Encoder<Q, R> {
    out: Vec<u8>,
    _fields: std::marker::PhantomData<(Q, R)>,
}

impl<Q: PrimeField, R: PrimeField> Encoder<Q, R> {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            _fields: std::marker::PhantomData,
        }
    }

    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn scalar(&mut self, s: &str) -> Result<()> {
        let bytes = decimal::<R>(s)?.into_bigint().to_bytes_le();
        self.out.extend_from_slice(&bytes);
        Ok(())
    }

    /// Big-endian affine coordinates. snarkjs writes normalized points, so `z`
    /// is 1, or 0 for the identity, which is stored as all zeros.
    fn point(&mut self, xy: &[&String], z: &[&String]) -> Result<()> {
        let z: Vec<&str> = z.iter().map(|s| s.as_str()).collect();
        let identity = match z[..] {
            ["1"] | ["1", "0"] => false,
            ["0"] | ["0", "0"] => true,
            _ => bail!("point is not in affine form (z = {z:?})"),
        };
        for c in xy {
            let mut bytes = decimal::<Q>(c)?.into_bigint().to_bytes_be();
            if identity {
                bytes.fill(0);
            }
            self.out.extend_from_slice(&bytes);
        }
        Ok(())
    }

    fn g1(&mut self, [x, y, z]: &G1) -> Result<()> {
        self.point(&[x, y], &[z])
    }

    fn g1_field(&mut self, json: &Value, key: &str) -> Result<()> {
        self.g1(&field(json, key)?).context(key.to_string())
    }

    fn g2_field(&mut self, json: &Value, key: &str) -> Result<()> {
        let [[x0, x1], [y0, y1], [z0, z1]]: G2 = field(json, key)?;
        self.point(&[&x0, &x1, &y0, &y1], &[&z0, &z1])
            .context(key.to_string())
    }

    fn scalar_field(&mut self, json: &Value, key: &str) -> Result<()> {
        self.scalar(&field::<String>(json, key)?)
            .context(key.to_string())
    }

    fn vkey(mut self, protocol: Protocol, json: &Value) -> Result<Vec<u8>> {
        let n_public = field::<u32>(json, "nPublic")?;
        match protocol {
            Protocol::Groth16 => {
                self.g1_field(json, "vk_alpha_1")?;
                for key in ["vk_beta_2", "vk_gamma_2", "vk_delta_2"] {
                    self.g2_field(json, key)?;
                }
                let ic: Vec<G1> = field(json, "IC")?;
                if ic.len() != n_public as usize + 1 {
                    bail!("nPublic is {n_public} but IC has {} points", ic.len());
                }
                self.u32(ic.len() as u32);
                for (i, p) in ic.iter().enumerate() {
                    self.g1(p).with_context(|| format!("IC[{i}]"))?;
                }
            }
            Protocol::Plonk => {
                self.u32(field(json, "power")?);
                self.u32(n_public);
                for key in ["k1", "k2"] {
                    self.scalar_field(json, key)?;
                }
                for key in ["Qm", "Ql", "Qr", "Qo", "Qc", "S1", "S2", "S3"] {
                    self.g1_field(json, key)?;
                }
                self.g2_field(json, "X_2")?;
            }
            Protocol::Fflonk => {
                self.u32(field(json, "power")?);
                self.u32(n_public);
                for key in ["k1", "k2", "w3", "wr"] {
                    self.scalar_field(json, key)?;
                }
                self.g1_field(json, "C0")?;
                self.g2_field(json, "X_2")?;
            }
            Protocol::Halo2 => bail!("Halo2 circuits are packaged with the zac-halo2 crate"),
        }
        Ok(self.out)
    }

    fn proof(mut self, protocol: Protocol, json: &Value) -> Result<Vec<u8>> {
        match protocol {
            Protocol::Groth16 => {
                self.g1_field(json, "pi_a")?;
                self.g2_field(json, "pi_b")?;
                self.g1_field(json, "pi_c")?;
            }
            Protocol::Plonk => {
                for key in ["A", "B", "C", "Z", "T1", "T2", "T3", "Wxi", "Wxiw"] {
                    self.g1_field(json, key)?;
                }
                for key in [
                    "eval_a", "eval_b", "eval_c", "eval_s1", "eval_s2", "eval_zw",
                ] {
                    self.scalar_field(json, key)?;
                }
            }
            Protocol::Fflonk => {
                let polynomials = &json["polynomials"];
                for key in ["C1", "C2", "W1", "W2"] {
                    self.g1_field(polynomials, key)?;
                }
                // snarkjs also writes `inv`, which only its Solidity verifier uses.
                let evaluations = &json["evaluations"];
                for key in [
                    "ql", "qr", "qm", "qo", "qc", "s1", "s2", "s3", "a", "b", "c", "z", "zw",
                    "t1w", "t2w",
                ] {
                    self.scalar_field(evaluations, key)?;
                }
            }
            Protocol::Halo2 => bail!("Halo2 proofs are packaged with the zac-halo2 crate"),
        }
        Ok(self.out)
    }

    fn signals(self, json: &Value) -> Result<Vec<[u8; 32]>> {
        let signals: Vec<String> =
            serde_json::from_value(json.clone()).context("expected an array of decimal strings")?;
        signals
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let value = decimal::<R>(s).with_context(|| format!("signal {i}"))?;
                <[u8; 32]>::try_from(value.into_bigint().to_bytes_le())
                    .map_err(|_| anyhow!("scalar field is not 32 bytes"))
            })
            .collect()
    }
}

// ── Entry points ──────────────────────────────────────────────────────────────

/// Run `$body` with `$enc` bound to an encoder for `$curve`.
macro_rules! with_encoder {
    ($curve:expr, $enc:ident => $body:expr) => {
        match $curve {
            Curve::Bn128 => {
                let $enc = Encoder::<ark_bn254::Fq, ark_bn254::Fr>::new();
                $body
            }
            Curve::Bls12_381 => {
                let $enc = Encoder::<ark_bls12_381::Fq, ark_bls12_381::Fr>::new();
                $body
            }
            c => bail!("curve {c} is not supported"),
        }
    };
}

/// Encode a snarkjs `verification_key.json` as a VKEY section.
pub fn encode_vkey(protocol: Protocol, curve: Curve, json: &Value) -> Result<Vec<u8>> {
    if protocol == Protocol::Fflonk && curve != Curve::Bn128 {
        bail!("FFLonk is only supported on bn128");
    }
    with_encoder!(curve, e => e.vkey(protocol, json))
}

/// Encode a snarkjs `proof.json`.
pub fn encode_proof(protocol: Protocol, curve: Curve, json: &Value) -> Result<ProofData> {
    let bytes = with_encoder!(curve, e => e.proof(protocol, json))?;
    Ok(match (protocol, curve) {
        (Protocol::Groth16, Curve::Bn128) => ProofData::Groth16(Groth16ProofBytes::parse(&bytes)?),
        (Protocol::Groth16, _) => {
            ProofData::Groth16Bls12381(Groth16ProofBytesBls12381::parse(&bytes)?)
        }
        _ => {
            let mut data = (bytes.len() as u32).to_le_bytes().to_vec();
            data.extend_from_slice(&bytes);
            ProofData::Raw { protocol, data }
        }
    })
}

/// Encode a snarkjs `public.json`.
pub fn encode_public_signals(curve: Curve, json: &Value) -> Result<Vec<[u8; 32]>> {
    with_encoder!(curve, e => e.signals(json))
}

/// Inverse of [`encode_public_signals`]: decimal strings for `public.json`.
pub fn decode_public_signals(curve: Curve, signals: &[[u8; 32]]) -> Result<Vec<String>> {
    fn decode<R: PrimeField>(signals: &[[u8; 32]]) -> Result<Vec<String>> {
        signals
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let value = R::deserialize_compressed(&s[..])
                    .map_err(|_| anyhow!("public signal {i} is not a canonical field element"))?;
                Ok(value.into_bigint().to_string())
            })
            .collect()
    }
    match curve {
        Curve::Bn128 => decode::<ark_bn254::Fr>(signals),
        Curve::Bls12_381 => decode::<ark_bls12_381::Fr>(signals),
        c => bail!("curve {c} is not supported"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values_past_the_modulus_are_rejected() {
        use ark_bn254::Fr;
        let modulus = Fr::MODULUS.to_string();
        let signals = |v: &str| encode_public_signals(Curve::Bn128, &json!([v]));
        assert_eq!(signals("12").unwrap()[0][0], 12);
        for bad in [modulus.as_str(), "-1", "012", "0x10", ""] {
            assert!(signals(bad).is_err(), "accepted '{bad}'");
        }
    }
}
