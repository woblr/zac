//! Groth16 prover for snarkjs `.zkey` + `.wtns` files, generic over the curve.
//!
//! This does not go through arkworks' own `Groth16::prove`: snarkjs stores the
//! H query in a different basis, omits the C matrix, and picks its own root of
//! unity, so an arkworks proof made from a `.zkey` never verifies.

use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveGroup, VariableBaseMSM,
};
use ark_ff::{BigInteger, FftField, Field, LegendreSymbol, PrimeField, UniformRand};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use rand::rngs::OsRng;

use super::zkey::{
    coeffs, Groth16Header, Matrix, WtnsFile, ZkeyFile, SECTION_COEFFS, SECTION_G16_HEADER,
    SECTION_IC, SECTION_POINTS_A, SECTION_POINTS_B1, SECTION_POINTS_B2, SECTION_POINTS_C,
    SECTION_POINTS_H,
};
use crate::error::{ZacError, ZacResult};

fn err(msg: impl Into<String>) -> ZacError {
    ZacError::PointDeserialize(msg.into())
}

/// A proof in the byte layouts of SPEC §3.3 / §3.4.
pub struct ProofBytes {
    /// pi_a ‖ pi_b ‖ pi_c, big-endian coordinates.
    pub proof: Vec<u8>,
    /// Little-endian public signals.
    pub public_signals: Vec<[u8; 32]>,
}

// ── Decoding ──────────────────────────────────────────────────────────────────

/// Decode a canonical little-endian field element.
fn field_le<F: PrimeField>(bytes: &[u8]) -> ZacResult<F> {
    if bytes.len() != (F::MODULUS_BIT_SIZE as usize).div_ceil(8) {
        return Err(err(format!(
            "unexpected field element size {}",
            bytes.len()
        )));
    }
    F::deserialize_compressed(bytes).map_err(|_| err("non-canonical field element"))
}

/// R⁻¹ for the Montgomery radix R = 2^(8 · bytes).
fn radix_inverse<F: PrimeField>(bytes: usize) -> F {
    F::from(2u64)
        .pow([8 * bytes as u64])
        .inverse()
        .expect("a power of two is non-zero in an odd prime field")
}

type BaseOf<P> = <<P as ark_ec::CurveConfig>::BaseField as Field>::BasePrimeField;

/// Decoder for affine points with little-endian Montgomery coordinates.
struct PointReader<P: SWCurveConfig> {
    radix_inverse: BaseOf<P>,
    coordinate_size: usize,
}

impl<P: SWCurveConfig> PointReader<P> {
    fn new(n8q: usize) -> Self {
        Self {
            radix_inverse: radix_inverse(n8q),
            coordinate_size: n8q,
        }
    }

    fn point_size(&self) -> usize {
        2 * P::BaseField::extension_degree() as usize * self.coordinate_size
    }

    fn read(&self, bytes: &[u8]) -> ZacResult<Affine<P>> {
        // Wires that a matrix never uses have the identity as their key point.
        if bytes.iter().all(|b| *b == 0) {
            return Ok(Affine::identity());
        }
        let coordinate = |bytes: &[u8]| -> ZacResult<P::BaseField> {
            let parts = bytes
                .chunks_exact(self.coordinate_size)
                .map(|c| Ok(field_le::<BaseOf<P>>(c)? * self.radix_inverse))
                .collect::<ZacResult<Vec<_>>>()?;
            P::BaseField::from_base_prime_field_elems(&parts)
                .ok_or_else(|| err(".zkey: bad coordinate"))
        };
        let (x, y) = bytes.split_at(bytes.len() / 2);
        let point = Affine::new_unchecked(coordinate(x)?, coordinate(y)?);
        if !point.is_on_curve() {
            return Err(err(".zkey: point not on curve"));
        }
        Ok(point)
    }

    fn read_many(&self, data: &[u8], count: usize) -> ZacResult<Vec<Affine<P>>> {
        let size = self.point_size();
        let needed = count.saturating_mul(size);
        data.get(..needed)
            .ok_or(ZacError::UnexpectedEof { offset: needed })?
            .chunks_exact(size)
            .map(|p| self.read(p))
            .collect()
    }
}

// ── Encoding ──────────────────────────────────────────────────────────────────

/// Append a point as big-endian coordinates (SPEC §2.7 / §3.3).
fn write_point<P: SWCurveConfig>(out: &mut Vec<u8>, point: &Affine<P>) -> ZacResult<()> {
    let (x, y) = point
        .xy()
        .ok_or_else(|| err("the identity cannot be encoded"))?;
    for c in x
        .to_base_prime_field_elements()
        .chain(y.to_base_prime_field_elements())
    {
        out.extend_from_slice(&c.into_bigint().to_bytes_be());
    }
    Ok(())
}

// ── FFT domain ────────────────────────────────────────────────────────────────

/// The evaluation domain snarkjs uses, plus the shift to its odd coset.
///
/// snarkjs derives roots of unity from the smallest quadratic non-residue.
/// arkworks uses the field's generator instead, which for BLS12-381 is a
/// different number, and that would permute every evaluation.
fn snarkjs_domain<F: PrimeField>(size: usize) -> ZacResult<(Radix2EvaluationDomain<F>, F)> {
    if !size.is_power_of_two() || size.trailing_zeros() > F::TWO_ADICITY {
        return Err(err(format!(".zkey: invalid domain size {size}")));
    }
    let mut domain = Radix2EvaluationDomain::<F>::new(size)
        .ok_or_else(|| err(format!(".zkey: invalid domain size {size}")))?;

    let non_residue = (2u64..)
        .map(F::from)
        .find(|x| x.legendre() == LegendreSymbol::QuadraticNonResidue)
        .expect("odd prime fields have non-residues");
    // root_of_unity(power) has order 2^power.
    let root_of_unity = |power: u32| {
        (power..F::TWO_ADICITY).fold(non_residue.pow(F::TRACE), |root, _| root.square())
    };

    let power = size.trailing_zeros();
    domain.group_gen = root_of_unity(power);
    domain.group_gen_inv = domain.group_gen.inverse().expect("roots are non-zero");
    let shift = if power == F::TWO_ADICITY {
        non_residue.square()
    } else {
        root_of_unity(power + 1)
    };
    Ok((domain, shift))
}

/// Evaluate A·B − C over the odd coset.
fn quotient_evaluations<F: PrimeField + FftField>(
    zkey: &ZkeyFile,
    hdr: &Groth16Header,
    witness: &[F],
) -> ZacResult<Vec<F>> {
    let (domain, shift) = snarkjs_domain::<F>(hdr.domain_size)?;
    let n8r = hdr.r.len();
    let entries = coeffs(zkey.get(SECTION_COEFFS)?, n8r)?;

    // Bound the domain by data that is really in the file before allocating it.
    let h_len = zkey.get(SECTION_POINTS_H)?.len();
    if h_len / (2 * hdr.q.len()) < hdr.domain_size {
        return Err(ZacError::UnexpectedEof {
            offset: hdr.domain_size.saturating_mul(2 * hdr.q.len()),
        });
    }

    let mut a = vec![F::zero(); hdr.domain_size];
    let mut b = vec![F::zero(); hdr.domain_size];
    let unscale = radix_inverse::<F>(n8r).square();
    for entry in entries {
        let entry = entry?;
        let row = match entry.matrix {
            Matrix::A => &mut a,
            Matrix::B => &mut b,
        };
        let cell = row
            .get_mut(entry.constraint)
            .ok_or_else(|| err(".zkey: coefficient outside the domain"))?;
        let wire = witness
            .get(entry.signal)
            .ok_or_else(|| err(".zkey: coefficient for an unknown wire"))?;
        *cell += field_le::<F>(entry.value)? * unscale * wire;
    }
    let mut c: Vec<F> = a.iter().zip(&b).map(|(a, b)| *a * b).collect();

    for evals in [&mut a, &mut b, &mut c] {
        domain.ifft_in_place(evals);
        Radix2EvaluationDomain::distribute_powers(evals, shift);
        domain.fft_in_place(evals);
    }
    Ok(a.iter()
        .zip(&b)
        .zip(&c)
        .map(|((a, b), c)| *a * b - c)
        .collect())
}

// ── Prover ────────────────────────────────────────────────────────────────────

fn msm<P: SWCurveConfig>(
    bases: &[Affine<P>],
    scalars: &[P::ScalarField],
) -> ZacResult<ark_ec::short_weierstrass::Projective<P>> {
    <ark_ec::short_weierstrass::Projective<P> as VariableBaseMSM>::msm(bases, scalars)
        .map_err(|_| err(".zkey: point count does not match the witness"))
}

/// Prove with a snarkjs key and witness.
///
/// `vkey` is the VKEY section of the target `.zac`. A key made for another
/// circuit or another setup is rejected up front, because its proofs could
/// never verify there.
pub fn prove<E, P1, P2>(zkey: &ZkeyFile, wtns: &WtnsFile, vkey: &[u8]) -> ZacResult<ProofBytes>
where
    P1: SWCurveConfig<ScalarField = E::ScalarField>,
    P2: SWCurveConfig<ScalarField = E::ScalarField>,
    E: Pairing<G1Affine = Affine<P1>, G2Affine = Affine<P2>>,
{
    let hdr = Groth16Header::parse(zkey.get(SECTION_G16_HEADER)?)?;
    let r = E::ScalarField::MODULUS.to_bytes_le();
    let q = BaseOf::<P1>::MODULUS.to_bytes_le();
    if hdr.q != q || hdr.r != r {
        return Err(err(".zkey was made for a different curve than the .zac"));
    }
    if wtns.prime != r {
        return Err(err(".wtns was made for a different curve than the .zac"));
    }
    if wtns.n_witness != hdr.n_vars {
        return Err(err(format!(
            ".wtns has {} values but the .zkey circuit has {} wires",
            wtns.n_witness, hdr.n_vars
        )));
    }

    let g1 = PointReader::<P1>::new(hdr.q.len());
    let g2 = PointReader::<P2>::new(hdr.q.len());
    let alpha1 = g1.read(hdr.alpha1)?;
    let beta1 = g1.read(hdr.beta1)?;
    let beta2 = g2.read(hdr.beta2)?;
    let gamma2 = g2.read(hdr.gamma2)?;
    let delta1 = g1.read(hdr.delta1)?;
    let delta2 = g2.read(hdr.delta2)?;

    // The key must embed the same verification key as the .zac.
    let ic = g1.read_many(zkey.get(SECTION_IC)?, hdr.n_public + 1)?;
    let mut key_vkey = Vec::with_capacity(vkey.len());
    write_point(&mut key_vkey, &alpha1)?;
    for p in [&beta2, &gamma2, &delta2] {
        write_point(&mut key_vkey, p)?;
    }
    key_vkey.extend_from_slice(&(ic.len() as u32).to_le_bytes());
    for p in &ic {
        write_point(&mut key_vkey, p)?;
    }
    if key_vkey != vkey {
        return Err(err(
            ".zkey does not match the verification key in the .zac (different circuit or setup)",
        ));
    }

    let witness = wtns
        .values()
        .map(field_le::<E::ScalarField>)
        .collect::<ZacResult<Vec<_>>>()?;
    let h = quotient_evaluations(zkey, &hdr, &witness)?;

    let load_g1 = |section, count| g1.read_many(zkey.get(section)?, count);
    let private = &witness[hdr.n_public + 1..];
    let sum_a = msm(&load_g1(SECTION_POINTS_A, hdr.n_vars)?, &witness)?;
    let sum_b1 = msm(&load_g1(SECTION_POINTS_B1, hdr.n_vars)?, &witness)?;
    let sum_b2 = msm(
        &g2.read_many(zkey.get(SECTION_POINTS_B2)?, hdr.n_vars)?,
        &witness,
    )?;
    let sum_c = msm(&load_g1(SECTION_POINTS_C, private.len())?, private)?;
    let sum_h = msm(&load_g1(SECTION_POINTS_H, hdr.domain_size)?, &h)?;

    // Blinding factors: these make the proof zero-knowledge.
    let blind_a = E::ScalarField::rand(&mut OsRng);
    let blind_b = E::ScalarField::rand(&mut OsRng);

    let pi_a = sum_a + alpha1 + delta1 * blind_a;
    let pi_b = sum_b2 + beta2 + delta2 * blind_b;
    let b1 = sum_b1 + beta1 + delta1 * blind_b;
    let pi_c = sum_c + sum_h + pi_a * blind_b + b1 * blind_a - delta1 * (blind_a * blind_b);

    let mut proof = Vec::new();
    write_point(&mut proof, &pi_a.into_affine())?;
    write_point(&mut proof, &pi_b.into_affine())?;
    write_point(&mut proof, &pi_c.into_affine())?;

    let public_signals = wtns
        .values()
        .skip(1)
        .take(hdr.n_public)
        .map(|v| {
            v.try_into()
                .map_err(|_| err("scalar field is not 32 bytes"))
        })
        .collect::<ZacResult<_>>()?;

    Ok(ProofBytes {
        proof,
        public_signals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_roots_have_the_right_order() {
        fn check<F: PrimeField>() {
            for size in [2usize, 8, 1 << 10] {
                let (domain, shift) = snarkjs_domain::<F>(size).unwrap();
                assert!(domain.group_gen.pow([size as u64]).is_one());
                assert!(!domain.group_gen.pow([size as u64 / 2]).is_one());
                assert_eq!(shift.square(), domain.group_gen);
            }
            assert!(snarkjs_domain::<F>(0).is_err());
            assert!(snarkjs_domain::<F>(3).is_err());
        }
        check::<ark_bn254::Fr>();
        check::<ark_bls12_381::Fr>();
    }
}
