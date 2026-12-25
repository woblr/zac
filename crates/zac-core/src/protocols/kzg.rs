//! Pieces shared by the snarkjs PLONK and FFLonk verifiers.

use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, Projective, SWCurveConfig},
    AffineRepr, CurveGroup,
};
use ark_ff::{BigInteger, Field, LegendreSymbol, PrimeField, Zero};
use ark_serialize::CanonicalDeserialize;
use sha3::{Digest, Keccak256};

use crate::error::{ZacError, ZacResult};

fn err(msg: impl Into<String>) -> ZacError {
    ZacError::PointDeserialize(msg.into())
}

type BaseOf<P> = <<P as ark_ec::CurveConfig>::BaseField as Field>::BasePrimeField;

/// 2^power-th root of unity as snarkjs picks it: derived from the smallest
/// quadratic non-residue. arkworks uses the field's generator instead, which
/// for BLS12-381 is a different number. `power` must not exceed the 2-adicity.
pub(crate) fn root_of_unity<F: PrimeField>(power: u32) -> F {
    (power..F::TWO_ADICITY).fold(smallest_non_residue::<F>().pow(F::TRACE), |root, _| {
        root.square()
    })
}

pub(crate) fn smallest_non_residue<F: PrimeField>() -> F {
    (2u64..)
        .map(F::from)
        .find(|x| x.legendre() == LegendreSymbol::QuadraticNonResidue)
        .expect("odd prime fields have non-residues")
}

// ── Decoding ──────────────────────────────────────────────────────────────────

/// Sequential reader for the binary layouts in SPEC §2.7 and §3.3.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> ZacResult<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or(ZacError::UnexpectedEof { offset: n })?;
        self.0 = tail;
        Ok(head)
    }

    pub fn u32(&mut self) -> ZacResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Canonical little-endian scalar.
    pub fn scalar<F: PrimeField>(&mut self) -> ZacResult<F> {
        scalar(self.take(32)?)
    }

    /// Affine point with big-endian coordinates. All zeros is the identity,
    /// which is legal here: an unused selector commits to the zero polynomial.
    pub fn point<P: SWCurveConfig>(&mut self) -> ZacResult<Affine<P>> {
        let size = (BaseOf::<P>::MODULUS_BIT_SIZE as usize).div_ceil(8);
        let degree = P::BaseField::extension_degree() as usize;
        let bytes = self.take(2 * degree * size)?;
        if bytes.iter().all(|b| *b == 0) {
            return Ok(Affine::identity());
        }
        let coordinates = bytes
            .chunks_exact(size)
            .map(|c| {
                let le: Vec<u8> = c.iter().rev().copied().collect();
                BaseOf::<P>::deserialize_compressed(&le[..])
                    .map_err(|_| err("non-canonical point coordinate"))
            })
            .collect::<ZacResult<Vec<_>>>()?;
        let element = |parts| {
            P::BaseField::from_base_prime_field_elems(parts).ok_or_else(|| err("bad coordinate"))
        };
        let point = Affine::new_unchecked(
            element(&coordinates[..degree])?,
            element(&coordinates[degree..])?,
        );
        if !point.is_on_curve() {
            return Err(err("point not on curve"));
        }
        if !point.is_in_correct_subgroup_assuming_on_curve() {
            return Err(err("point not in prime-order subgroup"));
        }
        Ok(point)
    }

    pub fn finish(self) -> ZacResult<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(err(format!("{} unexpected trailing bytes", self.0.len())))
        }
    }
}

fn scalar<F: PrimeField>(bytes: &[u8]) -> ZacResult<F> {
    F::deserialize_compressed(bytes).map_err(|_| err("non-canonical Fr value"))
}

pub(crate) fn public_inputs<F: PrimeField>(raw: &[[u8; 32]], expected: u32) -> ZacResult<Vec<F>> {
    if raw.len() != expected as usize {
        return Err(ZacError::InputCountMismatch {
            proof: raw.len() as u16,
            interface: expected as u16,
        });
    }
    raw.iter().map(|b| scalar(b)).collect()
}

/// The parts of a verification key that both protocols share.
pub(crate) struct Domain<F> {
    pub power: u32,
    pub n_public: u32,
    /// Generator of the 2^power domain.
    pub omega: F,
}

impl<F: PrimeField> Domain<F> {
    pub fn read(r: &mut Reader) -> ZacResult<Self> {
        let power = r.u32()?;
        let n_public = r.u32()?;
        if power > F::TWO_ADICITY || u64::from(n_public) > 1u64 << power {
            return Err(err(format!(
                "invalid verification key: power={power}, nPublic={n_public}"
            )));
        }
        Ok(Self {
            power,
            n_public,
            omega: root_of_unity(power),
        })
    }

    /// `(xi^n, L_1(xi), PI(xi))` where `PI = −Σ inputᵢ · Lᵢ`.
    pub fn evaluate_at(&self, xi: F, inputs: &[F]) -> ZacResult<(F, F, F)> {
        let xi_n = (0..self.power).fold(xi, |x, _| x.square());
        let n = F::from(1u64 << self.power);
        let mut root = F::one();
        let mut first = F::zero();
        let mut pi = F::zero();
        for i in 0..inputs.len().max(1) {
            let lagrange = root * (xi_n - F::one()) * invert(n * (xi - root))?;
            if i == 0 {
                first = lagrange;
            }
            if let Some(input) = inputs.get(i) {
                pi -= lagrange * input;
            }
            root *= self.omega;
        }
        Ok((xi_n, first, pi))
    }
}

/// Denominators vanish only if a hash output hits a chosen value, so an honest
/// proof never gets here.
pub(crate) fn invert<F: Field>(x: F) -> ZacResult<F> {
    x.inverse().ok_or(ZacError::InvalidProof)
}

// ── Transcript ────────────────────────────────────────────────────────────────

/// snarkjs' Keccak-256 Fiat–Shamir transcript.
#[derive(Default)]
pub(crate) struct Transcript(Keccak256);

impl Transcript {
    pub fn point<P: SWCurveConfig>(mut self, p: &Affine<P>) -> Self {
        // `Affine::identity()` holds (0, 0), which is also how snarkjs hashes it.
        for c in
            p.x.to_base_prime_field_elements()
                .chain(p.y.to_base_prime_field_elements())
        {
            self.0.update(c.into_bigint().to_bytes_be());
        }
        self
    }

    pub fn points<'p, P: SWCurveConfig>(
        self,
        points: impl IntoIterator<Item = &'p Affine<P>>,
    ) -> Self {
        points.into_iter().fold(self, Self::point)
    }

    pub fn scalar<F: PrimeField>(mut self, f: F) -> Self {
        self.0.update(f.into_bigint().to_bytes_be());
        self
    }

    pub fn scalars<F: PrimeField>(self, scalars: impl IntoIterator<Item = F>) -> Self {
        scalars.into_iter().fold(self, Self::scalar)
    }

    pub fn challenge<F: PrimeField>(self) -> F {
        F::from_be_bytes_mod_order(&self.0.finalize())
    }
}

// ── Group arithmetic ──────────────────────────────────────────────────────────

/// Σ scalarᵢ · pointᵢ. The sums here have about 20 terms, too few for an MSM.
pub(crate) fn combine<P: SWCurveConfig>(
    terms: impl IntoIterator<Item = (P::ScalarField, Affine<P>)>,
) -> Projective<P> {
    terms
        .into_iter()
        .fold(Projective::zero(), |sum, (s, p)| sum + p * s)
}

/// Check `e(a, [1]₂) = e(b, x2)`.
pub(crate) fn pairing_check<E: Pairing>(a: E::G1Affine, b: E::G1Affine, x2: E::G2Affine) -> bool {
    E::multi_pairing(
        [(-a.into_group()).into_affine(), b],
        [E::G2Affine::generator(), x2],
    )
    .is_zero()
}
