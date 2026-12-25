//! Verifier for snarkjs FFLonk proofs (<https://eprint.iacr.org/2021/1167>).
//!
//! Three combined polynomials are opened at sets of roots of `xi`:
//! ```text
//! C0 = qL + X·qR + X²·qO + X³·qM + X⁴·qC + X⁵·σ1 + X⁶·σ2 + X⁷·σ3   8 roots
//! C1 = a + X·b + X²·c + X³·T0                                       4 roots
//! C2 = z + X·T1 + X²·T2                          3 roots of xi, 3 of xi·ω
//! ```
//! where every small polynomial is taken at X⁸, X⁴ and X³ respectively.

use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveGroup,
};
use ark_ff::{Field, One, Zero};

use super::kzg::{combine, invert, pairing_check, public_inputs, Domain, Reader, Transcript};
use crate::error::{ZacError, ZacResult};

/// Evaluate a polynomial given by its coefficients, constant term first.
fn horner<F: Field>(coefficients: &[F], x: F) -> F {
    coefficients
        .iter()
        .rev()
        .fold(F::zero(), |acc, c| acc * x + c)
}

/// Evaluate at `x` the lowest-degree polynomial through `points`.
fn interpolate<F: Field>(points: &[(F, F)], x: F) -> ZacResult<F> {
    let mut sum = F::zero();
    for (i, (xi, yi)) in points.iter().enumerate() {
        let (mut num, mut den) = (*yi, F::one());
        for (j, (xj, _)) in points.iter().enumerate() {
            if i != j {
                num *= x - xj;
                den *= *xi - xj;
            }
        }
        sum += num * invert(den)?;
    }
    Ok(sum)
}

/// Verify a proof. `vkey` and `proof` use the layouts of SPEC §2.7 / §3.3.
pub fn verify<E, P1, P2>(vkey: &[u8], proof: &[u8], inputs: &[[u8; 32]]) -> ZacResult<bool>
where
    P1: SWCurveConfig<ScalarField = E::ScalarField>,
    P2: SWCurveConfig<ScalarField = E::ScalarField>,
    E: Pairing<G1Affine = Affine<P1>, G2Affine = Affine<P2>>,
{
    type F<E> = <E as Pairing>::ScalarField;
    let one = F::<E>::one();

    let mut r = Reader(vkey);
    let domain = Domain::<F<E>>::read(&mut r)?;
    let k1: F<E> = r.scalar()?;
    let k2: F<E> = r.scalar()?;
    let w3: F<E> = r.scalar()?;
    let wr: F<E> = r.scalar()?;
    let c0: Affine<P1> = r.point()?;
    let x2: Affine<P2> = r.point()?;
    r.finish()?;
    // w3 must be a primitive cube root of unity and wr a cube root of ω.
    if !(w3.square() + w3 + one).is_zero() || wr.square() * wr != domain.omega {
        return Err(ZacError::PointDeserialize(
            "invalid FFLonk verification key: wrong roots of unity".into(),
        ));
    }

    let mut r = Reader(proof);
    let mut points = [Affine::<P1>::identity(); 4];
    for p in &mut points {
        *p = r.point()?;
    }
    let [c1, c2, w1, w2] = points;
    let mut evals = [F::<E>::zero(); 15];
    for e in &mut evals {
        *e = r.scalar()?;
    }
    let [ql, qr, qm, qo, qc, s1, s2, s3, a, b, c, z, zw, t1w, t2w] = evals;
    r.finish()?;

    let inputs = public_inputs::<F<E>>(inputs, domain.n_public)?;

    // Challenges.
    let beta: F<E> = Transcript::default()
        .point(&c0)
        .scalars(inputs.iter().copied())
        .point(&c1)
        .challenge();
    let gamma: F<E> = Transcript::default().scalar(beta).challenge();
    let seed: F<E> = Transcript::default().scalar(gamma).point(&c2).challenge();
    let alpha: F<E> = Transcript::default()
        .scalar(seed)
        .scalars(evals)
        .challenge();
    let y: F<E> = Transcript::default().scalar(alpha).point(&w1).challenge();

    // seed⁸ is a cube root of xi, seed⁶ a 4th root and seed³ an 8th root.
    let h2 = seed.pow([8]);
    let h3 = h2 * wr;
    let xi = seed.pow([24]);
    let xi_omega = xi * domain.omega;

    let (xi_n, l1, pi) = domain.evaluate_at(xi, &inputs)?;
    let zh_inv = invert(xi_n - one)?;

    // Quotients, recomputed from the claimed evaluations.
    let t0 = (ql * a + qr * b + qm * a * b + qo * c + qc + pi) * zh_inv;
    let t1 = (z - one) * l1 * zh_inv;
    let t2 =
        ((a + beta * xi + gamma) * (b + beta * xi * k1 + gamma) * (c + beta * xi * k2 + gamma) * z
            - (a + beta * s1 + gamma) * (b + beta * s2 + gamma) * (c + beta * s3 + gamma) * zw)
            * zh_inv;

    // r_i interpolates C_i over its opening set. For C0 and C1 the set has as
    // many points as coefficients, so r_i is that polynomial itself.
    let r0 = horner(&[ql, qr, qo, qm, qc, s1, s2, s3], y);
    let r1 = horner(&[a, b, c, t0], y);
    let mut set = Vec::with_capacity(6);
    for (root, coefficients) in [(h2, [z, t1, t2]), (h3, [zw, t1w, t2w])] {
        for x in [root, root * w3, root * w3.square()] {
            set.push((x, horner(&coefficients, x)));
        }
    }
    let r2 = interpolate(&set, y)?;

    // Vanishing polynomials of the three opening sets, at y.
    let z0 = y.pow([8]) - xi;
    let z1 = y.pow([4]) - xi;
    let y3 = y.square() * y;
    let z2 = (y3 - xi) * (y3 - xi_omega);
    let q1 = alpha * z0 * invert(z1)?;
    let q2 = alpha.square() * z0 * invert(z2)?;

    let lhs = combine([
        (one, c0),
        (q1, c1),
        (q2, c2),
        (-(r0 + q1 * r1 + q2 * r2), Affine::generator()),
        (-z0, w1),
        (y, w2),
    ]);
    Ok(pairing_check::<E>(lhs.into_affine(), w2, x2))
}
