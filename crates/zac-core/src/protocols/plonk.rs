//! Verifier for snarkjs PLONK proofs (<https://eprint.iacr.org/2019/953>).

use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveGroup,
};
use ark_ff::{Field, One};

use super::kzg::{combine, pairing_check, public_inputs, Domain, Reader, Transcript};
use crate::error::ZacResult;

/// Verify a proof. `vkey` and `proof` use the layouts of SPEC §2.7 / §3.3.
pub fn verify<E, P1, P2>(vkey: &[u8], proof: &[u8], inputs: &[[u8; 32]]) -> ZacResult<bool>
where
    P1: SWCurveConfig<ScalarField = E::ScalarField>,
    P2: SWCurveConfig<ScalarField = E::ScalarField>,
    E: Pairing<G1Affine = Affine<P1>, G2Affine = Affine<P2>>,
{
    type F<E> = <E as Pairing>::ScalarField;

    let mut r = Reader(vkey);
    let domain = Domain::<F<E>>::read(&mut r)?;
    let k1: F<E> = r.scalar()?;
    let k2: F<E> = r.scalar()?;
    let mut commitments = [Affine::<P1>::identity(); 8];
    for c in &mut commitments {
        *c = r.point()?;
    }
    let [qm, ql, qr, qo, qc, s1, s2, s3] = commitments;
    let x2: Affine<P2> = r.point()?;
    r.finish()?;

    let mut r = Reader(proof);
    let mut points = [Affine::<P1>::identity(); 9];
    for p in &mut points {
        *p = r.point()?;
    }
    let [a, b, c, z, t1, t2, t3, w_xi, w_xiw] = points;
    let mut evals = [F::<E>::from(0u64); 6];
    for e in &mut evals {
        *e = r.scalar()?;
    }
    let [ea, eb, ec, es1, es2, ezw] = evals;
    r.finish()?;

    let inputs = public_inputs::<F<E>>(inputs, domain.n_public)?;

    // Challenges.
    let beta: F<E> = Transcript::default()
        .points(&commitments)
        .scalars(inputs.iter().copied())
        .points([&a, &b, &c])
        .challenge();
    let gamma: F<E> = Transcript::default().scalar(beta).challenge();
    let alpha: F<E> = Transcript::default()
        .scalars([beta, gamma])
        .point(&z)
        .challenge();
    let xi: F<E> = Transcript::default()
        .scalar(alpha)
        .points([&t1, &t2, &t3])
        .challenge();
    let v: F<E> = Transcript::default().scalar(xi).scalars(evals).challenge();
    let u: F<E> = Transcript::default().points([&w_xi, &w_xiw]).challenge();
    let v2 = v.square();
    let (v3, v4, v5) = (v2 * v, v2 * v2, v2 * v2 * v);

    let (xi_n, l1, pi) = domain.evaluate_at(xi, &inputs)?;
    let zh = xi_n - F::<E>::one();
    let l1_alpha2 = l1 * alpha.square();

    // Constant and committed parts of the linearization polynomial.
    let sigma_ab = (ea + beta * es1 + gamma) * (eb + beta * es2 + gamma) * alpha * ezw;
    let r0 = pi - l1_alpha2 - sigma_ab * (ec + gamma);
    let identity = (ea + beta * xi + gamma)
        * (eb + beta * xi * k1 + gamma)
        * (ec + beta * xi * k2 + gamma)
        * alpha;

    let e = v * ea + v2 * eb + v3 * ec + v4 * es1 + v5 * es2 + u * ezw - r0;
    let lhs = combine([
        // Gate constraints
        (ea * eb, qm),
        (ea, ql),
        (eb, qr),
        (ec, qo),
        (F::<E>::one(), qc),
        // Permutation argument
        (identity + l1_alpha2 + u, z),
        (-(sigma_ab * beta), s3),
        // Quotient
        (-zh, t1),
        (-(zh * xi_n), t2),
        (-(zh * xi_n.square()), t3),
        // Batched openings
        (v, a),
        (v2, b),
        (v3, c),
        (v4, s1),
        (v5, s2),
        (-e, Affine::generator()),
        (xi, w_xi),
        (u * xi * domain.omega, w_xiw),
    ]);
    let rhs = combine([(F::<E>::one(), w_xi), (u, w_xiw)]);
    Ok(pairing_check::<E>(lhs.into_affine(), rhs.into_affine(), x2))
}
