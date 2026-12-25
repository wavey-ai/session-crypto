//! The Montgomery ladder: X25519 of any point (RFC 7748, section 5).
//!
//! P. L. Montgomery, "Speeding the Pollard and elliptic curve methods of
//! factorization", Mathematics of Computation 48 (1987), section 10.3.1; the formulas
//! are those of RFC 7748. One step for each bit of the scalar, from the top: it
//! doubles one of two points and adds the two, and which one is doubled depends on
//! the bit. Here that is a selection of the factors, without a branch, and not a swap
//! of the points: the points are left where they are, and `swapped` says whether
//! they are the other way round.

use crate::field::{Fe, Loose};
#[cfg(any(target_arch = "x86_64", test))]
use crate::four::Four;
use secret_bytes::Mask;

/// Bit `i` of the scalar. The ladder reads bits 0 to 254; for X25519 the scalar is
/// clamped, but it need not be.
#[inline(always)]
fn bit(scalar: &[u64; 4], i: usize) -> u64 {
    scalar[i / 64] >> (i % 64) & 1
}

/// x/z, in words.
#[inline(always)]
fn affine(x: &Loose, z: &Loose) -> [u64; 4] {
    x.mul(&z.tight().invert().loose()).to_words()
}

/// X25519 of the clamped scalar and u, in five limbs of 64 bits.
#[inline(always)]
pub(crate) fn scalar(k: &[u64; 4], u: &[u64; 4]) -> [u64; 4] {
    let x1 = Fe::from_words(u);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swapped = 0;
    for i in (0..255).rev() {
        let bit = bit(k, i);
        let swap = Mask::from_bit(bit ^ swapped);
        swapped = bit;
        let (a, b, c, d) = (x2.add(&z2), x2.sub(&z2), x3.add(&z3), x3.sub(&z3));
        let (da, cb) = (d.mul(&a), c.mul(&b));
        // The point that is doubled: the second instead of the first if `swap`.
        let (mut a, mut b) = (a, b);
        swap.assign(&mut a.0, &c.0);
        swap.assign(&mut b.0, &d.0);
        let (aa, bb) = (a.square(), b.square());
        let e = aa.sub(&bb);
        x2 = aa.times(&bb);
        z2 = e.mul(&aa.add_a24_times(&e));
        x3 = da.add(&cb).square();
        z3 = da.sub(&cb).square().times(&x1);
    }
    // The last swap of RFC 7748. For a clamped scalar bit 0 is clear and nothing
    // moves; the table's test uses others.
    let (mut x, mut z) = (x2.loose(), z2.loose());
    let swap = Mask::from_bit(swapped);
    swap.assign(&mut x.0, &x3.0);
    swap.assign(&mut z.0, &z3.0);
    affine(&x, &z)
}

/// The same with four numbers side by side: (x2, z2, x3, z3) in the lanes, and two
/// multiplications of four numbers for each step.
#[cfg(any(target_arch = "x86_64", test))]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
#[inline(always)]
pub(crate) fn four<F: Four>(f: F, k: &[u64; 4], u: &[u64; 4]) -> [u64; 4] {
    let mut x1 = *u;
    x1[3] &= u64::MAX >> 1;
    let one = [1, 0, 0, 0];
    let mut points = f.from_words(&[one, [0; 4], x1, one]);
    let one_x1 = f.loose(f.from_words(&[one, one, one, x1]));
    let mut swapped = 0;
    for i in (0..255).rev() {
        let bit = bit(k, i);
        points = step(f, points, one_x1, Mask::from_bit(bit ^ swapped));
        swapped = bit;
    }
    // The last swap, as in `scalar`.
    let [mut x, mut z, x3, z3] = f.to_scalars(points);
    let swap = Mask::from_bit(swapped);
    swap.assign(&mut x.0, &x3.0);
    swap.assign(&mut z.0, &z3.0);
    affine(&x, &z)
}

/// One step of [`four`]: `swap` says whether the second point is doubled, and
/// `one_x1` is (1, 1, 1, x1).
#[cfg(any(target_arch = "x86_64", test))]
#[inline(always)]
pub(crate) fn step<F: Four>(f: F, points: F::Tight, one_x1: F::Loose, swap: Mask) -> F::Tight {
    // (a, b, c, d)
    let sums = f.sums_and_differences(points);
    // (c, d, a, b)
    let other = f.swap_halves(sums);
    // (a, b) or (c, d) first, for the point that is doubled.
    let chosen = f.select(swap, other, sums);
    // (aa, bb, da, cb)
    let products = f.mul(
        f.low_high(chosen, other),
        f.low_high(chosen, f.swap_pairs(sums)),
    );
    // (aa + bb, e, da + cb, da - cb), with e = aa - bb
    let t = f.sums_and_differences(products);
    // (bb, bb + 121666·e, x3, z3/x1)
    let m = f.middle(t, products);
    // (aa·bb, e·(bb + 121666·e), x3, z3), which is RFC 7748's z2 = e·(aa + 121665·e).
    f.mul(
        f.low_high(f.alternate(f.loose(products), t), m),
        f.low_high(m, one_x1),
    )
}
