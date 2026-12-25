//! 1/x modulo p = 2^255 - 19 by the division steps of D. J. Bernstein and B.-Y. Yang,
//! "Fast constant-time gcd computation and modular inversion" (IACR Transactions on
//! Cryptographic Hardware and Embedded Systems 2019, issue 3), in constant time.
//!
//! A division step (their `divstep`) takes (δ, f, g), f odd, to
//!
//! * (1 - δ, g, (g - f)/2) if δ > 0 and g is odd,
//! * (1 + δ, f, (g + (g mod 2)·f)/2) otherwise.
//!
//! From (δ, f, g) = (1/2, p, x), with 0 <= x < p, g reaches 0 within 590 steps: that is
//! the bound for any inputs of 256 bits with δ starting at 1/2 instead of their 1 (for
//! which their theorem 11.2 gives 741), as `doc/safegcd_implementation.md` of
//! libsecp256k1 says, shown there "using convex hull analysis"; neither that analysis
//! nor the paper was read when this was written (25 December 2026). f is then ±1, the
//! gcd of p and x. The matrix that takes (p, x) to (f, g) gives 1/x: its entry in the
//! place of x times x is f, modulo p. Here there are 10 rounds of 59 steps, 590, so that
//! no step depends on x but through masks. δ is kept as ζ = -(δ + 1/2), an integer.
//!
//! In a round the steps are made on the lowest 62 bits of f and g, which is more than
//! 59 steps depend on, and give a matrix of 2^62 times the true one; that matrix is then
//! applied to the whole of f and g, and to the coefficients d and e that are kept modulo
//! p. The numbers are in five signed limbs of 62 bits. How it is laid out, the round of
//! steps with masks, ζ, and the multiple of p that makes the division of d and e exact
//! in particular, follows the constant-time safegcd of libsecp256k1 (P. Wuille, 2020 and
//! 2021); the code is our own. 12 rounds of 62 steps with δ from 1, as at first, cost
//! 1,300 cycles more in the public key on Zen 5 (18,695 against 17,405).

use secret_bytes::opaque;

/// The lowest 62 bits.
const M62: u64 = u64::MAX >> 2;

/// p in five signed limbs of 62 bits: 2^255 - 19 = 2^7·2^248 - 19.
const P62: [i64; 5] = [-19, 0, 0, 0, 128];

/// 1/p modulo 2^62, which is 1/(-19).
const P_INVERSE: u64 = {
    // Newton's iteration: x·a = 1 modulo 2^k gives x·(2 - a·x)·a = 1 modulo 2^2k.
    // a·a = 1 modulo 8 for every odd a.
    let a = (-19i64) as u64;
    let mut x = a;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x & M62
};

/// The four entries (u, v, q, r) of the matrix of a round: (f, g) becomes
/// ((u·f + v·g)/2^62, (q·f + r·g)/2^62).
type Matrix = [i64; 4];

/// 59 division steps on the lowest 62 bits of f and g, with ζ = -(δ + 1/2). Returns ζ
/// and the matrix, times 2^62: each entry is at most 2^62 in magnitude.
#[inline(always)]
fn steps(mut zeta: i64, f: u64, g: u64) -> (i64, Matrix) {
    // The matrix of the steps so far, times 2^(3 + i) after i steps: so the first row
    // is doubled at each step, where the second is not halved.
    let (mut u, mut v, mut q, mut r) = (8u64, 0u64, 0u64, 8u64);
    let (mut f, mut g) = (f, g);
    for _ in 3..62 {
        // All ones if ζ < 0, that is δ > 0; all ones if g is odd.
        let negative = opaque((zeta >> 63) as u64);
        let odd = opaque((g & 1).wrapping_neg());
        // g + f or g - f, if g is odd, and the same for its row of the matrix.
        let (x, y, z) = (
            (f ^ negative).wrapping_sub(negative),
            (u ^ negative).wrapping_sub(negative),
            (v ^ negative).wrapping_sub(negative),
        );
        g = g.wrapping_add(x & odd);
        q = q.wrapping_add(y & odd);
        r = r.wrapping_add(z & odd);
        // If both: f becomes the old g, which is the new g plus f, and ζ becomes
        // -ζ - 2, the ζ of 1 - δ. Else ζ - 1, that of 1 + δ.
        let swap = negative & odd;
        zeta = (zeta ^ swap as i64).wrapping_sub(1);
        f = f.wrapping_add(g & swap);
        u = u.wrapping_add(q & swap);
        v = v.wrapping_add(r & swap);
        g >>= 1;
        // Kept in registers of their own: else the compiler puts the pairs (u, v) and
        // (q, r) into vector registers, and the masks have to go there at every step,
        // which made a step take twice as long (25 December 2026, Zen 3 and Zen 5).
        u = opaque(u << 1);
        v = opaque(v << 1);
        q = opaque(q);
        r = opaque(r);
    }
    (zeta, [u as i64, v as i64, q as i64, r as i64])
}

/// The product of two signed numbers, whole.
#[inline(always)]
fn wide(a: i64, b: i64) -> i128 {
    i128::from(a) * i128::from(b)
}

/// (f, g) := ((u·f + v·g)/2^62, (q·f + r·g)/2^62), which divides exactly. The lower four
/// limbs come out from 0 to 2^62 - 1, the top one with the sign.
#[inline(always)]
fn apply_to_fg(f: &mut [i64; 5], g: &mut [i64; 5], t: &Matrix) {
    let [u, v, q, r] = *t;
    let mut cf = wide(u, f[0]) + wide(v, g[0]);
    let mut cg = wide(q, f[0]) + wide(r, g[0]);
    // The lowest 62 bits are zero (no check here: it would branch on a secret; the
    // tests compare with Fermat's inversion).
    cf >>= 62;
    cg >>= 62;
    for i in 1..5 {
        cf += wide(u, f[i]) + wide(v, g[i]);
        cg += wide(q, f[i]) + wide(r, g[i]);
        f[i - 1] = (cf as u64 & M62) as i64;
        g[i - 1] = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
    }
    f[4] = cf as i64;
    g[4] = cg as i64;
}

/// (d, e) := ((u·d + v·e)/2^62, (q·d + r·e)/2^62) modulo p: a multiple of p is added
/// first that makes the division exact. From -2·p < d, e < p it stays there.
#[inline(always)]
fn apply_to_de(d: &mut [i64; 5], e: &mut [i64; 5], t: &Matrix) {
    let [u, v, q, r] = *t;
    // Plus (u, q) if d is negative and (v, r) if e is: that keeps the result in range.
    let (sd, se) = (
        opaque((d[4] >> 63) as u64) as i64,
        opaque((e[4] >> 63) as u64) as i64,
    );
    let mut md = (u & sd).wrapping_add(v & se);
    let mut me = (q & sd).wrapping_add(r & se);
    let mut cd = wide(u, d[0]) + wide(v, e[0]);
    let mut ce = wide(q, d[0]) + wide(r, e[0]);
    // And as many times p as makes the lowest 62 bits zero.
    md = md.wrapping_sub((P_INVERSE.wrapping_mul(cd as u64).wrapping_add(md as u64) & M62) as i64);
    me = me.wrapping_sub((P_INVERSE.wrapping_mul(ce as u64).wrapping_add(me as u64) & M62) as i64);
    cd += wide(P62[0], md);
    ce += wide(P62[0], me);
    // Now the lowest 62 bits are zero.
    cd >>= 62;
    ce >>= 62;
    // Limbs 1 to 3 of p are zero.
    for i in 1..4 {
        cd += wide(u, d[i]) + wide(v, e[i]);
        ce += wide(q, d[i]) + wide(r, e[i]);
        d[i - 1] = (cd as u64 & M62) as i64;
        e[i - 1] = (ce as u64 & M62) as i64;
        cd >>= 62;
        ce >>= 62;
    }
    cd += wide(u, d[4]) + wide(v, e[4]) + wide(P62[4], md);
    ce += wide(q, d[4]) + wide(r, e[4]) + wide(P62[4], me);
    d[3] = (cd as u64 & M62) as i64;
    e[3] = (ce as u64 & M62) as i64;
    d[4] = (cd >> 62) as i64;
    e[4] = (ce >> 62) as i64;
}

/// `sign·d` from 0 to p - 1, given -2·p < d < p and a `sign` whose sign is that of
/// ±1.
#[inline(always)]
fn normalize(d: &mut [i64; 5], sign: i64) {
    let add_p = |d: &mut [i64; 5]| {
        let negative = opaque((d[4] >> 63) as u64) as i64;
        for (l, p) in d.iter_mut().zip(P62) {
            *l += p & negative;
        }
    };
    let carry = |d: &mut [i64; 5]| {
        for i in 0..4 {
            d[i + 1] += d[i] >> 62;
            d[i] &= M62 as i64;
        }
    };
    // From (-2·p, p) to (-p, p), then negated if the sign says so.
    add_p(d);
    let negate = opaque((sign >> 63) as u64) as i64;
    for l in d.iter_mut() {
        *l = (*l ^ negate).wrapping_sub(negate);
    }
    carry(d);
    // From (-p, p) to [0, p).
    add_p(d);
    carry(d);
}

/// 1/x modulo p, in words; zero for zero. `x` is below 2^255.
#[inline(always)]
pub(crate) fn invert(x: &[u64; 4]) -> [u64; 4] {
    let mut d = [0i64; 5];
    let mut e = [1i64, 0, 0, 0, 0];
    let mut f = P62;
    let mut g = [
        (x[0] & M62) as i64,
        ((x[0] >> 62 | x[1] << 2) & M62) as i64,
        ((x[1] >> 60 | x[2] << 4) & M62) as i64,
        ((x[2] >> 58 | x[3] << 6) & M62) as i64,
        (x[3] >> 56) as i64,
    ];
    // δ = 1/2.
    let mut zeta = -1;
    for _ in 0..10 {
        let (next, t) = steps(zeta, f[0] as u64, g[0] as u64);
        zeta = next;
        apply_to_de(&mut d, &mut e, &t);
        apply_to_fg(&mut f, &mut g, &t);
    }
    // g is 0 now, f is ±1, and d is ±1/x.
    normalize(&mut d, f[4]);
    let w = d.map(|l| l as u64);
    [
        w[0] | w[1] << 62,
        w[1] >> 2 | w[2] << 60,
        w[2] >> 4 | w[3] << 58,
        w[3] >> 6 | w[4] << 56,
    ]
}

#[cfg(test)]
mod tests {
    use super::{invert, M62, P62, P_INVERSE};
    use crate::field::Fe;
    use crate::reference;

    #[test]
    fn constants() {
        // p modulo 2^62, times its inverse.
        assert_eq!(P_INVERSE.wrapping_mul((P62[0] as u64) & M62) & M62, 1);
        let p: Vec<u64> = P62.iter().map(|l| *l as u64).collect();
        assert_eq!(
            reference::of_limbs(&[p[0].wrapping_add(19), p[1], p[2], p[3], p[4]], &[62]),
            reference::reduce(&[0, 0, 0, 1 << 63])
        );
    }

    /// The same as Fermat's inversion, for numbers near 0, p and the powers of two, and
    /// random ones; x·(1/x) = 1.
    #[test]
    fn as_fermat() {
        let mut all = reference::interesting(9);
        let mut state = 4;
        let n = if cfg!(debug_assertions) {
            2_000
        } else {
            100_000
        };
        for _ in 0..n {
            let mut x: [u64; 4] = core::array::from_fn(|_| reference::next(&mut state));
            x[3] &= u64::MAX >> 1;
            all.push(x);
        }
        for k in 0..255 {
            let mut x = [0u64; 4];
            x[k / 64] = 1 << (k % 64);
            all.push(x);
            all.push(reference::sub(&reference::P, &x));
        }
        for x in all {
            let x = reference::reduce(&x);
            let want = Fe::from_words(&x).invert().to_words();
            assert_eq!(invert(&x), want, "{x:x?}");
            if x != [0; 4] {
                assert_eq!(reference::mul(&x, &invert(&x)), [1, 0, 0, 0]);
            }
        }
    }
}
