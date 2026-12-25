//! Shows that no sum overflows, for every input: the code of `kernels.rs` on
//! intervals instead of numbers.
//!
//! Lane `k` of a vector here is an interval that has all values which lane `k` can
//! have there. Sums and differences are exact for intervals. For a product with a
//! constant, every number of the interval is tried. An operation of which a result
//! does not fit panics.

use super::{Poly, Prepared, Simd, COMPRESS_LIMIT};
use crate::field::{Factor, NoiseTable, Zetas, N};
use crate::kernels;
use std::cell::RefCell;
use std::collections::HashMap;

type Interval = (i32, i32);

/// Vectors of `L` intervals.
#[derive(Clone, Copy)]
struct Intervals<const L: usize>;

#[derive(Default)]
struct Memory {
    /// Polynomials have room for an `i16` only, which is a number in this list.
    seen: Vec<Interval>,
    products: HashMap<(Interval, [i32; 2]), Interval>,
}

thread_local!(static MEMORY: RefCell<Memory> = RefCell::default());

fn number(x: Interval) -> i16 {
    MEMORY.with_borrow_mut(|m| {
        let i = m.seen.iter().position(|y| *y == x).unwrap_or_else(|| {
            m.seen.push(x);
            m.seen.len() - 1
        });
        i.try_into().expect("not that many")
    })
}

fn interval(i: i16) -> Interval {
    MEMORY.with_borrow(|m| m.seen[i as usize])
}

fn fits((low, high): Interval) -> Interval {
    assert!(
        low <= high && low >= -32768 && high <= 32767,
        "{low}..={high} overflows"
    );
    (low, high)
}

fn product(x: Interval, w: [Interval; 2]) -> Interval {
    let [w, w_round] = w.map(|(low, high)| {
        assert_eq!(low, high, "not a constant");
        low
    });
    if let Some(y) = MEMORY.with_borrow(|m| m.products.get(&(x, [w, w_round])).copied()) {
        return y;
    }
    let y = (x.0..=x.1)
        .map(|a| a * w - ((a * w_round + (1 << 14)) >> 15) * 3329)
        .fold((i32::MAX, i32::MIN), |(low, high), r| {
            (low.min(r), high.max(r))
        });
    MEMORY.with_borrow_mut(|m| m.products.insert((x, [w, w_round]), fits(y)));
    y
}

/// The largest size of a sum of products, and where Montgomery's reduction takes it.
fn reduced(pairs: impl Iterator<Item = (Interval, Interval)>) -> Interval {
    let size = |(low, high): Interval| i64::from(low.abs().max(high.abs()));
    // More than any partial sum, in whatever order.
    let sum: i64 = pairs.map(|(a, b)| size(a) * size(b)).sum();
    let largest = sum + 32768 * 3329;
    assert!(largest <= i64::from(i32::MAX), "{largest} overflows");
    let r = (largest >> 16) as i32 + 1;
    fits((-r, r))
}

impl<const L: usize> Simd for Intervals<L> {
    type V = [Interval; L];
    const LANES: usize = L;
    const ZETAS: &'static Zetas = &Zetas::new(L);

    fn load(self, from: &[i16; N], i: usize) -> [Interval; L] {
        std::array::from_fn(|k| interval(from[L * i + k]))
    }
    fn constant(self, from: &'static [i16], i: usize) -> [Interval; L] {
        std::array::from_fn(|k| (from[L * i + k].into(), from[L * i + k].into()))
    }
    fn store(self, to: &mut [i16; N], i: usize, v: [Interval; L]) {
        to[L * i..L * (i + 1)].copy_from_slice(&v.map(number));
    }
    fn splat(self, x: i16) -> [Interval; L] {
        [(x.into(), x.into()); L]
    }
    fn add(self, a: [Interval; L], b: [Interval; L]) -> [Interval; L] {
        std::array::from_fn(|k| fits((a[k].0 + b[k].0, a[k].1 + b[k].1)))
    }
    fn sub(self, a: [Interval; L], b: [Interval; L]) -> [Interval; L] {
        std::array::from_fn(|k| fits((a[k].0 - b[k].1, a[k].1 - b[k].0)))
    }
    fn mul(self, a: [Interval; L], f: [[Interval; L]; 2]) -> [Interval; L] {
        std::array::from_fn(|k| product(a[k], [f[0][k], f[1][k]]))
    }
    fn trn<const LEN: usize>(self, a: Self::V, b: Self::V) -> (Self::V, Self::V) {
        (
            std::array::from_fn(|k| if k & LEN == 0 { a[k] } else { b[k - LEN] }),
            std::array::from_fn(|k| if k & LEN == 0 { a[k + LEN] } else { b[k] }),
        )
    }
    fn swap(self, a: [Interval; L]) -> [Interval; L] {
        std::array::from_fn(|k| a[k ^ 1])
    }
    fn dot(self, a: [Self::V; 3], twisted: [Self::V; 3], swapped: [Self::V; 3]) -> Self::V {
        std::array::from_fn(|k| {
            let (b, k) = ([&twisted, &swapped][k % 2], k & !1);
            reduced((0..6).map(|i| (a[i / 2][k + i % 2], b[i / 2][k + i % 2])))
        })
    }
}

fn all(low: i32, high: i32) -> Poly {
    Poly([number((low, high)); N])
}

/// The interval that contains all coefficients.
fn hull(p: &Poly) -> Interval {
    p.0.iter()
        .map(|i| interval(*i))
        .fold((0, 0), |(l, h), (low, high)| (l.min(low), h.max(high)))
}

fn hull_of_sum(p: &Poly, e: &Poly) -> Interval {
    let ((a, b), (c, d)) = (hull(p), hull(e));
    (a + c, b + d)
}

fn noise(table: &NoiseTable) -> Poly {
    let t = table.words.map(i32::from);
    all(*t.iter().min().unwrap(), *t.iter().max().unwrap())
}

fn within(what: &str, lanes: usize, (low, high): Interval, limit: i32) {
    println!("{lanes:2} lanes: {what}: {low}..={high}, may be within {limit}");
    assert!(-limit <= low && high <= limit);
}

/// Every operation of `kem.rs` on transforms, with the largest inputs it can have.
fn whole_algorithms<const L: usize>() {
    let s = Intervals::<L>;
    let zero = all(0, 0);
    let ready = |p: &Poly| {
        let mut to = Prepared {
            twisted: zero,
            swapped: zero,
        };
        kernels::prepare(s, p, &mut to);
        to
    };
    // What comes out of `decode`, also if it is not less than `q`; and the matrix.
    let decoded = all(0, 4095);

    // The generation of a key.
    let mut y = noise(NoiseTable::SCALED);
    kernels::ntt(s, &mut y);
    within("transform of a secret", L, hull(&y), 20_000);
    let mut key = y;
    kernels::scale(s, &mut key, Factor::ONE);
    let mut e = noise(NoiseTable::OVER_128);
    kernels::ntt(s, &mut e);
    let (y, key) = ([ready(&y); 3], [ready(&key); 3]);
    let mut w = zero;
    kernels::dot(s, [&decoded; 3], &key, &mut w);
    within("matrix times secret", L, hull(&w), 9_000);
    kernels::add(s, &mut w, &e);
    kernels::scale(s, &mut w, Factor::TIMES_128);
    within("encapsulation key", L, hull(&w), 3328);

    // The encryption.
    let mut w = zero;
    kernels::dot(s, [&decoded; 3], &y, &mut w);
    kernels::inverse_ntt(s, &mut w);
    within("inverse transform in the encryption", L, hull(&w), 14_000);
    // `e1`, or `e2` and the message.
    let e = all(-2, 2 + 1665);
    within("before compression", L, hull_of_sum(&w, &e), COMPRESS_LIMIT);

    // The decryption, with a key that was made here and with one that was read.
    let mut u = all(0, 3329);
    kernels::ntt(s, &mut u);
    within("transform of the ciphertext", L, hull(&u), 20_000);
    let mut read = decoded;
    kernels::scale(s, &mut read, Factor::SCALED);
    for key in [key, [ready(&read); 3]] {
        let mut w = zero;
        kernels::dot(s, [&u; 3], &key, &mut w);
        kernels::inverse_ntt(s, &mut w);
        within("inverse transform in the decryption", L, hull(&w), 14_000);
        let (low, high) = hull(&w);
        within("before the message", L, (-high, 3329 - low), COMPRESS_LIMIT);
    }
}

#[test]
fn no_sum_overflows() {
    whole_algorithms::<8>();
    whole_algorithms::<16>();
    whole_algorithms::<32>();
}

/// The comment at `Backend::ntt` says ±4095.
#[test]
fn transform_of_any_decoded_polynomial() {
    let mut p = all(-4095, 4095);
    kernels::ntt(Intervals::<16>, &mut p);
    within("transform", 16, hull(&p), 20_500);
}

/// That the check does find an overflow.
#[test]
#[should_panic(expected = "overflows")]
fn too_large() {
    let mut p = all(-20_000, 20_000);
    kernels::ntt(Intervals::<16>, &mut p);
}
