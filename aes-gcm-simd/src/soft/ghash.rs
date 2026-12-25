//! GHASH (SP 800-38D §6.4) without a table and without a carry-less multiply
//! instruction: products of polynomials over GF(2) from integer products.
//!
//! # Carry-less products from integer products
//!
//! An integer product of two numbers whose set bits are at least `s` apart, and
//! of which no position of the product collects `2^s` or more partial products,
//! has the carry-less product in those positions: the carries only reach the
//! `s - 1` positions above, which belong to other classes. So each operand is
//! split into the `s` classes of its bits by position modulo `s`, every pair of
//! classes is multiplied, and of each product only the class it belongs to is
//! kept. This is the "multiplication with holes" that Thomas Pornin describes
//! in "Constant-Time Mul" (BearSSL documentation, bearssl.org/ctmul.html); his
//! code takes four classes and the low half of the product, with the operands'
//! bits reversed for the high half. Here the classes are five, and the product
//! a whole 128 bits wide: a class of a 64-bit word has at most 13 bits, so no
//! position collects more than 13 < 2^5 partial products, and there is no
//! reversal. 25 multiplications for a product of 64 by 64 bits.
//!
//! Integer multiplication takes the same time for all operands on the processors
//! that this is for (x86-64, AArch64, RISC-V 64 and the like); it does not on
//! some small microcontrollers, which this crate is not for.
//!
//! # The field
//!
//! As in the kernels (`accel/gcm.rs`): a block loaded as a big-endian 128-bit
//! integer, `phi(a)`; the product of two such values, Montgomery-reduced by
//! `y^128` modulo the reflected polynomial `P = y^128 + y^127 + y^126 + y^121 +
//! 1`, is `phi(a) * phi(b) * y^-128`; so the key holds `phi(H^p) * y`. The
//! reduction is written out with shifts (see [`reduce`]).

/// Bits 0, 5, 10, .. 60: the first of the five classes of a 64-bit word.
const CLASS: u64 = 0x1084_2108_4210_8421;

/// The positions of the five classes in a product of 128 bits.
const PRODUCT_CLASS: [u128; 5] = {
    let mut m = [0u128; 5];
    let mut pos = 0;
    while pos < 128 {
        m[pos % 5] |= 1 << pos;
        pos += 1;
    }
    m
};

/// The carry-less product of `x` and `y`, of which `ys` are the five classes.
#[inline(always)]
fn clmul(x: u64, ys: &[u64; 5]) -> u128 {
    let xs = [
        x & CLASS,
        x & (CLASS << 1),
        x & (CLASS << 2),
        x & (CLASS << 3),
        x & (CLASS << 4),
    ];
    let mut z = 0;
    // Written out by the compiler: the indices are constants.
    for c in 0..5 {
        let mut sum = 0u128;
        for (i, x) in xs.iter().enumerate() {
            sum ^= u128::from(*x) * u128::from(ys[(c + 5 - i) % 5]);
        }
        z |= sum & PRODUCT_CLASS[c];
    }
    z
}

/// The five classes of `y`.
#[inline(always)]
fn classes(y: u64) -> [u64; 5] {
    [
        y & CLASS,
        y & (CLASS << 1),
        y & (CLASS << 2),
        y & (CLASS << 3),
        y & (CLASS << 4),
    ]
}

/// `T * y^-128 mod P` for the 256-bit `T = hi * 2^128 + lo`.
///
/// `Q = lo * P^-1 mod y^128` makes `T + Q * P` a multiple of `y^128`. Because
/// `P = 1 + y^121 + y^126 + y^127` modulo `y^128`, and the shifts are large, `Q`
/// is `lo ^ lo << 121 ^ lo << 126 ^ lo << 127`. The quotient is then `hi`, plus
/// `Q` (from `y^128`) and the parts of `Q * (y^127 + y^126 + y^121)` above
/// `y^128`: `Q >> 1`, `Q >> 2` and `Q >> 7`.
#[inline(always)]
fn reduce(hi: u128, lo: u128) -> u128 {
    let q = lo ^ (lo << 121) ^ (lo << 126) ^ (lo << 127);
    hi ^ q ^ (q >> 1) ^ (q >> 2) ^ (q >> 7)
}

/// A power of the hash key as the products need it: the two halves of
/// `phi(H^p) * y` and their sum, for Karatsuba's three products.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Power {
    halves: [u64; 3],
}

impl Power {
    fn new(x: u128) -> Self {
        let (hi, lo) = ((x >> 64) as u64, x as u64);
        Power {
            halves: [lo, hi, lo ^ hi],
        }
    }

    fn value(&self) -> u128 {
        (u128::from(self.halves[1]) << 64) | u128::from(self.halves[0])
    }
}

/// The partial products of a group of blocks, in Karatsuba's form, before the
/// reduction.
#[derive(Clone, Copy, Default)]
pub(crate) struct Sums {
    lo: u128,
    mid: u128,
    hi: u128,
}

impl Sums {
    /// Adds `x * H^p`, with `power` the table entry of `H^p`.
    #[inline(always)]
    pub(crate) fn add(&mut self, x: u128, power: &Power) {
        let (x1, x0) = ((x >> 64) as u64, x as u64);
        let [h0, h1, hm] = power.halves;
        self.lo ^= clmul(x0, &classes(h0));
        self.hi ^= clmul(x1, &classes(h1));
        self.mid ^= clmul(x0 ^ x1, &classes(hm));
    }

    /// The reduced sum.
    #[inline(always)]
    pub(crate) fn reduce(&self) -> u128 {
        let mid = self.mid ^ self.lo ^ self.hi;
        reduce(self.hi ^ (mid >> 64), self.lo ^ (mid << 64))
    }
}

/// Fills `powers[p - 1]` with the entry of `H^p`, from `h = phi(AES_K(0))`.
pub(crate) fn powers(h: u128, powers: &mut [Power; 8]) {
    // phi(H) * y mod P: a shift, and the bit shifted out reduced by P's lower
    // terms, selected by a mask and not by a branch.
    let carry = 0u128.wrapping_sub(h >> 127);
    let first = (h << 1) ^ (carry & ((0xC2 << 120) | 1));
    powers[0] = Power::new(first);
    for p in 2..=8 {
        // The product of two entries is the entry of the summed exponent.
        let mut sums = Sums::default();
        sums.add(powers[p / 2 - 1].value(), &powers[p - p / 2 - 1]);
        powers[p - 1] = Power::new(sums.reduce());
    }
}

/// Absorbs `count` blocks, `1 <= count <= 8`, into the GHASH state `y`:
/// `(y ^ B0) * H^count ^ B1 * H^(count - 1) ^ .. ^ B(count-1) * H`.
#[inline(always)]
pub(crate) fn group(powers: &[Power; 8], y: u128, blocks: &[[u8; 16]], count: usize) -> u128 {
    debug_assert!((1..=8).contains(&count) && count <= blocks.len());
    let mut sums = Sums::default();
    for (i, block) in blocks.iter().enumerate().take(count) {
        let mut x = u128::from_be_bytes(*block);
        if i == 0 {
            x ^= y;
        }
        sums.add(x, &powers[count - 1 - i]);
    }
    sums.reduce()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carry-less product, a bit at a time.
    fn slow(x: u64, y: u64) -> u128 {
        let mut z = 0;
        for i in 0..64 {
            z ^= (u128::from(y) << i) * u128::from((x >> i) & 1);
        }
        z
    }

    #[test]
    fn products_are_carry_less() {
        let mut s = 0x0123_4567_89AB_CDEFu64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let special = [0, 1, u64::MAX, CLASS, !CLASS, 1 << 63, u64::MAX >> 1];
        for &x in &special {
            for &y in &special {
                assert_eq!(clmul(x, &classes(y)), slow(x, y), "{x:x} {y:x}");
            }
        }
        for _ in 0..100_000 {
            let (x, y) = (next(), next());
            assert_eq!(clmul(x, &classes(y)), slow(x, y), "{x:x} {y:x}");
        }
    }
}
