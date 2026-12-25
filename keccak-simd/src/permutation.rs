//! KECCAK-p\[1600, 24\] (FIPS 202, 3.2 to 3.4) on `N` states at once.

use core::array::from_fn;
use secret_bytes::{wipe, with_clean_stack, Secret};

/// The rotation offsets of rho, by lane `x + 5y` (Algorithm 2).
const RHO: [u32; 25] = {
    let mut offsets = [0; 25];
    let (mut x, mut y, mut t) = (1, 0, 0);
    while t < 24 {
        offsets[x + 5 * y] = ((t + 1) * (t + 2) / 2 % 64) as u32;
        (x, y) = (y, (2 * x + 3 * y) % 5);
        t += 1;
    }
    offsets
};

/// The round constants of iota (Algorithms 5 and 6).
const ROUND_CONSTANTS: [u64; 24] = {
    let mut constants = [0; 24];
    // The shift register, `R[0]` in the lowest bit. `rc(0)` is `R[0]`, and each
    // step gives the next: R = 0 || R, and R[8] is added to R[0], R[4], R[5], R[6].
    let mut r = 1u16;
    let mut i = 0;
    while i < 24 {
        let mut j = 0;
        while j <= 6 {
            constants[i] |= ((r & 1) as u64) << ((1 << j) - 1);
            r <<= 1;
            r ^= (r >> 8) * 0b1_0111_0001;
            j += 1;
        }
        i += 1;
    }
    constants
};

/// `N` states of Keccak, permuted together.
///
/// Word `i = x + 5y` of state `j` is `words()[i][j]`, as a number: bytes
/// `8 * i..8 * i + 8` of the state, the first one lowest. This layout is a part of
/// the interface: with `N` a multiple of 4 or 8, `words()[i]` is one or more whole
/// vectors, aligned to 64 bytes if `N` is a multiple of 8.
///
/// With it, streams of different functions can share a permutation: SHAKE128 and
/// SHAKE256 differ only in their rate, for [`State::xor_last`] and for how much
/// of the state may be read. Wiped when dropped.
#[repr(C, align(64))]
pub struct State<const N: usize> {
    words: Secret<[[u64; N]; 25]>,
}

impl<const N: usize> Default for State<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Does not say what is in it.
impl<const N: usize> core::fmt::Debug for State<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "State<{N}>(..)")
    }
}

impl<const N: usize> State<N> {
    /// All zeroes.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        const { assert!(N > 0) };
        Self {
            words: Secret::zeroed(),
        }
    }

    /// All zeroes again.
    #[inline]
    pub fn clear(&mut self) {
        wipe(&mut *self.words);
    }

    /// The states, word by word.
    #[inline(always)]
    #[must_use]
    pub fn words(&self) -> &[[u64; N]; 25] {
        &self.words
    }

    /// The states, word by word.
    #[inline(always)]
    #[must_use]
    pub fn words_mut(&mut self) -> &mut [[u64; N]; 25] {
        &mut self.words
    }

    /// The 24 rounds, on every state.
    #[inline]
    pub fn permute(&mut self) {
        // Twenty-five words do not fit in the registers, and what the compiler
        // keeps on the stack instead is as good as the state: any of it can be
        // computed back. On x86-64 that is about 700 bytes at present; how much it
        // may be is for `tests/residue.rs` to say.
        let words = &mut self.words;
        with_clean_stack::<1024, _>(|| permute(words));
    }

    /// Adds `bytes` to state `j` from byte `at` on.
    ///
    /// # Panics
    ///
    /// If there is no such state, or if it does not have so many bytes.
    #[inline]
    pub fn xor(&mut self, j: usize, at: usize, bytes: &[u8]) {
        assert!(j < N && at <= 200 && bytes.len() <= 200 - at);
        let (mut i, shift) = (at / 8, at % 8 * 8);
        let first = if shift == 0 {
            0
        } else {
            bytes.len().min(8 - at % 8)
        };
        let (first, rest) = bytes.split_at(first);
        if !first.is_empty() {
            self.words[i][j] ^= part_of_word(first) << shift;
            i += 1;
        }
        let (words, last) = rest.as_chunks::<8>();
        for w in words {
            self.words[i][j] ^= u64::from_le_bytes(*w);
            i += 1;
        }
        if !last.is_empty() {
            self.words[i][j] ^= part_of_word(last);
        }
    }

    /// Adds to state `j` a last block of a message, shorter than `RATE`, with the
    /// padding: `domain` is `0x06` for SHA3 and `0x1F` for SHAKE.
    ///
    /// # Panics
    ///
    /// If there is no such state, or if the block is not shorter than `RATE`.
    #[inline]
    pub fn xor_last<const RATE: usize>(&mut self, j: usize, block: &[u8], domain: u8) {
        assert!(block.len() < RATE);
        self.xor(j, 0, block);
        self.pad::<RATE>(j, block.len(), domain);
    }

    /// The padding after `len` bytes in the last block.
    #[inline(always)]
    pub(crate) fn pad<const RATE: usize>(&mut self, j: usize, len: usize, domain: u8) {
        const { assert!(RATE % 8 == 0 && RATE < 200) };
        self.words[len / 8][j] ^= u64::from(domain) << (len % 8 * 8);
        self.words[RATE / 8 - 1][j] ^= 1 << 63;
    }

    /// Copies bytes of state `j`, from byte `at` on, to `out`.
    ///
    /// # Panics
    ///
    /// If there is no such state, or if it does not have so many bytes.
    #[inline]
    pub fn read(&self, j: usize, at: usize, out: &mut [u8]) {
        assert!(j < N && at <= 200 && out.len() <= 200 - at);
        let (mut i, shift) = (at / 8, at % 8 * 8);
        let first = if shift == 0 {
            0
        } else {
            out.len().min(8 - at % 8)
        };
        let (first, rest) = out.split_at_mut(first);
        if !first.is_empty() {
            word_to_part(self.words[i][j] >> shift, first);
            i += 1;
        }
        let (words, last) = rest.as_chunks_mut::<8>();
        for w in words {
            *w = self.words[i][j].to_le_bytes();
            i += 1;
        }
        if !last.is_empty() {
            word_to_part(self.words[i][j], last);
        }
    }
}

/// Fewer than eight bytes as a number. Not by way of an array: that would be left
/// on the stack.
#[inline(always)]
fn part_of_word(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |w, b| w << 8 | u64::from(*b))
}

#[inline(always)]
fn word_to_part(mut word: u64, bytes: &mut [u8]) {
    for b in bytes {
        *b = word as u8;
        word >>= 8;
    }
}

/// Permutes every state. This is where kernels for vector registers go: share the
/// `N` states out among them, and give what is left to [`permute_one`].
fn permute<const N: usize>(words: &mut [[u64; N]; 25]) {
    if N == 1 {
        let words = words.as_flattened_mut().try_into();
        permute_one(words.expect("25 words"));
    } else {
        let mut one = Secret::<[u64; 25]>::zeroed();
        for j in 0..N {
            for (one, all) in one.iter_mut().zip(words.iter()) {
                *one = all[j];
            }
            permute_one(&mut one);
            for (one, all) in one.iter().zip(words.iter_mut()) {
                all[j] = *one;
            }
        }
    }
}

/// Lane `x`, `y` after theta, rho and pi: rotated lane `(x + 3y, x)`.
#[inline(always)]
fn moved<const X: usize, const Y: usize>(a: &[u64; 25], theta: &[u64; 5]) -> u64 {
    let from = const { (X + 3 * Y) % 5 };
    (a[const { (X + 3 * Y) % 5 + 5 * X }] ^ theta[from])
        .rotate_left(const { RHO[(X + 3 * Y) % 5 + 5 * X] })
}

/// Row `y` after chi.
#[inline(always)]
fn row<const Y: usize>(a: &[u64; 25], theta: &[u64; 5], iota: u64, to: &mut [u64; 25]) {
    let b = [
        moved::<0, Y>(a, theta),
        moved::<1, Y>(a, theta),
        moved::<2, Y>(a, theta),
        moved::<3, Y>(a, theta),
        moved::<4, Y>(a, theta),
    ];
    to[5 * Y] = b[0] ^ (!b[1] & b[2]) ^ iota;
    to[5 * Y + 1] = b[1] ^ (!b[2] & b[3]);
    to[5 * Y + 2] = b[2] ^ (!b[3] & b[4]);
    to[5 * Y + 3] = b[3] ^ (!b[4] & b[0]);
    to[5 * Y + 4] = b[4] ^ (!b[0] & b[1]);
}

/// One round, from `a` to `to`.
#[inline(always)]
fn round(a: &[u64; 25], iota: u64, to: &mut [u64; 25]) {
    let parity: [u64; 5] = from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let theta = from_fn(|x| parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1));
    row::<0>(a, &theta, iota, to);
    row::<1>(a, &theta, 0, to);
    row::<2>(a, &theta, 0, to);
    row::<3>(a, &theta, 0, to);
    row::<4>(a, &theta, 0, to);
}

/// The 24 rounds on one state, without vector registers.
#[inline(never)]
fn permute_one(a: &mut [u64; 25]) {
    let mut b = Secret::<[u64; 25]>::zeroed();
    for [odd, even] in ROUND_CONSTANTS.as_chunks::<2>().0 {
        round(a, *odd, &mut b);
        round(&b, *even, a);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tables 2 of FIPS 202 (modulo 64), and the first and last round constants as
    /// they are commonly listed.
    #[test]
    fn constants() {
        let rho = [
            0, 1, 190, 28, 91, 36, 300, 6, 55, 276, 3, 10, 171, 153, 231, 105, 45, 15, 21, 136,
            210, 66, 253, 120, 78,
        ];
        assert_eq!(RHO, rho.map(|r| r % 64));
        assert_eq!(ROUND_CONSTANTS[0], 1);
        assert_eq!(ROUND_CONSTANTS[1], 0x8082);
        assert_eq!(ROUND_CONSTANTS[2], 0x8000_0000_0000_808A);
        assert_eq!(ROUND_CONSTANTS[23], 0x8000_0000_8000_8008);
    }

    fn numbers<const N: usize>() -> State<N> {
        let mut state = State::new();
        let mut x = 1u64;
        for w in state.words_mut().as_flattened_mut() {
            x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29) ^ 0x55;
            *w = x;
        }
        state
    }

    fn many_like_one<const N: usize>() {
        let mut all = numbers::<N>();
        let mut one: [State<1>; N] = from_fn(|j| {
            let mut s = State::new();
            for (s, a) in s.words_mut().iter_mut().zip(all.words()) {
                s[0] = a[j];
            }
            s
        });
        for _ in 0..3 {
            all.permute();
            for (j, one) in one.iter_mut().enumerate() {
                one.permute();
                assert!(one
                    .words()
                    .iter()
                    .zip(all.words())
                    .all(|(s, a)| s[0] == a[j]));
            }
        }
    }

    #[test]
    fn states_do_not_mix() {
        many_like_one::<1>();
        many_like_one::<2>();
        many_like_one::<3>();
        many_like_one::<4>();
        many_like_one::<5>();
        many_like_one::<6>();
        many_like_one::<7>();
        many_like_one::<8>();
        many_like_one::<9>();
        many_like_one::<12>();
        many_like_one::<15>();
        many_like_one::<16>();
        many_like_one::<17>();
    }

    /// Any part of a state, against the bytes that the layout promises.
    #[test]
    fn bytes_of_a_state() {
        let state = numbers::<3>();
        let bytes: [Vec<u8>; 3] = from_fn(|j| {
            state
                .words()
                .iter()
                .flat_map(|w| w[j].to_le_bytes())
                .collect()
        });
        for (j, bytes) in bytes.iter().enumerate() {
            for at in 0..=200 {
                for end in (at..=200).filter(|end| end - at < 20 || end % 7 == 0) {
                    let mut out = vec![0; end - at];
                    state.read(j, at, &mut out);
                    assert_eq!(out, bytes[at..end]);

                    let mut sum = numbers::<3>();
                    sum.xor(j, at, &out);
                    for (i, (sum, old)) in sum.words().iter().zip(state.words()).enumerate() {
                        for k in 0..3 {
                            let expected = u64::from_le_bytes(from_fn(|b| {
                                let b = 8 * i + b;
                                if k == j && (at..end).contains(&b) {
                                    bytes[b]
                                } else {
                                    0
                                }
                            }));
                            assert_eq!(sum[k] ^ old[k], expected);
                        }
                    }
                }
            }
        }
    }
}
