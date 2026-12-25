//! Polynomials from seeds (FIPS 204, 7.3).

use crate::encode::unpack;
use crate::ring::{place, Poly, N, Q};
use crate::{CHALLENGE_LEN, ETA, GAMMA1, K, L, TAU};
use keccak_simd::{Shake128Batch, Shake256, Shake256Batch, SHAKE128_RATE, SHAKE256_RATE};
use secret_bytes::{Mask, Secret};

/// `ExpandA` (Algorithms 32, 30 and 14): the matrix, as transforms. All of it is
/// public.
pub fn expand_a(rho: &[u8; 32], matrix: &mut [[Poly; L]; K]) {
    let mut last = [[0; 2]; K * L];
    for (r, last) in last.as_chunks_mut::<L>().0.iter_mut().enumerate() {
        for (s, last) in last.iter_mut().enumerate() {
            *last = [s as u8, r as u8];
        }
    }
    let mut streams = Shake128Batch::<{ K * L }>::new();
    streams.start_seeded(rho, &last);
    let mut blocks = [[0; SHAKE128_RATE]; K * L];
    let mut counts = [0; K * L];
    // Five blocks have 280 candidates, and nearly all of them are taken.
    while counts.iter().any(|count| *count < N) {
        streams.squeeze(blocks.each_mut());
        let polys = matrix.as_flattened_mut().iter_mut();
        for ((a, block), count) in polys.zip(&blocks).zip(&mut counts) {
            for &[b0, b1, b2] in block.as_chunks::<3>().0 {
                let z = i32::from_le_bytes([b0, b1, b2 & 127, 0]);
                if z < Q && *count < N {
                    a[place(*count)] = z;
                    *count += 1;
                }
            }
        }
    }
}

/// `ExpandS` (Algorithms 33, 31 and 15): the secret polynomials, with coefficients
/// from -4 to 4.
pub fn expand_s(rho: &[u8; 64], s1: &mut [Poly; L], s2: &mut [Poly; K]) {
    let mut last = [[0; 2]; L + K];
    for (r, last) in last.iter_mut().enumerate() {
        *last = [r as u8, 0];
    }
    let mut streams = Shake256Batch::<{ L + K }>::new();
    streams.start_seeded(rho, &last);
    let mut blocks = Secret::<[[u8; SHAKE256_RATE]; L + K]>::zeroed();
    let mut counts = [0; L + K];
    while counts.iter().any(|count| *count < N) {
        streams.squeeze(blocks.each_mut());
        let polys = s1.iter_mut().chain(&mut *s2);
        for ((a, block), count) in polys.zip(&*blocks).zip(&mut counts) {
            for byte in block {
                for half in [byte & 15, byte >> 4] {
                    // Which of the halves are taken is not secret: it says that one
                    // is below 9, which all that are taken are, and nothing about
                    // them; those that are not taken are not used for anything.
                    let taken = Mask::less(half.into(), 9).declassify();
                    if taken && *count < N {
                        a[*count] = ETA - i32::from(half);
                        *count += 1;
                    }
                }
            }
        }
    }
}

/// `ExpandMask` (Algorithm 34): coefficients from `-gamma1 + 1` to `gamma1`.
pub fn expand_mask(rho: &[u8; 64], kappa: u16, y: &mut [Poly; L]) {
    let mut last = [[0; 2]; L];
    for (r, last) in (kappa..).zip(&mut last) {
        *last = r.to_le_bytes();
    }
    let mut streams = Shake256Batch::<L>::new();
    streams.start_seeded(rho, &last);
    let mut bytes = Secret::<[[u8; 640]; L]>::zeroed();
    streams.squeeze(bytes.each_mut());
    for (y, bytes) in y.iter_mut().zip(&*bytes) {
        unpack::<20>(bytes, GAMMA1, y);
    }
}

/// `SampleInBall` (Algorithm 29): 49 coefficients are 1 or -1, the others zero.
/// The seed must be public, as indices and branches depend on it.
pub fn sample_in_ball(seed: &[u8; CHALLENGE_LEN], c: &mut Poly) {
    let mut stream = Shake256::new();
    stream.absorb(seed);
    let mut signs = [0; 8];
    stream.squeeze(&mut signs);
    let signs = u64::from_le_bytes(signs);
    c.fill(0);
    for (bit, i) in (N - TAU..N).enumerate() {
        let j = loop {
            let mut j = [0];
            stream.squeeze(&mut j);
            if usize::from(j[0]) <= i {
                break usize::from(j[0]);
            }
        };
        c[i] = c[j];
        c[j] = 1 - 2 * (signs >> bit & 1) as i32;
    }
}
