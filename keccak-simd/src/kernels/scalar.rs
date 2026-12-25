//! One state, in general registers.

use super::{cast, lanes, set_lanes, PI, RHO, ROUND_CONSTANTS};

#[inline(always)]
fn xor5(a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    (a ^ b) ^ (c ^ d) ^ e
}

#[inline(always)]
fn theta(c: u64, d: u64) -> u64 {
    c ^ d.rotate_left(1)
}

#[inline(always)]
fn xor_rol<const R: i32, const L: i32>(a: u64, d: u64) -> u64 {
    (a ^ d).rotate_left(R as u32)
}

#[inline(always)]
fn chi(a: u64, b: u64, c: u64) -> u64 {
    a ^ (!b & c)
}

#[inline(always)]
fn xor(a: u64, b: u64) -> u64 {
    a ^ b
}

#[inline(always)]
fn body(flat: &mut [u64], stride: usize, j: usize) {
    const USED: usize = 1;
    type V = u64;
    kernel!(1, |rc| rc, flat, stride, j);
}

/// Permutes state `j`; `USED` is 1.
#[inline(never)]
pub(super) fn x1<const USED: usize>(flat: &mut [u64], stride: usize, j: usize) {
    body(flat, stride, j);
}

/// The same, where `andn` saves the complement in chi and `rorx` the copy before
/// a rotation.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi1,bmi2")]
#[inline(never)]
pub(super) fn x1_bmi<const USED: usize>(flat: &mut [u64], stride: usize, j: usize) {
    body(flat, stride, j);
}
