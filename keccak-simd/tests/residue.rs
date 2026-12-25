//! What is left on the stack: nothing that was made from the input. Run it with
//! `--release`.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]

use keccak_simd::{sha3_256, sha3_512, shake256, Shake128Batch, Shake256, Shake256Batch};
use test_support::residue::{assert_none, left_behind};

const SEEDS: [[u8; 64]; 2] = [[0x5A; 64], [0xC3; 64]];

fn check(what: &str, call: impl FnMut(&[u8; 64])) {
    let left = left_behind(SEEDS, call);
    println!("{what}: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert_none(&left);
    }
}

#[test]
fn nothing_of_the_input_is_left_on_the_stack() {
    let (mut a, mut b, mut long) = ([0; 32], [0; 64], [0; 700]);
    let public = [7; 1088];
    check("sha3_256", |s| sha3_256(&[&s[..32], &public], &mut a));
    check("sha3_512", |s| sha3_512(&[&s[..33]], &mut b));
    check("shake256", |s| shake256(&[&s[..32], &public], &mut a));
    check("Shake256", |s| {
        let mut xof = Shake256::new();
        xof.absorb(s);
        xof.absorb(&public[..3]);
        xof.squeeze(&mut long[..5]);
        xof.squeeze(&mut long[5..]);
    });
    batch::<3>();
    batch::<4>();
    batch::<8>();
}

fn batch<const N: usize>() {
    let last = core::array::from_fn(|j| [j as u8, 0]);
    let (mut noise, mut odd) = ([[0u8; 272]; N], [[0u8; 9]; N]);
    check(&format!("Shake256Batch<{N}>"), |s| {
        let mut streams = Shake256Batch::<N>::new();
        streams.start_seeded(s, &last);
        streams.squeeze(noise.each_mut());
        streams.squeeze(odd.each_mut());
    });
    check(&format!("Shake128Batch<{N}>"), |s| {
        let mut streams = Shake128Batch::<N>::new();
        streams.start([s; N]);
        streams.squeeze(noise.each_mut());
    });
}
