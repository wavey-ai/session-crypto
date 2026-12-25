//! What is left on the stack: nothing that depends on the secret key. Run it with
//! `--release`.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]

use slh_dsa_simd::internal::{self, Kernel};
use slh_dsa_simd::{SigningKey, SECRET_KEY_LEN, SIGNATURE_LEN};
use test_support::residue::{assert_none, left_behind};

const SEEDS: [[u8; 32]; 2] = [[0x5A; 32], [0xC3; 32]];

/// Two whole keys that differ in what is secret. Their roots differ too.
fn keys() -> [[u8; SECRET_KEY_LEN]; 2] {
    SEEDS.map(|s| {
        let (sk_seed, sk_prf) = (s.first_chunk().unwrap(), s.last_chunk().unwrap());
        let mut key = [0; SECRET_KEY_LEN];
        SigningKey::from_seeds(sk_seed, sk_prf, &[7; 16]).write_to(&mut key);
        key
    })
}

fn check<S: Copy>(what: &str, secrets: [S; 2], call: impl FnMut(&S)) {
    let left = left_behind(secrets, call);
    println!("{what}: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert_none(&left);
    }
}

#[test]
fn every_engine() {
    let keys = keys();
    let mut signature = Box::new([0; SIGNATURE_LEN]);
    let mut root = [0; 16];
    for kernel in Kernel::all() {
        check(&format!("{kernel:?}, key"), keys, |key| {
            internal::public_root(kernel, key.first_chunk().unwrap(), &mut root);
        });
        // Not the portable one, which would take ten times as long.
        if !matches!(kernel, Kernel::Portable(_)) {
            check(&format!("{kernel:?}, signature"), keys, |key| {
                internal::sign(kernel, key, &[b"message"], &[1; 16], &mut signature);
            });
        }
    }
}

#[test]
fn for_everybody() {
    let mut signature = Box::new([0; SIGNATURE_LEN]);
    let mut stored = [0; SECRET_KEY_LEN];
    check("from_seeds and write_to", SEEDS, |s| {
        let (sk_seed, sk_prf) = (s.first_chunk().unwrap(), s.last_chunk().unwrap());
        SigningKey::from_seeds(sk_seed, sk_prf, &[7; 16]).write_to(&mut stored);
    });
    let keys = keys();
    let mut left = left_behind(keys, |key| {
        SigningKey::from_bytes(key)
            .unwrap()
            .sign_deterministic(b"message", b"context", &mut signature)
            .unwrap();
    });
    // The public key is compared where nothing is wiped.
    left.retain(|left| !left.is_part_of([&keys[0][32..], &keys[1][32..]]));
    println!("from_bytes and sign_deterministic: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert_none(&left);
    }
}
