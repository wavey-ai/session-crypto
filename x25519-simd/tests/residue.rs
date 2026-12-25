//! What is left on the stack: nothing that was made from the secret key, only the
//! public key. Run it with `--release`.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]

use test_support::residue::{assert_none, left_behind, Left};
use x25519_simd::kernel::{shared_secret, Kernel};
use x25519_simd::public_key;

const SECRETS: [[u8; 32]; 2] = [[0x5A; 32], [0xC3; 32]];

fn check(what: &str, left: &[Left], public: [&[u8]; 2]) {
    let secret: Vec<Left> = left
        .iter()
        .filter(|l| !l.is_part_of(public))
        .copied()
        .collect();
    println!(
        "{what}: {} words, {} of them not public",
        left.len(),
        secret.len()
    );
    if !cfg!(debug_assertions) {
        assert_none(&secret);
    }
}

#[test]
fn nothing_of_the_secret_is_left_on_the_stack() {
    let publics = SECRETS.map(|s| {
        let mut p = [0; 32];
        public_key(&s, &mut p);
        p
    });
    let public = [&publics[0][..], &publics[1][..]];
    let mut out = [0; 32];
    let left = left_behind(SECRETS, |s| public_key(s, &mut out));
    check("public_key", &left, public);
    let peer = publics[0];
    for kernel in Kernel::available() {
        let left = left_behind(SECRETS, |s| {
            let _ = shared_secret(kernel, s, &peer, &mut out);
        });
        // The shared secret is a secret too: nothing of it may stay either.
        check(&format!("shared_secret {kernel:?}"), &left, [&[], &[]]);
    }
}

/// The test finds what it should: a copy of the secret in a frame that has returned.
#[test]
fn a_copy_on_the_stack_is_found() {
    #[inline(never)]
    fn leave(secret: &[u8; 32]) {
        let mut copy = *secret;
        std::hint::black_box(&mut copy);
    }
    let left = left_behind(SECRETS, |s| leave(s));
    println!("counter-example: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert!(left.iter().any(|l| l.first_is_part_of(&SECRETS[0])));
    }
}
