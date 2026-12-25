//! What is left on the stack: nothing that was made from a secret. Run it with
//! `--release`.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]

use keccak_simd::shake256;
use ml_dsa_simd::{SigningKey, EXPANDED_KEY_LEN, SIGNATURE_LEN};
use test_support::residue::{assert_none, left_behind, Left};

const SEEDS: [[u8; 32]; 2] = [[0x5A; 32], [0xC3; 32]];

/// Whether the bytes that differ are a part of what is public, at the same place for the
/// one secret and for the other. All eight, if it is only one byte, which would be there
/// by chance.
fn is_public(left: &Left, public: &[Vec<u8>; 2]) -> bool {
    let [a, b] = left.bytes;
    let differs = |i: &usize| a[*i] != b[*i];
    let first = (0..8).find(differs).expect("they differ");
    let last = (0..8).rfind(differs).expect("they differ");
    let part = if first < last { first..last + 1 } else { 0..8 };
    let (a, b) = (&a[part.clone()], &b[part]);
    let mut places = public[0].windows(a.len()).zip(public[1].windows(b.len()));
    places.any(|(x, y)| x == a && y == b)
}

/// Makes the call with one secret and with the other, and looks for what is left that
/// is not a part of what is public.
fn check<S: Copy>(what: &str, secrets: [S; 2], public: &[Vec<u8>; 2], mut call: impl FnMut(&S)) {
    let mut left = left_behind(secrets, &mut call);
    // The allocator leaves its addresses and sizes, too, and these depend on what it
    // did before. What was made from a secret does not: with the same secret it is the
    // same, and the other way round it is there the other way round, every time.
    let [a, b] = secrets;
    for _ in 0..5 {
        let same = left_behind([a, a], &mut call);
        let swapped = left_behind([b, a], &mut call);
        left.retain(|l| {
            let [x, y] = l.bytes;
            let depth = l.depth;
            let bytes = [y, x];
            swapped.contains(&Left { depth, bytes }) && same.iter().all(|s| s.depth != depth)
        });
    }
    left.retain(|l| !is_public(l, public));
    println!("{what}: {} words", left.len());
    if !cfg!(debug_assertions) {
        assert_none(&left);
    }
}

/// One test and not two, so that no other thread allocates.
#[test]
fn nothing_is_left_on_the_stack() {
    of_the_key();
    of_the_mask();
}

fn expanded(seed: &[u8; 32]) -> [u8; EXPANDED_KEY_LEN] {
    let mut bytes = [0; EXPANDED_KEY_LEN];
    SigningKey::from_seed(seed).write_expanded(&mut bytes);
    bytes
}

/// What is public of a key and a signature, or made from only that: the public key, its
/// hash, the hash of the message with it, and the signature.
fn public(key: &[u8; EXPANDED_KEY_LEN]) -> Vec<u8> {
    let key = SigningKey::from_expanded(key).expect("a key");
    let (mut hash, mut mu) = ([0; 64], [0; 64]);
    shake256(&[key.verifying_key().as_bytes()], &mut hash);
    shake256(&[&hash, &[0, 0], b"message"], &mut mu);
    let signature = key.sign_deterministic(b"message", b"").unwrap();
    [&key.verifying_key().as_bytes()[..], &hash, &mu, &signature].concat()
}

/// The two keys differ in everything, so that what is public differs too, and is
/// looked for among what is left.
fn of_the_key() {
    let keys = SEEDS.map(|s| expanded(&s));
    let public = keys.each_ref().map(public);
    let mut out = Box::new([0; EXPANDED_KEY_LEN]);
    check("from_seed", SEEDS, &public, |seed| {
        drop(SigningKey::from_seed(seed));
    });
    check("from_seed, write_expanded", SEEDS, &public, |seed| {
        SigningKey::from_seed(seed).write_expanded(&mut out);
    });
    check("from_expanded", keys, &public, |bytes| {
        drop(SigningKey::from_expanded(bytes).expect("a key"));
    });
    signing("signing, with two keys", keys);
}

/// Two keys with the same public key: only `K` differs, from which come the masks, so
/// that everything that differs is secret, but for the signature.
fn of_the_mask() {
    let mut keys = [expanded(&SEEDS[0]); 2];
    keys[1][32..64].copy_from_slice(&SEEDS[1]);
    signing("signing, with two masks", keys);
}

/// With the key made in the call, so that it is at the same address each time.
fn signing(what: &str, keys: [[u8; EXPANDED_KEY_LEN]; 2]) {
    let public = keys.each_ref().map(public);
    let mut signature = Box::new([0; SIGNATURE_LEN]);
    check(what, keys, &public, |bytes| {
        let key = SigningKey::from_expanded(bytes).expect("a key");
        *signature = key.sign_deterministic(b"message", b"").unwrap();
    });
    assert!(public.iter().any(|p| p.ends_with(&*signature)));
}
