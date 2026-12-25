//! That the search of the stack finds what there is, and nothing else.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    target_pointer_width = "64"
))]

use std::hint::black_box;
use test_support::residue;

#[test]
fn finds_a_copy_of_the_secret() {
    let secrets = [1u8, 200].map(|c| core::array::from_fn::<u8, 64, _>(|i| c ^ i as u8));
    #[inline(never)]
    fn careless(secret: &[u8; 64]) -> u8 {
        let copy = black_box(*secret);
        copy[3]
    }
    let mut out = 0;
    let left = residue::left_behind(secrets, |s| out = careless(s));
    assert_eq!(out, 200 ^ 3);
    let of_the_secret = left.iter().filter(|l| l.first_is_part_of(&secrets[0]));
    assert!(of_the_secret.count() >= 4 * 8, "{left:?}");
    assert!(left
        .iter()
        .any(|l| l.is_part_of([&secrets[0], &secrets[1]])));
}

#[test]
fn finds_nothing_if_there_is_nothing() {
    let left = residue::left_behind([1u64, 2], |_| {
        black_box([7u64; 100]);
    });
    residue::assert_none(&left);
}
