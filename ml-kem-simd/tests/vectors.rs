//! Known answers and round trips through the public interface, with whichever kernels
//! this processor gets. `src/tests` has the same for each of them.

mod files;

use files::{Ciphertext, DecapsulationKey as Dk, EncapsulationKey as Ek, Kem};
use ml_kem_simd::{DecapsulationKey, EncapsulationKey, InvalidKey};

struct Library;

fn write(key: &DecapsulationKey) -> Dk {
    let mut dk = [0; 2400];
    key.write_bytes(&mut dk);
    dk
}

fn decapsulate(key: &DecapsulationKey, c: &Ciphertext) -> [u8; 32] {
    let mut k = [0; 32];
    key.decapsulate(c, &mut k);
    k
}

impl Kem for Library {
    fn generate(&self, seed: &[u8; 64]) -> (Ek, Dk) {
        let key = DecapsulationKey::from_seed(seed);
        (*key.encapsulation_key(), write(&key))
    }
    fn encapsulate(&self, ek: &Ek, m: &[u8; 32]) -> Option<(Ciphertext, [u8; 32])> {
        let ek = EncapsulationKey::new(ek).ok()?;
        let (mut c, mut k) = ([0; 1088], [0; 32]);
        ek.encapsulate_deterministic(m, &mut c, &mut k);
        let (mut c_2, mut k_2) = ([0; 1088], [0; 32]);
        ek.expand().encapsulate_deterministic(m, &mut c_2, &mut k_2);
        assert_eq!((c, k), (c_2, k_2));
        Some((c, k))
    }
    fn decapsulate(&self, dk: &Dk, c: &Ciphertext) -> Option<[u8; 32]> {
        let key = DecapsulationKey::from_bytes(dk).ok()?;
        assert_eq!(write(&key), *dk);
        Some(decapsulate(&key, c))
    }
    fn decapsulate_with_seed(&self, seed: &[u8; 64], c: &Ciphertext) -> [u8; 32] {
        decapsulate(&DecapsulationKey::from_seed(seed), c)
    }
}

#[test]
fn nist() {
    files::acvp(&Library);
}

#[test]
fn wycheproof() {
    files::wycheproof(&Library);
}

#[test]
fn coefficients_that_are_too_large() {
    files::modulus(&Library);
}

#[test]
fn round_trips() {
    let mut last = [0; 32];
    for _ in 0..if cfg!(debug_assertions) { 20 } else { 2000 } {
        let key = DecapsulationKey::generate().unwrap();
        let ek = EncapsulationKey::new(key.encapsulation_key()).unwrap();
        assert_eq!(ek.as_bytes(), key.encapsulation_key());
        let read = DecapsulationKey::from_bytes(&write(&key)).unwrap();
        let (mut c, mut k) = ([0; 1088], [0; 32]);
        ek.encapsulate(&mut c, &mut k).unwrap();
        assert_eq!(decapsulate(&key, &c), k);
        assert_ne!(k, last);
        last = k;
        ek.expand().encapsulate(&mut c, &mut k).unwrap();
        assert_eq!(decapsulate(&read, &c), k);
        assert_ne!(k, last);
        c[1087] ^= 1;
        assert_ne!(decapsulate(&key, &c), k);
        assert_eq!(decapsulate(&key, &c), decapsulate(&read, &c));
    }
}

/// The hash check of section 7.3: any change to the public key or to its hash. A change
/// to the rest of the key cannot be noticed.
#[test]
fn damaged_decapsulation_keys() {
    let dk = write(&DecapsulationKey::from_seed(&[1; 64]));
    for i in 0..2400 {
        let mut wrong = dk;
        wrong[i] ^= 0x10;
        let valid = DecapsulationKey::from_bytes(&wrong).is_ok();
        assert_eq!(valid, !(1152..2368).contains(&i), "byte {i}");
    }
}

#[test]
fn nothing_secret_is_printed() {
    let key = DecapsulationKey::from_seed(&[1; 64]);
    assert_eq!(format!("{key:?}"), "DecapsulationKey(..)");
    assert_eq!(InvalidKey.to_string(), "invalid ML-KEM key");
}
