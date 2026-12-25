//! ML-KEM-768 (FIPS 203), with kernels for AVX2, AVX-512 and NEON. **Not audited.**
//!
//! ```
//! use ml_kem_simd::{DecapsulationKey, EncapsulationKey};
//!
//! // One side makes a key pair and sends the encapsulation key.
//! let key = DecapsulationKey::generate()?;
//! let sent: [u8; 1184] = *key.encapsulation_key();
//!
//! // The other checks it, and sends back a ciphertext.
//! let (mut ciphertext, mut theirs) = ([0; 1088], [0; 32]);
//! EncapsulationKey::new(&sent)?.encapsulate(&mut ciphertext, &mut theirs)?;
//!
//! // Now both have the same secret.
//! let mut ours = [0; 32];
//! key.decapsulate(&ciphertext, &mut ours);
//! assert_eq!(ours, theirs);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Keys are kept ready for use
//!
//! A [`DecapsulationKey`] keeps the matrix that it was made with, so that it is
//! computed once and not again for each decapsulation; it takes about 10 kB, on the
//! heap. Who encapsulates more than once to the same key can have the same with
//! [`EncapsulationKey::expand`].
//!
//! # What is secret
//!
//! Time and memory accesses do not depend on secrets: not on the decapsulation key,
//! the message, the shared secret, or whether a ciphertext was accepted. They do
//! depend on the matrix, which is public. Shared secrets are written to memory of the
//! caller, who has to wipe it (`secret_bytes::Secret`); everything else is wiped here.
//!
//! A ciphertext that was not made for the key, or was changed, does not give an error
//! but another secret, as the standard demands: that something is wrong shows when the
//! first message cannot be decrypted.

mod field;
mod kem;
mod kernels;
mod lanes;
mod simd;
#[cfg(test)]
mod tests;

use kem::{DecapsulationRoom, EncapsulationRoom, KeyRoom, Private, Public};
use secret_bytes::{fill_random, wipe_slice, with_clean_stack, Secret};

pub use secret_bytes::RandomError;

/// Bytes of an encapsulation key.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Bytes of a decapsulation key, in the form of the standard.
pub const DECAPSULATION_KEY_LEN: usize = 2400;
/// Bytes of the seed `d || z` that a key pair can be made from again.
pub const SEED_LEN: usize = 64;
/// Bytes of a ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Bytes of a shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

/// More of the stack than the functions of `kem.rs` need: `tests/residue.rs`.
const STACK: usize = 8192;

/// Runs an expression with the best that this processor has.
macro_rules! with_backend {
    ($b:ident => $e:expr) => {{
        #[cfg(target_arch = "x86_64")]
        if let Some($b) = simd::avx512::Avx512::detect() {
            $e
        } else if let Some($b) = simd::avx2::Avx2::detect() {
            $e
        } else {
            let $b = simd::portable::Portable;
            $e
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        {
            let $b = simd::neon::Neon;
            $e
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        )))]
        {
            let $b = simd::portable::Portable;
            $e
        }
    }};
}

/// The key is not valid: for an encapsulation key, a coefficient is not less than
/// 3329; for a decapsulation key, the hash in it does not match.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InvalidKey;

impl core::fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid ML-KEM key")
    }
}

impl std::error::Error for InvalidKey {}

/// Somebody's public key, which has passed the check of FIPS 203, section 7.2.
///
/// That check is cheap. The hashing is left to [`EncapsulationKey::encapsulate`],
/// which does it anew each time: see [`EncapsulationKey::expand`].
#[derive(Clone)]
pub struct EncapsulationKey {
    bytes: [u8; ENCAPSULATION_KEY_LEN],
}

impl EncapsulationKey {
    /// Checks a key that was received.
    ///
    /// # Errors
    ///
    /// If a coefficient is not less than 3329. The length is part of the type.
    pub fn new(bytes: &[u8; ENCAPSULATION_KEY_LEN]) -> Result<Self, InvalidKey> {
        if with_backend!(b => Public::is_valid(b, bytes)) {
            Ok(Self { bytes: *bytes })
        } else {
            Err(InvalidKey)
        }
    }

    /// The key as it was received.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.bytes
    }

    /// Does the part of the work that is the same for every encapsulation, about half
    /// of it.
    #[must_use]
    pub fn expand(&self) -> Box<ExpandedEncapsulationKey> {
        let mut key = Box::new(ExpandedEncapsulationKey {
            public: Public::ZERO,
        });
        with_backend!(b => key.public.expand(b, &self.bytes));
        key
    }

    /// Makes a shared secret, and the ciphertext from which the owner of the key gets
    /// it too.
    ///
    /// # Errors
    ///
    /// If the operating system has no random bytes. Then both are all zeroes, and must
    /// not be used.
    pub fn encapsulate(
        &self,
        ciphertext: &mut [u8; CIPHERTEXT_LEN],
        shared_secret: &mut [u8; SHARED_SECRET_LEN],
    ) -> Result<(), RandomError> {
        with_random(ciphertext, shared_secret, |m, ciphertext, shared_secret| {
            self.encapsulate_deterministic(m, ciphertext, shared_secret);
        })
    }

    /// `ML-KEM.Encaps_internal`: for tests with known answers. `m` has to be random and
    /// secret, and must never be used twice.
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8; 32],
        ciphertext: &mut [u8; CIPHERTEXT_LEN],
        shared_secret: &mut [u8; SHARED_SECRET_LEN],
    ) {
        let mut public = Public::ZERO;
        with_backend!(b => public.expand(b, &self.bytes));
        encapsulate(&public, m, ciphertext, shared_secret);
    }
}

/// An [`EncapsulationKey`] with all that can be computed from it beforehand.
#[derive(Clone)]
pub struct ExpandedEncapsulationKey {
    public: Public,
}

impl ExpandedEncapsulationKey {
    /// As [`EncapsulationKey::encapsulate`].
    ///
    /// # Errors
    ///
    /// As there.
    pub fn encapsulate(
        &self,
        ciphertext: &mut [u8; CIPHERTEXT_LEN],
        shared_secret: &mut [u8; SHARED_SECRET_LEN],
    ) -> Result<(), RandomError> {
        with_random(ciphertext, shared_secret, |m, ciphertext, shared_secret| {
            encapsulate(&self.public, m, ciphertext, shared_secret);
        })
    }

    /// As [`EncapsulationKey::encapsulate_deterministic`].
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8; 32],
        ciphertext: &mut [u8; CIPHERTEXT_LEN],
        shared_secret: &mut [u8; SHARED_SECRET_LEN],
    ) {
        encapsulate(&self.public, m, ciphertext, shared_secret);
    }
}

fn with_random(
    ciphertext: &mut [u8; CIPHERTEXT_LEN],
    shared_secret: &mut [u8; SHARED_SECRET_LEN],
    f: impl FnOnce(&[u8; 32], &mut [u8; CIPHERTEXT_LEN], &mut [u8; SHARED_SECRET_LEN]),
) -> Result<(), RandomError> {
    let mut m = Secret::<[u8; 32]>::zeroed();
    if let Err(error) = fill_random(&mut m[..]) {
        wipe_slice(ciphertext);
        wipe_slice(shared_secret);
        return Err(error);
    }
    f(&m, ciphertext, shared_secret);
    Ok(())
}

fn encapsulate(
    public: &Public,
    m: &[u8; 32],
    ciphertext: &mut [u8; CIPHERTEXT_LEN],
    shared_secret: &mut [u8; SHARED_SECRET_LEN],
) {
    let mut room = Secret::<EncapsulationRoom>::zeroed();
    with_clean_stack::<STACK, _>(|| {
        with_backend!(b => kem::encapsulate(b, public, m, ciphertext, shared_secret, &mut room));
    });
}

/// A key pair. The secret part is wiped when it is dropped.
pub struct DecapsulationKey {
    encapsulation_key: [u8; ENCAPSULATION_KEY_LEN],
    public: Public,
    private: Secret<Private>,
}

impl DecapsulationKey {
    /// All zeroes, to be filled where it stays.
    fn empty() -> Box<Self> {
        Box::new(Self {
            encapsulation_key: [0; ENCAPSULATION_KEY_LEN],
            public: Public::ZERO,
            private: Secret::zeroed(),
        })
    }

    /// Makes a new key pair.
    ///
    /// # Errors
    ///
    /// If the operating system has no random bytes.
    pub fn generate() -> Result<Box<Self>, RandomError> {
        let mut seed = Secret::<[u8; SEED_LEN]>::zeroed();
        fill_random(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// The key pair that belongs to a seed `d || z`, always the same: `ML-KEM.KeyGen_internal`.
    /// The seed has to be random, and is as secret as the key.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Box<Self> {
        let mut key = Self::empty();
        let Self {
            encapsulation_key,
            public,
            private,
        } = &mut *key;
        let mut room = Secret::<KeyRoom>::zeroed();
        with_clean_stack::<STACK, _>(|| {
            with_backend!(b => {
                kem::generate(b, seed, encapsulation_key, public, private, &mut room);
            });
        });
        key
    }

    /// Reads a decapsulation key in the form of the standard, and does the checks of
    /// FIPS 203, section 7.3.
    ///
    /// # Errors
    ///
    /// If the hash in it is not that of the encapsulation key in it. The length is part
    /// of the type.
    pub fn from_bytes(bytes: &[u8; DECAPSULATION_KEY_LEN]) -> Result<Box<Self>, InvalidKey> {
        let mut key = Self::empty();
        let Self {
            encapsulation_key,
            public,
            private,
        } = &mut *key;
        let mut room = Secret::<KeyRoom>::zeroed();
        let valid = with_clean_stack::<STACK, _>(|| {
            with_backend!(b => {
                kem::read(b, bytes, encapsulation_key, public, private, &mut room)
            })
        });
        if valid {
            Ok(key)
        } else {
            Err(InvalidKey)
        }
    }

    /// Writes the key in the form of the standard. A seed is shorter.
    pub fn write_bytes(&self, bytes: &mut [u8; DECAPSULATION_KEY_LEN]) {
        with_clean_stack::<STACK, _>(|| {
            with_backend!(b => {
                kem::write(b, &self.encapsulation_key, &self.public, &self.private, bytes);
            });
        });
    }

    /// The public key, for the other side.
    #[must_use]
    pub fn encapsulation_key(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.encapsulation_key
    }

    /// Gets the shared secret out of a ciphertext. If it is not one that was made for
    /// this key, that is a pseudorandom number which depends on the key and the
    /// ciphertext, and nothing tells the caller. The length is part of the type.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_LEN],
        shared_secret: &mut [u8; SHARED_SECRET_LEN],
    ) {
        let mut room = Secret::<DecapsulationRoom>::zeroed();
        with_clean_stack::<STACK, _>(|| {
            with_backend!(b => {
                kem::decapsulate(b, &self.public, &self.private, ciphertext, shared_secret, &mut room);
            });
        });
    }
}

/// Does not say what is in it.
impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsulationKey(..)")
    }
}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncapsulationKey(..)")
    }
}

impl core::fmt::Debug for ExpandedEncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ExpandedEncapsulationKey(..)")
    }
}
