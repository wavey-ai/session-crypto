//! AES-256-GCM with a 96-bit nonce and a 128-bit tag (FIPS 197, NIST SP
//! 800-38D), for messages the size of a packet. **Not audited.**
//!
//! The fast paths are single-pass kernels written with `core::arch` intrinsics
//! for the AES and carry-less multiplication instructions of x86-64 and AArch64,
//! chosen at run time: see [`Kernel`]. On every other CPU the same types run
//! [`Kernel::PORTABLE`]: AES in a bitsliced form and GHASH with integer
//! multiplications, both without a table or a branch that depends on a secret.
//! No C, no assembly, no build script and no dependency outside this workspace.
//!
//! <div class="warning">
//!
//! **Not audited.** Nobody outside has reviewed this code. It is tested against
//! published vectors, OpenSSL and a plain implementation of the standards, which
//! finds wrong results and does not prove the absence of other mistakes.
//!
//! </div>
//!
//! # Use
//!
//! ```
//! use aes_gcm_simd::Aes256Gcm;
//!
//! # let secret = [0x42; 32];
//! let key = Aes256Gcm::new(&secret);
//!
//! // The sender: header and payload of packet number 7.
//! let header = b"stream 1, packet 7";
//! let mut packet = *b"some media";
//! let nonce = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
//! let tag = key.seal_in_place(nonce, header, &mut packet);
//!
//! // The receiver, who has the same key and works out the same nonce.
//! key.open_in_place(nonce, header, &mut packet, &tag)?;
//! assert_eq!(&packet, b"some media");
//! # Ok::<(), aes_gcm_simd::OpenError>(())
//! ```
//!
//! [`seal`](Aes256Gcm::seal) and [`open`](Aes256Gcm::open) do the same from one
//! buffer into another.
//!
//! # The nonce is your duty
//!
//! **Never seal two different messages with the same key and the same nonce.**
//! It is not enough that it is unlikely to matter: one repetition gives an
//! observer the XOR of the two plaintexts and enough about the authentication
//! key to forge messages under that key from then on. Nothing in this crate can
//! notice or prevent it. In practice:
//!
//! - Count. A nonce made of a fixed part that is different for every sender or
//!   direction that shares the key, and a counter that never goes back or
//!   wraps, cannot repeat. A counter that restarts with the process, or that is
//!   restored from a snapshot, does repeat, unless the key is new as well.
//! - Do not seal again with an old nonce, not even "the same" packet, if any
//!   byte of it (a timestamp or a retransmission flag, say, in the payload or in
//!   the associated data) may have changed. Send the sealed bytes again instead.
//! - If nonces have to be random, change the key before 2<sup>32</sup> messages
//!   (SP 800-38D §8.3).
//!
//! The nonce need not be secret, and the receiver need not check it for
//! uniqueness as far as GCM is concerned. GCM does not protect against replay
//! either: that takes a check of the sequence number.
//!
//! # Other limits
//!
//! - A message is at most 2<sup>36</sup> - 32 bytes ([`MAX_PLAINTEXT_LEN`]).
//! - Tags are always 16 bytes. Do not truncate them.
//! - GCM does not commit to its key: one ciphertext can be made to open under
//!   two keys. Protocols where that matters (password-derived keys, a receiver
//!   that tries several keys) need more than GCM.
//!
//! # What is done about side channels
//!
//! In the kernels every step that depends on the key or the data is an AES
//! round instruction, a carry-less multiplication, or an XOR, shuffle or shift
//! of a register; in the portable implementation it is a logical operation, a
//! shift or an integer multiplication. Branches and addresses depend on lengths
//! only, and the tag is compared in constant time. That this holds for the
//! compiled code is for the tests and scripts to show, for the builds they look
//! at: see the README.
//!
//! A key is overwritten when it is dropped. [`Aes256Gcm::new`] builds it on the
//! heap, where it stays; [`Aes256Gcm::new_in`] builds it in a place of the
//! caller's. A key that is *moved* leaves its old bytes behind, as any value
//! does in Rust.
//!
//! What the kernels put on the stack while they work is not a secret: they are
//! written so that round keys, powers of the hash key and AES states stay in
//! registers, and `tests/residue.rs` checks the stack after every kind of call
//! for the build it runs in. The portable implementation, and key setup, put
//! such values there and overwrite them before they return. What this does not
//! cover: the CPU's registers, which hold parts of the key after a call until
//! something else uses them; and builds other than those that the scripts look
//! at (the README names them).

// The kernels need the hard-float and little-endian flavour of an architecture.
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(target_arch = "x86_64", target_feature = "sse2"),
))]
mod accel;
mod kernel;
mod key;
mod self_test;
mod soft;
#[cfg(test)]
mod tests;

use core::fmt;
use core::mem::MaybeUninit;
use key::RawKey;

pub use kernel::Kernel;

/// Length of a key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of a nonce in bytes.
pub const NONCE_LEN: usize = 12;

/// Length of a tag in bytes.
pub const TAG_LEN: usize = 16;

/// GCM's limit on the length of one message (SP 800-38D §5.2.1.1), in bytes:
/// 2<sup>32</sup> - 2 blocks.
///
/// With a 96-bit nonce the counter block of the tag is 1 and the data uses 2,
/// 3, and so on, so the last block of a maximal message has counter
/// 2<sup>32</sup> - 1: up to this limit the 32-bit counter never wraps.
pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;

/// GCM's limit on the length of the associated data of one message, in bytes:
/// 2<sup>64</sup> - 1 bits.
pub const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// A message was refused: its tag does not match the key, the nonce, the
/// associated data and the ciphertext (or it is longer than
/// [`MAX_PLAINTEXT_LEN`]). There is deliberately nothing more to learn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenError;

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the message is not authentic")
    }
}

impl core::error::Error for OpenError {}

/// An AES-256-GCM key, expanded and ready for use.
///
/// `Send` and `Sync`: any number of threads may seal and open with one key at
/// the same time, as long as [no nonce is used
/// twice](crate#the-nonce-is-your-duty).
///
/// Dropping it overwrites all of it. It cannot be cloned or moved out of its
/// box: either would leave a copy that nothing overwrites.
#[repr(transparent)]
pub struct Aes256Gcm(RawKey);

impl Aes256Gcm {
    /// Length of a key in bytes.
    pub const KEY_LEN: usize = KEY_LEN;

    /// Expands `key` on the heap for the kernel chosen for this process,
    /// [`Kernel::selected`].
    ///
    /// The first call in a process also makes that choice, and tests the kernel
    /// ([`Kernel::self_test`]). To keep that off a time-critical path, call
    /// [`Kernel::selected`] beforehand.
    #[must_use]
    pub fn new(key: &[u8; KEY_LEN]) -> Box<Self> {
        Self::with_kernel(Kernel::selected(), key).expect("the selected kernel is supported")
    }

    /// Expands `key` on the heap for a specific kernel; `None` if this CPU does
    /// not support it. For tests and measurements: a kernel that is asked for is
    /// used without a self-test.
    #[must_use]
    pub fn with_kernel(kernel: Kernel, key: &[u8; KEY_LEN]) -> Option<Box<Self>> {
        let mut slot = Box::new_uninit();
        Self::new_in(&mut slot, kernel, key)?;
        // SAFETY: `new_in` has made a key in `slot`.
        Some(unsafe { slot.assume_init() })
    }

    /// Expands `key` directly into `slot`, all of which is overwritten; `None`,
    /// with no key there, if this CPU does not support `kernel`. For a key that
    /// is to live inside something else of the caller's:
    ///
    /// ```
    /// # use std::mem::MaybeUninit;
    /// # use aes_gcm_simd::{Aes256Gcm, Kernel};
    /// let mut slot = Box::<Aes256Gcm>::new_uninit();
    /// let made = Aes256Gcm::new_in(&mut slot, Kernel::selected(), &[7; 32]);
    /// assert!(made.is_some());
    /// // SAFETY: `new_in` has just made a key there.
    /// let key = unsafe { slot.assume_init() };
    /// # let _ = key;
    /// ```
    ///
    /// Whoever owns `slot` is responsible for dropping the key, which is what
    /// overwrites it.
    pub fn new_in<'a>(
        slot: &'a mut MaybeUninit<Self>,
        kernel: Kernel,
        key: &[u8; KEY_LEN],
    ) -> Option<&'a mut Self> {
        // SAFETY: `Self` is a transparent wrapper around `RawKey`, so the two
        // have the same layout; `init` leaves a complete key behind if it
        // returns `true`.
        unsafe {
            let raw = &mut *core::ptr::from_mut(slot).cast::<MaybeUninit<RawKey>>();
            RawKey::init(raw, kernel, key).then(|| slot.assume_init_mut())
        }
    }

    /// The kernel this key runs on.
    #[must_use]
    pub fn kernel(&self) -> Kernel {
        self.0.kernel()
    }

    /// Encrypts `plaintext` into `ciphertext`, which must have the same length,
    /// and returns the tag over `aad` and the ciphertext.
    ///
    /// Never call it twice with the same `nonce` for different input: see [the
    /// crate documentation](crate#the-nonce-is-your-duty).
    ///
    /// # Panics
    ///
    /// If the two lengths differ, or if the input is longer than
    /// [`MAX_PLAINTEXT_LEN`] or [`MAX_AAD_LEN`].
    #[inline]
    #[must_use = "without the tag the message cannot be opened"]
    pub fn seal(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> [u8; TAG_LEN] {
        self.0.seal(nonce, aad, plaintext, ciphertext)
    }

    /// Encrypts `buf` in place and returns the tag over `aad` and the
    /// ciphertext.
    ///
    /// Never call it twice with the same `nonce` for different input: see [the
    /// crate documentation](crate#the-nonce-is-your-duty).
    ///
    /// # Panics
    ///
    /// If the input is longer than [`MAX_PLAINTEXT_LEN`] or [`MAX_AAD_LEN`].
    #[inline]
    #[must_use = "without the tag the message cannot be opened"]
    pub fn seal_in_place(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        self.0.seal_in_place(nonce, aad, buf)
    }

    /// Verifies `tag` over `aad` and `ciphertext` and decrypts into
    /// `plaintext`, which must have the same length as `ciphertext`.
    ///
    /// # Errors
    ///
    /// If the message is not authentic. All of `plaintext` is then zero
    /// (untouched if the reason was the length).
    ///
    /// # Panics
    ///
    /// If the two lengths differ.
    #[inline]
    pub fn open(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), OpenError> {
        if self.0.open(nonce, aad, ciphertext, plaintext, tag) {
            Ok(())
        } else {
            Err(OpenError)
        }
    }

    /// Verifies `tag` over `aad` and the ciphertext in `buf` and decrypts in
    /// place.
    ///
    /// The kernels decrypt while they verify, so for the duration of the call
    /// `buf` may hold plaintext that turns out not to be authentic.
    ///
    /// # Errors
    ///
    /// If the message is not authentic. `buf` then holds the ciphertext exactly
    /// as it was passed in.
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), OpenError> {
        if self.0.open_in_place(nonce, aad, buf, tag) {
            Ok(())
        } else {
            Err(OpenError)
        }
    }
}

impl fmt::Debug for Aes256Gcm {
    /// Names the kernel; shows nothing of the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256Gcm")
            .field("kernel", &self.kernel())
            .finish_non_exhaustive()
    }
}
