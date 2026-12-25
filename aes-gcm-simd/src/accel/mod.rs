//! The kernels written with the AES and carry-less multiplication instructions
//! of a CPU: `gcm.rs` is the algorithm, `aarch64.rs` and `x86.rs` are the
//! instruction sets, and `x86_avx512.rs` is a pass of its own for 512-bit
//! vectors. They are those of wavey-rt at e054991, unchanged but for their
//! place in this crate and two expressions that left a division in a copy the
//! compiler keeps out of line (`tools/no_division.sh`): the key schedule's
//! chunks of four bytes, and one test of a block count in `x86_avx512.rs`.
//!
//! Nothing overwrites the stack after a call of these kernels: they are written
//! so that the compiler has no reason to put a secret there ("What may go to the
//! stack" in `gcm.rs`), which `tests/residue.rs` checks for the build it runs in.

#[cfg(target_arch = "aarch64")]
mod aarch64;
// wavey-rt e054991's code: this lint is newer than it, and the loop it names is
// in key setup.
#[allow(clippy::needless_range_loop)]
pub(crate) mod gcm;
#[cfg(target_arch = "x86_64")]
mod x86;
#[cfg(target_arch = "x86_64")]
mod x86_avx512;

pub(crate) use gcm::KeyData;

/// Defines the `#[target_feature]` entry points of one kernel, into which the
/// generic code of `gcm.rs` is inlined and compiled with those features, and its
/// entry for the table of kernels. The features that are enabled and those that
/// are detected come from one list; `detect` adds some that rustc has no name of
/// its own for.
macro_rules! kernel {
    (
        $name:ident, $text:literal, automatic if $automatic:expr, $backend:ty,
        enable [$($feature:tt),+], detect [$($extra:tt),*]
    ) => {
        pub(crate) mod $name {
            use super::*;
            use crate::kernel::{Imp, Nonce, Ops, Store};

            pub(crate) static KERNEL: Imp = Imp {
                name: $text,
                automatic: || $automatic,
                supported: || $(has!($feature))&&+ $(&& has!($extra))*,
                ops: Ops {
                    setup,
                    seal,
                    open,
                    #[cfg(test)]
                    keystream: Some(keystream),
                },
            };

            /// # Safety
            ///
            /// The CPU must support this kernel's features; `store` is valid for
            /// writes of a whole `Store` and holds zeroes.
            $(#[target_feature(enable = $feature)])+
            unsafe fn setup(store: *mut Store, key: &[u8; 32]) {
                // SAFETY: `store` has room for the union's largest field, is
                // aligned for all of them and is the caller's alone; all zeroes
                // is a valid `KeyData`. The features are enabled here and present
                // per the caller's contract.
                unsafe { gcm::key_setup::<$backend>(&mut *store.cast::<KeyData>(), key) }
            }

            /// # Safety
            ///
            /// As `gcm::seal`, on a CPU with this kernel's features, with a
            /// `store` set up by this kernel.
            $(#[target_feature(enable = $feature)])+
            unsafe fn seal(
                store: &Store,
                nonce: Nonce,
                aad: &[u8],
                src: *const u8,
                dst: *mut u8,
                len: usize,
            ) -> [u8; 16] {
                // SAFETY: forwarded contract; `fast` is the field that `setup`
                // made.
                unsafe { gcm::seal::<$backend>(&store.fast, nonce, aad, src, dst, len) }
            }

            /// # Safety
            ///
            /// As `gcm::open`, on a CPU with this kernel's features, with a
            /// `store` set up by this kernel.
            $(#[target_feature(enable = $feature)])+
            unsafe fn open(
                store: &Store,
                nonce: Nonce,
                aad: &[u8],
                src: *const u8,
                dst: *mut u8,
                len: usize,
                tag: &[u8; 16],
            ) -> bool {
                // SAFETY: as in `seal`.
                unsafe { gcm::open::<$backend>(&store.fast, nonce, aad, src, dst, len, tag) }
            }

            /// Test support; see `gcm::keystream` and `gcm::encrypt_blocks`:
            /// what the kernel's routes make of the counter blocks after the
            /// skipped ones, and `AES_K` of the blocks in `want`.
            ///
            /// # Safety
            ///
            /// The CPU must support this kernel's features; `store` was set up
            /// by this kernel.
            #[cfg(test)]
            $(#[target_feature(enable = $feature)])+
            unsafe fn keystream(
                store: &Store,
                nonce: Nonce,
                singles: usize,
                eights: u64,
                want: &mut Vec<[u8; 16]>,
            ) -> Vec<[u8; 16]> {
                // SAFETY: the features are enabled here and present per the
                // caller's contract.
                unsafe {
                    let got = gcm::keystream::<$backend>(&store.fast, nonce, singles, eights);
                    want.truncate(got.len());
                    gcm::encrypt_blocks::<$backend>(&store.fast, want);
                    got
                }
            }
        }
    };
}
use kernel;

/// Whether this CPU has a feature, detected at run time.
macro_rules! has {
    ($feature:tt) => {{
        #[cfg(target_arch = "x86_64")]
        let has = std::arch::is_x86_feature_detected!($feature);
        #[cfg(target_arch = "aarch64")]
        let has = std::arch::is_aarch64_feature_detected!($feature);
        has
    }};
}
use has;

#[cfg(target_arch = "x86_64")]
pub(crate) use x86::{measured_with_avx512, processor};
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) use x86_avx512::{CHUNK as AVX512_CHUNK, LAST as AVX512_LAST};

/// The kernels of this architecture, fastest first.
#[cfg(target_arch = "x86_64")]
pub(crate) static KERNELS: [&crate::kernel::Imp; 5] = [
    &x86_avx512::KERNEL,
    &x86::vaes_vpclmul_avx2::KERNEL,
    &x86::vaes_avx2::KERNEL,
    &x86::aesni_avx::KERNEL,
    &x86::aesni::KERNEL,
];

/// The kernels of this architecture: `neon-aes-eor3` is not chosen by itself
/// (see `aarch64.rs`).
#[cfg(target_arch = "aarch64")]
pub(crate) static KERNELS: [&crate::kernel::Imp; 2] =
    [&aarch64::neon_aes::KERNEL, &aarch64::neon_aes_eor3::KERNEL];
