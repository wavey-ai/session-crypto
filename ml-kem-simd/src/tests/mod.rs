//! Tests of what is not public, with every kernel that the processor has.

mod arithmetic;
#[path = "../../tests/files/mod.rs"]
pub(crate) mod files;
#[cfg(secret_bytes_memcheck)]
mod memcheck;
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(miri)
))]
mod residue;
pub(crate) mod vectors;

use crate::simd::Backend;

/// Something to do with each backend.
trait ForEach {
    fn run<B: Backend>(&self, name: &str, b: B);
}

/// Does it, and prints which there were.
fn for_each_backend(f: &impl ForEach) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(b) = crate::simd::avx512::Avx512::detect() {
            println!("AVX-512");
            f.run("AVX-512", b);
        }
        if let Some(b) = crate::simd::avx2::Avx2::detect() {
            println!("AVX2");
            f.run("AVX2", b);
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        println!("NEON");
        f.run("NEON", crate::simd::neon::Neon);
    }
    println!("portable");
    f.run("portable", crate::simd::portable::Portable);
}

/// The same numbers each time (xorshift64*).
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// From 0 to `n - 1`, evenly enough.
    fn below(&mut self, n: i32) -> i32 {
        (((self.next() >> 32) * n as u64) >> 32) as i32
    }

    fn bytes<const LEN: usize>(&mut self) -> [u8; LEN] {
        std::array::from_fn(|_| (self.next() >> 56) as u8)
    }
}
