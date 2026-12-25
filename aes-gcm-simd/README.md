# aes-gcm-simd

AES-256-GCM (FIPS 197, NIST SP 800-38D) for messages the size of a network
packet, as wavey-rt uses it: 96-bit nonce, 128-bit tag, associated data of any
length (24 bytes in wavey-rt), in place or from one buffer into another, with
the key set up once. `core::arch` intrinsics; no C, no assembly, no build script,
no dependency outside this workspace.

> **Not audited.** No third party has reviewed this code. It is tested against
> published vectors, OpenSSL and a plain implementation of the standards, which
> finds wrong results and does not prove the absence of other mistakes.

## Use

```rust
use aes_gcm_simd::Aes256Gcm;

let key = Aes256Gcm::new(&secret);                       // &[u8; 32] -> Box<Aes256Gcm>
let tag = key.seal_in_place(nonce, header, &mut packet); // [u8; 12], &[u8], &mut [u8]
key.open_in_place(nonce, header, &mut packet, &tag)?;    // Err(OpenError) if anything changed
```

- `seal` and `open` do the same from one buffer into another.
- `Aes256Gcm::new_in` builds a key in a place of the caller's (wavey-rt keeps two
  inside one allocation); `with_kernel` builds one for a named kernel.
- A key is `Send + Sync`; sealing and opening take `&self`. It is neither `Clone`
  nor movable out of its box: a copy would stay behind unwiped.
- `open` never leaves unauthenticated plaintext behind. If the tag is wrong, an
  in-place open leaves the ciphertext as it was, and an open into a buffer zeroes
  it. The fast kernels decrypt while they hash, so a buffer holds plaintext for
  the duration of a call that then fails; the portable kernel checks the tag
  first and writes no plaintext at all for a forgery.
- The crate reads no environment variable. A program that wants a switch passes a
  name to `Kernel::from_name` and checks it with `Kernel::self_test`.

**Never seal two different messages with the same key and nonce**: see the crate
documentation.

## Kernels

The first automatic kernel that the CPU supports and that passes a self-test is
used.

| Kernel | Needs | Automatic |
|---|---|---|
| `vaes-vpclmulqdq-avx512` | x86-64 with VAES, VPCLMULQDQ, AVX-512F/BW/VL, BMI2 | on AMD Zen 5 only: not measured elsewhere |
| `vaes-vpclmulqdq-avx2` | x86-64 with VAES, VPCLMULQDQ, AVX2 | yes |
| `vaes-avx2` | x86-64 with VAES, AVX2, PCLMULQDQ | yes |
| `aesni-avx` | x86-64 with AES-NI, PCLMULQDQ, SSE4.1, AVX | yes |
| `aesni` | x86-64 with AES-NI, PCLMULQDQ, SSE4.1 | yes |
| `neon-aes` | AArch64 with AES and PMULL | yes |
| `neon-aes-eor3` | the same and SHA3 | no: not shown to be faster |
| `portable` | nothing | yes, last |

The fast kernels are those of wavey-rt `wip/cipher-stack` at e054991 (25
December, 08:50 UTC), the newer of the two versions: unchanged but for the table
that calls them (`src/accel/mod.rs`), their imports, and two expressions that
left a division in an out-of-line copy. What the crate 24ecc18 (03:21 UTC)
fixed in its own copy, stack values across two pages and round keys left on the
stack, e054991 fixes in its own way, and 24ecc18's checks of both
(`scripts/stack_moves.sh`, the residue test in many builds) pass on it. What
was not taken from 24ecc18: AES-128, the RustCrypto traits, the `no_std` mode,
`Clone`, and the overwriting of the stack after every call (26 to 42
instructions), which e054991 replaced by keeping secrets off the stack.

### The portable kernel

Written for this crate, from the standards and these papers:

- AES in bitsliced form, eight blocks at a time, after Käsper and Schwabe,
  "Faster and Timing-Attack Resistant AES-GCM" (CHES 2009), with the
  "fixslicing" of Adomnicai and Peyrin, "Fixslicing AES-like Ciphers" (TCHES
  2021/1), so that ShiftRows costs nothing; the S-box is the circuit of 115 gates
  of Boyar and Peralta, "A depth-16 circuit for the AES S-box" (IACR ePrint
  2011/332), checked here against the S-box computed from its definition for
  all 256 bytes. The planes are SSE2 registers on x86-64 (part of every x86-64
  CPU), NEON registers on AArch64, and 128-bit integers elsewhere.
- GHASH with integer multiplications: the "multiplication with holes" of Thomas
  Pornin ("Constant-Time Mul", BearSSL documentation), here with five classes of
  bits and a whole 128-bit product, Karatsuba, and one reduction for every eight
  blocks.

No table is indexed and no branch is taken on a secret; this relies on integer
multiplication taking the same time for all operands, which holds on the
processors this is for and not on some small microcontrollers.

## What it costs

Instructions per call, exact and repeatable but not time: retired user-space
instructions counted with Linux perf events on the 64-core Zen 5 build
machine, the release profile of this workspace (thin LTO), 24 bytes of
associated data, generic x86-64 target.

| 1316 bytes | wavey-rt e054991 | this crate |
|---|---|---|
| `vaes-vpclmulqdq-avx512`, seal in place / open in place | 885 / 916 | 865 / 889 |
| `vaes-vpclmulqdq-avx2` | 1699 / 1717 | 1674 / 1693 |
| `vaes-avx2` | 2206 / 2219 | 2181 / 2192 |
| `aesni-avx` | 3081 / 3104 | 3056 / 3078 |
| `aesni` | 3434 / 3455 | 3409 / 3430 |

Every kernel, every length from 0 to 2048 bytes and 3000, 4096, 8192, 16384
and 65536, all four calls, and every seventh length with 0, 13, 64 and 300
bytes of associated data: never more than e054991, 14 to 31 instructions fewer.
The kernels are the same code; the saving is in how a call reaches them. The
NEON kernels were not counted (no counters on the machines at hand).

| 1316 bytes | RustCrypto `aes-gcm` 0.11, its portable code | `portable` |
|---|---|---|
| seal in place | 194 493 | 109 786 |
| open in place | 194 536 | 109 293 |

Fewer at every length from 0 to 2048 bytes and at 4 KiB, 16 KiB and 64 KiB, for
all four calls. RustCrypto was built with `--cfg aes_backend="soft" --cfg
polyval_backend="soft"`, in a throw-away folder on the build machine; it is not
a dependency of anything here. Indicative times on quiet cores of the same
machine (shared, so not a result): 1316 bytes in 7.2 µs against 10.8 µs.

Setting up a key: once per key, and its stack (16 KiB) is overwritten afterwards.

## What was checked

`cargo test --release -p aes-gcm-simd` runs, for every kernel the CPU has, the
portable one included:

- NIST CAVP (375 encryption and 375 decryption cases) and Wycheproof (66) vectors,
  the GCM specification's test cases, FIPS 197 appendix A.3 and C.3;
- comparison with `tests/support/reference.rs`, AES-256-GCM as the standards
  write it a byte and a bit at a time: every length, alignment and AAD length
  around the block and chunk sizes, random messages, long ones, every single-bit
  forgery, counters that carry and wrap, buffers next to inaccessible pages;
- `tests/openssl.rs`: random messages of every length to 2048 bytes and some
  longer, against the system's OpenSSL, opened through `dlopen` (OpenSSL 4.1.0
  on the build machines; skipped where there is none unless
  `AES_GCM_SIMD_OPENSSL=require`);
- forged messages are refused by every call without releasing plaintext, and the
  self-test notices kernels that are careless about it;
- `tests/residue.rs`: after building a key, sealing and opening, nothing on the
  stack differs between two keys but ciphertext, tags and addresses, and no round
  key, power of the hash key or AES state is there. Run in the 25 builds of
  `scripts/x86_64_builds.sh`;
- `tests/memcheck.rs` (`tools/memcheck.sh aes-gcm-simd`): valgrind reports no
  branch and no address made from the key or the plaintext in `aesni`,
  `aesni-avx` and `portable`. Valgrind 3.25 cannot run VAES, wide VPCLMULQDQ
  or AVX-512, so for those kernels this rests on reading the code.

Scripts, for a build machine: `scripts/x86_64_builds.sh` (the residue test and
`stack_moves.sh` in 25 builds), `scripts/stack_moves.sh` (no wide vector moved
to the stack at an address that may cross a page), `scripts/old_x86_cpus.sh`
(CPUs that lack what a kernel needs, in QEMU), `scripts/aarch64_linux.sh` (the
NEON kernels and the portable one for AArch64 Linux, in QEMU),
`scripts/no_c_toolchain.sh` (built and tested with no C toolchain in reach),
`scripts/extract_vectors.py` (makes `tests/data/`).

What was run and what was not, for the state of this commit, is in its commit
message.

## Requirements

Rust 1.92 (the workspace's minimum), x86-64 or AArch64 for the fast kernels; the
portable kernel builds anywhere.

## Origin and licence

The fast kernels, the self-test, the tests and the scripts come from the owner's
own wavey-rt (`wip/cipher-stack`, e054991) and the crate made from it (24ecc18),
MIT. The portable kernel is new. `tests/data/`: see `tests/data/SOURCES.md`.
