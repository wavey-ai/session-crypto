# x25519-simd

X25519 (RFC 7748): Diffie-Hellman on Curve25519, in Rust, with no code of anybody
else's. Part of [session-crypto](..).

**Not audited.** Nobody outside has looked at this. Do not rely on it for anything
that matters until somebody has.

```rust
use x25519_simd::SecretKey;

let (alice, alice_public) = SecretKey::generate()?;   // random bytes of the system
let (bob, bob_public) = SecretKey::from_bytes(&[7; 32]);
let mut shared = [0; 32];
alice.shared_secret(&bob_public, &mut shared)?;      // Err(AllZero): low order
```

| Function | What |
|---|---|
| `public_key(secret, &mut public)` | X25519(secret, 9), from a table of multiples of the base point |
| `shared_secret(secret, peer, &mut shared)` | X25519(secret, peer), the Montgomery ladder; `Err(AllZero)` if the result is all zero |
| `SecretKey::generate()`, `from_bytes(&[u8; 32])` | a key on the heap, wiped when dropped, and its public key |

Any 32 bytes are taken, as RFC 7748 says: the scalar is clamped, the top bit of u is
ignored, and u of p or more stands for u - p. The only error is `AllZero`, when the
peer's u has a low order (on the curve or its twist); whether that happens depends on
the peer's key alone, so the answer is public. wavey-rt stops the handshake then, as
it does today with `was_contributory()`. `kernel` (hidden from the documentation) picks
a ladder by hand, for tests and measurements; it is not part of the interface.

## How

Which ladder runs is decided at each call by what the processor has:

| Processor | Ladder | Numbers | File |
|---|---|---|---|
| x86-64 with AVX-512 IFMA | four numbers side by side, 52-bit multiplications | 5 × 51 bits | `src/fives.rs` |
| x86-64 with AVX2 | four numbers side by side, 32-bit multiplications | 10 × 25.5 bits | `src/tens.rs` |
| everything else, the Apple M4 too | one number, 64-bit multiplications | 5 × 51 bits | `src/field.rs` |

The ladder (`src/ladder.rs`) is RFC 7748's. In the vector versions the four lanes hold
(x2, z2, x3, z3), and a step is two multiplications of four numbers each plus one
that is half squarings, half the multiplication by 121666: `src/four.rs`. The public
key does not use the ladder but the Edwards form of the curve and a table of 32 × 8
multiples of the base point, read in constant time for each of 64 signed digits
(`src/edwards.rs`); the compiler makes the table from the base point.
Which was chosen, and why, was measured:

| Indicative, best of 500 × 10 calls | Zen 3 (EPYC 7713) | Zen 5 (EPYC 9845) |
|---|---|---|
| `public_key` | 15.3 µs | 9.7 µs |
| x25519-dalek 2.0.1, `PublicKey::from` | 20.6 µs | 13.8 µs |
| `shared_secret`, IFMA | | 15.7 µs |
| `shared_secret`, AVX2 | 31.5 to 35.4 µs | 23.3 µs |
| `shared_secret`, scalar | 42.1 µs | 26.4 µs |
| x25519-dalek 2.0.1, `diffie_hellman` | 65.4 µs | 41.6 µs |

Shared machines, `RB_QUIET=1`, 25 December 2026: steering numbers, not results. dalek
ran in a throw-away folder on the build machines, in the same process, in turns with
these. Exact instruction counts on x86-64 (the same on both): `public_key` 184,141,
dalek 209,804; `shared_secret` IFMA 171,523, AVX2 406,450, scalar 517,773, dalek
636,418. On the Apple M4: `public_key` 118,785 and the scalar `shared_secret` 315,383
instructions retired (`/usr/bin/time -l`). dalek was **not** measured on the M4: the
rules of this workspace keep outside crates off that machine, and its timings are not
taken on a shared Mac. That this crate is as fast there too is an inference: both run
64-bit scalar code there, and on x86-64, where both were measured with the same
compiler, this one has 12% fewer instructions for the public key and 19% fewer for
the scalar ladder. NEON, tried for the ladder on the M4, was slower than the scalar
code and is not here.

## What was checked

- **Vectors**, with every ladder the processor has: RFC 7748, section 5.2 (with
  the iterations to 1,000,000, release builds) and 6.1; all 518 tests of Wycheproof's
  `x25519_test.json`, 31 of them all zero, among them low-order, non-canonical and twist
  points; and the public key of each of its private keys against X25519(k, 9). Where
  the files come from: `tests/data/SOURCES.md`. The RFC vectors were written down from
  memory and then computed again with OpenSSL; read that file before relying on them.
- **OpenSSL 4.1.0**: 10,000,000 random pairs (`tools/openssl.py`, through ctypes, no C
  built), 2 + 4 million on Zen 5 with all three ladders and 4 million on Zen 3 with
  AVX2 and scalar: public keys and shared secrets equal, the ladders equal to each
  other. A third of the u are public keys, a third random (curve or twist), a third
  random with the top bit set. None of them came out all zero; Wycheproof covers that.
- **x25519-dalek 2.0.1**: 2000 keys equal, all ladders, in the throw-away comparison.
- **Limits of the arithmetic, proved**: `src/ranges.rs` has integers that are ranges.
  The arithmetic of `field.rs` is a macro, compiled once for `u64` and once for the
  ranges; `tens.rs` and `fives.rs` are generic over their lanes, and the ranges are one
  more kind of lane, which checks also that each factor of a 32-bit (AVX2) or 52-bit
  (IFMA) multiplication is short enough. Given the largest values that the types
  allow, each operation is shown to overflow nowhere, never go below zero and give
  what its type promises; for the vector ladders a whole step is shown to keep the
  points within their limits, which proves it for every step. The type system does
  the rest: a sum of sums does not compile. What enters from elsewhere (the table,
  the conversion from bytes, the constants) is checked in
  `field/tests.rs::limits_of_what_comes_from_elsewhere`.
- **Results at the limits**: every operation against a plain reference (`src/reference.rs`,
  four words and the school method), at all limbs at their limit and near it, and
  random; `to_words` exhaustively for every number from p - 51 to p + 8243 and around
  2^255 that the types allow; the inversion; the table entry by entry against the
  ladder; the signed digits.
- **Constant time**: valgrind (`tools/memcheck.sh x25519-simd`) finds no branch and no
  address that depends on the secret in `public_key` and in the scalar and AVX2
  ladders, and does find the counter-example; also in a build for x86-64-v3, where the
  compiler may use AVX2 in the scalar code. valgrind has no AVX-512, so the IFMA
  ladder was read in the compiled code instead (release, x86-64, Zen 5 build): one
  branch, the loop over the bit positions; one load with an index, `k[i / 64]` with
  `i` the loop counter; the secret bit is taken with `bt` and `setb`; the rest is
  vector arithmetic, blends and shuffles. The same reading for the AVX2 ladder and
  the public key: their only `set`/`cmov` instructions make masks, not branches.
  On AArch64 (the M4 build) the same reading: the only conditional branches are
  loops and the choice of ladder, the only indexed loads read scalar bytes and digits
  by their public positions, and `csetm` makes the masks of the look-up.
  `tools/no_division.sh`: no division, on x86-64 and AArch64.
- **Stack**: `tests/residue.rs` (release) finds nothing of the secret or of the
  shared secret on the stack after `public_key` and after each ladder, on Zen 3 and
  Zen 5; a counter-example is found. The work is wiped 8 KiB deep; on Zen 5, 4 KiB was
  enough and 2 KiB was not (the AVX2 ladder left 392 words).
- `tools/check.sh x25519-simd` passed on Zen 3 and on Zen 5, with `cargo +1.92.0 check`
  on Zen 5. The release tests and the stack test also passed on the Apple M4 (macOS),
  where nothing of the secret was left either. Type-checked with warnings as errors
  for i686, x86-64 gnu and musl Linux; no other standard libraries were at hand.

## What was not done

- Not audited, not fuzzed. Registers are not wiped. The stack and the compiled code
  were looked at for the builds named, not for every compiler or processor.
- The IFMA ladder has been read, not run under a tool that follows secrets.
- dalek was not compared on the Apple M4 (see above); no AArch64 machine but the Mac
  was available, and the scalar code was not run on AArch64 Linux.
- The inversion is Fermat's (254 squarings, 11 multiplications), about a fifth of the
  public key. A constant-time binary GCD (Bernstein and Yang, 2019) would be faster;
  it would need its own proof of the number of steps.
- No vector code for the fixed base.
- On AArch64, PSTATE.DIT is not set. Arm promises data-independent timing of
  instructions only with it set, and on Apple's processors it also turns off the
  prefetcher that reads memory values as addresses (the GoFetch attack, 2024). Setting
  it takes an instruction, which the rules of this workspace allow only as an
  intrinsic, and `core::arch` has none for it. This holds for every crate here, not
  only this one.
- The choice of AVX2 over the scalar ladder was measured on AMD only; on Intel it is
  assumed.
