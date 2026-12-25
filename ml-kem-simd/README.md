# ml-kem-simd

ML-KEM-768 (FIPS 203), in Rust, with kernels for AVX2, AVX-512 and NEON.

**Not audited.** Nobody outside has looked at this. Do not rely on it for anything
that matters until somebody has.

```rust
let key = DecapsulationKey::generate()?;                    // one side
let ek = EncapsulationKey::new(key.encapsulation_key())?;   // the other: checks it
ek.encapsulate(&mut ciphertext, &mut theirs)?;
key.decapsulate(&ciphertext, &mut ours);                    // ours == theirs
```

Only this parameter set, since it is the only one that wavey-rt uses. ML-KEM-512 and
ML-KEM-1024 would need another number of rows, noise with `η = 3` for the first, and
ciphertexts with 11 and 5 bits for the second.

## Keys are kept ready for use

A `DecapsulationKey` (10 kB, on the heap) keeps the matrix, its secret transforms and
the hash of its public key, so that a decapsulation does not make the matrix again:
that would be 27 of 44 permutations of Keccak for who starts from the 2400 bytes of the
standard. `EncapsulationKey::expand` does the same for those who encapsulate to one key
more than once. `write_bytes` and `from_bytes` are the form of the standard,
`from_seed` the 64 bytes that a key can be made from again.

## Where the time goes, and what is done about it

* **Keccak** is most of it: 42 permutations for a key, 44 for an encapsulation. Nine of
  them are one long hash, of the public key or the ciphertext, whose blocks have to
  wait for each other. `src/lanes.rs` runs it in one lane while the others do the
  matrix and the noise, also in the generation of a key, where the public key is hashed
  while its last rows are still being made. That leaves 9 permutations one after the
  other for a decapsulation, 11 for an encapsulation and 13 for a key, which is as few
  as there can be with 8 lanes and with this order of hashes.
* **The transforms** are Barrett multiplications by constants (Becker, Hwang,
  Kannwischer, Yang and Yang, "Neon NTT: Faster Dilithium, Kyber, and Saber on
  Cortex-A72 and Apple M1", TCHES 2022), on all three instruction sets. Sums are
  reduced only where they have to be. The transforms of secrets are kept multiplied by
  `2^16 / 128`, which saves every later scaling; the constant is in the tables that
  noise is looked up in.
* **Products** of a row and a vector are 32-bit sums of six products, with one
  reduction at the end, and with the products by `γ` made once for each secret (the
  "asymmetric multiplication" of the same paper).
* **Compression** takes sums that are not reduced: see `Compress` in `src/simd.rs`.

## What is checked, and how

* **Bounds.** Coefficients are 16-bit numbers that are not always reduced, and a sum
  that does not fit would be wrong for some inputs only. `src/simd/bounds.rs` runs the
  same generic code that the kernels are made of on intervals instead of numbers, for
  8, 16 and 32 lanes, from the largest inputs that there can be (12-bit coefficients
  that are not less than `q` included). No sum leaves `i16`, or `i32` in products. This
  has found one, which random inputs would hardly ever have shown.
* **Every value.** Multiplication by each constant, encoding, compression,
  decompression and the decoding of messages are compared with the definition for all
  65,536 or 4,096 inputs, or for all within the bounds, with every kernel.
* **Known answers**, with every kernel that the processor has: all groups for
  ML-KEM-768 of NIST's ACVP, key checks included, Wycheproof, and C2SP's CCTV (a matrix
  that needs many blocks, keys with one coefficient that is too large for each value and
  each place, ciphertexts that `strcmp` would accept, and the hash over 10,000 rounds;
  over 1,000,000 with `--ignored`). `tests/data/SOURCES.md` says where they are from.
* **Implicit rejection**: ciphertexts with one changed bit give `SHAKE256(z || c)`.
* **Branches and addresses**: `tools/memcheck.sh ml-kem-simd`, with AVX2; and with
  `--lib` in place of `--test memcheck` also the portable code. Not with AVX-512, which
  valgrind does not have: the compiled kernels, but for the sampling of the matrix, have
  neither a conditional jump nor an address with an index, which was looked up in the
  disassembly on 25 December 2026 and is not a test.
* **Divisions**: none, `tools/no_division.sh ml-kem-simd` (KyberSlash).
* **The stack**: `tests/residue.rs`, and `src/tests/residue.rs` with every kernel.

On that day a million rounds with random keys, messages, wrong ciphertexts and damaged
keys gave the same as OpenSSL 4.1.0 and as libcrux-ml-kem 0.0.13, once with AVX-512 and
once with AVX2. That program is not here: it needs both. With NEON only the tests here
have run.

What is not checked: anything on hardware, such as power or faults. The matrix is
public, and time depends on it.

## Speed

Measured on 25 December 2026 with `examples/speed.rs`, sixteen keys in turn, against
libcrux-ml-kem 0.0.13 with the same inputs. Instructions in user mode are exact; cycles
are the least of many short runs on **shared, busy machines**, and only an indication.
"Scalar" is with the keccak-simd of the first commit, "vector" with the kernels that it
has had since (its commit `2fa1800`). A key here is made with everything that a
decapsulation needs, which starts from it; libcrux makes the matrix again.

| Instructions | libcrux | scalar Keccak | vector Keccak |
|---|---|---|---|
| Zen 3 (AVX2): generate | 217,579 | 316,315 | **110,091** |
| encapsulate | 211,070 | 318,033 | **95,982** |
| decapsulate | 222,766 | 151,929 | **65,189** |
| check a public key | 15,499 | 992 | 992 |
| Zen 5 (AVX-512): generate | 210,704 | 368,100 | **56,254** |
| encapsulate | 204,427 | 304,057 | **48,492** |
| decapsulate | 215,578 | 156,874 | **39,103** |
| check a public key | 14,866 | 441 | 441 |
| Apple M4 (NEON, SHA-3): generate | not measured | | 101,548 |
| encapsulate | not measured | | 90,786 |
| decapsulate | not measured | | 52,466 |

| Cycles, about | libcrux | scalar Keccak | vector Keccak |
|---|---|---|---|
| Zen 3: generate | 92,000 | 68,000 | **30,000** |
| encapsulate | 83,000 | 64,000 | **27,000** |
| decapsulate | 84,000 | 32,000 | **20,000** |
| Zen 5: generate | 82,000 | 63,000 | **18,000** |
| encapsulate | 69,000 | 55,000 | **15,000** |
| decapsulate | 74,000 | 27,000 | **12,000** |

With the scalar Keccak, `generate` and `encapsulate` need more instructions than
libcrux, which has a Keccak for four states: seven permutations at a time are then seven
one after the other. They took fewer cycles all the same.

On the M4 the cycles were about 22,000, 21,000 and 11,000, at 2.7 GHz, which is what its
efficiency cores have; libcrux was not run there. Encapsulating again to the same expanded
key takes 27,276 instructions on Zen 3 and 11,659 on Zen 5; reading a key of 2400 bytes
72,595 and 39,022, since that makes the matrix.
