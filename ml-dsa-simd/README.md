# ml-dsa-simd

ML-DSA-65 (FIPS 204): keys, signatures and verification. **Not audited.**

Written from the standard. The one technique from elsewhere is the modular
multiplication: G. Seiler, "Faster AVX2 optimized NTT multiplication for Ring-LWE
lattice cryptography", 2018.

```rust
let key = SigningKey::generate()?;                   // or from_seed, from_expanded
let signature = key.sign(message, b"what it is for")?;
let public = VerifyingKey::from_bytes(key.verifying_key().as_bytes());
assert!(public.verify(message, &signature, b"what it is for"));
```

- `sign` is hedged, with random bytes of the operating system. `sign_deterministic`
  and `sign_with_randomness` are there for tests and for who needs them.
- Contexts of up to 255 bytes. A longer one is an error for the signer, and no
  signature is valid for it.
- `verify` takes a signature of any length and says yes or no. It never panics.
- `from_expanded` takes a private key only if everything in it follows from its
  parts; the standard does not ask for that. Only the 32 bytes of `K` cannot be
  checked.
- A `VerifyingKey` is about 40 kB, on the heap: it holds the expanded matrix, so that
  only the first use of a key costs that.

Not here: ML-DSA-44 and -87, HashML-DSA, and the standard's internal functions.

## How it is written

There are no intrinsics. The loops go over rows of 16 numbers, and the compiler makes
vector code of them: on x86-64 twice, for every processor and for AVX2, with one
`unsafe` call in `src/ring.rs` that chooses. There is no code for AVX-512 on purpose:
valgrind cannot check it. Most of the time goes to SHAKE, which is `keccak-simd`'s.

**Constant time.** No branch, index or division depends on a secret in the source.
Masks go through `black_box`, so that the compiler does not make branches of them. What
is made public on purpose is marked and explained where it happens: the public key,
which attempts at signing fail, the challenge of each, which half-bytes the sampler of
the private key passes over, and the finished signature.

**Secrets** are wiped when dropped, and 48 kB of the stack after each call that handles
them.

## What is checked

| | |
|---|---|
| NIST ACVP, all groups for this size | key generation 25, verification 60, signing 56 of 360 here; the 360 passed on 25 December 2026 |
| Wycheproof | verification 210, signing 105 and 78 |
| C2SP CCTV | the hash of 10,000 keys and signatures, and of the rounding of every number modulo q |
| OpenSSL 3.5 or later | the same keys and signatures, each verified by the other: `tests/openssl.rs`, which says so if it finds no OpenSSL |
| The transform | on all 256 powers of X against the definition, and with the largest inputs |
| `z` too large and nothing else wrong | signatures on both sides of the bound |
| Wrong bits | each of a signature, one in each byte of a public key, several in each byte of an expanded one |
| Branches and addresses | valgrind, with and without AVX2: `tests/memcheck.rs` |
| Divisions | none in the compiled code, x86-64 and AArch64 |
| What is left on the stack | nothing made from a secret, but for what is public: `tests/residue.rs`, x86-64 and AArch64 |

The vectors of NIST and Wycheproof run a second time without AVX2.

Not checked: the timing itself, by measurement; the compiled code for processors other
than x86-64 and AArch64, and on AArch64 only by reading the branches of the arithmetic
and of signing, as there was no valgrind; faults and power analysis, against which there
is nothing but the hedged signature; CCTV's hash of 60 million keys.

## Faults that others had

| | What it was | Here |
|---|---|---|
| RUSTSEC-2025-0144 | a division by secrets when rounding | none; the replacement is tested for every number |
| RUSTSEC-2026-0426, -0707, -0710 | the compiler made branches of masks | `black_box`, and valgrind |
| RUSTSEC-2026-0076 | a hint with a count beyond the end panicked | refused |
| GHSA-5x2r-hc65-25f9 | a hint with an index twice was taken | refused |
| RUSTSEC-2026-0077, -0586, -0593 | the size of `z` was not checked as it should be | both sides of the bound are tested |
| RUSTSEC-2026-0125, GHSA-h37v-hp6w-2pp8 | `UseHint` was wrong where the low bits are zero | every number is tested |
| RUSTSEC-2026-0126, -0682 | the inverse transform got numbers that were too large | it reduces them itself; tested with the largest |
| RUSTSEC-2026-0657 | a context that is too long gave memory that was not initialised | an error |
