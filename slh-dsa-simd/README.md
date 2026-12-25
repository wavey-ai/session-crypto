# slh-dsa-simd

SLH-DSA-SHA2-128s (FIPS 205), signatures that rest on SHA-256 and nothing else, with
a SHA-256 of its own. One parameter set of the twelve, the "pure" variant only.

**Not audited.** Nobody outside has looked at it.

```rust
let key = SigningKey::generate()?;
let mut signature = [0; SIGNATURE_LEN];
key.sign(message, context, &mut signature)?;
assert!(key.public_key().verify(message, context, &signature));
```

| | |
|---|---|
| Public key | 32 bytes |
| Secret key | 64 bytes |
| Signature | 7856 bytes |
| A key | 0.3 million calls of the compression function |
| A signature | 2.2 million |
| A verification | 2 thousand, and one for 64 bytes of message |

`SigningKey::sign` uses random bytes, `sign_deterministic` does not. A key can be made
from its three seeds (`from_seeds`), stored (`write_to`) and read again (`from_bytes`,
which computes the public key anew and refuses a key that does not fit it).

## How it is fast

Nearly all of a signature is steps in the 125,440 chains of the one-time keys, each of
them 15 calls of the compression function that wait for each other. The chains do not
wait, so there are engines that walk several at once, each in a lane that holds one of
the neighbouring leaves of a tree:

| Engine | At once | How |
|---|---|---|
| AVX-512F | 16 | a word of each in a register |
| SHA-NI | 2 | the processor's own instructions, two in turn |
| AArch64 SHA-2 | 2 | the same |
| AVX2 | 8 | a word of each in a register |
| portable | 1 | |

The first of them that the processor has is used for signing. Verifying uses SHA-NI
before AVX-512: many of its two thousand calls wait for the one before.

A chain stays in registers from the first step to the last. What does not change from
step to step, five of the 64 rounds and some of the message schedule, is computed once.

`cargo run --release --example speed` measures all of them.

## Where to look

| File | What |
|---|---|
| `src/lib.rs` | the interface |
| `src/internal.rs` | the three internal functions of FIPS 205; hidden, for tests |
| `src/tree.rs` | making keys and signatures |
| `src/verify.rs` | verifying |
| `src/hash.rs` | addresses, PRF, F, H, T_l, PRF_msg, H_msg |
| `src/signature.rs` | what is where in a signature |
| `src/sha256.rs` | SHA-256, and what an engine is |
| `src/sha256/lanes.rs` | SHA-256 with a word in each lane, for any width |
| `src/sha256/native.rs` | SHA-256 with a processor's own instructions |
| `src/sha256/x86.rs`, `arm.rs` | the instructions: all `unsafe` is here |

An engine is a value that only a test of the processor makes, so that nothing can call
instructions that are not there.

## What is checked

* NIST's ACVP vectors, all groups for this parameter set in both revisions, with every
  engine: 20 keys, 104 signatures, 84 verifications. The groups with a hash of the
  message (HashSLH-DSA) go through the internal functions, as this crate has no
  interface for that variant. NIST's CAVP vectors for SHA-256.
* OpenSSL: `cargo test --release --test openssl -- --ignored`, keys and signatures both
  ways.
* One wrong bit in any of the 491 nodes of a signature, in the key or in the message;
  signatures of other lengths.
* Branches and addresses that depend on the secret key: `tools/memcheck.sh
  slh-dsa-simd`. Valgrind has no AVX-512, see there.
* What is left on the stack: `tests/residue.rs`.

## Limits

* An error of the processor while it signs can give a key away. `sign` verifies what it
  has made and hands out nothing that is wrong. But if one of the lower trees comes out
  wrong, the signature is valid all the same, and together with a right one from the
  same place it helps to forge others: Castelnovi, Martinelli, Prest, "Grafting Trees: A
  Fault Attack Against the SPHINCS Framework", 2018. Nothing here prevents that. What
  helps is to sign twice with `sign_deterministic` and to compare.
* Power and electromagnetic radiation are not considered.
* What was in registers is not wiped.
