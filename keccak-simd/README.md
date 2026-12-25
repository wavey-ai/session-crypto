# keccak-simd

SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202): one input at a time, or
several of equal length at once, as the samplers of ML-KEM and ML-DSA need them.
**Not audited.** Nobody outside has looked at this code.

Written from FIPS 202. The rotation offsets, the lane that pi moves and the round
constants are computed by the standard's algorithms when it is compiled; the
kernels take them from there.

Whole bytes only. No SHA3-224, SHA3-384, cSHAKE or KMAC.

## Kernels

The 24 rounds are written once (`round!` in `src/kernels/mod.rs`), on 25 values of
a type that holds one lane of each state it permutes, and every kernel says what
five operations are for its type:

| Kernel | States | Instructions |
|---|---|---|
| scalar | 1 | general registers |
| scalar, BMI | 1 | the same, compiled with `andn` and `rorx` (x86-64 with BMI1 and BMI2) |
| AVX2 | 4 | 256-bit; rotations by two shifts and an or, by 8 and 56 bits with `vpshufb` |
| AVX-512 | 8, 4, 2 | 512, 256 and 128-bit (F and VL); `vprolq`, and `vpternlogq` for chi (`0xD2`) and for the parity of three lanes (`0x96`) |
| NEON with SHA-3 | 2 | Armv8.2 FEAT_SHA3: `eor3`, `rax1`, `xar`, `bcax` |

Which ones the processor has is found out once, with the standard library's
feature detection (which also asks the system whether it saves the registers),
and is no secret. `N` states are taken in groups of the widest kernel; the rest
goes to whatever is cheapest, sometimes a wider kernel with lanes of zeroes,
which are made in registers (each kernel is compiled for each number of states
it may be given). As measured on the build machines:

- AVX-512 F and VL: groups of 8; of what is left, 5 to 7 also go to the 8-wide
  kernel, 3 or 4 to the 4-wide, 1 or 2 to the 2-wide.
- AVX2: groups of 4; 2 or 3 left also go to the 4-wide kernel, 1 to the scalar
  one (with BMI if the processor has it).
- AArch64 with FEAT_SHA3: pairs; 1 left goes to the scalar kernel. Not timed: the
  only AArch64 machine is shared, and takes no measurements.
- Anything else: the scalar kernel.

A lone state goes into a 128-bit register of AVX-512 rather than into general
registers because that was faster on Zen 5 (about 240 against 300 ns, indicative),
with one of its two lanes unused.

The scalar kernel computes the parity of the columns for the next round while
each lane is made, in a register (`round_with_parity!`): 3% fewer instructions
on x86-64 (354 instead of 364 in the loop with BMI, 494 instead of 509 without),
none fewer on AArch64 (299 instead of 297). Timed against each other on Zen 3,
in one job, five runs of each in turn, the two were level (5,548 against 5,583 ns
for SHA3-256 of 1184 bytes, 663 against 653 for SHA3-512 of 33; the machine was
so busy that both were 50% slower than in the table below). The vector kernels
do not, because with `vpternlogq` the parity is two instructions a column anyway
and carrying it cost AVX-512 6 instructions a loop. This is an old idea in Keccak
software; it was written here from the definition of theta, and no paper is at
hand for it.

A kernel for five states on AVX2, four in vectors and one in general registers
in the same stream of instructions (the idea of Becker and Kannwischer, "Hybrid
scalar/vector implementations of Keccak and SPHINCS+ on AArch64", TCHES 2022),
was no faster on Zen 3 than four and then one (about 1,370 ns against 760 and
400 to 600, indicative): its loop had 822 instructions, 267 of them to or from
the stack, as 16 vector and 16 general registers do not hold both. It was taken
out.

Absorbing and squeezing stay lane by lane, but whole words are copied as words.
A version that transposed 8 by 8 or 4 by 4 words in vector registers and stored
whole vectors was slower on both machines (stores across cache lines into the
504-byte blocks of ML-KEM are the likely reason, not confirmed) and was taken out.

## Secrets

- No kernel has a branch or an address that depends on the states: their only
  branches are the round counter and bounds checks of public indices, as read in
  the compiled code of every kernel on x86-64 (scalar, BMI, AVX2, AVX-512 ×2, ×4,
  ×8, all instantiations) and on AArch64 (scalar, NEON); no division.
- valgrind finds nothing in the scalar, BMI and AVX2 kernels (`tests/memcheck.rs`,
  and `memcheck_every_set` in the library, which runs each set of kernels;
  `cargo test --lib` with the flags of `tools/memcheck.sh`). valgrind 3.25 has no
  AVX-512, so the AVX-512 kernels were only read, see above. NEON was not run under
  valgrind (no AArch64 Linux machine).
- Stack: the work of every operation that permutes runs in
  `with_clean_stack::<2048, _>`, once for the whole operation, not after each
  permutation. The deepest kernel frame is about 1.2 kB (AVX-512 ×8 with 5 states)
  on x86-64. `tests/residue.rs` finds nothing left in release builds on Zen 3
  (AVX2), Zen 5 (AVX-512) and the Mac (NEON). `State::permute` wipes after each
  call, as before.
- Registers are not wiped.

## Speed

Exact instructions for each operation, the difference of two runs under
`perf stat -e instructions:u` of `examples/speed`; "before" is the scalar code
of the first commit:

| | before | Zen 3 (AVX2) | Zen 5 (AVX-512) |
|---|---:|---:|---:|
| SHA3-512 of 33 bytes | 6,566 | 5,014 | 3,389 |
| SHA3-256 of 1184 bytes | 57,717 | 42,041 | 27,836 |
| SHAKE256 of 32 and 1088 bytes | 57,882 | 42,145 | 27,940 |
| ML-KEM matrix, 3 entries (504 bytes each) | 60,148 | 19,239 | 11,534 |
| ML-KEM matrix, 4 entries | 79,738 | 19,089 | 11,328 |
| ML-KEM matrix, 8 entries | 159,360 | 37,621 | 12,845 |
| ML-KEM noise, 4 polynomials | 26,424 | 6,837 | 4,177 |
| ML-KEM noise, 7 polynomials | 47,168 | 13,367 | 5,174 |
| ML-DSA mask, 5 polynomials (640 bytes) | 165,494 | 54,487 | 20,308 |
| ML-DSA mask, 8 polynomials | 263,647 | 61,546 | 20,355 |

Instructions in the loop of two rounds, read in the compiled code: scalar 494,
scalar BMI 354, AVX2 ×4 about 440, AVX-512 230 (×2, ×4 and ×8 alike) on x86-64;
NEON ×2 150 and scalar 299 on AArch64. Twelve times that is one permutation of
as many states as the kernel takes.

Timings are **indicative only**: shared machines, with `RB_QUIET=1` (8 cores that
no other build uses, but other work on the machine), best of two runs, nanoseconds.
"libcrux" is libcrux-sha3 0.0.13 built for x86-64-v3, as libcrux-ml-kem uses it
(its four-way functions are AVX2; built without, they are a hundred times
slower); "sha3" is the RustCrypto crate 0.10.9; OpenSSL 4.1 through EVP with a
reused context. The batches are one call at a time for OpenSSL and sha3, and four
at a time for libcrux. These crates were built in a throw-away folder on the
build machines, never in this repository.

Zen 5 (EPYC 9845, AVX-512):

| | ours | OpenSSL | sha3 | libcrux |
|---|---:|---:|---:|---:|
| SHA3-512 of 33 bytes | 263 | 278 | 314 | 273 |
| SHA3-256 of 1184 bytes | 2,221 | 2,308 | 2,790 | 2,348 |
| SHAKE256 of 32 and 1088 bytes | 2,249 | 2,330 | 3,193 | 2,420 |
| ML-KEM matrix, 3 entries | 925 | 2,438 | 3,859 | 1,256 |
| ML-KEM matrix, 4 entries | 867 | 3,248 | 5,154 | 1,267 |
| ML-KEM matrix, 8 entries | 1,070 | 6,514 | 10,257 | 2,521 |
| ML-KEM noise, 4 polynomials | 336 | 1,204 | 3,124 | 429 |
| ML-KEM noise, 8 polynomials | 415 | 2,435 | 5,704 | 860 |
| ML-DSA mask, 4 polynomials | 1,421 | 5,315 | 8,481 | 2,075 |
| ML-DSA mask, 5 polynomials | 1,648 | 6,666 | 9,440 | 4,143 |

Zen 3 (EPYC 7713, AVX2):

| | ours | OpenSSL | sha3 | libcrux |
|---|---:|---:|---:|---:|
| SHA3-512 of 33 bytes | 456 | 383 | 452 | 584 |
| SHA3-256 of 1184 bytes | 3,779 | 3,131 | 3,980 | 3,322 |
| SHAKE256 of 32 and 1088 bytes | 3,734 | 3,158 | 4,417 | 3,255 |
| ML-KEM matrix, 3 entries | 1,602 | 3,316 | 5,402 | 1,647 |
| ML-KEM matrix, 4 entries | 1,716 | 4,435 | 7,238 | 1,668 |
| ML-KEM matrix, 8 entries | 3,350 | 8,907 | 14,515 | 3,292 |
| ML-KEM noise, 4 polynomials | 629 | 1,629 | 3,696 | 568 |
| ML-KEM noise, 8 polynomials | 1,296 | 3,284 | 7,977 | 1,135 |
| ML-DSA mask, 4 polynomials | 2,765 | 7,191 | 10,718 | 2,673 |
| ML-DSA mask, 5 polynomials | 4,971 | 9,155 | 13,430 | 5,356 |

On Zen 3, OpenSSL (about 17%) and libcrux's portable code (about 12%) are faster
for a single input: the scalar kernel is the weak part there. The four-way
kernel is about level with libcrux's, which is ahead by up to 14% in some rows
(the noise of ML-KEM). These numbers were taken while the machines were busy
(load averages of 50 to 110); the same code varied by up to 40% between runs on
Zen 3. They were taken before the parity was carried, see above.

## Checks

- NIST CAVP and ACVP vectors, see `tests/vectors.rs` and `tests/data/SOURCES.md`.
- Every kernel, for each number of states it may be given and at every place
  among other states, against FIPS 202 as written (`permutation::reference`); every
  set of kernels for 1 to 25 states; batches against single inputs.
- The same outputs as OpenSSL 4.1 (701 messages, 0 to 700 bytes, all four
  functions, 333 bytes of SHAKE output), RustCrypto sha3 0.10.9 and libcrux-sha3
  0.0.13, portable and four-way (2,844 comparisons), on Zen 3 and on Zen 5.
- `cargo test --release -p keccak-simd --lib -- --ignored --nocapture` times each
  kernel by itself.
