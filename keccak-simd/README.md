# keccak-simd

SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202): one input at a time, or
several of equal length at once, as the samplers of ML-KEM and ML-DSA need them.
**Not audited.**

Written from FIPS 202. The rotation offsets and the round constants are computed
by the standard's algorithms, when it is compiled.

The interface for several inputs is meant to stay; behind it there is a loop over
the scalar permutation for now, and no vector code. That goes into `permute` in
`src/permutation.rs`.

Whole bytes only. No SHA3-224, SHA3-384, cSHAKE or KMAC.
