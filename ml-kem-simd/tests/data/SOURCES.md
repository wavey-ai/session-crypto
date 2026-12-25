# Vector files

Fetched on 25 December 2026.

## NIST ACVP

`acvp-*.json` are `gen-val/json-files/*/internalProjection.json` of
<https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, through `tools/acvp_subset.py` with
`--group parameterSet=ML-KEM-768 --drop deferred`:

| File | Kept | SHA-256 of the original |
|---|---|---|
| `acvp-ML-KEM-keyGen-FIPS203.json` | 25 of 75 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `acvp-ML-KEM-encapDecap-FIPS203.json` | 55 of 165 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `acvp-ML-KEM-encapDecap-FIPS203-tr1.json` | 87 of 261 | `3458d9c7418d450bda9a739453c3d2cfcb420998892d35dde1777ddcf2febbcd` |

What was left out: the parameter sets ML-KEM-512 and ML-KEM-1024.

NIST's licence: "NIST-developed software is provided by NIST as a public service.
You may use, copy, and distribute copies of the software in any medium, provided
that you keep intact this entire notice. You may improve, modify, and create
derivative works of the software or any portion of the software, and you may copy
and distribute such modifications or works. Modified works should carry a notice
stating that you changed the software and should note the date and nature of any
such change." The whole of it is in the README of that repository.

## C2SP Wycheproof

`wycheproof-*.json` are `testvectors_v1/*.json` of
<https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, not changed. Apache License 2.0.

| File | SHA-256 |
|---|---|
| `wycheproof-mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `wycheproof-mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `wycheproof-mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `wycheproof-mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |

## C2SP CCTV

`cctv-*.txt` are the files for ML-KEM-768 in `ML-KEM` of
<https://github.com/C2SP/CCTV> at commit
`b88c4b206254ac543df240097e0f1fcc6a664821`. CC0 1.0.

| File | SHA-256 of the original |
|---|---|
| `cctv-unluckysample.txt` | `fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90` |
| `cctv-strcmp.txt` | `2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa` |
| `cctv-intermediate.txt` | `4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84` |
| `cctv-modulus.txt` | `1070efdae5c268a57935a33097316990831e7d4bb45d59abf0bfe4812535839a` |

`cctv-modulus.txt` is written in another way, for its size (1.8 MB): the original has
780 whole keys, which differ in one coefficient each. Here there is one key without
such a coefficient, and then for each key its place and its value. The test puts the
original together again and checks its hash (SHA3-256, since that is what there is in
this workspace).

These files are for the draft of the standard, in which `G` in the generation of a key
does not take `k` as well. The tests that need it leave that byte out. So does the
first of the hashes over 10,000 and over 1,000,000 rounds in `src/tests/vectors.rs`,
which are from the README of CCTV's `ML-KEM`; those for the final standard, over 100
and 10,000 rounds, are the ones that the tests of Go's `crypto/mlkem` expect.
