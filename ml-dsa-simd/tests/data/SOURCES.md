# Vector files

## NIST ACVP

`acvp-ML-DSA-*.json` are `gen-val/json-files/*/internalProjection.json` of
<https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, through `tools/acvp_subset.py
--group parameterSet=ML-DSA-65`:

| File | Kept | SHA-256 of the original |
|---|---|---|
| `acvp-ML-DSA-keyGen-FIPS204.json` | 25 of 75: all for this size | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `acvp-ML-DSA-sigGen-FIPS204.json` | 24 of 360: `--at-most 3` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `acvp-ML-DSA-sigGen-FIPS204-tr1.json` | 32 of 720: `--at-most 2` | `b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e` |
| `acvp-ML-DSA-sigVer-FIPS204.json` | 60 of 180: all for this size, `--drop sk` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

Of the signatures, there are some of every group for this size. All of them, 120 and
240, are 9 MB: made without `--at-most` and put here as
`acvp-ML-DSA-sigGen-FIPS204-all.json` and `acvp-ML-DSA-sigGen-FIPS204-tr1-all.json`,
which git ignores, they are tested too. They passed on 25 December 2026, and again on
26 December at commit `5b1abee`, after the samplers and the way in which the hash of the
message is handed on had changed.

NIST's licence: "NIST-developed software is provided by NIST as a public service.
You may use, copy, and distribute copies of the software in any medium, provided
that you keep intact this entire notice. You may improve, modify, and create
derivative works of the software or any portion of the software, and you may copy
and distribute such modifications or works. Modified works should carry a notice
stating that you changed the software and should note the date and nature of any
such change." The whole of it is in the README of that repository. The changes are
those above, of 25 December 2026.

## Wycheproof

`wycheproof-mldsa_65_*.json` are `testvectors_v1/mldsa_65_*_test.json` of
<https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, unchanged. Apache License 2.0.

| File | SHA-256 |
|---|---|
| `wycheproof-mldsa_65_verify.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `wycheproof-mldsa_65_sign_seed.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `wycheproof-mldsa_65_sign_noseed.json` | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |

## CCTV

No file: the hashes in `src/standard_tests.rs` and `src/ring.rs` are from
`ML-DSA/accumulated/README.md` of <https://github.com/C2SP/CCTV> at commit `b88c4b20`.
That repository names no licence, which is why its list of messages for benchmarks is
not here.
