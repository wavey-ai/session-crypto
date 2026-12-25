# Vector files

## NIST CAVP, SHA-3

`SHA3_{256,512}{ShortMsg,Monte}.rsp`, `SHAKE{128,256}{ShortMsg,Monte,VariableOut}.rsp`
from the archives of the Cryptographic Algorithm Validation Program, fetched on
25 December 2026 from
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/>:

| Archive | SHA-256 |
|---|---|
| `sha-3bytetestvectors.zip` | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` |
| `shakebytetestvectors.zip` | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` |

Line ends are changed from CR LF to LF, nothing else. Not here, for their size
(5.4 MB): the `LongMsg` files. The test reads them too if they are put here; they
passed on 25 December 2026.

Works of the United States government, not subject to copyright there (17 U.S.C.
105).

## NIST ACVP

`acvp-*.json` are `gen-val/json-files/*/internalProjection.json` of
<https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, through `tools/acvp_subset.py`:

| File | Kept | SHA-256 of the original |
|---|---|---|
| `acvp-SHA3-256-2.0.json` | 151 of 1199: `--group testType=AFT --whole-bytes` | `dba4689436c7e440e61dc517210def3e8e09e50c0e9eff29ea66d89bdd0f2c63` |
| `acvp-SHA3-512-2.0.json` | 86 of 687: `--group testType=AFT --whole-bytes` | `b0521468a178f7fd362d63319aa69b708885d08f0c71cee99ac70729f5bdf64b` |
| `acvp-SHAKE-128-FIPS202.json` | all 269 | `1cbebb33db1f7e86ca265f89705dfac95cf90e8e0807b378e088af42cd0ae5db` |
| `acvp-SHAKE-256-FIPS202.json` | all 237 | `a9348d17e009cad62a2baa70160353f5bca936a27116f60dd5811f39b91c6991` |

What was left out of the SHA3 files: messages that end within a byte, which this
library does not take; the Monte Carlo test, which CAVP has too; and four messages
of 1 to 8 GiB.

NIST's licence: "NIST-developed software is provided by NIST as a public service.
You may use, copy, and distribute copies of the software in any medium, provided
that you keep intact this entire notice. You may improve, modify, and create
derivative works of the software or any portion of the software, and you may copy
and distribute such modifications or works. Modified works should carry a notice
stating that you changed the software and should note the date and nature of any
such change." The whole of it is in the README of that repository.
