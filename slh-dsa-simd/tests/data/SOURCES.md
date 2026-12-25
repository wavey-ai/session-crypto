# Vector files

## NIST ACVP

`acvp-*.json` are `gen-val/json-files/SLH-DSA-*/internalProjection.json` of
<https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, cut to one parameter set with
`tools/acvp_subset.py --group parameterSet=SLH-DSA-SHA2-128s`:

| File | From | Kept | SHA-256 of the original |
|---|---|---|---|
| `acvp-keyGen.json` | `SLH-DSA-keyGen-FIPS205` | 10 of 120 | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` |
| `acvp-keyGen-tr1.json` | `SLH-DSA-keyGen-FIPS205-tr1` | 10 of 150 | `cac3e8dd3df55a47d6c3cf42cb350e0832ce20f4bb7494849bfcc37ac56c6481` |
| `acvp-sigGen.json` | `SLH-DSA-sigGen-FIPS205` | 52 of 624 | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` |
| `acvp-sigGen-tr1.json` | `SLH-DSA-sigGen-FIPS205-tr1` | 52 of 936 | `bb677c87bd41b20fb1ce429585dc83eddecf9676ada59a54ae2d56bc8094607f` |
| `acvp-sigVer.json` | `SLH-DSA-sigVer-FIPS205` | 42 of 504 | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |
| `acvp-sigVer-tr1.json` | `SLH-DSA-sigVer-FIPS205-tr1` | 42 of 756 | `b966888070594b425041e85884ecf27f93281944abb3d9dcf6663a7168791be5` |

In the folder of `acvp-keyGen-tr1.json` the file is called `InternalProjection.json`,
with a capital I.

Nothing of this parameter set was left out. Changed on 25 December 2026: in the groups
for HashSLH-DSA, `add_digests.py` has added the members `oid` and `digest`, which NIST's
files do not have, so that the tests need no other hash functions.

NIST's licence: "NIST-developed software is provided by NIST as a public service.
You may use, copy, and distribute copies of the software in any medium, provided
that you keep intact this entire notice. You may improve, modify, and create
derivative works of the software or any portion of the software, and you may copy
and distribute such modifications or works. Modified works should carry a notice
stating that you changed the software and should note the date and nature of any
such change." The whole of it is in the README of that repository.

## NIST CAVP

`SHA256ShortMsg.rsp`, `SHA256LongMsg.rsp`, `SHA256Monte.rsp` from the archive of the
Cryptographic Algorithm Validation Program, fetched on 25 December 2026:
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip>,
SHA-256 `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8`.

Line ends are changed from CR LF to LF, nothing else. Left out: the other SHA-2
functions.

Works of the United States government, not subject to copyright there (17 U.S.C. 105).
