# Vector files

## RFC 7748

`rfc7748.rsp` has the test vectors of RFC 7748, "Elliptic Curves for Security"
(A. Langley, M. Hamburg, S. Turner, January 2016), sections 5.2 and 6.1, written
out as `name = value` lines. No copy of the RFC was fetched: they were written
down from memory on 25 December 2026, and every one of them was then computed
again with OpenSSL 4.1.0 (EVP_PKEY_derive, through ctypes) on a build machine: the
two single vectors, the keys and the shared secret of section 6.1, and the
iterations after 1, 1000 and 1,000,000 steps. Two values written down at first were
wrong in a few digits (the second single vector and the millionth iteration); the
file has OpenSSL's, which are also what this crate computes. Compare them with the
RFC before relying on this file.

Licence: the RFC is © IETF Trust and the persons identified as its authors,
under the IETF Trust's Legal Provisions Relating to IETF Documents; its code
components, which test vectors are taken to be, are under the Revised (3-clause)
BSD licence of those provisions.

## Wycheproof

`wycheproof-x25519_test.json` is `testvectors_v1/x25519_test.json` of
<https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, unchanged, all 518 tests. SHA-256
`35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d`.

Licence: Apache License 2.0, © Google LLC and the Wycheproof authors; see `LICENSE`
in that repository.
