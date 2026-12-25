#!/usr/bin/env python3
"""Adds to the "preHash" groups of ACVP files of SLH-DSA what HashSLH-DSA signs: a
member "oid", the DER encoding of the name of the hash, and a member "digest", the
hash of the message. The tests can then do without eleven other hash functions. That
the digests are right is shown by NIST's signatures of them.

    python3 -I add_digests.py FILE...
"""
import hashlib
import json
import sys

# The last number of the name, 2.16.840.1.101.3.4.2.x, and the length of the digest
# if it is one that has no length of its own (FIPS 205, algorithm 23).
HASHES = {
    "SHA2-256": (1, "sha256"), "SHA2-384": (2, "sha384"), "SHA2-512": (3, "sha512"),
    "SHA2-224": (4, "sha224"), "SHA2-512/224": (5, "sha512_224"),
    "SHA2-512/256": (6, "sha512_256"), "SHA3-224": (7, "sha3_224"),
    "SHA3-256": (8, "sha3_256"), "SHA3-384": (9, "sha3_384"),
    "SHA3-512": (10, "sha3_512"), "SHAKE-128": (11, "shake_128", 32),
    "SHAKE-256": (12, "shake_256", 64),
}

for path in sys.argv[1:]:
    data = json.load(open(path))
    for group in data["testGroups"]:
        if group.get("preHash") != "preHash":
            continue
        for test in group["tests"]:
            number, name, *length = HASHES[test["hashAlg"]]
            digest = hashlib.new(name, bytes.fromhex(test["message"])).hexdigest(*length)
            test["oid"] = "06096086480165030402" + f"{number:02x}"
            test["digest"] = digest
    with open(path, "w") as f:
        json.dump(data, f, indent=0, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")
