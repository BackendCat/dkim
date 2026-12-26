"""Prepare the public RSASSA-PKCS1-v1_5 verification vectors for a builder."""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

# RFC 8017 section 9.2 and NIST's hashAlgorithms object identifiers.
ALGORITHMS = {
    "SHA-256": (1, "sha256"),
    "SHA-384": (2, "sha384"),
    "SHA-512": (3, "sha512"),
    "SHA-224": (4, "sha224"),
    "SHA-512/224": (5, "sha512_224"),
    "SHA-512/256": (6, "sha512_256"),
    "SHA3-224": (7, "sha3_224"),
    "SHA3-256": (8, "sha3_256"),
    "SHA3-384": (9, "sha3_384"),
    "SHA3-512": (10, "sha3_512"),
}


def digest_info(algorithm, message):
    arc, name = ALGORITHMS[algorithm]
    digest = hashlib.new(name, message).digest()
    oid = bytes.fromhex("300d06096086480165030402") + bytes([arc])
    return (bytes([48, len(digest) + 17]) + oid + bytes([5, 0, 4, len(digest)]) + digest).hex()


def prepare(folder, output):
    files = sorted(folder.glob("rsa_signature_*.json"))
    assert len(files) == 24, len(files)
    sums = Path(__file__).with_name("SHA256SUMS").read_text().splitlines()
    expected = {line.split()[1]: line.split()[0] for line in sums}
    assert set(expected) == {path.name for path in files}
    labels = Counter()
    profile = Counter()
    for path in files:
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected[path.name], path.name
        suite = json.loads(raw)
        assert suite["algorithm"] == "RSASSA-PKCS1-v1_5"
        count = 0
        for group in suite["testGroups"]:
            key = group["publicKey"]
            modulus = bytes.fromhex(key["modulus"]).lstrip(b"\0")
            exponent = bytes.fromhex(key["publicExponent"]).lstrip(b"\0")
            bits = group["keySize"]
            assert int.from_bytes(modulus, "big").bit_length() == bits
            algorithm = group["sha"]
            print("key", modulus.hex(), exponent.hex(), file=output)

            for case in group["tests"]:
                label = case["result"]
                if label == "acceptable":
                    assert case["comment"] == "Missing NULL in the ASN encoding"
                labels[label] += 1
                count += 1
                message = bytes.fromhex(case["msg"])
                info = digest_info(algorithm, message)
                identifier = f"{path.stem}/{case['tcId']}"
                print(identifier, int(label == "valid"), info, case["sig"] or "-", file=output, end=" ")
                if algorithm == "SHA-256" and 2048 <= bits <= 4096:
                    profile[label] += 1
                    print(case["msg"] or "-", file=output)
                else:
                    print("skip", file=output)
        assert count == suite["numberOfTests"]
    print(len(files), "files", labels, "SHA-256 in range", profile)
    assert labels == Counter(valid=173, invalid=6005, acceptable=24)
    assert profile == Counter(valid=24, invalid=749, acceptable=3)


if __name__ == "__main__":
    with Path(__file__).with_name("vectors.txt").open("w", encoding="ascii") as stream:
        prepare(Path(sys.argv[1]), stream)
