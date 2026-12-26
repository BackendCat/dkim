# Reproducing the checks

The public mail fixtures and their joined records are in
`mail/cases.json`. The builder target `//tests/mail` runs the compiled
command in both output modes. For each passing view the Python judge
reconstructs header selection, checks every omitted index and computes
the canonical fields, erased signature and body independently. It checks
the displayed bytes, prefix length, total length and digest. The base
case also checks the README example, a 1 MiB unsigned suffix and a
malformed key file. The judge uses the Python standard library.

To regenerate the mail fixtures, install dkimpy 1.1.8, PyNaCl and
cryptography in a disposable Python environment and mailauth 8.2.3 for
Node. Put the RFC Editor plain texts [6376](https://www.rfc-editor.org/rfc/rfc6376.txt)
and [8463](https://www.rfc-editor.org/rfc/rfc8463.txt) in a folder named
by RFC_DIR, using their numbers as filenames. In a scratch copy run

    python3 tests/mail/prepare.py "$RFC_DIR"

This replaces cases.json with new signatures and public data. The
signing keys are generated in memory. The two oracles receive local TXT
answers. The assertions allow dkimpy's extra From refusal. The oracles
accept both RFC 8463 signatures. Our RSA floor refuses its 1024-bit key.
For RFC 6376 A.2 and A.3, the printed simple body's digest differs from
bh. The filters refuse to certify that mail even without our key policy.

For [Wycheproof](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1)
use the 24 rsa_signature_*.json files at that revision. Run

    python3 tests/wycheproof/prepare.py "$VECTORS_DIR"

This verifies the input checksums and writes ignored vectors.txt for
`//tests/wycheproof`. The harness checks the complete encoding for all
6202 cases. For SHA-256 in the configured key range it also checks the
message against the RSA package, 776 cases. Missing AlgorithmIdentifier
NULL is refused for all 24 cases labeled acceptable. The remaining hash
algorithms exercise the imported primitive with a digest supplied by
Python. They are unavailable as DKIM algorithms.

The night builder can rerun the ten separate mutations in a disposable
directory. From the repository root run

    python3 tests/mutate.py "$NIGHT_DIR" "$SCRATCH/new-run"

Use a fresh destination. The harness changes one file in a copy per
run. It requires the expected failing function or mail case. Rebuild the
clean checkout after the mutations to replace the builder's scratch copy.
