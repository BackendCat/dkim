# What the checker establishes

Start at [rsa_view and ed_view](../evidence/src/lib.rt) and read
[Covers](../evidence/specs/Lib.antt). Both functions are total. Each
theorem is an implication from a returned view. It does not assert
that every acceptable mail produces a view.

Given mail octets, a field index, receipt time, a TXT record and decoded
key material, a returned view has these properties.

1. [message](../syntax/specs/Lib.antt) splits the mail into fields and a
   body. The index identifies a DKIM-Signature. Its tag list parses with
   distinct case-sensitive names. The theorem binds v, a, h, c, l, b,
   bh, d and s to the parsed values. It checks the t and x window. A
   missing c gives simple/simple. A missing l gives the entire canonical
   body. The decimal and Base64 decoders are explicit octet folds.
2. [Picks](../wire/specs/Lib.antt) starts with names in wire order.
   The active slot is empty. For each requested name a miss requires
   absence. A hit requires equality at i and no match after i. It emits
   the pair of i and the canonical field, then empties that slot.
   The selected list includes an actual From. The erased signature
   retains the original tag spelling, unknown tags, separators and
   whitespace outside the b value, before header canonicalization.
3. Let B be the canonical body and n the requested length or its default.
   The view contains |B| and exactly take(n, B), with n <= |B|. SHA-256
   of this prefix equals the decoded bh. The unsigned body interval is
   [n, |B|). A separate total function, unsigned, computes the complement
   of selected membership in the supplied field range, excluding the
   active signature. The public view supplies the length of the returned
   name list to this predicate.
4. H concatenates the selected fields each followed by CRLF and the
   erased signature field without its terminal CRLF. The signature is
   the decoded b from that same field. Both key checks bind k and p
   in the supplied TXT. Ed25519 checks ratchet's strict Accepts predicate
   on SHA-256(H) using the decoded public key.
5. For RSA, [Allowed and Encodes](../rsa/specs/Lib.antt) bind the
   unsigned integers to a full DER RSAPublicKey or SubjectPublicKeyInfo.
   The modulus and exponent satisfy the profile. With k modulus octets,
   [Verifies](../third_party/hognose/specs/Rsa.antt) requires k signature
   octets, s < n and equality of the complete k-byte public operation
   with 00 01, at least eight FF bytes, 00 and the SHA-256 DigestInfo
   including its NULL. See [RFC 8017 sections 8.2 and 9.2](https://www.rfc-editor.org/rfc/rfc8017).

## Boundary

The AnTT definitions are the specification. Comparing them to the RFC
is a human review. Exactness of the framing, tag, canonicalization and
decoding folds means equality with those definitions. The selection,
parameter extraction, RSA and combined acceptance claims are one-way.

The public Rust-dialect wrapper constructs a private View from the
returned tuple. Its dispatch, copy into View, DNS answer selection,
domain syntax, i, q, z and record policy including version, service,
hash and flags have tests but no end-to-end functional proof. The DER
reader can cause a refusal. Its output must pass the proved re-encoding
check to obtain a view. Output formatting and exit codes are tested.
DNS provenance, time accuracy, hash security, key ownership and human
interpretation are outside these contracts.
