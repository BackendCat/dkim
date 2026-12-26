# What the theorems say

Start at `rsa_view` and `ed_view` in [evidence/src/lib.rt](../evidence/src/lib.rt), and read `Covers` in
[evidence/specs/Lib.antt](../evidence/specs/Lib.antt). Each theorem says: if the function returns a view, then what follows is true. None says that
a good mail gets one, and none speaks of the reason for a refusal.

Given the bytes of a mail, the number of a field, a time, a TXT record and a key:

1. `message` splits the mail into fields and body. The field is a DKIM-Signature, and its tags are a list with distinct names. The tags v, a, h, c, l, b, bh,
   d and s have the values that were used. A missing c means simple/simple, and a missing l the whole body. The time fits t and x, with 300 seconds
   to spare at each end, and t is before x.
2. `Picks` goes through the names in h. Each takes the lowest field of that name that is still free, or there is none. The signature field itself is never
   taken. At least one From is.
3. The view has the first n bytes of the canonical body, n being l or the whole length, and that whole length. SHA-256 of these bytes is bh.
4. The signed text is the chosen fields, each with CRLF, and the signature field with an empty b and without CRLF. The signature is b of the same field.
5. The key is p of the record. For RSA, `Encodes` ties modulus and exponent to the complete DER form, with or without the frame of a
   SubjectPublicKeyInfo. `Allowed` wants an odd modulus of 1024 to 4096 bits and an odd exponent from 3 to below the modulus. `Verifies` wants the
   whole encoding of [RFC 8017, section 9.2](https://www.rfc-editor.org/rfc/rfc8017#section-9.2), with its NULL. For Ed25519, `Accepts` is ratchet's strict rule.

Three more: `rsa::weak` is true exactly below 2048 bits. `evidence::unsigned` is true exactly for a field that is neither signed nor the signature.
If `evidence::whole` is true, the body is covered to its end, and so is each field with a name of `shown`.

## Where the proof ends

`src/` and `cli/` have no theorems. There, tests hold:

- which record belongs to a signature, and the tags of the record besides k and p;
- the tags i, q and z, and the form of a domain;
- that a view is handed on as it came, with the right number of its field;
- the limits, the reasons, the words and the status.

A reader who agrees with the definitions in `evidence/specs`, `syntax/specs`, `wire/specs`, `rsa/specs` and `third_party/hognose/specs` needs none of the code beside them. For
example, if `lower` in `wire/specs` had the wrong letters, the proofs would hold all the same. The tests with other programs are there for this.
