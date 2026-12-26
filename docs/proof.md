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
3. The view has a prefix of n bytes of the canonical body, n being l or the whole length, and that whole length. SHA-256 of these bytes is bh.
4. The signed text is the chosen fields, each with CRLF, and the signature field with an empty b and without CRLF. The signature is b of the same field.
5. The key is p of the record. For RSA, `Encodes` ties modulus and exponent to the complete DER form, with or without the frame of a
   SubjectPublicKeyInfo. `Allowed` wants an odd modulus of 1024 to 4096 bits and an odd exponent from 3 to below the modulus. `Verifies` wants the
   whole encoding of [RFC 8017, section 9.2](https://www.rfc-editor.org/rfc/rfc8017#section-9.2), with its NULL. For Ed25519, `Accepts` is ratchet's strict rule.

Three more: `rsa::weak` is true exactly below 2048 bits. `evidence::unsigned` is true exactly for a field that is neither signed nor the signature.
If `evidence::whole` is true, the body is covered to its end, and so is each field with a name of `shown`.

## A matching From

Use the same verified tuple throughout. Its components 0, 4 and 5
are the selected numbered fields, the complete list of names and the
signed d= bytes. The earlier `Covers` theorem relates all three to
the mail and signature. For this tuple, `evidence::from_address` takes
the raw fields, proposed mail position i and signed slot k. A returned
address proves `Reading` and `Original` in [the specification](../evidence/specs/Lib.antt).

- The field at i is From. Every From in the complete list has position i.
- Slot k contains that position and the very bytes used in the view.
  Every signed slot for that position equals k.
- Applying `read_from` to those bytes returns this address. The code
  implements [the mailbox grammar](from.md#which-from-is-clear) by a series of exact
  equations. It consumes the entire field.
- `Original` requires a raw field at the same i. Reading it in simple
  form must give the same local part and lower case domain. Canonical
  whitespace removal cannot excuse an unsupported raw field.
- A true comparison proves `Fits`. The signed domain satisfies `host`
  and the address domain equals its ASCII lower case form.
- If `evidence::below` returns true, `Below` gives a possibly empty byte prefix, a dot and the parent name.
  The caller checks labels. Ownership is unknown.

[The same_reading lemma](../evidence/proofs/Lib.antt) says that two
readings of the same lists agree on i, k and the address. The proof
uses uniqueness of the two positions, then equality of the bytes at
the slot and the single result of the parser. Hence two different
readings under this rule cannot both exist. This is a soundness claim.
It does not assert completeness for RFC 5322 or what another parser
might display.

## The word and status in check mode

[grade](../cli/decision/specs/Lib.antt) assigns a word and a status to
a single finding. The word is a list of ASCII bytes. The comparison
counts the finding if and only if the supplied pin is empty or matches
the signing domain exactly. The CLI normalizes both names. If the finding
counts, `best` chooses between its status and the previous one. Otherwise
the status stays the same. [consider](../cli/decision/src/lib.rt) proves
both results and that zero comes only from an earlier zero or one
counted, whole, strong signature by the same domain.

## Where the proof ends

Tests cover these steps in `src/` and `cli/src/`.

- which record belongs to a signature, and the tags of the record besides k and p;
- the tags i, q and z, and the form of a domain;
- that a view is handed on as it came, with the right number of its field;
- passing the raw fields of this mail, the header framing checks, the look
  into encoded words, which of the two names `below` is asked about, and the
  conversion of the proved result to `View::author()`;
- the limits, the reasons, the inputs to each decision, printing and the process exit status.

A reader who agrees with the definitions in `evidence/specs`, `syntax/specs`, `wire/specs`, `rsa/specs` and `third_party/hognose/specs` needs none of the code beside them. For
example, if `lower` in `wire/specs` had the wrong letters, the proofs would hold all the same. The tests with other programs are there for this.
