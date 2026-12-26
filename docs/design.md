# What did the domain sign?

Build. In a generated RSA mail with h=from:subject and l=7, dkimpy 1.1.8
and mailauth 8.2.3 accepted an extra Subject above the original and a
five-byte suffix. An extra From failed in dkimpy and passed in mailauth.
Mailauth gave the selected text and 7 of 12 bytes. Identical copies need
positions. OpenDKIM exposes signed strings and lengths. go-msgauth rejects
l= and gives names. Rust mail-auth (MIT OR Apache-2.0) tracks occurrences
internally and can refuse l=. PraxisGrove/rattle-smtp has relaxed Ed25519
verification returning a boolean. Give the caller a partition for each
signature and a view derived from the same bytes used to verify.

## Definitions and intended theorem

Work in octets. A field includes its folded lines. Number fields from zero
in wire order. RFC 6376 sections 3.2, 3.5 and 3.6 use semicolon-separated
name=value pairs with optional terminal semicolon. A name starts with an
ASCII letter then letters, digits or underscore. Values use visible ASCII
except semicolon, with folding whitespace. Trim outer whitespace. Names
are case sensitive. Reject repeats including unknown tags. Keep unknown
tags in the signed input. Require v=1 and a,b,bh,d,h,s.
A key record with a version must begin with v=DKIM1.

* Sections 3.4.1-2. Simple preserves a field. Relaxed lowercases its name,
  unfolds by deleting CRLF, reduces space/tab runs to a space and trims
  around the colon and at the value end. Terminate with CRLF.
* Sections 3.4.3-5. Simple preserves lines. Relaxed removes final space
  and tab runs on each line and reduces other runs to a space. Both drop
  trailing empty lines and end retained lines in CRLF. Empty simple gives
  CRLF. Empty relaxed gives zero bytes. Let B be this result. C is its
  prefix of l= bytes or all B by default. Reject l greater than |B|.
* Sections 3.7 and 5.4.2. For each h= name consume the bottom unused
  matching field excluding this signature. Absence contributes no bytes.
  Require an actual From. Concatenate in selection order. Append the
  current signature with the b= value and adjacent whitespace deleted
  before canonicalization, omitting its final CRLF. Call this H.

Pass implies SHA256(C) = decoded bh and a valid signature of the supplied
key over H. RFC 8463 signs SHA256(H) with Ed25519. Use ratchet and passhash.
For RSA use gersh/hognose (Apache-2.0) with the complete SHA-256 DigestInfo.
RFC 8017 sections 8.2 and 9.2 require k signature bytes, s < n and
I2OSP(s^e mod n,k) = 00 01 FF...FF 00 DigestInfo, with at least eight FF.
Enforce odd n, odd 3 <= e < n, 2048..4096 bits for n and no SHA-1.
This membership policy exceeds RFC 8301's 1024-bit floor.

The view exposes selected canonical fields and C. Report all other field
indices and names, this signature separately, and the remaining canonical
range [|C|,|B|). These offsets cannot slice the wire body. No claim about
discarded whitespace, MIME rendering or author identity. Caller provides
TXT by selector and domain, and receipt time. Require t <= now <= x where
present and t < x together. No DNS, ARC, SPF or DMARC. A later alignment
check compares passing d= with a separately validated unique author domain.
