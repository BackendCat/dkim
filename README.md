# DKIM coverage

A mail filter or archive can inspect what a domain signed. Each signature
gets its own result. A passing view contains canonical bytes. Treat the
rest of the mail as separate input.

## Command

Build the target `//cli:dkim-check`. Supply a file of joined TXT values
and a receipt time in Unix seconds. Use one DNS owner, one tab and the
record text per line. For example, this is the shape of a revoked key.

    test._domainkey.example.org	v=DKIM1; k=rsa; p=

Read the message from stdin in network form, with CRLF line endings.

    dkim-check records 1798253000 < message.eml
    dkim-check records 1798253000 --show < message.eml

Here a signature covers the bottom Subject and seven canonical body bytes.

    pass #1 d=example.org s=test a=rsa-sha256 body=7/12 unsigned-body=[7,12) testing=false
    signature #1 b=excluded
    signed #2 from
    signed #3 subject
    unsigned #0 subject

Indices start at zero in wire order. A field includes all continuations.
Signed lines follow h order. The active signature is separate. Its b value
is excluded. `--show` adds the canonical fields, erased signature field
and covered prefix. Backslash is doubled. Bytes outside printable ASCII
use \xHH escapes. A signed z copy is diagnostic text in the signature.
It gives no coverage to a field in the message.

Exit 0 means a signature verified, 1 means none verified, and 2 means
usage or I/O trouble. Read each result. A test key has `testing=true`.
Treat it like unsigned mail for authentication. Never combine two views
or treat an exit code as a decision about the entire message.

## Library

Use `dkim::verify(mail, records, now, emit)`. Records are pairs of strings
for DNS owner and joined TXT. The caller chooses trusted answers and the
time. No DNS request or clock read occurs. Missing or ambiguous records
fail. The function emits a `Verdict` per signature and returns their count
or a message syntax error. A failed signature carries an index and reason.

On `Verdict::Pass(view)`, render `view.fields()` and `view.body()`.
`view.signed_signature()` supplies the erased signature field. Field data
omit their terminal CRLF. The header hash uses one CRLF after each selected
field and none after the erased signature. `view.names()` gives names for
all positions and `view.unsigned(i)` identifies every omitted field.
The unsigned body range runs from `view.body().len()` to
`view.canonical_length()`. Never apply these offsets to the input mail.

Relaxed whitespace, trailing empty lines and folds can disappear. Even
a complete canonical body does not certify the original spelling or MIME
interpretation. A prefix can stop inside a character or CRLF. Escape it as
bytes. Check for a unique valid author before comparing that author's
domain with `view.domain()` in a separate DMARC alignment step.

## Scope

* [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) simple and relaxed
  headers and bodies. An actual From must be selected. Extra fields are
  reported, including a second From. The parser expects CRLF. It is
  not a full RFC 5322 address or MIME validator.
* [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463) Ed25519-SHA256
  using ratchet's strict verification. RSA-SHA256 uses passhash and an
  [Apache-2.0 excerpt from hognose](third_party/hognose/ORIGIN.md).
  RSA policy accepts 2048 through 4096 bits and odd 3 <= e < n.
  [RFC 8301 section 3.2](https://www.rfc-editor.org/rfc/rfc8301#section-3.2)
  also requires support for 1024-bit keys. This profile refuses them.
  No SHA-1. The clock policy allows no skew. It accepts equality with x.
* Bound work at the caller. The command buffers stdin. Frame scanning
  repeats per candidate. Many tags or repeated header searches can cost
  quadratic work. Reject an over-budget message as a unit.
* See [design](docs/design.md), [proof scope](docs/proof.md) and
  [test instructions](tests/README.md). No ARC, SPF or DMARC evaluation.
