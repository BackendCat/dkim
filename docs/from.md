# Which domain signed this From?

## The acceptance rule

For a verification call, status 0 needs one signature that meets every
condition below. Never combine the coverage of one signature with the
domain of another.

1. The signature holds with the supplied record and time. The key is
   Ed25519 or RSA with at least 2048 bits. If given, `--by` must name
   this signer. It does not relax any check.
2. The signature covers the entire canonical body and every occurrence
   of From, Sender, Reply-To, To, Cc, Subject and Date. Fields such as
   Content-Type can still be unsigned. See [the limits](guarantees.md).
3. Exactly one field in the entire header is From. Its position occurs
   exactly once among the signed fields. The original field and the
   canonical bytes shown by `--show` must give the same mailbox below.
4. The domain in that mailbox equals the signed `d=` domain, letter for
   letter after folding ASCII capitals to lower case. Apply the same
   domain grammar to both. Ignore neither a label nor a trailing dot.
   The selector, `i=`, Sender, Return-Path and the display name have no
   vote.

A person can check this with `dkim-check --show KEYS MAIL`. Match the
number on the From line to the text of that field in the same block.
The mailbox line preserves the local part and prints the domain in lower
case. The header numbers start at zero.

### One reading

This is a subset of [RFC 5322 sections 3.4 and 3.6.2](https://www.rfc-editor.org/rfc/rfc5322#section-3.4).
Valid mail outside it can lose status 0. No recovery from a partial parse.

- Read the header with the existing message parser. In any field, refuse
  space or tab in the name, ASCII controls other than folding or tab in
  the value, and DEL. Refuse a continuation consisting of whitespace or
  starting after indentation with `From`, optional whitespace and a colon,
  ignoring ASCII case. This applies even to unsigned fields.
- In each form of the From field allow up to 998 bytes, including its
  name, colon and internal folds, excluding the terminating CRLF. The
  name is exactly `From` ignoring case. Require a single colon.
  Trim outer whitespace from the value. Whitespace means space, tab
  and folds supplied by the message parser.
- Take a bare mailbox, or a mailbox enclosed in one pair of angle
  brackets, with nothing after it. Before the brackets allow an optional
  display name. Trim it and allow ASCII letters, digits, underscore,
  hyphen and whitespace. One pair of double quotes can enclose that
  same alphabet. No escapes, encoded words, comments or address in
  the name. Never decode text to look for another mailbox.
- Require one `@`, with no whitespace in the mailbox. On the left allow
  1 to 64 bytes of nonempty atoms separated by single dots. An atom
  contains ASCII letters, digits, underscore, plus or hyphen. No quoted
  local part, groups, source routes, lists or missing domain.
- On the right require 2 or more labels separated by single dots, up to
  253 bytes altogether. Each label has 1 to 63 ASCII letters, digits or
  hyphens. A hyphen cannot start or end it. No final dot, address literal
  or empty label. A dot at the end of the user's `--by` argument is
  accepted as DNS notation. That option never rewrites the mail.

Examples with `d=shop.example` and complete strong coverage

| From value | Result |
|---|---|
| `"Order Desk" <News+1@SHOP.EXAMPLE>` | WHOLE |
| `news@store.shop.example` | OTHER |
| `"a@bank.example" <news@shop.example>` | UNCLEAR |
| `news@shop.example (Sales)` | UNCLEAR |
| `a@shop.example, b@shop.example` | UNCLEAR |
| `news@shop.example.` | UNCLEAR |

An unsigned extra From also breaks coverage and gives PART. A missing
signed From cannot yield a holding signature. Malformed framing can
make the whole message unreadable.

### Letters

Compare an ASCII `xn--` label literally, after case folding. This tests
neither its Punycode validity nor its registration. For instance,
`xn--bcher-kva.example` matches the same ASCII spelling. The corresponding
`b` + U+00FC + `cher.example` is outside the grammar. There is no IDNA
conversion, Unicode normalization or [RFC 8616](https://www.rfc-editor.org/rfc/rfc8616)
internationalized address support.

For a single rejected signed From of up to 998 bytes in valid UTF-8,
the program reports up to 16 non-ASCII code points. It names some
common characters. U+0430 CYRILLIC SMALL LETTER A can resemble U+0061
LATIN SMALL LETTER A. U+03BF GREEK SMALL LETTER OMICRON can resemble
U+006F LATIN SMALL LETTER O. U+202E RIGHT-TO-LEFT OVERRIDE changes
display order. The program assigns no risk score. Even ASCII `1` and
`l` can look alike. Pin the domain you expect.

## Where readers disagreed

These are observations in the cited studies at the time of measurement.
They are not predictions for current versions or results of live delivery.
The local cases use made-up messages.

| Input | Reported behaviour | Regression |
|---|---|---|
| Two From fields | Outlook and Mail.ru showed the upper field. iCloud and Yandex showed the lower one. QQ Mail and Coremail showed both in some cases. [Shen et al., figures 7-9 and section 6.1](https://www.usenix.org/system/files/sec21summer_shen-kaiwen.pdf) | `two-signed`, `twice-same`, `from` |
| Two From fields | Windows Mail and iCloud web showed the lower field. macOS Mail showed both. [Chen et al., figure 5](https://www.usenix.org/sites/default/files/composition-kills.pdf#page=5) | `two-signed`, `hidden-fold`, `spaced-name` |
| Several mailboxes | Tutanota web showed the last while its server used the leading address. iCloud web showed none. Gmail and Mail.ru servers rejected the message. [Chen et al., figure 7](https://www.usenix.org/sites/default/files/composition-kills.pdf#page=6) | `two-mailboxes`, `two-domains`, `null-member` |
| Missing From | Gmail web could show Resent-From. Some clients used Sender. [Chen et al., figure 6](https://www.usenix.org/sites/default/files/composition-kills.pdf#page=5) | `missing-from`, `no-from` |

The espoofer research by Chen et al. and the Weak Links paper by Shen
et al. also motivate `encoded-address`, `display-address`, `route`,
`comment-inside`, `nul-byte` and `invisible`. The reader refuses these
forms even if a particular client would make an unambiguous choice.
The proof concerns [the specified reading](proof.md), with no theorem
about arbitrary client software.

## What an offline verifier can infer

**Strict alignment** compares the two domains directly. The program
always requires this for success. It needs no extra DNS record for that
comparison. DMARC uses `adkim=s` to request strict DKIM alignment.
Its default is relaxed. A domain match here says nothing about which
policy the domain published, SPF or the receiver's delivery decision.

**Relaxed alignment** compares Organizational Domains. It can accept a
subdomain. It is unrelated to DKIM's relaxed whitespace rules.
This verifier never infers a common organization from a shared suffix.
Two customers such as `alice.host.example` and `bob.host.example` might
control separate keys. Mistaking them for one owner can approve another
customer's mail. Refusing a legitimate subdomain costs manual review.

- [RFC 7489 sections 3.1 and 3.2](https://www.rfc-editor.org/rfc/rfc7489#section-3.1)
  used a public suffix list. A historical comparison can be replayed
  against a specified [PSL snapshot](https://publicsuffix.org/list/).
  Record its source, date, digest and section choices. Include private
  hosting boundaries and apply wildcard and exception rules. Compare
  the public suffix plus the adjacent label on its left for each name.
  A suffix by itself has no such label. An old or incomplete list can
  miss a new tenant boundary. No age threshold guarantees completeness.
  Describe the result relative to the snapshot. Do not promote it to
  status 0. Policy selection would also need the applicable DMARC record.
- [RFC 9989 section 4.10](https://www.rfc-editor.org/rfc/rfc9989#section-4.10)
  (DMARCbis, May 2026) supersedes RFC 7489. Policy discovery and
  organizational boundaries are distinct. A policy at the exact author
  domain can settle policy discovery and still leave the boundary open.
  With no applicable policy DMARC does not apply.
- For relaxed alignment walk from the author domain and each relevant
  signer as needed. Query `_dmarc` at the full name, then its ancestors,
  keeping at most seven rightmost labels for the next step. At most
  eight queries per walk. Discard wrong versions and discard competing
  DMARC records at a name. Apply the RFC's validity and stopping rules.
  A valid `psd=n` identifies the organization. An ancestor with `psd=y`
  puts the boundary one label below it. Otherwise use the valid record
  with the fewest labels, falling back to the starting domain if no
  boundary was found. See [section 4.10.2](https://www.rfc-editor.org/rfc/rfc9989#section-4.10.2).
- Offline replay would need a trusted capture at receipt of the relevant
  TXT record sets including aliases, negative answers (NODATA or NXDOMAIN),
  TTLs, query times and validation status. Keep transient errors distinct
  from absence. Missing, expired at evaluation time or conflicting evidence
  should leave the offline answer unknown. A single TXT line beside the
  DKIM keys generally cannot establish both boundaries. This program
  accepts no DMARC data and performs no DNS walk.

For receiver policy, see [mailauth](https://github.com/postalsys/mailauth),
[authheaders](https://github.com/ValiMail/authentication-headers) and
[OpenDMARC](https://github.com/trusteddomainproject/OpenDMARC).
Their address handling differs. [The comparison runner](../tests/mail/from_judges.py)
sets strict alignment with local records.
