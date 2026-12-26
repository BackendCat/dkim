# What dkim promises

The rows are about version 0.4.0. *Proof*: AnTT checked the theorem that is named, for every input. [proof.md](proof.md) says what the
theorems say. Tests are in `tests/`; `cases.json` holds 218 mails by name, and `check.py` works out from the mail alone what may be said of each.

The signature proofs have the form "if a signature holds, then ...". A program that refuses everything would keep them all. That good mail is taken is
a row of its own, held by tests.

## From a message to exit status

| Step in check mode | How we know |
|---|---|
| Supply bytes, time and trustworthy key records. | caller and system trusted |
| Frame the mail, choose records and pass fields to the checks. | tested |
| Check a signature, signed fields, coverage, strength and From alignment. | proved for the inputs of the functions below |
| Turn the view or failure into one finding. Supply the normalized domains. | tested |
| Compare the domains, choose the word and update the best status. | proved by [consider](../cli/decision/src/lib.rt) |
| Start at 1, visit every result, print, handle write failures and exit. | tested, with system calls trusted |

A finding counts exactly if the requested domain is empty (no `--by`)
or equals the supplied signing domain byte for byte. A failure without
a domain supplies an empty one. The word describes the current
signature even if it does not count.
A counted result competes with the previous status in this order, best
first. WHOLE gives 0, WEAK or NEAR 4, PART 3, OTHER or UNCLEAR 6, a
missing key 5 and other failures 1. Both kinds of failure say FAILS.
A step introduces 0 exactly when a counted signature holds, covers
the whole, has the same domain and is strong. A wrong input domain
or an incorrect starting status can still produce a false yes.

In 0.3.1 the last valid `--by` or `--time` wins. In 0.3.2, repeating
either option with a different value gives status 2 before any file is read.
Times are compared as Unix seconds.
Domains are compared after removing one final dot and folding ASCII case.
`--names` only lists names and rejects `--by`, `--time` and `--show`.
[Command tests](../tests/mail/check.py) cover these choices. The proof
starts after them.

## Promises

**Trust what is shown**

| Promise | Held by | Where |
|---|---|---|
| The fields and the body in a view are what the key verified: chosen and brought into their canonical form by RFC 6376, sections 3.4, 3.7 and 5.4.2 | proof; that the definitions are those of the RFC, by reading and by tests | `rsa_view`, `ed_view` in `evidence/src/lib.rt` |
| The view is of this mail, and the key is the one in the record that the caller gave | proof for the two functions; tests for the choice of the record | the same; `cases.json: wrong-owner, two-keys` |
| The domain and the selector in a view are those of the signature that was verified | proof, and tests for the comparison without regard to capitals | `Covers`; `bare-rsa` |
| A signature by an RSA key holds only with the full PKCS #1 v1.5 encoding, and with an odd modulus of 1024 to 4096 bits | proof; 6202 cases of Wycheproof; 10 or 11 wrong encodings each at 1024, 1536 and 2048 bits, judged by OpenSSL | `Valid` in `rsa/specs`; `cases.json: rsa-1024-tail` and others |
| An RSA key below 2048 bits is named as weak | proof for `rsa::weak`; tests for the word and the status | `rsa/src/lib.rt`; `rsa-2047-e65537` |
| No signature holds without a signed From field | proof | `Covers`; `no-from` |
| The address that is printed is the one in the only From field, and that field is signed | proof for the field, the reading and its one result; tests for broken headers and encoded words | [`Reading`, `Original`, `same_reading`](proof.md#a-matching-from); `two-signed, hidden-fold, word-angle` |
| "same domain" is said only if `d=` equals the domain of this address, and "above" or "below" only if one is the other with labels and a dot before it | proof for each relation; tests that the right one is asked and printed | `Fits`, `Below`; `above, below, end-of-a-label` |
| Status 0 needs whole coverage, a strong key and the same domain, all in one signature | proof per decision step, tests for the full command | `check.py: coverage`, `separate-signers`, `near-and-part`, `from_judges.py` |

**Notice what is missing**

| Promise | Held by | Where |
|---|---|---|
| Each field of the mail is in the view as signed, or named as not signed, or is the signature itself. A second Subject or From is a field of its own, also if both are equal | proof for `unsigned`; tests that the program prints each | `evidence::unsigned`; `subject, identical, from` |
| The view gives the covered and total byte counts after body canonicalization. A trailing empty line can leave both counts unchanged | proof; tests for the program | `Covers`; `tail` |
| `whole` requires that the body and each From, Sender, Reply-To, To, Cc, Subject and Date is covered | proof for `whole`; tests for the word and the status | `evidence::whole`, `check.py: coverage` |
| With two readable copies and working output, `--compare` reports changed field names and body offsets on standard error. Only the received copy determines the verdict. | tests | `tests/mail/compare.py`, `check.py: copies` |
| With one `--by DOMAIN`, a signature by somebody else never counts | proof for the comparison, tests for the command | `check.py: files` |
| `header-changed` means the body hash matched but the signed fields failed to verify with this key. The key itself may have changed | tests. No proof covers the reasons | `changed-body, changed-header, expired, not-yet, revoked, testing` |

**Good mail is taken**

| Promise | Held by | Where |
|---|---|---|
| The signature check is compared with dkimpy and mailauth independently of From alignment | tests on 30,000 made-up mails, most of them damaged at random | `judges.py`. Its `known` lists each kind of difference |
| The signed mails in the test suite of stalwart's mail-auth hold | tests: 6 mails, 8 signatures | `corpora.py` |
| Mails with LF, with keys in the form of `dig`, in several strings, and behind a CNAME are read | tests | `check.py: files` |
| The clocks of signer and receiver can differ by 300 seconds, as in OpenDKIM | proof that no more is given; tests that this much is | `current` in `syntax/specs`; `early, late` |

**Survive a hostile mail**

| Promise | Held by | Where |
|---|---|---|
| The checking code doesn't panic or loop for ever, short of too little memory | proof for `syntax`, `wire`, `rsa` and `evidence`; tests for `src/` and `cli/` | `#![total]` |
| A mail of at most 100 MB ends in seconds: 12 s and 290 MB for 99 MB with 1,000 signatures, on a laptop. `--show` can take more memory, up to four times the signed text | tests | `hostile.py` |
| Mail over 200,000 header lines is rejected. Other limits affect individual signatures (99 semicolons per signature or key record including any final one, 10 million `h=` names times fields, 20 full checks). Earlier results count | tests | `hostile.py` |
| A line rejected by `records()` gives 2. Bad TXT can give `FAILS`. A signature holds only with the key in the record | proof for the key, tests with 20,000 damaged records | `Encodes`, `records.py` |
| Text of the mail can't send commands to the terminal: all but printable ASCII is escaped | tests | `non-ascii` |
| A name for `dig` has only letters, digits, `-`, `_` and `.`, and there are at most 20 | tests | `check.py: names` |

## Together

| What has to hold | Held by | Where |
|---|---|---|
| Two signatures are never added up: a status speaks of one signature | proof for one update, tests with two | `separate-signers`, `mixed`, `rfc8463` |
| Status 5 needs a counted `no-key` and no counted signature that holds. Another signature can still give 0 | tests with an empty file, and once by hand with `dig` and no server | `check.py: files` |
| A verdict that can't be written is status 2, not 0 | tests | `check.py: files` |

## What we rely on

- **The person who gives the keys.** If DNS lied, or somebody changed the file, any signature can hold. `dig` on its own doesn't check DNSSEC.
- **The time that is given.** A wrong one makes a signature expire, or not.
- **SHA-256, RSA and Ed25519.** That nobody forges a signature without the key is an assumption. For RSA with 1024 bits it is a weak one.
- **Our reading of the RFCs**, in the `specs/` folders. The tests hold it against two other programs.
- **Rattle, AnTT, passhash and ratchet.** A hole there can make a proof worthless.

## What we do not promise

- **Who wrote it.** The domain answers for the mail, not the person before the `@`. The name beside the address is never judged: anybody can sign
  with a domain of their own and write a bank's name there. `--by` asks for the domain that you expect. No DMARC policy is looked at.
- **That `NEAR` is one owner.** Some hosts give names below theirs to anybody. See [the four answers](from.md#the-four-answers).
- **That the mail was meant for you, or is new.** A signed mail can be sent again to anybody. Look at To and Date.
- **That a key fetched today says something about an old mail.** `revoked` and `no-key` don't mean forged. A signature that holds with a key whose
  secret was published later proves nothing. Keep the record that you got with the mail.
- **What a mail program makes of the text.** The bytes of the body are signed, and an unsigned Content-Type can still change how they look.
  The program names it, without another status.
- **The mail byte for byte.** Relaxed signatures ignore folds, runs of spaces and empty lines at the end. The view shows the signed form.
- **That a refused mail is forged.** Mailing lists and some servers change mails.
- **Addresses outside ASCII (RFC 8616).** They are `UNCLEAR`. See [which From is clear](from.md#which-from-is-clear).

## Rebuilding a release

In a source checkout on Linux x86-64 with Bazelisk as bazel, Git, curl, zstd, GNU tar, gzip and a C toolchain, `tools/rebuild.sh vX.Y.Z` fetches the tag, checks the pinned Rattle compiler package, builds the program and compares the whole archive byte for byte with the download.

Allow about half an hour and 9 GB free in `TMPDIR` for a rebuild. This estimate comes from one DKIM rebuild.

## Using another release

The [caller](first-use.md) pins v0.4.0. Within 0.x, public types, error cases
and proof imports may change between minor releases. Rebuild the caller
and its proofs before upgrading. Check any file compatibility promises
separately.
