# What dkim promises

The rows are about version 0.2.0-dev. *Proof*: AnTT checked the theorem that is named, for every input. [proof.md](proof.md) says what the
theorems say. Tests are in `tests/`; `cases.json` holds 195 mails by name, and `check.py` works out from the mail alone what may be said of each.

Every proof has the form "if a signature holds, then ...". A program that refuses everything would keep them all. That good mail is taken is
a row of its own, held by tests.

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
| A reported address belongs to the unique signed From and the reported match uses that signature's d= | proof for both forms, tests for framing and display | [Reading, Original, Fits and same_reading](proof.md#a-matching-from) |
| Status 0 needs full coverage, a strong key and an exact [From match](from.md) in one signature | tests for the conjunction and exit status | `check.py`, `from_judges.py`, `readme.py` |

**Notice what is missing**

| Promise | Held by | Where |
|---|---|---|
| Each field of the mail is in the view as signed, or named as not signed, or is the signature itself. A second Subject or From is a field of its own, also if both are equal | proof for `unsigned`; tests that the program prints each | `evidence::unsigned`; `subject, identical, from` |
| If bytes were added behind `l=`, the length of the whole body says so | proof; tests for the program | `Covers`; `tail` |
| `whole` requires that the body and each From, Sender, Reply-To, To, Cc, Subject and Date is covered | proof for `whole`; tests for the word and the status | `evidence::whole`, `check.py: coverage` |
| With `--by DOMAIN`, a signature by somebody else never counts | tests | `check.py: files` |
| A reason tells apart: the body was changed, a signed field was changed, expired, from the future, no key, key taken back, key only for tests | tests. No proof covers the reasons | `changed-body, changed-header, expired, not-yet, revoked, testing` |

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
| Over the limits (200,000 lines of header, 100 tags, names in `h=` times fields above 10 million, 20 signatures with their keys) the verdict is that nothing is known | tests | `hostile.py` |
| A damaged or hostile key record ends in a verdict, and no signature holds with another key | proof for the second half; tests with 20,000 damaged records | `Encodes`; `records.py` |
| Text of the mail can't send commands to the terminal: all but printable ASCII is escaped | tests | `non-ascii` |
| A name for `dig` has only letters, digits, `-`, `_` and `.`, and there are at most 20 | tests | `check.py: names` |

## Together

| What has to hold | Held by | Where |
|---|---|---|
| Two signatures are never added up: a status speaks of one signature | the code: each is judged alone; tests with two | `separate-signers`, `mixed`, `rfc8463` |
| A file of keys that lost lines, or a `dig` that found no server, never makes a signature hold. The status is then 5 | tests with an empty file, and once by hand with `dig` and no server | `check.py: files` |
| A verdict that can't be written is status 2, not 0 | tests | `check.py: files` |

## What we rely on

- **The person who gives the keys.** If DNS lied, or somebody changed the file, any signature can hold. `dig` on its own doesn't check DNSSEC.
- **The time that is given.** A wrong one makes a signature expire, or not.
- **SHA-256, RSA and Ed25519.** That nobody forges a signature without the key is an assumption. For RSA with 1024 bits it is a weak one.
- **Our reading of the RFCs**, in the `specs/` folders. The tests hold it against two other programs.
- **Rattle, AnTT, passhash and ratchet.** A hole there can make a proof worthless.

## What we do not promise

- **Who used the signing domain.** Status 0 compares the signed From domain.
  It cannot authenticate the local account or display name. Someone can sign
  with their own domain and put a bank's name beside their own address.
  Use `--by` to require an expected domain. There is no DMARC policy evaluation.
- **That the mail was meant for you, or is new.** A signed mail can be sent again to anybody. Look at To and Date.
- **That a key fetched today says something about an old mail.** `revoked` and `no-key` don't mean forged. A signature that holds with a key whose
  secret was published later proves nothing. Keep the record that you got with the mail.
- **What a mail program makes of the text.** The bytes of the body are signed, and an unsigned Content-Type can still change how they look.
  The program names it, without another status.
- **The mail byte for byte.** Relaxed signatures ignore folds, runs of spaces and empty lines at the end. The view shows the signed form.
- **That a refused mail is forged.** Mailing lists and some servers change mails.
- **Internationalised names (RFC 8616)** in Unicode. See [the ASCII rule](from.md#letters).
