# dkim

A valid DKIM signature can leave header fields or the end of a message unsigned.<br>
Mail administrators can use `dkim-check` to check the original message offline against DNS records saved on arrival.

Even `WHOLE` only ties the signed text to a domain. It cannot identify a person or confirm a payment instruction.
Old mail can be replayed. An unsigned Content-Type can change what you see.

The [Rattle](https://github.com/anthropics/rattle) library proves which text was signed and counts unsigned bytes after DKIM normalization. See the [library example](docs/first-use.md) and [upgrade notes](docs/guarantees.md#using-another-release).

[![proved build](https://github.com/BackendCat/dkim/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/dkim/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![Linux and macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview.

## Example

The [download](#install) includes a [sample invoice](examples/invoice.eml) and saved DNS records.
From its `examples` folder run the check offline. Here `PART` (exit 3) means the signature holds but leaves a second Subject and the last 70 bytes of the body unsigned.

<!-- output of the next script -->
```text
$ ../dkim-check keys invoice.eml
PART field 1: signed by shop.example (key mail, RSA 2048 bits)
  From (2): billing@shop.example - same domain
  NOT SIGNED: subject (0), added beside a signed one
  NOT SIGNED: the last 70 of 161 bytes of the body. Anybody can have added them
  signed: from (2), to (3), subject (4), date (5), message-id (6)
```

**Hold the payment.** The shop signed 11-22-33. The extra Subject and the request to pay 99-88-77 are unsigned.
Confirm the change through a known contact.

Run `../dkim-check --show keys invoice.eml` to see the signed lines (`|`).
The last two lines also identify the 70 unsigned bytes.
`\x0d\x0a` marks a line break.

```text
  | 11-22-33, as always.
  NOT SIGNED: \x0d\x0aPLEASE NOTE: our account is now 99-88-77. Do not use\x0d\x0athe old one.\x0d\x0a
```

dkimpy 1.1.8 says `True` for it, and mailauth 8.2.3 says `pass`, with the number of signed bytes beside it.

## Install

The proved build is for x86-64 Linux with AVX2.
[Mac, ARM Linux and older PCs](docs/portable.md) have optional `-unproved` downloads.
Unproved means this build lacks Rattle's compiler proof.
For these files set `file` as in [Download and check](docs/portable.md#download-and-check), then run
`gh attestation verify "$file" --repo BackendCat/dkim --source-ref refs/tags/v0.4.0 --signer-workflow BackendCat/dkim/.github/workflows/unproved.yml`.

### Proved build

For x86-64 Linux. The last line checks the mail from above and gives the same answer. Expect status 3 for the unsigned text.

<!-- script -->
```sh
curl -fLO "https://github.com/BackendCat/dkim/releases/download/v0.4.0/dkim-check-0.4.0-linux-x86_64.tar.gz{,.sha256}" &&
  sha256sum -c dkim-check-0.4.0-linux-x86_64.tar.gz.sha256 &&
  tar -xf dkim-check-0.4.0-linux-x86_64.tar.gz &&
  cd dkim-check-0.4.0-linux-x86_64/examples &&
  ../dkim-check keys invoice.eml
```
<!-- status 3 -->

`sudo install ../dkim-check /usr/local/bin/` puts it on your path. Whether GitHub built the archive from this repository: `gh attestation verify dkim-check-0.4.0-linux-x86_64.tar.gz --repo BackendCat/dkim`, in the folder where you began. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and prove it yourself.

## Use

You need the mail as it arrived, with all its header fields: most mail programs have "Save as" or "Show original" for it. Save it as `mail.eml` in a new folder. Use `dig` with a trusted DNS resolver.
In Bash with GNU ln, this checks the message only if the lookup succeeds and prints an answer. It keeps existing keys and leaves no new `mail.keys` if the lookup fails or prints nothing.

```sh
(
  set -o pipefail
  tmp=$(mktemp ./mail.keys.XXXXXXXX) || exit 1
  trap 'rm -f "$tmp"' EXIT
  dkim-check --names mail.eml | dig +noall +answer -f - > "$tmp" &&
    test -s "$tmp" &&
    ln -T "$tmp" mail.keys
) &&
dkim-check mail.keys mail.eml
```

`--names` only lists DNS names. Status 0 means it found names. It does not verify the message.
`dkim-check` rejects `--by`, `--time` and `--show` with `--names` (status 2). Use them in the check with the saved keys.

**Save `mail.keys` alongside the mail on arrival.** Domains can remove keys or publish old secret keys, allowing new signatures. The check uses the current time unless you specify a known arrival time with `--time SECONDS` (Unix time).

If forwarding broke a signature, compare the received copy with the one before forwarding.

```sh
dkim-check mail.keys received.eml --compare original.eml
```

Standard error names changed fields and the first differing body byte, counting from zero, in each DKIM form.
**Only received.eml is verified.** A difference may be in unsigned text.
[What the comparison includes](docs/forwarding.md#compare-two-copies).

Give the expected domain and check the exit status. Even signatures excluded by `--by` can print `WHOLE`.

In 0.3.1 the last valid `--by` or `--time` wins. In 0.3.2, conflicting values give status 2 before any file is read.
Repeats are allowed for the same domain (ignoring ASCII case and one final dot) or the same Unix second.
If your script relied on this, pass only the last value for each option.

Use a fresh filename each time. In Bash, `set -C` stops `>` from overwriting a regular file before the check.

```sh
set -C
dkim-check --by shop.example mail.keys mail.eml > verdict.txt
```

| Status | Word | Meaning, for the best signature that counts |
|---|---|---|
| 0 | `WHOLE` | It covers the whole body and each From, Sender, Reply-To, To, Cc, Subject and Date, and it is by the domain of the address in From. |
| 4 | `WEAK` | The same, but with an RSA key of 1024 to 2047 bits. Much real mail has one. |
| 4 | `NEAR` | It covers all of that, but is by a domain above or below: `mail.shop.example` for `shop.example`. Often one owner, not always. |
| 3 | `PART` | The signature holds but leaves part of the body or at least one of the fields listed under `WHOLE` unsigned. |
| 6 | `OTHER` | It covers all of that, but is by another domain, as for most mailing lists. |
| 6 | `UNCLEAR` | It covers all of that, but From has no single, plain address. |
| 5 | `FAILS` | Nothing holds, and a key is missing. Nothing is known then. |
| 1 | `FAILS`, `NONE`, `UNSIGNED`, `UNREADABLE` | Nothing holds. |
| 2 | | The call is wrong, or a file can't be read or written. |

Of the signatures that count, the first matching row in the table sets the status. No status means "forged". `--show` prints signed text and labels unsigned body endings up to 256 bytes. Encoded HTML stays encoded. The checker cannot match it to the screen.

**In 0.1.0, status 0 didn't look at From.** [What changed](CHANGELOG.md) says what to do with a script.

Forwarded mail can fail. A list footer can break the author's signature. The list signs under another domain (status 6). See [frequencies](docs/from.md#how-often-is-it-which) and [forwarding](docs/forwarding.md).

**A signature is by a domain, not by a person,** and the name beside the address is never judged: `"Your Bank" <x@evil.example>`, signed by `evil.example`, is `WHOLE`. Read the address that is printed. [How the two domains are compared](docs/from.md).

## The library

`dkim::verify` returns results through a callback. Each valid signature gets a `View` of signed text, unsigned fields and From alignment. [Example with dependencies](docs/library.md).

## Guarantees

In a build with proofs, AnTT checks that for every mail, key record and time:

- **What a view shows was signed.** Its fields and its body are what the key of the record verified, taken from this mail by the rules of RFC 6376.
- **Nothing is left out in silence.** `unsigned` is true for exactly the fields that are not signed, and the length of the whole body is right.
- **`whole` is true only if** the whole body and each field listed in the status table for `WHOLE` are covered.
- **The address is the signed one.** It stands in the only From field, and is compared with the domain that signed.

This is true *if* a signature holds. That a good one holds is tested, with 30,000 made-up mails against dkimpy and mailauth. Each step from a finding to a word and status is proved. Tests cover record selection, encoded names, reasons, the inputs to that step and passing the status to the caller. [Each promise and what holds it](docs/guarantees.md).

## Limits

- On one Linux builder a 50 MB message with one signature took 0.19 seconds and 97 MiB. The 0.2.0 command took 21 seconds to check 10,000 short messages in separate calls with local keys.
- **SHA-1 is refused,** as RFC 8301 has demanded since 2018, so older mail often fails.
- **Broken mails** are refused as a whole: a header line that isn't a field, or line ends of two kinds. A file with only LF is read.
- **At most** 100 MB, 200,000 lines of header, 100 tags and 20 signatures that are checked in full. Such a mail took 12 seconds and 290 MB.
- **An unsigned Content-Type** doesn't change the status, since many senders don't sign it. It gets its own line.

## Compared to

In Thunderbird take [DKIM Verifier](https://github.com/lieser/dkim_verifier), which warns of unsigned parts. On a mail server take [OpenDKIM](https://github.com/trusteddomainproject/OpenDKIM), or [mailauth](https://github.com/postalsys/mailauth) and [mail-auth](https://github.com/stalwartlabs/mail-auth), which also do SPF, DMARC and ARC.

## Documentation

- [Who signed, and whose address is in From](docs/from.md)
- [What it promises, and what it doesn't](docs/guarantees.md)
- [How to report a hole](SECURITY.md)
- [How to build, prove and test](CONTRIBUTING.md)

Did it find something, or miss something? [Tell us](https://github.com/BackendCat/dkim/issues)

## License

[MIT](LICENSE). The RSA arithmetic is from [hognose](https://github.com/gersh/hognose), under Apache-2.0: see [its origin](third_party/hognose/ORIGIN.md).

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
