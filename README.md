# dkim

Checks the DKIM signatures of a mail and says what they do **not** cover, in [Rattle](https://github.com/anthropics/rattle): a terminal program and a library.<br>
A signature can hold although somebody added to the mail. Then the usual answer "pass" is true and still misleads.

[![proved build](https://github.com/BackendCat/dkim/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/dkim/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview.

## Example

A shop signed this mail, up to "as always". Somebody else added the first line and the last two. The key of the shop still fits.

```text
Subject: Your invoice 1042 - NEW ACCOUNT
From: Shop <billing@shop.example>
To: ann@home.example
Subject: Your invoice 1042

thank you for your order. Please pay 120.00 to account
11-22-33, as always.

PLEASE NOTE: our account is now 99-88-77. Do not use
the old one.
```

```text
$ dkim-check keys invoice.eml
PART field 1: signed by shop.example (key mail, RSA 2048 bits)
  NOT SIGNED: subject (0), added beside a signed one
  NOT SIGNED: the last 70 of 161 bytes of the body. Anybody can have added them
  signed: from (2), to (3), subject (4), date (5), message-id (6)
Compare 'signed by' with the address in From: anybody can sign with their own domain
```

dkimpy 1.1.8 says `True` for it, and mailauth 8.2.3 says `pass`, with the number of signed bytes beside it. The mail is [in the repository](examples/invoice.eml), a bit shortened above. The numbers count the fields of the mail from 0.

## Use

You need the mail as it arrived, with all its header fields: most mail programs have "Save as" or "Show original" for it. A copy that somebody forwarded to you won't do. The keys are in DNS, and `dig` fetches them:

```sh
dkim-check --names mail.eml | dig +noall +answer -f - > mail.keys
dkim-check mail.keys mail.eml
```

**Get the keys when the mail arrives, and keep `mail.keys` beside it.** Domains change and remove their keys, so a key fetched today can fail a real mail of last year: Gmail's key `20230601` was gone on 2026-12-26. Some domains also publish old secret keys, and then a mail that fits one proves nothing. Never fetch again over a file that you kept. If a signature has an end date, `--time SECONDS` says when the mail arrived.

In a script, say whose signature you want:

```sh
dkim-check --by shop.example mail.keys mail.eml > verdict.txt
```

| Status | Word | Meaning, for the best signature that counts |
|---|---|---|
| 0 | `WHOLE` | It covers the whole body and each From, Sender, Reply-To, To, Cc, Subject and Date. |
| 4 | `WEAK` | The same, but with an RSA key of 1024 to 2047 bits. Much real mail has one. |
| 3 | `PART` | It holds, but something that readers see is not signed. |
| 5 | `FAILS` | Nothing holds, and a key is missing. Nothing is known then. |
| 1 | `FAILS`, `NONE`, `UNSIGNED`, `UNREADABLE` | Nothing holds. |
| 2 | | The call is wrong, or a file can't be read or written. |

`--show` prints the signed text, without what was added.

What you see for three normal mails, all in [examples](examples):

| Mail | Verdict |
|---|---|
| A newsletter, sent by a company for the shop | `WHOLE` twice: by the company and by the shop. |
| The same, forwarded by a server | `WHOLE` twice. The new Received field is listed as not signed. |
| Forwarded by a person | A new mail by that person. The first signature is gone, and what they quote is their word. |
| A post to a mailing list that adds a footer | `FAILS` for the author, since the text was changed, and `WHOLE` for the list. |

**A signature is by a domain, not by a person.** For "this mail is really from them", the domain also has to fit the address in From, which is what DMARC checks, and nothing here does DMARC, SPF or ARC.

## The library

From [examples/signed_text](examples/signed_text/src/main.rs), which prints a mail only as far as a domain signed it:

<!-- example: examples/signed_text/src/main.rs 6-27 -->
```rust
/// The signed body, if `domain` signed all that a reader sees.
fn signed_text(mail: &[u8], keys: &str, domain: &str, now: u64) -> Result<Vec<u8>, String> {
    let records = dkim::records(keys).map_err(|line| format!("line {} is no key record", line))?;
    let mut text = Err(format!("no signature by {}", domain));
    dkim::verify(&dkim::from_lf(mail), &records, now, |verdict| match verdict {
        Verdict::Holds(view) if view.domain() == domain && text.is_err() => {
            text = if !view.whole() {
                Err("a part that readers see is not signed".to_string())
            } else if view.weak() {
                Err("the key is weak".to_string())
            } else {
                Ok(view.body().to_vec())
            };
        }
        Verdict::Fails(failure) if failure.domain.as_deref() == Some(domain) && text.is_err() => {
            text = Err(failure.reason.to_string());
        }
        _ => {}
    })
    .map_err(|why| why.to_string())?;
    text
}
```

`Verdict::Holds` has a `View`: `fields()` and `body()` are the text that was verified, `unsigned(i)` tells for each field of the mail whether it was left out. Show people this text, not the mail. It is in the canonical form of RFC 6376: runs of spaces and empty lines at the end can be gone.

`now` is the time of arrival. The library never asks a clock or the network.

## Install

You need x86-64 Linux.

```sh
curl -LO https://github.com/BackendCat/dkim/releases/download/v0.1.0/dkim-check-0.1.0-linux-x86_64.tar.gz
curl -LO https://github.com/BackendCat/dkim/releases/download/v0.1.0/dkim-check-0.1.0-linux-x86_64.tar.gz.sha256
sha256sum -c dkim-check-0.1.0-linux-x86_64.tar.gz.sha256 && tar -xf dkim-check-0.1.0-linux-x86_64.tar.gz
```

Whether GitHub built it from this repository: `gh attestation verify dkim-check-0.1.0-linux-x86_64.tar.gz --repo BackendCat/dkim`.

Or build and prove it: get [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` in `.cache/upstream`, which [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has built. Then `bazel build //cli:dkim-check` makes `bazel-bin/cli/dkim-check`.

For the library, copy `.bazelversion` and `.bazelrc` from here, put `"@dkim//:dkim"` in your `deps`, and add this to your `MODULE.bazel`:

```starlark
bazel_dep(name = "dkim")
git_override(
    module_name = "dkim",
    remote = "https://github.com/BackendCat/dkim.git",
    tag = "v0.1.0",
)

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.2.1",
)

bazel_dep(name = "ratchet")
git_override(
    module_name = "ratchet",
    remote = "https://github.com/BackendCat/ratchet.git",
    tag = "v0.3.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "/path/to/rattle/rattle",  # the rattle/ folder in the checkout
)
```

## Guarantees

In a build with proofs, AnTT checks that for every mail, key record and time:

- **What a view shows was signed.** Its fields and its body are what the key of the record verified, taken from this mail by the rules of RFC 6376.
- **Nothing is left out in silence.** `unsigned` is true for exactly the fields that are not signed, and the length of the whole body is right.
- **`whole` is true only if** the whole body and each field that readers see are covered.

These say what is true *if* a signature holds. That a good signature does hold is tested: 30,000 made-up mails, most of them damaged, against dkimpy and mailauth. The choice of the record, the reasons for a refusal and the terminal program are tested, not proved. [Each promise and what holds it](docs/guarantees.md).

## Limits

- **SHA-1 is refused,** as RFC 8301 has demanded since 2018, so older mail often fails.
- **Broken mails** are refused as a whole: a header line that isn't a field, or line ends of two kinds. A file with only LF is read.
- **At most** 100 MB, 200,000 lines of header, 100 tags and 20 signatures that are checked in full. Such a mail took 12 seconds and 290 MB.
- **An unsigned Content-Type** doesn't change the status, since many senders don't sign it. It gets its own line.

**What else is there?** In Thunderbird take [DKIM Verifier](https://github.com/lieser/dkim_verifier), which warns of unsigned parts where you read. On a mail server take [OpenDKIM](https://github.com/trusteddomainproject/OpenDKIM), or [mailauth](https://github.com/postalsys/mailauth) and [mail-auth](https://github.com/stalwartlabs/mail-auth), which also do SPF, DMARC and ARC.

## Documentation

- [What it promises, and what it doesn't](docs/guarantees.md)
- [What changed](CHANGELOG.md)
- [How to report a hole](SECURITY.md)
- [How to build, prove and test](CONTRIBUTING.md)

## License

MIT, see [LICENSE](LICENSE). The RSA arithmetic is from [hognose](https://github.com/gersh/hognose), under Apache-2.0: see [its origin](third_party/hognose/ORIGIN.md).
