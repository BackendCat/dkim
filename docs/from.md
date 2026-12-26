# Who signed, and whose address is in From

A signature names a domain in `d=`. The mail shows an address in From. `dkim-check` compares the two, and this page
says how.

## The four answers

| From | Signed by | Word | Status |
|---|---|---|---|
| `news@shop.example` | `shop.example` | `WHOLE`, or `WEAK` for an RSA key below 2048 bits | 0, or 4 |
| `news@shop.example` | `mail.shop.example`, a domain below it | `NEAR` | 4 |
| `news@mail.shop.example` | `shop.example`, a domain above it | `NEAR` | 4 |
| `news@a.shop.example` | `b.shop.example` | `OTHER` | 6 |
| `news@shop.example` | `bulkmail.example` | `OTHER` | 6 |
| no single address that every reader finds | any | `UNCLEAR` | 6 |

A valid signature that omits part of the normalized body or any of [seven fields](../README.md#use) gives `PART` (3).
Other visible fields can be unsigned even with `WHOLE`.

**`WHOLE` means the same domain, letter for letter,** with capitals and small letters equal. An `xn--` name is compared
as it is written.

**`NEAR` doesn't say that both have one owner.** Often they have: many sending services sign with a name below the
domain of the sender. A domain above can always act for the names below it, since it hands them out. The other way
round there is a risk. Some hosts give names below theirs to anybody, with their own DNS records, and then a stranger
at `bob.host.example` can sign a mail from `x@host.example`. If you know which domain has to sign, say `--by`.

DMARC draws this line with a list of public suffixes or with more questions to DNS. The list gets old, and the
questions need the network. So there is no such guess here. Two names side by side, as in the fourth row, are `OTHER`,
although DMARC can accept them.

`--by DOMAIN` chooses whose signatures count. It never changes a word.

### How often is it which?

Counted on 2026-12-26: 66 different mails of real senders in the public test suites of 15 mail projects, signed again
with keys of our own and with the `d=`, `h=`, `c=`, `l=` and key size that they came with.

| Status | Mails | |
|---|---|---|
| 0 | 22 | |
| 4 | 17 | 14 for a weak key, 3 for a near signer |
| 3 | 11 | Sender, To, Reply-To or Date isn't signed |
| 6 | 16 | 13 `OTHER`: lists, sending services in their own name, and mails broken for a test. 3 `UNCLEAR`: two with an address outside ASCII, one with a broken encoded word |

It is a small sample and not a random one. It shows that 4, 3 and 6 are ordinary, and that none of them means "forged".
In SpamAssassin's public corpus of 4,150 wanted mails, from 2002, the rule below reads 97 % of the From fields.

## Which From is clear

From is the field that attackers write. The rule takes what ordinary mail has, and nothing that two programs could
read in two ways. It is a part of [RFC 5322, section 3.4](https://www.rfc-editor.org/rfc/rfc5322#section-3.4).

- **One From field** in the whole header, signed once. In every field, whitespace before the colon, control characters
  and lines of only whitespace make From unclear. So does a folded line that begins with `From:` and has an `@`
  before the next `;`, since some programs take it for a field.
- **At most 998 bytes,** and no second colon.
- **`name <address>`, `address`, or the old `address (name)`,** with nothing behind it.
- **The address:** letters, digits and `_ + - ' =` in parts between single dots, at most 64 bytes. Then one `@`, and a domain
  of two or more labels, at most 253 bytes. No quotes, comments inside, routes, groups, lists or numbers in brackets.
- **The name:** printable ASCII without `" < > @ \`, and without quotes around it also none of `( ) , : ; [ ]`. In quotes it can be
  the address itself, since some programs write that.
- **Encoded words** (`=?utf-8?B?...?=`) are decoded, only to look for `@`, `<`, `>` and control characters. With one of these From is
  unclear. So it is for character sets in which an ASCII byte can be half of a character, such as ISO-2022-JP, Shift_JIS, Big5 and GBK.

An address outside ASCII is unclear, and the program names the characters, such as `U+0430 CYRILLIC SMALL LETTER A`.
[RFC 8616](https://www.rfc-editor.org/rfc/rfc8616) addresses are not supported.

**The name is never judged.** `"Your Bank" <x@evil.example>`, signed by `evil.example`, is `WHOLE`. So are a domain as
name, letters that look like others, and a name so long that a window hides the address. Read the address that the
program prints.

## Where mail programs disagree

Two studies tried such mails in many programs. Programs have changed since then.

| From | What they saw |
|---|---|
| Two From fields | Servers checked the upper one. iCloud's page and Windows Mail showed the lower one, macOS Mail both. [Chen et al. 2020, section 5.1](https://www.usenix.org/system/files/sec20-chen-jianjun.pdf) |
| Two addresses | Tutanota's server took the upper one and its page showed the lower one. Gmail and Mail.ru refused the mail. The same, section 5.2 |
| An address in an encoded word, before the real one | Gmail's page, Outlook's page, and Apple Mail on macOS and iOS showed the encoded one. The same, figure 8b |
| `<x@evil.example>a@bank.example` | Thunderbird on Linux showed the bank. The same, figure 8f |
| No From, but Resent-From or Sender | Gmail's page showed Resent-From, six others Sender. The same, section 5.1 |
| Control characters and Unicode that end a text early | Several services checked one part and showed another. [Shen et al. 2021, section 4.2](https://www.usenix.org/system/files/sec21summer_shen-kaiwen.pdf) |

An address as the *name* is another matter. Thunderbird decided in 2017 to go on showing it, with the real address
beside it ([bug 1423440](https://bugzilla.mozilla.org/show_bug.cgi?id=1423440)). Where only the name is shown, as often on phones, people
see just the lie. That is why such a name is `UNCLEAR` here, unless it equals the address.

## What this is not

It is no DMARC check. It doesn't know what policy a domain has published, and doesn't look at SPF.
[mailauth](https://github.com/postalsys/mailauth), [authheaders](https://github.com/ValiMail/authentication-headers) and
[OpenDMARC](https://github.com/trusteddomainproject/OpenDMARC) do that where mail arrives.
[A test](../tests/mail/from_judges.py) compares our answers with the first two.
