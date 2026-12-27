# Changelog

## 0.4.1 - 2026-12-27

The guide now saves the verdict before checking it and shows how to read unsigned body text.

## 0.4.0 - 2026-12-26

`--show` also prints an unsigned ending of the body, up to 256 bytes after
normalization, on a `NOT SIGNED:` line. A script that reads this output
gets one more line.

A file whose name is not UTF-8 is read. Before, it ended the program with
a panic.

## 0.3.2 - 2026-12-26

Conflicting `--by` or `--time` values give status 2 before any file is read.
Repeats still work for the same domain (ignoring ASCII case and one final
dot) or the same Unix second. If a script relied on the last value winning,
pass only that value for each option.

`--names` now gives status 2 with `--by`, `--time` or `--show`. Use these
options when checking the message with saved keys. A successful `--names`
call only means that it found names.

The Bash example now saves `mail.keys` only after a successful lookup
with output. Replace the old pipeline in scripts that use it.

## 0.3.1 - 2026-12-26

- Add optional unproved archives for Apple silicon, Intel Macs, ARM64 Linux
  and older x86-64 Linux processors. See [installation](docs/portable.md).
- The proved x86-64 Linux archive ships independently.

## 0.3.0 - 2026-12-26

`--compare FIRST` reports changed fields and differences between the
two normalized bodies on standard error. Only the received copy counts.
The library exports `dkim::split` for reading fields and body together.
The reader borrows the body. Showing signed text writes it in smaller pieces.

## 0.2.1 - 2026-12-26

The archive includes the documents linked from the README alongside the sample messages and public keys.

RSA and Ed25519 now use the same release of passhash. The verdicts and exit statuses stay the same.
Use passhash 0.3.0 and Ratchet 0.4.1 in the root module.

## 0.2.0 - 2026-12-26

**Breaks scripts: status 0 now also needs that the signature is by the domain in From.** In 0.1.0, any domain could sign and get 0.

- **What a script sees.** A mail that gave 0 or 4 can now give:
  - 4 with the new word `NEAR`: the signer is a domain above or below, as `mail.shop.example` for `shop.example`. 4 still means `WEAK` too, so read the
    word if you need to tell them apart;
  - 3, if a stranger's signature gave the 0 and the one that fits From leaves out a part;
  - 6, a new status: another domain signed (`OTHER`, as for most mailing lists), or From has no single clear address (`UNCLEAR`).
- **What to do.** If you took 0 and 4 as good, you can go on: now only the domain in From passes, or one above or below. If you took every other status as an alarm, expect 6 for
  honest mail from lists and sending services. Statuses 1, 2, 3 and 5 mean what they meant.
- With `--by DOMAIN` the domain in From counts too. `--by` a sending service gives 6 for a mail from its customer.
- Each signature gets a line with the address in From and how the signer stands to it. [The rule](docs/from.md).
- Library: `View::author()` gives the address and a `Signer`: `Same`, `Above`, `Below` or `Other`. `View::whole()` is as before and doesn't look at From.
- New proofs: the address is the one in the only From field, which is signed, and the domains stand to each other as it says.

## 0.1.0 - 2026-12-26

The first version. [docs/guarantees.md](docs/guarantees.md) lists what it promises, and what holds each promise.

- `dkim-check` says for each DKIM signature of a mail what it covers and what it doesn't. Its status is 0 only if one signature covers the
  whole body and each From, Sender, Reply-To, To, Cc, Subject and Date.
- It verifies rsa-sha256 with keys from 1024 to 4096 bits, and ed25519-sha256. An RSA key below 2048 bits is named as weak.
- It reads key records as `dig` prints them, and names what to ask `dig` for. It never uses the network itself.
- The library gives the signed fields and the signed part of the body in the form that was verified.
