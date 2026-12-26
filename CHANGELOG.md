# Changelog

## 0.1.0 - not released yet

The first version. [docs/guarantees.md](docs/guarantees.md) lists what it promises, and what holds each promise.

- `dkim-check` says for each DKIM signature of a mail what it covers and what it doesn't. Its status is 0 only if one signature covers the
  whole body and each From, Sender, Reply-To, To, Cc, Subject and Date.
- It verifies rsa-sha256 with keys from 1024 to 4096 bits, and ed25519-sha256. An RSA key below 2048 bits is named as weak.
- It reads key records as `dig` prints them, and names what to ask `dig` for. It never uses the network itself.
- The library gives the signed fields and the signed part of the body in the form that was verified.
