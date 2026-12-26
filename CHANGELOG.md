# Changelog

## 0.2.0-dev - unreleased

- Breaking change for verification scripts. Status 0 now needs one strong
  signature with complete coverage and a [matching From](docs/from.md).
  The change is deliberate. Treating a signature from an unrelated domain
  as success let scripts accept a false claim about the sender.
- Status 6 means complete coverage with another domain (`OTHER`) or no
  single supported address (`UNCLEAR`). A mailing list or legitimate
  subdomain may get 6. A weak key needs alignment to get 4. Partial
  coverage still gives 3. A nonzero status does not establish forgery.
- `--by` still filters by signing domain. It never waives alignment.
  To inspect coverage independently use `View::whole()` in the library.
  `View::author()` gives the field number, local part, domain and match
  when the address has a supported reading.

## 0.1.0 - 2026-12-26

Initial release. [docs/guarantees.md](docs/guarantees.md) lists what it promises, and what holds each promise.

- `dkim-check` says for each DKIM signature of a mail what it covers and what it doesn't. Status 0 requires a signature covering the
  whole body and each From, Sender, Reply-To, To, Cc, Subject and Date.
- It verifies rsa-sha256 with keys from 1024 to 4096 bits, and ed25519-sha256. An RSA key below 2048 bits is named as weak.
- It reads key records as `dig` prints them, and names what to ask `dig` for. It never uses the network itself.
- The library gives the signed fields and the signed part of the body in the form that was verified.
