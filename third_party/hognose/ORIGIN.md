RSA verification from [gersh/hognose](https://github.com/gersh/hognose/tree/3bba19948c59e448bb7b1aa10838268468efab90/crypto),
under Apache-2.0. See LICENSE-APACHE. The crate name is kept for its proofs.

Retain modular arithmetic and PKCS #1 v1.5 verification. Omit PSS,
hashes and other TLS primitives. Trim imports, exports, list lemmas and
loop invariants to match. Preserve the contracts. Files marked as
excerpts have been changed here.
