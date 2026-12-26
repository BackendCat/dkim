# Where this comes from

RSA signature verification of [hognose](https://github.com/gersh/hognose), folder
[crypto](https://github.com/gersh/hognose/tree/3bba19948c59e448bb7b1aa10838268468efab90/crypto), commit
3bba19948c59e448bb7b1aa10838268468efab90, under the Apache License 2.0. [LICENSE-APACHE](LICENSE-APACHE) is its
licence file, unchanged. At that commit hognose has no NOTICE file and names no copyright holder for this folder.

- Kept: the arithmetic with large numbers, and PKCS #1 v1.5 verification, with their contracts. The name of the
  package stays `crypto`, since the proofs name it.
- Left out: RSASSA-PSS, hashes and everything else for TLS.
- Unchanged: `src/bignum.rt` and `specs/Bignum.antt`. Every other file was changed, and its first line says so.
