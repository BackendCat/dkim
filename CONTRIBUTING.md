# Contributing

## Before a change

- Open an issue first for a change of a promise: a clause in a `src/` folder, a definition in a `specs/` folder, a word or a status of the
  program. Scripts of others depend on the last two.
- No text may sound as if a signature named a person, or as if DMARC were checked.
- A new feature gets rows in [docs/guarantees.md](docs/guarantees.md), and is held against each row that is there. A row gets weaker only with a line in the
  changelog.
- Never put a real mail into a test or an issue. Make one: `examples/make.py` and `tests/mail/prepare.py` show how.

## What is where

- `wire/` brings fields and bodies into their canonical form, `syntax/` reads mails and tags, `rsa/` holds the rules for RSA, `evidence/` puts them together.
  These four are proved. [docs/proof.md](docs/proof.md) says what.
- `src/` chooses the key record and gives the reasons, `cli/` is the program. These are tested.
- `third_party/hognose/` is by others, see [ORIGIN.md](third_party/hognose/ORIGIN.md).

## Setting up

You need x86-64 Linux, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, a C compiler and Python 3.14. Rattle has to be in `.cache/upstream`, at
commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` and with its compiler in `rattle/build/rattle`.
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt#on-your-computer) says how to unpack one that is already built.

## Checks

```sh
bazel build //...                 # with all proofs
bazel test //tests/mail           # 146 mails, each judged again by check.py from the mail alone
python3 tests/planted.py          # plants faults, which the proofs or the mails have to notice
python3 tests/readme.py bazel-bin/cli/dkim-check
python3 tests/mail/records.py bazel-bin/cli/dkim-check   # damaged key records
```

The others need packages of Python and Node, and the network once:

```sh
python3 -m venv .cache/python && .cache/python/bin/pip install dkimpy==1.1.8 PyNaCl==1.6.2 cryptography==51.0.1
npm install --prefix .cache/node mailauth@8.2.3
export NODE_PATH=$PWD/.cache/node/node_modules PATH=$PWD/.cache/python/bin:$PATH
python3 tests/mail/judges.py bazel-bin/cli/dkim-check 10000     # against dkimpy and mailauth, on damaged mails
python3 tests/hostile.py bazel-bin/cli/dkim-check               # time and memory for mails made to cost much
python3 tests/corpora.py bazel-bin/cli/dkim-check .cache/corpora  # the signed mails of two other projects
```

`tests/mail/prepare.py FOLDER` makes `cases.json` anew, with new keys. FOLDER has the texts of RFC 6376 and RFC 8463 from the RFC Editor, named `6376` and `8463`.

For the RSA vectors of [Wycheproof](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1), put the 24 files that
`tests/wycheproof/SHA256SUMS` names into a folder:

```sh
python3 tests/wycheproof/prepare.py FOLDER && bazel test //tests/wycheproof
```

## A release

`tools/release.sh VERSION PROGRAM` packs the program with all licences. It publishes nothing. For a tag, GitHub does the same, signs where the
archive comes from, and leaves a draft.

## Rules

- A new function in the four proved folders gets its `ensures`. They are `#![total]`: no `partial`, no `unproved`.
- A proof has no hole (`?`) and no `axiom`.
- A new promise gets a fault in `tests/planted.py` that breaks it.
- A definition follows its RFC, and names the section. Code that is ported names its source and commit, and its licence is beside it.
- Comments say why, not what. Text in code and documents is plain ASCII, except for AnTT's own symbols.
