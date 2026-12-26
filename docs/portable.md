# Install on macOS, ARM Linux or an older PC

Unproved means this build lacks Rattle's compiler proof.
The release checks sample inputs against the proved program.
A release may have only the proved archive.

| System | File |
| --- | --- |
| Linux x86-64 with AVX2 (proved) | `dkim-check-0.3.1-linux-x86_64.tar.gz` |
| Apple silicon | `dkim-check-0.3.1-macos-arm64-unproved.tar.gz` |
| Intel Mac | `dkim-check-0.3.1-macos-x86_64-unproved.tar.gz` |
| Linux ARM64 | `dkim-check-0.3.1-linux-arm64-unproved.tar.gz` |
| Linux x86-64 without AVX2 | `dkim-check-0.3.1-linux-x86_64-old-unproved.tar.gz` |

## Download and check

Use the saved example and its key records.

Start in an empty folder. Use [GitHub CLI](https://cli.github.com/) for
the attestation. On a Mac, `uname -m` prints `arm64` on Apple silicon
or `x86_64` on Intel or under Rosetta. On Linux set `platform` to
`linux-arm64` or `linux-x86_64-old` instead and use `sha256sum -c`.

```sh
platform=macos-$(uname -m)
name=dkim-check-0.3.1-$platform-unproved
file=$name.tar.gz
url=https://github.com/BackendCat/dkim/releases/download/v0.3.1
curl -fLO "$url/$file" &&
  curl -fLO "$url/$file.sha256" &&
  shasum -a 256 -c "$file.sha256" &&
  gh attestation verify "$file" --repo BackendCat/dkim \
    --source-ref refs/tags/v0.3.1 \
    --signer-workflow BackendCat/dkim/.github/workflows/unproved.yml &&
  tar -xzf "$file" &&
  cd "$name" &&
  ./dkim-check --version
```

Look for `OK` and a successful verification. Stop if either check fails.
The version line ends with "Unproved means this build lacks Rattle's compiler proof."

## If macOS blocks the first command

There is no Apple Developer ID signature or notarization. If macOS
cannot verify the developer, check the file and its origin as above.
Only if you trust it, follow [Apple's instructions](https://support.apple.com/en-us/102445)
under System Settings > Privacy & Security > Open Anyway for the named
program. Retry the command. Leave Gatekeeper on. If macOS reports damage
or malware, stop.

## First example

From the extracted folder run

```sh
cd examples && ../dkim-check keys invoice.eml
```

The signature covers only part of the body. Exit 3 warns that content
can follow the signed part.
