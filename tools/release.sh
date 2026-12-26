#!/bin/bash
# Makes the files of a release in `.scratch/release/`: an archive with the program and all licences. Beside it lies its SHA-256.
# This publishes nothing.
# Usage: tools/release.sh VERSION PROGRAM
# PROGRAM is what a build with all proofs made. PASSHASH and RATCHET name the folders of these libraries, at the versions in
# MODULE.bazel.
set -euo pipefail

cd "$(dirname "$0")/.."
version=$1
program=$2
if [[ -n $(git status --porcelain) ]]; then
  echo "there are changes without a commit, so nobody could make the same release" >&2
  exit 1
fi
if [[ $(file -bL "$program") != *static* ]]; then
  echo "$program needs libraries of the system" >&2
  exit 1
fi
if [[ $("$program" --version) != "dkim-check $version" ]]; then
  echo "$program is not version $version" >&2
  exit 1
fi

name=dkim-check-$version-linux-x86_64
out=.scratch/release
rm -rf "${out:?}/${name:?}"
mkdir -p "$out/$name"
install -m 755 "$program" "$out/$name/dkim-check"
tools/licenses.sh "$PASSHASH" "$RATCHET" > "$out/$name/LICENSES-OF-OTHERS.txt"
install -m 644 LICENSE README.md "$out/$name/"
cp -r examples "$out/$name/"
rm -r "$out/$name/examples/signed_text" "$out/$name/examples/make.py"

committed=$(git log -1 --format=%ct)

cd $out
# Two runs give the same archive.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$committed" -c "$name" | gzip -n9 > "$name.tar.gz"
rm -rf "${name:?}"
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
