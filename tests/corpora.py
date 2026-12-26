"""Runs the signed mails of other projects' test suites. They are fetched, not copied here.

    python3 tests/corpora.py PROGRAM FOLDER

FOLDER gets checkouts of stalwartlabs/mail-auth (MIT or Apache-2.0) and fastmail/mail-dkim (as Perl itself).
"""

from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

SOURCES = [("stalwartlabs/mail-auth", "a71e8be17c29b17e590eb57230d763962e14c168"),
           ("fastmail/mail-dkim", "26314c1ac9ecd7ff5365eb78242f94aaa71d6c9e")]


def fetch(folder):
    for name, commit in SOURCES:
        target = folder / name.split("/")[1]
        if not target.exists():
            git = ["git", "-C", target]
            subprocess.run(["git", "init", "-q", target], check=True)
            subprocess.run([*git, "fetch", "-q", "--depth", "1", f"https://github.com/{name}.git", commit], check=True)
            subprocess.run([*git, "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], check=True)
        # An archive or a checkout that was there already.
        got = subprocess.run(["git", "-C", target, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        assert got == commit, f"{target} is at {got}"


def verdicts(program, folder, keys, mail):
    """The words, at a time just after the mail was signed."""
    times = [int(t) for t in re.findall(rb"[; \t\n]t=\s*(\d{9,12})", mail)]
    (folder / "keys").write_text(keys)
    run = subprocess.run([program, folder / "keys", "-", "--time", str(max(times, default=1200000000) + 60)],
                         input=mail, capture_output=True, timeout=60)
    assert run.returncode != 2, run.stderr
    out = []
    for line in run.stdout.decode().splitlines():
        if re.match(r"[A-Z]+ ", line):
            reason = re.search(r": ([a-z0-9-]+): ", line)
            out.append(line.split()[0] + (" " + reason[1] if reason else ""))
    return out


def main():
    program, folder = (Path(arg).resolve() for arg in sys.argv[1:3])
    folder.mkdir(exist_ok=True)
    fetch(folder)

    modern = {}
    for path in sorted((folder / "mail-auth/resources/dkim").glob("*.txt")):
        keys, mail = re.split(rb"\r?\n\r?\n", path.read_bytes(), maxsplit=1)
        modern[path.name] = verdicts(program, folder, keys.decode(), mail)
    print(modern)
    assert modern == {"001.txt": ["WHOLE", "WEAK"], "002.txt": ["NEAR"], "003.txt": ["PART", "PART"],
                      "004.txt": ["PART"], "005.txt": ["WEAK"], "006.txt": ["WEAK"]}

    # These are from 2005 to 2010 and later: drafts of the format, SHA-1 and keys of 512 bits, all refused today.
    tests = folder / "mail-dkim/t"
    keys = "".join(line + "\n" for line in (tests / "FAKE_DNS.dat").read_text().splitlines() if not line.startswith("#"))
    old = {path.name: verdicts(program, folder, keys, path.read_bytes()) for path in sorted((tests / "corpus").glob("*.txt"))}
    held = [name for name, words in old.items() if set(words) & {"WHOLE", "WEAK", "NEAR", "PART", "OTHER", "UNCLEAR"}]
    print(len(old), "old mails", dict(Counter(word for words in old.values() for word in words)))
    assert held == ["goodkey_ed25519.txt"]
    assert all(old[f"badkey{i}_ed25519.txt"][0].startswith("FAILS") for i in range(1, 6))


if __name__ == "__main__":
    main()
