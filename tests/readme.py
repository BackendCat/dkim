"""Checks that docs/library.md shows the example as its file has it, that each call in README.md prints just that, and that it
names no option that the program doesn't have.

    python3 tests/readme.py [PROGRAM]
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
text = (root / "README.md").read_text()

blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", (root / "docs/library.md").read_text(), re.DOTALL)
assert blocks, "docs/library.md has no example from a file"
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    assert "".join(lines[int(first) - 1:int(last)]) == shown, f"docs/library.md does not show {name} as it is"

usage = re.search(r'USAGE: &str = "\\\n(.*?)\n";', (root / "cli/src/main.rs").read_text(), re.DOTALL)[1]
calls = re.findall(r"^[ \t]*(?:\$ )?(?:\.\./)?dkim-check ([^|\n]+)", text, re.MULTILINE)
named = {word for call in calls for word in call.split() if word.startswith("--")}
assert named and named <= set(usage.split()), named

if len(sys.argv) > 1:
    program = Path(sys.argv[1]).resolve()
    runs = re.findall(r"^\$ (?:\.\./)?dkim-check (.*)\n((?:(?!\$|```).*\n)*)", text, re.MULTILINE)
    assert runs
    for call, output in runs:
        run = subprocess.run([program, *call.split()], cwd=root / "examples", capture_output=True, text=True)
        assert run.stdout == output, run.stdout
    ending, = re.findall(r"`\.\./dkim-check --show keys invoice\.eml`.*?```text\n(.*?)```", text, re.S)
    for show in ([], ["--show"]):
        result = subprocess.run([program, *show, "keys", "invoice.eml"], cwd=root / "examples",
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 3 and not result.stderr
        assert result.stdout.endswith(ending) == bool(show)
        assert ("99-88-77" in result.stdout) == bool(show)
    # A file name need not be UTF-8: the file is opened, or the one line about it says why not.
    with tempfile.TemporaryDirectory() as folder:
        name = os.fsencode(folder) + b"/mail-\xff.eml"
        shutil.copyfile(root / "examples/invoice.eml", name)
        for mail, status in ((name, 3), (name + b".gone", 2)):
            result = subprocess.run([program, root / "examples/keys", mail], capture_output=True, timeout=10)
            assert result.returncode == status, (mail, result)
        assert result.stderr == b"dkim-check: can't read " + os.fsencode(folder) + b"/mail-\\xff.eml.gone\n", result.stderr
    # With --by a mail can print WHOLE and still end with 6.
    usage = subprocess.run([program, "--help"], capture_output=True, text=True, timeout=10).stdout
    assert "Other signatures are still printed, but don't count for the status\n" in usage, usage

    # The table of normal mails.
    for mail, words in [("newsletter", ["OTHER", "WHOLE"]), ("forwarded", ["OTHER", "WHOLE"]), ("list", ["OTHER", "FAILS"])]:
        run = subprocess.run([program, "keys", mail + ".eml"], cwd=root / "examples", capture_output=True, text=True)
        got = [line.split()[0] for line in run.stdout.splitlines() if re.match(r"[A-Z]+ field", line)]
        assert got == words, (mail, run.stdout)
        assert run.returncode == (6 if mail == "list" else 0)
        for domain, status in ([("shop.example", 1), ("club.example", 6)] if mail == "list" else
                               [("shop.example", 0), ("bulkmail.example", 6)]):
            pinned = subprocess.run([program, "keys", mail + ".eml", "--by", domain],
                                    cwd=root / "examples", capture_output=True, text=True, timeout=10)
            assert pinned.returncode == status and pinned.stdout == run.stdout, (domain, pinned)
print("README.md shows what is there")
