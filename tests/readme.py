"""Checks that docs/library.md shows the example as its file has it, that each call in README.md prints just that, and that it
names no option that the program doesn't have.

    python3 tests/readme.py [PROGRAM]
"""

from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
text = (root / "README.md").read_text()

blocks = re.findall(r"<!-- example: (\S+) (\d+)-(\d+) -->\n```\w*\n(.*?)```\n", (root / "docs/library.md").read_text(), re.DOTALL)
assert len(blocks) == 1, blocks
for name, first, last, shown in blocks:
    lines = (root / name).read_text().splitlines(keepends=True)
    assert "".join(lines[int(first) - 1:int(last)]) == shown, f"docs/library.md does not show {name} as it is"

usage = re.search(r'USAGE: &str = "\\\n(.*?)\n";', (root / "cli/src/main.rs").read_text(), re.DOTALL)[1]
calls = re.findall(r"^(?:\$ )?(dkim-check .*)", text, re.MULTILINE)
named = {option for call in calls for option in re.findall(r"(?<!\S)--[a-z]+", call.split("|")[0])}
assert len(calls) >= 4 and all(option in usage for option in named), (calls, named)

if len(sys.argv) > 1:
    program = Path(sys.argv[1]).resolve()
    runs = re.findall(r"^\$ dkim-check (.*)\n((?:(?!\$|```).*\n)*)", text, re.MULTILINE)
    assert runs
    for call, output in runs:
        run = subprocess.run([program, *call.split()], cwd=root / "examples", capture_output=True, text=True)
        assert run.stdout == output, run.stdout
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
