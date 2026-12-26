"""Exercise the compiled CLI, including the bytes visible through a passing view."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(binary, item, folder):
    path = folder / "records"
    path.write_text("".join(f"{owner}\t{txt}\n" for owner, txt in item["keys"].items()))
    args = [binary, path, str(item["now"]), "--show"]
    run = subprocess.run(args, input=item["wire"].encode(), capture_output=True, timeout=15)
    text = run.stdout.decode("ascii")
    passed = sum(line.startswith("pass #") for line in text.splitlines())
    assert run.returncode == (0 if item["passes"] else 1), (run.returncode, run.stderr, text)
    assert passed == item["passes"], text
    for term in item["expected"]:
        assert term in text, (term, text)
    for term in item["hidden"]:
        assert term not in text, (term, text)
    if item["name"] == "both":
        assert text.index("signed #3 subject") < text.index("signed #2 subject")
    if item["name"] == "base":
        quiet = subprocess.check_output(args[:-1], input=item["wire"].encode(), timeout=15)
        assert b"hello" not in quiet and b"event" not in quiet
        assert "hello" in text and "event" in text


def main():
    cases = json.loads(Path(sys.argv[2]).read_text())
    failures = []
    with tempfile.TemporaryDirectory(dir=os.environ["TEST_TMPDIR"]) as folder:
        for item in cases:
            try:
                check(sys.argv[1], item, Path(folder))
            except AssertionError as error:
                print(item["name"], str(error)[:400])
                failures.append(item["name"])
    print(len(cases), "cases,", len(failures), "failures", failures)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
