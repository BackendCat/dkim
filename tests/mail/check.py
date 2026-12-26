"""Exercise the compiled CLI, including the bytes visible through a passing view."""

import base64
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile


def unescape(line):
    return re.sub(rb"\\(\\|x[0-9a-f]{2})",
                  lambda m: b"\\" if m[1] == b"\\" else bytes.fromhex(m[1][1:].decode()),
                  line.encode("ascii"))


def canonical_field(field, mode, active=False):
    name, value = field.split(b":", 1)
    if active:
        value = re.sub(rb"(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*", rb"\1\2", value)
    if mode == b"simple":
        return name + b":" + value
    unfolded = value.replace(b"\r\n", b"")
    return name.strip().lower() + b":" + re.sub(rb"[ \t]+", b" ", unfolded).strip(b" ")


def canonical_body(body, mode):
    lines = body.split(b"\r\n")
    if mode == b"relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", line).rstrip(b" ") for line in lines]
    while lines and not lines[-1]:
        lines.pop()
    if not lines and mode == b"relaxed":
        return b""
    return b"\r\n".join(lines) + b"\r\n"


def coverage(wire, text):
    headers = wire.split(b"\r\n\r\n", 1)[0]
    raw = re.split(b"\r\n(?![ \t])", headers.rstrip(b"\r\n"))
    names = [line.split(b":", 1)[0].rstrip().lower() for line in raw]
    for block in re.split(r"(?m)^(?=pass #|fail #)", text):
        if not block.startswith("pass #"):
            continue
        lines = block.splitlines()
        index = int(lines[0].split("#")[1].split()[0])
        assert names[index] == b"dkim-signature"
        assert lines[1] == f"signature #{index} b=excluded"
        assert lines[2].startswith("  signature-field ")
        sig = unescape(lines[2][18:])
        tags = dict(part.strip().split(b"=", 1) for part in
                    sig.split(b":", 1)[1].split(b";") if part.strip())
        tags = {k.strip(): v.strip() for k, v in tags.items()}
        assert tags[b"b"] == b""
        modes = tags.get(b"c", b"simple").split(b"/")
        assert sig == canonical_field(raw[index], modes[0], active=True), block
        slots = dict(enumerate(names))
        del slots[index]
        chosen = []
        for name in tags[b"h"].lower().split(b":"):
            matches = [i for i, key in slots.items() if key == name.strip()]
            if matches:
                i = max(matches)
                chosen.append((i, slots.pop(i)))
        shown = 0
        for i, name in chosen:
            assert lines[3 + shown] == f"signed #{i} {name.decode()}", block
            field = unescape(lines[4 + shown][8:])
            assert field == canonical_field(raw[i], modes[0]), block
            shown += 2
        assert lines[3 + shown:-1] == [f"unsigned #{i} {name.decode()}" for i, name in slots.items()], block
        assert lines[-1].startswith("  body ")
        body = unescape(lines[-1][7:])
        assert hashlib.sha256(body).digest() == base64.b64decode(tags[b"bh"])
        length, total = map(int, re.search(r"body=(\d+)/(\d+)", lines[0]).groups())
        full = canonical_body(wire.partition(b"\r\n\r\n")[2], (modes + [b"simple"])[1])
        assert total == len(full) and body == full[:length], block
        assert len(body) == length == int(tags.get(b"l", total)) <= total
        assert f"unsigned-body=[{length},{total})" in lines[0]


def check(binary, item, folder):
    path = folder / "records"
    path.write_text("".join(f"{owner}\t{txt}\n" for owner, txt in item["keys"].items()))
    args = [binary, path, str(item["now"]), "--show"]
    run = subprocess.run(args, input=item["wire"].encode("latin1"), capture_output=True, timeout=15)
    text = run.stdout.decode("ascii")
    passed = sum(line.startswith("pass #") for line in text.splitlines())
    assert run.returncode == (0 if item["passes"] else 1), (run.returncode, run.stderr, text)
    assert passed == item["passes"], text
    for term in item["expected"]:
        assert term in text, (term, text)
    for term in item["hidden"]:
        assert term not in text, (term, text)
    coverage(item["wire"].encode("latin1"), text)
    if item["name"] == "both":
        assert text.index("signed #3 subject") < text.index("signed #2 subject")
    if item["name"] == "base":
        quiet = subprocess.check_output(args[:-1], input=item["wire"].encode("latin1"), timeout=15)
        assert b"hello" not in quiet and b"event" not in quiet
        assert "hello" in text and "event" in text
        # The README example combines two independent omissions.
        sample = b"Subject: extra\r\n" + item["wire"].encode() + b"bye\r\n"
        summary = subprocess.check_output(args[:-1], input=sample, timeout=15)
        assert b"pass #1" in summary and b"unsigned #0 subject" in summary
        assert b"body=7/12 unsigned-body=[7,12)" in summary
        large = item["wire"].encode() + (b"q" * 254 + b"\r\n") * 4096
        visible = subprocess.check_output(args, input=large, timeout=15)
        assert b"body=7/1048583" in visible and b"q" * 100 not in visible
        path.write_text("broken record\n")
        bad = subprocess.run(args, input=sample, capture_output=True, timeout=15)
        assert bad.returncode == 2 and not bad.stdout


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
