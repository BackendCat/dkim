"""Damages the key record at random: the sender's DNS says what is in it, and its reader has no proof.

    python3 tests/mail/records.py PROGRAM [COUNT [SEED]]

The program has to end with a status of its own, and a signature may only hold with the same key.
"""

import base64
from collections import Counter
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def damage(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice([1, 1, 1, 2, 5])):
        at = rng.randrange(len(data)) if rng.random() < 0.5 else rng.randrange(min(len(data), 40))
        kind = rng.randrange(5)
        if kind == 0:
            data[at] ^= 1 << rng.randrange(8)
        elif kind == 1:
            data[at] = rng.choice([0, 1, 2, 3, 0x30, 0x7F, 0x80, 0x81, 0x82, 0x84, 0xFF])
        elif kind == 2:
            del data[at:at + rng.randrange(1, 5)]
        elif kind == 3:
            data[at:at] = rng.randbytes(rng.randrange(1, 5))
        else:
            del data[at + 1:]
        if not data:
            return b""
    return bytes(data)


def main():
    program = Path(sys.argv[1]).resolve()
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else random.randrange(10**6)
    print("seed", seed, flush=True)
    rng = random.Random(seed)
    line = next(line for line in (EXAMPLES / "keys").read_text().splitlines() if line.startswith("s1."))
    owner = line.split()[0]
    txt = "".join(re.findall('"([^"]*)"', line))
    der = base64.b64decode(txt.split("p=")[1])
    tally = Counter()
    with tempfile.TemporaryDirectory() as folder:
        keys = Path(folder) / "keys"
        for i in range(count):
            if i % 3 == 0:  # The bytes of the key.
                keys.write_text(f"{owner} v=DKIM1; k=rsa; p={base64.b64encode(damage(rng, der)).decode()}\n")
            elif i % 3 == 1:  # The text of the record.
                keys.write_bytes(owner.encode() + b" " + damage(rng, txt.encode()).replace(b"\n", b"") + b"\n")
            else:  # A line of dig.
                keys.write_bytes(damage(rng, line.encode()) + b"\n")
            run = subprocess.run([program, "--by", "bulkmail.example", keys, EXAMPLES / "newsletter.eml"], capture_output=True, timeout=20)
            assert run.returncode in (1, 2, 5, 6), (run.returncode, run.stderr, keys.read_bytes())
            if run.returncode == 6:
                assert run.stdout.startswith(b"OTHER field"), run.stdout
                text = keys.read_bytes()
                p = re.search(rb"p\s*=([^;]*)", re.sub(rb'"\s*"|\\(?=\D)', b"", text))[1]
                assert base64.b64decode(re.sub(rb"[^A-Za-z0-9+/=]", b"", p)) == der, text
            tally[run.returncode, (re.findall(r": ([a-z0-9-]+): ", run.stdout.decode()) or ["holds or no records"])[0]] += 1
    for key, n in sorted(tally.items()):
        print(n, *key)


if __name__ == "__main__":
    main()
