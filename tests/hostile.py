"""Mails made to cost time and memory: what one call takes. Each has to end inside the bounds that
docs/guarantees.md names. Needs the package cryptography.

    python3 tests/hostile.py PROGRAM
"""

import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SECONDS = 30
MEGABYTES = 400
FROM = b"From: a@example.org\r\n"


def record(key):
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()


def slow_key():
    """4096 bits with an exponent of 4096 bits, which costs the most to verify with."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    n = key.public_key().public_numbers().n
    return rsa.RSAPublicNumbers(n - 2, n).public_key()


class Folder:
    def __init__(self, path):
        self.path = Path(path)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        slow = slow_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        (self.path / "keys").write_text(
            f"t._domainkey.example.org {record(self.key)}\n"
            f"slow._domainkey.example.org p={base64.b64encode(slow).decode()}\n")

    def sign(self, body, h="from", c="simple/simple", extra="", selector="t"):
        """Over the body as it is, so it has to be canonical."""
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
        field = (f"DKIM-Signature: v=1; a=rsa-sha256; c={c}; d=example.org; s={selector}; h={h};{extra} bh={digest}; b=").encode()
        value = self.key.sign(FROM + field, padding.PKCS1v15(), hashes.SHA256())
        if selector == "slow":
            value = b"\1" * 512
        return field + base64.b64encode(value) + b"\r\n"


def mails(folder):
    line = b"x" * 98 + b"\r\n"
    big = line * 500_000
    small = b"hi\r\n"
    yield "50 MB, 1 signature", 0, folder.sign(big) + FROM + b"\r\n" + big
    yield "50 MB, 1,000 signatures", 0, folder.sign(big) * 1000 + FROM + b"\r\n" + big
    most = line * 990_000
    yield "99 MB, 1,000 signatures", 0, folder.sign(most) * 1000 + FROM + b"\r\n" + most
    empty = b"\r\n" * 49_000_000
    yield "98 MB of empty lines, 1,000 signatures", 1, folder.sign(small) * 1000 + FROM + b"\r\n" + empty
    yield "100,000 fields, 1,000 signatures", 0, folder.sign(small) * 1000 + FROM + b"X-A: b\r\n" * 100_000 + b"\r\n" + small
    names = "from:" + ":".join(["q"] * 45)
    yield "199,000 fields, 46 names in h=, 1,000 signatures", 0, folder.sign(small, names) * 1000 + FROM + b"a:\r\n" * 198_000 + b"\r\n" + small
    yield "2,000,000 fields", 1, folder.sign(small) + FROM + b"a:\r\n" * 2_000_000 + b"\r\n" + small
    yield "50 MB in one field", 0, folder.sign(small) + FROM + b"X: " + b"y" * 50_000_000 + b"\r\n\r\n" + small
    yield "199,000 folds that begin with from:", 0, folder.sign(small) * 1000 + FROM + b"X: y" + b"\r\n from:" * 198_000 + b"\r\n\r\n" + small
    yield "1,000,000 names in h=", 1, folder.sign(small, "from:" + ":".join(["q"] * 1_000_000)) + FROM + b"X-A: b\r\n" * 1000 + b"\r\n" + small
    yield "1,000,000 tags", 1, folder.sign(small, extra="".join(f" x{i}=1;" for i in range(1_000_000))) + FROM + b"\r\n" + small
    yield "1,000 signatures with the slowest key", 1, folder.sign(small, selector="slow") * 1000 + FROM + b"\r\n" + small
    yield "larger than 100 MB", 2, FROM + b"\r\n" + b"x" * 100_000_000


def main():
    program = Path(sys.argv[1]).resolve()
    failed = False
    with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR")) as path:
        folder = Folder(path)
        for name, status, mail in mails(folder):
            target = folder.path / "mail"
            target.write_bytes(mail)
            size = len(mail) / 1e6
            del mail
            start = time.monotonic()
            # Another Python in between, since a child begins with the memory of this process.
            run = subprocess.run([sys.executable, "-c", MEASURE, program, folder.path / "keys", target],
                                 capture_output=True, text=True, timeout=300)
            seconds = time.monotonic() - start
            got = run.returncode
            memory = int(run.stderr.split("\n")[-2]) / 1024
            first = (run.stdout or run.stderr)[:60].split("\n")[0]
            fine = got == status and seconds < SECONDS and memory < MEGABYTES
            failed |= not fine
            print(f"{'ok ' if fine else 'BAD'} {name:50} {size:6.1f} MB {seconds:6.2f} s {memory:5.0f} MB  status {got}  {first}", flush=True)
    return int(failed)


# Runs the program and prints the most memory that it had, in kilobytes, as the last line of errors.
MEASURE = """
import resource, subprocess, sys
status = subprocess.run(sys.argv[1:]).returncode
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, file=sys.stderr)
sys.exit(status)
"""


if __name__ == "__main__":
    sys.exit(main())
