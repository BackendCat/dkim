"""A pair of local copies. No network, fixture keys or example messages."""
import base64
import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64(raw):
    return base64.b64encode(raw)


def fresh(domain):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    record = b"one._domainkey." + domain + b" v=DKIM1; k=rsa; p=" + b64(public) + b"\n"

    def sign(raw, length=None):
        fields, body = raw.split(b"\r\n\r\n", 1)
        selected = [line for line in fields.split(b"\r\n") if not line.startswith(b"DKIM-Signature:")]
        names = b":".join(line.split(b":")[0] for line in selected)
        header = b"DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=" + domain + b"; s=one; h=" + names
        if length is not None:
            header += b"; l=%d" % length
        header += b"; bh=" + b64(hashlib.sha256(body[:length]).digest()) + b"; b="
        signed = b"\r\n".join(selected + [header])
        signature = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        return header + b64(signature) + b"\r\n" + raw

    return record, sign


def run(folder, binary, baseline):
    original, received, keys = [folder / name for name in ("first", "second", "keys")]
    shop, sign = fresh(b"shop.example")
    club, resign = fresh(b"club.example")
    replacement, _ = fresh(b"shop.example")
    raw = b"From: a@shop.example\r\nSubject: report\r\nX-Mailer-Info: test\r\n\r\nhello world\r\n--end\r\n"
    signed = sign(raw)
    original.write_bytes(signed)
    footer = b"list footer\r\n"
    arc = b"ARC-Authentication-Results: i=1; relay.example; dkim=pass\r\nARC-Seal: i=1; cv=none\r\n"
    cases = [
        ("unchanged", signed, shop, 0, b"WHOLE", b"simple body unchanged"),
        ("forward", b"Received: here\r\n" + signed, shop, 0, b"WHOLE", b"added received"),
        ("removed", signed.replace(b"X-Mailer-Info: test\r\n", b""), shop, 1, b"header-changed", b"removed x-mailer-info"),
        ("subject", signed.replace(b": report", b": [list] report"), shop, 1, b"header-changed", b"changed subject"),
        ("boundary", signed.replace(b"--end", b"\r\n--end"), shop, 1, b"body-changed", b"simple body first differs at byte 13"),
        ("space", signed.replace(b"hello ", b"hello  "), shop, 1, b"body-changed", b"relaxed body unchanged"),
        ("list", resign(signed + footer), shop + club, 6, b"OTHER", b"simple body first differs at byte 20"),
        ("ARC", arc + signed + footer, shop, 1, b"body-changed", b"added arc-seal"),
        ("ARC only", arc + raw, shop, 1, b"UNSIGNED", b"removed dkim-signature"),
        ("new key", signed, replacement, 1, b"header-changed", b"simple body unchanged"),
        ("missing key", signed, b"", 5, b"no-key", b"relaxed body unchanged"),
        ("withdrawn", signed, shop.split(b"p=")[0] + b"p=\n", 1, b"revoked", b"simple body unchanged"),
        ("length", sign(raw, 20) + footer, shop, 3, b"last 13 of 33", b"relaxed body first differs at byte 20"),
        ("cut", sign(raw, 21), shop, 1, b"body-cut", b"simple body unchanged"),
        ("two", resign(signed), shop + club, 0, b"WHOLE", b"changed dkim-signature"),
        ("LF", signed.replace(b"\r\n", b"\n"), shop, 0, b"WHOLE", b"simple body unchanged"),
    ]
    for name, message, records, status, marker, change in cases:
        received.write_bytes(message)
        keys.write_bytes(records)
        def call(*extra):
            return subprocess.run([binary, keys, received, *extra], capture_output=True, timeout=10)
        before = call()
        assert (before.returncode, marker in before.stdout) == (status, True), (name, before)
        if not baseline:
            after = call("--compare", original)
            assert (after.returncode, after.stdout) == (status, before.stdout), (name, after)
            assert change in after.stderr, (name, change, after.stderr)
            if name == "space":
                assert b"simple body first differs" in after.stderr
            if name == "unchanged":
                assert b"changed subject" not in after.stderr
        print(name, status)
    if not baseline:
        for args in [("--compare",), ("--compare", original, "--compare", original), ("--compare", folder / "absent")]:
            bad = call(*args)
            assert bad.returncode == 2 and not bad.stdout and bad.stderr
        original.write_bytes(b"broken\r\n")
        assert call("--compare", original).returncode == 2
        original.write_bytes(b"".join(b"X-%d: text\r\n" % i for i in range(80)) + signed)
        assert b"60 more" in call("--compare", original).stderr


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        run(Path(work), Path(sys.argv[1]).resolve(), "--baseline" in sys.argv)
