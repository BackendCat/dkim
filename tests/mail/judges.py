"""Damages made-up mails at random, and asks dkim-check, dkimpy and mailauth about each.

    NODE_PATH=... python3 tests/mail/judges.py PROGRAM [COUNT [SEED [FOLDER]]]

A mail that one of them takes and another refuses has to be of a kind in `known`. The others go into
FOLDER, and the status is 1.
"""

import base64
from collections import Counter
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

import dkim
import nacl.signing
from cryptography.hazmat.primitives import serialization as encoding
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).parent


def known(wire, first, ours, theirs, node):
    """Why the three differ, or None if nobody has looked at such a difference."""
    head, _, body = wire.partition(b"\r\n\r\n")
    if ours and node and not theirs:
        if len(re.findall(rb"(?im)^from[ \t]*:", head)) > 1:
            return "dkimpy refuses a second From, and we name it as not signed"
        if re.search(rb"(?m)^[!-9;-~]+[ \t]+:", head):
            return "dkimpy refuses a space before the colon, which RFC 5322 section 4.5 still reads"
        if re.search(rb"c=\w+/relaxed", head) and body[-1:] in (b" ", b"\t"):
            return "dkimpy keeps a space at the very end, which RFC 6376 section 3.4.4 drops"
    if not ours and first.startswith("UNREADABLE"):
        return "a broken line, which the others skip or repair"
    if not ours and not theirs and "(tag-value)" in first:
        return "mailauth reads damaged base64"
    if not ours and theirs and node and "(tag-value)" in first:
        values = re.findall(rb"(?:;|:)\s*bh?\s*=([^;]*?)(?=;|\r\n(?![ \t]))", head + b"\r\n")
        texts = [re.sub(rb"\s", b"", value) for value in values]
        if any(base64.b64encode(base64.b64decode(text)) != text for text in texts):
            return "the last letter of a base64 value has bits that mean nothing, and the others skip them"
    return None


def keys():
    records, private = {}, {}
    for name, bits in [("k1", 1024), ("k2", 2048), ("k4", 4096)]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        private[name] = key.private_bytes(encoding.Encoding.PEM, encoding.PrivateFormat.TraditionalOpenSSL,
                                          encoding.NoEncryption())
        public = key.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
        records[name + "._domainkey.example.org"] = "v=DKIM1; k=rsa; p=" + base64.b64encode(public).decode()
    seed = nacl.signing.SigningKey.generate()
    private["e1"] = base64.b64encode(bytes(seed))
    records["e1._domainkey.example.org"] = "v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()
    return records, private


def letter(rng):
    """A newsletter: text, HTML with long lines, and pictures, as mail programs send them."""
    cut = "=_part_%08x" % rng.getrandbits(32)
    words = "the offer  ends on Friday\tand prices rise after that . \u00fc \u20ac".split(" ")

    def prose(lines, wide):
        return "\r\n".join(" ".join(rng.choices(words, k=rng.randrange(wide))) + rng.choice(["", "", " ", "\t "])
                           for _ in range(rng.randrange(lines))).encode()

    head = [b"From: Shop <news@example.org>", b"To: a@example.net", b"Subject: Offers  of the week,\r\n and one more ",
            b"Date: Sat, 26 Dec 2026 08:00:00 +0000", b"Message-ID: <%x@example.org>" % rng.getrandbits(64),
            b"MIME-Version: 1.0", b'Content-Type: multipart/mixed;\r\n\tboundary="' + cut.encode() + b'"',
            b"List-Unsubscribe: <https://example.org/u>", b"X-Empty:", b"Received: from a by b;\r\n Sat, 26 Dec 2026"]
    rng.shuffle(head)
    parts = [b"Content-Type: text/plain; charset=utf-8\r\n\r\n" + prose(40, 12),
             b"Content-Type: text/html; charset=utf-8\r\n\r\n<html>" + prose(60, 90) + b"</html>"]
    for _ in range(rng.choice([0, 0, 0, 1, 3])):
        parts.append(b"Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                     + base64.encodebytes(rng.randbytes(rng.randrange(60_000))).replace(b"\n", b"\r\n"))
    body = b"".join(b"--" + cut.encode() + b"\r\n" + part + b"\r\n" for part in parts) + b"--" + cut.encode() + b"--"
    body += rng.choice([b"", b"\r\n", b"\r\n\r\n \r\n", b"\r\n\r\n\r\n"])
    return b"\r\n".join(head) + b"\r\n\r\n" + rng.choice([body] * 9 + [b"", b"\r\n"])


def damage(rng, mail):
    """One change, by a name. Half of them keep a relaxed signature whole."""
    head, gap, body = mail.partition(b"\r\n\r\n")
    fields = re.split(rb"\r\n(?![ \t])", head)
    kind = rng.choice(["nothing", "flip", "drop", "insert", "append", "cut", "field", "swap", "spaces", "case", "fold",
                       "second", "remove", "tag", "end"])
    at = rng.randrange(len(fields))
    if kind == "flip":
        i = rng.randrange(len(mail))
        return kind, mail[:i] + bytes([mail[i] ^ 1 << rng.randrange(8)]) + mail[i + 1:]
    if kind == "drop":
        i = rng.randrange(len(mail))
        return kind, mail[:i] + mail[i + 1:]
    if kind == "insert":
        i = rng.randrange(len(mail))
        return kind, mail[:i] + rng.choice([b" ", b"\r\n", b"\t", b"x", b"\r\n "]) + mail[i:]
    if kind == "append":
        return kind, mail + rng.choice([b"\r\n", b" ", b"more\r\n", b"\r\n\r\nmore"])
    if kind == "cut":
        return kind, mail[:-rng.randrange(1, 40)]
    if kind == "field":
        fields.insert(at, b"X-Hop: 1")
    if kind == "swap":
        other = rng.randrange(len(fields))
        fields[at], fields[other] = fields[other], fields[at]
    if kind == "spaces":
        fields[at] = fields[at].replace(b" ", b" \t ") + b" "
    if kind == "case":
        name, _, value = fields[at].partition(b":")
        fields[at] = name.swapcase() + b":" + value
    if kind == "fold":
        fields[at] = fields[at].replace(b" ", b"\r\n ", 1)
    if kind == "second":
        fields.insert(rng.randrange(len(fields) + 1), rng.choice([b"From: b@example.com", b"Subject: new", fields[at]]))
    if kind == "remove" and len(fields) > 2:
        del fields[at]
    if kind == "tag":
        i = next(i for i, field in enumerate(fields) if field.lower().startswith(b"dkim-signature"))
        old, new = rng.choice([(b"v=1", b"v=2"), (b"; ", b";"), (b"; ", b" ;\t"), (b"c=", b"C="), (b"a=", b"a =\r\n "),
                               (b"relaxed", b"simple"), (b"sha256", b"sha1"), (b"d=", b"x=1; d="), (b"h=", b"h=from:")])
        fields[i] = fields[i].replace(old, new, 1)
    if kind == "end":
        return kind, head + gap + body.rstrip(b"\r\n \t") + rng.choice([b"", b"\r\n", b" \r\n", b"\r\n\r\n"])
    return kind, b"\r\n".join(fields) + gap + body


def main():
    program = Path(sys.argv[1]).resolve()
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else random.randrange(10**6)
    print("seed", seed, flush=True)
    rng = random.Random(seed)
    records, private = keys()
    names = [b"from", b"to", b"subject", b"date", b"message-id", b"mime-version", b"content-type", b"list-unsubscribe"]
    cases = []
    base = None
    for i in range(count):
        if i % 10 == 0:
            plain = letter(rng)
            key = rng.choice(sorted(private))
            covered = rng.choice([names, names + [b"from", b"subject", b"reply-to"], names[:4], [b"from"], names + [b"x-empty"]])
            modes = rng.choice([b"simple", b"relaxed"]), rng.choice([b"simple", b"relaxed"])
            base = dkim.sign(plain, key.encode(), b"example.org", private[key], canonicalize=modes, include_headers=covered,
                             signature_algorithm=b"ed25519-sha256" if key == "e1" else b"rsa-sha256",
                             length=rng.random() < 0.3) + plain
        kind, wire = ("nothing", base) if i % 10 == 0 else damage(rng, base)
        cases.append(dict(name=str(i), kind=kind, wire=wire.decode("latin1"), keys=records))

    answers = {}
    for start in range(0, count, 500):
        out = subprocess.run(["node", HERE / "mailauth.cjs"], input=json.dumps(cases[start:start + 500]).encode(),
                             capture_output=True, check=True)
        for line in out.stdout.splitlines():
            row = json.loads(line)
            answers.setdefault(row["name"], []).append(row["status"] == "pass")

    def lookup(owner, **_):
        return records.get(owner.decode().lower().rstrip("."), "").encode() or None

    tally, apart = Counter(), Counter()
    with tempfile.TemporaryDirectory() as folder:
        text = Path(folder) / "keys"
        text.write_text("".join(f"{owner}\t{txt}\n" for owner, txt in records.items()))
        for case in cases:
            wire = case["wire"].encode("latin1")
            if case["kind"] == "nothing":
                original = wire
            run = subprocess.run([program, text, "-"], input=wire, capture_output=True, timeout=60)
            ours = bool(re.search(rb"(?m)^(WHOLE|WEAK|NEAR|PART|OTHER|UNCLEAR) ", run.stdout))
            assert ours == (run.returncode in (0, 3, 4, 6)) and run.returncode in (0, 1, 3, 4, 5, 6), run
            try:
                theirs = bool(dkim.verify(wire, dnsfunc=lookup))
            except Exception:  # dkimpy lets several kinds out for a bad mail.
                theirs = False
            node = any(answers.get(case["name"], []))
            tally[case["kind"], ours] += 1
            if case["kind"] == "nothing":
                assert ours and theirs and node, (case["name"], ours, theirs, node, run.stdout)
            if not ours == theirs == node:
                first = run.stdout.decode().split("\n")[0]
                why = known(wire, first, ours, theirs, node)
                if not why and case["kind"] == "drop" and ours and node and not theirs:
                    # The original signed mail passed all three checks. Only the last pad is gone.
                    end = re.search(rb"\r\n(?![ \t])", original).start()
                    if original[end - 1:end] == b"=" and wire == original[:end - 1] + original[end:]:
                        why = "dkimpy requires the final base64 padding of the signature"
                apart[why or f"NOT KNOWN: we {ours}, dkimpy {theirs}, mailauth {node}: {first}"] += 1
                if not why and len(sys.argv) > 4:
                    (Path(sys.argv[4]) / f"{case['name']}.eml").write_bytes(wire)
    print(sum(tally.values()), "mails,", sum(n for (_, ours), n in tally.items() if ours), "hold")
    for why, n in sorted(apart.items()):
        print(n, why)
    return int(any(why.startswith("NOT KNOWN") for why in apart))


if __name__ == "__main__":
    sys.exit(main())
