"""Generate public fixtures, then run two verifiers with in-memory TXT answers."""

import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import dkim
import nacl.signing
from cryptography.hazmat.primitives import serialization as encoding
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).parent
CASES = []
NOW = int(time.time())
OWNER = "test._domainkey.example.org"


def case(name, wire, keys, passes, *expected, hidden=(), now=NOW, oracle=True):
    CASES.append(dict(name=name, wire=wire.decode("ascii"), keys=keys, now=now,
                      passes=passes, expected=expected, hidden=hidden, oracle=oracle))


def examples(folder):
    # RFC Editor plain text, sections A.2/C of RFC 6376 and A.2-3 of RFC 8463.
    def lines(number, start, end):
        text = (folder / str(number)).read_bytes().split(b"\n")
        return text[start - 1:end]

    def mail(number, start, end):
        return b"".join(line[3:] + b"\r\n" for line in lines(number, start, end))

    def txt(number, start, end):
        return b"".join(re.findall(b'"([^"]+)"', b"".join(lines(number, start, end)))).decode()

    old = mail(6376, 3596, 3617)
    simple = old.split(b"\r\n\r\n", 1)[1]
    assert base64.b64encode(hashlib.sha256(simple).digest()) == b"4bLNXImK9drULnmePzZNEBleUanJCX5PIsDIFoH4KTQ="
    case("rfc6376", old, {"brisbane._domainkey.example.com": txt(6376, 4018, 4022)}, 0)

    keys = {"brisbane._domainkey.football.example.com": txt(8463, 324, 324),
            "test._domainkey.football.example.com": txt(8463, 327, 330)}
    case("rfc8463", mail(8463, 350, 376), keys, 1, "pass #0", "fail #1", "rsa-policy", "signed #2 from")


def generated():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(encoding.Encoding.PEM, encoding.PrivateFormat.TraditionalOpenSSL,
                            encoding.NoEncryption())
    der = key.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
    keys = {OWNER: "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()}
    sender = b"From: a@example.org\r\n"
    subject = b"Subject: event\r\n"
    raw = sender + subject + b"\r\nhello\r\n"
    names = [b"from", b"subject"]

    def sign(message, headers=names, canon=(b"relaxed", b"simple"), length=True):
        return dkim.sign(message, b"test", b"example.org", pem, length=length,
                         canonicalize=canon, include_headers=headers) + message

    signed = sign(raw)
    case("base", signed, keys, 1, "body=7/7", "signed #1 from", "signed #2 subject")
    case("tail", signed + b"bye\r\n", keys, 1, "body=7/12", "unsigned-body=[7,12)", hidden=["bye"])
    case("subject", b"Subject: extra\r\n" + signed, keys, 1, "unsigned #0 subject",
         "signed #3 subject", hidden=["extra"])
    case("identical", subject + signed, keys, 1, "unsigned #0 subject", "signed #3 subject")
    case("from", b"From: b@example.org\r\n" + signed, keys, 1, "unsigned #0 from",
         "signed #2 from", hidden=["b@example.org"])
    case("changed-body", signed.replace(b"hello", b"world"), keys, 0, hidden=["world", "event"])
    case("changed-header", signed.replace(b"event", b"other"), keys, 0)
    case("reordered", signed.replace(sender + subject, subject + sender), keys, 1,
         "signed #2 from", "signed #1 subject")

    double = sign(sender + b"Subject: early\r\n" + raw[len(sender):], names + [b"subject"])
    case("both", double, keys, 1, "signed #3 subject", "signed #2 subject")
    case("swapped", double.replace(b"early", b"later").replace(b"event", b"early").replace(b"later", b"event"), keys, 0)
    over = sign(raw, names + [b"subject"])
    case("absent", over, keys, 1, "signed #2 subject")
    case("oversigned", subject + over, keys, 0)
    case("full", sign(raw, length=False) + b"bye\r\n", keys, 0)
    case("empty", sign(sender + b"\r\n", [b"from"]), keys, 1, "body=2/2")
    folded = sender + b"Subject:  a\t \r\n b \t\r\n\r\n\t a  b  \r\n\r\n"
    for header in (b"simple", b"relaxed"):
        for body in (b"simple", b"relaxed"):
            name = (header + b"-" + body).decode()
            wire = sign(folded, canon=(header, body))
            case(name, wire, keys, 1, "body=6/6" if body == b"relaxed" else "body=10/10")
            case(name + "-fold", wire.replace(b"a\t \r\n b", b"a b"), keys, int(header == b"relaxed"))
            case(name + "-spaces", wire.replace(b"a  b  ", b"a b"), keys, int(body == b"relaxed"))

    seed = nacl.signing.SigningKey.generate()
    ed = dkim.sign(raw, b"ed", b"example.org", base64.b64encode(bytes(seed)),
                   signature_algorithm=b"ed25519-sha256", include_headers=names)
    ed_keys = {"ed._domainkey.example.org": "k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()}
    case("ed25519", ed + raw, ed_keys, 1, "a=ed25519-sha256")
    case("mixed", ed + signed, {**ed_keys, **keys}, 2, "pass #0", "pass #1")
    custom(seed, ed_keys)
    case("revoked", signed, {OWNER: "v=DKIM1; p="}, 0, oracle=False)
    case("wrong-owner", signed, {"other._domainkey.example.org": keys[OWNER]}, 0, oracle=False)
    case("wrong-hash", signed, {OWNER: keys[OWNER] + "; h=sha1"}, 0, oracle=False)
    case("wrong-service", signed, {OWNER: keys[OWNER] + "; s=chat"}, 0, oracle=False)
    case("future", signed, keys, 0, now=1, oracle=False)
    case("duplicate", signed.replace(b"v=1;", b"v=1; v=1;"), keys, 0, oracle=False)
    case("sha1", signed.replace(b"rsa-sha256", b"rsa-sha1"), keys, 0, oracle=False)


def custom(seed, keys):
    # Sign known simple inputs to vary individual tags without invalidating b=.
    sender = b"From: a@example.org\r\n"
    body = b"hello\r\n"
    prefix = b"DKIM-Signature: v=1; a=ed25519-sha256; s=ed; d=example.org; "

    def sign(tags, covered=body, names=b"from", selected=sender):
        digest = base64.b64encode(hashlib.sha256(covered).digest())
        header = prefix + b"h=" + names + b"; bh=" + digest + b"; b="
        suffix = b"; " + tags
        signature = seed.sign(hashlib.sha256(selected + header + suffix).digest()).signature
        return header + base64.b64encode(signature) + suffix + b"\r\n" + sender + b"\r\n" + body

    def check(name, tags, passes, *expected, **options):
        case(name, sign(tags), keys, passes, *expected, now=100, oracle=False, **options)

    check("at-expiry", b"t=99; x=100", 1)
    check("expired", b"t=80; x=99", 0)
    check("inverted", b"t=100; x=100", 0)
    check("unknown", b"u=one; U=two", 1)
    check("repeated-extension", b"u=one; u=two", 0)
    check("invalid-tag", b"2a=one", 0)
    check("oversize", b"l=8", 0)
    check("overflow", b"l=" + b"9" * 76, 0)
    check("long-time", b"t=0000000000000", 0)
    check("wrong-identity", b"i=a@other.example.org.invalid", 0)
    check("parent", b"i=a@sub.example.org", 1)
    check("query", b"q=other", 0)
    case("strict-key", sign(b"i=a@sub.example.org"), {k: v + "; t=s" for k, v in keys.items()}, 0, oracle=False)
    case("zero", sign(b"l=0", b""), keys, 1, "body=0/7", hidden=["hello"], oracle=False)
    case("partial", sign(b"l=3", b"hel"), keys, 1, "body=3/7", "hel", hidden=["hello"], oracle=False)
    case("no-from", sign(b"z=From:test", names=b"date", selected=b""), keys, 0, oracle=False)
    case("body-change", sign(b"l=3", b"hel").replace(b"hello", b"help!"), keys, 1, "body=3/7", oracle=False)
    case("suffix-tag", sign(b"l=3", b"hel").replace(b"l=3", b"l=4"), keys, 0, oracle=False)
    case("extension-change", sign(b"x_tag=1").replace(b"x_tag=1", b"x_tag=2"), keys, 0, oracle=False)


def compare():
    judges = [item for item in CASES if item["oracle"]]
    answers = subprocess.check_output(["node", HERE / "mailauth.cjs"], input=json.dumps(judges).encode())
    rows = iter(json.loads(line) for line in answers.splitlines())
    for item in judges:
        def lookup(owner, **kwargs):
            return item["keys"][owner.decode().lower().rstrip(".")].encode()

        wire = item["wire"].encode()
        for index in range(wire.count(b"DKIM-Signature:")):
            try:
                py = dkim.DKIM(wire).verify(idx=index, dnsfunc=lookup)
            except dkim.ValidationError:
                py = False
            node = next(rows)
            assert node["name"] == item["name"]
            print(item["name"], index, py, node["status"], node.get("covered"), node.get("total"))
            expected = bool(item["passes"])
            assert py == (expected and item["name"] != "from")
            assert (node["status"] == "pass") == expected
    assert next(rows, None) is None


if __name__ == "__main__":
    examples(Path(sys.argv[1]))
    generated()
    compare()
    (HERE / "cases.json").write_text(json.dumps(CASES, indent=2) + "\n")
