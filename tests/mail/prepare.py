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
from from_cases import fixtures
import nacl.signing
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization as encoding
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = Path(__file__).parent
CASES = []
NOW = int(time.time()) + 120
OWNER = "test._domainkey.example.org"


def case(name, wire, keys, passes, *expected, hidden=(), now=NOW, oracle=True):
    CASES.append(dict(name=name, wire=wire.decode("latin1"), keys=keys, now=now,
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
    old_keys = {"brisbane._domainkey.example.com": txt(6376, 4018, 4022)}
    case("rfc6376-a1", mail(6376, 3543, 3553), {}, 0, "UNSIGNED", oracle=False)
    case("rfc6376", old, old_keys, 0, "body-changed")
    case("rfc6376-a3", mail(6376, 3666, 3692), old_keys, 0, "FAILS field 2", "body-changed")

    keys = {"brisbane._domainkey.football.example.com": txt(8463, 324, 324),
            "test._domainkey.football.example.com": txt(8463, 327, 330)}
    case("rfc8463", mail(8463, 350, 376), keys, 2, "WHOLE field 0", "WEAK field 1", "from (2)")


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
    case("base", signed, keys, 1, "the whole body, 7 bytes", "from (1)", "subject (2)")
    case("tail", signed + b"bye\r\n", keys, 1, "PART", "the last 5 of 12 bytes", hidden=["bye"])
    case("subject", b"Subject: extra\r\n" + signed, keys, 1, "NOT SIGNED: subject (0)",
         "subject (3)", hidden=["extra"])
    case("identical", subject + signed, keys, 1, "NOT SIGNED: subject (0)", "subject (3)")
    case("from", b"From: b@example.org\r\n" + signed, keys, 1, "NOT SIGNED: from (0)",
         "from (2)", hidden=["b@example.org"])
    case("changed-body", signed.replace(b"hello", b"world"), keys, 0, "body-changed", hidden=["world", "event"])
    case("changed-header", signed.replace(b"event", b"other"), keys, 0, "header-changed")
    case("mime", b"Content-Type: text/html\r\nX-Hop: 1\r\n" + signed, keys, 1, "WHOLE", "  not signed: content-type (0). ",
         "seldom shown: x-hop (1)")
    case("reordered", signed.replace(sender + subject, subject + sender), keys, 1,
         "from (2)", "subject (1)")

    double = sign(sender + b"Subject: early\r\n" + raw[len(sender):], names + [b"subject"])
    case("both", double, keys, 1, "subject (3)", "subject (2)")
    case("swapped", double.replace(b"early", b"later").replace(b"event", b"early").replace(b"later", b"event"), keys, 0)
    over = sign(raw, names + [b"subject"])
    case("absent", over, keys, 1, "subject (2)")
    case("oversigned", subject + over, keys, 0)
    case("full", sign(raw, length=False) + b"bye\r\n", keys, 0)
    case("empty", sign(sender + b"\r\n", [b"from"]), keys, 1, "the whole body, 2 bytes")
    folded = sender + b"Subject:  a\t \r\n b \t\r\n\r\n\t a  b  \r\n\r\n"
    for header in (b"simple", b"relaxed"):
        for body in (b"simple", b"relaxed"):
            name = (header + b"-" + body).decode()
            wire = sign(folded, canon=(header, body))
            case(name, wire, keys, 1, "the whole body, 6 bytes" if body == b"relaxed" else "the whole body, 10 bytes")
            case(name + "-fold", wire.replace(b"a\t \r\n b", b"a b"), keys, int(header == b"relaxed"))
            case(name + "-spaces", wire.replace(b"a  b  ", b"a b"), keys, int(body == b"relaxed"))

    seed = nacl.signing.SigningKey.generate()
    ed = dkim.sign(raw, b"ed", b"example.org", base64.b64encode(bytes(seed)),
                   signature_algorithm=b"ed25519-sha256", include_headers=names)
    ed_keys = {"ed._domainkey.example.org": "k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()}
    case("ed25519", ed + raw, ed_keys, 1, "Ed25519 256 bits")
    case("mixed", ed + signed, {**ed_keys, **keys}, 2, "WHOLE field 0", "WHOLE field 1")
    custom(seed, ed_keys)
    pkcs = key.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.PKCS1)
    case("bare-rsa", signed, {OWNER.upper() + ".": "p=" + base64.b64encode(pkcs).decode()},
         1, "by example.org", oracle=False)
    for name, bad in [("der-extra", der + b"\0"), ("der-short", der[:-1]),
                      ("der-oid", der.replace(bytes.fromhex("2a8648"), bytes.fromhex("2a8649")))]:
        case(name, signed, {OWNER: "p=" + base64.b64encode(bad).decode()}, 0, oracle=False)
    case("multiple-txt", signed, {**keys, OWNER + ".": keys[OWNER] + "; n=other"}, 0, "two-keys", oracle=False)
    case("key-version", signed, {OWNER: keys[OWNER].replace("v=DKIM1; k=rsa", "k=rsa; v=DKIM1")},
         0, "key-version", oracle=False)
    case("duplicate-public", signed, {OWNER: keys[OWNER] + "; p=abcd"}, 0, oracle=False)
    case("extra-hash-star", signed, {OWNER: keys[OWNER] + "; h=*:sha256"}, 0, oracle=False)
    case("bad-key-flags", signed, {OWNER: keys[OWNER] + "; t=*"}, 0, oracle=False)
    case("testing", signed, {OWNER: keys[OWNER] + "; t=y"}, 0, "testing", oracle=False)
    case("mixed-errors", b"DKIM-Signature: bad\r\n" + signed, keys, 1, "FAILS field 0", "WHOLE field 1", oracle=False)
    case("bare-lf", signed.replace(b"\r\n", b"\n"), keys, 1, "WHOLE", oracle=False)
    case("mixed-lines", signed + b"end\n", keys, 0, "UNREADABLE line-ends", oracle=False)
    case("mailbox", b"From a@example.org Thu Jan  1 00:00:00 1970\r\n" + signed, keys, 0, "UNREADABLE mailbox", oracle=False)
    case("orphan", b" bad\r\n" + signed, keys, 0, "UNREADABLE header", oracle=False)
    case("bad-name", b"X\r\n : bad\r\n" + signed, keys, 0, "UNREADABLE header", oracle=False)
    case("nul-header", b"X: bad\x00name\r\n" + signed, keys, 0, "UNREADABLE header", oracle=False)
    case("non-ascii", sign(sender + b"Subject: \x1b\xff\\\r\n\r\n\x00\xff\r\n"), keys,
         1, r"\x1b\xff\\", r"\x00\xff", oracle=False)
    for size, exponent in [(1024, 65537), (1024, 3), (1536, 65537), (2047, 65537), (2048, 3), (3072, 65537), (4096, 65537)]:
        other = rsa.generate_private_key(public_exponent=exponent, key_size=size)
        pem = other.private_bytes(encoding.Encoding.PEM, encoding.PrivateFormat.TraditionalOpenSSL,
                                  encoding.NoEncryption())
        pub = other.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
        case(f"rsa-{size}-e{exponent}", sign(raw), {OWNER: "p=" + base64.b64encode(pub).decode()}, 1,
             f"{'WEAK' if size < 2048 else 'WHOLE'} field 0", f"RSA {size} bits")
    small = rsa.RSAPublicNumbers(65537, (1 << 1022) + 1).public_key()
    pub = small.public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
    case("rsa-1023", signed, {OWNER: "p=" + base64.b64encode(pub).decode()}, 0, "key-size", oracle=False)
    case("revoked", signed, {OWNER: "v=DKIM1; p="}, 0, "revoked", oracle=False)
    case("wrong-owner", signed, {"other._domainkey.example.org": keys[OWNER]}, 0, "no-key", oracle=False)
    case("wrong-hash", signed, {OWNER: keys[OWNER] + "; h=sha1"}, 0, oracle=False)
    case("wrong-service", signed, {OWNER: keys[OWNER] + "; s=chat"}, 0, oracle=False)
    case("future", signed, keys, 0, "future", now=1, oracle=False)
    case("duplicate", signed.replace(b"v=1;", b"v=1; v=1;"), keys, 0, oracle=False)
    case("sha1", signed.replace(b"rsa-sha256", b"rsa-sha1"), keys, 0, "sha1", oracle=False)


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
        case(name, sign(tags), keys, passes, *expected, oracle=False, **{"now": 1000, **options})

    # The clocks may differ by 300 seconds.
    check("at-expiry", b"t=900; x=1000", 1)
    check("late", b"t=600; x=700", 1)
    check("expired", b"t=600; x=699", 0, "expired")
    check("early", b"t=1300", 1)
    check("not-yet", b"t=1301", 0, "future")
    check("early-expiring", b"t=1300; x=1301", 1)
    check("clock-zero", b"t=300; x=301", 1, now=0)
    check("inverted", b"t=1000; x=1000", 0, "malformed")
    check("unknown", b"u=one; U=two", 1)
    check("repeated-extension", b"u=one; u=two", 0)
    check("invalid-tag", b"2a=one", 0)
    check("oversize", b"l=8", 0, "body-cut")
    check("overflow", b"l=" + b"9" * 76, 0)
    check("long-time", b"t=0000000000000", 0)
    check("wrong-identity", b"i=a@other.example.org.invalid", 0)
    check("parent", b"i=a@sub.example.org", 1)
    check("query", b"q=other", 0)
    check("query-empty", b"q=bad::dns/txt", 0)
    check("copy-malformed", b"z=From", 0)
    check("copy-bad-escape", b"z=Subject:=GG", 0)
    check("copy-diagnostic", b"z=From:other=40example.org|Subject:copied", 1)
    check("quoted-identity", b'i="a@b"@example.org', 1)
    check("bad-local", b"i=a..b@example.org", 0)
    check("bad-escape", b"i=a=zz@example.org", 0)
    check("empty-local", b"i=@example.org", 1)
    check("boundary", b"i=a@notexample.org", 0)
    check("query-extension", b"q=other/one:dns/txt", 1)
    check("bad-mode", b"c=relaxed/unknown", 0)
    check("bad-length", b"l=+7", 0)
    check("whitespace", b"l=7;  ", 1)
    check("max-count", b"l=18446744073709551615", 0)
    check("wrap-count", b"l=18446744073709551623", 0)
    case("folded-b", sign(b"x=1001").replace(b"; b=", b"; b=\r\n ").replace(b"; x=", b" \t; x="),
         keys, 1, "b=; x=", now=1000, oracle=False)
    case("partial-crlf", sign(b"l=6", b"hello\r"), keys, 1, r"  + hello\x0d", oracle=False)
    case("empty-relaxed", sign(b"c=simple/relaxed", b"").replace(body, b" \t\r\n\r\n"),
         keys, 1, "the whole body, 0 bytes", oracle=False)
    case("empty-h", sign(b"l=7", names=b"from:"), keys, 0, oracle=False)
    case("missing-from", sign(b"l=7", selected=b"").replace(sender, b""), keys, 0, oracle=False)
    case("active-excluded", sign(b"l=7", names=b"from:dkim-signature"), keys, 1, oracle=False)
    other = b"DKIM-Signature: bad\r\n"
    lower = sign(b"l=7", names=b"from:dkim-signature", selected=sender + other)
    case("signed-prior", other + lower, keys, 1, "dkim-signature (0)", "WHOLE field 1", oracle=False)
    case("strict-key", sign(b"i=a@sub.example.org"), {k: v + "; t=s" for k, v in keys.items()}, 0, oracle=False)
    case("zero", sign(b"l=0", b""), keys, 1, "the last 7 of 7 bytes", hidden=["hello"], oracle=False)
    case("partial", sign(b"l=3", b"hel"), keys, 1, "the last 4 of 7 bytes", "hel", hidden=["hello"], oracle=False)
    case("no-from", sign(b"z=From:test", names=b"date", selected=b""), keys, 0, "no-from", oracle=False)
    case("body-change", sign(b"l=3", b"hel").replace(b"hello", b"help!"), keys, 1, "the last 4 of 7 bytes", oracle=False)
    case("suffix-tag", sign(b"l=3", b"hel").replace(b"l=3", b"l=4"), keys, 0, oracle=False)
    case("extension-change", sign(b"x_tag=1").replace(b"x_tag=1", b"x_tag=2"), keys, 0, oracle=False)


def encodings():
    """Signatures over a wrong encoding (RFC 8017 section 9.2), which only the owner of a key can make."""
    sender = b"From: a@example.org\r\n"
    body = b"hello\r\n"
    for size in (1024, 1536, 2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=size)
        n, d, k = key.public_key().public_numbers().n, key.private_numbers().d, size // 8
        pub = key.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
        keys = {OWNER: "p=" + base64.b64encode(pub).decode()}
        digest = base64.b64encode(hashlib.sha256(body).digest())
        header = b"DKIM-Signature: v=1; a=rsa-sha256; s=test; d=example.org; h=from; bh=" + digest + b"; b="
        done = hashlib.sha256(sender + header).digest()
        info = bytes.fromhex("3031300d060960864801650304020105000420") + done
        bare = bytes.fromhex("302f300b0609608648016503040201") + b"\x04\x20" + done
        wrong = info[:-1] + bytes([info[-1] ^ 1])

        def padded(text):
            return b"\0\1" + b"\xff" * (k - 3 - len(text)) + b"\0" + text

        good = pow(int.from_bytes(padded(info), "big"), d, n)
        forms = {
            "right": padded(info), "other-digest": padded(wrong), "without-null": padded(bare),
            "digest-alone": padded(done), "type-2": b"\0\2" + padded(info)[2:],
            "short-padding": b"\0\1" + b"\xff" * 7 + b"\0" + info + b"\0" * (k - 10 - len(info)),
            "tail": b"\0\1" + b"\xff" * 8 + b"\0" + info + b"\0" * (k - 11 - len(info)),
            "hole": padded(info)[:9] + b"\xfe" + padded(info)[10:],
        }
        signed = {name: pow(int.from_bytes(form, "big"), d, n).to_bytes(k, "big") for name, form in forms.items()}
        signed["longer"] = b"\0" + good.to_bytes(k, "big")
        signed["zero"] = bytes(k)
        signed["modulus"] = n.to_bytes(k, "big")
        if good + n < 1 << size:
            signed["plus-modulus"] = (good + n).to_bytes(k, "big")
        for name, signature in signed.items():
            try:
                key.public_key().verify(signature, sender + header, padding.PKCS1v15(), hashes.SHA256())
                openssl = True
            except InvalidSignature:
                openssl = False
            assert openssl == (name == "right"), (size, name, openssl)
            wire = header + base64.b64encode(signature) + b"\r\n" + sender + b"\r\n" + body
            case(f"rsa-{size}-{name}", wire, keys, int(openssl), "" if openssl else "header-changed", oracle=False)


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
    encodings()
    compare()
    CASES.extend(fixtures())
    (HERE / "cases.json").write_text(json.dumps(CASES, indent=2) + "\n")
