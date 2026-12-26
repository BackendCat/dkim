"""Compare signed test mail against the CLI, authheaders and mailauth using local records."""

import base64
from collections import Counter
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import authheaders
from from_cases import Signer


def examples(rng, number):
    local = f"order{number}.{rng.getrandbits(32):08x}+shop"
    host = rng.choice(["example.org", "one.host.example", "a-shop.example", "mail.example.net", "xn--bcher-kva.example"])
    addr = local + "@" + host
    return [
        ("plain", "WHOLE", addr, {}),
        ("upper", "WHOLE", local + "@" + host.upper(), {}),
        ("named", "WHOLE", f"Paper Shop <{addr}>", {}),
        ("quoted", "WHOLE", f'"Paper Shop" <{addr}>', {}),
        ("fold", "WHOLE", f"Paper\r\n Shop <{addr}>", {}),
        ("unrelated", "OTHER", local + "@bank.example", {}),
        ("child", "NEAR", local + "@shop." + host, {}),
        ("tenant", "OTHER", local + "@two.host.example", {}),
        ("duplicate", "UNCLEAR", addr, {"before": f"From: {addr}\r\n"}),
        ("multi", "UNCLEAR", f"{addr}, sales@{host}", {}),
        ("different", "UNCLEAR", f"{addr}, sales@bank.example", {}),
        ("comment", "UNCLEAR", addr + " (orders)", {}),
        ("quoted-local", "UNCLEAR", f'"{local}"@{host}', {}),
        ("encoded", "WHOLE", f"=?UTF-8?Q?Caf=C3=A9?= <{addr}>", {}),
        ("punctuation", "WHOLE", f'"Paper & Shop, Inc. (sales)" <{addr}>', {}),
        ("display", "UNCLEAR", f'"sales@bank.example" <{addr}>', {}),
        ("dot", "UNCLEAR", addr + ".", {}),
        ("unicode", "UNCLEAR", local + "@b\u00fccher.example", {}),
        ("missing", "UNCLEAR", local, {}),
        ("long", "UNCLEAR", "a" * 65 + addr, {}),
        ("group", "UNCLEAR", f"Shop: {addr};", {}),
    ], host


def python_judge(wire, keys):
    def lookup(owner, **_):
        return keys[owner.decode().lower().rstrip(".")].encode()

    signed = authheaders.check_dkim(wire, dnsfunc=lookup)
    policy = authheaders.check_dmarc(wire, dkim_result=signed, dnsfunc=lambda *_: "v=DMARC1; p=reject; adkim=s")
    return (signed.result, policy.result), policy.header_from


def compare(program, path, count):
    signer = Signer()
    rng = random.Random(2612)
    totals = Counter()
    for start in range(0, count, 500):
        batch = []
        expected = []
        for n in range(start, min(count, start + 500)):
            rows, host = examples(rng, n)
            kind, word, value, options = rows[n % len(rows)]
            wire, keys = signer.sign(value, host, rng.choice(["simple", "relaxed"]), **options)
            path.write_text("".join(f"{owner} {txt}\n" for owner, txt in keys.items()))
            run = subprocess.run([program, path, "-"], input=wire, timeout=10, capture_output=True)
            assert run.returncode == {"WHOLE": 0, "NEAR": 4}.get(word, 6), (n, kind, run)
            assert run.stdout.startswith(word.encode() + b" field"), (n, kind, run)
            batch.append(dict(wire=base64.b64encode(wire).decode(), keys=keys))
            expected.append((kind, word, host, *python_judge(wire, keys)))

        judge = Path(__file__).with_name("from_judge.cjs")
        output = subprocess.check_output(["node", judge], input=json.dumps(batch).encode(), timeout=120)
        for row, (kind, word, host, py, seen) in zip(output.splitlines(), expected, strict=True):
            js = tuple(json.loads(row))
            assert py[0] == js[0] == "pass", (kind, py, js)
            if word != "UNCLEAR":
                answer = "pass" if word == "WHOLE" else "fail"
                assert js == ("pass", answer), (kind, host, js)
                # authheaders 0.16.3 stops at a hyphen, even in an A-label.
                if word == "WHOLE" and "-" in host:
                    assert seen == host.split("-")[0], (kind, host, seen)
                    answer = "fail"
                assert py == ("pass", answer), (kind, host, seen, py)
            totals[kind, word, py, js] += 1

    for row, total in sorted(totals.items()):
        print(total, *row)
    print(sum(totals.values()), "signed mails")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        compare(sys.argv[1], Path(folder) / "records", int(sys.argv[2]) if len(sys.argv) > 2 else 20000)
