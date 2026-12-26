"""Signed mailbox cases. Run with a folder containing the public OpenDMARC checkout to compare its table."""

import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import dkim
from nacl.signing import SigningKey


class Signer:
    def __init__(self):
        seed = SigningKey.generate()
        self.key = base64.b64encode(bytes(seed))
        self.txt = "v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()

    def sign(self, value, signer="example.org", mode="relaxed", before="", unsigned="", subject=True):
        headers = f"{before}From: {value}\r\nSubject: notice\r\n"
        message = (headers + "\r\nhello\r\n").encode()
        wanted = [b"subject"] * subject + [b"from"] * headers.count("From:")
        signature = dkim.sign(message, b"ed", signer.encode(), self.key,
                              canonicalize=(mode.encode(), b"simple"), include_headers=wanted,
                              signature_algorithm=b"ed25519-sha256")
        return unsigned.encode() + signature + message, {"ed._domainkey." + signer.lower(): self.txt}


# USENIX Security 2021, Shen et al. Figs 7-9. Chen et al. Figs 5-7. The inputs are local test mail.
def fixtures():
    signer = Signer()
    rows = [
        ("unrelated", "a@bank.example", "OTHER"),
        ("above", "a@news.example.org", "NEAR"),
        ("below", "a@example.org", "NEAR", {"signer": "mail.example.org"}),
        ("end-of-a-label", "a@ample.org", "OTHER"),
        ("sibling", "a@one.host.example", "OTHER", {"signer": "two.host.example"}),
        ("case", "Ac.C+tag@EXAMPLE.ORG", "WHOLE", {"signer": "Example.Org"}),
        ("quoted-name", '"Sales Team" <a@example.org>', "WHOLE"),
        ("folded", "Sales\r\n Team <a@example.org>", "WHOLE", {"mode": "simple"}),
        ("angle", "<a@example.org>", "WHOLE"),
        ("ascii-idn", "a@xn--bcher-kva.example", "WHOLE", {"signer": "XN--BCHER-KVA.example"}),
        ("unicode-idn", "a@b\u00fccher.example", "UNCLEAR", {"signer": "xn--bcher-kva.example"}),
        ("cyrillic-a", "a@ex\u0430mple.org", "UNCLEAR"),
        ("direction", "Sales\u202e <a@example.org>", "UNCLEAR"),
        ("two-signed", "a@example.org", "UNCLEAR", {"before": "From: b@else.example\r\n"}),
        ("twice-same", "a@example.org", "UNCLEAR", {"before": "From: a@example.org\r\n"}),
        ("hidden-fold", "a@example.org", "UNCLEAR", {"unsigned": "X-Note: x\r\n From: b@else.example\r\n"}),
        ("hidden-later", "a@example.org", "UNCLEAR", {"unsigned": "X-Note: x\r\n From:\r\n b@else.example\r\n"}),
        ("names-fold", "a@example.org", "WHOLE", {"unsigned": "X-Copy: h=to:\r\n from:to; i=@else.example\r\n"}),
        ("two-mailboxes", "a@example.org, b@example.org", "UNCLEAR"),
        ("two-domains", "a@example.org, b@else.example", "UNCLEAR"),
        ("display-address", '"a@bank.example" <a@example.org>', "UNCLEAR"),
        ("encoded-word", "=?UTF-8?Q?B=C3=BCro?= =?utf-8?b?0J7RgtC00LXQuw==?=\r\n <a@example.org>", "WHOLE"),
        ("punctuation", '"Shop, Inc. (sales) [EU]; tea & more" <a@example.org>', "WHOLE"),
        ("bare-punctuation", "Ann's 5 Teas/Example.org! <o'neil=40else.example@example.org>", "WHOLE"),
        ("bare-comma", "Shop, Inc. <a@example.org>", "UNCLEAR"),
        ("own-address-as-name", '"a@example.org" <a@example.org>', "WHOLE"),
        ("other-case-as-name", '"A@example.org" <a@example.org>', "UNCLEAR"),
        ("name-of-a-bank", '"bank.example" <a@example.org>', "WHOLE"),
        ("word-angle", "=?utf-8?B?PGFAYmFuay5leGFtcGxlPg==?= <a@example.org>", "UNCLEAR"),
        ("word-quoted", '"=?utf-8?Q?a=40bank.example?=" <a@example.org>', "UNCLEAR"),
        ("word-cut", "=?utf-8?Q?a=40bank\r\n .example?= <a@example.org>", "UNCLEAR"),
        ("word-control", "=?utf-8?Q?Shop=00?= <a@example.org>", "UNCLEAR"),
        ("word-charset", "=?utf-16be?B?AEA=?= <a@example.org>", "UNCLEAR"),
        ("word-utf-7", "=?utf-7?Q?a+AEA-bank.example?= <a@example.org>", "UNCLEAR"),
        ("word-bad-escape", "=?utf-8?Q?Shop=4?= <a@example.org>", "UNCLEAR"),
        ("word-end-alone", "Shop ?= <a@example.org>", "UNCLEAR"),
        ("comment", "a@example.org (B. Sales)", "WHOLE"),
        ("comment-address", "a@example.org (b@bank.example)", "UNCLEAR"),
        ("comment-first", "(sales) a@example.org", "UNCLEAR"),
        ("comment-open", "a@example.org (sales", "UNCLEAR"),
        ("comment-tail", "a@example.org (sales) b", "UNCLEAR"),
        ("nested", "Team (sales (office)) <a@example.org>", "UNCLEAR"),
        ("quoted-local", '"a"@example.org', "UNCLEAR"),
        ("brackets", "a@[192.0.2.1]", "UNCLEAR"),
        ("dot", "a@example.org.", "UNCLEAR"),
        ("double-dot", "a..b@example.org", "UNCLEAR"),
        ("bad-label", "a@-example.org", "UNCLEAR"),
        ("no-domain", "a", "UNCLEAR"),
        ("two-at", "a@b@example.org", "UNCLEAR"),
        ("group", "Team: a@example.org;", "UNCLEAR"),
        ("route", "<@else.example:a@example.org>", "UNCLEAR"),
        ("long-local", "a" * 65 + "@example.org", "UNCLEAR"),
        ("long-label", "a@" + "a" * 64 + ".org", "UNCLEAR"),
        ("greek-omicron", "a@example.\u03bfrg", "UNCLEAR"),
        ("ascii-lookalike", "a@examp1e.org", "OTHER"),
        ("invisible", "a@exam\u200bple.org", "UNCLEAR"),
        ("comment-inside", "a(team)@example.org", "UNCLEAR"),
        ("encoded-address", "=?UTF-8?Q?news=40bank.example?= <a@example.org>", "UNCLEAR"),
        ("null-member", "<a@example.org>, , <b@bank.example>", "UNCLEAR"),
        ("nul-byte", "a@example.org\x00", "UNREADABLE"),
        ("blank-fold", "a@example.org", "UNCLEAR", {"unsigned": "X-Note: x\r\n \t\r\n"}),
        ("spaced-name", "a@example.org", "UNCLEAR", {"unsigned": "X-Note : x\r\n"}),
        ("hyphen", "a@a-shop.example", "WHOLE", {"signer": "a-shop.example"}),
        ("max-local", "a" * 64 + "@example.org", "WHOLE"),
        ("max-label", "a@" + "a" * 63 + ".org", "OTHER"),
        ("max-field", "A" * 976 + " <a@example.org>", "WHOLE"),
        ("folded-addr", "a@\r\n example.org", "UNCLEAR"),
        ("case-duplicate", "a@example.org", "PART", {"unsigned": "fRoM: a@bank.example\r\n"}),
        ("long-raw", " " * 990 + "a@example.org", "UNCLEAR"),
        ("long-field", "A" * 980 + " <a@example.org>", "UNCLEAR"),
    ]
    symbols = {
        "cyrillic-a": "U+0430 CYRILLIC SMALL LETTER A",
        "greek-omicron": "U+03BF GREEK SMALL LETTER OMICRON",
        "direction": "U+202E RIGHT-TO-LEFT OVERRIDE",
        "invisible": "U+200B ZERO WIDTH SPACE",
        "ascii-idn": "xn-- label",
    }
    for name, value, word, *options in rows:
        wire, keys = signer.sign(value, **(options[0] if options else {}))
        expected = ["UNREADABLE header" if word == "UNREADABLE" else word + " field"]
        if name in symbols:
            expected.append(symbols[name])
        yield dict(name=name, wire=wire.decode("latin1"), keys=keys, now=int(time.time()) + 60,
                   passes=int(word != "UNREADABLE"), expected=expected, hidden=[], oracle=False)

    # Both signatures hold. One signs the author but misses Subject.
    # The signature covering Subject belongs to another domain, or to one below.
    partial, keys = signer.sign("a@example.org", subject=False)
    for name, domain, word in [("separate-signers", "service.example", "OTHER"), ("near-and-part", "mail.example.org", "NEAR")]:
        complete, other_keys = Signer().sign("a@example.org", signer=domain)
        offset = complete.index(b"\r\nFrom:") + 2
        assert partial.endswith(complete[offset:])
        wire = complete[:offset] + partial
        yield dict(name=name, wire=wire.decode("latin1"), keys={**keys, **other_keys},
                   now=int(time.time()) + 60, passes=2, expected=[f"{word} field 0", "PART field 1"],
                   hidden=[], oracle=False)


def opendmarc(program, root):
    signer = Signer()
    table = (root / "libopendmarc/tests/test_alignment.c").read_text()
    rows = re.findall(r'\{"([^"]+)",\s*"([^"]+)",\s*DMARC_RECORD_A_(\w+),\s*(-?\d+)\}', table)
    assert len(rows) == 10
    with tempfile.TemporaryDirectory() as folder:
        def check(value, domain):
            wire, keys = signer.sign(value, domain)
            path = Path(folder) / "records"
            path.write_text("".join(f"{k} {v}\n" for k, v in keys.items()))
            return subprocess.run([program, path, "-"], input=wire, capture_output=True, timeout=10)

        for addr, domain, rule, outcome in rows:
            run = check("a@" + addr, domain)
            print(rule, outcome, run.returncode, run.stdout.split()[0].decode())
            near = addr.endswith("." + domain) or domain.endswith("." + addr)
            assert run.returncode == (0 if addr == domain else 1 if domain.startswith(".") else 4 if near else 6)
        for kind in ("malformed", "reject"):
            lua = (root / f"opendmarc/tests/t-verify-multi-from-{kind}.lua").read_text()
            value = re.search(r'mt.header\(conn, "From", "([^"]+)"', lua)[1]
            run = check(value, "example.org")
            assert run.returncode == 6 and run.stdout.startswith(b"UNCLEAR")
            print(kind, "UNCLEAR")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        opendmarc(sys.argv[1], Path(sys.argv[2]))
    else:
        print(json.dumps(list(fixtures()), indent=2))
