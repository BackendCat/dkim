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


SHOWN = [b"from", b"sender", b"reply-to", b"to", b"cc", b"subject", b"date"]
FORM = [b"content-type", b"content-transfer-encoding", b"mime-version"]
STATUS = {"WHOLE": 0, "WEAK": 4, "NEAR": 4, "PART": 3, "OTHER": 6, "UNCLEAR": 6}


def modulus_bits(txt):
    """The size of an RSA key: the longest INTEGER in it."""
    der = base64.b64decode(re.search(r"\bp=([^;]*)", txt)[1])
    best = 0
    for at in range(len(der) - 4):
        if der[at] == 2 and der[at + 1] in (0x81, 0x82):
            wide = der[at + 1] - 0x80
            size = int.from_bytes(der[at + 2:at + 2 + wide], "big")
            if at + 2 + wide + size <= len(der):
                best = max(best, int.from_bytes(der[at + 2 + wide:at + 2 + wide + size], "big").bit_length())
    return best


def text_after(lines, title):
    """The bytes below a title. `|` is a line, and `+` a last one that has no end."""
    at = lines.index(title) + 1
    out = []
    while at < len(lines) and lines[at][:4] in ("  | ", "  + "):
        out.append((lines[at][2], unescape(lines[at][4:])))
        at += 1
    return out


# Character sets where a byte below 128 is never half of another character.
CHARSETS = r"us-ascii|utf-8|iso-8859-(?:[1-9]|1[35])|windows-125[0-7]|koi8-[ru]|gb2312|euc-kr"


def address_in_words(value):
    """Whether an encoded word can give an address to a program that decodes before it looks for one."""
    def shown(match):
        charset, kind, text = match.groups()
        try:
            text = base64.b64decode(text, validate=True) if kind in b"Bb" else re.sub(
                rb"=(..?)?", lambda m: bytes([int(m[1], 16)]), text)
        except (ValueError, TypeError):
            return match[0]
        return match[0] if re.search(rb"[\0-\x1f\x7f<>@]", text) else b""
    word = rb"=\?(" + CHARSETS.encode() + rb")\?([BbQq])\?([^?]*)\?="
    rest = re.sub(word, shown, value, flags=re.IGNORECASE)
    return b"=?" in rest or b"?=" in rest


def mailbox(raw, names):
    """An independent grammar over wire bytes, with no repair by a mail library."""
    if names.count(b"from") != 1:
        return None
    for header in raw:
        key, value = header.split(b":", 1)
        if re.search(rb"[ \t]", key) or re.search(rb"[\0-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
            return None
        if re.search(rb"\r\n[ \t]*(?:\r\n|\Z)", value) or re.search(rb"(?i)\r\n[ \t]+from[ \t]*:[^;]*@", value):
            return None
    field = raw[names.index(b"from")]
    if len(field) > 998:
        return None
    value = field.partition(b":")[2].replace(b"\r\n", b"").strip()
    if b":" in value or address_in_words(value):
        return None
    angled = re.fullmatch(rb"""(?:[^][\x80-\xff()<>:;@\\,"]*|"[^\x80-\xff<>@\\"]*"|"(?P<same>[^"]*)")[ \t]*<([^<>]+)>""", value)
    if angled and angled["same"] not in (None, angled[2]):
        return None
    behind = re.fullmatch(rb"""([^(]*?)[ \t]*\([^][\x80-\xff()<>:;@\\,"]*\)""", value)
    local, _, domain = (angled[2] if angled else behind[1] if behind else value).partition(b"@")
    if len(local) > 64 or not re.fullmatch(rb"[a-zA-Z0-9_+'=-]+(?:\.[a-zA-Z0-9_+'=-]+)*", local):
        return None
    label = rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain) > 253 or not re.fullmatch(label + rb"(?:\." + label + rb")+", domain.lower()):
        return None
    return local.decode(), domain.decode().lower()


def coverage(wire, text, keys):
    """Works out from the mail alone what each verdict that holds may say. Gives the status."""
    headers = wire.split(b"\r\n\r\n", 1)[0]
    raw = re.split(b"\r\n(?![ \t])", headers.rstrip(b"\r\n"))
    names = [line.split(b":", 1)[0].rstrip().lower() for line in raw]
    words = []
    for block in re.split(r"(?m)^(?=[A-Z]+ )", text):
        lines = block.splitlines()
        if not lines or lines[0].split()[0] not in STATUS:
            continue
        word, index, domain, selector, bits = re.fullmatch(
            r"(\w+) field (\d+): signed by (\S+) \(key (\S+), \w+ (\d+) bits\)", lines[0]).groups()
        index = int(index)
        assert names[index] == b"dkim-signature"
        sig = b"\r\n".join(part for _, part in text_after(lines, "  text of the signature field:"))
        tags = dict(part.strip().split(b"=", 1) for part in
                    sig.split(b":", 1)[1].split(b";") if part.strip())
        tags = {k.strip(): v.strip() for k, v in tags.items()}
        assert tags[b"b"] == b""
        assert tags[b"d"].decode().lower() == domain and tags[b"s"].decode().lower() == selector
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
        assert "  signed: " + ", ".join(f"{n.decode()} ({i})" for i, n in chosen) in lines, block
        for i, _ in chosen:
            field = b"\r\n".join(part for _, part in text_after(lines, f"  text of field {i}:"))
            assert field == canonical_field(raw[i], modes[0]), block
        assert len([line for line in lines if line.startswith("  text of field")]) == len(chosen)

        body = b"".join(part + b"\r\n" * (mark == "|") for mark, part in text_after(lines, "  signed text of the body:"))
        assert hashlib.sha256(body).digest() == base64.b64decode(tags[b"bh"])
        full = canonical_body(wire.partition(b"\r\n\r\n")[2], (modes + [b"simple"])[1])
        assert body == full[:len(body)] and len(body) == int(tags.get(b"l", len(full))) <= len(full)
        twice = {names[i] for i, _ in chosen}
        seen = [f"  NOT SIGNED: {n.decode()} ({i})" + ", added beside a signed one" * (n in twice) for i, n in slots.items() if n in SHOWN]
        if len(body) < len(full):
            seen.append(f"  NOT SIGNED: the last {len(full) - len(body)} of {len(full)} bytes of the body. Anybody can have added them")
            if len(full) - len(body) <= 256:
                assert lines[-1].startswith("  NOT SIGNED: ")
                assert unescape(lines[-1].removeprefix("  NOT SIGNED: ")) == full[len(body):]
                seen.append(lines[-1])
        else:
            assert f"  signed: the whole body, {len(full)} bytes" in lines, block
        assert [line for line in lines if line.startswith("  NOT SIGNED")] == seen, block
        form = [f"{n.decode()} ({i})" for i, n in slots.items() if n in FORM]
        assert [line for line in lines if line.startswith("  not signed: ")] == [
            "  not signed: " + ", ".join(form) + ". Changing it can make the same body look different"] * bool(form), block
        rest = [f"{n.decode()} ({i})" for i, n in slots.items() if n not in SHOWN + FORM]
        assert [line for line in lines if "seldom shown" in line] == [
            "  not signed, and seldom shown: " + ", ".join(rest)] * bool(rest), block

        txt = {k.lower().rstrip("."): v for k, v in keys.items()}.get(f"{selector}._domainkey.{domain}")
        assert txt, "it holds without a key of its name"
        size = 256 if "ed25519" in txt else modulus_bits(txt)
        assert size == int(bits), (size, bits)
        assert not re.search(r"\bt=[^;]*\by\b", txt), "a key with t=y counts for nothing"
        addr = mailbox(raw, names)
        if addr is None:
            right = "UNCLEAR"
            assert any(line.startswith("  From:") for line in lines), lines
        else:
            local, host = addr
            above, below = host.endswith("." + domain), domain.endswith("." + host)
            relation = ("same domain" if domain == host else "signed by a domain above it" if above else
                        "signed by a domain below it" if below else "another domain")
            assert f"  From ({names.index(b'from')}): {local}@{host} - {relation}" in lines, lines
            right = "WEAK" if "ed25519" not in txt and size < 2048 else "WHOLE"
            if domain != host:
                right = "NEAR" if above or below else "OTHER"
        if seen:
            right = "PART"
        assert word == right, (word, right)
        words.append(word)
    for word, status in STATUS.items():
        if word in words:
            return words, status
    return words, 5 if ": no-key: " in text else 1


def check(binary, item, folder):
    keys = folder / "keys"
    mail = folder / "mail"
    keys.write_text("".join(f"{owner}\t{txt}\n" for owner, txt in item["keys"].items()))
    wire = item["wire"].encode("latin1")
    mail.write_bytes(wire)
    args = [binary, keys, mail, "--time", str(item["now"]), "--show"]
    run = subprocess.run(args, capture_output=True, timeout=15)
    text = run.stdout.decode("ascii")
    if b"\r" not in wire:
        wire = wire.replace(b"\n", b"\r\n")
    words, status = coverage(wire, text, item["keys"])
    assert len(words) == item["passes"], text
    assert run.returncode == status, (run.returncode, status, run.stderr, text)
    for term in item["expected"]:
        assert term in text, (term, text)
    # An unsigned body ending may appear only on its own labelled line.
    if item["hidden"]:
        plain = subprocess.run(args[:-1], capture_output=True, timeout=15)
        assert plain.returncode == status
        for term in item["hidden"]:
            assert term.encode() not in plain.stdout
            for line in text.splitlines():
                if term in line:
                    assert line.startswith("  NOT SIGNED: ") and line == text.splitlines()[-1], line
    if item["name"] == "separate-signers":
        assert run.returncode == 3
        for domain, code in [("example.org", 3), ("service.example", 6)]:
            pinned = subprocess.run([*args, "--by", domain], capture_output=True, timeout=15)
            assert pinned.returncode == code and pinned.stdout == run.stdout, pinned
    if item["name"] == "unrelated":
        by = subprocess.run([*args, "--by", "example.org"], capture_output=True, timeout=15)
        assert by.returncode == 6 and by.stdout.startswith(b"OTHER"), by
    if item["name"] == "both":
        assert "subject (3), subject (2)" in text
    if item["name"] == "base":
        quiet = subprocess.check_output(args[:-1], timeout=15)
        assert b"hello" not in quiet and b"event" not in quiet
        assert "hello" in text and "event" in text
        files(args, wire, keys, mail)


def files(args, wire, keys, mail):
    """The input as people have it: from a pipe, large, empty, in LF, with keys as dig prints them."""
    def run(*call, **options):
        return subprocess.run([args[0], *call], capture_output=True, timeout=15, **options)

    time = args[3:5]
    assert run(keys, "-", *time, input=wire).returncode == 0
    assert run(keys, "-", *time, input=wire.replace(b"\r\n", b"\n")).returncode == 0
    large = run(keys, "-", *time, "--show", input=wire + (b"q" * 254 + b"\r\n") * 4096)
    assert b"the last 1048576 of 1048583 bytes" in large.stdout and b"q" * 100 not in large.stdout
    assert large.returncode == 3
    for size in (256, 257):
        extra = b"\x1b[2J\\" + b"q" * (size - 7) + b"\r\n"
        shown = run(keys, "-", *time, "--show", input=wire + extra)
        assert shown.returncode == 3 and b"\x1b" not in shown.stdout
        assert (br"  NOT SIGNED: \x1b[2J\\" in shown.stdout) == (size == 256)
    # The status is for one domain. A forger's own signature must not count for somebody else.
    mine = run(keys, mail, *time, "--by", "Example.ORG.")
    assert mine.returncode == 0 and b"Compare" not in mine.stdout
    # A wrapper supplies a default before the files, the caller adds an option after them.
    for flag, default, other in (("--by", "example.org", "example.com"), ("--time", time[1], "0")):
        for left, right in ((default, other), (other, default)):
            for inputs in ((keys, mail), ("missing-keys", "missing-mail")):
                bad = run(flag, left, *inputs, flag, right)
                assert bad.returncode == 2 and not bad.stdout and flag.encode() in bad.stderr, bad
        missing = run(flag, default, keys, mail, flag)
        assert missing.returncode == 2 and not missing.stdout and flag.encode() in missing.stderr, missing
    for domain, seconds in (("example.org", time[1]), ("EXAMPLE.Org.", "0" + time[1])):
        same = run("--by", domain, *time, keys, "--by", "example.org", mail, "--time", seconds)
        assert (same.returncode, same.stdout, same.stderr) == (0, mine.stdout, b""), same
    for option in (("--by", "example.com"), time, ("--show",)):
        for call in ((*option, "--names", mail), ("--names", mail, *option)):
            bad = run(*call)
            assert bad.returncode == 2 and not bad.stdout, bad
            assert b"--names" in bad.stderr and option[0].encode() in bad.stderr, bad
    twice = run(keys, mail, "--compare", mail, "--compare", mail)
    assert twice.returncode == 2 and not twice.stdout and b"only one earlier copy" in twice.stderr
    for other in ("example.com", "sub.example.org", "ample.org"):
        none = run(keys, mail, *time, "--by", other)
        assert none.returncode == 1 and f"NONE of the signatures says {other}" in none.stdout.decode()
    # A file that isn't there, no mail, no such option: no word that looks like a verdict.
    for call in ([keys, "-"], [keys, "nothing"], ["nothing", mail], [keys], [keys, mail, "--all"],
                 [keys, mail, "--time"], [keys, mail, "--time", "1s"],
                 [keys, mail, "--by"], [keys, mail, "--by", "a@example.org"], [keys, mail, "--by", ""]):
        bad = run(*call, input=b"")
        assert bad.returncode == 2 and not bad.stdout and bad.stderr, call
    with open("/dev/full", "wb") as full:
        assert subprocess.run(args, stdout=full, stderr=subprocess.DEVNULL, timeout=15).returncode == 2

    owner, txt = keys.read_text().rstrip("\n").split("\t")
    names = run("--names", mail)
    assert names.stdout.decode() == owner + " TXT\n" and names.returncode == 0
    parts = [txt[i:i + 200].replace(";", "\\;") for i in range(0, len(txt), 200)]
    answer = " ".join(f'"{part}"' for part in parts)
    keys.write_text(f";; a comment\n{owner}.\t\t300\tIN\tCNAME\tk1.example.net.\nk1.example.net.\t60\tIN\tTXT\t{answer}\n")
    assert run(keys, mail, *time).returncode == 0
    keys.write_text(f"{owner}. IN TXT {answer}\n" * 2)
    assert run(keys, mail, *time).returncode == 0
    keys.write_text(f"{owner} {txt}\n{owner} {txt}; n=other\n")
    twice = run(keys, mail, *time)
    assert twice.returncode == 1 and b"two-keys" in twice.stdout
    keys.write_text("")
    none = run(keys, mail, *time)
    assert none.returncode == 5 and b"no-key" in none.stdout
    keys.write_text(f'{owner}. IN TXT "cut\n')
    assert run(keys, mail, *time).returncode == 2


def names(binary):
    """What --names prints goes to another program, so nothing of the mail may get into it."""
    def ask(selectors):
        fields = b"".join(b"DKIM-Signature: v=1; d=example.org; s=" + s + b"\r\n" for s in selectors)
        run = subprocess.run([binary, "--names", "-"], input=fields + b"\r\nhi\r\n", capture_output=True, timeout=15)
        return run.returncode, run.stdout.decode().splitlines()

    bad = [b"$(id)", b"-f", b"a b", b"a\r\n b", b"@1.1.1.1", b"a/b", b"a\\b", b"", b"a..b", b"a'b", b"\xc3\xa4", b"a" * 64, b"a" * 60 + b"." + b"b" * 60 + b"." + b"c" * 60 + b"." + b"d" * 60]
    response = ask(bad)
    assert response == (1, []), response
    assert ask([b"S_1.x-y", b"s_1.X-y"]) == (0, ["s_1.x-y._domainkey.example.org TXT"])
    status, lines = ask([b"s%d" % i for i in range(100)])
    assert status == 0 and lines == [f"s{i}._domainkey.example.org TXT" for i in range(20)]


def copies(binary, folder):
    keys, first, second = (folder / name for name in ("keys", "first", "second"))
    keys.write_bytes(b"")
    first.write_bytes(b"From: a@example.org\r\n\r\na b\r\n")
    second.write_bytes(b"Received: here\r\nFrom: a@example.org\r\n\r\na  b\r\n")
    call = [binary, keys, second]
    plain = subprocess.run(call, capture_output=True, timeout=15)
    pair = subprocess.run([*call, "--compare", first], capture_output=True, timeout=15)
    assert plain.returncode == pair.returncode == 1 and plain.stdout == pair.stdout
    assert b"added received" in pair.stderr
    assert b"simple body first differs at byte 2 " in pair.stderr
    assert b"relaxed body unchanged" in pair.stderr

    # Only the later duplicate changes. Never print its value or the body.
    prefix = b"X-" + b"x" * 62
    for path, suffix in [(first, b"a"), (second, b"b")]:
        path.write_bytes(b"From: a@example.org\r\nX: one\r\nX: two\r\n\t\x1b[2K" + suffix +
                         b"\r\n" + prefix + suffix + b": value\r\n\r\n\x1b[2K\r\n")
    pair = subprocess.run([*call, "--compare", first], capture_output=True, timeout=15)
    assert pair.returncode == 1 and pair.stdout == plain.stdout
    assert b"  changed x\n" in pair.stderr and b"  simple body unchanged\n" in pair.stderr
    assert b"removed " + prefix.lower() + b"... (first field 3)" in pair.stderr
    assert b"added " + prefix.lower() + b"... (received field 3)" in pair.stderr
    assert all(c == 10 or 32 <= c <= 126 for c in pair.stderr + pair.stdout)
    missing = subprocess.run([*call, "--compare", folder / "absent\n\x1b"], capture_output=True, timeout=15)
    assert missing.returncode == 2 and missing.stderr.count(b"\n") == 1 and b"\x1b" not in missing.stderr
    with open("/dev/full", "wb") as full:
        failed = subprocess.run([*call, "--compare", first], stdout=subprocess.PIPE, stderr=full, timeout=15)
        assert failed.returncode == 2 and not failed.stdout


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
        try:
            copies(sys.argv[1], Path(folder))
        except AssertionError:
            failures.append("copies")
    names(sys.argv[1])
    print(len(cases) + 1, "cases,", len(failures), "failures", failures)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
