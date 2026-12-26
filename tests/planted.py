"""Plants one fault at a time. The proved build has to refuse it at a named function, or the mail tests at a named case.

    python3 tests/planted.py [NAME...]

It changes files of this checkout and puts them back, so it wants one without changes. TEST_COMMAND is what runs the mail
tests with all proofs. Without it: bazel test --test_output=all //tests/mail
"""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
COMMAND = shlex.split(os.environ.get("TEST_COMMAND", "bazel test --test_output=all //tests/mail"))

# Name, file, text, what stands there instead, and who has to notice: a function whose goals fail, or a case.
FROM_FAULTS = [
    ("two From positions", "evidence/src/lib.rt", "j != i && names[j]", "j < i && names[j]", "unique_from"),
    ("two signed slots", "evidence/src/lib.rt", "j != k && fields[j]", "j < k && fields[j]", "unique_slot"),
    ("empty local atom", "evidence/src/lib.rt", "b == 46 && !dot", "b == 46", "local_part"),
    ("address in a name", "evidence/src/lib.rt", "b == 62 || b == 64 ||", "b == 62 ||", "name_byte"),
    ("the end of a label", "evidence/src/lib.rt", "    name.push(46);\n", "    name.push(child[name.len()]);\n", "below"),
    ("another domain", "evidence/src/lib.rt", "host(signer) && same(&addr.1, &wire::name(signer))", "host(signer)", "compare_from"),
    ("two mailbox separators", "evidence/src/lib.rt", "parts.len() == 1 && local_part", "parts.len() >= 1 && local_part", "mailbox"),
    ("trust a list signature", "cli/src/main.rs", 'Some(Signer::Other) => Alignment::Other', 'Some(Signer::Other) => Alignment::Same', "unrelated"),
    ("trust an unreadable name", "cli/src/main.rs", 'None => Alignment::Unclear', 'None => Alignment::Same', "group"),
    ("an address in an encoded word", "src/words.rs", "b'<' | b'>' | b'@' | 127", "127", "word-angle"),
    ("any character set", "src/words.rs", "if !PLAIN.iter()", "if charset.is_empty() && !PLAIN.iter()", "word-utf-7"),
    ("above is below", "src/lib.rs", "evidence::below(&addr.1, claim.domain.as_bytes())", "evidence::below(claim.domain.as_bytes(), &addr.1)", "above"),
    ("NEAR counts as another domain", "cli/src/main.rs", '=> Alignment::Near', '=> Alignment::Other', "below"),
    ("names in h= taken for From", "src/lib.rs", "if address && text.len()", "if text.len()", "names-fold"),
    ("a part before a near signer", "cli/decision/src/lib.rt", "previous == 4 || code == 4", "(previous == 4 || code == 4) && previous != 3 && code != 3", "consider"),
    ("accept ambiguous folds", "src/lib.rs", "!clear_headers(fields)", "false", "hidden-fold"),
    ("skip From when pinned", "cli/src/main.rs", "consider(status, pin, view.domain().as_bytes(), finding(&view))", 'consider(status, pin, view.domain().as_bytes(), if by.is_some() { Finding::Holds(true, Alignment::Same, false) } else { finding(&view) })', "unrelated"),
]

FAULTS = FROM_FAULTS + [
    ("last domain wins", "cli/src/main.rs", "by.as_ref().is_some_and(|old| old != &domain)", "false", "base"),
    ("last time wins", "cli/src/main.rs", "now.is_some_and(|old| old != seconds)", "false", "base"),
    ("lookup ignores domain", "cli/src/main.rs", "by.is_some() || now.is_some() || show", "now.is_some() || show", "base"),
    ("drop argument error", "cli/src/main.rs", "std::process::exit(status);", "std::process::exit(if status == 2 { 0 } else { status });", "base"),
    ("drop other domain status", "cli/src/main.rs", "std::process::exit(status);", "std::process::exit(if status == 6 { 0 } else { status });", "unrelated"),
    ("skip duplicates", "cli/src/main.rs", 'entry[side].push((name, value));', 'if entry[side].is_empty() { entry[side].push((name, value)); }', "copies"),
    ("reversed comparison", "cli/src/main.rs", 'compare(&mail(name)?, &received)?', 'compare(&received, &mail(name)?)?', "copies"),
    ("late difference", "cli/src/main.rs", 'take_while(|(a, b)| a == b).count()', 'take_while(|(a, b)| a == b).count() + 1', "copies"),
    ("only simple form", "cli/src/main.rs", '("relaxed", true)', '("relaxed", false)', "copies"),
    ("no field names", "cli/src/main.rs", 'changed.iter().take(20)', 'changed.iter().take(0)', "copies"),
    ("comparison on stdout", "cli/src/main.rs", 'std::io::stderr().write_all(out.as_bytes())', 'std::io::stdout().write_all(out.as_bytes())', "copies"),
    ("a digest without its last byte", "rsa/src/lib.rt", "extend_from_slice(digest)", "extend_from_slice(&digest[..31])", "digest_info"),
    ("small RSA keys", "rsa/src/lib.rt", "if !allowed(n, e)", "if n.len() < 64 && !allowed(n, e)", "verify"),
    ("2047 bits aren't weak", "rsa/src/lib.rt", "n.len() == 256 && n[0] < 128)\n", "n.len() == 256 && n[0] < 64)\n", "weak"),
    ("a field signs twice", "wire/src/lib.rt", "available[i] = Vec::new();", "", "pick"),
    ("fields from the top", "wire/src/lib.rt", "return Some(i);", "return bottom(&names[..i], wanted);", "bottom"),
    ("a changed end of a tag", "syntax/src/lib.rt", "blank.push(59);", "blank.push(32);", "insert"),
    ("a tag twice", "syntax/src/lib.rt", " && !seen(&name, &tags)", "", "insert"),
    ("l= ignored", "syntax/src/lib.rt", "Some(text) => Some(Some(decimal(&text, 76)?)),", "Some(_) => Some(None),", "limit"),
    ("an hour of tolerance", "syntax/src/lib.rt", "if n < 300 { 0 } else { n - 300 }", "if n < 3600 { 0 } else { n - 3600 }", "early"),
    ("Cc isn't asked for", "evidence/src/lib.rt", ' || name == b"cc"', "", "shown"),
    ("whole in spite of a tail", "evidence/src/lib.rt", "    if covered != total {\n        return false;\n    }\n", "", "whole"),
    ("a From that isn't signed", "evidence/src/lib.rt", 'names[f.0].as_slice() == b"from"', 'names[f.0].as_slice() == b"to"', "author"),
    ("a key of another name", "src/lib.rs", ".eq_ignore_ascii_case(owner)", ".ends_with(&owner[4..])", "wrong-owner"),
    ("two keys", "src/lib.rs", "other != txt.as_bytes()", "other == b\"\"", "multiple-txt"),
    ("a key for tests", "src/lib.rs", "    if testing {\n", "    if testing && weak {\n", "testing"),
    ("a key for something else", "src/key.rs", 'if !listed(service, b"email")?', 'if listed(service, b"email")?', "wrong-service"),
    ("a strict key for a subdomain", "src/key.rs", 'if listed(flags, b"s")? && subdomain', 'if listed(flags, b"s")? && !subdomain', "strict-key"),
    ("a field that isn't named", "cli/src/main.rs", "if view.unsigned(i)", "if i != 0 && view.unsigned(i)", "subject"),
    ("a stranger's signature counts", "cli/src/main.rs", 'let pin = by.as_deref().unwrap_or("").as_bytes();', 'let pin: &[u8] = b"";', "base"),
]


def main():
    if subprocess.run(["git", "status", "--porcelain", "-uno"], cwd=ROOT, capture_output=True, text=True, check=True).stdout:
        sys.exit("there are changes without a commit")
    chosen = FROM_FAULTS if sys.argv[1:] == ["--from"] else [
        fault for fault in FAULTS if not sys.argv[1:] or fault[0] in sys.argv[1:]]
    if not chosen:
        sys.exit("no matching fault")
    missed = 0
    for name, path, before, after, witness in chosen:
        target = ROOT / path
        original = target.read_text()
        assert original.count(before) == 1, name
        target.write_text(original.replace(before, after))
        try:
            run = subprocess.run(COMMAND, cwd=os.environ.get("TEST_FOLDER", ROOT), capture_output=True, text=True, timeout=1800)
        finally:
            target.write_text(original)
        log = run.stdout + run.stderr
        if path.endswith(".rt"):
            # A fault that breaks the build in another way says nothing.
            noticed = run.returncode != 0 and re.search(rf"error: `{witness}` has goals", log)
        else:
            cases = re.search(r"\d+ cases, \d+ failures (\[.*\])", log)
            noticed = run.returncode != 0 and cases and f"'{witness}'" in cases[1]
        print("refused" if noticed else "MISSED ", name, "->", witness, flush=True)
        if not noticed:
            missed += 1
            print(log[-3000:])
    print(len(chosen) - missed, "of", len(chosen), "faults are noticed where they should be")
    return int(missed > 0)


if __name__ == "__main__":
    sys.exit(main())
