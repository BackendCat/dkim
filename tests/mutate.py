"""Plant one fault per scratch copy and require a named rejection."""

from pathlib import Path
import shutil
import subprocess
import sys


# A proof failure must identify the modified function. A mail test failure
# must include the expected regression case. A build error alone counts for neither.
FAULTS = [
    ("short-digest", "rsa/src/lib.rt", "extend_from_slice(digest)",
     "extend_from_slice(&digest[..31])", "digest_info"),
    ("reuse-instance", "wire/src/lib.rt", "available[i] = Vec::new();",
     "", "pick"),
    ("drop-semicolon", "syntax/src/lib.rt", "blank.push(59);",
     "blank.push(32);", "insert"),
    ("repeated-tag", "syntax/src/lib.rt", " && !seen(&name, &tags)",
     "", "insert"),
    ("ignore-length", "syntax/src/lib.rt", "Some(text) => Some(Some(decimal(&text, 76)?)),",
     "Some(_) => Some(None),", "limit"),
    ("wrong-owner", "src/lib.rs", ".eq_ignore_ascii_case(owner)",
     ".ends_with(&owner[4..])", "wrong-owner"),
    ("short-key", "rsa/src/lib.rt", "if !allowed(n, e)",
     "if n.len() < 128 && !allowed(n, e)", "verify"),
    ("wrong-service", "src/key.rs", 'if !listed(service, b"email")?',
     'if listed(service, b"email")?', "wrong-service"),
    ("wrong-identity", "src/key.rs", 'if listed(flags, b"s")? && subdomain',
     'if listed(flags, b"s")? && !subdomain', "strict-key"),
    ("omit-uncovered", "cli/src/main.rs", "if view.unsigned(i)",
     "if i != 0 && view.unsigned(i)", "subject"),
]


def main():
    night, scratch = (Path(arg).resolve() for arg in sys.argv[1:])
    root = Path(__file__).resolve().parents[1]
    copy = scratch / "mutant"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns(
        ".git", ".cache", "__pycache__", "vectors.txt", "bazel-*"))
    command = ["./podbuild.sh", "proof-dkim", f"dkim={copy}", "--",
               "test", "--test_output=all", "@dkim//tests/mail"]
    for name, path, before, after, witness in FAULTS:
        original = (root / path).read_text()
        assert original.count(before) == 1, name
        target = copy / path
        target.write_text(original.replace(before, after))
        log = scratch / (name + ".log")
        try:
            with log.open("w") as output:
                run = subprocess.run(command, cwd=night, timeout=300, stdout=output,
                                     stderr=subprocess.STDOUT)
        finally:
            target.write_text(original)
        result = log.read_text()
        if path.endswith(".rt"):
            detected = run.returncode == 1 and f"error: `{witness}` has goals" in result
            kind = "proof"
        else:
            detected = run.returncode == 3 and f"'{witness}'" in result and "failures [" in result
            kind = "mail"
        print(name, kind, witness, run.returncode, detected, flush=True)
        if not detected:
            raise RuntimeError(f"inspect {log}")


if __name__ == "__main__":
    main()
