# Flag a partly signed invoice

This caller uses the public dkim tag `v0.3.0`. For the version in the README, use the tag from its download URL in the dkim override and both fixture URLs. Leave the passhash override alone. The fixture has partial coverage. The final message in the test is unsigned. A false flag says nothing about authenticity. Check the From match, domain and strength on the same view before trusting a signer. The helper is unconfined because these calls allow effects. A malformed key line is an error. Supply arrival time in Unix seconds.

Start in an empty directory on x86-64 Linux with AVX2. Use Bash, Git, GCC, Python 3, curl,
GNU tar, zstd, sha256sum and Bazelisk installed as `bazel`. The compiler
archive is the unofficial Rattle build used in CI. The root module supplies
all overrides, including those needed by dependencies.

```bash
set -euo pipefail
mkdir -p .cache/upstream src proofs
curl -fsSL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst -o .cache/compiler.tar.zst
echo 'b731d6d0c3fdf9127c165cf757b36b632e22212b0be28afb4628922cb0bb698f  .cache/compiler.tar.zst' | sha256sum -c -
tar --zstd -xf .cache/compiler.tar.zst -C .cache/upstream
echo .cache > .bazelignore
cat > .bazelversion <<'END'
9.3.1
END
cat > .bazelrc <<'END'
build --incompatible_strict_action_env
build --sandbox_default_allow_network=false
build --keep_going
# This takes your options for Rattle's folder.
try-import %workspace%/.cache/upstream/rattle/user.bazelrc
END
cat > MODULE.bazel <<'END'
module(name = "usedkim")
bazel_dep(name = "dkim")
git_override(
    module_name = "dkim",
    remote = "https://github.com/BackendCat/dkim.git",
    tag = "v0.3.0",
)

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.3.0",
)

bazel_dep(name = "ratchet")
git_override(
    module_name = "ratchet",
    remote = "https://github.com/BackendCat/ratchet.git",
    tag = "v0.4.1",  # e320c70d620b98b5526a4dc93f07e94832b7fdd8
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = ".cache/upstream/rattle",
)
END
cat > BUILD.bazel <<'END'
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "check",
    deps = ["@dkim//:dkim", "@rattle//library/std"],
)
END
cat > src/main.rt <<'END'
#![targets("x86_64-linux")]

use dkim::Verdict;

// Flag partial coverage even if a second signature covers the mail.
#[unconfined]
fn flag(mail: &[u8], keys: &str, now: u64) -> Result<bool, String> {
    let records = dkim::records(keys).map_err(|n| format!("key line {}", n))?;
    let mut incomplete = false;
    dkim::verify(&dkim::from_lf(mail), &records, now, |v| {
        if let Verdict::Holds(view) = v {
            if !view.whole() { incomplete = true; }
        }
    }).map_err(|why| why.to_string())?;
    Ok(incomplete)
}

#[unconfined]
fn main() -> u8 {
    let Ok(mail) = std::fs::read("invoice.eml") else { return 4; };
    let Ok(keys) = std::fs::read_to_string("keys") else { return 5; };
    if !matches!(flag(&mail, &keys, 1798256262), Ok(true)) { return 6; }
    let mail = b"From: orders@example.org\nSubject: tea\n\nGreen\n";
    if !matches!(flag(mail, "", 123), Ok(false)) { return 1; }
    if flag(mail, "broken", 123).is_ok() { return 2; }
    println!("unsigned, no partial signature");
    0
}
END
cat > proofs/Lib.antt <<'END'
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
END
curl -fsSL https://raw.githubusercontent.com/BackendCat/dkim/v0.3.0/examples/invoice.eml -o invoice.eml
curl -fsSL https://raw.githubusercontent.com/BackendCat/dkim/v0.3.0/examples/keys -o keys
bazel build //:check
"$PWD/bazel-bin/check"
```

Expect `unsigned, no partial signature` and exit status 0. A nonzero exit means a check or
setup step failed.
