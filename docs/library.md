# The library

This example uses a `.rs` file. In `.rt`, mark the helper that calls `records` and `whole` with `#[unconfined]` as in the [filter](first-use.md).

From [examples/signed_text](../examples/signed_text/src/main.rs), which prints a mail only if the domain that you expect
signed all that a reader sees and stands in From. `domain` is in small letters.

<!-- example: examples/signed_text/src/main.rs 6-29 -->
```rust
/// Require full coverage, a strong key and the expected From domain.
fn signed_text(mail: &[u8], keys: &str, domain: &str, now: u64) -> Result<Vec<u8>, String> {
    let records = dkim::records(keys).map_err(|line| format!("line {} is no key record", line))?;
    let mut text = Err(format!("no signature by {}", domain));
    dkim::verify(&dkim::from_lf(mail), &records, now, |verdict| match verdict {
        Verdict::Holds(view) if view.domain() == domain && text.is_err() => {
            text = if !view.whole() {
                Err("a part that readers see is not signed".to_string())
            } else if !view.author().is_some_and(|author| author.signer == Signer::Same) {
                Err("no clear match with From".to_string())
            } else if view.weak() {
                Err("the key is weak".to_string())
            } else {
                Ok(view.body().to_vec())
            };
        }
        Verdict::Fails(failure) if failure.domain.as_deref() == Some(domain) && text.is_err() => {
            text = Err(failure.reason.to_string());
        }
        _ => {}
    })
    .map_err(|why| why.to_string())?;
    text
}
```

`now` is when the mail arrived, in Unix time. The library never asks a clock or the network.

**Which calls make status 0?** `view.whole()`, `view.author()` with `Signer::Same`, and not `view.weak()`, all on one view. `whole()` alone says
only what is covered, by whoever signed. `author()` is `None` if From is [unclear](from.md#which-from-is-clear).

**Show the text of the view, not the mail.** It is in the canonical form of RFC 6376: runs of spaces and empty lines at the end can be gone.

## Coming from 0.1.0

`View` has got `author()`. Nothing was taken away. If your code took `whole()` for "this is really from them", ask for `author()` too.

## In your workspace

You need x86-64 Linux, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, which
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has built. Copy `.bazelversion` and `.bazelrc` from this repository, put
`"@dkim//:dkim"` in your `deps`, and add this to your `MODULE.bazel`:

```starlark
bazel_dep(name = "dkim")
git_override(
    module_name = "dkim",
    remote = "https://github.com/BackendCat/dkim.git",
    tag = "v0.3.2",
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
    path = "/path/to/rattle/rattle",  # the rattle/ folder in the checkout
)
```
