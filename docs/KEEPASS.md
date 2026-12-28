# KeePass

Install `keepassxc-cli` from [KeePassXC](https://keepassxc.org/). Use a
password-unlocked KDBX database and pin its absolute path. Entry paths are
relative to the database root. Use unique entry paths with single-line names;
reserve `/` as the group separator and `#` as the database separator.

```toml
[profiles.build]
backend = "keepass"
vaults = ["/absolute/path/build.kdbx"]

[profiles.build.keys]
API_KEY = "keepass:///absolute/path/build.kdbx#Applications/Build:Password"
```

Pass the database password to `keymaker provision build --stdin` through a
private pipe. The same password must unlock every database pinned by that
profile. Key file and hardware challenge-response unlocks are outside this
backend's password-only interface.

`keymaker lookup build` returns matching entry paths and the names of the
supported standard attributes: `Password`, `UserName`, `URL`, and `Notes`.
Resolve an attribute explicitly with `keymaker run`. Document backup is
available on backends with write support.

To reproduce the Linux VM test with KeePassXC, Bash, jq and Rust installed:

```sh
cargo build --locked
bash tests/e2e/keepass.sh
```
