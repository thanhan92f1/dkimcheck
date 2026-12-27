# Contributing to dkimcheck

Thanks for taking the time to help. Bug reports, new checks and selector
suggestions are all welcome.

## Reporting problems

When a record is judged wrongly, please include the record text (public
keys are public, but feel free to replace the domain with `example.com`) and
the output of `dkimcheck verify-record --format json`. If a check is based
on an RFC, cite the section.

**Never paste private keys** into issues, tests or fixtures.

## Development

You need a recent stable Rust toolchain.

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

CI runs the same commands on Linux and Windows, cross-builds the macOS
binaries and scans the history with gitleaks; a pull request must pass all
of them.

## Guidelines

1. Keep the tool offline-testable: DNS goes through the `TxtResolver` trait,
   so new behaviour should come with tests that use `FakeResolver`.
2. Tests that need real keys must generate them at run time. Do not commit
   private keys; public keys in fixtures are fine.
3. Every finding has a stable `code`. Do not rename existing codes; add new
   ones instead, and mention them in `CHANGELOG.md`.
4. Use documentation addresses and names (`example.com`, `192.0.2.0/24`,
   `2001:db8::/32`) in examples and tests.
5. New selectors for `discover` should be fixed names used by a real
   provider, not per-customer tokens.

## License

By contributing you agree that your contributions are dual licensed under
the MIT and Apache-2.0 licenses, as described in the README.
