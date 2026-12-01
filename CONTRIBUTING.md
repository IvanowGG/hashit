# Contributing to hashit

Thanks for helping improve hashit!

## Setup

Install Rust 1.88 or newer via [rustup](https://rustup.rs), then:

```bash
git clone https://github.com/IvanowGG/hashit.git
cd hashit
cargo test
```

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

- New algorithms: add a variant to `Algorithm`/`Hasher` in `src/algo.rs` and a published test vector.
- Output must stay byte-compatible with `sha256sum`/`shasum`; CI checks hashit's files with coreutils.
- Add an entry under `## [Unreleased]` in `CHANGELOG.md` and use [Conventional Commits](https://www.conventionalcommits.org/).

## Reporting bugs

Please include `hashit --version`, your OS, the command and (if relevant) the checksum file.
