<div align="center">

# #️⃣ hashit

**Fast parallel checksums (MD5, SHA-1, SHA-256, SHA-512, BLAKE3): create and verify sha256sum-compatible files.**

[![CI](https://github.com/IvanowGG/hashit/actions/workflows/ci.yml/badge.svg)](https://github.com/IvanowGG/hashit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/IvanowGG/hashit)](https://github.com/IvanowGG/hashit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust)

<img src="docs/screenshots/create-verify.png" alt="hashit creating and verifying a SHA256SUMS file" width="640">

</div>

## Features

- **Five algorithms**: MD5, SHA-1, SHA-256 (default), SHA-512, BLAKE3 — several at once in a **single read** of each file
- **Parallel** across files with [rayon](https://github.com/rayon-rs/rayon); output order always matches the input order
- **Progress bar** with throughput and ETA ([indicatif](https://github.com/console-rs/indicatif)) when stderr is a terminal
- **coreutils compatible**: writes `<hash>  <path>` like `sha256sum` (or BSD tags `SHA256 (path) = hash` with `--tag`),
  verified in CI by running `sha256sum -c` on hashit's output
- **`--check`** reads GNU and BSD formats (and `*` binary markers, escaped names), detects the algorithm from the hash length
  or the file name (`SHA512SUMS`, `B3SUMS`, `*.md5`), and reports `OK` / `FAILED` / `MISSING` with a non-zero exit code on problems
- Files, whole **folders** (sorted, hidden files opt-in), **stdin** (`-`) or a **string** (`-s`)
- `-o SHA256SUMS` writes a checksum file with portable `/` paths (and never hashes that file into itself)
- **JSON** output for hashing and checking; colors respect `NO_COLOR` and `--color`

## Quick start

```bash
cargo install --git https://github.com/IvanowGG/hashit
hashit -o SHA256SUMS dist/
hashit -c SHA256SUMS
```

## Installation

**Release binary**: download the archive for your platform from the
[releases page](https://github.com/IvanowGG/hashit/releases) (`x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`):

```bash
curl -LO https://github.com/IvanowGG/hashit/releases/download/v1.1.0/hashit-v1.1.0-x86_64-unknown-linux-musl.tar.gz
tar xzf hashit-v1.1.0-x86_64-unknown-linux-musl.tar.gz
sudo mv hashit-v1.1.0-x86_64-unknown-linux-musl/hashit /usr/local/bin/
```

On Windows, unzip `hashit-v1.1.0-x86_64-pc-windows-msvc.zip` and add the folder to `PATH`.

**With cargo** (Rust 1.88+): `cargo install --git https://github.com/IvanowGG/hashit`

**From source**: `git clone https://github.com/IvanowGG/hashit && cd hashit && cargo build --release`

## Usage

```bash
hashit file.iso                         # SHA-256, same output as sha256sum
hashit -a blake3 -a md5 photos/         # several algorithms (BSD tag lines), folders recursively
hashit -a sha512 --tag release.tar.gz   # BSD style: SHA512 (release.tar.gz) = ...
hashit -o SHA256SUMS dist/              # write a checksum file
hashit -c SHA256SUMS                    # verify (paths next to the file or relative to the cwd)
hashit -c SHA256SUMS --quiet            # only print problems
hashit -c SHA256SUMS --ignore-missing   # verify only the files you downloaded
hashit -c SHA256SUMS --status && ./deploy.sh
hashit -c B3SUMS                        # BLAKE3 detected from the file name
hashit --json -a sha1 big.tar           # JSON
hashit -s "hello"                       # hash a string
curl -sL https://example.com/x | hashit -   # hash stdin
```

<img src="docs/screenshots/progress.png" alt="hashit progress bar and BSD-style output for two algorithms" width="760">

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | All files hashed / all checksums OK |
| `1` | A file could not be read, or a checksum FAILED / is MISSING |
| `2` | Usage error, unreadable or malformed checksum file |

## Options

| Option | Description |
|--------|-------------|
| `-a, --algo <ALGO>` | `md5`, `sha1`, `sha256` (default), `sha512`, `blake3`; repeatable or comma separated |
| `-c, --check <FILE>` | Verify a checksum file (repeatable) |
| `-o, --output <FILE>` | Also write the checksum lines to a file |
| `--tag` | BSD-style lines (automatic with several algorithms) |
| `-s, --string <TEXT>` | Hash a string |
| `--json` | JSON output |
| `-q, --quiet` | `--check`: only failures; `-o`: no stdout |
| `--ignore-missing` | `--check`: skip files that do not exist |
| `--status` | `--check`: no output, exit code only |
| `-H, --hidden` | Include hidden files in folders |
| `--no-progress` | Never draw the progress bar |
| `-j, --threads <N>` | Worker threads (default: all cores) |
| `--color <WHEN>` | `auto`, `always`, `never` |

## How it works

```
args ─► collect (files, walkdir for folders, stdin, string)
          └─► rayon par_iter ─► one 256 KiB read loop per file feeding every selected hasher
                                   └─► progress bar (bytes) · results in input order
                                          └─► GNU / BSD lines · -o file · JSON
--check ─► parse GNU + BSD lines ─► detect algorithm ─► resolve path ─► hash in parallel ─► OK / FAILED / MISSING
```

```
src/
├── main.rs      # entry point, exit codes
├── cli.rs       # options, hashing and --check flows, output
├── algo.rs      # algorithms behind one streaming Hasher enum
├── hashing.rs   # input collection, parallel hashing, progress bar
└── sums.rs      # checksum-file formats: writing, parsing, escaping
tests/cli.rs     # known test vectors, create/verify round trips, tampering
```

## Development

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Roadmap

- [ ] Memory-mapped multi-threaded BLAKE3 for single huge files
- [ ] xxHash / CRC32 for non-cryptographic checks

## License

[MIT](LICENSE) © Ivailo Ivanov
