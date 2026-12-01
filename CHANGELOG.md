# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-01

### Added

- `--ignore-missing` for `--check`: skip files that are not present (fails if nothing was verified).
- `--status` for `--check`: no output, exit code only.

## [1.0.0] - 2026-12-01

### Added

- MD5, SHA-1, SHA-256, SHA-512 and BLAKE3, several in one pass over each file.
- Parallel hashing of files and folders with an overall progress bar.
- GNU coreutils and BSD tag output; `-o` writes checksum files with portable paths.
- `--check` for GNU and BSD checksum files with algorithm detection and OK/FAILED/MISSING report.
- Hashing stdin and strings; JSON output.
- Release binaries for Linux (gnu, musl), macOS (x86_64, arm64) and Windows.

[Unreleased]: https://github.com/IvanowGG/hashit/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/IvanowGG/hashit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/IvanowGG/hashit/releases/tag/v1.0.0
