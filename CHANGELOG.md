# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `check` command: look up `<selector>._domainkey.<domain>` TXT records,
  concatenate multi-string records, report CNAME delegation and audit the
  key record strictly against RFC 6376, RFC 8301 and RFC 8463.
- RSA key analysis from a built-in DER parser: modulus size (error below
  1024 bits, warning below 2048, warning above 4096), SubjectPublicKeyInfo
  vs PKCS#1 encoding, public exponent.
- Ed25519 key validation, including detection of SPKI-wrapped keys with the
  corrected `p=` value.
- Detection of revoked keys, base64 damage (wrong alphabet, padding,
  truncation), literal quotes/backslashes, duplicate and unknown tags,
  `h=`/`s=`/`t=` problems and multiple TXT records.
- `discover` command with a configurable list of common selectors.
- `keygen` command for `rsa2048`, `rsa3072` and `ed25519` keys: PKCS#8 PEM
  private key written with mode 0600 on Unix, TXT record split into strings
  of at most 255 bytes and printed in zone-file format.
- `verify-record` command to audit a record from a file or stdin without DNS.
- Text and JSON output, `--strict`, and documented exit codes.
- Library API with a `TxtResolver` trait, a hickory-resolver implementation
  and a fake resolver for tests.

[Unreleased]: https://github.com/thanhan92f1/dkimcheck/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/dkimcheck/releases/tag/v0.1.0
