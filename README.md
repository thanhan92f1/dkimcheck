# dkimcheck

[![CI](https://github.com/thanhan92f1/dkimcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/dkimcheck/actions/workflows/ci.yml)

`dkimcheck` audits the DKIM **public-key records** a domain publishes in DNS
and generates new DKIM key pairs. It is aimed at mail administrators who
want to know, before mail starts failing, whether
`<selector>._domainkey.<domain>` holds a key that receivers will accept.

It is a single static binary and also a Rust library crate.

## Why

DKIM key records break in boring ways: a DNS panel that adds its own quotes,
a 2048-bit key truncated at 255 characters, a key that was revoked and never
replaced, a 1024-bit key from 2012, an Ed25519 key published in the wrong
encoding. Receivers silently treat such mail as unsigned. `dkimcheck` parses
the record as strictly as the RFCs allow and tells you exactly what is wrong.

What it checks:

| Area | Checks |
| --- | --- |
| DNS | multi-string TXT concatenation, CNAME delegation to an ESP, missing names (NXDOMAIN/NODATA), more than one TXT record at the selector |
| Tag list (RFC 6376 3.2, 3.6.1) | syntax, duplicate tags, case of tag names, `v=DKIM1` first, unknown/obsolete tags (`g=`), signature tags pasted into the key record |
| `k=` | `rsa` (default) or `ed25519` (RFC 8463); key data matching the declared type |
| `p=` | revoked keys (empty `p=`), base64 alphabet, padding, whitespace, truncation, DER structure |
| RSA (RFC 8301) | modulus size: error below 1024 bits, warning below 2048, warning above 4096; SubjectPublicKeyInfo vs bare PKCS#1; public exponent |
| Ed25519 (RFC 8463) | raw 32-byte key, valid curve point, SPKI-wrapped keys (with the corrected value) |
| `h=`, `s=`, `t=`, `n=` | `sha1`-only records, records that exclude email, testing mode `t=y`, strict identity `t=s` |
| Record text | literal quotes or backslashes stored by web panels; quoted strings longer than 255 bytes |

## Install

Download a binary for Linux (x86_64/arm64, static musl), macOS
(x86_64/arm64) or Windows (x86_64) from the
[releases page](https://github.com/thanhan92f1/dkimcheck/releases) and check
it against `SHA256SUMS`.

Or build from source with a recent stable Rust toolchain:

```sh
cargo install --git https://github.com/thanhan92f1/dkimcheck
```

## Usage

### Check selectors

```console
$ dkimcheck check example.com -s s1 -s s2
s1._domainkey.example.com: OK
  info    [cname] delegated via CNAME: s1._domainkey.example.com -> s1.domainkey.esp.example.net
  key     rsa, 2048 bits, spki, e=65537
  strings 2 (255 + 155 bytes)

s2._domainkey.example.com: WARNING
  key     rsa, 1024 bits, spki, e=65537
  strings 1 (234 bytes)
  warning [rsa-weak] 1024-bit RSA key; RFC 8301 recommends at least 2048 bits
```

Use `--nameserver 192.0.2.53` (repeatable) to ask a specific server, for
example your authoritative server right after a change, and `--timeout` to
change the per-query timeout.

### Discover selectors

DKIM selectors cannot be listed from DNS, so `discover` probes a built-in
list of common names (generic ones like `default`, `dkim`, `mail`, `s1`,
`k1`, and fixed selectors used by large providers such as `google`,
`selector1`/`selector2`, `mxvault`, `fm1`, `protonmail`, ...).

```console
$ dkimcheck discover example.com
example.com: tried 37 selector(s), found 2
  google           ok       rsa, 2048 bits, spki, e=65537
  selector1        revoked  revoked (empty p=)

Run `dkimcheck check example.com -s <selector>` for details.
```

```sh
dkimcheck discover example.com --list                    # print the built-in list
dkimcheck discover example.com -a 2026q1 -a mta1         # add selectors
dkimcheck discover example.com --selectors-file my.txt   # replace the list
```

The selector file has one selector per line; `#` starts a comment.

### Generate a key pair

```console
$ dkimcheck keygen --type rsa2048 --selector s2026 --domain example.com
Private key (rsa2048) written to s2026.example.com.private.pem (mode 0600)
Keep it secret and configure it in your signer (OpenDKIM, Rspamd, ...).

DNS name:  s2026._domainkey.example.com
Type:      TXT

Value for web DNS panels (one string):
v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...

Zone file (2 string(s) of 255 + 155 bytes):
s2026._domainkey.example.com. 3600 IN TXT (
        "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."
        "...IDAQAB"
        )
```

Key types: `rsa2048` (default), `rsa3072`, `ed25519`. The private key is a
PKCS#8 PEM file created with mode 0600 on Unix; an existing file is never
replaced unless you pass `--force`. `--testing` adds `t=y`, `--ttl` changes
the TTL in the zone-file line, and `--format json` prints everything as JSON.

Ed25519 signatures are still ignored by many receivers, so publish an RSA
key alongside an Ed25519 one and sign with both (RFC 8463 section 5).

### Verify a record offline

`verify-record` audits a record before you publish it. It reads a file or
stdin and accepts a bare value, quoted strings, or a whole zone-file line:

```sh
echo 'v=DKIM1; k=rsa; p=MIIBIjANBgkqh...' | dkimcheck verify-record
dkimcheck verify-record s2026.zone
dkimcheck verify-record --format json --strict < record.txt
```

### Output and exit status

Every command accepts `--format text|json`. `check`, `verify-record` and
`discover` also accept `--strict`, which turns warnings into failures.

| Exit | Meaning |
| --- | --- |
| 0 | no errors (warnings allowed unless `--strict`); for `discover`, at least one selector found |
| 1 | errors found (or warnings with `--strict`); for `discover`, no selector found |
| 2 | usage error, unreadable file, or a DNS lookup failure (timeout, SERVFAIL) |

Each finding has a stable `code` (for example `rsa-too-small`, `revoked`,
`literal-quotes`) that you can match in scripts.

## Library

```rust
use dkimcheck::check::{check_selector, Status};
use dkimcheck::dns::FakeResolver;

let dns = FakeResolver::new().with_txt("old._domainkey.example.com", &["v=DKIM1; p="]);
let report = check_selector(&dns, "example.com", "old");
assert_eq!(report.status, Status::Revoked);
```

`dkimcheck::dns::TxtResolver` is the DNS abstraction; `SystemResolver`
implements it with [hickory-resolver](https://crates.io/crates/hickory-resolver)
and `FakeResolver` serves canned answers for tests.

## Limitations

1. It audits key records only. It does not verify `DKIM-Signature` headers on
   messages, and it does not check SPF, DMARC or ARC.
2. `discover` can only find selectors that are in its list. Many providers
   use per-customer or rotating selectors (date-based, random tokens) that
   no list can guess; look at the `s=` tag of a `DKIM-Signature` header in
   a real message instead.
3. Lookups go through the configured recursive resolver and are not
   DNSSEC-validated by dkimcheck. Use `--nameserver` to query an
   authoritative server directly.
4. DNS hands TXT records back already split into strings of at most 255
   bytes, so the "string too long" check only applies to records you feed
   to `verify-record`.
5. RSA keys are checked for structure and size, not for cryptographic
   weaknesses such as shared or small factors.
6. Internationalised domain names must be given in punycode (`xn--...`).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
[SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
