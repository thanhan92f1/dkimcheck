# Security policy

## Supported versions

Only the latest release receives security fixes.

## Scope

dkimcheck parses untrusted data from DNS and from user-supplied files, and
it generates private keys. The following are treated as security issues:

1. Crashes, hangs or unbounded memory use caused by a crafted TXT record or
   input file.
2. A broken key record reported as valid in a way that could mislead an
   administrator into publishing it.
3. Weak randomness in `keygen`, private keys written with permissions wider
   than owner-only on Unix, or private key material leaking into output or
   logs.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/thanhan92f1/dkimcheck/security/advisories/new)
instead of opening a public issue. You should get an acknowledgement within
a week. After a fix is released the advisory is published, with credit if
you want it.

Do not include real private keys in a report; a public key or a record is
enough to reproduce parsing problems.
