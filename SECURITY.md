# Security policy

The existing v0.2 transport is an experimental same-computer fixture, not a hardened
file-sharing service. Do not expose its transport beyond numeric IPv4
127.0.0.1. It accepts only generated built-in artifacts, uses disposable
receiver processes and a short-lived pairing secret, and verifies selected
bytes. It does not establish remote identity, encryption/confidentiality,
permission to share, durable anti-rollback recovery across the parent process,
or safety of arbitrary documents.

The separate v0.3 candidate local-review command accepts manually selected
ordinary local files only for bounded, read-only hashing, not for transfer
or import into the fixture APIs. It rejects symlink path components,
nonregular and multi-link leaves, unstable file observations, invalid pins
and existing output directories on supported POSIX platforms. It is not a
sandbox or defense against hostile filesystems/concurrent hostile actors.
Never use automatic paths supplied by an untrusted provider. No source
paths, filenames or file contents are exported; digests may fingerprint
known data. Keep receipts and reports private. A receipt pin is a byte
identifier, not proof of authenticity, consent, safety or later freshness.

Report reproducible security concerns using GitHub's private vulnerability
reporting if enabled for this repository. If that is unavailable, contact a
repository maintainer privately when a verified contact channel exists; do not
post secrets or real personal data in public issues. Ordinary reproducible
bugs can be reported with invented fixtures and minimal safe reproduction.
No response SLA or production support is promised.

Include version/revision, platform and minimal synthetic reproduction. Describe
actual observations separately from inferred impact. Never test against
unconsenting machines or unrelated user data.
