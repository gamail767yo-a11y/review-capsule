# Security policy

Review Capsule v0.2 is an experimental same-computer fixture, not a hardened
file-sharing service. Do not expose its transport beyond numeric IPv4
127.0.0.1. It accepts only generated built-in artifacts, uses disposable
receiver processes and a short-lived pairing secret, and verifies selected
bytes. It does not establish remote identity, encryption/confidentiality,
permission to share, durable anti-rollback recovery across the parent process,
or safety of arbitrary documents.

Report reproducible security concerns using GitHub's private vulnerability
reporting if enabled for this repository. If that is unavailable, contact a
repository maintainer privately when a verified contact channel exists; do not
post secrets or real personal data in public issues. Ordinary reproducible
bugs can be reported with invented fixtures and minimal safe reproduction.
No response SLA or production support is promised.

Include version/revision, platform and minimal synthetic reproduction. Describe
actual observations separately from inferred impact. Never test against
unconsenting machines or unrelated user data.
