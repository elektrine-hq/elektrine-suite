# Security Policy

## Scope

This policy covers the crates and runtime components in this repository:

- `crates/elektrined` (`elektrined` local mail/DAV bridge daemon)
- `crates/elektrine-wasm` (`wasm32` browser SharedWorker crypto enclave)
- `crates/kt-witness` (C2SP `tlog-witness` cosigner)
- `vendor/elektrine-core` (shared cryptography core from `elektrine-hq/elektrine-mta`)

## Reporting a Vulnerability

Send security reports to `security@elektrine.com`.

Include:

- A description of the issue and affected crate or component
- Steps or a minimal proof of concept to reproduce the issue
- Any assumptions about attacker position (network peer, malicious email/DAV item, compromised browser context, etc.)

Please do not disclose vulnerabilities publicly before we have confirmed and patched them.
