# elektrine-suite

Client-side WASM crypto worker, local mail/DAV bridge daemon, and Key Transparency cosigner for Elektrine.

## Workspace Layout

- `crates/elektrined`: Local bridge daemon (`elektrined`) providing authenticated IMAP, SMTP submission, CardDAV/CalDAV/WebDAV, browser pairing, Tor routing, client-side E2EE vault/OpenPGP/X-Wing handling, and `elektrined verify` (one-command transparency, ML-DSA-65, KT, and AMD SEV-SNP audit).
- `crates/elektrine-wasm`: `wasm32-unknown-unknown` browser WASM crypto worker (SharedWorker, OPFS + SQLite-WASM FTS5, Hybrid PQ-KEM, PQ OpenMLS, OPAQUE, MODP-4096/Ristretto255 VOPRF, Privacy Pass vouchers, and BLAKE3 franking).
- `crates/kt-witness`: Standalone C2SP `tlog-witness` cosigner for Elektrine Key Transparency checkpoints.
- `vendor/elektrine-core`: Shared `#![no_std]` `#![forbid(unsafe_code)]` cryptography crate exported from [elektrine-hq/elektrine-mta](https://github.com/elektrine-hq/elektrine-mta).

## Build and Test

```sh
cargo test --locked --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p elektrine-wasm --target wasm32-unknown-unknown
```

## Source

`https://github.com/elektrine-hq/elektrine-suite`

## License

Apache-2.0. See [LICENSE](LICENSE).
