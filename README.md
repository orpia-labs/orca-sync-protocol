# orca-sync-protocol

Shared pure-Rust wire DTOs, settings allowlist/secret guard, and zero-knowledge E2EE vault cryptography for ORCA Sync.

Contains no server, database, or infrastructure code. Both the public desktop client (`orpia-labs/orca`) and backend services depend on this crate pinned to an exact commit SHA.

## Verification

```sh
cargo fmt --check
cargo test --locked
```

## License

MIT
