# rs-auth

## Verification

Before delivering, run:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

When touching `sdk/ts/` or `crates/http/assets/`, also run:

```sh
cd sdk/ts && npm run check
```

When running Docker builds or live container checks locally, use OrbStack (`orb start` if the Docker daemon is stopped).

## Coding standards

- Always choose the most modern and idiomatic Rust solution supported by the workspace toolchain and dependencies.
- Keep ports generic with static dispatch; `dyn HealthIndicator` is the only trait-object exception (see [ADR-0001](docs/adr/0001-generic-ports-dyn-trait-exception.md)).
- Keep a single `DomainError` per bounded context and convert infrastructure errors at each adapter boundary (see [ADR-0002](docs/adr/0002-domain-error-boundary-conversion.md)).
- Use `&'static str` for client-visible `DomainError` variants (`NotFound`, `Conflict`, `Unauthorized`, `Forbidden`) and sanitize external library or JSON parse rejections at the boundary so internal details never leak to HTTP clients.
- Evaluate compiler warnings and remove unused code instead of suppressing warnings.
- Write code that explains itself: no plain comments (`//`, `/* */`, SQL `--`). Express intent through names, types, extracted helpers, named constants, and assertion messages; put rationale and spec references in doc comments (`///`, `//!`, JSDoc `/** */`). Enforced by `tests/no_code_comments.rs` (Rust and `src/sql` queries; applied migrations are exempt) and `npm run lint` (TypeScript, `ui.js`, `ui.css`).

## Architecture boundaries

- Dependency direction is strict: `domain-*` depends only on `domain-shared` (no HTTP, SQL, Redis, or crypto crates); adapters (`infra-*`, `http`) depend on `domain-*` without naming concrete sibling adapters; root `rs-auth` is the sole composition root.
- `domain-shared` holds cross-context identifiers only (no business rules).
- Register new health checks by implementing `HealthIndicator` in the adapter and adding it to `health_indicators` in `src/main.rs` without modifying domain crates.
- Keep `INTERNAL_PORT` exposed only on the `ClusterIP` `rs-auth-internal` Service in `deploy/k8s/base/rs-auth.yaml` and restricted by `deploy/k8s/base/networkpolicy.yaml`; if its port changes, update the `prometheus.io/port` annotation and `NetworkPolicy` port together.
- When adding a new bounded context, create dedicated `crates/domain-<name>` and `crates/infra-<tech>` crates rather than adding modules to `domain-auth`, reference users via `domain_shared::UserId`, and wire the service in `src/main.rs`.

## Context pointers

Load only the document that matches the branch of work you are in:

- When touching domain concepts or terminology, read [GLOSSARY.md](GLOSSARY.md) and [docs/agents/domain.md](docs/agents/domain.md) for canonical vocabulary and ADR conflict rules.
- When changing token strategy, key rotation, JWKS, or session rotation, read [ADR-0003](docs/adr/0003-auth-token-strategy.md), [ADR-0004](docs/adr/0004-hkdf-single-secret.md), [ADR-0005](docs/adr/0005-claims-data-behavior-split.md), and [ADR-0009](docs/adr/0009-crypto-agile-jwt-keyring.md).
- When changing passkey credential management or Postgres transactions, read [ADR-0006](docs/adr/0006-multiple-passkeys-per-user.md) and [ADR-0007](docs/adr/0007-with-transaction-is-by-value.md).
- When changing Postgres or Redis adapters, `rs-repository-utils` integration, SQL queries, or Redis Lua scripts, read [docs/agents/infra-patterns.md](docs/agents/infra-patterns.md).
- When designing structs, DTOs, parsers, validation, or crypto/hot-path helpers, read [docs/agents/rust-memory.md](docs/agents/rust-memory.md) for string and allocation rules.
- When changing account recovery codes, read [ADR-0008](docs/adr/0008-recovery-codes.md).
- When changing GDPR account export/erasure, the erasure ledger, or backup/restore flows, read [ADR-0010](docs/adr/0010-gdpr-erasure-ledger-over-crypto-shredding.md).
- When reading or updating GitHub issues and tickets, read [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md) and [docs/agents/triage-labels.md](docs/agents/triage-labels.md).
- Before choosing a delivery route or delivering changes, read [docs/agents/delivery.md](docs/agents/delivery.md).
