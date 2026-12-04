# DomainError as the sole port error type; boundary conversion duplicated per crate

Ports return a single `DomainError` per bounded context, and `http::HttpError` is the sole error `IntoResponse` implementation (enforced by `tests/architecture_invariants.rs`).

Adapter method bodies stay on `anyhow::Result` internally and convert once per public trait method via a crate-local `classify_repo_error` helper.

## Why `classify_repo_error` is intentionally duplicated

`infra-postgres` and `infra-jwt` never depend on each other, and shared `crates/resilience` stays `domain-*`-free so it remains project-agnostic. Centralizing `classify_repo_error` in `domain-auth` would leak infrastructure vocabulary (`CircuitOpen`, circuit breakers, connection pools) into the zero-infra-dependency domain crate. Keep the small boundary converter duplicated per adapter instead of introducing cross-adapter coupling.
