# Infrastructure Patterns

Conventions for `infra-postgres`, `infra-jwt`, and `rs-repository-utils` integration. Load this file only when editing persistence adapters, Redis/JWT storage, or `rs-repository-utils` wiring.

## `rs-repository-utils` integration

`rs-repository-utils` is a private repository (`https://github.com/taekwondodev/rs-repository-utils`) with feature flags `postgres`, `redis`, `health`, and `full`.

- Enable only the features each crate needs: `infra-postgres` uses `["postgres", "health"]`, `infra-jwt` uses `["redis", "health"]`, `http` and `rs-server` use `["health"]`, and `domain-*` crates do not depend on it.
- Pass `Option<Arc<dyn RepositoryObserver>>` into `BaseRepository::new` and `BaseRedisRepository::new` from the composition root (`src/main.rs`) rather than coupling domain or adapter crates to global Prometheus registries.
- Pass the pool or connection manager by value in `execute_with_circuit_breaker` closures (`|db: Pool| async move { ... }`, `|mut conn: ConnectionManager| async move { ... }`) to avoid async-closure lifetime errors.
- Use `BaseRepository::with_transaction` for multi-statement Postgres transactions and call `tx.commit().await?` explicitly; see [ADR-0007](../adr/0007-with-transaction-is-by-value.md) for the by-value contract.
- Implement `HealthIndicator` directly on each adapter and register it in `src/main.rs`; see [ADR-0001](../adr/0001-generic-ports-dyn-trait-exception.md).
- Keep internal adapter bodies on `anyhow::Result` and convert to `DomainError` once per public trait method via `classify_repo_error`; see [ADR-0002](../adr/0002-domain-error-boundary-conversion.md).
- Map `tokio_postgres::Row` directly into domain entities with plain helper functions in `crates/infra-postgres/src/row.rs`. Do not add shadow `*Row` structs or `FromRow` impls unless a generic caller requires the trait.

## Externalized SQL and Redis Lua scripts

- Keep raw Postgres SQL in flat `crates/infra-postgres/src/sql/{submodule}_{query_name}.sql` files, left-aligned with a trailing `;`, and expose them as `pub const &str` via `include_str!` in `crates/infra-postgres/src/queries.rs`.
- Keep Redis Lua scripts in flat `crates/infra-jwt/src/lua/{script_name}.lua` files, loaded via `include_str!` and cached once in `std::sync::LazyLock<redis::Script>` so SHA-1 digests are computed once per process.
