# Generic ports, single dyn Trait exception for health checks

Domain services and HTTP state stay generic over port traits for zero-cost static dispatch because adapters are selected once at compile time in the composition root (`src/main.rs`).

`rs_repository_utils::HealthIndicator` is the deliberate `dyn Trait` exception (enforced by `tests/architecture_invariants.rs::ports_use_static_dispatch_only`): the set of health-checked infrastructure resources is open-ended across bounded contexts, whereas fixed generic parameters on `AuthService` would force every new bounded context's repository port to duplicate health-check methods unrelated to its domain rules.

## Consequences

- Register new indicators in `src/main.rs` without changing any `domain-*` crate.
- `http::dto::response::HealthChecks` remains an intentional fixed wire struct rather than an open map, so surfacing a new indicator over HTTP requires updating that DTO explicitly.
