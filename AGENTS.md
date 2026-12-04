# rs-auth

## Verification

Before delivering, run:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

When touching `sdk/ts/` or `crates/http/assets/`, also run `cd sdk/ts && npm run check`.

Use OrbStack for local Docker builds and Kubernetes checks (`orb start` if stopped).

## Conventions not enforced by tooling

- Add new bounded contexts as dedicated `crates/domain-<name>` and `crates/infra-<tech>` crates rather than modules in `domain-auth`, referencing users via `domain_shared::UserId` and wiring services in `src/main.rs`.

## Context pointers

Load only when the branch of work requires it:

- Domain terms and discouraged synonyms: [GLOSSARY.md](GLOSSARY.md)
- Recorded architectural trade-offs and rejected alternatives: [docs/adr/](docs/adr/)
- GitHub issue labels and triage state transitions: [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md)
- Delivery mode and remote CI checks: [docs/agents/delivery.md](docs/agents/delivery.md)
